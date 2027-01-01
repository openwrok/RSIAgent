//! Persistent release control. Production transitions consume stored evidence by id.

use crate::evidence::{load_stored_source, validate_stored_sources};
use crate::hosts::CLAUDE_CODE_TARGET;
use crate::releases::validate_resolved_bundle_identity;
use crate::streaming_evaluator::{
    AnchorEvidenceStatus, CostEvidenceScope, DependencyEvidenceStatus, EvaluationEvidenceScope,
    VerifiedReportVariant, verified_report_view_for_host_in_session,
    verified_report_view_in_session,
};
use evo_core::contract::{
    AppliedReceipt, CapabilityLevel, HostCapabilities, HostSurfaceDeclarationV2,
    HostSurfaceManifest, HostSurfaceManifestV2, HostSurfacePredecessorV2,
    HostSurfaceRegistrationV2, HostSurfaceUpgradeDiffV2, LoadedSystemSnapshot, ResolvedBundle,
    ReviewedHostSourceEnvelopeV1, RunProjection, StrictJsonValue, SystemSnapshot, SystemSnapshotV3,
    host_surface_upgrade_diff_v2, host_surface_v2_allows_field, host_surface_v2_from_source,
    validate_host_capability_level, validate_host_surface_v2_new_use,
};
use evo_core::evaluation::Verdict;
use evo_core::{Context, Error, Result, Role, Validate, fingerprint, identifier};
use evo_storage::{Session, Store};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const RELEASE_CANDIDATE_SCHEMA: &str = "rsia.release_candidate.v1";
pub const PERSISTENT_RELEASE_SCHEMA: &str = "rsia.persistent_release.v1";
pub const PROFILE_POINTER_SCHEMA: &str = "rsia.profile_pointer.v1";
pub const HOST_SURFACE_RECORD_SCHEMA: &str = "rsia.host_surface_record.v1";
pub const RUN_APPLICATION_SCHEMA: &str = "rsia.run_application.v1";
pub const HOST_APPLICATION_SCHEMA: &str = "rsia.host_application.v1";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypedSourceRef {
    pub kind: String,
    pub id: String,
    pub content_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageBundleRequest {
    pub candidate_id: String,
    pub bundle: ResolvedBundle,
    pub environment_digest: String,
    pub proposer_actor: String,
    pub sources: Vec<TypedSourceRef>,
    pub revoke_watermark: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseCandidateRecord {
    pub id: String,
    pub schema_version: String,
    pub bundle: ResolvedBundle,
    pub bundle_digest: String,
    pub environment_digest: String,
    pub profile_id: String,
    pub parent_digest: String,
    pub proposer_actor: String,
    pub sources: Vec<TypedSourceRef>,
    pub revoke_watermark: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistentReleaseState {
    Approved,
    Canary,
    Active,
    Superseded,
    RolledBack,
    Revoked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistentRelease {
    pub id: String,
    pub schema_version: String,
    pub candidate_id: String,
    pub bundle_digest: String,
    pub environment_digest: String,
    pub profile_id: String,
    pub parent_digest: String,
    pub baseline_bundle_digest: String,
    pub report_id: String,
    pub report_digest: String,
    pub proposer_actor: String,
    pub evaluator_actor: String,
    pub approved_by: String,
    pub expected_parent_release_id: Option<String>,
    pub expected_pointer_epoch: u64,
    pub state: PersistentReleaseState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_environment_digest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistentProfilePointer {
    pub id: String,
    pub schema_version: String,
    pub profile_id: String,
    pub active_release_id: Option<String>,
    pub active_bundle_digest: Option<String>,
    pub epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSurfaceRecord {
    pub id: String,
    #[serde(deserialize_with = "deserialize_host_surface_record_schema")]
    pub schema_version: String,
    pub manifest: HostSurfaceManifest,
    pub manifest_digest: String,
    pub extracted: Vec<String>,
}

// Validate every typed read while leaving v1 serialized fields and order
// unchanged. Historical conflicting v1 bodies remain readable; their manifest
// validation at prepare/live use refuses them without rewriting the record.
fn deserialize_host_surface_record_schema<'de, D>(
    deserializer: D,
) -> std::result::Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let schema = String::deserialize(deserializer)?;
    if schema != HOST_SURFACE_RECORD_SCHEMA {
        return Err(serde::de::Error::custom(
            "unsupported host surface record schema",
        ));
    }
    Ok(schema)
}

pub const HOST_SURFACE_RECORD_SCHEMA_V2: &str = "rsia.host_surface_record.v2";
pub const RUN_APPLICATION_SCHEMA_V2: &str = "rsia.run_application.v2";
pub const RUN_APPLICATION_SCHEMA_V3: &str = "rsia.run_application.v3";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSurfaceRecordV2 {
    pub id: String,
    #[serde(deserialize_with = "deserialize_host_surface_record_v2_schema")]
    pub schema_version: String,
    pub manifest: HostSurfaceManifestV2,
    pub manifest_digest: String,
    pub source: ReviewedHostSourceEnvelopeV1,
    pub extracted: Vec<String>,
    pub extracted_typed: Vec<HostSurfaceDeclarationV2>,
    pub predecessor_surface_id: Option<String>,
    pub upgrade_diff: HostSurfaceUpgradeDiffV2,
}

fn deserialize_host_surface_record_v2_schema<'de, D>(
    deserializer: D,
) -> std::result::Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    if value != HOST_SURFACE_RECORD_SCHEMA_V2 {
        return Err(serde::de::Error::custom(
            "unsupported current host surface schema",
        ));
    }
    Ok(value)
}

/// Source equality validates content only. Actual callers also re-read the
/// predecessor and require the original Admin content/registered authority.
pub fn validate_host_record_v2_source(record: &HostSurfaceRecordV2) -> Result<()> {
    identifier(&record.id)?;
    if record.schema_version != HOST_SURFACE_RECORD_SCHEMA_V2
        || record.predecessor_surface_id.as_deref() == Some(record.id.as_str())
        || record.manifest_digest != fingerprint(&record.manifest)?
    {
        return Err(Error::Conflict(
            "current host surface identity/source differs".into(),
        ));
    }
    if let Some(id) = &record.predecessor_surface_id {
        identifier(id)?;
    }
    evo_core::contract::validate_host_surface_v2_source(
        &record.manifest,
        &record.source,
        &record.extracted,
        &record.extracted_typed,
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunApplicationSnapshotV2 {
    pub id: String,
    #[serde(deserialize_with = "deserialize_run_application_v2_schema")]
    pub schema_version: String,
    pub run_id: String,
    pub profile_id: String,
    pub pointer_epoch: u64,
    pub release_id: Option<String>,
    pub bundle_digest: Option<String>,
    pub environment_digest: String,
    pub system_snapshot: SystemSnapshot,
    pub host_surface_id: String,
    pub host_surface_digest: String,
    pub host_capabilities_digest: String,
    pub host_capabilities: HostCapabilities,
    pub projection: RunProjection,
    pub request_material: AppliedRequestMaterial,
    pub request_digest: String,
    pub capability_level: CapabilityLevel,
    pub evolution_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunApplicationSnapshotV3 {
    pub id: String,
    pub schema_version: String,
    pub run_id: String,
    pub profile_id: String,
    pub pointer_epoch: u64,
    pub release_id: Option<String>,
    pub bundle_digest: Option<String>,
    pub environment_digest: String,
    pub system_snapshot: SystemSnapshotV3,
    pub host_surface_id: String,
    pub host_surface_digest: String,
    pub host_capabilities_digest: String,
    pub host_capabilities: HostCapabilities,
    pub projection: RunProjection,
    pub request_material: AppliedRequestMaterial,
    pub request_digest: String,
    pub capability_level: CapabilityLevel,
    pub evolution_enabled: bool,
}

fn deserialize_run_application_v2_schema<'de, D>(
    deserializer: D,
) -> std::result::Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    if value != RUN_APPLICATION_SCHEMA_V2 {
        return Err(serde::de::Error::custom(
            "unsupported current run application schema",
        ));
    }
    Ok(value)
}

pub(crate) fn validate_run_application_v2_binding(record: &RunApplicationSnapshotV2) -> Result<()> {
    identifier(&record.run_id)?;
    identifier(&record.profile_id)?;
    identifier(&record.host_surface_id)?;
    validate_digest(
        &record.request_material.task_input_digest,
        "task input digest",
    )?;
    for capability in record
        .host_capabilities
        .available
        .iter()
        .chain(&record.host_capabilities.granted)
    {
        identifier(capability)?;
    }
    if record.schema_version != RUN_APPLICATION_SCHEMA_V2
        || record.id != format!("run-snapshot-{}", record.run_id)
        || record.host_capabilities_digest != fingerprint(&record.host_capabilities)?
        || record.system_snapshot.profile_id != record.profile_id
        || record.environment_digest != record.system_snapshot.digest()?
        || record.request_digest != fingerprint(&record.request_material)?
        || record.request_material.instructions != record.projection.instructions
        || record.request_material.tools != record.projection.tools
        || record.request_material.mandatory_context_digest
            != record.system_snapshot.mandatory_context_digest
    {
        return Err(Error::Conflict(
            "current run source/capability binding differs".into(),
        ));
    }
    Ok(())
}

pub fn complete_applied_request_digest(
    material: &AppliedRequestMaterial,
    environment: &str,
    surface: &str,
    capabilities: &HostCapabilities,
) -> Result<String> {
    evo_core::canonical_fingerprint(&(
        "rsia.applied_request.v3",
        material,
        environment,
        surface,
        fingerprint(capabilities)?,
    ))
}
pub fn validate_run_application_v3_binding(record: &RunApplicationSnapshotV3) -> Result<()> {
    identifier(&record.run_id)?;
    identifier(&record.profile_id)?;
    identifier(&record.host_surface_id)?;
    validate_digest(
        &record.request_material.task_input_digest,
        "task input digest",
    )?;
    let config = evo_core::prepare_contract::CompleteHostPrepareConfig {
        profile_id: record.profile_id.clone(),
        system_snapshot: record.system_snapshot.clone(),
        host_surface_id: record.host_surface_id.clone(),
        host_capabilities: record.host_capabilities.clone(),
        evolution_enabled: record.evolution_enabled,
        capability_level: record.capability_level,
    };
    config.validate()?;
    if record.schema_version != RUN_APPLICATION_SCHEMA_V3
        || record.id != run_snapshot_storage_id(&record.run_id, true)
        || record.host_capabilities_digest != fingerprint(&record.host_capabilities)?
        || record.environment_digest
            != record
                .system_snapshot
                .environment_digest(&record.host_capabilities)?
        || record.request_digest
            != complete_applied_request_digest(
                &record.request_material,
                &record.environment_digest,
                &record.host_surface_digest,
                &record.host_capabilities,
            )?
        || record.request_material.instructions != record.projection.instructions
        || record.request_material.tools != record.projection.tools
        || record.request_material.mandatory_context_digest
            != record.system_snapshot.mandatory_context_digest
    {
        return Err(Error::Conflict(
            "complete run source/capability binding differs".into(),
        ));
    }
    Ok(())
}
/// Non-serializable, read-only field view. It cannot stand in for either wire.
#[derive(Debug, Clone)]
pub struct RunApplicationView {
    pub id: String,
    pub schema_version: String,
    pub run_id: String,
    pub profile_id: String,
    pub pointer_epoch: u64,
    pub release_id: Option<String>,
    pub bundle_digest: Option<String>,
    pub environment_digest: String,
    pub system_snapshot: LoadedSystemSnapshot,
    pub host_surface_id: String,
    pub host_surface_digest: String,
    pub host_capabilities_digest: String,
    pub projection: RunProjection,
    pub request_material: AppliedRequestMaterial,
    pub request_digest: String,
    pub capability_level: CapabilityLevel,
    pub evolution_enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
enum RunApplicationWire {
    Legacy(RunApplicationSnapshot),
    Current(RunApplicationSnapshotV2),
    Complete(RunApplicationSnapshotV3),
}

/// Wire and cached view are constructed together and never exposed mutably.
/// fingerprint()/Session serialization always see the complete original wire.
#[derive(Debug, Clone)]
pub struct LoadedRunApplicationSnapshot {
    wire: RunApplicationWire,
    view: RunApplicationView,
    delivery_environment_differs: bool,
}

impl LoadedRunApplicationSnapshot {
    fn from_wire(wire: RunApplicationWire) -> Result<Self> {
        match &wire {
            RunApplicationWire::Legacy(value) if value.schema_version != RUN_APPLICATION_SCHEMA => {
                return Err(Error::Invalid(
                    "unsupported legacy run application schema".into(),
                ));
            }
            RunApplicationWire::Current(value) => validate_run_application_v2_binding(value)?,
            RunApplicationWire::Complete(value) => validate_run_application_v3_binding(value)?,
            _ => {}
        }
        macro_rules! field_view {
            ($value:expr) => {{
                let value = $value;
                RunApplicationView {
                    id: value.id.clone(),
                    schema_version: value.schema_version.clone(),
                    run_id: value.run_id.clone(),
                    profile_id: value.profile_id.clone(),
                    pointer_epoch: value.pointer_epoch,
                    release_id: value.release_id.clone(),
                    bundle_digest: value.bundle_digest.clone(),
                    environment_digest: value.environment_digest.clone(),
                    system_snapshot: value.system_snapshot.clone().into(),
                    host_surface_id: value.host_surface_id.clone(),
                    host_surface_digest: value.host_surface_digest.clone(),
                    host_capabilities_digest: value.host_capabilities_digest.clone(),
                    projection: value.projection.clone(),
                    request_material: value.request_material.clone(),
                    request_digest: value.request_digest.clone(),
                    capability_level: value.capability_level,
                    evolution_enabled: value.evolution_enabled,
                }
            }};
        }
        let view = match &wire {
            RunApplicationWire::Legacy(value) => field_view!(value),
            RunApplicationWire::Current(value) => field_view!(value),
            RunApplicationWire::Complete(value) => field_view!(value),
        };
        Ok(Self {
            wire,
            view,
            delivery_environment_differs: false,
        })
    }
    /// Whether this snapshot was delivered against a release whose
    /// `delivery_environment_digest` separates the serving surface from the
    /// formal evaluation environment (plan2:MT-10).
    #[must_use]
    pub fn delivery_environment_differs(&self) -> bool {
        self.delivery_environment_differs
    }
    pub fn current_v2(&self) -> Option<&RunApplicationSnapshotV2> {
        match &self.wire {
            RunApplicationWire::Current(value) => Some(value),
            _ => None,
        }
    }
    pub fn current_v3(&self) -> Option<&RunApplicationSnapshotV3> {
        match &self.wire {
            RunApplicationWire::Complete(value) => Some(value),
            _ => None,
        }
    }
    pub fn raw_capabilities(&self) -> Option<&HostCapabilities> {
        match &self.wire {
            RunApplicationWire::Current(v) => Some(&v.host_capabilities),
            RunApplicationWire::Complete(v) => Some(&v.host_capabilities),
            _ => None,
        }
    }
    pub fn applied_request_digest(&self, material: &AppliedRequestMaterial) -> Result<String> {
        match &self.wire {
            RunApplicationWire::Complete(v) => complete_applied_request_digest(
                material,
                &v.environment_digest,
                &v.host_surface_digest,
                &v.host_capabilities,
            ),
            _ => fingerprint(material),
        }
    }
    pub fn expected_environment_digest(&self) -> Result<String> {
        match &self.wire {
            RunApplicationWire::Complete(v) => {
                v.system_snapshot.environment_digest(&v.host_capabilities)
            }
            _ => self.system_snapshot.digest(),
        }
    }
}

impl std::ops::Deref for LoadedRunApplicationSnapshot {
    type Target = RunApplicationView;
    fn deref(&self) -> &Self::Target {
        &self.view
    }
}

impl Serialize for LoadedRunApplicationSnapshot {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for LoadedRunApplicationSnapshot {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = StrictJsonValue::deserialize(deserializer)?.0;
        let wire = match value
            .get("schema_version")
            .and_then(serde_json::Value::as_str)
        {
            Some(RUN_APPLICATION_SCHEMA) => {
                serde_json::from_value(value).map(RunApplicationWire::Legacy)
            }
            Some(RUN_APPLICATION_SCHEMA_V2) => {
                serde_json::from_value(value).map(RunApplicationWire::Current)
            }
            Some(RUN_APPLICATION_SCHEMA_V3) => {
                serde_json::from_value(value).map(RunApplicationWire::Complete)
            }
            _ => {
                return Err(serde::de::Error::custom(
                    "unsupported run application schema",
                ));
            }
        }
        .map_err(serde::de::Error::custom)?;
        Self::from_wire(wire).map_err(serde::de::Error::custom)
    }
}
#[derive(Debug, Clone)]
pub struct PrepareRunRequest {
    pub run_id: String,
    pub profile_id: String,
    pub system_snapshot: SystemSnapshot,
    pub host_surface_id: String,
    pub host_capabilities: HostCapabilities,
    pub task_input_digest: String,
    pub evolution_enabled: bool,
    pub capability_level: CapabilityLevel,
}

#[derive(Debug, Clone)]
pub struct CompletePrepareRunRequest {
    pub run_id: String,
    pub profile_id: String,
    pub system_snapshot: SystemSnapshotV3,
    pub host_surface_id: String,
    pub host_capabilities: HostCapabilities,
    pub task_input_digest: String,
    pub evolution_enabled: bool,
    pub capability_level: CapabilityLevel,
}
struct PreparedRunMaterial {
    run_id: String,
    profile_id: String,
    system_snapshot: LoadedSystemSnapshot,
    host_surface_id: String,
    host_capabilities: HostCapabilities,
    task_input_digest: String,
    evolution_enabled: bool,
    capability_level: CapabilityLevel,
    delivery_mode: crate::delivery_surface::DeliveryMode,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppliedRequestMaterial {
    pub mandatory_context_digest: String,
    pub task_input_digest: String,
    pub instructions: Vec<String>,
    pub tools: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunApplicationSnapshot {
    pub id: String,
    pub schema_version: String,
    pub run_id: String,
    pub profile_id: String,
    pub pointer_epoch: u64,
    pub release_id: Option<String>,
    pub bundle_digest: Option<String>,
    pub environment_digest: String,
    pub system_snapshot: SystemSnapshot,
    pub host_surface_id: String,
    pub host_surface_digest: String,
    pub host_capabilities_digest: String,
    pub projection: RunProjection,
    pub request_material: AppliedRequestMaterial,
    pub request_digest: String,
    pub capability_level: CapabilityLevel,
    pub evolution_enabled: bool,
}

#[derive(Debug, Clone)]
pub struct TrustedHostExecutionEvidence {
    pub actual_request_material: AppliedRequestMaterial,
    pub environment_digest: String,
    pub host_surface_digest: String,
    pub host_capabilities_digest: String,
    pub offered: Vec<String>,
    pub attached: Vec<String>,
    pub used: Vec<String>,
    pub execution_receipt_id: Option<String>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostApplicationRecord {
    pub id: String,
    pub schema_version: String,
    pub run_id: String,
    pub release_id: Option<String>,
    pub actual_request_digest: String,
    pub execution_receipt_id: Option<String>,
    pub receipt: Option<AppliedReceipt>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedHostExecutionReceipt {
    pub id: String,
    pub schema_version: String,
    pub run_id: String,
    pub request_digest: String,
    pub environment_digest: String,
    pub host_surface_digest: String,
    pub output_digest: String,
    pub used_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PersistedCompilerBinding {
    pub id: String,
    pub schema_version: String,
    pub candidate_id: String,
    pub binding: crate::formal_authority::FormalCompilerInputBinding,
}

pub(crate) async fn redacted_record_refusal_in_session(
    session: &mut Session,
    ctx: &Context,
    value: &serde_json::Value,
) -> Result<Error> {
    let current_wm = session.watermark(ctx).await?.map(|w| w.0);
    if let Some(expected_wm) = value
        .get("metadata")
        .and_then(|m| m.get("revoke_watermark"))
        .and_then(serde_json::Value::as_u64)
    {
        if current_wm != i64::try_from(expected_wm).ok() {
            return Ok(Error::Conflict("source revoke watermark changed".into()));
        }
        return Ok(Error::Forbidden);
    }
    if current_wm.is_some_and(|seq| seq > 0) {
        return Ok(Error::Conflict("source revoke watermark changed".into()));
    }
    Ok(Error::Forbidden)
}

pub(crate) async fn get_unredacted_read_candidate(
    session: &mut Session,
    ctx: &Context,
    id: &str,
) -> Result<Option<ReadCandidate>> {
    let Some(raw) = session.get::<StrictJsonValue>(ctx, "artifact", id).await? else {
        return Ok(None);
    };
    if raw
        .0
        .get("schema_version")
        .and_then(serde_json::Value::as_str)
        == Some("rsia.redacted.v1")
    {
        return Err(redacted_record_refusal_in_session(session, ctx, &raw.0).await?);
    }
    serde_json::from_value::<ReadCandidate>(raw.0)
        .map(Some)
        .map_err(|_| Error::Internal)
}

pub(crate) async fn need_unredacted_read_candidate(
    session: &mut Session,
    ctx: &Context,
    id: &str,
) -> Result<ReadCandidate> {
    get_unredacted_read_candidate(session, ctx, id)
        .await?
        .ok_or(Error::NotFound)
}

pub(crate) async fn need_unredacted_legacy_candidate(
    session: &mut Session,
    ctx: &Context,
    id: &str,
) -> Result<ReleaseCandidateRecord> {
    let raw = session.need::<StrictJsonValue>(ctx, "artifact", id).await?;
    if raw
        .0
        .get("schema_version")
        .and_then(serde_json::Value::as_str)
        == Some("rsia.redacted.v1")
    {
        return Err(redacted_record_refusal_in_session(session, ctx, &raw.0).await?);
    }
    serde_json::from_value::<ReleaseCandidateRecord>(raw.0).map_err(|_| Error::Internal)
}

pub struct ReleaseStore;

impl ReleaseStore {
    /// A read-only Admin gate; staging and release transitions retain their
    /// existing identity rules. Reviewers need not be the candidate's proposer.
    pub(crate) async fn read_review_candidate_in_session(
        ctx: &Context,
        session: &mut Session,
        id: &str,
    ) -> Result<ReleaseCandidateRecord> {
        ctx.require(&[Role::Admin])?;
        identifier(id)?;
        let candidate = need_unredacted_legacy_candidate(session, ctx, id).await?;
        if candidate.schema_version != RELEASE_CANDIDATE_SCHEMA {
            return Err(Error::NotFound);
        }
        if candidate.id != id
            || candidate.bundle_digest != candidate.bundle.digest
            || candidate.profile_id != candidate.bundle.profile_id
            || candidate.parent_digest != candidate.bundle.parent_digest
            || candidate.sources.is_empty()
        {
            return Err(Error::Invalid("invalid review candidate material".into()));
        }
        identifier(&candidate.profile_id)?;
        identifier(&candidate.proposer_actor)?;
        validate_digest(&candidate.bundle_digest, "bundle digest")?;
        validate_digest(&candidate.environment_digest, "environment digest")?;
        validate_digest(&candidate.parent_digest, "parent digest")?;
        validate_digest(&candidate.bundle.baseline_digest, "baseline digest")?;
        validate_resolved_bundle_identity(&candidate.bundle)?;
        crate::formal_authority::require_builtin_parent_strategy(&candidate.bundle.improver)?;
        candidate.bundle.skill.validate()?;
        if canonical_sources(candidate.sources.clone())? != candidate.sources {
            return Err(Error::Invalid("noncanonical review sources".into()));
        }
        validate_candidate_sources(session, ctx, &candidate).await?;
        Ok(candidate)
    }

    pub async fn stage_bundle(
        ctx: &Context,
        store: &Store,
        request: StageBundleRequest,
    ) -> Result<ReleaseCandidateRecord> {
        let mut session = store.session().await?;
        let candidate = Self::stage_bundle_in_session(ctx, &mut session, request).await?;
        session.commit().await?;
        Ok(candidate)
    }

    pub(crate) async fn stage_bundle_in_session(
        ctx: &Context,
        session: &mut Session,
        request: StageBundleRequest,
    ) -> Result<ReleaseCandidateRecord> {
        ctx.require(&[Role::Worker, Role::Admin])?;
        validate_stage_request(ctx, &request)?;
        let candidate = ReleaseCandidateRecord {
            id: request.candidate_id,
            schema_version: RELEASE_CANDIDATE_SCHEMA.into(),
            bundle_digest: request.bundle.digest.clone(),
            environment_digest: request.environment_digest,
            profile_id: request.bundle.profile_id.clone(),
            parent_digest: request.bundle.parent_digest.clone(),
            proposer_actor: request.proposer_actor,
            sources: canonical_sources(request.sources)?,
            revoke_watermark: request.revoke_watermark,
            bundle: request.bundle,
        };
        let existing = session
            .get::<ReleaseCandidateRecord>(ctx, "artifact", &candidate.id)
            .await?;
        if let Some(existing) = &existing
            && fingerprint(&existing)? != fingerprint(&candidate)?
        {
            return Err(Error::Conflict(
                "candidate id reused with different content".into(),
            ));
        }
        if let Some(existing) = existing {
            validate_candidate_read_in_session(session, ctx, &existing).await?;
            return Ok(existing);
        }
        Err(Error::Conflict(
            "legacy stage cannot create a new candidate; use Current source-bound staging".into(),
        ))
    }

    pub async fn approve_verified(
        ctx: &Context,
        store: &Store,
        candidate_id: &str,
        report_id: &str,
    ) -> Result<PersistentRelease> {
        ctx.require(&[Role::Admin])?;
        identifier(candidate_id)?;
        identifier(report_id)?;
        let mut session = store.session().await?;
        let candidate = need_unredacted_read_candidate(&mut session, ctx, candidate_id).await?;
        if candidate.proposer_actor == ctx.actor() {
            return Err(Error::Forbidden);
        }
        validate_read_candidate_sources(&mut session, ctx, &candidate).await?;
        let read = crate::streaming_evaluator::read_verified_formal_report_in_session(
            ctx,
            &mut session,
            report_id,
        )
        .await?;
        // A historical report first retains all original negative diagnostics.
        // Healthy legacy material then refuses every new approval before DML.
        validate_read_verified_report_identity(&candidate, read.historical_view())?;
        validate_read_approval_actor(ctx, &candidate, read.historical_view())?;
        if !candidate.is_current() {
            return Err(Error::Conflict(
                "source_legacy: formal report is not Current input".into(),
            ));
        }
        let current_candidate = candidate.current()?;
        let edit_manifest_digest = candidate.edit_manifest_digest()?;
        session
            .verify_candidate_projection_manifest(
                ctx,
                &candidate.id,
                &candidate.parent_digest,
                &candidate.bundle_digest,
                &edit_manifest_digest,
            )
            .await?;
        let mut visited = BTreeSet::new();
        let original_bundle = crate::boxed(|| {
            crate::compiler::read_current_parent_bundle_in_session(
                &mut session,
                ctx,
                &current_candidate.bundle.digest,
                &current_candidate.environment_digest,
                current_candidate.revoke_watermark,
                &mut visited,
            )
        })
        .await?;
        let delivery_environment_digest = crate::boxed(|| {
            crate::delivery_surface::extract_profile_delivery_surface_digest_in_session(
                &mut session,
                ctx,
                &original_bundle.original_baseline,
            )
        })
        .await?;
        let view = read.current_view()?.clone();
        validate_derived_report_storage_binding(&mut session, ctx, &view).await?;
        let pointer = load_pointer(&mut session, ctx, &candidate.profile_id).await?;
        let release_id = format!(
            "release-{}",
            &fingerprint(&(candidate_id, report_id, &view.report_digest))?[..32]
        );
        let release = PersistentRelease {
            id: release_id.clone(),
            schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
            candidate_id: candidate.id.clone(),
            bundle_digest: candidate.bundle_digest.clone(),
            environment_digest: candidate.environment_digest.clone(),
            profile_id: candidate.profile_id.clone(),
            parent_digest: candidate.parent_digest.clone(),
            baseline_bundle_digest: view.baseline_bundle_digest.clone(),
            report_id: view.report_id,
            report_digest: view.report_digest,
            proposer_actor: candidate.proposer_actor.clone(),
            evaluator_actor: view.evaluator_actor,
            approved_by: ctx.actor().into(),
            expected_parent_release_id: pointer.active_release_id,
            expected_pointer_epoch: pointer.epoch,
            state: PersistentReleaseState::Approved,
            delivery_environment_digest,
        };
        let release = put_release_approval_idempotent(&mut session, ctx, release).await?;
        crate::formal_authority::record_parent_approval(&mut session, ctx, &release).await?;
        if release.state != PersistentReleaseState::Approved {
            session.commit().await?;
            return Ok(release);
        }
        session
            .put_edge(ctx, "release", &release.id, "artifact", &candidate.id)
            .await?;
        session
            .put_edge(
                ctx,
                "release",
                &release.id,
                "artifact",
                &crate::streaming_evaluator::storage_id(
                    "formal_evaluation_v2",
                    &release.report_id,
                )?,
            )
            .await?;
        session.audit(ctx, "release.approve", &release.id).await?;
        session.commit().await?;
        Ok(release)
    }

    pub(crate) async fn approve_verified_with_expectations(
        ctx: &Context,
        store: &Store,
        candidate_id: &str,
        report_id: &str,
        expectations: &ApprovalExpectations,
    ) -> std::result::Result<PersistentRelease, ApprovalFailure> {
        ctx.require(&[Role::Admin])
            .map_err(ApprovalFailure::Other)?;
        identifier(candidate_id).map_err(ApprovalFailure::Other)?;
        identifier(report_id).map_err(ApprovalFailure::Other)?;
        let mut session = store.session().await.map_err(ApprovalFailure::Other)?;
        let candidate = need_unredacted_read_candidate(&mut session, ctx, candidate_id)
            .await
            .map_err(ApprovalFailure::Other)?;
        if candidate.proposer_actor == ctx.actor() {
            return Err(ApprovalFailure::Other(Error::Forbidden));
        }
        crate::boxed(|| validate_read_candidate_sources(&mut session, ctx, &candidate))
            .await
            .map_err(ApprovalFailure::Other)?;
        let read = crate::boxed(|| {
            crate::streaming_evaluator::read_verified_formal_report_in_session(
                ctx,
                &mut session,
                report_id,
            )
        })
        .await
        .map_err(ApprovalFailure::Other)?;
        validate_read_verified_report_identity(&candidate, read.historical_view())
            .map_err(ApprovalFailure::Other)?;
        validate_read_approval_actor(ctx, &candidate, read.historical_view())
            .map_err(ApprovalFailure::Other)?;
        if !candidate.is_current() {
            return Err(ApprovalFailure::Other(Error::Conflict(
                "source_legacy: formal report is not Current input".into(),
            )));
        }
        let current_candidate = candidate.current().map_err(ApprovalFailure::Other)?;
        let view = read.current_view().map_err(ApprovalFailure::Other)?.clone();
        validate_derived_report_storage_binding(&mut session, ctx, &view)
            .await
            .map_err(ApprovalFailure::Other)?;

        // Step (2): recompute edit_manifest_digest from stored candidate bundle
        // inside the approval transaction, cross-check any projected candidate
        // row, and verify all three digests (plan2:AM-05, plan2:D-75, plan2:AM-40, plan2:D-74).
        let edit_manifest_digest = candidate
            .edit_manifest_digest()
            .map_err(ApprovalFailure::Other)?;
        session
            .verify_candidate_projection_manifest(
                ctx,
                &candidate.id,
                &candidate.parent_digest,
                &candidate.bundle_digest,
                &edit_manifest_digest,
            )
            .await
            .map_err(ApprovalFailure::Other)?;
        if expectations.expected_bundle_digest != candidate.bundle_digest
            || expectations.expected_edit_manifest_digest != edit_manifest_digest
            || expectations.expected_report_digest != view.report_digest
        {
            return Err(ApprovalFailure::MaterialMismatch);
        }

        let mut visited = BTreeSet::new();
        let original_bundle = crate::boxed(|| {
            crate::compiler::read_current_parent_bundle_in_session(
                &mut session,
                ctx,
                &current_candidate.bundle.digest,
                &current_candidate.environment_digest,
                current_candidate.revoke_watermark,
                &mut visited,
            )
        })
        .await
        .map_err(ApprovalFailure::Other)?;
        let delivery_environment_digest = crate::boxed(|| {
            crate::delivery_surface::extract_profile_delivery_surface_digest_in_session(
                &mut session,
                ctx,
                &original_bundle.original_baseline,
            )
        })
        .await
        .map_err(ApprovalFailure::Other)?;

        let release_id = format!(
            "release-{}",
            &fingerprint(&(candidate_id, report_id, &view.report_digest))
                .map_err(ApprovalFailure::Other)?[..32]
        );
        let proposed = PersistentRelease {
            id: release_id.clone(),
            schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
            candidate_id: candidate.id.clone(),
            bundle_digest: candidate.bundle_digest.clone(),
            environment_digest: candidate.environment_digest.clone(),
            profile_id: candidate.profile_id.clone(),
            parent_digest: candidate.parent_digest.clone(),
            baseline_bundle_digest: view.baseline_bundle_digest.clone(),
            report_id: view.report_id,
            report_digest: view.report_digest,
            proposer_actor: candidate.proposer_actor.clone(),
            evaluator_actor: view.evaluator_actor,
            approved_by: ctx.actor().into(),
            expected_parent_release_id: expectations.expected_active_release_id.clone(),
            expected_pointer_epoch: expectations.expected_pointer_epoch,
            state: PersistentReleaseState::Approved,
            delivery_environment_digest,
        };

        // Step (3): existing release idempotency replay vs conflict; never re-compare
        // against the current pointer on replay, and perform zero writes (plan2:UV-37).
        if let Some(existing) = session
            .get::<PersistentRelease>(ctx, "release", &release_id)
            .await
            .map_err(ApprovalFailure::Other)?
        {
            if !same_release_approval_identity(&existing, &proposed)
                || existing.expected_parent_release_id != expectations.expected_active_release_id
                || existing.expected_pointer_epoch != expectations.expected_pointer_epoch
            {
                return Err(ApprovalFailure::IdempotencyConflict);
            }
            require_body_content_witness(
                &mut session,
                ctx,
                "release",
                &existing.id,
                &existing,
                Role::Admin,
            )
            .await
            .map_err(ApprovalFailure::Other)?;
            require_body_witness(
                &mut session,
                ctx,
                "release",
                &existing.id,
                &existing,
                Role::Admin,
            )
            .await
            .map_err(ApprovalFailure::Other)?;
            crate::boxed(|| {
                crate::formal_authority::verify_parent_approval_exists_in_session(
                    &mut session,
                    ctx,
                    &existing,
                )
            })
            .await
            .map_err(ApprovalFailure::Other)?;
            return Ok(existing);
        }

        // Step (4): new release requires caller-supplied active release id and
        // pointer epoch to match the current pointer (plan2:UV-37).
        let pointer = load_pointer(&mut session, ctx, &candidate.profile_id)
            .await
            .map_err(ApprovalFailure::Other)?;
        if pointer.active_release_id != expectations.expected_active_release_id
            || pointer.epoch != expectations.expected_pointer_epoch
        {
            return Err(ApprovalFailure::PointerMoved);
        }

        // Step (5): persist the approved release with the caller-confirmed
        // superseded release and pointer epoch.
        crate::boxed(|| write_release_state(&mut session, ctx, &proposed))
            .await
            .map_err(ApprovalFailure::Other)?;
        crate::boxed(|| {
            crate::formal_authority::record_parent_approval(&mut session, ctx, &proposed)
        })
        .await
        .map_err(ApprovalFailure::Other)?;
        session
            .put_edge(ctx, "release", &proposed.id, "artifact", &candidate.id)
            .await
            .map_err(ApprovalFailure::Other)?;
        session
            .put_edge(
                ctx,
                "release",
                &proposed.id,
                "artifact",
                &crate::streaming_evaluator::storage_id(
                    "formal_evaluation_v2",
                    &proposed.report_id,
                )
                .map_err(ApprovalFailure::Other)?,
            )
            .await
            .map_err(ApprovalFailure::Other)?;
        session
            .audit(ctx, "release.approve", &proposed.id)
            .await
            .map_err(ApprovalFailure::Other)?;
        session.commit().await.map_err(ApprovalFailure::Other)?;
        Ok(proposed)
    }

    pub async fn advance_canary(
        ctx: &Context,
        store: &Store,
        release_id: &str,
    ) -> Result<PersistentRelease> {
        ctx.require(&[Role::Admin])?;
        let mut session = store.session().await?;
        let mut release: PersistentRelease = session.need(ctx, "release", release_id).await?;
        if release.state != PersistentReleaseState::Approved || release.approved_by != ctx.actor() {
            return Err(Error::Forbidden);
        }
        revalidate_current_release(&mut session, ctx, &release).await?;
        crate::boxed(|| {
            crate::delivery_surface::require_release_delivery_surface_current_in_session(
                &mut session,
                ctx,
                &release,
            )
        })
        .await?;
        release.state = PersistentReleaseState::Canary;
        write_release_state(&mut session, ctx, &release).await?;
        session.audit(ctx, "release.canary", release_id).await?;
        session.commit().await?;
        Ok(release)
    }

    pub async fn activate(
        ctx: &Context,
        store: &Store,
        release_id: &str,
        expected_pointer_epoch: u64,
    ) -> Result<PersistentRelease> {
        ctx.require(&[Role::Admin])?;
        let mut session = store.session().await?;
        let mut release: PersistentRelease = session.need(ctx, "release", release_id).await?;
        if release.state != PersistentReleaseState::Canary || release.approved_by != ctx.actor() {
            return Err(Error::Forbidden);
        }
        revalidate_current_release(&mut session, ctx, &release).await?;
        crate::boxed(|| {
            crate::delivery_surface::require_release_delivery_surface_current_in_session(
                &mut session,
                ctx,
                &release,
            )
        })
        .await?;
        cas_pointer_in_session(
            &mut session,
            ctx,
            &release.profile_id,
            expected_pointer_epoch,
            release.expected_parent_release_id.as_deref(),
            release.id.clone(),
            release.bundle_digest.clone(),
        )
        .await?;
        if let Some(previous_id) = &release.expected_parent_release_id {
            let mut previous: PersistentRelease = session.need(ctx, "release", previous_id).await?;
            if previous.state != PersistentReleaseState::Active {
                return Err(Error::Conflict(
                    "expected parent release is not active".into(),
                ));
            }
            require_body_witness(
                &mut session,
                ctx,
                "release",
                previous_id,
                &previous,
                Role::Admin,
            )
            .await?;
            previous.state = PersistentReleaseState::Superseded;
            write_release_state(&mut session, ctx, &previous).await?;
        }
        release.state = PersistentReleaseState::Active;
        write_release_state(&mut session, ctx, &release).await?;
        session.audit(ctx, "release.activate", release_id).await?;
        session.commit().await?;
        Ok(release)
    }

    /// Verifies the stored Admin content witness and registered principal
    /// authority for a persisted release record without mutating store state
    /// (plan2:MT-22).
    pub async fn verify_release_content_witness(
        ctx: &Context,
        store: &Store,
        release: &PersistentRelease,
    ) -> Result<()> {
        let mut session = store.session().await?;
        require_body_witness(
            &mut session,
            ctx,
            "release",
            &release.id,
            release,
            Role::Admin,
        )
        .await?;
        session.commit().await?;
        Ok(())
    }

    pub async fn register_host_surface(
        ctx: &Context,
        store: &Store,
        id: &str,
        manifest: HostSurfaceManifest,
        extracted: Vec<String>,
    ) -> Result<HostSurfaceRecord> {
        ctx.require(&[Role::Admin])?;
        identifier(id)?;
        // Controller F21: the guard is a family check, not an exact string match, so a
        // relabelled version ("Unverified-...") or host id ("claude-code-mcp-tool-only:v1",
        // "Claude-Code") cannot register an unverified Claude surface as supported.
        let host = manifest.host.to_ascii_lowercase();
        let host_version = manifest.host_version.to_ascii_lowercase();
        if host_version.starts_with("unverified-")
            || host == CLAUDE_CODE_TARGET
            || host.contains("claude")
        {
            return Err(Error::Invalid(
                "unverified host surface candidate cannot be registered as supported".into(),
            ));
        }
        manifest.validate_frozen_v1_against_extraction(&extracted)?;
        let record = HostSurfaceRecord {
            id: id.into(),
            schema_version: HOST_SURFACE_RECORD_SCHEMA.into(),
            manifest_digest: fingerprint(&manifest)?,
            manifest,
            extracted,
        };
        let mut session = store.session().await?;
        if let Some(existing) = session
            .get::<HostSurfaceRecord>(ctx, "artifact", id)
            .await?
        {
            if fingerprint(&existing)? != fingerprint(&record)? {
                return Err(Error::Conflict(
                    "host surface id reused with different content".into(),
                ));
            }
            require_body_witness(&mut session, ctx, "artifact", id, &existing, Role::Admin).await?;
            session.commit().await?;
            return Ok(existing);
        }
        // The frozen v1 API has no original source material. Existing,
        // authenticated records above remain read-only/idempotent; a new
        // registration must use the source-bound writer instead of trusting
        // a caller-provided digest.
        Err(Error::Conflict(
            "new v1 host surface registration lacks original source; use source-bound registration"
                .into(),
        ))
    }

    /// Admin source-based registration. Classification metadata cannot inject
    /// extraction/digests/diff or confer host execution/smoke authority.
    pub async fn register_host_surface_from_source(
        ctx: &Context,
        store: &Store,
        id: &str,
        source: ReviewedHostSourceEnvelopeV1,
        registration: HostSurfaceRegistrationV2,
        predecessor_surface_id: Option<String>,
    ) -> Result<HostSurfaceRecordV2> {
        let mut session = store.session().await?;
        let record = Self::register_host_surface_from_source_in_session(
            ctx,
            &mut session,
            id,
            source,
            registration,
            predecessor_surface_id,
        )
        .await?;
        session.commit().await?;
        Ok(record)
    }

    pub(crate) async fn register_host_surface_from_source_in_session(
        ctx: &Context,
        session: &mut Session,
        id: &str,
        source: ReviewedHostSourceEnvelopeV1,
        registration: HostSurfaceRegistrationV2,
        predecessor_surface_id: Option<String>,
    ) -> Result<HostSurfaceRecordV2> {
        ctx.require(&[Role::Admin])?;
        identifier(id)?;
        let (manifest, extracted_typed) = host_surface_v2_from_source(&source, &registration)?;
        reject_uncertified_host_prefix(&manifest.host)?;
        crate::hosts::validate_registerable_or_certified_host_v2(session, ctx, &manifest).await?;
        if predecessor_surface_id.as_deref() == Some(id) {
            return Err(Error::Conflict("self predecessor".into()));
        }
        let predecessor = match predecessor_surface_id.as_deref() {
            Some(id) => Some(load_host_surface_predecessor_v2(session, ctx, id).await?),
            None => None,
        };
        if predecessor
            .as_ref()
            .is_some_and(|previous| previous.host() != manifest.host)
        {
            return Err(Error::Conflict(
                "host surface predecessor belongs to another host".into(),
            ));
        }
        let upgrade_diff = host_surface_upgrade_diff_v2(
            &manifest,
            predecessor.as_ref().map(|value| value.manifest()),
        )?;
        let record = HostSurfaceRecordV2 {
            id: id.into(),
            schema_version: HOST_SURFACE_RECORD_SCHEMA_V2.into(),
            manifest_digest: fingerprint(&manifest)?,
            source,
            extracted: extracted_typed
                .iter()
                .map(|item| item.name.clone())
                .collect(),
            extracted_typed,
            manifest,
            predecessor_surface_id,
            upgrade_diff,
        };
        validate_host_record_v2_source(&record)?;
        validate_host_surface_v2_predecessor(&record, predecessor.as_ref())?;
        // The stored record repeats the source and both typed projections.
        // Bound its actual persisted wire before the first DML, using the
        // reader's raw gate; per-source/default limits alone are insufficient.
        let raw = serde_json::to_string(&record).map_err(|_| Error::Internal)?;
        evo_core::contract::decode_host_surface_record_v2_json(&raw)?;
        if let Some(existing) = session
            .get::<serde_json::Value>(ctx, "artifact", id)
            .await?
        {
            let existing: HostSurfaceRecordV2 = serde_json::from_value(existing).map_err(|_| {
                Error::Conflict("host surface id reused with different content".into())
            })?;
            if fingerprint(&existing)? != fingerprint(&record)? {
                return Err(Error::Conflict(
                    "host surface id reused with different content".into(),
                ));
            }
            let existing = validate_host_surface_v2_live_in_session(session, ctx, id).await?;
            return Ok(existing);
        }
        validate_host_surface_v2_new_use(&record.manifest)?;
        session
            .admit_capacity(&[(evo_core::capacity::CapacityItem::HostSurface, 1)])
            .await?;
        // Every new source/typed/upgrade guard above precedes this first DML.
        session
            .put(ctx, "artifact", id, ctx.actor(), &record)
            .await?;
        if let Some(predecessor_id) = &record.predecessor_surface_id {
            session
                .put_edge(ctx, "artifact", id, "artifact", predecessor_id)
                .await?;
        }
        crate::formal_authority::attest_content(session, ctx, "artifact", id, &record).await?;
        session.audit(ctx, "host_surface.register", id).await?;
        Ok(record)
    }

    /// Validates a `host_surface.register` admission request without writing
    /// any rows (plan2:D-57, plan2:AM-41, plan2:H2-10, plan2:D-121, plan2:MT-07).
    pub(crate) async fn validate_host_surface_register_in_session(
        ctx: &Context,
        session: &mut Session,
        source: &ReviewedHostSourceEnvelopeV1,
        registration: &HostSurfaceRegistrationV2,
        certification: Option<&serde_json::Value>,
        approval_presence: crate::host_certification::ApprovalPresence,
    ) -> Result<()> {
        ctx.require(&[Role::Admin])?;
        let (manifest, extracted_typed) = host_surface_v2_from_source(source, registration)?;
        reject_uncertified_host_prefix(&manifest.host)?;
        match certification {
            None => {
                crate::hosts::validate_registerable_host_v2(&manifest.host, &manifest.host_version)
                    .map_err(|_| {
                        Error::Conflict(crate::host_certification::HOST_SURFACE_REJECTED.into())
                    })?;
                Ok(())
            }
            Some(cert_value) => {
                let _cert = validate_certification_admission_in_session(
                    ctx,
                    session,
                    &manifest,
                    &extracted_typed,
                    cert_value,
                    approval_presence,
                )
                .await?;
                Ok(())
            }
        }
    }

    /// Atomically validates and writes a `rsia.host_certification.v1` artifact
    /// and its `HostSurfaceRecordV2` in one SQLite write transaction
    /// (plan2:D-57, plan2:AM-41, plan2:H2-10, plan2:MT-07).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn register_certified_host_surface_in_session(
        ctx: &Context,
        session: &mut Session,
        id: &str,
        source: ReviewedHostSourceEnvelopeV1,
        registration: HostSurfaceRegistrationV2,
        predecessor_surface_id: Option<String>,
        certification_value: &serde_json::Value,
        approval_presence: crate::host_certification::ApprovalPresence,
        fail_after_certification: bool,
    ) -> Result<(
        HostSurfaceRecordV2,
        crate::host_certification::HostCertificationV1,
    )> {
        ctx.require(&[Role::Admin])?;
        identifier(id)?;
        let (manifest, extracted_typed) = host_surface_v2_from_source(&source, &registration)?;
        reject_uncertified_host_prefix(&manifest.host)?;
        let cert = validate_certification_admission_in_session(
            ctx,
            session,
            &manifest,
            &extracted_typed,
            certification_value,
            approval_presence,
        )
        .await?;
        if predecessor_surface_id.as_deref() == Some(id) {
            return Err(Error::Conflict("self predecessor".into()));
        }
        let predecessor = match predecessor_surface_id.as_deref() {
            Some(pred_id) => Some(load_host_surface_predecessor_v2(session, ctx, pred_id).await?),
            None => None,
        };
        if predecessor
            .as_ref()
            .is_some_and(|previous| previous.host() != manifest.host)
        {
            return Err(Error::Conflict(
                "host surface predecessor belongs to another host".into(),
            ));
        }
        let upgrade_diff = host_surface_upgrade_diff_v2(
            &manifest,
            predecessor.as_ref().map(|value| value.manifest()),
        )?;
        let record = HostSurfaceRecordV2 {
            id: id.into(),
            schema_version: HOST_SURFACE_RECORD_SCHEMA_V2.into(),
            manifest_digest: fingerprint(&manifest)?,
            source,
            extracted: extracted_typed
                .iter()
                .map(|item| item.name.clone())
                .collect(),
            extracted_typed,
            manifest,
            predecessor_surface_id,
            upgrade_diff,
        };
        validate_host_record_v2_source(&record)?;
        validate_host_surface_v2_predecessor(&record, predecessor.as_ref())?;
        let raw = serde_json::to_string(&record).map_err(|_| Error::Internal)?;
        evo_core::contract::decode_host_surface_record_v2_json(&raw)?;
        let surface_exists = if let Some(existing) = session
            .get::<serde_json::Value>(ctx, "artifact", id)
            .await?
        {
            let existing: HostSurfaceRecordV2 = serde_json::from_value(existing).map_err(|_| {
                Error::Conflict("host surface id reused with different content".into())
            })?;
            if fingerprint(&existing)? != fingerprint(&record)? {
                return Err(Error::Conflict(
                    "host surface id reused with different content".into(),
                ));
            }
            true
        } else {
            false
        };
        validate_host_surface_v2_new_use(&record.manifest)?;
        if !surface_exists {
            session
                .admit_capacity(&[(evo_core::capacity::CapacityItem::HostSurface, 1)])
                .await?;
        }
        // Write the immutable Admin-witnessed certification record first, then
        // the host surface record, inside this single SQLite transaction.
        session
            .put(ctx, "artifact", &cert.id, ctx.actor(), &cert)
            .await?;
        crate::formal_authority::attest_content(session, ctx, "artifact", &cert.id, &cert).await?;
        session
            .audit(ctx, "host_certification.register", &cert.id)
            .await?;
        if fail_after_certification {
            return Err(Error::Conflict(
                "injected_fault_after_certification_write".into(),
            ));
        }
        if !surface_exists {
            session
                .put(ctx, "artifact", id, ctx.actor(), &record)
                .await?;
            if let Some(predecessor_id) = &record.predecessor_surface_id {
                session
                    .put_edge(ctx, "artifact", id, "artifact", predecessor_id)
                    .await?;
            }
            crate::formal_authority::attest_content(session, ctx, "artifact", id, &record).await?;
            session.audit(ctx, "host_surface.register", id).await?;
            Ok((record, cert))
        } else {
            let existing = validate_host_surface_v2_live_in_session(session, ctx, id).await?;
            Ok((existing, cert))
        }
    }

    /// Loads every chain-validated, `ToolOnly`-admissible `HostSurfaceRecordV2`
    /// in `ctx.namespace()` whose `manifest.host` is in `host_classes`, paired
    /// with its first-seen `host_surface.register` audit sequence number
    /// (plan2:D-59, plan2:MT-20, plan2:MT-21).
    ///
    /// Called only at startup or surface registration refresh, never on prepare
    /// hot paths.
    pub async fn list_live_host_surfaces_v2_by_class(
        ctx: &Context,
        store: &Store,
        host_classes: &BTreeSet<String>,
    ) -> Result<std::collections::BTreeMap<String, Vec<(HostSurfaceRecordV2, i64)>>> {
        ctx.require(&[Role::Admin])?;
        let mut by_class: std::collections::BTreeMap<String, Vec<(HostSurfaceRecordV2, i64)>> =
            std::collections::BTreeMap::new();
        if host_classes.is_empty() {
            return Ok(by_class);
        }
        let fs_read_caps = HostCapabilities {
            available: BTreeSet::from(["fs_read".to_string()]),
            granted: BTreeSet::from(["fs_read".to_string()]),
        };
        let mut session = store.session().await?;
        let first_seqs = session.host_surface_register_first_seqs(ctx).await?;
        let mut after_rowid = None;
        let mut candidate_ids = Vec::new();
        loop {
            let page = session
                .object_rows_page(ctx, "artifact", after_rowid)
                .await?;
            if page.is_empty() {
                break;
            }
            for row in page {
                after_rowid = Some(row.rowid);
                let Ok(value) = serde_json::from_str::<serde_json::Value>(&row.body) else {
                    continue;
                };
                if value
                    .get("schema_version")
                    .and_then(serde_json::Value::as_str)
                    != Some(HOST_SURFACE_RECORD_SCHEMA_V2)
                {
                    continue;
                }
                let Some(host) = value
                    .get("manifest")
                    .and_then(|manifest| manifest.get("host"))
                    .and_then(serde_json::Value::as_str)
                else {
                    continue;
                };
                if host_classes.contains(host) {
                    candidate_ids.push(row.id);
                }
            }
        }
        for id in candidate_ids {
            let Some(&first_seq) = first_seqs.get(&id) else {
                continue;
            };
            let record =
                match validate_host_surface_v2_live_in_session(&mut session, ctx, &id).await {
                    Ok(record) => record,
                    Err(err) if is_skippable_surface_refusal(&err) => continue,
                    Err(err) => return Err(err),
                };
            if validate_host_surface_v2_new_use(&record.manifest).is_err() {
                continue;
            }
            if validate_host_capability_level(
                &record.manifest,
                &fs_read_caps,
                CapabilityLevel::ToolOnly,
            )
            .is_err()
            {
                continue;
            }
            if host_classes.contains(&record.manifest.host) {
                by_class
                    .entry(record.manifest.host.clone())
                    .or_default()
                    .push((record, first_seq));
            }
        }
        session.commit().await?;
        Ok(by_class)
    }

    /// Collects Admin-witnessed, non-expired `rsia.host_certification.v1`
    /// rankings keyed by `host_class` for every chain-validated, `ToolOnly`-
    /// admissible `HostSurfaceRecordV2` in `ctx.namespace()` (plan2:D-57,
    /// plan2:D-59, plan2:AM-41, plan2:H2-10).
    ///
    /// Paginates both surface and certification reads completely without a
    /// 1,000-row cap, skips only deterministic per-surface refusals via
    /// [`is_skippable_surface_refusal`], and propagates storage, clock, and
    /// audit-chain integrity errors. Never scans the `host_surface.register`
    /// audit log.
    pub async fn list_certified_surface_ranks_by_class(
        ctx: &Context,
        store: &Store,
        host_classes: &BTreeSet<String>,
        now_unix_seconds: i64,
    ) -> Result<std::collections::BTreeMap<String, Vec<crate::hosts::CertifiedSurfaceRank>>> {
        ctx.require(&[Role::Admin])?;
        let mut by_class: std::collections::BTreeMap<
            String,
            Vec<crate::hosts::CertifiedSurfaceRank>,
        > = std::collections::BTreeMap::new();
        if host_classes.is_empty() {
            return Ok(by_class);
        }
        let fs_read_caps = HostCapabilities {
            available: BTreeSet::from(["fs_read".to_string()]),
            granted: BTreeSet::from(["fs_read".to_string()]),
        };
        let mut session = store.session().await?;
        let mut after_rowid = None;
        let mut candidate_ids = Vec::new();
        loop {
            let page = session
                .object_rows_page(ctx, "artifact", after_rowid)
                .await?;
            if page.is_empty() {
                break;
            }
            for row in page {
                after_rowid = Some(row.rowid);
                let Ok(value) = serde_json::from_str::<serde_json::Value>(&row.body) else {
                    continue;
                };
                if value
                    .get("schema_version")
                    .and_then(serde_json::Value::as_str)
                    != Some(HOST_SURFACE_RECORD_SCHEMA_V2)
                {
                    continue;
                }
                let Some(host) = value
                    .get("manifest")
                    .and_then(|manifest| manifest.get("host"))
                    .and_then(serde_json::Value::as_str)
                else {
                    continue;
                };
                if host_classes.contains(host) {
                    candidate_ids.push(row.id);
                }
            }
        }
        let mut cert_cache: std::collections::BTreeMap<String, Vec<(String, String)>> =
            std::collections::BTreeMap::new();
        for id in candidate_ids {
            let record =
                match validate_host_surface_v2_live_in_session(&mut session, ctx, &id).await {
                    Ok(record) => record,
                    Err(err) if is_skippable_surface_refusal(&err) => continue,
                    Err(err) => return Err(err),
                };
            if validate_host_surface_v2_new_use(&record.manifest).is_err() {
                continue;
            }
            if validate_host_capability_level(
                &record.manifest,
                &fs_read_caps,
                CapabilityLevel::ToolOnly,
            )
            .is_err()
            {
                continue;
            }
            if !host_classes.contains(&record.manifest.host) {
                continue;
            }
            let Some(prefix) = crate::host_certification::host_certification_prefix(
                &record.manifest.host,
                &record.manifest.host_version,
            ) else {
                continue;
            };
            if !cert_cache.contains_key(&prefix) {
                let rows = session.artifacts_with_id_prefix(ctx, &prefix).await?;
                cert_cache.insert(prefix.clone(), rows);
            }
            let cert_rows = cert_cache.get(&prefix).expect("cached prefix rows");
            for (cert_id, raw_body) in cert_rows {
                let Some(certification_n) =
                    crate::host_certification::certification_id_n(cert_id, &prefix)
                else {
                    continue;
                };
                let Ok(cert) = crate::host_certification::HostCertificationV1::parse(raw_body)
                else {
                    continue;
                };
                if cert.id != *cert_id
                    || cert.host_id != record.manifest.host
                    || cert.host_class != record.manifest.host
                    || cert.semver_exact != record.manifest.host_version
                    || cert.manifest_digest != record.manifest_digest
                {
                    continue;
                }
                let Some((certified_at_unix, expires_at_unix)) =
                    crate::host_certification::certification_window_seconds(&cert)
                else {
                    continue;
                };
                if !(certified_at_unix <= now_unix_seconds && now_unix_seconds < expires_at_unix) {
                    continue;
                }
                if has_admin_body_witness(&mut session, ctx, "artifact", cert_id, &cert).await? {
                    by_class
                        .entry(record.manifest.host.clone())
                        .or_default()
                        .push(crate::hosts::CertifiedSurfaceRank {
                            surface_id: record.id.clone(),
                            certified_at_unix,
                            expires_at_unix,
                            certification_n,
                        });
                }
            }
        }
        session.commit().await?;
        Ok(by_class)
    }

    pub async fn prepare_run(
        ctx: &Context,
        store: &Store,
        request: PrepareRunRequest,
    ) -> Result<LoadedRunApplicationSnapshot> {
        ctx.require(&[Role::Host])?;
        validate_prepare_request(&request)?;
        Self::prepare_run_material(
            ctx,
            store,
            PreparedRunMaterial {
                run_id: request.run_id,
                profile_id: request.profile_id,
                system_snapshot: request.system_snapshot.into(),
                host_surface_id: request.host_surface_id,
                host_capabilities: request.host_capabilities,
                task_input_digest: request.task_input_digest,
                evolution_enabled: request.evolution_enabled,
                capability_level: request.capability_level,
                delivery_mode: crate::delivery_surface::DeliveryMode::Serve,
            },
        )
        .await
    }
    pub async fn prepare_complete_run(
        ctx: &Context,
        store: &Store,
        request: CompletePrepareRunRequest,
    ) -> Result<LoadedRunApplicationSnapshot> {
        crate::boxed(|| {
            Self::prepare_complete_run_with_mode(
                ctx,
                store,
                request,
                crate::delivery_surface::DeliveryMode::Serve,
            )
        })
        .await
    }
    /// Prepares a run using a complete host configuration under an explicit
    /// [`crate::delivery_surface::DeliveryMode`] (`Serve` vs. `StandaloneMcp`,
    /// plan2:MT-10).
    pub async fn prepare_complete_run_with_mode(
        ctx: &Context,
        store: &Store,
        request: CompletePrepareRunRequest,
        delivery_mode: crate::delivery_surface::DeliveryMode,
    ) -> Result<LoadedRunApplicationSnapshot> {
        ctx.require(&[Role::Host])?;
        identifier(&request.run_id)?;
        validate_digest(&request.task_input_digest, "task input digest")?;
        evo_core::prepare_contract::CompleteHostPrepareConfig {
            profile_id: request.profile_id.clone(),
            system_snapshot: request.system_snapshot.clone(),
            host_surface_id: request.host_surface_id.clone(),
            host_capabilities: request.host_capabilities.clone(),
            evolution_enabled: request.evolution_enabled,
            capability_level: request.capability_level,
        }
        .validate()?;
        crate::boxed(|| {
            Self::prepare_run_material(
                ctx,
                store,
                PreparedRunMaterial {
                    run_id: request.run_id,
                    profile_id: request.profile_id,
                    system_snapshot: request.system_snapshot.into(),
                    host_surface_id: request.host_surface_id,
                    host_capabilities: request.host_capabilities,
                    task_input_digest: request.task_input_digest,
                    evolution_enabled: request.evolution_enabled,
                    capability_level: request.capability_level,
                    delivery_mode,
                },
            )
        })
        .await
    }
    async fn prepare_run_material(
        ctx: &Context,
        store: &Store,
        request: PreparedRunMaterial,
    ) -> Result<LoadedRunApplicationSnapshot> {
        let complete = request.system_snapshot.complete();
        let snapshot_id = run_snapshot_storage_id(&request.run_id, complete.is_some());
        let requested_environment_digest = match complete {
            Some(s) => s.environment_digest(&request.host_capabilities)?,
            None => request.system_snapshot.digest()?,
        };
        let requested_caps_digest = fingerprint(&request.host_capabilities)?;
        let mut session = store.session().await?;
        if let Some(existing) =
            load_run_original_in_session(&mut session, ctx, &request.run_id).await?
        {
            if existing.id != snapshot_id
                || existing.profile_id != request.profile_id
                || existing.environment_digest != requested_environment_digest
                || existing.host_surface_id != request.host_surface_id
                || existing.host_capabilities_digest != requested_caps_digest
                || existing.request_material.task_input_digest != request.task_input_digest
                || existing.capability_level != request.capability_level
                || existing.evolution_enabled != request.evolution_enabled
            {
                return Err(Error::Conflict(
                    "run id reused with different frozen inputs".into(),
                ));
            }
            // Replays retain their actual wire. Caller capabilities never
            // upgrade or fill a historical v1 snapshot.
            let existing =
                Self::validate_run_snapshot_live_in_session(ctx, &mut session, &request.run_id)
                    .await?;
            if request.delivery_mode == crate::delivery_surface::DeliveryMode::StandaloneMcp
                && existing.delivery_environment_differs()
            {
                return Err(Error::Conflict(
                    crate::delivery_surface::DELIVERY_ENVIRONMENT_MISMATCH_CODE.into(),
                ));
            }
            require_current_run_source(&mut session, ctx, &existing).await?;
            if !matches!(&existing.wire, RunApplicationWire::Legacy(_)) {
                Self::validate_run_capability_for_new_use_in_session(ctx, &mut session, &existing)
                    .await?;
            }
            session.commit().await?;
            return Ok(existing);
        }
        let surface =
            validate_host_surface_v2_live_in_session(&mut session, ctx, &request.host_surface_id)
                .await?;
        if surface.manifest.host != request.system_snapshot.host_id
            || surface.manifest.host_version != request.system_snapshot.host_version
        {
            return Err(Error::Conflict(
                "host surface does not match system snapshot".into(),
            ));
        }
        validate_host_surface_v2_new_use(&surface.manifest)?;
        validate_host_capability_level(
            &surface.manifest,
            &request.host_capabilities,
            request.capability_level,
        )?;
        let environment_digest = requested_environment_digest;
        let caps_digest = requested_caps_digest;
        if request.evolution_enabled
            && session.is_release_profile_blocked(ctx.namespace(), &request.profile_id)?
        {
            return Err(Error::Conflict(
                "active release registration chain failed startup validation".into(),
            ));
        }
        let pointer = load_pointer(&mut session, ctx, &request.profile_id).await?;
        let (release_id, bundle_digest, projection, delivery_environment_differs) = if request
            .evolution_enabled
        {
            if let Some(release_id) = &pointer.active_release_id {
                let release: PersistentRelease = session.need(ctx, "release", release_id).await?;
                let uses_delivery_digest = if let Some(expected_delivery_digest) =
                    &release.delivery_environment_digest
                {
                    if request.delivery_mode == crate::delivery_surface::DeliveryMode::StandaloneMcp
                    {
                        return Err(Error::Conflict(
                            crate::delivery_surface::DELIVERY_ENVIRONMENT_MISMATCH_CODE.into(),
                        ));
                    }
                    if release.state != PersistentReleaseState::Active
                        || release.bundle_digest.as_str()
                            != pointer.active_bundle_digest.as_deref().unwrap_or("")
                    {
                        return Err(Error::Conflict("active release is incompatible".into()));
                    }
                    let complete = request.system_snapshot.complete().ok_or_else(|| {
                        Error::Conflict(
                            crate::delivery_surface::DELIVERY_ENVIRONMENT_MISMATCH_CODE.into(),
                        )
                    })?;
                    let current_delivery_digest =
                        crate::delivery_surface::compute_delivery_environment_digest(
                            ctx.namespace(),
                            &request.profile_id,
                            &surface,
                            complete,
                            &request.host_capabilities,
                            request.capability_level,
                        )?;
                    if expected_delivery_digest != &current_delivery_digest {
                        return Err(Error::Conflict(
                            crate::delivery_surface::DELIVERY_ENVIRONMENT_MISMATCH_CODE.into(),
                        ));
                    }
                    true
                } else {
                    if release.state != PersistentReleaseState::Active
                        || release.bundle_digest.as_str()
                            != pointer.active_bundle_digest.as_deref().unwrap_or("")
                        || release.environment_digest != environment_digest
                    {
                        return Err(Error::Conflict("active release is incompatible".into()));
                    }
                    false
                };
                revalidate_current_release(&mut session, ctx, &release).await?;
                let candidate =
                    need_unredacted_read_candidate(&mut session, ctx, &release.candidate_id)
                        .await?;
                if !uses_delivery_digest && let Some(complete) = request.system_snapshot.complete()
                {
                    validate_versioned_release_snapshot_source(
                        &mut session,
                        ctx,
                        &candidate,
                        complete,
                        &request.host_capabilities,
                    )
                    .await?;
                }
                let projection = project_read_run_surface(
                    &surface,
                    &request.host_capabilities,
                    &candidate.bundle,
                    &request.system_snapshot,
                    request.capability_level,
                )?;
                (
                    Some(release.id),
                    Some(release.bundle_digest),
                    projection,
                    uses_delivery_digest,
                )
            } else {
                (
                    None,
                    None,
                    baseline_loaded_projection(&request.system_snapshot),
                    false,
                )
            }
        } else {
            (
                None,
                None,
                baseline_loaded_projection(&request.system_snapshot),
                false,
            )
        };
        let material = AppliedRequestMaterial {
            mandatory_context_digest: request.system_snapshot.mandatory_context_digest.clone(),
            task_input_digest: request.task_input_digest,
            instructions: projection.instructions.clone(),
            tools: projection.tools.clone(),
        };
        let request_digest = match request.system_snapshot.complete() {
            Some(_) => complete_applied_request_digest(
                &material,
                &environment_digest,
                &surface.manifest_digest,
                &request.host_capabilities,
            )?,
            None => fingerprint(&material)?,
        };
        let wire = if let Some(system_snapshot) = request.system_snapshot.complete() {
            RunApplicationWire::Complete(RunApplicationSnapshotV3 {
                id: snapshot_id.clone(),
                schema_version: RUN_APPLICATION_SCHEMA_V3.into(),
                run_id: request.run_id,
                profile_id: request.profile_id,
                pointer_epoch: pointer.epoch,
                release_id,
                bundle_digest,
                environment_digest,
                system_snapshot: system_snapshot.clone(),
                host_surface_id: surface.id,
                host_surface_digest: surface.manifest_digest,
                host_capabilities_digest: caps_digest,
                host_capabilities: request.host_capabilities,
                projection,
                request_digest: request_digest.clone(),
                request_material: material,
                capability_level: request.capability_level,
                evolution_enabled: request.evolution_enabled,
            })
        } else {
            RunApplicationWire::Current(RunApplicationSnapshotV2 {
                id: snapshot_id.clone(),
                schema_version: RUN_APPLICATION_SCHEMA_V2.into(),
                run_id: request.run_id,
                profile_id: request.profile_id,
                pointer_epoch: pointer.epoch,
                release_id,
                bundle_digest,
                environment_digest,
                system_snapshot: request
                    .system_snapshot
                    .legacy()
                    .ok_or(Error::Internal)?
                    .clone(),
                host_surface_id: surface.id,
                host_surface_digest: surface.manifest_digest,
                host_capabilities_digest: caps_digest,
                host_capabilities: request.host_capabilities,
                projection,
                request_digest: request_digest.clone(),
                request_material: material,
                capability_level: request.capability_level,
                evolution_enabled: request.evolution_enabled,
            })
        };
        let mut record = LoadedRunApplicationSnapshot::from_wire(wire)?;
        record.delivery_environment_differs = delivery_environment_differs;
        session
            .put(ctx, "artifact", &snapshot_id, ctx.actor(), &record)
            .await?;
        if let Some(release_id) = &record.release_id {
            session
                .put_edge(ctx, "artifact", &snapshot_id, "release", release_id)
                .await?;
        }
        session
            .put_edge(
                ctx,
                "artifact",
                &snapshot_id,
                "artifact",
                &record.host_surface_id,
            )
            .await?;
        crate::formal_authority::attest_content(
            &mut session,
            ctx,
            "artifact",
            &snapshot_id,
            &record,
        )
        .await?;
        session
            .audit(ctx, "release.prepare_run", &snapshot_id)
            .await?;
        session.commit().await?;
        Ok(record)
    }

    pub async fn read_run_snapshot(
        ctx: &Context,
        store: &Store,
        run_id: &str,
    ) -> Result<LoadedRunApplicationSnapshot> {
        Self::validate_run_snapshot_live(ctx, store, run_id).await
    }

    pub async fn validate_run_snapshot_live(
        ctx: &Context,
        store: &Store,
        run_id: &str,
    ) -> Result<LoadedRunApplicationSnapshot> {
        let mut session = store.session().await?;
        let snapshot =
            Self::validate_run_snapshot_live_in_session(ctx, &mut session, run_id).await?;
        session.commit().await?;
        Ok(snapshot)
    }

    pub async fn validate_run_snapshot_live_in_session(
        ctx: &Context,
        session: &mut Session,
        run_id: &str,
    ) -> Result<LoadedRunApplicationSnapshot> {
        ctx.require(&[Role::Host, Role::Admin])?;
        Self::validate_run_snapshot_source_in_session(ctx, session, run_id).await
    }
    // Live-source validation has already authenticated this snapshot and surface.
    // Replays and new applications share only the additional new-use boundary.
    pub(crate) async fn validate_run_capability_for_new_use_in_session(
        ctx: &Context,
        session: &mut Session,
        snapshot: &LoadedRunApplicationSnapshot,
    ) -> Result<()> {
        let surface: HostSurfaceRecordV2 = session
            .need(ctx, "artifact", &snapshot.host_surface_id)
            .await?;
        validate_host_surface_v2_new_use(&surface.manifest)?;
        let capabilities = snapshot.raw_capabilities().ok_or_else(|| {
            Error::Conflict("legacy run snapshot cannot authorize a new applied request".into())
        })?;
        validate_host_capability_level(&surface.manifest, capabilities, snapshot.capability_level)
    }
    pub(crate) async fn validate_environment_run_source_in_session(
        ctx: &Context,
        session: &mut Session,
        run_id: &str,
    ) -> Result<LoadedRunApplicationSnapshot> {
        ctx.require(&[Role::Host, Role::Admin, Role::Worker])?;
        Self::validate_run_snapshot_source_in_session(ctx, session, run_id).await
    }
    async fn validate_run_snapshot_source_in_session(
        ctx: &Context,
        session: &mut Session,
        run_id: &str,
    ) -> Result<LoadedRunApplicationSnapshot> {
        identifier(run_id)?;
        let snapshot = load_run_original_in_session(session, ctx, run_id)
            .await?
            .ok_or(Error::NotFound)?;
        let snapshot_id = snapshot.id.clone();
        require_body_witness(
            session,
            ctx,
            "artifact",
            &snapshot_id,
            &snapshot,
            Role::Host,
        )
        .await?;
        if snapshot.id != snapshot_id
            || snapshot.run_id != run_id
            || snapshot.system_snapshot.profile_id != snapshot.profile_id
            || snapshot.environment_digest != snapshot.expected_environment_digest()?
            || snapshot.request_digest
                != snapshot.applied_request_digest(&snapshot.request_material)?
            || snapshot.request_material.instructions != snapshot.projection.instructions
            || snapshot.request_material.tools != snapshot.projection.tools
            || snapshot.request_material.mandatory_context_digest
                != snapshot.system_snapshot.mandatory_context_digest
        {
            return Err(Error::Conflict(
                "restored run application binding differs".into(),
            ));
        }
        let current_surface = match &snapshot.wire {
            RunApplicationWire::Legacy(_) => {
                // Original v1 historical path: no new fields, fabricated raw
                // capabilities, source upgrade or current-wire fallback.
                let surface: HostSurfaceRecord = session
                    .need(ctx, "artifact", &snapshot.host_surface_id)
                    .await?;
                require_body_witness(session, ctx, "artifact", &surface.id, &surface, Role::Admin)
                    .await?;
                surface
                    .manifest
                    .validate_frozen_v1_against_extraction(&surface.extracted)?;
                if surface.manifest_digest != snapshot.host_surface_digest
                    || surface.manifest_digest != fingerprint(&surface.manifest)?
                {
                    return Err(Error::Conflict("host surface changed".into()));
                }
                None
            }
            RunApplicationWire::Current(_) | RunApplicationWire::Complete(_) => {
                match &snapshot.wire {
                    RunApplicationWire::Current(v) => validate_run_application_v2_binding(v)?,
                    RunApplicationWire::Complete(v) => validate_run_application_v3_binding(v)?,
                    _ => unreachable!(),
                }
                let surface = validate_host_surface_v2_live_in_session(
                    session,
                    ctx,
                    &snapshot.host_surface_id,
                )
                .await?;
                if surface.manifest_digest != snapshot.host_surface_digest
                    || surface.manifest.host != snapshot.system_snapshot.host_id
                    || surface.manifest.host_version != snapshot.system_snapshot.host_version
                    || (!snapshot.evolution_enabled && snapshot.release_id.is_some())
                {
                    return Err(Error::Conflict(
                        "current host surface/run source changed".into(),
                    ));
                }
                Some(surface)
            }
        };
        let mut snapshot = snapshot;
        if let Some(release_id) = &snapshot.release_id {
            if session.is_release_profile_blocked(ctx.namespace(), &snapshot.profile_id)? {
                return Err(Error::Conflict(
                    "active release registration chain failed startup validation".into(),
                ));
            }
            let release: PersistentRelease = session.need(ctx, "release", release_id).await?;
            let uses_delivery_digest =
                if let Some(expected_delivery_digest) = &release.delivery_environment_digest {
                    if !matches!(
                        release.state,
                        PersistentReleaseState::Active | PersistentReleaseState::Superseded
                    ) || release.profile_id != snapshot.profile_id
                        || release.bundle_digest.as_str()
                            != snapshot.bundle_digest.as_deref().unwrap_or("")
                    {
                        return Err(Error::Forbidden);
                    }
                    let (Some(surface), Some(complete)) = (&current_surface, snapshot.current_v3())
                    else {
                        return Err(Error::Conflict(
                            crate::delivery_surface::DELIVERY_ENVIRONMENT_MISMATCH_CODE.into(),
                        ));
                    };
                    let current_delivery_digest =
                        crate::delivery_surface::compute_delivery_environment_digest(
                            ctx.namespace(),
                            &snapshot.profile_id,
                            surface,
                            &complete.system_snapshot,
                            &complete.host_capabilities,
                            complete.capability_level,
                        )?;
                    if expected_delivery_digest != &current_delivery_digest {
                        return Err(Error::Conflict(
                            crate::delivery_surface::DELIVERY_ENVIRONMENT_MISMATCH_CODE.into(),
                        ));
                    }
                    true
                } else {
                    if !matches!(
                        release.state,
                        PersistentReleaseState::Active | PersistentReleaseState::Superseded
                    ) || release.profile_id != snapshot.profile_id
                        || release.bundle_digest.as_str()
                            != snapshot.bundle_digest.as_deref().unwrap_or("")
                        || release.environment_digest != snapshot.environment_digest
                    {
                        return Err(Error::Forbidden);
                    }
                    false
                };
            let candidate =
                need_unredacted_read_candidate(session, ctx, &release.candidate_id).await?;
            if candidate.bundle_digest != release.bundle_digest
                || candidate.environment_digest != release.environment_digest
            {
                return Err(Error::Conflict(
                    "run release candidate identity changed".into(),
                ));
            }
            if candidate.is_current() {
                revalidate_current_release(session, ctx, &release).await?;
            } else {
                revalidate_release(session, ctx, &release).await?;
            }
            if !uses_delivery_digest && let Some(complete) = snapshot.current_v3() {
                validate_versioned_release_snapshot_source(
                    session,
                    ctx,
                    &candidate,
                    &complete.system_snapshot,
                    &complete.host_capabilities,
                )
                .await?;
            }
            snapshot.delivery_environment_differs = uses_delivery_digest;
            if let (Some(surface), Some(capabilities)) =
                (&current_surface, snapshot.raw_capabilities())
            {
                let projection = project_read_run_surface(
                    surface,
                    capabilities,
                    &candidate.bundle,
                    &snapshot.system_snapshot,
                    snapshot.capability_level,
                )?;
                if fingerprint(&projection)? != fingerprint(&snapshot.projection)? {
                    return Err(Error::Conflict(
                        "current projection/capability intersection changed".into(),
                    ));
                }
            }
        } else if snapshot.bundle_digest.is_some() {
            return Err(Error::Conflict(
                "run snapshot has a bundle without an active release".into(),
            ));
        } else if current_surface.is_some()
            && fingerprint(&snapshot.projection)?
                != fingerprint(&baseline_loaded_projection(&snapshot.system_snapshot))?
        {
            return Err(Error::Conflict(
                "current baseline projection changed".into(),
            ));
        }
        Ok(snapshot)
    }

    pub async fn record_applied_request(
        ctx: &Context,
        store: &Store,
        run_id: &str,
        evidence: TrustedHostExecutionEvidence,
    ) -> Result<HostApplicationRecord> {
        Self::record_applied_request_with_attribution(ctx, store, run_id, evidence, None).await
    }

    pub async fn record_applied_request_with_attribution(
        ctx: &Context,
        store: &Store,
        run_id: &str,
        evidence: TrustedHostExecutionEvidence,
        attribution: Option<&evo_core::HostAttribution>,
    ) -> Result<HostApplicationRecord> {
        ctx.require(&[Role::Host])?;
        identifier(run_id)?;
        let mut session = store.session().await?;
        let snapshot =
            Self::validate_run_snapshot_live_in_session(ctx, &mut session, run_id).await?;
        // Historical snapshots remain readable and replayable, but cannot
        // authorize a new application record, including zero-skill baselines
        // whose release_id is None.
        if snapshot.current_v3().is_none() {
            return Err(Error::Conflict(
                "legacy run snapshot cannot authorize a new applied request".into(),
            ));
        }
        require_current_run_source(&mut session, ctx, &snapshot).await?;
        let actual_request_digest =
            snapshot.applied_request_digest(&evidence.actual_request_material)?;
        if actual_request_digest != snapshot.request_digest
            || evidence.actual_request_material != snapshot.request_material
            || evidence.environment_digest != snapshot.environment_digest
            || evidence.host_surface_digest != snapshot.host_surface_digest
            || evidence.host_capabilities_digest != snapshot.host_capabilities_digest
        {
            return Err(Error::Conflict(
                "actual applied request differs from frozen run".into(),
            ));
        }
        let receipt = match &snapshot.bundle_digest {
            Some(bundle_digest) => {
                let receipt = AppliedReceipt {
                    offered: evidence.offered,
                    attached: evidence.attached,
                    used: evidence.used,
                    verified_benefit: Vec::new(),
                    bundle_digest: bundle_digest.clone(),
                    request_digest: actual_request_digest.clone(),
                    capability_level: snapshot.capability_level,
                    truncated: evidence.truncated,
                    attested_by: ctx.actor().into(),
                };
                receipt.validate()?;
                if !receipt.used.is_empty() {
                    let execution_id =
                        evidence.execution_receipt_id.as_deref().ok_or_else(|| {
                            Error::Invalid("used requires a trusted execution receipt id".into())
                        })?;
                    let execution: TrustedHostExecutionReceipt =
                        session.need(ctx, "artifact", execution_id).await?;
                    require_body_witness(
                        &mut session,
                        ctx,
                        "artifact",
                        execution_id,
                        &execution,
                        Role::Host,
                    )
                    .await?;
                    if execution.run_id != run_id
                        || execution.request_digest != actual_request_digest
                        || execution.environment_digest != snapshot.environment_digest
                        || execution.host_surface_digest != snapshot.host_surface_digest
                        || !receipt
                            .used
                            .iter()
                            .all(|id| execution.used_ids.contains(id))
                    {
                        return Err(Error::Conflict(
                            "execution receipt does not prove actual used ids".into(),
                        ));
                    }
                }
                Some(receipt)
            }
            None => {
                if !evidence.offered.is_empty()
                    || !evidence.attached.is_empty()
                    || !evidence.used.is_empty()
                    || evidence.execution_receipt_id.is_some()
                {
                    return Err(Error::Invalid(
                        "zero-skill baseline cannot claim application".into(),
                    ));
                }
                None
            }
        };
        let id = format!("host-application-{run_id}");
        let record = HostApplicationRecord {
            id: id.clone(),
            schema_version: HOST_APPLICATION_SCHEMA.into(),
            run_id: run_id.into(),
            release_id: snapshot.release_id.clone(),
            actual_request_digest,
            execution_receipt_id: evidence.execution_receipt_id,
            receipt,
        };
        if let Some(existing) = session
            .get::<HostApplicationRecord>(ctx, "receipt", &id)
            .await?
        {
            if fingerprint(&existing)? != fingerprint(&record)? {
                return Err(Error::Conflict(
                    "host application id reused with different facts".into(),
                ));
            }
            require_body_witness(&mut session, ctx, "receipt", &id, &existing, Role::Host).await?;
            Self::validate_run_capability_for_new_use_in_session(ctx, &mut session, &snapshot)
                .await?;
            crate::monitoring::record_tool_only_diagnostic_in_session(
                &mut session,
                ctx,
                &snapshot,
                &existing,
            )
            .await?;
            session.commit().await?;
            return Ok(existing);
        }
        Self::validate_run_capability_for_new_use_in_session(ctx, &mut session, &snapshot).await?;
        session
            .put(ctx, "receipt", &id, ctx.actor(), &record)
            .await?;
        crate::formal_authority::attest_content(&mut session, ctx, "receipt", &id, &record).await?;
        session
            .audit_with_host_attribution(ctx, "release.applied_request", &id, attribution)
            .await?;
        crate::monitoring::record_tool_only_diagnostic_in_session(
            &mut session,
            ctx,
            &snapshot,
            &record,
        )
        .await?;
        session.commit().await?;
        Ok(record)
    }

    pub async fn store_host_execution_receipt(
        ctx: &Context,
        store: &Store,
        receipt: TrustedHostExecutionReceipt,
    ) -> Result<()> {
        ctx.require(&[Role::Host])?;
        identifier(&receipt.id)?;
        identifier(&receipt.run_id)?;
        validate_digest(&receipt.request_digest, "execution request digest")?;
        validate_digest(&receipt.environment_digest, "execution environment digest")?;
        validate_digest(
            &receipt.host_surface_digest,
            "execution host surface digest",
        )?;
        validate_digest(&receipt.output_digest, "execution output digest")?;
        if receipt.schema_version != "rsia.host_execution_receipt.v1" {
            return Err(Error::Invalid(
                "unsupported host execution receipt schema".into(),
            ));
        }
        let unique = receipt.used_ids.iter().collect::<BTreeSet<_>>();
        if unique.len() != receipt.used_ids.len() {
            return Err(Error::Conflict("duplicate executed used id".into()));
        }
        for id in &receipt.used_ids {
            identifier(id)?;
        }
        let mut session = store.session().await?;
        if let Some(existing) = session
            .get::<TrustedHostExecutionReceipt>(ctx, "artifact", &receipt.id)
            .await?
        {
            if fingerprint(&existing)? != fingerprint(&receipt)? {
                return Err(Error::Conflict(
                    "host execution receipt id reused with different facts".into(),
                ));
            }
            require_body_witness(
                &mut session,
                ctx,
                "artifact",
                &receipt.id,
                &existing,
                Role::Host,
            )
            .await?;
            session.commit().await?;
            return Ok(());
        }
        session
            .put(ctx, "artifact", &receipt.id, ctx.actor(), &receipt)
            .await?;
        crate::formal_authority::attest_content(
            &mut session,
            ctx,
            "artifact",
            &receipt.id,
            &receipt,
        )
        .await?;
        session
            .audit(ctx, "host.execution_receipt", &receipt.id)
            .await?;
        session.commit().await
    }

    pub async fn rollback(
        ctx: &Context,
        store: &Store,
        profile_id: &str,
        target_release_id: &str,
        expected_pointer_epoch: u64,
        environment_digest: &str,
    ) -> Result<PersistentRelease> {
        ctx.require(&[Role::Admin])?;
        let mut session = store.session().await?;
        let pointer = load_pointer(&mut session, ctx, profile_id).await?;
        let current_id = pointer
            .active_release_id
            .clone()
            .ok_or_else(|| Error::Conflict("profile has no active release".into()))?;
        if current_id == target_release_id {
            return Err(Error::Conflict("rollback target is already active".into()));
        }
        let mut current: PersistentRelease = session.need(ctx, "release", &current_id).await?;
        let mut target: PersistentRelease = session.need(ctx, "release", target_release_id).await?;
        require_body_witness(
            &mut session,
            ctx,
            "release",
            &current.id,
            &current,
            Role::Admin,
        )
        .await?;
        if target.profile_id != profile_id
            || target.environment_digest != environment_digest
            || target.state != PersistentReleaseState::Superseded
        {
            return Err(Error::Conflict(
                "rollback target is not a compatible prior approved release".into(),
            ));
        }
        revalidate_current_release(&mut session, ctx, &target).await?;
        crate::boxed(|| {
            crate::delivery_surface::require_release_delivery_surface_current_in_session(
                &mut session,
                ctx,
                &target,
            )
        })
        .await?;
        cas_pointer_in_session(
            &mut session,
            ctx,
            profile_id,
            expected_pointer_epoch,
            Some(&current_id),
            target.id.clone(),
            target.bundle_digest.clone(),
        )
        .await?;
        current.state = PersistentReleaseState::RolledBack;
        target.state = PersistentReleaseState::Active;
        write_release_state(&mut session, ctx, &current).await?;
        write_release_state(&mut session, ctx, &target).await?;
        session
            .audit(ctx, "release.rollback", target_release_id)
            .await?;
        session.commit().await?;
        Ok(target)
    }
}

fn validate_stage_request(ctx: &Context, request: &StageBundleRequest) -> Result<()> {
    identifier(&request.candidate_id)?;
    identifier(&request.proposer_actor)?;
    if request.proposer_actor != ctx.actor() {
        return Err(Error::Forbidden);
    }
    validate_digest(&request.environment_digest, "environment_digest")?;
    validate_resolved_bundle_identity(&request.bundle)?;
    crate::formal_authority::require_builtin_parent_strategy(&request.bundle.improver)?;
    if request.sources.is_empty() {
        return Err(Error::Invalid(
            "release candidate requires source closure".into(),
        ));
    }
    Ok(())
}

fn canonical_sources(mut sources: Vec<TypedSourceRef>) -> Result<Vec<TypedSourceRef>> {
    for source in &sources {
        if source.kind != "run" {
            return Err(Error::Invalid("unsupported release source kind".into()));
        }
        identifier(&source.id)?;
        validate_digest(&source.content_digest, "source content digest")?;
    }
    sources.sort();
    if sources
        .windows(2)
        .any(|pair| pair[0].kind == pair[1].kind && pair[0].id == pair[1].id)
    {
        return Err(Error::Conflict(
            "duplicate or conflicting release source identity".into(),
        ));
    }
    Ok(sources)
}

async fn validate_candidate_sources(
    session: &mut Session,
    ctx: &Context,
    candidate: &ReleaseCandidateRecord,
) -> Result<()> {
    let ids = candidate
        .sources
        .iter()
        .map(|source| source.id.clone())
        .collect::<Vec<_>>();
    validate_stored_sources(session, ctx, &ids, candidate.revoke_watermark).await?;
    for source in &candidate.sources {
        let authority = load_stored_source(session, ctx, &source.id).await?;
        if authority.trace.source_digest != source.content_digest {
            return Err(Error::Conflict("source content digest changed".into()));
        }
    }
    Ok(())
}

/// Reader-side validation of an immutable staged candidate. The formal
/// Evaluator is distinct from the proposer; stage_bundle alone enforces the
/// writer's actor. Read authority and all source checks use the caller's Session.
pub(crate) async fn validate_candidate_read_in_session(
    session: &mut Session,
    ctx: &Context,
    candidate: &ReleaseCandidateRecord,
) -> Result<()> {
    if candidate.schema_version != RELEASE_CANDIDATE_SCHEMA {
        return Err(Error::Invalid(
            "unsupported release candidate schema".into(),
        ));
    }
    identifier(&candidate.id)?;
    identifier(&candidate.profile_id)?;
    identifier(&candidate.proposer_actor)?;
    validate_digest(&candidate.environment_digest, "environment_digest")?;
    validate_digest(&candidate.bundle_digest, "bundle_digest")?;
    validate_digest(&candidate.parent_digest, "parent_digest")?;
    validate_resolved_bundle_identity(&candidate.bundle)?;
    crate::formal_authority::require_builtin_parent_strategy(&candidate.bundle.improver)?;
    if candidate.bundle_digest != candidate.bundle.digest
        || candidate.profile_id != candidate.bundle.profile_id
        || candidate.parent_digest != candidate.bundle.parent_digest
        || candidate.sources.is_empty()
        || canonical_sources(candidate.sources.clone())? != candidate.sources
    {
        return Err(Error::Conflict(
            "release candidate identity is incomplete or noncanonical".into(),
        ));
    }
    validate_candidate_sources(session, ctx, candidate).await
}

fn validate_verified_report_identity(
    candidate: &ReleaseCandidateRecord,
    view: &crate::streaming_evaluator::VerifiedFormalReportView,
) -> Result<()> {
    if view.variant != VerifiedReportVariant::CompleteBatch
        || !matches!(view.verdict, Some(Verdict::Improved | Verdict::Noninferior))
        || view.anchor_status != AnchorEvidenceStatus::CompletePassedStoredClosure
        || view.anchor_evidence_digest.is_none()
        || view.resource_evidence_digest.is_none()
        || view.evidence_scope != EvaluationEvidenceScope::RegisteredExternalHost
        || view.cost_evidence_scope != Some(CostEvidenceScope::CompleteEpisodeRoot)
        || view.dependency_status != DependencyEvidenceStatus::CompleteTypedContentClosure
        || !view.promotion_eligible
    {
        return Err(Error::Forbidden);
    }
    if view.candidate_digest != candidate.id
        || view.candidate_bundle_digest != candidate.bundle_digest
        || view.baseline_parent_digest != candidate.parent_digest
        || view.environment_digest != candidate.environment_digest
        || view.proposer_actor != candidate.proposer_actor
    {
        return Err(Error::Conflict(
            "verified report does not match release candidate".into(),
        ));
    }
    let watermark = view
        .revoke_watermark
        .as_ref()
        .and_then(|(seq, _)| u64::try_from(*seq).ok());
    if watermark != Some(candidate.revoke_watermark) {
        return Err(Error::Conflict("report revoke watermark mismatch".into()));
    }
    Ok(())
}

#[cfg(test)]
fn validate_approval_actor(
    ctx: &Context,
    candidate: &ReleaseCandidateRecord,
    view: &crate::streaming_evaluator::VerifiedFormalReportView,
) -> Result<()> {
    if view.approver_actor != ctx.actor()
        || ctx.actor() == candidate.proposer_actor
        || ctx.actor() == view.evaluator_actor
    {
        return Err(Error::Forbidden);
    }
    Ok(())
}

async fn put_release_approval_idempotent(
    session: &mut Session,
    ctx: &Context,
    proposed: PersistentRelease,
) -> Result<PersistentRelease> {
    if let Some(existing) = existing_release_approval_content(session, ctx, &proposed).await? {
        // Content identity alone never authorizes a formal release.
        require_body_witness(
            session,
            ctx,
            "release",
            &existing.id,
            &existing,
            Role::Admin,
        )
        .await?;
        return Ok(existing);
    }
    write_release_state(session, ctx, &proposed).await?;
    Ok(proposed)
}

/// Shared persisted identity/idempotence primitive. It cannot create a release
/// or authorize a formal parent; the formal wrapper adds the registered guard.
async fn existing_release_approval_content(
    session: &mut Session,
    ctx: &Context,
    proposed: &PersistentRelease,
) -> Result<Option<PersistentRelease>> {
    if let Some(existing) = session
        .get::<PersistentRelease>(ctx, "release", &proposed.id)
        .await?
    {
        if same_release_approval_identity(&existing, proposed) {
            require_body_content_witness(
                session,
                ctx,
                "release",
                &existing.id,
                &existing,
                Role::Admin,
            )
            .await?;
            return Ok(Some(existing));
        }
        return Err(Error::Conflict(
            "release id reused with different approval evidence".into(),
        ));
    }
    Ok(None)
}

fn same_release_approval_identity(left: &PersistentRelease, right: &PersistentRelease) -> bool {
    left.id == right.id
        && left.schema_version == right.schema_version
        && left.candidate_id == right.candidate_id
        && left.bundle_digest == right.bundle_digest
        && left.environment_digest == right.environment_digest
        && left.profile_id == right.profile_id
        && left.parent_digest == right.parent_digest
        && left.baseline_bundle_digest == right.baseline_bundle_digest
        && left.report_id == right.report_id
        && left.report_digest == right.report_digest
        && left.proposer_actor == right.proposer_actor
        && left.evaluator_actor == right.evaluator_actor
        && left.approved_by == right.approved_by
        && left.delivery_environment_digest == right.delivery_environment_digest
}

fn validate_stored_release_identity(
    release: &PersistentRelease,
    candidate: &ReleaseCandidateRecord,
    view: &crate::streaming_evaluator::VerifiedFormalReportView,
) -> Result<()> {
    if view.report_digest != release.report_digest
        || candidate.bundle_digest != release.bundle_digest
        || candidate.environment_digest != release.environment_digest
        || release.proposer_actor != view.proposer_actor
        || release.evaluator_actor != view.evaluator_actor
        || release.approved_by != view.approver_actor
        || release.approved_by == release.proposer_actor
        || release.approved_by == release.evaluator_actor
    {
        return Err(Error::Conflict(
            "release evidence changed after approval".into(),
        ));
    }
    Ok(())
}

fn validate_persisted_approval_binding(
    release: &PersistentRelease,
    candidate: &ReleaseCandidateRecord,
) -> Result<()> {
    identifier(&release.report_id)?;
    validate_digest(&release.report_digest, "release report digest")?;
    if candidate.id != release.candidate_id
        || candidate.bundle_digest != release.bundle_digest
        || candidate.environment_digest != release.environment_digest
        || candidate.parent_digest != release.parent_digest
        || candidate.proposer_actor != release.proposer_actor
        || release.approved_by == release.proposer_actor
        || release.approved_by == release.evaluator_actor
    {
        return Err(Error::Conflict(
            "stored release approval binding is inconsistent".into(),
        ));
    }
    Ok(())
}

// Internal writer only: callers have already checked the formal approval or
// the permitted state transition. This does not register a parent selection.
async fn write_release_state(
    session: &mut Session,
    ctx: &Context,
    release: &PersistentRelease,
) -> Result<()> {
    ctx.require(&[Role::Admin])?;
    crate::formal_authority::bind_release_principal(session, ctx, release).await?;
    crate::formal_authority::attest_registered_content(
        session,
        ctx,
        "release",
        &release.id,
        release,
    )
    .await?;
    write_release_content(session, ctx, release).await
}

/// Actual production content mutation and latest private-audit witness. This
/// private primitive has no candidate/report/principal or formal-parent power.
async fn write_release_content(
    session: &mut Session,
    ctx: &Context,
    release: &PersistentRelease,
) -> Result<()> {
    ctx.require(&[Role::Admin])?;
    session
        .put(ctx, "release", &release.id, ctx.actor(), release)
        .await?;
    crate::formal_authority::write_content_witness(session, ctx, "release", &release.id, release)
        .await?;
    session
        .sync_candidate_projection_state(ctx, &release.candidate_id)
        .await
}

async fn require_body_content_witness<T: Serialize>(
    session: &mut Session,
    ctx: &Context,
    kind: &str,
    id: &str,
    body: &T,
    role: Role,
) -> Result<serde_json::Value> {
    let value = serde_json::to_value(body).map_err(|_| Error::Internal)?;
    crate::formal_authority::require_content_witness(session, ctx, kind, id, &value, role).await?;
    Ok(value)
}

async fn require_body_witness<T: Serialize>(
    session: &mut Session,
    ctx: &Context,
    kind: &str,
    id: &str,
    body: &T,
    role: Role,
) -> Result<()> {
    let value = require_body_content_witness(session, ctx, kind, id, body, role).await?;
    if role == Role::Admin {
        crate::formal_authority::require_registered_body_authority(session, ctx, kind, id, &value)
            .await?;
    }
    Ok(())
}

fn reject_uncertified_host_prefix(host: &str) -> Result<()> {
    if host.to_ascii_lowercase().starts_with("uncertified-") {
        return Err(Error::Conflict(
            crate::host_certification::HOST_SURFACE_REJECTED.into(),
        ));
    }
    Ok(())
}

pub(crate) async fn has_admin_body_witness<T: Serialize>(
    session: &mut Session,
    ctx: &Context,
    kind: &str,
    id: &str,
    body: &T,
) -> Result<bool> {
    match require_body_witness(session, ctx, kind, id, body, Role::Admin).await {
        Ok(()) => Ok(true),
        Err(err) if is_skippable_surface_refusal(&err) => Ok(false),
        Err(err) => Err(err),
    }
}

async fn validate_certification_admission_in_session(
    ctx: &Context,
    session: &mut Session,
    manifest: &HostSurfaceManifestV2,
    extracted_typed: &[HostSurfaceDeclarationV2],
    cert_value: &serde_json::Value,
    approval_presence: crate::host_certification::ApprovalPresence,
) -> Result<crate::host_certification::HostCertificationV1> {
    use crate::host_certification::{
        CertificationInput, HOST_CERTIFICATION_INVALID, HOST_CERTIFICATION_SCHEMA,
        HostCertificationV1, PriorCertification, capability_surface_from_manifest,
        check_host_certification, host_certification_prefix,
    };

    let invalid = || Error::Conflict(HOST_CERTIFICATION_INVALID.into());
    let raw = serde_json::to_string(cert_value).map_err(|_| invalid())?;
    let cert = HostCertificationV1::parse(&raw).map_err(|_| invalid())?;
    let mut prior_owned: Vec<(HostCertificationV1, bool)> = Vec::new();
    let mut seen_ids = BTreeSet::new();
    if let Some(prefix) = host_certification_prefix(&cert.host_id, &cert.semver_exact) {
        for (row_id, row_body) in session.artifacts_with_id_prefix(ctx, &prefix).await? {
            let parsed = HostCertificationV1::parse(&row_body).map_err(|_| invalid())?;
            if parsed.id != row_id {
                return Err(invalid());
            }
            let admin_witnessed =
                has_admin_body_witness(session, ctx, "artifact", &row_id, &parsed).await?;
            seen_ids.insert(row_id);
            prior_owned.push((parsed, admin_witnessed));
        }
    }
    if let Some(prev_id) = cert.renewal_of.iter().flatten().next()
        && !prev_id.is_empty()
        && !seen_ids.contains(prev_id)
        && identifier(prev_id).is_ok()
        && let Some(row) = session.object_row(ctx, "artifact", prev_id).await?
    {
        let parsed = HostCertificationV1::parse(&row.body).map_err(|_| invalid())?;
        if parsed.id != row.id {
            return Err(invalid());
        }
        let admin_witnessed =
            has_admin_body_witness(session, ctx, "artifact", &row.id, &parsed).await?;
        prior_owned.push((parsed, admin_witnessed));
    }
    let prior: Vec<PriorCertification<'_>> = prior_owned
        .iter()
        .map(|(record, admin_witnessed)| PriorCertification {
            record,
            admin_witnessed: *admin_witnessed,
        })
        .collect();
    let surface = capability_surface_from_manifest(manifest, extracted_typed)?;
    let now_unix_seconds = session.now()?;
    check_host_certification(&CertificationInput {
        certification: &cert,
        manifest,
        surface: &surface,
        now_unix_seconds,
        approval_presence,
        prior: &prior,
    })
    .map_err(|_| invalid())?;
    if session
        .object_row(ctx, "artifact", &cert.id)
        .await?
        .is_some()
    {
        return Err(invalid());
    }
    let cert_count = session
        .count_artifacts_by_schema_field_instance(ctx, HOST_CERTIFICATION_SCHEMA)
        .await?;
    if cert_count >= evo_core::capacity::MAX_HOST_CERTIFICATIONS {
        return Err(Error::Conflict(
            "host_certifications capacity exceeded".into(),
        ));
    }
    Ok(cert)
}

async fn revalidate_release(
    session: &mut Session,
    ctx: &Context,
    release: &PersistentRelease,
) -> Result<()> {
    require_body_witness(session, ctx, "release", &release.id, release, Role::Admin).await?;
    let candidate = need_unredacted_legacy_candidate(session, ctx, &release.candidate_id).await?;
    validate_candidate_sources(session, ctx, &candidate).await?;
    validate_persisted_approval_binding(release, &candidate)?;
    crate::formal_authority::verify_release_principal(session, ctx, release, &candidate).await?;
    let view = if ctx.role() == Role::Host {
        verified_report_view_for_host_in_session(ctx, session, &release.report_id).await?
    } else {
        verified_report_view_in_session(ctx, session, &release.report_id).await?
    };
    validate_verified_report_identity(&candidate, &view)?;
    validate_stored_release_identity(release, &candidate, &view)
}

async fn load_pointer(
    session: &mut Session,
    ctx: &Context,
    profile_id: &str,
) -> Result<PersistentProfilePointer> {
    let pointer = load_pointer_content(session, ctx, profile_id).await?;
    if session
        .get::<serde_json::Value>(ctx, "pointer", &pointer.id)
        .await?
        .is_some()
    {
        let value = serde_json::to_value(&pointer).map_err(|_| Error::Internal)?;
        crate::formal_authority::require_registered_body_authority(
            session,
            ctx,
            "pointer",
            &pointer.id,
            &value,
        )
        .await?;
    }
    Ok(pointer)
}

// Identity/default handling and private content witness, shared by the formal
// loader and component CAS tests. A returned pointer is not formal authority.
async fn load_pointer_content(
    session: &mut Session,
    ctx: &Context,
    profile_id: &str,
) -> Result<PersistentProfilePointer> {
    identifier(profile_id)?;
    let id = format!("profile-pointer-{profile_id}");
    if let Some(pointer) = session
        .get::<PersistentProfilePointer>(ctx, "pointer", &id)
        .await?
    {
        require_body_content_witness(session, ctx, "pointer", &id, &pointer, Role::Admin).await?;
        if pointer.id != id
            || pointer.profile_id != profile_id
            || pointer.schema_version != PROFILE_POINTER_SCHEMA
        {
            return Err(Error::Conflict("profile pointer identity mismatch".into()));
        }
        Ok(pointer)
    } else {
        Ok(PersistentProfilePointer {
            id,
            schema_version: PROFILE_POINTER_SCHEMA.into(),
            profile_id: profile_id.into(),
            active_release_id: None,
            active_bundle_digest: None,
            epoch: 0,
        })
    }
}

fn cas_pointer(
    pointer: &mut PersistentProfilePointer,
    expected_epoch: u64,
    expected_active_release_id: Option<&str>,
    next_release_id: String,
    next_bundle_digest: String,
) -> Result<()> {
    if pointer.epoch != expected_epoch
        || pointer.active_release_id.as_deref() != expected_active_release_id
    {
        return Err(Error::Conflict("cas_lost".into()));
    }
    identifier(&next_release_id)?;
    validate_digest(&next_bundle_digest, "next bundle digest")?;
    pointer.epoch = pointer
        .epoch
        .checked_add(1)
        .ok_or_else(|| Error::Conflict("pointer_epoch_overflow".into()))?;
    pointer.active_release_id = Some(next_release_id);
    pointer.active_bundle_digest = Some(next_bundle_digest);
    Ok(())
}

async fn cas_pointer_in_session(
    session: &mut Session,
    ctx: &Context,
    profile_id: &str,
    expected_epoch: u64,
    expected_active_release_id: Option<&str>,
    next_release_id: String,
    next_bundle_digest: String,
) -> Result<PersistentProfilePointer> {
    let mut pointer = load_pointer(session, ctx, profile_id).await?;
    cas_pointer(
        &mut pointer,
        expected_epoch,
        expected_active_release_id,
        next_release_id,
        next_bundle_digest,
    )?;
    // Authenticate the complete new pointer before any business-row mutation.
    crate::formal_authority::attest_registered_content(
        session,
        ctx,
        "pointer",
        &pointer.id,
        &pointer,
    )
    .await?;
    write_pointer_content(session, ctx, &pointer).await?;
    Ok(pointer)
}

/// Shared production put/witness step. The caller owns the same transaction
/// that read and compared the epoch; only the formal wrapper authorizes use.
async fn write_pointer_content(
    session: &mut Session,
    ctx: &Context,
    pointer: &PersistentProfilePointer,
) -> Result<()> {
    ctx.require(&[Role::Admin])?;
    session
        .put(ctx, "pointer", &pointer.id, ctx.actor(), pointer)
        .await?;
    crate::formal_authority::write_content_witness(session, ctx, "pointer", &pointer.id, pointer)
        .await
}

enum StoredHostSurfacePredecessorV2 {
    Legacy(Box<HostSurfaceRecord>),
    Current(Box<HostSurfaceRecordV2>),
}

impl StoredHostSurfacePredecessorV2 {
    fn manifest(&self) -> HostSurfacePredecessorV2<'_> {
        match self {
            Self::Legacy(value) => HostSurfacePredecessorV2::Legacy(&value.manifest),
            Self::Current(value) => HostSurfacePredecessorV2::Current(&value.manifest),
        }
    }
    fn host(&self) -> &str {
        match self {
            Self::Legacy(value) => &value.manifest.host,
            Self::Current(value) => &value.manifest.host,
        }
    }
}

fn validate_host_surface_v2_predecessor(
    record: &HostSurfaceRecordV2,
    predecessor: Option<&StoredHostSurfacePredecessorV2>,
) -> Result<()> {
    if predecessor.is_some_and(|previous| previous.host() != record.manifest.host) {
        return Err(Error::Conflict(
            "host surface predecessor belongs to another host".into(),
        ));
    }
    let diff =
        host_surface_upgrade_diff_v2(&record.manifest, predecessor.map(|value| value.manifest()))?;
    if record.upgrade_diff != diff {
        return Err(Error::Conflict(
            "host surface upgrade diff differs from its predecessor".into(),
        ));
    }
    Ok(())
}

fn is_skippable_surface_refusal(err: &Error) -> bool {
    match err {
        Error::Invalid(_) | Error::Forbidden | Error::NotFound => true,
        Error::Conflict(msg) => msg != "audit chain or payload mismatch",
        Error::Capacity(_)
        | Error::Budget
        | Error::Cancelled
        | Error::ClockRegressed
        | Error::OccurrenceTimeColumnInvalid
        | Error::Internal => false,
    }
}

/// Iterative exact-id chain re-read: no fabricated predecessor or depth quota.
/// A v1 terminal remains its original wire; it supplies no typed/default facts.
pub(crate) async fn validate_host_surface_v2_live_in_session(
    session: &mut Session,
    ctx: &Context,
    id: &str,
) -> Result<HostSurfaceRecordV2> {
    identifier(id)?;
    let mut cursor = id.to_owned();
    let mut visited = BTreeSet::new();
    let mut records = Vec::new();
    let mut predecessor = None;
    loop {
        if !visited.insert(cursor.clone()) {
            return Err(Error::Conflict("cyclic host surface predecessor".into()));
        }
        let body: serde_json::Value = session.need(ctx, "artifact", &cursor).await?;
        match body
            .get("schema_version")
            .and_then(serde_json::Value::as_str)
        {
            Some(HOST_SURFACE_RECORD_SCHEMA_V2) => {
                let record: HostSurfaceRecordV2 = serde_json::from_value(body)
                    .map_err(|_| Error::Invalid("invalid host surface v2".into()))?;
                if record.id != cursor {
                    return Err(Error::Conflict("host surface id alias".into()));
                }
                validate_host_record_v2_source(&record)?;
                crate::hosts::validate_registerable_or_certified_host_v2(
                    session,
                    ctx,
                    &record.manifest,
                )
                .await?;
                require_body_witness(session, ctx, "artifact", &cursor, &record, Role::Admin)
                    .await?;
                let next = record.predecessor_surface_id.clone();
                records.push(record);
                match next {
                    Some(next) => cursor = next,
                    None => break,
                }
            }
            Some(HOST_SURFACE_RECORD_SCHEMA) if !records.is_empty() => {
                let record: HostSurfaceRecord = serde_json::from_value(body)
                    .map_err(|_| Error::Invalid("invalid legacy host surface".into()))?;
                if record.id != cursor || record.manifest_digest != fingerprint(&record.manifest)? {
                    return Err(Error::Conflict(
                        "legacy predecessor identity differs".into(),
                    ));
                }
                record
                    .manifest
                    .validate_frozen_v1_against_extraction(&record.extracted)?;
                require_body_witness(session, ctx, "artifact", &cursor, &record, Role::Admin)
                    .await?;
                predecessor = Some(StoredHostSurfacePredecessorV2::Legacy(Box::new(record)));
                break;
            }
            Some(HOST_SURFACE_RECORD_SCHEMA) => {
                // Keep the original malformed-v1 diagnostic before the new-use
                // boundary. A healthy frozen v1 remains audit-only material.
                let record: HostSurfaceRecord = serde_json::from_value(body)
                    .map_err(|_| Error::Invalid("invalid legacy host surface".into()))?;
                record
                    .manifest
                    .validate_against_extraction(&record.extracted)?;
                if record.id != cursor || record.manifest_digest != fingerprint(&record.manifest)? {
                    return Err(Error::Conflict(
                        "legacy predecessor identity differs".into(),
                    ));
                }
                return Err(Error::Invalid(
                    "current prepare requires a source-bound host surface v2".into(),
                ));
            }
            _ => {
                return Err(Error::Invalid(
                    "current prepare requires a source-bound host surface v2".into(),
                ));
            }
        }
    }
    // Consume the chain from the oldest source towards the requested current record.
    for record in records.into_iter().rev() {
        validate_host_surface_v2_predecessor(&record, predecessor.as_ref())?;
        predecessor = Some(StoredHostSurfacePredecessorV2::Current(Box::new(record)));
    }
    match predecessor {
        Some(StoredHostSurfacePredecessorV2::Current(record)) => Ok(*record),
        _ => Err(Error::Invalid("missing current host surface".into())),
    }
}

async fn load_host_surface_predecessor_v2(
    session: &mut Session,
    ctx: &Context,
    id: &str,
) -> Result<StoredHostSurfacePredecessorV2> {
    identifier(id)?;
    let body: serde_json::Value = session.need(ctx, "artifact", id).await?;
    match body
        .get("schema_version")
        .and_then(serde_json::Value::as_str)
    {
        Some(HOST_SURFACE_RECORD_SCHEMA_V2) => Ok(StoredHostSurfacePredecessorV2::Current(
            Box::new(validate_host_surface_v2_live_in_session(session, ctx, id).await?),
        )),
        Some(HOST_SURFACE_RECORD_SCHEMA) => {
            let record: HostSurfaceRecord = serde_json::from_value(body)
                .map_err(|_| Error::Invalid("invalid legacy predecessor".into()))?;
            if record.id != id || record.manifest_digest != fingerprint(&record.manifest)? {
                return Err(Error::Conflict(
                    "legacy predecessor identity differs".into(),
                ));
            }
            record
                .manifest
                .validate_frozen_v1_against_extraction(&record.extracted)?;
            require_body_witness(session, ctx, "artifact", id, &record, Role::Admin).await?;
            Ok(StoredHostSurfacePredecessorV2::Legacy(Box::new(record)))
        }
        _ => Err(Error::Invalid("unsupported predecessor schema".into())),
    }
}

fn baseline_projection(snapshot: &SystemSnapshot) -> RunProjection {
    RunProjection {
        bundle_digest: String::new(),
        instructions: Vec::new(),
        tools: snapshot.tools.clone(),
    }
}

fn validate_prepare_request(request: &PrepareRunRequest) -> Result<()> {
    identifier(&request.run_id)?;
    identifier(&request.profile_id)?;
    identifier(&request.host_surface_id)?;
    validate_digest(&request.task_input_digest, "task input digest")?;
    if request.system_snapshot.profile_id != request.profile_id {
        return Err(Error::Conflict("system snapshot profile mismatch".into()));
    }
    Ok(())
}

fn validate_digest(value: &str, name: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(Error::Invalid(format!(
            "{name}: expected lowercase sha256 digest"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::streaming_evaluator::{
        CostEvidenceScope, DependencyEvidenceStatus, EvaluationEvidenceScope,
        VerifiedFormalReportView,
    };
    use evo_core::evaluation::ProfileKind;

    #[test]
    fn pointer_cas_is_bounded_and_detects_competition() {
        let mut pointer = PersistentProfilePointer {
            id: "profile-pointer-p1".into(),
            schema_version: PROFILE_POINTER_SCHEMA.into(),
            profile_id: "p1".into(),
            active_release_id: None,
            active_bundle_digest: None,
            epoch: 0,
        };
        cas_pointer(&mut pointer, 0, None, "release-a".into(), "a".repeat(64)).unwrap();
        assert!(cas_pointer(&mut pointer, 0, None, "release-b".into(), "b".repeat(64),).is_err());
    }

    #[tokio::test]
    async fn sqlite_pointer_cas_has_exactly_one_winner() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("cas.sqlite3")).await.unwrap();
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        let left_store = store.clone();
        let right_store = store.clone();
        let left_admin = admin.clone();
        let right_admin = admin.clone();
        let left = async move {
            let mut session = left_store.session().await?;
            // Component CAS: the same production read/compare/put+witness
            // primitives and one real Session, without formal registration.
            let mut pointer = load_pointer_content(&mut session, &left_admin, "p1").await?;
            cas_pointer(&mut pointer, 0, None, "release-left".into(), "a".repeat(64))?;
            write_pointer_content(&mut session, &left_admin, &pointer).await?;
            session.commit().await?;
            Ok::<_, Error>(pointer)
        };
        let right = async move {
            let mut session = right_store.session().await?;
            // Component CAS: the same production read/compare/put+witness
            // primitives and one real Session, without formal registration.
            let mut pointer = load_pointer_content(&mut session, &right_admin, "p1").await?;
            cas_pointer(
                &mut pointer,
                0,
                None,
                "release-right".into(),
                "b".repeat(64),
            )?;
            write_pointer_content(&mut session, &right_admin, &pointer).await?;
            session.commit().await?;
            Ok::<_, Error>(pointer)
        };
        let (left, right) = tokio::join!(left, right);
        assert_eq!(usize::from(left.is_ok()) + usize::from(right.is_ok()), 1);
        let mut session = store.session().await.unwrap();
        let pointer = load_pointer_content(&mut session, &admin, "p1")
            .await
            .unwrap();
        session.commit().await.unwrap();
        assert_eq!(pointer.epoch, 1);
    }

    #[test]
    fn early_report_cannot_promote_even_with_an_improved_verdict_field() {
        let bundle = ResolvedBundle {
            schema_version: "rsia.resolved_bundle.v2".into(),
            profile_id: "p1".into(),
            parent_digest: "b".repeat(64),
            baseline_digest: "c".repeat(64),
            skill: evo_core::contract::SkillSnapshot::empty(),
            improver: evo_core::Strategy::default(),
            origins: vec![],
            digest: "d".repeat(64),
        };
        let candidate = ReleaseCandidateRecord {
            id: "candidate-1".into(),
            schema_version: RELEASE_CANDIDATE_SCHEMA.into(),
            bundle,
            bundle_digest: "d".repeat(64),
            environment_digest: "e".repeat(64),
            profile_id: "p1".into(),
            parent_digest: "b".repeat(64),
            proposer_actor: "proposer".into(),
            sources: vec![],
            revoke_watermark: 1,
        };
        let view = VerifiedFormalReportView {
            report_id: "report-1".into(),
            report_digest: "f".repeat(64),
            variant: VerifiedReportVariant::EarlyStopped,
            verdict: Some(Verdict::Improved),
            ticket_id: "ticket-1".into(),
            ticket_digest: "1".repeat(64),
            v1_plan_snapshot_digest: "2".repeat(64),
            formal_plan_digest: "3".repeat(64),
            manifest_digest: "4".repeat(64),
            candidate_digest: candidate.id.clone(),
            baseline_parent_digest: candidate.parent_digest.clone(),
            candidate_bundle_digest: candidate.bundle_digest.clone(),
            baseline_bundle_digest: "5".repeat(64),
            environment_digest: candidate.environment_digest.clone(),
            profile: ProfileKind::QualityGain,
            proposer_actor: candidate.proposer_actor.clone(),
            evaluator_actor: "evaluator".into(),
            approver_actor: "approver".into(),
            anchor_evidence_digest: Some("6".repeat(64)),
            resource_evidence_digest: Some("7".repeat(64)),
            anchor_status: AnchorEvidenceStatus::CompletePassedStoredClosure,
            evidence_scope: EvaluationEvidenceScope::ProgramFixture,
            cost_evidence_scope: Some(CostEvidenceScope::TicketExecutionOnly),
            revoke_watermark: Some((1, "8".repeat(64))),
            dependency_status: DependencyEvidenceStatus::NamespaceWatermarkOnly,
            promotion_eligible: true,
            ineligibility_reasons: vec![],
        };
        let approver = Context::new("n", "approver", Role::Admin).unwrap();
        let host = Context::new("n", "host", Role::Host).unwrap();
        assert!(validate_approval_actor(&approver, &candidate, &view).is_ok());
        assert!(validate_approval_actor(&host, &candidate, &view).is_err());
        let release = PersistentRelease {
            id: "release-1".into(),
            schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
            candidate_id: candidate.id.clone(),
            bundle_digest: candidate.bundle_digest.clone(),
            environment_digest: candidate.environment_digest.clone(),
            profile_id: candidate.profile_id.clone(),
            parent_digest: candidate.parent_digest.clone(),
            baseline_bundle_digest: view.baseline_bundle_digest.clone(),
            report_id: view.report_id.clone(),
            report_digest: view.report_digest.clone(),
            proposer_actor: view.proposer_actor.clone(),
            evaluator_actor: view.evaluator_actor.clone(),
            approved_by: view.approver_actor.clone(),
            expected_parent_release_id: None,
            expected_pointer_epoch: 0,
            state: PersistentReleaseState::Active,
            delivery_environment_digest: None,
        };
        assert!(validate_persisted_approval_binding(&release, &candidate).is_ok());
        assert!(validate_stored_release_identity(&release, &candidate, &view).is_ok());
        assert!(validate_verified_report_identity(&candidate, &view).is_err());
        let mut with_delivery = release.clone();
        with_delivery.delivery_environment_digest = Some(evo_core::hash(b"delivery-digest-a"));
        assert!(same_release_approval_identity(&release, &release));
        assert!(same_release_approval_identity(
            &with_delivery,
            &with_delivery
        ));
        assert!(!same_release_approval_identity(&release, &with_delivery));
        let mut with_other_delivery = release.clone();
        with_other_delivery.delivery_environment_digest =
            Some(evo_core::hash(b"delivery-digest-b"));
        assert!(!same_release_approval_identity(
            &with_delivery,
            &with_other_delivery
        ));
    }

    // Activated releases against the source check that prepare runs.
    //
    // No fixture can issue a Current formal report, so these cannot go through
    // `approve_verified`/`activate`, and public prepare cannot get past the
    // report gate of `revalidate_current_release`. Candidates are compiled and
    // staged by the production writers; release rows are written by the private
    // content writer and the pointer is moved by the production CAS.
    struct Activation {
        _dir: tempfile::TempDir,
        store: Store,
        worker: Context,
        host: Context,
        admin: Context,
        request: crate::formal_authority::CompilerInputRequest,
        capabilities: HostCapabilities,
        snapshot: SystemSnapshotV3,
        sources: Vec<TypedSourceRef>,
    }

    /// Store one trusted source and return its content digest.
    async fn stored_source(store: &Store, host: &Context, id: &str) -> String {
        let body = format!("trusted trace of {id}");
        let source = crate::evidence::StoredTraceAuthority {
            schema_version: "rsia.optimization.source.v1".into(),
            record: crate::evidence::StoredRunRecord {
                id: id.into(),
                body: body.as_bytes().to_vec(),
                parent_family: format!("family-{id}"),
                task_origin: evo_core::evidence::TaskOrigin::TrustedRun,
                execution_attestation: evo_core::evidence::ExecutionAttestation::TrustedHost,
                purpose: evo_core::evidence::Purpose::Development,
            },
            trace: evo_core::optimization::OptimizationTrace {
                run_id: id.into(),
                parent_family: format!("family-{id}"),
                source_digest: evo_core::hash(body.as_bytes()),
                purpose: evo_core::evidence::Purpose::Development,
                outcome: evo_core::optimization::TraceOutcome::Success,
                diagnosis: None,
                excerpt: body.clone(),
                seed: 1,
            },
            excerpt_start: 0,
            excerpt_end: body.len(),
        };
        crate::evidence::store_trace_authority(store, host, &source)
            .await
            .unwrap();
        source.trace.source_digest
    }

    async fn activation_fixture() -> Activation {
        let capabilities = HostCapabilities {
            available: BTreeSet::new(),
            granted: BTreeSet::new(),
        };
        let snapshot = SystemSnapshotV3 {
            schema_version: evo_core::contract::SYSTEM_SNAPSHOT_SCHEMA_V3.into(),
            profile_id: "profile".into(),
            host_id: "reference-host".into(),
            host_version: "1.0.0".into(),
            model_id: "fixture-model".into(),
            tools: vec![],
            mandatory_context_digest: evo_core::hash(b"mandatory context"),
            tool_source: evo_core::model_protocol::registered_chat_wire_v1_tool_source(),
        };
        let environment = snapshot.environment_digest(&capabilities).unwrap();
        let (dir, store, worker, _, mut request) =
            crate::formal_authority::current_source_test_support::diagnostic_fixture_in(
                &environment,
            )
            .await;
        let host = Context::new(worker.namespace(), "host", Role::Host).unwrap();
        let admin = Context::new(worker.namespace(), "fixture-admin", Role::Admin).unwrap();
        let source = stored_source(&store, &host, "run-1").await;
        let mut session = store.session().await.unwrap();
        request.revoke_watermark = session
            .bump_watermark(&host, &evo_core::hash(b"initial watermark"))
            .await
            .unwrap()
            .try_into()
            .unwrap();
        session.commit().await.unwrap();
        Activation {
            _dir: dir,
            store,
            worker,
            host,
            admin,
            request,
            capabilities,
            snapshot,
            sources: vec![TypedSourceRef {
                kind: "run".into(),
                id: "run-1".into(),
                content_digest: source,
            }],
        }
    }

    impl Activation {
        async fn compile(
            &self,
            patch: &evo_core::contract::SkillPatch,
        ) -> Result<evo_core::contract::ResolvedBundleV3> {
            let mut session = self.store.session().await?;
            let bundle = crate::compiler::compile_current_in_session(
                &mut session,
                &self.worker,
                &self.request,
                patch,
                &evo_core::contract::ImproverPatch::default(),
            )
            .await?;
            session.commit().await?;
            Ok(bundle)
        }

        async fn stage(
            &self,
            id: &str,
            bundle: &evo_core::contract::ResolvedBundleV3,
        ) -> Result<CurrentReleaseCandidateRecord> {
            ReleaseStore::stage_current_bundle(
                &self.worker,
                &self.store,
                CurrentStageBundleRequest {
                    candidate_id: id.into(),
                    bundle: bundle.clone(),
                    environment_digest: self.request.environment_digest.clone(),
                    proposer_actor: self.worker.actor().into(),
                    sources: self.sources.clone(),
                    revoke_watermark: self.request.revoke_watermark,
                },
            )
            .await
        }

        /// Write a release row and point the profile at it.
        async fn activate(&self, release_id: &str, candidate: &CurrentReleaseCandidateRecord) {
            let mut session = self.store.session().await.unwrap();
            let pointer = load_pointer(&mut session, &self.admin, "profile")
                .await
                .unwrap();
            let release = PersistentRelease {
                id: release_id.into(),
                schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
                candidate_id: candidate.id.clone(),
                bundle_digest: candidate.bundle_digest.clone(),
                environment_digest: candidate.environment_digest.clone(),
                profile_id: "profile".into(),
                parent_digest: candidate.parent_digest.clone(),
                baseline_bundle_digest: "d".repeat(64),
                report_id: "report-never-issued".into(),
                report_digest: "e".repeat(64),
                proposer_actor: candidate.proposer_actor.clone(),
                evaluator_actor: "evaluator".into(),
                approved_by: self.admin.actor().into(),
                expected_parent_release_id: pointer.active_release_id.clone(),
                expected_pointer_epoch: pointer.epoch,
                state: PersistentReleaseState::Active,
                delivery_environment_digest: None,
            };
            write_release_content(&mut session, &self.admin, &release)
                .await
                .unwrap();
            cas_pointer_in_session(
                &mut session,
                &self.admin,
                "profile",
                pointer.epoch,
                pointer.active_release_id.as_deref(),
                release.id,
                release.bundle_digest,
            )
            .await
            .unwrap();
            session.commit().await.unwrap();
        }

        async fn source_check(&self, candidate: &CurrentReleaseCandidateRecord) -> Result<()> {
            let mut session = self.store.session().await?;
            let stored: ReadCandidate = session.need(&self.host, "artifact", &candidate.id).await?;
            validate_versioned_release_snapshot_source(
                &mut session,
                &self.host,
                &stored,
                &self.snapshot,
                &self.capabilities,
            )
            .await
        }

        async fn strict_check(&self, candidate: &CurrentReleaseCandidateRecord) -> Result<()> {
            let mut session = self.store.session().await?;
            crate::compiler::verify_current_bundle_in_session(
                &mut session,
                &self.worker,
                &candidate.bundle_digest,
                &candidate.environment_digest,
                candidate.revoke_watermark,
            )
            .await
            .map(|_| ())
        }

        async fn register_surface(&self) {
            let source = ReviewedHostSourceEnvelopeV1 {
                schema_version: "rsia.host_source_envelope.v1".into(),
                source_kind: "reviewed_fixture".into(),
                source_schema: "rsia.host_reviewed_declarations.v1".into(),
                extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
                original_utf8: r#"{"schema_version":"rsia.host_reviewed_declarations.v1","host":"reference-host","host_version":"1.0.0","declarations":[{"name":"model","value_type":"string","enum_values":[],"default":{"kind":"none"}}]}"#.into(),
            };
            let registration = HostSurfaceRegistrationV2 {
                adapter_version: "adapter-v1".into(),
                classifications: vec![evo_core::contract::HostSurfaceClassificationV2 {
                    name: "model".into(),
                    coverage: evo_core::contract::SurfaceCoverage::RuntimeOwned,
                    mapped_field: None,
                    consumer: None,
                    reason: "model identity stays host-owned".into(),
                    renamed_from: None,
                    test_ref: None,
                    capability: None,
                }],
                retired: vec![],
            };
            ReleaseStore::register_host_surface_from_source(
                &self.admin,
                &self.store,
                "surface",
                source,
                registration,
                None,
            )
            .await
            .unwrap();
        }

        async fn prepare(
            &self,
            run_id: &str,
            snapshot: SystemSnapshotV3,
            capabilities: HostCapabilities,
        ) -> Result<()> {
            ReleaseStore::prepare_complete_run(
                &self.host,
                &self.store,
                CompletePrepareRunRequest {
                    run_id: run_id.into(),
                    profile_id: "profile".into(),
                    system_snapshot: snapshot,
                    host_surface_id: "surface".into(),
                    host_capabilities: capabilities,
                    task_input_digest: evo_core::hash(b"task"),
                    evolution_enabled: true,
                    capability_level: CapabilityLevel::ToolOnly,
                },
            )
            .await
            .map(|_| ())
        }
    }

    fn assert_conflict<T: std::fmt::Debug>(result: Result<T>, expected: &str) {
        assert!(
            matches!(&result, Err(Error::Conflict(message)) if message == expected),
            "expected {expected:?}: {result:?}"
        );
    }

    #[tokio::test]
    async fn activated_releases_pass_the_prepare_source_check_after_activation_and_rollback() {
        let f = activation_fixture().await;
        let first_bundle = f.compile(&Default::default()).await.unwrap();
        let first = f.stage("candidate-1", &first_bundle).await.unwrap();
        f.source_check(&first).await.unwrap();

        f.activate("release-1", &first).await;
        f.source_check(&first).await.unwrap();
        // The pointer did move: the strict check no longer accepts this record.
        assert_conflict(
            f.strict_check(&first).await,
            "compiled bundle restored with stale inputs",
        );

        // A second release on the same EmptyRoot parent, built after the first.
        let second_bundle = f
            .compile(&evo_core::contract::SkillPatch {
                content: evo_core::contract::PatchOp::Set {
                    value: "second release".into(),
                },
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(second_bundle.parent_digest, first_bundle.parent_digest);
        let second = f.stage("candidate-2", &second_bundle).await.unwrap();
        f.activate("release-2", &second).await;
        // The new release is usable, and the first stays readable for its runs.
        f.source_check(&second).await.unwrap();
        f.source_check(&first).await.unwrap();

        let mut session = f.store.session().await.unwrap();
        cas_pointer_in_session(
            &mut session,
            &f.admin,
            "profile",
            2,
            Some("release-2"),
            "release-1".into(),
            first.bundle_digest.clone(),
        )
        .await
        .unwrap();
        session.commit().await.unwrap();
        f.source_check(&first).await.unwrap();
        f.store.close().await;
    }

    // Reading a frozen run revalidates its release, report included.
    #[tokio::test]
    async fn frozen_run_read_refuses_a_release_without_a_report() {
        let f = activation_fixture().await;
        f.register_surface().await;
        let bundle = f.compile(&Default::default()).await.unwrap();
        let candidate = f.stage("candidate-1", &bundle).await.unwrap();
        f.prepare("baseline-run", f.snapshot.clone(), f.capabilities.clone())
            .await
            .unwrap();
        f.activate("release-1", &candidate).await;

        // Public prepare cannot freeze a run under this release, so the run it
        // would have frozen is derived from the baseline run by hand.
        let mut session = f.store.session().await.unwrap();
        let baseline = load_run_original_in_session(&mut session, &f.host, "baseline-run")
            .await
            .unwrap()
            .unwrap();
        let stored: ReadCandidate = session
            .need(&f.host, "artifact", &candidate.id)
            .await
            .unwrap();
        let surface: HostSurfaceRecordV2 = session
            .need(&f.host, "artifact", &baseline.host_surface_id)
            .await
            .unwrap();
        let mut run = baseline.current_v3().unwrap().clone();
        run.run_id = "release-run".into();
        run.id = run_snapshot_storage_id(&run.run_id, true);
        run.release_id = Some("release-1".into());
        run.bundle_digest = Some(candidate.bundle_digest.clone());
        run.pointer_epoch = 1;
        run.projection = project_read_run_surface(
            &surface,
            &run.host_capabilities,
            &stored.bundle,
            &baseline.system_snapshot,
            run.capability_level,
        )
        .unwrap();
        run.request_material.instructions = run.projection.instructions.clone();
        run.request_material.tools = run.projection.tools.clone();
        run.request_digest = complete_applied_request_digest(
            &run.request_material,
            &run.environment_digest,
            &run.host_surface_digest,
            &run.host_capabilities,
        )
        .unwrap();
        let id = run.id.clone();
        let record =
            LoadedRunApplicationSnapshot::from_wire(RunApplicationWire::Complete(run)).unwrap();
        session
            .put(&f.host, "artifact", &id, f.host.actor(), &record)
            .await
            .unwrap();
        crate::formal_authority::attest_content(&mut session, &f.host, "artifact", &id, &record)
            .await
            .unwrap();
        session.commit().await.unwrap();

        let mut session = f.store.session().await.unwrap();
        let release: PersistentRelease =
            session.need(&f.host, "release", "release-1").await.unwrap();
        let expected = revalidate_current_release(&mut session, &f.host, &release)
            .await
            .unwrap_err();
        drop(session);
        let read = ReleaseStore::read_run_snapshot(&f.host, &f.store, "release-run").await;
        assert_eq!(
            read.map(|run| run.run_id.clone())
                .map_err(|error| format!("{error:?}")),
            Err(format!("{expected:?}"))
        );
        f.store.close().await;
    }

    #[tokio::test]
    async fn moved_pointer_still_refuses_recompiling_staging_and_strict_verification() {
        let f = activation_fixture().await;
        let bundle = f.compile(&Default::default()).await.unwrap();
        let candidate = f.stage("candidate-1", &bundle).await.unwrap();
        // Positive controls: all three accept while the pointer has not moved.
        f.compile(&Default::default()).await.unwrap();
        f.stage("candidate-before", &bundle).await.unwrap();
        f.strict_check(&candidate).await.unwrap();

        f.activate("release-1", &candidate).await;
        assert_conflict(
            f.compile(&Default::default()).await,
            "compiled bundle identity reused",
        );
        assert_conflict(
            f.stage("candidate-after", &bundle).await,
            "compiled bundle identity reused",
        );
        // Candidate hand-off and the development runner use this strict check.
        assert_conflict(
            f.strict_check(&candidate).await,
            "compiled bundle restored with stale inputs",
        );
        f.store.close().await;
    }

    #[tokio::test]
    async fn prepare_refuses_an_activated_release_whose_source_was_revoked() {
        let f = activation_fixture().await;
        f.register_surface().await;
        let bundle = f.compile(&Default::default()).await.unwrap();
        let candidate = f.stage("candidate-1", &bundle).await.unwrap();
        f.activate("release-1", &candidate).await;
        // Control: with live sources, prepare gets as far as the report, which
        // this fixture does not have.
        let before = f
            .prepare("run-before", f.snapshot.clone(), f.capabilities.clone())
            .await;
        assert!(matches!(before, Err(Error::NotFound)), "{before:?}");

        evo_storage::lifecycle::LifecycleStore::begin_revoke(
            &f.admin,
            &f.store,
            evo_storage::lifecycle::TypedObjectRef {
                kind: "run".into(),
                id: "run-1".into(),
            },
            "source revoked after activation",
            100,
        )
        .await
        .unwrap();
        assert_conflict(
            f.prepare("run-after", f.snapshot.clone(), f.capabilities.clone())
                .await,
            "source revoke watermark changed",
        );
        f.store.close().await;
    }

    #[tokio::test]
    async fn prepare_refuses_an_activated_release_for_a_different_environment() {
        let f = activation_fixture().await;
        f.register_surface().await;
        let bundle = f.compile(&Default::default()).await.unwrap();
        let candidate = f.stage("candidate-1", &bundle).await.unwrap();
        f.activate("release-1", &candidate).await;

        let mut other_model = f.snapshot.clone();
        other_model.model_id = "other-model".into();
        let mut other_tool_source = f.snapshot.clone();
        other_tool_source.tool_source = evo_core::contract::ToolSourceV1 {
            schema_version: evo_core::contract::TOOL_SOURCE_SCHEMA.into(),
            domain: "mcp_protocol".into(),
            producer_id: "rmcp.ToolRouter.list_all".into(),
            producer_version: "rmcp-3.3.0".into(),
            definitions: serde_json::from_str(include_str!(
                "../tests/fixtures/ag168-actual-mcp-descriptors.json"
            ))
            .unwrap(),
        };
        other_tool_source.tools = other_tool_source.tool_source.names().unwrap();
        let mut other_capabilities = f.capabilities.clone();
        other_capabilities.available.insert("fs_read".into());
        for (run_id, snapshot, capabilities) in [
            ("run-model", other_model, f.capabilities.clone()),
            ("run-tool-source", other_tool_source, f.capabilities.clone()),
            ("run-capabilities", f.snapshot.clone(), other_capabilities),
        ] {
            assert_conflict(
                f.prepare(run_id, snapshot, capabilities).await,
                "active release is incompatible",
            );
        }
        f.store.close().await;
    }

    // The closure read below starts at the staged candidate, the root the
    // report issuer reads. No issued authority exists in these tests.
    async fn candidate_closure(
        f: &Activation,
        candidate: &CurrentReleaseCandidateRecord,
    ) -> (
        Vec<(String, String)>,
        crate::formal_authority::TypedContentClosure,
    ) {
        let roots = vec![("artifact".to_string(), candidate.id.clone())];
        let mut session = f.store.session().await.unwrap();
        let closure = crate::formal_authority::read_typed_closure(&mut session, &f.worker, &roots)
            .await
            .unwrap();
        (roots, closure)
    }

    fn change_first_digest(value: &mut serde_json::Value) -> bool {
        match value {
            serde_json::Value::String(text)
                if text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()) =>
            {
                let first = if text.starts_with('0') { "1" } else { "0" };
                text.replace_range(..1, first);
                true
            }
            serde_json::Value::Array(items) => items.iter_mut().any(change_first_digest),
            serde_json::Value::Object(map) => map.values_mut().any(change_first_digest),
            _ => false,
        }
    }

    #[tokio::test]
    async fn source_check_refuses_a_binding_field_edited_without_a_new_seal() {
        let f = activation_fixture().await;
        let bundle = f.compile(&Default::default()).await.unwrap();
        let candidate = f.stage("candidate-1", &bundle).await.unwrap();
        f.activate("release-1", &candidate).await;
        f.source_check(&candidate).await.unwrap();

        let record_id = format!("formal-bundle-{}", candidate.bundle_digest);
        let mut session = f.store.session().await.unwrap();
        let mut record: serde_json::Value = session
            .need(&f.worker, "artifact", &record_id)
            .await
            .unwrap();
        record["binding"]["live_profile_pointer_digest"] = "a".repeat(64).into();
        session
            .put(&f.worker, "artifact", &record_id, f.worker.actor(), &record)
            .await
            .unwrap();
        session.commit().await.unwrap();
        assert_conflict(
            f.source_check(&candidate).await,
            "authenticated original P/B/input seal differs",
        );
        f.store.close().await;
    }

    #[tokio::test]
    async fn candidate_closure_covers_the_bundle_binding_and_refuses_a_rewritten_node() {
        let f = activation_fixture().await;
        let bundle = f.compile(&Default::default()).await.unwrap();
        let candidate = f.stage("candidate-1", &bundle).await.unwrap();
        let (roots, recorded) = candidate_closure(&f, &candidate).await;
        let record_id = format!("formal-bundle-{}", candidate.bundle_digest);
        let mut session = f.store.session().await.unwrap();
        let record: serde_json::Value = session
            .need(&f.worker, "artifact", &record_id)
            .await
            .unwrap();
        drop(session);
        let all = serde_json::to_value(&recorded).unwrap();
        for part in ["nodes", "edges"] {
            let bound = record["binding"]["closure"][part].as_array().unwrap();
            assert!(!bound.is_empty());
            for item in bound {
                assert!(all[part].as_array().unwrap().contains(item), "{item}");
            }
        }
        assert!(recorded.nodes.iter().any(|node| node.id == record_id));

        for node in &recorded.nodes {
            let mut session = f.store.session().await.unwrap();
            let mut body: serde_json::Value =
                session.need(&f.worker, &node.kind, &node.id).await.unwrap();
            assert!(change_first_digest(&mut body), "{}", node.id);
            let owner = session
                .object_row(&f.worker, &node.kind, &node.id)
                .await
                .unwrap()
                .unwrap()
                .owner;
            let rewritten = session
                .put(&f.admin, &node.kind, &node.id, &owner, &body)
                .await;
            if node.kind == "formal_parent" {
                // The store itself refuses to overwrite a parent selection.
                assert!(rewritten.is_err(), "{}", node.id);
                continue;
            }
            rewritten.unwrap();
            crate::formal_authority::write_content_witness(
                &mut session,
                &f.admin,
                &node.kind,
                &node.id,
                &body,
            )
            .await
            .unwrap();
            let verified = crate::formal_authority::verify_typed_closure(
                &mut session,
                &f.host,
                &roots,
                &recorded,
            )
            .await;
            assert!(verified.is_err(), "{} {}", node.kind, node.id);
        }
        f.store.close().await;
    }

    #[tokio::test]
    async fn candidate_closure_refuses_a_new_outgoing_edge_but_not_an_incoming_one() {
        let f = activation_fixture().await;
        let bundle = f.compile(&Default::default()).await.unwrap();
        let candidate = f.stage("candidate-1", &bundle).await.unwrap();
        let (roots, recorded) = candidate_closure(&f, &candidate).await;
        // A readable record outside the closure, so that only the comparison
        // with the recorded closure can refuse the edge to it.
        stored_source(&f.store, &f.host, "run-outside").await;
        let extra = serde_json::json!({"schema_version": "rsia.profile_pointer.v1"});

        for node in &recorded.nodes {
            // Sessions are dropped uncommitted, so each case starts clean.
            let mut session = f.store.session().await.unwrap();
            session
                .put(&f.admin, "artifact", "extra", f.admin.actor(), &extra)
                .await
                .unwrap();
            session
                .put_edge(&f.admin, "artifact", "extra", &node.kind, &node.id)
                .await
                .unwrap();
            crate::formal_authority::verify_typed_closure(&mut session, &f.host, &roots, &recorded)
                .await
                .unwrap();
            session
                .put_edge(&f.admin, &node.kind, &node.id, "run", "run-outside")
                .await
                .unwrap();
            crate::formal_authority::read_typed_closure(&mut session, &f.host, &roots)
                .await
                .unwrap();
            let verified = crate::formal_authority::verify_typed_closure(
                &mut session,
                &f.host,
                &roots,
                &recorded,
            )
            .await;
            assert!(verified.is_err(), "{} {}", node.kind, node.id);
        }
        f.store.close().await;
    }

    #[tokio::test]
    async fn pointer_move_changes_only_the_pointer_digest_and_the_binding_seal() {
        let f = activation_fixture().await;
        let bundle = f.compile(&Default::default()).await.unwrap();
        let candidate = f.stage("candidate-1", &bundle).await.unwrap();
        let (roots, recorded) = candidate_closure(&f, &candidate).await;
        f.activate("release-1", &candidate).await;

        let mut session = f.store.session().await.unwrap();
        let record: serde_json::Value = session
            .need(
                &f.worker,
                "artifact",
                &format!("formal-bundle-{}", candidate.bundle_digest),
            )
            .await
            .unwrap();
        let live = crate::formal_authority::resolve_current_bundle_in_session(
            &mut session,
            &f.worker,
            &bundle,
            &candidate.environment_digest,
            candidate.revoke_watermark,
            evo_core::evidence::Purpose::Development,
        )
        .await
        .unwrap();
        let live = serde_json::to_value(live.binding()).unwrap();
        let changed: Vec<_> = live
            .as_object()
            .unwrap()
            .iter()
            .filter(|(key, value)| record["binding"][key.as_str()] != **value)
            .map(|(key, _)| key.as_str())
            .collect();
        assert_eq!(changed, ["binding_digest", "live_profile_pointer_digest"]);
        crate::formal_authority::verify_typed_closure(&mut session, &f.host, &roots, &recorded)
            .await
            .unwrap();
        drop(session);
        f.store.close().await;
    }

    #[tokio::test]
    async fn repeated_approval_cannot_regress_active_release_state() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("approval.sqlite3"))
            .await
            .unwrap();
        let admin = Context::new("n", "approver", Role::Admin).unwrap();
        let existing = PersistentRelease {
            id: "release-1".into(),
            schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
            candidate_id: "candidate-1".into(),
            bundle_digest: "a".repeat(64),
            environment_digest: "b".repeat(64),
            profile_id: "p1".into(),
            parent_digest: "c".repeat(64),
            baseline_bundle_digest: "d".repeat(64),
            report_id: "report-1".into(),
            report_digest: "e".repeat(64),
            proposer_actor: "proposer".into(),
            evaluator_actor: "evaluator".into(),
            approved_by: "approver".into(),
            expected_parent_release_id: None,
            expected_pointer_epoch: 0,
            state: PersistentReleaseState::Active,
            delivery_environment_digest: None,
        };
        let mut session = store.session().await.unwrap();
        // This fixture exercises the actual private content/idempotence primitives,
        // not the formal writer or a formal P issuer.
        write_release_content(&mut session, &admin, &existing)
            .await
            .unwrap();
        session.commit().await.unwrap();

        let mut proposed = existing.clone();
        proposed.state = PersistentReleaseState::Approved;
        proposed.expected_parent_release_id = Some("new-current-parent".into());
        proposed.expected_pointer_epoch = 99;
        let mut session = store.session().await.unwrap();
        let returned = existing_release_approval_content(&mut session, &admin, &proposed)
            .await
            .unwrap()
            .unwrap();
        session.commit().await.unwrap();
        assert_eq!(returned.state, PersistentReleaseState::Active);
        assert_eq!(returned.expected_pointer_epoch, 0);

        let mut conflicting = existing.clone();
        conflicting.report_digest = "f".repeat(64);
        let mut session = store.session().await.unwrap();
        assert!(
            existing_release_approval_content(&mut session, &admin, &conflicting)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn authorized_state_writes_keep_latest_witness_and_reject_old_body_replay() {
        // A component test of the actual production Admin content writer. No candidate, report or
        // formal_parent is created, and this record cannot confer ordinary P.
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state-witness.sqlite3"))
            .await
            .unwrap();
        let admin = Context::new("n", "approver", Role::Admin).unwrap();
        let worker = Context::new("n", "worker", Role::Worker).unwrap();
        let mut current = PersistentRelease {
            id: "component-release".into(),
            schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
            candidate_id: "absent-candidate".into(),
            bundle_digest: "a".repeat(64),
            environment_digest: "b".repeat(64),
            profile_id: "p".into(),
            parent_digest: "c".repeat(64),
            baseline_bundle_digest: "d".repeat(64),
            report_id: "absent-report".into(),
            report_digest: "e".repeat(64),
            proposer_actor: "proposer".into(),
            evaluator_actor: "evaluator".into(),
            approved_by: "approver".into(),
            expected_parent_release_id: None,
            expected_pointer_epoch: 0,
            state: PersistentReleaseState::Approved,
            delivery_environment_digest: None,
        };
        let mut prior = None;
        for state in [
            PersistentReleaseState::Approved,
            PersistentReleaseState::Canary,
            PersistentReleaseState::Active,
            PersistentReleaseState::Superseded,
            PersistentReleaseState::RolledBack,
            PersistentReleaseState::Active,
        ] {
            current.state = state;
            let mut session = store.session().await.unwrap();
            write_release_content(&mut session, &admin, &current)
                .await
                .unwrap();
            require_body_content_witness(
                &mut session,
                &worker,
                "release",
                &current.id,
                &current,
                Role::Admin,
            )
            .await
            .unwrap();
            assert!(
                session
                    .get::<serde_json::Value>(&worker, "formal_parent", &current.bundle_digest)
                    .await
                    .unwrap()
                    .is_none()
            );
            session.commit().await.unwrap();
            if let Some(old) = &prior {
                let mut session = store.session().await.unwrap();
                session
                    .put(&worker, "release", &current.id, "approver", old)
                    .await
                    .unwrap();
                let operation = format!(
                    "formal.admin.content.v1.{}",
                    fingerprint(&("n", "release", &current.id)).unwrap()
                );
                let entity = fingerprint(&(
                    "n",
                    "release",
                    &current.id,
                    crate::formal_authority::content_digest(old).unwrap(),
                ))
                .unwrap();
                session.audit(&worker, &operation, &entity).await.unwrap();
                assert!(
                    require_body_content_witness(
                        &mut session,
                        &worker,
                        "release",
                        &current.id,
                        old,
                        Role::Admin
                    )
                    .await
                    .is_err()
                );
                session
                    .put(&worker, "release", &current.id, "worker", &current)
                    .await
                    .unwrap();
                require_body_content_witness(
                    &mut session,
                    &worker,
                    "release",
                    &current.id,
                    &current,
                    Role::Admin,
                )
                .await
                .unwrap();
                session.commit().await.unwrap();
            }
            prior = Some(current.clone());
        }
        let mut session = store.session().await.unwrap();
        assert!(
            write_release_content(&mut session, &worker, &current)
                .await
                .is_err()
        );
        drop(session);
        store.close().await;
    }

    #[tokio::test]
    async fn content_primitives_never_authorize_formal_writes_and_missing_inputs_leave_no_side_effects()
     {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("formal-guard.sqlite3"))
            .await
            .unwrap();
        let admin = Context::new("n", "approver", Role::Admin).unwrap();
        let worker = Context::new("n", "worker", Role::Worker).unwrap();
        let component = PersistentRelease {
            id: "component-only".into(),
            schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
            candidate_id: "missing-candidate".into(),
            bundle_digest: "a".repeat(64),
            environment_digest: "b".repeat(64),
            profile_id: "unregistered-profile".into(),
            parent_digest: "c".repeat(64),
            baseline_bundle_digest: "d".repeat(64),
            report_id: "missing-report".into(),
            report_digest: "e".repeat(64),
            proposer_actor: "worker".into(),
            evaluator_actor: "evaluator".into(),
            approved_by: "approver".into(),
            expected_parent_release_id: None,
            expected_pointer_epoch: 0,
            state: PersistentReleaseState::Approved,
            delivery_environment_digest: None,
        };
        let mut session = store.session().await.unwrap();
        write_release_content(&mut session, &admin, &component)
            .await
            .unwrap();
        session.commit().await.unwrap();

        // A real Admin content witness is insufficient for any formal consumer.
        assert!(matches!(
            ReleaseStore::approve_verified(
                &admin,
                &store,
                &component.candidate_id,
                &component.report_id
            )
            .await,
            Err(Error::NotFound)
        ));
        assert!(matches!(
            ReleaseStore::advance_canary(&admin, &store, &component.id).await,
            Err(Error::NotFound)
        ));
        let mut changed = component.clone();
        changed.state = PersistentReleaseState::Canary;
        let mut session = store.session().await.unwrap();
        assert!(matches!(
            write_release_state(&mut session, &admin, &changed).await,
            Err(Error::NotFound)
        ));
        // Deliberately commit after the rejected call: no changed business body
        // or new content witness was written before the missing-candidate gate.
        session.commit().await.unwrap();
        let mut session = store.session().await.unwrap();
        let kept: PersistentRelease = session
            .need(&admin, "release", &component.id)
            .await
            .unwrap();
        assert_eq!(
            fingerprint(&kept).unwrap(),
            fingerprint(&component).unwrap()
        );
        require_body_content_witness(
            &mut session,
            &worker,
            "release",
            &component.id,
            &component,
            Role::Admin,
        )
        .await
        .unwrap();
        assert!(
            require_body_content_witness(
                &mut session,
                &worker,
                "release",
                &changed.id,
                &changed,
                Role::Admin
            )
            .await
            .is_err()
        );
        assert!(matches!(
            put_release_approval_idempotent(&mut session, &admin, component.clone()).await,
            Err(Error::NotFound)
        ));
        assert!(matches!(
            revalidate_release(&mut session, &admin, &component).await,
            Err(Error::NotFound)
        ));
        session.commit().await.unwrap();

        let mut session = store.session().await.unwrap();
        assert!(matches!(
            cas_pointer_in_session(
                &mut session,
                &admin,
                &component.profile_id,
                0,
                None,
                component.id.clone(),
                component.bundle_digest.clone()
            )
            .await,
            Err(Error::NotFound)
        ));
        // Missing registered profile/opaque authority cannot leak a pointer,
        // even when the caller commits the failed operation's Session.
        session.commit().await.unwrap();
        let mut session = store.session().await.unwrap();
        let pointer_id = format!("profile-pointer-{}", component.profile_id);
        assert!(
            session
                .get::<serde_json::Value>(&admin, "pointer", &pointer_id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            session
                .get::<serde_json::Value>(&admin, "formal_parent", &component.bundle_digest)
                .await
                .unwrap()
                .is_none()
        );
        let mut attempted_pointer =
            load_pointer_content(&mut session, &admin, &component.profile_id)
                .await
                .unwrap();
        cas_pointer(
            &mut attempted_pointer,
            0,
            None,
            component.id.clone(),
            component.bundle_digest.clone(),
        )
        .unwrap();
        assert!(
            require_body_content_witness(
                &mut session,
                &admin,
                "pointer",
                &pointer_id,
                &attempted_pointer,
                Role::Admin
            )
            .await
            .is_err()
        );
        session.commit().await.unwrap();
        store.close().await;
    }

    #[tokio::test]
    async fn write_release_state_syncs_candidate_projection_transitions() {
        let f = activation_fixture().await;
        let bundle = f.compile(&Default::default()).await.unwrap();
        let candidate = f.stage("cand-proj-sync", &bundle).await.unwrap();
        let db_path = std::fs::read_dir(f._dir.path())
            .unwrap()
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .find(|path| path.extension().and_then(|s| s.to_str()) == Some("sqlite3"))
            .unwrap();
        let namespace = f.worker.namespace().to_owned();

        let state_of = || {
            let db_path = db_path.clone();
            let namespace = namespace.clone();
            let candidate_id = candidate.id.clone();
            async move {
                use evo_storage::sqlx::{Connection, SqliteConnection};
                let mut conn =
                    SqliteConnection::connect(&format!("sqlite://{}", db_path.display()))
                        .await
                        .unwrap();
                let state: String = evo_storage::sqlx::query_scalar(
                    "SELECT state FROM view_candidate_index WHERE namespace=? AND candidate_id=?",
                )
                .bind(&namespace)
                .bind(&candidate_id)
                .fetch_one(&mut conn)
                .await
                .unwrap();
                state
            }
        };
        assert_eq!(state_of().await, "pending");

        let mut release = PersistentRelease {
            id: "release-proj-sync".into(),
            schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
            candidate_id: candidate.id.clone(),
            bundle_digest: candidate.bundle_digest.clone(),
            environment_digest: candidate.environment_digest.clone(),
            profile_id: candidate.profile_id.clone(),
            parent_digest: candidate.parent_digest.clone(),
            baseline_bundle_digest: "d".repeat(64),
            report_id: "report-proj-sync".into(),
            report_digest: "e".repeat(64),
            proposer_actor: candidate.proposer_actor.clone(),
            evaluator_actor: "evaluator".into(),
            approved_by: f.admin.actor().into(),
            expected_parent_release_id: None,
            expected_pointer_epoch: 0,
            state: PersistentReleaseState::Approved,
            delivery_environment_digest: None,
        };
        for (rel_state, expected_cand_state) in [
            (PersistentReleaseState::Approved, "approved"),
            (PersistentReleaseState::Canary, "approved"),
            (PersistentReleaseState::Active, "approved"),
            (PersistentReleaseState::Superseded, "superseded"),
            (PersistentReleaseState::Active, "approved"),
            (PersistentReleaseState::RolledBack, "superseded"),
        ] {
            release.state = rel_state;
            let mut session = f.store.session().await.unwrap();
            write_release_content(&mut session, &f.admin, &release)
                .await
                .unwrap();
            session.commit().await.unwrap();
            assert_eq!(state_of().await, expected_cand_state);
        }

        // Uncommitted write_release_content rolls back view_candidate_index atomically.
        release.state = PersistentReleaseState::Active;
        {
            let mut session = f.store.session().await.unwrap();
            write_release_content(&mut session, &f.admin, &release)
                .await
                .unwrap();
            drop(session);
        }
        assert_eq!(state_of().await, "superseded");
        f.store.close().await;
    }
}

pub const RELEASE_CANDIDATE_SCHEMA_V2: &str = "rsia.release_candidate.v2";
pub const STORED_BINDING_SCHEMA_V2: &str = "rsia.persisted_compiler_binding.v2";
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum StageRequestWire {
    Current(CurrentStageBundleRequest),
    Legacy(StageBundleRequest),
}
impl CurrentStageBundleRequest {
    pub(crate) fn candidate(&self) -> Result<CurrentReleaseCandidateRecord> {
        Ok(CurrentReleaseCandidateRecord {
            id: self.candidate_id.clone(),
            schema_version: RELEASE_CANDIDATE_SCHEMA_V2.into(),
            bundle: self.bundle.clone(),
            bundle_digest: self.bundle.digest.clone(),
            environment_digest: self.environment_digest.clone(),
            profile_id: self.bundle.profile_id.clone(),
            parent_digest: self.bundle.parent_digest.clone(),
            proposer_actor: self.proposer_actor.clone(),
            sources: canonical_sources(self.sources.clone())?,
            revoke_watermark: self.revoke_watermark,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentStageBundleRequest {
    pub candidate_id: String,
    pub bundle: evo_core::contract::ResolvedBundleV3,
    pub environment_digest: String,
    pub proposer_actor: String,
    pub sources: Vec<TypedSourceRef>,
    pub revoke_watermark: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentReleaseCandidateRecord {
    pub id: String,
    pub schema_version: String,
    pub bundle: evo_core::contract::ResolvedBundleV3,
    pub bundle_digest: String,
    pub environment_digest: String,
    pub profile_id: String,
    pub parent_digest: String,
    pub proposer_actor: String,
    pub sources: Vec<TypedSourceRef>,
    pub revoke_watermark: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CurrentPersistedCompilerBinding {
    pub id: String,
    pub schema_version: String,
    pub candidate_id: String,
    pub binding: crate::formal_authority::CurrentFormalCompilerInputBinding,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum ReadCandidateWire {
    Current(CurrentReleaseCandidateRecord),
    Legacy(ReleaseCandidateRecord),
}
/// Immutable view only; it has no Serialize or authority constructor.
#[derive(Debug, Clone)]
pub struct ReadCandidateView {
    pub id: String,
    pub schema_version: String,
    pub bundle: crate::compiler::ReadBundle,
    pub bundle_digest: String,
    pub environment_digest: String,
    pub profile_id: String,
    pub parent_digest: String,
    pub proposer_actor: String,
    pub sources: Vec<TypedSourceRef>,
    pub revoke_watermark: u64,
}
#[derive(Debug, Clone)]
pub struct ReadCandidate {
    wire: Box<ReadCandidateWire>,
    view: Box<ReadCandidateView>,
}
impl ReadCandidate {
    fn from_wire(wire: ReadCandidateWire) -> Result<Self> {
        let view = match &wire {
            ReadCandidateWire::Current(record) => {
                if record.schema_version != RELEASE_CANDIDATE_SCHEMA_V2 {
                    return Err(Error::Invalid(
                        "unsupported current ReadCandidate schema".into(),
                    ));
                }
                ReadCandidateView {
                    id: record.id.clone(),
                    schema_version: record.schema_version.clone(),
                    bundle: crate::compiler::ReadBundle::from_current(record.bundle.clone())?,
                    bundle_digest: record.bundle_digest.clone(),
                    environment_digest: record.environment_digest.clone(),
                    profile_id: record.profile_id.clone(),
                    parent_digest: record.parent_digest.clone(),
                    proposer_actor: record.proposer_actor.clone(),
                    sources: record.sources.clone(),
                    revoke_watermark: record.revoke_watermark,
                }
            }
            ReadCandidateWire::Legacy(record) => {
                if record.schema_version != RELEASE_CANDIDATE_SCHEMA {
                    return Err(Error::Invalid(
                        "unsupported legacy ReadCandidate schema".into(),
                    ));
                }
                ReadCandidateView {
                    id: record.id.clone(),
                    schema_version: record.schema_version.clone(),
                    bundle: crate::compiler::ReadBundle::from_legacy(record.bundle.clone())?,
                    bundle_digest: record.bundle_digest.clone(),
                    environment_digest: record.environment_digest.clone(),
                    profile_id: record.profile_id.clone(),
                    parent_digest: record.parent_digest.clone(),
                    proposer_actor: record.proposer_actor.clone(),
                    sources: record.sources.clone(),
                    revoke_watermark: record.revoke_watermark,
                }
            }
        };
        let value = Self {
            wire: Box::new(wire),
            view: Box::new(view),
        };

        Ok(value)
    }
    pub(crate) fn from_current(record: CurrentReleaseCandidateRecord) -> Result<Self> {
        Self::from_wire(ReadCandidateWire::Current(record))
    }
    pub(crate) fn is_current(&self) -> bool {
        matches!(self.wire.as_ref(), ReadCandidateWire::Current(_))
    }

    pub(crate) fn edit_manifest_digest(&self) -> Result<String> {
        evo_storage::projection::candidate_edit_manifest_digest(
            &self.bundle.schema_version,
            &self.bundle.parent_digest,
            &self.bundle.origins,
            &self.bundle.skill,
            &self.bundle.improver,
            None,
        )
    }

    pub(crate) fn validate_content(&self) -> Result<()> {
        identifier(&self.id)?;
        identifier(&self.profile_id)?;
        identifier(&self.proposer_actor)?;
        validate_digest(&self.environment_digest, "environment_digest")?;
        validate_digest(&self.bundle_digest, "bundle_digest")?;
        validate_digest(&self.parent_digest, "parent_digest")?;
        self.bundle.validate_identity()?;
        if self.bundle_digest != self.bundle.digest
            || self.profile_id != self.bundle.profile_id
            || self.parent_digest != self.bundle.parent_digest
            || self.sources.is_empty()
            || canonical_sources(self.sources.clone())? != self.sources
        {
            return Err(Error::Conflict(
                "release candidate identity is incomplete or noncanonical".into(),
            ));
        }
        Ok(())
    }
    pub(crate) fn current(&self) -> Result<&CurrentReleaseCandidateRecord> {
        self.validate_content()?;
        match self.wire.as_ref() {
            ReadCandidateWire::Current(record) => Ok(record),
            ReadCandidateWire::Legacy(_) => Err(Error::Conflict(
                "legacy candidate is not Current input".into(),
            )),
        }
    }
}
impl std::ops::Deref for ReadCandidate {
    type Target = ReadCandidateView;
    fn deref(&self) -> &Self::Target {
        &self.view
    }
}
impl Serialize for ReadCandidate {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match self.wire.as_ref() {
            ReadCandidateWire::Current(record) => record.serialize(serializer),
            ReadCandidateWire::Legacy(record) => record.serialize(serializer),
        }
    }
}
impl<'de> Deserialize<'de> for ReadCandidate {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let wire = ReadCandidateWire::deserialize(deserializer)?;
        Self::from_wire(wire).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy)]
enum StageCurrentMode<'a> {
    Direct,
    StepTerminal {
        job_id: &'a str,
    },
    #[cfg(test)]
    SkipPrincipalForTerminalTx,
}

async fn candidate_written_by_step_in_session(
    session: &mut Session,
    ctx: &Context,
    candidate_id: &str,
) -> Result<bool> {
    let dependents = session.dependents(ctx, "artifact", candidate_id).await?;
    for (src_kind, src_id) in dependents {
        if src_kind != "job" {
            continue;
        }
        let Some(row) = session.object_row(ctx, "job", &src_id).await? else {
            continue;
        };
        let Ok(job) = evo_storage::decode_management_job(&row.body) else {
            continue;
        };
        let identity = job.identity();
        if identity.id == src_id
            && matches!(identity.operation, "optimization.step" | "exploration.step")
        {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn verify_step_producing_job_in_session(
    session: &mut Session,
    ctx: &Context,
    job_id: &str,
) -> Result<()> {
    identifier(job_id)?;
    let row = session
        .object_row(ctx, "job", job_id)
        .await?
        .ok_or_else(|| Error::Conflict("step candidate producing job is absent".into()))?;
    let job = evo_storage::decode_management_job(&row.body)
        .map_err(|_| Error::Conflict("step candidate producing job is unreadable".into()))?;
    let identity = job.identity();
    if identity.id != job_id
        || !matches!(identity.operation, "optimization.step" | "exploration.step")
    {
        return Err(Error::Conflict(
            "step candidate producing job has invalid operation".into(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub(crate) struct ApprovalExpectations {
    pub expected_bundle_digest: String,
    pub expected_edit_manifest_digest: String,
    pub expected_report_digest: String,
    pub expected_active_release_id: Option<String>,
    pub expected_pointer_epoch: u64,
}

#[derive(Debug)]
pub(crate) enum ApprovalFailure {
    MaterialMismatch,
    IdempotencyConflict,
    PointerMoved,
    Other(Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StagePrincipalMode {
    BindWorkerPrincipal,
    SkipForTerminalTx,
}

impl ReleaseStore {
    pub async fn stage_current_bundle(
        ctx: &Context,
        store: &Store,
        request: CurrentStageBundleRequest,
    ) -> Result<CurrentReleaseCandidateRecord> {
        let mut session = store.session().await?;
        let candidate = Self::stage_current_bundle_in_session(ctx, &mut session, request).await?;
        session.commit().await?;
        Ok(candidate)
    }
    pub async fn stage_current_bundle_in_session(
        ctx: &Context,
        session: &mut Session,
        request: CurrentStageBundleRequest,
    ) -> Result<CurrentReleaseCandidateRecord> {
        crate::boxed(|| {
            Self::stage_current_bundle_with_mode(ctx, session, request, StageCurrentMode::Direct)
        })
        .await
    }

    /// Internal step-terminal staging helper (plan2:D-122, plan2:RV-32).
    ///
    /// Runs inside the caller's terminal SQLite transaction, persists the
    /// candidate record, bundle credential, compiler binding, `view_candidate_index`
    /// row (`state = 'pending'`, `report_id = NULL`, `report_digest = NULL`),
    /// and the `job -> candidate` edge, while skipping formal socket principal
    /// binding (which is added later by formal `Stage`).
    pub(crate) async fn stage_step_candidate_in_session(
        ctx: &Context,
        session: &mut Session,
        job_id: &str,
        request: CurrentStageBundleRequest,
    ) -> Result<CurrentReleaseCandidateRecord> {
        crate::boxed(|| {
            Self::stage_current_bundle_with_mode(
                ctx,
                session,
                request,
                StageCurrentMode::StepTerminal { job_id },
            )
        })
        .await
    }

    /// Internal staging helper for `optimization.step` terminal transactions on
    /// formal instances: persists the candidate, authenticated bundle, compiler
    /// binding, `job -> candidate` dependency edge, and `view_candidate_index`
    /// `pending` row without binding a formal-socket Worker principal action
    /// (plan2:D-122, plan2:H2-11).
    #[cfg(test)]
    pub(crate) async fn stage_current_bundle_for_terminal_tx_in_session(
        ctx: &Context,
        session: &mut Session,
        request: CurrentStageBundleRequest,
        job_id: &str,
        created_at_ms: i64,
    ) -> Result<CurrentReleaseCandidateRecord> {
        identifier(job_id)?;
        let candidate = crate::boxed(|| {
            Self::stage_current_bundle_with_mode(
                ctx,
                session,
                request,
                StageCurrentMode::SkipPrincipalForTerminalTx,
            )
        })
        .await?;
        let read_cand = ReadCandidate::from_current(candidate.clone())?;
        let edit_manifest_digest = read_cand.edit_manifest_digest()?;
        session
            .put_edge(ctx, "job", job_id, "artifact", &candidate.id)
            .await?;
        session
            .insert_view_candidate_index_pending(
                ctx,
                &evo_storage::ViewCandidateIndexInsert {
                    candidate_id: candidate.id.clone(),
                    parent_digest: candidate.parent_digest.clone(),
                    bundle_digest: candidate.bundle_digest.clone(),
                    edit_manifest_digest,
                    profile_id: candidate.profile_id.clone(),
                    proposer_actor: candidate.proposer_actor.clone(),
                    created_at_ms,
                },
            )
            .await?;
        Ok(candidate)
    }

    async fn stage_current_bundle_with_mode(
        ctx: &Context,
        session: &mut Session,
        request: CurrentStageBundleRequest,
        mode: StageCurrentMode<'_>,
    ) -> Result<CurrentReleaseCandidateRecord> {
        ctx.require(&[Role::Worker, Role::Admin])?;
        let principal_mode = match mode {
            StageCurrentMode::Direct => StagePrincipalMode::BindWorkerPrincipal,
            StageCurrentMode::StepTerminal { .. } => StagePrincipalMode::SkipForTerminalTx,
            #[cfg(test)]
            StageCurrentMode::SkipPrincipalForTerminalTx => StagePrincipalMode::SkipForTerminalTx,
        };
        validate_current_stage_request_with_mode(ctx, &request, principal_mode)?;
        if matches!(mode, StageCurrentMode::StepTerminal { .. })
            && request.proposer_actor != ctx.actor()
        {
            return Err(Error::Forbidden);
        }
        let candidate = CurrentReleaseCandidateRecord {
            id: request.candidate_id,
            schema_version: RELEASE_CANDIDATE_SCHEMA_V2.into(),
            bundle_digest: request.bundle.digest.clone(),
            environment_digest: request.environment_digest,
            profile_id: request.bundle.profile_id.clone(),
            parent_digest: request.bundle.parent_digest.clone(),
            proposer_actor: request.proposer_actor,
            sources: canonical_sources(request.sources)?,
            revoke_watermark: request.revoke_watermark,
            bundle: request.bundle,
        };
        let existing = session
            .get::<ReadCandidate>(ctx, "artifact", &candidate.id)
            .await?;
        if let Some(existing) = &existing {
            existing.validate_content()?;
            if existing.id != candidate.id {
                return Err(Error::Conflict(
                    "stored candidate physical identity differs".into(),
                ));
            }
        }
        if let Some(existing) = &existing
            && (!existing.is_current() || fingerprint(&existing)? != fingerprint(&candidate)?)
        {
            return Err(Error::Conflict(
                "candidate id reused with different content".into(),
            ));
        }
        match mode {
            StageCurrentMode::Direct => {
                // plan2:D-122 / plan2:H2-11(16): a step-shaped candidate id
                // (`cand_` + 32 lowercase hex) is accepted by `StageCurrent`
                // only when that candidate was already written by a step.
                if crate::candidate_id::is_step_candidate_id_shape(&candidate.id)
                    && (existing.is_none()
                        || !candidate_written_by_step_in_session(session, ctx, &candidate.id)
                            .await?)
                {
                    return Err(Error::Conflict(
                        "step-shaped candidate id was not written by a step".into(),
                    ));
                }
            }
            StageCurrentMode::StepTerminal { job_id } => {
                if !crate::candidate_id::is_step_candidate_id_shape(&candidate.id) {
                    return Err(Error::Conflict(
                        "step terminal candidate id must use derived step shape".into(),
                    ));
                }
                verify_step_producing_job_in_session(session, ctx, job_id).await?;
            }
            #[cfg(test)]
            StageCurrentMode::SkipPrincipalForTerminalTx => {}
        }
        let binding = crate::formal_authority::resolve_current_bundle_in_session(
            session,
            ctx,
            &candidate.bundle,
            &candidate.environment_digest,
            candidate.revoke_watermark,
            evo_core::evidence::Purpose::Development,
        )
        .await?;
        validate_current_candidate_sources(session, ctx, &candidate).await?;
        if principal_mode == StagePrincipalMode::BindWorkerPrincipal {
            crate::formal_authority::preflight_current_candidate_principal(
                session,
                ctx,
                binding.binding(),
                &candidate,
            )
            .await?;
        }
        crate::compiler::preflight_current_authenticated_bundle(
            session,
            ctx,
            &binding.request_for_search_parent(candidate.bundle.skill.clone()),
            &candidate.bundle,
        )
        .await?;
        let preflight_binding_id = format!(
            "compiler-binding-{}",
            fingerprint(&(&candidate.id, &candidate.bundle_digest))?
        );
        let preflight_binding = CurrentPersistedCompilerBinding {
            id: preflight_binding_id.clone(),
            schema_version: STORED_BINDING_SCHEMA_V2.into(),
            candidate_id: candidate.id.clone(),
            binding: binding.binding().clone(),
        };
        if let Some(old) = session
            .get::<serde_json::Value>(ctx, "artifact", &preflight_binding_id)
            .await?
            && crate::formal_authority::content_digest(&old)?
                != crate::formal_authority::content_digest(&preflight_binding)?
        {
            return Err(Error::Conflict(
                "compiler binding identity collision".into(),
            ));
        }

        if existing.is_none() {
            session
                .admit_capacity(&[(evo_core::capacity::CapacityItem::Skill, 1)])
                .await?;
        }
        crate::compiler::persist_current_authenticated_bundle(
            session,
            ctx,
            &binding.request_for_search_parent(candidate.bundle.skill.clone()),
            &candidate.bundle,
        )
        .await?;
        if let Some(existing) = existing {
            let existing = existing.current()?.clone();
            match mode {
                StageCurrentMode::Direct => {
                    crate::formal_authority::bind_current_candidate_principal_from_binding(
                        session,
                        ctx,
                        binding.binding(),
                        &existing,
                    )
                    .await?;
                }
                StageCurrentMode::StepTerminal { job_id } => {
                    session
                        .put_edge(ctx, "job", job_id, "artifact", &existing.id)
                        .await?;
                    let edit_manifest_digest =
                        evo_storage::projection::candidate_edit_manifest_digest(
                            &existing.bundle.schema_version,
                            &existing.bundle.parent_digest,
                            &existing.bundle.origins,
                            &existing.bundle.skill,
                            &existing.bundle.improver,
                            None,
                        )?;
                    session
                        .project_candidate_staged(
                            ctx,
                            &evo_storage::projection::CandidateProjectionInput {
                                candidate_id: &existing.id,
                                parent_digest: &existing.parent_digest,
                                bundle_digest: &existing.bundle_digest,
                                edit_manifest_digest: &edit_manifest_digest,
                                profile_id: &existing.profile_id,
                                proposer_actor: &existing.proposer_actor,
                            },
                        )
                        .await?;
                }
                #[cfg(test)]
                StageCurrentMode::SkipPrincipalForTerminalTx => {}
            }
            return Ok(existing);
        }
        session
            .put(ctx, "artifact", &candidate.id, ctx.actor(), &candidate)
            .await?;
        for source in &candidate.sources {
            session
                .put_edge(ctx, "artifact", &candidate.id, &source.kind, &source.id)
                .await?;
        }
        session
            .put_edge(
                ctx,
                "artifact",
                &candidate.id,
                "artifact",
                &format!("formal-bundle-{}", candidate.bundle_digest),
            )
            .await?;

        let binding_id = format!(
            "compiler-binding-{}",
            fingerprint(&(&candidate.id, &candidate.bundle_digest))?
        );
        let binding_record = CurrentPersistedCompilerBinding {
            id: binding_id.clone(),
            schema_version: STORED_BINDING_SCHEMA_V2.into(),
            candidate_id: candidate.id.clone(),
            binding: binding.binding().clone(),
        };
        if let Some(old) = session
            .get::<serde_json::Value>(ctx, "artifact", &binding_id)
            .await?
        {
            if crate::formal_authority::content_digest(&old)?
                != crate::formal_authority::content_digest(&binding_record)?
            {
                return Err(Error::Conflict(
                    "compiler binding identity collision".into(),
                ));
            }
        } else {
            session
                .put(ctx, "artifact", &binding_id, ctx.actor(), &binding_record)
                .await?;
            for node in &binding.binding().closure.nodes {
                session
                    .put_edge(ctx, "artifact", &binding_id, &node.kind, &node.id)
                    .await?;
            }
        }
        session
            .put_edge(ctx, "artifact", &candidate.id, "artifact", &binding_id)
            .await?;
        match mode {
            StageCurrentMode::Direct => {
                crate::formal_authority::bind_current_candidate_principal_from_binding(
                    session,
                    ctx,
                    binding.binding(),
                    &candidate,
                )
                .await?;
            }
            StageCurrentMode::StepTerminal { job_id } => {
                session
                    .put_edge(ctx, "job", job_id, "artifact", &candidate.id)
                    .await?;
            }
            #[cfg(test)]
            StageCurrentMode::SkipPrincipalForTerminalTx => {}
        }
        let edit_manifest_digest = evo_storage::projection::candidate_edit_manifest_digest(
            &candidate.bundle.schema_version,
            &candidate.bundle.parent_digest,
            &candidate.bundle.origins,
            &candidate.bundle.skill,
            &candidate.bundle.improver,
            None,
        )?;
        session
            .project_candidate_staged(
                ctx,
                &evo_storage::projection::CandidateProjectionInput {
                    candidate_id: &candidate.id,
                    parent_digest: &candidate.parent_digest,
                    bundle_digest: &candidate.bundle_digest,
                    edit_manifest_digest: &edit_manifest_digest,
                    profile_id: &candidate.profile_id,
                    proposer_actor: &candidate.proposer_actor,
                },
            )
            .await?;
        session
            .audit(ctx, "release.candidate.stage", &candidate.id)
            .await?;
        Ok(candidate)
    }
}
fn validate_current_stage_request_with_mode(
    ctx: &Context,
    request: &CurrentStageBundleRequest,
    principal_mode: StagePrincipalMode,
) -> Result<()> {
    identifier(&request.candidate_id)?;
    identifier(&request.proposer_actor)?;
    if principal_mode == StagePrincipalMode::BindWorkerPrincipal
        && request.proposer_actor != ctx.actor()
    {
        return Err(Error::Forbidden);
    }
    validate_digest(&request.environment_digest, "environment_digest")?;
    validate_current_bundle_identity(&request.bundle)?;
    crate::formal_authority::require_builtin_parent_strategy(&request.bundle.improver)?;
    if request.sources.is_empty() {
        return Err(Error::Invalid(
            "release candidate requires source closure".into(),
        ));
    }
    Ok(())
}
async fn validate_current_candidate_sources(
    session: &mut Session,
    ctx: &Context,
    candidate: &CurrentReleaseCandidateRecord,
) -> Result<()> {
    let ids = candidate
        .sources
        .iter()
        .map(|source| source.id.clone())
        .collect::<Vec<_>>();
    validate_stored_sources(session, ctx, &ids, candidate.revoke_watermark).await?;
    for source in &candidate.sources {
        let authority = load_stored_source(session, ctx, &source.id).await?;
        if authority.trace.source_digest != source.content_digest {
            return Err(Error::Conflict("source content digest changed".into()));
        }
    }
    Ok(())
}
pub(crate) async fn validate_current_candidate_read_in_session(
    session: &mut Session,
    ctx: &Context,
    candidate: &CurrentReleaseCandidateRecord,
) -> Result<()> {
    if candidate.schema_version != RELEASE_CANDIDATE_SCHEMA_V2 {
        return Err(Error::Invalid(
            "unsupported release candidate schema".into(),
        ));
    }
    identifier(&candidate.id)?;
    identifier(&candidate.profile_id)?;
    identifier(&candidate.proposer_actor)?;
    validate_digest(&candidate.environment_digest, "environment_digest")?;
    validate_digest(&candidate.bundle_digest, "bundle_digest")?;
    validate_digest(&candidate.parent_digest, "parent_digest")?;
    validate_current_bundle_identity(&candidate.bundle)?;
    crate::formal_authority::require_builtin_parent_strategy(&candidate.bundle.improver)?;
    if candidate.bundle_digest != candidate.bundle.digest
        || candidate.profile_id != candidate.bundle.profile_id
        || candidate.parent_digest != candidate.bundle.parent_digest
        || candidate.sources.is_empty()
        || canonical_sources(candidate.sources.clone())? != candidate.sources
    {
        return Err(Error::Conflict(
            "release candidate identity is incomplete or noncanonical".into(),
        ));
    }
    validate_current_candidate_sources(session, ctx, candidate).await
}

fn validate_current_bundle_identity(bundle: &evo_core::contract::ResolvedBundleV3) -> Result<()> {
    if bundle.schema_version != evo_core::contract::BUNDLE_SCHEMA_V3
        || bundle.compiler_version != evo_core::contract::BUNDLE_COMPILER_VERSION_V3
        || evo_core::contract::resolved_bundle_digest_v3(bundle)? != bundle.digest
    {
        return Err(Error::Conflict(
            "Current resolved bundle identity differs".into(),
        ));
    }
    identifier(&bundle.profile_id)?;
    bundle.skill.validate()?;
    bundle.improver.validate()?;
    Ok(())
}
pub(crate) async fn validate_read_candidate_in_session(
    s: &mut Session,
    ctx: &Context,
    candidate: &ReadCandidate,
) -> Result<()> {
    match candidate.wire.as_ref() {
        ReadCandidateWire::Current(record) => {
            validate_current_candidate_read_in_session(s, ctx, record).await
        }
        ReadCandidateWire::Legacy(record) => {
            validate_candidate_read_in_session(s, ctx, record).await
        }
    }
}

fn validate_read_verified_report_identity(
    candidate: &ReadCandidate,
    view: &crate::streaming_evaluator::VerifiedFormalReportView,
) -> Result<()> {
    if view.variant != VerifiedReportVariant::CompleteBatch
        || !matches!(view.verdict, Some(Verdict::Improved | Verdict::Noninferior))
        || view.anchor_status != AnchorEvidenceStatus::CompletePassedStoredClosure
        || view.anchor_evidence_digest.is_none()
        || view.resource_evidence_digest.is_none()
        || view.evidence_scope != EvaluationEvidenceScope::RegisteredExternalHost
        || view.cost_evidence_scope != Some(CostEvidenceScope::CompleteEpisodeRoot)
        || view.dependency_status != DependencyEvidenceStatus::CompleteTypedContentClosure
        || !view.promotion_eligible
    {
        return Err(Error::Forbidden);
    }
    if view.candidate_digest != candidate.id
        || view.candidate_bundle_digest != candidate.bundle_digest
        || view.baseline_parent_digest != candidate.parent_digest
        || view.environment_digest != candidate.environment_digest
        || view.proposer_actor != candidate.proposer_actor
    {
        return Err(Error::Conflict(
            "verified report does not match release candidate".into(),
        ));
    }
    let watermark = view
        .revoke_watermark
        .as_ref()
        .and_then(|(seq, _)| u64::try_from(*seq).ok());
    if watermark != Some(candidate.revoke_watermark) {
        return Err(Error::Conflict("report revoke watermark mismatch".into()));
    }
    Ok(())
}
fn validate_read_approval_actor(
    ctx: &Context,
    candidate: &ReadCandidate,
    view: &crate::streaming_evaluator::VerifiedFormalReportView,
) -> Result<()> {
    if view.approver_actor != ctx.actor()
        || ctx.actor() == candidate.proposer_actor
        || ctx.actor() == view.evaluator_actor
    {
        return Err(Error::Forbidden);
    }
    Ok(())
}
async fn validate_read_candidate_sources(
    session: &mut Session,
    ctx: &Context,
    candidate: &ReadCandidate,
) -> Result<()> {
    let ids = candidate
        .sources
        .iter()
        .map(|source| source.id.clone())
        .collect::<Vec<_>>();
    validate_stored_sources(session, ctx, &ids, candidate.revoke_watermark).await?;
    for source in &candidate.sources {
        let authority = load_stored_source(session, ctx, &source.id).await?;
        if authority.trace.source_digest != source.content_digest {
            return Err(Error::Conflict("source content digest changed".into()));
        }
    }
    Ok(())
}
fn validate_read_persisted_approval_binding(
    release: &PersistentRelease,
    candidate: &ReadCandidate,
) -> Result<()> {
    identifier(&release.report_id)?;
    validate_digest(&release.report_digest, "release report digest")?;
    if candidate.id != release.candidate_id
        || candidate.bundle_digest != release.bundle_digest
        || candidate.environment_digest != release.environment_digest
        || candidate.parent_digest != release.parent_digest
        || candidate.proposer_actor != release.proposer_actor
        || release.approved_by == release.proposer_actor
        || release.approved_by == release.evaluator_actor
    {
        return Err(Error::Conflict(
            "stored release approval binding is inconsistent".into(),
        ));
    }
    Ok(())
}
fn validate_read_stored_release_identity(
    release: &PersistentRelease,
    candidate: &ReadCandidate,
    view: &crate::streaming_evaluator::VerifiedFormalReportView,
) -> Result<()> {
    if view.report_digest != release.report_digest
        || candidate.bundle_digest != release.bundle_digest
        || candidate.environment_digest != release.environment_digest
        || release.proposer_actor != view.proposer_actor
        || release.evaluator_actor != view.evaluator_actor
        || release.approved_by != view.approver_actor
        || release.approved_by == release.proposer_actor
        || release.approved_by == release.evaluator_actor
    {
        return Err(Error::Conflict(
            "release evidence changed after approval".into(),
        ));
    }
    Ok(())
}
async fn revalidate_current_release(
    session: &mut Session,
    ctx: &Context,
    release: &PersistentRelease,
) -> Result<()> {
    require_body_witness(session, ctx, "release", &release.id, release, Role::Admin).await?;
    let candidate = need_unredacted_read_candidate(session, ctx, &release.candidate_id).await?;
    candidate.current()?;
    validate_read_candidate_sources(session, ctx, &candidate).await?;
    validate_read_persisted_approval_binding(release, &candidate)?;
    crate::formal_authority::verify_read_release_principal(session, ctx, release, &candidate)
        .await?;
    let view = if ctx.role() == Role::Host {
        verified_report_view_for_host_in_session(ctx, session, &release.report_id).await?
    } else {
        verified_report_view_in_session(ctx, session, &release.report_id).await?
    };
    // Original identity diagnostics first; then the derived report's own row.
    validate_read_verified_report_identity(&candidate, &view)?;
    validate_read_stored_release_identity(release, &candidate, &view)?;
    validate_derived_report_storage_binding(session, ctx, &view).await
}

/// The engine has already authenticated the complete new wire and its source
/// authority. Keep the release's actual report reference distinct from the
/// original ticket; do not manufacture a ticket under the derived report ID.
async fn validate_derived_report_storage_binding(
    session: &mut Session,
    ctx: &Context,
    view: &crate::streaming_evaluator::VerifiedFormalReportView,
) -> Result<()> {
    if view.report_id == view.ticket_id {
        return Ok(());
    }
    let ticket: crate::streaming_evaluator::ReadEvaluationTicket =
        crate::streaming_evaluator::need_record(
            session,
            ctx,
            "evaluation_ticket_v2",
            &view.ticket_id,
        )
        .await?;
    if ticket.id != view.ticket_id || fingerprint(&ticket)? != view.ticket_digest {
        return Err(Error::Conflict("issued report/ticket bytes differ".into()));
    }
    let physical_id =
        crate::streaming_evaluator::storage_id("formal_evaluation_v2", &view.report_id)?;
    let raw: serde_json::Value = session.need(ctx, "artifact", &physical_id).await?;
    crate::streaming_evaluator::validate_content_envelope(&physical_id, &raw)
}
fn project_read_run_surface(
    surface: &HostSurfaceRecordV2,
    capabilities: &HostCapabilities,
    bundle: &crate::compiler::ReadBundle,
    snapshot: &LoadedSystemSnapshot,
    capability_level: CapabilityLevel,
) -> Result<RunProjection> {
    if !capabilities.allows(&bundle.skill.required_capabilities) {
        return Err(Error::Forbidden);
    }
    let projection = crate::compiler::projection_for_loaded_snapshot(bundle, snapshot, true)?;
    // SystemSnapshot.tools is the unchanged host baseline. The only candidate
    // content emitted by the existing project_run is skill.content.
    if capability_level == CapabilityLevel::Attached
        && !projection.instructions.is_empty()
        && !host_surface_v2_allows_field(&surface.manifest, capabilities, "skill.content")
    {
        return Err(Error::Forbidden);
    }
    Ok(projection)
}

async fn require_current_run_source(
    s: &mut Session,
    ctx: &Context,
    snapshot: &LoadedRunApplicationSnapshot,
) -> Result<()> {
    if let Some(id) = &snapshot.release_id {
        let release: PersistentRelease = s.need(ctx, "release", id).await?;
        revalidate_current_release(s, ctx, &release).await?;
    }
    Ok(())
}

pub(crate) fn run_snapshot_storage_id(run_id: &str, complete: bool) -> String {
    if complete {
        format!("run-snapshot-v3-{run_id}")
    } else {
        format!("run-snapshot-{run_id}")
    }
}

async fn load_run_original_in_session(
    s: &mut Session,
    ctx: &Context,
    run_id: &str,
) -> Result<Option<LoadedRunApplicationSnapshot>> {
    let old_id = run_snapshot_storage_id(run_id, false);
    let new_id = run_snapshot_storage_id(run_id, true);
    let old_raw = s.get::<StrictJsonValue>(ctx, "artifact", &old_id).await?;
    let new_raw = s.get::<StrictJsonValue>(ctx, "artifact", &new_id).await?;
    if old_raw.is_some() && new_raw.is_some() {
        return Err(Error::Conflict(
            "run id has both physical generations".into(),
        ));
    }
    let Some((id, raw)) = new_raw
        .map(|v| (new_id.as_str(), v))
        .or_else(|| old_raw.map(|v| (old_id.as_str(), v)))
    else {
        return Ok(None);
    };
    if raw
        .0
        .get("schema_version")
        .and_then(serde_json::Value::as_str)
        == Some("rsia.redacted.v1")
    {
        if let Some(rel_id) = raw
            .0
            .get("metadata")
            .and_then(|m| m.get("release_id"))
            .and_then(serde_json::Value::as_str)
            && identifier(rel_id).is_ok()
            && let Some(release) = s.get::<PersistentRelease>(ctx, "release", rel_id).await?
        {
            let candidate = need_unredacted_read_candidate(s, ctx, &release.candidate_id).await?;
            if candidate.is_current() {
                revalidate_current_release(s, ctx, &release).await?;
            } else {
                revalidate_release(s, ctx, &release).await?;
            }
        }
        return Err(redacted_record_refusal_in_session(s, ctx, &raw.0).await?);
    }
    let record: LoadedRunApplicationSnapshot =
        serde_json::from_value(raw.0).map_err(|_| Error::Internal)?;
    if record.id != id
        || record.run_id != run_id
        || (record.current_v3().is_some() != (id == new_id.as_str()))
    {
        return Err(Error::Conflict("run physical key/version differs".into()));
    }
    Ok(Some(record))
}
fn baseline_loaded_projection(snapshot: &LoadedSystemSnapshot) -> RunProjection {
    if let Some(old) = snapshot.legacy() {
        return baseline_projection(old);
    }
    RunProjection {
        bundle_digest: String::new(),
        instructions: Vec::new(),
        tools: snapshot.tools.clone(),
    }
}

async fn validate_versioned_release_snapshot_source(
    session: &mut Session,
    ctx: &Context,
    candidate: &ReadCandidate,
    snapshot: &SystemSnapshotV3,
    capabilities: &HostCapabilities,
) -> Result<()> {
    let current = candidate.current()?;
    // The profile pointer recorded in an activated release is history (activation
    // itself moves it). Whether the release is valid now is decided by
    // `revalidate_current_release`, which every caller must run first.
    let original = crate::compiler::read_current_parent_bundle_in_session(
        session,
        ctx,
        &current.bundle.digest,
        &current.environment_digest,
        current.revoke_watermark,
        &mut BTreeSet::new(),
    )
    .await?;
    // Preserve the original software content verifier/meaning. This never
    // supplies missing D to an old profile. A real new Host2 is separately
    // required to use its complete Profile2/adapter/principal source gates.
    let Some(complete) = original.v3() else {
        return Ok(());
    };
    if serde_json::to_vec(&complete.original_baseline.system_snapshot)
        .map_err(|_| Error::Internal)?
        != serde_json::to_vec(snapshot).map_err(|_| Error::Internal)?
        || fingerprint(&complete.original_baseline.capabilities)? != fingerprint(capabilities)?
        || complete.original_baseline.environment_digest
            != snapshot.environment_digest(capabilities)?
    {
        return Err(Error::Conflict(
            "complete release source differs from actual run environment".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tool_only_projection_controls {
    use super::*;
    use evo_core::contract::{
        CompileParts, HostSurfaceClassificationV2, ImproverPatch, Profile, SkillPatch,
        SkillSnapshot, SurfaceCoverage,
    };
    use evo_core::{Strategy, hash};

    fn fixture(
        body: &str,
        coverage: SurfaceCoverage,
    ) -> (
        HostSurfaceRecordV2,
        HostCapabilities,
        crate::compiler::ReadBundle,
        LoadedSystemSnapshot,
    ) {
        let caps = HostCapabilities {
            available: ["fs_read".into()].into(),
            granted: ["fs_read".into()].into(),
        };
        let source = ReviewedHostSourceEnvelopeV1 {
            schema_version: "rsia.host_source_envelope.v1".into(),
            source_kind: "reviewed_fixture".into(),
            source_schema: "rsia.host_reviewed_declarations.v1".into(),
            extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
            original_utf8: r#"{"schema_version":"rsia.host_reviewed_declarations.v1","host":"software-host","host_version":"1","declarations":[{"name":"instruction","value_type":"string","enum_values":[],"default":{"kind":"none"}}]}"#.into(),
        };
        let supported = coverage == SurfaceCoverage::Supported;
        let registration = HostSurfaceRegistrationV2 {
            adapter_version: "1".into(),
            classifications: vec![HostSurfaceClassificationV2 {
                name: "instruction".into(),
                coverage,
                mapped_field: supported.then(|| "skill.content".into()),
                consumer: supported.then(|| "compiler".into()),
                reason: "private legacy projection component".into(),
                renamed_from: None,
                test_ref: supported
                    .then(|| "attached_legacy_projection_requires_skill_content".into()),
                capability: supported.then(|| "fs_read".into()),
            }],
            retired: vec![],
        };
        let (manifest, extracted_typed) =
            host_surface_v2_from_source(&source, &registration).unwrap();
        let surface = HostSurfaceRecordV2 {
            id: "software-surface".into(),
            schema_version: HOST_SURFACE_RECORD_SCHEMA_V2.into(),
            manifest_digest: fingerprint(&manifest).unwrap(),
            manifest,
            source,
            extracted: vec!["instruction".into()],
            extracted_typed,
            predecessor_surface_id: None,
            upgrade_diff: HostSurfaceUpgradeDiffV2::default(),
        };
        let profile = Profile {
            id: "software-profile".into(),
            evolution_enabled: true,
            parent_digest: hash(b"legacy P"),
            baseline_digest: hash(b"legacy B"),
        };
        let mut skill = SkillSnapshot::empty();
        skill.content = body.into();
        skill.applicability = "private component".into();
        skill.required_capabilities = vec!["fs_read".into()];
        let strategy = Strategy::default();
        let compiled = crate::compiler::compile(CompileParts {
            profile: &profile,
            parent: &skill,
            baseline: &skill,
            parent_strategy: &strategy,
            baseline_strategy: &strategy,
            skill_patch: &SkillPatch::default(),
            improver_patch: &ImproverPatch::default(),
            caps: &caps,
            revoked: &BTreeSet::new(),
        })
        .unwrap();
        let bundle = crate::compiler::ReadBundle::from_legacy(compiled).unwrap();
        assert!(
            !bundle.is_current(),
            "a component must retain its actual legacy identity"
        );
        let system = SystemSnapshot {
            schema_version: "rsia.system_snapshot.v2".into(),
            profile_id: profile.id,
            host_id: "software-host".into(),
            host_version: "1".into(),
            model_id: "disabled".into(),
            tools: vec!["fs_read".into()],
            mandatory_context_digest: hash(b"mandatory"),
        }
        .into();
        (surface, caps, bundle, system)
    }

    #[test]
    fn tool_only_legacy_compilation_projects_nonempty_offering() {
        let (surface, caps, bundle, system) = fixture(
            "Read the actual project settings.",
            SurfaceCoverage::RuntimeOwned,
        );
        validate_host_capability_level(&surface.manifest, &caps, CapabilityLevel::ToolOnly)
            .unwrap();
        let projection =
            project_read_run_surface(&surface, &caps, &bundle, &system, CapabilityLevel::ToolOnly)
                .unwrap();
        assert_eq!(projection.instructions, vec![bundle.skill.content.clone()]);
        assert_eq!(projection.tools, system.tools);
        let (_, _, changed, _) = fixture(
            "Read the actual changed project settings.",
            SurfaceCoverage::RuntimeOwned,
        );
        let changed_projection = project_read_run_surface(
            &surface,
            &caps,
            &changed,
            &system,
            CapabilityLevel::ToolOnly,
        )
        .unwrap();
        assert_ne!(projection.instructions, changed_projection.instructions);
        assert_ne!(projection.bundle_digest, changed_projection.bundle_digest);
        let mut unavailable = caps;
        unavailable.granted.clear();
        assert!(matches!(
            project_read_run_surface(
                &surface,
                &unavailable,
                &bundle,
                &system,
                CapabilityLevel::ToolOnly
            ),
            Err(Error::Forbidden)
        ));
    }

    #[test]
    fn attached_legacy_projection_requires_skill_content() {
        let (surface, caps, bundle, system) = fixture(
            "Use the actual instruction slot.",
            SurfaceCoverage::Supported,
        );
        validate_host_capability_level(&surface.manifest, &caps, CapabilityLevel::Attached)
            .unwrap();
        let projection =
            project_read_run_surface(&surface, &caps, &bundle, &system, CapabilityLevel::Attached)
                .unwrap();
        assert_eq!(projection.instructions, vec![bundle.skill.content.clone()]);
        let (missing, _, _, _) = fixture(
            "Use the actual instruction slot.",
            SurfaceCoverage::RuntimeOwned,
        );
        assert!(matches!(
            project_read_run_surface(&missing, &caps, &bundle, &system, CapabilityLevel::Attached),
            Err(Error::Forbidden)
        ));
        assert!(
            matches!(validate_host_capability_level(&missing.manifest, &caps, CapabilityLevel::Attached), Err(Error::Conflict(reason)) if reason == "host_capability_attached_requires_skill_content")
        );
    }
}
