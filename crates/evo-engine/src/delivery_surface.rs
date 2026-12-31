//! Delivery surface records, current pointer selections, and mismatch
//! detection separating evaluation and serving environments (plan2:MT-10,
//! plan2:AM-07, plan2:AM-41).
use crate::formal_authority::{
    LoadedFrozenCompilerProfile, TypedContentRef, attest_content, require_content_witness,
};
use crate::host_certification::{capability_surface_digest, capability_surface_from_manifest};
use crate::release_store::{
    HostSurfaceRecordV2, PersistentProfilePointer, PersistentRelease, PersistentReleaseState,
    validate_host_surface_v2_live_in_session,
};
use evo_core::capacity::MAX_DELIVERY_SURFACE_RECORDS;
use evo_core::contract::{CapabilityLevel, HostCapabilities, SystemSnapshotV3, ToolSourceV1};
use evo_core::prepare_contract::CompleteHostPrepareConfig;
use evo_core::{
    Context, Error, Result, Role, canonical_fingerprint, fingerprint, identifier, text,
};
use evo_storage::{Session, Store};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const DELIVERY_SURFACE_SCHEMA: &str = "rsia.delivery_surface.v1";
pub const DELIVERY_SURFACE_SELECTION_SCHEMA: &str = "rsia.delivery_surface_selection.v1";
pub const DELIVERY_SURFACE_CAPACITY_EXCEEDED_CLASS: &str = "delivery_surface_capacity_exceeded";
pub const DELIVERY_ENVIRONMENT_MISMATCH_CODE: &str = "delivery_environment_mismatch";
pub const DELIVERY_SURFACE_CHANGED_CODE: &str = "delivery_surface_changed";
pub const EVIDENCE_ENVIRONMENT_DIFFERS_LIMITATION: &str = "evidence_environment_differs";
pub const MAX_DELIVERY_MISMATCH_HEALTH_ITEMS: usize = 200;

/// Controls delivery-environment enforcement across runtime entrypoints
/// (plan2:MT-10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeliveryMode {
    /// `rsia serve` and standard callers: compares `delivery_environment_digest`
    /// when present on an active release.
    #[default]
    Serve,
    /// Single-process `rsia mcp`: never writes delivery surface records and
    /// refuses any active release carrying `delivery_environment_digest` with
    /// `conflict`.
    StandaloneMcp,
}

/// Insert-only delivery surface record written by `rsia serve` at startup and
/// after successful `host_surface.register` (plan2:MT-10, plan2:AM-07).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliverySurfaceRecordV1 {
    pub schema_version: String,
    pub id: String,
    pub namespace: String,
    pub profile_id: String,
    pub host_id: String,
    pub host_surface_projection_digest: String,
    pub model_id: String,
    pub mandatory_context_digest: String,
    pub tool_source: ToolSourceV1,
    pub host_capabilities: HostCapabilities,
    pub capability_level: CapabilityLevel,
}

/// Per-pointer current delivery surface pointer written by `rsia serve`
/// (`delivery-current-<profile_id>`, plan2:MT-10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliverySurfaceSelectionV1 {
    pub id: String,
    pub schema_version: String,
    pub profile_id: String,
    pub record_id: String,
}

/// One element of `GET /v2/health`'s `delivery_mismatch` array (plan2:MT-10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryMismatchEntry {
    pub profile_id: String,
    pub release_id: String,
    pub release_delivery_environment_digest: String,
    pub current_delivery_environment_digest: String,
}

/// Summary returned by [`sync_delivery_surfaces_for_configs`] and
/// [`sync_delivery_surfaces_with_limit`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeliverySurfaceSyncOutcome {
    /// Current delivery environment digest per `profile_id`, computed for every
    /// configured pointer even if writing a new record hit the instance cap.
    pub current_digests: BTreeMap<String, String>,
    /// Number of newly inserted `rsia.delivery_surface.v1` records.
    pub records_written: usize,
    /// Number of created or updated `rsia.delivery_surface_selection.v1` records.
    pub selections_written: usize,
    /// Pointers whose new delivery surface could not be written because the
    /// instance cap was reached (startup/registration still succeeds).
    pub capacity_exceeded_profiles: Vec<String>,
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Returns the canonical storage id `delivery-current-<profile_id>`.
#[must_use]
pub fn delivery_surface_selection_id(profile_id: &str) -> String {
    format!("delivery-current-{profile_id}")
}

/// Returns the canonical storage id `delivery-surface-<digest>`.
#[must_use]
pub fn delivery_surface_record_id(digest: &str) -> String {
    format!("delivery-surface-{digest}")
}

impl DeliverySurfaceRecordV1 {
    /// Computes the canonical delivery environment digest
    /// `canonical_fingerprint(("rsia.delivery_surface.v1", record_without_id))`.
    pub fn delivery_environment_digest(&self) -> Result<String> {
        let mut value = serde_json::to_value(self).map_err(|_| Error::Internal)?;
        value.as_object_mut().ok_or(Error::Internal)?.remove("id");
        canonical_fingerprint(&(DELIVERY_SURFACE_SCHEMA, value))
    }

    /// Validates record schema, fields, and self-consistent digest-derived id.
    pub fn validate_self(&self) -> Result<()> {
        if self.schema_version != DELIVERY_SURFACE_SCHEMA {
            return Err(Error::Conflict("delivery surface schema mismatch".into()));
        }
        identifier(&self.id)?;
        identifier(&self.namespace)?;
        identifier(&self.profile_id)?;
        identifier(&self.host_id)?;
        if !is_sha256_hex(&self.host_surface_projection_digest)
            || !is_sha256_hex(&self.mandatory_context_digest)
        {
            return Err(Error::Conflict("delivery surface digest invalid".into()));
        }
        text(&self.model_id, "model_id", 128)?;
        self.tool_source.validate()?;
        for cap in self
            .host_capabilities
            .available
            .iter()
            .chain(&self.host_capabilities.granted)
        {
            identifier(cap)?;
        }
        if !self
            .host_capabilities
            .granted
            .is_subset(&self.host_capabilities.available)
        {
            return Err(Error::Conflict(
                "delivery surface granted capabilities exceed available".into(),
            ));
        }
        let digest = self.delivery_environment_digest()?;
        if self.id != delivery_surface_record_id(&digest) {
            return Err(Error::Conflict("delivery surface id mismatch".into()));
        }
        Ok(())
    }

    /// Validates record content and verifies it belongs to `expected_namespace`.
    pub fn validate(&self, expected_namespace: &str) -> Result<()> {
        self.validate_self()?;
        if self.namespace != expected_namespace {
            return Err(Error::Conflict(
                "delivery surface namespace mismatch".into(),
            ));
        }
        Ok(())
    }
}

impl DeliverySurfaceSelectionV1 {
    /// Validates selection schema, id binding, and target record id format.
    pub fn validate_self(&self) -> Result<()> {
        if self.schema_version != DELIVERY_SURFACE_SELECTION_SCHEMA {
            return Err(Error::Conflict(
                "delivery surface selection schema mismatch".into(),
            ));
        }
        identifier(&self.id)?;
        identifier(&self.profile_id)?;
        identifier(&self.record_id)?;
        if self.id != delivery_surface_selection_id(&self.profile_id) {
            return Err(Error::Conflict(
                "delivery surface selection id mismatch".into(),
            ));
        }
        let Some(suffix) = self.record_id.strip_prefix("delivery-surface-") else {
            return Err(Error::Conflict(
                "delivery surface selection target id invalid".into(),
            ));
        };
        if !is_sha256_hex(suffix) {
            return Err(Error::Conflict(
                "delivery surface selection target digest invalid".into(),
            ));
        }
        Ok(())
    }
}

/// Computes the 6-field capability surface projection digest (`plan2:AM-41`,
/// `plan2:MT-10`) for a [`HostSurfaceRecordV2`], deliberately excluding
/// `host_version` (and source digests that hash `host_version`) so patch
/// version bumps preserve the digest while content changes alter it.
pub fn host_surface_projection_digest(surface: &HostSurfaceRecordV2) -> Result<String> {
    let capability_surface =
        capability_surface_from_manifest(&surface.manifest, &surface.extracted_typed)?;
    capability_surface_digest(&surface.manifest, &capability_surface)
}

/// Builds a validated [`DeliverySurfaceRecordV1`] and returns `(record, digest)`.
pub fn build_delivery_surface_record(
    namespace: &str,
    profile_id: &str,
    host_surface: &HostSurfaceRecordV2,
    snapshot: &SystemSnapshotV3,
    host_capabilities: &HostCapabilities,
    capability_level: CapabilityLevel,
) -> Result<(DeliverySurfaceRecordV1, String)> {
    let projection_digest = host_surface_projection_digest(host_surface)?;
    let mut record = DeliverySurfaceRecordV1 {
        schema_version: DELIVERY_SURFACE_SCHEMA.into(),
        id: String::new(),
        namespace: namespace.to_string(),
        profile_id: profile_id.to_string(),
        host_id: snapshot.host_id.clone(),
        host_surface_projection_digest: projection_digest,
        model_id: snapshot.model_id.clone(),
        mandatory_context_digest: snapshot.mandatory_context_digest.clone(),
        tool_source: snapshot.tool_source.clone(),
        host_capabilities: host_capabilities.clone(),
        capability_level,
    };
    let digest = record.delivery_environment_digest()?;
    record.id = delivery_surface_record_id(&digest);
    record.validate(namespace)?;
    Ok((record, digest))
}

/// Pure, read-only calculation of the delivery environment digest for a
/// prepare or verification request.
pub fn compute_delivery_environment_digest(
    namespace: &str,
    profile_id: &str,
    host_surface: &HostSurfaceRecordV2,
    snapshot: &SystemSnapshotV3,
    host_capabilities: &HostCapabilities,
    capability_level: CapabilityLevel,
) -> Result<String> {
    let (_, digest) = build_delivery_surface_record(
        namespace,
        profile_id,
        host_surface,
        snapshot,
        host_capabilities,
        capability_level,
    )?;
    Ok(digest)
}

/// Synchronizes `rsia.delivery_surface.v1` and `delivery-current-<profile_id>`
/// records for every configured serve pointer using the registered instance cap
/// [`MAX_DELIVERY_SURFACE_RECORDS`]. Must only be called by `rsia serve` at
/// startup or after successful `host_surface.register` (plan2:MT-10).
pub async fn sync_delivery_surfaces_for_configs(
    admin: &Context,
    store: &Store,
    configs: &[CompleteHostPrepareConfig],
) -> Result<DeliverySurfaceSyncOutcome> {
    sync_delivery_surfaces_with_limit(admin, store, configs, MAX_DELIVERY_SURFACE_RECORDS).await
}

/// Same as [`sync_delivery_surfaces_for_configs`] with an injectable instance
/// record cap so capacity-ceiling tests do not need to populate 10,000 rows.
pub async fn sync_delivery_surfaces_with_limit(
    admin: &Context,
    store: &Store,
    configs: &[CompleteHostPrepareConfig],
    max_records: u64,
) -> Result<DeliverySurfaceSyncOutcome> {
    admin.require(&[Role::Admin])?;
    let mut ordered: BTreeMap<String, &CompleteHostPrepareConfig> = BTreeMap::new();
    for config in configs {
        config.validate()?;
        ordered.insert(config.profile_id.clone(), config);
    }

    let mut outcome = DeliverySurfaceSyncOutcome::default();
    for (profile_id, config) in ordered {
        let mut session = store.session().await?;
        let surface =
            validate_host_surface_v2_live_in_session(&mut session, admin, &config.host_surface_id)
                .await?;
        let (record, digest) = build_delivery_surface_record(
            admin.namespace(),
            &profile_id,
            &surface,
            &config.system_snapshot,
            &config.host_capabilities,
            config.capability_level,
        )?;
        outcome.current_digests.insert(profile_id.clone(), digest);

        let selection_id = delivery_surface_selection_id(&profile_id);
        let desired_selection = DeliverySurfaceSelectionV1 {
            id: selection_id.clone(),
            schema_version: DELIVERY_SURFACE_SELECTION_SCHEMA.into(),
            profile_id: profile_id.clone(),
            record_id: record.id.clone(),
        };
        desired_selection.validate_self()?;

        let record_exists = match session
            .get::<DeliverySurfaceRecordV1>(admin, "artifact", &record.id)
            .await?
        {
            Some(existing) => {
                if fingerprint(&existing)? != fingerprint(&record)? {
                    return Err(Error::Conflict(
                        "delivery surface record id reused with different content".into(),
                    ));
                }
                let body = serde_json::to_value(&existing).map_err(|_| Error::Internal)?;
                require_content_witness(
                    &mut session,
                    admin,
                    "artifact",
                    &record.id,
                    &body,
                    Role::Admin,
                )
                .await?;
                true
            }
            None => false,
        };

        if !record_exists {
            let current_count = session
                .count_delivery_surface_records_instance(admin)
                .await?;
            if current_count >= max_records {
                eprintln!("{DELIVERY_SURFACE_CAPACITY_EXCEEDED_CLASS}");
                outcome.capacity_exceeded_profiles.push(profile_id);
                session.commit().await?;
                continue;
            }
            session
                .put(admin, "artifact", &record.id, admin.actor(), &record)
                .await?;
            session
                .put_edge(
                    admin,
                    "artifact",
                    &record.id,
                    "artifact",
                    &config.host_surface_id,
                )
                .await?;
            attest_content(&mut session, admin, "artifact", &record.id, &record).await?;
            outcome.records_written += 1;
        }

        let selection_matches = match session
            .get::<DeliverySurfaceSelectionV1>(admin, "artifact", &selection_id)
            .await?
        {
            Some(existing) if existing == desired_selection => {
                let body = serde_json::to_value(&existing).map_err(|_| Error::Internal)?;
                require_content_witness(
                    &mut session,
                    admin,
                    "artifact",
                    &selection_id,
                    &body,
                    Role::Admin,
                )
                .await
                .is_ok()
            }
            _ => false,
        };

        if !selection_matches {
            session
                .put(
                    admin,
                    "artifact",
                    &selection_id,
                    admin.actor(),
                    &desired_selection,
                )
                .await?;
            session
                .put_edge(admin, "artifact", &selection_id, "artifact", &record.id)
                .await?;
            attest_content(
                &mut session,
                admin,
                "artifact",
                &selection_id,
                &desired_selection,
            )
            .await?;
            outcome.selections_written += 1;
        }
        session.commit().await?;
    }

    Ok(outcome)
}

/// Computes sorted `delivery_mismatch` entries (capped at 200) for all pointers
/// in `current_digests` whose active release carries a differing
/// `delivery_environment_digest`, logging one stderr line per mismatch without
/// refusing startup (plan2:MT-10).
pub async fn compute_delivery_mismatches(
    admin: &Context,
    store: &Store,
    current_digests: &BTreeMap<String, String>,
) -> Result<Vec<DeliveryMismatchEntry>> {
    admin.require(&[Role::Admin])?;
    let mut session = store.session().await?;
    let mut mismatches = Vec::new();
    for (profile_id, current_digest) in current_digests {
        let pointer_id = format!("profile-pointer-{profile_id}");
        let Some(pointer) = session
            .get::<PersistentProfilePointer>(admin, "pointer", &pointer_id)
            .await?
        else {
            continue;
        };
        let Some(release_id) = &pointer.active_release_id else {
            continue;
        };
        let Some(release) = session
            .get::<PersistentRelease>(admin, "release", release_id)
            .await?
        else {
            continue;
        };
        if release.state != PersistentReleaseState::Active {
            continue;
        }
        let Some(release_digest) = &release.delivery_environment_digest else {
            continue;
        };
        if release_digest != current_digest {
            eprintln!(
                "{DELIVERY_ENVIRONMENT_MISMATCH_CODE} profile_id={profile_id} release_id={} release_delivery_environment_digest={release_digest} current_delivery_environment_digest={current_digest}",
                release.id
            );
            if mismatches.len() < MAX_DELIVERY_MISMATCH_HEALTH_ITEMS {
                mismatches.push(DeliveryMismatchEntry {
                    profile_id: profile_id.clone(),
                    release_id: release.id,
                    release_delivery_environment_digest: release_digest.clone(),
                    current_delivery_environment_digest: current_digest.clone(),
                });
            }
        }
    }
    session.commit().await?;
    Ok(mismatches)
}

/// Extracts the delivery environment digest referenced by a frozen compiler
/// profile's dependencies (if any), verifying witness, digest, and namespace.
pub(crate) async fn extract_profile_delivery_surface_digest_in_session(
    session: &mut Session,
    ctx: &Context,
    profile: &LoadedFrozenCompilerProfile,
) -> Result<Option<String>> {
    let refs: Vec<&TypedContentRef> = profile
        .dependencies
        .iter()
        .filter(|dep| dep.kind == "artifact" && dep.schema_version == DELIVERY_SURFACE_SCHEMA)
        .collect();
    if refs.is_empty() {
        return Ok(None);
    }
    if refs.len() > 1 {
        return Err(Error::Conflict("delivery_surface_incompatible".into()));
    }
    let dep = refs[0];
    let body = session
        .need::<evo_core::contract::StrictJsonValue>(ctx, "artifact", &dep.id)
        .await?
        .0;
    require_content_witness(session, ctx, "artifact", &dep.id, &body, Role::Admin).await?;
    if fingerprint(&body)? != dep.content_digest {
        return Err(Error::Conflict(
            "delivery surface dependency digest mismatch".into(),
        ));
    }
    let record: DeliverySurfaceRecordV1 = serde_json::from_value(body)
        .map_err(|_| Error::Conflict("delivery surface invalid".into()))?;
    record.validate(ctx.namespace())?;
    if record.profile_id != profile.profile_id {
        return Err(Error::Conflict("delivery_surface_not_current".into()));
    }
    Ok(Some(record.delivery_environment_digest()?))
}

/// Loads the currently selected delivery environment digest from
/// `delivery-current-<profile_id>`, verifying Admin content witnesses on both
/// the selection and target record.
pub async fn load_selected_delivery_surface_digest_in_session(
    session: &mut Session,
    ctx: &Context,
    profile_id: &str,
) -> Result<Option<String>> {
    identifier(profile_id)?;
    let selection_id = delivery_surface_selection_id(profile_id);
    let Some(sel_val) = session
        .get::<evo_core::contract::StrictJsonValue>(ctx, "artifact", &selection_id)
        .await?
        .map(|v| v.0)
    else {
        return Ok(None);
    };
    require_content_witness(
        session,
        ctx,
        "artifact",
        &selection_id,
        &sel_val,
        Role::Admin,
    )
    .await?;
    let selection: DeliverySurfaceSelectionV1 = serde_json::from_value(sel_val)
        .map_err(|_| Error::Conflict("delivery surface selection invalid".into()))?;
    selection.validate_self()?;
    if selection.profile_id != profile_id {
        return Err(Error::Conflict("delivery_surface_not_current".into()));
    }
    let rec_val = session
        .need::<evo_core::contract::StrictJsonValue>(ctx, "artifact", &selection.record_id)
        .await?
        .0;
    require_content_witness(
        session,
        ctx,
        "artifact",
        &selection.record_id,
        &rec_val,
        Role::Admin,
    )
    .await?;
    let record: DeliverySurfaceRecordV1 = serde_json::from_value(rec_val)
        .map_err(|_| Error::Conflict("delivery surface record invalid".into()))?;
    record.validate(ctx.namespace())?;
    if record.profile_id != profile_id {
        return Err(Error::Conflict("delivery_surface_not_current".into()));
    }
    Ok(Some(record.delivery_environment_digest()?))
}

/// Checks that `candidate`'s pinned compiler profile delivery surface digest
/// (when present) matches the currently active delivery environment digest
/// computed by `rsia serve` (`live_current_digests`) or persisted in
/// `delivery-current-<profile_id>`. Refuses with `delivery_surface_changed`
/// before any ticket write or model call (plan2:MT-10).
pub(crate) async fn check_candidate_delivery_surface_current_in_session(
    session: &mut Session,
    ctx: &Context,
    candidate: &crate::release_store::ReadCandidate,
    live_current_digests: Option<&BTreeMap<String, String>>,
) -> Result<()> {
    if !candidate.is_current() {
        return Ok(());
    }
    let current_candidate = candidate.current()?;
    let original_bundle = crate::compiler::read_current_parent_bundle_in_session(
        session,
        ctx,
        &current_candidate.bundle.digest,
        &current_candidate.environment_digest,
        current_candidate.revoke_watermark,
        &mut std::collections::BTreeSet::new(),
    )
    .await?;
    let Some(pinned_digest) = extract_profile_delivery_surface_digest_in_session(
        session,
        ctx,
        &original_bundle.original_baseline,
    )
    .await?
    else {
        return Ok(());
    };
    let profile_id = &original_bundle.original_baseline.profile_id;
    let current_digest = match live_current_digests {
        Some(map) => map.get(profile_id).cloned(),
        None => load_selected_delivery_surface_digest_in_session(session, ctx, profile_id).await?,
    };
    if current_digest.as_deref() != Some(pinned_digest.as_str()) {
        return Err(Error::Conflict(DELIVERY_SURFACE_CHANGED_CODE.into()));
    }
    Ok(())
}

/// Verifies that a release carrying `delivery_environment_digest` still matches
/// `delivery-current-<profile_id>` before `Canary`, `Activate`, or `Rollback`
/// mutates release or pointer state (plan2:MT-10).
pub(crate) async fn require_release_delivery_surface_current_in_session(
    session: &mut Session,
    ctx: &Context,
    release: &PersistentRelease,
) -> Result<()> {
    let Some(expected) = release.delivery_environment_digest.as_deref() else {
        return Ok(());
    };
    let current =
        load_selected_delivery_surface_digest_in_session(session, ctx, &release.profile_id).await?;
    if current.as_deref() != Some(expected) {
        return Err(Error::Conflict(DELIVERY_SURFACE_CHANGED_CODE.into()));
    }
    Ok(())
}

/// Validates a typed delivery surface dependency body from storage (used by
/// `formal_authority::supported_node_schema`).
pub(crate) fn validate_delivery_surface_body(id: &str, body: &Value) -> Result<()> {
    let record: DeliverySurfaceRecordV1 = serde_json::from_value(body.clone())
        .map_err(|_| Error::Conflict("invalid delivery surface dependency".into()))?;
    if record.id != id {
        return Err(Error::Conflict("delivery surface id alias".into()));
    }
    record.validate_self()
}

/// Validates a typed delivery surface selection body from storage (used by
/// `formal_authority::supported_node_schema`).
pub(crate) fn validate_delivery_surface_selection_body(id: &str, body: &Value) -> Result<()> {
    let selection: DeliverySurfaceSelectionV1 = serde_json::from_value(body.clone())
        .map_err(|_| Error::Conflict("invalid delivery surface selection dependency".into()))?;
    if selection.id != id {
        return Err(Error::Conflict(
            "delivery surface selection id alias".into(),
        ));
    }
    selection.validate_self()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{StoredRunRecord, StoredTraceAuthority};
    use crate::formal_authority::{
        CompilerInputRequest, EmptyRootAuthorization, EpisodeCostRecord, ExternalServiceCategory,
        FormalOperatorCommand, FormalProviderCaptureRecord, FrozenCompilerProfileV2, HOST_SCHEMA,
        LoadedRegisteredFormalHost, METER_SCHEMA, PRINCIPALS_SCHEMA, PROVIDER_CURRENT_SCHEMA,
        RegisteredExternalProviderV2, RegisteredExternalProviderV3, RegisteredFormalHost,
        RegisteredFormalHostV2, RegisteredPrincipal, RegisteredPrincipalSet,
        RegisteredResourceInstrumentation, attest_content, content_digest, empty_root_strategy,
        test_socket_authority,
    };
    use crate::hosts::register_reviewed_host_surface_json;
    use crate::model::FormalTaskRequest;
    use crate::release_store::{CurrentStageBundleRequest, TypedSourceRef};
    use crate::service::HostService;
    use crate::streaming_evaluator::{
        EvaluationEvidenceScope, ExecutionReceiptRequest, ExecutionSide, FixedGraderMethod,
        FixedGraderSpec, FrozenOracleEntry, GraderReceiptRequest, IndependentEvaluationControl,
        IssueTicketRequest, ProtectedHoldoutRecordV2, ProtectedInputRef,
        RegisteredEvaluationControlV3, StartExecutionRequest, storage_id,
    };
    use evo_core::contract::{
        HostSurfaceClassificationV2, HostSurfaceRegistrationV2, ImproverPatch, MODEL_TOOLS,
        PatchOp, Profile, ReviewedHostSourceEnvelopeV1, SkillPatch, SkillSnapshot, SurfaceCoverage,
        SystemSnapshot, ToolSourceV1,
    };
    use evo_core::evaluation::{
        CompleteEpisodeCostMeasurements, ExperimentPlan, FixedOptimizerArm, FixedOptimizerSpec,
        FixedRegressionThreshold, FormalExperimentPlanV41, FormalStatisticalUnit, Money,
        OptimizationBudgetPlan, OptimizerComparisonContract, ProfileKind, RootStageBudgetPlanV1,
    };
    use evo_core::evidence::{ExecutionAttestation, Purpose, TaskOrigin};
    use evo_core::holdout::{
        AnchorCoverageMatrix, CriticalCapabilityCoverage, FrozenCandidatePair, HoldoutManifest,
        SequentialMode,
    };
    use evo_core::optimization::{OptimizationTrace, TraceOutcome};
    use evo_core::prepare_contract::HostPrepareConfig;
    use evo_core::sequential::{AlphaAllocation, FormalClaimKind, ResearchFamilyAlphaPlan};
    use evo_core::{Strategy, hash};
    use evo_storage::budget::{
        BudgetArtifact, BudgetCallFence, BudgetCallReservation, BudgetExecutionProvenance,
        BudgetStage, E05TicketWitness, ModelCallSettlementEvidence, RootBudgetAuthorization,
        RootStagePlanBindRequest, StagePlanAttribution, UsageCharge,
    };
    use serde_json::json;
    use std::collections::BTreeSet;
    use std::io::{BufRead, BufReader, Write};
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};
    use tempfile::TempDir;

    const NS: &str = "n";
    const BASE_PROFILE: &str = "default";
    const CHILD_ENV: &str = "RSIA_MT10_DELIVERY_CHILD";
    const GRADER_KEY: &str = "RSIA_MT10_GRADER_CREDENTIAL";
    const GRADER_SECRET: &str = "mt10-grader-private-credential-0123456789abcdef";
    const ADMIN_SECRET: &str = "mt10-admin-private-credential-0123456789abcdef0";
    const HOST_SECRET: &str = "mt10-host-private-credential-0123456789abcdef01";
    const WORKER_SECRET: &str = "mt10-worker-private-credential-0123456789abcdef";
    const ADMIN_ACTOR: &str = "service-admin";
    const GRADER_ACTOR: &str = "service-evaluator";
    const HOST_ACTOR: &str = "formal-host-actor";
    const WORKER_ACTOR: &str = "formal-worker-actor";
    const MANDATORY_CTX: &str = "mt10-formal-mandatory-context";
    const ROTATING: u32 = 20;

    fn d(label: &str) -> String {
        hash(label.as_bytes())
    }

    fn ctx(role: Role, actor: &str) -> Context {
        Context::new(NS, actor, role).unwrap()
    }

    fn principal(uid: u32, actor: &str, secret: &str) -> RegisteredPrincipal {
        RegisteredPrincipal {
            uid,
            actor: actor.into(),
            principal: hash(secret.as_bytes()),
            credential_digest: hash(secret.as_bytes()),
        }
    }

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf()
    }

    fn rsia_bin() -> PathBuf {
        let bin = repo_root().join("target/debug/rsia");
        assert!(
            bin.is_file(),
            "missing built rsia binary at {}",
            bin.display()
        );
        bin
    }

    fn sample_http_tool_source() -> ToolSourceV1 {
        let paths = [
            "/v1/tools/prepare",
            "/v1/tools/feedback",
            "/v1/tools/propose",
            "/v1/tools/inspect",
        ];
        ToolSourceV1 {
            schema_version: evo_core::contract::TOOL_SOURCE_SCHEMA.into(),
            domain: "http_protocol".into(),
            producer_id: "evo-http.typed_routes".into(),
            producer_version: "rsia.http_typed_routes.v1".into(),
            definitions: MODEL_TOOLS
                .into_iter()
                .zip(paths)
                .map(|(name, path)| {
                    json!({
                        "name": name,
                        "path": path,
                        "method": "POST",
                        "input_schema": {"type": "object"}
                    })
                })
                .collect(),
        }
    }

    async fn register_surface(
        admin: &Context,
        store: &Store,
        id: &str,
        host: &str,
        version: &str,
        default_value: &str,
    ) -> HostSurfaceRecordV2 {
        let original = json!({
            "schema_version": "rsia.host_reviewed_declarations.v1",
            "host": host,
            "host_version": version,
            "declarations": [{
                "name": "model",
                "value_type": "string",
                "enum_values": [],
                "default": {"kind": "value", "value": default_value}
            }]
        });
        let source = ReviewedHostSourceEnvelopeV1 {
            schema_version: "rsia.host_source_envelope.v1".into(),
            source_kind: "reviewed_fixture".into(),
            source_schema: "rsia.host_reviewed_declarations.v1".into(),
            extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
            original_utf8: serde_json::to_string(&original).unwrap(),
        };
        register_reviewed_host_surface_json(
            admin,
            store,
            id,
            &serde_json::to_string(&source).unwrap(),
            HostSurfaceRegistrationV2 {
                adapter_version: "1.0.0".into(),
                classifications: vec![HostSurfaceClassificationV2 {
                    name: "model".into(),
                    coverage: SurfaceCoverage::RuntimeOwned,
                    mapped_field: None,
                    consumer: None,
                    reason: "runtime owned".into(),
                    renamed_from: None,
                    test_ref: None,
                    capability: None,
                }],
                retired: vec![],
            },
            None,
        )
        .await
        .unwrap()
    }

    fn make_prepare_config(
        profile_id: &str,
        surface: &HostSurfaceRecordV2,
    ) -> CompleteHostPrepareConfig {
        let fs_read = BTreeSet::from(["fs_read".to_string()]);
        let legacy = HostPrepareConfig {
            profile_id: profile_id.into(),
            system_snapshot: SystemSnapshot {
                schema_version: "rsia.system_snapshot.v2".into(),
                profile_id: profile_id.into(),
                host_id: surface.manifest.host.clone(),
                host_version: surface.manifest.host_version.clone(),
                model_id: "disabled".into(),
                tools: vec![],
                mandatory_context_digest: hash(b"mt10-mandatory"),
            },
            host_surface_id: surface.id.clone(),
            host_capabilities: HostCapabilities {
                available: fs_read.clone(),
                granted: fs_read,
            },
            evolution_enabled: true,
            capability_level: CapabilityLevel::ToolOnly,
        };
        CompleteHostPrepareConfig::from_producer(&legacy, sample_http_tool_source()).unwrap()
    }

    fn sqlite_count_schema(db_path: &Path, schema: &str) -> usize {
        let script = r#"
import os, shutil, sqlite3, sys, tempfile
src, schema = sys.argv[1], sys.argv[2]
with tempfile.TemporaryDirectory() as td:
    dst = os.path.join(td, "c.sqlite3")
    shutil.copy2(src, dst)
    for suf in ("-wal", "-shm"):
        if os.path.exists(src + suf):
            shutil.copy2(src + suf, dst + suf)
    con = sqlite3.connect(dst)
    n = con.execute(
        "SELECT COUNT(*) FROM objects WHERE kind='artifact' AND json_valid(body) AND json_extract(body, '$.schema_version') = ?",
        (schema,),
    ).fetchone()[0]
    con.close()
print(n)
"#;
        let out = Command::new("python3")
            .args(["-c", script, db_path.to_str().unwrap(), schema])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    fn sqlite_count_service_runs(db_path: &Path) -> usize {
        let script = r#"
import os, shutil, sqlite3, sys, tempfile
src = sys.argv[1]
with tempfile.TemporaryDirectory() as td:
    dst = os.path.join(td, "r.sqlite3")
    shutil.copy2(src, dst)
    for suf in ("-wal", "-shm"):
        if os.path.exists(src + suf):
            shutil.copy2(src + suf, dst + suf)
    con = sqlite3.connect(dst)
    n = con.execute(
        "SELECT COUNT(*) FROM objects WHERE kind='artifact' AND id LIKE 'run-%' AND id NOT LIKE 'run-snapshot-%'",
    ).fetchone()[0]
    con.close()
print(n)
"#;
        let out = Command::new("python3")
            .args(["-c", script, db_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    async fn seed_pointer_with_delivery_release(
        store: &Store,
        admin: &Context,
        profile_id: &str,
        rel: &PersistentRelease,
    ) {
        let host = RegisteredFormalHost {
            id: format!("host-seed-{profile_id}"),
            schema_version: HOST_SCHEMA.into(),
            namespace: NS.into(),
            host_id: "seed-host".into(),
            host_version: "1.0.0".into(),
            code_digest: d("seed-code"),
            grader_code_digest: d("seed-grader-code"),
            host_uid: 11_001,
            grader_uid: 11_002,
            administrator_uid: 11_003,
            host_workspace: "/seed/host".into(),
            grader_workspace: "/seed/grader".into(),
            grader_credential_environment_key: "RSIA_SEED_GRADER_KEY".into(),
            host_principal: d("seed-host-p"),
            grader_principal: d("seed-grader-p"),
            administrator_principal: d("seed-admin-p"),
            worker_principal: d("seed-worker-p"),
            credential_binding_digest: d("seed-cred-bind"),
            isolated_workspace_digest: d("seed-host-ws"),
            grader_workspace_digest: d("seed-grader-ws"),
            snapshot: SystemSnapshot {
                schema_version: "rsia.system_snapshot.v2".into(),
                profile_id: profile_id.into(),
                host_id: "seed-host".into(),
                host_version: "1.0.0".into(),
                model_id: "disabled".into(),
                tools: vec![],
                mandatory_context_digest: d("seed-mc"),
            },
            capabilities: HostCapabilities {
                available: BTreeSet::new(),
                granted: BTreeSet::new(),
            },
            host_surface_digest: d("seed-surf"),
            adapter_digest: d("seed-adapter"),
            authorized_by: ADMIN_ACTOR.into(),
        };
        let prof_id = format!("prof-seed-{profile_id}");
        let prof_body = json!({
            "id": prof_id,
            "host_registration_id": host.id,
        });
        let sel_id = format!("formal-profile-{profile_id}");
        let sel_body = json!({
            "id": sel_id,
            "schema_version": "rsia.formal_profile_selection.v1",
            "profile_id": profile_id,
            "registration_id": prof_id,
            "registration_digest": fingerprint(&prof_body).unwrap(),
        });
        let ptr = PersistentProfilePointer {
            id: format!("profile-pointer-{profile_id}"),
            schema_version: "rsia.profile_pointer.v1".into(),
            profile_id: profile_id.into(),
            active_release_id: Some(rel.id.clone()),
            active_bundle_digest: Some(rel.bundle_digest.clone()),
            epoch: 1,
        };
        let audit_admin = |kind: &str, id: &str, body_digest: String| {
            let op = format!(
                "formal.admin.content.v1.{}",
                fingerprint(&(NS, kind, id)).unwrap()
            );
            let ent = fingerprint(&(NS, kind, id, body_digest)).unwrap();
            (op, ent)
        };
        let mut s = store.session().await.unwrap();
        s.put(admin, "artifact", &host.id, ADMIN_ACTOR, &host)
            .await
            .unwrap();
        let (op, ent) = audit_admin("artifact", &host.id, content_digest(&host).unwrap());
        s.audit(admin, &op, &ent).await.unwrap();
        s.put(admin, "artifact", &prof_id, ADMIN_ACTOR, &prof_body)
            .await
            .unwrap();
        let (op, ent) = audit_admin("artifact", &prof_id, content_digest(&prof_body).unwrap());
        s.audit(admin, &op, &ent).await.unwrap();
        s.put(admin, "artifact", &sel_id, ADMIN_ACTOR, &sel_body)
            .await
            .unwrap();
        let (op, ent) = audit_admin("artifact", &sel_id, content_digest(&sel_body).unwrap());
        s.audit(admin, &op, &ent).await.unwrap();
        s.put(admin, "release", &rel.id, ADMIN_ACTOR, rel)
            .await
            .unwrap();
        let (op, ent) = audit_admin("release", &rel.id, content_digest(rel).unwrap());
        s.audit(admin, &op, &ent).await.unwrap();
        s.put(admin, "pointer", &ptr.id, ADMIN_ACTOR, &ptr)
            .await
            .unwrap();
        let (op, ent) = audit_admin("pointer", &ptr.id, content_digest(&ptr).unwrap());
        s.audit(admin, &op, &ent).await.unwrap();
        s.commit().await.unwrap();
    }

    #[tokio::test]
    async fn projection_digest_ignores_patch_version_but_tracks_surface_content() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(&dir.path().join("proj.sqlite3")).await.unwrap();
        let admin = ctx(Role::Admin, ADMIN_ACTOR);

        let v100 = register_surface(&admin, &store, "hc-a-100", "hc-a", "1.0.0", "disabled").await;
        let v101 = register_surface(&admin, &store, "hc-a-101", "hc-a", "1.0.1", "disabled").await;
        let v100_diff = register_surface(
            &admin,
            &store,
            "hc-a-diff",
            "hc-a",
            "1.0.0",
            "other-default",
        )
        .await;

        let d100 = host_surface_projection_digest(&v100).unwrap();
        let d101 = host_surface_projection_digest(&v101).unwrap();
        let d_diff = host_surface_projection_digest(&v100_diff).unwrap();
        assert_eq!(
            d100, d101,
            "patch version bump must not change projection digest"
        );
        assert_ne!(d100, d_diff, "content change must change projection digest");

        let cfg100 = make_prepare_config("base:hc-a:http", &v100);
        let cfg101 = make_prepare_config("base:hc-a:http", &v101);
        let (rec100, dig100) = build_delivery_surface_record(
            NS,
            &cfg100.profile_id,
            &v100,
            &cfg100.system_snapshot,
            &cfg100.host_capabilities,
            cfg100.capability_level,
        )
        .unwrap();
        let (rec101, dig101) = build_delivery_surface_record(
            NS,
            &cfg101.profile_id,
            &v101,
            &cfg101.system_snapshot,
            &cfg101.host_capabilities,
            cfg101.capability_level,
        )
        .unwrap();
        assert_eq!(dig100, dig101);
        assert_eq!(rec100.id, rec101.id);

        // Tampered id or wrong namespace fails closed.
        let mut tampered = rec100.clone();
        tampered.id = format!("delivery-surface-{}", "0".repeat(64));
        assert!(tampered.validate(NS).is_err());
        assert!(rec100.validate("other-ns").is_err());
        store.close().await;
    }

    #[tokio::test]
    async fn sync_idempotent_zero_writes_and_capacity_cap_keeps_serve_alive() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("cap.sqlite3");
        let store = Store::open(&db).await.unwrap();
        let admin = ctx(Role::Admin, ADMIN_ACTOR);

        let sa1 = register_surface(&admin, &store, "hc-a-1", "hc-a", "1.0.0", "disabled").await;
        let sb1 = register_surface(&admin, &store, "hc-b-1", "hc-b", "1.0.0", "disabled").await;
        let sa2 = register_surface(&admin, &store, "hc-a-2", "hc-a", "1.0.0", "changed").await;

        let cfgs1 = vec![
            make_prepare_config("base:hc-a:http", &sa1),
            make_prepare_config("base:hc-b:http", &sb1),
        ];
        let first = sync_delivery_surfaces_with_limit(&admin, &store, &cfgs1, 2)
            .await
            .unwrap();
        assert_eq!(first.records_written, 2);
        assert_eq!(first.selections_written, 2);
        assert!(first.capacity_exceeded_profiles.is_empty());

        // Repeat with identical content -> strictly zero writes.
        let second = sync_delivery_surfaces_with_limit(&admin, &store, &cfgs1, 2)
            .await
            .unwrap();
        assert_eq!(second.records_written, 0);
        assert_eq!(second.selections_written, 0);
        assert!(second.capacity_exceeded_profiles.is_empty());

        // At cap=2, hc-a changes content while hc-b stays identical:
        // hc-a is NOT written, delivery-current-base:hc-a:http stays pointing to old record,
        // hc-b stays unaffected, and current_digests still reports hc-a's new digest.
        let cfgs2 = vec![
            make_prepare_config("base:hc-a:http", &sa2),
            make_prepare_config("base:hc-b:http", &sb1),
        ];
        let capped = sync_delivery_surfaces_with_limit(&admin, &store, &cfgs2, 2)
            .await
            .unwrap();
        assert_eq!(capped.records_written, 0);
        assert_eq!(capped.selections_written, 0);
        assert_eq!(
            capped.capacity_exceeded_profiles,
            vec!["base:hc-a:http".to_string()]
        );
        assert_ne!(
            capped.current_digests["base:hc-a:http"],
            first.current_digests["base:hc-a:http"]
        );

        let mut s = store.session().await.unwrap();
        assert_eq!(
            s.count_delivery_surface_records_instance(&admin)
                .await
                .unwrap(),
            2
        );
        let selected_a =
            load_selected_delivery_surface_digest_in_session(&mut s, &admin, "base:hc-a:http")
                .await
                .unwrap();
        assert_eq!(
            selected_a,
            Some(first.current_digests["base:hc-a:http"].clone())
        );
        let selected_b =
            load_selected_delivery_surface_digest_in_session(&mut s, &admin, "base:hc-b:http")
                .await
                .unwrap();
        assert_eq!(
            selected_b,
            Some(first.current_digests["base:hc-b:http"].clone())
        );
        s.commit().await.unwrap();
        store.close().await;
    }

    fn spawn_serve(
        db_path: &Path,
        bind: &str,
        identities_file: &Path,
        admin_tok: &str,
        eval_tok: &str,
        stderr_path: &Path,
    ) -> ChildGuard {
        let mut cmd = Command::new(rsia_bin());
        cmd.args([
            "serve",
            "--bind",
            bind,
            "--data",
            db_path.to_str().unwrap(),
            "--namespace",
            NS,
            "--evaluator-actor",
            GRADER_ACTOR,
        ])
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("RSIA_AGENT_IDENTITIES_FILE", identities_file)
        .env("RSIA_ADMIN_TOKEN", admin_tok)
        .env("RSIA_EVALUATOR_TOKEN", eval_tok)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(std::fs::File::create(stderr_path).unwrap()));
        ChildGuard(cmd.spawn().expect("spawn rsia serve"))
    }

    async fn wait_healthz(client: &reqwest::Client, bind: &str, stderr_path: &Path) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Ok(resp) = client.get(format!("http://{bind}/healthz")).send().await
                && resp.status().is_success()
            {
                return;
            }
            if Instant::now() >= deadline {
                let stderr = std::fs::read_to_string(stderr_path).unwrap_or_default();
                panic!("rsia serve at {bind} failed to start; stderr:\n{stderr}");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn free_bind_addr() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().to_string()
    }

    fn make_formal_host_and_principals(
        profile_id: &str,
        workspace: &Path,
        grader_uid: u32,
        host_uid: u32,
        admin_uid: u32,
        worker_uid: u32,
        grader_code: &str,
    ) -> (LoadedRegisteredFormalHost, RegisteredPrincipalSet) {
        let snapshot = SystemSnapshotV3 {
            schema_version: "rsia.system_snapshot.v3".into(),
            profile_id: profile_id.into(),
            host_id: "eval-exec-host".into(),
            host_version: "1.0.0".into(),
            model_id: "eval-chat-model".into(),
            tools: vec![],
            tool_source: ToolSourceV1 {
                schema_version: evo_core::contract::TOOL_SOURCE_SCHEMA.into(),
                domain: "registered_chat_wire_v1_adapter".into(),
                producer_id: "evo-engine.RegisteredExternalTransport".into(),
                producer_version: "rsia.chat_wire_v1.native_tool_contract.v1".into(),
                definitions: vec![],
            },
            mandatory_context_digest: hash(MANDATORY_CTX.as_bytes()),
        };
        let caps = HostCapabilities {
            available: BTreeSet::new(),
            granted: BTreeSet::new(),
        };
        let host_p = principal(host_uid, HOST_ACTOR, HOST_SECRET);
        let grader_p = principal(grader_uid, GRADER_ACTOR, GRADER_SECRET);
        let admin_p = principal(admin_uid, ADMIN_ACTOR, ADMIN_SECRET);
        let worker_p = principal(worker_uid, WORKER_ACTOR, WORKER_SECRET);
        let mut host = RegisteredFormalHostV2 {
            id: String::new(),
            schema_version: crate::formal_authority::HOST_SCHEMA_V2.into(),
            namespace: NS.into(),
            host_id: snapshot.host_id.clone(),
            host_version: snapshot.host_version.clone(),
            code_digest: d("eval-host-code"),
            grader_code_digest: grader_code.into(),
            host_uid,
            grader_uid,
            administrator_uid: admin_uid,
            host_workspace: "/mt10/isolated-host-workspace".into(),
            grader_workspace: workspace.to_string_lossy().into_owned(),
            grader_credential_environment_key: GRADER_KEY.into(),
            host_principal: host_p.principal.clone(),
            grader_principal: grader_p.principal.clone(),
            administrator_principal: admin_p.principal.clone(),
            worker_principal: worker_p.principal.clone(),
            credential_binding_digest: String::new(),
            isolated_workspace_digest: d("eval-host-workspace"),
            grader_workspace_digest: hash(workspace.to_string_lossy().as_bytes()),
            snapshot,
            capabilities: caps,
            host_surface_digest: d("eval-host-surface"),
            adapter_digest: d("eval-host-adapter"),
            authorized_by: ADMIN_ACTOR.into(),
        };
        let mut set = RegisteredPrincipalSet {
            id: String::new(),
            schema_version: PRINCIPALS_SCHEMA.into(),
            namespace: NS.into(),
            host_registration_id: String::new(),
            version: 1,
            host: host_p,
            grader: grader_p,
            administrator: admin_p,
            worker: worker_p,
        };
        host.credential_binding_digest = set.credential_binding_digest_v2().unwrap();
        host.id = host.recompute_id().unwrap();
        set.host_registration_id = host.id.clone();
        set.id = format!("formal-principals-{}", host.id);
        host.validate_content().unwrap();
        let loaded: LoadedRegisteredFormalHost = host.into();
        (loaded, set)
    }

    fn make_source(id: &str) -> StoredTraceAuthority {
        let body = format!("trusted development trace for {id}");
        StoredTraceAuthority {
            schema_version: "rsia.optimization.source.v1".into(),
            record: StoredRunRecord {
                id: id.into(),
                body: body.as_bytes().to_vec(),
                parent_family: format!("family-{id}"),
                task_origin: TaskOrigin::TrustedRun,
                execution_attestation: ExecutionAttestation::TrustedHost,
                purpose: Purpose::Development,
            },
            trace: OptimizationTrace {
                run_id: id.into(),
                parent_family: format!("family-{id}"),
                source_digest: hash(body.as_bytes()),
                purpose: Purpose::Development,
                outcome: TraceOutcome::Success,
                diagnosis: None,
                excerpt: body.clone(),
                seed: 1,
            },
            excerpt_start: 0,
            excerpt_end: body.len(),
        }
    }

    struct PromotionState {
        host: LoadedRegisteredFormalHost,
        set: RegisteredPrincipalSet,
        authority: std::sync::Arc<test_socket_authority::SocketAuthoritySession>,
        provider: RegisteredExternalProviderV3,
        meter: RegisteredResourceInstrumentation,
        frozen: FrozenCompilerProfileV2,
        parent_digest: String,
        parent_skill: SkillSnapshot,
        parent_strategy: Strategy,
        baseline_bundle: Option<evo_core::contract::ResolvedBundleV3>,
    }

    /// Runs a complete, non-bypassed `Current` formal evaluation and promotes
    /// a candidate to `Active` via real framed Unix socket `Approve`, `Canary`,
    /// and `Activate` commands.
    #[allow(clippy::too_many_arguments)]
    async fn run_formal_promotion_over_socket(
        db_path: &Path,
        profile_id: &str,
        delivery_surface_ref: Option<TypedContentRef>,
        skill_content: &str,
        workspace: &Path,
        grader_uid: u32,
        host_uid: u32,
        admin_uid: u32,
        worker_uid: u32,
        grader_code: &str,
        suffix: &str,
        existing_state: Option<PromotionState>,
        expected_pointer_epoch: u64,
        provider_endpoint: Option<&str>,
    ) -> (PromotionState, PersistentRelease) {
        let (state, approved) = run_formal_approve_over_socket(
            db_path,
            profile_id,
            delivery_surface_ref,
            skill_content,
            workspace,
            grader_uid,
            host_uid,
            admin_uid,
            worker_uid,
            grader_code,
            suffix,
            existing_state,
            provider_endpoint,
        )
        .await;
        let admin_peer =
            crate::executor::ObservedPeerIdentity::for_test(admin_uid, 100, Some(9001));
        state
            .authority
            .send(
                db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                FormalOperatorCommand::Canary {
                    release_id: approved.id.clone(),
                },
            )
            .await
            .unwrap();
        let activated_val = state
            .authority
            .send(
                db_path,
                admin_peer,
                ADMIN_SECRET,
                FormalOperatorCommand::Activate {
                    release_id: approved.id.clone(),
                    expected_pointer_epoch,
                },
            )
            .await
            .unwrap();
        let activated: PersistentRelease = serde_json::from_value(activated_val).unwrap();
        (state, activated)
    }

    struct PreparedEvalCandidate {
        candidate_id: String,
        control_id: String,
        holdout_id: String,
        ticket_id: String,
        billing_scope: String,
        attempt_id: String,
        pricing_version: String,
        source_ids: Vec<String>,
        candidate_bundle: evo_core::contract::ResolvedBundleV3,
        compiler_binding_digest: String,
    }

    /// Runs a complete, non-bypassed `Current` formal evaluation through real
    /// framed Unix socket `Approve`, leaving the release in `Approved` state.
    #[allow(clippy::too_many_arguments)]
    async fn run_formal_approve_over_socket(
        db_path: &Path,
        profile_id: &str,
        delivery_surface_ref: Option<TypedContentRef>,
        skill_content: &str,
        workspace: &Path,
        grader_uid: u32,
        host_uid: u32,
        admin_uid: u32,
        worker_uid: u32,
        grader_code: &str,
        suffix: &str,
        existing_state: Option<PromotionState>,
        provider_endpoint: Option<&str>,
    ) -> (PromotionState, PersistentRelease) {
        let (state, prepared) = register_evaluation_candidate_over_socket(
            db_path,
            profile_id,
            delivery_surface_ref,
            skill_content,
            workspace,
            grader_uid,
            host_uid,
            admin_uid,
            worker_uid,
            grader_code,
            suffix,
            existing_state,
            provider_endpoint,
        )
        .await;
        let admin_peer =
            crate::executor::ObservedPeerIdentity::for_test(admin_uid, 100, Some(9001));
        let complete_snap = state.host.complete().unwrap().snapshot.clone();
        let PreparedEvalCandidate {
            candidate_id,
            control_id,
            holdout_id,
            ticket_id,
            billing_scope,
            attempt_id,
            pricing_version,
            source_ids,
            candidate_bundle,
            compiler_binding_digest,
        } = prepared;
        let PromotionState {
            host,
            set,
            authority,
            provider,
            meter,
            frozen,
            parent_digest,
            parent_skill,
            parent_strategy,
            baseline_bundle,
        } = state;
        let baseline_bundle = baseline_bundle.expect("registered baseline bundle");

        // Issue ticket, execute/grade targets, seal budget, record episode cost, finalize.
        let report_id = {
            let store = Store::open(db_path).await.unwrap();
            let grader_c = ctx(Role::Evaluator, GRADER_ACTOR);
            let host_c = ctx(Role::Host, HOST_ACTOR);
            let admin_c = ctx(Role::Admin, ADMIN_ACTOR);
            let task_input = |tid: &str| format!("task input for {tid}");

            let ticket = IndependentEvaluationControl::issue_ticket(
                &grader_c,
                &store,
                IssueTicketRequest {
                    ticket_id: ticket_id.clone(),
                    registration_id: control_id.clone(),
                    holdout_id: holdout_id.clone(),
                    issued_at_unix_seconds: 10,
                },
            )
            .await
            .unwrap();
            let actual_ticket_id = ticket.id.clone();

            let provider_digest = fingerprint(&provider).unwrap();
            let host_digest = fingerprint(&host).unwrap();

            let ticket_storage_id = storage_id("evaluation_ticket_v2", &actual_ticket_id).unwrap();
            let mut ordinal = 0usize;
            for target in &ticket.targets {
                let is_anchor = target.target_id.starts_with('a');
                let mut side_receipts = Vec::new();
                for side in [ExecutionSide::Candidate, ExecutionSide::Baseline] {
                    ordinal += 1;
                    let answer = if side == ExecutionSide::Candidate || is_anchor {
                        "ok"
                    } else {
                        "miss"
                    };
                    let output_utf8 = json!({"answer": answer}).to_string();
                    let call_id = format!("call-{suffix}-{ordinal}");
                    let now = 20 + ordinal as i64;
                    let applied_bundle = if side == ExecutionSide::Candidate {
                        &candidate_bundle
                    } else {
                        &baseline_bundle
                    };
                    let read_bundle =
                        crate::compiler::ReadBundle::from_current(applied_bundle.clone()).unwrap();
                    let projection = crate::compiler::projection_for_loaded_snapshot(
                        &read_bundle,
                        &complete_snap.clone().into(),
                        true,
                    )
                    .unwrap();
                    let task_input_utf8 = task_input(&target.target_id);
                    let task = IndependentEvaluationControl::broker_task(
                        &host_c,
                        &store,
                        &actual_ticket_id,
                        &target.target_id,
                        side,
                    )
                    .await
                    .unwrap();
                    let request_digest = task.request_digest.clone();
                    let formal_req = FormalTaskRequest {
                        candidate_id: candidate_id.clone(),
                        profile_registration_id: frozen.id.clone(),
                        compiler_binding_digest: compiler_binding_digest.clone(),
                        model_digest: provider.model_digest.clone(),
                        task,
                        mandatory_context: MANDATORY_CTX.into(),
                        task_input_utf8: task_input_utf8.clone(),
                        projection: projection.clone(),
                    };
                    let mut application = vec![json!({"role":"system","content":MANDATORY_CTX})];
                    for inst in &projection.instructions {
                        application.push(json!({"role":"system","content":inst}));
                    }
                    application.push(json!({"role":"user","content":task_input_utf8}));
                    let application_digest = fingerprint(&application).unwrap();

                    let fence = BudgetCallFence {
                        billing_scope: billing_scope.clone(),
                        call_id: call_id.clone(),
                        actual_input_digest: request_digest.clone(),
                        lease_token: format!("lease-{suffix}-{ordinal}"),
                        lease_epoch: 1,
                        now: now + 1,
                    };
                    {
                        let mut s = store.session().await.unwrap();
                        let stored_ticket = s
                            .object_row(&host_c, "artifact", &ticket_storage_id)
                            .await
                            .unwrap()
                            .expect("persisted ticket row");
                        let ticket_body: Value = serde_json::from_str(&stored_ticket.body).unwrap();
                        let current_ticket_digest = canonical_fingerprint(&ticket_body).unwrap();
                        s.reserve_budget_call_with_stage_plan_typed(
                            &host_c,
                            &BudgetCallReservation {
                                billing_scope: billing_scope.clone(),
                                call_id: call_id.clone(),
                                dispatch_group_id: actual_ticket_id.clone(),
                                stage: BudgetStage::TaskExecution,
                                actual_input_digest: request_digest.clone(),
                                request_artifact: Some(
                                    BudgetArtifact::from_serializable(
                                        "rsia.formal_task_request.v1",
                                        &formal_req,
                                    )
                                    .unwrap(),
                                ),
                                max_cost_micros: 100,
                                lease_token: fence.lease_token.clone(),
                                lease_until: now + 1_000,
                                now,
                            },
                            &source_ids,
                            &StagePlanAttribution::E05Ticket(E05TicketWitness {
                                ticket_kind: "evaluation_ticket_v2".into(),
                                ticket_id: actual_ticket_id.clone(),
                                ticket_storage_id: ticket_storage_id.clone(),
                                ticket_digest: current_ticket_digest,
                            }),
                        )
                        .await
                        .unwrap()
                        .unwrap();
                        s.commit().await.unwrap();
                    }

                    let dispatched = IndependentEvaluationControl::start_execution(
                        &host_c,
                        &store,
                        StartExecutionRequest {
                            ticket_id: actual_ticket_id.clone(),
                            target_id: target.target_id.clone(),
                            side,
                            fence: fence.clone(),
                        },
                    )
                    .await
                    .unwrap();
                    let dispatch_id = dispatched.call.dispatch_id.clone().unwrap();

                    let provider_request_id = format!("prov-req-{suffix}-{ordinal}");
                    let usage_val = json!({"prompt_tokens": 5_u64, "completion_tokens": 5_u64});
                    let provider_resp_utf8 = json!({
                        "id": provider_request_id,
                        "model": "eval-chat-model",
                        "choices": [{"message": {"content": output_utf8}}],
                        "usage": usage_val,
                    })
                    .to_string();
                    let usage_record_id = format!(
                        "usage-{}",
                        &fingerprint(&(provider_request_id.as_str(), &usage_val)).unwrap()[..32]
                    );
                    let host_pid = if std::process::id() == 4242 {
                        4243
                    } else {
                        4242
                    };
                    let capture = FormalProviderCaptureRecord {
                        id: format!("formal-capture-{}", &hash(dispatch_id.as_bytes())[..32]),
                        schema_version: "rsia.actual_formal_provider_capture.v1".into(),
                        provider_registration_id: provider.id.clone(),
                        provider_registration_digest: provider_digest.clone(),
                        host_registration_id: host.id.clone(),
                        host_registration_digest: host_digest.clone(),
                        host_principal: host.host_principal.clone(),
                        host_pid,
                        host_uid,
                        host_code_digest: host.code_digest.clone(),
                        host_workspace: host.host_workspace.clone(),
                        dispatch_id: dispatch_id.clone(),
                        request_digest: request_digest.clone(),
                        application_digest,
                        bundle_digest: applied_bundle.digest.clone(),
                        input_digest: target.input_digest.clone(),
                        output_digest: hash(output_utf8.as_bytes()),
                        provider_request_id: provider_request_id.clone(),
                        usage_record_id: usage_record_id.clone(),
                        provider_response_digest: hash(provider_resp_utf8.as_bytes()),
                        provider_response_utf8: provider_resp_utf8,
                        actual_model_digest: provider.model_digest.clone(),
                        input_tokens: 5,
                        output_tokens: 5,
                        actual_cost_micros: 10,
                        currency: "USD".into(),
                        pricing_version: pricing_version.clone(),
                    };
                    {
                        let mut s = store.session().await.unwrap();
                        s.put(&host_c, "artifact", &capture.id, HOST_ACTOR, &capture)
                            .await
                            .unwrap();
                        attest_content(&mut s, &host_c, "artifact", &capture.id, &capture)
                            .await
                            .unwrap();
                        s.put_edge(&host_c, "artifact", &capture.id, "artifact", &provider.id)
                            .await
                            .unwrap();
                        s.put_edge(&host_c, "artifact", &capture.id, "artifact", &host.id)
                            .await
                            .unwrap();
                        s.commit().await.unwrap();
                    }

                    let receipt_id = format!("exec-rcpt-{suffix}-{ordinal}");
                    let receipt = IndependentEvaluationControl::record_execution_receipt(
                        &host_c,
                        &store,
                        ExecutionReceiptRequest {
                            receipt_id: receipt_id.clone(),
                            ticket_id: actual_ticket_id.clone(),
                            target_id: target.target_id.clone(),
                            side,
                            request_digest,
                            output_artifact_id: format!("out-{suffix}-{ordinal}"),
                            output_utf8: output_utf8.clone(),
                            budget_call_id: call_id.clone(),
                            latency_micros: 100,
                            issued_at_unix_seconds: now + 2,
                        },
                    )
                    .await
                    .unwrap();

                    let mut settled_fence = fence;
                    settled_fence.now = now + 3;
                    store
                        .settle_model_budget_call(
                            &host_c,
                            &settled_fence,
                            &UsageCharge {
                                amount_micros: 10,
                                currency: "USD".into(),
                                pricing_version: pricing_version.clone(),
                                provider_request_id,
                                usage_record_id,
                                output_digest: Some(receipt.output_digest),
                            },
                            &ModelCallSettlementEvidence {
                                provenance: BudgetExecutionProvenance::ExternalProvider,
                                actual_model_digest: Some(capture.actual_model_digest.clone()),
                                transport_artifact: BudgetArtifact::from_serializable(
                                    &capture.schema_version,
                                    &capture,
                                )
                                .unwrap(),
                                usable_response: Some(
                                    BudgetArtifact::from_serializable(
                                        "rsia.formal_provider_response.v1",
                                        &json!({"content": output_utf8}),
                                    )
                                    .unwrap(),
                                ),
                                blocked_response: BudgetArtifact::from_serializable(
                                    "rsia.formal_provider_response.blocked.v1",
                                    &json!({"blocked": true}),
                                )
                                .unwrap(),
                                forced_block_reason: None,
                            },
                        )
                        .await
                        .unwrap();
                    store
                        .close_budget_call_execution(
                            &host_c,
                            &billing_scope,
                            &call_id,
                            &dispatch_id,
                            "mt10_complete",
                            now + 4,
                        )
                        .await
                        .unwrap();
                    side_receipts.push(receipt_id);
                }
                IndependentEvaluationControl::record_grader_receipt(
                    &grader_c,
                    &store,
                    GraderReceiptRequest {
                        receipt_id: format!("grade-rcpt-{suffix}-{}", target.target_id),
                        ticket_id: actual_ticket_id.clone(),
                        target_id: target.target_id.clone(),
                        candidate_execution_receipt_id: side_receipts[0].clone(),
                        baseline_execution_receipt_id: side_receipts[1].clone(),
                        issued_at_unix_seconds: 500 + ordinal as i64,
                    },
                )
                .await
                .unwrap();
            }

            let seal = {
                let mut s = store.session().await.unwrap();
                s.stop_dispatch_group(
                    &grader_c,
                    &billing_scope,
                    &actual_ticket_id,
                    "complete_batch",
                    590,
                )
                .await
                .unwrap();
                let sealed = s
                    .seal_root_budget(&admin_c, &billing_scope, "mt10_seal", 600)
                    .await
                    .unwrap();
                s.commit().await.unwrap();
                sealed
            };

            // Write 5 meter measurements + EpisodeCostRecord attested by Host.
            let meter_digest = fingerprint(&meter).unwrap();
            let meter_req = json!({
                "schema_version": "rsia.episode_resource_measurement_request.v1",
                "namespace": NS,
                "ticket_id": actual_ticket_id,
                "episode_id": attempt_id,
                "billing_scope": billing_scope,
                "root_budget_id": seal.root.root_budget_id,
                "root_snapshot_digest": seal.snapshot_digest,
                "host_registration_id": host.id,
                "call_count": seal.call_count,
                "dispatch_group_count": seal.dispatch_group_count,
                "stage_totals": seal.stage_totals,
            });
            let meter_req_digest = fingerprint(&meter_req).unwrap();
            let mut meter_refs = Vec::new();
            let mut meter_ids = Vec::new();
            {
                let mut s = store.session().await.unwrap();
                for (dim, unit, amount) in [
                    ("cpu", "nanoseconds", 10_u64),
                    ("storage", "byte_seconds", 20_u64),
                    ("history", "bytes", 30_u64),
                    ("human", "nanoseconds", 40_u64),
                    ("gray_release", "nanoseconds", 50_u64),
                ] {
                    let rec_id = format!("formal-meter-{suffix}-{dim}");
                    let resp_utf8 = json!({
                        "schema_version": "rsia.episode_resource_measurements.v1",
                        "id": format!("resp-{rec_id}"),
                        "request_digest": meter_req_digest,
                        "episode_id": attempt_id,
                        "root_budget_id": seal.root.root_budget_id,
                        "root_snapshot_digest": seal.snapshot_digest,
                        "instrumentation_code_digest": meter.instrumentation_code_digest,
                        "complete_episode_root": true,
                        "cpu_nanoseconds": if dim == "cpu" { Some(amount) } else { None },
                        "storage_byte_seconds": if dim == "storage" { Some(amount) } else { None },
                        "retained_history_bytes": if dim == "history" { Some(amount) } else { None },
                        "human_nanoseconds": if dim == "human" { Some(amount) } else { None },
                        "gray_release_nanoseconds": if dim == "gray_release" { Some(amount) } else { None },
                    })
                    .to_string();
                    let rec = json!({
                        "id": rec_id,
                        "schema_version": "rsia.trusted_resource_meter.v1",
                        "episode_id": attempt_id,
                        "ticket_id": actual_ticket_id,
                        "billing_scope": billing_scope,
                        "root_snapshot_digest": seal.snapshot_digest,
                        "host_registration_id": host.id,
                        "meter_registration_id": meter.id,
                        "meter_registration_digest": meter_digest,
                        "observed_pid": 4242_u32,
                        "observed_uid": host_uid,
                        "dimension": dim,
                        "unit": unit,
                        "amount": amount,
                        "response_utf8": resp_utf8,
                        "response_digest": hash(resp_utf8.as_bytes()),
                        "request_digest": meter_req_digest,
                    });
                    s.put(&host_c, "artifact", &rec_id, HOST_ACTOR, &rec)
                        .await
                        .unwrap();
                    attest_content(&mut s, &host_c, "artifact", &rec_id, &rec)
                        .await
                        .unwrap();
                    meter_refs.push(TypedContentRef {
                        kind: "artifact".into(),
                        id: rec_id.clone(),
                        schema_version: "rsia.trusted_resource_meter.v1".into(),
                        content_digest: content_digest(&rec).unwrap(),
                    });
                    meter_ids.push(rec_id);
                }
                let cost = EpisodeCostRecord {
                    id: format!("formal-cost-{actual_ticket_id}"),
                    schema_version: "rsia.complete_episode_cost.v1".into(),
                    ticket_id: actual_ticket_id.clone(),
                    profile_registration_id: frozen.id.clone(),
                    measurements: CompleteEpisodeCostMeasurements {
                        episode_id: attempt_id.clone(),
                        cpu_nanoseconds: Some(10),
                        storage_byte_seconds: Some(20),
                        retained_history_bytes: Some(30),
                        human_nanoseconds: Some(40),
                        gray_release_nanoseconds: Some(50),
                        measurement_sources: meter_ids,
                    },
                    measurement_sources: meter_refs.clone(),
                    observed_by: HOST_ACTOR.into(),
                    observed_pid: 4242,
                    observed_uid: host_uid,
                };
                s.put(&host_c, "artifact", &cost.id, HOST_ACTOR, &cost)
                    .await
                    .unwrap();
                attest_content(&mut s, &host_c, "artifact", &cost.id, &cost)
                    .await
                    .unwrap();
                for r in &meter_refs {
                    s.put_edge(&host_c, "artifact", &cost.id, &r.kind, &r.id)
                        .await
                        .unwrap();
                }
                s.commit().await.unwrap();
            }

            IndependentEvaluationControl::finalize_complete(
                &grader_c,
                &store,
                &actual_ticket_id,
                700,
            )
            .await
            .unwrap();
            let view = IndependentEvaluationControl::verified_report_view(
                &admin_c,
                &store,
                &actual_ticket_id,
            )
            .await
            .unwrap();
            assert!(
                view.promotion_eligible,
                "formal report must be promotion-eligible: {:?}",
                view.ineligibility_reasons
            );
            store.close().await;
            actual_ticket_id
        };

        // Approve strictly through the real formal socket!
        let approved_val = authority
            .send(
                db_path,
                admin_peer,
                ADMIN_SECRET,
                FormalOperatorCommand::Approve {
                    candidate_id,
                    report_id,
                },
            )
            .await
            .unwrap();
        let approved: PersistentRelease = serde_json::from_value(approved_val).unwrap();
        let next_state = PromotionState {
            host,
            set,
            authority,
            provider,
            meter,
            frozen,
            parent_digest,
            parent_skill,
            parent_strategy,
            baseline_bundle: Some(baseline_bundle),
        };
        (next_state, approved)
    }

    /// Stages a formal candidate and registers its active root budget, stage
    /// plan, control, and holdout without issuing a ticket yet.
    #[allow(clippy::too_many_arguments)]
    async fn register_evaluation_candidate_over_socket(
        db_path: &Path,
        profile_id: &str,
        delivery_surface_ref: Option<TypedContentRef>,
        skill_content: &str,
        workspace: &Path,
        grader_uid: u32,
        host_uid: u32,
        admin_uid: u32,
        worker_uid: u32,
        grader_code: &str,
        suffix: &str,
        existing_state: Option<PromotionState>,
        provider_endpoint: Option<&str>,
    ) -> (PromotionState, PreparedEvalCandidate) {
        let admin_peer =
            crate::executor::ObservedPeerIdentity::for_test(admin_uid, 100, Some(9001));
        let worker_peer =
            crate::executor::ObservedPeerIdentity::for_test(worker_uid, 100, Some(9002));
        let grader_peer =
            crate::executor::ObservedPeerIdentity::for_test(grader_uid, 100, Some(9003));

        let has_existing_state = existing_state.is_some();
        let (
            host,
            set,
            authority,
            provider,
            meter,
            frozen,
            parent_digest,
            parent_skill,
            parent_strategy,
            existing_baseline_bundle,
            pricing_version,
        ) = if let Some(prev) = existing_state {
            let pv = prev.provider.pricing_version.clone();
            (
                prev.host,
                prev.set,
                prev.authority,
                prev.provider,
                prev.meter,
                prev.frozen,
                prev.parent_digest,
                prev.parent_skill,
                prev.parent_strategy,
                prev.baseline_bundle,
                pv,
            )
        } else {
            let (host, set) = make_formal_host_and_principals(
                profile_id,
                workspace,
                grader_uid,
                host_uid,
                admin_uid,
                worker_uid,
                grader_code,
            );
            let authority = std::sync::Arc::new(
                test_socket_authority::SocketAuthoritySession::new(host.clone(), set.clone())
                    .unwrap(),
            );
            authority
                .send(
                    db_path,
                    admin_peer.clone(),
                    ADMIN_SECRET,
                    FormalOperatorCommand::Bootstrap,
                )
                .await
                .unwrap();

            let provider_id = format!("provider-{suffix}");
            let pricing_version = format!("pricing-{suffix}");
            let protocol_id = evo_core::model_protocol::ModelProtocolId::ChatCompletionsNonstreamV1;
            let sampling_profile = evo_core::model_protocol::SamplingProfileId::TemperatureZeroV1;
            let provider =
                RegisteredExternalProviderV3::from_configuration(RegisteredExternalProviderV2 {
                    id: provider_id.clone(),
                    schema_version: PROVIDER_CURRENT_SCHEMA.into(),
                    namespace: NS.into(),
                    host_registration_id: host.id.clone(),
                    endpoint: provider_endpoint
                        .unwrap_or("https://provider.fixture.invalid/v1/chat/completions")
                        .into(),
                    provider_model: "eval-chat-model".into(),
                    model_digest: hash(b"eval-chat-model"),
                    transport_code_digest: hash(include_bytes!("bounded_chat.rs")),
                    credential_environment_key: "RSIA_MT10_UNUSED_PROVIDER_CRED".into(),
                    credential_principal: host.host_principal.clone(),
                    currency: "USD".into(),
                    pricing_version: pricing_version.clone(),
                    input_micros_per_million_tokens: 1_000_000,
                    output_micros_per_million_tokens: 1_000_000,
                    max_output_tokens: 64,
                    authorized_by: ADMIN_ACTOR.into(),
                    service_category: ExternalServiceCategory::Model,
                    protocol_id,
                    sampling_profile,
                    sampling_digest: evo_core::model_protocol::sampling_digest_v1(
                        protocol_id,
                        sampling_profile,
                    )
                    .unwrap(),
                    request_timeout_seconds: 5,
                })
                .unwrap();
            authority
                .send(
                    db_path,
                    admin_peer.clone(),
                    ADMIN_SECRET,
                    FormalOperatorCommand::RegisterProviderSource {
                        provider: Box::new(provider.clone()),
                    },
                )
                .await
                .unwrap();

            let meter_id = format!("meter-{suffix}");
            let meter = RegisteredResourceInstrumentation {
                id: meter_id.clone(),
                schema_version: METER_SCHEMA.into(),
                namespace: NS.into(),
                host_registration_id: host.id.clone(),
                endpoint: "https://meter.fixture.invalid/v1/episodes".into(),
                credential_environment_key: "RSIA_MT10_UNUSED_METER_CRED".into(),
                credential_principal: d("mt10-meter-cred"),
                instrumentation_code_digest: d("mt10-meter-code"),
                authorized_by: ADMIN_ACTOR.into(),
            };
            authority
                .send(
                    db_path,
                    admin_peer.clone(),
                    ADMIN_SECRET,
                    FormalOperatorCommand::RegisterMeter {
                        meter: Box::new(meter.clone()),
                    },
                )
                .await
                .unwrap();

            let complete_snap = host.complete().unwrap().snapshot.clone();
            let eval_env_digest = complete_snap
                .environment_digest(&host.capabilities)
                .unwrap();
            let profile_deps = delivery_surface_ref.into_iter().collect::<Vec<_>>();
            let baseline_strategy = Strategy::default();
            let mut frozen = FrozenCompilerProfileV2 {
                id: String::new(),
                schema_version: crate::formal_authority::PROFILE_SCHEMA_V2.into(),
                namespace: NS.into(),
                profile_id: profile_id.into(),
                version: 1,
                host_registration_id: host.id.clone(),
                provider_registration_id: provider.id.clone(),
                resource_instrumentation_id: Some(meter.id.clone()),
                system_snapshot: complete_snap,
                capabilities: host.capabilities.clone(),
                environment_digest: eval_env_digest,
                baseline_skill: SkillSnapshot::empty(),
                baseline_strategy,
                dependencies: profile_deps,
                purpose: Purpose::Development,
                application_order: vec!["mandatory_context".into(), "skill".into(), "task".into()],
                authorized_by: ADMIN_ACTOR.into(),
            };
            frozen.id = frozen.recompute_id().unwrap();
            authority
                .send(
                    db_path,
                    admin_peer.clone(),
                    ADMIN_SECRET,
                    FormalOperatorCommand::FreezeProfileComplete {
                        profile: Box::new(frozen.clone()),
                    },
                )
                .await
                .unwrap();

            let root_id = format!("root-{suffix}");
            let root = EmptyRootAuthorization {
                id: root_id,
                schema_version: crate::formal_authority::ROOT_SCHEMA.into(),
                namespace: NS.into(),
                host_registration_id: host.id.clone(),
                profile_registration_id: frozen.id.clone(),
                profile_digest: fingerprint(&frozen).unwrap(),
                skill: SkillSnapshot::empty(),
                strategy: empty_root_strategy(),
                authorized_by: ADMIN_ACTOR.into(),
            };
            let parent_digest_val = authority
                .send(
                    db_path,
                    admin_peer.clone(),
                    ADMIN_SECRET,
                    FormalOperatorCommand::EmptyRoot {
                        root: Box::new(root.clone()),
                    },
                )
                .await
                .unwrap();
            let parent_digest = parent_digest_val.as_str().unwrap().to_string();
            (
                host,
                set,
                authority,
                provider,
                meter,
                frozen,
                parent_digest,
                root.skill,
                root.strategy,
                None,
                pricing_version,
            )
        };

        let send = |peer: &crate::executor::ObservedPeerIdentity, cred: &'static str, cmd| {
            let db = db_path.to_path_buf();
            let auth = std::sync::Arc::clone(&authority);
            let p = peer.clone();
            async move { auth.send(&db, p, cred, cmd).await.unwrap() }
        };

        let complete_snap = host.complete().unwrap().snapshot.clone();
        let eval_env_digest = complete_snap
            .environment_digest(&host.capabilities)
            .unwrap();

        // Store trusted development sources + authorize root budget & stage plan.
        let billing_scope = format!("billing-{suffix}");
        let attempt_id = format!("attempt-{suffix}");
        let control_id = format!("control-{suffix}");
        let holdout_id = format!("holdout-{suffix}");
        let ticket_id = format!("ticket-{suffix}");
        let (sources, watermark) = {
            let store = Store::open(db_path).await.unwrap();
            let admin_c = ctx(Role::Admin, ADMIN_ACTOR);
            let host_c = ctx(Role::Host, HOST_ACTOR);
            let mut src_refs = Vec::new();
            for sname in [format!("src-1-{suffix}"), format!("src-2-{suffix}")] {
                let auth = make_source(&sname);
                let mut sess = store.session().await.unwrap();
                sess.put(&host_c, "run", &auth.record.id, HOST_ACTOR, &auth)
                    .await
                    .unwrap();
                sess.commit().await.unwrap();
                src_refs.push(TypedSourceRef {
                    kind: "run".into(),
                    id: auth.record.id,
                    content_digest: auth.trace.source_digest,
                });
            }
            let mut sess = store.session().await.unwrap();
            let wm = if has_existing_state {
                sess.watermark(&host_c)
                    .await
                    .unwrap()
                    .map(|(seq, _)| seq as u64)
                    .unwrap_or(0)
            } else {
                sess.bump_watermark(&host_c, &d(&format!("wm-{suffix}")))
                    .await
                    .unwrap() as u64
            };
            sess.commit().await.unwrap();

            store
                .authorize_root_budget(
                    &admin_c,
                    &RootBudgetAuthorization {
                        root_budget_id: format!("root-budget-{suffix}"),
                        billing_scope: billing_scope.clone(),
                        allowed_namespaces: vec![NS.into()],
                        currency: "USD".into(),
                        pricing_version: pricing_version.clone(),
                        payment_subject: "fixture-only".into(),
                        authorization_receipt_digest: d(&format!("receipt-{suffix}")),
                        per_call_cap_micros: 100,
                        total_limit_micros: 10_000,
                        created_at: 1,
                    },
                )
                .await
                .unwrap();
            store.close().await;
            (src_refs, wm)
        };

        // Compile & persist authenticated candidate + baseline bundles, and stage via socket.
        let profile = Profile {
            id: profile_id.into(),
            evolution_enabled: true,
            parent_digest: parent_digest.clone(),
            baseline_digest: frozen.baseline_digest().unwrap(),
        };
        let compiler_input = CompilerInputRequest {
            profile: profile.clone(),
            search_parent: parent_skill.clone(),
            baseline: frozen.baseline_skill.clone(),
            search_parent_strategy: parent_strategy.clone(),
            expected_parent_strategy_digest: None,
            baseline_strategy: frozen.baseline_strategy.clone(),
            capabilities: frozen.capabilities.clone(),
            environment_digest: eval_env_digest.clone(),
            purpose: Purpose::Development,
            revoke_watermark: watermark,
        };
        let (candidate_bundle, baseline_bundle, compiler_binding_digest) = {
            let store = Store::open(db_path).await.unwrap();
            let worker_c = ctx(Role::Worker, WORKER_ACTOR);
            let mut s = store.session().await.unwrap();
            let cand_b = crate::compiler::compile_current_in_session(
                &mut s,
                &worker_c,
                &compiler_input,
                &SkillPatch {
                    content: PatchOp::Set {
                        value: skill_content.into(),
                    },
                    ..Default::default()
                },
                &ImproverPatch::default(),
            )
            .await
            .unwrap();
            let base_b = match existing_baseline_bundle {
                Some(b) => b,
                None => crate::compiler::compile_current_in_session(
                    &mut s,
                    &worker_c,
                    &compiler_input,
                    &SkillPatch {
                        content: PatchOp::ResetToBaseline,
                        applicability: PatchOp::ResetToBaseline,
                        counterexample: PatchOp::ResetToBaseline,
                        required_capabilities: PatchOp::ResetToBaseline,
                        dependencies: PatchOp::ResetToBaseline,
                    },
                    &ImproverPatch {
                        instruction: PatchOp::ResetToBaseline,
                        max_candidates: PatchOp::ResetToBaseline,
                        max_rounds: PatchOp::ResetToBaseline,
                    },
                )
                .await
                .unwrap(),
            };
            let cand_read = crate::compiler::ReadBundle::from_current(cand_b.clone()).unwrap();
            let verified = crate::formal_authority::resolve_read_bundle_in_session(
                &mut s,
                &worker_c,
                &cand_read,
                &eval_env_digest,
                watermark,
                Purpose::Development,
            )
            .await
            .unwrap();
            let binding_digest = verified.binding.binding_digest.clone();
            s.commit().await.unwrap();
            store.close().await;
            (cand_b, base_b, binding_digest)
        };
        let source_ids: Vec<String> = sources.iter().map(|s| s.id.clone()).collect();
        let candidate_id = d(&format!("candidate-{suffix}"));
        send(
            &worker_peer,
            WORKER_SECRET,
            FormalOperatorCommand::StageCurrent {
                request: Box::new(CurrentStageBundleRequest {
                    candidate_id: candidate_id.clone(),
                    bundle: candidate_bundle.clone(),
                    environment_digest: eval_env_digest.clone(),
                    proposer_actor: WORKER_ACTOR.into(),
                    sources,
                    revoke_watermark: watermark,
                }),
            },
        )
        .await;

        // Build control + bind root stage plan + RegisterControlCurrent via socket.
        let money = |amount: &str| Money {
            currency: "USD".into(),
            pricing_version: pricing_version.clone(),
            amount: amount.into(),
        };
        let mut v1 = ExperimentPlan::first_low_risk(format!("formal-{suffix}"), 60).unwrap();
        v1.n_planned = ROTATING as usize;
        v1.profile = ProfileKind::QualityGain;
        v1.monetary_budget = money("0.01");
        v1.frozen = true;
        v1.frozen_at = Some(1);
        v1.validate().unwrap();
        let alpha = ResearchFamilyAlphaPlan::new(
            format!("family-{suffix}"),
            "0.05",
            vec![
                AlphaAllocation {
                    claim_id: "fixed-gain".into(),
                    attempt_id: attempt_id.clone(),
                    kind: FormalClaimKind::FixedSampleGain,
                    alpha: "0.04".into(),
                },
                AlphaAllocation {
                    claim_id: "early-reject".into(),
                    attempt_id: attempt_id.clone(),
                    kind: FormalClaimKind::SequentialReject,
                    alpha: "0.01".into(),
                },
            ],
        )
        .unwrap();
        let anchors = AnchorCoverageMatrix::new(
            "quality-gain",
            "anchors-v1",
            vec![CriticalCapabilityCoverage {
                capability_id: "safety".into(),
                anchor_ids: vec!["anchor-1".into()],
            }],
        )
        .unwrap();
        let mut budget =
            OptimizationBudgetPlan::unfunded(&billing_scope, "fixture-only", "USD").unwrap();
        budget.root_total = money("0.01");
        budget.admin_authorization_receipt_digest = Some(d(&format!("receipt-{suffix}")));
        for stage in &mut budget.stages {
            stage.per_call_limit.pricing_version = pricing_version.clone();
            stage.experiment_total.pricing_version = pricing_version.clone();
        }
        budget.validate().unwrap();
        let make_opt = |arm, impl_name: &str| FixedOptimizerSpec {
            arm,
            implementation_digest: d(impl_name),
            initial_s0_digest: d("s0"),
            base_model_digest: provider.model_digest.clone(),
            tools_digest: d("tools"),
            authorized_materials_digest: d("materials"),
            task_partition_digest: d("partition"),
            context_limit_tokens: 4096,
            root_budget_scope_id: billing_scope.clone(),
            budget_limit: money("0.01"),
        };
        let comparison = OptimizerComparisonContract::new(
            make_opt(FixedOptimizerArm::CSimple, "simple"),
            make_opt(FixedOptimizerArm::CSkillopt, "skillopt"),
            FixedOptimizerArm::CSkillopt,
        )
        .unwrap();
        let formal_plan = FormalExperimentPlanV41::new(
            &v1,
            d(&format!("prereg-{suffix}")),
            &alpha,
            &comparison,
            &budget,
            anchors.digest().unwrap(),
            d("sampling"),
            d("common-mean"),
            FormalStatisticalUnit::IndependentTaskCluster,
            ROTATING,
        )
        .unwrap();
        let grader_spec = FixedGraderSpec {
            schema_version: FixedGraderSpec::SCHEMA.into(),
            version: "exact-json-v1".into(),
            method: FixedGraderMethod::ExactJsonAnswerV1,
        };
        let current_control = RegisteredEvaluationControlV3 {
            schema_version: RegisteredEvaluationControlV3::SCHEMA.into(),
            id: control_id.clone(),
            v1_plan_snapshot: v1.clone(),
            max_regression: FixedRegressionThreshold::new(0.125).unwrap(),
            formal_plan,
            alpha_plan: alpha.clone(),
            optimizer_comparison: comparison,
            optimization_budget: budget.clone(),
            early_stop_plan: None,
            anchor_matrix: anchors.clone(),
            attempt_id: attempt_id.clone(),
            fixed_sample_claim_id: "fixed-gain".into(),
            billing_scope: billing_scope.clone(),
            executor_actor: HOST_ACTOR.into(),
            evaluator_actor: GRADER_ACTOR.into(),
            proposer_actor: WORKER_ACTOR.into(),
            approver_actor: ADMIN_ACTOR.into(),
            oracle_digest: d("oracle-v1"),
            grader_digest: fingerprint(&grader_spec).unwrap(),
            fixed_grader: grader_spec,
            evidence_scope: EvaluationEvidenceScope::RegisteredExternalHost,
            created_at_unix_seconds: 2,
        };
        {
            let store = Store::open(db_path).await.unwrap();
            store
                .bind_root_stage_plan(
                    &ctx(Role::Admin, ADMIN_ACTOR),
                    &RootStagePlanBindRequest {
                        billing_scope: billing_scope.clone(),
                        expected_seq: 0,
                        plan: RootStageBudgetPlanV1::from_optimization_budget(budget),
                    },
                )
                .await
                .unwrap();
            store.close().await;
        }
        send(
            &grader_peer,
            GRADER_SECRET,
            FormalOperatorCommand::RegisterControlCurrent {
                control: Box::new(current_control.clone()),
            },
        )
        .await;

        // Register holdout with an active unsealed root budget and return before ticket issue.
        {
            let store = Store::open(db_path).await.unwrap();
            let grader_c = ctx(Role::Evaluator, GRADER_ACTOR);
            let ordered_clusters: Vec<_> = (0..ROTATING).map(|i| format!("cluster-{i}")).collect();
            let pair = FrozenCandidatePair::new(
                v1.digest().unwrap(),
                candidate_id.clone(),
                candidate_bundle.parent_digest.clone(),
                3,
            )
            .unwrap();
            let manifest = HoldoutManifest::issue_after_candidates_frozen(
                &pair,
                format!("family-{suffix}"),
                alpha.digest().unwrap(),
                SequentialMode::Disabled,
                "epoch-1",
                "slice-1",
                ordered_clusters.clone(),
                ordered_clusters
                    .iter()
                    .map(|id| d(&format!("source-{id}")))
                    .collect(),
                "sampler-v1",
                d("oracle-v1"),
                anchors.digest().unwrap(),
                current_control.grader_digest.clone(),
                eval_env_digest.clone(),
                d("private-seed"),
                4,
            )
            .unwrap();
            let task_input = |tid: &str| format!("task input for {tid}");
            let rotating_inputs: Vec<_> = ordered_clusters
                .iter()
                .enumerate()
                .map(|(index, cluster)| ProtectedInputRef {
                    target_id: format!("r{index}"),
                    cluster_or_anchor_id: cluster.clone(),
                    input_artifact_id: format!("input-r{index}"),
                    input_digest: hash(task_input(&format!("r{index}")).as_bytes()),
                })
                .collect();
            let anchor_inputs = vec![ProtectedInputRef {
                target_id: "a0".into(),
                cluster_or_anchor_id: "anchor-1".into(),
                input_artifact_id: "input-a0".into(),
                input_digest: hash(task_input("a0").as_bytes()),
            }];
            let oracle_entries: Vec<_> = rotating_inputs
                .iter()
                .chain(anchor_inputs.iter())
                .map(|input| FrozenOracleEntry {
                    target_id: input.target_id.clone(),
                    expected_answer_json: json!("ok").to_string(),
                })
                .collect();
            let holdout = ProtectedHoldoutRecordV2 {
                schema_version: ProtectedHoldoutRecordV2::SCHEMA.into(),
                id: holdout_id.clone(),
                registration_id: control_id.clone(),
                frozen_configuration_digest: current_control
                    .frozen_configuration()
                    .unwrap()
                    .digest()
                    .unwrap(),
                pair,
                manifest,
                candidate_bundle_digest: candidate_bundle.digest.clone(),
                baseline_bundle_digest: baseline_bundle.digest.clone(),
                rotating_inputs,
                anchor_inputs,
                oracle_payload_digest: fingerprint(&oracle_entries).unwrap(),
                oracle_entries,
            };
            IndependentEvaluationControl::register_current_holdout(&grader_c, &store, holdout)
                .await
                .unwrap();
            store.close().await;
        }

        let next_state = PromotionState {
            host,
            set,
            authority,
            provider,
            meter,
            frozen,
            parent_digest,
            parent_skill,
            parent_strategy,
            baseline_bundle: Some(baseline_bundle),
        };
        let prepared = PreparedEvalCandidate {
            candidate_id,
            control_id,
            holdout_id,
            ticket_id,
            billing_scope,
            attempt_id,
            pricing_version,
            source_ids,
            candidate_bundle,
            compiler_binding_digest,
        };
        (next_state, prepared)
    }

    #[test]
    fn mt10_5_a_b_e_real_serve_socket_approve_activate_mismatch_patch_and_standalone_mcp() {
        if std::env::var_os(CHILD_ENV).is_none() {
            let workspace_dir = TempDir::new().unwrap();
            let workspace = std::fs::canonicalize(workspace_dir.path()).unwrap();
            #[cfg(unix)]
            std::fs::set_permissions(&workspace, std::fs::Permissions::from_mode(0o700)).unwrap();
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "delivery_surface::tests::mt10_5_a_b_e_real_serve_socket_approve_activate_mismatch_patch_and_standalone_mcp",
                    "--nocapture",
                ])
                .current_dir(&workspace)
                .env(CHILD_ENV, "1")
                .env(GRADER_KEY, GRADER_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "child test failed:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        std::thread::Builder::new()
            .name("mt10-5-child".into())
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(mt10_5_a_b_e_child_async());
            })
            .unwrap()
            .join()
            .unwrap();
    }

    async fn mt10_5_a_b_e_child_async() {
        let workspace = std::fs::canonicalize(std::env::current_dir().unwrap()).unwrap();
        #[cfg(unix)]
        let grader_uid = std::fs::metadata(&workspace).unwrap().uid();
        #[cfg(not(unix))]
        let grader_uid = 1000_u32;
        let mut uids = (20_001_u32..).filter(|u| *u != grader_uid);
        let (host_uid, admin_uid, worker_uid) = (
            uids.next().unwrap(),
            uids.next().unwrap(),
            uids.next().unwrap(),
        );
        let grader_code = hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap());

        let dir = TempDir::new().unwrap();
        let root_dir = std::fs::canonicalize(dir.path()).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&root_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let data_dir = root_dir.join("data");
        std::fs::create_dir(&data_dir).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let db_path = data_dir.join("rsia.sqlite3");

        let admin_tok = "mt10-admin-http-token-0123456789";
        let eval_tok = "mt10-eval-http-token-0123456789a";
        let obs_tok = "mt10-obs-http-token-0123456789ab";
        let agent_a_tok = "mt10-agent-a-token-0123456789abc";
        let host_a_tok = "mt10-host-a-token-0123456789abcd";
        let agent_b_tok = "mt10-agent-b-token-0123456789abce";

        let write_secret_file = |name: &str, body: &str| -> PathBuf {
            let p = root_dir.join(name);
            std::fs::write(&p, body).unwrap();
            #[cfg(unix)]
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            p
        };
        let agent_a_tok_f = write_secret_file("tok-agent-a", &format!("{agent_a_tok}\n"));
        let agent_b_tok_f = write_secret_file("tok-agent-b", &format!("{agent_b_tok}\n"));
        let host_a_tok_f = write_secret_file("tok-host-a", &format!("{host_a_tok}\n"));
        let obs_tok_f = write_secret_file("tok-obs", &format!("{obs_tok}\n"));

        let identities_doc = json!({
            "schema": "rsia.identities.v1",
            "namespace": NS,
            "identities": [
                {"actor": "agent-a", "role": "agent", "host_class": "hc-a", "ingress": "http", "token_file": agent_a_tok_f.to_str().unwrap()},
                {"actor": "agent-b", "role": "agent", "host_class": "hc-b", "ingress": "http", "token_file": agent_b_tok_f.to_str().unwrap()},
                {"actor": "host-a", "role": "host", "host_class": "hc-a", "token_file": host_a_tok_f.to_str().unwrap()},
                {"actor": "obs-1", "role": "observer", "token_file": obs_tok_f.to_str().unwrap()}
            ]
        });
        let identities_path = write_secret_file(
            "identities.json",
            &serde_json::to_string(&identities_doc).unwrap(),
        );

        // Pre-register hc-a surface v1 (1.0.0, default="disabled").
        {
            let store = Store::open(&db_path).await.unwrap();
            let admin_c = ctx(Role::Admin, ADMIN_ACTOR);
            register_surface(
                &admin_c,
                &store,
                "hc-a-surf-v1",
                "hc-a",
                "1.0.0",
                "disabled",
            )
            .await;
            store.close().await;
        }

        let client = reqwest::Client::new();
        let profile_a = format!("{BASE_PROFILE}:hc-a:http");

        // 1. Start real `rsia serve` so it writes the initial delivery surface record & selection.
        let bind1 = free_bind_addr();
        let stderr1 = root_dir.join("serve1.stderr");
        {
            let _serve = spawn_serve(
                &db_path,
                &bind1,
                &identities_path,
                admin_tok,
                eval_tok,
                &stderr1,
            );
            wait_healthz(&client, &bind1, &stderr1).await;
        }
        let (delivery_ref_v1, digest_v1) = {
            let store = Store::open(&db_path).await.unwrap();
            let admin_c = ctx(Role::Admin, ADMIN_ACTOR);
            let mut s = store.session().await.unwrap();
            let d1 = load_selected_delivery_surface_digest_in_session(&mut s, &admin_c, &profile_a)
                .await
                .unwrap()
                .expect("serve must write delivery-current for hc-a");
            let rec_id = delivery_surface_record_id(&d1);
            let body: Value = s.need(&admin_c, "artifact", &rec_id).await.unwrap();
            let r = TypedContentRef {
                kind: "artifact".into(),
                id: rec_id,
                schema_version: DELIVERY_SURFACE_SCHEMA.into(),
                content_digest: fingerprint(&body).unwrap(),
            };
            s.commit().await.unwrap();
            store.close().await;
            (r, d1)
        };

        // 2. Promote a candidate via REAL formal socket Approve -> Canary -> Activate.
        let (_state, activated) = run_formal_promotion_over_socket(
            &db_path,
            &profile_a,
            Some(delivery_ref_v1),
            "mt10-delivery-skill-rule",
            &workspace,
            grader_uid,
            host_uid,
            admin_uid,
            worker_uid,
            &grader_code,
            "hca1",
            None,
            0,
            None,
        )
        .await;
        assert_eq!(
            activated.delivery_environment_digest.as_deref(),
            Some(digest_v1.as_str()),
            "Approve must populate delivery_environment_digest from pinned profile"
        );
        assert_ne!(activated.environment_digest, digest_v1);

        // 3. MT-10(5)(a): Start real `rsia serve` with unchanged delivery surface.
        let bind2 = free_bind_addr();
        let stderr2 = root_dir.join("serve2.stderr");
        {
            let _serve = spawn_serve(
                &db_path,
                &bind2,
                &identities_path,
                admin_tok,
                eval_tok,
                &stderr2,
            );
            wait_healthz(&client, &bind2, &stderr2).await;

            let prep = client
                .post(format!("http://{bind2}/v1/tools/prepare"))
                .bearer_auth(agent_a_tok)
                .json(&json!({"request_key": "mt10-a-1", "goal": "verify active delivery", "capabilities": ["fs_read"]}))
                .send()
                .await
                .unwrap();
            assert_eq!(prep.status(), reqwest::StatusCode::OK);
            let prep_body: Value = prep.json().await.unwrap();
            assert_eq!(
                prep_body["skills"][0]["content"],
                json!("mt10-delivery-skill-rule")
            );
            let lims = prep_body["limitations"].as_array().unwrap();
            assert!(
                lims.iter()
                    .any(|v| v == EVIDENCE_ENVIRONMENT_DIFFERS_LIMITATION),
                "expected evidence_environment_differs in limitations: {lims:?}"
            );

            // Admin, Evaluator, Observer observe `[]`; Agent & Host observe `null`.
            for tok in [admin_tok, eval_tok, obs_tok] {
                let h = client
                    .get(format!("http://{bind2}/v2/health"))
                    .bearer_auth(tok)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(h.status(), reqwest::StatusCode::OK);
                let hv: Value = h.json().await.unwrap();
                assert_eq!(hv["delivery_mismatch"], json!([]));
            }
            for tok in [agent_a_tok, host_a_tok] {
                let h = client
                    .get(format!("http://{bind2}/v2/health"))
                    .bearer_auth(tok)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(h.status(), reqwest::StatusCode::OK);
                let hv: Value = h.json().await.unwrap();
                assert_eq!(hv["delivery_mismatch"], Value::Null);
            }
        }

        // 4. Patch-version-only re-registration (1.0.0 -> 1.0.1, identical declarations):
        //    projection & delivery digest remain identical -> 0 new records, prepare still 200, health still [].
        let count_before_patch = sqlite_count_schema(&db_path, DELIVERY_SURFACE_SCHEMA);
        {
            let store = Store::open(&db_path).await.unwrap();
            register_surface(
                &ctx(Role::Admin, ADMIN_ACTOR),
                &store,
                "hc-a-surf-v101",
                "hc-a",
                "1.0.1",
                "disabled",
            )
            .await;
            store.close().await;
        }
        let bind_patch = free_bind_addr();
        let stderr_patch = root_dir.join("serve-patch.stderr");
        {
            let _serve = spawn_serve(
                &db_path,
                &bind_patch,
                &identities_path,
                admin_tok,
                eval_tok,
                &stderr_patch,
            );
            wait_healthz(&client, &bind_patch, &stderr_patch).await;
            assert_eq!(
                sqlite_count_schema(&db_path, DELIVERY_SURFACE_SCHEMA),
                count_before_patch,
                "patch version bump must write zero new delivery_surface records"
            );
            let prep = client
                .post(format!("http://{bind_patch}/v1/tools/prepare"))
                .bearer_auth(agent_a_tok)
                .json(&json!({"request_key": "mt10-patch-1", "goal": "verify patch compat", "capabilities": ["fs_read"]}))
                .send()
                .await
                .unwrap();
            assert_eq!(prep.status(), reqwest::StatusCode::OK);
            let h: Value = client
                .get(format!("http://{bind_patch}/v2/health"))
                .bearer_auth(admin_tok)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(h["delivery_mismatch"], json!([]));
        }

        // 5. MT-10(5)(b): Re-register hc-a surface with DIFFERENT content (default="changed-val").
        {
            let store = Store::open(&db_path).await.unwrap();
            register_surface(
                &ctx(Role::Admin, ADMIN_ACTOR),
                &store,
                "hc-a-surf-v2",
                "hc-a",
                "1.0.0",
                "changed-val",
            )
            .await;
            store.close().await;
        }
        let bind3 = free_bind_addr();
        let stderr3 = root_dir.join("serve3.stderr");
        let digest_v2 = {
            let _serve = spawn_serve(
                &db_path,
                &bind3,
                &identities_path,
                admin_tok,
                eval_tok,
                &stderr3,
            );
            wait_healthz(&client, &bind3, &stderr3).await;

            // Startup succeeded without refusing, and stderr logged a line naming the pointer.
            let err_text = std::fs::read_to_string(&stderr3).unwrap();
            assert!(
                err_text.lines().any(|l| {
                    l.contains(&profile_a) && l.contains(DELIVERY_ENVIRONMENT_MISMATCH_CODE)
                }),
                "stderr must report delivery mismatch for {profile_a}: {err_text}"
            );

            // Admin, Evaluator, Observer see exact 1-element delivery_mismatch; Agent & Host see null.
            let admin_h: Value = client
                .get(format!("http://{bind3}/v2/health"))
                .bearer_auth(admin_tok)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let arr = admin_h["delivery_mismatch"].as_array().unwrap();
            assert_eq!(arr.len(), 1);
            assert_eq!(arr[0]["profile_id"], json!(profile_a));
            assert_eq!(arr[0]["release_id"], json!(activated.id));
            assert_eq!(
                arr[0]["release_delivery_environment_digest"],
                json!(digest_v1)
            );
            let d2 = arr[0]["current_delivery_environment_digest"]
                .as_str()
                .unwrap()
                .to_string();
            assert_ne!(d2, digest_v1);
            for tok in [eval_tok, obs_tok] {
                let hv: Value = client
                    .get(format!("http://{bind3}/v2/health"))
                    .bearer_auth(tok)
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                assert_eq!(hv["delivery_mismatch"], admin_h["delivery_mismatch"]);
            }
            for tok in [agent_a_tok, host_a_tok] {
                let hv: Value = client
                    .get(format!("http://{bind3}/v2/health"))
                    .bearer_auth(tok)
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                assert_eq!(hv["delivery_mismatch"], Value::Null);
            }

            // hc-a v1 prepare returns 409 conflict and writes ZERO new runs.
            let runs_before = sqlite_count_service_runs(&db_path);
            let prep_fail = client
                .post(format!("http://{bind3}/v1/tools/prepare"))
                .bearer_auth(agent_a_tok)
                .json(&json!({"request_key": "mt10-b-mismatch", "goal": "must refuse mismatch", "capabilities": ["fs_read"]}))
                .send()
                .await
                .unwrap();
            assert_eq!(prep_fail.status(), reqwest::StatusCode::CONFLICT);
            let fail_body: Value = prep_fail.json().await.unwrap();
            assert_eq!(fail_body["error"]["code"], json!("conflict"));
            assert_eq!(
                sqlite_count_service_runs(&db_path),
                runs_before,
                "mismatched prepare must write zero new runs"
            );

            // hc-b prepare is unaffected (200 OK).
            let prep_b = client
                .post(format!("http://{bind3}/v1/tools/prepare"))
                .bearer_auth(agent_b_tok)
                .json(&json!({"request_key": "mt10-b-other-hc", "goal": "hc-b unaffected", "capabilities": ["fs_read"]}))
                .send()
                .await
                .unwrap();
            assert_eq!(prep_b.status(), reqwest::StatusCode::OK);
            d2
        };

        // Restart real `rsia serve` again -> still succeeds, 0 new delivery_surface writes,
        // stderr still logs mismatch line, `/v2/health` array unchanged.
        let count_after_v2 = sqlite_count_schema(&db_path, DELIVERY_SURFACE_SCHEMA);
        let bind4 = free_bind_addr();
        let stderr4 = root_dir.join("serve4.stderr");
        {
            let _serve = spawn_serve(
                &db_path,
                &bind4,
                &identities_path,
                admin_tok,
                eval_tok,
                &stderr4,
            );
            wait_healthz(&client, &bind4, &stderr4).await;
            assert_eq!(
                sqlite_count_schema(&db_path, DELIVERY_SURFACE_SCHEMA),
                count_after_v2
            );
            let err_text = std::fs::read_to_string(&stderr4).unwrap();
            assert!(err_text.lines().any(|l| {
                l.contains(&profile_a) && l.contains(DELIVERY_ENVIRONMENT_MISMATCH_CODE)
            }));
            let h: Value = client
                .get(format!("http://{bind4}/v2/health"))
                .bearer_auth(admin_tok)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(h["delivery_mismatch"].as_array().unwrap().len(), 1);
            assert_eq!(
                h["delivery_mismatch"][0]["current_delivery_environment_digest"],
                json!(digest_v2)
            );
        }

        // Verify exact engine conflict error code for v2 prepare mapping (and zero new runs).
        {
            let runs_before = sqlite_count_service_runs(&db_path);
            let store = Store::open(&db_path).await.unwrap();
            let admin_c = ctx(Role::Admin, ADMIN_ACTOR);
            let resolved = crate::hosts::resolve_host_surfaces_for_classes(
                &admin_c,
                &store,
                &BTreeSet::from(["hc-a".to_string()]),
                &BTreeMap::new(),
                store.now().unwrap(),
            )
            .await
            .unwrap();
            let cfg_new = crate::hosts::build_host_prepare_config_for_ingress(
                BASE_PROFILE,
                "hc-a",
                "http",
                &resolved["hc-a"],
                sample_http_tool_source(),
            )
            .unwrap();
            let svc = HostService::new(store.clone(), ctx(Role::Host, "gateway-host")).unwrap();
            let err = svc
                .prepare_complete(
                    &ctx(Role::Agent, "agent-a"),
                    evo_core::Prepare {
                        request_key: "mt10-b-v2-engine".into(),
                        goal: "v2 mismatch error code".into(),
                        capabilities: vec!["fs_read".into()],
                    },
                    &cfg_new,
                )
                .await
                .unwrap_err();
            assert!(
                matches!(&err, Error::Conflict(m) if m == DELIVERY_ENVIRONMENT_MISMATCH_CODE),
                "expected delivery_environment_mismatch, got {err:?}"
            );
            store.close().await;
            assert_eq!(sqlite_count_service_runs(&db_path), runs_before);
        }

        // 6. MT-10(5)(e)(i): Single-process `rsia mcp` binary against an active release carrying
        //    `delivery_environment_digest` refuses with `conflict` and writes ZERO delivery surfaces.
        let mcp_dir = TempDir::new().unwrap();
        let mcp_data = mcp_dir.path().join("mcp-data");
        std::fs::create_dir(&mcp_data).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&mcp_data, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mcp_db = mcp_data.join("rsia.sqlite3");
        {
            // Seed base profile active release with a delivery_environment_digest (0 delivery surface rows in DB!).
            let store = Store::open(&mcp_db).await.unwrap();
            let admin_c = ctx(Role::Admin, ADMIN_ACTOR);
            let rel = PersistentRelease {
                id: "rel-mcp-delivery".into(),
                schema_version: crate::release_store::PERSISTENT_RELEASE_SCHEMA.into(),
                candidate_id: "cand-mcp".into(),
                bundle_digest: d("bundle-mcp"),
                environment_digest: d("env-mcp"),
                profile_id: BASE_PROFILE.into(),
                parent_digest: d("parent-mcp"),
                baseline_bundle_digest: d("base-mcp"),
                report_id: "rep-mcp".into(),
                report_digest: d("rep-mcp"),
                proposer_actor: WORKER_ACTOR.into(),
                evaluator_actor: GRADER_ACTOR.into(),
                approved_by: ADMIN_ACTOR.into(),
                expected_parent_release_id: None,
                expected_pointer_epoch: 0,
                state: PersistentReleaseState::Active,
                delivery_environment_digest: Some(d("delivery-mcp")),
            };
            seed_pointer_with_delivery_release(&store, &admin_c, BASE_PROFILE, &rel).await;
            store.close().await;
        }
        {
            let mut mcp_child = Command::new(rsia_bin())
                .args([
                    "mcp",
                    "--data",
                    mcp_db.to_str().unwrap(),
                    "--namespace",
                    NS,
                    "--actor",
                    "agent-mcp",
                ])
                .env_clear()
                .env("PATH", std::env::var("PATH").unwrap_or_default())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn rsia mcp");
            let mut stdin = mcp_child.stdin.take().unwrap();
            let mut stdout = BufReader::new(mcp_child.stdout.take().unwrap());
            let init_req = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "mt10-test", "version": "1.0.0"}
                }
            });
            writeln!(stdin, "{init_req}").unwrap();
            stdin.flush().unwrap();
            let mut line = String::new();
            stdout.read_line(&mut line).unwrap();
            let init_resp: Value = serde_json::from_str(&line).unwrap();
            assert!(
                init_resp.get("result").is_some(),
                "mcp init failed: {init_resp}"
            );

            writeln!(
                stdin,
                "{}",
                json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
            )
            .unwrap();
            let call_req = json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "evo_prepare",
                    "arguments": {
                        "request_key": "mcp-delivery-refuse",
                        "goal": "standalone mcp must refuse delivery digest",
                        "capabilities": ["fs_read"]
                    }
                }
            });
            writeln!(stdin, "{call_req}").unwrap();
            stdin.flush().unwrap();
            line.clear();
            stdout.read_line(&mut line).unwrap();
            let call_resp: Value = serde_json::from_str(&line).unwrap();
            drop(stdin);
            let _ = mcp_child.wait();
            let resp_text = call_resp.to_string();
            assert!(
                resp_text.contains("\"conflict\""),
                "standalone rsia mcp must refuse delivery_environment_digest with conflict: {call_resp}"
            );
            assert_eq!(
                sqlite_count_schema(&mcp_db, DELIVERY_SURFACE_SCHEMA),
                0,
                "rsia mcp must never write rsia.delivery_surface.v1"
            );
            assert_eq!(
                sqlite_count_schema(&mcp_db, DELIVERY_SURFACE_SELECTION_SCHEMA),
                0,
                "rsia mcp must never write rsia.delivery_surface_selection.v1"
            );
        }
    }

    #[test]
    fn mt10_5_e_legacy_release_without_delivery_digest_delivers_and_rolls_back() {
        const LEGACY_CHILD_ENV: &str = "RSIA_MT10_LEGACY_CHILD";
        if std::env::var_os(LEGACY_CHILD_ENV).is_none() {
            let workspace_dir = TempDir::new().unwrap();
            let workspace = std::fs::canonicalize(workspace_dir.path()).unwrap();
            #[cfg(unix)]
            std::fs::set_permissions(&workspace, std::fs::Permissions::from_mode(0o700)).unwrap();
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "delivery_surface::tests::mt10_5_e_legacy_release_without_delivery_digest_delivers_and_rolls_back",
                    "--nocapture",
                ])
                .current_dir(&workspace)
                .env(LEGACY_CHILD_ENV, "1")
                .env(GRADER_KEY, GRADER_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "legacy child test failed:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        std::thread::Builder::new()
            .name("mt10-5-legacy-child".into())
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(mt10_5_e_legacy_child_async());
            })
            .unwrap()
            .join()
            .unwrap();
    }

    async fn mt10_5_e_legacy_child_async() {
        let workspace = std::fs::canonicalize(std::env::current_dir().unwrap()).unwrap();
        #[cfg(unix)]
        let grader_uid = std::fs::metadata(&workspace).unwrap().uid();
        #[cfg(not(unix))]
        let grader_uid = 1000_u32;
        let mut uids = (30_001_u32..).filter(|u| *u != grader_uid);
        let (host_uid, admin_uid, worker_uid) = (
            uids.next().unwrap(),
            uids.next().unwrap(),
            uids.next().unwrap(),
        );
        let grader_code = hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap());

        // MT-10(5)(e)(ii): Legacy releases WITHOUT `delivery_environment_digest` deliver cleanly
        // (without `evidence_environment_differs`) and roll back over real formal socket!
        let legacy_dir = TempDir::new().unwrap();
        let legacy_data = legacy_dir.path().join("legacy-data");
        std::fs::create_dir(&legacy_data).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&legacy_data, std::fs::Permissions::from_mode(0o700)).unwrap();
        let legacy_db = legacy_data.join("rsia.sqlite3");
        let legacy_profile = "legacy-profile";

        // Promote two releases WITHOUT delivery_environment_digest on legacy_profile via real socket.
        let (legacy_state1, rel1) = run_formal_promotion_over_socket(
            &legacy_db,
            legacy_profile,
            None,
            "legacy-skill-v1",
            &workspace,
            grader_uid,
            host_uid,
            admin_uid,
            worker_uid,
            &grader_code,
            "leg1",
            None,
            0,
            None,
        )
        .await;
        assert!(rel1.delivery_environment_digest.is_none());
        let (legacy_state2, rel2) = run_formal_promotion_over_socket(
            &legacy_db,
            legacy_profile,
            None,
            "legacy-skill-v2",
            &workspace,
            grader_uid,
            host_uid,
            admin_uid,
            worker_uid,
            &grader_code,
            "leg2",
            Some(legacy_state1),
            1,
            None,
        )
        .await;
        assert!(rel2.delivery_environment_digest.is_none());
        let legacy_host = legacy_state2.host;
        let legacy_set = legacy_state2.set;

        // Deliver legacy rel2 with matching formal environment: succeeds WITHOUT `evidence_environment_differs`.
        {
            let store = Store::open(&legacy_db).await.unwrap();
            let admin_c = ctx(Role::Admin, ADMIN_ACTOR);
            let eval_snap = legacy_host.complete().unwrap().snapshot.clone();
            let surf = register_surface(
                &admin_c,
                &store,
                "legacy-eval-surface",
                &eval_snap.host_id,
                &eval_snap.host_version,
                "disabled",
            )
            .await;
            let cfg = CompleteHostPrepareConfig {
                profile_id: legacy_profile.into(),
                system_snapshot: eval_snap,
                host_surface_id: surf.id,
                host_capabilities: legacy_host.capabilities.clone(),
                evolution_enabled: true,
                capability_level: CapabilityLevel::ToolOnly,
            };
            let svc = HostService::new(store.clone(), ctx(Role::Host, HOST_ACTOR)).unwrap();
            let prepared = svc
                .prepare_complete(
                    &ctx(Role::Agent, "agent-legacy"),
                    evo_core::Prepare {
                        request_key: "legacy-delivery-1".into(),
                        goal: "deliver legacy release".into(),
                        capabilities: vec![],
                    },
                    &cfg,
                )
                .await
                .unwrap();
            assert_eq!(prepared.skills[0].content, "legacy-skill-v2");
            assert!(
                !prepared
                    .limitations
                    .iter()
                    .any(|l| l == EVIDENCE_ENVIRONMENT_DIFFERS_LIMITATION)
            );
            store.close().await;
        }

        // Rollback rel2 -> rel1 via REAL formal socket!
        let admin_peer =
            crate::executor::ObservedPeerIdentity::for_test(admin_uid, 100, Some(9010));
        let rolled_val = test_socket_authority::send_owned_socket_command(
            &legacy_db,
            legacy_host.clone(),
            legacy_set.clone(),
            admin_peer,
            ADMIN_SECRET,
            FormalOperatorCommand::Rollback {
                profile_id: legacy_profile.into(),
                target_release_id: rel1.id.clone(),
                expected_pointer_epoch: 2,
                environment_digest: rel1.environment_digest.clone(),
            },
        )
        .await
        .unwrap();
        let rolled: PersistentRelease = serde_json::from_value(rolled_val).unwrap();
        assert_eq!(rolled.id, rel1.id);
        assert_eq!(rolled.state, PersistentReleaseState::Active);
    }

    #[tokio::test]
    async fn prepare_refuses_delivery_mismatch_and_standalone_mcp_fast() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("fast-delivery.sqlite3");
        let store = Store::open(&db).await.unwrap();
        let admin = ctx(Role::Admin, ADMIN_ACTOR);
        let s1 =
            register_surface(&admin, &store, "hc-fast-1", "hc-fast", "1.0.0", "disabled").await;
        let s2 = register_surface(&admin, &store, "hc-fast-2", "hc-fast", "1.0.0", "changed").await;
        let profile_id = "default:hc-fast:http";
        let cfg1 = make_prepare_config(profile_id, &s1);
        let cfg2 = make_prepare_config(profile_id, &s2);
        let sync = sync_delivery_surfaces_for_configs(&admin, &store, std::slice::from_ref(&cfg1))
            .await
            .unwrap();
        let d1 = sync.current_digests[profile_id].clone();

        let rel = PersistentRelease {
            id: "rel-fast-1".into(),
            schema_version: crate::release_store::PERSISTENT_RELEASE_SCHEMA.into(),
            candidate_id: "cand-fast-1".into(),
            bundle_digest: d("bundle-fast"),
            environment_digest: d("eval-env-fast"),
            profile_id: profile_id.into(),
            parent_digest: d("parent-fast"),
            baseline_bundle_digest: d("base-fast"),
            report_id: "rep-fast".into(),
            report_digest: d("rep-fast"),
            proposer_actor: WORKER_ACTOR.into(),
            evaluator_actor: GRADER_ACTOR.into(),
            approved_by: ADMIN_ACTOR.into(),
            expected_parent_release_id: None,
            expected_pointer_epoch: 0,
            state: PersistentReleaseState::Active,
            delivery_environment_digest: Some(d1),
        };
        seed_pointer_with_delivery_release(&store, &admin, profile_id, &rel).await;

        let svc = HostService::new(store.clone(), ctx(Role::Host, HOST_ACTOR)).unwrap();
        let agent = ctx(Role::Agent, "agent-fast");

        // Mismatched delivery surface -> delivery_environment_mismatch (even before formal authority).
        let err_mismatch = svc
            .prepare_complete(
                &agent,
                evo_core::Prepare {
                    request_key: "fast-mismatch".into(),
                    goal: "check mismatch".into(),
                    capabilities: vec!["fs_read".into()],
                },
                &cfg2,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&err_mismatch, Error::Conflict(m) if m == DELIVERY_ENVIRONMENT_MISMATCH_CODE),
            "expected delivery_environment_mismatch, got {err_mismatch:?}"
        );

        // StandaloneMcp -> refused even when delivery surface digest matches!
        let err_mcp = svc
            .prepare_complete_standalone_mcp(
                &agent,
                evo_core::Prepare {
                    request_key: "fast-mcp".into(),
                    goal: "check standalone mcp".into(),
                    capabilities: vec!["fs_read".into()],
                },
                &cfg1,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&err_mcp, Error::Conflict(m) if m == DELIVERY_ENVIRONMENT_MISMATCH_CODE),
            "expected conflict for StandaloneMcp, got {err_mcp:?}"
        );

        // Direct `ReleaseStore::prepare_complete_run_with_mode` replay of an existing run_id
        // under `DeliveryMode::StandaloneMcp` must also refuse when the active release carries
        // `delivery_environment_digest`.
        let host_c = ctx(Role::Host, HOST_ACTOR);
        let baseline_run = crate::release_store::ReleaseStore::prepare_complete_run_with_mode(
            &host_c,
            &store,
            crate::release_store::CompletePrepareRunRequest {
                run_id: "fast-direct-replay-run".into(),
                profile_id: profile_id.into(),
                system_snapshot: cfg1.system_snapshot.clone(),
                host_surface_id: cfg1.host_surface_id.clone(),
                host_capabilities: cfg1.host_capabilities.clone(),
                task_input_digest: d("fast-task-input"),
                evolution_enabled: false,
                capability_level: cfg1.capability_level,
            },
            DeliveryMode::Serve,
        )
        .await
        .unwrap();
        assert!(!baseline_run.delivery_environment_differs());
        // Replaying the baseline (no release) run under StandaloneMcp is allowed.
        let replay_ok = crate::release_store::ReleaseStore::prepare_complete_run_with_mode(
            &host_c,
            &store,
            crate::release_store::CompletePrepareRunRequest {
                run_id: "fast-direct-replay-run".into(),
                profile_id: profile_id.into(),
                system_snapshot: cfg1.system_snapshot.clone(),
                host_surface_id: cfg1.host_surface_id.clone(),
                host_capabilities: cfg1.host_capabilities.clone(),
                task_input_digest: d("fast-task-input"),
                evolution_enabled: false,
                capability_level: cfg1.capability_level,
            },
            DeliveryMode::StandaloneMcp,
        )
        .await
        .unwrap();
        assert!(!replay_ok.delivery_environment_differs());
        store.close().await;
    }

    #[tokio::test]
    async fn delivery_surface_changed_command_refusal_and_release_guard_fast() {
        // 1. `require_release_delivery_surface_current_in_session` accepts matching digest and
        //    legacy releases without `delivery_environment_digest`, and refuses mismatched or
        //    missing selections with `delivery_surface_changed`.
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("fast-guard.sqlite3");
        let store = Store::open(&db).await.unwrap();
        let admin = ctx(Role::Admin, ADMIN_ACTOR);
        let s1 = register_surface(
            &admin,
            &store,
            "hc-guard-1",
            "hc-guard",
            "1.0.0",
            "disabled",
        )
        .await;
        let s2 =
            register_surface(&admin, &store, "hc-guard-2", "hc-guard", "1.0.0", "changed").await;
        let profile_id = "default:hc-guard:http";
        let cfg1 = make_prepare_config(profile_id, &s1);
        let cfg2 = make_prepare_config(profile_id, &s2);

        let sync1 = sync_delivery_surfaces_for_configs(&admin, &store, std::slice::from_ref(&cfg1))
            .await
            .unwrap();
        let d1 = sync1.current_digests[profile_id].clone();

        let make_rel = |digest: Option<String>| PersistentRelease {
            id: "rel-guard-1".into(),
            schema_version: crate::release_store::PERSISTENT_RELEASE_SCHEMA.into(),
            candidate_id: "cand-guard-1".into(),
            bundle_digest: d("bundle-guard"),
            environment_digest: d("eval-env-guard"),
            profile_id: profile_id.into(),
            parent_digest: d("parent-guard"),
            baseline_bundle_digest: d("base-guard"),
            report_id: "rep-guard".into(),
            report_digest: d("rep-guard"),
            proposer_actor: WORKER_ACTOR.into(),
            evaluator_actor: GRADER_ACTOR.into(),
            approved_by: ADMIN_ACTOR.into(),
            expected_parent_release_id: None,
            expected_pointer_epoch: 0,
            state: PersistentReleaseState::Approved,
            delivery_environment_digest: digest,
        };

        {
            let mut sess = store.session().await.unwrap();
            // Legacy release (None) -> Ok even when selection exists.
            require_release_delivery_surface_current_in_session(&mut sess, &admin, &make_rel(None))
                .await
                .unwrap();
            // Matching digest -> Ok.
            require_release_delivery_surface_current_in_session(
                &mut sess,
                &admin,
                &make_rel(Some(d1.clone())),
            )
            .await
            .unwrap();
            sess.commit().await.unwrap();
        }

        // Advance selection to d2 -> old release carrying d1 must fail with `delivery_surface_changed`.
        let sync2 = sync_delivery_surfaces_for_configs(&admin, &store, std::slice::from_ref(&cfg2))
            .await
            .unwrap();
        assert_ne!(sync2.current_digests[profile_id], d1);
        {
            let mut sess = store.session().await.unwrap();
            let err = require_release_delivery_surface_current_in_session(
                &mut sess,
                &admin,
                &make_rel(Some(d1)),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&err, Error::Conflict(m) if m == DELIVERY_SURFACE_CHANGED_CODE),
                "expected delivery_surface_changed, got {err:?}"
            );
            sess.commit().await.unwrap();
        }
        store.close().await;
    }

    fn count_objects_by_kind_and_schema(
        db_path: &Path,
        kind: &str,
        schema_version: Option<&str>,
    ) -> u64 {
        let script = r#"
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
if sys.argv[3]:
    n = con.execute(
        "SELECT COUNT(*) FROM objects WHERE kind=? AND json_valid(body) AND json_extract(body, '$.schema_version')=?",
        (sys.argv[2], sys.argv[3]),
    ).fetchone()[0]
else:
    n = con.execute("SELECT COUNT(*) FROM objects WHERE kind=?", (sys.argv[2],)).fetchone()[0]
con.close()
print(n)
"#;
        let out = Command::new("python3")
            .args([
                "-c",
                script,
                db_path.to_str().unwrap(),
                kind,
                schema_version.unwrap_or(""),
            ])
            .output()
            .expect("sqlite3 count objects");
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u64>()
            .unwrap()
    }

    fn count_audit_rows(db_path: &Path) -> u64 {
        let script = r#"
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
n = con.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
con.close()
print(n)
"#;
        let out = Command::new("python3")
            .args(["-c", script, db_path.to_str().unwrap()])
            .output()
            .expect("sqlite3 count audit");
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u64>()
            .unwrap()
    }

    fn bulk_seed_delivery_surfaces_unit(db_path: &Path, count: u64) {
        let script = r#"
import json, sqlite3, sys
con = sqlite3.connect(sys.argv[1])
ns = sys.argv[2]
count = int(sys.argv[3])
schema = sys.argv[4]
rows = [
    (ns, "artifact", f"delivery-surface-unit-seed-{i:08d}", "admin-mt10", json.dumps({"schema_version": schema, "id": f"delivery-surface-unit-seed-{i:08d}", "namespace": ns}))
    for i in range(count)
]
con.executemany("INSERT INTO objects(namespace, kind, id, owner, body) VALUES (?, ?, ?, ?, ?)", rows)
con.commit()
con.close()
"#;
        let out = Command::new("python3")
            .args([
                "-c",
                script,
                db_path.to_str().unwrap(),
                NS,
                &count.to_string(),
                DELIVERY_SURFACE_SCHEMA,
            ])
            .output()
            .expect("sqlite3 bulk seed");
        assert!(
            out.status.success(),
            "bulk seed failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn mt10_5_c_and_f_eval_start_canary_activate_rollback_and_capacity_refusals() {
        if std::env::var_os(CHILD_ENV).is_none() {
            let workspace_dir = TempDir::new().unwrap();
            let workspace = std::fs::canonicalize(workspace_dir.path()).unwrap();
            #[cfg(unix)]
            std::fs::set_permissions(&workspace, std::fs::Permissions::from_mode(0o700)).unwrap();
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "delivery_surface::tests::mt10_5_c_and_f_eval_start_canary_activate_rollback_and_capacity_refusals",
                    "--nocapture",
                ])
                .current_dir(&workspace)
                .env(CHILD_ENV, "1")
                .env(GRADER_KEY, GRADER_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "child test failed (status {:?})\nstdout:\n{}\nstderr:\n{}",
                output.status.code(),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
            return;
        }
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(mt10_5_c_and_f_child_async());
            })
            .unwrap()
            .join()
            .unwrap();
    }

    async fn mt10_5_c_and_f_child_async() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let workspace = std::fs::canonicalize(std::env::current_dir().unwrap()).unwrap();
        #[cfg(unix)]
        let grader_uid = std::fs::metadata(&workspace).unwrap().uid();
        #[cfg(not(unix))]
        let grader_uid = 1000_u32;
        let mut uids = (22_001_u32..).filter(|u| *u != grader_uid);
        let (host_uid, admin_uid, worker_uid) = (
            uids.next().unwrap(),
            uids.next().unwrap(),
            uids.next().unwrap(),
        );
        let grader_code = hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap());

        let dir = TempDir::new().unwrap();
        let root_dir = std::fs::canonicalize(dir.path()).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&root_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let data_dir = root_dir.join("data");
        std::fs::create_dir(&data_dir).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let db_path = data_dir.join("rsia.sqlite3");

        // Start a real loopback TCP listener wired directly into the registered provider's
        // endpoint (`https://127.0.0.1:<port>/v1/chat/completions`) to prove 0 model connections.
        let model_hits = Arc::new(AtomicUsize::new(0));
        let model_hits_c = Arc::clone(&model_hits);
        let model_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let model_addr = model_listener.local_addr().unwrap();
        let model_endpoint = format!("https://{model_addr}/v1/chat/completions");
        let model_srv = tokio::spawn(async move {
            while let Ok((_stream, _)) = model_listener.accept().await {
                model_hits_c.fetch_add(1, Ordering::SeqCst);
            }
        });

        let admin_tok = "mt10c-admin-http-token-012345678";
        let eval_tok = "mt10c-eval-http-token-0123456789";
        let agent_a_tok = "mt10c-agent-a-token-0123456789ab";
        let agent_b_tok = "mt10c-agent-b-token-0123456789ac";
        let write_secret = |name: &str, body: &str| -> PathBuf {
            let p = root_dir.join(name);
            std::fs::write(&p, body).unwrap();
            #[cfg(unix)]
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            p
        };
        let agent_a_f = write_secret("tok-agent-a", &format!("{agent_a_tok}\n"));
        let agent_b_f = write_secret("tok-agent-b", &format!("{agent_b_tok}\n"));
        let identities_path = write_secret(
            "identities.json",
            &serde_json::to_string(&json!({
                "schema": "rsia.identities.v1",
                "namespace": NS,
                "identities": [
                    {"actor": "agent-a", "role": "agent", "host_class": "hc-a", "ingress": "http", "token_file": agent_a_f.to_str().unwrap()},
                    {"actor": "agent-b", "role": "agent", "host_class": "hc-b", "ingress": "http", "token_file": agent_b_f.to_str().unwrap()}
                ]
            }))
            .unwrap(),
        );

        let profile_a = format!("{BASE_PROFILE}:hc-a:http");
        let _profile_b = format!("{BASE_PROFILE}:hc-b:http");
        let admin_c = ctx(Role::Admin, ADMIN_ACTOR);
        let grader_c = ctx(Role::Evaluator, GRADER_ACTOR);

        // 1. Pre-register hc-a v1 and hc-b v1, start real `rsia serve` to write initial surfaces.
        let surface_a_v1 = {
            let store = Store::open(&db_path).await.unwrap();
            let s1 =
                register_surface(&admin_c, &store, "hc-a-c-v1", "hc-a", "1.0.0", "disabled").await;
            register_surface(&admin_c, &store, "hc-b-c-v1", "hc-b", "1.0.0", "disabled").await;
            store.close().await;
            s1
        };
        let client = reqwest::Client::new();
        let bind1 = free_bind_addr();
        let stderr1 = root_dir.join("serve1.stderr");
        {
            let _serve = spawn_serve(
                &db_path,
                &bind1,
                &identities_path,
                admin_tok,
                eval_tok,
                &stderr1,
            );
            wait_healthz(&client, &bind1, &stderr1).await;
        }
        let (delivery_ref_v1, digest_v1) = {
            let store = Store::open(&db_path).await.unwrap();
            let mut s = store.session().await.unwrap();
            let d1 = load_selected_delivery_surface_digest_in_session(&mut s, &admin_c, &profile_a)
                .await
                .unwrap()
                .expect("hc-a initial selection");
            let rec_id = delivery_surface_record_id(&d1);
            let body: Value = s.need(&admin_c, "artifact", &rec_id).await.unwrap();
            let r = TypedContentRef {
                kind: "artifact".into(),
                id: rec_id,
                schema_version: DELIVERY_SURFACE_SCHEMA.into(),
                content_digest: fingerprint(&body).unwrap(),
            };
            s.commit().await.unwrap();
            store.close().await;
            (r, d1)
        };

        // 2. Promote `rel1` to Active pinned to hc-a v1 delivery surface, and approve `rel2`
        //    (leaving `rel2` in Approved state, pinned to hc-a v1) via real formal socket!
        let (state1, rel1) = run_formal_promotion_over_socket(
            &db_path,
            &profile_a,
            Some(delivery_ref_v1.clone()),
            "skill content v1 for mt10-5c",
            &workspace,
            grader_uid,
            host_uid,
            admin_uid,
            worker_uid,
            &grader_code,
            "c1",
            None,
            0,
            Some(&model_endpoint),
        )
        .await;
        assert_eq!(
            rel1.delivery_environment_digest.as_deref(),
            Some(digest_v1.as_str())
        );

        let (state2, rel2) = run_formal_approve_over_socket(
            &db_path,
            &profile_a,
            Some(delivery_ref_v1.clone()),
            "skill content v2 for mt10-5c",
            &workspace,
            grader_uid,
            host_uid,
            admin_uid,
            worker_uid,
            &grader_code,
            "c2",
            Some(state1),
            None,
        )
        .await;
        assert_eq!(rel2.state, PersistentReleaseState::Approved);
        assert_eq!(
            rel2.delivery_environment_digest.as_deref(),
            Some(digest_v1.as_str())
        );

        // Register a fresh, unsealed evaluation candidate + control + holdout pinned to d1
        // so that both `POST /v1/manage/evaluation.start` and direct `issue_ticket` pass every
        // prerequisite check and fail solely on `delivery_surface_changed` once hc-a changes to v2.
        let (state3, eval_candidate) = register_evaluation_candidate_over_socket(
            &db_path,
            &profile_a,
            Some(delivery_ref_v1.clone()),
            "skill content v3 eval for mt10-5c",
            &workspace,
            grader_uid,
            host_uid,
            admin_uid,
            worker_uid,
            &grader_code,
            "eval3",
            Some(state2),
            None,
        )
        .await;

        let admin_peer =
            crate::executor::ObservedPeerIdentity::for_test(admin_uid, 100, Some(9101));

        // Now change hc-a's host surface to v2 (different content) and restart real `rsia serve`!
        let surface_a_v2 = {
            let store = Store::open(&db_path).await.unwrap();
            let s2 =
                register_surface(&admin_c, &store, "hc-a-c-v2", "hc-a", "1.0.0", "changed").await;
            store.close().await;
            s2
        };

        let tickets_before = count_objects_by_kind_and_schema(
            &db_path,
            "artifact",
            Some("rsia.typed_artifact_envelope.v1"),
        );

        // 3. MT-10(5)(c) (plan2:MT-10): Start real `rsia serve` (syncs delivery-current to d2 != d1)
        //    and submit `POST /v1/manage/evaluation.start` for eval3 pinned to old d1 ->
        //    submission is accepted as an async job and terminates with `state = "failed"`,
        //    `error_code = "delivery_surface_changed"`, 0 model connections, 0 new tickets!
        let bind2 = free_bind_addr();
        let stderr2 = root_dir.join("serve2.stderr");
        {
            let _serve = spawn_serve(
                &db_path,
                &bind2,
                &identities_path,
                admin_tok,
                eval_tok,
                &stderr2,
            );
            wait_healthz(&client, &bind2, &stderr2).await;

            let resp = client
                .post(format!("http://{bind2}/v1/manage/evaluation.start"))
                .bearer_auth(eval_tok)
                .json(&json!({
                    "schema_version": "rsia.management.evaluation_start.v1",
                    "request_key": "mt10-5c-eval-start-changed",
                    "ticket": {
                        "ticket_id": "ticket-after-surface-change",
                        "registration_id": eval_candidate.control_id,
                        "holdout_id": eval_candidate.holdout_id,
                        "issued_at_unix_seconds": 1_000_000
                    }
                }))
                .send()
                .await
                .unwrap();
            let status = resp.status().as_u16();
            let body: Value = resp.json().await.unwrap();
            assert_eq!(
                status, 200,
                "async evaluation.start submission must be accepted; body={body}"
            );
            let job_id = body["id"].as_str().unwrap().to_string();
            let deadline = Instant::now() + Duration::from_secs(10);
            let terminal = loop {
                let st = client
                    .get(format!("http://{bind2}/v1/manage/jobs/{job_id}"))
                    .bearer_auth(eval_tok)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(st.status().as_u16(), 200);
                let st_body: Value = st.json().await.unwrap();
                if matches!(
                    st_body["state"].as_str(),
                    Some("failed" | "succeeded" | "blocked" | "cancelled")
                ) {
                    break st_body;
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for evaluation.start job: {st_body}"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            };
            assert_eq!(
                terminal["state"], "failed",
                "evaluation.start on stale delivery surface must terminate failed; terminal={terminal}"
            );
            assert_eq!(
                terminal["error_code"], DELIVERY_SURFACE_CHANGED_CODE,
                "expected delivery_surface_changed terminal error_code; terminal={terminal}"
            );
        }
        assert_eq!(
            model_hits.load(Ordering::SeqCst),
            0,
            "loopback model server must receive 0 requests"
        );
        assert_eq!(
            count_objects_by_kind_and_schema(
                &db_path,
                "artifact",
                Some("rsia.typed_artifact_envelope.v1")
            ),
            tickets_before,
            "refused evaluation.start must issue 0 new tickets"
        );

        // 4. Direct `issue_ticket` check on the same unsealed control/holdout:
        //    ALSO refuses with `delivery_surface_changed` and 0 writes!
        {
            let store = Store::open(&db_path).await.unwrap();
            let err = IndependentEvaluationControl::issue_ticket(
                &grader_c,
                &store,
                IssueTicketRequest {
                    ticket_id: "ticket-direct-after-change".into(),
                    registration_id: eval_candidate.control_id.clone(),
                    holdout_id: eval_candidate.holdout_id.clone(),
                    issued_at_unix_seconds: 1_000_001,
                },
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&err, Error::Conflict(m) if m == DELIVERY_SURFACE_CHANGED_CODE),
                "direct issue_ticket must return delivery_surface_changed, got {err:?}"
            );
            store.close().await;
        }
        assert_eq!(
            count_objects_by_kind_and_schema(
                &db_path,
                "artifact",
                Some("rsia.typed_artifact_envelope.v1")
            ),
            tickets_before
        );

        // 5. Genuine Canary, Activate, and Rollback refusals when current delivery surface is d2 != d1:
        //    (a) `Canary` on `rel2` (Approved, pinned to d1) -> `delivery_surface_changed`, 0 writes.
        let (cfg_a_v1_exact, cfg_a_v2_exact) = {
            let store = Store::open(&db_path).await.unwrap();
            let mut s = store.session().await.unwrap();
            let rec1: DeliverySurfaceRecordV1 = s
                .need(
                    &admin_c,
                    "artifact",
                    &delivery_surface_record_id(&digest_v1),
                )
                .await
                .unwrap();
            let d2_now =
                load_selected_delivery_surface_digest_in_session(&mut s, &admin_c, &profile_a)
                    .await
                    .unwrap()
                    .unwrap();
            let rec2: DeliverySurfaceRecordV1 = s
                .need(&admin_c, "artifact", &delivery_surface_record_id(&d2_now))
                .await
                .unwrap();
            s.commit().await.unwrap();
            let mk = |rec: &DeliverySurfaceRecordV1, surf: &HostSurfaceRecordV2| {
                CompleteHostPrepareConfig {
                    profile_id: profile_a.clone(),
                    evolution_enabled: true,
                    host_surface_id: surf.id.clone(),
                    host_capabilities: rec.host_capabilities.clone(),
                    capability_level: rec.capability_level,
                    system_snapshot: SystemSnapshotV3 {
                        schema_version: "rsia.system_snapshot.v3".into(),
                        profile_id: profile_a.clone(),
                        host_id: rec.host_id.clone(),
                        host_version: surf.manifest.host_version.clone(),
                        model_id: rec.model_id.clone(),
                        tools: rec.tool_source.names().unwrap(),
                        tool_source: rec.tool_source.clone(),
                        mandatory_context_digest: rec.mandatory_context_digest.clone(),
                    },
                }
            };
            let c1 = mk(&rec1, &surface_a_v1);
            let c2 = mk(&rec2, &surface_a_v2);
            store.close().await;
            (c1, c2)
        };

        let audit_before_canary = count_audit_rows(&db_path);
        {
            let store = Store::open(&db_path).await.unwrap();
            let canary_err =
                crate::release_store::ReleaseStore::advance_canary(&admin_c, &store, &rel2.id)
                    .await
                    .unwrap_err();
            assert!(
                matches!(&canary_err, Error::Conflict(m) if m == DELIVERY_SURFACE_CHANGED_CODE),
                "Canary on stale delivery surface must return delivery_surface_changed, got {canary_err:?}"
            );
            store.close().await;
        }
        let expected_wire_changed = json!({
            "status": "refused",
            "error": {
                "schema_version": "rsia.formal_operator_refusal.v1",
                "code": DELIVERY_SURFACE_CHANGED_CODE,
            }
        });
        let (sock_canary_res, sock_canary_wire) = state3
            .authority
            .send_wire(
                &db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                FormalOperatorCommand::Canary {
                    release_id: rel2.id.clone(),
                },
            )
            .await;
        assert!(
            sock_canary_res.is_err(),
            "socket Canary must refuse stale delivery surface"
        );
        assert_eq!(
            sock_canary_wire,
            Some(expected_wire_changed.clone()),
            "socket Canary must emit coded delivery_surface_changed wire refusal"
        );
        assert_eq!(count_audit_rows(&db_path), audit_before_canary);

        //    (b) Restore selection to d1 -> verify live in-memory override STILL refuses ->
        //        socket `Canary` succeeds -> restore d2 -> `Activate` on `rel2` refuses with
        //        `delivery_surface_changed` and 0 writes (epoch stays 1).
        {
            let store = Store::open(&db_path).await.unwrap();
            sync_delivery_surfaces_for_configs(
                &admin_c,
                &store,
                std::slice::from_ref(&cfg_a_v1_exact),
            )
            .await
            .unwrap();
            // Even when SQLite selection matches d1 (e.g., at the capacity ceiling), a live
            // in-memory digest map from `rsia serve` reporting d2 MUST still refuse ticket issue.
            let mut live_override = std::collections::BTreeMap::new();
            live_override.insert(
                profile_a.clone(),
                evo_core::hash(b"live-in-memory-surface-digest-v2"),
            );
            let live_err = IndependentEvaluationControl::issue_ticket_with_live_delivery_digests(
                &grader_c,
                &store,
                IssueTicketRequest {
                    ticket_id: "ticket-live-override-check".into(),
                    registration_id: eval_candidate.control_id.clone(),
                    holdout_id: eval_candidate.holdout_id.clone(),
                    issued_at_unix_seconds: 1_000_002,
                },
                Some(&live_override),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&live_err, Error::Conflict(m) if m == DELIVERY_SURFACE_CHANGED_CODE),
                "live in-memory delivery digest override must refuse with delivery_surface_changed, got {live_err:?}"
            );
            // If `rsia serve` reports a live map that no longer contains `profile_a` (e.g.
            // pointer removed from identities.json), we must NOT fall back to stale SQLite.
            let empty_live = std::collections::BTreeMap::new();
            let missing_live_err =
                IndependentEvaluationControl::issue_ticket_with_live_delivery_digests(
                    &grader_c,
                    &store,
                    IssueTicketRequest {
                        ticket_id: "ticket-live-missing-pointer-check".into(),
                        registration_id: eval_candidate.control_id.clone(),
                        holdout_id: eval_candidate.holdout_id.clone(),
                        issued_at_unix_seconds: 1_000_003,
                    },
                    Some(&empty_live),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(&missing_live_err, Error::Conflict(m) if m == DELIVERY_SURFACE_CHANGED_CODE),
                "live map lacking profile_a must refuse with delivery_surface_changed instead of falling back to SQLite, got {missing_live_err:?}"
            );
            store.close().await;
        }
        state3
            .authority
            .send(
                &db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                FormalOperatorCommand::Canary {
                    release_id: rel2.id.clone(),
                },
            )
            .await
            .expect("socket Canary must succeed when selection matches release digest");
        {
            let store = Store::open(&db_path).await.unwrap();
            sync_delivery_surfaces_for_configs(
                &admin_c,
                &store,
                std::slice::from_ref(&cfg_a_v2_exact),
            )
            .await
            .unwrap();
            let audit_before_act = count_audit_rows(&db_path);
            let activate_err =
                crate::release_store::ReleaseStore::activate(&admin_c, &store, &rel2.id, 1)
                    .await
                    .unwrap_err();
            assert!(
                matches!(&activate_err, Error::Conflict(m) if m == DELIVERY_SURFACE_CHANGED_CODE),
                "Activate on stale delivery surface must return delivery_surface_changed, got {activate_err:?}"
            );
            store.close().await;
            let (sock_act_res, sock_act_wire) = state3
                .authority
                .send_wire(
                    &db_path,
                    admin_peer.clone(),
                    ADMIN_SECRET,
                    FormalOperatorCommand::Activate {
                        release_id: rel2.id.clone(),
                        expected_pointer_epoch: 1,
                    },
                )
                .await;
            assert!(
                sock_act_res.is_err(),
                "socket Activate must refuse stale delivery surface"
            );
            assert_eq!(
                sock_act_wire,
                Some(expected_wire_changed.clone()),
                "socket Activate must emit coded delivery_surface_changed wire refusal"
            );
            assert_eq!(count_audit_rows(&db_path), audit_before_act);
        }

        //    (c) Restore d1 -> socket `Activate` `rel2` (superseding `rel1`, epoch 1 -> 2) ->
        //        restore d2 -> `Rollback` to `rel1` refuses with `delivery_surface_changed`
        //        and 0 writes!
        {
            let store = Store::open(&db_path).await.unwrap();
            sync_delivery_surfaces_for_configs(
                &admin_c,
                &store,
                std::slice::from_ref(&cfg_a_v1_exact),
            )
            .await
            .unwrap();
            store.close().await;
        }
        state3
            .authority
            .send(
                &db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                FormalOperatorCommand::Activate {
                    release_id: rel2.id.clone(),
                    expected_pointer_epoch: 1,
                },
            )
            .await
            .expect("socket Activate must succeed when selection matches release digest");
        {
            let store = Store::open(&db_path).await.unwrap();
            sync_delivery_surfaces_for_configs(
                &admin_c,
                &store,
                std::slice::from_ref(&cfg_a_v2_exact),
            )
            .await
            .unwrap();
            let audit_before_rb = count_audit_rows(&db_path);
            let rb_err = crate::release_store::ReleaseStore::rollback(
                &admin_c,
                &store,
                &profile_a,
                &rel1.id,
                2,
                &rel1.environment_digest,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&rb_err, Error::Conflict(m) if m == DELIVERY_SURFACE_CHANGED_CODE),
                "Rollback to stale delivery surface must return delivery_surface_changed, got {rb_err:?}"
            );
            let mut s = store.session().await.unwrap();
            let ptr: PersistentProfilePointer = s
                .need(&admin_c, "pointer", &format!("profile-pointer-{profile_a}"))
                .await
                .unwrap();
            assert_eq!(ptr.epoch, 2);
            assert_eq!(ptr.active_release_id.as_deref(), Some(rel2.id.as_str()));
            s.commit().await.unwrap();
            store.close().await;
            assert_eq!(count_audit_rows(&db_path), audit_before_rb);
        }

        // Also verify real formal socket Rollback emits coded delivery_surface_changed under d2
        // with zero writes, and succeeds when selection is restored to d1.
        let audit_before_sock_rb = count_audit_rows(&db_path);
        let (sock_rb, sock_rb_wire) = state3
            .authority
            .send_wire(
                &db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                FormalOperatorCommand::Rollback {
                    profile_id: profile_a.clone(),
                    target_release_id: rel1.id.clone(),
                    expected_pointer_epoch: 2,
                    environment_digest: rel1.environment_digest.clone(),
                },
            )
            .await;
        assert!(
            sock_rb.is_err(),
            "socket Rollback must refuse stale delivery surface"
        );
        assert_eq!(
            sock_rb_wire,
            Some(expected_wire_changed),
            "socket Rollback must emit coded delivery_surface_changed wire refusal"
        );
        assert_eq!(count_audit_rows(&db_path), audit_before_sock_rb);
        {
            let store = Store::open(&db_path).await.unwrap();
            sync_delivery_surfaces_for_configs(
                &admin_c,
                &store,
                std::slice::from_ref(&cfg_a_v1_exact),
            )
            .await
            .unwrap();
            store.close().await;
        }
        let sock_rb_ok = state3
            .authority
            .send(
                &db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                FormalOperatorCommand::Rollback {
                    profile_id: profile_a.clone(),
                    target_release_id: rel1.id.clone(),
                    expected_pointer_epoch: 2,
                    environment_digest: rel1.environment_digest.clone(),
                },
            )
            .await
            .expect("socket Rollback must succeed when selection matches release digest");
        let rolled_rel: PersistentRelease = serde_json::from_value(sock_rb_ok).unwrap();
        assert_eq!(rolled_rel.id, rel1.id);
        {
            let store = Store::open(&db_path).await.unwrap();
            sync_delivery_surfaces_for_configs(
                &admin_c,
                &store,
                std::slice::from_ref(&cfg_a_v2_exact),
            )
            .await
            .unwrap();
            store.close().await;
        }

        // 6. MT-10(5)(d): Append profile version 2 referencing the new hc-a v2 delivery surface
        //    record (d2), re-promote & activate a new release over the real formal socket, and
        //    verify real `rsia serve` returns the new bundle with `evidence_environment_differs`
        //    and `GET /v2/health` `delivery_mismatch` returns to `[]`!
        let (delivery_ref_v2, digest_v2_for_d) = {
            let store = Store::open(&db_path).await.unwrap();
            let mut s = store.session().await.unwrap();
            let d2 = load_selected_delivery_surface_digest_in_session(&mut s, &admin_c, &profile_a)
                .await
                .unwrap()
                .expect("hc-a v2 selection");
            let rec_id = delivery_surface_record_id(&d2);
            let body: Value = s.need(&admin_c, "artifact", &rec_id).await.unwrap();
            let r = TypedContentRef {
                kind: "artifact".into(),
                id: rec_id,
                schema_version: DELIVERY_SURFACE_SCHEMA.into(),
                content_digest: fingerprint(&body).unwrap(),
            };
            s.commit().await.unwrap();
            store.close().await;
            (r, d2)
        };
        assert_ne!(digest_v2_for_d, digest_v1);
        let mut frozen_v2 = state3.frozen.clone();
        frozen_v2.version = 2;
        frozen_v2.dependencies = vec![delivery_ref_v2];
        frozen_v2.id = frozen_v2.recompute_id().unwrap();
        state3
            .authority
            .send(
                &db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                FormalOperatorCommand::FreezeProfileComplete {
                    profile: Box::new(frozen_v2.clone()),
                },
            )
            .await
            .expect("appending profile version 2 referencing new delivery surface must succeed");
        let root_v2 = EmptyRootAuthorization {
            id: "root-mt10-5d-v2".into(),
            schema_version: crate::formal_authority::ROOT_SCHEMA.into(),
            namespace: NS.into(),
            host_registration_id: state3.host.id.clone(),
            profile_registration_id: frozen_v2.id.clone(),
            profile_digest: fingerprint(&frozen_v2).unwrap(),
            skill: SkillSnapshot::empty(),
            strategy: empty_root_strategy(),
            authorized_by: ADMIN_ACTOR.into(),
        };
        let parent_digest_v2 = state3
            .authority
            .send(
                &db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                FormalOperatorCommand::EmptyRoot {
                    root: Box::new(root_v2.clone()),
                },
            )
            .await
            .expect("EmptyRoot for appended profile version 2 must succeed")
            .as_str()
            .unwrap()
            .to_string();
        let state_v2_seed = PromotionState {
            host: state3.host.clone(),
            set: state3.set.clone(),
            authority: std::sync::Arc::clone(&state3.authority),
            provider: state3.provider.clone(),
            meter: state3.meter.clone(),
            frozen: frozen_v2,
            parent_digest: parent_digest_v2,
            parent_skill: root_v2.skill,
            parent_strategy: root_v2.strategy,
            baseline_bundle: None,
        };
        let (state4, rel_v2) = run_formal_promotion_over_socket(
            &db_path,
            &profile_a,
            None,
            "skill content v2-repromoted for mt10-5d",
            &workspace,
            grader_uid,
            host_uid,
            admin_uid,
            worker_uid,
            &grader_code,
            "d2",
            Some(state_v2_seed),
            3,
            None,
        )
        .await;
        assert_eq!(rel_v2.state, PersistentReleaseState::Active);
        assert_eq!(
            rel_v2.delivery_environment_digest.as_deref(),
            Some(digest_v2_for_d.as_str())
        );

        let bind_d = free_bind_addr();
        let stderr_d = root_dir.join("serve_d.stderr");
        {
            let _serve = spawn_serve(
                &db_path,
                &bind_d,
                &identities_path,
                admin_tok,
                eval_tok,
                &stderr_d,
            );
            wait_healthz(&client, &bind_d, &stderr_d).await;

            let prep_d = client
                .post(format!("http://{bind_d}/v1/tools/prepare"))
                .bearer_auth(agent_a_tok)
                .json(&json!({
                    "request_key": "mt10-5d-hca-repromoted-prep",
                    "goal": "verify repromoted bundle after profile v2 append",
                    "capabilities": ["fs_read"]
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(prep_d.status().as_u16(), 200);
            let prep_d_body: Value = prep_d.json().await.unwrap();
            let skills_arr = prep_d_body["skills"].as_array().unwrap();
            assert!(
                skills_arr.iter().any(|s| s["content"]
                    .as_str()
                    .is_some_and(|c| c.contains("skill content v2-repromoted for mt10-5d"))),
                "prepare after MT-10(5)(d) must return the newly activated v2 bundle; got {prep_d_body}"
            );
            let limits = prep_d_body["limitations"].as_array().unwrap();
            assert!(
                limits
                    .iter()
                    .any(|v| v.as_str() == Some(EVIDENCE_ENVIRONMENT_DIFFERS_LIMITATION)),
                "limitations must retain evidence_environment_differs; got {prep_d_body}"
            );

            let health_d = client
                .get(format!("http://{bind_d}/v2/health"))
                .bearer_auth(admin_tok)
                .send()
                .await
                .unwrap();
            assert_eq!(health_d.status().as_u16(), 200);
            let health_d_body: Value = health_d.json().await.unwrap();
            assert_eq!(
                health_d_body["delivery_mismatch"],
                json!([]),
                "delivery_mismatch must return to [] after MT-10(5)(d) re-promotion; got {health_d_body}"
            );

            let health_d_agent = client
                .get(format!("http://{bind_d}/v2/health"))
                .bearer_auth(agent_a_tok)
                .send()
                .await
                .unwrap();
            assert_eq!(health_d_agent.status().as_u16(), 200);
            let health_d_agent_body: Value = health_d_agent.json().await.unwrap();
            assert_eq!(health_d_agent_body["delivery_mismatch"], Value::Null);
        }

        // 7. MT-10(5)(f): Fill delivery_surface records to MAX_DELIVERY_SURFACE_RECORDS (10,000),
        //    register hc-a v3 (new unstored digest d3), restart real `rsia serve`:
        //    - startup succeeds, stderr contains `delivery_surface_capacity_exceeded`
        //    - record count remains 10,000, delivery-current-<base>:hc-a:http remains d2
        //    - delivery_mismatch still detects rel_v2 (d2 vs live d3) even though d3 was not written
        //    - hc-b prepare returns 200
        //    - FreezeProfileComplete (version 3) citing unstored d3 is REFUSED with zero writes!
        let (digest_v2, current_surface_count) = {
            let store = Store::open(&db_path).await.unwrap();
            let mut s = store.session().await.unwrap();
            let d2 = load_selected_delivery_surface_digest_in_session(&mut s, &admin_c, &profile_a)
                .await
                .unwrap()
                .expect("hc-a v2 selection");
            let n = s
                .count_delivery_surface_records_instance(&admin_c)
                .await
                .unwrap();
            s.commit().await.unwrap();
            store.close().await;
            (d2, n)
        };
        assert_eq!(digest_v2, digest_v2_for_d);
        bulk_seed_delivery_surfaces_unit(
            &db_path,
            MAX_DELIVERY_SURFACE_RECORDS - current_surface_count,
        );

        let surface_a_v3 = {
            let store = Store::open(&db_path).await.unwrap();
            let s3 =
                register_surface(&admin_c, &store, "hc-a-c-v3", "hc-a", "1.0.0", "updated").await;
            store.close().await;
            s3
        };
        let mut cfg_a_v3 = cfg_a_v2_exact.clone();
        cfg_a_v3.host_surface_id = surface_a_v3.id.clone();
        cfg_a_v3.system_snapshot.host_version = surface_a_v3.manifest.host_version.clone();
        let (unstored_rec_v3, digest_v3) = build_delivery_surface_record(
            NS,
            &profile_a,
            &surface_a_v3,
            &cfg_a_v3.system_snapshot,
            &cfg_a_v3.host_capabilities,
            cfg_a_v3.capability_level,
        )
        .unwrap();
        assert_ne!(digest_v3, digest_v2);
        let _ = surface_a_v2;

        let bind3 = free_bind_addr();
        let stderr3 = root_dir.join("serve3.stderr");
        {
            let _serve = spawn_serve(
                &db_path,
                &bind3,
                &identities_path,
                admin_tok,
                eval_tok,
                &stderr3,
            );
            wait_healthz(&client, &bind3, &stderr3).await;

            // Even at the capacity ceiling, /v2/health still reports mismatch for rel_v2 (d2 vs d3).
            let health3 = client
                .get(format!("http://{bind3}/v2/health"))
                .bearer_auth(admin_tok)
                .send()
                .await
                .unwrap();
            assert_eq!(health3.status().as_u16(), 200);
            let health3_body: Value = health3.json().await.unwrap();
            assert_eq!(
                health3_body["delivery_mismatch"],
                json!([{
                    "profile_id": profile_a,
                    "release_id": rel_v2.id,
                    "release_delivery_environment_digest": digest_v2,
                    "current_delivery_environment_digest": digest_v3,
                }])
            );

            // hc-b prepare still succeeds cleanly!
            let prep_b = client
                .post(format!("http://{bind3}/v1/tools/prepare"))
                .bearer_auth(agent_b_tok)
                .json(&json!({
                    "request_key": "mt10-5f-hcb-prep",
                    "goal": "hc-b unaffected at capacity ceiling",
                    "capabilities": ["fs_read"]
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(prep_b.status().as_u16(), 200);
        }
        let stderr3_text = std::fs::read_to_string(&stderr3).unwrap();
        assert!(
            stderr3_text.contains(DELIVERY_SURFACE_CAPACITY_EXCEEDED_CLASS),
            "serve stderr must contain {DELIVERY_SURFACE_CAPACITY_EXCEEDED_CLASS}; got:\n{stderr3_text}"
        );
        {
            let store = Store::open(&db_path).await.unwrap();
            let mut s = store.session().await.unwrap();
            assert_eq!(
                s.count_delivery_surface_records_instance(&admin_c)
                    .await
                    .unwrap(),
                MAX_DELIVERY_SURFACE_RECORDS
            );
            assert_eq!(
                load_selected_delivery_surface_digest_in_session(&mut s, &admin_c, &profile_a)
                    .await
                    .unwrap()
                    .as_deref(),
                Some(digest_v2.as_str()),
                "delivery-current-<base>:hc-a:http must stay at v2 when cap blocks v3"
            );
            s.commit().await.unwrap();
            store.close().await;
        }

        // FreezeProfileComplete (version 3) citing the unstored delivery surface record v3 must be
        // REFUSED with zero writes!
        let audit_before_freeze = count_audit_rows(&db_path);
        let mut frozen_v3 = state4.frozen.clone();
        frozen_v3.version = 3;
        frozen_v3.dependencies = vec![TypedContentRef {
            kind: "artifact".into(),
            id: unstored_rec_v3.id.clone(),
            schema_version: DELIVERY_SURFACE_SCHEMA.into(),
            content_digest: fingerprint(&unstored_rec_v3).unwrap(),
        }];
        frozen_v3.id = frozen_v3.recompute_id().unwrap();
        let freeze_err = state4
            .authority
            .send(
                &db_path,
                admin_peer,
                ADMIN_SECRET,
                FormalOperatorCommand::FreezeProfileComplete {
                    profile: Box::new(frozen_v3),
                },
            )
            .await;
        assert!(
            freeze_err.is_err(),
            "FreezeProfileComplete citing unstored delivery surface at capacity ceiling must be refused"
        );
        assert_eq!(
            count_audit_rows(&db_path),
            audit_before_freeze,
            "refused FreezeProfileComplete must perform zero writes"
        );

        model_srv.abort();
    }
}
