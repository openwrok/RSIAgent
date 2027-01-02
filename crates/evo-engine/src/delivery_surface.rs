//! Delivery surface records, current pointer selections, and mismatch
//! detection separating evaluation and serving environments (plan2:MT-10,
//! plan2:AM-07, plan2:AM-41).
use crate::formal_authority::{
    DeliverySurfaceIncompatibleCause, DeliverySurfaceMissingCause, DeliverySurfaceNotCurrentCause,
    FormalOperatorRefusal, LoadedFrozenCompilerProfile, LoadedRegisteredFormalHost,
    TypedContentRef, attest_content, require_content_witness,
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

/// State of `rsia serve`'s live in-memory delivery digest table consulted when
/// issuing formal evaluation tickets (plan2:MT-10).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum LiveDeliveryDigests {
    /// No live in-memory table is configured (for example, direct library or
    /// standalone dispatcher callers); decide strictly from persisted
    /// `delivery-current-<profile_id>` in the same session.
    #[default]
    Unconfigured,
    /// `rsia serve` holds a live in-memory digest map computed at startup or
    /// after the most recent `host_surface.register` refresh.
    Available(BTreeMap<String, String>),
    /// A post-`host_surface.register` delivery-surface refresh failed; refuse
    /// every subsequent `evaluation.start` with `delivery_surface_changed`
    /// until a later refresh succeeds or the process restarts.
    Unavailable,
}

#[derive(Debug, Clone)]
/// Shared in-memory table of `rsia serve`'s current delivery environment
/// digests (plan2:MT-10).
///
/// Readers (`evaluation.start` inside its final ticket-issuance write session)
/// call [`Self::snapshot`] at the exact moment of checking instead of holding a
/// snapshot captured when the management job started. Writers serialize
/// post-`host_surface.register` refreshes under a single async mutex, mark the
/// gate [`LiveDeliveryDigests::Unavailable`] immediately upon entering the
/// mutex, and re-open it via [`Self::set_all`] only after the full refresh
/// succeeds.
pub struct LiveDeliveryDigestTable {
    inner: std::sync::Arc<std::sync::RwLock<LiveDeliveryDigests>>,
}

impl Default for LiveDeliveryDigestTable {
    fn default() -> Self {
        Self::unconfigured()
    }
}

impl LiveDeliveryDigestTable {
    /// Creates an unconfigured table for standalone/non-`serve` callers.
    #[must_use]
    pub fn unconfigured() -> Self {
        Self {
            inner: std::sync::Arc::new(std::sync::RwLock::new(LiveDeliveryDigests::Unconfigured)),
        }
    }

    /// Installs an initial or refreshed digest map, opening the live gate.
    pub fn set_all(&self, digests: BTreeMap<String, String>) {
        let mut guard = self
            .inner
            .write()
            .expect("live delivery digests lock poisoned");
        *guard = LiveDeliveryDigests::Available(digests);
    }

    /// Marks the gate unavailable while a refresh is in progress or after a
    /// refresh error/panic so subsequent `evaluation.start` calls are refused
    /// until a later refresh succeeds or the process restarts.
    pub fn mark_unavailable(&self) {
        let mut guard = self
            .inner
            .write()
            .expect("live delivery digests lock poisoned");
        *guard = LiveDeliveryDigests::Unavailable;
    }

    /// Returns a cloned snapshot of the current gate state at the moment of
    /// checking.
    #[must_use]
    pub fn snapshot(&self) -> LiveDeliveryDigests {
        self.inner
            .read()
            .expect("live delivery digests lock poisoned")
            .clone()
    }

    #[cfg(test)]
    pub(crate) fn from_available(digests: BTreeMap<String, String>) -> Self {
        let table = Self::unconfigured();
        table.set_all(digests);
        table
    }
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
/// Registered host kind relevant to `FreezeProfile` delivery-surface checks
/// (plan2:UV-42).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreezeProfileHostKind {
    /// Legacy V1 or V2 host registration (not a V3 serving host).
    LegacyV1V2,
    /// V3 serving host registration (`host.serving().is_some()`).
    V3,
}

impl FreezeProfileHostKind {
    /// Classifies a loaded formal host registration for `FreezeProfile`
    /// delivery-surface verification.
    #[must_use]
    pub fn from_host(host: &LoadedRegisteredFormalHost) -> Self {
        if host.serving().is_some() {
            Self::V3
        } else {
            Self::LegacyV1V2
        }
    }
}

/// Failure returned by [`verify_freeze_profile_delivery_surface_in_session`].
#[derive(Debug)]
pub enum FreezeProfileDeliverySurfaceError {
    /// Coded operator refusal (`delivery_surface_missing`,
    /// `delivery_surface_not_current`, or `delivery_surface_incompatible`) with
    /// its closed-set `details.cause` value (plan2:UV-42).
    Refusal(FormalOperatorRefusal),
    /// Non-refusal storage or internal error that must not be downgraded.
    Other(Error),
}

impl std::fmt::Display for FreezeProfileDeliverySurfaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refusal(refusal) => {
                write!(f, "freeze profile delivery surface refusal: {refusal:?}")
            }
            Self::Other(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for FreezeProfileDeliverySurfaceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Refusal(_) => None,
            Self::Other(err) => Some(err),
        }
    }
}

impl From<Error> for FreezeProfileDeliverySurfaceError {
    fn from(err: Error) -> Self {
        Self::Other(err)
    }
}

/// Verifies the delivery-surface dependency rules `(a)` through `(h)` for
/// `FreezeProfile` in fixed order with zero writes (plan2:UV-42, plan2:D-107,
/// plan2:D-124).
///
/// Intended to run at `FreezeProfile` step (3) strictly after step (2) replay
/// handling and strictly before generic dependency verification and step (4)
/// version checks. Returns `Ok(None)` for non-V3 hosts with no delivery-surface
/// reference, and `Ok(Some(delivery_environment_digest))` for V3 hosts whose
/// single referenced delivery surface satisfies all checks `(a)`-`(h)`.
///
/// # Caller contract
///
/// - `session` must be the exact same write transaction that subsequently
///   persists the profile registration, version record, and selection update,
///   so no concurrent pointer or object mutation can slip between verification
///   and registration writes.
/// - `host_kind` must be derived solely from the formal host registration
///   referenced by `profile` (for example via
///   [`FreezeProfileHostKind::from_host`]).
/// - [`FreezeProfileDeliverySurfaceError::Refusal`] must be translated
///   verbatim into the corresponding coded operator refusal, while
///   [`FreezeProfileDeliverySurfaceError::Other`] must propagate as an
///   internal/storage failure and never be downgraded into an operator
///   refusal.
pub async fn verify_freeze_profile_delivery_surface_in_session(
    session: &mut Session,
    ctx: &Context,
    host_kind: FreezeProfileHostKind,
    profile: &LoadedFrozenCompilerProfile,
) -> std::result::Result<Option<String>, FreezeProfileDeliverySurfaceError> {
    let refs: Vec<&TypedContentRef> = profile
        .dependencies
        .iter()
        .filter(|dep| dep.kind == "artifact" && dep.schema_version == DELIVERY_SURFACE_SCHEMA)
        .collect();

    // (a) Non-V3 host registration must not cite any delivery surface record;
    // when it cites none, skip (b)-(h) and follow Phase-1 rules.
    if host_kind == FreezeProfileHostKind::LegacyV1V2 {
        if !refs.is_empty() {
            return Err(FreezeProfileDeliverySurfaceError::Refusal(
                FormalOperatorRefusal::DeliverySurfaceIncompatible(
                    DeliverySurfaceIncompatibleCause::HostNotV3,
                ),
            ));
        }
        return Ok(None);
    }

    // (b) V3 host registration must cite at least one delivery surface record.
    if refs.is_empty() {
        return Err(FreezeProfileDeliverySurfaceError::Refusal(
            FormalOperatorRefusal::DeliverySurfaceMissing(DeliverySurfaceMissingCause::NoReference),
        ));
    }

    // (c) At most one delivery surface reference (including duplicates).
    if refs.len() > 1 {
        return Err(FreezeProfileDeliverySurfaceError::Refusal(
            FormalOperatorRefusal::DeliverySurfaceIncompatible(
                DeliverySurfaceIncompatibleCause::MultipleReferences,
            ),
        ));
    }

    let dep = refs[0];

    // (d) Referenced object must exist in the current namespace.
    let Some(row) = session.object_row(ctx, "artifact", &dep.id).await? else {
        return Err(FreezeProfileDeliverySurfaceError::Refusal(
            FormalOperatorRefusal::DeliverySurfaceMissing(
                DeliverySurfaceMissingCause::RecordAbsent,
            ),
        ));
    };

    // (e) Stored object must parse strictly as a valid, Admin-attested
    // delivery surface record in ctx.namespace() whose recomputed id matches
    // dep.id and whose stored content digest matches dep.content_digest.
    let unreadable = || {
        FreezeProfileDeliverySurfaceError::Refusal(FormalOperatorRefusal::DeliverySurfaceMissing(
            DeliverySurfaceMissingCause::RecordUnreadable,
        ))
    };
    let Ok(raw_val) =
        serde_json::from_str::<evo_core::contract::StrictJsonValue>(&row.body).map(|v| v.0)
    else {
        return Err(unreadable());
    };
    match require_content_witness(session, ctx, "artifact", &dep.id, &raw_val, Role::Admin).await {
        Ok(()) => {}
        Err(Error::Conflict(_) | Error::Forbidden | Error::NotFound) => return Err(unreadable()),
        Err(err) => return Err(FreezeProfileDeliverySurfaceError::Other(err)),
    }
    let Ok(record) = serde_json::from_value::<DeliverySurfaceRecordV1>(raw_val.clone()) else {
        return Err(unreadable());
    };
    if serde_json::to_value(&record).map_err(|_| Error::Internal)? != raw_val {
        return Err(unreadable());
    }
    if record.id != dep.id {
        return Err(unreadable());
    }
    match record.validate(ctx.namespace()) {
        Ok(()) => {}
        Err(Error::Conflict(_) | Error::Invalid(_) | Error::Forbidden | Error::NotFound) => {
            return Err(unreadable());
        }
        Err(err) => return Err(FreezeProfileDeliverySurfaceError::Other(err)),
    }
    if fingerprint(&raw_val)? != dep.content_digest {
        return Err(unreadable());
    }

    // (f) Referenced delivery surface record must belong to profile.profile_id.
    if record.profile_id != profile.profile_id {
        return Err(FreezeProfileDeliverySurfaceError::Refusal(
            FormalOperatorRefusal::DeliverySurfaceNotCurrent(
                DeliverySurfaceNotCurrentCause::ProfileIdDiffers,
            ),
        ));
    }

    // (g) Referenced record must be the current target of
    // delivery-current-<profile_id> (missing or unreadable selection also
    // returns not_selected).
    let not_selected = || {
        FreezeProfileDeliverySurfaceError::Refusal(
            FormalOperatorRefusal::DeliverySurfaceNotCurrent(
                DeliverySurfaceNotCurrentCause::NotSelected,
            ),
        )
    };
    let selection_id = delivery_surface_selection_id(&profile.profile_id);
    let Some(sel_row) = session.object_row(ctx, "artifact", &selection_id).await? else {
        return Err(not_selected());
    };
    let Ok(sel_val) =
        serde_json::from_str::<evo_core::contract::StrictJsonValue>(&sel_row.body).map(|v| v.0)
    else {
        return Err(not_selected());
    };
    match require_content_witness(
        session,
        ctx,
        "artifact",
        &selection_id,
        &sel_val,
        Role::Admin,
    )
    .await
    {
        Ok(()) => {}
        Err(Error::Conflict(_) | Error::Forbidden | Error::NotFound) => {
            return Err(not_selected());
        }
        Err(err) => return Err(FreezeProfileDeliverySurfaceError::Other(err)),
    }
    let Ok(selection) = serde_json::from_value::<DeliverySurfaceSelectionV1>(sel_val) else {
        return Err(not_selected());
    };
    match selection.validate_self() {
        Ok(()) => {}
        Err(Error::Conflict(_) | Error::Invalid(_) | Error::Forbidden | Error::NotFound) => {
            return Err(not_selected());
        }
        Err(err) => return Err(FreezeProfileDeliverySurfaceError::Other(err)),
    }
    if selection.profile_id != profile.profile_id || selection.record_id != record.id {
        return Err(not_selected());
    }

    // (h) Delivery surface host_capabilities must equal profile.capabilities;
    // host_id, model_id, tool_source, and mandatory_context_digest may differ.
    if record.host_capabilities != profile.capabilities {
        return Err(FreezeProfileDeliverySurfaceError::Refusal(
            FormalOperatorRefusal::DeliverySurfaceIncompatible(
                DeliverySurfaceIncompatibleCause::CapabilitiesDiffer,
            ),
        ));
    }

    Ok(Some(record.delivery_environment_digest()?))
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
/// (when present) matches BOTH persisted `delivery-current-<profile_id>` (read
/// in the same session) AND `rsia serve`'s live in-memory digest table when
/// configured (`LiveDeliveryDigests::Available`). If the live table is marked
/// [`LiveDeliveryDigests::Unavailable`] after a failed post-registration
/// refresh, every evaluation ticket issue is refused immediately. Refuses with
/// `delivery_surface_changed` before any ticket write or model call
/// (plan2:MT-10).
pub(crate) async fn check_candidate_delivery_surface_current_in_session(
    session: &mut Session,
    ctx: &Context,
    candidate: &crate::release_store::ReadCandidate,
    live_delivery_digests: &LiveDeliveryDigests,
) -> Result<()> {
    if matches!(live_delivery_digests, LiveDeliveryDigests::Unavailable) {
        return Err(Error::Conflict(DELIVERY_SURFACE_CHANGED_CODE.into()));
    }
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
    let db_digest =
        match load_selected_delivery_surface_digest_in_session(session, ctx, profile_id).await {
            Ok(Some(digest)) => digest,
            Ok(None) | Err(Error::NotFound | Error::Conflict(_) | Error::Forbidden) => {
                return Err(Error::Conflict(DELIVERY_SURFACE_CHANGED_CODE.into()));
            }
            Err(other) => return Err(other),
        };
    if db_digest != pinned_digest {
        return Err(Error::Conflict(DELIVERY_SURFACE_CHANGED_CODE.into()));
    }
    if let LiveDeliveryDigests::Available(map) = live_delivery_digests
        && map.get(profile_id).map(String::as_str) != Some(pinned_digest.as_str())
    {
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
        if let Some(exe) = std::env::var_os("CARGO_BIN_EXE_rsia") {
            let p = PathBuf::from(exe);
            if p.is_file() {
                return p;
            }
        }
        if let Ok(current) = std::env::current_exe()
            && let Some(profile_dir) = current.parent().and_then(|p| p.parent())
        {
            let sibling = profile_dir.join(format!("rsia{}", std::env::consts::EXE_SUFFIX));
            if sibling.is_file() {
                return sibling;
            }
        }
        let target_dir = match std::env::var_os("CARGO_TARGET_DIR") {
            Some(dir) if !dir.is_empty() => {
                let p = PathBuf::from(dir);
                if p.is_relative() {
                    repo_root().join(p)
                } else {
                    p
                }
            }
            _ => repo_root().join("target"),
        };
        let bin = target_dir
            .join("debug")
            .join(format!("rsia{}", std::env::consts::EXE_SUFFIX));
        assert!(
            bin.is_file(),
            "missing built rsia binary at {}; set CARGO_BIN_EXE_rsia or run `cargo build --locked -p rsia --bin rsia` first",
            bin.display()
        );
        bin
    }

    fn full_sqlite_export(db_path: &Path) -> String {
        let script = r#"
import os, shutil, sqlite3, sys, tempfile
src = sys.argv[1]
with tempfile.TemporaryDirectory() as td:
    dst = os.path.join(td, "export.sqlite3")
    shutil.copy2(src, dst)
    for suf in ("-wal", "-shm"):
        if os.path.exists(src + suf):
            shutil.copy2(src + suf, dst + suf)
    con = sqlite3.connect(dst)
    lines = []
    for (t,) in con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall():
        rows = sorted(con.execute(f'SELECT * FROM "{t}"').fetchall(), key=repr)
        lines.append(f"{t}:{rows!r}")
    con.close()
    print("\n".join(lines))
"#;
        let out = Command::new("python3")
            .args(["-B", "-c", script, db_path.to_str().unwrap()])
            .output()
            .expect("sqlite3 full export");
        assert!(
            out.status.success(),
            "sqlite3 full export failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn sqlite_eval_invariants(db_path: &Path) -> (u64, u64, String) {
        let script = r#"
import os, shutil, sqlite3, sys, tempfile
src = sys.argv[1]
with tempfile.TemporaryDirectory() as td:
    dst = os.path.join(td, "eval.sqlite3")
    shutil.copy2(src, dst)
    for suf in ("-wal", "-shm"):
        if os.path.exists(src + suf):
            shutil.copy2(src + suf, dst + suf)
    con = sqlite3.connect(dst)
    tickets = con.execute(
        "SELECT COUNT(*) FROM objects WHERE kind='artifact' AND json_valid(body) "
        "AND json_extract(body, '$.schema_version') = 'rsia.typed_artifact_envelope.v1' "
        "AND json_extract(body, '$.record_kind') = 'evaluation_ticket_v2'"
    ).fetchone()[0]
    calls = con.execute("SELECT COUNT(*) FROM root_budget_calls").fetchone()[0]
    lines = []
    for (t,) in con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall():
        if t in ("idempotency", "sqlite_sequence"):
            continue
        if t == "objects":
            rows = con.execute(
                "SELECT namespace, kind, id, owner, body FROM objects "
                "WHERE kind != 'job' "
                "AND NOT (kind = 'artifact' AND json_extract(body, '$.schema_version') = 'rsia.management_private_input.v1') "
                "ORDER BY namespace, kind, id"
            ).fetchall()
        elif t == "dependencies":
            rows = con.execute(
                "SELECT namespace, src_kind, src_id, dst_kind, dst_id FROM dependencies "
                "WHERE src_kind != 'job' "
                "AND NOT (src_kind = 'artifact' AND src_id IN ("
                "  SELECT id FROM objects WHERE kind = 'artifact' "
                "  AND json_extract(body, '$.schema_version') = 'rsia.management_private_input.v1'"
                ")) "
                "ORDER BY namespace, src_kind, src_id, dst_kind, dst_id"
            ).fetchall()
        elif t == "audit":
            rows = con.execute(
                "SELECT namespace, payload FROM audit "
                "WHERE COALESCE(json_extract(payload, '$.operation'), '') NOT LIKE 'management.%' "
                "ORDER BY seq"
            ).fetchall()
        else:
            rows = sorted(con.execute(f'SELECT * FROM "{t}"').fetchall(), key=repr)
        lines.append(f"{t}:{rows!r}")
    con.close()
    print(tickets)
    print(calls)
    print("\n".join(lines))
"#;
        let out = Command::new("python3")
            .args(["-B", "-c", script, db_path.to_str().unwrap()])
            .output()
            .expect("sqlite3 eval invariants");
        assert!(
            out.status.success(),
            "sqlite3 eval invariants failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).unwrap();
        let mut parts = text.splitn(3, '\n');
        let tickets: u64 = parts.next().unwrap().trim().parse().unwrap();
        let calls: u64 = parts.next().unwrap().trim().parse().unwrap();
        let dump = parts.next().unwrap().to_string();
        (tickets, calls, dump)
    }

    fn delete_delivery_selection_row(db_path: &Path, profile_id: &str) {
        let sel_id = delivery_surface_selection_id(profile_id);
        let script = r#"
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute("DELETE FROM objects WHERE namespace=? AND kind='artifact' AND id=?", (sys.argv[2], sys.argv[3]))
con.commit()
con.close()
"#;
        let out = Command::new("python3")
            .args(["-B", "-c", script, db_path.to_str().unwrap(), NS, &sel_id])
            .output()
            .expect("delete delivery selection row");
        assert!(
            out.status.success(),
            "delete delivery selection failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    async fn read_approve_expectations(
        db_path: &Path,
        profile_id: &str,
        candidate_id: &str,
        report_id: &str,
    ) -> (String, String, String, Option<String>, u64) {
        let store = Store::open(db_path).await.unwrap();
        let admin_c = ctx(Role::Admin, ADMIN_ACTOR);
        let view = IndependentEvaluationControl::verified_report_view(&admin_c, &store, report_id)
            .await
            .unwrap();
        let mut s = store.session().await.unwrap();
        let candidate: crate::release_store::ReadCandidate =
            s.need(&admin_c, "artifact", candidate_id).await.unwrap();
        let edit_manifest_digest = candidate.edit_manifest_digest().unwrap();
        let pointer = s
            .get::<PersistentProfilePointer>(
                &admin_c,
                "pointer",
                &format!("profile-pointer-{profile_id}"),
            )
            .await
            .unwrap();
        let (active_release_id, pointer_epoch) = match pointer {
            Some(p) => (p.active_release_id, p.epoch),
            None => (None, 0),
        };
        s.commit().await.unwrap();
        store.close().await;
        (
            candidate.bundle_digest.clone(),
            edit_manifest_digest,
            view.report_digest,
            active_release_id,
            pointer_epoch,
        )
    }

    fn run_isolated_child_test<F>(test_path: &str, child_env: &str, async_fn: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        if std::env::var_os(child_env).is_none() {
            let workspace_dir = TempDir::new().unwrap();
            let workspace = std::fs::canonicalize(workspace_dir.path()).unwrap();
            #[cfg(unix)]
            std::fs::set_permissions(&workspace, std::fs::Permissions::from_mode(0o700)).unwrap();
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", test_path, "--nocapture"])
                .current_dir(&workspace)
                .env(child_env, "1")
                .env(GRADER_KEY, GRADER_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "child test {test_path} failed (status {:?})\nstdout:\n{}\nstderr:\n{}",
                output.status.code(),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
            return;
        }
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async_fn);
            })
            .unwrap()
            .join()
            .unwrap();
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

        // Approve strictly through the real 7-field formal socket command, then
        // verify exact idempotent replay returns the identical response with zero writes!
        let (
            expected_bundle_digest,
            expected_edit_manifest_digest,
            expected_report_digest,
            expected_active_release_id,
            expected_pointer_epoch,
        ) = read_approve_expectations(db_path, profile_id, &candidate_id, &report_id).await;
        let approve_cmd = FormalOperatorCommand::Approve {
            candidate_id,
            report_id,
            expected_bundle_digest,
            expected_edit_manifest_digest,
            expected_report_digest,
            expected_active_release_id,
            expected_pointer_epoch,
        };
        let approved_val = authority
            .send(
                db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                approve_cmd.clone(),
            )
            .await
            .unwrap();
        let approved_resp: crate::formal_authority::ApproveResponse =
            serde_json::from_value(approved_val).unwrap();
        let expected_delivery_digest = frozen
            .dependencies
            .iter()
            .find(|dep| dep.kind == "artifact" && dep.schema_version == DELIVERY_SURFACE_SCHEMA)
            .map(|dep| {
                dep.id
                    .strip_prefix("delivery-surface-")
                    .expect("delivery surface id prefix")
                    .to_string()
            });
        assert_eq!(
            approved_resp.delivery_environment_digest, expected_delivery_digest,
            "7-field socket Approve response must carry delivery_environment_digest matching pinned profile"
        );
        let db_before_replay = full_sqlite_export(db_path);
        let replayed_val = authority
            .send(db_path, admin_peer, ADMIN_SECRET, approve_cmd)
            .await
            .unwrap();
        let replayed_resp: crate::formal_authority::ApproveResponse =
            serde_json::from_value(replayed_val).unwrap();
        assert_eq!(
            replayed_resp, approved_resp,
            "exact 7-field socket Approve replay must return identical ApproveResponse"
        );
        assert_eq!(
            full_sqlite_export(db_path),
            db_before_replay,
            "exact 7-field socket Approve replay must perform zero DB writes"
        );
        let approved = approved_resp.into_release();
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

        // 3b. StandaloneMcp two-layer replay refusal on a real active release carrying
        //     `delivery_environment_digest`:
        //     - Layer 1: `HostService::prepare_complete_standalone_mcp` cached replay -> refused!
        //     - Layer 2: `ReleaseStore::prepare_complete_run_with_mode` existing-snapshot replay -> refused!
        {
            let store = Store::open(&db_path).await.unwrap();
            let admin_c = ctx(Role::Admin, ADMIN_ACTOR);
            let cfg_v1 = {
                let mut s = store.session().await.unwrap();
                let rec: DeliverySurfaceRecordV1 = s
                    .need(
                        &admin_c,
                        "artifact",
                        &delivery_surface_record_id(&digest_v1),
                    )
                    .await
                    .unwrap();
                let surf: HostSurfaceRecordV2 =
                    s.need(&admin_c, "artifact", "hc-a-surf-v1").await.unwrap();
                s.commit().await.unwrap();
                CompleteHostPrepareConfig {
                    profile_id: profile_a.clone(),
                    evolution_enabled: true,
                    host_surface_id: surf.id,
                    host_capabilities: rec.host_capabilities,
                    capability_level: rec.capability_level,
                    system_snapshot: SystemSnapshotV3 {
                        schema_version: "rsia.system_snapshot.v3".into(),
                        profile_id: profile_a.clone(),
                        host_id: rec.host_id,
                        host_version: surf.manifest.host_version,
                        model_id: rec.model_id,
                        tools: rec.tool_source.names().unwrap(),
                        tool_source: rec.tool_source,
                        mandatory_context_digest: rec.mandatory_context_digest,
                    },
                }
            };
            let host_c = ctx(Role::Host, "gateway-host");
            let agent_c = ctx(Role::Agent, "agent-a");
            let svc = HostService::new(store.clone(), host_c.clone()).unwrap();
            let req = evo_core::Prepare {
                request_key: "mt10-standalone-two-layer-replay".into(),
                goal: "seed cached release prepare for standalone replay checks".into(),
                capabilities: vec!["fs_read".into()],
            };
            let first = svc
                .prepare_complete(&agent_c, req.clone(), &cfg_v1)
                .await
                .unwrap();
            assert!(
                first
                    .limitations
                    .iter()
                    .any(|l| l == EVIDENCE_ENVIRONMENT_DIFFERS_LIMITATION),
                "expected Serve prepare to deliver release with delivery_environment_digest"
            );
            let snap_before_replay = full_sqlite_export(&db_path);
            // Layer 1: HostService cached prepare replay under StandaloneMcp must refuse.
            let layer1_err = svc
                .prepare_complete_standalone_mcp(&agent_c, req.clone(), &cfg_v1)
                .await
                .unwrap_err();
            assert!(
                matches!(&layer1_err, Error::Conflict(m) if m == DELIVERY_ENVIRONMENT_MISMATCH_CODE),
                "StandaloneMcp Layer-1 cached replay must refuse with conflict, got {layer1_err:?}"
            );
            assert_eq!(
                full_sqlite_export(&db_path),
                snap_before_replay,
                "StandaloneMcp Layer-1 replay refusal must perform zero writes"
            );
            // Layer 2: ReleaseStore direct existing-snapshot replay under StandaloneMcp must refuse.
            let layer2_err = crate::release_store::ReleaseStore::prepare_complete_run_with_mode(
                &host_c,
                &store,
                crate::release_store::CompletePrepareRunRequest {
                    run_id: first.run.id.clone(),
                    profile_id: cfg_v1.profile_id.clone(),
                    system_snapshot: cfg_v1.system_snapshot.clone(),
                    host_surface_id: cfg_v1.host_surface_id.clone(),
                    host_capabilities: cfg_v1.host_capabilities.clone(),
                    task_input_digest: hash(req.goal.as_bytes()),
                    evolution_enabled: cfg_v1.evolution_enabled,
                    capability_level: cfg_v1.capability_level,
                },
                DeliveryMode::StandaloneMcp,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&layer2_err, Error::Conflict(m) if m == DELIVERY_ENVIRONMENT_MISMATCH_CODE),
                "StandaloneMcp Layer-2 snapshot replay must refuse with conflict, got {layer2_err:?}"
            );
            assert_eq!(
                full_sqlite_export(&db_path),
                snap_before_replay,
                "StandaloneMcp Layer-2 replay refusal must perform zero writes"
            );
            store.close().await;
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

    #[test]
    fn delivery_environment_digest_sensitive_to_every_non_id_field() {
        let mut base = DeliverySurfaceRecordV1 {
            schema_version: DELIVERY_SURFACE_SCHEMA.into(),
            id: String::new(),
            namespace: NS.into(),
            profile_id: "default:hc-a:http".into(),
            host_id: "hc-a".into(),
            host_surface_projection_digest: d("proj-a"),
            model_id: "disabled".into(),
            mandatory_context_digest: d("mc-a"),
            tool_source: sample_http_tool_source(),
            host_capabilities: HostCapabilities {
                available: BTreeSet::from(["fs_read".to_string(), "net_read".to_string()]),
                granted: BTreeSet::from(["fs_read".to_string()]),
            },
            capability_level: CapabilityLevel::ToolOnly,
        };
        let base_digest = base.delivery_environment_digest().unwrap();
        base.id = delivery_surface_record_id(&base_digest);
        base.validate(NS).unwrap();

        // Changing `id` alone MUST NOT alter `delivery_environment_digest`.
        let mut diff_id = base.clone();
        diff_id.id = delivery_surface_record_id(&d("other-id"));
        assert_eq!(
            diff_id.delivery_environment_digest().unwrap(),
            base_digest,
            "id must be excluded from delivery_environment_digest"
        );

        let mutations: Vec<(&str, DeliverySurfaceRecordV1)> = vec![
            ("schema_version", {
                let mut r = base.clone();
                r.schema_version = "rsia.delivery_surface.v2".into();
                r
            }),
            ("namespace", {
                let mut r = base.clone();
                r.namespace = "other-ns".into();
                r
            }),
            ("profile_id", {
                let mut r = base.clone();
                r.profile_id = "default:hc-b:http".into();
                r
            }),
            ("host_id", {
                let mut r = base.clone();
                r.host_id = "hc-b".into();
                r
            }),
            ("host_surface_projection_digest", {
                let mut r = base.clone();
                r.host_surface_projection_digest = d("proj-b");
                r
            }),
            ("model_id", {
                let mut r = base.clone();
                r.model_id = "other-model".into();
                r
            }),
            ("mandatory_context_digest", {
                let mut r = base.clone();
                r.mandatory_context_digest = d("mc-b");
                r
            }),
            ("tool_source", {
                let mut r = base.clone();
                r.tool_source.producer_version = "rsia.http_typed_routes.v2".into();
                r
            }),
            ("host_capabilities.available", {
                let mut r = base.clone();
                r.host_capabilities.available.insert("shell_exec".into());
                r
            }),
            ("host_capabilities.granted", {
                let mut r = base.clone();
                r.host_capabilities.granted.insert("net_read".into());
                r
            }),
            ("capability_level", {
                let mut r = base.clone();
                r.capability_level = CapabilityLevel::Attached;
                r
            }),
        ];
        assert_eq!(mutations.len(), 11);
        for (field, mutated) in mutations {
            let dig = mutated.delivery_environment_digest().unwrap();
            assert_ne!(
                dig, base_digest,
                "mutating {field} must change delivery_environment_digest"
            );
        }
    }

    #[tokio::test]
    async fn delivery_surface_rejects_mismatched_profile_id_and_missing_or_tampered_witnesses() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("witness-profile.sqlite3");
        let store = Store::open(&db).await.unwrap();
        let admin = ctx(Role::Admin, ADMIN_ACTOR);
        let host_c = ctx(Role::Host, HOST_ACTOR);

        let sa = register_surface(&admin, &store, "hc-wp-a", "hc-a", "1.0.0", "disabled").await;
        let sb = register_surface(&admin, &store, "hc-wp-b", "hc-b", "1.0.0", "disabled").await;
        let profile_a = "default:hc-a:http";
        let profile_b = "default:hc-b:http";
        let cfg_a = make_prepare_config(profile_a, &sa);
        let cfg_b = make_prepare_config(profile_b, &sb);
        let sync =
            sync_delivery_surfaces_for_configs(&admin, &store, &[cfg_a.clone(), cfg_b.clone()])
                .await
                .unwrap();
        let digest_a = sync.current_digests[profile_a].clone();
        let digest_b = sync.current_digests[profile_b].clone();
        let rec_a_id = delivery_surface_record_id(&digest_a);
        let rec_b_id = delivery_surface_record_id(&digest_b);

        let make_loaded_profile = |pid: &str, dep_id: &str, dep_digest: String| {
            let tool_source = sample_http_tool_source();
            let snap = SystemSnapshotV3 {
                schema_version: "rsia.system_snapshot.v3".into(),
                profile_id: pid.into(),
                host_id: "eval-host".into(),
                host_version: "1.0.0".into(),
                model_id: "eval-model".into(),
                tools: tool_source.names().unwrap(),
                tool_source,
                mandatory_context_digest: d("wp-mc"),
            };
            let caps = HostCapabilities {
                available: BTreeSet::new(),
                granted: BTreeSet::new(),
            };
            let mut p = FrozenCompilerProfileV2 {
                id: String::new(),
                schema_version: crate::formal_authority::PROFILE_SCHEMA_V2.into(),
                namespace: NS.into(),
                profile_id: pid.into(),
                version: 1,
                host_registration_id: "host-wp".into(),
                provider_registration_id: "prov-wp".into(),
                resource_instrumentation_id: None,
                system_snapshot: snap.clone(),
                capabilities: caps.clone(),
                environment_digest: snap.environment_digest(&caps).unwrap(),
                baseline_skill: SkillSnapshot::empty(),
                baseline_strategy: Strategy::default(),
                dependencies: vec![TypedContentRef {
                    kind: "artifact".into(),
                    id: dep_id.into(),
                    schema_version: DELIVERY_SURFACE_SCHEMA.into(),
                    content_digest: dep_digest,
                }],
                purpose: Purpose::Development,
                application_order: vec!["mandatory_context".into(), "skill".into(), "task".into()],
                authorized_by: ADMIN_ACTOR.into(),
            };
            p.id = p.recompute_id().unwrap();
            LoadedFrozenCompilerProfile::from(p)
        };

        // 1. Record `profile_id` mismatch rejected in `extract_profile_delivery_surface_digest_in_session`.
        {
            let mut s = store.session().await.unwrap();
            let rec_b_val: Value = s.need(&admin, "artifact", &rec_b_id).await.unwrap();
            let prof_a_citing_b =
                make_loaded_profile(profile_a, &rec_b_id, fingerprint(&rec_b_val).unwrap());
            let err = extract_profile_delivery_surface_digest_in_session(
                &mut s,
                &admin,
                &prof_a_citing_b,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&err, Error::Conflict(m) if m == "delivery_surface_not_current"),
                "extract must reject record whose profile_id differs: {err:?}"
            );
            s.commit().await.unwrap();
        }

        // 2. Record `profile_id` mismatch rejected in `load_selected_delivery_surface_digest_in_session`
        //    (selection for profile_a validly attested by Admin, pointing to profile_b's record).
        {
            let mut s = store.session().await.unwrap();
            let sel_a_id = delivery_surface_selection_id(profile_a);
            let bad_sel = DeliverySurfaceSelectionV1 {
                id: sel_a_id.clone(),
                schema_version: DELIVERY_SURFACE_SELECTION_SCHEMA.into(),
                profile_id: profile_a.into(),
                record_id: rec_b_id.clone(),
            };
            s.put(&admin, "artifact", &sel_a_id, ADMIN_ACTOR, &bad_sel)
                .await
                .unwrap();
            attest_content(&mut s, &admin, "artifact", &sel_a_id, &bad_sel)
                .await
                .unwrap();
            let err = load_selected_delivery_surface_digest_in_session(&mut s, &admin, profile_a)
                .await
                .unwrap_err();
            assert!(
                matches!(&err, Error::Conflict(m) if m == "delivery_surface_not_current"),
                "load_selected must reject target record whose profile_id differs: {err:?}"
            );
            s.commit().await.unwrap();
        }

        // 3. Missing Admin content witness on `rsia.delivery_surface.v1` rejected in BOTH extract & load_selected.
        let (unwitnessed_rec, unwitnessed_digest) = build_delivery_surface_record(
            NS,
            "default:hc-unwit:http",
            &sa,
            &cfg_a.system_snapshot,
            &cfg_a.host_capabilities,
            cfg_a.capability_level,
        )
        .unwrap();
        let unwit_sel = DeliverySurfaceSelectionV1 {
            id: delivery_surface_selection_id("default:hc-unwit:http"),
            schema_version: DELIVERY_SURFACE_SELECTION_SCHEMA.into(),
            profile_id: "default:hc-unwit:http".into(),
            record_id: unwitnessed_rec.id.clone(),
        };
        {
            let mut s = store.session().await.unwrap();
            // Write record WITHOUT Admin witness (only non-Admin Host witness), and write attested selection.
            s.put(
                &admin,
                "artifact",
                &unwitnessed_rec.id,
                ADMIN_ACTOR,
                &unwitnessed_rec,
            )
            .await
            .unwrap();
            attest_content(
                &mut s,
                &host_c,
                "artifact",
                &unwitnessed_rec.id,
                &unwitnessed_rec,
            )
            .await
            .unwrap();
            s.put(&admin, "artifact", &unwit_sel.id, ADMIN_ACTOR, &unwit_sel)
                .await
                .unwrap();
            attest_content(&mut s, &admin, "artifact", &unwit_sel.id, &unwit_sel)
                .await
                .unwrap();

            let rec_val = serde_json::to_value(&unwitnessed_rec).unwrap();
            let prof = make_loaded_profile(
                "default:hc-unwit:http",
                &unwitnessed_rec.id,
                fingerprint(&rec_val).unwrap(),
            );
            assert!(
                extract_profile_delivery_surface_digest_in_session(&mut s, &admin, &prof)
                    .await
                    .is_err(),
                "extract must reject delivery_surface record lacking Admin witness"
            );
            assert!(
                load_selected_delivery_surface_digest_in_session(
                    &mut s,
                    &admin,
                    "default:hc-unwit:http"
                )
                .await
                .is_err(),
                "load_selected must reject delivery_surface record lacking Admin witness"
            );

            // 4. Missing Admin content witness on `rsia.delivery_surface_selection.v1` rejected.
            let sel_unwit_profile = "default:hc-sel-unwit:http";
            let (wit_rec, _) = build_delivery_surface_record(
                NS,
                sel_unwit_profile,
                &sa,
                &cfg_a.system_snapshot,
                &cfg_a.host_capabilities,
                cfg_a.capability_level,
            )
            .unwrap();
            let unwit_sel2 = DeliverySurfaceSelectionV1 {
                id: delivery_surface_selection_id(sel_unwit_profile),
                schema_version: DELIVERY_SURFACE_SELECTION_SCHEMA.into(),
                profile_id: sel_unwit_profile.into(),
                record_id: wit_rec.id.clone(),
            };
            s.put(&admin, "artifact", &wit_rec.id, ADMIN_ACTOR, &wit_rec)
                .await
                .unwrap();
            attest_content(&mut s, &admin, "artifact", &wit_rec.id, &wit_rec)
                .await
                .unwrap();
            s.put(&admin, "artifact", &unwit_sel2.id, ADMIN_ACTOR, &unwit_sel2)
                .await
                .unwrap();
            assert!(
                load_selected_delivery_surface_digest_in_session(&mut s, &admin, sel_unwit_profile)
                    .await
                    .is_err(),
                "load_selected must reject delivery_surface_selection lacking Admin witness"
            );

            // 5. Tampered content after valid Admin witness rejected for BOTH record and selection.
            let mut tampered_sel = unwit_sel2.clone();
            attest_content(&mut s, &admin, "artifact", &unwit_sel2.id, &unwit_sel2)
                .await
                .unwrap();
            tampered_sel.record_id = delivery_surface_record_id(&unwitnessed_digest);
            s.put(
                &admin,
                "artifact",
                &tampered_sel.id,
                ADMIN_ACTOR,
                &tampered_sel,
            )
            .await
            .unwrap();
            assert!(
                load_selected_delivery_surface_digest_in_session(&mut s, &admin, sel_unwit_profile)
                    .await
                    .is_err(),
                "load_selected must reject tampered delivery_surface_selection"
            );

            let mut tampered_rec: Value = s.need(&admin, "artifact", &rec_a_id).await.unwrap();
            tampered_rec["model_id"] = json!("tampered-after-attest");
            s.put(&admin, "artifact", &rec_a_id, ADMIN_ACTOR, &tampered_rec)
                .await
                .unwrap();
            let prof_tamp =
                make_loaded_profile(profile_a, &rec_a_id, fingerprint(&tampered_rec).unwrap());
            assert!(
                extract_profile_delivery_surface_digest_in_session(&mut s, &admin, &prof_tamp)
                    .await
                    .is_err(),
                "extract must reject delivery_surface record tampered after Admin witness"
            );
            s.commit().await.unwrap();
        }
        store.close().await;
    }

    #[tokio::test]
    async fn revocation_cleanup_preserves_delivery_surface_and_selection_records() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("revoke-preserve.sqlite3");
        let store = Store::open(&db).await.unwrap();
        let admin = ctx(Role::Admin, ADMIN_ACTOR);
        let host_c = ctx(Role::Host, HOST_ACTOR);

        let sa = register_surface(&admin, &store, "hc-rev-a", "hc-a", "1.0.0", "disabled").await;
        let profile_a = "default:hc-a:http";
        let cfg_a = make_prepare_config(profile_a, &sa);
        let sync = sync_delivery_surfaces_for_configs(&admin, &store, std::slice::from_ref(&cfg_a))
            .await
            .unwrap();
        let digest_a = sync.current_digests[profile_a].clone();
        let rec_id = delivery_surface_record_id(&digest_a);
        let sel_id = delivery_surface_selection_id(profile_a);

        let (rec_before, sel_before) = {
            let mut s = store.session().await.unwrap();
            let r: Value = s.need(&admin, "artifact", &rec_id).await.unwrap();
            let sel: Value = s.need(&admin, "artifact", &sel_id).await.unwrap();
            // Create a source run and connect edges so cleanup BFS genuinely visits
            // BOTH `rsia.delivery_surface.v1` and `rsia.delivery_surface_selection.v1`.
            let src = make_source("run-rev-deliv");
            s.put(&host_c, "run", &src.record.id, HOST_ACTOR, &src)
                .await
                .unwrap();
            s.put_edge(&admin, "artifact", &rec_id, "run", &src.record.id)
                .await
                .unwrap();
            s.put_edge(&admin, "artifact", &sel_id, "artifact", &rec_id)
                .await
                .unwrap();
            s.commit().await.unwrap();
            (r, sel)
        };

        let mut status = evo_storage::lifecycle::LifecycleStore::begin_revoke(
            &admin,
            &store,
            evo_storage::lifecycle::TypedObjectRef {
                kind: "run".into(),
                id: "run-rev-deliv".into(),
            },
            "preserve-delivery-surfaces",
            10,
        )
        .await
        .unwrap();
        let mut now = 11;
        while status.state != evo_storage::lifecycle::CleanupState::Complete {
            status = evo_storage::lifecycle::LifecycleStore::cleanup_step(
                &admin,
                &store,
                &status.job_id,
                32,
                now,
            )
            .await
            .unwrap();
            assert_ne!(
                status.state,
                evo_storage::lifecycle::CleanupState::Failed,
                "revocation cleanup must not block on delivery_surface records: {status:?}"
            );
            now += 1;
        }
        assert_eq!(status.state, evo_storage::lifecycle::CleanupState::Complete);

        let mut s = store.session().await.unwrap();
        let rec_after: Value = s.need(&admin, "artifact", &rec_id).await.unwrap();
        let sel_after: Value = s.need(&admin, "artifact", &sel_id).await.unwrap();
        s.commit().await.unwrap();
        assert_eq!(
            rec_after, rec_before,
            "delivery_surface record must survive cleanup intact"
        );
        assert_eq!(
            sel_after, sel_before,
            "delivery_surface_selection must survive cleanup intact"
        );
        store.close().await;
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

    struct Mt10ServeHarness {
        _dir: TempDir,
        workspace: PathBuf,
        root_dir: PathBuf,
        db_path: PathBuf,
        identities_path: PathBuf,
        admin_tok: String,
        eval_tok: String,
        agent_a_tok: String,
        agent_b_tok: String,
        profile_a: String,
        grader_uid: u32,
        host_uid: u32,
        admin_uid: u32,
        worker_uid: u32,
        grader_code: String,
    }

    impl Mt10ServeHarness {
        fn new(uid_base: u32, tag: &str) -> Self {
            let workspace = std::fs::canonicalize(std::env::current_dir().unwrap()).unwrap();
            #[cfg(unix)]
            let grader_uid = std::fs::metadata(&workspace).unwrap().uid();
            #[cfg(not(unix))]
            let grader_uid = 1000_u32;
            let mut uids = (uid_base..).filter(|u| *u != grader_uid);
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

            let admin_tok = format!("{tag}-admin-http-token-012345678");
            let eval_tok = format!("{tag}-eval-http-token-0123456789");
            let agent_a_tok = format!("{tag}-agent-a-token-0123456789ab");
            let agent_b_tok = format!("{tag}-agent-b-token-0123456789ac");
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

            Self {
                _dir: dir,
                workspace,
                root_dir,
                db_path,
                identities_path,
                admin_tok,
                eval_tok,
                agent_a_tok,
                agent_b_tok,
                profile_a: format!("{BASE_PROFILE}:hc-a:http"),
                grader_uid,
                host_uid,
                admin_uid,
                worker_uid,
                grader_code,
            }
        }

        fn admin_peer(&self, pid: u32) -> crate::executor::ObservedPeerIdentity {
            crate::executor::ObservedPeerIdentity::for_test(self.admin_uid, 100, Some(pid))
        }

        async fn load_selected_ref_and_digest(&self) -> (TypedContentRef, String) {
            let store = Store::open(&self.db_path).await.unwrap();
            let admin_c = ctx(Role::Admin, ADMIN_ACTOR);
            let mut s = store.session().await.unwrap();
            let d_now =
                load_selected_delivery_surface_digest_in_session(&mut s, &admin_c, &self.profile_a)
                    .await
                    .unwrap()
                    .expect("hc-a delivery selection must exist");
            let rec_id = delivery_surface_record_id(&d_now);
            let body: Value = s.need(&admin_c, "artifact", &rec_id).await.unwrap();
            let r = TypedContentRef {
                kind: "artifact".into(),
                id: rec_id,
                schema_version: DELIVERY_SURFACE_SCHEMA.into(),
                content_digest: fingerprint(&body).unwrap(),
            };
            s.commit().await.unwrap();
            store.close().await;
            (r, d_now)
        }

        async fn exact_prepare_config(
            &self,
            digest: &str,
            surface: &HostSurfaceRecordV2,
        ) -> CompleteHostPrepareConfig {
            let store = Store::open(&self.db_path).await.unwrap();
            let admin_c = ctx(Role::Admin, ADMIN_ACTOR);
            let mut s = store.session().await.unwrap();
            let rec: DeliverySurfaceRecordV1 = s
                .need(&admin_c, "artifact", &delivery_surface_record_id(digest))
                .await
                .unwrap();
            s.commit().await.unwrap();
            store.close().await;
            CompleteHostPrepareConfig {
                profile_id: self.profile_a.clone(),
                evolution_enabled: true,
                host_surface_id: surface.id.clone(),
                host_capabilities: rec.host_capabilities.clone(),
                capability_level: rec.capability_level,
                system_snapshot: SystemSnapshotV3 {
                    schema_version: "rsia.system_snapshot.v3".into(),
                    profile_id: self.profile_a.clone(),
                    host_id: rec.host_id,
                    host_version: surface.manifest.host_version.clone(),
                    model_id: rec.model_id,
                    tools: rec.tool_source.names().unwrap(),
                    tool_source: rec.tool_source,
                    mandatory_context_digest: rec.mandatory_context_digest,
                },
            }
        }

        async fn append_profile_version(
            &self,
            prev: &PromotionState,
            version: u64,
            delivery_ref: TypedContentRef,
            root_id: &str,
        ) -> PromotionState {
            let admin_peer = self.admin_peer(9200 + version as u32);
            let mut frozen_next = prev.frozen.clone();
            frozen_next.version = version;
            frozen_next.dependencies = vec![delivery_ref];
            frozen_next.id = frozen_next.recompute_id().unwrap();
            prev.authority
                .send(
                    &self.db_path,
                    admin_peer.clone(),
                    ADMIN_SECRET,
                    FormalOperatorCommand::FreezeProfileComplete {
                        profile: Box::new(frozen_next.clone()),
                    },
                )
                .await
                .expect("appending next profile version referencing current delivery surface must succeed");
            let root = EmptyRootAuthorization {
                id: root_id.into(),
                schema_version: crate::formal_authority::ROOT_SCHEMA.into(),
                namespace: NS.into(),
                host_registration_id: prev.host.id.clone(),
                profile_registration_id: frozen_next.id.clone(),
                profile_digest: fingerprint(&frozen_next).unwrap(),
                skill: SkillSnapshot::empty(),
                strategy: empty_root_strategy(),
                authorized_by: ADMIN_ACTOR.into(),
            };
            let parent_digest = prev
                .authority
                .send(
                    &self.db_path,
                    admin_peer,
                    ADMIN_SECRET,
                    FormalOperatorCommand::EmptyRoot {
                        root: Box::new(root.clone()),
                    },
                )
                .await
                .expect("EmptyRoot for appended profile version must succeed")
                .as_str()
                .unwrap()
                .to_string();
            PromotionState {
                host: prev.host.clone(),
                set: prev.set.clone(),
                authority: std::sync::Arc::clone(&prev.authority),
                provider: prev.provider.clone(),
                meter: prev.meter.clone(),
                frozen: frozen_next,
                parent_digest,
                parent_skill: root.skill,
                parent_strategy: root.strategy,
                baseline_bundle: None,
            }
        }
    }

    async fn poll_http_job_terminal(
        client: &reqwest::Client,
        bind: &str,
        bearer: &str,
        job_id: &str,
    ) -> Value {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let st = client
                .get(format!("http://{bind}/v1/manage/jobs/{job_id}"))
                .bearer_auth(bearer)
                .send()
                .await
                .unwrap();
            assert_eq!(st.status().as_u16(), 200);
            let st_body: Value = st.json().await.unwrap();
            if matches!(
                st_body["state"].as_str(),
                Some("failed" | "succeeded" | "blocked" | "cancelled")
            ) {
                return st_body;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for job {job_id}: {st_body}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Dual-gate `evaluation.start` checks (both DB selection and live
    /// in-memory map must match), capacity-cap mismatch, `Unconfigured`
    /// dispatcher DB-only mode, and live in-process `host_surface.register`
    /// refresh on a running `rsia serve` (refusing stale-pinned candidate and
    /// accepting newly-pinned candidate without restart; plan2:MT-10).
    #[test]
    fn mt10_5_c_eval_start_dual_gate_and_live_hsr_refresh() {
        run_isolated_child_test(
            "delivery_surface::tests::mt10_5_c_eval_start_dual_gate_and_live_hsr_refresh",
            "RSIA_MT10_5C_EVAL_CHILD",
            mt10_5_c_eval_start_child_async(),
        );
    }

    async fn mt10_5_c_eval_start_child_async() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let h = Mt10ServeHarness::new(22_001, "mt10c");
        let admin_c = ctx(Role::Admin, ADMIN_ACTOR);
        let grader_c = ctx(Role::Evaluator, GRADER_ACTOR);
        let client = reqwest::Client::new();

        // Loopback TCP listener wired into the registered provider endpoint to prove 0 model calls.
        let model_hits = Arc::new(AtomicUsize::new(0));
        let model_hits_c = Arc::clone(&model_hits);
        let model_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let model_endpoint = format!(
            "https://{}/v1/chat/completions",
            model_listener.local_addr().unwrap()
        );
        let model_srv = tokio::spawn(async move {
            while let Ok((_stream, _)) = model_listener.accept().await {
                model_hits_c.fetch_add(1, Ordering::SeqCst);
            }
        });

        // 1. Register hc-a v1 and hc-b v1, let `rsia serve` persist initial delivery surfaces.
        let surface_a_v1 = {
            let store = Store::open(&h.db_path).await.unwrap();
            let s1 =
                register_surface(&admin_c, &store, "hc-a-e-v1", "hc-a", "1.0.0", "disabled").await;
            register_surface(&admin_c, &store, "hc-b-e-v1", "hc-b", "1.0.0", "disabled").await;
            store.close().await;
            s1
        };
        let bind_init = free_bind_addr();
        let stderr_init = h.root_dir.join("serve-init.stderr");
        {
            let _serve = spawn_serve(
                &h.db_path,
                &bind_init,
                &h.identities_path,
                &h.admin_tok,
                &h.eval_tok,
                &stderr_init,
            );
            wait_healthz(&client, &bind_init, &stderr_init).await;
        }
        let (delivery_ref_v1, digest_v1) = h.load_selected_ref_and_digest().await;
        let cfg_a_v1 = h.exact_prepare_config(&digest_v1, &surface_a_v1).await;

        let (state1, eval_d1) = register_evaluation_candidate_over_socket(
            &h.db_path,
            &h.profile_a,
            Some(delivery_ref_v1),
            "skill v1 pinned to d1",
            &h.workspace,
            h.grader_uid,
            h.host_uid,
            h.admin_uid,
            h.worker_uid,
            &h.grader_code,
            "ev1",
            None,
            Some(&model_endpoint),
        )
        .await;

        // 2. Case 4(c): Live in-memory map has new digest d2 while DB selection stays at old d1
        //    (created by hitting the injectable capacity cap in `sync_delivery_surfaces_with_limit`).
        //    Refusal MUST emit `delivery_surface_changed` with 0 tickets, 0 ledger calls, unchanged full DB.
        let surface_a_v2 = {
            let store = Store::open(&h.db_path).await.unwrap();
            let s2 = register_surface(&admin_c, &store, "hc-a-e-v2", "hc-a", "1.0.0", "changed-v2")
                .await;
            store.close().await;
            s2
        };
        let mut cfg_a_v2 = cfg_a_v1.clone();
        cfg_a_v2.host_surface_id = surface_a_v2.id.clone();
        cfg_a_v2.system_snapshot.host_version = surface_a_v2.manifest.host_version.clone();
        {
            let store = Store::open(&h.db_path).await.unwrap();
            let existing_count = {
                let mut s = store.session().await.unwrap();
                let n = s
                    .count_delivery_surface_records_instance(&admin_c)
                    .await
                    .unwrap();
                s.commit().await.unwrap();
                n
            };
            let capped = sync_delivery_surfaces_with_limit(
                &admin_c,
                &store,
                std::slice::from_ref(&cfg_a_v2),
                existing_count,
            )
            .await
            .unwrap();
            assert_eq!(capped.capacity_exceeded_profiles, vec![h.profile_a.clone()]);
            assert_ne!(capped.current_digests[&h.profile_a], digest_v1);
            // DB selection is STILL d1 (matching eval_d1!), while live map holds d2!
            {
                let mut s = store.session().await.unwrap();
                assert_eq!(
                    load_selected_delivery_surface_digest_in_session(
                        &mut s,
                        &admin_c,
                        &h.profile_a
                    )
                    .await
                    .unwrap()
                    .as_deref(),
                    Some(digest_v1.as_str())
                );
                s.commit().await.unwrap();
            }
            let (t_before, c_before, _) = sqlite_eval_invariants(&h.db_path);
            let full_before = full_sqlite_export(&h.db_path);
            let err = IndependentEvaluationControl::issue_ticket_with_live_delivery_digests(
                &grader_c,
                &store,
                IssueTicketRequest {
                    ticket_id: "ticket-4c-live-new-db-old".into(),
                    registration_id: eval_d1.control_id.clone(),
                    holdout_id: eval_d1.holdout_id.clone(),
                    issued_at_unix_seconds: 100,
                },
                &LiveDeliveryDigestTable::from_available(capped.current_digests),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&err, Error::Conflict(m) if m == DELIVERY_SURFACE_CHANGED_CODE),
                "4(c): live map new while DB old must return delivery_surface_changed, got {err:?}"
            );
            let (t_after, c_after, _) = sqlite_eval_invariants(&h.db_path);
            assert_eq!(t_after, t_before);
            assert_eq!(c_after, c_before);
            assert_eq!(
                full_sqlite_export(&h.db_path),
                full_before,
                "4(c) refusal must leave full SQLite export unchanged"
            );
            store.close().await;
        }

        // 3. Case 4(b): DB selection updated to new d2 while live in-memory map STILL holds old d1.
        //    Refusal MUST emit `delivery_surface_changed` with 0 tickets, 0 ledger calls, unchanged full DB.
        let digest_v2 = {
            let store = Store::open(&h.db_path).await.unwrap();
            let sync2 = sync_delivery_surfaces_for_configs(
                &admin_c,
                &store,
                std::slice::from_ref(&cfg_a_v2),
            )
            .await
            .unwrap();
            let d2 = sync2.current_digests[&h.profile_a].clone();
            assert_ne!(d2, digest_v1);
            let stale_live = BTreeMap::from([(h.profile_a.clone(), digest_v1.clone())]);
            let (t_before, c_before, _) = sqlite_eval_invariants(&h.db_path);
            let full_before = full_sqlite_export(&h.db_path);
            let err = IndependentEvaluationControl::issue_ticket_with_live_delivery_digests(
                &grader_c,
                &store,
                IssueTicketRequest {
                    ticket_id: "ticket-4b-db-new-live-old".into(),
                    registration_id: eval_d1.control_id.clone(),
                    holdout_id: eval_d1.holdout_id.clone(),
                    issued_at_unix_seconds: 101,
                },
                &LiveDeliveryDigestTable::from_available(stale_live),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&err, Error::Conflict(m) if m == DELIVERY_SURFACE_CHANGED_CODE),
                "4(b): DB new while live map old must return delivery_surface_changed, got {err:?}"
            );
            // Live map missing pointer must also refuse without falling back.
            let err_missing =
                IndependentEvaluationControl::issue_ticket_with_live_delivery_digests(
                    &grader_c,
                    &store,
                    IssueTicketRequest {
                        ticket_id: "ticket-4b-live-missing".into(),
                        registration_id: eval_d1.control_id.clone(),
                        holdout_id: eval_d1.holdout_id.clone(),
                        issued_at_unix_seconds: 102,
                    },
                    &LiveDeliveryDigestTable::from_available(BTreeMap::new()),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(&err_missing, Error::Conflict(m) if m == DELIVERY_SURFACE_CHANGED_CODE),
                "live map lacking profile_a must refuse with delivery_surface_changed, got {err_missing:?}"
            );
            let (t_after, c_after, _) = sqlite_eval_invariants(&h.db_path);
            assert_eq!(t_after, t_before);
            assert_eq!(c_after, c_before);
            assert_eq!(
                full_sqlite_export(&h.db_path),
                full_before,
                "4(b) refusal must leave full SQLite export unchanged"
            );
            store.close().await;
            d2
        };

        // 4. Case 4(e): Dispatcher WITHOUT in-memory table (`LiveDeliveryDigests::Unconfigured`)
        //    decides strictly by DB: mismatched candidate (d1 vs DB d2) refuses; matching candidate
        //    (d2 vs DB d2) succeeds and issues a ticket!
        let (delivery_ref_v2, d2_check) = h.load_selected_ref_and_digest().await;
        assert_eq!(d2_check, digest_v2);
        let state_v2 = h
            .append_profile_version(&state1, 2, delivery_ref_v2, "root-eval-v2")
            .await;
        let (state_v2, eval_d2_unconf) = register_evaluation_candidate_over_socket(
            &h.db_path,
            &h.profile_a,
            None,
            "skill v2 for unconfigured dispatcher match",
            &h.workspace,
            h.grader_uid,
            h.host_uid,
            h.admin_uid,
            h.worker_uid,
            &h.grader_code,
            "ev2u",
            Some(state_v2),
            None,
        )
        .await;
        {
            let store = Store::open(&h.db_path).await.unwrap();
            let dispatcher =
                crate::dispatch::ManagementDispatcher::new(store.clone(), vec![grader_c.clone()])
                    .unwrap();
            assert_eq!(
                dispatcher.live_delivery_digests_snapshot(),
                LiveDeliveryDigests::Unconfigured
            );
            // 4(e)(i) Mismatch: direct issue_ticket full export check + dispatcher evaluation.start.
            let full_before_direct = full_sqlite_export(&h.db_path);
            let direct_err = IndependentEvaluationControl::issue_ticket(
                &grader_c,
                &store,
                IssueTicketRequest {
                    ticket_id: "ticket-4e-direct-mismatch".into(),
                    registration_id: eval_d1.control_id.clone(),
                    holdout_id: eval_d1.holdout_id.clone(),
                    issued_at_unix_seconds: 103,
                },
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&direct_err, Error::Conflict(m) if m == DELIVERY_SURFACE_CHANGED_CODE)
            );
            assert_eq!(full_sqlite_export(&h.db_path), full_before_direct);

            let (t_b, c_b, dump_b) = sqlite_eval_invariants(&h.db_path);
            let submitted_bad = dispatcher
                .submit(
                    &grader_c,
                    "evaluation.start",
                    json!({
                        "schema_version": "rsia.management.evaluation_start.v1",
                        "request_key": "4e-unconf-mismatch",
                        "ticket": {
                            "ticket_id": "ticket-4e-disp-mismatch",
                            "registration_id": eval_d1.control_id,
                            "holdout_id": eval_d1.holdout_id,
                            "issued_at_unix_seconds": 104
                        }
                    }),
                )
                .await
                .unwrap();
            let bad_job_id = submitted_bad.identity().id.to_owned();
            let term_bad = loop {
                let st = dispatcher.status(&grader_c, &bad_job_id).await.unwrap();
                let st_state = st.identity().state;
                if matches!(
                    st_state,
                    crate::dispatch::ManagementJobState::Failed
                        | crate::dispatch::ManagementJobState::Succeeded
                        | crate::dispatch::ManagementJobState::Blocked
                        | crate::dispatch::ManagementJobState::Cancelled
                ) {
                    break st;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            };
            assert_eq!(
                term_bad.identity().state,
                crate::dispatch::ManagementJobState::Failed
            );
            assert_eq!(
                serde_json::to_value(&term_bad).unwrap()["error_code"],
                json!(DELIVERY_SURFACE_CHANGED_CODE)
            );
            let (t_a, c_a, dump_a) = sqlite_eval_invariants(&h.db_path);
            assert_eq!(t_a, t_b);
            assert_eq!(c_a, c_b);
            assert_eq!(dump_a, dump_b);

            // 4(e)(ii) Match: Unconfigured dispatcher issues ticket when DB matches d2!
            let submitted_ok = dispatcher
                .submit(
                    &grader_c,
                    "evaluation.start",
                    json!({
                        "schema_version": "rsia.management.evaluation_start.v1",
                        "request_key": "4e-unconf-match",
                        "ticket": {
                            "ticket_id": "ticket-4e-disp-match",
                            "registration_id": eval_d2_unconf.control_id,
                            "holdout_id": eval_d2_unconf.holdout_id,
                            "issued_at_unix_seconds": 105
                        }
                    }),
                )
                .await
                .unwrap();
            let ok_job_id = submitted_ok.identity().id.to_owned();
            let term_ok = loop {
                let st = dispatcher.status(&grader_c, &ok_job_id).await.unwrap();
                let st_state = st.identity().state;
                if matches!(
                    st_state,
                    crate::dispatch::ManagementJobState::Failed
                        | crate::dispatch::ManagementJobState::Succeeded
                        | crate::dispatch::ManagementJobState::Blocked
                        | crate::dispatch::ManagementJobState::Cancelled
                ) {
                    break st;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            };
            assert_eq!(
                term_ok.identity().state,
                crate::dispatch::ManagementJobState::Blocked
            );
            assert_eq!(
                serde_json::to_value(&term_ok).unwrap()["error_code"],
                json!("execution_provider_unconfigured")
            );
            let (t_ok, _, _) = sqlite_eval_invariants(&h.db_path);
            assert_eq!(t_ok, t_b + 1);
            store.close().await;
        }

        // 5. Case 4(a): Live in-process `POST /v1/manage/host_surface.register` on a SINGLE
        //    running `rsia serve` (NO restart!):
        //    - Candidate `eval_d1` is pinned to d1; candidate `eval_d2_live` is pinned to d2.
        //    - Switch hc-a back to d1 (`hc-a-e-v3-back-d1`) BEFORE starting `rsia serve`, so
        //      startup populates BOTH DB and in-memory live table with d1.
        //    - Send real HTTP `POST /v1/manage/host_surface.register` switching hc-a to d2
        //      (`hc-a-e-v4-live-d2`) on the running `rsia serve`.
        //    - `evaluation.start` for `eval_d1` (pinned to old d1) -> `delivery_surface_changed`,
        //      0 model hits, 0 new tickets, 0 ledger calls, unchanged non-job DB export!
        //    - `evaluation.start` for `eval_d2_live` (pinned to new d2) on THAT SAME running
        //      `rsia serve` (NO restart!) -> SUCCEEDS (issues real ticket)!
        let (_state_v2, eval_d2_live) = register_evaluation_candidate_over_socket(
            &h.db_path,
            &h.profile_a,
            None,
            "skill v2 pinned to d2 for live hsr refresh",
            &h.workspace,
            h.grader_uid,
            h.host_uid,
            h.admin_uid,
            h.worker_uid,
            &h.grader_code,
            "ev2l",
            Some(state_v2),
            None,
        )
        .await;
        {
            let store = Store::open(&h.db_path).await.unwrap();
            register_surface(
                &admin_c,
                &store,
                "hc-a-e-v3-back-d1",
                "hc-a",
                "1.0.1",
                "disabled",
            )
            .await;
            store.close().await;
        }

        let bind_live = free_bind_addr();
        let stderr_live = h.root_dir.join("serve-live-4a.stderr");
        {
            let _serve = spawn_serve(
                &h.db_path,
                &bind_live,
                &h.identities_path,
                &h.admin_tok,
                &h.eval_tok,
                &stderr_live,
            );
            wait_healthz(&client, &bind_live, &stderr_live).await;

            // Confirm startup synced DB selection back to d1.
            let (_, startup_digest) = h.load_selected_ref_and_digest().await;
            assert_eq!(startup_digest, digest_v1);

            // Change hc-a to d2 via real HTTP POST /v1/manage/host_surface.register on running serve.
            let v4_original = json!({
                "schema_version": "rsia.host_reviewed_declarations.v1",
                "host": "hc-a",
                "host_version": "1.0.2",
                "declarations": [{
                    "name": "model",
                    "value_type": "string",
                    "enum_values": [],
                    "default": {"kind": "value", "value": "changed-v2"}
                }]
            });
            let hsr_resp = client
                .post(format!(
                    "http://{bind_live}/v1/manage/host_surface.register"
                ))
                .bearer_auth(&h.admin_tok)
                .json(&json!({
                    "schema": "rsia.host_surface_register.v1",
                    "request_key": "4a-live-hsr-d2",
                    "surface_id": "hc-a-e-v4-live-d2",
                    "source": ReviewedHostSourceEnvelopeV1 {
                        schema_version: "rsia.host_source_envelope.v1".into(),
                        source_kind: "reviewed_fixture".into(),
                        source_schema: "rsia.host_reviewed_declarations.v1".into(),
                        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
                        original_utf8: serde_json::to_string(&v4_original).unwrap(),
                    },
                    "registration": HostSurfaceRegistrationV2 {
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
                    }
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(hsr_resp.status().as_u16(), 200);
            let hsr_job: Value = hsr_resp.json().await.unwrap();
            let hsr_term = poll_http_job_terminal(
                &client,
                &bind_live,
                &h.admin_tok,
                hsr_job["id"].as_str().unwrap(),
            )
            .await;
            assert_eq!(hsr_term["state"], "succeeded", "hsr failed: {hsr_term}");

            // Confirm post-register sync updated DB selection to d2.
            let (_, live_digest) = h.load_selected_ref_and_digest().await;
            assert_eq!(live_digest, digest_v2);

            // Stale-pinned eval_d1 MUST be refused with delivery_surface_changed!
            let (t_b, c_b, dump_b) = sqlite_eval_invariants(&h.db_path);
            let old_resp = client
                .post(format!("http://{bind_live}/v1/manage/evaluation.start"))
                .bearer_auth(&h.eval_tok)
                .json(&json!({
                    "schema_version": "rsia.management.evaluation_start.v1",
                    "request_key": "4a-eval-old-d1",
                    "ticket": {
                        "ticket_id": "ticket-4a-old-d1",
                        "registration_id": eval_d1.control_id,
                        "holdout_id": eval_d1.holdout_id,
                        "issued_at_unix_seconds": 1_000_000
                    }
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(old_resp.status().as_u16(), 200);
            let old_job: Value = old_resp.json().await.unwrap();
            let old_term = poll_http_job_terminal(
                &client,
                &bind_live,
                &h.eval_tok,
                old_job["id"].as_str().unwrap(),
            )
            .await;
            assert_eq!(old_term["state"], "failed", "got {old_term}");
            assert_eq!(
                old_term["error_code"], DELIVERY_SURFACE_CHANGED_CODE,
                "4(a) stale candidate must fail with delivery_surface_changed: {old_term}"
            );
            assert_eq!(model_hits.load(Ordering::SeqCst), 0);
            let (t_a, c_a, dump_a) = sqlite_eval_invariants(&h.db_path);
            assert_eq!(t_a, t_b);
            assert_eq!(c_a, c_b);
            assert_eq!(dump_a, dump_b);

            // WITHOUT restarting `rsia serve`, `evaluation.start` for `eval_d2_live` (pinned to
            // new d2) on the SAME running `rsia serve` MUST succeed (proving post-register
            // in-memory table update ran)!
            let (t_before_new, _, _) = sqlite_eval_invariants(&h.db_path);
            let new_resp = client
                .post(format!("http://{bind_live}/v1/manage/evaluation.start"))
                .bearer_auth(&h.eval_tok)
                .json(&json!({
                    "schema_version": "rsia.management.evaluation_start.v1",
                    "request_key": "4a-eval-new-d2",
                    "ticket": {
                        "ticket_id": "ticket-4a-new-d2",
                        "registration_id": eval_d2_live.control_id,
                        "holdout_id": eval_d2_live.holdout_id,
                        "issued_at_unix_seconds": 1_000_001
                    }
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(new_resp.status().as_u16(), 200);
            let new_job: Value = new_resp.json().await.unwrap();
            let new_term = poll_http_job_terminal(
                &client,
                &bind_live,
                &h.eval_tok,
                new_job["id"].as_str().unwrap(),
            )
            .await;
            assert_eq!(
                new_term["state"], "blocked",
                "4(a) re-frozen d2 candidate must succeed on same running rsia serve: {new_term}"
            );
            assert_eq!(new_term["error_code"], "execution_provider_unconfigured");
            assert!(new_term["result"]["ticket_id"].as_str().is_some());
            let (t_after_new, _, _) = sqlite_eval_invariants(&h.db_path);
            assert_eq!(t_after_new, t_before_new + 1);
        }

        model_srv.abort();
    }

    /// Formal window `Canary`, `Activate`, and `Rollback` refusals when
    /// `delivery-current-<profile_id>` points to a different surface OR is
    /// absent (full DB unchanged), followed by MT-10(5)(d) profile v2 append
    /// and re-promotion (plan2:MT-10).
    #[test]
    fn mt10_5_c_d_window_refusals_missing_selection_and_v2_repromotion() {
        run_isolated_child_test(
            "delivery_surface::tests::mt10_5_c_d_window_refusals_missing_selection_and_v2_repromotion",
            "RSIA_MT10_5CD_WIN_CHILD",
            mt10_5_c_d_window_child_async(),
        );
    }

    async fn mt10_5_c_d_window_child_async() {
        let h = Mt10ServeHarness::new(24_001, "mt10w");
        let admin_c = ctx(Role::Admin, ADMIN_ACTOR);
        let client = reqwest::Client::new();
        let expected_wire_changed = json!({
            "status": "refused",
            "error": {
                "schema_version": "rsia.formal_operator_refusal.v1",
                "code": DELIVERY_SURFACE_CHANGED_CODE,
            }
        });

        let surface_a_v1 = {
            let store = Store::open(&h.db_path).await.unwrap();
            let s1 =
                register_surface(&admin_c, &store, "hc-a-w-v1", "hc-a", "1.0.0", "disabled").await;
            register_surface(&admin_c, &store, "hc-b-w-v1", "hc-b", "1.0.0", "disabled").await;
            store.close().await;
            s1
        };
        let bind1 = free_bind_addr();
        let stderr1 = h.root_dir.join("serve1.stderr");
        {
            let _serve = spawn_serve(
                &h.db_path,
                &bind1,
                &h.identities_path,
                &h.admin_tok,
                &h.eval_tok,
                &stderr1,
            );
            wait_healthz(&client, &bind1, &stderr1).await;
        }
        let (delivery_ref_v1, digest_v1) = h.load_selected_ref_and_digest().await;

        // Promote rel1 (Active) and approve rel2 (Approved), both pinned to d1.
        let (state1, rel1) = run_formal_promotion_over_socket(
            &h.db_path,
            &h.profile_a,
            Some(delivery_ref_v1.clone()),
            "window skill v1",
            &h.workspace,
            h.grader_uid,
            h.host_uid,
            h.admin_uid,
            h.worker_uid,
            &h.grader_code,
            "w1",
            None,
            0,
            None,
        )
        .await;
        assert_eq!(
            rel1.delivery_environment_digest.as_deref(),
            Some(digest_v1.as_str())
        );

        let (state2, rel2) = run_formal_approve_over_socket(
            &h.db_path,
            &h.profile_a,
            Some(delivery_ref_v1),
            "window skill v2",
            &h.workspace,
            h.grader_uid,
            h.host_uid,
            h.admin_uid,
            h.worker_uid,
            &h.grader_code,
            "w2",
            Some(state1),
            None,
        )
        .await;
        assert_eq!(rel2.state, PersistentReleaseState::Approved);
        assert_eq!(
            rel2.delivery_environment_digest.as_deref(),
            Some(digest_v1.as_str())
        );

        let surface_a_v2 = {
            let store = Store::open(&h.db_path).await.unwrap();
            let s2 =
                register_surface(&admin_c, &store, "hc-a-w-v2", "hc-a", "1.0.0", "changed").await;
            store.close().await;
            s2
        };
        let cfg_a_v1 = h.exact_prepare_config(&digest_v1, &surface_a_v1).await;
        let mut cfg_a_v2 = cfg_a_v1.clone();
        cfg_a_v2.host_surface_id = surface_a_v2.id.clone();
        cfg_a_v2.system_snapshot.host_version = surface_a_v2.manifest.host_version.clone();
        let digest_v2 = {
            let store = Store::open(&h.db_path).await.unwrap();
            let sync2 = sync_delivery_surfaces_for_configs(
                &admin_c,
                &store,
                std::slice::from_ref(&cfg_a_v2),
            )
            .await
            .unwrap();
            store.close().await;
            sync2.current_digests[&h.profile_a].clone()
        };
        assert_ne!(digest_v2, digest_v1);
        let admin_peer = h.admin_peer(9101);

        // 1. Canary refused on stale selection AND on absent selection (zero writes).
        let snap_before = full_sqlite_export(&h.db_path);
        let (res, wire) = state2
            .authority
            .send_wire(
                &h.db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                FormalOperatorCommand::Canary {
                    release_id: rel2.id.clone(),
                },
            )
            .await;
        assert!(res.is_err());
        assert_eq!(wire, Some(expected_wire_changed.clone()));
        assert_eq!(full_sqlite_export(&h.db_path), snap_before);

        delete_delivery_selection_row(&h.db_path, &h.profile_a);
        let snap_absent_canary = full_sqlite_export(&h.db_path);
        let (res, wire) = state2
            .authority
            .send_wire(
                &h.db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                FormalOperatorCommand::Canary {
                    release_id: rel2.id.clone(),
                },
            )
            .await;
        assert!(res.is_err(), "Canary must refuse when selection is absent");
        assert_eq!(wire, Some(expected_wire_changed.clone()));
        assert_eq!(full_sqlite_export(&h.db_path), snap_absent_canary);

        // 2. Restore d1 -> socket Canary succeeds -> switch to d2 / absent -> Activate refused!
        {
            let store = Store::open(&h.db_path).await.unwrap();
            sync_delivery_surfaces_for_configs(&admin_c, &store, std::slice::from_ref(&cfg_a_v1))
                .await
                .unwrap();
            store.close().await;
        }
        state2
            .authority
            .send(
                &h.db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                FormalOperatorCommand::Canary {
                    release_id: rel2.id.clone(),
                },
            )
            .await
            .unwrap();
        {
            let store = Store::open(&h.db_path).await.unwrap();
            sync_delivery_surfaces_for_configs(&admin_c, &store, std::slice::from_ref(&cfg_a_v2))
                .await
                .unwrap();
            store.close().await;
        }
        let snap_stale_act = full_sqlite_export(&h.db_path);
        let (res, wire) = state2
            .authority
            .send_wire(
                &h.db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                FormalOperatorCommand::Activate {
                    release_id: rel2.id.clone(),
                    expected_pointer_epoch: 1,
                },
            )
            .await;
        assert!(res.is_err());
        assert_eq!(wire, Some(expected_wire_changed.clone()));
        assert_eq!(full_sqlite_export(&h.db_path), snap_stale_act);

        delete_delivery_selection_row(&h.db_path, &h.profile_a);
        let snap_absent_act = full_sqlite_export(&h.db_path);
        let (res, wire) = state2
            .authority
            .send_wire(
                &h.db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                FormalOperatorCommand::Activate {
                    release_id: rel2.id.clone(),
                    expected_pointer_epoch: 1,
                },
            )
            .await;
        assert!(
            res.is_err(),
            "Activate must refuse when selection is absent"
        );
        assert_eq!(wire, Some(expected_wire_changed.clone()));
        assert_eq!(full_sqlite_export(&h.db_path), snap_absent_act);

        // 3. Restore d1 -> socket Activate rel2 (epoch 1 -> 2) -> switch to d2 / absent -> Rollback refused!
        {
            let store = Store::open(&h.db_path).await.unwrap();
            sync_delivery_surfaces_for_configs(&admin_c, &store, std::slice::from_ref(&cfg_a_v1))
                .await
                .unwrap();
            store.close().await;
        }
        state2
            .authority
            .send(
                &h.db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                FormalOperatorCommand::Activate {
                    release_id: rel2.id.clone(),
                    expected_pointer_epoch: 1,
                },
            )
            .await
            .unwrap();
        {
            let store = Store::open(&h.db_path).await.unwrap();
            sync_delivery_surfaces_for_configs(&admin_c, &store, std::slice::from_ref(&cfg_a_v2))
                .await
                .unwrap();
            store.close().await;
        }
        let snap_stale_rb = full_sqlite_export(&h.db_path);
        let (res, wire) = state2
            .authority
            .send_wire(
                &h.db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                FormalOperatorCommand::Rollback {
                    profile_id: h.profile_a.clone(),
                    target_release_id: rel1.id.clone(),
                    expected_pointer_epoch: 2,
                    environment_digest: rel1.environment_digest.clone(),
                },
            )
            .await;
        assert!(res.is_err());
        assert_eq!(wire, Some(expected_wire_changed.clone()));
        assert_eq!(full_sqlite_export(&h.db_path), snap_stale_rb);

        delete_delivery_selection_row(&h.db_path, &h.profile_a);
        let snap_absent_rb = full_sqlite_export(&h.db_path);
        let (res, wire) = state2
            .authority
            .send_wire(
                &h.db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                FormalOperatorCommand::Rollback {
                    profile_id: h.profile_a.clone(),
                    target_release_id: rel1.id.clone(),
                    expected_pointer_epoch: 2,
                    environment_digest: rel1.environment_digest.clone(),
                },
            )
            .await;
        assert!(
            res.is_err(),
            "Rollback must refuse when selection is absent"
        );
        assert_eq!(wire, Some(expected_wire_changed));
        assert_eq!(full_sqlite_export(&h.db_path), snap_absent_rb);

        // Restore d1 -> Rollback succeeds (epoch 2 -> 3) -> switch back to d2.
        {
            let store = Store::open(&h.db_path).await.unwrap();
            sync_delivery_surfaces_for_configs(&admin_c, &store, std::slice::from_ref(&cfg_a_v1))
                .await
                .unwrap();
            store.close().await;
        }
        let rolled_val = state2
            .authority
            .send(
                &h.db_path,
                admin_peer,
                ADMIN_SECRET,
                FormalOperatorCommand::Rollback {
                    profile_id: h.profile_a.clone(),
                    target_release_id: rel1.id.clone(),
                    expected_pointer_epoch: 2,
                    environment_digest: rel1.environment_digest.clone(),
                },
            )
            .await
            .unwrap();
        let rolled_rel: PersistentRelease = serde_json::from_value(rolled_val).unwrap();
        assert_eq!(rolled_rel.id, rel1.id);
        {
            let store = Store::open(&h.db_path).await.unwrap();
            sync_delivery_surfaces_for_configs(&admin_c, &store, std::slice::from_ref(&cfg_a_v2))
                .await
                .unwrap();
            store.close().await;
        }

        // 4. MT-10(5)(d): Append profile v2 referencing d2, re-promote & activate over socket,
        //    then verify real `rsia serve` serves the v2 bundle with `evidence_environment_differs`
        //    and `/v2/health` `delivery_mismatch` returns to `[]`.
        let (delivery_ref_v2, d2_now) = h.load_selected_ref_and_digest().await;
        assert_eq!(d2_now, digest_v2);
        let state_v2 = h
            .append_profile_version(&state2, 2, delivery_ref_v2, "root-mt10-5d-v2")
            .await;
        let (_state_v2, rel_v2) = run_formal_promotion_over_socket(
            &h.db_path,
            &h.profile_a,
            None,
            "skill content v2-repromoted for mt10-5d",
            &h.workspace,
            h.grader_uid,
            h.host_uid,
            h.admin_uid,
            h.worker_uid,
            &h.grader_code,
            "d2",
            Some(state_v2),
            3,
            None,
        )
        .await;
        assert_eq!(rel_v2.state, PersistentReleaseState::Active);
        assert_eq!(
            rel_v2.delivery_environment_digest.as_deref(),
            Some(digest_v2.as_str())
        );

        let bind_d = free_bind_addr();
        let stderr_d = h.root_dir.join("serve_d.stderr");
        {
            let _serve = spawn_serve(
                &h.db_path,
                &bind_d,
                &h.identities_path,
                &h.admin_tok,
                &h.eval_tok,
                &stderr_d,
            );
            wait_healthz(&client, &bind_d, &stderr_d).await;

            let prep_d = client
                .post(format!("http://{bind_d}/v1/tools/prepare"))
                .bearer_auth(&h.agent_a_tok)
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
            assert!(
                prep_d_body["skills"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|s| s["content"]
                        .as_str()
                        .is_some_and(|c| c.contains("skill content v2-repromoted for mt10-5d"))),
                "prepare after MT-10(5)(d) must return newly activated v2 bundle: {prep_d_body}"
            );
            assert!(
                prep_d_body["limitations"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v.as_str() == Some(EVIDENCE_ENVIRONMENT_DIFFERS_LIMITATION))
            );
            let health_d: Value = client
                .get(format!("http://{bind_d}/v2/health"))
                .bearer_auth(&h.admin_tok)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(health_d["delivery_mismatch"], json!([]));
            let health_agent: Value = client
                .get(format!("http://{bind_d}/v2/health"))
                .bearer_auth(&h.agent_a_tok)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(health_agent["delivery_mismatch"], Value::Null);
        }
    }

    /// MT-10(5)(f): At the 10,000-record `rsia.delivery_surface.v1` ceiling,
    /// `rsia serve` still starts and reports `/v2/health` mismatch against the
    /// unstored live digest, unaffected pointers still deliver 200, and
    /// `FreezeProfileComplete` citing the unstored delivery surface is refused
    /// with zero writes (plan2:MT-10, plan2:AM-07).
    #[test]
    fn mt10_5_f_capacity_ceiling_mismatch_and_freeze_refusal() {
        run_isolated_child_test(
            "delivery_surface::tests::mt10_5_f_capacity_ceiling_mismatch_and_freeze_refusal",
            "RSIA_MT10_5F_CAP_CHILD",
            mt10_5_f_capacity_child_async(),
        );
    }

    async fn mt10_5_f_capacity_child_async() {
        let h = Mt10ServeHarness::new(26_001, "mt10f");
        let admin_c = ctx(Role::Admin, ADMIN_ACTOR);
        let client = reqwest::Client::new();

        let surface_a_v1 = {
            let store = Store::open(&h.db_path).await.unwrap();
            let s1 =
                register_surface(&admin_c, &store, "hc-a-f-v1", "hc-a", "1.0.0", "disabled").await;
            register_surface(&admin_c, &store, "hc-b-f-v1", "hc-b", "1.0.0", "disabled").await;
            store.close().await;
            s1
        };
        let bind1 = free_bind_addr();
        let stderr1 = h.root_dir.join("serve1.stderr");
        {
            let _serve = spawn_serve(
                &h.db_path,
                &bind1,
                &h.identities_path,
                &h.admin_tok,
                &h.eval_tok,
                &stderr1,
            );
            wait_healthz(&client, &bind1, &stderr1).await;
        }
        let (delivery_ref_v1, digest_v1) = h.load_selected_ref_and_digest().await;
        let cfg_a_v1 = h.exact_prepare_config(&digest_v1, &surface_a_v1).await;

        let (state1, rel1) = run_formal_promotion_over_socket(
            &h.db_path,
            &h.profile_a,
            Some(delivery_ref_v1),
            "skill content v1 for mt10-5f",
            &h.workspace,
            h.grader_uid,
            h.host_uid,
            h.admin_uid,
            h.worker_uid,
            &h.grader_code,
            "f1",
            None,
            0,
            None,
        )
        .await;
        assert_eq!(
            rel1.delivery_environment_digest.as_deref(),
            Some(digest_v1.as_str())
        );

        // Stage an evaluation candidate pinned to `digest_v1` BEFORE hitting the
        // capacity ceiling so `bind2` below proves `rsia serve` startup loaded
        // the unstored live `digest_v2` into `ManagementDispatcher`'s live table
        // even though persisted `delivery-current-<profile_a>` stayed at `digest_v1`.
        let (state1, eval_d1_cap) = register_evaluation_candidate_over_socket(
            &h.db_path,
            &h.profile_a,
            None,
            "skill content pinned to d1 for startup live table check at capacity cap",
            &h.workspace,
            h.grader_uid,
            h.host_uid,
            h.admin_uid,
            h.worker_uid,
            &h.grader_code,
            "f1c",
            Some(state1),
            None,
        )
        .await;

        let current_surface_count = {
            let store = Store::open(&h.db_path).await.unwrap();
            let mut s = store.session().await.unwrap();
            let n = s
                .count_delivery_surface_records_instance(&admin_c)
                .await
                .unwrap();
            s.commit().await.unwrap();
            store.close().await;
            n
        };
        bulk_seed_delivery_surfaces_unit(
            &h.db_path,
            MAX_DELIVERY_SURFACE_RECORDS - current_surface_count,
        );

        let surface_a_v2 = {
            let store = Store::open(&h.db_path).await.unwrap();
            let s2 =
                register_surface(&admin_c, &store, "hc-a-f-v2", "hc-a", "1.0.0", "updated").await;
            store.close().await;
            s2
        };
        let mut cfg_a_v2 = cfg_a_v1.clone();
        cfg_a_v2.host_surface_id = surface_a_v2.id.clone();
        cfg_a_v2.system_snapshot.host_version = surface_a_v2.manifest.host_version.clone();
        let (unstored_rec_v2, digest_v2) = build_delivery_surface_record(
            NS,
            &h.profile_a,
            &surface_a_v2,
            &cfg_a_v2.system_snapshot,
            &cfg_a_v2.host_capabilities,
            cfg_a_v2.capability_level,
        )
        .unwrap();
        assert_ne!(digest_v2, digest_v1);

        let bind2 = free_bind_addr();
        let stderr2 = h.root_dir.join("serve2.stderr");
        let (tickets_before_cap_eval, calls_before_cap_eval, _) =
            sqlite_eval_invariants(&h.db_path);
        {
            let _serve = spawn_serve(
                &h.db_path,
                &bind2,
                &h.identities_path,
                &h.admin_tok,
                &h.eval_tok,
                &stderr2,
            );
            wait_healthz(&client, &bind2, &stderr2).await;

            let health2: Value = client
                .get(format!("http://{bind2}/v2/health"))
                .bearer_auth(&h.admin_tok)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(
                health2["delivery_mismatch"],
                json!([{
                    "profile_id": h.profile_a,
                    "release_id": rel1.id,
                    "release_delivery_environment_digest": digest_v1,
                    "current_delivery_environment_digest": digest_v2,
                }])
            );

            // Without any `host_surface.register` call on `bind2`, persisted
            // `delivery-current-<profile_a>` is still `digest_v1` (matching
            // `eval_d1_cap`), so refusing `evaluation.start` depends directly on
            // `rsia serve` startup loading `delivery_sync.current_digests` into
            // `ManagementDispatcher`.
            let eval_cap_resp = client
                .post(format!("http://{bind2}/v1/manage/evaluation.start"))
                .bearer_auth(&h.eval_tok)
                .json(&json!({
                    "schema_version": "rsia.management.evaluation_start.v1",
                    "request_key": "mt10-5f-startup-live-table-refusal",
                    "ticket": {
                        "ticket_id": "ticket-mt10-5f-startup-live-refusal",
                        "registration_id": eval_d1_cap.control_id,
                        "holdout_id": eval_d1_cap.holdout_id,
                        "issued_at_unix_seconds": 100
                    }
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(eval_cap_resp.status().as_u16(), 200);
            let eval_cap_job: Value = eval_cap_resp.json().await.unwrap();
            let eval_cap_term = poll_http_job_terminal(
                &client,
                &bind2,
                &h.eval_tok,
                eval_cap_job["id"].as_str().unwrap(),
            )
            .await;
            assert_eq!(
                eval_cap_term["state"], "failed",
                "startup live delivery table must refuse evaluation.start when DB selection stayed at d1: {eval_cap_term}"
            );
            assert_eq!(
                eval_cap_term["error_code"], DELIVERY_SURFACE_CHANGED_CODE,
                "expected delivery_surface_changed from startup live delivery table: {eval_cap_term}"
            );

            let prep_b = client
                .post(format!("http://{bind2}/v1/tools/prepare"))
                .bearer_auth(&h.agent_b_tok)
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
        let (tickets_after_cap_eval, calls_after_cap_eval, _) = sqlite_eval_invariants(&h.db_path);
        assert_eq!(
            tickets_after_cap_eval, tickets_before_cap_eval,
            "startup live-table refusal must issue zero tickets"
        );
        assert_eq!(
            calls_after_cap_eval, calls_before_cap_eval,
            "startup live-table refusal must record zero budget calls"
        );
        let stderr2_text = std::fs::read_to_string(&stderr2).unwrap();
        assert!(
            stderr2_text.contains(DELIVERY_SURFACE_CAPACITY_EXCEEDED_CLASS),
            "serve stderr must contain {DELIVERY_SURFACE_CAPACITY_EXCEEDED_CLASS}; got:\n{stderr2_text}"
        );
        {
            let store = Store::open(&h.db_path).await.unwrap();
            let mut s = store.session().await.unwrap();
            assert_eq!(
                s.count_delivery_surface_records_instance(&admin_c)
                    .await
                    .unwrap(),
                MAX_DELIVERY_SURFACE_RECORDS
            );
            assert_eq!(
                load_selected_delivery_surface_digest_in_session(&mut s, &admin_c, &h.profile_a)
                    .await
                    .unwrap()
                    .as_deref(),
                Some(digest_v1.as_str())
            );
            s.commit().await.unwrap();
            store.close().await;
        }

        let snap_before_freeze = full_sqlite_export(&h.db_path);
        let mut frozen_v2 = state1.frozen.clone();
        frozen_v2.version = 2;
        frozen_v2.dependencies = vec![TypedContentRef {
            kind: "artifact".into(),
            id: unstored_rec_v2.id.clone(),
            schema_version: DELIVERY_SURFACE_SCHEMA.into(),
            content_digest: fingerprint(&unstored_rec_v2).unwrap(),
        }];
        frozen_v2.id = frozen_v2.recompute_id().unwrap();
        let freeze_err = state1
            .authority
            .send(
                &h.db_path,
                h.admin_peer(9301),
                ADMIN_SECRET,
                FormalOperatorCommand::FreezeProfileComplete {
                    profile: Box::new(frozen_v2),
                },
            )
            .await;
        assert!(
            freeze_err.is_err(),
            "FreezeProfileComplete citing unstored delivery surface at capacity ceiling must be refused"
        );
        assert_eq!(
            full_sqlite_export(&h.db_path),
            snap_before_freeze,
            "refused FreezeProfileComplete must perform zero writes"
        );
    }

    /// Replaying an existing prepare snapshot via `ReleaseStore` must compare
    /// the release's `delivery_environment_digest` against the snapshot's
    /// recomputed delivery environment digest and fail with
    /// `delivery_environment_mismatch` when they differ (plan2:MT-10).
    #[test]
    fn prepare_replay_refuses_when_release_delivery_environment_digest_mismatches_run_snapshot() {
        run_isolated_child_test(
            "delivery_surface::tests::prepare_replay_refuses_when_release_delivery_environment_digest_mismatches_run_snapshot",
            "RSIA_REPLAY_MISMATCH_CHILD",
            prepare_replay_mismatch_child_async(),
        );
    }

    async fn prepare_replay_mismatch_child_async() {
        let h = Mt10ServeHarness::new(27_001, "rm");
        let admin_c = ctx(Role::Admin, ADMIN_ACTOR);
        let agent_c = ctx(Role::Agent, "agent-a");
        let host_c = ctx(Role::Host, "reference-host-gateway");
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let surface_a_v1 = {
            let store = Store::open(&h.db_path).await.unwrap();
            let s1 =
                register_surface(&admin_c, &store, "hc-a-rm-v1", "hc-a", "1.0.0", "disabled").await;
            register_surface(&admin_c, &store, "hc-b-rm-v1", "hc-b", "1.0.0", "disabled").await;
            store.close().await;
            s1
        };

        let bind1 = free_bind_addr();
        let stderr1 = h.root_dir.join("serve1.stderr");
        {
            let _serve = spawn_serve(
                &h.db_path,
                &bind1,
                &h.identities_path,
                &h.admin_tok,
                &h.eval_tok,
                &stderr1,
            );
            wait_healthz(&client, &bind1, &stderr1).await;
        }
        let (delivery_ref_v1, digest_v1) = h.load_selected_ref_and_digest().await;
        let cfg_a_v1 = h.exact_prepare_config(&digest_v1, &surface_a_v1).await;

        let (_, rel1) = run_formal_promotion_over_socket(
            &h.db_path,
            &h.profile_a,
            Some(delivery_ref_v1),
            "skill content v1 for replay mismatch test",
            &h.workspace,
            h.grader_uid,
            h.host_uid,
            h.admin_uid,
            h.worker_uid,
            &h.grader_code,
            "rm1",
            None,
            0,
            None,
        )
        .await;
        assert_eq!(
            rel1.delivery_environment_digest.as_deref(),
            Some(digest_v1.as_str())
        );

        let store = Store::open(&h.db_path).await.unwrap();
        let svc = HostService::new(store.clone(), host_c.clone()).unwrap();
        let prep_req = evo_core::Prepare {
            request_key: "replay-mismatch-seed".into(),
            goal: "seed run snapshot for replay digest comparison".into(),
            capabilities: vec!["fs_read".into()],
        };
        let first = svc
            .prepare_complete(&agent_c, prep_req.clone(), &cfg_a_v1)
            .await
            .unwrap();
        assert!(
            first
                .limitations
                .iter()
                .any(|l| l == EVIDENCE_ENVIRONMENT_DIFFERS_LIMITATION)
        );

        let task_input_digest = hash(prep_req.goal.as_bytes());
        // Sanity check: exact matching replay succeeds.
        let ok_replay = crate::release_store::ReleaseStore::prepare_complete_run_with_mode(
            &host_c,
            &store,
            crate::release_store::CompletePrepareRunRequest {
                run_id: first.run.id.clone(),
                profile_id: cfg_a_v1.profile_id.clone(),
                system_snapshot: cfg_a_v1.system_snapshot.clone(),
                host_surface_id: cfg_a_v1.host_surface_id.clone(),
                host_capabilities: cfg_a_v1.host_capabilities.clone(),
                task_input_digest: task_input_digest.clone(),
                evolution_enabled: cfg_a_v1.evolution_enabled,
                capability_level: cfg_a_v1.capability_level,
            },
            DeliveryMode::Serve,
        )
        .await
        .expect("matching prepare replay must succeed");
        assert!(ok_replay.delivery_environment_differs());

        // Persist a Host-attested RunApplicationSnapshotV3 bound to the exact
        // untouched active release (`rel1`, which still passes
        // `revalidate_current_release`), but with a different `model_id` so its
        // recomputed delivery environment digest differs from
        // `rel1.delivery_environment_digest`.
        let orig_snap_id = crate::release_store::run_snapshot_storage_id(&first.run.id, true);
        let drifted_run_id = "run-replay-delivery-mismatch-1".to_owned();
        let mut drifted_snap: crate::release_store::RunApplicationSnapshotV3 = {
            let mut s = store.session().await.unwrap();
            let snap = s.need(&host_c, "artifact", &orig_snap_id).await.unwrap();
            s.commit().await.unwrap();
            snap
        };
        drifted_snap.run_id = drifted_run_id.clone();
        drifted_snap.id = crate::release_store::run_snapshot_storage_id(&drifted_run_id, true);
        drifted_snap.system_snapshot.model_id = "drifted-replay-model".into();
        drifted_snap.environment_digest = drifted_snap
            .system_snapshot
            .environment_digest(&drifted_snap.host_capabilities)
            .unwrap();
        drifted_snap.request_digest = crate::release_store::complete_applied_request_digest(
            &drifted_snap.request_material,
            &drifted_snap.environment_digest,
            &drifted_snap.host_surface_digest,
            &drifted_snap.host_capabilities,
        )
        .unwrap();
        {
            let mut s = store.session().await.unwrap();
            s.put(
                &host_c,
                "artifact",
                &drifted_snap.id,
                host_c.actor(),
                &drifted_snap,
            )
            .await
            .unwrap();
            attest_content(&mut s, &host_c, "artifact", &drifted_snap.id, &drifted_snap)
                .await
                .unwrap();
            s.commit().await.unwrap();
        }

        let snap_before_replay = full_sqlite_export(&h.db_path);
        let replay_err = crate::release_store::ReleaseStore::prepare_complete_run_with_mode(
            &host_c,
            &store,
            crate::release_store::CompletePrepareRunRequest {
                run_id: drifted_run_id,
                profile_id: drifted_snap.profile_id.clone(),
                system_snapshot: drifted_snap.system_snapshot.clone(),
                host_surface_id: drifted_snap.host_surface_id.clone(),
                host_capabilities: drifted_snap.host_capabilities.clone(),
                task_input_digest,
                evolution_enabled: drifted_snap.evolution_enabled,
                capability_level: drifted_snap.capability_level,
            },
            DeliveryMode::Serve,
        )
        .await
        .expect_err("replay with mismatched delivery_environment_digest must fail");
        assert!(
            matches!(&replay_err, Error::Conflict(m) if m == DELIVERY_ENVIRONMENT_MISMATCH_CODE),
            "expected delivery_environment_mismatch on replay, got {replay_err:?}"
        );
        assert_eq!(
            full_sqlite_export(&h.db_path),
            snap_before_replay,
            "refused prepare replay must perform zero writes"
        );
        store.close().await;
    }

    fn eval_test_tool_source() -> ToolSourceV1 {
        ToolSourceV1 {
            schema_version: evo_core::contract::TOOL_SOURCE_SCHEMA.into(),
            domain: "registered_chat_wire_v1_adapter".into(),
            producer_id: "evo-engine.RegisteredExternalTransport".into(),
            producer_version: "rsia.chat_wire_v1.native_tool_contract.v1".into(),
            definitions: vec![],
        }
    }

    fn make_delivery_surface_test_profile(
        profile_id: &str,
        capabilities: HostCapabilities,
        dependencies: Vec<TypedContentRef>,
        host_id: &str,
        model_id: &str,
        mandatory_context_digest: String,
    ) -> LoadedFrozenCompilerProfile {
        let snapshot = SystemSnapshotV3 {
            schema_version: "rsia.system_snapshot.v3".into(),
            profile_id: profile_id.into(),
            host_id: host_id.into(),
            host_version: "1.0.0".into(),
            model_id: model_id.into(),
            tools: vec![],
            tool_source: eval_test_tool_source(),
            mandatory_context_digest,
        };
        let env_digest = snapshot.environment_digest(&capabilities).unwrap();
        let mut frozen = FrozenCompilerProfileV2 {
            id: String::new(),
            schema_version: crate::formal_authority::PROFILE_SCHEMA_V2.into(),
            namespace: NS.into(),
            profile_id: profile_id.into(),
            version: 1,
            host_registration_id: "formal-host-v3-test".into(),
            provider_registration_id: "provider-v3-test".into(),
            resource_instrumentation_id: Some("meter-v3-test".into()),
            system_snapshot: snapshot,
            capabilities,
            environment_digest: env_digest,
            baseline_skill: SkillSnapshot::empty(),
            baseline_strategy: Strategy::default(),
            dependencies,
            purpose: Purpose::Development,
            application_order: vec!["mandatory_context".into(), "skill".into(), "task".into()],
            authorized_by: ADMIN_ACTOR.into(),
        };
        frozen.id = frozen.recompute_id().unwrap();
        frozen.into()
    }

    struct TestDeliveryRecordSpec<'a> {
        namespace: &'a str,
        profile_id: &'a str,
        host_id: &'a str,
        model_id: &'a str,
        mandatory_context_digest: String,
        tool_source: ToolSourceV1,
        capabilities: HostCapabilities,
        projection_label: &'a str,
    }

    fn make_test_delivery_record(
        spec: TestDeliveryRecordSpec<'_>,
    ) -> (DeliverySurfaceRecordV1, String, TypedContentRef) {
        let mut record = DeliverySurfaceRecordV1 {
            schema_version: DELIVERY_SURFACE_SCHEMA.into(),
            id: String::new(),
            namespace: spec.namespace.into(),
            profile_id: spec.profile_id.into(),
            host_id: spec.host_id.into(),
            host_surface_projection_digest: d(spec.projection_label),
            model_id: spec.model_id.into(),
            mandatory_context_digest: spec.mandatory_context_digest,
            tool_source: spec.tool_source,
            host_capabilities: spec.capabilities,
            capability_level: CapabilityLevel::Attached,
        };
        let digest = record.delivery_environment_digest().unwrap();
        record.id = delivery_surface_record_id(&digest);
        let record_val = serde_json::to_value(&record).unwrap();
        let dep = TypedContentRef {
            kind: "artifact".into(),
            id: record.id.clone(),
            schema_version: DELIVERY_SURFACE_SCHEMA.into(),
            content_digest: fingerprint(&record_val).unwrap(),
        };
        (record, digest, dep)
    }

    fn make_default_delivery_record(
        namespace: &str,
        profile_id: &str,
        host_id: &str,
        capabilities: HostCapabilities,
        projection_label: &str,
    ) -> (DeliverySurfaceRecordV1, String, TypedContentRef) {
        make_test_delivery_record(TestDeliveryRecordSpec {
            namespace,
            profile_id,
            host_id,
            model_id: "serve-model",
            mandatory_context_digest: d("serve-mc"),
            tool_source: sample_http_tool_source(),
            capabilities,
            projection_label,
        })
    }

    async fn put_attested_admin_artifact(store: &Store, admin: &Context, id: &str, body: &Value) {
        let mut s = store.session().await.unwrap();
        s.put(admin, "artifact", id, admin.actor(), body)
            .await
            .unwrap();
        attest_content(&mut s, admin, "artifact", id, body)
            .await
            .unwrap();
        s.commit().await.unwrap();
    }

    async fn put_delivery_selection(
        store: &Store,
        admin: &Context,
        profile_id: &str,
        record_id: &str,
    ) {
        let sel = DeliverySurfaceSelectionV1 {
            id: delivery_surface_selection_id(profile_id),
            schema_version: DELIVERY_SURFACE_SELECTION_SCHEMA.into(),
            profile_id: profile_id.into(),
            record_id: record_id.into(),
        };
        let body = serde_json::to_value(&sel).unwrap();
        put_attested_admin_artifact(store, admin, &sel.id, &body).await;
    }

    async fn run_freeze_check(
        store: &Store,
        admin: &Context,
        host_kind: FreezeProfileHostKind,
        profile: &LoadedFrozenCompilerProfile,
    ) -> std::result::Result<Option<String>, FreezeProfileDeliverySurfaceError> {
        let mut s = store.session().await.unwrap();
        let res =
            verify_freeze_profile_delivery_surface_in_session(&mut s, admin, host_kind, profile)
                .await;
        s.commit().await.unwrap();
        res
    }

    fn assert_freeze_refusal(
        res: std::result::Result<Option<String>, FreezeProfileDeliverySurfaceError>,
        expected: FormalOperatorRefusal,
        expected_cause_json: &str,
        label: &str,
    ) {
        match res {
            Err(FreezeProfileDeliverySurfaceError::Refusal(got)) => {
                assert_eq!(got, expected, "{label}: refusal mismatch");
                let cause_json = match got {
                    FormalOperatorRefusal::DeliverySurfaceMissing(c) => {
                        serde_json::to_value(c).unwrap()
                    }
                    FormalOperatorRefusal::DeliverySurfaceNotCurrent(c) => {
                        serde_json::to_value(c).unwrap()
                    }
                    FormalOperatorRefusal::DeliverySurfaceIncompatible(c) => {
                        serde_json::to_value(c).unwrap()
                    }
                    other => panic!("{label}: unexpected refusal variant {other:?}"),
                };
                assert_eq!(
                    cause_json,
                    Value::String(expected_cause_json.into()),
                    "{label}: serialized details.cause mismatch"
                );
            }
            other => panic!("{label}: expected refusal {expected:?}, got {other:?}"),
        }
    }

    fn sqlite_audit_count_and_objects_digest(db_path: &Path) -> (u64, String) {
        let script = r#"
import hashlib, os, shutil, sqlite3, sys, tempfile
src = sys.argv[1]
with tempfile.TemporaryDirectory() as td:
    dst = os.path.join(td, "inv.sqlite3")
    shutil.copy2(src, dst)
    for suf in ("-wal", "-shm"):
        if os.path.exists(src + suf):
            shutil.copy2(src + suf, dst + suf)
    con = sqlite3.connect(dst)
    audit_count = con.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
    rows = con.execute(
        "SELECT namespace, kind, id, owner, body, revision FROM objects ORDER BY namespace, kind, id"
    ).fetchall()
    con.close()
    digest = hashlib.sha256(repr(rows).encode("utf-8")).hexdigest()
    print(audit_count)
    print(digest)
"#;
        let out = Command::new("python3")
            .args(["-B", "-c", script, db_path.to_str().unwrap()])
            .output()
            .expect("sqlite3 audit count and objects digest");
        assert!(
            out.status.success(),
            "sqlite3 audit count and objects digest failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).unwrap();
        let mut lines = text.lines();
        let audit_count: u64 = lines.next().unwrap().trim().parse().unwrap();
        let objects_digest = lines.next().unwrap().trim().to_string();
        (audit_count, objects_digest)
    }

    fn overwrite_sqlite_object_body_ignoring_check(
        db_path: &Path,
        namespace: &str,
        kind: &str,
        id: &str,
        raw_body: &str,
    ) {
        let script = r#"
import sqlite3, sys
db, ns, kind, oid, body = sys.argv[1:6]
con = sqlite3.connect(db)
con.execute("PRAGMA ignore_check_constraints = ON")
cur = con.execute("UPDATE objects SET body=? WHERE namespace=? AND kind=? AND id=?", (body, ns, kind, oid))
assert cur.rowcount == 1, f"expected 1 updated row, got {cur.rowcount}"
con.commit()
con.close()
"#;
        let out = Command::new("python3")
            .args([
                "-B",
                "-c",
                script,
                db_path.to_str().unwrap(),
                namespace,
                kind,
                id,
                raw_body,
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "sqlite overwrite ignoring check constraints failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    async fn put_attested_admin_artifact_bypassing_id_check(
        db_path: &Path,
        admin: &Context,
        storage_id: &str,
        body: &Value,
    ) {
        {
            let store = Store::open(db_path).await.unwrap();
            let mut s = store.session().await.unwrap();
            let placeholder = json!({
                "id": storage_id,
                "schema_version": "rsia.note.v1",
            });
            s.put(admin, "artifact", storage_id, admin.actor(), &placeholder)
                .await
                .unwrap();
            attest_content(&mut s, admin, "artifact", storage_id, body)
                .await
                .unwrap();
            s.commit().await.unwrap();
            store.close().await;
        }
        let raw_body = serde_json::to_string(body).unwrap();
        overwrite_sqlite_object_body_ignoring_check(
            db_path,
            admin.namespace(),
            "artifact",
            storage_id,
            &raw_body,
        );
    }

    fn overwrite_sqlite_object_body(
        db_path: &Path,
        namespace: &str,
        kind: &str,
        id: &str,
        raw_body: &str,
    ) {
        let script = r#"
import sqlite3, sys
db, ns, kind, oid, body = sys.argv[1:6]
con = sqlite3.connect(db)
cur = con.execute("UPDATE objects SET body=? WHERE namespace=? AND kind=? AND id=?", (body, ns, kind, oid))
assert cur.rowcount == 1, f"expected 1 updated row, got {cur.rowcount}"
con.commit()
con.close()
"#;
        let out = Command::new("python3")
            .args([
                "-B",
                "-c",
                script,
                db_path.to_str().unwrap(),
                namespace,
                kind,
                id,
                raw_body,
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "sqlite overwrite failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    const V3_SERVING_KEY: &str = "RSIA_V3_SERVING_CRED";
    const V3_SERVING_SECRET: &str = "uv42-v3-serving-private-credential-0123456789abcdef";

    #[derive(Clone, Copy)]
    struct TestRoleUids {
        grader: u32,
        host: u32,
        admin: u32,
        worker: u32,
    }

    fn make_v3_formal_host_and_principals(
        profile_id: &str,
        workspace: &Path,
        serving_workspace: &Path,
        serving_code_digest: &str,
        uids: TestRoleUids,
        grader_code: &str,
    ) -> (LoadedRegisteredFormalHost, RegisteredPrincipalSet) {
        let TestRoleUids {
            grader: grader_uid,
            host: host_uid,
            admin: admin_uid,
            worker: worker_uid,
        } = uids;
        let host_ws = workspace.join("host-v3");
        let grader_ws = workspace.join("grader-v3");
        std::fs::create_dir_all(&host_ws).unwrap();
        std::fs::create_dir_all(&grader_ws).unwrap();

        let host_p = RegisteredPrincipal {
            uid: host_uid,
            actor: HOST_ACTOR.into(),
            principal: d("v3-host-principal-id"),
            credential_digest: hash(HOST_SECRET.as_bytes()),
        };
        let grader_p = RegisteredPrincipal {
            uid: grader_uid,
            actor: GRADER_ACTOR.into(),
            principal: d("v3-grader-principal-id"),
            credential_digest: hash(GRADER_SECRET.as_bytes()),
        };
        let admin_p = RegisteredPrincipal {
            uid: admin_uid,
            actor: ADMIN_ACTOR.into(),
            principal: d("v3-admin-principal-id"),
            credential_digest: hash(ADMIN_SECRET.as_bytes()),
        };
        let worker_p = RegisteredPrincipal {
            uid: worker_uid,
            actor: WORKER_ACTOR.into(),
            principal: d("v3-worker-principal-id"),
            credential_digest: hash(WORKER_SECRET.as_bytes()),
        };

        let mut set = RegisteredPrincipalSet {
            id: String::new(),
            schema_version: PRINCIPALS_SCHEMA.into(),
            namespace: NS.into(),
            host_registration_id: String::new(),
            version: 1,
            host: host_p.clone(),
            grader: grader_p.clone(),
            administrator: admin_p.clone(),
            worker: worker_p.clone(),
        };
        let cred_binding = set.credential_binding_digest_v2().unwrap();
        let caps = HostCapabilities {
            available: BTreeSet::from(["fs_read".into()]),
            granted: BTreeSet::from(["fs_read".into()]),
        };
        let snap = SystemSnapshotV3 {
            schema_version: "rsia.system_snapshot.v3".into(),
            profile_id: profile_id.into(),
            host_id: "eval-v3-host".into(),
            host_version: "1.0.0".into(),
            model_id: "eval-v3-model".into(),
            tools: vec![],
            tool_source: eval_test_tool_source(),
            mandatory_context_digest: d(MANDATORY_CTX),
        };
        let mut host_v3 = crate::formal_authority::RegisteredFormalHostV3 {
            id: String::new(),
            schema_version: crate::formal_authority::HOST_SCHEMA_V3.into(),
            namespace: NS.into(),
            host_id: "eval-v3-host".into(),
            host_version: "1.0.0".into(),
            code_digest: d("v3-host-code"),
            grader_code_digest: grader_code.into(),
            host_uid,
            grader_uid,
            administrator_uid: admin_uid,
            host_workspace: host_ws.display().to_string(),
            grader_workspace: grader_ws.display().to_string(),
            grader_credential_environment_key: GRADER_KEY.into(),
            host_principal: host_p.principal.clone(),
            grader_principal: grader_p.principal.clone(),
            administrator_principal: admin_p.principal.clone(),
            worker_principal: worker_p.principal.clone(),
            credential_binding_digest: cred_binding,
            isolated_workspace_digest: d("v3-isolated-ws"),
            grader_workspace_digest: d("v3-grader-ws"),
            snapshot: snap,
            capabilities: caps,
            host_surface_digest: d("v3-host-surface"),
            adapter_digest: d("v3-adapter"),
            authorized_by: ADMIN_ACTOR.into(),
            serving_principal: crate::formal_authority::ServingPrincipal {
                uid: worker_uid,
                actor: "formal-serving-actor".into(),
                code_digest: serving_code_digest.into(),
                workspace: serving_workspace.display().to_string(),
                principal: hash(V3_SERVING_SECRET.as_bytes()),
                credential_environment_key: V3_SERVING_KEY.into(),
            },
        };
        host_v3.id = host_v3.recompute_id().unwrap();
        set.host_registration_id = host_v3.id.clone();
        set.id = format!("formal-principals-{}", host_v3.id);
        (LoadedRegisteredFormalHost::from(host_v3), set)
    }

    #[tokio::test]
    async fn freeze_profile_delivery_surface_all_eight_causes_and_happy_paths() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("uv42-causes.sqlite3");
        let store = Store::open(&db_path).await.unwrap();
        let admin = ctx(Role::Admin, ADMIN_ACTOR);
        let other_ns_admin = Context::new("other-ns", ADMIN_ACTOR, Role::Admin).unwrap();
        let profile_id = "default--hc-a--mcp-bridge";

        // Verify FreezeProfileHostKind::from_host distinguishes V2 vs V3.
        let (v2_host, _) = make_formal_host_and_principals(
            profile_id,
            dir.path(),
            12_001,
            12_002,
            12_003,
            12_004,
            &d("grader-v2"),
        );
        let serving_ws = dir.path().join("serving-v3-unit");
        std::fs::create_dir_all(&serving_ws).unwrap();
        let (v3_host, _) = make_v3_formal_host_and_principals(
            profile_id,
            dir.path(),
            &serving_ws,
            &d("serving-v3"),
            TestRoleUids {
                grader: 12_101,
                host: 12_102,
                admin: 12_103,
                worker: 12_104,
            },
            &d("grader-v3"),
        );
        assert_eq!(
            FreezeProfileHostKind::from_host(&v2_host),
            FreezeProfileHostKind::LegacyV1V2
        );
        assert_eq!(
            FreezeProfileHostKind::from_host(&v3_host),
            FreezeProfileHostKind::V3
        );

        let caps = HostCapabilities {
            available: BTreeSet::from(["fs_read".into(), "shell".into()]),
            granted: BTreeSet::from(["fs_read".into()]),
        };
        let (rec_ok, digest_ok, dep_ok) = make_test_delivery_record(TestDeliveryRecordSpec {
            namespace: NS,
            profile_id,
            host_id: "serve-host-different",
            model_id: "serve-model-different",
            mandatory_context_digest: d("serve-mc-different"),
            tool_source: sample_http_tool_source(),
            capabilities: caps.clone(),
            projection_label: "proj-v1",
        });
        put_attested_admin_artifact(
            &store,
            &admin,
            &rec_ok.id,
            &serde_json::to_value(&rec_ok).unwrap(),
        )
        .await;
        put_delivery_selection(&store, &admin, profile_id, &rec_ok.id).await;

        let non_delivery_artifact = TypedContentRef {
            kind: "artifact".into(),
            id: "unrelated-note".into(),
            schema_version: "rsia.note.v1".into(),
            content_digest: d("unrelated-note"),
        };
        let wrong_kind_delivery_schema = TypedContentRef {
            kind: "skill".into(),
            id: "not-an-artifact".into(),
            schema_version: DELIVERY_SURFACE_SCHEMA.into(),
            content_digest: d("wrong-kind"),
        };

        // Prepare additional fixtures before snapshotting DB so both happy-path
        // and refusal checks are verified for zero writes (equal audit row count
        // and objects-table digest before and after).
        let (rec_second, _, dep_second) = make_test_delivery_record(TestDeliveryRecordSpec {
            namespace: NS,
            profile_id,
            host_id: "serve-host-2",
            model_id: "serve-model-2",
            mandatory_context_digest: d("serve-mc-2"),
            tool_source: sample_http_tool_source(),
            capabilities: caps.clone(),
            projection_label: "proj-v2",
        });
        put_attested_admin_artifact(
            &store,
            &admin,
            &rec_second.id,
            &serde_json::to_value(&rec_second).unwrap(),
        )
        .await;

        // Record existing only in another namespace (for (d) record_absent).
        let (rec_other_ns, _, dep_other_ns) = make_default_delivery_record(
            "other-ns",
            profile_id,
            "serve-host-other-ns",
            caps.clone(),
            "proj-other-ns",
        );
        put_attested_admin_artifact(
            &store,
            &other_ns_admin,
            &rec_other_ns.id,
            &serde_json::to_value(&rec_other_ns).unwrap(),
        )
        .await;

        // Fixtures for all (e) record_unreadable failure modes:
        // (e1) valid JSON artifact with wrong schema/fields (cannot parse as DeliverySurfaceRecordV1)
        let wrong_schema_id = format!("delivery-surface-{}", d("wrong-schema"));
        let wrong_schema_val = json!({
            "id": wrong_schema_id,
            "schema_version": "rsia.note.v1",
            "body": "not a delivery surface record"
        });
        put_attested_admin_artifact(&store, &admin, &wrong_schema_id, &wrong_schema_val).await;
        // (e2) valid Admin-attested selected record whose raw JSON has a duplicate key
        // (collapses to identical valid JSON if StrictJsonValue were weakened to serde_json::Value)
        let prof_dup_rec = "prof-dup-rec";
        let (rec_dup_key, _, dep_dup_key) = make_default_delivery_record(
            NS,
            prof_dup_rec,
            "serve-dup-rec",
            caps.clone(),
            "proj-dup-rec",
        );
        put_attested_admin_artifact(
            &store,
            &admin,
            &rec_dup_key.id,
            &serde_json::to_value(&rec_dup_key).unwrap(),
        )
        .await;
        put_delivery_selection(&store, &admin, prof_dup_rec, &rec_dup_key.id).await;
        // (e3) unknown extra field in attested DeliverySurfaceRecordV1 artifact
        let unknown_field_id = format!("delivery-surface-{}", d("unknown-field"));
        let mut unknown_val = serde_json::to_value(&rec_ok).unwrap();
        unknown_val
            .as_object_mut()
            .unwrap()
            .insert("id".into(), Value::String(unknown_field_id.clone()));
        unknown_val
            .as_object_mut()
            .unwrap()
            .insert("extra".into(), json!(1));
        put_attested_admin_artifact(&store, &admin, &unknown_field_id, &unknown_val).await;
        // (e4) valid record JSON missing Admin content witness
        let (rec_unwitnessed, _, dep_unwitnessed) = make_default_delivery_record(
            NS,
            profile_id,
            "serve-unwitnessed",
            caps.clone(),
            "proj-unwitnessed",
        );
        {
            let mut s = store.session().await.unwrap();
            s.put(
                &admin,
                "artifact",
                &rec_unwitnessed.id,
                ADMIN_ACTOR,
                &rec_unwitnessed,
            )
            .await
            .unwrap();
            s.commit().await.unwrap();
        }
        // (e5) record whose id != delivery-surface-<recomputed digest>
        let mut rec_tampered_id = rec_ok.clone();
        rec_tampered_id.id = format!("delivery-surface-{}", d("tampered-id"));
        let tampered_id_val = serde_json::to_value(&rec_tampered_id).unwrap();
        put_attested_admin_artifact(&store, &admin, &rec_tampered_id.id, &tampered_id_val).await;
        // (e6) record stored in NS whose internal `namespace` field is "other-ns"
        let (rec_wrong_ns_body, _, dep_wrong_ns_body) = make_default_delivery_record(
            "other-ns",
            profile_id,
            "serve-wrong-ns-body",
            caps.clone(),
            "proj-wrong-ns-body",
        );
        put_attested_admin_artifact(
            &store,
            &admin,
            &rec_wrong_ns_body.id,
            &serde_json::to_value(&rec_wrong_ns_body).unwrap(),
        )
        .await;

        // Fixture for (f) profile_id_differs: valid record belonging to another profile
        let (rec_other_prof, _, dep_other_prof) = make_default_delivery_record(
            NS,
            "default--hc-other--mcp-bridge",
            "serve-other-prof",
            caps.clone(),
            "proj-other-prof",
        );
        put_attested_admin_artifact(
            &store,
            &admin,
            &rec_other_prof.id,
            &serde_json::to_value(&rec_other_prof).unwrap(),
        )
        .await;

        // Fixture for (g) unreadable selection (corrupt JSON & missing witness) on dedicated profiles
        let prof_absent_sel = "prof-absent-sel";
        let (rec_absent_sel, _, dep_absent_sel) = make_default_delivery_record(
            NS,
            prof_absent_sel,
            "serve-absent-sel",
            caps.clone(),
            "proj-absent-sel",
        );
        put_attested_admin_artifact(
            &store,
            &admin,
            &rec_absent_sel.id,
            &serde_json::to_value(&rec_absent_sel).unwrap(),
        )
        .await;

        let prof_bad_sel = "prof-bad-sel";
        let (rec_bad_sel, _, dep_bad_sel) = make_default_delivery_record(
            NS,
            prof_bad_sel,
            "serve-bad-sel",
            caps.clone(),
            "proj-bad-sel",
        );
        put_attested_admin_artifact(
            &store,
            &admin,
            &rec_bad_sel.id,
            &serde_json::to_value(&rec_bad_sel).unwrap(),
        )
        .await;
        put_delivery_selection(&store, &admin, prof_bad_sel, &rec_bad_sel.id).await;

        let prof_unwitnessed_sel = "prof-unwitnessed-sel";
        let (rec_unwitnessed_sel, _, dep_unwitnessed_sel) = make_default_delivery_record(
            NS,
            prof_unwitnessed_sel,
            "serve-unwitnessed-sel",
            caps.clone(),
            "proj-unwitnessed-sel",
        );
        put_attested_admin_artifact(
            &store,
            &admin,
            &rec_unwitnessed_sel.id,
            &serde_json::to_value(&rec_unwitnessed_sel).unwrap(),
        )
        .await;
        {
            let sel = DeliverySurfaceSelectionV1 {
                id: delivery_surface_selection_id(prof_unwitnessed_sel),
                schema_version: DELIVERY_SURFACE_SELECTION_SCHEMA.into(),
                profile_id: prof_unwitnessed_sel.into(),
                record_id: rec_unwitnessed_sel.id.clone(),
            };
            let mut s = store.session().await.unwrap();
            s.put(&admin, "artifact", &sel.id, ADMIN_ACTOR, &sel)
                .await
                .unwrap();
            s.commit().await.unwrap();
        }

        let prof_wrong_schema_sel = "prof-wrong-schema-sel";
        let (rec_wrong_schema_sel, _, dep_wrong_schema_sel) = make_default_delivery_record(
            NS,
            prof_wrong_schema_sel,
            "serve-wrong-schema-sel",
            caps.clone(),
            "proj-wrong-schema-sel",
        );
        put_attested_admin_artifact(
            &store,
            &admin,
            &rec_wrong_schema_sel.id,
            &serde_json::to_value(&rec_wrong_schema_sel).unwrap(),
        )
        .await;
        let wrong_schema_sel_id = delivery_surface_selection_id(prof_wrong_schema_sel);
        put_attested_admin_artifact(
            &store,
            &admin,
            &wrong_schema_sel_id,
            &json!({"id": wrong_schema_sel_id, "schema_version": "rsia.note.v1"}),
        )
        .await;

        // Inject raw duplicate-key JSON directly in SQLite (valid SQLite JSON that
        // collapses to the exact Admin-attested body under plain serde_json::Value,
        // so only StrictJsonValue catches it) before taking the zero-write snapshot.
        let rec_dup_orig = serde_json::to_string(&rec_dup_key).unwrap();
        let rec_dup_raw = rec_dup_orig.replacen(
            &format!("\"namespace\":\"{NS}\""),
            &format!("\"namespace\":\"{NS}\",\"namespace\":\"{NS}\""),
            1,
        );
        assert_ne!(rec_dup_raw, rec_dup_orig);
        overwrite_sqlite_object_body(&db_path, NS, "artifact", &rec_dup_key.id, &rec_dup_raw);
        let bad_sel_id = delivery_surface_selection_id(prof_bad_sel);
        let bad_sel_orig = serde_json::to_string(&DeliverySurfaceSelectionV1 {
            id: bad_sel_id.clone(),
            schema_version: DELIVERY_SURFACE_SELECTION_SCHEMA.into(),
            profile_id: prof_bad_sel.into(),
            record_id: rec_bad_sel.id.clone(),
        })
        .unwrap();
        let bad_sel_raw = bad_sel_orig.replacen(
            &format!("\"profile_id\":\"{prof_bad_sel}\""),
            &format!("\"profile_id\":\"{prof_bad_sel}\",\"profile_id\":\"{prof_bad_sel}\""),
            1,
        );
        assert_ne!(bad_sel_raw, bad_sel_orig);
        overwrite_sqlite_object_body(&db_path, NS, "artifact", &bad_sel_id, &bad_sel_raw);

        let inv_before = sqlite_audit_count_and_objects_digest(&db_path);
        let snap_before = full_sqlite_export(&db_path);

        // Positive 1: Legacy V1/V2 with zero delivery-surface refs (non-delivery refs ignored) -> Ok(None).
        let legacy_ok = make_delivery_surface_test_profile(
            "legacy-no-selection",
            caps.clone(),
            vec![
                non_delivery_artifact.clone(),
                wrong_kind_delivery_schema.clone(),
            ],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_eq!(
            run_freeze_check(
                &store,
                &admin,
                FreezeProfileHostKind::LegacyV1V2,
                &legacy_ok
            )
            .await
            .unwrap(),
            None
        );
        assert_eq!(
            sqlite_audit_count_and_objects_digest(&db_path),
            inv_before,
            "LegacyV1V2 success path must preserve audit row count and objects-table digest"
        );

        // Positive 2: V3 with valid selected delivery surface where non-compared fields
        // (host_id, model_id, tool_source, mandatory_context_digest) all differ -> Ok(Some(digest_ok)).
        let v3_ok = make_delivery_surface_test_profile(
            profile_id,
            caps.clone(),
            vec![non_delivery_artifact.clone(), dep_ok.clone()],
            "eval-host-other",
            "eval-model-other",
            d("eval-mc-other"),
        );
        assert_eq!(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &v3_ok)
                .await
                .unwrap(),
            Some(digest_ok.clone())
        );
        assert_eq!(
            sqlite_audit_count_and_objects_digest(&db_path),
            inv_before,
            "V3 success path must preserve audit row count and objects-table digest"
        );

        // (a) host_not_v3
        let p_a = make_delivery_surface_test_profile(
            profile_id,
            caps.clone(),
            vec![dep_ok.clone()],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::LegacyV1V2, &p_a).await,
            FormalOperatorRefusal::DeliverySurfaceIncompatible(
                DeliverySurfaceIncompatibleCause::HostNotV3,
            ),
            "host_not_v3",
            "(a) host_not_v3",
        );

        // (b) no_reference (even with non-delivery artifact + wrong-kind ref)
        let p_b = make_delivery_surface_test_profile(
            profile_id,
            caps.clone(),
            vec![
                non_delivery_artifact.clone(),
                wrong_kind_delivery_schema.clone(),
            ],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &p_b).await,
            FormalOperatorRefusal::DeliverySurfaceMissing(DeliverySurfaceMissingCause::NoReference),
            "no_reference",
            "(b) no_reference",
        );

        // (c) multiple_references: two distinct refs and two identical refs
        let p_c_distinct = make_delivery_surface_test_profile(
            profile_id,
            caps.clone(),
            vec![dep_ok.clone(), dep_second.clone()],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &p_c_distinct).await,
            FormalOperatorRefusal::DeliverySurfaceIncompatible(
                DeliverySurfaceIncompatibleCause::MultipleReferences,
            ),
            "multiple_references",
            "(c) multiple_references distinct",
        );
        let p_c_dup = make_delivery_surface_test_profile(
            profile_id,
            caps.clone(),
            vec![dep_ok.clone(), dep_ok.clone()],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &p_c_dup).await,
            FormalOperatorRefusal::DeliverySurfaceIncompatible(
                DeliverySurfaceIncompatibleCause::MultipleReferences,
            ),
            "multiple_references",
            "(c) multiple_references identical",
        );

        // (d) record_absent: missing everywhere and present only in another namespace
        let dep_missing = TypedContentRef {
            kind: "artifact".into(),
            id: format!("delivery-surface-{}", d("does-not-exist")),
            schema_version: DELIVERY_SURFACE_SCHEMA.into(),
            content_digest: d("does-not-exist-body"),
        };
        let p_d_missing = make_delivery_surface_test_profile(
            profile_id,
            caps.clone(),
            vec![dep_missing],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &p_d_missing).await,
            FormalOperatorRefusal::DeliverySurfaceMissing(
                DeliverySurfaceMissingCause::RecordAbsent,
            ),
            "record_absent",
            "(d) record_absent missing",
        );
        let p_d_other_ns = make_delivery_surface_test_profile(
            profile_id,
            caps.clone(),
            vec![dep_other_ns],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &p_d_other_ns).await,
            FormalOperatorRefusal::DeliverySurfaceMissing(
                DeliverySurfaceMissingCause::RecordAbsent,
            ),
            "record_absent",
            "(d) record_absent other namespace",
        );

        // (e) record_unreadable: all invalid stored-object variants
        let unreadable_cases = vec![
            (
                "(e1) wrong schema / non-delivery-surface JSON",
                profile_id,
                TypedContentRef {
                    kind: "artifact".into(),
                    id: wrong_schema_id,
                    schema_version: DELIVERY_SURFACE_SCHEMA.into(),
                    content_digest: fingerprint(&wrong_schema_val).unwrap(),
                },
            ),
            ("(e2) duplicate JSON keys", prof_dup_rec, dep_dup_key),
            (
                "(e3) unknown field",
                profile_id,
                TypedContentRef {
                    kind: "artifact".into(),
                    id: unknown_field_id,
                    schema_version: DELIVERY_SURFACE_SCHEMA.into(),
                    content_digest: fingerprint(&unknown_val).unwrap(),
                },
            ),
            (
                "(e4) missing admin content witness",
                profile_id,
                dep_unwitnessed,
            ),
            (
                "(e5) id mismatch vs recomputed digest",
                profile_id,
                TypedContentRef {
                    kind: "artifact".into(),
                    id: rec_tampered_id.id.clone(),
                    schema_version: DELIVERY_SURFACE_SCHEMA.into(),
                    content_digest: fingerprint(&tampered_id_val).unwrap(),
                },
            ),
            (
                "(e6) record namespace != ctx.namespace",
                profile_id,
                dep_wrong_ns_body,
            ),
            (
                "(e7) content_digest mismatch",
                profile_id,
                TypedContentRef {
                    kind: "artifact".into(),
                    id: rec_ok.id.clone(),
                    schema_version: DELIVERY_SURFACE_SCHEMA.into(),
                    content_digest: d("wrong-content-digest"),
                },
            ),
        ];
        for (label, target_profile_id, dep) in unreadable_cases {
            let p_e = make_delivery_surface_test_profile(
                target_profile_id,
                caps.clone(),
                vec![dep],
                "eval-host",
                "eval-model",
                d("eval-mc"),
            );
            assert_freeze_refusal(
                run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &p_e).await,
                FormalOperatorRefusal::DeliverySurfaceMissing(
                    DeliverySurfaceMissingCause::RecordUnreadable,
                ),
                "record_unreadable",
                label,
            );
        }

        // (f) profile_id_differs
        let p_f = make_delivery_surface_test_profile(
            profile_id,
            caps.clone(),
            vec![dep_other_prof],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &p_f).await,
            FormalOperatorRefusal::DeliverySurfaceNotCurrent(
                DeliverySurfaceNotCurrentCause::ProfileIdDiffers,
            ),
            "profile_id_differs",
            "(f) profile_id_differs",
        );

        // (g) not_selected: wrong target, missing selection, corrupt selection, unwitnessed selection
        let p_g_stale = make_delivery_surface_test_profile(
            profile_id,
            caps.clone(),
            vec![dep_second],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &p_g_stale).await,
            FormalOperatorRefusal::DeliverySurfaceNotCurrent(
                DeliverySurfaceNotCurrentCause::NotSelected,
            ),
            "not_selected",
            "(g1) not_selected points elsewhere",
        );
        let p_g_absent = make_delivery_surface_test_profile(
            prof_absent_sel,
            caps.clone(),
            vec![dep_absent_sel],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &p_g_absent).await,
            FormalOperatorRefusal::DeliverySurfaceNotCurrent(
                DeliverySurfaceNotCurrentCause::NotSelected,
            ),
            "not_selected",
            "(g2) not_selected selection absent",
        );
        let p_g_corrupt = make_delivery_surface_test_profile(
            prof_bad_sel,
            caps.clone(),
            vec![dep_bad_sel],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &p_g_corrupt).await,
            FormalOperatorRefusal::DeliverySurfaceNotCurrent(
                DeliverySurfaceNotCurrentCause::NotSelected,
            ),
            "not_selected",
            "(g3) not_selected selection unreadable",
        );
        let p_g_unwitnessed = make_delivery_surface_test_profile(
            prof_unwitnessed_sel,
            caps.clone(),
            vec![dep_unwitnessed_sel],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &p_g_unwitnessed).await,
            FormalOperatorRefusal::DeliverySurfaceNotCurrent(
                DeliverySurfaceNotCurrentCause::NotSelected,
            ),
            "not_selected",
            "(g4) not_selected selection unwitnessed",
        );
        let p_g_wrong_schema = make_delivery_surface_test_profile(
            prof_wrong_schema_sel,
            caps.clone(),
            vec![dep_wrong_schema_sel],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &p_g_wrong_schema).await,
            FormalOperatorRefusal::DeliverySurfaceNotCurrent(
                DeliverySurfaceNotCurrentCause::NotSelected,
            ),
            "not_selected",
            "(g5) not_selected selection wrong schema",
        );

        // (h) capabilities_differ: available differs and granted differs
        let mut caps_diff_avail = caps.clone();
        caps_diff_avail.available.insert("net_fetch".into());
        let p_h_avail = make_delivery_surface_test_profile(
            profile_id,
            caps_diff_avail,
            vec![dep_ok.clone()],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &p_h_avail).await,
            FormalOperatorRefusal::DeliverySurfaceIncompatible(
                DeliverySurfaceIncompatibleCause::CapabilitiesDiffer,
            ),
            "capabilities_differ",
            "(h1) capabilities_differ available",
        );
        let mut caps_diff_granted = caps.clone();
        caps_diff_granted.granted.insert("shell".into());
        let p_h_granted = make_delivery_surface_test_profile(
            profile_id,
            caps_diff_granted,
            vec![dep_ok],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &p_h_granted).await,
            FormalOperatorRefusal::DeliverySurfaceIncompatible(
                DeliverySurfaceIncompatibleCause::CapabilitiesDiffer,
            ),
            "capabilities_differ",
            "(h2) capabilities_differ granted",
        );

        assert_eq!(
            sqlite_audit_count_and_objects_digest(&db_path),
            inv_before,
            "all FreezeProfile delivery-surface successes and refusals must preserve audit row count and objects-table digest"
        );
        assert_eq!(
            full_sqlite_export(&db_path),
            snap_before,
            "all FreezeProfile delivery-surface successes and refusals must perform zero writes"
        );
        store.close().await;
    }

    #[tokio::test]
    async fn freeze_profile_delivery_surface_adjacent_order_precedence() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("uv42-order.sqlite3");
        let store = Store::open(&db_path).await.unwrap();
        let admin = ctx(Role::Admin, ADMIN_ACTOR);
        let profile_id = "default--order--mcp-bridge";

        let caps = HostCapabilities {
            available: BTreeSet::from(["fs_read".into(), "shell".into()]),
            granted: BTreeSet::from(["fs_read".into()]),
        };
        let mut other_caps = caps.clone();
        other_caps.granted.insert("shell".into());

        let (rec_selected, _, _dep_selected) = make_default_delivery_record(
            NS,
            profile_id,
            "serve-selected",
            caps.clone(),
            "proj-sel",
        );
        put_attested_admin_artifact(
            &store,
            &admin,
            &rec_selected.id,
            &serde_json::to_value(&rec_selected).unwrap(),
        )
        .await;
        put_delivery_selection(&store, &admin, profile_id, &rec_selected.id).await;

        let (rec_unselected_bad_caps, _, dep_unselected_bad_caps) = make_default_delivery_record(
            NS,
            profile_id,
            "serve-unselected",
            other_caps.clone(),
            "proj-unsel",
        );
        put_attested_admin_artifact(
            &store,
            &admin,
            &rec_unselected_bad_caps.id,
            &serde_json::to_value(&rec_unselected_bad_caps).unwrap(),
        )
        .await;

        let (rec_other_prof, _, dep_other_prof) = make_default_delivery_record(
            NS,
            "default--other--mcp-bridge",
            "serve-other",
            other_caps.clone(),
            "proj-other-prof",
        );
        put_attested_admin_artifact(
            &store,
            &admin,
            &rec_other_prof.id,
            &serde_json::to_value(&rec_other_prof).unwrap(),
        )
        .await;

        let dep_absent_1 = TypedContentRef {
            kind: "artifact".into(),
            id: format!("delivery-surface-{}", d("absent-1")),
            schema_version: DELIVERY_SURFACE_SCHEMA.into(),
            content_digest: d("absent-1-body"),
        };
        let dep_absent_2 = TypedContentRef {
            kind: "artifact".into(),
            id: format!("delivery-surface-{}", d("absent-2")),
            schema_version: DELIVERY_SURFACE_SCHEMA.into(),
            content_digest: d("absent-2-body"),
        };

        let inv_before = sqlite_audit_count_and_objects_digest(&db_path);
        let snap_before = full_sqlite_export(&db_path);

        // (a) before (c): non-V3 + two delivery-surface refs -> host_not_v3 (NOT multiple_references).
        let p_ac = make_delivery_surface_test_profile(
            profile_id,
            caps.clone(),
            vec![dep_absent_1.clone(), dep_absent_2.clone()],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::LegacyV1V2, &p_ac).await,
            FormalOperatorRefusal::DeliverySurfaceIncompatible(
                DeliverySurfaceIncompatibleCause::HostNotV3,
            ),
            "host_not_v3",
            "(a)+(c) host_not_v3 beats multiple_references",
        );

        // (a) before (d): non-V3 + one absent delivery-surface ref -> host_not_v3 (NOT record_absent).
        let p_ad = make_delivery_surface_test_profile(
            profile_id,
            caps.clone(),
            vec![dep_absent_1.clone()],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::LegacyV1V2, &p_ad).await,
            FormalOperatorRefusal::DeliverySurfaceIncompatible(
                DeliverySurfaceIncompatibleCause::HostNotV3,
            ),
            "host_not_v3",
            "(a)+(d) host_not_v3 beats record_absent",
        );

        // (c) before (d): V3 + two absent refs (distinct and identical) -> multiple_references (NOT record_absent).
        let p_cd_distinct = make_delivery_surface_test_profile(
            profile_id,
            caps.clone(),
            vec![dep_absent_1.clone(), dep_absent_2],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &p_cd_distinct).await,
            FormalOperatorRefusal::DeliverySurfaceIncompatible(
                DeliverySurfaceIncompatibleCause::MultipleReferences,
            ),
            "multiple_references",
            "(c)+(d) multiple_references distinct beats record_absent",
        );
        let p_cd_dup = make_delivery_surface_test_profile(
            profile_id,
            caps.clone(),
            vec![dep_absent_1.clone(), dep_absent_1.clone()],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &p_cd_dup).await,
            FormalOperatorRefusal::DeliverySurfaceIncompatible(
                DeliverySurfaceIncompatibleCause::MultipleReferences,
            ),
            "multiple_references",
            "(c)+(d) multiple_references identical beats record_absent",
        );

        // (d) before (g): V3 + absent record on profile with no selection -> record_absent (NOT not_selected).
        let p_dg = make_delivery_surface_test_profile(
            "prof-without-selection",
            caps.clone(),
            vec![dep_absent_1],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &p_dg).await,
            FormalOperatorRefusal::DeliverySurfaceMissing(
                DeliverySurfaceMissingCause::RecordAbsent,
            ),
            "record_absent",
            "(d)+(g) record_absent beats not_selected",
        );

        // (e) before (f): stored record belongs to another profile AND dep.content_digest is wrong -> record_unreadable (NOT profile_id_differs).
        let mut dep_other_prof_bad_digest = dep_other_prof.clone();
        dep_other_prof_bad_digest.content_digest = d("bad-digest-for-other-prof");
        let p_ef = make_delivery_surface_test_profile(
            profile_id,
            caps.clone(),
            vec![dep_other_prof_bad_digest],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &p_ef).await,
            FormalOperatorRefusal::DeliverySurfaceMissing(
                DeliverySurfaceMissingCause::RecordUnreadable,
            ),
            "record_unreadable",
            "(e)+(f) record_unreadable beats profile_id_differs",
        );

        // (f) before (g): valid record belongs to another profile AND current profile has no selection -> profile_id_differs (NOT not_selected).
        let p_fg = make_delivery_surface_test_profile(
            "prof-without-selection",
            caps.clone(),
            vec![dep_other_prof],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &p_fg).await,
            FormalOperatorRefusal::DeliverySurfaceNotCurrent(
                DeliverySurfaceNotCurrentCause::ProfileIdDiffers,
            ),
            "profile_id_differs",
            "(f)+(g) profile_id_differs beats not_selected",
        );

        // (g) before (h): valid record for profile_id is NOT selected AND has different host_capabilities -> not_selected (NOT capabilities_differ).
        let p_gh = make_delivery_surface_test_profile(
            profile_id,
            caps,
            vec![dep_unselected_bad_caps],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &p_gh).await,
            FormalOperatorRefusal::DeliverySurfaceNotCurrent(
                DeliverySurfaceNotCurrentCause::NotSelected,
            ),
            "not_selected",
            "(g)+(h) not_selected beats capabilities_differ",
        );

        assert_eq!(
            sqlite_audit_count_and_objects_digest(&db_path),
            inv_before,
            "all adjacent-order refusals must preserve audit row count and objects-table digest"
        );
        assert_eq!(
            full_sqlite_export(&db_path),
            snap_before,
            "all adjacent-order refusals must perform zero writes"
        );
        store.close().await;
    }

    #[test]
    fn freeze_profile_replay_succeeds_without_rechecking_changed_delivery_surface() {
        if std::env::var_os(CHILD_ENV).is_none() {
            let workspace_dir = TempDir::new().unwrap();
            let workspace = std::fs::canonicalize(workspace_dir.path()).unwrap();
            #[cfg(unix)]
            std::fs::set_permissions(&workspace, std::fs::Permissions::from_mode(0o700)).unwrap();
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "delivery_surface::tests::freeze_profile_replay_succeeds_without_rechecking_changed_delivery_surface",
                    "--nocapture",
                ])
                .current_dir(&workspace)
                .env(CHILD_ENV, "1")
                .env(V3_SERVING_KEY, V3_SERVING_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "v3 replay child test failed:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(freeze_profile_replay_child_body());
    }

    async fn freeze_profile_replay_child_body() {
        let serving_workspace = std::fs::canonicalize(std::env::current_dir().unwrap()).unwrap();
        let serving_code = hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap());
        #[cfg(unix)]
        let current_uid = std::fs::metadata(&serving_workspace).unwrap().uid();
        #[cfg(not(unix))]
        let current_uid = 13_004u32;

        let dir = TempDir::new().unwrap();
        let db_path = serving_workspace.join("uv42-replay.sqlite3");
        let admin = ctx(Role::Admin, ADMIN_ACTOR);
        let profile_id = "default--v3-replay--mcp-bridge";

        let worker_uid = current_uid;
        let grader_uid = current_uid.saturating_add(101);
        let host_uid = current_uid.saturating_add(102);
        let admin_uid = current_uid.saturating_add(103);
        let (host, set) = make_v3_formal_host_and_principals(
            profile_id,
            dir.path(),
            &serving_workspace,
            &serving_code,
            TestRoleUids {
                grader: grader_uid,
                host: host_uid,
                admin: admin_uid,
                worker: worker_uid,
            },
            &d("v3-replay-grader"),
        );
        assert_eq!(
            FreezeProfileHostKind::from_host(&host),
            FreezeProfileHostKind::V3
        );
        let admin_peer =
            crate::executor::ObservedPeerIdentity::for_test(admin_uid, 100, Some(44_001));
        let authority =
            test_socket_authority::SocketAuthoritySession::new(host.clone(), set).unwrap();
        authority
            .send(
                &db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                FormalOperatorCommand::Bootstrap,
            )
            .await
            .unwrap();

        let protocol_id = evo_core::model_protocol::ModelProtocolId::ChatCompletionsNonstreamV1;
        let sampling_profile = evo_core::model_protocol::SamplingProfileId::TemperatureZeroV1;
        let provider =
            RegisteredExternalProviderV3::from_configuration(RegisteredExternalProviderV2 {
                id: "provider-v3-replay".into(),
                schema_version: PROVIDER_CURRENT_SCHEMA.into(),
                namespace: NS.into(),
                host_registration_id: host.id.clone(),
                endpoint: "https://provider.fixture.invalid/v1/chat/completions".into(),
                provider_model: "eval-v3-model".into(),
                model_digest: hash(b"eval-v3-model"),
                transport_code_digest: hash(include_bytes!("bounded_chat.rs")),
                credential_environment_key: "RSIA_V3_REPLAY_PROVIDER_CRED".into(),
                credential_principal: host.host_principal.clone(),
                currency: "USD".into(),
                pricing_version: "pricing-v3-replay".into(),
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
                &db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                FormalOperatorCommand::RegisterProviderSource {
                    provider: Box::new(provider.clone()),
                },
            )
            .await
            .unwrap();

        let meter = RegisteredResourceInstrumentation {
            id: "meter-v3-replay".into(),
            schema_version: METER_SCHEMA.into(),
            namespace: NS.into(),
            host_registration_id: host.id.clone(),
            endpoint: "https://meter.fixture.invalid/v1/episodes".into(),
            credential_environment_key: "RSIA_V3_REPLAY_METER_CRED".into(),
            credential_principal: d("v3-replay-meter-cred"),
            instrumentation_code_digest: d("v3-replay-meter-code"),
            authorized_by: ADMIN_ACTOR.into(),
        };
        authority
            .send(
                &db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                FormalOperatorCommand::RegisterMeter {
                    meter: Box::new(meter.clone()),
                },
            )
            .await
            .unwrap();

        let v3_snap = host.serving().unwrap().snapshot.clone();
        let eval_env_digest = v3_snap.environment_digest(&host.capabilities).unwrap();

        // Write delivery surface d1 and select it.
        let (rec1, digest1, dep1) = make_test_delivery_record(TestDeliveryRecordSpec {
            namespace: NS,
            profile_id,
            host_id: "serve-replay-host",
            model_id: "serve-replay-model",
            mandatory_context_digest: d("serve-replay-mc"),
            tool_source: sample_http_tool_source(),
            capabilities: host.capabilities.clone(),
            projection_label: "replay-proj-1",
        });
        let (rec2, digest2, dep2) = make_test_delivery_record(TestDeliveryRecordSpec {
            namespace: NS,
            profile_id,
            host_id: "serve-replay-host",
            model_id: "serve-replay-model",
            mandatory_context_digest: d("serve-replay-mc"),
            tool_source: sample_http_tool_source(),
            capabilities: host.capabilities.clone(),
            projection_label: "replay-proj-2",
        });
        let (rec3, digest3, _dep3) = make_test_delivery_record(TestDeliveryRecordSpec {
            namespace: NS,
            profile_id,
            host_id: "serve-replay-host",
            model_id: "serve-replay-model",
            mandatory_context_digest: d("serve-replay-mc"),
            tool_source: sample_http_tool_source(),
            capabilities: host.capabilities.clone(),
            projection_label: "replay-proj-3",
        });
        assert_ne!(digest1, digest2);
        assert_ne!(digest2, digest3);

        let mut frozen_v1 = FrozenCompilerProfileV2 {
            id: String::new(),
            schema_version: crate::formal_authority::PROFILE_SCHEMA_V2.into(),
            namespace: NS.into(),
            profile_id: profile_id.into(),
            version: 1,
            host_registration_id: host.id.clone(),
            provider_registration_id: provider.id.clone(),
            resource_instrumentation_id: Some(meter.id.clone()),
            system_snapshot: v3_snap.clone(),
            capabilities: host.capabilities.clone(),
            environment_digest: eval_env_digest.clone(),
            baseline_skill: SkillSnapshot::empty(),
            baseline_strategy: Strategy::default(),
            dependencies: vec![dep1],
            purpose: Purpose::Development,
            application_order: vec!["mandatory_context".into(), "skill".into(), "task".into()],
            authorized_by: ADMIN_ACTOR.into(),
        };
        frozen_v1.id = frozen_v1.recompute_id().unwrap();
        let loaded_v1: LoadedFrozenCompilerProfile = frozen_v1.clone().into();

        {
            let store = Store::open(&db_path).await.unwrap();
            put_attested_admin_artifact(
                &store,
                &admin,
                &rec1.id,
                &serde_json::to_value(&rec1).unwrap(),
            )
            .await;
            put_delivery_selection(&store, &admin, profile_id, &rec1.id).await;
            assert_eq!(
                run_freeze_check(
                    &store,
                    &admin,
                    FreezeProfileHostKind::from_host(&host),
                    &loaded_v1
                )
                .await
                .unwrap(),
                Some(digest1)
            );
            store.close().await;
        }

        // Freeze v1 over the real formal socket.
        authority
            .send(
                &db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                FormalOperatorCommand::FreezeProfileComplete {
                    profile: Box::new(frozen_v1.clone()),
                },
            )
            .await
            .unwrap();

        // Advance delivery-current-<profile_id> to d2 so step (3) would now reject v1.
        let mut frozen_v2 = frozen_v1.clone();
        frozen_v2.version = 2;
        frozen_v2.dependencies = vec![dep2];
        frozen_v2.id = frozen_v2.recompute_id().unwrap();
        let loaded_v2: LoadedFrozenCompilerProfile = frozen_v2.clone().into();

        {
            let store = Store::open(&db_path).await.unwrap();
            put_attested_admin_artifact(
                &store,
                &admin,
                &rec2.id,
                &serde_json::to_value(&rec2).unwrap(),
            )
            .await;
            put_delivery_selection(&store, &admin, profile_id, &rec2.id).await;
            assert_freeze_refusal(
                run_freeze_check(
                    &store,
                    &admin,
                    FreezeProfileHostKind::from_host(&host),
                    &loaded_v1,
                )
                .await,
                FormalOperatorRefusal::DeliverySurfaceNotCurrent(
                    DeliverySurfaceNotCurrentCause::NotSelected,
                ),
                "not_selected",
                "step (3) rejects v1 once delivery-current moves to d2",
            );
            assert_eq!(
                run_freeze_check(
                    &store,
                    &admin,
                    FreezeProfileHostKind::from_host(&host),
                    &loaded_v2
                )
                .await
                .unwrap(),
                Some(digest2)
            );
            store.close().await;
        }

        // Step (2) replay of v1 must still succeed with zero writes without re-running step (3).
        let snap_after_d2 = full_sqlite_export(&db_path);
        let replay_v1 = authority
            .send(
                &db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                FormalOperatorCommand::FreezeProfileComplete {
                    profile: Box::new(frozen_v1.clone()),
                },
            )
            .await
            .unwrap();
        assert_eq!(replay_v1, Value::Null);
        assert_eq!(
            full_sqlite_export(&db_path),
            snap_after_d2,
            "v1 FreezeProfile replay after delivery-surface change must perform zero writes"
        );

        // Append v2 citing d2, then advance delivery-current to d3 so step (3) would reject both v1 and v2.
        authority
            .send(
                &db_path,
                admin_peer.clone(),
                ADMIN_SECRET,
                FormalOperatorCommand::FreezeProfileComplete {
                    profile: Box::new(frozen_v2.clone()),
                },
            )
            .await
            .unwrap();

        {
            let store = Store::open(&db_path).await.unwrap();
            put_attested_admin_artifact(
                &store,
                &admin,
                &rec3.id,
                &serde_json::to_value(&rec3).unwrap(),
            )
            .await;
            put_delivery_selection(&store, &admin, profile_id, &rec3.id).await;
            assert_freeze_refusal(
                run_freeze_check(
                    &store,
                    &admin,
                    FreezeProfileHostKind::from_host(&host),
                    &loaded_v1,
                )
                .await,
                FormalOperatorRefusal::DeliverySurfaceNotCurrent(
                    DeliverySurfaceNotCurrentCause::NotSelected,
                ),
                "not_selected",
                "step (3) rejects historical v1 once delivery-current moves to d3",
            );
            assert_freeze_refusal(
                run_freeze_check(
                    &store,
                    &admin,
                    FreezeProfileHostKind::from_host(&host),
                    &loaded_v2,
                )
                .await,
                FormalOperatorRefusal::DeliverySurfaceNotCurrent(
                    DeliverySurfaceNotCurrentCause::NotSelected,
                ),
                "not_selected",
                "step (3) rejects latest v2 once delivery-current moves to d3",
            );
            store.close().await;
        }

        // Both historical v1 and latest v2 replays must succeed with zero writes.
        let snap_after_d3 = full_sqlite_export(&db_path);
        for (label, prof) in [("historical v1", frozen_v1), ("latest v2", frozen_v2)] {
            let resp = authority
                .send(
                    &db_path,
                    admin_peer.clone(),
                    ADMIN_SECRET,
                    FormalOperatorCommand::FreezeProfileComplete {
                        profile: Box::new(prof),
                    },
                )
                .await
                .unwrap();
            assert_eq!(resp, Value::Null, "{label} replay response");
            assert_eq!(
                full_sqlite_export(&db_path),
                snap_after_d3,
                "{label} replay must perform zero writes"
            );
        }
    }

    #[tokio::test]
    async fn freeze_profile_delivery_surface_rejects_valid_record_stored_under_alias_id() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("uv42-alias-id.sqlite3");
        let store = Store::open(&db_path).await.unwrap();
        let admin = ctx(Role::Admin, ADMIN_ACTOR);
        let profile_id = "default--hc-a--mcp-bridge";
        let caps = HostCapabilities {
            available: BTreeSet::from(["fs_read".into(), "shell".into()]),
            granted: BTreeSet::from(["fs_read".into()]),
        };

        let (rec_real, _digest_real, dep_real) =
            make_default_delivery_record(NS, profile_id, "serve-host", caps.clone(), "proj-real");
        let rec_real_val = serde_json::to_value(&rec_real).unwrap();
        put_attested_admin_artifact(&store, &admin, &rec_real.id, &rec_real_val).await;
        put_delivery_selection(&store, &admin, profile_id, &rec_real.id).await;

        // Store the exact valid DeliverySurfaceRecordV1 JSON under a distinct
        // objects.id alias key with a matching Admin content witness on that
        // alias key. Every other step (d), witness, StrictJsonValue,
        // validate(), content_digest, (f) profile_id, (g) selection.record_id,
        // and (h) host_capabilities passes, isolating step (e)'s
        // `record.id != dep.id` guard.
        let alias_id = format!("delivery-surface-{}", d("alias-storage-key"));
        assert_ne!(alias_id, rec_real.id);
        {
            let mut s = store.session().await.unwrap();
            let placeholder = json!({
                "id": alias_id,
                "schema_version": "rsia.note.v1",
            });
            s.put(&admin, "artifact", &alias_id, admin.actor(), &placeholder)
                .await
                .unwrap();
            attest_content(&mut s, &admin, "artifact", &alias_id, &rec_real_val)
                .await
                .unwrap();
            s.commit().await.unwrap();
        }
        store.close().await;

        let alias_body = serde_json::to_string(&rec_real_val).unwrap();
        let script = r#"
import sqlite3, sys
db, ns, kind, oid, body = sys.argv[1:6]
con = sqlite3.connect(db)
con.execute("PRAGMA ignore_check_constraints = ON")
cur = con.execute("UPDATE objects SET body=? WHERE namespace=? AND kind=? AND id=?", (body, ns, kind, oid))
assert cur.rowcount == 1, f"expected 1 updated row, got {cur.rowcount}"
con.commit()
con.close()
"#;
        let out = Command::new("python3")
            .args([
                "-B",
                "-c",
                script,
                db_path.to_str().unwrap(),
                NS,
                "artifact",
                &alias_id,
                &alias_body,
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "sqlite alias-id overwrite failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let dep_alias = TypedContentRef {
            kind: "artifact".into(),
            id: alias_id,
            schema_version: DELIVERY_SURFACE_SCHEMA.into(),
            content_digest: dep_real.content_digest,
        };
        let profile_alias = make_delivery_surface_test_profile(
            profile_id,
            caps,
            vec![dep_alias],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );

        let before = full_sqlite_export(&db_path);
        let store = Store::open(&db_path).await.unwrap();
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &profile_alias).await,
            FormalOperatorRefusal::DeliverySurfaceMissing(
                DeliverySurfaceMissingCause::RecordUnreadable,
            ),
            "record_unreadable",
            "(e) valid record stored under alias objects.id must be rejected",
        );
        store.close().await;
        assert_eq!(
            full_sqlite_export(&db_path),
            before,
            "alias-id refusal must perform zero writes"
        );
    }

    #[tokio::test]
    async fn freeze_profile_delivery_surface_rejects_duplicate_capability_array_entries() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("uv42-noncanon-dup.sqlite3");
        let store = Store::open(&db_path).await.unwrap();
        let admin = ctx(Role::Admin, ADMIN_ACTOR);
        let profile_id = "default--noncanon-dup--mcp-bridge";
        let caps = HostCapabilities {
            available: BTreeSet::from(["fs_read".into(), "shell".into()]),
            granted: BTreeSet::from(["fs_read".into()]),
        };

        // Build a valid canonical record whose `id` is derived from deduplicated
        // BTreeSet capabilities, then store a non-canonical JSON body with a
        // duplicate array entry (`["fs_read", "fs_read", "shell"]`), Admin
        // witness on that stored body, matching selection, and dep.content_digest
        // equal to the stored raw JSON's fingerprint.
        let (rec_canon, _, _) =
            make_default_delivery_record(NS, profile_id, "serve-host", caps.clone(), "proj-dup");
        let mut dup_val = serde_json::to_value(&rec_canon).unwrap();
        dup_val["host_capabilities"]["available"] = json!(["fs_read", "fs_read", "shell"]);
        put_attested_admin_artifact(&store, &admin, &rec_canon.id, &dup_val).await;
        put_delivery_selection(&store, &admin, profile_id, &rec_canon.id).await;

        let dep_dup = TypedContentRef {
            kind: "artifact".into(),
            id: rec_canon.id.clone(),
            schema_version: DELIVERY_SURFACE_SCHEMA.into(),
            content_digest: fingerprint(&dup_val).unwrap(),
        };
        let profile = make_delivery_surface_test_profile(
            profile_id,
            caps,
            vec![dep_dup],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );

        let inv_before = sqlite_audit_count_and_objects_digest(&db_path);
        let snap_before = full_sqlite_export(&db_path);
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &profile).await,
            FormalOperatorRefusal::DeliverySurfaceMissing(
                DeliverySurfaceMissingCause::RecordUnreadable,
            ),
            "record_unreadable",
            "(e) duplicate capability array items must be rejected as non-canonical",
        );
        assert_eq!(
            sqlite_audit_count_and_objects_digest(&db_path),
            inv_before,
            "duplicate-array refusal must preserve audit row count and objects-table digest"
        );
        assert_eq!(
            full_sqlite_export(&db_path),
            snap_before,
            "duplicate-array refusal must perform zero writes"
        );
        store.close().await;
    }

    #[tokio::test]
    async fn freeze_profile_delivery_surface_rejects_unsorted_capability_array_entries() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("uv42-noncanon-order.sqlite3");
        let store = Store::open(&db_path).await.unwrap();
        let admin = ctx(Role::Admin, ADMIN_ACTOR);
        let profile_id = "default--noncanon-order--mcp-bridge";
        let caps = HostCapabilities {
            available: BTreeSet::from(["fs_read".into(), "shell".into()]),
            granted: BTreeSet::from(["fs_read".into()]),
        };

        let (rec_canon, _, _) =
            make_default_delivery_record(NS, profile_id, "serve-host", caps.clone(), "proj-order");
        let mut unsorted_val = serde_json::to_value(&rec_canon).unwrap();
        unsorted_val["host_capabilities"]["available"] = json!(["shell", "fs_read"]);
        put_attested_admin_artifact(&store, &admin, &rec_canon.id, &unsorted_val).await;
        put_delivery_selection(&store, &admin, profile_id, &rec_canon.id).await;

        let dep_unsorted = TypedContentRef {
            kind: "artifact".into(),
            id: rec_canon.id.clone(),
            schema_version: DELIVERY_SURFACE_SCHEMA.into(),
            content_digest: fingerprint(&unsorted_val).unwrap(),
        };
        let profile = make_delivery_surface_test_profile(
            profile_id,
            caps,
            vec![dep_unsorted],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );

        let inv_before = sqlite_audit_count_and_objects_digest(&db_path);
        let snap_before = full_sqlite_export(&db_path);
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &profile).await,
            FormalOperatorRefusal::DeliverySurfaceMissing(
                DeliverySurfaceMissingCause::RecordUnreadable,
            ),
            "record_unreadable",
            "(e) out-of-order capability array items must be rejected as non-canonical",
        );
        assert_eq!(
            sqlite_audit_count_and_objects_digest(&db_path),
            inv_before,
            "unsorted-array refusal must preserve audit row count and objects-table digest"
        );
        assert_eq!(
            full_sqlite_export(&db_path),
            snap_before,
            "unsorted-array refusal must perform zero writes"
        );
        store.close().await;
    }

    #[tokio::test]
    async fn freeze_profile_delivery_surface_rejects_selection_for_other_profile_id() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("uv42-sel-other-profile.sqlite3");
        let admin = ctx(Role::Admin, ADMIN_ACTOR);
        let profile_id = "default--sel-target--mcp-bridge";
        let other_profile_id = "default--sel-foreign--mcp-bridge";
        let caps = HostCapabilities {
            available: BTreeSet::from(["fs_read".into(), "shell".into()]),
            granted: BTreeSet::from(["fs_read".into()]),
        };

        let (rec_ok, _, dep_ok) = make_default_delivery_record(
            NS,
            profile_id,
            "serve-host",
            caps.clone(),
            "proj-sel-other",
        );
        {
            let store = Store::open(&db_path).await.unwrap();
            put_attested_admin_artifact(
                &store,
                &admin,
                &rec_ok.id,
                &serde_json::to_value(&rec_ok).unwrap(),
            )
            .await;
            store.close().await;
        }

        // Store a self-valid selection belonging to `other_profile_id` (so
        // `selection.validate_self()` passes and `selection.record_id == rec_ok.id`)
        // under `delivery-current-<profile_id>` with a valid Admin content witness.
        let selection_storage_id = delivery_surface_selection_id(profile_id);
        let foreign_selection = json!({
            "id": delivery_surface_selection_id(other_profile_id),
            "schema_version": DELIVERY_SURFACE_SELECTION_SCHEMA,
            "profile_id": other_profile_id,
            "record_id": rec_ok.id,
        });
        put_attested_admin_artifact_bypassing_id_check(
            &db_path,
            &admin,
            &selection_storage_id,
            &foreign_selection,
        )
        .await;

        let profile = make_delivery_surface_test_profile(
            profile_id,
            caps,
            vec![dep_ok],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );

        let inv_before = sqlite_audit_count_and_objects_digest(&db_path);
        let snap_before = full_sqlite_export(&db_path);
        let store = Store::open(&db_path).await.unwrap();
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &profile).await,
            FormalOperatorRefusal::DeliverySurfaceNotCurrent(
                DeliverySurfaceNotCurrentCause::NotSelected,
            ),
            "not_selected",
            "(g) selection whose profile_id belongs to another profile must be rejected",
        );
        store.close().await;
        assert_eq!(
            sqlite_audit_count_and_objects_digest(&db_path),
            inv_before,
            "selection profile_id mismatch refusal must preserve audit row count and objects-table digest"
        );
        assert_eq!(
            full_sqlite_export(&db_path),
            snap_before,
            "selection profile_id mismatch refusal must perform zero writes"
        );
    }

    #[tokio::test]
    async fn freeze_profile_delivery_surface_rejects_selection_with_mismatched_id_field() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("uv42-sel-bad-id.sqlite3");
        let admin = ctx(Role::Admin, ADMIN_ACTOR);
        let profile_id = "default--sel-id-target--mcp-bridge";
        let caps = HostCapabilities {
            available: BTreeSet::from(["fs_read".into(), "shell".into()]),
            granted: BTreeSet::from(["fs_read".into()]),
        };

        let (rec_ok, _, dep_ok) = make_default_delivery_record(
            NS,
            profile_id,
            "serve-host",
            caps.clone(),
            "proj-sel-bad-id",
        );
        {
            let store = Store::open(&db_path).await.unwrap();
            put_attested_admin_artifact(
                &store,
                &admin,
                &rec_ok.id,
                &serde_json::to_value(&rec_ok).unwrap(),
            )
            .await;
            store.close().await;
        }

        // Store an Admin-attested selection whose `profile_id` and `record_id`
        // both match, but whose `id` field is not `delivery-current-<profile_id>`.
        let selection_storage_id = delivery_surface_selection_id(profile_id);
        let bad_id_selection = json!({
            "id": "delivery-current-wrong-id",
            "schema_version": DELIVERY_SURFACE_SELECTION_SCHEMA,
            "profile_id": profile_id,
            "record_id": rec_ok.id,
        });
        put_attested_admin_artifact_bypassing_id_check(
            &db_path,
            &admin,
            &selection_storage_id,
            &bad_id_selection,
        )
        .await;

        let profile = make_delivery_surface_test_profile(
            profile_id,
            caps,
            vec![dep_ok],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );

        let inv_before = sqlite_audit_count_and_objects_digest(&db_path);
        let snap_before = full_sqlite_export(&db_path);
        let store = Store::open(&db_path).await.unwrap();
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &profile).await,
            FormalOperatorRefusal::DeliverySurfaceNotCurrent(
                DeliverySurfaceNotCurrentCause::NotSelected,
            ),
            "not_selected",
            "(g) selection whose id != delivery-current-<profile_id> must be rejected",
        );
        store.close().await;
        assert_eq!(
            sqlite_audit_count_and_objects_digest(&db_path),
            inv_before,
            "selection id mismatch refusal must preserve audit row count and objects-table digest"
        );
        assert_eq!(
            full_sqlite_export(&db_path),
            snap_before,
            "selection id mismatch refusal must perform zero writes"
        );
    }

    #[tokio::test]
    async fn freeze_profile_delivery_surface_rejects_selection_failing_validate_self_when_three_fields_match()
     {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("uv42-sel-validate-self.sqlite3");
        let store = Store::open(&db_path).await.unwrap();
        let admin = ctx(Role::Admin, ADMIN_ACTOR);
        let profile_id = "default--sel-vself--mcp-bridge";
        let caps = HostCapabilities {
            available: BTreeSet::from(["fs_read".into(), "shell".into()]),
            granted: BTreeSet::from(["fs_read".into()]),
        };

        let (rec_ok, _, dep_ok) = make_default_delivery_record(
            NS,
            profile_id,
            "serve-host",
            caps.clone(),
            "proj-sel-vself",
        );
        put_attested_admin_artifact(
            &store,
            &admin,
            &rec_ok.id,
            &serde_json::to_value(&rec_ok).unwrap(),
        )
        .await;

        // Store an Admin-attested 4-field selection where `id`, `profile_id`,
        // and `record_id` all match the expected values and serde deserializes
        // cleanly into `DeliverySurfaceSelectionV1`, but `schema_version` is
        // invalid so only `selection.validate_self()` rejects it.
        let selection_id = delivery_surface_selection_id(profile_id);
        let invalid_schema_sel = json!({
            "id": selection_id,
            "schema_version": "rsia.delivery_surface_selection.v0",
            "profile_id": profile_id,
            "record_id": rec_ok.id,
        });
        put_attested_admin_artifact(&store, &admin, &selection_id, &invalid_schema_sel).await;

        let profile = make_delivery_surface_test_profile(
            profile_id,
            caps,
            vec![dep_ok],
            "eval-host",
            "eval-model",
            d("eval-mc"),
        );

        let inv_before = sqlite_audit_count_and_objects_digest(&db_path);
        let snap_before = full_sqlite_export(&db_path);
        assert_freeze_refusal(
            run_freeze_check(&store, &admin, FreezeProfileHostKind::V3, &profile).await,
            FormalOperatorRefusal::DeliverySurfaceNotCurrent(
                DeliverySurfaceNotCurrentCause::NotSelected,
            ),
            "not_selected",
            "(g) selection with matching id/profile_id/record_id that fails validate_self must be rejected",
        );
        assert_eq!(
            sqlite_audit_count_and_objects_digest(&db_path),
            inv_before,
            "selection validate_self refusal must preserve audit row count and objects-table digest"
        );
        assert_eq!(
            full_sqlite_export(&db_path),
            snap_before,
            "selection validate_self refusal must perform zero writes"
        );
        store.close().await;
    }
}
