//! Extra host adapters and trusted host-use verification.
//!
//! Surface fixtures are useful for structural compatibility checks, but they are
//! not execution authority. A use result is derived only from the live E06 run
//! snapshot and its persisted application and execution receipts.
use crate::release_store::{
    HOST_APPLICATION_SCHEMA, HostApplicationRecord, HostSurfaceRecordV2, ReleaseStore,
    TrustedHostExecutionReceipt,
};
use evo_core::contract::{
    CapabilityLevel, HostCapabilities, HostSurfaceManifest, SurfaceCoverage, SurfaceItem,
    SystemSnapshot, ToolSourceV1,
};
use evo_core::prepare_contract::{CompleteHostPrepareConfig, HostPrepareConfig};
use evo_core::{Context, Error, Result, Role, hash, identifier};
use evo_storage::Store;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub use crate::config_precedence_target::{
    ConfigProjectionExecution, run_owned_config_projection, run_owned_config_reference,
};

pub const CLAUDE_CODE_TARGET: &str = "claude-code-mcp-tool-only";
pub const CLAUDE_CODE_ADAPTER_VERSION: &str = "0.2.0";
pub const CLAUDE_CODE_SOURCE_DIGEST: &str = "claude_code_mcp_tool_only_v1_fixed_spec";

/// Structural HTTP gateway host identity used for unregistered HTTP callers (plan2:D-59).
pub const HTTP_GATEWAY_HOST_ID: &str = "rsia-http-structural-gateway";
/// Structural HTTP gateway surface record identifier (plan2:D-59).
pub const HTTP_GATEWAY_SURFACE_ID: &str = "rsia-http-structural-surface-v3";
/// Structural MCP gateway host identity used for unregistered MCP bridge callers (plan2:D-59).
pub const MCP_GATEWAY_HOST_ID: &str = "rsia-mcp-structural-gateway";
/// Structural MCP gateway surface record identifier (plan2:D-59).
pub const MCP_GATEWAY_SURFACE_ID: &str = "rsia-mcp-structural-surface-v3";
/// Fixed host version of both structural gateways (plan2:D-59).
pub const STRUCTURAL_GATEWAY_HOST_VERSION: &str = "1.0.0";
/// Mandatory context preimage shared by all v2.x prepare configs (plan2:D-59).
pub const REFERENCE_MANDATORY_CONTEXT_INPUT: &[u8] = b"reference-host-mandatory-context-v1";

/// Claude Code has no fixed, smoke-tested host version in this repository.
/// Merely finding a binary is deliberately insufficient.
pub fn claude_code_support(binary: Option<&Path>) -> Result<&'static str> {
    let detail = match binary {
        Some(path) if path.is_file() => {
            "binary found, but fixed version, handshake, and real smoke receipt are absent"
        }
        _ => "binary is absent and fixed version, handshake, and real smoke receipt are absent",
    };
    Err(Error::Invalid(format!(
        "E16.4 blocked: Claude Code host unsupported: {detail}"
    )))
}

/// Untrusted candidate used only to compare a checked-in fixture with an
/// extraction. Registering this value as supported is forbidden until a real
/// fixed-version smoke run exists.
pub fn unverified_claude_code_surface_candidate() -> HostSurfaceManifest {
    HostSurfaceManifest {
        schema_version: evo_core::contract::SURFACE_SCHEMA.into(),
        host: CLAUDE_CODE_TARGET.into(),
        host_version: "unverified-no-fixed-version".into(),
        adapter_version: CLAUDE_CODE_ADAPTER_VERSION.into(),
        source_digest: CLAUDE_CODE_SOURCE_DIGEST.into(),
        items: vec![
            SurfaceItem {
                name: "evo_prepare".into(),
                coverage: SurfaceCoverage::Supported,
                mapped_field: Some("skill.required_capabilities".into()),
                consumer: Some("runner".into()),
                reason: "candidate MCP tool mapping; not a support declaration".into(),
            },
            SurfaceItem {
                name: "evo_feedback".into(),
                coverage: SurfaceCoverage::Supported,
                mapped_field: Some("skill.counterexample".into()),
                consumer: Some("runner".into()),
                reason: "candidate MCP tool mapping; not a support declaration".into(),
            },
            SurfaceItem {
                name: "evo_propose".into(),
                coverage: SurfaceCoverage::Supported,
                mapped_field: Some("skill.content".into()),
                consumer: Some("runner".into()),
                reason: "candidate MCP tool mapping; not a support declaration".into(),
            },
            SurfaceItem {
                name: "evo_inspect".into(),
                coverage: SurfaceCoverage::Supported,
                mapped_field: Some("skill.applicability".into()),
                consumer: Some("runner".into()),
                reason: "candidate MCP tool mapping; not a support declaration".into(),
            },
            SurfaceItem {
                name: "shell_tool".into(),
                coverage: SurfaceCoverage::Unsupported,
                mapped_field: None,
                consumer: None,
                reason: "Claude Code internal shell execution is out of scope for tool-only mode"
                    .into(),
            },
            SurfaceItem {
                name: "web_search".into(),
                coverage: SurfaceCoverage::Unsupported,
                mapped_field: None,
                consumer: None,
                reason: "external web search is unverified and out of scope".into(),
            },
            SurfaceItem {
                name: "model_selection".into(),
                coverage: SurfaceCoverage::RuntimeOwned,
                mapped_field: None,
                consumer: None,
                reason: "model selection is host-controlled runtime property".into(),
            },
        ],
    }
}

pub fn detect_surface_drift(
    manifest: &HostSurfaceManifest,
    extracted_fields: &[String],
) -> Result<()> {
    manifest.validate_against_extraction(extracted_fields)
}

/// Same finite family gate as the original v1 registration, without promoting
/// reviewed software declarations into fixed-version/handshake/smoke support.
pub(crate) fn validate_registerable_host_v2(host: &str, version: &str) -> Result<()> {
    let host = host.to_ascii_lowercase();
    let version = version.to_ascii_lowercase();
    if version.starts_with("unverified-") || host == CLAUDE_CODE_TARGET || host.contains("claude") {
        return Err(Error::Invalid(
            "unverified host surface candidate cannot be registered as supported".into(),
        ));
    }
    Ok(())
}

/// Admits a host surface v2 manifest either via the unchanged uncertified gate
/// [`validate_registerable_host_v2`] or via a stored, Admin-witnessed
/// `rsia.host_certification.v1` record under prefix
/// `hostcert-<manifest.host>-<minor>-` whose `manifest_digest` matches
/// `fingerprint(manifest)` (plan2:D-57, plan2:AM-41, plan2:H2-10).
pub(crate) async fn validate_registerable_or_certified_host_v2(
    session: &mut evo_storage::Session,
    ctx: &Context,
    manifest: &evo_core::contract::HostSurfaceManifestV2,
) -> Result<()> {
    let Err(uncertified_error) =
        validate_registerable_host_v2(&manifest.host, &manifest.host_version)
    else {
        return Ok(());
    };
    if manifest
        .host_version
        .to_ascii_lowercase()
        .starts_with("unverified-")
    {
        return Err(uncertified_error);
    }
    let Some(prefix) = crate::host_certification::host_certification_prefix(
        &manifest.host,
        &manifest.host_version,
    ) else {
        return Err(uncertified_error);
    };
    let expected_manifest_digest = evo_core::fingerprint(manifest)?;
    let rows = session.artifacts_with_id_prefix(ctx, &prefix).await?;
    for (cert_id, raw_body) in rows {
        if crate::host_certification::certification_id_n(&cert_id, &prefix).is_none() {
            continue;
        }
        let Ok(cert) = crate::host_certification::HostCertificationV1::parse(&raw_body) else {
            continue;
        };
        if cert.id != cert_id
            || cert.host_id != manifest.host
            || cert.host_class != manifest.host
            || cert.semver_exact != manifest.host_version
            || cert.manifest_digest != expected_manifest_digest
        {
            continue;
        }
        if crate::release_store::has_admin_body_witness(session, ctx, "artifact", &cert_id, &cert)
            .await?
        {
            return Ok(());
        }
    }
    Err(uncertified_error)
}

/// Exact envelope decoder; classification/role authority remains in the
/// existing ReleaseStore/Session path, not in the source or this DTO parse.
pub async fn register_reviewed_host_surface_json(
    ctx: &Context,
    store: &Store,
    id: &str,
    source_json: &str,
    registration: evo_core::contract::HostSurfaceRegistrationV2,
    predecessor_surface_id: Option<String>,
) -> Result<crate::release_store::HostSurfaceRecordV2> {
    ctx.require(&[Role::Admin])?;
    let source = evo_core::contract::parse_reviewed_host_source_json(source_json)?.source;
    ReleaseStore::register_host_surface_from_source(
        ctx,
        store,
        id,
        source,
        registration,
        predecessor_surface_id,
    )
    .await
}

/// Registers a host surface together with an Admin-witnessed
/// `rsia.host_certification.v1` record in a single SQLite write transaction
/// (plan2:D-57, plan2:AM-41, plan2:H2-10).
#[allow(clippy::too_many_arguments)]
pub async fn register_certified_host_surface_json(
    ctx: &Context,
    store: &Store,
    id: &str,
    source_json: &str,
    registration: evo_core::contract::HostSurfaceRegistrationV2,
    predecessor_surface_id: Option<String>,
    certification_json: &str,
    approval_presence: crate::host_certification::ApprovalPresence,
) -> Result<(
    crate::release_store::HostSurfaceRecordV2,
    crate::host_certification::HostCertificationV1,
)> {
    register_certified_host_surface_json_impl(
        ctx,
        store,
        id,
        source_json,
        registration,
        predecessor_surface_id,
        certification_json,
        approval_presence,
        false,
    )
    .await
}

/// Test-only fault-injection entry point proving that a failure after writing
/// the certification record rolls back both the certification and the host
/// surface in the same SQLite transaction (plan2:H2-10).
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub async fn register_certified_host_surface_json_with_fault(
    ctx: &Context,
    store: &Store,
    id: &str,
    source_json: &str,
    registration: evo_core::contract::HostSurfaceRegistrationV2,
    predecessor_surface_id: Option<String>,
    certification_json: &str,
    approval_presence: crate::host_certification::ApprovalPresence,
) -> Result<(
    crate::release_store::HostSurfaceRecordV2,
    crate::host_certification::HostCertificationV1,
)> {
    register_certified_host_surface_json_impl(
        ctx,
        store,
        id,
        source_json,
        registration,
        predecessor_surface_id,
        certification_json,
        approval_presence,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn register_certified_host_surface_json_impl(
    ctx: &Context,
    store: &Store,
    id: &str,
    source_json: &str,
    registration: evo_core::contract::HostSurfaceRegistrationV2,
    predecessor_surface_id: Option<String>,
    certification_json: &str,
    approval_presence: crate::host_certification::ApprovalPresence,
    fail_after_certification: bool,
) -> Result<(
    crate::release_store::HostSurfaceRecordV2,
    crate::host_certification::HostCertificationV1,
)> {
    ctx.require(&[Role::Admin])?;
    let source = evo_core::contract::parse_reviewed_host_source_json(source_json)?.source;
    let certification_value: serde_json::Value =
        serde_json::from_str(certification_json).map_err(|_| {
            Error::Conflict(crate::host_certification::HOST_CERTIFICATION_INVALID.into())
        })?;
    let mut session = store.session().await?;
    let result = ReleaseStore::register_certified_host_surface_in_session(
        ctx,
        &mut session,
        id,
        source,
        registration,
        predecessor_surface_id,
        &certification_value,
        approval_presence,
        fail_after_certification,
    )
    .await?;
    session.commit().await?;
    Ok(result)
}

/// Collects Admin-witnessed, non-expired `rsia.host_certification.v1` rankings
/// keyed by `host_class` for plan2:D-59 item 2 selection (plan2:D-57, plan2:D-59,
/// plan2:AM-41, plan2:H2-10).
///
/// Must be called only at startup or upon surface registration refresh, never
/// on the `prepare` hot path.
pub async fn collect_certified_surface_ranks_for_classes(
    admin: &Context,
    store: &Store,
    host_classes: &BTreeSet<String>,
    now_unix_seconds: i64,
) -> Result<BTreeMap<String, Vec<CertifiedSurfaceRank>>> {
    ReleaseStore::list_certified_surface_ranks_by_class(
        admin,
        store,
        host_classes,
        now_unix_seconds,
    )
    .await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifiedHostStage {
    Offered,
    Attached,
    Used,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedHostUse {
    pub run_id: String,
    pub application_record_id: String,
    pub execution_receipt_id: Option<String>,
    pub stage: VerifiedHostStage,
    pub used_ids: Vec<String>,
    pub benefit_verified: bool,
}

/// Reload and validate the authoritative E06 closure for a run.
///
/// Stage and used IDs come from persisted records. Live snapshot validation
/// also rechecks the release, E05 report view, source closure, environment,
/// and revoke watermark.
pub async fn verify_host_receipt(
    ctx: &Context,
    store: &Store,
    run_id: &str,
) -> Result<VerifiedHostUse> {
    ctx.require(&[Role::Host, Role::Admin])?;
    identifier(run_id)?;
    let mut session = store.session().await?;
    let snapshot =
        ReleaseStore::validate_run_snapshot_live_in_session(ctx, &mut session, run_id).await?;
    let application_id = format!("host-application-{run_id}");
    let application: HostApplicationRecord = session.need(ctx, "receipt", &application_id).await?;
    if application.id != application_id
        || application.schema_version != HOST_APPLICATION_SCHEMA
        || application.run_id != run_id
        || application.release_id != snapshot.release_id
        || application.actual_request_digest != snapshot.request_digest
    {
        return Err(Error::Conflict(
            "stored host application differs from the live run snapshot".into(),
        ));
    }

    let receipt = application
        .receipt
        .as_ref()
        .ok_or_else(|| Error::Conflict("host application contains no applied receipt".into()))?;
    receipt.validate()?;
    if receipt.request_digest != snapshot.request_digest
        || Some(receipt.bundle_digest.as_str()) != snapshot.bundle_digest.as_deref()
        || !receipt.verified_benefit.is_empty()
    {
        return Err(Error::Conflict(
            "host application claims facts outside the frozen E06 closure".into(),
        ));
    }

    let stage = if !receipt.used.is_empty() {
        VerifiedHostStage::Used
    } else if !receipt.attached.is_empty() {
        VerifiedHostStage::Attached
    } else if !receipt.offered.is_empty() {
        VerifiedHostStage::Offered
    } else {
        return Err(Error::Conflict(
            "host application has no attributable offered, attached, or used IDs".into(),
        ));
    };

    let execution_receipt_id = application.execution_receipt_id.clone();
    if stage == VerifiedHostStage::Used {
        let execution_id = execution_receipt_id.as_deref().ok_or_else(|| {
            Error::Conflict("used application lacks a trusted execution receipt".into())
        })?;
        let execution: TrustedHostExecutionReceipt =
            session.need(ctx, "artifact", execution_id).await?;
        if execution.id != execution_id
            || execution.schema_version != "rsia.host_execution_receipt.v1"
            || execution.run_id != run_id
            || execution.request_digest != snapshot.request_digest
            || execution.environment_digest != snapshot.environment_digest
            || execution.host_surface_digest != snapshot.host_surface_digest
            || !receipt
                .used
                .iter()
                .all(|used| execution.used_ids.contains(used))
        {
            return Err(Error::Conflict(
                "trusted execution receipt does not prove the live run's actual used IDs".into(),
            ));
        }
    } else if execution_receipt_id.is_some() {
        return Err(Error::Conflict(
            "non-used application cannot attach an execution receipt as authority".into(),
        ));
    }

    let used_ids = receipt.used.clone();
    session.commit().await?;
    Ok(VerifiedHostUse {
        run_id: run_id.into(),
        application_record_id: application_id,
        execution_receipt_id,
        stage,
        used_ids,
        benefit_verified: false,
    })
}

/// Pre-validated certification ranking input for plan2:D-59 item 2 surface selection
/// (plan2:D-59, plan2:MT-21).
/// Limitation emitted in `Prepared.limitations` whenever a multi-identity
/// `host_class` lacks a valid non-expired `rsia.host_certification.v1` record
/// (plan2:MT-07).
pub const UNCERTIFIED_HOST_LIMITATION: &str = "uncertified_host";

/// Whether a multi-identity `host_class` currently resolves through a valid
/// non-expired `rsia.host_certification.v1` record (plan2:MT-07).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostCertificationStatus {
    Certified,
    Uncertified,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertifiedSurfaceRank {
    pub surface_id: String,
    pub certified_at_unix: i64,
    pub expires_at_unix: i64,
    pub certification_n: u64,
}

/// Resolved surface outcome for a `(host_class, ingress)` prepare config (plan2:D-59).
#[derive(Debug, Clone)]
pub enum SelectedHostSurface {
    Registered(Box<HostSurfaceRecordV2>),
    UnregisteredGateway,
}

/// Resolved active surface together with optional certification expiry timestamp
/// and precomputed uncertified fallback so the `prepare` hot path can enforce
/// in-process certification expiry with zero DB or audit scans (plan2:D-59,
/// plan2:MT-07).
#[derive(Debug, Clone)]
pub struct ResolvedHostClassSurface {
    pub active: SelectedHostSurface,
    pub certified_expires_at_unix: Option<i64>,
    pub expired_fallback: SelectedHostSurface,
}

/// Selects the single authoritative surface record `R` among chain-validated
/// candidates for one `host_class` (plan2:D-59, plan2:MT-21):
///
/// 1. Certified, non-expired (`certified_at_unix <= now_unix_seconds < expires_at_unix`)
///    surfaces take precedence, ordered by max `(certified_at_unix, certification_n)`.
/// 2. Uncertified registered-only surfaces fall back to the maximum first-seen
///    `host_surface.register` audit sequence number (`first_register_audit_seq`).
/// 3. If no candidate is usable, returns `None` so callers use the gateway surface.
#[must_use]
pub fn select_latest_host_surface_v2(
    candidates: &[(&HostSurfaceRecordV2, i64)],
    certifications: &[CertifiedSurfaceRank],
    now_unix_seconds: i64,
) -> Option<HostSurfaceRecordV2> {
    select_latest_host_surface_v2_with_expiry(candidates, certifications, now_unix_seconds)
        .map(|(record, _)| record)
}

/// Same precedence as [`select_latest_host_surface_v2`], additionally returning
/// `Some(expires_at_unix)` when the winning record was admitted by an active
/// `rsia.host_certification.v1` record and `None` when selected via the
/// uncertified registration fallback (plan2:D-59, plan2:MT-07).
#[must_use]
pub fn select_latest_host_surface_v2_with_expiry(
    candidates: &[(&HostSurfaceRecordV2, i64)],
    certifications: &[CertifiedSurfaceRank],
    now_unix_seconds: i64,
) -> Option<(HostSurfaceRecordV2, Option<i64>)> {
    if candidates.is_empty() {
        return None;
    }
    let by_id: BTreeMap<&str, (&HostSurfaceRecordV2, i64)> = candidates
        .iter()
        .map(|(record, seq)| (record.id.as_str(), (*record, *seq)))
        .collect();

    if let Some((record, expires_at_unix)) = certifications
        .iter()
        .filter(|cert| {
            cert.certified_at_unix <= now_unix_seconds && now_unix_seconds < cert.expires_at_unix
        })
        .filter_map(|cert| {
            let (record, seq) = by_id.get(cert.surface_id.as_str())?;
            Some((
                (cert.certified_at_unix, cert.certification_n),
                *seq,
                *record,
                cert.expires_at_unix,
            ))
        })
        .max_by(|(rank_a, seq_a, rec_a, _), (rank_b, seq_b, rec_b, _)| {
            rank_a
                .cmp(rank_b)
                .then_with(|| seq_a.cmp(seq_b))
                .then_with(|| rec_a.id.cmp(&rec_b.id))
        })
        .map(|(_, _, record, expires_at_unix)| (record.clone(), expires_at_unix))
    {
        return Some((record, Some(expires_at_unix)));
    }

    candidates
        .iter()
        .filter(|(record, _)| {
            validate_registerable_host_v2(&record.manifest.host, &record.manifest.host_version)
                .is_ok()
        })
        .max_by(|(rec_a, seq_a), (rec_b, seq_b)| {
            seq_a.cmp(seq_b).then_with(|| rec_a.id.cmp(&rec_b.id))
        })
        .map(|(record, _)| ((*record).clone(), None))
}

/// Resolves the latest usable `HostSurfaceRecordV2` (or unregistered gateway
/// fallback) for every requested `host_class` in a single startup/refresh
/// pass over storage (plan2:D-59, plan2:MT-20, plan2:MT-21).
///
/// Must be called only at startup or upon surface registration refresh, never
/// on the `prepare` hot path.
pub async fn resolve_host_surfaces_for_classes(
    admin: &Context,
    store: &Store,
    host_classes: &BTreeSet<String>,
    certifications_by_class: &BTreeMap<String, Vec<CertifiedSurfaceRank>>,
    now_unix_seconds: i64,
) -> Result<BTreeMap<String, SelectedHostSurface>> {
    let resolved = resolve_host_surfaces_with_expiry_for_classes(
        admin,
        store,
        host_classes,
        certifications_by_class,
        now_unix_seconds,
    )
    .await?;
    Ok(resolved
        .into_iter()
        .map(|(host_class, entry)| (host_class, entry.active))
        .collect())
}

/// Resolves each requested `host_class` into its active surface, optional
/// certification expiry timestamp, and precomputed uncertified fallback in a
/// single startup/refresh pass over storage (plan2:D-59, plan2:MT-07).
pub async fn resolve_host_surfaces_with_expiry_for_classes(
    admin: &Context,
    store: &Store,
    host_classes: &BTreeSet<String>,
    certifications_by_class: &BTreeMap<String, Vec<CertifiedSurfaceRank>>,
    now_unix_seconds: i64,
) -> Result<BTreeMap<String, ResolvedHostClassSurface>> {
    admin.require(&[Role::Admin])?;
    let by_class =
        ReleaseStore::list_live_host_surfaces_v2_by_class(admin, store, host_classes).await?;
    let mut resolved = BTreeMap::new();
    for host_class in host_classes {
        let entry = match by_class.get(host_class) {
            Some(entries) if !entries.is_empty() => {
                let refs: Vec<(&HostSurfaceRecordV2, i64)> =
                    entries.iter().map(|(record, seq)| (record, *seq)).collect();
                let certs = certifications_by_class
                    .get(host_class)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let (active, certified_expires_at_unix) =
                    match select_latest_host_surface_v2_with_expiry(&refs, certs, now_unix_seconds)
                    {
                        Some((record, expires)) => {
                            (SelectedHostSurface::Registered(Box::new(record)), expires)
                        }
                        None => (SelectedHostSurface::UnregisteredGateway, None),
                    };
                let expired_fallback =
                    match select_latest_host_surface_v2(&refs, &[], now_unix_seconds) {
                        Some(record) => SelectedHostSurface::Registered(Box::new(record)),
                        None => SelectedHostSurface::UnregisteredGateway,
                    };
                ResolvedHostClassSurface {
                    active,
                    certified_expires_at_unix,
                    expired_fallback,
                }
            }
            _ => ResolvedHostClassSurface {
                active: SelectedHostSurface::UnregisteredGateway,
                certified_expires_at_unix: None,
                expired_fallback: SelectedHostSurface::UnregisteredGateway,
            },
        };
        resolved.insert(host_class.clone(), entry);
    }
    Ok(resolved)
}

/// Validates that a multi-identity v2.x [`CompleteHostPrepareConfig`] adheres
/// to plan2:D-59, MT-07, and MT-20 invariants: `capability_level == ToolOnly`,
/// `host_capabilities == {fs_read}/{fs_read}`, `model_id == "disabled"`, and
/// no `uncertified-` host prefix.
pub fn validate_v2_prepare_config(config: &CompleteHostPrepareConfig) -> Result<()> {
    config.validate()?;
    let expected_caps = BTreeSet::from(["fs_read".to_string()]);
    if config.capability_level != CapabilityLevel::ToolOnly {
        return Err(Error::Conflict(
            "v2 prepare config capability_level must be ToolOnly".into(),
        ));
    }
    if config.host_capabilities.available != expected_caps
        || config.host_capabilities.granted != expected_caps
    {
        return Err(Error::Conflict(
            "v2 prepare config host_capabilities must be {fs_read}".into(),
        ));
    }
    if config.system_snapshot.model_id != "disabled" {
        return Err(Error::Conflict(
            "v2 prepare config model_id must be disabled".into(),
        ));
    }
    if config.system_snapshot.host_id.starts_with("uncertified-") {
        return Err(Error::Conflict(
            "host_id must never use the uncertified- prefix".into(),
        ));
    }
    Ok(())
}

/// Builds a [`CompleteHostPrepareConfig`] for `(host_class, ingress)` using
/// the exact field mapping for registered vs. unregistered surfaces
/// (plan2:D-59, plan2:MT-07, plan2:MT-20).
pub fn build_host_prepare_config_for_ingress(
    base_profile_id: &str,
    host_class: &str,
    ingress: &str,
    selected: &SelectedHostSurface,
    tool_source: ToolSourceV1,
) -> Result<CompleteHostPrepareConfig> {
    identifier(base_profile_id)?;
    identifier(host_class)?;
    let (gateway_host_id, gateway_surface_id) = match ingress {
        "http" => (HTTP_GATEWAY_HOST_ID, HTTP_GATEWAY_SURFACE_ID),
        "mcp_bridge" => (MCP_GATEWAY_HOST_ID, MCP_GATEWAY_SURFACE_ID),
        _ => {
            return Err(Error::Invalid(
                "unsupported ingress for prepare config".into(),
            ));
        }
    };
    let profile_id = format!("{base_profile_id}:{host_class}:{ingress}");
    identifier(&profile_id)?;
    let (host_id, host_version, host_surface_id) = match selected {
        SelectedHostSurface::Registered(record) => (
            record.manifest.host.clone(),
            record.manifest.host_version.clone(),
            record.id.clone(),
        ),
        SelectedHostSurface::UnregisteredGateway => (
            gateway_host_id.to_string(),
            STRUCTURAL_GATEWAY_HOST_VERSION.to_string(),
            gateway_surface_id.to_string(),
        ),
    };
    let fs_read = BTreeSet::from(["fs_read".to_string()]);
    let legacy = HostPrepareConfig {
        profile_id: profile_id.clone(),
        system_snapshot: SystemSnapshot {
            schema_version: "rsia.system_snapshot.v2".into(),
            profile_id,
            host_id,
            host_version,
            model_id: "disabled".into(),
            tools: vec![],
            mandatory_context_digest: hash(REFERENCE_MANDATORY_CONTEXT_INPUT),
        },
        host_surface_id,
        host_capabilities: HostCapabilities {
            available: fs_read.clone(),
            granted: fs_read,
        },
        evolution_enabled: true,
        capability_level: CapabilityLevel::ToolOnly,
    };
    let complete = CompleteHostPrepareConfig::from_producer(&legacy, tool_source)?;
    validate_v2_prepare_config(&complete)?;
    Ok(complete)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_certification::{ApprovalPresence, HostCertificationV1, select_certification};
    use evo_core::contract::{
        HostSurfaceClassificationV2, HostSurfaceRegistrationV2, ReviewedHostSourceEnvelopeV1,
    };
    use std::path::PathBuf;

    fn sample_tool_source(domain: &str) -> ToolSourceV1 {
        if domain == "http_protocol" {
            let paths = [
                "/v1/tools/prepare",
                "/v1/tools/feedback",
                "/v1/tools/propose",
                "/v1/tools/inspect",
            ];
            let definitions = evo_core::contract::MODEL_TOOLS
                .into_iter()
                .zip(paths)
                .map(|(name, path)| {
                    serde_json::json!({
                        "name": name,
                        "path": path,
                        "method": "POST",
                        "input_schema": {"type": "object"}
                    })
                })
                .collect();
            ToolSourceV1 {
                schema_version: evo_core::contract::TOOL_SOURCE_SCHEMA.into(),
                domain: "http_protocol".into(),
                producer_id: "evo-http.typed_routes".into(),
                producer_version: "rsia.http_typed_routes.v1".into(),
                definitions,
            }
        } else {
            let definitions = evo_core::contract::MODEL_TOOLS
                .into_iter()
                .map(|name| {
                    serde_json::json!({
                        "name": name,
                        "description": "test tool",
                        "inputSchema": {"type": "object"}
                    })
                })
                .collect();
            ToolSourceV1 {
                schema_version: evo_core::contract::TOOL_SOURCE_SCHEMA.into(),
                domain: "mcp_protocol".into(),
                producer_id: "rmcp.ToolRouter.list_all".into(),
                producer_version: "rmcp-3.9.0".into(),
                definitions,
            }
        }
    }

    async fn register_sample_surface(
        admin: &Context,
        store: &Store,
        id: &str,
        host: &str,
        version: &str,
    ) -> HostSurfaceRecordV2 {
        let original = serde_json::json!({
            "schema_version": "rsia.host_reviewed_declarations.v1",
            "host": host,
            "host_version": version,
            "declarations": [{
                "name": "model",
                "value_type": "string",
                "enum_values": [],
                "default": {"kind": "value", "value": "disabled"}
            }]
        });
        let source = ReviewedHostSourceEnvelopeV1 {
            schema_version: "rsia.host_source_envelope.v1".into(),
            source_kind: "reviewed_fixture".into(),
            source_schema: "rsia.host_reviewed_declarations.v1".into(),
            extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
            original_utf8: serde_json::to_string(&original).unwrap(),
        };
        let raw_source = serde_json::to_string(&source).unwrap();
        register_reviewed_host_surface_json(
            admin,
            store,
            id,
            &raw_source,
            HostSurfaceRegistrationV2 {
                adapter_version: "1.0.0".into(),
                classifications: vec![HostSurfaceClassificationV2 {
                    name: "model".into(),
                    coverage: SurfaceCoverage::RuntimeOwned,
                    mapped_field: None,
                    consumer: None,
                    reason: "ToolOnly test surface".into(),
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

    #[test]
    fn claude_code_is_blocked_without_real_smoke() {
        assert!(claude_code_support(None).is_err());
        assert!(claude_code_support(Some(&PathBuf::from("/definitely/not/claude"))).is_err());
    }

    #[test]
    fn candidate_surface_only_supports_structural_drift_checks() {
        let manifest = unverified_claude_code_surface_candidate();
        let extracted: Vec<String> = manifest
            .items
            .iter()
            .map(|item| item.name.clone())
            .collect();
        manifest
            .validate_frozen_v1_against_extraction(&extracted)
            .unwrap();
        assert!(matches!(
            detect_surface_drift(&manifest, &extracted),
            Err(Error::Invalid(message))
                if message == "supported item consumer differs from field contract"
        ));
        assert!(manifest.host_version.starts_with("unverified-"));
    }

    #[tokio::test]
    async fn select_latest_host_surface_prefers_valid_certification_then_register_audit_seq() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("select.sqlite3");
        let store = Store::open(&db).await.unwrap();
        let admin = Context::new("d59-ns", "service-admin", Role::Admin).unwrap();
        let s1 = register_sample_surface(&admin, &store, "hc-a-surf-1", "hc-a", "1.0.0").await;
        let s2 = register_sample_surface(&admin, &store, "hc-a-surf-2", "hc-a", "2.0.0").await;

        // Without certifications, higher first-seen audit seq (s2) wins.
        let picked_uncert =
            select_latest_host_surface_v2(&[(&s1, 10), (&s2, 20)], &[], 1_700_000_000).unwrap();
        assert_eq!(picked_uncert.id, "hc-a-surf-2");

        // With valid certifications, higher certified_at wins even if audit seq is lower;
        // on tie in certified_at, higher certification_n wins; expired certs are ignored.
        let now = 1_770_000_000i64;
        let certs = vec![
            CertifiedSurfaceRank {
                surface_id: s1.id.clone(),
                certified_at_unix: now - 100,
                expires_at_unix: now + 86_400,
                certification_n: 2,
            },
            CertifiedSurfaceRank {
                surface_id: s2.id.clone(),
                certified_at_unix: now - 100,
                expires_at_unix: now + 86_400,
                certification_n: 1,
            },
        ];
        let picked_cert_tie =
            select_latest_host_surface_v2(&[(&s1, 10), (&s2, 20)], &certs, now).unwrap();
        assert_eq!(picked_cert_tie.id, "hc-a-surf-1");

        // Newer certified_at_unix MUST beat an older certification even with smaller certification_n.
        let certs_newer_wins = vec![
            CertifiedSurfaceRank {
                surface_id: s1.id.clone(),
                certified_at_unix: now - 50,
                expires_at_unix: now + 86_400,
                certification_n: 1,
            },
            CertifiedSurfaceRank {
                surface_id: s2.id.clone(),
                certified_at_unix: now - 500,
                expires_at_unix: now + 86_400,
                certification_n: 9,
            },
        ];
        let picked_newer =
            select_latest_host_surface_v2(&[(&s1, 10), (&s2, 20)], &certs_newer_wins, now).unwrap();
        assert_eq!(picked_newer.id, "hc-a-surf-1");

        // Cross-check agreement with host_certification::select_certification.
        let make_cert =
            |id: &str, certified_at: &str, expires_at: &str, digest: &str| HostCertificationV1 {
                schema: crate::host_certification::HOST_CERTIFICATION_SCHEMA.into(),
                id: id.into(),
                host_id: "hc-a".into(),
                host_class: "hc-a".into(),
                semver_exact: "1.0.0".into(),
                binary_sha256: "a".repeat(64),
                mcp_protocol_version: "2025-06-18".into(),
                capability_surface_digest: "b".repeat(64),
                terms_snapshot: vec![],
                credential_reachability: "c".repeat(64),
                certified_at_utc: certified_at.into(),
                expires_at_utc: expires_at.into(),
                manifest_digest: digest.into(),
                smoke_receipts_sha256: "d".repeat(64),
                approval_presence: ApprovalPresence::Unenforced,
                renewal_of: None,
            };
        let hc1 = make_cert(
            "hostcert-hc-a-1.0-2",
            "2026-12-01T00:00:00Z",
            "2027-03-01T00:00:00Z",
            &s1.manifest_digest,
        );
        let hc2 = make_cert(
            "hostcert-hc-a-1.0-1",
            "2026-12-01T00:00:00Z",
            "2027-03-01T00:00:00Z",
            &s2.manifest_digest,
        );
        assert_eq!(
            select_certification([&hc1, &hc2]).unwrap().id,
            "hostcert-hc-a-1.0-2"
        );
        let hc_newer_small_n = make_cert(
            "hostcert-hc-a-1.0-1",
            "2026-12-10T00:00:00Z",
            "2027-03-01T00:00:00Z",
            &s1.manifest_digest,
        );
        let hc_older_big_n = make_cert(
            "hostcert-hc-a-1.0-9",
            "2026-12-01T00:00:00Z",
            "2027-03-01T00:00:00Z",
            &s2.manifest_digest,
        );
        assert_eq!(
            select_certification([&hc_newer_small_n, &hc_older_big_n])
                .unwrap()
                .id,
            "hostcert-hc-a-1.0-1"
        );

        // When all certifications are expired, falls back to uncertified audit seq order.
        let expired = vec![CertifiedSurfaceRank {
            surface_id: s1.id.clone(),
            certified_at_unix: now - 10_000,
            expires_at_unix: now, // boundary: now < expires_at_unix is false
            certification_n: 9,
        }];
        let picked_expired =
            select_latest_host_surface_v2(&[(&s1, 10), (&s2, 20)], &expired, now).unwrap();
        assert_eq!(picked_expired.id, "hc-a-surf-2");

        // Store-backed resolve_host_surfaces_for_classes picks s2 for hc-a and gateway for hc-b.
        let classes = BTreeSet::from(["hc-a".to_string(), "hc-b".to_string()]);
        let resolved =
            resolve_host_surfaces_for_classes(&admin, &store, &classes, &BTreeMap::new(), now)
                .await
                .unwrap();
        match resolved.get("hc-a").unwrap() {
            SelectedHostSurface::Registered(rec) => assert_eq!(rec.id, "hc-a-surf-2"),
            SelectedHostSurface::UnregisteredGateway => panic!("expected hc-a registered"),
        }
        assert!(matches!(
            resolved.get("hc-b").unwrap(),
            SelectedHostSurface::UnregisteredGateway
        ));
        assert_eq!(store.host_surface_audit_scan_count(), 1);
        store.close().await;
    }

    #[test]
    fn build_host_prepare_config_matches_unregistered_table_and_rejects_bad_capabilities() {
        let http_cfg = build_host_prepare_config_for_ingress(
            "default",
            "hc-a",
            "http",
            &SelectedHostSurface::UnregisteredGateway,
            sample_tool_source("http_protocol"),
        )
        .unwrap();
        assert_eq!(http_cfg.profile_id, "default:hc-a:http");
        assert_eq!(http_cfg.system_snapshot.host_id, HTTP_GATEWAY_HOST_ID);
        assert_eq!(http_cfg.host_surface_id, HTTP_GATEWAY_SURFACE_ID);
        assert_eq!(http_cfg.system_snapshot.host_version, "1.0.0");
        assert_eq!(http_cfg.system_snapshot.model_id, "disabled");
        assert_eq!(
            http_cfg.system_snapshot.mandatory_context_digest,
            hash(REFERENCE_MANDATORY_CONTEXT_INPUT)
        );
        assert_eq!(http_cfg.capability_level, CapabilityLevel::ToolOnly);
        assert!(http_cfg.evolution_enabled);

        let mcp_cfg = build_host_prepare_config_for_ingress(
            "default",
            "hc-a",
            "mcp_bridge",
            &SelectedHostSurface::UnregisteredGateway,
            sample_tool_source("mcp_protocol"),
        )
        .unwrap();
        assert_eq!(mcp_cfg.profile_id, "default:hc-a:mcp_bridge");
        assert_eq!(mcp_cfg.system_snapshot.host_id, MCP_GATEWAY_HOST_ID);
        assert_eq!(mcp_cfg.host_surface_id, MCP_GATEWAY_SURFACE_ID);

        // Reject capability_level != ToolOnly.
        let mut bad_level = http_cfg.clone();
        bad_level.capability_level = CapabilityLevel::Attached;
        assert!(validate_v2_prepare_config(&bad_level).is_err());

        // Reject host_capabilities != {fs_read}.
        let mut bad_caps = http_cfg.clone();
        bad_caps.host_capabilities.available.insert("shell".into());
        assert!(validate_v2_prepare_config(&bad_caps).is_err());

        // Reject model_id != "disabled".
        let mut bad_model = http_cfg.clone();
        bad_model.system_snapshot.model_id = "custom-model".into();
        assert!(validate_v2_prepare_config(&bad_model).is_err());

        // Reject uncertified- host_id prefix.
        let mut bad_host = http_cfg;
        bad_host.system_snapshot.host_id = "uncertified-hc-a".into();
        assert!(validate_v2_prepare_config(&bad_host).is_err());
    }

    #[tokio::test]
    async fn list_live_host_surfaces_enforces_filters_namespace_isolation_and_storage_error_propagation()
     {
        use crate::release_store::{HOST_SURFACE_RECORD_SCHEMA_V2, validate_host_record_v2_source};
        use evo_core::contract::{host_surface_upgrade_diff_v2, host_surface_v2_from_source};
        use evo_core::{canonical_fingerprint, fingerprint};

        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("surface-filters.sqlite3");
        let store = Store::open(&db).await.unwrap();

        let admin_other = Context::new("d59-other-ns", "service-admin", Role::Admin).unwrap();
        let admin_target = Context::new("d59-target-ns", "service-admin", Role::Admin).unwrap();

        // 1. Cross-namespace audit isolation (plan2:D-59, plan2:MT-21):
        // Register "hc-a-shared" in d59-other-ns FIRST (earliest audit seq), then
        // register "hc-a-older" followed by "hc-a-shared" in d59-target-ns.
        // Without WHERE namespace = ?1, MIN(seq) for "hc-a-shared" would pick the
        // foreign namespace's lower seq and select "hc-a-older" instead.
        register_sample_surface(&admin_other, &store, "hc-a-shared", "hc-a", "0.9.0").await;
        register_sample_surface(&admin_other, &store, "hc-other-only", "hc-a", "0.9.1").await;
        register_sample_surface(&admin_target, &store, "hc-a-older", "hc-a", "1.0.0").await;
        register_sample_surface(&admin_target, &store, "hc-a-shared", "hc-a", "2.0.0").await;

        {
            let mut session = store.session().await.unwrap();
            let seqs = session
                .host_surface_register_first_seqs(&admin_target)
                .await
                .unwrap();
            assert!(!seqs.contains_key("hc-other-only"));
            assert!(seqs["hc-a-shared"] > seqs["hc-a-older"]);
            session.commit().await.unwrap();
        }

        // 2. Historical new-use violation (contains RSIA protocol tool "evo_prepare")
        // seeded with a valid Admin content witness and a HIGHER audit seq must be
        // filtered out by validate_host_surface_v2_new_use.
        let proto_original = serde_json::json!({
            "schema_version": "rsia.host_reviewed_declarations.v1",
            "host": "hc-a",
            "host_version": "3.0.0",
            "declarations": [{
                "name": "evo_prepare",
                "value_type": "string",
                "enum_values": [],
                "default": {"kind": "value", "value": "disabled"}
            }]
        });
        let proto_source = ReviewedHostSourceEnvelopeV1 {
            schema_version: "rsia.host_source_envelope.v1".into(),
            source_kind: "reviewed_fixture".into(),
            source_schema: "rsia.host_reviewed_declarations.v1".into(),
            extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
            original_utf8: serde_json::to_string(&proto_original).unwrap(),
        };
        let proto_reg = HostSurfaceRegistrationV2 {
            adapter_version: "1.0.0".into(),
            classifications: vec![HostSurfaceClassificationV2 {
                name: "evo_prepare".into(),
                coverage: SurfaceCoverage::RuntimeOwned,
                mapped_field: None,
                consumer: None,
                reason: "historical protocol fixture".into(),
                renamed_from: None,
                test_ref: None,
                capability: None,
            }],
            retired: vec![],
        };
        let (proto_manifest, proto_typed) =
            host_surface_v2_from_source(&proto_source, &proto_reg).unwrap();
        let proto_diff = host_surface_upgrade_diff_v2(&proto_manifest, None).unwrap();
        let proto_record = HostSurfaceRecordV2 {
            id: "hc-a-historical-protocol".into(),
            schema_version: HOST_SURFACE_RECORD_SCHEMA_V2.into(),
            manifest_digest: fingerprint(&proto_manifest).unwrap(),
            manifest: proto_manifest,
            source: proto_source,
            extracted: vec!["evo_prepare".into()],
            extracted_typed: proto_typed,
            predecessor_surface_id: None,
            upgrade_diff: proto_diff,
        };
        validate_host_record_v2_source(&proto_record).unwrap();
        {
            let mut session = store.session().await.unwrap();
            session
                .put(
                    &admin_target,
                    "artifact",
                    &proto_record.id,
                    admin_target.actor(),
                    &proto_record,
                )
                .await
                .unwrap();
            let op = format!(
                "formal.admin.content.v1.{}",
                fingerprint(&(admin_target.namespace(), "artifact", &proto_record.id)).unwrap()
            );
            let entity = fingerprint(&(
                admin_target.namespace(),
                "artifact",
                &proto_record.id,
                canonical_fingerprint(&proto_record).unwrap(),
            ))
            .unwrap();
            session.audit(&admin_target, &op, &entity).await.unwrap();
            session
                .audit(&admin_target, "host_surface.register", &proto_record.id)
                .await
                .unwrap();
            session.commit().await.unwrap();
        }

        // 3. Valid Attached/Supported surface registered with an EVEN HIGHER audit seq
        // must be filtered out by validate_host_capability_level(..., ToolOnly).
        let attached_original = serde_json::json!({
            "schema_version": "rsia.host_reviewed_declarations.v1",
            "host": "hc-a",
            "host_version": "4.0.0",
            "declarations": [{
                "name": "model",
                "value_type": "string",
                "enum_values": [],
                "default": {"kind": "value", "value": "disabled"}
            }]
        });
        let attached_source = ReviewedHostSourceEnvelopeV1 {
            schema_version: "rsia.host_source_envelope.v1".into(),
            source_kind: "reviewed_fixture".into(),
            source_schema: "rsia.host_reviewed_declarations.v1".into(),
            extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
            original_utf8: serde_json::to_string(&attached_original).unwrap(),
        };
        register_reviewed_host_surface_json(
            &admin_target,
            &store,
            "hc-a-attached-supported",
            &serde_json::to_string(&attached_source).unwrap(),
            HostSurfaceRegistrationV2 {
                adapter_version: "1.0.0".into(),
                classifications: vec![HostSurfaceClassificationV2 {
                    name: "model".into(),
                    coverage: SurfaceCoverage::Supported,
                    mapped_field: Some("host.model".into()),
                    consumer: Some("runner".into()),
                    reason: "software attached fixture".into(),
                    renamed_from: None,
                    test_ref: Some("software model projection fixture".into()),
                    capability: Some("fs_read".into()),
                }],
                retired: vec![],
            },
            None,
        )
        .await
        .unwrap();

        // 4. An unwitnessed surface (deterministic Error::Conflict refusal) with the
        // highest audit seq must be skipped without aborting resolution.
        let mut unwitnessed = proto_record.clone();
        unwitnessed.id = "hc-a-unwitnessed".into();
        {
            let mut session = store.session().await.unwrap();
            session
                .put(
                    &admin_target,
                    "artifact",
                    &unwitnessed.id,
                    admin_target.actor(),
                    &unwitnessed,
                )
                .await
                .unwrap();
            session
                .audit(&admin_target, "host_surface.register", &unwitnessed.id)
                .await
                .unwrap();
            session.commit().await.unwrap();
        }

        let classes = BTreeSet::from(["hc-a".to_string()]);
        let resolved = resolve_host_surfaces_for_classes(
            &admin_target,
            &store,
            &classes,
            &BTreeMap::new(),
            1_770_000_000,
        )
        .await
        .unwrap();
        match resolved.get("hc-a").unwrap() {
            SelectedHostSurface::Registered(rec) => assert_eq!(rec.id, "hc-a-shared"),
            SelectedHostSurface::UnregisteredGateway => {
                panic!(
                    "expected hc-a-shared to win after filtering foreign/protocol/attached/unwitnessed surfaces"
                )
            }
        }

        // 5. Storage / internal error inside validate_host_surface_v2_live_in_session
        // MUST propagate as Err(Error::Internal) instead of silently falling back.
        let chain_child_original = serde_json::json!({
            "schema_version": "rsia.host_reviewed_declarations.v1",
            "host": "hc-b",
            "host_version": "2.0.0",
            "declarations": [{
                "name": "model",
                "value_type": "string",
                "enum_values": [],
                "default": {"kind": "value", "value": "disabled"}
            }]
        });
        let chain_child_source = ReviewedHostSourceEnvelopeV1 {
            schema_version: "rsia.host_source_envelope.v1".into(),
            source_kind: "reviewed_fixture".into(),
            source_schema: "rsia.host_reviewed_declarations.v1".into(),
            extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
            original_utf8: serde_json::to_string(&chain_child_original).unwrap(),
        };
        register_sample_surface(&admin_target, &store, "hc-b-base", "hc-b", "1.0.0").await;
        register_reviewed_host_surface_json(
            &admin_target,
            &store,
            "hc-b-child",
            &serde_json::to_string(&chain_child_source).unwrap(),
            HostSurfaceRegistrationV2 {
                adapter_version: "1.0.0".into(),
                classifications: vec![HostSurfaceClassificationV2 {
                    name: "model".into(),
                    coverage: SurfaceCoverage::RuntimeOwned,
                    mapped_field: None,
                    consumer: None,
                    reason: "ToolOnly chained test surface".into(),
                    renamed_from: None,
                    test_ref: None,
                    capability: None,
                }],
                retired: vec![],
            },
            Some("hc-b-base".to_string()),
        )
        .await
        .unwrap();
        store.close().await;

        let corrupt_status = std::process::Command::new("python3")
            .args([
                "-c",
                "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"UPDATE audit SET previous_hash = X'ff' WHERE namespace = 'd59-target-ns'\"); c.commit(); c.close()",
            ])
            .arg(&db)
            .status()
            .unwrap();
        assert!(corrupt_status.success());

        let reopened = Store::open(&db).await.unwrap();
        let classes_b = BTreeSet::from(["hc-b".to_string()]);
        let err = resolve_host_surfaces_for_classes(
            &admin_target,
            &reopened,
            &classes_b,
            &BTreeMap::new(),
            1_770_000_000,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, Error::Internal),
            "storage error must propagate instead of falling back to gateway, got: {err:?}"
        );
        reopened.close().await;
    }

    #[tokio::test]
    async fn validate_registerable_or_certified_rejects_mismatched_manifest_digest_and_semver_exact()
     {
        use crate::host_certification::{
            ApprovalPresence, HOST_CERTIFICATION_SCHEMA, HostCertificationV1, TermsSnapshot,
            capability_surface_digest, capability_surface_from_manifest,
        };
        use evo_core::contract::host_surface_v2_from_source;
        use evo_core::fingerprint;

        let admin = Context::new("d57-cert-mismatch-ns", "service-admin", Role::Admin).unwrap();
        let original = serde_json::json!({
            "schema_version": "rsia.host_reviewed_declarations.v1",
            "host": "claude-code",
            "host_version": "2.1.3",
            "declarations": [{
                "name": "model_selection",
                "value_type": "string",
                "enum_values": [],
                "default": {"kind": "none"}
            }]
        });
        let source = ReviewedHostSourceEnvelopeV1 {
            schema_version: "rsia.host_source_envelope.v1".into(),
            source_kind: "reviewed_fixture".into(),
            source_schema: "rsia.host_reviewed_declarations.v1".into(),
            extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
            original_utf8: serde_json::to_string(&original).unwrap(),
        };
        let registration = HostSurfaceRegistrationV2 {
            adapter_version: "0.2.0".into(),
            classifications: vec![HostSurfaceClassificationV2 {
                name: "model_selection".into(),
                coverage: SurfaceCoverage::RuntimeOwned,
                mapped_field: None,
                consumer: None,
                reason: "host controlled".into(),
                renamed_from: None,
                test_ref: None,
                capability: None,
            }],
            retired: vec![],
        };
        let (manifest, extracted_typed) =
            host_surface_v2_from_source(&source, &registration).unwrap();
        let surface = capability_surface_from_manifest(&manifest, &extracted_typed).unwrap();
        let manifest_digest = fingerprint(&manifest).unwrap();
        let cap_digest = capability_surface_digest(&manifest, &surface).unwrap();
        let hex = |c: char| std::iter::repeat_n(c, 64).collect::<String>();

        let make_cert = |id: &str, semver_exact: &str, digest: &str| HostCertificationV1 {
            schema: HOST_CERTIFICATION_SCHEMA.into(),
            id: id.into(),
            host_id: "claude-code".into(),
            host_class: "claude-code".into(),
            semver_exact: semver_exact.into(),
            binary_sha256: hex('a'),
            mcp_protocol_version: "2025-06-18".into(),
            capability_surface_digest: cap_digest.clone(),
            terms_snapshot: vec![TermsSnapshot {
                url: "https://example.test/terms".into(),
                retrieved_at_utc: "2027-03-01T00:00:00Z".into(),
                sha256: hex('b'),
                source_grade: "first_hand".into(),
            }],
            credential_reachability: hex('c'),
            certified_at_utc: "2027-03-01T00:00:00Z".into(),
            expires_at_utc: "2027-05-30T00:00:00Z".into(),
            manifest_digest: digest.into(),
            smoke_receipts_sha256: hex('d'),
            approval_presence: ApprovalPresence::Unenforced,
            renewal_of: None,
        };

        // 1. Admin-witnessed certification with matching semver_exact ("2.1.3")
        //    and MISMATCHED manifest_digest must be refused.
        let dir_digest = tempfile::tempdir().unwrap();
        let store_digest = Store::open(&dir_digest.path().join("digest-mm.sqlite3"))
            .await
            .unwrap();
        let bad_digest_cert = make_cert("hostcert-claude-code-2.1-1", "2.1.3", &hex('f'));
        {
            let mut session = store_digest.session().await.unwrap();
            session
                .put(
                    &admin,
                    "artifact",
                    &bad_digest_cert.id,
                    admin.actor(),
                    &bad_digest_cert,
                )
                .await
                .unwrap();
            crate::formal_authority::attest_content(
                &mut session,
                &admin,
                "artifact",
                &bad_digest_cert.id,
                &bad_digest_cert,
            )
            .await
            .unwrap();
            let err = validate_registerable_or_certified_host_v2(&mut session, &admin, &manifest)
                .await
                .unwrap_err();
            assert!(
                matches!(err, Error::Invalid(_)),
                "mismatched manifest_digest must be refused even with Admin witness: {err:?}"
            );
            session.commit().await.unwrap();
        }
        store_digest.close().await;

        // 2. Admin-witnessed certification under the SAME minor prefix ("2.1")
        //    with matching manifest_digest and MISMATCHED semver_exact ("2.1.4"
        //    vs "2.1.3") must be refused.
        let dir_semver = tempfile::tempdir().unwrap();
        let store_semver = Store::open(&dir_semver.path().join("semver-mm.sqlite3"))
            .await
            .unwrap();
        let bad_semver_cert = make_cert("hostcert-claude-code-2.1-1", "2.1.4", &manifest_digest);
        {
            let mut session = store_semver.session().await.unwrap();
            session
                .put(
                    &admin,
                    "artifact",
                    &bad_semver_cert.id,
                    admin.actor(),
                    &bad_semver_cert,
                )
                .await
                .unwrap();
            crate::formal_authority::attest_content(
                &mut session,
                &admin,
                "artifact",
                &bad_semver_cert.id,
                &bad_semver_cert,
            )
            .await
            .unwrap();
            let err = validate_registerable_or_certified_host_v2(&mut session, &admin, &manifest)
                .await
                .unwrap_err();
            assert!(
                matches!(err, Error::Invalid(_)),
                "mismatched semver_exact must be refused even with Admin witness and matching manifest_digest: {err:?}"
            );

            // Positive control: adding an Admin-witnessed cert with matching
            // semver_exact ("2.1.3") and matching manifest_digest admits it.
            let good_cert = make_cert("hostcert-claude-code-2.1-2", "2.1.3", &manifest_digest);
            session
                .put(&admin, "artifact", &good_cert.id, admin.actor(), &good_cert)
                .await
                .unwrap();
            crate::formal_authority::attest_content(
                &mut session,
                &admin,
                "artifact",
                &good_cert.id,
                &good_cert,
            )
            .await
            .unwrap();
            validate_registerable_or_certified_host_v2(&mut session, &admin, &manifest)
                .await
                .unwrap();
            session.commit().await.unwrap();
        }
        store_semver.close().await;
    }
}
