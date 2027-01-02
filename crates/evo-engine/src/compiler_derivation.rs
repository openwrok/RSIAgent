//! Server-side `CompilerInputRequest` derivation, parent reference selection,
//! and strict `optimization.step` v2 request parsing
//! (plan2:D-107, plan2:D-112, plan2:D-122, plan2:D-123, plan2:RV-26).

use crate::compiler::LoadedAuthenticatedBundleRecord;
use crate::dispatch::CommandError;
use crate::formal_authority::{
    CompilerInputRequest, CompilerInputsResolveError, EmptyRootAuthorization,
    LoadedFrozenCompilerProfile, ROOT_SCHEMA, require_content_witness,
    resolve_current_compiler_inputs_typed,
};
use crate::release_store::{
    PERSISTENT_RELEASE_SCHEMA, PROFILE_POINTER_SCHEMA, PersistentProfilePointer, PersistentRelease,
    PersistentReleaseState,
};
use evo_core::contract::{HostCapabilities, ImproverPatch, Profile, SkillPatch, SkillSnapshot};
use evo_core::evidence::Purpose;
use evo_core::{Context, Error, Result, Role, Strategy, fingerprint, identifier};
use evo_storage::Session;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const OPTIMIZATION_STEP_V2_SCHEMA: &str = "rsia.management.optimization_step.v2";
pub const DEVELOPMENT_CONTROL_CODE_CHANGED_CODE: &str = "development_control_code_changed";
const FORMAL_PROFILE_SELECTION_SCHEMA: &str = "rsia.formal_profile_selection.v1";
const MAX_EMPTY_ROOT_SCAN: usize = 10_000;

/// Closed parent reference accepted by `optimization.step` v2 and
/// `development.edit_template.register` (`bind` form) (plan2:D-122, plan2:RV-26).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StepParentRef {
    EmptyRoot { id: String },
    ApprovedRelease { release_id: String },
    DevCandidate { candidate_id: String },
}

impl StepParentRef {
    pub fn validate(&self) -> Result<()> {
        let id = match self {
            Self::EmptyRoot { id } => id,
            Self::ApprovedRelease { release_id } => release_id,
            Self::DevCandidate { candidate_id } => candidate_id,
        };
        identifier(id).map_err(|_| Error::Invalid("invalid_input".into()))
    }
}

/// Closed client wire payload for `rsia.management.optimization_step.v2`
/// (plan2:D-122, plan2:RV-26). Never accepts `compiler` from the caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptimizationStepManagementRequestV2 {
    pub schema_version: String,
    pub request_key: String,
    pub profile_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<StepParentRef>,
    pub source_selection_ref: String,
    pub edit_template_ref: String,
    pub improver_patch_ref: String,
    pub development_control_id: String,
}

/// Server-derived portion persisted inside `rsia.management_private_input.v2`
/// for `optimization.step` (plan2:D-122, plan2:D-123).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptimizationStepDerivedV2 {
    pub parent: StepParentRef,
    pub compiler: CompilerInputRequest,
}

/// Where parent selection is invoked. Only `EditTemplateBind` skips the active
/// dev-channel enablement check on explicit `dev_candidate` (plan2:D-107).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParentSelectionMode {
    OptimizationStep,
    EditTemplateBind,
}

/// Resolved server-side derivation output for one step or `edit_template` bind.
#[derive(Debug, Clone)]
pub struct DerivedCompilerStep {
    pub parent: StepParentRef,
    pub compiler: CompilerInputRequest,
    pub profile_selection_id: String,
    pub parent_record_id: String,
    pub parent_generation: u64,
    pub parent_source_set_l: Vec<String>,
    pub binding_closure_runs: Vec<String>,
}

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
}

fn validate_prefixed_digest(value: &str, prefix: &str) -> Result<()> {
    let Some(rest) = value.strip_prefix(prefix) else {
        return Err(Error::Invalid("invalid_input".into()));
    };
    if !is_lower_hex_64(rest) {
        return Err(Error::Invalid("invalid_input".into()));
    }
    Ok(())
}

/// Strictly parses a raw JSON `StepParentRef` object (rejecting `null`,
/// non-objects, unknown keys, and non-identifier values).
pub fn parse_parent_ref_strict(raw: &Value) -> Result<StepParentRef> {
    if !raw.is_object() {
        return Err(Error::Invalid("invalid_input".into()));
    }
    let parsed: StepParentRef =
        serde_json::from_value(raw.clone()).map_err(|_| Error::Invalid("invalid_input".into()))?;
    parsed.validate()?;
    Ok(parsed)
}

/// Strictly parses an `rsia.management.optimization_step.v2` wire request.
/// Rejects unknown keys (including `compiler`), explicit `parent: null`,
/// malformed identifiers, and malformed content-addressed reference prefixes.
pub fn parse_optimization_step_v2(raw: &Value) -> Result<OptimizationStepManagementRequestV2> {
    let Some(map) = raw.as_object() else {
        return Err(Error::Invalid("invalid_input".into()));
    };
    if let Some(parent_val) = map.get("parent") {
        parse_parent_ref_strict(parent_val)?;
    }
    let parsed: OptimizationStepManagementRequestV2 =
        serde_json::from_value(raw.clone()).map_err(|_| Error::Invalid("invalid_input".into()))?;
    if parsed.schema_version != OPTIMIZATION_STEP_V2_SCHEMA {
        return Err(Error::Invalid("invalid_input".into()));
    }
    identifier(&parsed.request_key).map_err(|_| Error::Invalid("invalid_input".into()))?;
    identifier(&parsed.profile_id).map_err(|_| Error::Invalid("invalid_input".into()))?;
    identifier(&parsed.development_control_id)
        .map_err(|_| Error::Invalid("invalid_input".into()))?;
    validate_prefixed_digest(&parsed.source_selection_ref, "optgrant-")?;
    validate_prefixed_digest(&parsed.edit_template_ref, "edtpl-")?;
    validate_prefixed_digest(&parsed.improver_patch_ref, "imppatch-")?;
    if let Some(parent) = &parsed.parent {
        parent.validate()?;
    }
    Ok(parsed)
}

/// Pure deterministic construction of a `CompilerInputRequest` for a formal
/// empty-root parent (plan2:D-122, plan2:RV-26). `expected_parent_strategy_digest`
/// is always `None` (`null`) per the frozen v2 private-input schema.
#[allow(clippy::too_many_arguments)]
pub fn derive_formal_empty_root_compiler_pure(
    profile_id: &str,
    parent_digest: String,
    baseline_digest: String,
    root_skill: SkillSnapshot,
    root_strategy: Strategy,
    baseline_skill: SkillSnapshot,
    baseline_strategy: Strategy,
    capabilities: HostCapabilities,
    environment_digest: String,
    revoke_watermark: u64,
) -> CompilerInputRequest {
    CompilerInputRequest {
        profile: Profile {
            id: profile_id.to_owned(),
            evolution_enabled: true,
            parent_digest,
            baseline_digest,
        },
        search_parent: root_skill,
        baseline: baseline_skill,
        search_parent_strategy: root_strategy,
        expected_parent_strategy_digest: None,
        baseline_strategy,
        capabilities,
        environment_digest,
        purpose: Purpose::Development,
        revoke_watermark,
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct FormalProfileSelectionRow {
    id: String,
    schema_version: String,
    profile_id: String,
    registration_id: String,
    registration_digest: String,
}

fn parent_mismatch(reason: &'static str) -> CommandError {
    CommandError::detailed(
        "step_inputs_mismatch",
        [("field", json!("parent")), ("reason", json!(reason))],
    )
}

fn release_unsupported(release_id: &str) -> CommandError {
    CommandError::detailed(
        "parent_release_unusable",
        [
            ("release_id", json!(release_id)),
            ("reason", json!("release_parent_unsupported")),
        ],
    )
}

async fn load_formal_profile_in_session(
    session: &mut Session,
    ctx: &Context,
    profile_id: &str,
) -> std::result::Result<Option<(String, LoadedFrozenCompilerProfile, String)>, CommandError> {
    let selection_id = format!("formal-profile-{profile_id}");
    let Some(sel_row) = session.object_row(ctx, "artifact", &selection_id).await? else {
        return Ok(None);
    };
    let sel_val = evo_storage::lifecycle::parse_strict_json(&sel_row.body)
        .map_err(|_| Error::Conflict("formal profile selection is corrupt".into()))?;
    if sel_val.get("schema_version").and_then(Value::as_str) == Some("rsia.redacted.v1") {
        return Err(CommandError::refusal("source_revoked"));
    }
    require_content_witness(
        session,
        ctx,
        "artifact",
        &selection_id,
        &sel_val,
        Role::Admin,
    )
    .await?;
    let selection: FormalProfileSelectionRow = serde_json::from_value(sel_val)
        .map_err(|_| Error::Conflict("formal profile selection schema invalid".into()))?;
    if selection.id != selection_id
        || selection.schema_version != FORMAL_PROFILE_SELECTION_SCHEMA
        || selection.profile_id != profile_id
    {
        return Err(Error::Conflict("formal profile selection mismatch".into()).into());
    }
    let Some(prof_row) = session
        .object_row(ctx, "artifact", &selection.registration_id)
        .await?
    else {
        return Err(Error::Conflict("formal profile registration is missing".into()).into());
    };
    let prof_val = evo_storage::lifecycle::parse_strict_json(&prof_row.body)
        .map_err(|_| Error::Conflict("formal profile registration is corrupt".into()))?;
    if prof_val.get("schema_version").and_then(Value::as_str) == Some("rsia.redacted.v1") {
        return Err(CommandError::refusal("source_revoked"));
    }
    require_content_witness(
        session,
        ctx,
        "artifact",
        &selection.registration_id,
        &prof_val,
        Role::Admin,
    )
    .await?;
    let profile: LoadedFrozenCompilerProfile = serde_json::from_value(prof_val)
        .map_err(|_| Error::Conflict("formal profile registration schema invalid".into()))?;
    let profile_digest = fingerprint(&profile)?;
    if profile.id != selection.registration_id
        || profile.profile_id != profile_id
        || profile.namespace != ctx.namespace()
        || selection.registration_digest != profile_digest
    {
        return Err(Error::Conflict("formal profile registration digest mismatch".into()).into());
    }
    Ok(Some((selection_id, profile, profile_digest)))
}

async fn load_formal_empty_root_in_session(
    session: &mut Session,
    ctx: &Context,
    root_id: &str,
) -> std::result::Result<Option<EmptyRootAuthorization>, CommandError> {
    let Some(row) = session.object_row(ctx, "artifact", root_id).await? else {
        return Ok(None);
    };
    let val = match evo_storage::lifecycle::parse_strict_json(&row.body) {
        Ok(val) => val,
        Err(_) => return Ok(None),
    };
    if val.get("schema_version").and_then(Value::as_str) == Some("rsia.redacted.v1") {
        return Err(CommandError::refusal("source_revoked"));
    }
    if val.get("schema_version").and_then(Value::as_str) != Some(ROOT_SCHEMA) {
        return Ok(None);
    }
    require_content_witness(session, ctx, "artifact", root_id, &val, Role::Admin).await?;
    let root: EmptyRootAuthorization = serde_json::from_value(val)
        .map_err(|_| Error::Conflict("empty root record is corrupt".into()))?;
    if root.id != root_id {
        return Err(Error::Conflict("empty root id mismatch".into()).into());
    }
    Ok(Some(root))
}

#[allow(clippy::too_many_arguments)]
async fn check_formal_empty_root_and_derive(
    session: &mut Session,
    ctx: &Context,
    selection_id: &str,
    profile: &LoadedFrozenCompilerProfile,
    profile_digest: &str,
    root: &EmptyRootAuthorization,
    revoke_watermark: u64,
    mode: ParentSelectionMode,
) -> std::result::Result<DerivedCompilerStep, CommandError> {
    let compiler = derive_formal_empty_root_compiler_pure(
        &profile.profile_id,
        root.digest()?,
        profile.baseline_digest()?,
        root.skill.clone(),
        root.strategy.clone(),
        profile.baseline_skill.clone(),
        profile.baseline_strategy.clone(),
        profile.capabilities.clone(),
        profile.environment_digest.clone(),
        revoke_watermark,
    );
    // Check upstream revocation on the selected profile and root before
    // resolving compiler inputs so revoked closures report `source_revoked`
    // rather than generic `conflict` (plan2:D-122).
    let mut rev_roots = vec![
        ("artifact".to_owned(), selection_id.to_owned()),
        ("artifact".to_owned(), root.id.clone()),
    ];
    for dep in root
        .skill
        .dependencies
        .iter()
        .chain(profile.baseline_skill.dependencies.iter())
    {
        if identifier(dep).is_ok() {
            rev_roots.push(("run".to_owned(), dep.clone()));
        }
    }
    if crate::revocation_gate::judge_upstream(ctx, session, &rev_roots)
        .await?
        .is_some()
        || !session.revocation_sources_live(ctx, &rev_roots).await?
    {
        return Err(CommandError::refusal("source_revoked"));
    }
    // Verify the derived CompilerInputRequest once in the admission transaction
    // using the authoritative compiler resolver (plan2:D-122).
    let current =
        match crate::boxed(|| resolve_current_compiler_inputs_typed(session, ctx, &compiler)).await
        {
            Ok(current) => current,
            Err(
                err @ (CompilerInputsResolveError::ServiceRunNotInFormalClosure { .. }
                | CompilerInputsResolveError::ServiceRunSnapshotInvalid(_)),
            ) if mode == ParentSelectionMode::OptimizationStep => {
                // A service-fact source referenced via skill dependencies can hit
                // either a release-bearing service-run snapshot
                // (`ServiceRunNotInFormalClosure`) or an invalid/corrupt snapshot
                // (`ServiceRunSnapshotInvalid`) in `read_typed_closure_typed` for
                // both present and archived (`rsia.service_run_archive.v1`) forms.
                // Evaluate stored `run -> service_run -> snapshot` edges on those
                // skill-dependency runs so active in-use content still refuses
                // cleanly with `409 trace_content_in_use` (or `409 conflict` on
                // corrupt snapshots) with zero writes (plan2:D-123, plan2:A1-17).
                let mut dep_runs = Vec::new();
                for dep in root
                    .skill
                    .dependencies
                    .iter()
                    .chain(profile.baseline_skill.dependencies.iter())
                {
                    if identifier(dep).is_ok()
                        && session.object_row(ctx, "run", dep).await?.is_some()
                    {
                        dep_runs.push(dep.clone());
                    }
                }
                for dep in &profile.dependencies {
                    if dep.kind == "run" && identifier(&dep.id).is_ok() {
                        dep_runs.push(dep.id.clone());
                    }
                }
                if !dep_runs.is_empty()
                    && let Err(in_use_err) = crate::step_control::check_step_in_use_content_typed(
                        session, ctx, &dep_runs,
                    )
                    .await
                {
                    return match in_use_err {
                        crate::step_control::StepInUseContentError::TraceContentInUse => Err(
                            CommandError::refusal(crate::step_control::TRACE_CONTENT_IN_USE_CODE),
                        ),
                        crate::step_control::StepInUseContentError::Other(other) => {
                            Err(other.into())
                        }
                    };
                }
                return Err(err.into_error().into());
            }
            Err(err) => return Err(err.into_error().into()),
        };
    let zero = current.compile(&SkillPatch::default(), &ImproverPatch::default())?;
    let bundle_id = format!("formal-bundle-{}", zero.digest);
    let zero_valid = match session.object_row(ctx, "artifact", &bundle_id).await? {
        Some(row) => {
            if let Ok(val) = evo_storage::lifecycle::parse_strict_json(&row.body) {
                if val.get("schema_version").and_then(Value::as_str) == Some("rsia.redacted.v1") {
                    return Err(CommandError::refusal("source_revoked"));
                }
                match serde_json::from_value::<LoadedAuthenticatedBundleRecord>(val) {
                    Ok(record) => fingerprint(&record.bundle)? == fingerprint(&zero)?,
                    Err(_) => false,
                }
            } else {
                false
            }
        }
        None => false,
    };
    if !zero_valid {
        return Err(CommandError::refusal("zero_skill_bundle_missing"));
    }
    let binding_closure_runs = current
        .binding()
        .closure
        .nodes
        .iter()
        .filter(|node| node.kind == "run")
        .map(|node| node.id.clone())
        .collect();
    let _ = profile_digest;
    Ok(DerivedCompilerStep {
        parent: StepParentRef::EmptyRoot {
            id: root.id.clone(),
        },
        compiler,
        profile_selection_id: selection_id.to_owned(),
        parent_record_id: root.id.clone(),
        parent_generation: 0,
        parent_source_set_l: Vec::new(),
        binding_closure_runs,
    })
}

async fn active_formal_release_id_in_session(
    session: &mut Session,
    ctx: &Context,
    profile_id: &str,
) -> std::result::Result<Option<String>, CommandError> {
    let pointer_id = format!("profile-pointer-{profile_id}");
    let Some(row) = session.object_row(ctx, "pointer", &pointer_id).await? else {
        return Ok(None);
    };
    let val = evo_storage::lifecycle::parse_strict_json(&row.body)
        .map_err(|_| Error::Conflict("profile pointer is corrupt".into()))?;
    require_content_witness(session, ctx, "pointer", &pointer_id, &val, Role::Admin).await?;
    let pointer: PersistentProfilePointer = serde_json::from_value(val)
        .map_err(|_| Error::Conflict("profile pointer schema invalid".into()))?;
    if pointer.id != pointer_id
        || pointer.schema_version != PROFILE_POINTER_SCHEMA
        || pointer.profile_id != profile_id
    {
        return Err(Error::Conflict("profile pointer identity mismatch".into()).into());
    }
    Ok(pointer.active_release_id)
}

async fn load_formal_release_exists_in_session(
    session: &mut Session,
    ctx: &Context,
    release_id: &str,
) -> std::result::Result<Option<PersistentRelease>, CommandError> {
    let Some(row) = session.object_row(ctx, "release", release_id).await? else {
        return Ok(None);
    };
    let Ok(val) = evo_storage::lifecycle::parse_strict_json(&row.body) else {
        return Ok(None);
    };
    if val.get("schema_version").and_then(Value::as_str) != Some(PERSISTENT_RELEASE_SCHEMA) {
        return Ok(None);
    }
    require_content_witness(session, ctx, "release", release_id, &val, Role::Admin).await?;
    let Ok(release) = serde_json::from_value::<PersistentRelease>(val) else {
        return Ok(None);
    };
    if release.id != release_id {
        return Ok(None);
    }
    Ok(Some(release))
}

/// Shared parent selection and server-side `CompilerInputRequest` derivation
/// used by both `optimization.step` v2 admission and
/// `development.edit_template.register` (`bind` form)
/// (plan2:D-107, plan2:D-122, plan2:D-123, plan2:H2-11).
pub async fn derive_compiler_for_step_in_session(
    session: &mut Session,
    ctx: &Context,
    profile_id: &str,
    explicit_parent: Option<&StepParentRef>,
    mode: ParentSelectionMode,
) -> std::result::Result<DerivedCompilerStep, CommandError> {
    identifier(profile_id)?;

    let formal_host_count = session.count_formal_host_registrations_instance().await?;
    let is_formal = formal_host_count > 0;

    if !is_formal {
        // Dev instance (zero formal host registrations across the instance).
        // Dev-profile/dev-root/dev-channel records and their conformance vectors
        // land in a later batch; until then every dev-instance v2 request fails
        // closed with zero writes and zero spend.
        return match explicit_parent {
            Some(StepParentRef::ApprovedRelease { .. }) => Err(parent_mismatch("kind_not_allowed")),
            Some(StepParentRef::EmptyRoot { .. } | StepParentRef::DevCandidate { .. }) => {
                Err(parent_mismatch("not_found"))
            }
            None => Err(CommandError::refusal("zero_skill_bundle_missing")),
        };
    }

    // Formal instance.
    if let Some(parent) = explicit_parent {
        match parent {
            StepParentRef::DevCandidate { .. } => {
                return Err(CommandError::refusal(
                    "dev_channel_forbidden_formal_instance",
                ));
            }
            StepParentRef::ApprovedRelease { release_id } => {
                let Some(release) =
                    load_formal_release_exists_in_session(session, ctx, release_id).await?
                else {
                    return Err(parent_mismatch("not_found"));
                };
                if !matches!(
                    release.state,
                    PersistentReleaseState::Approved
                        | PersistentReleaseState::Canary
                        | PersistentReleaseState::Active
                        | PersistentReleaseState::Superseded
                ) {
                    return Err(parent_mismatch("not_found"));
                }
                // Before second-generation release parent support lands, every
                // formal release parent (including cross-profile releases,
                // plan2:D-124, plan2:H2-11) refuses immediately with
                // parent_release_unusable / release_parent_unsupported rather
                // than step_inputs_mismatch.
                return Err(release_unsupported(&release.id));
            }
            StepParentRef::EmptyRoot { id } => {
                let Some(root) = load_formal_empty_root_in_session(session, ctx, id).await? else {
                    return Err(parent_mismatch("not_found"));
                };
                let Some((selection_id, profile, profile_digest)) =
                    load_formal_profile_in_session(session, ctx, profile_id).await?
                else {
                    return Err(parent_mismatch("profile_mismatch"));
                };
                if root.namespace != ctx.namespace()
                    || root.profile_registration_id != profile.id
                    || root.profile_digest != profile_digest
                    || root.host_registration_id != profile.host_registration_id
                {
                    return Err(parent_mismatch("profile_mismatch"));
                }
                let watermark = session
                    .watermark(ctx)
                    .await?
                    .ok_or_else(|| Error::Conflict("missing source revoke watermark".into()))?;
                let revoke_watermark = u64::try_from(watermark.0).map_err(|_| Error::Internal)?;
                return crate::boxed(|| {
                    check_formal_empty_root_and_derive(
                        session,
                        ctx,
                        &selection_id,
                        &profile,
                        &profile_digest,
                        &root,
                        revoke_watermark,
                        mode,
                    )
                })
                .await;
            }
        }
    }

    // Formal instance, omitted `parent`:
    // 1. Check active release pointer first — never fall back to empty root
    //    when an active release exists (plan2:D-124, plan2:H2-11).
    if let Some(active_release_id) =
        active_formal_release_id_in_session(session, ctx, profile_id).await?
    {
        return Err(release_unsupported(&active_release_id));
    }

    // 2. Otherwise select the unique formal empty root bound to the current
    //    profile registration whose zero-skill bundle credential is valid.
    let Some((selection_id, profile, profile_digest)) =
        load_formal_profile_in_session(session, ctx, profile_id).await?
    else {
        return Err(CommandError::refusal("zero_skill_bundle_missing"));
    };
    let watermark = session
        .watermark(ctx)
        .await?
        .ok_or_else(|| Error::Conflict("missing source revoke watermark".into()))?;
    let revoke_watermark = u64::try_from(watermark.0).map_err(|_| Error::Internal)?;

    let mut bound_roots = Vec::new();
    let mut cursor = None;
    let mut scanned = 0usize;
    loop {
        let rows = session.object_rows_page(ctx, "artifact", cursor).await?;
        if rows.is_empty() {
            break;
        }
        scanned += rows.len();
        if scanned > MAX_EMPTY_ROOT_SCAN {
            return Err(
                Error::Conflict("formal empty root scan exceeds bounded limit".into()).into(),
            );
        }
        for row in &rows {
            let Ok(val) = evo_storage::lifecycle::parse_strict_json(&row.body) else {
                continue;
            };
            if val.get("schema_version").and_then(Value::as_str) != Some(ROOT_SCHEMA) {
                continue;
            }
            if require_content_witness(session, ctx, "artifact", &row.id, &val, Role::Admin)
                .await
                .is_err()
            {
                continue;
            }
            let Ok(root) = serde_json::from_value::<EmptyRootAuthorization>(val) else {
                continue;
            };
            if root.id == row.id
                && root.namespace == ctx.namespace()
                && root.profile_registration_id == profile.id
                && root.profile_digest == profile_digest
                && root.host_registration_id == profile.host_registration_id
            {
                bound_roots.push(root);
            }
        }
        cursor = rows.last().map(|r| r.rowid);
    }

    let mut usable = Vec::new();
    for root in &bound_roots {
        match crate::boxed(|| {
            check_formal_empty_root_and_derive(
                session,
                ctx,
                &selection_id,
                &profile,
                &profile_digest,
                root,
                revoke_watermark,
                mode,
            )
        })
        .await
        {
            Ok(derived) => usable.push(derived),
            Err(CommandError::Refusal {
                code: "zero_skill_bundle_missing",
                ..
            }) => {}
            Err(other) => return Err(other),
        }
    }

    match usable.len() {
        0 => Err(CommandError::refusal("zero_skill_bundle_missing")),
        1 => Ok(usable.pop().unwrap()),
        _ => Err(CommandError::refusal("parent_ambiguous")),
    }
}
