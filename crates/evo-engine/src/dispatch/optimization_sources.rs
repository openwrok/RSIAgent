//! Synchronous cold-start producers for optimization inputs
//! (plan2:D-107, plan2:D-121, plan2:D-123, plan2:RV-26).
//!
//! References are derived from content fingerprints, so `request_key` is
//! validated as an identifier without writing an idempotency row: repeating
//! identical content returns the same reference with `replayed = true` and zero
//! writes even under a different `request_key`, while sending different content
//! under the same `request_key` registers the new content normally.

use super::*;
use evo_core::contract::{ImproverPatch, PatchOp};
use evo_core::evidence::{Purpose, SourceSelection};
use evo_core::skill_edit::{
    MAX_EDITS_PER_BATCH, SKILL_EDIT_COMPILER_VERSION, SKILL_EDIT_SCHEMA, SkillEditBatch,
    TextEditOperation,
};
use evo_core::{fingerprint, identifier, text};
use serde::Serialize;

pub(super) const OPERATIONS: [&str; 3] = [
    "development.edit_template.register",
    "development.improver_patch.register",
    "optimization.source_selection.grant",
];

pub(super) async fn run(
    ctx: &Context,
    store: &Store,
    _config: &CommandConfig,
    operation: &str,
    payload: Value,
) -> std::result::Result<Value, CommandError> {
    match operation {
        "development.edit_template.register" => register_edit_template(ctx, store, payload).await,
        "development.improver_patch.register" => register_improver_patch(ctx, store, payload).await,
        "optimization.source_selection.grant" => grant_source_selection(ctx, store, payload).await,
        _ => Err(Error::Internal.into()),
    }
}

fn invalid_input() -> CommandError {
    CommandError::refusal("invalid_input")
}

/// Checks that re-serializing a parsed typed value drops no JSON key present in
/// the original input at any object or array depth (plan2:D-121).
pub(super) fn has_dropped_keys(raw: &Value, reserialized: &Value) -> bool {
    match (raw, reserialized) {
        (Value::Object(raw_map), Value::Object(res_map)) => raw_map.iter().any(|(key, raw_val)| {
            res_map
                .get(key)
                .is_none_or(|res_val| has_dropped_keys(raw_val, res_val))
        }),
        (Value::Array(raw_arr), Value::Array(res_arr)) => {
            raw_arr.len() != res_arr.len()
                || raw_arr
                    .iter()
                    .zip(res_arr.iter())
                    .any(|(left, right)| has_dropped_keys(left, right))
        }
        (Value::Object(_) | Value::Array(_), _) => true,
        _ => false,
    }
}

fn validate_sha256_lower(value: &str) -> std::result::Result<(), CommandError> {
    if value.len() != 64
        || !value
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    {
        return Err(invalid_input());
    }
    Ok(())
}

fn parse_request_key(
    map: &serde_json::Map<String, Value>,
) -> std::result::Result<(), CommandError> {
    let key = map
        .get("request_key")
        .and_then(Value::as_str)
        .ok_or_else(invalid_input)?;
    identifier(key).map_err(|_| invalid_input())
}

fn validate_edit_template(
    ctx: &Context,
    template: &SkillEditBatch,
) -> std::result::Result<(), CommandError> {
    if template.schema_version != SKILL_EDIT_SCHEMA
        || template.compiler_version != SKILL_EDIT_COMPILER_VERSION
        || template.namespace != ctx.namespace()
        || template.edits.len() > MAX_EDITS_PER_BATCH
    {
        return Err(invalid_input());
    }
    for value in [
        template.namespace.as_str(),
        template.profile_id.as_str(),
        template.skill_id.as_str(),
        template.skill_version.as_str(),
    ] {
        identifier(value).map_err(|_| invalid_input())?;
    }
    for digest in [
        template.input_digest.as_str(),
        template.approved_parent_digest.as_str(),
        template.safe_baseline_digest.as_str(),
    ] {
        validate_sha256_lower(digest)?;
    }
    for evidence in template
        .evidence
        .support
        .iter()
        .chain(&template.evidence.counterexamples)
        .chain(&template.evidence.dependencies)
    {
        identifier(&evidence.id).map_err(|_| invalid_input())?;
        validate_sha256_lower(&evidence.digest)?;
    }
    for edit in &template.edits {
        if edit.start > edit.end {
            return Err(invalid_input());
        }
        validate_sha256_lower(&edit.expected_text_digest)?;
        if let Some(anchor) = &edit.exact_anchor
            && (anchor.text.is_empty() || anchor.text.contains('\0'))
        {
            return Err(invalid_input());
        }
        match &edit.operation {
            TextEditOperation::Insert { text: inserted } => {
                if edit.start != edit.end || inserted.is_empty() || inserted.contains('\0') {
                    return Err(invalid_input());
                }
            }
            TextEditOperation::Replace { text: replaced } => {
                if edit.start == edit.end || replaced.is_empty() || replaced.contains('\0') {
                    return Err(invalid_input());
                }
            }
            TextEditOperation::Delete => {
                if edit.start == edit.end {
                    return Err(invalid_input());
                }
            }
        }
    }
    Ok(())
}

fn validate_improver_patch(patch: &ImproverPatch) -> std::result::Result<(), CommandError> {
    if let PatchOp::Set { value } = &patch.instruction {
        text(value, "instruction", 8192).map_err(|_| invalid_input())?;
    }
    if let PatchOp::Set { value } = &patch.max_candidates
        && !(1..=4).contains(value)
    {
        return Err(invalid_input());
    }
    if let PatchOp::Set { value } = &patch.max_rounds
        && !(1..=3).contains(value)
    {
        return Err(invalid_input());
    }
    Ok(())
}

async fn store_content_addressed_artifact<T: Serialize>(
    ctx: &Context,
    store: &Store,
    operation: &str,
    ref_id: &str,
    parsed: &T,
    reserialized: &Value,
) -> std::result::Result<bool, CommandError> {
    let mut session = store.session().await?;
    if let Some(existing) = session.get::<Value>(ctx, "artifact", ref_id).await? {
        if &existing == reserialized {
            return Ok(true);
        }
        return Err(CommandError::refusal("already_exists"));
    }
    session
        .put(ctx, "artifact", ref_id, ctx.actor(), parsed)
        .await?;
    session.audit(ctx, operation, ref_id).await?;
    session.commit().await?;
    Ok(false)
}

async fn register_edit_template(
    ctx: &Context,
    store: &Store,
    payload: Value,
) -> std::result::Result<Value, CommandError> {
    let map = payload.as_object().ok_or_else(invalid_input)?;
    if map
        .keys()
        .any(|key| !matches!(key.as_str(), "request_key" | "template" | "bind"))
    {
        return Err(invalid_input());
    }
    parse_request_key(map)?;
    let raw_template = map.get("template");
    let raw_bind = map.get("bind");
    match (raw_template, raw_bind) {
        (Some(raw_template), None) => {
            if !raw_template.is_object() {
                return Err(invalid_input());
            }
            let template: SkillEditBatch =
                serde_json::from_value(raw_template.clone()).map_err(|_| invalid_input())?;
            let reserialized = serde_json::to_value(&template).map_err(|_| Error::Internal)?;
            if has_dropped_keys(raw_template, &reserialized) {
                return Err(invalid_input());
            }
            validate_edit_template(ctx, &template)?;
            let ref_id = format!("edtpl-{}", fingerprint(&template)?);
            let replayed = store_content_addressed_artifact(
                ctx,
                store,
                "development.edit_template.register",
                &ref_id,
                &template,
                &reserialized,
            )
            .await?;
            Ok(serde_json::json!({
                "edit_template_ref": ref_id,
                "replayed": replayed,
            }))
        }
        (None, Some(raw_bind)) => {
            if !raw_bind.is_object() {
                return Err(invalid_input());
            }
            register_edit_template_bind(ctx, store, raw_bind).await
        }
        _ => Err(invalid_input()),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EditTemplateBindRequest {
    profile_id: String,
    skill_id: String,
    skill_version: String,
    #[serde(default)]
    parent: Option<crate::compiler_derivation::StepParentRef>,
}

async fn register_edit_template_bind(
    ctx: &Context,
    store: &Store,
    raw_bind: &Value,
) -> std::result::Result<Value, CommandError> {
    let bind_map = raw_bind.as_object().ok_or_else(invalid_input)?;
    if let Some(parent_val) = bind_map.get("parent") {
        crate::compiler_derivation::parse_parent_ref_strict(parent_val)
            .map_err(|_| invalid_input())?;
    }
    let bind: EditTemplateBindRequest =
        serde_json::from_value(raw_bind.clone()).map_err(|_| invalid_input())?;
    for id in [
        bind.profile_id.as_str(),
        bind.skill_id.as_str(),
        bind.skill_version.as_str(),
    ] {
        identifier(id).map_err(|_| invalid_input())?;
    }
    if let Some(parent) = &bind.parent {
        parent.validate().map_err(|_| invalid_input())?;
    }

    let mut session = store.session().await?;
    let derived = match crate::boxed(|| {
        crate::compiler_derivation::derive_compiler_for_step_in_session(
            &mut session,
            ctx,
            &bind.profile_id,
            bind.parent.as_ref(),
            crate::compiler_derivation::ParentSelectionMode::EditTemplateBind,
        )
    })
    .await
    {
        Ok(derived) => derived,
        Err(CommandError::Refusal {
            code: "source_revoked",
            ..
        }) => return Err(Error::Conflict("source_revoked".into()).into()),
        Err(other) => return Err(other),
    };

    let input_digest =
        evo_core::skill_edit::skill_snapshot_digest(&derived.compiler.search_parent)?;
    let approved_parent_digest = derived.compiler.profile.parent_digest.clone();
    let safe_baseline_digest = derived.compiler.profile.baseline_digest.clone();
    let template = SkillEditBatch {
        schema_version: SKILL_EDIT_SCHEMA.into(),
        compiler_version: SKILL_EDIT_COMPILER_VERSION.into(),
        namespace: ctx.namespace().into(),
        profile_id: bind.profile_id,
        skill_id: bind.skill_id,
        skill_version: bind.skill_version,
        input_digest: input_digest.clone(),
        approved_parent_digest: approved_parent_digest.clone(),
        safe_baseline_digest: safe_baseline_digest.clone(),
        evidence: evo_core::skill_edit::EvidenceClosure {
            support: Vec::new(),
            counterexamples: Vec::new(),
            dependencies: Vec::new(),
        },
        edits: Vec::new(),
    };
    validate_edit_template(ctx, &template)?;
    let reserialized = serde_json::to_value(&template).map_err(|_| Error::Internal)?;
    let ref_id = format!("edtpl-{}", fingerprint(&template)?);
    let replayed = if let Some(existing) = session.get::<Value>(ctx, "artifact", &ref_id).await? {
        if existing == reserialized {
            session.commit().await?;
            true
        } else {
            return Err(CommandError::refusal("already_exists"));
        }
    } else {
        session
            .put(ctx, "artifact", &ref_id, ctx.actor(), &template)
            .await?;
        session
            .audit(ctx, "development.edit_template.register", &ref_id)
            .await?;
        session.commit().await?;
        false
    };
    Ok(serde_json::json!({
        "edit_template_ref": ref_id,
        "replayed": replayed,
        "scope": {
            "input_digest": input_digest,
            "approved_parent_digest": approved_parent_digest,
            "safe_baseline_digest": safe_baseline_digest,
            "parent": derived.parent,
        }
    }))
}

async fn register_improver_patch(
    ctx: &Context,
    store: &Store,
    payload: Value,
) -> std::result::Result<Value, CommandError> {
    let map = payload.as_object().ok_or_else(invalid_input)?;
    if map
        .keys()
        .any(|key| !matches!(key.as_str(), "request_key" | "patch"))
    {
        return Err(invalid_input());
    }
    parse_request_key(map)?;
    let raw_patch = map.get("patch").ok_or_else(invalid_input)?;
    if !raw_patch.is_object() {
        return Err(invalid_input());
    }
    let patch: ImproverPatch =
        serde_json::from_value(raw_patch.clone()).map_err(|_| invalid_input())?;
    let reserialized = serde_json::to_value(&patch).map_err(|_| Error::Internal)?;
    if has_dropped_keys(raw_patch, &reserialized) {
        return Err(invalid_input());
    }
    validate_improver_patch(&patch)?;
    let ref_id = format!("imppatch-{}", fingerprint(&patch)?);
    let replayed = store_content_addressed_artifact(
        ctx,
        store,
        "development.improver_patch.register",
        &ref_id,
        &patch,
        &reserialized,
    )
    .await?;
    Ok(serde_json::json!({
        "improver_patch_ref": ref_id,
        "replayed": replayed,
    }))
}

async fn grant_source_selection(
    ctx: &Context,
    store: &Store,
    payload: Value,
) -> std::result::Result<Value, CommandError> {
    let map = payload.as_object().ok_or_else(invalid_input)?;
    if map
        .keys()
        .any(|key| !matches!(key.as_str(), "request_key" | "selection"))
    {
        return Err(invalid_input());
    }
    parse_request_key(map)?;
    let raw_selection = map.get("selection").ok_or_else(invalid_input)?;
    if !raw_selection.is_object() {
        return Err(invalid_input());
    }
    let selection: SourceSelection =
        serde_json::from_value(raw_selection.clone()).map_err(|_| invalid_input())?;
    let reserialized = serde_json::to_value(&selection).map_err(|_| Error::Internal)?;
    if has_dropped_keys(raw_selection, &reserialized) {
        return Err(invalid_input());
    }

    // 1. Outbound grant and structural validation (Forbidden -> 400 invalid_input).
    // Empty `run_ids` paired with valid `roots` stays accepted here per
    // `SourceSelection::validate`: `roots` only bounds path-level evidence
    // collection, and an empty run-set grant is still refused downstream by
    // `optimization.step` v2 (plan2:D-107, plan2:AM-57).
    selection.validate().map_err(|_| invalid_input())?;
    if selection.purpose != Purpose::Development || !selection.allow_model_excerpts {
        return Err(invalid_input());
    }

    let ref_id = format!("optgrant-{}", fingerprint(&selection)?);

    // 2. Single write session: read current watermark row (missing -> 409 conflict;
    //    never treat a missing row as level 0 per plan2:D-119 / plan2:RV-114).
    let mut session = store.session().await?;
    let watermark = session
        .watermark(ctx)
        .await?
        .ok_or_else(|| Error::Conflict("missing source revoke watermark".into()))?;
    let revoke_watermark = u64::try_from(watermark.0).map_err(|_| Error::Internal)?;

    // 3. Source revocation (direct runs and their upstream closure) before
    //    existence and diagnosis checks (409 source_revoked).
    let runs: Vec<(String, String)> = selection
        .run_ids
        .iter()
        .map(|run_id| ("run".to_owned(), run_id.clone()))
        .collect();
    if crate::revocation_gate::judge_upstream(ctx, &mut session, &runs)
        .await?
        .is_some()
    {
        return Err(CommandError::refusal("source_revoked"));
    }

    // 4. Every referenced run must exist and be a valid trusted source (404 / 400)
    //    before checking diagnosis across all loaded authorities.
    let mut loaded = Vec::with_capacity(selection.run_ids.len());
    for run_id in &selection.run_ids {
        let authority = match crate::evidence::load_stored_source(&mut session, ctx, run_id).await {
            Ok(authority) => authority,
            Err(Error::NotFound) => return Err(Error::NotFound.into()),
            Err(Error::Invalid(_) | Error::Forbidden) => return Err(invalid_input()),
            Err(other) => return Err(other.into()),
        };
        loaded.push((run_id.as_str(), authority));
    }

    // 5. Reject any source carrying a non-empty `trace.diagnosis` (400 naming only run_id,
    //    never echoing diagnosis text; kept out of `evidence::store_source_selection`).
    for (run_id, authority) in &loaded {
        if authority.trace.diagnosis.is_some() {
            return Err(CommandError::detailed(
                "invalid_input",
                [("field", serde_json::json!(run_id))],
            ));
        }
    }

    // 6. Content-addressed replay: identical existing artifact -> zero writes.
    if let Some(existing) = session.get::<Value>(ctx, "artifact", &ref_id).await? {
        if existing == reserialized {
            return Ok(serde_json::json!({
                "source_selection_ref": ref_id,
                "revoke_watermark": revoke_watermark,
                "replayed": true,
            }));
        }
        return Err(CommandError::refusal("already_exists"));
    }

    // 7. Store artifact, dependency edges to each run, and audit row atomically.
    session
        .put(ctx, "artifact", &ref_id, ctx.actor(), &selection)
        .await?;
    for run_id in &selection.run_ids {
        session
            .put_edge(ctx, "artifact", &ref_id, "run", run_id)
            .await?;
    }
    session
        .audit(ctx, "optimization.source.grant", &ref_id)
        .await?;
    session.commit().await?;
    Ok(serde_json::json!({
        "source_selection_ref": ref_id,
        "revoke_watermark": revoke_watermark,
        "replayed": false,
    }))
}
