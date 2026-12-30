//! Read-only view handlers for `view.skills.list` and `view.skills.search`
//! (`plan2:D-60`, `plan2:H1-04`, `plan2:H1-05`, `plan2:H1-10`).
//!
//! Reads strictly from the active release pointer of `profile_id` inside one
//! namespace-bound [`ReadOnlyTx`], checks two-stage revocation before watermark
//! comparison, verifies the candidate and sources without touching any FTS
//! index, closes the read transaction, and scores against `content` using
//! `evo_core::search_tokens::score_content`.

use super::{
    Key, PAGED, Paged, Row, ViewContext, assemble_page, bound_exceeded, invalid_cursor,
    invalid_input, page_request, revoked_stub,
};
use crate::evidence::StoredTraceAuthority;
use crate::formal_authority::{content_digest, require_builtin_parent_strategy};
use crate::release_store::{
    PERSISTENT_RELEASE_SCHEMA, PROFILE_POINTER_SCHEMA, PersistentProfilePointer, PersistentRelease,
    PersistentReleaseState, ReadCandidate,
};
use evo_core::search_tokens::score_content;
use evo_core::{Error, Result, Role, fingerprint, hash, identifier};
use evo_storage::revocation::{MAX_UPSTREAM_CLOSURE_NODES, RevocationCause};
use evo_storage::views::{ReadOnlyStore, ReadOnlyTx};
use serde::Serialize;
use serde_json::{Map, Value, json};

const PREFIX_MAX_BYTES: usize = 256;
const QUERY_MAX_BYTES: usize = 256;

fn paged_spec(name: &'static str) -> Result<&'static Paged> {
    PAGED
        .iter()
        .find(|entry| entry.name == name)
        .ok_or(Error::Internal)
}

fn conflict(reason: &'static str) -> Error {
    Error::Conflict(reason.into())
}

fn to_conflict(error: Error) -> Error {
    match error {
        Error::Conflict(message) => Error::Conflict(message),
        Error::Internal => Error::Internal,
        _ => conflict("referenced skill release record failed verification"),
    }
}

fn utf8_prefix_bytes(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn required_profile_id(object: &Map<String, Value>) -> Result<&str> {
    let profile_id = object
        .get("profile_id")
        .and_then(Value::as_str)
        .ok_or_else(invalid_input)?;
    identifier(profile_id).map_err(|_| invalid_input())?;
    Ok(profile_id)
}

fn required_query(object: &Map<String, Value>) -> Result<&str> {
    let query = object
        .get("query")
        .and_then(Value::as_str)
        .ok_or_else(invalid_input)?;
    if query.is_empty() {
        return Err(invalid_input());
    }
    if query.len() > QUERY_MAX_BYTES {
        return Err(bound_exceeded());
    }
    Ok(query)
}

struct ProjectedSkill {
    skill_id: String,
    digest: String,
    content_bytes: usize,
    content: String,
    applicability: String,
}

enum ActiveSkillOutcome {
    Empty,
    Revoked { candidate_id: String },
    Skill(ProjectedSkill),
}

async fn require_admin_content_witness<T: Serialize>(
    tx: &mut ReadOnlyTx,
    kind: &str,
    id: &str,
    body: &T,
) -> Result<()> {
    let ns = tx.namespace().to_owned();
    let operation = format!(
        "formal.admin.content.v1.{}",
        fingerprint(&(&ns, kind, id)).map_err(to_conflict)?
    );
    let entity = fingerprint(&(&ns, kind, id, content_digest(body).map_err(to_conflict)?))
        .map_err(to_conflict)?;
    let valid = tx
        .has_role_audit_witness(Role::Admin, &operation, &entity)
        .await
        .map_err(to_conflict)?;
    if !valid {
        return Err(conflict("missing authenticated content witness"));
    }
    Ok(())
}

async fn load_active_profile_skill(
    tx: &mut ReadOnlyTx,
    profile_id: &str,
) -> Result<ActiveSkillOutcome> {
    // 1. Load pointer and verify identity + Admin content witness.
    let pointer_id = format!("profile-pointer-{profile_id}");
    let Some(pointer_value) = tx
        .strict_object_json("pointer", &pointer_id)
        .await
        .map_err(to_conflict)?
    else {
        return Ok(ActiveSkillOutcome::Empty);
    };
    let pointer: PersistentProfilePointer = serde_json::from_value(pointer_value)
        .map_err(|_| conflict("profile pointer failed strict decoding"))?;
    require_admin_content_witness(tx, "pointer", &pointer_id, &pointer).await?;
    if pointer.id != pointer_id
        || pointer.profile_id != profile_id
        || pointer.schema_version != PROFILE_POINTER_SCHEMA
    {
        return Err(conflict("profile pointer identity mismatch"));
    }
    let Some(active_release_id) = pointer.active_release_id.as_deref() else {
        if pointer.active_bundle_digest.is_some() {
            return Err(conflict("inactive pointer carries active bundle digest"));
        }
        return Ok(ActiveSkillOutcome::Empty);
    };
    let expected_bundle_digest = pointer
        .active_bundle_digest
        .as_deref()
        .ok_or_else(|| conflict("active pointer missing bundle digest"))?;

    // 2. Load active release and verify Active state + identity + Admin content witness.
    let release_value = tx
        .strict_object_json("release", active_release_id)
        .await
        .map_err(to_conflict)?
        .ok_or_else(|| conflict("active release missing"))?;
    let release: PersistentRelease = serde_json::from_value(release_value)
        .map_err(|_| conflict("active release failed strict decoding"))?;
    require_admin_content_witness(tx, "release", active_release_id, &release).await?;
    if release.id != active_release_id
        || release.schema_version != PERSISTENT_RELEASE_SCHEMA
        || release.profile_id != profile_id
        || release.state != PersistentReleaseState::Active
        || release.bundle_digest != expected_bundle_digest
    {
        return Err(conflict("active release identity or state mismatch"));
    }

    // 3. Two-stage revocation check rooted at the candidate BEFORE watermark
    // comparison (plan2:H1-05, plan2:H1-10).
    let candidate_id = release.candidate_id.clone();
    identifier(&candidate_id).map_err(|_| conflict("invalid candidate id on release"))?;
    if let Some(finding) = tx
        .revocation_dependency("artifact", &candidate_id)
        .await
        .map_err(to_conflict)?
    {
        return match finding.cause {
            RevocationCause::Unreadable => Err(conflict("unreadable revocation tombstone")),
            RevocationCause::Revoked | RevocationCause::Redacted => {
                Ok(ActiveSkillOutcome::Revoked { candidate_id })
            }
        };
    }
    let root = vec![("artifact".to_owned(), candidate_id.clone())];
    if let Some(finding) = tx
        .revocation_upstream(&root, MAX_UPSTREAM_CLOSURE_NODES)
        .await
        .map_err(to_conflict)?
    {
        return match finding.cause {
            RevocationCause::Unreadable => Err(conflict("unreadable upstream revocation state")),
            RevocationCause::Revoked | RevocationCause::Redacted => {
                Ok(ActiveSkillOutcome::Revoked { candidate_id })
            }
        };
    }

    // 4. Load candidate and verify identity, watermark, source authorities, and bundle digest.
    let cand_value = tx
        .strict_object_json("artifact", &candidate_id)
        .await
        .map_err(to_conflict)?
        .ok_or_else(|| conflict("referenced release candidate missing"))?;
    let candidate: ReadCandidate = serde_json::from_value(cand_value)
        .map_err(|_| conflict("referenced release candidate failed decoding"))?;
    let current = candidate.current().map_err(to_conflict)?;
    if current.id != candidate_id
        || current.bundle_digest != expected_bundle_digest
        || current.profile_id != profile_id
    {
        return Err(conflict("candidate identity differs from active pointer"));
    }
    require_builtin_parent_strategy(&current.bundle.improver).map_err(to_conflict)?;

    let actual_watermark = tx
        .watermark()
        .await
        .map_err(to_conflict)?
        .ok_or_else(|| conflict("missing source revoke watermark"))?;
    if u64::try_from(actual_watermark.0).ok() != Some(current.revoke_watermark) {
        return Err(conflict("source revoke watermark changed"));
    }

    let source_roots: Vec<(String, String)> = current
        .sources
        .iter()
        .map(|s| ("run".to_owned(), s.id.clone()))
        .collect();
    if tx
        .revocation_upstream(&source_roots, MAX_UPSTREAM_CLOSURE_NODES)
        .await
        .map_err(to_conflict)?
        .is_some()
    {
        return Err(conflict("candidate source closure is revoked"));
    }
    for source in &current.sources {
        let raw_run = tx
            .strict_object_json("run", &source.id)
            .await
            .map_err(to_conflict)?
            .ok_or_else(|| conflict("candidate source run missing"))?;
        if raw_run.get("schema_version").and_then(Value::as_str)
            != Some("rsia.optimization.source.v1")
        {
            return Err(conflict("unsupported source run schema"));
        }
        let authority: StoredTraceAuthority = serde_json::from_value(raw_run)
            .map_err(|_| conflict("invalid stored source authority"))?;
        authority.validate().map_err(to_conflict)?;
        if authority.trace.source_digest != source.content_digest {
            return Err(conflict("source content digest changed"));
        }
    }

    crate::compiler::ReadBundle::from_current(current.bundle.clone())
        .and_then(|bundle| bundle.validate_identity())
        .map_err(to_conflict)?;
    if current.bundle.digest != expected_bundle_digest {
        return Err(conflict("bundle digest differs from pointer"));
    }

    let skill = &current.bundle.skill;
    if skill.content.is_empty() && skill.applicability.is_empty() {
        return Ok(ActiveSkillOutcome::Empty);
    }

    Ok(ActiveSkillOutcome::Skill(ProjectedSkill {
        skill_id: current.id.clone(),
        digest: hash(skill.content.as_bytes()),
        content_bytes: skill.content.len(),
        content: skill.content.clone(),
        applicability: skill.applicability.clone(),
    }))
}

/// Execute `view.skills.list` inside a single read-only transaction scoped to
/// `ctx.namespace()` (`plan2:D-60`, `plan2:H1-04`, `plan2:H1-05`, `plan2:H1-10`).
pub(super) async fn skills_list(
    ctx: &ViewContext,
    store: &ReadOnlyStore,
    request: &Value,
    request_bytes: usize,
    as_of_ms: i64,
) -> Result<Value> {
    let spec = paged_spec("view.skills.list")?;
    let page_req = page_request(spec, request, request_bytes, &["profile_id"])?;
    let object = request.as_object().ok_or_else(invalid_input)?;
    let profile_id = required_profile_id(object)?;

    let after_id = match page_req.after.as_deref() {
        None => None,
        Some([Key::Text(id)]) => Some(id.as_str()),
        Some(_) => return Err(invalid_cursor()),
    };

    let mut tx = ctx.begin_read(store).await?;
    let outcome = load_active_profile_skill(&mut tx, profile_id).await;
    tx.close().await?;
    let outcome = outcome?;

    let rows = match outcome {
        ActiveSkillOutcome::Empty => Vec::new(),
        ActiveSkillOutcome::Revoked { candidate_id } => {
            if after_id.is_some_and(|after| candidate_id.as_str() <= after) {
                Vec::new()
            } else {
                vec![Row {
                    item: revoked_stub(&candidate_id),
                    key: vec![Key::Text(candidate_id)],
                }]
            }
        }
        ActiveSkillOutcome::Skill(skill) => {
            if after_id.is_some_and(|after| skill.skill_id.as_str() <= after) {
                Vec::new()
            } else {
                let item = json!({
                    "skill_id": skill.skill_id,
                    "digest": skill.digest,
                    "content_bytes": skill.content_bytes,
                    "content_prefix": utf8_prefix_bytes(&skill.content, PREFIX_MAX_BYTES),
                    "applicability_prefix": utf8_prefix_bytes(&skill.applicability, PREFIX_MAX_BYTES),
                });
                vec![Row {
                    item,
                    key: vec![Key::Text(skill.skill_id)],
                }]
            }
        }
    };

    assemble_page(spec, &page_req, rows, as_of_ms, Map::new())
}

/// Execute `view.skills.search` inside a single read-only transaction scoped to
/// `ctx.namespace()`, closing the transaction before live token scoring
/// (`plan2:D-60`, `plan2:H1-04`, `plan2:H1-05`, `plan2:H1-10`).
pub(super) async fn skills_search(
    ctx: &ViewContext,
    store: &ReadOnlyStore,
    request: &Value,
    request_bytes: usize,
    as_of_ms: i64,
) -> Result<Value> {
    let spec = paged_spec("view.skills.search")?;
    let page_req = page_request(spec, request, request_bytes, &["profile_id", "query"])?;
    let object = request.as_object().ok_or_else(invalid_input)?;
    let profile_id = required_profile_id(object)?;
    let query = required_query(object)?;

    let after = match page_req.after.as_deref() {
        None => None,
        Some([Key::Int(score), Key::Text(id)]) => Some((*score, id.as_str())),
        Some(_) => return Err(invalid_cursor()),
    };

    let mut tx = ctx.begin_read(store).await?;
    let outcome = load_active_profile_skill(&mut tx, profile_id).await;
    tx.close().await?;
    let outcome = outcome?;

    let rows = match outcome {
        ActiveSkillOutcome::Empty | ActiveSkillOutcome::Revoked { .. } => Vec::new(),
        ActiveSkillOutcome::Skill(skill) => {
            let score = score_content(query, &skill.content);
            if score == 0 {
                Vec::new()
            } else {
                // Cursor keys carry the raw positive score (`plan2:H1-04`); order is
                // `(score DESC, skill_id ASC)`.
                let score_i64 = i64::try_from(score).map_err(|_| Error::Internal)?;
                let is_after = match after {
                    None => true,
                    Some((a_score, a_id)) => {
                        score_i64 < a_score
                            || (score_i64 == a_score && skill.skill_id.as_str() > a_id)
                    }
                };
                if !is_after {
                    Vec::new()
                } else {
                    let item = json!({
                        "skill_id": skill.skill_id,
                        "digest": skill.digest,
                        "content_bytes": skill.content_bytes,
                        "content_prefix": utf8_prefix_bytes(&skill.content, PREFIX_MAX_BYTES),
                        "applicability_prefix": utf8_prefix_bytes(&skill.applicability, PREFIX_MAX_BYTES),
                        "score": score,
                    });
                    vec![Row {
                        item,
                        key: vec![Key::Int(score_i64), Key::Text(skill.skill_id)],
                    }]
                }
            }
        }
    };

    assemble_page(spec, &page_req, rows, as_of_ms, Map::new())
}
