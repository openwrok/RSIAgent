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
    // Stored pointer ids obey `identifier(id)` (<= 128 bytes); valid profile ids
    // of length 113..=128 cannot have a stored pointer and must return an empty page
    // rather than 409 conflict (`plan2:H1-10`).
    let pointer_id = format!("profile-pointer-{profile_id}");
    if identifier(&pointer_id).is_err() {
        return Ok(ActiveSkillOutcome::Empty);
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch::views::{encode_cursor, filter_sha256};
    use crate::evidence::{StoredRunRecord, store_trace_authority};
    use crate::formal_authority::{
        EmptyRootAuthorization, FrozenCompilerProfile, PROFILE_SCHEMA, ROOT_SCHEMA,
        empty_root_strategy,
    };
    use crate::release_store::{CurrentReleaseCandidateRecord, TypedSourceRef};
    use evo_core::contract::{
        CompilePartsV3, EmptyRootContentV1, FrozenCompilerProfileContentV1, HostCapabilities,
        ImproverPatch, ParentContentV3, PatchOp, Profile, ProfileContentProofV3, SkillPatch,
        SkillSnapshot, SystemSnapshot, compile_bundle_v3,
    };
    use evo_core::evidence::{ExecutionAttestation, Purpose, TaskOrigin};
    use evo_core::optimization::{OptimizationTrace, TraceOutcome};
    use evo_core::{Context, Strategy};
    use evo_storage::Store;
    use evo_storage::lifecycle::{LifecycleStore, TypedObjectRef};
    use std::collections::BTreeSet;

    fn invalid_code(err: Error) -> String {
        match err {
            Error::Invalid(code) => code,
            other => panic!("expected Error::Invalid, got {other:?}"),
        }
    }

    async fn write_witness<T: Serialize>(
        session: &mut evo_storage::Session,
        admin: &Context,
        kind: &str,
        id: &str,
        body: &T,
    ) {
        let op = format!(
            "formal.admin.content.v1.{}",
            fingerprint(&(admin.namespace(), kind, id)).unwrap()
        );
        let entity =
            fingerprint(&(admin.namespace(), kind, id, content_digest(body).unwrap())).unwrap();
        session.audit(admin, &op, &entity).await.unwrap();
    }

    async fn seed_profile_skill(
        store: &Store,
        ns: &str,
        profile_id: &str,
        candidate_id: &str,
        content: &str,
        revoke_source: bool,
    ) {
        let admin = Context::new(ns, "admin-1", Role::Admin).unwrap();
        let host = Context::new(ns, "host-1", Role::Host).unwrap();
        let src_body = format!("trace body for {candidate_id}");
        let run_id = format!("run-{candidate_id}");
        let src = StoredTraceAuthority {
            schema_version: "rsia.optimization.source.v1".into(),
            record: StoredRunRecord {
                id: run_id.clone(),
                body: src_body.as_bytes().to_vec(),
                parent_family: "fam-skills".into(),
                task_origin: TaskOrigin::TrustedRun,
                execution_attestation: ExecutionAttestation::TrustedHost,
                purpose: Purpose::Development,
            },
            trace: OptimizationTrace {
                run_id: run_id.clone(),
                parent_family: "fam-skills".into(),
                source_digest: hash(src_body.as_bytes()),
                purpose: Purpose::Development,
                outcome: TraceOutcome::Success,
                diagnosis: None,
                excerpt: src_body.clone(),
                seed: 1,
            },
            excerpt_start: 0,
            excerpt_end: src_body.len(),
        };
        store_trace_authority(store, &host, &src).await.unwrap();
        let mut s = store.session().await.unwrap();
        let wm =
            u64::try_from(s.bump_watermark(&host, &hash(b"wm-skills")).await.unwrap()).unwrap();
        s.commit().await.unwrap();

        let caps = HostCapabilities {
            available: BTreeSet::new(),
            granted: BTreeSet::new(),
        };
        let env_digest = hash(b"env-skills");
        let snapshot = SystemSnapshot {
            schema_version: "rsia.system_snapshot.v1".into(),
            profile_id: profile_id.into(),
            host_id: "host-skills".into(),
            host_version: "1.0.0".into(),
            model_id: "model-skills".into(),
            tools: vec![],
            mandatory_context_digest: hash(b"mandatory-skills"),
        };
        let frozen = FrozenCompilerProfile {
            id: format!("prof-{candidate_id}"),
            schema_version: PROFILE_SCHEMA.into(),
            namespace: ns.into(),
            profile_id: profile_id.into(),
            version: 1,
            host_registration_id: "host-reg-1".into(),
            provider_registration_id: "prov-reg-1".into(),
            resource_instrumentation_id: None,
            system_snapshot: snapshot.clone(),
            capabilities: caps.clone(),
            environment_digest: env_digest.clone(),
            baseline_skill: SkillSnapshot::empty(),
            baseline_strategy: Strategy::default(),
            dependencies: vec![],
            purpose: Purpose::Development,
            application_order: vec!["mandatory_context".into(), "skill".into(), "task".into()],
            authorized_by: "admin-1".into(),
        };
        let root = EmptyRootAuthorization {
            id: format!("root-{candidate_id}"),
            schema_version: ROOT_SCHEMA.into(),
            namespace: ns.into(),
            profile_registration_id: frozen.id.clone(),
            profile_digest: fingerprint(&frozen).unwrap(),
            host_registration_id: "host-reg-1".into(),
            skill: SkillSnapshot::empty(),
            strategy: empty_root_strategy(),
            authorized_by: "admin-1".into(),
        };
        let profile = Profile {
            id: profile_id.into(),
            evolution_enabled: true,
            parent_digest: root.digest().unwrap(),
            baseline_digest: frozen.baseline_digest().unwrap(),
        };
        let proof = ProfileContentProofV3::from_content(
            profile,
            ParentContentV3::EmptyRoot(EmptyRootContentV1 {
                id: root.id.clone(),
                schema_version: root.schema_version.clone(),
                namespace: root.namespace.clone(),
                profile_registration_id: root.profile_registration_id.clone(),
                profile_digest: root.profile_digest.clone(),
                host_registration_id: root.host_registration_id.clone(),
                skill: root.skill.clone(),
                strategy: root.strategy.clone(),
                authorized_by: root.authorized_by.clone(),
            }),
            FrozenCompilerProfileContentV1 {
                id: frozen.id.clone(),
                schema_version: frozen.schema_version.clone(),
                namespace: frozen.namespace.clone(),
                profile_id: frozen.profile_id.clone(),
                version: frozen.version,
                host_registration_id: frozen.host_registration_id.clone(),
                provider_registration_id: frozen.provider_registration_id.clone(),
                resource_instrumentation_id: frozen.resource_instrumentation_id.clone(),
                environment_digest: frozen.environment_digest.clone(),
                system_snapshot: frozen.system_snapshot.clone(),
                capabilities: frozen.capabilities.clone(),
                baseline_skill: frozen.baseline_skill.clone(),
                baseline_strategy: frozen.baseline_strategy.clone(),
                dependencies: vec![],
                purpose: frozen.purpose,
                application_order: frozen.application_order.clone(),
                authorized_by: frozen.authorized_by.clone(),
            },
        )
        .unwrap();
        let bundle = compile_bundle_v3(CompilePartsV3 {
            content: &proof,
            skill_patch: &SkillPatch {
                content: PatchOp::Set {
                    value: content.into(),
                },
                applicability: PatchOp::Set {
                    value: "unit test applicability".into(),
                },
                counterexample: PatchOp::Set {
                    value: "unit test counterexample".into(),
                },
                required_capabilities: PatchOp::Inherit,
                dependencies: PatchOp::Inherit,
            },
            improver_patch: &ImproverPatch::default(),
            revoked: &BTreeSet::new(),
        })
        .unwrap();

        let cand = CurrentReleaseCandidateRecord {
            id: candidate_id.into(),
            schema_version: "rsia.release_candidate.v2".into(),
            bundle: bundle.clone(),
            bundle_digest: bundle.digest.clone(),
            environment_digest: env_digest.clone(),
            profile_id: profile_id.into(),
            parent_digest: bundle.parent_digest.clone(),
            proposer_actor: "worker-1".into(),
            sources: vec![TypedSourceRef {
                kind: "run".into(),
                id: run_id.clone(),
                content_digest: src.trace.source_digest.clone(),
            }],
            revoke_watermark: wm,
        };
        let rel_id = format!("rel-{candidate_id}");
        let rel = PersistentRelease {
            id: rel_id.clone(),
            schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
            candidate_id: candidate_id.into(),
            bundle_digest: bundle.digest.clone(),
            environment_digest: env_digest,
            profile_id: profile_id.into(),
            parent_digest: bundle.parent_digest.clone(),
            baseline_bundle_digest: bundle.baseline_digest.clone(),
            report_id: format!("rep-{candidate_id}"),
            report_digest: hash(candidate_id.as_bytes()),
            proposer_actor: "worker-1".into(),
            evaluator_actor: "eval-1".into(),
            approved_by: "admin-1".into(),
            expected_parent_release_id: None,
            expected_pointer_epoch: 1,
            state: PersistentReleaseState::Active,
            delivery_environment_digest: None,
        };
        let ptr_id = format!("profile-pointer-{profile_id}");
        let ptr = PersistentProfilePointer {
            id: ptr_id.clone(),
            schema_version: PROFILE_POINTER_SCHEMA.into(),
            profile_id: profile_id.into(),
            active_release_id: Some(rel_id.clone()),
            active_bundle_digest: Some(bundle.digest),
            epoch: 1,
        };

        let mut session = store.session().await.unwrap();
        session
            .put(&admin, "artifact", candidate_id, "worker-1", &cand)
            .await
            .unwrap();
        session
            .put_edge(&admin, "artifact", candidate_id, "run", &run_id)
            .await
            .unwrap();
        session
            .put(&admin, "release", &rel_id, admin.actor(), &rel)
            .await
            .unwrap();
        write_witness(&mut session, &admin, "release", &rel_id, &rel).await;
        session
            .put(&admin, "pointer", &ptr_id, admin.actor(), &ptr)
            .await
            .unwrap();
        write_witness(&mut session, &admin, "pointer", &ptr_id, &ptr).await;
        session.commit().await.unwrap();

        if revoke_source {
            LifecycleStore::begin_revoke(
                &admin,
                store,
                TypedObjectRef {
                    kind: "run".into(),
                    id: run_id.clone(),
                },
                "unit test revoke",
                1_700_000_100,
            )
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn long_profile_ids_without_pointer_return_empty_page_instead_of_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("skills-long-id.sqlite3"))
            .await
            .unwrap();
        let ro = ReadOnlyStore::from_store(&store);
        let vc = ViewContext::new("ns_skills_long").unwrap();

        // 112 -> pointer_id 128B; 113 -> pointer_id 129B; 128 -> pointer_id 144B.
        // All three are valid `identifier(profile_id)` values and must return an empty page
        // rather than 409 conflict when no pointer exists (`plan2:H1-10`).
        for len in [112usize, 113, 128] {
            let profile_id = "p".repeat(len);
            let list_req = json!({"profile_id": profile_id});
            let list_resp = skills_list(&vc, &ro, &list_req, list_req.to_string().len(), 1_000)
                .await
                .unwrap_or_else(|err| {
                    panic!("skills_list must return empty page for profile_id len {len}: {err:?}")
                });
            assert_eq!(list_resp["items"], json!([]));
            assert_eq!(list_resp["next_cursor"], Value::Null);

            let search_req = json!({"profile_id": profile_id, "query": "guidance"});
            let search_resp =
                skills_search(&vc, &ro, &search_req, search_req.to_string().len(), 1_000)
                    .await
                    .unwrap_or_else(|err| {
                        panic!(
                            "skills_search must return empty page for profile_id len {len}: {err:?}"
                        )
                    });
            assert_eq!(search_resp["items"], json!([]));
            assert_eq!(search_resp["next_cursor"], Value::Null);
        }

        // Empty, 129-byte, and bad-char profile_id values still fail validation with 400 invalid_input.
        for bad_profile in ["".to_owned(), "p".repeat(129), "bad/profile".to_owned()] {
            let list_req = json!({"profile_id": bad_profile});
            assert_eq!(
                invalid_code(
                    skills_list(&vc, &ro, &list_req, list_req.to_string().len(), 1_000)
                        .await
                        .unwrap_err()
                ),
                "invalid_input"
            );
            let search_req = json!({"profile_id": bad_profile, "query": "guidance"});
            assert_eq!(
                invalid_code(
                    skills_search(&vc, &ro, &search_req, search_req.to_string().len(), 1_000)
                        .await
                        .unwrap_err()
                ),
                "invalid_input"
            );
        }

        store.close().await;
    }

    #[tokio::test]
    async fn exact_112_byte_profile_pointer_returns_skill_and_corrupted_pointers_return_conflict() {
        use crate::dispatch::views::execute_view;
        use evo_storage::sqlx;

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("skills-112-and-corrupt.sqlite3");
        let store = Store::open(&db_path).await.unwrap();
        let ro = ReadOnlyStore::from_store(&store);

        let profile_112 = "p".repeat(112);
        let pointer_112 = format!("profile-pointer-{profile_112}");
        assert_eq!(pointer_112.len(), 128);
        assert!(identifier(&pointer_112).is_ok());

        // 1. Positive boundary case: profile_id of exactly 112 bytes (pointer_id 128 bytes)
        // with a real valid active pointer must return the active skill, not an empty page
        // (`plan2:H1-04`, `plan2:H1-10`).
        let content_112 = "alpha beta boundary guidance";
        seed_profile_skill(
            &store,
            "ns_112_ok",
            &profile_112,
            "cand-112",
            content_112,
            false,
        )
        .await;
        let vc_ok = ViewContext::new("ns_112_ok").unwrap();
        let list_req_112 = json!({"profile_id": profile_112});
        let list_resp = skills_list(
            &vc_ok,
            &ro,
            &list_req_112,
            list_req_112.to_string().len(),
            1_000,
        )
        .await
        .expect("112-byte profile_id with real pointer must succeed in skills_list");
        let list_items = list_resp["items"].as_array().unwrap();
        assert_eq!(list_items.len(), 1, "expected 1 item, got {list_resp}");
        assert_eq!(list_items[0]["skill_id"], "cand-112");
        assert_eq!(list_items[0]["digest"], hash(content_112.as_bytes()));

        let search_req_112 = json!({"profile_id": profile_112, "query": "alpha boundary"});
        let search_resp = skills_search(
            &vc_ok,
            &ro,
            &search_req_112,
            search_req_112.to_string().len(),
            1_000,
        )
        .await
        .expect("112-byte profile_id with real pointer must succeed in skills_search");
        let search_items = search_resp["items"].as_array().unwrap();
        assert_eq!(search_items.len(), 1, "expected 1 item, got {search_resp}");
        assert_eq!(search_items[0]["skill_id"], "cand-112");
        assert_eq!(search_items[0]["score"], 2);

        let via_exec = execute_view(
            &vc_ok,
            &ro,
            "view.skills.list",
            &list_req_112,
            list_req_112.to_string().len(),
            1_000,
        )
        .await
        .unwrap();
        assert_eq!(via_exec["items"].as_array().unwrap().len(), 1);

        // Helper asserting both direct handlers and `execute_view` reject a corrupted pointer
        // with `Error::Conflict` (HTTP 409) and never fall back to an empty page.
        async fn assert_corrupt_pointer_conflicts(
            ro: &ReadOnlyStore,
            ns: &str,
            profile_id: &str,
            label: &str,
        ) {
            let vc = ViewContext::new(ns).unwrap();
            let list_req = json!({"profile_id": profile_id});
            let list_err = skills_list(&vc, ro, &list_req, list_req.to_string().len(), 1_000)
                .await
                .expect_err(&format!(
                    "{label}: skills_list must fail with Conflict, not return an empty page"
                ));
            assert!(
                matches!(list_err, Error::Conflict(_)),
                "{label}: skills_list expected Error::Conflict, got {list_err:?}"
            );

            let search_req = json!({"profile_id": profile_id, "query": "alpha"});
            let search_err =
                skills_search(&vc, ro, &search_req, search_req.to_string().len(), 1_000)
                    .await
                    .expect_err(&format!(
                        "{label}: skills_search must fail with Conflict, not return an empty page"
                    ));
            assert!(
                matches!(search_err, Error::Conflict(_)),
                "{label}: skills_search expected Error::Conflict, got {search_err:?}"
            );

            for (op, req) in [
                ("view.skills.list", list_req),
                ("view.skills.search", search_req),
            ] {
                let err = execute_view(&vc, ro, op, &req, req.to_string().len(), 1_000)
                    .await
                    .expect_err(&format!(
                        "{label}: execute_view({op}) must fail with Conflict, not empty page"
                    ));
                assert!(
                    matches!(err, Error::Conflict(_)),
                    "{label}: execute_view({op}) expected Error::Conflict, got {err:?}"
                );
            }
        }

        // 2a. Corrupted raw JSON body in `objects` (malformed JSON) on 112-byte profile_id.
        seed_profile_skill(
            &store,
            "ns_112_bad_raw",
            &profile_112,
            "cand-112-raw",
            content_112,
            false,
        )
        .await;
        // 2b. Non-strict duplicate-key raw JSON in `objects` on 112-byte profile_id.
        seed_profile_skill(
            &store,
            "ns_112_dup_raw",
            &profile_112,
            "cand-112-dup",
            content_112,
            false,
        )
        .await;
        // 2c. Valid strict JSON failing `PersistentProfilePointer` schema decode.
        {
            let admin = Context::new("ns_112_bad_schema", "admin-1", Role::Admin).unwrap();
            let mut s = store.session().await.unwrap();
            let bad = json!({
                "id": pointer_112,
                "schema_version": PROFILE_POINTER_SCHEMA,
                "corrupt": true,
            });
            s.put(&admin, "pointer", &pointer_112, admin.actor(), &bad)
                .await
                .unwrap();
            s.commit().await.unwrap();
        }
        // 2d. Decodable inactive pointer missing Admin content witness must still return 409,
        // never an empty page.
        {
            let admin = Context::new("ns_112_unwitnessed", "admin-1", Role::Admin).unwrap();
            let mut s = store.session().await.unwrap();
            let unwitnessed = PersistentProfilePointer {
                id: pointer_112.clone(),
                schema_version: PROFILE_POINTER_SCHEMA.into(),
                profile_id: profile_112.clone(),
                active_release_id: None,
                active_bundle_digest: None,
                epoch: 0,
            };
            s.put(&admin, "pointer", &pointer_112, admin.actor(), &unwitnessed)
                .await
                .unwrap();
            s.commit().await.unwrap();
        }
        // 2e. Witnessed pointer with mismatched `profile_id` and witnessed inactive pointer
        // carrying an `active_bundle_digest` must both return 409, never an empty page.
        {
            let admin = Context::new("ns_std_mismatch", "admin-1", Role::Admin).unwrap();
            let mut s = store.session().await.unwrap();
            let mismatched = PersistentProfilePointer {
                id: "profile-pointer-std-prof".into(),
                schema_version: PROFILE_POINTER_SCHEMA.into(),
                profile_id: "other-prof".into(),
                active_release_id: None,
                active_bundle_digest: None,
                epoch: 0,
            };
            s.put(
                &admin,
                "pointer",
                "profile-pointer-std-prof",
                admin.actor(),
                &mismatched,
            )
            .await
            .unwrap();
            write_witness(
                &mut s,
                &admin,
                "pointer",
                "profile-pointer-std-prof",
                &mismatched,
            )
            .await;
            s.commit().await.unwrap();
        }
        {
            let admin = Context::new("ns_std_dangling_digest", "admin-1", Role::Admin).unwrap();
            let mut s = store.session().await.unwrap();
            let dangling = PersistentProfilePointer {
                id: "profile-pointer-std-prof".into(),
                schema_version: PROFILE_POINTER_SCHEMA.into(),
                profile_id: "std-prof".into(),
                active_release_id: None,
                active_bundle_digest: Some(hash(b"orphan-digest")),
                epoch: 0,
            };
            s.put(
                &admin,
                "pointer",
                "profile-pointer-std-prof",
                admin.actor(),
                &dangling,
            )
            .await
            .unwrap();
            write_witness(
                &mut s,
                &admin,
                "pointer",
                "profile-pointer-std-prof",
                &dangling,
            )
            .await;
            s.commit().await.unwrap();
        }

        // Tamper raw `objects.body` for 2a and 2b directly in SQLite.
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}?mode=rw", db_path.display()))
            .await
            .unwrap();
        // Duplicate-key JSON passes SQLite's `CHECK (json_valid(body))` yet fails
        // `strict_object_json` (`plan2:H1-10`), exercising strict-JSON conflict handling.
        let res_dup = sqlx::query(
            "UPDATE objects SET body = ?1 WHERE namespace = ?2 AND kind = 'pointer' AND id = ?3",
        )
        .bind(format!(r#"{{"id":"{pointer_112}","dup":1,"dup":2}}"#))
        .bind("ns_112_dup_raw")
        .bind(&pointer_112)
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(res_dup.rows_affected(), 1);

        // Simulate raw on-disk non-JSON corruption bypassing `CHECK (json_valid(body))`.
        let mut conn = pool.acquire().await.unwrap();
        sqlx::query("PRAGMA ignore_check_constraints = ON")
            .execute(&mut *conn)
            .await
            .unwrap();
        let res_raw = sqlx::query(
            "UPDATE objects SET body = ?1 WHERE namespace = ?2 AND kind = 'pointer' AND id = ?3",
        )
        .bind("{corrupt-json")
        .bind("ns_112_bad_raw")
        .bind(&pointer_112)
        .execute(&mut *conn)
        .await
        .unwrap();
        assert_eq!(res_raw.rows_affected(), 1);
        drop(conn);
        pool.close().await;

        assert_corrupt_pointer_conflicts(
            &ro,
            "ns_112_bad_raw",
            &profile_112,
            "malformed raw JSON pointer (112B profile)",
        )
        .await;
        assert_corrupt_pointer_conflicts(
            &ro,
            "ns_112_dup_raw",
            &profile_112,
            "duplicate-key non-strict JSON pointer (112B profile)",
        )
        .await;
        assert_corrupt_pointer_conflicts(
            &ro,
            "ns_112_bad_schema",
            &profile_112,
            "schema-invalid pointer JSON (112B profile)",
        )
        .await;
        assert_corrupt_pointer_conflicts(
            &ro,
            "ns_112_unwitnessed",
            &profile_112,
            "unwitnessed inactive pointer (112B profile)",
        )
        .await;
        assert_corrupt_pointer_conflicts(
            &ro,
            "ns_std_mismatch",
            "std-prof",
            "witnessed pointer with mismatched profile_id",
        )
        .await;
        assert_corrupt_pointer_conflicts(
            &ro,
            "ns_std_dangling_digest",
            "std-prof",
            "witnessed inactive pointer carrying active_bundle_digest",
        )
        .await;

        store.close().await;
    }

    #[tokio::test]
    async fn skills_list_and_search_enforce_page_bounds_cursors_and_conflict_mapping() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("skills-bounds.sqlite3"))
            .await
            .unwrap();
        seed_profile_skill(
            &store,
            "ns_live",
            "prof-active",
            "cand-m",
            "alpha beta guidance rule",
            false,
        )
        .await;
        seed_profile_skill(
            &store,
            "ns_rev",
            "prof-revoked",
            "cand-r",
            "secret revoked guidance",
            true,
        )
        .await;

        let ro = ReadOnlyStore::from_store(&store);
        let vc_live = ViewContext::new("ns_live").unwrap();
        let vc_rev = ViewContext::new("ns_rev").unwrap();

        // Page size bounds (1..=50 allowed; 0 and 51 rejected).
        for bad_size in [0usize, 51] {
            let req = json!({"profile_id": "prof-active", "page_size": bad_size});
            assert_eq!(
                invalid_code(
                    skills_list(&vc_live, &ro, &req, req.to_string().len(), 1)
                        .await
                        .unwrap_err()
                ),
                "view_bound_exceeded"
            );
            let sreq =
                json!({"profile_id": "prof-active", "query": "alpha", "page_size": bad_size});
            assert_eq!(
                invalid_code(
                    skills_search(&vc_live, &ro, &sreq, sreq.to_string().len(), 1)
                        .await
                        .unwrap_err()
                ),
                "view_bound_exceeded"
            );
        }
        for ok_size in [1usize, 50] {
            let req = json!({"profile_id": "prof-active", "page_size": ok_size});
            let resp = skills_list(&vc_live, &ro, &req, req.to_string().len(), 1)
                .await
                .unwrap();
            assert_eq!(resp["items"].as_array().unwrap().len(), 1);
            let sreq = json!({"profile_id": "prof-active", "query": "alpha", "page_size": ok_size});
            let sresp = skills_search(&vc_live, &ro, &sreq, sreq.to_string().len(), 1)
                .await
                .unwrap();
            assert_eq!(sresp["items"].as_array().unwrap().len(), 1);
        }

        // Query bounds: empty -> invalid_input; >256B -> view_bound_exceeded; 256B -> Ok.
        let empty_q = json!({"profile_id": "prof-active", "query": ""});
        assert_eq!(
            invalid_code(
                skills_search(&vc_live, &ro, &empty_q, empty_q.to_string().len(), 1)
                    .await
                    .unwrap_err()
            ),
            "invalid_input"
        );
        let too_long_q = json!({"profile_id": "prof-active", "query": "a".repeat(257)});
        assert_eq!(
            invalid_code(
                skills_search(&vc_live, &ro, &too_long_q, too_long_q.to_string().len(), 1)
                    .await
                    .unwrap_err()
            ),
            "view_bound_exceeded"
        );
        let max_q = json!({"profile_id": "prof-active", "query": "a".repeat(256)});
        assert!(
            skills_search(&vc_live, &ro, &max_q, max_q.to_string().len(), 1)
                .await
                .is_ok()
        );

        // `view.skills.list` cursor boundaries for active skill (`cand-m`).
        let list_spec = paged_spec("view.skills.list").unwrap();
        let active_filter = filter_sha256(&json!({"profile_id": "prof-active"})).unwrap();
        for (after_key, expected_len) in [("cand-a", 1usize), ("cand-m", 0), ("cand-z", 0)] {
            let cur =
                encode_cursor(list_spec, &active_filter, &[Key::Text(after_key.into())]).unwrap();
            let req = json!({"profile_id": "prof-active", "cursor": cur});
            let resp = skills_list(&vc_live, &ro, &req, req.to_string().len(), 1)
                .await
                .unwrap();
            assert_eq!(
                resp["items"].as_array().unwrap().len(),
                expected_len,
                "active skills_list cursor after={after_key}"
            );
        }

        // `view.skills.list` cursor boundaries for revoked placeholder (`cand-r`).
        let rev_filter = filter_sha256(&json!({"profile_id": "prof-revoked"})).unwrap();
        for (after_key, expected_len) in [("cand-a", 1usize), ("cand-r", 0), ("cand-z", 0)] {
            let cur =
                encode_cursor(list_spec, &rev_filter, &[Key::Text(after_key.into())]).unwrap();
            let req = json!({"profile_id": "prof-revoked", "cursor": cur});
            let resp = skills_list(&vc_rev, &ro, &req, req.to_string().len(), 1)
                .await
                .unwrap();
            let items = resp["items"].as_array().unwrap();
            assert_eq!(
                items.len(),
                expected_len,
                "revoked skills_list cursor after={after_key}"
            );
            if expected_len == 1 {
                assert_eq!(items[0], json!({"id": "cand-r", "state": "revoked"}));
            }
        }

        // `view.skills.search` cursor boundaries for `(score=2, skill_id="cand-m")`.
        let search_spec = paged_spec("view.skills.search").unwrap();
        let search_filter =
            filter_sha256(&json!({"profile_id": "prof-active", "query": "alpha beta"})).unwrap();
        for (a_score, a_id, expected_len) in [
            (3i64, "cand-z", 1usize), // lower score comes after higher score
            (2i64, "cand-a", 1usize), // equal score, larger id comes after
            (2i64, "cand-m", 0usize), // exact match excluded
            (2i64, "cand-z", 0usize), // equal score, smaller id excluded
            (1i64, "cand-a", 0usize), // higher score precedes lower cursor
        ] {
            let cur = encode_cursor(
                search_spec,
                &search_filter,
                &[Key::Int(a_score), Key::Text(a_id.into())],
            )
            .unwrap();
            let req = json!({"profile_id": "prof-active", "query": "alpha beta", "cursor": cur});
            let resp = skills_search(&vc_live, &ro, &req, req.to_string().len(), 1)
                .await
                .unwrap();
            assert_eq!(
                resp["items"].as_array().unwrap().len(),
                expected_len,
                "skills_search cursor after=({a_score}, {a_id})"
            );
        }

        // `to_conflict` maps non-internal storage/validation errors to Conflict while keeping Internal.
        assert!(matches!(
            to_conflict(Error::Invalid("bad".into())),
            Error::Conflict(_)
        ));
        assert!(matches!(to_conflict(Error::NotFound), Error::Conflict(_)));
        assert!(matches!(
            to_conflict(Error::Conflict("keep".into())),
            Error::Conflict(ref m) if m == "keep"
        ));
        assert!(matches!(to_conflict(Error::Internal), Error::Internal));

        store.close().await;
    }
}
