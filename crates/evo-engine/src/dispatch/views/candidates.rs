//! Read-only view handlers for `view.candidates.list`,
//! `view.candidates.pending`, and `view.candidate.diff`
//! (`plan2:AM-05`, `plan2:AM-27`, `plan2:D-69`, `plan2:D-75`, `plan2:D-86`,
//! `plan2:H1-04`, `plan2:H1-05`, `plan2:H1-06`, `plan2:H1-11`).
//!
//! All three handlers execute inside a single namespace-bound [`ReadOnlyTx`]
//! opened from [`ViewContext`] and [`ReadOnlyStore`], close the read
//! transaction before assembling JSON responses, never write to storage, and
//! never compare unrelated revocation watermarks on `view.candidate.diff`.

use super::candidate_diff::{
    CandidateDiffMeta, build_candidate_diff_response, revoked_candidate_diff_response,
};
use super::{
    Key, PAGED, Paged, Row, ViewContext, assemble_page, invalid_cursor, invalid_input,
    page_request, revoked_stub, single_request,
};
use crate::formal_authority::{EmptyRootAuthorization, ROOT_SCHEMA, content_digest};
use crate::release_store::{
    PERSISTENT_RELEASE_SCHEMA, PersistentRelease, ReadCandidate, TypedSourceRef,
};
use evo_core::contract::SkillSnapshot;
use evo_core::memory_policy::MemoryPolicyV1;
use evo_core::{
    Error, Result, Role, Strategy, Validate, canonical_fingerprint, fingerprint, identifier,
};
use evo_storage::revocation::{MAX_UPSTREAM_CLOSURE_NODES, RevocationCause};
use evo_storage::views::{ReadOnlyStore, ReadOnlyTx, ViewCandidateRow};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

const FORMAL_PARENT_SCHEMA: &str = "rsia.formal_parent_selection.v1";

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
        _ => conflict("referenced candidate or parent record failed verification"),
    }
}

fn is_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn optional_candidate_state(object: &Map<String, Value>) -> Result<Option<&str>> {
    match object.get("state") {
        None => Ok(None),
        Some(value) => {
            let state = value.as_str().ok_or_else(invalid_input)?;
            match state {
                "pending" | "approved" | "rejected" | "superseded" | "revoked" => Ok(Some(state)),
                _ => Err(invalid_input()),
            }
        }
    }
}

fn required_candidate_id(object: &Map<String, Value>) -> Result<&str> {
    let cid = object
        .get("candidate_id")
        .and_then(Value::as_str)
        .ok_or_else(invalid_input)?;
    identifier(cid).map_err(|_| invalid_input())?;
    Ok(cid)
}

fn candidate_list_item_json(row: &ViewCandidateRow) -> Value {
    json!({
        "candidate_id": row.candidate_id,
        "parent_digest": row.parent_digest,
        "bundle_digest": row.bundle_digest,
        "edit_manifest_digest": row.edit_manifest_digest,
        "report_id": row.report_id,
        "report_digest": row.report_digest,
        "profile_id": row.profile_id,
        "proposer_actor": row.proposer_actor,
        "state": row.state,
        "created_at_ms": row.created_at_ms,
    })
}

fn candidate_pending_item_json(row: &ViewCandidateRow) -> Value {
    json!({
        "candidate_id": row.candidate_id,
        "parent_digest": row.parent_digest,
        "bundle_digest": row.bundle_digest,
        "edit_manifest_digest": row.edit_manifest_digest,
        "report_id": row.report_id,
        "report_digest": row.report_digest,
        "profile_id": row.profile_id,
        "proposer_actor": row.proposer_actor,
        "created_at_ms": row.created_at_ms,
    })
}

/// Fail-closed live revocation check for candidate list rows (`plan2:H1-05`).
async fn is_listed_candidate_revoked(
    tx: &mut ReadOnlyTx,
    row: &ViewCandidateRow,
    has_tombstone: bool,
) -> Result<bool> {
    if row.state == "revoked" {
        return Ok(true);
    }
    if tx
        .revocation_dependency("artifact", &row.candidate_id)
        .await?
        .is_some()
    {
        return Ok(true);
    }
    if !has_tombstone {
        return Ok(false);
    }
    if tx
        .revocation_dependency("candidate", &row.candidate_id)
        .await?
        .is_some()
    {
        return Ok(true);
    }
    let roots = vec![
        ("artifact".to_owned(), row.candidate_id.clone()),
        ("candidate".to_owned(), row.candidate_id.clone()),
    ];
    match tx
        .revocation_upstream(&roots, MAX_UPSTREAM_CLOSURE_NODES)
        .await
    {
        Ok(Some(_)) => Ok(true),
        Ok(None) => Ok(false),
        Err(Error::Conflict(_)) => Ok(true),
        Err(other) => Err(other),
    }
}

/// Execute `view.candidates.list` inside a single read-only transaction scoped
/// to `ctx.namespace()` (`plan2:AM-27`, `plan2:D-69`, `plan2:H1-04`,
/// `plan2:H1-05`, `plan2:H1-06`).
pub(super) async fn candidates_list(
    ctx: &ViewContext,
    store: &ReadOnlyStore,
    request: &Value,
    request_bytes: usize,
    as_of_ms: i64,
) -> Result<Value> {
    let spec = paged_spec("view.candidates.list")?;
    let page_req = page_request(spec, request, request_bytes, &["state"])?;
    let object = request.as_object().ok_or_else(invalid_input)?;
    let state = optional_candidate_state(object)?;

    let after = match page_req.after.as_deref() {
        None => None,
        Some([Key::Int(created_at_ms), Key::Int(seq)]) => Some((*created_at_ms, *seq)),
        Some(_) => return Err(invalid_cursor()),
    };

    let limit = page_req.page_size.checked_add(1).ok_or(Error::Internal)?;
    let mut tx = ctx.begin_read(store).await?;
    let loaded = async {
        let rows = tx.list_candidates(state, after, limit).await?;
        let has_tombstone = tx.has_any_tombstone().await?;
        let mut pairs = Vec::with_capacity(rows.len());
        for row in rows {
            let revoked = is_listed_candidate_revoked(&mut tx, &row, has_tombstone).await?;
            pairs.push((row, revoked));
        }
        Ok::<_, Error>(pairs)
    }
    .await;
    tx.close().await?;
    let pairs = loaded?;

    let projected: Vec<Row> = pairs
        .into_iter()
        .map(|(row, revoked)| {
            let key = vec![Key::Int(row.created_at_ms), Key::Int(row.seq)];
            let item = if revoked {
                revoked_stub(&row.candidate_id)
            } else {
                candidate_list_item_json(&row)
            };
            Row { item, key }
        })
        .collect();
    assemble_page(spec, &page_req, projected, as_of_ms, Map::new())
}

/// Execute `view.candidates.pending` inside a single read-only transaction
/// scoped to `ctx.namespace()` (`plan2:AM-05`, `plan2:AM-27`, `plan2:D-69`,
/// `plan2:D-86`, `plan2:H1-04`, `plan2:H1-05`, `plan2:H1-06`, `plan2:H1-11`).
pub(super) async fn candidates_pending(
    ctx: &ViewContext,
    store: &ReadOnlyStore,
    request: &Value,
    request_bytes: usize,
    as_of_ms: i64,
) -> Result<Value> {
    let spec = paged_spec("view.candidates.pending")?;
    let page_req = page_request(spec, request, request_bytes, &[])?;

    let after = match page_req.after.as_deref() {
        None => None,
        Some([Key::Int(created_at_ms), Key::Int(seq)]) => Some((*created_at_ms, *seq)),
        Some(_) => return Err(invalid_cursor()),
    };

    let limit = page_req.page_size.checked_add(1).ok_or(Error::Internal)?;
    let mut tx = ctx.begin_read(store).await?;
    let loaded = async {
        let rows = tx.list_candidates(Some("pending"), after, limit).await?;
        let has_tombstone = tx.has_any_tombstone().await?;
        let mut pairs = Vec::with_capacity(rows.len());
        for row in rows {
            let revoked = is_listed_candidate_revoked(&mut tx, &row, has_tombstone).await?;
            pairs.push((row, revoked));
        }
        Ok::<_, Error>(pairs)
    }
    .await;
    tx.close().await?;
    let pairs = loaded?;

    let projected: Vec<Row> = pairs
        .into_iter()
        .map(|(row, revoked)| {
            let key = vec![Key::Int(row.created_at_ms), Key::Int(row.seq)];
            let item = if revoked {
                revoked_stub(&row.candidate_id)
            } else {
                candidate_pending_item_json(&row)
            };
            Row { item, key }
        })
        .collect();
    assemble_page(spec, &page_req, projected, as_of_ms, Map::new())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum ParentAuthorityWire {
    EmptyRoot { id: String },
    ApprovedRelease { release_id: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ParentSelectionWire {
    id: String,
    schema_version: String,
    authority: ParentAuthorityWire,
}

pub(super) struct DecodedCandidate {
    pub(super) parent_digest: String,
    pub(super) bundle_digest: String,
    pub(super) edit_manifest_digest: String,
    pub(super) profile_id: String,
    pub(super) skill: SkillSnapshot,
    pub(super) improver: Strategy,
    pub(super) memory_policy: Option<MemoryPolicyV1>,
    pub(super) sources: Vec<TypedSourceRef>,
}

struct BundleContent {
    skill: SkillSnapshot,
    improver: Strategy,
    memory_policy: Option<MemoryPolicyV1>,
}

struct LoadedDiffBundles {
    parent_digest: String,
    bundle_digest: String,
    edit_manifest_digest: String,
    old_bundle: BundleContent,
    new_bundle: BundleContent,
}

enum DiffLoadOutcome {
    Revoked,
    Loaded(Box<LoadedDiffBundles>),
}

/// Decode a stored release candidate through the version-agnostic
/// [`ReadCandidate`] reader and verify its bundle identity and digests.
pub(super) fn decode_candidate_record(expected_id: &str, value: Value) -> Result<DecodedCandidate> {
    let record: ReadCandidate = serde_json::from_value(value)
        .map_err(|_| conflict("release candidate failed strict decoding"))?;
    record.bundle.validate_identity().map_err(to_conflict)?;
    if record.id != expected_id
        || !is_hex64(&record.bundle_digest)
        || !is_hex64(&record.parent_digest)
        || record.bundle.digest != record.bundle_digest
        || record.bundle.profile_id != record.profile_id
        || record.bundle.parent_digest != record.parent_digest
    {
        return Err(conflict("release candidate identity mismatch"));
    }
    record.bundle.skill.validate().map_err(to_conflict)?;
    record.bundle.improver.validate().map_err(to_conflict)?;
    let memory_policy: Option<MemoryPolicyV1> = None;
    let edit_manifest_digest = canonical_fingerprint(&(
        "rsia.candidate_edit_manifest.v1",
        &record.bundle.schema_version,
        &record.bundle.parent_digest,
        &record.bundle.origins,
        &record.bundle.skill,
        &record.bundle.improver,
        &memory_policy,
    ))
    .map_err(to_conflict)?;
    Ok(DecodedCandidate {
        parent_digest: record.parent_digest.clone(),
        bundle_digest: record.bundle_digest.clone(),
        edit_manifest_digest,
        profile_id: record.profile_id.clone(),
        skill: record.bundle.skill.clone(),
        improver: record.bundle.improver.clone(),
        memory_policy,
        sources: record.sources.clone(),
    })
}

pub(super) async fn require_admin_content_witness<T: Serialize>(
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

pub(super) async fn check_two_stage_revocation(
    tx: &mut ReadOnlyTx,
    roots: &[(String, String)],
) -> Result<bool> {
    for (kind, id) in roots {
        if let Some(finding) = tx
            .revocation_dependency(kind, id)
            .await
            .map_err(to_conflict)?
        {
            return match finding.cause {
                RevocationCause::Unreadable => Err(conflict("unreadable revocation tombstone")),
                RevocationCause::Revoked | RevocationCause::Redacted => Ok(true),
            };
        }
    }
    if let Some(finding) = tx
        .revocation_upstream(roots, MAX_UPSTREAM_CLOSURE_NODES)
        .await
        .map_err(to_conflict)?
    {
        return match finding.cause {
            RevocationCause::Unreadable => Err(conflict("unreadable upstream revocation state")),
            RevocationCause::Revoked | RevocationCause::Redacted => Ok(true),
        };
    }
    Ok(false)
}

async fn load_parent_bundle(
    tx: &mut ReadOnlyTx,
    parent_digest: &str,
    expected_profile_id: &str,
) -> Result<BundleContent> {
    let sel_value = tx
        .strict_object_json("formal_parent", parent_digest)
        .await
        .map_err(to_conflict)?
        .ok_or_else(|| conflict("referenced formal parent missing"))?;
    let selection: ParentSelectionWire = serde_json::from_value(sel_value)
        .map_err(|_| conflict("formal parent selection failed strict decoding"))?;
    if selection.id != parent_digest || selection.schema_version != FORMAL_PARENT_SCHEMA {
        return Err(conflict("formal parent selection identity mismatch"));
    }
    require_admin_content_witness(tx, "formal_parent", parent_digest, &selection).await?;

    match selection.authority {
        ParentAuthorityWire::EmptyRoot { id } => {
            identifier(&id).map_err(|_| conflict("invalid empty root id"))?;
            let root_value = tx
                .strict_object_json("artifact", &id)
                .await
                .map_err(to_conflict)?
                .ok_or_else(|| conflict("referenced empty root authorization missing"))?;
            let root: EmptyRootAuthorization = serde_json::from_value(root_value)
                .map_err(|_| conflict("empty root authorization failed strict decoding"))?;
            if root.id != id
                || root.schema_version != ROOT_SCHEMA
                || root.namespace != tx.namespace()
                || root.digest().map_err(to_conflict)? != parent_digest
            {
                return Err(conflict("empty root authorization identity mismatch"));
            }
            require_admin_content_witness(tx, "artifact", &id, &root).await?;
            root.skill.validate().map_err(to_conflict)?;
            root.strategy.validate().map_err(to_conflict)?;
            Ok(BundleContent {
                skill: root.skill,
                improver: root.strategy,
                memory_policy: None,
            })
        }
        ParentAuthorityWire::ApprovedRelease { release_id } => {
            identifier(&release_id).map_err(|_| conflict("invalid parent release id"))?;
            let rel_value = tx
                .strict_object_json("release", &release_id)
                .await
                .map_err(to_conflict)?
                .ok_or_else(|| conflict("referenced parent release missing"))?;
            let release: PersistentRelease = serde_json::from_value(rel_value)
                .map_err(|_| conflict("parent release failed strict decoding"))?;
            if release.id != release_id
                || release.schema_version != PERSISTENT_RELEASE_SCHEMA
                || release.bundle_digest != parent_digest
                || release.profile_id != expected_profile_id
            {
                return Err(conflict("parent release identity mismatch"));
            }
            require_admin_content_witness(tx, "release", &release_id, &release).await?;

            identifier(&release.candidate_id)
                .map_err(|_| conflict("invalid candidate id on parent release"))?;
            let parent_cand_value = match tx
                .strict_object_json("artifact", &release.candidate_id)
                .await
                .map_err(to_conflict)?
            {
                Some(v) => v,
                None => tx
                    .strict_object_json("candidate", &release.candidate_id)
                    .await
                    .map_err(to_conflict)?
                    .ok_or_else(|| conflict("parent release candidate missing"))?,
            };
            let parent_cand = decode_candidate_record(&release.candidate_id, parent_cand_value)?;
            if parent_cand.bundle_digest != parent_digest
                || parent_cand.profile_id != expected_profile_id
            {
                return Err(conflict("parent release candidate digest mismatch"));
            }
            Ok(BundleContent {
                skill: parent_cand.skill,
                improver: parent_cand.improver,
                memory_policy: parent_cand.memory_policy,
            })
        }
    }
}

async fn load_candidate_diff_inputs(
    tx: &mut ReadOnlyTx,
    candidate_id: &str,
) -> Result<DiffLoadOutcome> {
    let cand_kind = if tx.object_row("artifact", candidate_id).await?.is_some() {
        Some("artifact")
    } else if tx.object_row("candidate", candidate_id).await?.is_some() {
        Some("candidate")
    } else {
        None
    };

    let Some(cand_kind) = cand_kind else {
        // Object row absent: still return revoked stub if its own tombstone exists,
        // 409 if the tombstone is unreadable, otherwise 404 not_found.
        if let Some(finding) = tx
            .revocation_dependency("artifact", candidate_id)
            .await
            .map_err(to_conflict)?
        {
            return match finding.cause {
                RevocationCause::Unreadable => Err(conflict("unreadable revocation tombstone")),
                RevocationCause::Revoked | RevocationCause::Redacted => {
                    Ok(DiffLoadOutcome::Revoked)
                }
            };
        }
        return Err(Error::NotFound);
    };

    // Two-stage revocation check rooted at the candidate BEFORE parsing its body
    // so redacted or tombstoned candidates never leak or fail decoding (`plan2:H1-05`).
    let cand_roots = vec![(cand_kind.to_owned(), candidate_id.to_owned())];
    if check_two_stage_revocation(tx, &cand_roots).await? {
        return Ok(DiffLoadOutcome::Revoked);
    }

    let cand_value = tx
        .strict_object_json(cand_kind, candidate_id)
        .await
        .map_err(to_conflict)?
        .ok_or(Error::NotFound)?;
    let candidate = decode_candidate_record(candidate_id, cand_value)?;

    // Also verify candidate's declared sources under two-stage revocation without
    // comparing unrelated revocation watermarks (`plan2:H1-05`).
    if !candidate.sources.is_empty() {
        let source_roots: Vec<(String, String)> = candidate
            .sources
            .iter()
            .map(|s| (s.kind.clone(), s.id.clone()))
            .collect();
        if check_two_stage_revocation(tx, &source_roots).await? {
            return Ok(DiffLoadOutcome::Revoked);
        }
    }

    let old_bundle =
        load_parent_bundle(tx, &candidate.parent_digest, &candidate.profile_id).await?;
    Ok(DiffLoadOutcome::Loaded(Box::new(LoadedDiffBundles {
        parent_digest: candidate.parent_digest,
        bundle_digest: candidate.bundle_digest,
        edit_manifest_digest: candidate.edit_manifest_digest,
        old_bundle,
        new_bundle: BundleContent {
            skill: candidate.skill,
            improver: candidate.improver,
            memory_policy: candidate.memory_policy,
        },
    })))
}

fn pretty_canonical_json<T: Serialize>(value: &T) -> Result<String> {
    // Round-trip through `serde_json::Value` so object keys are deterministically sorted.
    let val = serde_json::to_value(value).map_err(|_| Error::Internal)?;
    let mut text = serde_json::to_string_pretty(&val).map_err(|_| Error::Internal)?;
    text.push('\n');
    Ok(text)
}

fn project_bundle_files(bundle: &BundleContent) -> Result<BTreeMap<String, String>> {
    let mut files = BTreeMap::new();
    if !bundle.skill.content.is_empty() {
        files.insert("skill.content".into(), bundle.skill.content.clone());
    }
    if !bundle.skill.applicability.is_empty() {
        files.insert(
            "skill.applicability".into(),
            bundle.skill.applicability.clone(),
        );
    }
    if !bundle.skill.counterexample.is_empty() {
        files.insert(
            "skill.counterexample".into(),
            bundle.skill.counterexample.clone(),
        );
    }
    if !bundle.skill.required_capabilities.is_empty() {
        files.insert(
            "skill.required_capabilities.json".into(),
            pretty_canonical_json(&bundle.skill.required_capabilities)?,
        );
    }
    if !bundle.skill.dependencies.is_empty() {
        files.insert(
            "skill.dependencies.json".into(),
            pretty_canonical_json(&bundle.skill.dependencies)?,
        );
    }
    files.insert(
        "improver.json".into(),
        pretty_canonical_json(&bundle.improver)?,
    );
    if let Some(policy) = &bundle.memory_policy {
        files.insert("memory_policy.json".into(), pretty_canonical_json(policy)?);
    }
    Ok(files)
}

/// Enforce `packages::MAX_FILES` (100) before building a candidate diff response.
pub(super) fn enforce_diff_file_limit(
    old_files: &BTreeMap<String, String>,
    new_files: &BTreeMap<String, String>,
) -> Result<()> {
    let mut all_paths = BTreeSet::new();
    all_paths.extend(old_files.keys().map(String::as_str));
    all_paths.extend(new_files.keys().map(String::as_str));
    if all_paths.len() > crate::packages::MAX_FILES {
        return Err(Error::Conflict(format!(
            "candidate diff exceeds maximum file count {}",
            crate::packages::MAX_FILES
        )));
    }
    Ok(())
}

/// Enforce file count limit then construct the bounded per-file unified diff.
pub(super) fn build_bounded_candidate_diff(
    meta: CandidateDiffMeta<'_>,
    old_files: &BTreeMap<String, String>,
    new_files: &BTreeMap<String, String>,
) -> Result<Value> {
    enforce_diff_file_limit(old_files, new_files)?;
    build_candidate_diff_response(meta, old_files, new_files)
}

/// Execute `view.candidate.diff` inside a single read-only transaction scoped
/// to `ctx.namespace()` (`plan2:AM-27`, `plan2:D-69`, `plan2:D-75`,
/// `plan2:H1-04`, `plan2:H1-05`, `plan2:H1-11`).
pub(super) async fn candidate_diff(
    ctx: &ViewContext,
    store: &ReadOnlyStore,
    request: &Value,
    request_bytes: usize,
    as_of_ms: i64,
) -> Result<Value> {
    single_request(request, request_bytes, &["candidate_id"])?;
    let object = request.as_object().ok_or_else(invalid_input)?;
    let candidate_id = required_candidate_id(object)?;

    let mut tx = ctx.begin_read(store).await?;
    let loaded = load_candidate_diff_inputs(&mut tx, candidate_id).await;
    tx.close().await?;

    match loaded? {
        DiffLoadOutcome::Revoked => revoked_candidate_diff_response(candidate_id, as_of_ms),
        DiffLoadOutcome::Loaded(loaded) => {
            let old_files = project_bundle_files(&loaded.old_bundle)?;
            let new_files = project_bundle_files(&loaded.new_bundle)?;
            build_bounded_candidate_diff(
                CandidateDiffMeta {
                    candidate_id,
                    parent_digest: &loaded.parent_digest,
                    bundle_digest: &loaded.bundle_digest,
                    edit_manifest_digest: &loaded.edit_manifest_digest,
                    as_of_ms,
                },
                &old_files,
                &new_files,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch::views::RESPONSE_MAX_BYTES;
    use crate::dispatch::views::candidate_diff::DIFF_MAX_BYTES;

    const HEX_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HEX_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const HEX_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn meta(id: &str) -> CandidateDiffMeta<'_> {
        CandidateDiffMeta {
            candidate_id: id,
            parent_digest: HEX_A,
            bundle_digest: HEX_B,
            edit_manifest_digest: HEX_C,
            as_of_ms: 1_700_000_000_000,
        }
    }

    #[test]
    fn enforces_max_files_limit_of_100_and_truncates_diffs_over_256_kib() {
        let mut at_limit = BTreeMap::new();
        for i in 0..crate::packages::MAX_FILES {
            at_limit.insert(format!("f_{i:03}.txt"), format!("line {i}\n"));
        }
        let ok = build_bounded_candidate_diff(meta("cand-100"), &BTreeMap::new(), &at_limit)
            .expect("exactly 100 files must succeed");
        assert_eq!(ok["items"].as_array().unwrap().len(), 100);
        assert_eq!(ok["truncated"], false);

        let mut over_limit = at_limit.clone();
        over_limit.insert("f_100.txt".into(), "extra\n".into());
        let err = build_bounded_candidate_diff(meta("cand-101"), &BTreeMap::new(), &over_limit);
        assert!(
            matches!(err, Err(Error::Conflict(_))),
            "101 files must be rejected with Conflict: {err:?}"
        );

        // Diff exceeding 256 KiB sets truncated=true while staying within 256 KiB diff & 448 KiB response.
        let mut big_new = BTreeMap::new();
        for i in 0..4 {
            big_new.insert(
                format!("chunk_{i}.txt"),
                format!("{}\n", "x".repeat(90_000)),
            );
        }
        let trunc = build_bounded_candidate_diff(meta("cand-256k"), &BTreeMap::new(), &big_new)
            .expect("oversized diff must truncate cleanly");
        assert_eq!(trunc["truncated"], true);
        let items = trunc["items"].as_array().unwrap();
        assert_eq!(items.len(), 4);
        let total_diff_bytes: usize = items
            .iter()
            .map(|it| it["unified_diff"].as_str().unwrap().len())
            .sum();
        assert!(total_diff_bytes <= DIFF_MAX_BYTES);
        assert!(serde_json::to_vec(&trunc).unwrap().len() <= RESPONSE_MAX_BYTES);
        assert!(items.iter().any(|it| it["truncated"] == true));
    }

    #[test]
    fn projects_memory_policy_json_add_modify_and_remove_in_ascii_order() {
        use evo_core::memory_policy::{Bm25PlusV1, MEMORY_POLICY_SCHEMA};

        let policy_a = MemoryPolicyV1 {
            schema: MEMORY_POLICY_SCHEMA.into(),
            bm25plus: Bm25PlusV1 {
                k1_milli: 1200,
                b_milli: 750,
                delta_milli: 1000,
            },
            max_delivered: 5,
            max_context_bytes: 4096,
        };
        let policy_b = MemoryPolicyV1 {
            max_delivered: 3,
            ..policy_a.clone()
        };
        let base_skill = SkillSnapshot {
            content: "Line one.\n".into(),
            applicability: String::new(),
            counterexample: String::new(),
            required_capabilities: vec![],
            dependencies: vec![],
        };
        let next_skill = SkillSnapshot {
            content: "Line one.\nLine two.\n".into(),
            ..base_skill.clone()
        };

        let old_none = project_bundle_files(&BundleContent {
            skill: base_skill.clone(),
            improver: Strategy::default(),
            memory_policy: None,
        })
        .unwrap();
        let new_with = project_bundle_files(&BundleContent {
            skill: next_skill.clone(),
            improver: Strategy::default(),
            memory_policy: Some(policy_a.clone()),
        })
        .unwrap();
        let added =
            build_bounded_candidate_diff(meta("cand-mp-add"), &old_none, &new_with).unwrap();
        let added_items = added["items"].as_array().unwrap();
        assert_eq!(added_items.len(), 2);
        assert_eq!(added_items[0]["path"], "memory_policy.json");
        assert_eq!(added_items[0]["change"], "added");
        assert!(
            added_items[0]["unified_diff"]
                .as_str()
                .unwrap()
                .contains("rsia.memory_policy.v1")
        );
        assert_eq!(added_items[1]["path"], "skill.content");
        assert_eq!(added_items[1]["change"], "modified");
        let delta = added_items[1]["added_bytes"].as_u64().unwrap() as i64
            - added_items[1]["removed_bytes"].as_u64().unwrap() as i64;
        assert_eq!(
            delta,
            next_skill.content.len() as i64 - base_skill.content.len() as i64
        );

        let new_mod = project_bundle_files(&BundleContent {
            skill: next_skill.clone(),
            improver: Strategy::default(),
            memory_policy: Some(policy_b),
        })
        .unwrap();
        let modified =
            build_bounded_candidate_diff(meta("cand-mp-mod"), &new_with, &new_mod).unwrap();
        assert_eq!(modified["items"].as_array().unwrap().len(), 1);
        assert_eq!(modified["items"][0]["path"], "memory_policy.json");
        assert_eq!(modified["items"][0]["change"], "modified");

        let new_rm = project_bundle_files(&BundleContent {
            skill: next_skill,
            improver: Strategy::default(),
            memory_policy: None,
        })
        .unwrap();
        let removed = build_bounded_candidate_diff(meta("cand-mp-rm"), &new_with, &new_rm).unwrap();
        assert_eq!(removed["items"].as_array().unwrap().len(), 1);
        assert_eq!(removed["items"][0]["path"], "memory_policy.json");
        assert_eq!(removed["items"][0]["change"], "removed");
        assert_eq!(removed["items"][0]["added_bytes"], 0);
        assert!(removed["items"][0]["removed_bytes"].as_u64().unwrap() > 0);
    }
}
