//! Read-only view handler for `view.releases.chain` (`plan2:AM-27`,
//! `plan2:D-49`, `plan2:D-69`, `plan2:D-75`, `plan2:D-121`, `plan2:H1-04`,
//! `plan2:H1-05`, `plan2:H1-06`, `plan2:H1-11`, `plan2:UV-37`, `plan2:UV-42`).
//!
//! Walks the active release chain from `profile-pointer-<profile_id>` along
//! `expected_parent_release_id`, appends remaining releases for `profile_id`
//! from the `objects(namespace, kind='release')` primary-key range (up to
//! 1,000 rows, sorted by `expected_pointer_epoch` descending then `id`
//! ascending, unreadable epochs last), caps output at 200 items and 448 KiB,
//! and enforces fail-closed stubs without ever comparing unrelated revocation
//! watermarks.

use super::candidates::{
    check_two_stage_revocation, decode_candidate_record, require_admin_content_witness,
};
use super::{
    RESPONSE_MAX_BYTES, ViewContext, canonical, invalid_input, revoked_stub, single_request,
};
use crate::release_store::{
    PERSISTENT_RELEASE_SCHEMA, PROFILE_POINTER_SCHEMA, PersistentProfilePointer,
    PersistentReleaseState,
};
use evo_core::{Error, Result, identifier};
use evo_storage::views::{ReadOnlyStore, ReadOnlyTx};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::cmp::Reverse;
use std::collections::BTreeSet;

const MAX_CHAIN_NODES: usize = 200;
const MAX_REMAINING_SCAN_ROWS: usize = 1_000;

fn conflict(reason: &'static str) -> Error {
    Error::Conflict(reason.into())
}

fn to_conflict(error: Error) -> Error {
    match error {
        Error::Conflict(message) => Error::Conflict(message),
        Error::Internal => Error::Internal,
        _ => conflict("profile pointer failed verification"),
    }
}

fn is_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_host_class(value: &str) -> bool {
    (1..=32).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Extract `host_class` when `profile_id` carries a `<base>:<host_class>:<ingress>`
/// suffix (splitting on the last two `:`; `plan2:D-121`). Returns `None` when
/// no valid host-class suffix is present.
pub(super) fn pointer_host_class_suffix(profile_id: &str) -> Option<&str> {
    let (prefix, ingress) = profile_id.rsplit_once(':')?;
    if !matches!(ingress, "http" | "mcp_bridge") {
        return None;
    }
    let (base, host_class) = prefix.rsplit_once(':')?;
    if identifier(base).is_err() || !is_host_class(host_class) {
        return None;
    }
    Some(host_class)
}

fn required_profile_id(object: &Map<String, Value>) -> Result<&str> {
    let profile_id = object
        .get("profile_id")
        .and_then(Value::as_str)
        .ok_or_else(invalid_input)?;
    identifier(profile_id).map_err(|_| invalid_input())?;
    Ok(profile_id)
}

fn unreadable_stub(id: &str) -> Value {
    json!({ "id": id, "state": "unreadable" })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PresenceWire {
    Enforced,
    Unenforced,
}

impl PresenceWire {
    fn as_str(self) -> &'static str {
        match self {
            Self::Enforced => "enforced",
            Self::Unenforced => "unenforced",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseRecordWire {
    id: String,
    schema_version: String,
    candidate_id: String,
    bundle_digest: String,
    environment_digest: String,
    profile_id: String,
    parent_digest: String,
    baseline_bundle_digest: String,
    report_id: String,
    report_digest: String,
    proposer_actor: String,
    evaluator_actor: String,
    approved_by: String,
    expected_parent_release_id: Option<String>,
    expected_pointer_epoch: u64,
    state: PersistentReleaseState,
    #[serde(default)]
    approval_presence: Option<PresenceWire>,
    #[serde(default)]
    canary_presence: Option<PresenceWire>,
    #[serde(default)]
    activate_presence: Option<PresenceWire>,
    #[serde(default)]
    delivery_environment_digest: Option<String>,
}

fn release_state_str(state: PersistentReleaseState) -> &'static str {
    match state {
        PersistentReleaseState::Approved => "approved",
        PersistentReleaseState::Canary => "canary",
        PersistentReleaseState::Active => "active",
        PersistentReleaseState::Superseded => "superseded",
        PersistentReleaseState::RolledBack => "rolled_back",
        PersistentReleaseState::Revoked => "revoked",
    }
}

fn validate_release_wire(
    expected_id: &str,
    expected_profile_id: &str,
    release: &ReleaseRecordWire,
) -> bool {
    if release.id != expected_id
        || release.schema_version != PERSISTENT_RELEASE_SCHEMA
        || release.profile_id != expected_profile_id
        || !is_hex64(&release.bundle_digest)
        || !is_hex64(&release.environment_digest)
        || !is_hex64(&release.parent_digest)
        || !is_hex64(&release.baseline_bundle_digest)
        || !is_hex64(&release.report_digest)
        || identifier(&release.candidate_id).is_err()
        || identifier(&release.report_id).is_err()
        || identifier(&release.proposer_actor).is_err()
        || identifier(&release.evaluator_actor).is_err()
        || identifier(&release.approved_by).is_err()
    {
        return false;
    }
    if let Some(parent) = &release.expected_parent_release_id
        && identifier(parent).is_err()
    {
        return false;
    }
    if let Some(delivery) = &release.delivery_environment_digest
        && !is_hex64(delivery)
    {
        return false;
    }
    true
}

struct EvaluatedRelease {
    item: Value,
    /// `Some(parent_opt)` when the release record itself decoded and passed its
    /// Admin witness; `None` when the release record itself is unreadable.
    next_parent: Option<Option<String>>,
    /// `true` when the release failed format, witness, or candidate integrity checks
    /// and yielded an `unreadable` stub; `false` for verified releases (including
    /// witnessed `revoked` stubs).
    is_unreadable: bool,
}

#[cfg(test)]
static TEST_EVALUATE_RELEASE_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

async fn evaluate_release_record(
    tx: &mut ReadOnlyTx,
    rel_id: &str,
    profile_id: &str,
    raw_value: Value,
) -> Result<EvaluatedRelease> {
    #[cfg(test)]
    TEST_EVALUATE_RELEASE_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let Ok(release) = serde_json::from_value::<ReleaseRecordWire>(raw_value.clone()) else {
        return Ok(EvaluatedRelease {
            item: unreadable_stub(rel_id),
            next_parent: None,
            is_unreadable: true,
        });
    };
    if !validate_release_wire(rel_id, profile_id, &release)
        || require_admin_content_witness(tx, "release", rel_id, &raw_value)
            .await
            .is_err()
    {
        return Ok(EvaluatedRelease {
            item: unreadable_stub(rel_id),
            next_parent: None,
            is_unreadable: true,
        });
    }

    let next_parent = Some(release.expected_parent_release_id.clone());

    if release.state == PersistentReleaseState::Revoked {
        return Ok(EvaluatedRelease {
            item: revoked_stub(rel_id),
            next_parent,
            is_unreadable: false,
        });
    }

    // Two-stage revocation check rooted at the release's candidate (never
    // comparing unrelated revocation watermarks; `plan2:H1-05`).
    let cand_kind = if tx
        .object_row("artifact", &release.candidate_id)
        .await?
        .is_some()
    {
        Some("artifact")
    } else if tx
        .object_row("candidate", &release.candidate_id)
        .await?
        .is_some()
    {
        Some("candidate")
    } else {
        None
    };

    let Some(cand_kind) = cand_kind else {
        let rev_roots = vec![("artifact".to_owned(), release.candidate_id.clone())];
        let (item, is_unreadable) = match check_two_stage_revocation(tx, &rev_roots).await {
            Ok(true) => (revoked_stub(rel_id), false),
            _ => (unreadable_stub(rel_id), true),
        };
        return Ok(EvaluatedRelease {
            item,
            next_parent,
            is_unreadable,
        });
    };

    let cand_roots = vec![(cand_kind.to_owned(), release.candidate_id.clone())];
    match check_two_stage_revocation(tx, &cand_roots).await {
        Ok(true) => {
            return Ok(EvaluatedRelease {
                item: revoked_stub(rel_id),
                next_parent,
                is_unreadable: false,
            });
        }
        Err(_) => {
            return Ok(EvaluatedRelease {
                item: unreadable_stub(rel_id),
                next_parent,
                is_unreadable: true,
            });
        }
        Ok(false) => {}
    }

    let Ok(Some(cand_val)) = tx
        .strict_object_json(cand_kind, &release.candidate_id)
        .await
    else {
        return Ok(EvaluatedRelease {
            item: unreadable_stub(rel_id),
            next_parent,
            is_unreadable: true,
        });
    };
    let Ok(candidate) = decode_candidate_record(&release.candidate_id, cand_val) else {
        return Ok(EvaluatedRelease {
            item: unreadable_stub(rel_id),
            next_parent,
            is_unreadable: true,
        });
    };
    if candidate.bundle_digest != release.bundle_digest || candidate.profile_id != profile_id {
        return Ok(EvaluatedRelease {
            item: unreadable_stub(rel_id),
            next_parent,
            is_unreadable: true,
        });
    }

    if !candidate.sources.is_empty() {
        let source_roots: Vec<(String, String)> = candidate
            .sources
            .iter()
            .map(|s| (s.kind.clone(), s.id.clone()))
            .collect();
        match check_two_stage_revocation(tx, &source_roots).await {
            Ok(true) => {
                return Ok(EvaluatedRelease {
                    item: revoked_stub(rel_id),
                    next_parent,
                    is_unreadable: false,
                });
            }
            Err(_) => {
                return Ok(EvaluatedRelease {
                    item: unreadable_stub(rel_id),
                    next_parent,
                    is_unreadable: true,
                });
            }
            Ok(false) => {}
        }
    }

    let mut obj = Map::new();
    obj.insert("id".into(), Value::String(release.id));
    obj.insert(
        "schema_version".into(),
        Value::String(release.schema_version),
    );
    obj.insert("candidate_id".into(), Value::String(release.candidate_id));
    obj.insert("bundle_digest".into(), Value::String(release.bundle_digest));
    obj.insert(
        "environment_digest".into(),
        Value::String(release.environment_digest),
    );
    obj.insert("profile_id".into(), Value::String(release.profile_id));
    obj.insert("parent_digest".into(), Value::String(release.parent_digest));
    obj.insert(
        "baseline_bundle_digest".into(),
        Value::String(release.baseline_bundle_digest),
    );
    obj.insert("report_id".into(), Value::String(release.report_id));
    obj.insert("report_digest".into(), Value::String(release.report_digest));
    obj.insert(
        "proposer_actor".into(),
        Value::String(release.proposer_actor),
    );
    obj.insert(
        "evaluator_actor".into(),
        Value::String(release.evaluator_actor),
    );
    obj.insert("approved_by".into(), Value::String(release.approved_by));
    obj.insert(
        "expected_parent_release_id".into(),
        release
            .expected_parent_release_id
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    obj.insert(
        "expected_pointer_epoch".into(),
        json!(release.expected_pointer_epoch),
    );
    obj.insert(
        "state".into(),
        Value::String(release_state_str(release.state).into()),
    );
    obj.insert(
        "approval_presence".into(),
        Value::String(
            release
                .approval_presence
                .unwrap_or(PresenceWire::Unenforced)
                .as_str()
                .into(),
        ),
    );
    obj.insert(
        "canary_presence".into(),
        Value::String(
            release
                .canary_presence
                .unwrap_or(PresenceWire::Unenforced)
                .as_str()
                .into(),
        ),
    );
    obj.insert(
        "activate_presence".into(),
        Value::String(
            release
                .activate_presence
                .unwrap_or(PresenceWire::Unenforced)
                .as_str()
                .into(),
        ),
    );
    obj.insert(
        "edit_manifest_digest".into(),
        Value::String(candidate.edit_manifest_digest),
    );
    if let Some(delivery) = release.delivery_environment_digest {
        obj.insert(
            "delivery_environment_digest".into(),
            Value::String(delivery),
        );
    }

    Ok(EvaluatedRelease {
        item: Value::Object(obj),
        next_parent,
        is_unreadable: false,
    })
}

struct ChainSnapshot {
    pointer_active_release_id: Option<String>,
    pointer_epoch: u64,
    items: Vec<Value>,
    truncated: bool,
}

async fn load_releases_chain(tx: &mut ReadOnlyTx, profile_id: &str) -> Result<ChainSnapshot> {
    // 1. Load and verify profile pointer (absent -> {null, 0}; corrupt/tampered -> 409 conflict).
    let pointer_id = format!("profile-pointer-{profile_id}");
    let (pointer_active_release_id, pointer_epoch) = match tx
        .strict_object_json("pointer", &pointer_id)
        .await
        .map_err(to_conflict)?
    {
        None => (None, 0u64),
        Some(raw_ptr) => {
            let pointer: PersistentProfilePointer = serde_json::from_value(raw_ptr.clone())
                .map_err(|_| conflict("profile pointer failed strict decoding"))?;
            if pointer.id != pointer_id
                || pointer.profile_id != profile_id
                || pointer.schema_version != PROFILE_POINTER_SCHEMA
                || pointer.active_release_id.is_some() != pointer.active_bundle_digest.is_some()
            {
                return Err(conflict("profile pointer identity mismatch"));
            }
            if let Some(rel_id) = &pointer.active_release_id {
                identifier(rel_id).map_err(|_| conflict("invalid active release id on pointer"))?;
            }
            if let Some(digest) = &pointer.active_bundle_digest
                && !is_hex64(digest)
            {
                return Err(conflict("invalid active bundle digest on pointer"));
            }
            require_admin_content_witness(tx, "pointer", &pointer_id, &raw_ptr).await?;
            (pointer.active_release_id, pointer.epoch)
        }
    };

    let mut items: Vec<Value> = Vec::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut truncated = false;

    // 2. Walk active lineage from pointer.active_release_id along expected_parent_release_id.
    let mut cursor_rel = pointer_active_release_id.clone();
    while let Some(rel_id) = cursor_rel {
        if !visited.insert(rel_id.clone()) {
            truncated = true;
            break;
        }
        if items.len() >= MAX_CHAIN_NODES {
            truncated = true;
            break;
        }
        let raw_opt = match tx.strict_object_json("release", &rel_id).await {
            Ok(opt) => opt,
            Err(_) => {
                items.push(unreadable_stub(&rel_id));
                truncated = true;
                break;
            }
        };
        let Some(raw_val) = raw_opt else {
            items.push(unreadable_stub(&rel_id));
            truncated = true;
            break;
        };
        let eval = evaluate_release_record(tx, &rel_id, profile_id, raw_val).await?;
        items.push(eval.item);
        match eval.next_parent {
            Some(next) => cursor_rel = next,
            None => {
                truncated = true;
                break;
            }
        }
    }

    // 3. Scan remaining releases in objects(namespace, kind='release') by id ASC, max 1,000 rows.
    // Pre-filter already-visited lineage nodes, surface unparseable release records via
    // `truncated = true`, sort candidates by (readable expected_pointer_epoch DESC, id ASC;
    // unreadable last), then evaluate one by one: verified releases fill remaining output slots
    // first and stop as soon as slots are full, while failing/unwitnessed (`unreadable`) records
    // are deferred and appended at the end only if slots remain.
    let mut scanned = tx.list_release_objects(MAX_REMAINING_SCAN_ROWS + 1).await?;
    if scanned.len() > MAX_REMAINING_SCAN_ROWS {
        truncated = true;
        scanned.truncate(MAX_REMAINING_SCAN_ROWS);
    }

    let mut remaining_candidates: Vec<(Option<u64>, String, Value)> = Vec::new();
    for (id, parsed_opt) in scanned {
        if visited.contains(&id) {
            continue;
        }
        let Some(raw_val) = parsed_opt else {
            // Cannot determine which profile_id this unparseable release belongs to;
            // omit from items and signal the gap via the existing `truncated` flag.
            truncated = true;
            continue;
        };
        let Some(schema) = raw_val.get("schema_version").and_then(Value::as_str) else {
            truncated = true;
            continue;
        };
        if schema != PERSISTENT_RELEASE_SCHEMA {
            continue;
        }
        let Some(row_profile_id) = raw_val.get("profile_id").and_then(Value::as_str) else {
            truncated = true;
            continue;
        };
        if row_profile_id != profile_id {
            continue;
        }
        let sort_epoch = raw_val
            .get("expected_pointer_epoch")
            .and_then(Value::as_u64);
        remaining_candidates.push((sort_epoch, id, raw_val));
    }

    // Readable expected_pointer_epoch descending, id ascending; unreadable epochs last (id ascending).
    remaining_candidates.sort_by(|(ea, ida, _), (eb, idb, _)| {
        (ea.is_none(), Reverse(ea.unwrap_or(0)), ida.as_str()).cmp(&(
            eb.is_none(),
            Reverse(eb.unwrap_or(0)),
            idb.as_str(),
        ))
    });

    let remaining_slots = MAX_CHAIN_NODES.saturating_sub(items.len());
    let mut good_items: Vec<Value> = Vec::with_capacity(remaining_slots);
    let mut bad_items: Vec<Value> = Vec::new();
    let mut candidates_iter = remaining_candidates.into_iter();

    if remaining_slots == 0 {
        if candidates_iter.next().is_some() {
            truncated = true;
        }
    } else {
        while let Some((_, id, raw_val)) = candidates_iter.next() {
            let eval = evaluate_release_record(tx, &id, profile_id, raw_val).await?;
            if eval.is_unreadable {
                bad_items.push(eval.item);
            } else {
                good_items.push(eval.item);
                if good_items.len() == remaining_slots {
                    if candidates_iter.next().is_some() {
                        truncated = true;
                    }
                    break;
                }
            }
        }
        items.extend(good_items);
        let slots_left = MAX_CHAIN_NODES.saturating_sub(items.len());
        if bad_items.len() > slots_left {
            truncated = true;
            bad_items.truncate(slots_left);
        }
        items.extend(bad_items);
    }

    Ok(ChainSnapshot {
        pointer_active_release_id,
        pointer_epoch,
        items,
        truncated,
    })
}

fn build_chain_envelope(
    snapshot: &ChainSnapshot,
    items: &[Value],
    truncated: bool,
    uncertified: Option<bool>,
    as_of_ms: i64,
) -> Value {
    json!({
        "as_of_ms": as_of_ms,
        "items": items,
        "memory_policy_enablement": Value::Null,
        "next_cursor": Value::Null,
        "pointer": {
            "active_release_id": snapshot.pointer_active_release_id,
            "epoch": snapshot.pointer_epoch,
        },
        "truncated": truncated,
        "uncertified": uncertified,
    })
}

/// Execute `view.releases.chain` inside a single read-only transaction scoped
/// to `ctx.namespace()` (`plan2:H1-04`, `plan2:H1-05`, `plan2:H1-06`,
/// `plan2:H1-11`, `plan2:UV-37`, `plan2:D-121`).
pub(super) async fn releases_chain(
    ctx: &ViewContext,
    store: &ReadOnlyStore,
    request: &Value,
    request_bytes: usize,
    as_of_ms: i64,
) -> Result<Value> {
    single_request(request, request_bytes, &["profile_id"])?;
    let object = request.as_object().ok_or_else(invalid_input)?;
    let profile_id = required_profile_id(object)?;

    // Fail-closed until host certification storage lands (`plan2:D-121`, `plan2:AM-41`):
    // `null` when no `<host_class>:<ingress>` suffix, `true` when suffixed.
    let uncertified = pointer_host_class_suffix(profile_id).map(|_| true);

    let mut tx = ctx.begin_read(store).await?;
    let loaded = load_releases_chain(&mut tx, profile_id).await;
    tx.close().await?;
    let snapshot = loaded?;

    // Enforce the 448 KiB canonical JCS response cap by trimming trailing items
    // and marking `truncated = true` if needed (`plan2:D-69`, `plan2:H1-04`).
    let mut keep = snapshot.items.len();
    let mut truncated = snapshot.truncated;
    loop {
        let response = build_chain_envelope(
            &snapshot,
            &snapshot.items[..keep],
            truncated,
            uncertified,
            as_of_ms,
        );
        if canonical(&response)?.len() <= RESPONSE_MAX_BYTES {
            return Ok(response);
        }
        if keep == 0 {
            return Err(conflict(
                "releases chain envelope exceeds response byte limit",
            ));
        }
        keep -= 1;
        truncated = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointer_host_class_suffix_parses_last_two_colons_strictly() {
        assert_eq!(pointer_host_class_suffix("plain-profile"), None);
        assert_eq!(pointer_host_class_suffix("a:b"), None);
        assert_eq!(
            pointer_host_class_suffix("base:claude-code:http"),
            Some("claude-code")
        );
        assert_eq!(
            pointer_host_class_suffix("org:team:base:claude-code-2:mcp_bridge"),
            Some("claude-code-2")
        );
        assert_eq!(pointer_host_class_suffix("base:Claude:http"), None);
        assert_eq!(pointer_host_class_suffix("base:claude-code:stdio"), None);
        assert_eq!(pointer_host_class_suffix(":claude-code:http"), None);
        assert_eq!(
            pointer_host_class_suffix(&format!("base:{}:http", "a".repeat(33))),
            None
        );
    }

    #[tokio::test]
    async fn verified_releases_precede_bad_high_epoch_records_stop_early_and_subtract_lineage() {
        use crate::formal_authority::content_digest;
        use crate::release_store::{
            PersistentRelease, RELEASE_CANDIDATE_SCHEMA, ReleaseCandidateRecord,
        };
        use evo_core::contract::{
            CompileParts, HostCapabilities, ImproverPatch, Profile, SkillPatch, SkillSnapshot,
            compile_bundle,
        };
        use evo_core::{Context, Role, Strategy, fingerprint, hash};
        use evo_storage::{Store, sqlx};
        use std::sync::atomic::Ordering;

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("releases_verified_first.sqlite3");
        let store = Store::open(&db_path).await.unwrap();
        let ns = "releases-verified-ns";
        let admin = Context::new(ns, "admin-1", Role::Admin).unwrap();

        async fn seed_candidate(
            store: &Store,
            admin: &Context,
            cand_id: &str,
            profile_id: &str,
        ) -> String {
            let profile = Profile {
                id: profile_id.into(),
                evolution_enabled: true,
                parent_digest: hash(b"parent"),
                baseline_digest: hash(b"baseline"),
            };
            let parent_skill = SkillSnapshot {
                content: format!("skill content for {cand_id}"),
                applicability: "applies".into(),
                counterexample: "counter".into(),
                required_capabilities: vec![],
                dependencies: vec![],
            };
            let bundle = compile_bundle(CompileParts {
                profile: &profile,
                parent: &parent_skill,
                baseline: &SkillSnapshot::empty(),
                parent_strategy: &Strategy::default(),
                baseline_strategy: &Strategy::default(),
                skill_patch: &SkillPatch::default(),
                improver_patch: &ImproverPatch::default(),
                caps: &HostCapabilities {
                    available: BTreeSet::new(),
                    granted: BTreeSet::new(),
                },
                revoked: &BTreeSet::new(),
            })
            .unwrap();
            let bundle_digest = bundle.digest.clone();
            let cand = ReleaseCandidateRecord {
                id: cand_id.into(),
                schema_version: RELEASE_CANDIDATE_SCHEMA.into(),
                bundle,
                bundle_digest: bundle_digest.clone(),
                environment_digest: hash(b"env"),
                profile_id: profile_id.into(),
                parent_digest: hash(b"parent"),
                proposer_actor: "proposer-1".into(),
                sources: vec![],
                revoke_watermark: 0,
            };
            let cand_val = serde_json::to_value(&cand).unwrap();
            decode_candidate_record(cand_id, cand_val).expect("fixture candidate must decode");
            let mut s = store.session().await.unwrap();
            s.put(admin, "artifact", cand_id, admin.actor(), &cand)
                .await
                .unwrap();
            s.commit().await.unwrap();
            bundle_digest
        }

        struct SeedTarget<'a> {
            profile_id: &'a str,
            cand_id: &'a str,
            bundle_digest: &'a str,
        }

        async fn seed_witnessed_release(
            s: &mut evo_storage::Session,
            admin: &Context,
            target: &SeedTarget<'_>,
            rel_id: &str,
            epoch: u64,
            parent_rel: Option<String>,
            state: PersistentReleaseState,
        ) {
            let rel = PersistentRelease {
                id: rel_id.into(),
                schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
                candidate_id: target.cand_id.into(),
                bundle_digest: target.bundle_digest.into(),
                environment_digest: hash(b"env"),
                profile_id: target.profile_id.into(),
                parent_digest: hash(b"parent"),
                baseline_bundle_digest: hash(b"baseline"),
                report_id: format!("rep-{rel_id}"),
                report_digest: hash(format!("rep-{rel_id}").as_bytes()),
                proposer_actor: "proposer-1".into(),
                evaluator_actor: "eval-1".into(),
                approved_by: admin.actor().into(),
                expected_parent_release_id: parent_rel,
                expected_pointer_epoch: epoch,
                state,
                delivery_environment_digest: None,
            };
            s.put(admin, "release", &rel.id, admin.actor(), &rel)
                .await
                .unwrap();
            let op = format!(
                "formal.admin.content.v1.{}",
                fingerprint(&(admin.namespace(), "release", rel_id)).unwrap()
            );
            let entity = fingerprint(&(
                admin.namespace(),
                "release",
                rel_id,
                content_digest(&rel).unwrap(),
            ))
            .unwrap();
            s.audit(admin, &op, &entity).await.unwrap();
        }

        // --- Profile 1: 300 real witnessed releases + 5 bad high-epoch releases ---
        let prof_big = "prof-300-good-5-bad";
        let bundle_big = seed_candidate(&store, &admin, "cand-big", prof_big).await;
        let target_big = SeedTarget {
            profile_id: prof_big,
            cand_id: "cand-big",
            bundle_digest: &bundle_big,
        };
        {
            let mut s = store.session().await.unwrap();
            for i in 1..=300u64 {
                let id = format!("rel-real-{i:04}");
                seed_witnessed_release(
                    &mut s,
                    &admin,
                    &target_big,
                    &id,
                    i,
                    None,
                    PersistentReleaseState::Approved,
                )
                .await;
            }
            s.commit().await.unwrap();
        }

        // --- Profile 2: fewer than 200 real releases + bad high/low/unreadable epoch ---
        let prof_few = "prof-few-good";
        let bundle_few = seed_candidate(&store, &admin, "cand-few", prof_few).await;
        let target_few = SeedTarget {
            profile_id: prof_few,
            cand_id: "cand-few",
            bundle_digest: &bundle_few,
        };
        {
            let mut s = store.session().await.unwrap();
            for (id, ep) in [
                ("rel-good-10", 10u64),
                ("rel-good-30", 30),
                ("rel-good-20", 20),
            ] {
                seed_witnessed_release(
                    &mut s,
                    &admin,
                    &target_few,
                    id,
                    ep,
                    None,
                    PersistentReleaseState::Approved,
                )
                .await;
            }
            s.commit().await.unwrap();
        }

        // --- Profile 3: 3-node active lineage + 205 remaining real releases ---
        let prof_lin = "prof-lineage-slots";
        let bundle_lin = seed_candidate(&store, &admin, "cand-lin", prof_lin).await;
        let target_lin = SeedTarget {
            profile_id: prof_lin,
            cand_id: "cand-lin",
            bundle_digest: &bundle_lin,
        };
        {
            let mut s = store.session().await.unwrap();
            seed_witnessed_release(
                &mut s,
                &admin,
                &target_lin,
                "rel-lin-1",
                1,
                None,
                PersistentReleaseState::Superseded,
            )
            .await;
            seed_witnessed_release(
                &mut s,
                &admin,
                &target_lin,
                "rel-lin-2",
                2,
                Some("rel-lin-1".into()),
                PersistentReleaseState::Superseded,
            )
            .await;
            seed_witnessed_release(
                &mut s,
                &admin,
                &target_lin,
                "rel-lin-3",
                3,
                Some("rel-lin-2".into()),
                PersistentReleaseState::Active,
            )
            .await;
            let ptr_id = format!("profile-pointer-{prof_lin}");
            let ptr = PersistentProfilePointer {
                id: ptr_id.clone(),
                schema_version: PROFILE_POINTER_SCHEMA.into(),
                profile_id: prof_lin.into(),
                active_release_id: Some("rel-lin-3".into()),
                active_bundle_digest: Some(bundle_lin.clone()),
                epoch: 3,
            };
            s.put(&admin, "pointer", &ptr.id, admin.actor(), &ptr)
                .await
                .unwrap();
            let op = format!(
                "formal.admin.content.v1.{}",
                fingerprint(&(admin.namespace(), "pointer", ptr_id.as_str())).unwrap()
            );
            let entity = fingerprint(&(
                admin.namespace(),
                "pointer",
                ptr_id.as_str(),
                content_digest(&ptr).unwrap(),
            ))
            .unwrap();
            s.audit(&admin, &op, &entity).await.unwrap();
            for i in 10..=214u64 {
                let id = format!("rel-rem-{i:04}");
                seed_witnessed_release(
                    &mut s,
                    &admin,
                    &target_lin,
                    &id,
                    100 + i,
                    None,
                    PersistentReleaseState::Approved,
                )
                .await;
            }
            s.commit().await.unwrap();
        }

        // --- Profile 4: exact 200 real witnessed releases + 1 bad high-epoch release ---
        let prof_exact = "prof-200-good-1-bad";
        let bundle_exact = seed_candidate(&store, &admin, "cand-exact", prof_exact).await;
        let target_exact = SeedTarget {
            profile_id: prof_exact,
            cand_id: "cand-exact",
            bundle_digest: &bundle_exact,
        };
        {
            let mut s = store.session().await.unwrap();
            for i in 1..=200u64 {
                let id = format!("rel-ex-{i:04}");
                seed_witnessed_release(
                    &mut s,
                    &admin,
                    &target_exact,
                    &id,
                    i,
                    None,
                    PersistentReleaseState::Approved,
                )
                .await;
            }
            s.commit().await.unwrap();
        }

        // Insert bad / unwitnessed / malformed rows directly via SQLite so they fail
        // format or witness validation despite carrying huge expected_pointer_epoch values.
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
            .await
            .unwrap();
        let mut tx = pool.begin().await.unwrap();
        for (idx, ep) in [
            u64::MAX,
            u64::MAX - 1,
            u64::MAX - 2,
            9_000_000_000u64,
            8_000_000_000u64,
        ]
        .into_iter()
        .enumerate()
        {
            let bad_id = format!("rel-bad-huge-{idx}");
            let body = if idx == 0 {
                // Valid wire fields but missing Admin content witness
                serde_json::to_string(&PersistentRelease {
                    id: bad_id.clone(),
                    schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
                    candidate_id: "cand-big".into(),
                    bundle_digest: bundle_big.clone(),
                    environment_digest: hash(b"env"),
                    profile_id: prof_big.into(),
                    parent_digest: hash(b"parent"),
                    baseline_bundle_digest: hash(b"baseline"),
                    report_id: "rep-bad".into(),
                    report_digest: hash(b"rep-bad"),
                    proposer_actor: "proposer-1".into(),
                    evaluator_actor: "eval-1".into(),
                    approved_by: admin.actor().into(),
                    expected_parent_release_id: None,
                    expected_pointer_epoch: ep,
                    state: PersistentReleaseState::Approved,
                    delivery_environment_digest: None,
                })
                .unwrap()
            } else {
                // Missing required wire fields
                json!({
                    "id": bad_id,
                    "schema_version": PERSISTENT_RELEASE_SCHEMA,
                    "profile_id": prof_big,
                    "expected_pointer_epoch": ep,
                })
                .to_string()
            };
            sqlx::query(
                "INSERT INTO objects (namespace, kind, id, owner, body, revision)
                 VALUES (?1, 'release', ?2, 'admin-1', ?3, 1)",
            )
            .bind(ns)
            .bind(&bad_id)
            .bind(&body)
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        // Bad rows for prof_few (huge epoch, low epoch, unreadable epoch)
        for (id, ep_val) in [
            ("rel-bad-huge", json!(999_999u64)),
            ("rel-bad-low", json!(5u64)),
            ("rel-bad-unreadable", json!("nope")),
        ] {
            let body = json!({
                "id": id,
                "schema_version": PERSISTENT_RELEASE_SCHEMA,
                "profile_id": prof_few,
                "expected_pointer_epoch": ep_val,
            })
            .to_string();
            sqlx::query(
                "INSERT INTO objects (namespace, kind, id, owner, body, revision)
                 VALUES (?1, 'release', ?2, 'admin-1', ?3, 1)",
            )
            .bind(ns)
            .bind(id)
            .bind(&body)
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        // Tie-break & unreadable-epoch ordering when all rows are bad
        for (id, ep_val) in [
            ("rel-tie-b", json!(7)),
            ("rel-tie-a", json!(7)),
            ("rel-low-3", json!(3)),
            ("rel-bad-b", json!("nope")),
            ("rel-bad-a", json!(null)),
        ] {
            let body = json!({
                "id": id,
                "schema_version": PERSISTENT_RELEASE_SCHEMA,
                "profile_id": "prof-order",
                "expected_pointer_epoch": ep_val,
            })
            .to_string();
            sqlx::query(
                "INSERT INTO objects (namespace, kind, id, owner, body, revision)
                 VALUES (?1, 'release', ?2, 'admin-1', ?3, 1)",
            )
            .bind(ns)
            .bind(id)
            .bind(&body)
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        // Single bad high-epoch row for prof_exact (tests truncated=true when candidates_iter is exhausted)
        sqlx::query(
            "INSERT INTO objects (namespace, kind, id, owner, body, revision)
             VALUES (?1, 'release', 'rel-ex-bad-top', 'admin-1', ?2, 1)",
        )
        .bind(ns)
        .bind(
            json!({
                "id": "rel-ex-bad-top",
                "schema_version": PERSISTENT_RELEASE_SCHEMA,
                "profile_id": prof_exact,
                "expected_pointer_epoch": u64::MAX,
            })
            .to_string(),
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        pool.close().await;

        let ro = ReadOnlyStore::from_store(&store);
        let mut rtx = ro.begin_read(ns).await.unwrap();

        // 1. 300 real + 5 huge-epoch bad -> all 200 returned are real, truncated=true, early stop at 205 evals.
        TEST_EVALUATE_RELEASE_CALLS.store(0, Ordering::SeqCst);
        let snap_big = load_releases_chain(&mut rtx, prof_big).await.unwrap();
        let eval_big = TEST_EVALUATE_RELEASE_CALLS.load(Ordering::SeqCst);
        assert_eq!(snap_big.items.len(), MAX_CHAIN_NODES);
        assert!(snap_big.truncated);
        assert!(
            snap_big.items.iter().all(|it| it["state"] == "approved"),
            "no bad release may evict real releases from the 200-item page: first={:?}",
            snap_big.items.first()
        );
        assert_eq!(snap_big.items[0]["id"], "rel-real-0300");
        assert_eq!(snap_big.items[MAX_CHAIN_NODES - 1]["id"], "rel-real-0101");
        assert_eq!(
            eval_big,
            MAX_CHAIN_NODES + 5,
            "must stop immediately once {MAX_CHAIN_NODES} good releases are found (5 bad + 200 good, not all 305)"
        );

        // 2. Fewer than 200 real releases -> good items first (epoch DESC), bad items at the end.
        let snap_few = load_releases_chain(&mut rtx, prof_few).await.unwrap();
        assert!(!snap_few.truncated);
        let few_ids: Vec<&str> = snap_few
            .items
            .iter()
            .map(|it| it["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            few_ids,
            vec![
                "rel-good-30",
                "rel-good-20",
                "rel-good-10",
                "rel-bad-huge",
                "rel-bad-low",
                "rel-bad-unreadable",
            ]
        );
        assert_eq!(snap_few.items[0]["state"], "approved");
        assert_eq!(snap_few.items[2]["state"], "approved");
        assert_eq!(snap_few.items[3]["state"], "unreadable");
        assert_eq!(snap_few.items[5]["state"], "unreadable");

        // 3. Remaining slots MUST subtract active lineage length (3 lineage + 197 remaining = 200).
        TEST_EVALUATE_RELEASE_CALLS.store(0, Ordering::SeqCst);
        let snap_lin = load_releases_chain(&mut rtx, prof_lin).await.unwrap();
        let eval_lin = TEST_EVALUATE_RELEASE_CALLS.load(Ordering::SeqCst);
        assert_eq!(
            snap_lin.items.len(),
            MAX_CHAIN_NODES,
            "total items (lineage + remaining) must not exceed {MAX_CHAIN_NODES}"
        );
        assert!(snap_lin.truncated);
        assert_eq!(eval_lin, MAX_CHAIN_NODES);
        assert_eq!(snap_lin.items[0]["id"], "rel-lin-3");
        assert_eq!(snap_lin.items[1]["id"], "rel-lin-2");
        assert_eq!(snap_lin.items[2]["id"], "rel-lin-1");
        assert_eq!(snap_lin.items[3]["id"], "rel-rem-0214");
        assert_eq!(snap_lin.items[MAX_CHAIN_NODES - 1]["id"], "rel-rem-0018");

        // 4. Exact 200 real + 1 bad high-epoch -> 200 real items and truncated=true (bad record didn't fit).
        let snap_exact = load_releases_chain(&mut rtx, prof_exact).await.unwrap();
        assert_eq!(snap_exact.items.len(), MAX_CHAIN_NODES);
        assert!(
            snap_exact.truncated,
            "omitting a deferred bad record when 200 good records fill all slots must set truncated=true"
        );
        assert!(snap_exact.items.iter().all(|it| it["state"] == "approved"));

        // 5. Tie-break & unreadable-last ordering among bad rows.
        let order_snap = load_releases_chain(&mut rtx, "prof-order").await.unwrap();
        let ordered_ids: Vec<&str> = order_snap
            .items
            .iter()
            .map(|it| it["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            ordered_ids,
            vec![
                "rel-tie-a",
                "rel-tie-b",
                "rel-low-3",
                "rel-bad-a",
                "rel-bad-b"
            ]
        );

        rtx.close().await.unwrap();
        store.close().await;
    }
}
