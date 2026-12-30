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
        });
    }

    let next_parent = Some(release.expected_parent_release_id.clone());

    if release.state == PersistentReleaseState::Revoked {
        return Ok(EvaluatedRelease {
            item: revoked_stub(rel_id),
            next_parent,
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
        let item = match check_two_stage_revocation(tx, &rev_roots).await {
            Ok(true) => revoked_stub(rel_id),
            _ => unreadable_stub(rel_id),
        };
        return Ok(EvaluatedRelease { item, next_parent });
    };

    let cand_roots = vec![(cand_kind.to_owned(), release.candidate_id.clone())];
    match check_two_stage_revocation(tx, &cand_roots).await {
        Ok(true) => {
            return Ok(EvaluatedRelease {
                item: revoked_stub(rel_id),
                next_parent,
            });
        }
        Err(_) => {
            return Ok(EvaluatedRelease {
                item: unreadable_stub(rel_id),
                next_parent,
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
        });
    };
    let Ok(candidate) = decode_candidate_record(&release.candidate_id, cand_val) else {
        return Ok(EvaluatedRelease {
            item: unreadable_stub(rel_id),
            next_parent,
        });
    };
    if candidate.bundle_digest != release.bundle_digest || candidate.profile_id != profile_id {
        return Ok(EvaluatedRelease {
            item: unreadable_stub(rel_id),
            next_parent,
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
                });
            }
            Err(_) => {
                return Ok(EvaluatedRelease {
                    item: unreadable_stub(rel_id),
                    next_parent,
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
    // `truncated = true`, sort by (readable expected_pointer_epoch DESC, id ASC; unreadable last),
    // truncate to remaining output slots, and evaluate ONLY the items actually returned.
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
    if remaining_candidates.len() > remaining_slots {
        truncated = true;
        remaining_candidates.truncate(remaining_slots);
    }

    for (_, id, raw_val) in remaining_candidates {
        let eval = evaluate_release_record(tx, &id, profile_id, raw_val).await?;
        items.push(eval.item);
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
    async fn presorts_remaining_releases_and_evaluates_only_output_subset() {
        use evo_storage::{Store, sqlx};
        use std::sync::atomic::Ordering;

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("releases_lazy_eval.sqlite3");
        let store = Store::open(&db_path).await.unwrap();
        let ns = "releases-lazy-ns";
        let prof = "prof-lazy";

        // Seed 300 releases with epochs 1..=300 plus 2 unreadable-epoch releases.
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
            .await
            .unwrap();
        let mut tx = pool.begin().await.unwrap();
        for i in 1..=300usize {
            let id = format!("rel-z-{i:04}");
            let body = json!({
                "id": id,
                "schema_version": PERSISTENT_RELEASE_SCHEMA,
                "profile_id": prof,
                "expected_pointer_epoch": i,
            })
            .to_string();
            sqlx::query(
                "INSERT INTO objects (namespace, kind, id, owner, body, revision)
                 VALUES (?1, 'release', ?2, 'admin-1', ?3, 1)",
            )
            .bind(ns)
            .bind(&id)
            .bind(&body)
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        for bad_id in ["rel-a-bad-epoch-b", "rel-a-bad-epoch-a"] {
            let body = json!({
                "id": bad_id,
                "schema_version": PERSISTENT_RELEASE_SCHEMA,
                "profile_id": prof,
                "expected_pointer_epoch": "bad",
            })
            .to_string();
            sqlx::query(
                "INSERT INTO objects (namespace, kind, id, owner, body, revision)
                 VALUES (?1, 'release', ?2, 'admin-1', ?3, 1)",
            )
            .bind(ns)
            .bind(bad_id)
            .bind(&body)
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        // Also seed a small profile with tied epochs and unreadable epochs to verify exact ordering.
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
        tx.commit().await.unwrap();
        pool.close().await;

        let ro = ReadOnlyStore::from_store(&store);
        let mut rtx = ro.begin_read(ns).await.unwrap();
        TEST_EVALUATE_RELEASE_CALLS.store(0, Ordering::SeqCst);
        let snap = load_releases_chain(&mut rtx, prof).await.unwrap();
        let eval_calls = TEST_EVALUATE_RELEASE_CALLS.load(Ordering::SeqCst);
        let order_snap = load_releases_chain(&mut rtx, "prof-order").await.unwrap();
        rtx.close().await.unwrap();

        assert_eq!(snap.items.len(), MAX_CHAIN_NODES);
        assert!(snap.truncated);
        assert_eq!(
            eval_calls, MAX_CHAIN_NODES,
            "must evaluate only the {MAX_CHAIN_NODES} output releases, not all 302 scanned"
        );
        assert_eq!(snap.items[0]["id"], "rel-z-0300");
        assert_eq!(snap.items[MAX_CHAIN_NODES - 1]["id"], "rel-z-0101");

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

        store.close().await;
    }
}
