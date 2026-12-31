//! Synchronous Admin command handler for `findings.ack`
//! (`plan2:AM-07`, `plan2:AM-54`, `plan2:D-95`, `plan2:D-111`, `plan2:D-121`,
//! `plan2:H3-04`, `plan2:RV-18`).
//!
//! Runs inside a single write transaction:
//! 1. Strict request decoding (`{request_key, finding_key, note?}`, no unknown
//!    keys, `note` omit-only and at most 512 UTF-8 bytes).
//! 2. Replay-first on `("artifact", "fack-<finding_key>")` — returns the stored
//!    record with `replayed: true` and zero writes without recomputing findings.
//! 3. Recomputes the uncapped watcher candidate set in the same transaction;
//!    absent `finding_key` returns `404 not_found`, non-ackable kinds
//!    (`dev_channel_active`, `policy_unverified_benefit`) return `409 finding_not_ackable`.
//! 4. Checks instance-wide `finding_acks` capacity (`store.limits().finding_acks`,
//!    default `MAX_FINDING_ACKS = 10_000`); if full, scans stored `fack-*`
//!    records along the `objects` primary-key range in the same transaction,
//!    deletes acknowledgements outside the active candidate set, and re-checks;
//!    if still at capacity, rolls back (zero writes) and returns
//!    `409 finding_ack_capacity_exceeded`.
//! 5. Writes 1 `rsia.finding_ack.v1` artifact (`note_sha256: null` when `note`
//!    omitted, `SHA-256(note)` otherwise, raw note never stored) and 1 audit row,
//!    commits, and returns `{"ack": ..., "replayed": false}`.

use super::views::findings::{catalog_operations, describe_findings_inputs, kind_str};
use super::*;
use crate::monitoring::findings::Finding;
use evo_core::{Error, hash, identifier};
use evo_storage::views::{FINDING_ACK_SCHEMA, FindingAckRecord};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub(super) const OPERATIONS: [&str; 1] = ["findings.ack"];

const MAX_NOTE_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
struct FindingsAckRequest {
    request_key: String,
    finding_key: String,
    note: Option<String>,
}

fn is_lower_hex32(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_request(payload: &Value) -> std::result::Result<FindingsAckRequest, CommandError> {
    let invalid = || CommandError::refusal("invalid_input");
    let obj = payload.as_object().ok_or_else(invalid)?;
    for key in obj.keys() {
        if !matches!(key.as_str(), "request_key" | "finding_key" | "note") {
            return Err(invalid());
        }
    }
    let request_key = obj
        .get("request_key")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    if identifier(request_key).is_err() {
        return Err(invalid());
    }
    let finding_key = obj
        .get("finding_key")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    if !is_lower_hex32(finding_key) {
        return Err(invalid());
    }
    let note = match obj.get("note") {
        None => None,
        Some(value) => {
            let text = value.as_str().ok_or_else(invalid)?;
            if text.len() > MAX_NOTE_BYTES {
                return Err(invalid());
            }
            Some(text.to_owned())
        }
    };
    Ok(FindingsAckRequest {
        request_key: request_key.to_owned(),
        finding_key: finding_key.to_owned(),
        note,
    })
}

fn select_ackable_finding<'a>(
    candidates: &'a [Finding],
    finding_key: &str,
) -> std::result::Result<&'a Finding, CommandError> {
    let finding = candidates
        .iter()
        .find(|item| item.finding_key == finding_key)
        .ok_or(CommandError::Engine(Error::NotFound))?;
    if !finding.kind.ackable() {
        return Err(CommandError::refusal("finding_not_ackable"));
    }
    Ok(finding)
}

pub(super) async fn run(
    ctx: &Context,
    store: &Store,
    _config: &CommandConfig,
    operation: &str,
    payload: Value,
) -> std::result::Result<Value, CommandError> {
    if operation != "findings.ack" {
        return Err(Error::Internal.into());
    }
    let req = parse_request(&payload)?;
    let ops = catalog_operations();
    let limit = store.limits().finding_acks;

    let mut session = store.session().await?;

    // 1. Replay-first before recomputing findings (`plan2:H3-04`).
    if let Some(existing) = session.read_finding_ack(ctx, &req.finding_key).await? {
        drop(session);
        return Ok(json!({
            "ack": existing,
            "replayed": true,
        }));
    }

    // 2. Recompute uncapped candidate findings in the same write transaction.
    let as_of_ms = store.now_millis()?;
    let inputs = session.collect_findings_inputs(ctx, as_of_ms, &ops).await?;
    let (candidates, _) = describe_findings_inputs(&inputs, as_of_ms)?;
    let finding = select_ackable_finding(&candidates, &req.finding_key)?;
    let finding_kind = kind_str(finding.kind).to_owned();

    // 3. Enforce instance-wide finding_acks limit, dropping stale acks first in the same tx.
    let mut total = session.count_finding_acks_instance().await?;
    if total >= limit {
        let active_keys: BTreeSet<String> = candidates
            .iter()
            .map(|item| item.finding_key.clone())
            .collect();
        let dropped = session
            .delete_stale_finding_acks_in_namespace(ctx.namespace(), &active_keys)
            .await?;
        total = total.saturating_sub(dropped);

        if total >= limit {
            let namespaces = session.finding_ack_namespaces().await?;
            for other_ns in namespaces {
                if other_ns == ctx.namespace() {
                    continue;
                }
                let other_inputs = session
                    .collect_findings_inputs_for_namespace(&other_ns, as_of_ms, &ops)
                    .await?;
                let (other_candidates, _) = describe_findings_inputs(&other_inputs, as_of_ms)?;
                let other_keys: BTreeSet<String> = other_candidates
                    .into_iter()
                    .map(|item| item.finding_key)
                    .collect();
                session
                    .delete_stale_finding_acks_in_namespace(&other_ns, &other_keys)
                    .await?;
            }
            total = session.count_finding_acks_instance().await?;
        }

        if total >= limit {
            drop(session);
            return Err(CommandError::refusal("finding_ack_capacity_exceeded"));
        }
    }

    // 4. Write 1 rsia.finding_ack.v1 artifact and 1 audit record in the same transaction.
    let ack = FindingAckRecord {
        schema_version: FINDING_ACK_SCHEMA.to_owned(),
        id: format!("fack-{}", req.finding_key),
        finding_key: req.finding_key,
        kind: finding_kind,
        actor: ctx.actor().to_owned(),
        note_sha256: req.note.as_deref().map(|text| hash(text.as_bytes())),
        created_at_ms: as_of_ms,
    };
    session
        .put(ctx, "artifact", &ack.id, ctx.actor(), &ack)
        .await?;
    session.audit(ctx, "findings.ack", &ack.id).await?;
    session.commit().await?;

    Ok(json!({
        "ack": ack,
        "replayed": false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch::command::register;
    use crate::monitoring::findings::{Condition, Record, describe};

    #[test]
    fn parse_request_validates_strict_schema_and_note_bounds() {
        let key = "0123456789abcdef0123456789abcdef";
        let ok_no_note =
            parse_request(&json!({"request_key": "rk-1", "finding_key": key})).unwrap();
        assert_eq!(ok_no_note.note, None);

        let ok_empty =
            parse_request(&json!({"request_key": "rk-2", "finding_key": key, "note": ""})).unwrap();
        assert_eq!(ok_empty.note.as_deref(), Some(""));

        let ok_max = parse_request(&json!({
            "request_key": "rk-3",
            "finding_key": key,
            "note": "x".repeat(512),
        }))
        .unwrap();
        assert_eq!(ok_max.note.as_deref().map(str::len), Some(512));

        for bad in [
            json!({"request_key": "rk-1", "finding_key": key, "note": null}),
            json!({"request_key": "rk-1", "finding_key": key, "note": "x".repeat(513)}),
            json!({"request_key": "rk-1", "finding_key": key, "extra": 1}),
            json!({"request_key": "rk-1", "finding_key": "ABCDEF0123456789abcdef0123456789"}),
            json!({"request_key": "", "finding_key": key}),
        ] {
            let err = parse_request(&bad).unwrap_err();
            assert!(matches!(
                err,
                CommandError::Refusal {
                    code: "invalid_input",
                    details: None
                }
            ));
            register::assert_details(&err);
        }
    }

    #[test]
    fn select_ackable_finding_rejects_non_ackable_kinds_and_missing_key() {
        let as_of = 1_700_000_000_000i64;
        let dev = describe(
            &Condition::DevChannelActive {
                target: "default".into(),
                enablement: Record {
                    id: "dev-en-1".into(),
                    at_ms: as_of - 1_000,
                },
            },
            as_of,
        )
        .unwrap()
        .unwrap();
        let pol = describe(
            &Condition::PolicyUnverifiedBenefit {
                pointer: "default".into(),
                enablement: Record {
                    id: "pol-en-1".into(),
                    at_ms: as_of - 1_000,
                },
            },
            as_of,
        )
        .unwrap()
        .unwrap();
        let rb = describe(
            &Condition::RollbackRecorded {
                profile_id: "default".into(),
                release_id: "rel-1".into(),
            },
            as_of,
        )
        .unwrap()
        .unwrap();

        let candidates = vec![dev.clone(), pol.clone(), rb.clone()];

        for non_ackable in [&dev, &pol] {
            let err = select_ackable_finding(&candidates, &non_ackable.finding_key).unwrap_err();
            assert!(matches!(
                err,
                CommandError::Refusal {
                    code: "finding_not_ackable",
                    details: None
                }
            ));
            register::assert_details(&err);
        }
        assert_eq!(
            select_ackable_finding(&candidates, &rb.finding_key)
                .unwrap()
                .finding_key,
            rb.finding_key
        );
        assert!(matches!(
            select_ackable_finding(&candidates, &"f".repeat(32)),
            Err(CommandError::Engine(Error::NotFound))
        ));
        register::assert_details(&CommandError::refusal("finding_ack_capacity_exceeded"));
    }
}
