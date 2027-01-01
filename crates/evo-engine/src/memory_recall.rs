//! The memory material of one read: which selected records are delivered, the
//! wrapped `memory_context`, and the receipt (plan2:A2-09, plan2:A2-14,
//! plan2:ER-15). Called by prepare with an already resolved policy.
use crate::memory_extract::echo::correction_body_has_wrapper;
use evo_core::memory_policy::MemoryPolicyV1;
use evo_core::{Context, Error, Result, canonical_fingerprint, hash};
use evo_storage::Session;
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::recall::{
    RecallCandidate, RecallMode, RecallQuery, RecallReceiptInput,
};
use evo_storage::revocation::ServiceRunIngress;
use serde::{Deserialize, Serialize};
use serde_json::json;

type MemoryResult<T> = std::result::Result<T, MemoryError>;

/// `policy_digest` of a read without an effective policy.
const NO_POLICY: &str = "none";

#[derive(Debug, Clone)]
pub struct MemoryRecallInput<'a> {
    pub bank_id: &'a str,
    pub bank_epoch_id: &'a str,
    pub scope_chain: &'a [String],
    pub session_id: Option<&'a str>,
    pub snapshot_id: Option<&'a str>,
    pub mode: RecallMode,
    pub query: &'a str,
    pub policy: Option<&'a MemoryPolicyV1>,
    pub request_key: &'a str,
    pub request_payload_sha256: &'a str,
    pub run_id: &'a str,
    pub actor_host_class: &'a str,
    pub source_ingress: Option<ServiceRunIngress>,
}

/// `sha256` and `bytes` cover everything between the two tags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemoryContext {
    pub text: String,
    pub sha256: String,
    pub bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecallReceipt {
    pub receipt_id: String,
    pub snapshot_id: Option<String>,
    pub bank_id: String,
    pub bank_epoch_id: String,
    pub read_watermark_seq: u64,
    pub ns_revoke_seq: u64,
    pub policy_digest: String,
    pub offered_ids: Vec<String>,
    pub delivered_ids: Vec<String>,
    pub attached_status: &'static str,
}

/// Which text of a record was delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveredForm {
    Full,
    /// `narrative_summary` only.
    Summary,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryRecall {
    /// `None` when no record is delivered.
    pub memory_context: Option<MemoryContext>,
    pub receipt: RecallReceipt,
    /// One per delivered id, in the same order.
    pub delivered_forms: Vec<DeliveredForm>,
}

/// The v2 `request_digest` (plan2:A2-14): `base` is the digest the v1 rules
/// give, which stay as they are.
pub fn request_digest_v2(base: &str, memory_context_sha256: Option<&str>) -> Result<String> {
    canonical_fingerprint(&json!({
        "schema": "rsia.request_digest.v2",
        "base": base,
        "memory_context_sha256": memory_context_sha256,
    }))
}

/// Drops every control character but line feed and tab.
fn printable(text: &str) -> String {
    text.chars()
        .filter(|&c| matches!(c, '\n' | '\t') || !c.is_control())
        .collect()
}

/// The text of one record at `rank`, or `None` when it would carry a wrapper
/// tag into the context.
fn item(rank: usize, candidate: &RecallCandidate, form: DeliveredForm) -> Option<String> {
    let mut out = format!("[{rank}] {}", printable(&candidate.narrative_summary));
    if form == DeliveredForm::Full {
        let details = printable(candidate.own_details.as_deref().unwrap_or_default());
        if !details.is_empty() {
            out.push('\n');
            out.push_str(&details);
        }
    }
    (!correction_body_has_wrapper(&out)).then_some(out)
}

/// Wraps the bytes between the tags, the line feeds included.
fn wrap(inner: String) -> MemoryContext {
    let sha256 = hash(inner.as_bytes());
    MemoryContext {
        text: format!(
            "<rsia_memory_context watermark=\"rsia-derived:{sha256}\">{inner}</rsia_memory_context>"
        ),
        bytes: inner.len(),
        sha256,
    }
}

/// Fills the budget in rank order: the whole record, else its summary, else the
/// next record.
fn pack(
    offered: &[RecallCandidate],
    policy: &MemoryPolicyV1,
) -> (Option<MemoryContext>, Vec<String>, Vec<DeliveredForm>) {
    let budget = policy.max_context_bytes as usize;
    let mut inner = String::from("\n");
    let (mut ids, mut forms) = (Vec::new(), Vec::new());
    for candidate in offered {
        if ids.len() >= policy.max_delivered as usize {
            break;
        }
        let rank = ids.len() + 1;
        for form in [DeliveredForm::Full, DeliveredForm::Summary] {
            let Some(text) = item(rank, candidate, form) else {
                continue;
            };
            if inner.len() + text.len() + 1 > budget {
                continue;
            }
            inner.push_str(&text);
            inner.push('\n');
            ids.push(candidate.record_id.clone());
            forms.push(form);
            break;
        }
    }
    ((!ids.is_empty()).then(|| wrap(inner)), ids, forms)
}

/// Selects, packs and writes the receipt in the caller's write session, which
/// has to commit for the receipt to exist. Nothing is written on a refusal.
pub async fn recall_memory(
    session: &mut Session,
    ctx: &Context,
    input: &MemoryRecallInput<'_>,
) -> MemoryResult<MemoryRecall> {
    if let Some(policy) = input.policy {
        policy.validate()?;
    }
    let policy_digest = match input.policy {
        Some(policy) => policy.digest()?,
        None => NO_POLICY.into(),
    };
    let selection = session
        .select_memory_recall(
            ctx,
            &RecallQuery {
                bank_id: input.bank_id,
                bank_epoch_id: input.bank_epoch_id,
                scope_chain: input.scope_chain,
                session_id: input.session_id,
                snapshot_id: input.snapshot_id,
                mode: input.mode,
                text: input.query,
                ranking: input.policy.map(|policy| policy.bm25plus),
            },
        )
        .await?;
    let (memory_context, delivered_ids, delivered_forms) = match input.policy {
        Some(policy) => pack(&selection.offered, policy),
        None => (None, Vec::new(), Vec::new()),
    };
    // Fails closed: what leaves here must strip away whole, as one wrapper.
    if let Some(context) = &memory_context
        && !crate::memory_extract::echo::strips_whole(&context.text)
    {
        return Err(Error::Internal.into());
    }
    let written = session
        .write_memory_recall_receipt(
            ctx,
            &selection,
            &RecallReceiptInput {
                request_key: input.request_key,
                request_payload_sha256: input.request_payload_sha256,
                run_id: input.run_id,
                actor_host_class: input.actor_host_class,
                source_ingress: input.source_ingress,
                policy_digest: &policy_digest,
                memory_context_sha256: memory_context.as_ref().map(|c| c.sha256.as_str()),
                delivered_ids: &delivered_ids,
            },
        )
        .await?;
    Ok(MemoryRecall {
        receipt: RecallReceipt {
            receipt_id: written.receipt_id,
            snapshot_id: selection.snapshot_id,
            bank_id: selection.bank_id,
            bank_epoch_id: selection.bank_epoch_id,
            read_watermark_seq: selection.read_watermark_seq,
            ns_revoke_seq: written.ns_revoke_seq,
            policy_digest,
            offered_ids: selection
                .offered
                .into_iter()
                .map(|candidate| candidate.record_id)
                .collect(),
            delivered_ids,
            attached_status: "not_claimed",
        },
        memory_context,
        delivered_forms,
    })
}
