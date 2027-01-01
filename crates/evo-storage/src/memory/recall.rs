//! Candidate selection for one memory read and the write of its receipt
//! (plan2:A2-09, plan2:A2-11, plan2:D-53, plan2:AM-48).
//!
//! Both halves run in the caller's session. Selection writes nothing; the
//! receipt and its items are written inside a savepoint, so a refusal or a
//! failure leaves every table as it was. Nothing here sees or stores the
//! delivered text.
use super::error::MemoryError;
use super::ids::{receipt_id, session_scope_id};
use super::tokens::memory_tokens_v1;
use crate::revocation::{MAX_UPSTREAM_CLOSURE_NODES, ServiceRunIngress};
use crate::{Session, ensure_level0_revoke_watermark_for_write, internal};
use evo_core::capacity::MemoryLimit;
use evo_core::memory_policy::Bm25PlusV1;
use evo_core::{Context, Error, Result, Role, identifier, validate_host_class};
use sqlx::Row;
use std::collections::{BTreeMap, BTreeSet};

type MemoryResult<T> = std::result::Result<T, MemoryError>;

/// How many ranked records a receipt keeps as offered.
pub const MAX_OFFERED: usize = 50;
const MAX_DELIVERED: usize = 5;
const MAX_REQUEST_SCOPES: usize = 8;
const MAX_QUERY_BYTES: usize = 4_096;
const TOKENIZER_VERSION: &str = "memory_tokens_v1";

// A read without a snapshot sees the active rows; a snapshot sees the rows that
// were active at its watermark and are not revoked since.
const ACTIVE_IN_SCOPE: &str = "SELECT record_id,signal_sha256,commit_seq FROM memory_records WHERE bank_id=?1 AND scope_id=?2 AND state='active' AND commit_seq<=?3";
const AT_WATERMARK_IN_SCOPE: &str = "SELECT record_id,signal_sha256,commit_seq FROM memory_records WHERE bank_id=?1 AND scope_id=?2 AND commit_seq<=?3 AND (ended_seq IS NULL OR ended_seq>?3) AND state<>'revoked'";
const DOC_LENGTHS: &str = "SELECT record_id,MAX(doc_len) AS doc_len FROM memory_token_postings INDEXED BY memory_token_postings_record WHERE bank_id=?1 AND record_id IN (SELECT value FROM json_each(?2)) AND tokenizer_version=?3 GROUP BY record_id";
const MATCHES: &str = "SELECT record_id,token,term_freq FROM memory_token_postings WHERE bank_id=?1 AND token IN (SELECT value FROM json_each(?2)) AND tokenizer_version=?3 ORDER BY token,record_id";
const BODY: &str =
    "SELECT narrative_summary,own_details FROM memory_records WHERE bank_id=? AND record_id=?";
const RECEIPTS_FULL: &str =
    "SELECT EXISTS(SELECT 1 FROM memory_recall_receipts WHERE bank_id=? LIMIT 1 OFFSET ?)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecallMode {
    /// BM25Plus over the query text.
    Relevance,
    /// Newest first, for a host that has no query text.
    Recent,
}

#[derive(Debug, Clone)]
pub struct RecallQuery<'a> {
    pub bank_id: &'a str,
    pub bank_epoch_id: &'a str,
    /// As the client gave it: 1 to 8 scopes, the first preferred.
    pub scope_chain: &'a [String],
    pub session_id: Option<&'a str>,
    pub snapshot_id: Option<&'a str>,
    pub mode: RecallMode,
    pub text: &'a str,
    /// `None` without an effective policy: the read offers nothing.
    pub ranking: Option<Bm25PlusV1>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecallCandidate {
    pub record_id: String,
    pub narrative_summary: String,
    pub own_details: Option<String>,
}

/// What one read selected, in rank order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecallSelection {
    pub bank_id: String,
    pub bank_epoch_id: String,
    pub snapshot_id: Option<String>,
    pub read_watermark_seq: u64,
    pub offered: Vec<RecallCandidate>,
}

#[derive(Debug, Clone)]
pub struct RecallReceiptInput<'a> {
    pub request_key: &'a str,
    pub request_payload_sha256: &'a str,
    pub run_id: &'a str,
    pub actor_host_class: &'a str,
    pub source_ingress: Option<ServiceRunIngress>,
    /// The policy digest, or `none`.
    pub policy_digest: &'a str,
    pub memory_context_sha256: Option<&'a str>,
    /// Offered record ids, in delivery order.
    pub delivered_ids: &'a [String],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrittenReceipt {
    pub receipt_id: String,
    pub ns_revoke_seq: u64,
}

#[derive(Debug, Clone)]
struct Visible {
    record_id: String,
    /// Position of its scope in the chain.
    layer: usize,
    commit_seq: i64,
}

fn reserved(scope: &str) -> bool {
    scope.starts_with("sess:") || scope.starts_with("@session")
}

/// The scopes to read, the derived session layer first.
fn resolve_chain(ctx: &Context, query: &RecallQuery<'_>) -> MemoryResult<Vec<String>> {
    if query.scope_chain.is_empty() || query.scope_chain.len() > MAX_REQUEST_SCOPES {
        return Err(Error::Invalid("scope_chain: expected 1 to 8 scopes".into()).into());
    }
    let mut chain = Vec::with_capacity(query.scope_chain.len() + 1);
    if let Some(session_id) = query.session_id {
        identifier(session_id)?;
        chain.push(session_scope_id(ctx.namespace(), ctx.actor(), session_id)?);
    }
    for scope in query.scope_chain {
        if reserved(scope) {
            return Err(MemoryError::refused("reserved_scope_prefix"));
        }
        identifier(scope)?;
        if !chain.contains(scope) {
            chain.push(scope.clone());
        }
    }
    Ok(chain)
}

/// BM25Plus of each record that holds a query term, in micro units. The corpus
/// is the records passed in.
fn scores(
    ranking: Bm25PlusV1,
    lengths: &BTreeMap<String, i64>,
    matches: &[(String, String, i64)],
) -> BTreeMap<String, i64> {
    let mut out = BTreeMap::new();
    let total: i64 = lengths.values().sum();
    if total <= 0 {
        return out;
    }
    let docs = lengths.len() as f64;
    let average = total as f64 / docs;
    let (k1, b, delta) = (
        f64::from(ranking.k1_milli) / 1000.0,
        f64::from(ranking.b_milli) / 1000.0,
        f64::from(ranking.delta_milli) / 1000.0,
    );
    let mut frequency = BTreeMap::<&str, u64>::new();
    for (record, token, _) in matches {
        if lengths.contains_key(record) {
            *frequency.entry(token).or_default() += 1;
        }
    }
    for (record, token, term_freq) in matches {
        let Some(&length) = lengths.get(record) else {
            continue;
        };
        let idf = ((docs + 1.0) / frequency[token.as_str()] as f64).ln();
        let tf = *term_freq as f64;
        let norm = k1 * (1.0 - b + b * length as f64 / average);
        let term = idf * ((k1 + 1.0) * tf / (norm + tf) + delta);
        let score = out.entry(record.clone()).or_insert(0_i64);
        *score = score.saturating_add((term * 1_000_000.0).round() as i64);
    }
    out
}

impl Session {
    /// Ranks the records one read may see and returns the first 50. Writes
    /// nothing.
    pub async fn select_memory_recall(
        &mut self,
        ctx: &Context,
        query: &RecallQuery<'_>,
    ) -> MemoryResult<RecallSelection> {
        ctx.require(&[Role::Agent, Role::Host])?;
        if query.text.len() > MAX_QUERY_BYTES {
            return Err(Error::Invalid("query: too long".into()).into());
        }
        let mut chain = resolve_chain(ctx, query)?;
        let bank = self.memory_bank(ctx, query.bank_id).await?;
        if bank.bank_epoch_id != query.bank_epoch_id {
            return Err(MemoryError::refused("epoch_mismatch"));
        }
        let mut watermark = bank.current_seq;
        if let Some(snapshot_id) = query.snapshot_id {
            let (seq, allowed) = self.snapshot_view(ctx, query, snapshot_id).await?;
            watermark = seq;
            chain.retain(|scope| allowed.contains(scope));
        }
        let mut selection = RecallSelection {
            bank_id: bank.bank_id,
            bank_epoch_id: bank.bank_epoch_id,
            snapshot_id: query.snapshot_id.map(str::to_owned),
            read_watermark_seq: watermark,
            offered: Vec::new(),
        };
        let Some(ranking) = query.ranking else {
            return Ok(selection);
        };
        let groups = self.visible_groups(query, &chain, watermark).await?;
        for record_id in self.rank(ctx, query, ranking, groups).await? {
            let row = sqlx::query(BODY)
                .bind(query.bank_id)
                .bind(&record_id)
                .fetch_one(&mut *self.tx)
                .await
                .map_err(internal)?;
            selection.offered.push(RecallCandidate {
                narrative_summary: row.try_get("narrative_summary").map_err(internal)?,
                own_details: row.try_get("own_details").map_err(internal)?,
                record_id,
            });
        }
        Ok(selection)
    }

    async fn snapshot_view(
        &mut self,
        ctx: &Context,
        query: &RecallQuery<'_>,
        snapshot_id: &str,
    ) -> MemoryResult<(u64, BTreeSet<String>)> {
        identifier(snapshot_id)?;
        let row = sqlx::query(
            "SELECT s.bank_epoch_id,s.allowed_scopes_json,s.read_watermark_seq,s.expires_at_ms FROM memory_snapshots s JOIN memory_banks b ON b.bank_id=s.bank_id WHERE s.snapshot_id=? AND s.bank_id=? AND b.namespace=?",
        )
        .bind(snapshot_id)
        .bind(query.bank_id)
        .bind(ctx.namespace())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(internal)?
        .ok_or(Error::NotFound)?;
        let epoch: String = row.try_get("bank_epoch_id").map_err(internal)?;
        if epoch != query.bank_epoch_id {
            return Err(MemoryError::refused("epoch_mismatch"));
        }
        let expires: i64 = row.try_get("expires_at_ms").map_err(internal)?;
        if expires <= self.now_millis()? {
            return Err(MemoryError::refused("snapshot_expired"));
        }
        let allowed: String = row.try_get("allowed_scopes_json").map_err(internal)?;
        let seq: i64 = row.try_get("read_watermark_seq").map_err(internal)?;
        Ok((
            u64::try_from(seq).map_err(internal)?,
            serde_json::from_str(&allowed).map_err(internal)?,
        ))
    }

    /// The visible records by signal, each group ordered by chain position.
    async fn visible_groups(
        &mut self,
        query: &RecallQuery<'_>,
        chain: &[String],
        watermark: u64,
    ) -> MemoryResult<Vec<Vec<Visible>>> {
        let sql = if query.snapshot_id.is_some() {
            AT_WATERMARK_IN_SCOPE
        } else {
            ACTIVE_IN_SCOPE
        };
        let watermark = i64::try_from(watermark).map_err(internal)?;
        let mut groups = BTreeMap::<String, Vec<Visible>>::new();
        for (layer, scope) in chain.iter().enumerate() {
            let rows = sqlx::query(sql)
                .bind(query.bank_id)
                .bind(scope)
                .bind(watermark)
                .fetch_all(&mut *self.tx)
                .await
                .map_err(internal)?;
            for row in rows {
                let signal: String = row.try_get("signal_sha256").map_err(internal)?;
                groups.entry(signal).or_default().push(Visible {
                    record_id: row.try_get("record_id").map_err(internal)?,
                    layer,
                    commit_seq: row.try_get("commit_seq").map_err(internal)?,
                });
            }
        }
        let mut groups: Vec<_> = groups.into_values().collect();
        for group in &mut groups {
            group.sort_by(|a, b| {
                (a.layer, std::cmp::Reverse(a.commit_seq), &a.record_id).cmp(&(
                    b.layer,
                    std::cmp::Reverse(b.commit_seq),
                    &b.record_id,
                ))
            });
        }
        Ok(groups)
    }

    /// One record per signal, ranked, without any in a revocation closure.
    /// A revoked representative gives way to the next of its group, and the
    /// ranking is taken again.
    async fn rank(
        &mut self,
        ctx: &Context,
        query: &RecallQuery<'_>,
        ranking: Bm25PlusV1,
        mut groups: Vec<Vec<Visible>>,
    ) -> MemoryResult<Vec<String>> {
        let matches = if query.mode == RecallMode::Relevance {
            self.matches(query).await?
        } else {
            Vec::new()
        };
        let mut lengths_of_all = BTreeMap::new();
        if query.mode == RecallMode::Relevance {
            let ids: Vec<&str> = groups
                .iter()
                .flatten()
                .map(|record| record.record_id.as_str())
                .collect();
            let rows = sqlx::query(DOC_LENGTHS)
                .bind(query.bank_id)
                .bind(serde_json::to_string(&ids).map_err(internal)?)
                .bind(TOKENIZER_VERSION)
                .fetch_all(&mut *self.tx)
                .await
                .map_err(internal)?;
            for row in rows {
                let id: String = row.try_get("record_id").map_err(internal)?;
                let length: i64 = row.try_get("doc_len").map_err(internal)?;
                lengths_of_all.insert(id, length);
            }
        }
        let mut revoked = BTreeMap::<String, bool>::new();
        loop {
            let heads: Vec<&Visible> = groups.iter().filter_map(|group| group.first()).collect();
            let scored = if query.mode == RecallMode::Relevance {
                let lengths: BTreeMap<String, i64> = heads
                    .iter()
                    .filter_map(|head| {
                        let length = lengths_of_all.get(&head.record_id)?;
                        Some((head.record_id.clone(), *length))
                    })
                    .collect();
                scores(ranking, &lengths, &matches)
            } else {
                heads
                    .iter()
                    .map(|head| (head.record_id.clone(), 0))
                    .collect()
            };
            let mut ranked: Vec<(i64, i64, String)> = heads
                .iter()
                .filter_map(|head| {
                    let score = *scored.get(&head.record_id)?;
                    Some((score, head.commit_seq, head.record_id.clone()))
                })
                .collect();
            ranked.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));
            ranked.truncate(MAX_OFFERED);
            let mut dropped = BTreeSet::new();
            for (_, _, record_id) in &ranked {
                let gone = match revoked.get(record_id) {
                    Some(&gone) => gone,
                    None => {
                        let roots = [("memory_record".to_string(), record_id.clone())];
                        let gone = self
                            .revocation_upstream(ctx, &roots, MAX_UPSTREAM_CLOSURE_NODES)
                            .await?
                            .is_some();
                        revoked.insert(record_id.clone(), gone);
                        gone
                    }
                };
                if gone {
                    dropped.insert(record_id.clone());
                }
            }
            if dropped.is_empty() {
                return Ok(ranked.into_iter().map(|(_, _, id)| id).collect());
            }
            for group in &mut groups {
                group.retain(|record| !dropped.contains(&record.record_id));
            }
        }
    }

    async fn matches(
        &mut self,
        query: &RecallQuery<'_>,
    ) -> MemoryResult<Vec<(String, String, i64)>> {
        let terms: Vec<String> = memory_tokens_v1(query.text).terms.into_keys().collect();
        let rows = sqlx::query(MATCHES)
            .bind(query.bank_id)
            .bind(serde_json::to_string(&terms).map_err(internal)?)
            .bind(TOKENIZER_VERSION)
            .fetch_all(&mut *self.tx)
            .await
            .map_err(internal)?;
        rows.into_iter()
            .map(|row| {
                Ok((
                    row.try_get("record_id").map_err(internal)?,
                    row.try_get("token").map_err(internal)?,
                    row.try_get("term_freq").map_err(internal)?,
                ))
            })
            .collect()
    }

    /// Writes the receipt of `selection` and its items, all or nothing.
    pub async fn write_memory_recall_receipt(
        &mut self,
        ctx: &Context,
        selection: &RecallSelection,
        input: &RecallReceiptInput<'_>,
    ) -> MemoryResult<WrittenReceipt> {
        ctx.require(&[Role::Agent, Role::Host])?;
        identifier(input.request_key)?;
        identifier(input.run_id)?;
        validate_host_class(input.actor_host_class)?;
        let offered: BTreeSet<&str> = selection
            .offered
            .iter()
            .map(|candidate| candidate.record_id.as_str())
            .collect();
        let delivered: BTreeSet<&str> = input.delivered_ids.iter().map(String::as_str).collect();
        if selection.offered.len() > MAX_OFFERED
            || input.delivered_ids.len() > MAX_DELIVERED
            || delivered.len() != input.delivered_ids.len()
            || !delivered.is_subset(&offered)
            || input.memory_context_sha256.is_some() == delivered.is_empty()
        {
            return Err(Error::Invalid("recall receipt: inconsistent items".into()).into());
        }
        sqlx::query("SAVEPOINT memory_recall")
            .execute(&mut *self.tx)
            .await
            .map_err(internal)?;
        let written = self.insert_receipt(ctx, selection, input).await;
        if written.is_err() {
            sqlx::query("ROLLBACK TO memory_recall")
                .execute(&mut *self.tx)
                .await
                .map_err(internal)?;
        }
        sqlx::query("RELEASE memory_recall")
            .execute(&mut *self.tx)
            .await
            .map_err(internal)?;
        written
    }

    async fn insert_receipt(
        &mut self,
        ctx: &Context,
        selection: &RecallSelection,
        input: &RecallReceiptInput<'_>,
    ) -> MemoryResult<WrittenReceipt> {
        let bank = self.memory_bank(ctx, &selection.bank_id).await?;
        if bank.bank_epoch_id != selection.bank_epoch_id {
            return Err(MemoryError::refused("epoch_mismatch"));
        }
        let bound = MemoryLimit::RecallReceipts.limit();
        let full: bool = sqlx::query_scalar(RECEIPTS_FULL)
            .bind(&selection.bank_id)
            .bind(i64::try_from(bound - 1).map_err(internal)?)
            .fetch_one(&mut *self.tx)
            .await
            .map_err(internal)?;
        if full {
            super::banks::admit(MemoryLimit::RecallReceipts, bound, bound, 1)?;
        }
        ensure_level0_revoke_watermark_for_write(&mut self.tx, ctx.namespace()).await?;
        let (seq, digest) = self.watermark(ctx).await?.ok_or(Error::Internal)?;
        let id = receipt_id(
            &selection.bank_id,
            &selection.bank_epoch_id,
            ctx.actor(),
            input.request_key,
        )?;
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM memory_recall_receipts WHERE bank_id=? AND actor=? AND request_key=?)",
        )
        .bind(&selection.bank_id)
        .bind(ctx.actor())
        .bind(input.request_key)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(internal)?;
        if taken {
            return Err(Error::Conflict("recall receipt already written".into()).into());
        }
        let count = |n: usize| i64::try_from(n).map_err(internal);
        sqlx::query(
            "INSERT INTO memory_recall_receipts(receipt_id,bank_id,bank_epoch_id,snapshot_id,actor,actor_host_class,source_ingress,request_key,request_payload_sha256,run_id,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,memory_context_sha256,policy_digest,offered_count,delivered_count,recorded_at_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(&id)
        .bind(&selection.bank_id)
        .bind(&selection.bank_epoch_id)
        .bind(&selection.snapshot_id)
        .bind(ctx.actor())
        .bind(input.actor_host_class)
        .bind(input.source_ingress.map(|ingress| ingress.as_str()))
        .bind(input.request_key)
        .bind(input.request_payload_sha256)
        .bind(input.run_id)
        .bind(i64::try_from(selection.read_watermark_seq).map_err(internal)?)
        .bind(seq)
        .bind(digest)
        .bind(input.memory_context_sha256)
        .bind(input.policy_digest)
        .bind(count(selection.offered.len())?)
        .bind(count(input.delivered_ids.len())?)
        .bind(self.now_millis()?)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        let offered = selection
            .offered
            .iter()
            .map(|candidate| &candidate.record_id);
        self.insert_items(&id, &selection.bank_id, "offered", offered)
            .await?;
        self.insert_items(
            &id,
            &selection.bank_id,
            "delivered",
            input.delivered_ids.iter(),
        )
        .await?;
        Ok(WrittenReceipt {
            receipt_id: id,
            ns_revoke_seq: u64::try_from(seq).map_err(internal)?,
        })
    }

    async fn insert_items<'a>(
        &mut self,
        receipt: &str,
        bank_id: &str,
        role: &'static str,
        records: impl Iterator<Item = &'a String>,
    ) -> Result<()> {
        for (rank, record_id) in (1_i64..).zip(records) {
            sqlx::query(
                "INSERT INTO memory_recall_receipt_items(receipt_id,bank_id,role,rank,record_id) VALUES(?,?,?,?,?)",
            )
            .bind(receipt)
            .bind(bank_id)
            .bind(role)
            .bind(rank)
            .bind(record_id)
            .execute(&mut *self.tx)
            .await
            .map_err(internal)?;
        }
        Ok(())
    }
}
