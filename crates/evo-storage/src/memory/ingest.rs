//! The write transaction of one trace ingest: identity, idempotency, the version
//! chain, edges and postings (plan2:D-63, plan2:D-64, plan2:A1-05, plan2:A1-13,
//! plan2:RV-66). Extraction and redaction happen before it.
//!
//! It runs in the caller's session inside its own savepoint, so a refusal or a
//! failure of any step leaves every table as it was.
use super::banks::{CountDelta, DiffOp, MemoryBank, admit};
use super::error::MemoryError;
use super::ids::{content_sha256, extracted_record_id, lineage_id};
use super::tokens::memory_tokens_v1;
use crate::revocation::MAX_UPSTREAM_CLOSURE_NODES;
use crate::{CLOSURE_FROM_ROOTS, Session, internal};
use evo_core::capacity::MemoryLimit;
use evo_core::{Context, Error, Result, Role, identifier};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;
use std::collections::{BTreeMap, BTreeSet};

type MemoryResult<T> = std::result::Result<T, MemoryError>;

const OPERATION: &str = "memory.ingest_trace";
const TOKENIZER_VERSION: &str = "memory_tokens_v1";
const MAX_CANDIDATES: usize = 16;
const MAX_INHERITED_BYTES: usize = 1_200;
const MAX_RESPONSE_BYTES: usize = 65_536;

/// One extracted candidate, already redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestCandidate {
    pub signal_sha256: String,
    pub narrative_summary: String,
    pub own_details: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestInput {
    pub bank_id: String,
    pub bank_epoch_id: String,
    pub ingest_id: String,
    pub run_id: String,
    /// Resolved: a session scope already reads `sess:…`.
    pub scope_id: String,
    pub role_tag: String,
    pub payload_sha256: String,
    pub actor_host: String,
    pub actor_host_class: String,
    pub echo_spans_json: String,
    pub echo_spans_truncated: bool,
    pub redactions: BTreeMap<String, u64>,
    pub gap_reasons: Vec<String>,
    /// In priority order, one per signal.
    pub candidates: Vec<IngestCandidate>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IngestStatus {
    Committed,
    NoCandidates,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngestedRecord {
    pub record_id: String,
    pub lineage_id: String,
    pub scope_id: String,
    pub state: String,
    pub supersedes: Option<String>,
    pub content_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngestResponse {
    pub status: IngestStatus,
    pub ingest_id: String,
    pub bank_epoch_id: String,
    pub commit_seq_range: Option<[u64; 2]>,
    pub records: Vec<IngestedRecord>,
    pub thread_id: Option<String>,
    pub round_seq: Option<u64>,
    pub redactions: BTreeMap<String, u64>,
    pub echo_spans_truncated: bool,
    pub gap_reasons: Vec<String>,
    pub replayed: bool,
}

/// The active version a candidate would follow.
struct Previous {
    record_id: String,
    human: bool,
    narrative_summary: Option<String>,
    own_details: Option<String>,
}

/// One record decided on before anything is written.
struct Planned<'a> {
    record_id: String,
    lineage_id: String,
    candidate: &'a IngestCandidate,
    own_details: Option<&'a str>,
    superseded: Option<String>,
    /// `previous: …`; absent for a new or a restarted lineage.
    inherited: Option<String>,
}

/// The store has no archived form of a service run yet, so this is false today.
fn run_is_archived(_run: &Value) -> bool {
    false
}

fn inherited_block(previous_summary: &str) -> String {
    let mut block = format!("previous: {previous_summary}");
    let mut end = block.len().min(MAX_INHERITED_BYTES);
    while !block.is_char_boundary(end) {
        end -= 1;
    }
    block.truncate(end);
    block
}

impl Session {
    pub async fn ingest_memory_trace(
        &mut self,
        ctx: &Context,
        input: &IngestInput,
    ) -> MemoryResult<IngestResponse> {
        self.savepoint("SAVEPOINT memory_ingest").await?;
        let outcome = self.ingest_steps(ctx, input).await;
        if outcome.is_err() {
            self.savepoint("ROLLBACK TO memory_ingest").await?;
        }
        self.savepoint("RELEASE memory_ingest").await?;
        outcome
    }

    async fn savepoint(&mut self, statement: &'static str) -> Result<()> {
        sqlx::query(statement)
            .execute(&mut *self.tx)
            .await
            .map_err(internal)?;
        Ok(())
    }

    async fn ingest_steps(
        &mut self,
        ctx: &Context,
        input: &IngestInput,
    ) -> MemoryResult<IngestResponse> {
        ctx.require(&[Role::Host])?;
        identifier(&input.ingest_id)?;
        let signals: BTreeSet<&str> = input
            .candidates
            .iter()
            .map(|c| c.signal_sha256.as_str())
            .collect();
        if input.candidates.len() > MAX_CANDIDATES || signals.len() != input.candidates.len() {
            return Err(
                Error::Invalid("candidates: expected at most 16, one per signal".into()).into(),
            );
        }

        // A run without a host class belongs to no host.
        let run: Value = self.need(ctx, "artifact", &input.run_id).await?;
        if run["host_class"].as_str() != Some(input.actor_host_class.as_str()) {
            return Err(Error::NotFound.into());
        }
        let bank = self.memory_bank(ctx, &input.bank_id).await?;
        if bank.bank_epoch_id != input.bank_epoch_id {
            return Err(MemoryError::refused("epoch_mismatch"));
        }
        if let Some(first) = self.first_ingest_response(input).await? {
            return Ok(first);
        }
        if run_is_archived(&run) {
            return Err(MemoryError::refused("run_archived"));
        }
        if bank.archived {
            return Err(MemoryError::refused("bank_archived"));
        }
        if !bank.extraction_enabled {
            return Err(MemoryError::refused("extraction_disabled"));
        }
        let source_ingress = match &run["ingress"] {
            Value::Null => None,
            value => Some(value.as_str().ok_or(Error::Internal)?),
        };
        let run_root = ("artifact", input.run_id.as_str());
        // A closure too large to walk cannot be shown to be free of revocation.
        if !self
            .closure_below(ctx, &[run_root], MAX_UPSTREAM_CLOSURE_NODES as u64 + 1)
            .await?
        {
            return Err(MemoryError::refused("memory_closure_limit"));
        }
        self.require_unrevoked(ctx, run_root).await?;
        self.admit_ingest_row(&bank.bank_id).await?;

        let mut gap_reasons = input.gap_reasons.clone();
        let planned = self
            .plan_records(ctx, &bank, input, &mut gap_reasons)
            .await?;
        self.write_ingest(ctx, input, source_ingress, planned, gap_reasons)
            .await
    }

    async fn first_ingest_response(
        &mut self,
        input: &IngestInput,
    ) -> MemoryResult<Option<IngestResponse>> {
        let row: Option<(String, String)> = sqlx::query_as(
            "SELECT payload_sha256, first_response_json FROM memory_ingests WHERE bank_id=? AND bank_epoch_id=? AND ingest_id=?",
        )
        .bind(&input.bank_id)
        .bind(&input.bank_epoch_id)
        .bind(&input.ingest_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(internal)?;
        let Some((payload_sha256, stored)) = row else {
            return Ok(None);
        };
        if payload_sha256 != input.payload_sha256 {
            return Err(MemoryError::refused("ingest_payload_mismatch"));
        }
        let mut first: IngestResponse = serde_json::from_str(&stored).map_err(internal)?;
        first.replayed = true;
        Ok(Some(first))
    }

    /// No counter column holds this number: the probe steps over the key index
    /// to the row that would make the bank full.
    async fn admit_ingest_row(&mut self, bank_id: &str) -> MemoryResult<()> {
        let bound = MemoryLimit::Ingests.limit();
        let full: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM memory_ingests WHERE bank_id=? LIMIT 1 OFFSET ?)",
        )
        .bind(bank_id)
        .bind(i64::try_from(bound - 1).map_err(internal)?)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(internal)?;
        if full {
            admit(MemoryLimit::Ingests, bound, bound, 1)?;
        }
        Ok(())
    }

    /// Whether the upstream closure of `roots` has fewer than `limit` nodes, so
    /// that a record depending on them stays within it.
    async fn closure_below(
        &mut self,
        ctx: &Context,
        roots: &[(&str, &str)],
        limit: u64,
    ) -> Result<bool> {
        // Audited: the text interpolates only a constant; every value is bound.
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "{CLOSURE_FROM_ROOTS} SELECT id FROM closure"
        )))
        .bind(serde_json::to_string(roots).map_err(internal)?)
        .bind(ctx.namespace())
        .bind(i64::try_from(limit).map_err(internal)?)
        .fetch_all(&mut *self.tx)
        .await
        .map_err(internal)?;
        Ok((rows.len() as u64) < limit)
    }

    async fn require_unrevoked(&mut self, ctx: &Context, root: (&str, &str)) -> MemoryResult<()> {
        let roots = [(root.0.to_string(), root.1.to_string())];
        match self
            .revocation_upstream(ctx, &roots, MAX_UPSTREAM_CLOSURE_NODES)
            .await?
        {
            Some(_) => Err(MemoryError::refused("source_revoked")),
            None => Ok(()),
        }
    }

    async fn active_version(
        &mut self,
        bank_id: &str,
        lineage_id: &str,
    ) -> Result<Option<Previous>> {
        let row = sqlx::query(
            "SELECT record_id,origin,narrative_summary,own_details FROM memory_records WHERE bank_id=? AND lineage_id=? AND state='active'",
        )
        .bind(bank_id)
        .bind(lineage_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(internal)?;
        row.map(|row| {
            Ok(Previous {
                record_id: row.try_get("record_id").map_err(internal)?,
                human: row.try_get::<String, _>("origin").map_err(internal)? == "human",
                narrative_summary: row.try_get("narrative_summary").map_err(internal)?,
                own_details: row.try_get("own_details").map_err(internal)?,
            })
        })
        .transpose()
    }

    /// Decides every candidate and writes nothing, so that each refusal of the
    /// whole ingest comes before the first write.
    async fn plan_records<'a>(
        &mut self,
        ctx: &Context,
        bank: &MemoryBank,
        input: &'a IngestInput,
        gap_reasons: &mut Vec<String>,
    ) -> MemoryResult<Vec<Planned<'a>>> {
        let limits = self.limits();
        let (layer, active, bound) = if input.scope_id.starts_with("sess:") {
            (
                MemoryLimit::ActiveRecordsSession,
                bank.session_active_count,
                limits.active_session_records,
            )
        } else {
            (
                MemoryLimit::ActiveRecordsShared,
                bank.active_count - bank.session_active_count,
                limits.active_shared_records,
            )
        };
        let run_root = ("artifact", input.run_id.as_str());
        let mut planned = Vec::new();
        let (mut new_lineages, mut over_capacity) = (0u64, 0u64);
        for candidate in &input.candidates {
            let signal = &candidate.signal_sha256;
            let lineage = lineage_id(&bank.bank_id, &input.scope_id, signal)?;
            let own_details = candidate.own_details.as_deref().filter(|d| !d.is_empty());
            let previous = self.active_version(&bank.bank_id, &lineage).await?;
            match &previous {
                Some(old)
                    if old.narrative_summary.as_deref()
                        == Some(candidate.narrative_summary.as_str())
                        && old.own_details.as_deref() == own_details =>
                {
                    continue;
                }
                Some(old) if old.human => {
                    gap_reasons.push(format!("human_record_protected:{}", old.record_id));
                    continue;
                }
                None if active + new_lineages >= bound => {
                    over_capacity += 1;
                    continue;
                }
                None => new_lineages += 1,
                Some(_) => {}
            }
            let mut inherited = None;
            if let Some(old) = &previous {
                let old_root = ("memory_record", old.record_id.as_str());
                if self
                    .closure_below(ctx, &[run_root, old_root], limits.record_upstream_nodes)
                    .await?
                {
                    self.require_unrevoked(ctx, old_root).await?;
                    inherited = old.narrative_summary.as_deref().map(inherited_block);
                } else {
                    gap_reasons.push(format!("lineage_restarted:{lineage}"));
                }
            }
            if inherited.is_none()
                && !self
                    .closure_below(ctx, &[run_root], limits.record_upstream_nodes)
                    .await?
            {
                return Err(MemoryError::refused("memory_closure_limit"));
            }
            planned.push(Planned {
                record_id: extracted_record_id(
                    &bank.bank_id,
                    &bank.bank_epoch_id,
                    &input.ingest_id,
                    signal,
                )?,
                lineage_id: lineage,
                candidate,
                own_details,
                superseded: previous.map(|old| old.record_id),
                inherited,
            });
        }
        if over_capacity > 0 {
            if planned.is_empty() {
                admit(
                    layer,
                    active,
                    bound,
                    i64::try_from(over_capacity).map_err(internal)?,
                )?;
            }
            gap_reasons.push(format!("active_capacity_skipped:{over_capacity}"));
        }
        Ok(planned)
    }

    async fn write_ingest(
        &mut self,
        ctx: &Context,
        input: &IngestInput,
        source_ingress: Option<&str>,
        planned: Vec<Planned<'_>>,
        gap_reasons: Vec<String>,
    ) -> MemoryResult<IngestResponse> {
        let now = self.now_millis()?;
        let mut commit_seq_range = None;
        let mut records = Vec::with_capacity(planned.len());
        if !planned.is_empty() {
            let written = planned.len() as u64;
            let new_lineages = planned.iter().filter(|p| p.superseded.is_none()).count();
            let new_lineages = i64::try_from(new_lineages).map_err(internal)?;
            let delta = CountDelta {
                records: i64::try_from(written).map_err(internal)?,
                active: new_lineages,
                session_active: if input.scope_id.starts_with("sess:") {
                    new_lineages
                } else {
                    0
                },
            };
            let sequence = self
                .advance_bank(ctx.namespace(), &input.bank_id, DiffOp::Add, written, delta)
                .await?;
            commit_seq_range = Some([*sequence.start(), *sequence.end()]);
            for (seq, record) in sequence.zip(&planned) {
                records.push(self.write_record(ctx, input, record, seq, now).await?);
            }
        }
        let response = IngestResponse {
            status: if records.is_empty() {
                IngestStatus::NoCandidates
            } else {
                IngestStatus::Committed
            },
            ingest_id: input.ingest_id.clone(),
            bank_epoch_id: input.bank_epoch_id.clone(),
            commit_seq_range,
            records,
            thread_id: None,
            round_seq: None,
            redactions: input.redactions.clone(),
            echo_spans_truncated: input.echo_spans_truncated,
            gap_reasons,
            replayed: false,
        };
        let stored = serde_json::to_value(&response)
            .map_err(internal)?
            .to_string();
        if stored.len() > MAX_RESPONSE_BYTES {
            return Err(Error::Invalid("ingest response exceeds 65536 bytes".into()).into());
        }
        let written: Vec<&str> = response
            .records
            .iter()
            .map(|r| r.record_id.as_str())
            .collect();
        sqlx::query(
            "INSERT INTO memory_ingests(bank_id,bank_epoch_id,ingest_id,actor_host,actor_host_class,source_ingress,run_id,scope_id,role_tag,payload_sha256,candidate_ids_json,echo_spans_json,echo_spans_truncated,status,first_response_json,recorded_at_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(&input.bank_id)
        .bind(&input.bank_epoch_id)
        .bind(&input.ingest_id)
        .bind(&input.actor_host)
        .bind(&input.actor_host_class)
        .bind(source_ingress)
        .bind(&input.run_id)
        .bind(&input.scope_id)
        .bind(&input.role_tag)
        .bind(&input.payload_sha256)
        .bind(serde_json::to_string(&written).map_err(internal)?)
        .bind(&input.echo_spans_json)
        .bind(input.echo_spans_truncated)
        .bind(if response.records.is_empty() {
            "no_candidates"
        } else {
            "committed"
        })
        .bind(&stored)
        .bind(now)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        self.audit(ctx, OPERATION, &input.ingest_id).await?;
        Ok(response)
    }

    /// The old version leaves `active` before the new one is inserted.
    async fn write_record(
        &mut self,
        ctx: &Context,
        input: &IngestInput,
        record: &Planned<'_>,
        seq: u64,
        now: i64,
    ) -> MemoryResult<IngestedRecord> {
        let seq = i64::try_from(seq).map_err(internal)?;
        if let Some(old) = &record.superseded {
            let changed = sqlx::query(
                "UPDATE memory_records SET state='superseded', ended_seq=? WHERE bank_id=? AND record_id=? AND state='active'",
            )
            .bind(seq)
            .bind(&input.bank_id)
            .bind(old)
            .execute(&mut *self.tx)
            .await
            .map_err(internal)?
            .rows_affected();
            if changed != 1 {
                return Err(MemoryError::refused("memory_lineage_conflict"));
            }
        }
        let summary = record.candidate.narrative_summary.as_str();
        let inherited = record.inherited.as_deref();
        let digest = content_sha256(Some(summary), record.own_details, inherited)?;
        let parent = record.superseded.as_ref().filter(|_| inherited.is_some());
        sqlx::query(
            "INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,parent_record_id,scope_id,kind,state,narrative_summary,own_details,inherited_details_block,content_sha256,run_id,ingest_id,commit_seq,created_at_ms) VALUES(?,?,?,?,?,?,'working_fact','active',?,?,?,?,?,?,?,?)",
        )
        .bind(&record.record_id)
        .bind(&input.bank_id)
        .bind(&record.lineage_id)
        .bind(&record.candidate.signal_sha256)
        .bind(parent)
        .bind(&input.scope_id)
        .bind(summary)
        .bind(record.own_details)
        .bind(inherited)
        .bind(&digest)
        .bind(&input.run_id)
        .bind(&input.ingest_id)
        .bind(seq)
        .bind(now)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        sqlx::query(
            "INSERT INTO memory_diff_events(bank_id,commit_seq,op,record_id,actor,payload_sha256,occurred_at_ms) VALUES(?,?,?,?,?,?,?)",
        )
        .bind(&input.bank_id)
        .bind(seq)
        .bind(if record.superseded.is_some() {
            "update"
        } else {
            "add"
        })
        .bind(&record.record_id)
        .bind(&input.actor_host)
        .bind(&input.payload_sha256)
        .bind(now)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        self.put_edge(
            ctx,
            "memory_record",
            &record.record_id,
            "artifact",
            &input.run_id,
        )
        .await?;
        if let Some(parent) = parent {
            self.put_edge(
                ctx,
                "memory_record",
                &record.record_id,
                "memory_record",
                parent,
            )
            .await?;
        }
        // A line break keeps a token from spanning two fields.
        let body = [Some(summary), record.own_details, inherited]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("\n");
        let tokens = memory_tokens_v1(&body);
        for (token, term_freq) in &tokens.terms {
            sqlx::query(
                "INSERT INTO memory_token_postings(bank_id,token,record_id,term_freq,doc_len,tokenizer_version) VALUES(?,?,?,?,?,?)",
            )
            .bind(&input.bank_id)
            .bind(token)
            .bind(&record.record_id)
            .bind(term_freq)
            .bind(tokens.doc_len)
            .bind(TOKENIZER_VERSION)
            .execute(&mut *self.tx)
            .await
            .map_err(internal)?;
        }
        Ok(IngestedRecord {
            record_id: record.record_id.clone(),
            lineage_id: record.lineage_id.clone(),
            scope_id: input.scope_id.clone(),
            state: "active".into(),
            supersedes: record.superseded.clone(),
            content_sha256: digest,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inherited_block_is_cut_at_a_character_boundary() {
        assert_eq!(inherited_block("a fact"), "previous: a fact");
        let long = inherited_block(&"中".repeat(500));
        assert_eq!(long.len(), 1_198);
        assert!(long.starts_with("previous: 中") && long.ends_with('中'));
    }
}
