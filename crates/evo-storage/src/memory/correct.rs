//! The write transaction of one human correction of a memory record
//! (plan2:AM-36, plan2:A2-10, plan2:RV-71). The text is checked before it.
//!
//! It runs in the caller's session inside its own savepoint, so a refusal or a
//! failure of any step leaves every table as it was.
use super::banks::{CountDelta, DiffOp};
use super::error::MemoryError;
use super::ids::{content_sha256, corrected_record_id};
use super::ingest::inherited_block;
use crate::{Session, internal};
use evo_core::{Context, Error, Result, Role, canonical_fingerprint};
use serde::{Deserialize, Deserializer, Serialize};
use sqlx::Row;

type MemoryResult<T> = std::result::Result<T, MemoryError>;

const OPERATION: &str = "memory.records.correct";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrectRecordRequest {
    pub request_key: String,
    pub bank_id: String,
    pub record_id: String,
    pub narrative_summary: String,
    /// Absent or a string, never `null`.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub own_details: Option<String>,
    pub reason: String,
}

fn present<'de, D: Deserializer<'de>>(value: D) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(value).map(Some)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrectedRecord {
    pub record_id: String,
    pub lineage_id: String,
    pub scope_id: String,
    pub state: String,
    pub supersedes: Option<String>,
    pub content_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrectRecordResponse {
    pub record: CorrectedRecord,
    pub commit_seq: u64,
    pub replayed: bool,
}

/// What the new version takes from the record it corrects.
struct Target {
    lineage_id: String,
    signal_sha256: String,
    scope_id: String,
    narrative_summary: String,
}

impl Session {
    /// Replaces an active record by a version a person wrote. The new version
    /// has no run and no promotion source; its edge to the old record is what a
    /// revocation follows.
    pub async fn correct_memory_record(
        &mut self,
        ctx: &Context,
        request: &CorrectRecordRequest,
    ) -> MemoryResult<CorrectRecordResponse> {
        ctx.require(&[Role::Admin])?;
        self.savepoint("SAVEPOINT memory_correct").await?;
        let outcome = self.correct_steps(ctx, request).await;
        if outcome.is_err() {
            self.savepoint("ROLLBACK TO memory_correct").await?;
        }
        self.savepoint("RELEASE memory_correct").await?;
        outcome
    }

    async fn correct_steps(
        &mut self,
        ctx: &Context,
        request: &CorrectRecordRequest,
    ) -> MemoryResult<CorrectRecordResponse> {
        let key = &request.request_key;
        if let Some(mut first) = self
            .cached::<CorrectRecordResponse, _>(ctx, OPERATION, key, request)
            .await?
        {
            first.replayed = true;
            return Ok(first);
        }
        let bank = self.memory_bank(ctx, &request.bank_id).await?;
        // An archived bank takes no write; `bank_archived` is not a registered
        // refusal of this operation.
        if bank.archived {
            return Err(MemoryError::refused("source_not_active"));
        }
        let old = request.record_id.as_str();
        let Some(target) = self.correction_target(&bank.bank_id, old).await? else {
            return Err(MemoryError::refused("source_not_active"));
        };
        let old_root = ("memory_record", old);
        // Checked first: a closure past the limit cannot be shown to be free of
        // revocation either.
        let limit = self.limits().record_upstream_nodes;
        if !self.closure_below(ctx, &[old_root], limit).await? {
            return Err(MemoryError::refused("memory_closure_limit"));
        }
        // A revoked record is not active, whether or not cleanup reached it.
        if self.is_revoked(ctx, old_root).await? {
            return Err(MemoryError::refused("source_not_active"));
        }
        let record_id = corrected_record_id(&bank.bank_id, old, key)?;
        self.require_untaken_record_id(ctx, &record_id).await?;

        // The old version leaves `active` as the new one enters it.
        let delta = CountDelta {
            records: 1,
            active: 0,
            session_active: 0,
        };
        let sequence = self
            .advance_bank(ctx.namespace(), &bank.bank_id, DiffOp::Correct, 1, delta)
            .await?;
        let commit_seq = *sequence.start();
        let seq = i64::try_from(commit_seq).map_err(internal)?;
        let now = self.now_millis()?;

        let changed = sqlx::query(
            "UPDATE memory_records SET state='superseded', ended_seq=? WHERE bank_id=? AND record_id=? AND state='active'",
        )
        .bind(seq)
        .bind(&bank.bank_id)
        .bind(old)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?
        .rows_affected();
        if changed != 1 {
            return Err(MemoryError::refused("source_not_active"));
        }

        let summary = request.narrative_summary.as_str();
        let own_details = request.own_details.as_deref().filter(|d| !d.is_empty());
        let inherited = inherited_block(&target.narrative_summary);
        let digest = content_sha256(Some(summary), own_details, Some(&inherited))?;
        sqlx::query(
            "INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,parent_record_id,scope_id,kind,origin,state,narrative_summary,own_details,inherited_details_block,content_sha256,run_id,ingest_id,promoted_from,promotion_intent_id,commit_seq,created_at_ms) VALUES(?,?,?,?,?,?,'working_fact','human','active',?,?,?,?,NULL,NULL,NULL,NULL,?,?)",
        )
        .bind(&record_id)
        .bind(&bank.bank_id)
        .bind(&target.lineage_id)
        .bind(&target.signal_sha256)
        .bind(old)
        .bind(&target.scope_id)
        .bind(summary)
        .bind(own_details)
        .bind(&inherited)
        .bind(&digest)
        .bind(seq)
        .bind(now)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        sqlx::query(
            "INSERT INTO memory_diff_events(bank_id,commit_seq,op,record_id,actor,payload_sha256,occurred_at_ms) VALUES(?,?,'correct',?,?,?,?)",
        )
        .bind(&bank.bank_id)
        .bind(seq)
        .bind(&record_id)
        .bind(ctx.actor())
        .bind(canonical_fingerprint(
            &serde_json::to_value(request).map_err(internal)?,
        )?)
        .bind(now)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        self.put_edge(ctx, "memory_record", &record_id, "memory_record", old)
            .await?;
        self.write_postings(
            &bank.bank_id,
            &record_id,
            [Some(summary), own_details, Some(&inherited)],
        )
        .await?;

        let response = CorrectRecordResponse {
            record: CorrectedRecord {
                record_id: record_id.clone(),
                lineage_id: target.lineage_id,
                scope_id: target.scope_id,
                state: "active".into(),
                supersedes: Some(old.to_owned()),
                content_sha256: digest,
            },
            commit_seq,
            replayed: false,
        };
        self.audit(ctx, OPERATION, &record_id).await?;
        self.cache(ctx, OPERATION, key, request, &record_id, &response)
            .await?;
        Ok(response)
    }

    /// The active record `record_id` of this bank, or `None`.
    async fn correction_target(
        &mut self,
        bank_id: &str,
        record_id: &str,
    ) -> Result<Option<Target>> {
        let row = sqlx::query(
            "SELECT lineage_id,signal_sha256,scope_id,narrative_summary FROM memory_records WHERE bank_id=? AND record_id=? AND state='active'",
        )
        .bind(bank_id)
        .bind(record_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(internal)?;
        row.map(|row| {
            let text = |column: &str| row.try_get::<String, _>(column).map_err(internal);
            Ok::<_, Error>(Target {
                lineage_id: text("lineage_id")?,
                signal_sha256: text("signal_sha256")?,
                scope_id: text("scope_id")?,
                narrative_summary: text("narrative_summary")?,
            })
        })
        .transpose()
    }
}
