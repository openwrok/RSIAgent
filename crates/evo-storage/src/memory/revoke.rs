//! What a revocation cleanup removes from the memory tables (plan2:A1-09,
//! plan2:A1-19, plan2:RV-47). Digests, identifiers and times stay.
use super::banks::{CountDelta, DiffOp, is_session_scope};
use super::error::MemoryError;
use crate::lifecycle::{TypedObjectRef, clears_run_content};
use crate::{Session, internal};
use evo_core::{Context, Error, Result, canonical_fingerprint};
use serde_json::json;
use sqlx::Row;

const RECORD: &str = "SELECT r.bank_id,r.run_id,r.scope_id,r.state FROM memory_records r JOIN memory_banks b ON b.bank_id=r.bank_id WHERE r.record_id=? AND b.namespace=?";
const RECORD_POSTINGS: &str = "DELETE FROM memory_token_postings WHERE rowid IN (SELECT rowid FROM memory_token_postings INDEXED BY memory_token_postings_record WHERE bank_id=?1 AND record_id=?2 LIMIT ?3)";
// A round names the record its ingest wrote, so its thread is of that run.
const RECORD_ROUNDS: &str = "UPDATE code_rounds SET patch_blob=NULL,exact_replayable=0 WHERE rowid IN (SELECT r.rowid FROM code_threads t CROSS JOIN code_rounds r ON r.thread_id=t.thread_id WHERE t.bank_id=?1 AND t.run_id=?2 AND r.record_id=?3 AND r.patch_blob IS NOT NULL LIMIT ?4)";
const RUN_ROUNDS: &str = "UPDATE code_rounds SET patch_blob=NULL,exact_replayable=0 WHERE rowid IN (SELECT r.rowid FROM memory_banks b CROSS JOIN code_threads t ON t.bank_id=b.bank_id AND t.run_id=?2 CROSS JOIN code_rounds r ON r.thread_id=t.thread_id WHERE b.namespace=?1 AND r.patch_blob IS NOT NULL LIMIT ?3)";

impl Session {
    /// Cleans what the memory tables hold for one node of the job of `source`,
    /// changing at most `rows` posting and round rows and taking them off it.
    /// `false`: the page is full and the node has to be visited again.
    pub(crate) async fn revoke_memory_page(
        &mut self,
        ctx: &Context,
        source: &TypedObjectRef,
        node: &TypedObjectRef,
        rows: &mut usize,
    ) -> Result<bool> {
        if node.kind == "memory_record" {
            return self.revoke_record_page(ctx, &node.id, rows).await;
        }
        // A run whose content goes loses every round of its threads, with or
        // without a record, and loses them first.
        if clears_run_content(&mut self.tx, ctx, source, node).await? {
            let query = sqlx::query(RUN_ROUNDS).bind(ctx.namespace()).bind(&node.id);
            return self.take_rows(query, rows).await;
        }
        Ok(true)
    }

    async fn revoke_record_page(
        &mut self,
        ctx: &Context,
        record_id: &str,
        rows: &mut usize,
    ) -> Result<bool> {
        let Some(row) = sqlx::query(RECORD)
            .bind(record_id)
            .bind(ctx.namespace())
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(internal)?
        else {
            return Ok(true);
        };
        let text = |column: &str| row.try_get::<String, _>(column).map_err(internal);
        let (bank_id, state) = (text("bank_id")?, text("state")?);
        let run_id: Option<String> = row.try_get("run_id").map_err(internal)?;
        if state != "revoked" {
            let active = -i64::from(state == "active");
            let delta = CountDelta {
                records: 0,
                active,
                session_active: if is_session_scope(&text("scope_id")?) {
                    active
                } else {
                    0
                },
            };
            let sequence = self
                .advance_bank(ctx.namespace(), &bank_id, DiffOp::Revoke, 1, delta)
                .await
                .map_err(|error| match error {
                    MemoryError::Store(error) => error,
                    MemoryError::Refused(_) => Error::Internal,
                })?;
            let seq = i64::try_from(*sequence.start()).map_err(internal)?;
            sqlx::query(
                "UPDATE memory_records SET state='revoked', ended_seq=COALESCE(ended_seq,?), narrative_summary=NULL, own_details=NULL, inherited_details_block=NULL WHERE record_id=?",
            )
            .bind(seq)
            .bind(record_id)
            .execute(&mut *self.tx)
            .await
            .map_err(internal)?;
            let digest = record_revoke_digest(&bank_id, record_id)?;
            sqlx::query(
                "INSERT INTO memory_diff_events(bank_id,commit_seq,op,record_id,actor,payload_sha256,occurred_at_ms) VALUES(?,?,'revoke',?,?,?,?)",
            )
            .bind(&bank_id)
            .bind(seq)
            .bind(record_id)
            .bind(ctx.actor())
            .bind(digest)
            .bind(self.now_millis()?)
            .execute(&mut *self.tx)
            .await
            .map_err(internal)?;
        }
        let postings = sqlx::query(RECORD_POSTINGS).bind(&bank_id).bind(record_id);
        if !self.take_rows(postings, rows).await? {
            return Ok(false);
        }
        let Some(run_id) = run_id else {
            return Ok(true);
        };
        let rounds = sqlx::query(RECORD_ROUNDS)
            .bind(&bank_id)
            .bind(run_id)
            .bind(record_id);
        self.take_rows(rounds, rows).await
    }

    /// Runs a statement whose last parameter is its row limit. `false` when it
    /// used up the page, so rows may remain.
    async fn take_rows<'q>(
        &mut self,
        statement: sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments>,
        rows: &mut usize,
    ) -> Result<bool> {
        let changed = statement
            .bind(i64::try_from(*rows).map_err(internal)?)
            .execute(&mut *self.tx)
            .await
            .map_err(internal)?
            .rows_affected();
        *rows = rows.saturating_sub(usize::try_from(changed).map_err(internal)?);
        Ok(*rows > 0)
    }
}

/// The payload digest of the event that revokes a record.
fn record_revoke_digest(bank_id: &str, record_id: &str) -> Result<String> {
    canonical_fingerprint(&json!({"schema": "rsia.memory_record_revoke.v1",
        "bank_id": bank_id, "record_id": record_id}))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Computed outside this code: sha256 of the JSON with sorted keys, no spaces.
    #[test]
    fn the_revoke_event_digest_is_fixed() {
        assert_eq!(
            record_revoke_digest("bank_1", "rec_1").unwrap(),
            "0be6fc7f1eb90b910792e039a7484c7a3390d5ddeb4d72013a34cb9c30d39b66"
        );
    }
}
