//! Benchmark fixture seeding and post-run integrity verification inside
//! `Store`'s single-connection [`Session`] pool (`plan2:P1-5`, `plan2:D-45`,
//! `plan2:A1-06`, `plan2:A1-20`).
//!
//! All queries run through `&mut *self.tx` on an existing [`Session`], never
//! opening an auxiliary SQLite connection or issuing any `DELETE` statement.

use crate::{Session, internal};
use evo_core::{Context, Result, Role, hash};
use serde_json::json;

const SUMMARY_BYTES: usize = 200;
const OWN_DETAILS_BYTES: usize = 1_000;

/// Exact parameters for bulk-seeding the `plan2:D-45` `a1_full_capacity`
/// benchmark fixture inside an ephemeral temporary store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FullCapacityFixtureSpec {
    pub unarchived_runs: usize,
    pub shared_active_per_bank: usize,
    pub session_active_per_bank: usize,
    pub inactive_postings_per_bank: usize,
    pub total_records_per_bank: usize,
}

/// Post-run durable-write, bank-counter parity, and feedback row counts
/// checked inside a single read/write [`Session`] transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CasIntegrityVerification {
    pub missing_ingests: usize,
    pub mismatched_banks: usize,
    pub persisted_feedback_rows: u64,
}

fn padded_text(prefix: &str, bytes: usize) -> String {
    let mut s = String::with_capacity(bytes);
    s.push_str(prefix);
    while s.len() < bytes {
        s.push(' ');
        s.push_str("fact");
    }
    s.truncate(bytes);
    s
}

fn fixture_service_run_body(id: &str, owner: &str, host_class: &str, created_at: i64) -> String {
    json!({
        "id": id,
        "owner": owner,
        "goal": "d45 benchmark service run",
        "snapshot_id": "fc-anchor-snapshot",
        "improver_version": "unavailable",
        "capabilities": [],
        "status": "prepared",
        "source": "trusted_host_snapshot",
        "created_at": created_at,
        "host_class": host_class,
        "ingress": "http"
    })
    .to_string()
}

impl Session {
    /// Bulk-seeds the `plan2:D-45` `a1_full_capacity` fixture inside the
    /// caller's write [`Session`] transaction and returns the seeded shared
    /// active `signal_sha256` vectors per bank.
    #[doc(hidden)]
    pub async fn seed_d45_full_capacity_fixture(
        &mut self,
        ctx: &Context,
        host_class: &str,
        banks: &[(String, String)],
        spec: FullCapacityFixtureSpec,
    ) -> Result<Vec<Vec<String>>> {
        ctx.require(&[Role::Admin])?;
        let ns = ctx.namespace();

        for i in 0..spec.unarchived_runs {
            let run_id = format!("fc-run-{i:05}");
            let body =
                fixture_service_run_body(&run_id, "bench-agent-0", host_class, 1_000 + i as i64);
            sqlx::query(
                "INSERT INTO objects(namespace,kind,id,owner,body) VALUES(?,'artifact',?,'bench-agent-0',?)",
            )
            .bind(ns)
            .bind(&run_id)
            .bind(&body)
            .execute(&mut *self.tx)
            .await
            .map_err(internal)?;
        }

        let anchor_run = "fc-run-00000";
        let mut bank_shared_signals: Vec<Vec<String>> = Vec::with_capacity(banks.len());

        for (b_idx, (bank_id, epoch_id)) in banks.iter().enumerate() {
            let seed_ingest_id = format!("fc-seed-ingest-{b_idx}");
            let payload_sha = hash(seed_ingest_id.as_bytes());
            sqlx::query(
                "INSERT INTO memory_ingests(bank_id,bank_epoch_id,ingest_id,actor_host,actor_host_class,source_ingress,run_id,scope_id,role_tag,payload_sha256,candidate_ids_json,echo_spans_json,echo_spans_truncated,status,first_response_json,recorded_at_ms)
                 VALUES(?,?,?,'bench-host',?,'http',?,'project','coder',?,'[]','[]',0,'committed','{}',1000)",
            )
            .bind(bank_id)
            .bind(epoch_id)
            .bind(&seed_ingest_id)
            .bind(host_class)
            .bind(anchor_run)
            .bind(&payload_sha)
            .execute(&mut *self.tx)
            .await
            .map_err(internal)?;

            let shared_n = spec.shared_active_per_bank;
            let session_n = spec.session_active_per_bank;
            let inactive_post_n = spec.inactive_postings_per_bank;
            let total_n = spec
                .total_records_per_bank
                .max(shared_n + session_n + inactive_post_n);
            let inactive_clean_n = total_n - shared_n - session_n - inactive_post_n;

            let mut shared_signals = Vec::with_capacity(shared_n);
            let summary = padded_text("fc shared active summary", SUMMARY_BYTES);
            let details = padded_text("fc shared active details", OWN_DETAILS_BYTES);
            let content_sha = hash(format!("{summary}|{details}").as_bytes());

            let mut seq: i64 = 1;
            for i in 0..shared_n {
                let rec_id = format!("rec_fc_{b_idx}_s_{i:06}");
                let lin_id = format!("lin_fc_{b_idx}_s_{i:06}");
                let sig = hash(format!("fc-sig-{b_idx}-shared-{i}").as_bytes());
                shared_signals.push(sig.clone());
                sqlx::query(
                    "INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,parent_record_id,scope_id,kind,origin,state,commit_seq,ended_seq,narrative_summary,own_details,inherited_details_block,content_sha256,run_id,ingest_id,promoted_from,promotion_intent_id,created_at_ms)
                     VALUES(?,?,?,?,NULL,'project','working_fact','extracted','active',?,NULL,?,?,NULL,?,?,?,NULL,NULL,?)",
                )
                .bind(&rec_id)
                .bind(bank_id)
                .bind(&lin_id)
                .bind(&sig)
                .bind(seq)
                .bind(&summary)
                .bind(&details)
                .bind(&content_sha)
                .bind(anchor_run)
                .bind(&seed_ingest_id)
                .bind(1_000 + seq)
                .execute(&mut *self.tx)
                .await
                .map_err(internal)?;
                sqlx::query(
                    "INSERT INTO memory_token_postings(bank_id,token,record_id,term_freq,doc_len,tokenizer_version) VALUES(?,'bench',?,1,1,'memory_tokens_v1')",
                )
                .bind(bank_id)
                .bind(&rec_id)
                .execute(&mut *self.tx)
                .await
                .map_err(internal)?;
                seq += 1;
            }

            for i in 0..session_n {
                let rec_id = format!("rec_fc_{b_idx}_e_{i:06}");
                let lin_id = format!("lin_fc_{b_idx}_e_{i:06}");
                let sig = hash(format!("fc-sig-{b_idx}-sess-{i}").as_bytes());
                sqlx::query(
                    "INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,parent_record_id,scope_id,kind,origin,state,commit_seq,ended_seq,narrative_summary,own_details,inherited_details_block,content_sha256,run_id,ingest_id,promoted_from,promotion_intent_id,created_at_ms)
                     VALUES(?,?,?,?,NULL,'sess:bench-seed','working_fact','extracted','active',?,NULL,?,?,NULL,?,?,?,NULL,NULL,?)",
                )
                .bind(&rec_id)
                .bind(bank_id)
                .bind(&lin_id)
                .bind(&sig)
                .bind(seq)
                .bind(&summary)
                .bind(&details)
                .bind(&content_sha)
                .bind(anchor_run)
                .bind(&seed_ingest_id)
                .bind(1_000 + seq)
                .execute(&mut *self.tx)
                .await
                .map_err(internal)?;
                sqlx::query(
                    "INSERT INTO memory_token_postings(bank_id,token,record_id,term_freq,doc_len,tokenizer_version) VALUES(?,'session',?,1,1,'memory_tokens_v1')",
                )
                .bind(bank_id)
                .bind(&rec_id)
                .execute(&mut *self.tx)
                .await
                .map_err(internal)?;
                seq += 1;
            }

            for i in 0..inactive_post_n {
                let rec_id = format!("rec_fc_{b_idx}_p_{i:06}");
                let lin_id = format!("lin_fc_{b_idx}_p_{i:06}");
                let sig = hash(format!("fc-sig-{b_idx}-ip-{i}").as_bytes());
                sqlx::query(
                    "INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,parent_record_id,scope_id,kind,origin,state,commit_seq,ended_seq,narrative_summary,own_details,inherited_details_block,content_sha256,run_id,ingest_id,promoted_from,promotion_intent_id,created_at_ms)
                     VALUES(?,?,?,?,NULL,'project','working_fact','extracted','superseded',?,?,?,NULL,NULL,?,?,?,NULL,NULL,?)",
                )
                .bind(&rec_id)
                .bind(bank_id)
                .bind(&lin_id)
                .bind(&sig)
                .bind(seq)
                .bind(seq + 1)
                .bind("superseded summary")
                .bind(&content_sha)
                .bind(anchor_run)
                .bind(&seed_ingest_id)
                .bind(1_000 + seq)
                .execute(&mut *self.tx)
                .await
                .map_err(internal)?;
                sqlx::query(
                    "INSERT INTO memory_token_postings(bank_id,token,record_id,term_freq,doc_len,tokenizer_version) VALUES(?,'historic',?,1,1,'memory_tokens_v1')",
                )
                .bind(bank_id)
                .bind(&rec_id)
                .execute(&mut *self.tx)
                .await
                .map_err(internal)?;
                seq += 1;
            }

            if inactive_clean_n > 0 {
                let base_seq = seq;
                let count = inactive_clean_n as i64;
                let fixed_sig = hash(format!("fc-sig-{b_idx}-archived").as_bytes());
                sqlx::query(
                    "WITH RECURSIVE cnt(x) AS (
                        SELECT 0
                        UNION ALL
                        SELECT x + 1 FROM cnt WHERE x + 1 < ?
                    )
                    INSERT INTO memory_records(
                        record_id,bank_id,lineage_id,signal_sha256,parent_record_id,scope_id,
                        kind,origin,state,commit_seq,ended_seq,narrative_summary,own_details,
                        inherited_details_block,content_sha256,run_id,ingest_id,promoted_from,
                        promotion_intent_id,created_at_ms
                    )
                    SELECT
                        printf('rec_fc_%d_a_%06d', ?, x),
                        ?,
                        printf('lin_fc_%d_a_%06d', ?, x),
                        ?,
                        NULL,
                        'project',
                        'working_fact',
                        'extracted',
                        'archived',
                        ? + x,
                        ? + x + 1,
                        'archived',
                        NULL,
                        NULL,
                        ?,
                        ?,
                        ?,
                        NULL,
                        NULL,
                        1000 + ? + x
                    FROM cnt",
                )
                .bind(count)
                .bind(b_idx as i64)
                .bind(bank_id)
                .bind(b_idx as i64)
                .bind(&fixed_sig)
                .bind(base_seq)
                .bind(base_seq)
                .bind(&content_sha)
                .bind(anchor_run)
                .bind(&seed_ingest_id)
                .bind(base_seq)
                .execute(&mut *self.tx)
                .await
                .map_err(internal)?;
                seq += count;
            }

            let active_total = (shared_n + session_n) as i64;
            sqlx::query(
                "UPDATE memory_banks
                    SET current_seq = ?,
                        record_count = ?,
                        active_count = ?,
                        session_active_count = ?
                  WHERE bank_id = ?",
            )
            .bind(seq)
            .bind(total_n as i64)
            .bind(active_total)
            .bind(session_n as i64)
            .bind(bank_id)
            .execute(&mut *self.tx)
            .await
            .map_err(internal)?;

            bank_shared_signals.push(shared_signals);
        }

        Ok(bank_shared_signals)
    }

    /// Verifies durable persistence of acknowledged ingests, exact `memory_banks`
    /// counter parity against `memory_records` rows, and persisted feedback rows
    /// inside the caller's [`Session`] transaction.
    #[doc(hidden)]
    pub async fn verify_d45_cas_integrity(
        &mut self,
        ctx: &Context,
        banks: &[(String, String)],
        committed_ingests: &[(String, String, String)],
    ) -> Result<CasIntegrityVerification> {
        ctx.require(&[Role::Admin])?;
        let ns = ctx.namespace();

        let fb_rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM objects WHERE namespace = ? AND kind = 'feedback'",
        )
        .bind(ns)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(internal)?;

        let mut missing_ingests = 0usize;
        for (bank_id, epoch_id, ingest_id) in committed_ingests {
            let exists: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM memory_ingests WHERE bank_id = ? AND bank_epoch_id = ? AND ingest_id = ?",
            )
            .bind(bank_id)
            .bind(epoch_id)
            .bind(ingest_id)
            .fetch_one(&mut *self.tx)
            .await
            .map_err(internal)?;
            if exists != 1 {
                missing_ingests += 1;
            }
        }

        let mut mismatched_banks = 0usize;
        for (bank_id, _) in banks {
            let (record_col, active_col, session_active_col): (i64, i64, i64) = sqlx::query_as(
                "SELECT record_count, active_count, session_active_count FROM memory_banks WHERE bank_id = ?",
            )
            .bind(bank_id)
            .fetch_one(&mut *self.tx)
            .await
            .map_err(internal)?;
            let actual_active: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM memory_records WHERE bank_id = ? AND state = 'active'",
            )
            .bind(bank_id)
            .fetch_one(&mut *self.tx)
            .await
            .map_err(internal)?;
            let actual_session_active: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM memory_records WHERE bank_id = ? AND state = 'active' AND scope_id LIKE 'sess:%'",
            )
            .bind(bank_id)
            .fetch_one(&mut *self.tx)
            .await
            .map_err(internal)?;
            let actual_total: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM memory_records WHERE bank_id = ?")
                    .bind(bank_id)
                    .fetch_one(&mut *self.tx)
                    .await
                    .map_err(internal)?;
            if active_col != actual_active
                || record_col != actual_total
                || session_active_col != actual_session_active
            {
                mismatched_banks += 1;
            }
        }

        Ok(CasIntegrityVerification {
            missing_ingests,
            mismatched_banks,
            persisted_feedback_rows: fb_rows.max(0) as u64,
        })
    }
}
