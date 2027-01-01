//! The storage pages of the memory cleanup job: expired snapshots, old recall
//! receipts, the postings no snapshot can reach, and the archiving of old
//! records (plan2:A1-13, plan2:A1-17, plan2:AM-07, plan2:D-84).
//!
//! Each method does one page in the caller's session and does not commit, so
//! the caller owns one write transaction per page. It returns what it changed;
//! a page that changes nothing writes nothing. The step is then finished,
//! except for postings, whose pages end when they give no next cursor. After an
//! error the caller drops the session.
use super::banks::{CountDelta, DiffOp, MemoryBank, is_session_scope};
use super::error::MemoryError;
use crate::{Session, internal};
use evo_core::{Context, Error, Result, Role, canonical_fingerprint};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;

type MemoryResult<T> = std::result::Result<T, MemoryError>;

/// The most rows one page deletes or archives.
pub const MAX_CLEANUP_PAGE: usize = 500;
const MIN_RECEIPT_RETENTION_DAYS: u64 = 30;
const DAY_MS: u64 = 86_400_000;

const EXPIRED_SNAPSHOTS: &str = "DELETE FROM memory_snapshots WHERE rowid IN (SELECT rowid FROM memory_snapshots WHERE bank_id=? AND expires_at_ms<=? ORDER BY expires_at_ms LIMIT ?) RETURNING snapshot_id";
// The oldest receipt after the given (recorded_at_ms, receipt_id).
const NEXT_OLD_RECEIPT: &str = "SELECT json_object('receipt_id',receipt_id,'bank_id',bank_id,'bank_epoch_id',bank_epoch_id,'snapshot_id',snapshot_id,'actor',actor,'actor_host_class',actor_host_class,'source_ingress',source_ingress,'request_key',request_key,'request_payload_sha256',request_payload_sha256,'run_id',run_id,'read_watermark_seq',read_watermark_seq,'ns_revoke_seq',ns_revoke_seq,'ns_revoke_digest',ns_revoke_digest,'memory_context_sha256',memory_context_sha256,'policy_digest',policy_digest,'offered_count',offered_count,'delivered_count',delivered_count,'attached_status',attached_status,'recorded_at_ms',recorded_at_ms,'items',json((SELECT json_group_array(json_object('role',role,'rank',rank,'record_id',record_id) ORDER BY role,rank) FROM memory_recall_receipt_items i WHERE i.receipt_id=r.receipt_id AND i.bank_id=r.bank_id))) FROM memory_recall_receipts r WHERE bank_id=? AND recorded_at_ms<=? AND (recorded_at_ms,receipt_id)>(?,?) ORDER BY recorded_at_ms,receipt_id LIMIT 1";
const DELETE_ITEMS: &str = "DELETE FROM memory_recall_receipt_items WHERE receipt_id IN (SELECT value FROM json_each(?1)) AND bank_id=?2";
const DELETE_RECEIPTS: &str = "DELETE FROM memory_recall_receipts WHERE receipt_id IN (SELECT value FROM json_each(?1)) AND bank_id=?2";
/// Whether an unexpired snapshot of the bank sees the record `r`: from its
/// commit_seq up to, not including, its ended_seq.
macro_rules! seen_by_snapshot {
    ($bank:literal, $now:literal) => {
        concat!(
            "EXISTS(SELECT 1 FROM memory_snapshots s WHERE s.bank_id=",
            $bank,
            " AND s.expires_at_ms>",
            $now,
            " AND s.read_watermark_seq>=r.commit_seq AND (r.ended_seq IS NULL OR r.ended_seq>s.read_watermark_seq))"
        )
    };
}
pub(super) use seen_by_snapshot;

// The records that are not active from a commit_seq on, one index range per
// state. A snapshot sees a non-revoked record from its commit_seq up to, not
// including, its ended_seq; a revoked record is never held by any snapshot.
const INACTIVE_RECORDS: &str = concat!(
    "WITH page AS (SELECT * FROM (SELECT record_id,commit_seq,ended_seq,state FROM memory_records WHERE bank_id=?1 AND state='superseded' AND commit_seq>=?2 ORDER BY commit_seq LIMIT ?3) UNION ALL SELECT * FROM (SELECT record_id,commit_seq,ended_seq,state FROM memory_records WHERE bank_id=?1 AND state='archived' AND commit_seq>=?2 ORDER BY commit_seq LIMIT ?3) UNION ALL SELECT * FROM (SELECT record_id,commit_seq,ended_seq,state FROM memory_records WHERE bank_id=?1 AND state='revoked' AND commit_seq>=?2 ORDER BY commit_seq LIMIT ?3) ORDER BY commit_seq LIMIT ?3) SELECT record_id,commit_seq,CASE WHEN r.state='revoked' THEN 0 ELSE ",
    seen_by_snapshot!("?1", "?4"),
    " END AS seen FROM page r ORDER BY commit_seq"
);
// Postings of the listed records, in the order of the list. Without the index
// hint every record reads all postings of the bank.
const POSTINGS_OF: &str = "SELECT p.rowid AS posting,j.key AS place,json_array(p.record_id,p.token) AS name FROM json_each(?1) j CROSS JOIN memory_token_postings p INDEXED BY memory_token_postings_record ON p.bank_id=?2 AND p.record_id=j.value ORDER BY j.key LIMIT ?3";
const DELETE_POSTINGS: &str =
    "DELETE FROM memory_token_postings WHERE rowid IN (SELECT value FROM json_each(?))";
const OLD_SESSION_RECORDS: &str = "SELECT record_id FROM memory_records WHERE bank_id=? AND state='active' AND origin<>'human' AND +scope_id GLOB 'sess:*' AND created_at_ms<=? ORDER BY commit_seq LIMIT ?";
const IDLE_RECORDS: &str = "SELECT record_id FROM memory_records r WHERE bank_id=?1 AND state='active' AND origin<>'human' AND scope_id NOT GLOB 'sess:*' AND created_at_ms<=?2 AND NOT EXISTS(SELECT 1 FROM memory_recall_receipt_items i CROSS JOIN memory_recall_receipts c ON c.receipt_id=i.receipt_id WHERE i.bank_id=?1 AND i.record_id=r.record_id AND i.role='delivered' AND c.recorded_at_ms>?2) ORDER BY commit_seq LIMIT ?3";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeletedReceiptItem {
    pub role: String,
    pub rank: u32,
    pub record_id: String,
}

/// A receipt row as it was, with its items by role and rank.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeletedReceipt {
    pub receipt_id: String,
    pub bank_id: String,
    pub bank_epoch_id: String,
    pub snapshot_id: Option<String>,
    pub actor: String,
    pub actor_host_class: String,
    pub source_ingress: Option<String>,
    pub request_key: String,
    pub request_payload_sha256: String,
    pub run_id: String,
    pub read_watermark_seq: u64,
    pub ns_revoke_seq: u64,
    pub ns_revoke_digest: String,
    pub memory_context_sha256: Option<String>,
    pub policy_digest: String,
    pub offered_count: u32,
    pub delivered_count: u32,
    pub attached_status: String,
    pub recorded_at_ms: i64,
    pub items: Vec<DeletedReceiptItem>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostingPage {
    pub deleted: u64,
    /// The commit_seq the next page starts from; none when the walk ended.
    pub next: Option<u64>,
}

/// One page result of explicit `memory.records.archive` (plan2:AM-16, plan2:D-84).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveRecordsPage {
    pub archived: u64,
    /// Requested IDs in this page that were not `active` in the bank, in request order.
    pub not_active: Vec<String>,
}

/// The latest time that is a full `days` days before `now`.
fn days_before(now: i64, days: u64) -> i64 {
    now.saturating_sub_unsigned(days.saturating_mul(DAY_MS))
}

fn at_least_one_day(days: u64) -> Result<()> {
    if days == 0 {
        return Err(Error::Invalid("days: expected at least 1".into()));
    }
    Ok(())
}

/// The payload digest of the events of one page.
fn page_digest(bank_id: &str, step: &str, changed: &[String]) -> Result<String> {
    canonical_fingerprint(&json!({"schema": "rsia.memory_cleanup_page.v1",
        "bank_id": bank_id, "step": step, "changed": changed}))
}

impl Session {
    /// Deletes snapshots that have expired. Receipts may still name them.
    pub async fn cleanup_expired_snapshots(
        &mut self,
        ctx: &Context,
        bank_id: &str,
    ) -> MemoryResult<u64> {
        let bank = self.cleanup_bank(ctx, bank_id).await?;
        let now = self.now_millis()?;
        let mut deleted: Vec<String> = sqlx::query_scalar(EXPIRED_SNAPSHOTS)
            .bind(&bank.bank_id)
            .bind(now)
            .bind(MAX_CLEANUP_PAGE as i64)
            .fetch_all(&mut *self.tx)
            .await
            .map_err(internal)?;
        deleted.sort_unstable();
        self.cleanup_event(ctx, &bank, "snapshots", &deleted)
            .await?;
        Ok(deleted.len() as u64)
    }

    /// Deletes receipts that are `retention_days` (at least 30) old, items
    /// first, and returns them oldest first. The page holds as many whole
    /// receipts as fit in `MAX_CLEANUP_PAGE` rows, receipts and items
    /// together, and at least one. The caller appends them to its export file
    /// and syncs it **before** it commits this session: after the commit they
    /// exist nowhere else.
    pub async fn cleanup_recall_receipts(
        &mut self,
        ctx: &Context,
        bank_id: &str,
        retention_days: u64,
    ) -> MemoryResult<Vec<DeletedReceipt>> {
        let bank = self.cleanup_bank(ctx, bank_id).await?;
        if retention_days < MIN_RECEIPT_RETENTION_DAYS {
            return Err(
                Error::Invalid("receipt_retention_days: expected at least 30".into()).into(),
            );
        }
        let cutoff = days_before(self.now_millis()?, retention_days);
        let mut receipts: Vec<DeletedReceipt> = Vec::new();
        let mut rows = 0;
        let mut after = (-1, String::new());
        while rows < MAX_CLEANUP_PAGE {
            let Some(row) = sqlx::query_scalar::<_, String>(NEXT_OLD_RECEIPT)
                .bind(&bank.bank_id)
                .bind(cutoff)
                .bind(after.0)
                .bind(&after.1)
                .fetch_optional(&mut *self.tx)
                .await
                .map_err(internal)?
            else {
                break;
            };
            let receipt: DeletedReceipt = serde_json::from_str(&row).map_err(internal)?;
            rows += 1 + receipt.items.len();
            if rows > MAX_CLEANUP_PAGE && !receipts.is_empty() {
                break;
            }
            after = (receipt.recorded_at_ms, receipt.receipt_id.clone());
            receipts.push(receipt);
        }
        if receipts.is_empty() {
            return Ok(receipts);
        }
        let ids: Vec<String> = receipts.iter().map(|r| r.receipt_id.clone()).collect();
        let list = serde_json::to_string(&ids).map_err(internal)?;
        for delete in [DELETE_ITEMS, DELETE_RECEIPTS] {
            sqlx::query(delete)
                .bind(&list)
                .bind(&bank.bank_id)
                .execute(&mut *self.tx)
                .await
                .map_err(internal)?;
        }
        self.cleanup_event(ctx, &bank, "receipts", &ids).await?;
        Ok(receipts)
    }

    /// Deletes posting rows of records that are not active and that no
    /// unexpired snapshot can see. The page walks those records by commit_seq
    /// from `from` (0 at the start), looks at no more than `MAX_CLEANUP_PAGE`
    /// of them and deletes no more than that many rows. A page may delete
    /// nothing and still give a next cursor.
    pub async fn cleanup_token_postings(
        &mut self,
        ctx: &Context,
        bank_id: &str,
        from: u64,
    ) -> MemoryResult<PostingPage> {
        let bank = self.cleanup_bank(ctx, bank_id).await?;
        let records = sqlx::query(INACTIVE_RECORDS)
            .bind(&bank.bank_id)
            .bind(i64::try_from(from).unwrap_or(i64::MAX))
            .bind(MAX_CLEANUP_PAGE as i64)
            .bind(self.now_millis()?)
            .fetch_all(&mut *self.tx)
            .await
            .map_err(internal)?;
        let mut unseen = Vec::new();
        let mut seqs = Vec::new();
        let mut next = None;
        for row in &records {
            let seq: i64 = row.try_get("commit_seq").map_err(internal)?;
            let seq = u64::try_from(seq).map_err(internal)?;
            if records.len() == MAX_CLEANUP_PAGE {
                next = Some(seq + 1);
            }
            if !row.try_get::<bool, _>("seen").map_err(internal)? {
                unseen.push(row.try_get::<String, _>("record_id").map_err(internal)?);
                seqs.push(seq);
            }
        }
        // One row over the page tells that the row limit stops it, and where.
        let mut postings = sqlx::query(POSTINGS_OF)
            .bind(serde_json::to_string(&unseen).map_err(internal)?)
            .bind(&bank.bank_id)
            .bind(MAX_CLEANUP_PAGE as i64 + 1)
            .fetch_all(&mut *self.tx)
            .await
            .map_err(internal)?;
        if postings.len() > MAX_CLEANUP_PAGE {
            let over = &postings[MAX_CLEANUP_PAGE];
            let place: i64 = over.try_get("place").map_err(internal)?;
            next = Some(seqs[usize::try_from(place).map_err(internal)?]);
            postings.truncate(MAX_CLEANUP_PAGE);
        }
        let mut rows = Vec::with_capacity(postings.len());
        let mut deleted = Vec::with_capacity(postings.len());
        for row in &postings {
            rows.push(row.try_get::<i64, _>("posting").map_err(internal)?);
            deleted.push(row.try_get::<String, _>("name").map_err(internal)?);
        }
        if !rows.is_empty() {
            sqlx::query(DELETE_POSTINGS)
                .bind(serde_json::to_string(&rows).map_err(internal)?)
                .execute(&mut *self.tx)
                .await
                .map_err(internal)?;
        }
        deleted.sort_unstable();
        self.cleanup_event(ctx, &bank, "postings", &deleted).await?;
        Ok(PostingPage {
            deleted: deleted.len() as u64,
            next,
        })
    }

    /// Archives session-scope records that are `days` old. A human record stays.
    /// An archived bank with such a record refuses (`bank_archived`); the
    /// cleanup job skips the step and goes on.
    pub async fn archive_session_memory(
        &mut self,
        ctx: &Context,
        bank_id: &str,
        days: u64,
    ) -> MemoryResult<u64> {
        self.archive_old_records(ctx, bank_id, days, OLD_SESSION_RECORDS)
            .await
    }

    /// Archives the records outside session scopes that are `days` old and that
    /// no receipt of the last `days` days delivered. A human record stays.
    /// An archived bank is refused as for session records.
    pub async fn archive_idle_memory(
        &mut self,
        ctx: &Context,
        bank_id: &str,
        days: u64,
    ) -> MemoryResult<u64> {
        self.archive_old_records(ctx, bank_id, days, IDLE_RECORDS)
            .await
    }

    async fn archive_old_records(
        &mut self,
        ctx: &Context,
        bank_id: &str,
        days: u64,
        select: &'static str,
    ) -> MemoryResult<u64> {
        let bank = self.cleanup_bank(ctx, bank_id).await?;
        at_least_one_day(days)?;
        let cutoff = days_before(self.now_millis()?, days);
        let ids: Vec<String> = sqlx::query_scalar(select)
            .bind(&bank.bank_id)
            .bind(cutoff)
            .bind(MAX_CLEANUP_PAGE as i64)
            .fetch_all(&mut *self.tx)
            .await
            .map_err(internal)?;
        self.archive_records(ctx, &bank, &ids).await
    }

    /// Archives one explicit page (1..=`MAX_CLEANUP_PAGE`) of `record_ids` in
    /// `bank_id` (plan2:AM-16, plan2:D-84, plan2:A1-13).
    ///
    /// Refuses missing/cross-namespace banks with `NotFound` and archived banks
    /// with `bank_archived` before writing anything. Active records are moved
    /// to `archived` with one `archive` diff event each (exempt from the
    /// `diff_events` ceiling); any requested ID that is absent or not `active`
    /// is returned in `not_active` in request order.
    pub async fn archive_memory_records(
        &mut self,
        ctx: &Context,
        bank_id: &str,
        record_ids: &[String],
    ) -> MemoryResult<ArchiveRecordsPage> {
        let bank = self.cleanup_bank(ctx, bank_id).await?;
        if bank.archived {
            return Err(MemoryError::refused("bank_archived"));
        }
        if record_ids.is_empty() || record_ids.len() > MAX_CLEANUP_PAGE {
            return Err(Error::Invalid("record_ids page must contain 1..=500 items".into()).into());
        }
        let rows = sqlx::query(
            "SELECT record_id,scope_id FROM memory_records WHERE record_id IN (SELECT value FROM json_each(?)) AND +bank_id=? AND +state='active' ORDER BY commit_seq",
        )
        .bind(serde_json::to_string(record_ids).map_err(internal)?)
        .bind(&bank.bank_id)
        .fetch_all(&mut *self.tx)
        .await
        .map_err(internal)?;
        let mut active_ids = Vec::with_capacity(rows.len());
        let mut active_set = std::collections::HashSet::with_capacity(rows.len());
        let mut session_active = 0i64;
        for row in rows {
            let id: String = row.try_get("record_id").map_err(internal)?;
            let scope: String = row.try_get("scope_id").map_err(internal)?;
            session_active -= i64::from(is_session_scope(&scope));
            active_set.insert(id.clone());
            active_ids.push(id);
        }
        let mut not_active = Vec::new();
        for requested in record_ids {
            if !active_set.remove(requested) {
                not_active.push(requested.clone());
            }
        }
        if active_ids.is_empty() {
            return Ok(ArchiveRecordsPage {
                archived: 0,
                not_active,
            });
        }
        let count = active_ids.len() as u64;
        let delta = CountDelta {
            records: 0,
            active: -i64::try_from(count).map_err(internal)?,
            session_active,
        };
        let sequence = self
            .advance_bank(
                ctx.namespace(),
                &bank.bank_id,
                DiffOp::Archive,
                count,
                delta,
            )
            .await?;
        let first = i64::try_from(*sequence.start()).map_err(internal)?;
        let list = serde_json::to_string(&active_ids).map_err(internal)?;
        sqlx::query(
            "UPDATE memory_records SET state='archived', ended_seq=?1+j.key FROM json_each(?2) j WHERE memory_records.record_id=j.value AND +memory_records.bank_id=?3",
        )
        .bind(first)
        .bind(&list)
        .bind(&bank.bank_id)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        sqlx::query(
            "INSERT INTO memory_diff_events(bank_id,commit_seq,op,record_id,actor,payload_sha256,occurred_at_ms) SELECT ?1,?2+key,'archive',value,?3,?4,?5 FROM json_each(?6)",
        )
        .bind(&bank.bank_id)
        .bind(first)
        .bind(ctx.actor())
        .bind(page_digest(&bank.bank_id, "archive", &active_ids)?)
        .bind(self.now_millis()?)
        .bind(&list)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        Ok(ArchiveRecordsPage {
            archived: count,
            not_active,
        })
    }

    /// Archives those of `record_ids` that are active records of the bank, one
    /// `archive` event each, and returns how many.
    pub(super) async fn archive_records(
        &mut self,
        ctx: &Context,
        bank: &MemoryBank,
        record_ids: &[String],
    ) -> MemoryResult<u64> {
        let rows = sqlx::query(
            "SELECT record_id,scope_id FROM memory_records WHERE record_id IN (SELECT value FROM json_each(?)) AND +bank_id=? AND +state='active' ORDER BY commit_seq",
        )
        .bind(serde_json::to_string(record_ids).map_err(internal)?)
        .bind(&bank.bank_id)
        .fetch_all(&mut *self.tx)
        .await
        .map_err(internal)?;
        let mut ids = Vec::with_capacity(rows.len());
        let mut session_active = 0;
        for row in rows {
            ids.push(row.try_get::<String, _>("record_id").map_err(internal)?);
            let scope: String = row.try_get("scope_id").map_err(internal)?;
            session_active -= i64::from(is_session_scope(&scope));
        }
        if ids.is_empty() {
            return Ok(0);
        }
        let count = ids.len() as u64;
        let delta = CountDelta {
            records: 0,
            active: -i64::try_from(count).map_err(internal)?,
            session_active,
        };
        // Refuses an archived bank before anything is written.
        let sequence = self
            .advance_bank(
                ctx.namespace(),
                &bank.bank_id,
                DiffOp::Archive,
                count,
                delta,
            )
            .await?;
        let first = i64::try_from(*sequence.start()).map_err(internal)?;
        let list = serde_json::to_string(&ids).map_err(internal)?;
        sqlx::query(
            "UPDATE memory_records SET state='archived', ended_seq=?1+j.key FROM json_each(?2) j WHERE memory_records.record_id=j.value AND +memory_records.bank_id=?3",
        )
        .bind(first)
        .bind(&list)
        .bind(&bank.bank_id)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        sqlx::query(
            "INSERT INTO memory_diff_events(bank_id,commit_seq,op,record_id,actor,payload_sha256,occurred_at_ms) SELECT ?1,?2+key,'archive',value,?3,?4,?5 FROM json_each(?6)",
        )
        .bind(&bank.bank_id)
        .bind(first)
        .bind(ctx.actor())
        .bind(page_digest(&bank.bank_id, "archive", &ids)?)
        .bind(self.now_millis()?)
        .bind(&list)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        Ok(count)
    }

    async fn cleanup_bank(&mut self, ctx: &Context, bank_id: &str) -> Result<MemoryBank> {
        ctx.require(&[Role::Admin])?;
        self.memory_bank(ctx, bank_id).await
    }

    /// The one `cleanup` event of a page that changed something.
    async fn cleanup_event(
        &mut self,
        ctx: &Context,
        bank: &MemoryBank,
        step: &str,
        changed: &[String],
    ) -> MemoryResult<()> {
        if changed.is_empty() {
            return Ok(());
        }
        let sequence = self
            .advance_bank(
                ctx.namespace(),
                &bank.bank_id,
                DiffOp::Cleanup,
                1,
                CountDelta::default(),
            )
            .await?;
        sqlx::query(
            "INSERT INTO memory_diff_events(bank_id,commit_seq,op,record_id,actor,payload_sha256,occurred_at_ms) VALUES(?,?,'cleanup',NULL,?,?,?)",
        )
        .bind(&bank.bank_id)
        .bind(i64::try_from(*sequence.start()).map_err(internal)?)
        .bind(ctx.actor())
        .bind(page_digest(&bank.bank_id, step, changed)?)
        .bind(self.now_millis()?)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        Ok(())
    }
}
