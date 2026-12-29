//! The offline scrub of a restored data directory, its storage part
//! (plan2:A1-03, plan2:AM-47, plan2:D-77). A restore copies the database as it
//! was and replays later revocations only as tombstones and pending cleanup
//! jobs; this erases what they reach and rebuilds what is derived.
//!
//! Every write is a bounded transaction of its own, so a run that stops
//! anywhere is finished by running it again. No server may use the store
//! meanwhile. Memory policies do not exist yet, so none is disabled here.
use super::banks::new_epoch_id;
use super::cleanup::{MAX_CLEANUP_PAGE, seen_by_snapshot};
use crate::lifecycle::{CleanupState, LifecycleStore, TypedObjectRef, clears_run_content};
use crate::projection::{backfill_projections, projections_complete, revoke_projections};
use crate::{Store, internal};
use evo_core::{Context, Error, Result, Role};
use serde::Serialize;
use sqlx::Row;

const ACTOR: &str = "restore-scrub";
const EDGE_PAGE: usize = 128;
/// Records read for one page of postings.
const RECORD_PAGE: i64 = 64;

const DROP_POSTINGS: &str = "DELETE FROM memory_token_postings WHERE rowid IN (SELECT rowid FROM memory_token_postings LIMIT ?)";
const OPEN_JOBS: &str = "SELECT namespace,job_id FROM revoke_cleanup_jobs WHERE state<>'complete' ORDER BY namespace,created_at,job_id";
const NEXT_BANKS: &str =
    "SELECT bank_id FROM memory_banks WHERE bank_id>? ORDER BY bank_id LIMIT ?";
// The postings `cleanup_token_postings` would keep.
const INDEXED_RECORDS: &str = concat!(
    "SELECT r.bank_id,r.commit_seq,r.record_id,r.narrative_summary,r.own_details,r.inherited_details_block FROM memory_records r WHERE (r.bank_id,r.commit_seq)>(?1,?2) AND r.state<>'revoked' AND (r.state='active' OR ",
    seen_by_snapshot!("r.bank_id", "?3"),
    ") ORDER BY r.bank_id,r.commit_seq LIMIT ?4"
);
macro_rules! counted {
    () => {
        "(SELECT COUNT(*),COALESCE(SUM(state='active'),0),COALESCE(SUM(state='active' AND scope_id GLOB 'sess:*'),0) FROM memory_records r WHERE r.bank_id=memory_banks.bank_id)"
    };
}
const RECOUNT: &str = concat!(
    "UPDATE memory_banks SET (record_count,active_count,session_active_count)=",
    counted!(),
    " WHERE bank_id=? AND (record_count,active_count,session_active_count)<>",
    counted!()
);
const MISCOUNTED: &str = concat!(
    "SELECT bank_id FROM memory_banks WHERE (record_count,active_count,session_active_count)<>",
    counted!()
);

/// What the upstream of a tombstone reaches, per namespace.
macro_rules! tombstone_closure {
    ($select:literal) => {
        concat!(
            "WITH RECURSIVE closure(namespace,kind,id) AS (SELECT namespace,json_extract(body,'$.source_kind'),id FROM objects WHERE kind='tombstone' UNION SELECT d.namespace,d.src_kind,d.src_id FROM closure c CROSS JOIN dependencies d ON d.namespace=c.namespace AND d.dst_kind=c.kind AND d.dst_id=c.id) ",
            $select
        )
    };
}

/// Each returns the id of something a revocation left behind.
const LEFT_BEHIND: [(&str, &str); 4] = [
    (
        "revoked record with text",
        "SELECT record_id FROM memory_records WHERE state='revoked' AND COALESCE(narrative_summary,own_details,inherited_details_block) IS NOT NULL LIMIT 1",
    ),
    (
        "revoked record with postings",
        "SELECT r.record_id FROM memory_token_postings p JOIN memory_records r ON r.bank_id=p.bank_id AND r.record_id=p.record_id WHERE r.state='revoked' LIMIT 1",
    ),
    (
        "revoked record with a patch",
        "SELECT r.record_id FROM code_rounds c JOIN memory_records r ON r.bank_id=c.bank_id AND r.record_id=c.record_id WHERE r.state='revoked' AND c.patch_blob IS NOT NULL LIMIT 1",
    ),
    (
        "record under a tombstone that is not revoked",
        tombstone_closure!(
            "SELECT r.record_id FROM closure c JOIN memory_records r ON r.record_id=c.id JOIN memory_banks b ON b.bank_id=r.bank_id AND b.namespace=c.namespace WHERE c.kind='memory_record' AND r.state<>'revoked' LIMIT 1"
        ),
    ),
];
const PATCHED_RUNS: &str = tombstone_closure!(
    "SELECT DISTINCT c.namespace,c.kind,c.id,EXISTS(SELECT 1 FROM objects o WHERE o.namespace=c.namespace AND o.kind='tombstone' AND o.id=c.id AND json_extract(o.body,'$.source_kind')=c.kind) AS is_source FROM closure c JOIN code_threads t ON t.run_id=c.id JOIN memory_banks b ON b.bank_id=t.bank_id AND b.namespace=c.namespace JOIN code_rounds r ON r.thread_id=t.thread_id WHERE c.kind IN ('run','artifact') AND r.patch_blob IS NOT NULL"
);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ScrubReport {
    /// Projection rows the backfill added.
    pub projection_rows_added: u64,
    pub postings_removed: u64,
    pub cleanup_jobs_run: u64,
    pub projection_rows_revoked: u64,
    pub banks_recounted: u64,
    pub records_indexed: u64,
    pub postings_written: u64,
    /// Banks given a new epoch.
    pub epochs_rotated: u64,
}

fn incomplete(what: impl std::fmt::Display) -> Error {
    Error::Conflict(format!("restore_scrub_incomplete: {what}"))
}

/// Erases what the revocations of every namespace reach, rebuilds postings,
/// counters and projection states, and gives every bank a new epoch.
pub async fn restore_scrub(store: &Store) -> Result<ScrubReport> {
    let backfilled = backfill_projections(store).await?;
    let mut report = ScrubReport {
        projection_rows_added: backfilled.candidates.projected + backfilled.reports.projected,
        postings_removed: drop_postings(store).await?,
        ..ScrubReport::default()
    };
    report.cleanup_jobs_run = finish_cleanup_jobs(store).await?;
    report.projection_rows_revoked = revoke_projections(store, true).await?;
    report.banks_recounted = recount_banks(store).await?;
    (report.records_indexed, report.postings_written) = build_postings(store).await?;
    report.epochs_rotated = rotate_epochs(store).await?;
    verify(store).await?;
    Ok(report)
}

/// Read-only check that a restored database has no unfinished cleanup jobs
/// and satisfies every post-scrub invariant (`plan2:A1-03`, `plan2:AM-47`, `plan2:D-77`).
pub async fn verify_restored_scrubbed(store: &Store) -> Result<()> {
    let open: Option<(String, String)> = sqlx::query_as(OPEN_JOBS)
        .fetch_optional(&store.pool)
        .await
        .map_err(internal)?;
    if let Some((namespace, job_id)) = open {
        return Err(incomplete(format!(
            "unfinished cleanup job {job_id} in namespace {namespace}"
        )));
    }
    verify(store).await
}

async fn drop_postings(store: &Store) -> Result<u64> {
    let mut removed = 0;
    loop {
        let mut session = store.registered_blob_write_session().await?;
        let page = sqlx::query(DROP_POSTINGS)
            .bind(MAX_CLEANUP_PAGE as i64)
            .execute(&mut *session.tx)
            .await
            .map_err(internal)?
            .rows_affected();
        if page == 0 {
            return Ok(removed);
        }
        session.commit().await?;
        removed += page;
    }
}

/// Runs every unfinished job to its end. A failed one is retried, as an
/// administrator's step does, and reported after the others ran.
async fn finish_cleanup_jobs(store: &Store) -> Result<u64> {
    let jobs: Vec<(String, String)> = sqlx::query_as(OPEN_JOBS)
        .fetch_all(&store.pool)
        .await
        .map_err(internal)?;
    let mut failed = Vec::new();
    for (namespace, job_id) in &jobs {
        let ctx = Context::new(namespace, ACTOR, Role::Admin)?;
        loop {
            let status = LifecycleStore::cleanup_step_without_projection_sync(
                &ctx,
                store,
                job_id,
                EDGE_PAGE,
                store.now()?,
            )
            .await?;
            match status.state {
                CleanupState::Complete => break,
                CleanupState::Failed => {
                    failed.push(format!(
                        "cleanup job {job_id} of namespace {namespace} failed ({})",
                        status.last_error.unwrap_or_default()
                    ));
                    break;
                }
                CleanupState::Pending | CleanupState::Running => {}
            }
        }
    }
    if !failed.is_empty() {
        return Err(incomplete(failed.join("; ")));
    }
    Ok(jobs.len() as u64)
}

async fn next_banks(store: &Store, after: &str) -> Result<Vec<String>> {
    sqlx::query_scalar(NEXT_BANKS)
        .bind(after)
        .bind(MAX_CLEANUP_PAGE as i64)
        .fetch_all(&store.pool)
        .await
        .map_err(internal)
}

async fn recount_banks(store: &Store) -> Result<u64> {
    let (mut after, mut changed) = (String::new(), 0);
    loop {
        let banks = next_banks(store, &after).await?;
        let Some(last) = banks.last() else {
            return Ok(changed);
        };
        after.clone_from(last);
        // One bank to a transaction: each counts all of its records.
        for bank in &banks {
            let mut session = store.registered_blob_write_session().await?;
            changed += sqlx::query(RECOUNT)
                .bind(bank)
                .execute(&mut *session.tx)
                .await
                .map_err(internal)?
                .rows_affected();
            session.commit().await?;
        }
    }
}

/// The postings table is empty here. Returns records and rows written.
async fn build_postings(store: &Store) -> Result<(u64, u64)> {
    let now = store.now_millis()?;
    let mut after = (String::new(), 0_i64);
    let (mut records, mut postings) = (0, 0);
    loop {
        let mut session = store.registered_blob_write_session().await?;
        let rows = sqlx::query(INDEXED_RECORDS)
            .bind(&after.0)
            .bind(after.1)
            .bind(now)
            .bind(RECORD_PAGE)
            .fetch_all(&mut *session.tx)
            .await
            .map_err(internal)?;
        if rows.is_empty() {
            return Ok((records, postings));
        }
        let mut written = 0;
        for row in &rows {
            let text = |column: &str| row.try_get::<Option<String>, _>(column).map_err(internal);
            let bank_id: String = row.try_get("bank_id").map_err(internal)?;
            let record_id: String = row.try_get("record_id").map_err(internal)?;
            let texts = [
                text("narrative_summary")?,
                text("own_details")?,
                text("inherited_details_block")?,
            ];
            written += session
                .write_postings(&bank_id, &record_id, texts.each_ref().map(Option::as_deref))
                .await?;
            after = (bank_id, row.try_get("commit_seq").map_err(internal)?);
            records += 1;
            if written >= MAX_CLEANUP_PAGE {
                break;
            }
        }
        session.commit().await?;
        postings += written as u64;
    }
}

async fn rotate_epochs(store: &Store) -> Result<u64> {
    let (mut after, mut rotated) = (String::new(), 0);
    loop {
        let banks = next_banks(store, &after).await?;
        let Some(last) = banks.last() else {
            return Ok(rotated);
        };
        after.clone_from(last);
        let mut session = store.registered_blob_write_session().await?;
        for bank in &banks {
            sqlx::query("UPDATE memory_banks SET bank_epoch_id=? WHERE bank_id=?")
                .bind(new_epoch_id())
                .bind(bank)
                .execute(&mut *session.tx)
                .await
                .map_err(internal)?;
        }
        session.commit().await?;
        rotated += banks.len() as u64;
    }
}

async fn verify(store: &Store) -> Result<()> {
    let mut session = store.session().await?;
    for (what, probe) in LEFT_BEHIND {
        let found: Option<String> = sqlx::query_scalar(probe)
            .fetch_optional(&mut *session.tx)
            .await
            .map_err(internal)?;
        if let Some(id) = found {
            return Err(incomplete(format!("{what}: {id}")));
        }
    }
    let runs: Vec<(String, String, String, bool)> = sqlx::query_as(PATCHED_RUNS)
        .fetch_all(&mut *session.tx)
        .await
        .map_err(internal)?;
    for (namespace, kind, id, is_source) in runs {
        let ctx = Context::new(&namespace, ACTOR, Role::Admin)?;
        let node = TypedObjectRef { kind, id };
        // Only a revoked run itself loses its content for being the source.
        let source = if is_source {
            node.clone()
        } else {
            TypedObjectRef {
                kind: "memory_record".into(),
                id: String::new(),
            }
        };
        if clears_run_content(&mut session.tx, &ctx, &source, &node).await? {
            return Err(incomplete(format!("cleared run with a patch: {}", node.id)));
        }
    }
    let miscounted: Option<String> = sqlx::query_scalar(MISCOUNTED)
        .fetch_optional(&mut *session.tx)
        .await
        .map_err(internal)?;
    if let Some(bank) = miscounted {
        return Err(incomplete(format!("counters of bank {bank}")));
    }
    let broken = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(&mut *session.tx)
        .await
        .map_err(internal)?;
    if !broken.is_empty() {
        return Err(incomplete("foreign_key_check"));
    }
    let integrity: Vec<String> = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_all(&mut *session.tx)
        .await
        .map_err(internal)?;
    if integrity != ["ok"] {
        return Err(incomplete(format!("integrity_check: {integrity:?}")));
    }
    drop(session);
    if revoke_projections(store, false).await? != 0 {
        return Err(incomplete("projection states"));
    }
    if !projections_complete(store).await? {
        return Err(incomplete("projection rows are missing"));
    }
    Ok(())
}
