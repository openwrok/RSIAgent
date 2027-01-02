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
use super::ingest::has_indexable_tokens;
use crate::lifecycle::{
    CleanupState, LifecycleStore, TypedObjectRef, clears_run_content, is_unopened_wal_database,
};
use crate::projection::{
    backfill_projections, projections_complete_in_tx, revoke_projections,
    stale_revoked_projections_in_tx,
};
use crate::{RESTORE_SCRUB_PENDING_USER_VERSION, Store, check_restore_scrub_marker_conn, internal};
use evo_core::{Context, Error, Result, Role};
use serde::Serialize;
use sqlx::{ConnectOptions, Connection, Row, sqlite::SqliteConnectOptions};
use std::path::Path;
use std::time::Duration;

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
const MISSING_POSTINGS: &str = concat!(
    "SELECT r.record_id,r.narrative_summary,r.own_details,r.inherited_details_block FROM memory_records r WHERE r.state<>'revoked' AND (r.state='active' OR ",
    seen_by_snapshot!("r.bank_id", "?1"),
    ") AND NOT EXISTS(SELECT 1 FROM memory_token_postings p WHERE p.bank_id=r.bank_id AND p.record_id=r.record_id)"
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
/// counters and projection states, gives every bank a new epoch, compacts and
/// truncates the WAL under `secure_delete`, verifies the final state, and
/// clears the in-database pending-scrub marker atomically inside the final
/// verification transaction.
pub async fn restore_scrub(store: &Store) -> Result<ScrubReport> {
    enable_secure_delete(store).await?;
    mark_pending_and_checkpoint(store).await?;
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
    verify(store).await?;
    report.epochs_rotated = rotate_epochs(store).await?;
    compact_and_checkpoint(store).await?;
    verify_and_clear_pending_marker(store).await?;
    checkpoint_wal_truncate(store).await?;
    Ok(report)
}

/// Read-only check that a restored database has no pending-scrub marker, no
/// unfinished cleanup jobs, and satisfies every post-scrub invariant
/// (`plan2:A1-03`, `plan2:AM-47`, `plan2:D-77`).
pub async fn verify_restored_scrubbed(store: &Store) -> Result<()> {
    let mut conn = store.pool.acquire().await.map_err(internal)?;
    check_restore_scrub_marker_conn(&mut conn, false).await?;
    drop(conn);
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

/// Strictly read-only, zero-write preflight check of every post-scrub invariant
/// against a database file before taking locks or opening `Store` (`plan2:A1-03`,
/// `plan2:AM-47`, `plan2:D-77`).
pub async fn verify_restored_scrubbed_readonly(path: &Path) -> Result<()> {
    crate::check_restore_scrub_header_user_version(path, false)?;
    let now_ms = evo_core::clock::Clock::process().millis()?;
    let options = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .immutable(is_unopened_wal_database(path))
        .create_if_missing(false)
        .busy_timeout(Duration::from_secs(5))
        .disable_statement_logging();
    let mut connection = options
        .connect()
        .await
        .map_err(|error| incomplete(format!("cannot open read-only: {error}")))?;
    let outcome = async {
        sqlx::query("PRAGMA query_only = ON")
            .execute(&mut connection)
            .await
            .map_err(internal)?;
        check_restore_scrub_marker_conn(&mut connection, false).await?;
        let mut tx = connection.begin().await.map_err(internal)?;
        let open: Option<(String, String)> = sqlx::query_as(OPEN_JOBS)
            .fetch_optional(&mut *tx)
            .await
            .map_err(internal)?;
        if let Some((namespace, job_id)) = open {
            return Err(incomplete(format!(
                "unfinished cleanup job {job_id} in namespace {namespace}"
            )));
        }
        verify_in_tx(&mut tx, now_ms).await?;
        tx.rollback().await.map_err(internal)?;
        Ok(())
    }
    .await;
    let _ = connection.close().await;
    outcome
}

async fn mark_pending_and_checkpoint(store: &Store) -> Result<()> {
    let mut session = store.registered_blob_write_session().await?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "PRAGMA user_version = {RESTORE_SCRUB_PENDING_USER_VERSION}"
    )))
    .execute(&mut *session.tx)
    .await
    .map_err(internal)?;
    session.commit().await?;
    checkpoint_wal_truncate(store).await
}

async fn verify_and_clear_pending_marker(store: &Store) -> Result<()> {
    let now_ms = store.now_millis()?;
    let mut session = store.registered_blob_write_session().await?;
    let open: Option<(String, String)> = sqlx::query_as(OPEN_JOBS)
        .fetch_optional(&mut *session.tx)
        .await
        .map_err(internal)?;
    if let Some((namespace, job_id)) = open {
        return Err(incomplete(format!(
            "unfinished cleanup job {job_id} in namespace {namespace}"
        )));
    }
    verify_in_tx(&mut session.tx, now_ms).await?;
    sqlx::query("PRAGMA user_version = 0")
        .execute(&mut *session.tx)
        .await
        .map_err(internal)?;
    session.commit().await
}

async fn enable_secure_delete(store: &Store) -> Result<()> {
    sqlx::query("PRAGMA secure_delete = ON")
        .execute(&store.pool)
        .await
        .map_err(internal)?;
    let enabled: i64 = sqlx::query_scalar("PRAGMA secure_delete")
        .fetch_one(&store.pool)
        .await
        .map_err(internal)?;
    if enabled != 1 {
        return Err(incomplete("PRAGMA secure_delete did not stay enabled"));
    }
    Ok(())
}

async fn checkpoint_wal_truncate(store: &Store) -> Result<()> {
    let (busy, log, checkpointed): (i64, i64, i64) =
        sqlx::query_as("PRAGMA wal_checkpoint(TRUNCATE)")
            .fetch_one(&store.pool)
            .await
            .map_err(internal)?;
    if busy != 0 || log < 0 || checkpointed < 0 {
        return Err(incomplete(format!(
            "wal_checkpoint(TRUNCATE) incomplete: busy={busy} log={log} checkpointed={checkpointed}"
        )));
    }
    Ok(())
}

async fn compact_and_checkpoint(store: &Store) -> Result<()> {
    sqlx::query("VACUUM")
        .execute(&store.pool)
        .await
        .map_err(internal)?;
    checkpoint_wal_truncate(store).await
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

/// Runs every unfinished job to its end. Outdated non-`complete` jobs (such as
/// restore-replayed jobs and half-finished legacy jobs in the backup) are first
/// reset and stamped with the current `CLEANUP_RULES_VERSION` using the same
/// reopen helper as startup, while older-version `complete` jobs are left for
/// first startup (`plan2:D-124`, `plan2:AM-58`, `plan2:LC-07`). A failed job is
/// retried, as an administrator's step does, and reported after the others ran.
async fn finish_cleanup_jobs(store: &Store) -> Result<u64> {
    LifecycleStore::reopen_outdated_incomplete_cleanup_jobs(store, store.now()?).await?;
    let jobs: Vec<(String, String)> = sqlx::query_as(OPEN_JOBS)
        .fetch_all(&store.pool)
        .await
        .map_err(internal)?;
    let mut failed = Vec::new();
    for (namespace, job_id) in &jobs {
        let ctx = Context::new(namespace, ACTOR, Role::Admin)?;
        loop {
            let status =
                LifecycleStore::cleanup_step(&ctx, store, job_id, EDGE_PAGE, store.now()?).await?;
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
    let now_ms = store.now_millis()?;
    let mut session = store.session().await?;
    verify_in_tx(&mut session.tx, now_ms).await
}

async fn verify_in_tx(tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>, now_ms: i64) -> Result<()> {
    for (what, probe) in LEFT_BEHIND {
        let found: Option<String> = sqlx::query_scalar(probe)
            .fetch_optional(&mut **tx)
            .await
            .map_err(internal)?;
        if let Some(id) = found {
            return Err(incomplete(format!("{what}: {id}")));
        }
    }
    let runs: Vec<(String, String, String, bool)> = sqlx::query_as(PATCHED_RUNS)
        .fetch_all(&mut **tx)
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
        if clears_run_content(tx, &ctx, &source, &node).await? {
            return Err(incomplete(format!("cleared run with a patch: {}", node.id)));
        }
    }
    let miscounted: Option<String> = sqlx::query_scalar(MISCOUNTED)
        .fetch_optional(&mut **tx)
        .await
        .map_err(internal)?;
    if let Some(bank) = miscounted {
        return Err(incomplete(format!("counters of bank {bank}")));
    }
    let unindexed = sqlx::query(MISSING_POSTINGS)
        .bind(now_ms)
        .fetch_all(&mut **tx)
        .await
        .map_err(internal)?;
    for row in &unindexed {
        let text = |column: &str| row.try_get::<Option<String>, _>(column).map_err(internal);
        let record_id: String = row.try_get("record_id").map_err(internal)?;
        let texts = [
            text("narrative_summary")?,
            text("own_details")?,
            text("inherited_details_block")?,
        ];
        if has_indexable_tokens(texts.each_ref().map(Option::as_deref)) {
            return Err(incomplete(format!(
                "missing postings for indexed record: {record_id}"
            )));
        }
    }
    let broken = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(&mut **tx)
        .await
        .map_err(internal)?;
    if !broken.is_empty() {
        return Err(incomplete("foreign_key_check"));
    }
    let integrity: Vec<String> = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_all(&mut **tx)
        .await
        .map_err(internal)?;
    if integrity != ["ok"] {
        return Err(incomplete(format!("integrity_check: {integrity:?}")));
    }
    if !stale_revoked_projections_in_tx(tx).await?.is_empty() {
        return Err(incomplete("projection states"));
    }
    if !projections_complete_in_tx(tx).await? {
        return Err(incomplete("projection rows are missing"));
    }
    Ok(())
}
