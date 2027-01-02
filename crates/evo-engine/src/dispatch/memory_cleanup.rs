//! Memory cleanup runs (`memory.cleanup.run`; plan2:AM-07, plan2:AM-16,
//! plan2:AM-50, plan2:A1-13, plan2:A1-14, plan2:A1-17, plan2:D-84).
use super::*;
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::run_archive::MAX_ARCHIVE_PAGE;
use evo_storage::{ManagementMemoryResultV2, ManagementResultV2};

pub(super) const OPERATIONS: [&str; 1] = ["memory.cleanup.run"];

const MIN_RECEIPT_RETENTION_DAYS: u64 = 30;
const MIN_RUN_ARCHIVE_DAYS: u64 = 30;

fn deserialize_optional_non_null_u64<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    u64::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MemoryCleanupRunRequest {
    pub request_key: String,
    pub bank_id: String,
    pub receipt_retention_days: u64,
    #[serde(
        default,
        deserialize_with = "deserialize_optional_non_null_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub run_archive_after_days: Option<u64>,
    #[serde(
        default,
        deserialize_with = "deserialize_optional_non_null_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub session_archive_after_days: Option<u64>,
    #[serde(
        default,
        deserialize_with = "deserialize_optional_non_null_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub idle_archive_after_days: Option<u64>,
}

pub(super) fn dispatch(ctx: &Context, operation: &str) -> Result<()> {
    if OPERATIONS.contains(&operation) {
        ctx.require(&[Role::Admin])
    } else {
        Err(Error::Invalid("management_operation_not_wired".into()))
    }
}

fn bounded_id(value: &str) -> bool {
    !value.is_empty() && value.chars().count() <= 128 && !value.contains('\0')
}

pub(super) fn validate(ctx: &Context, request: &MemoryCleanupRunRequest) -> Result<()> {
    ctx.require(&[Role::Admin])?;
    if identifier(&request.request_key).is_err()
        || !bounded_id(&request.bank_id)
        || request.receipt_retention_days < MIN_RECEIPT_RETENTION_DAYS
        || request.session_archive_after_days == Some(0)
        || request.idle_archive_after_days == Some(0)
    {
        return Err(Error::Invalid("invalid_input".into()));
    }
    if let Some(idle_days) = request.idle_archive_after_days
        && idle_days > request.receipt_retention_days
    {
        return Err(Error::Invalid("invalid_input".into()));
    }
    if let Some(days) = request.run_archive_after_days
        && days < MIN_RUN_ARCHIVE_DAYS
    {
        return Err(Error::Invalid("invalid_input".into()));
    }
    Ok(())
}

pub(super) async fn precheck_submit(
    ctx: &Context,
    session: &mut Session,
    request: &MemoryCleanupRunRequest,
) -> Result<()> {
    // Cleanup is allowed on archived banks (plan2:AM-16); only missing or
    // cross-namespace banks are refused with NotFound.
    let _bank = session.memory_bank(ctx, &request.bank_id).await?;
    // When service-run archiving is requested and the instance is already at
    // MAX_ARCHIVED_SERVICE_RUNS, refuse at submit with zero writes
    // (plan2:AM-50, plan2:A1-13, plan2:A1-17; replay check precedes precheck).
    if request.run_archive_after_days.is_some()
        && session.archived_service_run_places(ctx).await? == 0
    {
        return Err(Error::Conflict(
            "service_run_archive_capacity_exceeded".into(),
        ));
    }
    Ok(())
}

fn map_memory_error(error: MemoryError) -> Error {
    match error {
        MemoryError::Refused(refusal) => Error::Conflict(refusal.code.into()),
        MemoryError::Store(error) => error,
    }
}

#[derive(Clone, Default)]
struct CleanupProgress {
    snapshots_deleted: u64,
    receipts_deleted: u64,
    postings_deleted: u64,
    runs_archived: u64,
    records_archived: u64,
    export_file: Option<String>,
}

impl CleanupProgress {
    fn has_any_change(&self) -> bool {
        self.snapshots_deleted > 0
            || self.receipts_deleted > 0
            || self.postings_deleted > 0
            || self.runs_archived > 0
            || self.records_archived > 0
            || self.export_file.is_some()
    }

    fn partial_result(&self) -> ManagementResultV2 {
        ManagementResultV2::Memory(ManagementMemoryResultV2::MemoryCleanupPartial {
            snapshots_deleted: self.snapshots_deleted,
            receipts_deleted: self.receipts_deleted,
            postings_deleted: self.postings_deleted,
            runs_archived: self.runs_archived,
            records_archived: self.records_archived,
            export_file: self.export_file.clone(),
        })
    }

    fn completed_result(&self) -> ManagementResultV2 {
        ManagementResultV2::Memory(ManagementMemoryResultV2::MemoryCleanupCompleted {
            snapshots_deleted: self.snapshots_deleted,
            receipts_deleted: self.receipts_deleted,
            postings_deleted: self.postings_deleted,
            runs_archived: self.runs_archived,
            records_archived: self.records_archived,
            export_file: self.export_file.clone(),
        })
    }
}

async fn record_partial_progress(
    ctx: &Context,
    session: &mut Session,
    current: &mut ManagementJobV2,
    progress: &CleanupProgress,
) -> Result<()> {
    current.result = Some(progress.partial_result());
    put_management_job(session, ctx, ctx.actor(), current).await
}

fn failure_exit(error: Error, progress: &CleanupProgress) -> ObservedWorkerExit {
    let (state, step, code) = match &error {
        Error::Cancelled => (
            ManagementJobState::Cancelled,
            if progress.has_any_change() {
                "memory_cleanup_cancelled_partial"
            } else {
                "memory_cleanup_cancelled"
            },
            "cancelled",
        ),
        other => (
            ManagementJobState::Failed,
            if progress.has_any_change() {
                "memory_cleanup_failed_partial"
            } else {
                "memory_cleanup_failed"
            },
            error_code(other),
        ),
    };
    let outcome = JobOutcome {
        state,
        step: step.into(),
        result: progress.has_any_change().then(|| progress.partial_result()),
        error_code: Some(code.into()),
    };
    ObservedWorkerExit::BeforeCommitFailed(outcome)
}

pub(super) async fn execute(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: MemoryCleanupRunRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    ctx.require(&[Role::Admin])?;
    let mut progress = CleanupProgress::default();
    if let Some(idle_days) = request.idle_archive_after_days
        && idle_days > request.receipt_retention_days
    {
        return Ok(failure_exit(
            Error::Invalid("invalid_input".into()),
            &progress,
        ));
    }
    if let Some(days) = request.run_archive_after_days
        && days < MIN_RUN_ARCHIVE_DAYS
    {
        return Ok(failure_exit(
            Error::Invalid("invalid_input".into()),
            &progress,
        ));
    }

    // 1. Delete expired snapshots first so they no longer hold inactive postings
    //    or anchor old service runs eligible for archiving.
    loop {
        let mut session = store.session().await?;
        let mut next_progress = progress.clone();
        let page = async {
            let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
            let count = session
                .cleanup_expired_snapshots(ctx, &request.bank_id)
                .await
                .map_err(map_memory_error)?;
            if count > 0 {
                next_progress.snapshots_deleted = next_progress
                    .snapshots_deleted
                    .checked_add(count)
                    .ok_or(Error::Internal)?;
                record_partial_progress(ctx, &mut session, &mut current, &next_progress).await?;
            }
            Ok::<u64, Error>(count)
        }
        .await;
        match page {
            Ok(0) => break,
            Ok(_) => {
                session.commit().await?;
                progress = next_progress;
            }
            Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
            Err(error) => return Ok(failure_exit(error, &progress)),
        }
    }

    // 2. Archive eligible old service runs in bounded `(created_at, id)` pages
    //    (<= 500 per write transaction), recording `CleanupProgress.runs_archived`
    //    in the same transaction so cancel/failure/kill preserves exact progress.
    let mut run_archive_blocked = false;
    if let Some(days) = request.run_archive_after_days {
        let mut cursor: Option<(i64, String)> = None;
        loop {
            let mut session = store.session().await?;
            let mut next_progress = progress.clone();
            let page = async {
                let mut current =
                    begin_management_step(ctx, &mut session, &claimed, control).await?;
                let now_ms = session.now_millis()?;
                let (page, next_cursor) = session
                    .archive_service_runs_from(ctx, now_ms, days, MAX_ARCHIVE_PAGE, cursor.as_ref())
                    .await?;
                if page.archived > 0 {
                    next_progress.runs_archived = next_progress
                        .runs_archived
                        .checked_add(page.archived)
                        .ok_or(Error::Internal)?;
                    record_partial_progress(ctx, &mut session, &mut current, &next_progress)
                        .await?;
                }
                Ok::<_, Error>((page, next_cursor))
            }
            .await;
            match page {
                Ok((page, next_cursor)) => {
                    if page.archived > 0 {
                        session.commit().await?;
                        progress = next_progress;
                    }
                    cursor = next_cursor;
                    if page.more && page.remaining_capacity == 0 {
                        run_archive_blocked = true;
                        break;
                    }
                    if !page.more || page.archived == 0 {
                        break;
                    }
                }
                Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
                Err(error) => return Ok(failure_exit(error, &progress)),
            }
        }
    }

    // 2. Archive old session and idle records BEFORE deleting recall receipts so
    //    recently delivered records still observe every receipt retained by this run.
    if let Some(days) = request.session_archive_after_days {
        loop {
            let mut session = store.session().await?;
            let mut next_progress = progress.clone();
            let page = async {
                let mut current =
                    begin_management_step(ctx, &mut session, &claimed, control).await?;
                match session
                    .archive_session_memory(ctx, &request.bank_id, days)
                    .await
                {
                    Ok(0) => Ok(Some(0)),
                    Ok(count) => {
                        next_progress.records_archived = next_progress
                            .records_archived
                            .checked_add(count)
                            .ok_or(Error::Internal)?;
                        record_partial_progress(ctx, &mut session, &mut current, &next_progress)
                            .await?;
                        Ok(Some(count))
                    }
                    Err(MemoryError::Refused(refusal)) if refusal.code == "bank_archived" => {
                        Ok(None)
                    }
                    Err(error) => Err(map_memory_error(error)),
                }
            }
            .await;
            match page {
                Ok(None) | Ok(Some(0)) => break,
                Ok(Some(_)) => {
                    session.commit().await?;
                    progress = next_progress;
                }
                Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
                Err(error) => return Ok(failure_exit(error, &progress)),
            }
        }
    }
    if let Some(days) = request.idle_archive_after_days {
        loop {
            let mut session = store.session().await?;
            let mut next_progress = progress.clone();
            let page = async {
                let mut current =
                    begin_management_step(ctx, &mut session, &claimed, control).await?;
                match session
                    .archive_idle_memory(ctx, &request.bank_id, days)
                    .await
                {
                    Ok(0) => Ok(Some(0)),
                    Ok(count) => {
                        next_progress.records_archived = next_progress
                            .records_archived
                            .checked_add(count)
                            .ok_or(Error::Internal)?;
                        record_partial_progress(ctx, &mut session, &mut current, &next_progress)
                            .await?;
                        Ok(Some(count))
                    }
                    Err(MemoryError::Refused(refusal)) if refusal.code == "bank_archived" => {
                        Ok(None)
                    }
                    Err(error) => Err(map_memory_error(error)),
                }
            }
            .await;
            match page {
                Ok(None) | Ok(Some(0)) => break,
                Ok(Some(_)) => {
                    session.commit().await?;
                    progress = next_progress;
                }
                Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
                Err(error) => return Ok(failure_exit(error, &progress)),
            }
        }
    }

    // 3. Export old recall receipts to JSONL and durably fsync (file -> exports/
    //    -> data root) BEFORE committing the SQLite receipt deletion.
    loop {
        let mut session = store.session().await?;
        let page = async {
            let current = begin_management_step(ctx, &mut session, &claimed, control).await?;
            let receipts = session
                .cleanup_recall_receipts(ctx, &request.bank_id, request.receipt_retention_days)
                .await
                .map_err(map_memory_error)?;
            Ok::<_, Error>((current, receipts))
        }
        .await;
        match page {
            Ok((_, receipts)) if receipts.is_empty() => break,
            Ok((mut current, receipts)) => {
                // Append and fsync JSONL BEFORE committing SQLite deletion so no
                // deleted receipt can vanish without a durable export on disk.
                let exported = match store
                    .append_cleanup_receipts_jsonl(ctx, &claimed.id, &receipts)
                    .await
                {
                    Ok(path) => path,
                    Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
                    Err(error) => return Ok(failure_exit(error, &progress)),
                };
                let mut next_progress = progress.clone();
                next_progress.receipts_deleted = next_progress
                    .receipts_deleted
                    .checked_add(receipts.len() as u64)
                    .ok_or(Error::Internal)?;
                next_progress.export_file = Some(exported);
                record_partial_progress(ctx, &mut session, &mut current, &next_progress).await?;
                session.commit().await?;
                progress = next_progress;
            }
            Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
            Err(error) => return Ok(failure_exit(error, &progress)),
        }
    }

    // 4. Delete token postings of inactive records invisible to all live snapshots.
    let mut from_seq = 0u64;
    loop {
        let mut session = store.session().await?;
        let mut next_progress = progress.clone();
        let page = async {
            let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
            let page = session
                .cleanup_token_postings(ctx, &request.bank_id, from_seq)
                .await
                .map_err(map_memory_error)?;
            if page.deleted > 0 {
                next_progress.postings_deleted = next_progress
                    .postings_deleted
                    .checked_add(page.deleted)
                    .ok_or(Error::Internal)?;
                record_partial_progress(ctx, &mut session, &mut current, &next_progress).await?;
            }
            Ok::<_, Error>(page)
        }
        .await;
        match page {
            Ok(page) => {
                if page.deleted > 0 {
                    session.commit().await?;
                    progress = next_progress;
                }
                match page.next {
                    Some(next) => from_seq = next,
                    None => break,
                }
            }
            Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
            Err(error) => return Ok(failure_exit(error, &progress)),
        }
    }

    let mut session = store.session().await?;
    let finished = async {
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        let outcome = JobOutcome {
            state: if run_archive_blocked {
                ManagementJobState::Blocked
            } else {
                ManagementJobState::Succeeded
            },
            step: if run_archive_blocked {
                "memory_cleanup_blocked".into()
            } else {
                "memory_cleanup_completed".into()
            },
            result: Some(progress.completed_result()),
            error_code: run_archive_blocked
                .then(|| "service_run_archive_capacity_exceeded".to_owned()),
        };
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        Ok::<JobOutcome, Error>(outcome)
    }
    .await;
    match finished {
        Ok(outcome) => {
            session.commit().await?;
            Ok(ObservedWorkerExit::Completed(outcome))
        }
        Err(error @ (Error::ClockRegressed | Error::Internal)) => Err(error),
        Err(error) => Ok(failure_exit(error, &progress)),
    }
}
