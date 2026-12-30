//! Memory cleanup runs (`memory.cleanup.run`; plan2:AM-07, plan2:AM-16,
//! plan2:AM-50, plan2:A1-13, plan2:A1-14, plan2:A1-17, plan2:D-84).
use super::*;
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::run_archive::MAX_ARCHIVE_PAGE;
use evo_storage::{ManagementMemoryResultV2, ManagementResultV2};

pub(super) const OPERATIONS: [&str; 1] = ["memory.cleanup.run"];

const MIN_RECEIPT_RETENTION_DAYS: u64 = 30;
const MIN_RUN_ARCHIVE_DAYS: u64 = 30;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MemoryCleanupRunRequest {
    pub request_key: String,
    pub bank_id: String,
    pub receipt_retention_days: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_archive_after_days: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_archive_after_days: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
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

fn failure_exit(error: Error) -> ObservedWorkerExit {
    let (state, code) = match &error {
        Error::Cancelled => (ManagementJobState::Cancelled, "cancelled"),
        other => (ManagementJobState::Failed, error_code(other)),
    };
    ObservedWorkerExit::BeforeCommitFailed(JobOutcome {
        state,
        step: "memory_cleanup_failed".into(),
        result: None,
        error_code: Some(code.into()),
    })
}

pub(super) async fn execute(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: MemoryCleanupRunRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    ctx.require(&[Role::Admin])?;

    let mut snapshots_deleted = 0u64;
    loop {
        let mut session = store.session().await?;
        let page = async {
            let _current = begin_management_step(ctx, &mut session, &claimed, control).await?;
            session
                .cleanup_expired_snapshots(ctx, &request.bank_id)
                .await
                .map_err(map_memory_error)
        }
        .await;
        match page {
            Ok(0) => break,
            Ok(count) => {
                session.commit().await?;
                snapshots_deleted = snapshots_deleted
                    .checked_add(count)
                    .ok_or(Error::Internal)?;
            }
            Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
            Err(error) => return Ok(failure_exit(error)),
        }
    }

    let mut receipts_deleted = 0u64;
    let mut export_file: Option<String> = None;
    loop {
        let mut session = store.session().await?;
        let page = async {
            let _current = begin_management_step(ctx, &mut session, &claimed, control).await?;
            session
                .cleanup_recall_receipts(ctx, &request.bank_id, request.receipt_retention_days)
                .await
                .map_err(map_memory_error)
        }
        .await;
        match page {
            Ok(receipts) if receipts.is_empty() => break,
            Ok(receipts) => {
                // Append and fsync JSONL BEFORE committing SQLite deletion so no
                // deleted receipt can vanish without a durable export on disk.
                let exported = match store
                    .append_cleanup_receipts_jsonl(ctx, &claimed.id, &receipts)
                    .await
                {
                    Ok(path) => path,
                    Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
                    Err(error) => return Ok(failure_exit(error)),
                };
                session.commit().await?;
                receipts_deleted = receipts_deleted
                    .checked_add(receipts.len() as u64)
                    .ok_or(Error::Internal)?;
                export_file = Some(exported);
            }
            Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
            Err(error) => return Ok(failure_exit(error)),
        }
    }

    let mut postings_deleted = 0u64;
    let mut from_seq = 0u64;
    loop {
        let mut session = store.session().await?;
        let page = async {
            let _current = begin_management_step(ctx, &mut session, &claimed, control).await?;
            session
                .cleanup_token_postings(ctx, &request.bank_id, from_seq)
                .await
                .map_err(map_memory_error)
        }
        .await;
        match page {
            Ok(page) => {
                if page.deleted > 0 {
                    session.commit().await?;
                    postings_deleted = postings_deleted
                        .checked_add(page.deleted)
                        .ok_or(Error::Internal)?;
                }
                match page.next {
                    Some(next) => from_seq = next,
                    None => break,
                }
            }
            Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
            Err(error) => return Ok(failure_exit(error)),
        }
    }

    let mut runs_archived = 0u64;
    let mut run_archive_blocked = false;
    if let Some(days) = request.run_archive_after_days {
        loop {
            let mut session = store.session().await?;
            let page = async {
                let _current = begin_management_step(ctx, &mut session, &claimed, control).await?;
                let now_ms = session.now_millis()?;
                session
                    .archive_service_runs(ctx, now_ms, days, MAX_ARCHIVE_PAGE)
                    .await
            }
            .await;
            match page {
                Ok(page) => {
                    if page.archived > 0 {
                        session.commit().await?;
                        runs_archived = runs_archived
                            .checked_add(page.archived)
                            .ok_or(Error::Internal)?;
                    }
                    if page.more && page.remaining_capacity == 0 {
                        run_archive_blocked = true;
                        break;
                    }
                    if !page.more || page.archived == 0 {
                        break;
                    }
                }
                Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
                Err(error) => return Ok(failure_exit(error)),
            }
        }
    }

    let mut records_archived = 0u64;
    if let Some(days) = request.session_archive_after_days {
        loop {
            let mut session = store.session().await?;
            let page = async {
                let _current = begin_management_step(ctx, &mut session, &claimed, control).await?;
                Ok::<_, Error>(
                    session
                        .archive_session_memory(ctx, &request.bank_id, days)
                        .await,
                )
            }
            .await;
            match page {
                Ok(Ok(0)) => break,
                Ok(Ok(count)) => {
                    session.commit().await?;
                    records_archived =
                        records_archived.checked_add(count).ok_or(Error::Internal)?;
                }
                Ok(Err(MemoryError::Refused(refusal))) if refusal.code == "bank_archived" => break,
                Ok(Err(error)) => match map_memory_error(error) {
                    error @ (Error::ClockRegressed | Error::Internal) => return Err(error),
                    error => return Ok(failure_exit(error)),
                },
                Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
                Err(error) => return Ok(failure_exit(error)),
            }
        }
    }
    if let Some(days) = request.idle_archive_after_days {
        loop {
            let mut session = store.session().await?;
            let page = async {
                let _current = begin_management_step(ctx, &mut session, &claimed, control).await?;
                Ok::<_, Error>(
                    session
                        .archive_idle_memory(ctx, &request.bank_id, days)
                        .await,
                )
            }
            .await;
            match page {
                Ok(Ok(0)) => break,
                Ok(Ok(count)) => {
                    session.commit().await?;
                    records_archived =
                        records_archived.checked_add(count).ok_or(Error::Internal)?;
                }
                Ok(Err(MemoryError::Refused(refusal))) if refusal.code == "bank_archived" => break,
                Ok(Err(error)) => match map_memory_error(error) {
                    error @ (Error::ClockRegressed | Error::Internal) => return Err(error),
                    error => return Ok(failure_exit(error)),
                },
                Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
                Err(error) => return Ok(failure_exit(error)),
            }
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
            result: Some(ManagementResultV2::Memory(
                ManagementMemoryResultV2::MemoryCleanupCompleted {
                    snapshots_deleted,
                    receipts_deleted,
                    postings_deleted,
                    runs_archived,
                    records_archived,
                    export_file,
                },
            )),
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
    commit_management_outcome(session, claimed, finished).await
}
