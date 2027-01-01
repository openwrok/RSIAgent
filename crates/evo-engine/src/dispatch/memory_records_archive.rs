//! Explicit memory record archival (`memory.records.archive`; plan2:AM-16,
//! plan2:AM-07, plan2:D-84, plan2:A1-13, plan2:A1-14).
use super::*;
use evo_storage::memory::cleanup::MAX_CLEANUP_PAGE;
use evo_storage::memory::error::MemoryError;
use evo_storage::{ManagementMemoryResultV2, ManagementResultV2};
use std::collections::HashSet;

pub(super) const OPERATIONS: [&str; 1] = ["memory.records.archive"];

const MAX_ARCHIVE_RECORD_IDS: usize = 1_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MemoryRecordsArchiveRequest {
    pub request_key: String,
    pub bank_id: String,
    pub record_ids: Vec<String>,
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

pub(super) fn validate(ctx: &Context, request: &MemoryRecordsArchiveRequest) -> Result<()> {
    ctx.require(&[Role::Admin])?;
    if identifier(&request.request_key).is_err() || !bounded_id(&request.bank_id) {
        return Err(Error::Invalid("invalid_input".into()));
    }
    if request.record_ids.is_empty() || request.record_ids.len() > MAX_ARCHIVE_RECORD_IDS {
        return Err(Error::Invalid("invalid_input".into()));
    }
    let mut seen = HashSet::with_capacity(request.record_ids.len());
    for id in &request.record_ids {
        if !seen.insert(id.as_str()) {
            return Err(Error::Invalid("invalid_input".into()));
        }
    }
    Ok(())
}

fn map_memory_error(error: MemoryError) -> Error {
    match error {
        MemoryError::Refused(refusal) => Error::Conflict(refusal.code.into()),
        MemoryError::Store(error) => error,
    }
}

pub(super) async fn precheck_submit(
    ctx: &Context,
    session: &mut Session,
    request: &MemoryRecordsArchiveRequest,
) -> Result<()> {
    let bank = session.memory_bank(ctx, &request.bank_id).await?;
    if bank.archived {
        return Err(Error::Conflict("bank_archived".into()));
    }
    Ok(())
}

#[derive(Clone, Default)]
struct ArchiveProgress {
    archived: u64,
    not_active: Vec<String>,
    committed_any_page: bool,
}

impl ArchiveProgress {
    fn has_committed_side_effect(&self) -> bool {
        self.committed_any_page && self.archived > 0
    }

    fn partial_result(&self) -> ManagementResultV2 {
        ManagementResultV2::Memory(ManagementMemoryResultV2::MemoryRecordsArchivePartial {
            archived: self.archived,
            not_active: self.not_active.clone(),
        })
    }

    fn completed_result(&self) -> ManagementResultV2 {
        ManagementResultV2::Memory(ManagementMemoryResultV2::MemoryRecordsArchived {
            archived: self.archived,
            not_active: self.not_active.clone(),
        })
    }
}

fn failure_exit(error: Error, progress: &ArchiveProgress) -> ObservedWorkerExit {
    let partial = progress.has_committed_side_effect();
    let (state, step, code) = match &error {
        Error::Cancelled => (
            ManagementJobState::Cancelled,
            if partial {
                "memory_records_archive_cancelled_partial"
            } else {
                "memory_records_archive_cancelled"
            },
            "cancelled",
        ),
        Error::Conflict(msg) if msg == "bank_archived" => (
            ManagementJobState::Failed,
            if partial {
                "memory_records_archive_failed_partial"
            } else {
                "memory_records_archive_failed"
            },
            "bank_archived",
        ),
        other => (
            ManagementJobState::Failed,
            if partial {
                "memory_records_archive_failed_partial"
            } else {
                "memory_records_archive_failed"
            },
            error_code(other),
        ),
    };
    ObservedWorkerExit::BeforeCommitFailed(JobOutcome {
        state,
        step: step.into(),
        result: partial.then(|| progress.partial_result()),
        error_code: Some(code.into()),
    })
}

pub(super) async fn execute(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: MemoryRecordsArchiveRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    ctx.require(&[Role::Admin])?;
    let mut progress = ArchiveProgress::default();
    for chunk in request.record_ids.chunks(MAX_CLEANUP_PAGE) {
        let mut session = store.session().await?;
        let mut next_progress = progress.clone();
        let page = async {
            let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
            let page = session
                .archive_memory_records(ctx, &request.bank_id, chunk)
                .await
                .map_err(map_memory_error)?;
            next_progress.archived = next_progress
                .archived
                .checked_add(page.archived)
                .ok_or(Error::Internal)?;
            next_progress.not_active.extend(page.not_active);
            next_progress.committed_any_page = true;
            if next_progress.has_committed_side_effect() {
                current.result = Some(next_progress.partial_result());
                put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
            }
            Ok::<(), Error>(())
        }
        .await;
        match page {
            Ok(()) => {
                session.commit().await?;
                progress = next_progress;
            }
            Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
            Err(error) => return Ok(failure_exit(error, &progress)),
        }
    }
    let mut session = store.session().await?;
    let finished = async {
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        let outcome = JobOutcome {
            state: ManagementJobState::Succeeded,
            step: "memory_records_archived".into(),
            result: Some(progress.completed_result()),
            error_code: None,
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
