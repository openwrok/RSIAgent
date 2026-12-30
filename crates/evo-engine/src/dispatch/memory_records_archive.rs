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

fn failure_exit(error: Error) -> ObservedWorkerExit {
    let (state, code) = match &error {
        Error::Cancelled => (ManagementJobState::Cancelled, "cancelled"),
        Error::Conflict(msg) if msg == "bank_archived" => {
            (ManagementJobState::Failed, "bank_archived")
        }
        other => (ManagementJobState::Failed, error_code(other)),
    };
    ObservedWorkerExit::BeforeCommitFailed(JobOutcome {
        state,
        step: "memory_records_archive_failed".into(),
        result: None,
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
    let mut archived = 0u64;
    let mut not_active = Vec::new();
    for chunk in request.record_ids.chunks(MAX_CLEANUP_PAGE) {
        let mut session = store.session().await?;
        let page = async {
            let _current = begin_management_step(ctx, &mut session, &claimed, control).await?;
            session
                .archive_memory_records(ctx, &request.bank_id, chunk)
                .await
                .map_err(map_memory_error)
        }
        .await;
        match page {
            Ok(page) => {
                session.commit().await?;
                archived = archived.checked_add(page.archived).ok_or(Error::Internal)?;
                not_active.extend(page.not_active);
            }
            Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
            Err(error) => return Ok(failure_exit(error)),
        }
    }
    let mut session = store.session().await?;
    let finished = async {
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        let outcome = JobOutcome {
            state: ManagementJobState::Succeeded,
            step: "memory_records_archived".into(),
            result: Some(ManagementResultV2::Memory(
                ManagementMemoryResultV2::MemoryRecordsArchived {
                    archived,
                    not_active,
                },
            )),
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
    commit_management_outcome(session, claimed, finished).await
}
