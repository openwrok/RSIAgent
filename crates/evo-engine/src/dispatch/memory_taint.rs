//! Memory taint tracing (`memory.taint.trace`; plan2:A2-08, plan2:AM-32,
//! plan2:RV-71): an Admin job that reports what a record, a run or an ingest
//! influenced. It reads only; it revokes nothing.
//!
//! The job takes no private dependency on the source it names: tracing has to
//! stay possible after that source is revoked, and the report holds
//! identifiers, digests and states, never content.
use super::*;
use evo_storage::memory::taint::{TaintLimits, TaintPage, TaintSource, check_taint_cursor};
use evo_storage::{ManagementMemoryResultV2, ManagementResultV2};

pub(super) const OPERATIONS: [&str; 1] = ["memory.taint.trace"];

fn deserialize_present<'de, D>(deserializer: D) -> std::result::Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MemoryTaintTraceRequest {
    pub request_key: String,
    pub bank_id: String,
    pub source: TaintSource,
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub cursor: Option<String>,
}

pub(super) fn dispatch(ctx: &Context, operation: &str) -> Result<()> {
    if OPERATIONS.contains(&operation) {
        ctx.require(&[Role::Admin])
    } else {
        Err(Error::Invalid("management_operation_not_wired".into()))
    }
}

/// Everything that can be refused without reading the store.
pub(super) fn validate(ctx: &Context, request: &MemoryTaintTraceRequest) -> Result<()> {
    ctx.require(&[Role::Admin])?;
    if identifier(&request.request_key).is_err()
        || identifier(&request.bank_id).is_err()
        || identifier(&request.source.id).is_err()
    {
        return Err(Error::Invalid("invalid_input".into()));
    }
    if let Some(cursor) = &request.cursor {
        check_taint_cursor(ctx, &request.bank_id, &request.source, cursor)?;
    }
    Ok(())
}

/// A bank of another namespace is refused before any job row exists.
pub(super) async fn precheck_submit(
    ctx: &Context,
    session: &mut Session,
    request: &MemoryTaintTraceRequest,
) -> Result<()> {
    // An archived bank can still be traced.
    session.memory_bank(ctx, &request.bank_id).await?;
    Ok(())
}

fn failed(error: &Error) -> ObservedWorkerExit {
    let (state, step, code) = match error {
        Error::Cancelled => (
            ManagementJobState::Cancelled,
            "memory_taint_trace_cancelled",
            "cancelled",
        ),
        other => (
            ManagementJobState::Failed,
            "memory_taint_trace_failed",
            error_code(other),
        ),
    };
    ObservedWorkerExit::BeforeCommitFailed(JobOutcome {
        state,
        step: step.into(),
        result: None,
        error_code: Some(code.into()),
    })
}

fn traced(page: TaintPage) -> ManagementResultV2 {
    ManagementResultV2::Memory(ManagementMemoryResultV2::MemoryTaintTraced {
        items: page.items,
        truncated: page.truncated,
        next_cursor: page.next_cursor,
    })
}

pub(super) async fn execute(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: MemoryTaintTraceRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    ctx.require(&[Role::Admin])?;
    // The walk reads in its own snapshot and holds no write lock.
    let page = match store
        .trace_memory_taint(
            ctx,
            &request.bank_id,
            &request.source,
            request.cursor.as_deref(),
            TaintLimits::default(),
        )
        .await
    {
        Ok(page) => page,
        Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
        Err(error) => return Ok(failed(&error)),
    };
    let mut session = store.session().await?;
    let finished = async {
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        let outcome = JobOutcome {
            state: ManagementJobState::Succeeded,
            step: "memory_taint_traced".into(),
            result: Some(traced(page)),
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
        Err(error) => Ok(failed(&error)),
    }
}
