//! `memory.records.correct`: a person replaces an active memory record
//! (plan2:AM-36, plan2:A2-10, plan2:D-121). The written text passes the wrapper
//! check, the secret and grader tripwire and the field limits before the write
//! transaction; text that fails any of them is refused, never altered.
use super::memory_bank::{execute_within_deadline, map_memory_error};
use super::*;
use crate::memory_extract::admit::{OWN_DETAILS_MAX_BYTES, SUMMARY_MAX_BYTES};
use crate::memory_extract::echo::correction_body_has_wrapper;
use crate::memory_extract::tripwire::detect;
use evo_storage::memory::correct::CorrectRecordRequest;
use evo_storage::memory::tokens::memory_tokens_v1;

pub(super) const OPERATIONS: [&str; 1] = ["memory.records.correct"];

const REASON_MAX_BYTES: usize = 512;

fn parse(payload: Value) -> std::result::Result<CorrectRecordRequest, CommandError> {
    let invalid = || CommandError::refusal("invalid_input");
    let request: CorrectRecordRequest = serde_json::from_value(payload).map_err(|_| invalid())?;
    if identifier(&request.request_key).is_err()
        || identifier(&request.record_id).is_err()
        || request.bank_id.is_empty()
        || request.bank_id.chars().count() > 128
        || request.bank_id.contains('\0')
        || request.reason.is_empty()
        || request.reason.len() > REASON_MAX_BYTES
    {
        return Err(invalid());
    }
    let summary = request.narrative_summary.as_str();
    // A record nothing can recall holds no memory.
    if summary.len() > SUMMARY_MAX_BYTES || memory_tokens_v1(summary).doc_len == 0 {
        return Err(invalid());
    }
    let own_details = request.own_details.as_deref();
    if own_details.is_some_and(|text| text.len() > OWN_DETAILS_MAX_BYTES) {
        return Err(invalid());
    }
    for text in [Some(summary), own_details].into_iter().flatten() {
        if text.contains('\0') || correction_body_has_wrapper(text) || !detect(text)?.is_empty() {
            return Err(invalid());
        }
    }
    Ok(request)
}

pub(super) async fn run(
    ctx: &Context,
    store: &Store,
    _config: &CommandConfig,
    _operation: &str,
    payload: Value,
) -> std::result::Result<Value, CommandError> {
    let request = parse(payload)?;
    execute_within_deadline(
        || store.write_session(),
        |mut session| async move {
            let response = session
                .correct_memory_record(ctx, &request)
                .await
                .map_err(map_memory_error)?;
            let serialized = serde_json::to_value(&response).map_err(|_| Error::Internal)?;
            Ok((session, serialized, response.replayed))
        },
    )
    .await
}
