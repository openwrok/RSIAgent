//! HTTP handler for `POST /v1/host/memory/ingest_trace` mounted on its own
//! 2 MiB sub-router outside the shared 64 KiB body limit (plan2:A1-05,
//! plan2:A1-15, plan2:AM-42, plan2:D-38, plan2:D-64).

use crate::{HttpError, HttpState, parse_unique_value, reject_body_identity, to_json};
use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use evo_core::Role;
use evo_core::error_codes::{ConflictClassification, classify_conflict_message};
use evo_engine::memory_ingest::{HostAttribution, IngestError, parse_ingest_request};
use serde_json::Value;
use std::time::Instant;

pub(crate) async fn ingest_trace(
    State(state): State<HttpState>,
    headers: HeaderMap,
    body: Bytes,
) -> std::result::Result<Json<Value>, HttpError> {
    let received_at = Instant::now();
    let identity = state.auth.authenticate_identity(&headers)?;
    let caller = identity.context()?;
    caller.require(&[Role::Host])?;
    if caller.namespace() != state.service.trusted_namespace()
        || caller.actor() != state.service.trusted_host_actor()
    {
        return Err(HttpError::new(StatusCode::FORBIDDEN, "forbidden"));
    }
    let raw = parse_unique_value(&body, "invalid_memory_ingest_trace_payload")?;
    reject_body_identity(&raw)?;
    let request = parse_ingest_request(&raw).map_err(ingest_error_to_http)?;
    let Some(actor_host_class) = identity.host_class() else {
        return Err(HttpError::new(StatusCode::NOT_FOUND, "not_found"));
    };
    let attribution = HostAttribution {
        actor_host: identity.actor().to_owned(),
        actor_host_class: actor_host_class.to_owned(),
    };
    let response = state
        .service
        .ingest_memory_trace(&caller, &attribution, request, received_at)
        .await
        .map_err(ingest_error_to_http)?;
    to_json(response)
}

pub(crate) fn ingest_error_to_http(error: IngestError) -> HttpError {
    match error {
        IngestError::InvalidPayload => HttpError::new(
            StatusCode::BAD_REQUEST,
            "invalid_memory_ingest_trace_payload",
        ),
        IngestError::ReservedScopePrefix => {
            HttpError::new(StatusCode::BAD_REQUEST, "reserved_scope_prefix")
        }
        IngestError::InvalidInput(_) => HttpError::new(StatusCode::BAD_REQUEST, "invalid_input"),
        IngestError::BudgetExceeded => HttpError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "extraction_budget_exceeded",
        ),
        IngestError::Refused(refusal) => {
            let (status, code) = match classify_conflict_message(refusal.code) {
                ConflictClassification::Conflict(code) => (StatusCode::CONFLICT, code),
                ConflictClassification::Gone(code) => (StatusCode::GONE, code),
            };
            HttpError {
                status,
                code,
                details: refusal.details,
            }
        }
        IngestError::Store(error) => HttpError::from(error),
    }
}
