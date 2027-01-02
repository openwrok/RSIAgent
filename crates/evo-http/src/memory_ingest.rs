//! HTTP handler for `POST /v1/host/memory/ingest_trace` mounted on its own
//! 2 MiB sub-router outside the shared 64 KiB body limit (plan2:A1-05,
//! plan2:A1-15, plan2:AM-42, plan2:D-38, plan2:D-64).

use crate::{HttpError, HttpState, parse_unique_value, reject_body_identity, to_json};
use axum::{
    Json,
    body::Bytes,
    extract::{FromRequest, Request, State},
    http::{StatusCode, header::CONTENT_LENGTH},
};
use evo_core::Role;
use evo_core::error_codes::{ConflictClassification, classify_conflict_message};
use evo_engine::memory_ingest::{HostAttribution, IngestError, parse_ingest_request};
use serde_json::Value;
use std::time::Instant;

pub(crate) async fn ingest_trace(
    State(state): State<HttpState>,
    request: Request,
) -> std::result::Result<Json<Value>, HttpError> {
    // Authenticate and authorize the Host identity before buffering up to 2 MiB
    // of request body so unauthenticated or non-Host traffic reads zero body bytes.
    let identity = state.auth.authenticate_identity(request.headers())?;
    let caller = identity.context()?;
    caller.require(&[Role::Host])?;
    if caller.namespace() != state.service.trusted_namespace()
        || caller.actor() != state.service.trusted_host_actor()
    {
        return Err(HttpError::new(StatusCode::FORBIDDEN, "forbidden"));
    }
    if let Some(len) = request
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        && len > crate::MAX_INGEST_BODY_BYTES as u64
    {
        return Err(HttpError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
        ));
    }
    let body = match Bytes::from_request(request, &state).await {
        Ok(bytes) => bytes,
        Err(rejection) => {
            if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
                return Err(HttpError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "payload_too_large",
                ));
            }
            return Err(HttpError::new(
                StatusCode::BAD_REQUEST,
                "invalid_memory_ingest_trace_payload",
            ));
        }
    };
    // Start the processing deadline once the full request body has been received (plan2:D-38).
    let received_at = Instant::now();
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
        .ingest_trace(&caller, &attribution, request, received_at)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_exceeded_maps_to_http_503_extraction_budget_exceeded() {
        let http = ingest_error_to_http(IngestError::BudgetExceeded);
        assert_eq!(http.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(http.code, "extraction_budget_exceeded");
        assert!(http.details.is_none());
    }
}
