//! The engine-plane transport of one registered model service (plan2:AM-49,
//! plan2:AM-29).
//!
//! An instance serves one service and one sampling profile. Everything that can
//! refuse a send without a request leaving the process is judged when it is
//! built, so a refused service never reaches a budget reservation. It never
//! retries, never falls back to another service and holds no formal capability.
use crate::bounded_chat::{BoundedChatCall, bounded_chat_request, send_bounded_chat};
use crate::broker::{ModelTransport, TransportCompletion};
use crate::model::ModelExecutionProvenance;
use crate::service_registration::{
    check_endpoint_credential, loopback_endpoint, verify_stored_registration,
};
use async_trait::async_trait;
use evo_core::model_protocol::{
    ModelProtocolId, RoutedChatProjectionInput, project_routed_chat_v1, routed_model_name,
};
use evo_core::optimization::ModelRequest;
use evo_core::routing::SamplingProfile;
use evo_core::{Error, Result, fingerprint, identifier};
use evo_storage::routing::ServiceRegistration;
use reqwest::header::HeaderValue;
use serde::Deserialize;
use serde_json::Value;

const CURRENCY: &str = "USD";

/// The stored fields that only sending needs.
#[derive(Deserialize)]
struct SendingFields {
    credential_kind: String,
    credential_environment_key: Value,
}

/// What the named variable held, if it can be sent as a credential.
fn usable_credential(value: Option<String>) -> Result<String> {
    value
        .filter(|value| !value.is_empty() && HeaderValue::from_str(value).is_ok())
        .ok_or(Error::Forbidden)
}

pub struct RoutedServiceTransport {
    service_id: String,
    endpoint: String,
    provider_model: String,
    timeout_ms: u64,
    input_micros_per_mtok: u64,
    output_micros_per_mtok: u64,
    projection: RoutedChatProjectionInput,
    /// The price version of the root budget that the calls are charged to.
    pricing_version: String,
    /// Empty for a loopback service.
    credential: String,
}

impl std::fmt::Debug for RoutedServiceTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoutedServiceTransport")
            .field("service_id", &self.service_id)
            .field("model_digest", &self.projection.model_digest)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct Price {
    input_micros_per_mtok: u64,
    output_micros_per_mtok: u64,
}

impl RoutedServiceTransport {
    /// Verifies the stored registration, compares its sending code with this
    /// build (plan2:RV-134) and reads the credential it names.
    pub fn new(
        namespace: &str,
        registration: &ServiceRegistration,
        sampling: SamplingProfile,
        pricing_version: &str,
    ) -> Result<Self> {
        identifier(pricing_version)?;
        let verified = verify_stored_registration(namespace, registration)?;
        if registration.retired {
            return Err(Error::Conflict("routing_service_retired".into()));
        }
        if !verified.transport_is_current() {
            return Err(Error::Conflict("routing_service_code_changed".into()));
        }
        let stored = verified.0;
        if !stored
            .sampling_support
            .iter()
            .any(|p| p == sampling.as_str())
        {
            return Err(Error::Invalid("sampling_profile_unsupported".into()));
        }
        // Registration refuses these, but a stored row may still carry them.
        let invalid = || Error::Invalid("routing_service_invalid".into());
        routed_model_name(&stored.model).map_err(|_| invalid())?;
        let price: Price = serde_json::from_value(stored.price).map_err(|_| Error::Internal)?;
        let fields: SendingFields =
            serde_json::from_str(&registration.registration_json).map_err(|_| Error::Internal)?;
        loopback_endpoint(&stored.endpoint)
            .and_then(|loopback| {
                check_endpoint_credential(
                    loopback,
                    &fields.credential_kind,
                    &fields.credential_environment_key,
                )
            })
            .map_err(|_| invalid())?;
        let credential = match fields.credential_environment_key.as_str() {
            None => String::new(),
            Some(key) => usable_credential(std::env::var(key).ok())?,
        };
        // Built as a send builds it, so that no send fails for what is known now.
        bounded_chat_request(&stored.endpoint, &credential, &[], stored.timeout_ms)
            .map_err(|_| invalid())?;
        Ok(Self {
            service_id: stored.service_id,
            endpoint: stored.endpoint,
            timeout_ms: stored.timeout_ms,
            input_micros_per_mtok: price.input_micros_per_mtok,
            output_micros_per_mtok: price.output_micros_per_mtok,
            projection: RoutedChatProjectionInput {
                model_digest: stored.model_digest,
                provider_model: stored.model.clone(),
                max_output_tokens: u32::try_from(stored.max_output_tokens)
                    .map_err(|_| Error::Internal)?,
                protocol_id: ModelProtocolId::ChatCompletionsNonstreamV1,
                sampling_profile: sampling,
            },
            provider_model: stored.model,
            pricing_version: pricing_version.to_owned(),
            credential,
        })
    }

    pub fn model_digest(&self) -> &str {
        &self.projection.model_digest
    }
}

#[async_trait]
impl ModelTransport for RoutedServiceTransport {
    fn provenance(&self) -> Option<ModelExecutionProvenance> {
        Some(ModelExecutionProvenance::ExternalProvider)
    }

    fn served_model_digest(&self) -> Option<&str> {
        Some(self.model_digest())
    }

    fn service_id(&self) -> Option<&str> {
        Some(&self.service_id)
    }

    fn serves_unbound_dispatch(&self) -> bool {
        matches!(loopback_endpoint(&self.endpoint), Ok(true))
    }

    async fn execute(
        &self,
        request: &ModelRequest,
        dispatch_id: &str,
    ) -> Result<TransportCompletion> {
        request.validate()?;
        crate::broker::require_registered_model_dispatch(request, dispatch_id)?;
        // Refuses a request frozen for another model or sampling.
        let projected = project_routed_chat_v1(request, &self.projection)?;
        let response = send_bounded_chat(BoundedChatCall {
            endpoint: &self.endpoint,
            credential: &self.credential,
            wire: projected.wire_utf8(),
            timeout_ms: self.timeout_ms,
            expected_model: &self.provider_model,
            input_micros_per_million_tokens: self.input_micros_per_mtok,
            output_micros_per_million_tokens: self.output_micros_per_mtok,
        })
        .await?;
        let body: Value = serde_json::from_str(&response.body).map_err(|_| Error::Internal)?;
        if body["choices"][0]["finish_reason"] == "content_filter" {
            return Err(Error::Conflict(
                "provider filtered the content; usage unresolved".into(),
            ));
        }
        let usage = fingerprint(&(response.id.as_str(), &response.usage))?;
        Ok(TransportCompletion {
            response_id: response.id.clone(),
            provider_request_id: response.id,
            usage_record_id: format!("usage-{}", &usage[..32]),
            actual_model_digest: self.projection.model_digest.clone(),
            output: response.output,
            actual_cost_micros: response.actual_cost_micros,
            currency: CURRENCY.into(),
            pricing_version: self.pricing_version.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_credential_is_non_empty_and_fits_a_header() {
        assert_eq!(usable_credential(Some("ok".into())).unwrap(), "ok");
        for refused in [None, Some(""), Some("a\nb"), Some("a\rb"), Some("a\0b")] {
            assert!(
                matches!(
                    usable_credential(refused.map(str::to_owned)),
                    Err(Error::Forbidden)
                ),
                "{refused:?}"
            );
        }
    }
}
