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
use evo_core::contract::RunProjection;
use evo_core::model_protocol::{
    ModelProtocolId, RoutedChatProjectionInput, project_routed_chat_v1, routed_model_name,
    routed_sampling_digest_v1,
};
use evo_core::optimization::ModelRequest;
use evo_core::routing::SamplingProfile;
use evo_core::{Error, Result, canonical_fingerprint, fingerprint, identifier, text};
use evo_storage::routing::ServiceRegistration;
use reqwest::header::HeaderValue;
use serde::Deserialize;
use serde_json::{Value, json};

const CURRENCY: &str = "USD";
/// Upper bound on a single model-projection development execution call timeout
/// (plan2:D-123).
const DEVELOPMENT_EXECUTION_MAX_TIMEOUT_MS: u64 = 120_000;

/// Projected ChatCompletions wire body for a model-projection development task
/// evaluation (plan2:D-97, plan2:D-123).
#[derive(Debug, Clone)]
pub(crate) struct DevelopmentChatPayload {
    pub(crate) wire_utf8: Vec<u8>,
    pub(crate) payload_digest: String,
    pub(crate) sampling_digest: String,
}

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

    pub(crate) fn service_id(&self) -> &str {
        &self.service_id
    }

    pub(crate) fn pricing_version(&self) -> &str {
        &self.pricing_version
    }

    pub(crate) fn currency(&self) -> &'static str {
        CURRENCY
    }

    /// Effective timeout for a single model-projection development execution
    /// call, clamped to at most 120 s (plan2:D-123).
    pub fn development_execution_timeout_ms(&self) -> u64 {
        self.timeout_ms.min(DEVELOPMENT_EXECUTION_MAX_TIMEOUT_MS)
    }

    /// Projects a model-projection development task request onto this routed
    /// service's ChatCompletions wire. Every field outside the evaluated
    /// bundle's skill projection (`messages[1].content`) is identical for
    /// parent and candidate (plan2:D-97, plan2:H2-14).
    pub(crate) fn project_development_chat(
        &self,
        system_contract: &str,
        projection: &RunProjection,
        task_prompt_utf8: &str,
    ) -> Result<DevelopmentChatPayload> {
        text(system_contract, "development system contract", 128 * 1024)?;
        text(task_prompt_utf8, "development task prompt", 128 * 1024)?;
        let skill_projection_utf8 = serde_json::to_string(&json!({
            "instructions": &projection.instructions,
            "tools": &projection.tools,
        }))
        .map_err(|_| Error::Internal)?;
        text(
            &skill_projection_utf8,
            "development skill projection",
            128 * 1024,
        )?;
        if self.projection.max_output_tokens == 0 || self.projection.max_output_tokens > 32768 {
            return Err(Error::Invalid("invalid chat projection bounds".into()));
        }
        let messages = vec![
            json!({"role": "system", "content": system_contract}),
            json!({"role": "system", "content": skill_projection_utf8}),
            json!({"role": "user", "content": task_prompt_utf8}),
        ];
        let mut payload = json!({
            "model": &self.provider_model,
            "messages": messages,
            "max_tokens": self.projection.max_output_tokens,
        });
        if self.projection.sampling_profile == SamplingProfile::TemperatureZeroV1 {
            payload["temperature"] = json!(0);
        }
        let sampling_digest = routed_sampling_digest_v1(
            self.projection.protocol_id,
            self.projection.sampling_profile,
        )?;
        let payload_digest = canonical_fingerprint(&json!({
            "algorithm_version": "rsia.chat_payload.sha256.cjson.v1",
            "payload": &payload,
            "protocol_id": self.projection.protocol_id,
            "schema_version": "rsia.chat_payload_projection.v1",
        }))?;
        let wire_utf8 = serde_json::to_vec(&payload).map_err(|_| Error::Internal)?;
        Ok(DevelopmentChatPayload {
            wire_utf8,
            payload_digest,
            sampling_digest,
        })
    }

    pub(crate) fn worst_case_micros_for_wire(&self, wire_utf8: &[u8]) -> Result<i64> {
        worst_case(
            wire_utf8.len(),
            self.projection.max_output_tokens,
            self.input_micros_per_mtok,
            self.output_micros_per_mtok,
        )
    }

    /// Sends one already-projected development execution wire payload over
    /// `send_bounded_chat`, clamping timeout to `min(service.timeout_ms, 120_000)`
    /// (plan2:D-123). Never retries and never falls back to another service.
    pub(crate) async fn execute_development_wire(
        &self,
        wire_utf8: &[u8],
    ) -> Result<TransportCompletion> {
        let timeout_ms = self.development_execution_timeout_ms();
        let response = send_bounded_chat(BoundedChatCall {
            endpoint: &self.endpoint,
            credential: &self.credential,
            wire: wire_utf8,
            timeout_ms,
            expected_model: &self.provider_model,
            input_micros_per_million_tokens: self.input_micros_per_mtok,
            output_micros_per_million_tokens: self.output_micros_per_mtok,
            allow_empty_output: false,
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

/// The price of a body of `body_bytes`, no token of which is under one byte, and
/// a full answer, rounded up to a whole micro.
fn worst_case(
    body_bytes: usize,
    max_output_tokens: u32,
    input_micros_per_mtok: u64,
    output_micros_per_mtok: u64,
) -> Result<i64> {
    let input = u128::try_from(body_bytes)
        .ok()
        .and_then(|bytes| bytes.checked_mul(u128::from(input_micros_per_mtok)));
    let output = u128::from(max_output_tokens) * u128::from(output_micros_per_mtok);
    input
        .and_then(|input| input.checked_add(output))
        .and_then(|total| i64::try_from(total.div_ceil(1_000_000)).ok())
        .ok_or(Error::Budget)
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

    fn worst_case_micros(&self, request: &ModelRequest) -> Option<Result<i64>> {
        // The projection `execute` sends, so these are the bytes of that body.
        Some(
            project_routed_chat_v1(request, &self.projection).and_then(|projected| {
                worst_case(
                    projected.wire_utf8().len(),
                    self.projection.max_output_tokens,
                    self.input_micros_per_mtok,
                    self.output_micros_per_mtok,
                )
            }),
        )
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
            allow_empty_output: false,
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
    fn a_worst_case_is_rounded_up_and_refused_beyond_the_ledger() {
        assert_eq!(worst_case(3, 2, 1_500_000, 2_000_000).unwrap(), 9);
        assert_eq!(worst_case(1, 0, 1, 0).unwrap(), 1);
        assert_eq!(worst_case(4_096, 64, 0, 0).unwrap(), 0);
        let most = u64::try_from(i64::MAX).unwrap();
        assert_eq!(worst_case(1_000_000, 0, most, 0).unwrap(), i64::MAX);
        for (bytes, tokens, input, output) in [
            (1_000_001, 0, most, 0),
            (usize::MAX, u32::MAX, u64::MAX, u64::MAX),
        ] {
            assert!(
                matches!(worst_case(bytes, tokens, input, output), Err(Error::Budget)),
                "{bytes} {tokens}"
            );
        }
    }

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

    #[test]
    fn loopback_url_classification_matches_literal_loopback_ips_only() {
        for loopback in [
            "http://127.0.0.1:8080/v1/chat/completions",
            "http://127.1:8080/v1/chat/completions",
            "http://2130706433:8080/v1/chat/completions",
            "http://0177.0.0.1:8080/v1/chat/completions",
            "http://127.255.255.254:8080/v1/chat/completions",
            "https://127.0.0.1:8443/v1/chat/completions",
            "http://[::1]:8080/v1/chat/completions",
            "http://[::ffff:127.0.0.1]:8080/v1/chat/completions",
        ] {
            let parsed = reqwest::Url::parse(loopback).unwrap();
            assert!(
                crate::bounded_chat::is_loopback_url(&parsed),
                "expected loopback for {loopback}"
            );
        }
        for external in [
            "http://0.0.0.0:1/",
            "http://[::]:1/",
            "http://[::ffff:0.0.0.0]:1/",
            "http://localhost:8080/v1/chat/completions",
            "http://LOCALHOST.:8080/v1/chat/completions",
            "http://model.localhost:8080/v1/chat/completions",
            "http://198.51.100.1:8080/v1/chat/completions",
            "https://provider.example.invalid/v1/chat/completions",
            "http://[2001:db8::1]:8080/v1/chat/completions",
            "http://[::ffff:198.51.100.1]:8080/v1/chat/completions",
            "https://notlocalhost:8443/v1/chat/completions",
            "https://localhost.example.invalid/v1/chat/completions",
        ] {
            let parsed = reqwest::Url::parse(external).unwrap();
            assert!(
                !crate::bounded_chat::is_loopback_url(&parsed),
                "expected non-loopback for {external}"
            );
        }
    }
}
