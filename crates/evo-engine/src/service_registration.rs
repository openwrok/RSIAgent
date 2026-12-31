//! The local part of `service.register` (plan2:AM-38): the closed request, the
//! values the server derives, loopback registration and retirement, and the
//! figures, billing, and bounded send flow of the smoke test.
use crate::bounded_chat::{BoundedChatCall, bounded_chat_request, send_bounded_chat};
use async_trait::async_trait;
use evo_core::routing::{RoutingPolicy, RoutingStage, ServiceFacts};
use evo_core::{Context, Error, Result, canonical_fingerprint, fingerprint, hash, identifier};
use evo_storage::budget::{
    BudgetCallFence, BudgetCallReservation, BudgetCallState, BudgetStage, RootBudgetRecord,
    SmokeCallSettlement, SmokeRootRequest, UsageCharge,
};
use evo_storage::routing::{
    ServiceRegistration, StoredRegistration, check_registration, model_identity_digest,
};
use evo_storage::{Session, Store};
use reqwest::header::HeaderValue;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;

const REGISTRATION_SCHEMA: &str = "rsia.model_service_registration.v1";
const PRICE_SCHEMA: &str = "rsia.single_service_price.v1";
const PROTOCOL: &str = "chat_completions_nonstream_v1";
const CREDENTIAL_KINDS: [&str; 3] = ["console_api_key", "cloud_provider", "local_loopback"];
const LOOPBACK_KIND: &str = "local_loopback";
const SAMPLING_PROFILES: [&str; 2] = ["vendor_default_v1", "temperature_zero_v1"];
const MAX_PRICE: u64 = 1_000_000_000_000;
// The stored column's limit.
const MAX_REGISTRATION_BYTES: usize = 16_384;
const SMOKE_INPUT_TOKENS: u128 = 200;
const SMOKE_OUTPUT_TOKENS: u128 = 16;
const SMOKE_MAX_TOKENS: u64 = 16;
const SMOKE_PROMPT: &str = "Reply with ok.";
const MAX_SMOKE_COST_MICROS: u64 = 5_000_000;
const CURRENCY: &str = "USD";

/// The keys of a registration besides `parent_billing_scope`, all required.
const REGISTER_KEYS: [&str; 13] = [
    "request_key",
    "service_id",
    "protocol",
    "endpoint",
    "model",
    "credential_kind",
    "credential_environment_key",
    "credential_principal",
    "max_output_tokens",
    "timeout_ms",
    "price",
    "sampling_support",
    "declared_default_effort",
];

/// A `service.register` request that passed the field rules. Only
/// [`parse_service_register_request`] builds its contents.
#[derive(Debug, Clone, PartialEq)]
pub enum ServiceRegisterRequest {
    Register(Box<ServiceDescription>),
    Retire(ServiceRetirement),
}

#[derive(Debug, Clone, PartialEq)]
pub struct ServiceDescription {
    request_key: String,
    request_sha256: String,
    service_id: String,
    /// The request without `request_key` and `parent_billing_scope`.
    fields: Map<String, Value>,
    input_micros_per_mtok: u64,
    output_micros_per_mtok: u64,
    /// Present exactly when the endpoint is not loopback.
    parent_billing_scope: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRetirement {
    request_key: String,
    request_sha256: String,
    service_id: String,
}

impl ServiceRegisterRequest {
    pub fn request_key(&self) -> &str {
        match self {
            Self::Register(description) => &description.request_key,
            Self::Retire(retirement) => &retirement.request_key,
        }
    }

    pub fn request_sha256(&self) -> &str {
        match self {
            Self::Register(description) => &description.request_sha256,
            Self::Retire(retirement) => &retirement.request_sha256,
        }
    }

    pub fn service_id(&self) -> &str {
        match self {
            Self::Register(description) => &description.service_id,
            Self::Retire(retirement) => &retirement.service_id,
        }
    }
}

impl ServiceDescription {
    pub fn request_key(&self) -> &str {
        &self.request_key
    }

    pub fn request_sha256(&self) -> &str {
        &self.request_sha256
    }

    pub fn service_id(&self) -> &str {
        &self.service_id
    }

    pub fn is_remote(&self) -> bool {
        self.parent_billing_scope.is_some()
    }
}

impl ServiceRetirement {
    pub fn request_key(&self) -> &str {
        &self.request_key
    }

    pub fn request_sha256(&self) -> &str {
        &self.request_sha256
    }

    pub fn service_id(&self) -> &str {
        &self.service_id
    }
}

fn invalid() -> Error {
    Error::Invalid("invalid_input".into())
}

fn require(holds: bool) -> Result<()> {
    if holds { Ok(()) } else { Err(invalid()) }
}

/// A string of 1 to `max` bytes.
fn bounded(value: &Value, max: usize) -> Result<&str> {
    value
        .as_str()
        .filter(|text| (1..=max).contains(&text.len()))
        .ok_or_else(invalid)
}

/// A bounded string without control characters.
fn printable(value: &Value, max: usize) -> Result<&str> {
    let text = bounded(value, max)?;
    require(!text.chars().any(char::is_control))?;
    Ok(text)
}

fn integer(value: &Value, min: u64, max: u64) -> Result<u64> {
    value
        .as_u64()
        .filter(|number| (min..=max).contains(number))
        .ok_or_else(invalid)
}

fn request_key(object: &Map<String, Value>) -> Result<String> {
    let key = bounded(&object["request_key"], 128)?;
    identifier(key).map_err(|_| invalid())?;
    Ok(key.to_owned())
}

fn service_id(object: &Map<String, Value>) -> Result<String> {
    let id = bounded(&object["service_id"], 64)?;
    require(
        id.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
    )?;
    Ok(id.to_owned())
}

/// Whether `endpoint` is loopback `http` (`true`) or `https` (`false`). The
/// judgement is the one binding makes, so nothing registers that cannot bind.
pub(crate) fn loopback_endpoint(endpoint: &str) -> Result<bool> {
    let mut stages: Map<String, Value> = RoutingStage::ALL
        .iter()
        .map(|stage| (stage.as_str().to_owned(), json!({"mode": "none"})))
        .collect();
    stages.insert(
        RoutingStage::Reflection.as_str().to_owned(),
        json!({"mode": "service", "service_id": "probe"}),
    );
    let policy = json!({
        "schema": evo_core::routing::POLICY_SCHEMA,
        "namespace": "probe",
        "sampling_profile": SAMPLING_PROFILES[0],
        "stages": stages,
    });
    let policy = RoutingPolicy::parse(&policy, "probe").map_err(|_| Error::Internal)?;
    let bindable_as = |credential_kind: &str| {
        let facts = ServiceFacts {
            active: true,
            protocol: PROTOCOL.to_owned(),
            credential_kind: credential_kind.to_owned(),
            endpoint: endpoint.to_owned(),
            sampling_support: vec![SAMPLING_PROFILES[0].to_owned()],
        };
        policy
            .check_services(&BTreeMap::from([("probe".to_owned(), facts)]))
            .is_ok()
    };
    if bindable_as(LOOPBACK_KIND) {
        Ok(true)
    } else if bindable_as(CREDENTIAL_KINDS[0]) {
        Ok(false)
    } else {
        Err(invalid())
    }
}

/// The closing conditions between an endpoint and its credential (plan2:RV-135,
/// plan2:AM-38): loopback takes the loopback kind and names no variable; any
/// non-loopback endpoint takes another kind and names one. Stricter than the
/// clause's allowed variable-name format: refuses the server's own `RSIA_`
/// environment variable prefix so registered services cannot reference process
/// authentication secrets.
pub(crate) fn check_endpoint_credential(
    loopback: bool,
    kind: &str,
    environment_key: &Value,
) -> Result<()> {
    require(loopback == (kind == LOOPBACK_KIND))?;
    if loopback {
        return require(environment_key.is_null());
    }
    let name = bounded(environment_key, 64)?.as_bytes();
    require(
        !name.starts_with(b"RSIA_")
            && name[0].is_ascii_uppercase()
            && name
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_'),
    )
}

/// Exactly the registration keys, or `request_key`, `service_id` and
/// `retire: true`. A credential kind outside the allowed set is
/// `credential_kind_forbidden`; every other fault is `invalid_input`.
pub fn parse_service_register_request(payload: &Value) -> Result<ServiceRegisterRequest> {
    let object = payload.as_object().ok_or_else(invalid)?;
    let request_sha256 = canonical_fingerprint(payload)?;
    if object.contains_key("retire") {
        require(
            object.len() == 3
                && object["retire"] == true
                && object.contains_key("request_key")
                && object.contains_key("service_id"),
        )?;
        return Ok(ServiceRegisterRequest::Retire(ServiceRetirement {
            request_key: request_key(object)?,
            service_id: service_id(object)?,
            request_sha256,
        }));
    }
    let parent = object.get("parent_billing_scope");
    require(
        object.len() == REGISTER_KEYS.len() + usize::from(parent.is_some())
            && REGISTER_KEYS.iter().all(|key| object.contains_key(*key)),
    )?;

    let kind = object["credential_kind"]
        .as_str()
        .filter(|kind| CREDENTIAL_KINDS.contains(kind))
        .ok_or_else(|| Error::Invalid("credential_kind_forbidden".into()))?;
    let request_key = request_key(object)?;
    let service_id = service_id(object)?;
    require(object["protocol"] == PROTOCOL)?;
    let loopback = loopback_endpoint(bounded(&object["endpoint"], 512)?)?;
    printable(&object["model"], 128)?;
    printable(&object["credential_principal"], 128)?;
    integer(&object["max_output_tokens"], 1, 32_768)?;
    integer(&object["timeout_ms"], 1_000, 600_000)?;

    let price = object["price"]
        .as_object()
        .filter(|price| price.len() == 3)
        .ok_or_else(invalid)?;
    require(price.get("currency").is_some_and(|c| c == "USD"))?;
    let unit = |key: &str| integer(price.get(key).ok_or_else(invalid)?, 0, MAX_PRICE);
    let input_micros_per_mtok = unit("input_micros_per_mtok")?;
    let output_micros_per_mtok = unit("output_micros_per_mtok")?;

    let sampling = object["sampling_support"].as_array().ok_or_else(invalid)?;
    require(
        !sampling.is_empty()
            && sampling
                .iter()
                .all(|p| SAMPLING_PROFILES.iter().any(|known| p == known)),
    )?;
    if !object["declared_default_effort"].is_null() {
        let effort = bounded(&object["declared_default_effort"], 32)?;
        require(
            effort
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b)),
        )?;
    }

    check_endpoint_credential(loopback, kind, &object["credential_environment_key"])?;
    require(!loopback || parent.is_none())?;
    let parent_billing_scope = match parent {
        Some(scope) => Some(scope.as_str().ok_or_else(invalid)?.to_owned()),
        None => {
            require(loopback)?;
            None
        }
    };

    let mut fields = object.clone();
    fields.remove("request_key");
    fields.remove("parent_billing_scope");
    let description = ServiceDescription {
        request_key,
        request_sha256,
        service_id,
        fields,
        input_micros_per_mtok,
        output_micros_per_mtok,
        parent_billing_scope,
    };
    // The namespace is not part of the stored body, and every derived value has
    // a fixed length, so the size is already known here.
    let record = registration_record("", &description, &transport_code_digest())?;
    require(record.registration_json.len() <= MAX_REGISTRATION_BYTES)?;
    Ok(ServiceRegisterRequest::Register(Box::new(description)))
}

/// The digest of the sending code in this build (plan2:RV-134).
pub fn transport_code_digest() -> String {
    hash(include_bytes!("bounded_chat.rs"))
}

/// What the server derives for a registration and stores with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationRecord {
    pub registration_json: String,
    pub registration_digest: String,
    pub model_digest: String,
    /// The single-service price version (plan2:D-70), independent of any
    /// routing policy.
    pub pricing_version: String,
}

pub fn registration_record(
    namespace: &str,
    description: &ServiceDescription,
    transport_code_digest: &str,
) -> Result<RegistrationRecord> {
    let pricing_version = canonical_fingerprint(&json!({
        "schema": PRICE_SCHEMA,
        "service_id": description.service_id,
        "input_micros_per_mtok": description.input_micros_per_mtok,
        "output_micros_per_mtok": description.output_micros_per_mtok,
    }))?;
    let mut body = Value::Object(description.fields.clone());
    body["schema"] = json!(REGISTRATION_SCHEMA);
    body["transport_code_digest"] = json!(transport_code_digest);
    let model_digest = model_identity_digest(namespace, &body)?;
    body["model_digest"] = json!(model_digest);
    body["pricing_version"] = json!(pricing_version);
    // `Value` objects are sorted maps, so this is the canonical byte form.
    let registration_json = body.to_string();
    Ok(RegistrationRecord {
        registration_digest: hash(registration_json.as_bytes()),
        registration_json,
        model_digest,
        pricing_version,
    })
}

/// Retires a service, or registers a loopback one, which needs no smoke test.
/// The caller owns the write transaction and rolls it back on an error. A
/// remote registration is `Error::Internal` here.
pub async fn apply_loopback_request(
    session: &mut Session,
    ctx: &Context,
    request: &ServiceRegisterRequest,
    now_ms: i64,
) -> Result<()> {
    match request {
        ServiceRegisterRequest::Retire(retirement) => {
            session
                .retire_service_registration(
                    ctx,
                    &retirement.service_id,
                    &retirement.request_key,
                    &retirement.request_sha256,
                    now_ms,
                )
                .await
        }
        ServiceRegisterRequest::Register(description) => {
            if description.parent_billing_scope.is_some() {
                return Err(Error::Internal);
            }
            // Name, capacity, then cost, all before the row.
            session
                .check_service_admissible(ctx, &description.service_id)
                .await?;
            check_smoke_budget(smoke_cost_micros(
                description.input_micros_per_mtok,
                description.output_micros_per_mtok,
            ))?;
            let record =
                registration_record(ctx.namespace(), description, &transport_code_digest())?;
            session
                .insert_service_registration(
                    ctx,
                    &description.service_id,
                    &record.registration_json,
                    &record.registration_digest,
                    &description.request_key,
                    &description.request_sha256,
                    now_ms,
                )
                .await
        }
    }
}

/// A stored registration whose digests follow from its stored bytes.
#[derive(Debug, Clone)]
pub struct VerifiedRegistration(pub StoredRegistration);

impl VerifiedRegistration {
    /// Whether the registered sending code is that of this build. Asked before
    /// a new binding or a send, never when only reading history.
    pub fn transport_is_current(&self) -> bool {
        self.0.transport_code_digest == transport_code_digest()
    }
}

/// Recomputes `registration_digest` and `model_digest` from the stored values
/// (plan2:RV-134), without looking at the current build.
pub fn verify_stored_registration(
    namespace: &str,
    stored: &ServiceRegistration,
) -> Result<VerifiedRegistration> {
    check_registration(
        namespace,
        &stored.registration_json,
        &stored.registration_digest,
    )
    .filter(|verified| verified.model_digest == stored.model_digest)
    .map(VerifiedRegistration)
    .ok_or(Error::Internal)
}

/// The one-off billing scope of a smoke test (plan2:RV-131).
pub fn smoke_billing_scope(
    namespace: &str,
    actor: &str,
    service_id: &str,
    request_key: &str,
) -> Result<String> {
    let digest = canonical_fingerprint(&[namespace, actor, request_key])?;
    Ok(format!("smoke:{service_id}:{}", &digest[..16]))
}

/// Deterministic budget call id for a one-off smoke billing scope.
pub fn smoke_call_id(billing_scope: &str) -> String {
    format!("smoke-call-{}", &hash(billing_scope.as_bytes())[..32])
}

/// The estimated cost of one smoke request, never below one (plan2:RV-130).
pub fn smoke_cost_micros(input_micros_per_mtok: u64, output_micros_per_mtok: u64) -> u64 {
    let total = SMOKE_INPUT_TOKENS * u128::from(input_micros_per_mtok)
        + SMOKE_OUTPUT_TOKENS * u128::from(output_micros_per_mtok);
    // The quotient is far below either price, so it always fits.
    u64::try_from(total.div_ceil(1_000_000).max(1)).unwrap_or(u64::MAX)
}

pub fn check_smoke_budget(cost_micros: u64) -> Result<()> {
    if cost_micros > MAX_SMOKE_COST_MICROS {
        return Err(Error::Conflict("smoke_budget_refused".into()));
    }
    Ok(())
}

/// How the one smoke request ended. A response without complete usage billing
/// is `Uncertain`, whatever else it showed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmokeOutcome {
    Passed(UsageCharge),
    Failed(UsageCharge),
    Uncertain,
}

/// How the second write transaction of a remote smoke test ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmokeFinishOutcome {
    /// Call finalized with a usable response and passed the protocol check;
    /// revision 1 was written in the same transaction.
    Registered,
    /// Call finalized without registering (failed check, cost overrun, or
    /// unusable response); no registration row was written.
    Failed,
    /// Call ended `uncertain` (unknown usage or accounting overflow); no
    /// registration row was written and its reservation remains held.
    Uncertain,
}

/// Parameters of the one bounded chat request a remote smoke test sends
/// (plan2:AM-38).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmokeRequestSpec {
    pub endpoint: String,
    pub model: String,
    pub credential_environment_key: String,
    pub timeout_ms: u64,
    pub input_micros_per_mtok: u64,
    pub output_micros_per_mtok: u64,
    pub pricing_version: String,
    pub wire: Vec<u8>,
}

/// Fixed smoke request body: <= 200 input tokens and `max_tokens = 16`.
/// Includes `temperature: 0` only when the service does not declare
/// `vendor_default_v1` support.
pub fn smoke_request_wire(model: &str, supports_vendor_default: bool) -> Result<Vec<u8>> {
    let mut payload = json!({
        "model": model,
        "messages": [{"role": "user", "content": SMOKE_PROMPT}],
        "max_tokens": SMOKE_MAX_TOKENS,
    });
    if !supports_vendor_default {
        payload["temperature"] = json!(0);
    }
    serde_json::to_vec(&payload).map_err(|_| Error::Internal)
}

/// Injectable transport boundary for the remote smoke test so tests verify the
/// full billing and registration flow without external network calls
/// (plan2:H2-09).
#[async_trait]
pub trait SmokeTransport: Send + Sync {
    /// Validates credentials and request construction before the budget call is
    /// dispatched. Any failure here aborts and stops the one-off root with zero
    /// network traffic.
    fn prepare(&self, spec: &SmokeRequestSpec) -> Result<()>;

    /// Sends the single bounded chat request after dispatch has committed.
    async fn send(&self, spec: &SmokeRequestSpec) -> SmokeOutcome;
}

type CredentialLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

fn usable_smoke_credential(value: Option<String>) -> Result<String> {
    value
        .filter(|value| !value.is_empty() && HeaderValue::from_str(value).is_ok())
        .ok_or(Error::Forbidden)
}

/// Production smoke transport backed by [`send_bounded_chat`].
pub struct BoundedChatSmokeTransport {
    lookup: CredentialLookup,
}

impl Default for BoundedChatSmokeTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl BoundedChatSmokeTransport {
    pub fn new() -> Self {
        Self {
            lookup: Arc::new(|key| std::env::var(key).ok()),
        }
    }

    pub fn with_credential_lookup(
        lookup: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        Self {
            lookup: Arc::new(lookup),
        }
    }
}

#[async_trait]
impl SmokeTransport for BoundedChatSmokeTransport {
    fn prepare(&self, spec: &SmokeRequestSpec) -> Result<()> {
        let credential = usable_smoke_credential((self.lookup)(&spec.credential_environment_key))?;
        bounded_chat_request(&spec.endpoint, &credential, &spec.wire, spec.timeout_ms)?;
        Ok(())
    }

    async fn send(&self, spec: &SmokeRequestSpec) -> SmokeOutcome {
        let Ok(credential) =
            usable_smoke_credential((self.lookup)(&spec.credential_environment_key))
        else {
            return SmokeOutcome::Uncertain;
        };
        let Ok(response) = send_bounded_chat(BoundedChatCall {
            endpoint: &spec.endpoint,
            credential: &credential,
            wire: &spec.wire,
            timeout_ms: spec.timeout_ms,
            expected_model: &spec.model,
            input_micros_per_million_tokens: spec.input_micros_per_mtok,
            output_micros_per_million_tokens: spec.output_micros_per_mtok,
            allow_empty_output: true,
        })
        .await
        else {
            return SmokeOutcome::Uncertain;
        };
        if response.input_tokens == 0 {
            return SmokeOutcome::Uncertain;
        }
        let Ok(usage) = fingerprint(&(response.id.as_str(), &response.usage)) else {
            return SmokeOutcome::Uncertain;
        };
        SmokeOutcome::Passed(UsageCharge {
            amount_micros: response.actual_cost_micros,
            currency: CURRENCY.into(),
            pricing_version: spec.pricing_version.clone(),
            provider_request_id: response.id,
            usage_record_id: format!("usage-{}", &usage[..32]),
            output_digest: Some(hash(response.output.as_bytes())),
        })
    }
}

/// Builds the bounded chat request specification for a remote registration.
pub fn smoke_request_spec(
    namespace: &str,
    request: &ServiceRegisterRequest,
) -> Result<SmokeRequestSpec> {
    let (description, _) = smoked(request)?;
    let record = registration_record(namespace, description, &transport_code_digest())?;
    let endpoint = description
        .fields
        .get("endpoint")
        .and_then(Value::as_str)
        .ok_or(Error::Internal)?
        .to_owned();
    let model = description
        .fields
        .get("model")
        .and_then(Value::as_str)
        .ok_or(Error::Internal)?
        .to_owned();
    let credential_environment_key = description
        .fields
        .get("credential_environment_key")
        .and_then(Value::as_str)
        .ok_or(Error::Internal)?
        .to_owned();
    let timeout_ms = description
        .fields
        .get("timeout_ms")
        .and_then(Value::as_u64)
        .ok_or(Error::Internal)?;
    let supports_vendor_default = description
        .fields
        .get("sampling_support")
        .and_then(Value::as_array)
        .is_some_and(|profiles| profiles.iter().any(|p| p == SAMPLING_PROFILES[0]));
    let wire = smoke_request_wire(&model, supports_vendor_default)?;
    Ok(SmokeRequestSpec {
        endpoint,
        model,
        credential_environment_key,
        timeout_ms,
        input_micros_per_mtok: description.input_micros_per_mtok,
        output_micros_per_mtok: description.output_micros_per_mtok,
        pricing_version: record.pricing_version,
        wire,
    })
}

/// A request that needs a smoke test, and the parent that pays for it.
fn smoked(request: &ServiceRegisterRequest) -> Result<(&ServiceDescription, &str)> {
    match request {
        ServiceRegisterRequest::Register(description) => description
            .parent_billing_scope
            .as_deref()
            .map(|parent| (description.as_ref(), parent))
            .ok_or(Error::Internal),
        ServiceRegisterRequest::Retire(_) => Err(Error::Internal),
    }
}

/// The first write transaction of a remote registration: the admission checks,
/// then the one-off root of the returned scope, paid for by the parent.
/// `now` is the trusted clock in seconds. The caller owns the transaction and
/// rolls it back on an error.
pub async fn begin_smoke_test(
    session: &mut Session,
    ctx: &Context,
    request: &ServiceRegisterRequest,
    now: i64,
) -> Result<RootBudgetRecord> {
    let (description, parent) = smoked(request)?;
    // Name, capacity, then cost, all before the parent is touched.
    session
        .check_service_admissible(ctx, &description.service_id)
        .await?;
    let cost = smoke_cost_micros(
        description.input_micros_per_mtok,
        description.output_micros_per_mtok,
    );
    check_smoke_budget(cost)?;
    let record = registration_record(ctx.namespace(), description, &transport_code_digest())?;
    session
        .open_smoke_root(
            ctx,
            &SmokeRootRequest {
                parent_billing_scope: parent.to_owned(),
                billing_scope: smoke_billing_scope(
                    ctx.namespace(),
                    ctx.actor(),
                    &description.service_id,
                    &description.request_key,
                )?,
                pricing_version: record.pricing_version,
                cost_micros: i64::try_from(cost).map_err(|_| Error::Internal)?,
            },
            now,
        )
        .await
}

/// Ends a remote smoke test that failed before any request was dispatched:
/// releases any undispatched reservation named by `fence` and stops the one-off
/// root. Writes no registration row. The caller owns the transaction and rolls
/// it back on an error.
pub async fn abort_smoke_test(
    session: &mut Session,
    ctx: &Context,
    request: &ServiceRegisterRequest,
    fence: Option<&BudgetCallFence>,
    now: i64,
) -> Result<()> {
    let (description, _) = smoked(request)?;
    let scope = smoke_billing_scope(
        ctx.namespace(),
        ctx.actor(),
        &description.service_id,
        &description.request_key,
    )?;
    let record = registration_record(ctx.namespace(), description, &transport_code_digest())?;
    let root = session
        .root_budget(ctx, &scope)
        .await?
        .ok_or(Error::NotFound)?;
    if root.pricing_version != record.pricing_version
        || fence.is_some_and(|f| f.billing_scope != scope)
    {
        return Err(Error::Conflict("conflict".into()));
    }
    session.abort_smoke_root(ctx, &scope, fence, now).await?;
    Ok(())
}

/// The second write transaction: settles the call named by `fence`, stops the
/// one-off root and, only when the call finalized with a usable response and
/// the smoke check passed, writes revision 1. `request` is the one the test
/// began with. The caller owns the transaction and rolls it back on an error,
/// which leaves all three undone.
pub async fn finish_smoke_test(
    session: &mut Session,
    ctx: &Context,
    request: &ServiceRegisterRequest,
    fence: &BudgetCallFence,
    outcome: &SmokeOutcome,
    now_ms: i64,
) -> Result<SmokeFinishOutcome> {
    let (description, _) = smoked(request)?;
    let scope = smoke_billing_scope(
        ctx.namespace(),
        ctx.actor(),
        &description.service_id,
        &description.request_key,
    )?;
    let record = registration_record(ctx.namespace(), description, &transport_code_digest())?;
    let root = session
        .root_budget(ctx, &scope)
        .await?
        .ok_or(Error::NotFound)?;
    if fence.billing_scope != scope || root.pricing_version != record.pricing_version {
        return Err(Error::Conflict("conflict".into()));
    }
    let settlement = match outcome {
        SmokeOutcome::Passed(charge) | SmokeOutcome::Failed(charge) => {
            SmokeCallSettlement::Charged(charge.clone())
        }
        SmokeOutcome::Uncertain => SmokeCallSettlement::Unknown,
    };
    let closed = session.close_smoke_root(ctx, fence, &settlement).await?;
    let registered = matches!(outcome, SmokeOutcome::Passed(_))
        && closed.call.state == BudgetCallState::Finalized
        && closed.response_usable();
    if !registered {
        return Ok(match closed.call.state {
            BudgetCallState::Finalized => SmokeFinishOutcome::Failed,
            _ => SmokeFinishOutcome::Uncertain,
        });
    }
    session
        .insert_service_registration(
            ctx,
            &description.service_id,
            &record.registration_json,
            &record.registration_digest,
            &description.request_key,
            &description.request_sha256,
            now_ms,
        )
        .await?;
    Ok(SmokeFinishOutcome::Registered)
}

async fn abort_unsent_smoke(
    store: &Store,
    ctx: &Context,
    request: &ServiceRegisterRequest,
) -> Result<()> {
    let abort_now = store.now()?;
    let mut session = store.session().await?;
    abort_smoke_test(&mut session, ctx, request, None, abort_now).await?;
    session.commit().await?;
    Ok(())
}

/// Runs the full remote smoke-test flow around `transport` (plan2:AM-38,
/// plan2:H2-09):
/// 1. TX 1 opens the one-off root (admission checks before touching parent).
/// 2. Pre-dispatch preparation + TX 1b reserves and commits dispatch; any
///    failure before dispatch commits aborts and stops the one-off root.
/// 3. Sends one bounded chat request outside any DB transaction.
/// 4. TX 2 settles/marks-uncertain, stops the one-off root, and (only when
///    passed, finalized, and usable) inserts revision 1. If TX 2 fails during
///    row insertion after a passing response, TX 2 rolls back leaving the
///    dispatched reservation intact, then a fallback TX settles the real charge
///    as `Failed` and stops the root so spend is never dropped.
/// 5. Closes execution via `close_budget_call_execution`.
pub async fn run_remote_smoke_registration(
    store: &Store,
    ctx: &Context,
    request: &ServiceRegisterRequest,
    transport: &dyn SmokeTransport,
) -> Result<()> {
    let _ = smoke_request_spec(ctx.namespace(), request)?;
    let start_now = store.now()?;
    let root = {
        let mut session = store.session().await?;
        let root = begin_smoke_test(&mut session, ctx, request, start_now).await?;
        session.commit().await?;
        root
    };
    execute_opened_smoke_root(store, ctx, request, &root, transport)
        .await
        .map(|_| ())
}

/// Runs steps 2..5 of a remote smoke test after TX 1 has already committed
/// `root` (plan2:AM-38, plan2:H2-09). Returns the derived registration record
/// on success.
pub(crate) async fn execute_opened_smoke_root(
    store: &Store,
    ctx: &Context,
    request: &ServiceRegisterRequest,
    root: &RootBudgetRecord,
    transport: &dyn SmokeTransport,
) -> Result<RegistrationRecord> {
    let (description, parent_billing_scope) = smoked(request)?;
    let record = registration_record(ctx.namespace(), description, &transport_code_digest())?;
    let spec = smoke_request_spec(ctx.namespace(), request)?;
    if transport.prepare(&spec).is_err() {
        abort_unsent_smoke(store, ctx, request).await?;
        return Err(Error::Conflict("smoke_failed".into()));
    }

    let scope_digest = hash(root.billing_scope.as_bytes());
    let call_id = smoke_call_id(&root.billing_scope);
    let dispatch_group_id = format!("smoke-group-{}", &scope_digest[..32]);
    let lease_seconds = i64::try_from(spec.timeout_ms.div_ceil(1_000))
        .unwrap_or(600)
        .max(60);
    let dispatch_now = store.now()?;
    let lease_until = dispatch_now
        .checked_add(lease_seconds)
        .ok_or(Error::Budget)?;
    let lease_token =
        hash(format!("{}\n{}\n{}", ctx.actor(), root.billing_scope, call_id).as_bytes());
    let reservation = BudgetCallReservation {
        billing_scope: root.billing_scope.clone(),
        call_id: call_id.clone(),
        dispatch_group_id,
        stage: BudgetStage::DevelopmentExecution,
        actual_input_digest: hash(&spec.wire),
        request_artifact: None,
        max_cost_micros: root.total_limit_micros,
        lease_token,
        lease_until,
        now: dispatch_now,
    };
    let dispatched = {
        let mut session = store.session().await?;
        let reserved = match session.reserve_budget_call_typed(ctx, &reservation).await? {
            Ok(call) => call,
            Err(_) => {
                drop(session);
                abort_unsent_smoke(store, ctx, request).await?;
                return Err(Error::Conflict("smoke_failed".into()));
            }
        };
        let parent_stopped = match session.root_budget(ctx, parent_billing_scope).await? {
            Some(parent) => parent.stopped,
            None => true,
        };
        if parent_stopped {
            drop(session);
            abort_unsent_smoke(store, ctx, request).await?;
            return Err(Error::Conflict("smoke_parent_exhausted".into()));
        }
        let fence = BudgetCallFence {
            billing_scope: reserved.billing_scope.clone(),
            call_id: reserved.call_id.clone(),
            actual_input_digest: reserved.actual_input_digest.clone(),
            lease_token: reserved.lease_token.clone(),
            lease_epoch: reserved.lease_epoch,
            now: dispatch_now,
        };
        match session.begin_budget_dispatch_typed(ctx, &fence).await? {
            Ok(decision) => {
                session.commit().await?;
                (fence, decision.call)
            }
            Err(_) => {
                drop(session);
                abort_unsent_smoke(store, ctx, request).await?;
                return Err(Error::Conflict("smoke_failed".into()));
            }
        }
    };
    let (fence, call) = dispatched;
    let dispatch_id = call.dispatch_id.ok_or(Error::Internal)?;

    let outcome = transport.send(&spec).await;

    let end_now = store.now()?;
    let end_now_ms = store.now_millis()?;
    let end_fence = BudgetCallFence {
        now: end_now,
        ..fence
    };
    let finish_result = {
        let mut session = store.session().await?;
        let result =
            finish_smoke_test(&mut session, ctx, request, &end_fence, &outcome, end_now_ms).await;
        match result {
            Ok(finished) => {
                session.commit().await?;
                Ok(finished)
            }
            Err(error) => {
                drop(session);
                Err(error)
            }
        }
    };

    match finish_result {
        Ok(finished) => {
            let close_reason = match finished {
                SmokeFinishOutcome::Registered => "smoke_registered",
                SmokeFinishOutcome::Failed => "smoke_failed",
                SmokeFinishOutcome::Uncertain => "smoke_uncertain",
            };
            store
                .close_budget_call_execution(
                    ctx,
                    &root.billing_scope,
                    &call_id,
                    &dispatch_id,
                    close_reason,
                    end_now,
                )
                .await?;
            match finished {
                SmokeFinishOutcome::Registered => Ok(record),
                SmokeFinishOutcome::Failed => Err(Error::Conflict("smoke_failed".into())),
                SmokeFinishOutcome::Uncertain => Err(Error::Conflict("smoke_uncertain".into())),
            }
        }
        Err(finish_err) => {
            // If TX 2 rolled back during row insertion after a paid passing
            // response, the dispatched call and its reservation are still open.
            // Settle the real charge as `Failed` and stop the one-off root so
            // spend is recorded accurately and never treated as unspent.
            if let SmokeOutcome::Passed(charge) = &outcome {
                let mut session = store.session().await?;
                if finish_smoke_test(
                    &mut session,
                    ctx,
                    request,
                    &end_fence,
                    &SmokeOutcome::Failed(charge.clone()),
                    end_now_ms,
                )
                .await
                .is_ok()
                {
                    session.commit().await?;
                    store
                        .close_budget_call_execution(
                            ctx,
                            &root.billing_scope,
                            &call_id,
                            &dispatch_id,
                            "smoke_registration_insert_failed",
                            end_now,
                        )
                        .await?;
                }
            }
            Err(finish_err)
        }
    }
}
