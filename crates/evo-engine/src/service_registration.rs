//! The local part of `service.register` (plan2:AM-38): the closed request, the
//! values the server derives, loopback registration and retirement, and the
//! figures and billing of the smoke test. Nothing here sends a request.
use evo_core::routing::{RoutingPolicy, RoutingStage, ServiceFacts};
use evo_core::{Context, Error, Result, canonical_fingerprint, hash, identifier};
use evo_storage::Session;
use evo_storage::budget::{
    BudgetCallFence, RootBudgetRecord, SmokeCallSettlement, SmokeRootRequest, UsageCharge,
};
use evo_storage::routing::{
    ServiceRegistration, StoredRegistration, check_registration, model_identity_digest,
};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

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
const MAX_SMOKE_COST_MICROS: u64 = 5_000_000;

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

/// The closing conditions between an endpoint and its credential (plan2:RV-135):
/// loopback takes the loopback kind and names no variable, anything else takes
/// another kind and names one.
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
        name[0].is_ascii_uppercase()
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

/// The second write transaction: settles the call named by `fence`, stops the
/// one-off root and, only for a passed test, writes revision 1. `request` is
/// the one the test began with. The caller owns the transaction and rolls it
/// back on an error, which leaves all three undone.
pub async fn finish_smoke_test(
    session: &mut Session,
    ctx: &Context,
    request: &ServiceRegisterRequest,
    fence: &BudgetCallFence,
    outcome: &SmokeOutcome,
    now_ms: i64,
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
    if fence.billing_scope != scope || root.pricing_version != record.pricing_version {
        return Err(Error::Conflict("conflict".into()));
    }
    let settlement = match outcome {
        SmokeOutcome::Passed(charge) | SmokeOutcome::Failed(charge) => {
            SmokeCallSettlement::Charged(charge.clone())
        }
        SmokeOutcome::Uncertain => SmokeCallSettlement::Unknown,
    };
    session.close_smoke_root(ctx, fence, &settlement).await?;
    if !matches!(outcome, SmokeOutcome::Passed(_)) {
        return Ok(());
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
        .await
}
