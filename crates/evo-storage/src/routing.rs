//! Model routing policy bindings and model service registrations (plan2:AM-29,
//! plan2:AM-38). All three tables are only ever appended to. Writes run in the
//! caller's transaction, which also carries the audit entry.
use super::{Session, internal};
use evo_core::routing::{RoutingPolicy, ServiceFacts, ServicePrice, price_set_version};
use evo_core::{Context, Error, Result, Role, canonical_fingerprint, hash};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, Sqlite, Transaction};
use std::collections::BTreeMap;

// Each limit is per namespace.
const MAX_POLICIES: i64 = 1_000;
const MAX_BINDINGS: i64 = 10_000;
// Retirement rows are not counted, so a service can always be retired.
const MAX_ACTIVE_SERVICES: i64 = 1_000;

const BIND_OPERATION: &str = "service.routing.bind";
const REGISTER_OPERATION: &str = "service.register";
const MODEL_IDENTITY_SCHEMA: &str = "rsia.routed_model_identity.v1";

/// A `service.routing.bind` request whose shape has been checked. Only
/// [`parse_routing_bind_request`] builds one, so the digest always matches.
/// The policy itself is judged in the transaction, after idempotent replay.
#[derive(Debug, Clone, PartialEq)]
pub struct RoutingBindRequest {
    request_key: String,
    expected_current_binding_seq: i64,
    policy: Value,
    request_sha256: String,
}

impl RoutingBindRequest {
    pub fn request_sha256(&self) -> &str {
        &self.request_sha256
    }
}

/// Exactly `request_key` (1 to 128 characters), `expected_current_binding_seq`
/// (0 when nothing is bound) and `policy`.
pub fn parse_routing_bind_request(payload: &Value) -> Result<RoutingBindRequest> {
    let invalid = || Error::Invalid("invalid_input".into());
    let object = payload
        .as_object()
        .filter(|object| object.len() == 3)
        .ok_or_else(invalid)?;
    let request_key = object
        .get("request_key")
        .and_then(Value::as_str)
        .filter(|key| (1..=128).contains(&key.chars().count()) && !key.contains('\0'))
        .ok_or_else(invalid)?;
    let expected_current_binding_seq = object
        .get("expected_current_binding_seq")
        .and_then(Value::as_i64)
        .filter(|seq| *seq >= 0)
        .ok_or_else(invalid)?;
    let policy = object
        .get("policy")
        .filter(|policy| !policy.is_null())
        .ok_or_else(invalid)?;
    Ok(RoutingBindRequest {
        request_key: request_key.to_owned(),
        expected_current_binding_seq,
        policy: policy.clone(),
        request_sha256: canonical_fingerprint(payload)?,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingBindResponse {
    pub binding_seq: i64,
    pub policy_digest: String,
    pub pricing_version: String,
    pub replayed: bool,
}

/// One stored registration, checked against its own digests.
#[derive(Debug, Clone)]
pub struct ServiceRegistration {
    pub registration_json: String,
    pub registration_digest: String,
    pub model_digest: String,
    pub retired: bool,
}

/// Where a service id stands in one namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Unregistered,
    Active,
    Retired,
}

/// The latest binding of a namespace with the services its policy references.
#[derive(Debug, Clone)]
pub struct RoutingBinding {
    pub binding_seq: i64,
    pub policy_digest: String,
    pub policy: RoutingPolicy,
    pub bound_by: String,
    pub bound_at_ms: i64,
    pub services: BTreeMap<String, ServiceRegistration>,
}

/// A stored policy with every service it references.
#[derive(Debug, Clone)]
pub struct RoutedPolicy {
    pub policy: RoutingPolicy,
    pub services: BTreeMap<String, ServiceRegistration>,
}

/// The stored fields that binding and reading judge.
#[derive(Debug, Clone, Deserialize)]
pub struct StoredRegistration {
    pub service_id: String,
    pub protocol: String,
    pub endpoint: String,
    pub model: String,
    pub credential_kind: String,
    pub max_output_tokens: u64,
    pub timeout_ms: u64,
    pub price: Value,
    pub sampling_support: Vec<String>,
    pub model_digest: String,
    pub transport_code_digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Price {
    currency: String,
    input_micros_per_mtok: u64,
    output_micros_per_mtok: u64,
}

/// `model_digest` of a registration body (plan2:RV-134), taken from the fields
/// of `registration` that identify the model.
pub fn model_identity_digest(namespace: &str, registration: &Value) -> Result<String> {
    canonical_fingerprint(&json!({
        "schema": MODEL_IDENTITY_SCHEMA,
        "namespace": namespace,
        "endpoint": registration["endpoint"],
        "model": registration["model"],
        "protocol": registration["protocol"],
        "max_output_tokens": registration["max_output_tokens"],
        "timeout_ms": registration["timeout_ms"],
        "price": registration["price"],
        "transport_code_digest": registration["transport_code_digest"],
    }))
}

/// `None` unless both stored digests follow from the stored bytes
/// (plan2:RV-134). The current build is not compared here.
pub fn check_registration(namespace: &str, body: &str, digest: &str) -> Option<StoredRegistration> {
    if hash(body.as_bytes()) != digest {
        return None;
    }
    let value: Value = serde_json::from_str(body).ok()?;
    let model_digest = model_identity_digest(namespace, &value).ok()?;
    let stored = StoredRegistration::deserialize(value).ok()?;
    (model_digest == stored.model_digest).then_some(stored)
}

struct LoadedService {
    record: ServiceRegistration,
    facts: ServiceFacts,
    price: ServicePrice,
    transport_code_digest: String,
}

async fn load_service(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    service_id: &str,
) -> Result<Option<LoadedService>> {
    let Some(row) = sqlx::query(
        "SELECT a.registration_json,a.registration_digest,
                r.registration_json AS retired_json,r.registration_digest AS retired_digest
           FROM model_service_registrations AS a
           LEFT JOIN model_service_registrations AS r
             ON r.namespace=a.namespace AND r.service_id=a.service_id AND r.revision=2
          WHERE a.namespace=? AND a.service_id=? AND a.revision=1",
    )
    .bind(namespace)
    .bind(service_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(internal)?
    else {
        return Ok(None);
    };
    let registration_json: String = row.try_get("registration_json").map_err(internal)?;
    let registration_digest: String = row.try_get("registration_digest").map_err(internal)?;
    let retired_json: Option<String> = row.try_get("retired_json").map_err(internal)?;
    let retired_digest: Option<String> = row.try_get("retired_digest").map_err(internal)?;
    // A retirement repeats both stored columns byte for byte.
    if retired_json
        .as_ref()
        .is_some_and(|json| *json != registration_json)
        || retired_digest
            .as_ref()
            .is_some_and(|digest| *digest != registration_digest)
    {
        return Err(Error::Internal);
    }
    let retired = retired_json.is_some();
    let stored = check_registration(namespace, &registration_json, &registration_digest)
        .filter(|stored| stored.service_id == service_id)
        .ok_or(Error::Internal)?;
    let price: Price = serde_json::from_value(stored.price).map_err(internal)?;
    if price.currency != "USD" {
        return Err(Error::Internal);
    }
    Ok(Some(LoadedService {
        record: ServiceRegistration {
            registration_json,
            registration_digest,
            model_digest: stored.model_digest,
            retired,
        },
        facts: ServiceFacts {
            active: !retired,
            protocol: stored.protocol,
            credential_kind: stored.credential_kind,
            endpoint: stored.endpoint,
            sampling_support: stored.sampling_support,
        },
        price: ServicePrice {
            input_micros_per_mtok: price.input_micros_per_mtok,
            output_micros_per_mtok: price.output_micros_per_mtok,
        },
        transport_code_digest: stored.transport_code_digest,
    }))
}

/// The registered services `policy` references; unknown ids are left out.
async fn load_services(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    policy: &RoutingPolicy,
) -> Result<BTreeMap<String, LoadedService>> {
    let mut services = BTreeMap::new();
    for id in policy.service_ids() {
        if let Some(service) = load_service(tx, namespace, id).await? {
            services.insert(id.to_owned(), service);
        }
    }
    Ok(services)
}

fn pricing_version(
    policy: &RoutingPolicy,
    services: &BTreeMap<String, LoadedService>,
) -> Result<String> {
    let prices = services
        .iter()
        .map(|(id, service)| (id.clone(), service.price))
        .collect();
    price_set_version(policy, &prices)
}

async fn load_policy(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    policy_digest: &str,
) -> Result<Option<RoutingPolicy>> {
    let stored: Option<String> = sqlx::query_scalar(
        "SELECT policy_json FROM model_routing_policies WHERE namespace=? AND policy_digest=?",
    )
    .bind(namespace)
    .bind(policy_digest)
    .fetch_optional(&mut **tx)
    .await
    .map_err(internal)?;
    let Some(stored) = stored else {
        return Ok(None);
    };
    let value: Value = serde_json::from_str(&stored).map_err(internal)?;
    let policy = RoutingPolicy::parse(&value, namespace).map_err(internal)?;
    if policy.digest()? != policy_digest {
        return Err(Error::Internal);
    }
    Ok(Some(policy))
}

/// `Internal` if the policy references a service that is not registered.
async fn load_routed_policy(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    policy_digest: &str,
) -> Result<Option<RoutedPolicy>> {
    let Some(policy) = load_policy(tx, namespace, policy_digest).await? else {
        return Ok(None);
    };
    let services = load_services(tx, namespace, &policy).await?;
    if services.len() != policy.service_ids().len() {
        return Err(Error::Internal);
    }
    let services = services
        .into_iter()
        .map(|(id, service)| (id, service.record))
        .collect();
    Ok(Some(RoutedPolicy { policy, services }))
}

async fn count(
    tx: &mut Transaction<'_, Sqlite>,
    query: &'static str,
    namespace: &str,
) -> Result<i64> {
    sqlx::query_scalar(query)
        .bind(namespace)
        .fetch_one(&mut **tx)
        .await
        .map_err(internal)
}

impl Session {
    /// `service.routing.bind`: replay, policy and services, expected sequence,
    /// capacity, then the rows. `transport_code_digest` is that of the running
    /// build.
    pub async fn bind_routing_policy(
        &mut self,
        ctx: &Context,
        request: &RoutingBindRequest,
        transport_code_digest: &str,
        now_ms: i64,
    ) -> Result<RoutingBindResponse> {
        ctx.require(&[Role::Admin])?;
        let namespace = ctx.namespace();
        let first = sqlx::query(
            "SELECT binding_seq,policy_digest,request_sha256 FROM model_routing_bindings
              WHERE namespace=? AND bound_by=? AND request_key=?",
        )
        .bind(namespace)
        .bind(ctx.actor())
        .bind(&request.request_key)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(internal)?;
        if let Some(row) = first {
            let request_sha256: String = row.try_get("request_sha256").map_err(internal)?;
            if request_sha256 != request.request_sha256 {
                return Err(Error::Conflict("request_key_payload_mismatch".into()));
            }
            let policy_digest: String = row.try_get("policy_digest").map_err(internal)?;
            let policy = load_policy(&mut self.tx, namespace, &policy_digest)
                .await?
                .ok_or(Error::Internal)?;
            // Registrations never change, so this is the first result again.
            let services = load_services(&mut self.tx, namespace, &policy).await?;
            return Ok(RoutingBindResponse {
                binding_seq: row.try_get("binding_seq").map_err(internal)?,
                pricing_version: pricing_version(&policy, &services)?,
                policy_digest,
                replayed: true,
            });
        }

        let rejected =
            |rejection: evo_core::routing::PolicyRejection| Error::Invalid(rejection.to_string());
        let policy = RoutingPolicy::parse(&request.policy, namespace).map_err(rejected)?;
        let services = load_services(&mut self.tx, namespace, &policy).await?;
        let facts = services
            .iter()
            .map(|(id, service)| (id.clone(), service.facts.clone()))
            .collect();
        policy.check_services(&facts).map_err(rejected)?;
        if services
            .values()
            .any(|service| service.transport_code_digest != transport_code_digest)
        {
            return Err(Error::Conflict("routing_service_code_changed".into()));
        }

        let current: i64 = count(
            &mut self.tx,
            "SELECT COALESCE(MAX(binding_seq),0) FROM model_routing_bindings WHERE namespace=?",
            namespace,
        )
        .await?;
        if current != request.expected_current_binding_seq {
            return Err(Error::Conflict("routing_binding_conflict".into()));
        }

        let policy_digest = policy.digest()?;
        let new_policy = load_policy(&mut self.tx, namespace, &policy_digest)
            .await?
            .is_none();
        let bindings = count(
            &mut self.tx,
            "SELECT COUNT(*) FROM model_routing_bindings WHERE namespace=?",
            namespace,
        )
        .await?;
        let policies = count(
            &mut self.tx,
            "SELECT COUNT(*) FROM model_routing_policies WHERE namespace=?",
            namespace,
        )
        .await?;
        if bindings >= MAX_BINDINGS || (new_policy && policies >= MAX_POLICIES) {
            return Err(Error::Conflict("routing_capacity_exceeded".into()));
        }

        let pricing_version = pricing_version(&policy, &services)?;
        if new_policy {
            let body = serde_json::to_value(&policy).map_err(internal)?.to_string();
            sqlx::query(
                "INSERT INTO model_routing_policies
                 (namespace,policy_digest,policy_json,created_by,created_at_ms)
                 VALUES(?,?,?,?,?)",
            )
            .bind(namespace)
            .bind(&policy_digest)
            .bind(body)
            .bind(ctx.actor())
            .bind(now_ms)
            .execute(&mut *self.tx)
            .await
            .map_err(internal)?;
        }
        let binding_seq = current.checked_add(1).ok_or(Error::Internal)?;
        sqlx::query(
            "INSERT INTO model_routing_bindings
             (namespace,binding_seq,policy_digest,bound_by,bound_at_ms,request_key,request_sha256)
             VALUES(?,?,?,?,?,?,?)",
        )
        .bind(namespace)
        .bind(binding_seq)
        .bind(&policy_digest)
        .bind(ctx.actor())
        .bind(now_ms)
        .bind(&request.request_key)
        .bind(&request.request_sha256)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        self.audit(ctx, BIND_OPERATION, &policy_digest).await?;
        Ok(RoutingBindResponse {
            binding_seq,
            policy_digest,
            pricing_version,
            replayed: false,
        })
    }

    /// The latest binding of the caller's namespace. Having none is not an
    /// error. A retired service stays listed.
    pub async fn current_routing_binding(
        &mut self,
        ctx: &Context,
    ) -> Result<Option<RoutingBinding>> {
        let namespace = ctx.namespace();
        let Some(row) = sqlx::query(
            "SELECT binding_seq,policy_digest,bound_by,bound_at_ms FROM model_routing_bindings
              WHERE namespace=? ORDER BY binding_seq DESC LIMIT 1",
        )
        .bind(namespace)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(internal)?
        else {
            return Ok(None);
        };
        let policy_digest: String = row.try_get("policy_digest").map_err(internal)?;
        let RoutedPolicy { policy, services } =
            load_routed_policy(&mut self.tx, namespace, &policy_digest)
                .await?
                .ok_or(Error::Internal)?;
        Ok(Some(RoutingBinding {
            binding_seq: row.try_get("binding_seq").map_err(internal)?,
            bound_by: row.try_get("bound_by").map_err(internal)?,
            bound_at_ms: row.try_get("bound_at_ms").map_err(internal)?,
            services,
            policy_digest,
            policy,
        }))
    }

    /// A stored policy of the caller's namespace with its registrations, bound
    /// now or earlier. Retired services stay listed.
    pub async fn routing_policy_with_services(
        &mut self,
        ctx: &Context,
        policy_digest: &str,
    ) -> Result<Option<RoutedPolicy>> {
        load_routed_policy(&mut self.tx, ctx.namespace(), policy_digest).await
    }

    /// A stored policy of the caller's namespace.
    pub async fn routing_policy(
        &mut self,
        ctx: &Context,
        policy_digest: &str,
    ) -> Result<Option<RoutingPolicy>> {
        load_policy(&mut self.tx, ctx.namespace(), policy_digest).await
    }

    /// The state of a service of the caller's namespace. In the transaction of
    /// a later write it cannot go stale unnoticed: that write fails once
    /// another connection has committed since this read (WAL).
    pub async fn service_state(&mut self, ctx: &Context, service_id: &str) -> Result<ServiceState> {
        let service = load_service(&mut self.tx, ctx.namespace(), service_id).await?;
        Ok(match service {
            None => ServiceState::Unregistered,
            Some(service) if service.record.retired => ServiceState::Retired,
            Some(_) => ServiceState::Active,
        })
    }

    /// Looks up the exact registration row written by this caller's
    /// `(service_id, revision, request_key, request_sha256)` and verifies its
    /// stored digests without checking the current build (plan2:AM-38).
    pub async fn registration_by_request_key(
        &mut self,
        ctx: &Context,
        service_id: &str,
        revision: i64,
        request_key: &str,
        request_sha256: &str,
    ) -> Result<Option<ServiceRegistration>> {
        let found: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM model_service_registrations
              WHERE namespace=? AND service_id=? AND revision=?
                AND registered_by=? AND request_key=? AND request_sha256=?)",
        )
        .bind(ctx.namespace())
        .bind(service_id)
        .bind(revision)
        .bind(ctx.actor())
        .bind(request_key)
        .bind(request_sha256)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(internal)?;
        if !found {
            return Ok(None);
        }
        let loaded = load_service(&mut self.tx, ctx.namespace(), service_id)
            .await?
            .ok_or(Error::Internal)?;
        Ok(Some(loaded.record))
    }

    /// Writes revision 1 of a service. The caller has validated the request
    /// and built `registration_json`; an id is never reused, even once retired.
    #[allow(clippy::too_many_arguments)] // one argument per stored column
    pub async fn insert_service_registration(
        &mut self,
        ctx: &Context,
        service_id: &str,
        registration_json: &str,
        registration_digest: &str,
        request_key: &str,
        request_sha256: &str,
        now_ms: i64,
    ) -> Result<()> {
        ctx.require(&[Role::Admin])?;
        let namespace = ctx.namespace();
        if check_registration(namespace, registration_json, registration_digest)
            .is_none_or(|stored| stored.service_id != service_id)
        {
            return Err(Error::Invalid("invalid_input".into()));
        }
        self.check_service_admissible(ctx, service_id).await?;
        self.require_unused_registration_key(ctx, request_key)
            .await?;
        sqlx::query(
            "INSERT INTO model_service_registrations
             (namespace,service_id,revision,state,registration_json,registration_digest,
              registered_by,registered_at_ms,request_key,request_sha256)
             VALUES(?,?,1,'active',?,?,?,?,?,?)",
        )
        .bind(namespace)
        .bind(service_id)
        .bind(registration_json)
        .bind(registration_digest)
        .bind(ctx.actor())
        .bind(now_ms)
        .bind(request_key)
        .bind(request_sha256)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        self.audit(ctx, REGISTER_OPERATION, service_id).await
    }

    /// Refuses an id already used, even by a retired service, then a full
    /// namespace. Writes nothing.
    pub async fn check_service_admissible(
        &mut self,
        ctx: &Context,
        service_id: &str,
    ) -> Result<()> {
        let namespace = ctx.namespace();
        if load_service(&mut self.tx, namespace, service_id)
            .await?
            .is_some()
        {
            return Err(Error::Conflict("service_already_registered".into()));
        }
        let active = count(
            &mut self.tx,
            "SELECT COUNT(*) FROM model_service_registrations AS a
              WHERE a.namespace=? AND a.revision=1 AND NOT EXISTS(
                SELECT 1 FROM model_service_registrations AS r
                 WHERE r.namespace=a.namespace AND r.service_id=a.service_id AND r.revision=2)",
            namespace,
        )
        .await?;
        if active >= MAX_ACTIVE_SERVICES {
            return Err(Error::Conflict("routing_capacity_exceeded".into()));
        }
        Ok(())
    }

    /// Writes revision 2, which repeats the registered body and digest. No
    /// capacity limit applies.
    pub async fn retire_service_registration(
        &mut self,
        ctx: &Context,
        service_id: &str,
        request_key: &str,
        request_sha256: &str,
        now_ms: i64,
    ) -> Result<()> {
        ctx.require(&[Role::Admin])?;
        let service = load_service(&mut self.tx, ctx.namespace(), service_id)
            .await?
            .ok_or(Error::NotFound)?;
        if service.record.retired {
            return Err(Error::Conflict("service_already_retired".into()));
        }
        self.require_unused_registration_key(ctx, request_key)
            .await?;
        sqlx::query(
            "INSERT INTO model_service_registrations
             (namespace,service_id,revision,state,registration_json,registration_digest,
              registered_by,registered_at_ms,request_key,request_sha256)
             VALUES(?,?,2,'retired',?,?,?,?,?,?)",
        )
        .bind(ctx.namespace())
        .bind(service_id)
        .bind(&service.record.registration_json)
        .bind(&service.record.registration_digest)
        .bind(ctx.actor())
        .bind(now_ms)
        .bind(request_key)
        .bind(request_sha256)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        self.audit(ctx, REGISTER_OPERATION, service_id).await
    }

    /// An actor's request key names one registration row. Replaying a request
    /// is the calling job's business, so a second use is a different request.
    async fn require_unused_registration_key(
        &mut self,
        ctx: &Context,
        request_key: &str,
    ) -> Result<()> {
        let used: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM model_service_registrations
              WHERE namespace=? AND registered_by=? AND request_key=?)",
        )
        .bind(ctx.namespace())
        .bind(ctx.actor())
        .bind(request_key)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(internal)?;
        if used {
            return Err(Error::Conflict("request_key_payload_mismatch".into()));
        }
        Ok(())
    }
}
