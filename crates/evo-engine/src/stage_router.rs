//! One broker per model stage, each bound to the service that the routing policy
//! names for it (plan2:AM-49, plan2:D-70, plan2:RV-136).
//!
//! All slots charge one root budget at one price version. A request reaches the
//! slot of its own stage unchanged: a stage without a service is refused before
//! anything is reserved, and no failure is retried or moved to another service.
use crate::broker::{
    BudgetPortBinding, LiveCapConfig, ManagementOptimizationModelPort, PersistentModelBroker,
    StepSourceRegistration, release_retired_reservation, retired_service_refusal,
};
use crate::dispatch::ManagementOptimizationClaim;
use crate::model::{
    BoundModelRequest, DevelopmentControlSelector, ModelPort, ModelRejectionKind, ModelResponse,
    ReadBoundModelRequest, RejectedDispatch,
};
use crate::routed_transport::RoutedServiceTransport;
use crate::service_registration::verify_stored_registration;
use async_trait::async_trait;
use evo_core::model_protocol::{ModelProtocolId, routed_sampling_digest_v1};
use evo_core::optimization::{ModelRequest, ModelStage};
use evo_core::routing::{
    RoutingPolicy, RoutingStage, ServicePrice, StageRoute, model_digest, price_set_version,
};
use evo_core::{Context, Error, Result, Role};
use evo_storage::Store;
use evo_storage::routing::ServiceRegistration;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::Arc;

const CURRENCY: &str = "USD";

/// What the brokers of all slots share besides the price version, which follows
/// from the policy.
#[derive(Debug, Clone)]
pub struct StageBrokerAccount {
    pub billing_scope: String,
    pub actor: String,
    pub lease_seconds: i64,
}

#[derive(Deserialize)]
struct Price {
    input_micros_per_mtok: u64,
    output_micros_per_mtok: u64,
}

/// What the policy's route of one stage became.
enum Slot<T = Arc<PersistentModelBroker<RoutedServiceTransport>>> {
    Unrouted,
    /// The routed service is retired: nothing was built to send to it, and the
    /// stage stays routed (plan2:RV-133).
    Retired,
    Ready(T),
}

impl<T> Slot<T> {
    fn map<U>(&self, ready: impl FnOnce(&T) -> U) -> Slot<U> {
        match self {
            Self::Unrouted => Slot::Unrouted,
            Self::Retired => Slot::Retired,
            Self::Ready(value) => Slot::Ready(ready(value)),
        }
    }

    /// The answer of a slot that has no port.
    fn refusal(&self, request_id: &str) -> ModelResponse {
        match self {
            Self::Retired => retired_service_refusal(request_id.into()),
            Self::Unrouted | Self::Ready(_) => no_service(request_id.into()),
        }
    }
}

pub struct StageBrokerRouter {
    store: Store,
    billing_scope: String,
    actor: String,
    reflection: Slot,
    merge: Slot,
    ranking: Slot,
    consolidation: Slot,
    /// Not a model stage: the development evaluator reserves for itself.
    development_execution: Slot<Arc<RoutedServiceTransport>>,
    stage_models: BTreeMap<ModelStage, (String, String)>,
    routing_model_digest: String,
    routing_policy_digest: String,
    pricing_version: String,
    step_registration: StepSourceRegistration,
}

impl std::fmt::Debug for StageBrokerRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StageBrokerRouter")
            .field("routing_policy_digest", &self.routing_policy_digest)
            .field("routing_model_digest", &self.routing_model_digest)
            .field("pricing_version", &self.pricing_version)
            .field(
                "development_execution",
                &self.development_transport().ok().flatten(),
            )
            .finish_non_exhaustive()
    }
}

impl StageBrokerRouter {
    /// Checks stored registrations and active routed services against this
    /// build's transport code digest without needing a billing scope
    /// (plan2:H2-09). Returns `Err(Conflict("routing_service_code_changed"))`
    /// if any non-retired routed service was registered under another build.
    pub(crate) fn verify_policy_for_build(
        namespace: &str,
        policy: &RoutingPolicy,
        registrations: &BTreeMap<String, ServiceRegistration>,
    ) -> Result<()> {
        for (id, registration) in registrations {
            let stored = verify_stored_registration(namespace, registration)?.0;
            if &stored.service_id != id {
                return Err(Error::Invalid("routing_service_invalid".into()));
            }
        }
        let mut prices = BTreeMap::new();
        for id in policy.service_ids() {
            let registration = registrations.get(id).ok_or(Error::NotFound)?;
            let stored = verify_stored_registration(namespace, registration)?.0;
            let price: Price = serde_json::from_value(stored.price).map_err(|_| Error::Internal)?;
            prices.insert(
                id.to_owned(),
                ServicePrice {
                    input_micros_per_mtok: price.input_micros_per_mtok,
                    output_micros_per_mtok: price.output_micros_per_mtok,
                },
            );
        }
        let pricing_version = price_set_version(policy, &prices)?;
        for stage in [
            RoutingStage::Reflection,
            RoutingStage::Merge,
            RoutingStage::Ranking,
            RoutingStage::Consolidation,
            RoutingStage::DevelopmentExecution,
        ] {
            let StageRoute::Service { service_id } = policy.route(stage) else {
                continue;
            };
            let registration = registrations.get(service_id).ok_or(Error::NotFound)?;
            if registration.retired {
                continue;
            }
            let _ = RoutedServiceTransport::new(
                namespace,
                registration,
                policy.sampling_profile(),
                &pricing_version,
            )?;
        }
        Ok(())
    }

    /// Builds every slot the policy routes. One service that must not send
    /// refuses the whole router; a retired one only leaves its slot retired.
    pub fn new(
        store: Store,
        namespace: &str,
        policy: &RoutingPolicy,
        registrations: &BTreeMap<String, ServiceRegistration>,
        account: StageBrokerAccount,
    ) -> Result<Self> {
        Self::build(store, namespace, policy, registrations, account, None)
    }

    /// Builds a `rsia serve` router that re-verifies the live formal-host count
    /// and formal Worker actor identity before every paid call (plan2:H2-09).
    pub(crate) fn new_for_serve(
        store: Store,
        namespace: &str,
        policy: &RoutingPolicy,
        registrations: &BTreeMap<String, ServiceRegistration>,
        account: StageBrokerAccount,
        serve_actor_policy: crate::dispatch::ServeActorPolicy,
    ) -> Result<Self> {
        Self::build(
            store,
            namespace,
            policy,
            registrations,
            account,
            Some(serve_actor_policy),
        )
    }

    fn build(
        store: Store,
        namespace: &str,
        policy: &RoutingPolicy,
        registrations: &BTreeMap<String, ServiceRegistration>,
        account: StageBrokerAccount,
        serve_actor_policy: Option<crate::dispatch::ServeActorPolicy>,
    ) -> Result<Self> {
        // The whole table, routed or not: no entry may stand under another id.
        for (id, registration) in registrations {
            let stored = verify_stored_registration(namespace, registration)?.0;
            if &stored.service_id != id {
                return Err(Error::Invalid("routing_service_invalid".into()));
            }
        }
        let mut prices = BTreeMap::new();
        let mut models = BTreeMap::new();
        for id in policy.service_ids() {
            let registration = registrations.get(id).ok_or(Error::NotFound)?;
            let stored = verify_stored_registration(namespace, registration)?.0;
            let price: Price = serde_json::from_value(stored.price).map_err(|_| Error::Internal)?;
            prices.insert(
                id.to_owned(),
                ServicePrice {
                    input_micros_per_mtok: price.input_micros_per_mtok,
                    output_micros_per_mtok: price.output_micros_per_mtok,
                },
            );
            models.insert(id.to_owned(), stored.model_digest);
        }
        let pricing_version = price_set_version(policy, &prices)?;
        let transport = |stage| -> Result<Slot<RoutedServiceTransport>> {
            let StageRoute::Service { service_id } = policy.route(stage) else {
                return Ok(Slot::Unrouted);
            };
            let registration = registrations.get(service_id).ok_or(Error::NotFound)?;
            if registration.retired {
                return Ok(Slot::Retired);
            }
            RoutedServiceTransport::new(
                namespace,
                registration,
                policy.sampling_profile(),
                &pricing_version,
            )
            .map(Slot::Ready)
        };
        let slot = |stage| -> Result<Slot> {
            let transport = match transport(stage)? {
                Slot::Unrouted => return Ok(Slot::Unrouted),
                Slot::Retired => return Ok(Slot::Retired),
                Slot::Ready(transport) => transport,
            };
            let config = LiveCapConfig {
                billing_scope: account.billing_scope.clone(),
                actor: account.actor.clone(),
                currency: CURRENCY.into(),
                pricing_version: pricing_version.clone(),
                lease_seconds: account.lease_seconds,
            };
            let mut broker =
                PersistentModelBroker::with_live_cap(store.clone(), transport, config)?;
            if let Some(policy) = &serve_actor_policy {
                broker = broker.with_serve_actor_policy(policy.clone());
            }
            Ok(Slot::Ready(Arc::new(broker)))
        };
        let reflection = slot(RoutingStage::Reflection)?;
        let merge = slot(RoutingStage::Merge)?;
        let ranking = slot(RoutingStage::Ranking)?;
        let consolidation = slot(RoutingStage::Consolidation)?;
        let development_execution = match transport(RoutingStage::DevelopmentExecution)? {
            Slot::Unrouted => Slot::Unrouted,
            Slot::Retired => Slot::Retired,
            Slot::Ready(transport) => Slot::Ready(Arc::new(transport)),
        };

        let sampling = routed_sampling_digest_v1(
            ModelProtocolId::ChatCompletionsNonstreamV1,
            policy.sampling_profile(),
        )?;
        let mut stage_models = BTreeMap::new();
        for (stage, route) in [
            (ModelStage::ReflectFailure, RoutingStage::Reflection),
            (ModelStage::ReflectSuccess, RoutingStage::Reflection),
            (ModelStage::Merge, RoutingStage::Merge),
            (ModelStage::Rank, RoutingStage::Ranking),
            (ModelStage::Consolidate, RoutingStage::Consolidation),
        ] {
            if let StageRoute::Service { service_id } = policy.route(route) {
                let model = models.get(service_id).ok_or(Error::Internal)?;
                stage_models.insert(stage, (model.clone(), sampling.clone()));
            }
        }
        Ok(Self {
            store,
            billing_scope: account.billing_scope,
            actor: account.actor,
            reflection,
            merge,
            ranking,
            consolidation,
            development_execution,
            stage_models,
            routing_model_digest: model_digest(policy, &models)?,
            routing_policy_digest: policy.digest()?,
            pricing_version,
            step_registration: StepSourceRegistration::Legacy,
        })
    }

    pub fn with_step_source_registration(mut self, registration: StepSourceRegistration) -> Self {
        self.step_registration = registration;
        self
    }

    /// The service model and sampling digests that a request of each configured
    /// stage has to be frozen with.
    pub fn stage_models(&self) -> &BTreeMap<ModelStage, (String, String)> {
        &self.stage_models
    }

    pub fn routing_model_digest(&self) -> &str {
        &self.routing_model_digest
    }

    pub fn routing_policy_digest(&self) -> &str {
        &self.routing_policy_digest
    }

    pub fn pricing_version(&self) -> &str {
        &self.pricing_version
    }

    /// Whether the policy routes ranking, to a retired service included: a
    /// retirement never turns ranking off silently.
    pub fn has_ranking(&self) -> bool {
        !matches!(self.ranking, Slot::Unrouted)
    }

    /// Whether the service of `stage` was retired when the router was built.
    pub(crate) fn is_retired(&self, stage: ModelStage) -> bool {
        matches!(self.slot(stage), Slot::Retired)
    }

    /// The transport of the development slot: `None` when the policy does not
    /// route it, an error when its service is retired.
    pub fn development_transport(&self) -> Result<Option<&Arc<RoutedServiceTransport>>> {
        match &self.development_execution {
            Slot::Unrouted => Ok(None),
            Slot::Retired => Err(Error::Conflict("routing_service_retired".into())),
            Slot::Ready(transport) => Ok(Some(transport)),
        }
    }

    fn slot(&self, stage: ModelStage) -> &Slot {
        match stage {
            ModelStage::ReflectFailure | ModelStage::ReflectSuccess => &self.reflection,
            ModelStage::Merge => &self.merge,
            ModelStage::Rank => &self.ranking,
            ModelStage::Consolidate => &self.consolidation,
        }
    }

    /// The answer of a slot without a broker. A retired one first releases what
    /// was reserved on its service and never sent.
    async fn refuse(&self, slot: &Slot, request: &ModelRequest) -> Result<ModelResponse> {
        if matches!(slot, Slot::Retired) {
            let ctx = Context::new(&request.namespace, self.actor.clone(), Role::Host)?;
            release_retired_reservation(&self.store, &ctx, &self.billing_scope, request).await?;
        }
        Ok(slot.refusal(&request.request_id))
    }

    /// The root every slot charges, read through the reflection slot.
    pub(crate) async fn budget_binding(&self, namespace: &str) -> Result<BudgetPortBinding> {
        match &self.reflection {
            Slot::Ready(broker) => broker.budget_binding(namespace).await,
            Slot::Unrouted | Slot::Retired => {
                Err(Error::Conflict("optimization_backend_unconfigured".into()))
            }
        }
    }

    /// Every slot behind the job's own claim.
    pub(crate) fn for_management_with_step_registration(
        &self,
        claim: Arc<ManagementOptimizationClaim>,
        step_registration: StepSourceRegistration,
    ) -> ManagementStageBrokerPort {
        let port = |slot: &Slot| {
            slot.map(|broker| {
                broker
                    .for_management_with_step_registration(claim.clone(), step_registration.clone())
            })
        };
        ManagementStageBrokerPort {
            reflection: port(&self.reflection),
            merge: port(&self.merge),
            ranking: port(&self.ranking),
            consolidation: port(&self.consolidation),
        }
    }
}

type ManagementSlot = Slot<ManagementOptimizationModelPort<RoutedServiceTransport>>;

pub(crate) struct ManagementStageBrokerPort {
    reflection: ManagementSlot,
    merge: ManagementSlot,
    ranking: ManagementSlot,
    consolidation: ManagementSlot,
}

impl ManagementStageBrokerPort {
    fn slot(&self, stage: ModelStage) -> &ManagementSlot {
        match stage {
            ModelStage::ReflectFailure | ModelStage::ReflectSuccess => &self.reflection,
            ModelStage::Merge => &self.merge,
            ModelStage::Rank => &self.ranking,
            ModelStage::Consolidate => &self.consolidation,
        }
    }
}

#[async_trait]
impl ModelPort for ManagementStageBrokerPort {
    async fn dispatch(&self, _request: ModelRequest) -> Result<ModelResponse> {
        Err(Error::Forbidden)
    }

    async fn dispatch_compiler_bound(&self, bound: ReadBoundModelRequest) -> Result<ModelResponse> {
        match self.slot(bound.request.stage) {
            Slot::Ready(port) => port.dispatch_compiler_bound(bound).await,
            other => Ok(other.refusal(&bound.request.request_id)),
        }
    }

    async fn dispatch_compiler_bound_with_development_control(
        &self,
        bound: ReadBoundModelRequest,
        selector: Option<DevelopmentControlSelector>,
    ) -> Result<ModelResponse> {
        match self.slot(bound.request.stage) {
            Slot::Ready(port) => {
                port.dispatch_compiler_bound_with_development_control(bound, selector)
                    .await
            }
            other => Ok(other.refusal(&bound.request.request_id)),
        }
    }
}

/// The answer for a stage without a service, as a disabled transport gives it.
fn no_service(request_id: String) -> ModelResponse {
    ModelResponse::Rejected {
        request_id,
        kind: ModelRejectionKind::Unauthorized,
        reason: "model transport is disabled".into(),
        dispatch: RejectedDispatch::NotDispatched,
    }
}

#[async_trait]
impl ModelPort for StageBrokerRouter {
    async fn dispatch(&self, request: ModelRequest) -> Result<ModelResponse> {
        match self.slot(request.stage) {
            Slot::Ready(broker) => {
                broker
                    .dispatch_with_step_registration(request, &self.step_registration)
                    .await
            }
            other => self.refuse(other, &request).await,
        }
    }

    async fn dispatch_bound(&self, bound: BoundModelRequest) -> Result<ModelResponse> {
        self.dispatch_compiler_bound(ReadBoundModelRequest::from_legacy(bound)?)
            .await
    }

    async fn dispatch_compiler_bound(&self, bound: ReadBoundModelRequest) -> Result<ModelResponse> {
        match self.slot(bound.request.stage) {
            Slot::Ready(broker) => {
                broker
                    .dispatch_management_bound_with_step_registration(
                        bound,
                        None,
                        None,
                        &self.step_registration,
                    )
                    .await
            }
            other => self.refuse(other, &bound.request).await,
        }
    }

    async fn dispatch_compiler_bound_with_development_control(
        &self,
        bound: ReadBoundModelRequest,
        selector: Option<DevelopmentControlSelector>,
    ) -> Result<ModelResponse> {
        match self.slot(bound.request.stage) {
            Slot::Ready(broker) => {
                broker
                    .dispatch_management_bound_with_step_registration(
                        bound,
                        None,
                        selector.as_ref(),
                        &self.step_registration,
                    )
                    .await
            }
            other => self.refuse(other, &bound.request).await,
        }
    }
}
