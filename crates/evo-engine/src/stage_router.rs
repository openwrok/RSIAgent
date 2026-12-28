//! One broker per model stage, each bound to the service that the routing policy
//! names for it (plan2:AM-49, plan2:D-70, plan2:RV-136).
//!
//! All slots charge one root budget at one price version. A request reaches the
//! slot of its own stage unchanged: a stage without a service is refused before
//! anything is reserved, and no failure is retried or moved to another service.
use crate::broker::{
    BrokerConfig, BudgetPortBinding, ManagementOptimizationModelPort, PersistentModelBroker,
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
use evo_core::{Error, Result};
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
    pub max_cost_micros: i64,
    pub lease_seconds: i64,
}

#[derive(Deserialize)]
struct Price {
    input_micros_per_mtok: u64,
    output_micros_per_mtok: u64,
}

type Slot = Option<Arc<PersistentModelBroker<RoutedServiceTransport>>>;

pub struct StageBrokerRouter {
    reflection: Slot,
    merge: Slot,
    ranking: Slot,
    consolidation: Slot,
    /// Not a model stage: the development evaluator reserves for itself.
    development_execution: Option<Arc<RoutedServiceTransport>>,
    stage_models: BTreeMap<ModelStage, (String, String)>,
    routing_model_digest: String,
    routing_policy_digest: String,
    pricing_version: String,
}

impl std::fmt::Debug for StageBrokerRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StageBrokerRouter")
            .field("routing_policy_digest", &self.routing_policy_digest)
            .field("routing_model_digest", &self.routing_model_digest)
            .field("pricing_version", &self.pricing_version)
            .field("development_execution", &self.development_execution)
            .finish_non_exhaustive()
    }
}

impl StageBrokerRouter {
    /// Builds every slot the policy routes. One service that must not send
    /// refuses the whole router.
    pub fn new(
        store: Store,
        namespace: &str,
        policy: &RoutingPolicy,
        registrations: &BTreeMap<String, ServiceRegistration>,
        account: StageBrokerAccount,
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
        let transport = |stage| -> Result<Option<RoutedServiceTransport>> {
            let StageRoute::Service { service_id } = policy.route(stage) else {
                return Ok(None);
            };
            let registration = registrations.get(service_id).ok_or(Error::NotFound)?;
            RoutedServiceTransport::new(
                namespace,
                registration,
                policy.sampling_profile(),
                &pricing_version,
            )
            .map(Some)
        };
        let slot = |stage| -> Result<Slot> {
            let Some(transport) = transport(stage)? else {
                return Ok(None);
            };
            let config = BrokerConfig {
                billing_scope: account.billing_scope.clone(),
                actor: account.actor.clone(),
                currency: CURRENCY.into(),
                pricing_version: pricing_version.clone(),
                max_cost_micros: account.max_cost_micros,
                lease_seconds: account.lease_seconds,
            };
            PersistentModelBroker::new(store.clone(), transport, config)
                .map(|broker| Some(Arc::new(broker)))
        };
        let reflection = slot(RoutingStage::Reflection)?;
        let merge = slot(RoutingStage::Merge)?;
        let ranking = slot(RoutingStage::Ranking)?;
        let consolidation = slot(RoutingStage::Consolidation)?;
        let development_execution = transport(RoutingStage::DevelopmentExecution)?.map(Arc::new);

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
            reflection,
            merge,
            ranking,
            consolidation,
            development_execution,
            stage_models,
            routing_model_digest: model_digest(policy, &models)?,
            routing_policy_digest: policy.digest()?,
            pricing_version,
        })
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

    pub fn has_ranking(&self) -> bool {
        self.ranking.is_some()
    }

    pub fn development_transport(&self) -> Option<&Arc<RoutedServiceTransport>> {
        self.development_execution.as_ref()
    }

    fn slot(&self, stage: ModelStage) -> &Slot {
        match stage {
            ModelStage::ReflectFailure | ModelStage::ReflectSuccess => &self.reflection,
            ModelStage::Merge => &self.merge,
            ModelStage::Rank => &self.ranking,
            ModelStage::Consolidate => &self.consolidation,
        }
    }

    /// The root every slot charges, read through the reflection slot.
    pub(crate) async fn budget_binding(&self, namespace: &str) -> Result<BudgetPortBinding> {
        match &self.reflection {
            Some(broker) => broker.budget_binding(namespace).await,
            None => Err(Error::Conflict("optimization_backend_unconfigured".into())),
        }
    }

    /// Every slot behind the job's own claim.
    pub(crate) fn for_management(
        &self,
        claim: Arc<ManagementOptimizationClaim>,
    ) -> ManagementStageBrokerPort {
        let port = |slot: &Slot| {
            slot.as_ref()
                .map(|broker| broker.for_management(claim.clone()))
        };
        ManagementStageBrokerPort {
            reflection: port(&self.reflection),
            merge: port(&self.merge),
            ranking: port(&self.ranking),
            consolidation: port(&self.consolidation),
        }
    }
}

type ManagementSlot = Option<ManagementOptimizationModelPort<RoutedServiceTransport>>;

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
            Some(port) => port.dispatch_compiler_bound(bound).await,
            None => Ok(no_service(bound.request.request_id.clone())),
        }
    }

    async fn dispatch_compiler_bound_with_development_control(
        &self,
        bound: ReadBoundModelRequest,
        selector: Option<DevelopmentControlSelector>,
    ) -> Result<ModelResponse> {
        match self.slot(bound.request.stage) {
            Some(port) => {
                port.dispatch_compiler_bound_with_development_control(bound, selector)
                    .await
            }
            None => Ok(no_service(bound.request.request_id.clone())),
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
            Some(broker) => broker.dispatch(request).await,
            None => Ok(no_service(request.request_id)),
        }
    }

    async fn dispatch_bound(&self, bound: BoundModelRequest) -> Result<ModelResponse> {
        match self.slot(bound.request.stage) {
            Some(broker) => broker.dispatch_bound(bound).await,
            None => Ok(no_service(bound.request.request_id)),
        }
    }

    async fn dispatch_compiler_bound(&self, bound: ReadBoundModelRequest) -> Result<ModelResponse> {
        match self.slot(bound.request.stage) {
            Some(broker) => broker.dispatch_compiler_bound(bound).await,
            None => Ok(no_service(bound.request.request_id.clone())),
        }
    }

    async fn dispatch_compiler_bound_with_development_control(
        &self,
        bound: ReadBoundModelRequest,
        selector: Option<DevelopmentControlSelector>,
    ) -> Result<ModelResponse> {
        match self.slot(bound.request.stage) {
            Some(broker) => {
                broker
                    .dispatch_compiler_bound_with_development_control(bound, selector)
                    .await
            }
            None => Ok(no_service(bound.request.request_id.clone())),
        }
    }
}
