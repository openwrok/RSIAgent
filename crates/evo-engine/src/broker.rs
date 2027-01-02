//! Persistent budget gate around the shared model port.
//!
//! No provider protocol or endpoint is implemented here. External calls require
//! a separately authorized `ModelTransport`; the default transport is disabled.

use crate::model::{
    DevelopmentControlSelector, ModelExecutionProvenance, ModelExecutionReceipt, ModelPort,
    ModelRejectionKind, ModelResponse, RejectedDispatch,
};
use async_trait::async_trait;
use evo_core::optimization::{ModelRequest, ModelStage};
use evo_core::{
    Context, Error, Result, Role, canonical_fingerprint, fingerprint, hash, identifier, text,
};
use evo_storage::budget::{
    BudgetArtifact, BudgetCallFence, BudgetCallRecord, BudgetCallRefence, BudgetCallReservation,
    BudgetCallState, BudgetDispatchDecision, BudgetExecutionProvenance, BudgetPreDispatchRefusal,
    BudgetStage, E05TicketWitness, ModelCallSettlementEvidence, RootBudgetRecord,
    StagePerCallLimit, StagePlanAttribution, StagePlanControlSelector, StagePlanRefusal,
    UsageCharge,
};
use evo_storage::routing::ServiceState;
use evo_storage::{Session, Store};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const MODEL_REQUEST_ARTIFACT_SCHEMA: &str = "rsia.model_request.artifact.v1";
const MODEL_TRANSPORT_ARTIFACT_SCHEMA: &str = "rsia.model_transport.artifact.v1";
const MODEL_RESPONSE_ARTIFACT_SCHEMA: &str = "rsia.model_response.artifact.v1";
const PRE_DISPATCH_REASON_PREFIX: &str = "broker_pre_dispatch_v1.";
/// The reason of the refusal of a new reservation for a retired service: the
/// prefix above and `routing_service_retired`. The engine's own words, which the
/// optimization step matches exactly and its journal keeps.
const RETIRED_SERVICE_REASON: &str = "broker_pre_dispatch_v1.routing_service_retired";
/// The close a bound replay records for a settled call whose execution close was
/// lost between its settlement commit and its close commit.
const BOUND_RECOVERY_CLOSE_REASON: &str = "recovered_bound_response";
/// The close recorded once the transport future has returned without a settled cost:
/// its execution has ended, though what it cost is left to reconciliation.
const TRANSPORT_RETURNED_CLOSE_REASON: &str = "transport_returned_usage_unknown";

const BOUND_REQUEST_ARTIFACT_SCHEMA: &str = "rsia.bound_model_request.v1";
const REDACTED_ARTIFACT_SCHEMA: &str = "rsia.redacted.v1";

/// Only the registered five-field redaction can carry a former request identity.
/// Reading through Value would hide repeated fields in historical bodies.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RedactedRequestIdentity {
    schema_version: String,
    state: String,
    reason: String,
    original_schema: String,
    original_digest: String,
}

fn redacted_request_identity(artifact: &BudgetArtifact) -> Option<RedactedRequestIdentity> {
    if artifact.schema_version != REDACTED_ARTIFACT_SCHEMA
        || hash(artifact.body.as_bytes()) != artifact.digest
    {
        return None;
    }
    let identity: RedactedRequestIdentity = serde_json::from_str(&artifact.body).ok()?;
    if identity.schema_version != REDACTED_ARTIFACT_SCHEMA
        || identity.state != "source_revoked"
        || identity.reason.chars().count() > 512
        || !matches!(
            identity.reason.as_str(),
            "source_revoked" | "budget_sources_unverifiable" | "e16_source_unavailable"
        )
        || identifier(&identity.original_schema).is_err()
        || !is_sha256(&identity.original_digest)
        || canonical_fingerprint(&identity).ok()? != artifact.digest
    {
        return None;
    }
    Some(identity)
}

/// A redaction retains a qualified request identity, never its original content.
fn same_request_artifact(stored: &BudgetArtifact, current: &BudgetArtifact) -> Result<bool> {
    if stored.schema_version == REDACTED_ARTIFACT_SCHEMA {
        Ok(redacted_request_identity(stored).is_some_and(|identity| {
            identity.original_schema == current.schema_version
                && identity.original_digest == current.digest
        }))
    } else {
        Ok(fingerprint(stored)? == fingerprint(current)?)
    }
}

#[derive(Debug, Clone)]
pub struct BrokerConfig {
    pub billing_scope: String,
    pub actor: String,
    pub currency: String,
    pub pricing_version: String,
    pub max_cost_micros: i64,
    pub lease_seconds: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetPortBinding {
    pub billing_scope: String,
    pub root_budget_id: String,
}

/// What a broker of a routed stage is built from: it has no cap of its own,
/// each new reservation reads the one in force (plan2:AM-49).
pub(crate) struct LiveCapConfig {
    pub billing_scope: String,
    pub actor: String,
    pub currency: String,
    pub pricing_version: String,
    pub lease_seconds: i64,
}

/// Where the amount of a new reservation comes from.
#[derive(Debug, Clone, Copy)]
enum PerCallCap {
    Fixed(i64),
    Live,
}

#[derive(Clone)]
struct BrokerSettings {
    billing_scope: String,
    actor: String,
    currency: String,
    pricing_version: String,
    cap: PerCallCap,
    lease_seconds: i64,
}

impl BrokerSettings {
    fn validate_identity(&self) -> Result<()> {
        identifier(&self.billing_scope)?;
        identifier(&self.actor)?;
        identifier(&self.currency)?;
        identifier(&self.pricing_version)
    }
}

impl From<BrokerConfig> for BrokerSettings {
    fn from(config: BrokerConfig) -> Self {
        Self {
            billing_scope: config.billing_scope,
            actor: config.actor,
            currency: config.currency,
            pricing_version: config.pricing_version,
            cap: PerCallCap::Fixed(config.max_cost_micros),
            lease_seconds: config.lease_seconds,
        }
    }
}

impl BrokerConfig {
    fn validate(&self) -> Result<()> {
        BrokerSettings::from(self.clone()).validate_identity()?;
        if self.max_cost_micros <= 0 || self.lease_seconds <= 0 {
            return Err(Error::Invalid(
                "broker cost cap and lease duration must be positive".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportCompletion {
    pub response_id: String,
    pub provider_request_id: String,
    pub usage_record_id: String,
    pub actual_model_digest: String,
    pub output: String,
    pub actual_cost_micros: i64,
    pub currency: String,
    pub pricing_version: String,
}

impl TransportCompletion {
    fn validate(&self) -> Result<()> {
        identifier(&self.response_id)?;
        identifier(&self.provider_request_id)?;
        identifier(&self.usage_record_id)?;
        identifier(&self.actual_model_digest)?;
        text(&self.output, "model output", 256 * 1024)?;
        identifier(&self.currency)?;
        identifier(&self.pricing_version)?;
        if self.actual_cost_micros < 0 {
            return Err(Error::Invalid(
                "actual model cost must be nonnegative".into(),
            ));
        }
        Ok(())
    }

    fn validate_accounting(&self) -> Result<()> {
        identifier(&self.provider_request_id)?;
        identifier(&self.usage_record_id)?;
        identifier(&self.currency)?;
        identifier(&self.pricing_version)?;
        if self.actual_cost_micros < 0 {
            return Err(Error::Invalid(
                "actual model cost must be nonnegative".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct InvalidTransportMetadata<'a> {
    schema_version: &'static str,
    provider_request_id: &'a str,
    usage_record_id: &'a str,
    actual_cost_micros: i64,
    currency: &'a str,
    pricing_version: &'a str,
    response_id_bytes: usize,
    response_id_digest: String,
    actual_model_value_bytes: usize,
    actual_model_value_digest: String,
    output_bytes: usize,
    output_digest: String,
    validation_error: String,
}

#[async_trait]
pub trait ModelTransport: Send + Sync {
    fn formal_capability(&self) -> Option<crate::formal_authority::FormalTransportCapability> {
        None
    }
    /// `None` means no external or fixture dispatch is authorized.
    fn provenance(&self) -> Option<ModelExecutionProvenance>;
    /// The digest of the only model this transport serves (plan2:AM-49).
    /// `None` leaves the model of a request unjudged before the reservation.
    fn served_model_digest(&self) -> Option<&str> {
        None
    }
    /// The registered service this transport sends to (plan2:AM-49). `None`
    /// names no registration, and none is judged.
    fn service_id(&self) -> Option<&str> {
        None
    }
    /// The most a send of `request` can cost here, in micros. `None`: this
    /// transport prices nothing ahead of a send. An error: there is no bound,
    /// and no amount covers it.
    fn worst_case_micros(&self, _request: &ModelRequest) -> Option<Result<i64>> {
        None
    }
    /// Whether the unbound [`ModelPort::dispatch`] may reach this transport.
    /// That entry re-resolves no source authorization and claims no job.
    fn serves_unbound_dispatch(&self) -> bool {
        true
    }

    async fn execute(
        &self,
        request: &ModelRequest,
        dispatch_id: &str,
    ) -> Result<TransportCompletion>;

    /// Existing fixture transports cannot mint a formal external capture by
    /// returning ExternalProvider from provenance(). Only the registered
    /// production transport can construct the private completion capability.
    async fn execute_formal(
        &self,
        _request: &crate::model::FormalTaskRequest,
        _dispatch_id: &str,
    ) -> Result<crate::formal_authority::CapturedFormalCompletion> {
        Err(Error::Forbidden)
    }
}

#[derive(Debug, Default)]
pub struct DisabledModelTransport;

#[async_trait]
impl ModelTransport for DisabledModelTransport {
    fn provenance(&self) -> Option<ModelExecutionProvenance> {
        None
    }

    async fn execute(
        &self,
        _request: &ModelRequest,
        _dispatch_id: &str,
    ) -> Result<TransportCompletion> {
        Err(Error::Forbidden)
    }
}

/// Server-side source registration policy enforced inside the broker's
/// reservation transaction (plan2:D-123, plan2:LC-06a).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum StepSourceRegistration {
    /// Legacy callers without a step control: registers `request.source_closure`
    /// directly. If `development_control` names a persisted
    /// `DevelopmentStepControlV1`, reservation is refused with `Error::Conflict`
    /// and zero writes (base controls and absent records remain allowed).
    #[default]
    Legacy,
    /// `optimization.step` (v2) or non-improver `exploration.step`: requires a
    /// valid persisted `DevelopmentStepControlV1` and registers exact
    /// `step.source_ids` without modifying the model request, `input_digest`,
    /// or `cache_key_digest`.
    RequiredStepControl {
        step_control_id: String,
        required_parent_sources: Vec<String>,
    },
    /// A step whose frozen decision is `Stop`: any reservation attempt is
    /// refused as corrupt (`Error::Conflict`) with zero writes and zero calls.
    StopDecisionForbidden,
    /// An improver-world step: reads run dependencies from the persisted
    /// `ExplorationWorldV1` inside the reservation transaction, requires exact
    /// equality with `request.source_closure`, verifies liveness, and registers
    /// them.
    ImproverWorld { world_id: String },
}

#[derive(Debug)]
enum ReservationSourcesOutcome {
    Sources(Vec<String>),
    RevokedRefusal,
}

async fn resolve_reservation_sources_in_session(
    session: &mut Session,
    ctx: &Context,
    registration: &StepSourceRegistration,
    request: &ModelRequest,
    bound: Option<&crate::model::ReadBoundModelRequest>,
    development_control: Option<&DevelopmentControlSelector>,
) -> Result<ReservationSourcesOutcome> {
    let mut request_sources: Vec<String> = request
        .source_closure
        .iter()
        .map(|source| source.id.clone())
        .collect();
    request_sources.sort();
    request_sources.dedup();
    let binding_closure_runs = bound
        .map(crate::model::ReadBoundModelRequest::binding_closure_run_ids)
        .unwrap_or_default();

    match registration {
        StepSourceRegistration::StopDecisionForbidden => Err(Error::Conflict(
            "stop_decision_reservation_forbidden".into(),
        )),
        StepSourceRegistration::RequiredStepControl {
            step_control_id,
            required_parent_sources,
        } => {
            if let Some(selector) = development_control
                && selector.id != *step_control_id
            {
                return Err(Error::Conflict("step_control_selector_mismatch".into()));
            }
            let resolved = match crate::step_control::load_required_step_control_in_session(
                session,
                ctx,
                step_control_id,
                crate::step_control::ControlReadMode::AccountingReadOnly,
            )
            .await
            {
                Ok(resolved) => resolved,
                Err(Error::Conflict(code)) if code == crate::step_control::SOURCE_REVOKED_CODE => {
                    return Ok(ReservationSourcesOutcome::RevokedRefusal);
                }
                Err(error) => return Err(error),
            };
            let step = resolved.step_control.ok_or(Error::Internal)?;
            let mut parent_sources = required_parent_sources.clone();
            if let Some(parent_id) = bound.and_then(|b| b.parent_authorization_id()) {
                let lineage_l =
                    crate::step_control::parent_source_set_l_in_session(session, ctx, parent_id)
                        .await?;
                parent_sources.extend(lineage_l);
            }
            parent_sources.sort();
            parent_sources.dedup();
            crate::step_control::check_step_source_containment(
                &step,
                &request_sources,
                &binding_closure_runs,
                &parent_sources,
            )?;
            match crate::step_control::require_step_sources_live_in_session(
                session,
                ctx,
                &step.source_ids,
            )
            .await
            {
                Ok(()) => Ok(ReservationSourcesOutcome::Sources(step.source_ids)),
                Err(Error::Conflict(code)) if code == crate::step_control::SOURCE_REVOKED_CODE => {
                    Ok(ReservationSourcesOutcome::RevokedRefusal)
                }
                Err(error) => Err(error),
            }
        }
        StepSourceRegistration::ImproverWorld { world_id } => {
            let world_runs =
                crate::exploration::world_run_dependencies_in_session(session, ctx, world_id)
                    .await?;
            if request_sources != world_runs {
                return Err(Error::Conflict(
                    "improver_world_source_closure_mismatch".into(),
                ));
            }
            match crate::step_control::require_step_sources_live_in_session(
                session,
                ctx,
                &world_runs,
            )
            .await
            {
                Ok(()) => Ok(ReservationSourcesOutcome::Sources(world_runs)),
                Err(Error::Conflict(code)) if code == crate::step_control::SOURCE_REVOKED_CODE => {
                    Ok(ReservationSourcesOutcome::RevokedRefusal)
                }
                Err(error) => Err(error),
            }
        }
        StepSourceRegistration::Legacy => {
            if let Some(selector) = development_control {
                match crate::step_control::resolve_development_control_in_session(
                    session,
                    ctx,
                    &selector.id,
                    crate::step_control::ControlReadMode::AccountingReadOnly,
                )
                .await
                {
                    Ok(resolved) if resolved.step_control.is_some() => {
                        return Err(Error::Conflict(
                            "legacy_registration_refuses_step_control".into(),
                        ));
                    }
                    Ok(_) | Err(Error::NotFound) => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(ReservationSourcesOutcome::Sources(
                request
                    .source_closure
                    .iter()
                    .map(|source| source.id.clone())
                    .collect(),
            ))
        }
    }
}

pub struct PersistentModelBroker<T> {
    store: Store,
    transport: T,
    config: BrokerSettings,
    clock: Arc<dyn Fn() -> Result<i64> + Send + Sync>,
    step_registration: StepSourceRegistration,
    serve_actor_policy: Option<crate::dispatch::ServeActorPolicy>,
}

impl PersistentModelBroker<DisabledModelTransport> {
    pub fn disabled(store: Store, config: BrokerConfig) -> Result<Self> {
        Self::new(store, DisabledModelTransport, config)
    }
}

impl<T: ModelTransport> PersistentModelBroker<T> {
    pub fn new(store: Store, transport: T, config: BrokerConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            store,
            transport,
            config: config.into(),
            clock: Arc::new(evo_core::now),
            step_registration: StepSourceRegistration::Legacy,
            serve_actor_policy: None,
        })
    }

    pub fn with_step_source_registration(mut self, registration: StepSourceRegistration) -> Self {
        self.step_registration = registration;
        self
    }

    pub(crate) fn with_live_cap(store: Store, transport: T, config: LiveCapConfig) -> Result<Self> {
        let config = BrokerSettings {
            billing_scope: config.billing_scope,
            actor: config.actor,
            currency: config.currency,
            pricing_version: config.pricing_version,
            cap: PerCallCap::Live,
            lease_seconds: config.lease_seconds,
        };
        config.validate_identity()?;
        if config.lease_seconds <= 0 {
            return Err(Error::Invalid(
                "broker lease duration must be positive".into(),
            ));
        }
        Ok(Self {
            store,
            transport,
            config,
            clock: Arc::new(evo_core::now),
            step_registration: StepSourceRegistration::Legacy,
            serve_actor_policy: None,
        })
    }

    pub(crate) fn with_serve_actor_policy(
        mut self,
        policy: crate::dispatch::ServeActorPolicy,
    ) -> Self {
        self.serve_actor_policy = Some(policy);
        self
    }

    pub fn with_clock(
        store: Store,
        transport: T,
        config: BrokerConfig,
        clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            store,
            transport,
            config: config.into(),
            clock: Arc::new(move || Ok(clock())),
            step_registration: StepSourceRegistration::Legacy,
            serve_actor_policy: None,
        })
    }

    /// Returns the persistent billing root this trusted broker will use before
    /// Actual formal task path: reload P/B and the frozen member, reserve inside
    /// that Session, original start_execution fences again, perform network I/O
    /// without a transaction, then retain usage/output even when later gates fail.
    pub async fn dispatch_formal_task(
        &self,
        namespace: &str,
        request: crate::model::FormalTaskRequest,
    ) -> Result<crate::streaming_evaluator::ExecutionReceiptV2> {
        crate::optimization::refuse_job_group(&request.task.ticket_id)?;
        let ctx = self.broker_context(namespace)?;
        let capability = self.transport.formal_capability().ok_or(Error::Forbidden)?;
        let PerCallCap::Fixed(max_cost_micros) = self.config.cap else {
            return Err(Error::Forbidden);
        };
        let now = self.now()?;
        let call_id = format!(
            "formal-call-{}",
            &hash(request.task.request_digest.as_bytes())[..32]
        );
        let mut s = self.store.session().await?;
        request.validate()?;
        let ticket: crate::streaming_evaluator::ReadEvaluationTicket =
            crate::streaming_evaluator::need_record(
                &mut s,
                &ctx,
                crate::streaming_evaluator::TICKET_KIND,
                &request.task.ticket_id,
            )
            .await?;
        let control: crate::streaming_evaluator::ReadRegisteredEvaluationControl =
            crate::streaming_evaluator::need_record(
                &mut s,
                &ctx,
                crate::streaming_evaluator::CONTROL_KIND,
                &ticket.registration_id,
            )
            .await?;
        if ticket.executor_actor != ctx.actor()
            || crate::streaming_evaluator::is_stopping(ticket.lifecycle)
            || control.billing_scope != self.config.billing_scope
        {
            return Err(Error::Forbidden);
        }
        // Already-dispatched calls retain their original accounting/no-resend
        // path and reuse their already-registered source set without recomputing
        // `L`. New or still-undispatched reservations compute iterative `L`
        // before task verification so missing/corrupt ancestor lineage returns
        // `source_lineage_unreadable` with zero writes (plan2:D-113, plan2:D-124).
        let existing_call = s
            .budget_call(&ctx, &control.billing_scope, &call_id)
            .await?;
        let formal_sources = if existing_call
            .as_ref()
            .is_some_and(|call| call.state != BudgetCallState::Reserved)
            && let Some(registered) = s
                .registered_budget_call_sources(&ctx, &control.billing_scope, &call_id)
                .await?
        {
            registered
        } else {
            crate::boxed(|| {
                crate::formal_authority::compute_candidate_source_set_l(
                    &mut s,
                    &ctx,
                    &ticket.candidate_digest,
                    Some(&ticket.candidate_bundle_digest),
                    Some(&ticket.baseline_digest),
                )
            })
            .await
            .map_err(crate::formal_authority::map_source_lineage_error_to_engine_error)?
        };
        let (candidate, billing) =
            crate::formal_authority::verify_formal_task_in_session(&ctx, &mut s, &request).await?;
        capability
            .validate_in_session(&mut s, &ctx, &request)
            .await?;
        if billing != self.config.billing_scope {
            return Err(Error::Forbidden);
        }
        if existing_call
            .as_ref()
            .is_none_or(|call| call.state == BudgetCallState::Reserved)
        {
            capability.require_new_dispatch_sampling()?;
        }
        let token = hash(format!("{namespace}:{call_id}:{now}").as_bytes());
        let reservation = BudgetCallReservation {
            billing_scope: billing.clone(),
            call_id: call_id.clone(),
            dispatch_group_id: request.task.ticket_id.clone(),
            stage: BudgetStage::TaskExecution,
            actual_input_digest: request.task.request_digest.clone(),
            request_artifact: Some(BudgetArtifact::from_serializable(
                "rsia.formal_task_request.v1",
                &request,
            )?),
            max_cost_micros,
            lease_token: token,
            lease_until: now
                .checked_add(self.config.lease_seconds)
                .ok_or(Error::Budget)?,
            now,
        };
        // The actual formal task was verified in this Session above. Storage
        // still re-reads the persisted ticket before admitting TaskExecution on
        // a bound root; a stage label alone never bypasses the stage gate. The
        // digest is the canonical digest of that same persisted ticket envelope,
        // not the task view, so storage can bind the witness to the ticket body.
        let ticket_witness = StagePlanAttribution::E05Ticket(E05TicketWitness {
            ticket_kind: crate::streaming_evaluator::TICKET_KIND.into(),
            ticket_id: request.task.ticket_id.clone(),
            ticket_storage_id: crate::streaming_evaluator::storage_id(
                crate::streaming_evaluator::TICKET_KIND,
                &request.task.ticket_id,
            )?,
            ticket_digest: crate::formal_authority::stored_formal_ticket_digest(
                &mut s,
                &ctx,
                &request.task.ticket_id,
            )
            .await?,
        });
        let call = s
            .reserve_budget_call_with_stage_plan_typed(
                &ctx,
                &reservation,
                &formal_sources,
                &ticket_witness,
            )
            .await?
            .map_err(BudgetPreDispatchRefusal::into_reservation_error)?;
        s.commit().await?;
        let fence = BudgetCallFence {
            billing_scope: billing.clone(),
            call_id: call_id.clone(),
            actual_input_digest: request.task.request_digest.clone(),
            lease_token: call.lease_token.clone(),
            lease_epoch: call.lease_epoch,
            now,
        };
        let decision = crate::streaming_evaluator::IndependentEvaluationControl::start_execution(
            &ctx,
            &self.store,
            crate::streaming_evaluator::StartExecutionRequest {
                ticket_id: request.task.ticket_id.clone(),
                target_id: request.task.target_id.clone(),
                side: request.task.side,
                fence: fence.clone(),
            },
        )
        .await?;
        if !decision.new_dispatch {
            return Err(Error::Conflict(
                "formal call already dispatched; never auto-resend".into(),
            ));
        }
        let dispatch_id = decision.call.dispatch_id.ok_or(Error::Internal)?;
        let started = std::time::Instant::now();
        let captured = match async {
            let admitted = RegisteredDispatch {
                dispatch_id: dispatch_id.clone(),
                request_digest: fingerprint(&request)?,
                formal: true,
                consumed: std::sync::atomic::AtomicBool::new(false),
            };
            REGISTERED_DISPATCH
                .scope(
                    admitted,
                    self.transport.execute_formal(&request, &dispatch_id),
                )
                .await
        }
        .await
        {
            Ok(value) => value,
            Err(error) => {
                self.store
                    .mark_budget_call_uncertain(
                        &ctx,
                        &fence,
                        "formal_provider_or_capture_unresolved",
                    )
                    .await?;
                self.close_returned_execution(&ctx, &fence, &dispatch_id, self.now()?)
                    .await?;
                return Err(error);
            }
        };
        let (completion, capture, ledger_eligible) = captured.into_parts();
        if let Err(error) = completion.validate() {
            self.store
                .mark_budget_call_uncertain(&ctx, &fence, "formal_completion_invalid")
                .await?;
            self.close_returned_execution(&ctx, &fence, &dispatch_id, self.now()?)
                .await?;
            return Err(error);
        }
        if capture.dispatch_id != dispatch_id
            || capture.request_digest != request.task.request_digest
            || capture.output_digest != hash(completion.output.as_bytes())
            || capture.actual_model_digest != request.model_digest
        {
            self.store
                .mark_budget_call_uncertain(&ctx, &fence, "formal_capture_binding_mismatch")
                .await?;
            self.close_returned_execution(&ctx, &fence, &dispatch_id, self.now()?)
                .await?;
            return Err(Error::Conflict(
                "formal provider/application capture differs".into(),
            ));
        }
        let response = serde_json::json!({"schema_version":"rsia.formal_provider_response.v1",
            "request_digest":request.task.request_digest,"output":completion.output,
            "capture_id":capture.id,"capture_digest":fingerprint(&capture)?});
        let forced_block_reason =
            (!ledger_eligible).then(|| "formal_capture_exceeds_ledger_bound".to_string());
        let transport_artifact = if ledger_eligible {
            BudgetArtifact::from_serializable("rsia.actual_formal_provider_capture.v1", &capture)?
        } else {
            BudgetArtifact::from_serializable(
                "rsia.unusable_formal_provider_capture.v1",
                &serde_json::json!({
                "schema_version":"rsia.unusable_formal_provider_capture.v1", "id":capture.id,
                "capture_digest":fingerprint(&capture)?, "provider_response_digest":capture.provider_response_digest,
                "provider_response_bytes":capture.provider_response_utf8.len(),
                "reason":"formal_capture_exceeds_ledger_bound" }),
            )?
        };
        let blocked_response = BudgetArtifact::from_serializable(
            "rsia.blocked_formal_provider_response.v1",
            &serde_json::json!({
            "schema_version":"rsia.blocked_formal_provider_response.v1", "request_digest":request.task.request_digest,
            "output_digest":capture.output_digest, "capture_id":capture.id, "capture_digest":fingerprint(&capture)?,
            "reason":forced_block_reason.as_deref().unwrap_or("formal_response_not_usable") }),
        )?;
        let settled = self
            .store
            .settle_model_budget_call(
                &ctx,
                &BudgetCallFence {
                    now: self.now()?,
                    ..fence.clone()
                },
                &UsageCharge {
                    amount_micros: completion.actual_cost_micros,
                    currency: completion.currency.clone(),
                    pricing_version: completion.pricing_version.clone(),
                    provider_request_id: completion.provider_request_id.clone(),
                    usage_record_id: completion.usage_record_id.clone(),
                    output_digest: Some(capture.output_digest.clone()),
                },
                &ModelCallSettlementEvidence {
                    provenance: BudgetExecutionProvenance::ExternalProvider,
                    actual_model_digest: Some(completion.actual_model_digest.clone()),
                    transport_artifact,
                    usable_response: if ledger_eligible {
                        Some(BudgetArtifact::from_serializable(
                            "rsia.formal_provider_response.v1",
                            &response,
                        )?)
                    } else {
                        None
                    },
                    blocked_response,
                    forced_block_reason,
                },
            )
            .await?;
        self.store
            .close_budget_call_execution(
                &ctx,
                &billing,
                &call_id,
                &dispatch_id,
                "formal_provider_capture_persisted",
                self.now()?,
            )
            .await?;
        // Paid history is already durable. A revoke after the response cannot
        // erase it; failure below leaves it unavailable for new authority.
        if !settled.response_usable {
            return Err(Error::Forbidden);
        }
        let mut s = self.store.session().await?;
        crate::formal_authority::verify_formal_task_in_session(&ctx, &mut s, &request).await?;
        crate::formal_authority::persist_formal_capture(&mut s, &ctx, &candidate.id, &capture)
            .await?;
        s.commit().await?;
        crate::streaming_evaluator::IndependentEvaluationControl::record_execution_receipt(
            &ctx,
            &self.store,
            crate::streaming_evaluator::ExecutionReceiptRequest {
                receipt_id: format!("formal-execution-{}", &hash(dispatch_id.as_bytes())[..32]),
                ticket_id: request.task.ticket_id,
                target_id: request.task.target_id,
                side: request.task.side,
                request_digest: request.task.request_digest,
                output_artifact_id: format!(
                    "formal-output-{}",
                    &hash(dispatch_id.as_bytes())[..32]
                ),
                output_utf8: completion.output,
                budget_call_id: call_id,
                latency_micros: u64::try_from(started.elapsed().as_micros())
                    .map_err(|_| Error::Internal)?,
                issued_at_unix_seconds: self.now()?,
            },
        )
        .await
    }

    /// Returns the persistent billing root this trusted broker will use before
    /// any model dispatch. This is configuration/accounting identity only.
    pub async fn budget_binding(&self, namespace: &str) -> Result<BudgetPortBinding> {
        identifier(namespace)?;
        let root = self
            .store
            .root_budget(&self.broker_context(namespace)?, &self.config.billing_scope)
            .await?
            .ok_or(Error::Budget)?;
        Ok(BudgetPortBinding {
            billing_scope: self.config.billing_scope.clone(),
            root_budget_id: root.root_budget_id,
        })
    }

    pub async fn verify_receipt(
        &self,
        request: &ModelRequest,
        receipt: &ModelExecutionReceipt,
    ) -> Result<()> {
        request.validate()?;
        receipt.validate()?;
        let ctx = self.broker_context(&request.namespace)?;
        let root = self
            .store
            .root_budget(&ctx, &self.config.billing_scope)
            .await?
            .ok_or(Error::Budget)?;
        let call = self
            .store
            .budget_call(&ctx, &self.config.billing_scope, &receipt.call_id)
            .await?
            .ok_or(Error::NotFound)?;
        if root.root_budget_id != receipt.root_budget_id
            || call.call_id != request.request_id
            || call.actual_input_digest != request.cache_key_digest
            || !matches!(
                call.state,
                BudgetCallState::Finalized | BudgetCallState::Uncertain
            )
            || !call.execution_closed
            || call.dispatch_id.as_deref() != Some(receipt.dispatch_id.as_str())
            || call.provider_request_id.as_deref() != Some(receipt.provider_request_id.as_str())
            || call.usage_record_id.as_deref() != Some(receipt.usage_record_id.as_str())
            || call.output_digest.is_none()
            || call.execution_provenance != Some(storage_provenance(receipt.provenance))
            || call.response_artifact.is_none()
        {
            return Err(Error::Conflict(
                "model execution receipt does not match persistent broker facts".into(),
            ));
        }
        Ok(())
    }

    async fn verify_persisted_response(
        &self,
        request: &ModelRequest,
        response: &ModelResponse,
    ) -> Result<()> {
        let receipt = match response {
            ModelResponse::Completed {
                execution_receipt, ..
            } => Some(execution_receipt),
            ModelResponse::Rejected {
                dispatch: RejectedDispatch::Dispatched { receipt },
                ..
            } => Some(receipt),
            ModelResponse::Rejected {
                dispatch: RejectedDispatch::NotDispatched,
                ..
            }
            | ModelResponse::Uncertain { .. } => None,
        };
        if let Some(receipt) = receipt {
            self.verify_receipt(request, receipt).await?;
            if let ModelResponse::Completed {
                actual_model_digest,
                output_digest,
                ..
            } = response
            {
                let call = self
                    .store
                    .budget_call(
                        &self.broker_context(&request.namespace)?,
                        &self.config.billing_scope,
                        &receipt.call_id,
                    )
                    .await?
                    .ok_or(Error::NotFound)?;
                if call.actual_model_digest.as_deref() != Some(actual_model_digest.as_str())
                    || call.output_digest.as_deref() != Some(output_digest.as_str())
                    || call.state != BudgetCallState::Finalized
                    || call.response_usable != Some(true)
                {
                    return Err(Error::Conflict(
                        "persisted model response differs from charged execution facts".into(),
                    ));
                }
            } else if matches!(
                response,
                ModelResponse::Rejected {
                    dispatch: RejectedDispatch::Dispatched { .. },
                    ..
                }
            ) {
                let call = self
                    .store
                    .budget_call(
                        &self.broker_context(&request.namespace)?,
                        &self.config.billing_scope,
                        &receipt.call_id,
                    )
                    .await?
                    .ok_or(Error::NotFound)?;
                if call.response_usable != Some(false) {
                    return Err(Error::Conflict(
                        "blocked model response lacks a persistent dispatch block".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    fn broker_context(&self, namespace: &str) -> Result<Context> {
        Context::new(namespace, self.config.actor.clone(), Role::Host)
    }

    fn now(&self) -> Result<i64> {
        let now = (self.clock)()?;
        if now < 0 {
            return Err(Error::ClockRegressed);
        }
        Ok(now)
    }

    /// Closes a call's execution once its transport future has returned unsettled.
    /// The returned future is the evidence that the execution ended (plan §6.6); the
    /// close accepts a call a cancellation or a reconciliation reached first.
    async fn close_returned_execution(
        &self,
        ctx: &Context,
        fence: &BudgetCallFence,
        dispatch_id: &str,
        now: i64,
    ) -> Result<BudgetCallRecord> {
        self.store
            .close_budget_call_execution(
                ctx,
                &fence.billing_scope,
                &fence.call_id,
                dispatch_id,
                TRANSPORT_RETURNED_CLOSE_REASON,
                now,
            )
            .await
    }

    /// Judge the validated request's full source closure in one read-only
    /// snapshot. It decides only whether cached content may be returned: the
    /// recovery close is already recorded. Missing budget refs do not shrink
    /// that closure; billing and dispatched receipts remain facts.
    async fn ensure_cached_response_sources_live(&self, request: &ModelRequest) -> Result<()> {
        let ctx = self.broker_context(&request.namespace)?;
        let dependencies = request
            .source_closure
            .iter()
            .map(|source| ("run".to_string(), source.id.clone()))
            .collect::<Vec<_>>();
        let mut session = self.store.session().await?;
        for (kind, id) in &dependencies {
            if crate::revocation_gate::judge_dependency(&ctx, &mut session, kind, id)
                .await?
                .is_some()
            {
                return Err(Error::Conflict("model_response_source_unavailable".into()));
            }
        }
        if crate::revocation_gate::judge_upstream(&ctx, &mut session, &dependencies)
            .await?
            .is_some()
        {
            return Err(Error::Conflict("model_response_source_unavailable".into()));
        }
        session.commit().await
    }

    /// Records the close a settled call lost between its settlement commit and
    /// its close commit. A persisted response, usable, blocked or redacted, means
    /// the charge is booked and the execution has ended; the close states that
    /// accounting fact and changes no charge, usage, receipt or response column.
    /// An already closed call is not written.
    async fn close_recovered_execution(
        &self,
        request: &ModelRequest,
        call: &BudgetCallRecord,
    ) -> Result<()> {
        if call.execution_closed {
            return Ok(());
        }
        let dispatch_id = call.dispatch_id.as_deref().ok_or(Error::Internal)?;
        self.store
            .close_budget_call_execution(
                &self.broker_context(&request.namespace)?,
                &call.billing_scope,
                &call.call_id,
                dispatch_id,
                "recovered_persisted_model_response",
                self.now()?,
            )
            .await?;
        Ok(())
    }

    /// The bound path's recovery close, recorded by `dispatch_bound` before it
    /// opens its Session: the close is a Store write that takes the pool's single
    /// connection, and the Session's authority and source checks may refuse the
    /// replay, which must not leave a settled call holding its billing root.
    /// Only the same key closes: the stored input digest must equal this
    /// request's, and the stored bound artifact must match. A redaction instead
    /// requires both original_schema and original_digest to match this request
    /// artifact; any other reuse of the call id is left to the Session's check. The call
    /// must have been dispatched, still be open and hold a persisted response,
    /// the evidence that its execution ended; a call without one is not closed
    /// here. Like the legacy close it changes no charge, usage, receipt or
    /// response column, authorizes no content and no dispatch, and writes
    /// nothing for a call that is already closed.
    async fn close_settled_bound_execution(
        &self,
        ctx: &Context,
        request: &ModelRequest,
        artifact: &BudgetArtifact,
        now: i64,
    ) -> Result<()> {
        // A typed access refusal is not decided here: the Session's read refuses
        // such a replay exactly as before.
        let Ok(Some(call)) = self
            .store
            .budget_call_typed(ctx, &self.config.billing_scope, &request.request_id)
            .await?
        else {
            return Ok(());
        };
        if call.actual_input_digest != request.cache_key_digest
            || call.state == BudgetCallState::Reserved
            || call.response_artifact.is_none()
            || call.execution_closed
        {
            return Ok(());
        }
        let Some(stored) = call.request_artifact.as_ref() else {
            return Ok(());
        };
        // A redaction preserves the original body digest, never its content.
        // Both halves of the request identity must match before this one close.
        let same_request = same_request_artifact(stored, artifact)?;
        if !same_request {
            return Ok(());
        }
        let Some(dispatch_id) = call.dispatch_id.as_deref() else {
            return Ok(());
        };
        self.store
            .close_budget_call_execution(
                ctx,
                &call.billing_scope,
                &call.call_id,
                dispatch_id,
                BOUND_RECOVERY_CLOSE_REASON,
                now,
            )
            .await?;
        Ok(())
    }

    async fn existing_response(
        &self,
        request: &ModelRequest,
        root: &RootBudgetRecord,
        call: BudgetCallRecord,
    ) -> Result<ModelResponse> {
        if let Some(artifact) = call.response_artifact.clone() {
            // Close before any content decision (plan §11, §6.6): a refused or
            // redacted replay must not leave a settled call active on its root.
            self.close_recovered_execution(request, &call).await?;
            if artifact.schema_version == "rsia.redacted.v1" {
                if let (
                    Some(dispatch_id),
                    Some(provider_request_id),
                    Some(usage_record_id),
                    Some(provenance),
                ) = (
                    call.dispatch_id.clone(),
                    call.provider_request_id.clone(),
                    call.usage_record_id.clone(),
                    call.execution_provenance,
                ) {
                    return Ok(ModelResponse::Rejected {
                        request_id: request.request_id.clone(),
                        kind: ModelRejectionKind::CancelledAfterDispatch,
                        reason: "model response content was revoked and cannot be reused".into(),
                        dispatch: RejectedDispatch::Dispatched {
                            receipt: ModelExecutionReceipt {
                                call_id: call.call_id.clone(),
                                dispatch_id,
                                root_budget_id: root.root_budget_id.clone(),
                                provider_request_id,
                                usage_record_id,
                                provenance: engine_provenance(provenance),
                            },
                        },
                    });
                }
                return Ok(ModelResponse::Uncertain {
                    request_id: request.request_id.clone(),
                    dispatch_id: call.dispatch_id.clone().ok_or(Error::Internal)?,
                    root_budget_id: root.root_budget_id.clone(),
                    provider_request_id: call.provider_request_id,
                    usage_record_id: call.usage_record_id,
                });
            }
            let response: ModelResponse =
                serde_json::from_str(&artifact.body).map_err(|_| Error::Internal)?;
            response.validate_against(request)?;
            if matches!(response, ModelResponse::Completed { .. }) {
                self.ensure_cached_response_sources_live(request).await?;
            }
            self.verify_persisted_response(request, &response).await?;
            return Ok(response);
        }
        let dispatch_id = call.dispatch_id.clone().unwrap_or_default();
        match call.state {
            BudgetCallState::Dispatched | BudgetCallState::Uncertain => {
                Ok(ModelResponse::Uncertain {
                    request_id: request.request_id.clone(),
                    dispatch_id,
                    root_budget_id: root.root_budget_id.clone(),
                    provider_request_id: call.provider_request_id,
                    usage_record_id: call.usage_record_id,
                })
            }
            BudgetCallState::Finalized => Err(Error::Conflict(
                "finalized model call is missing its response artifact".into(),
            )),
            BudgetCallState::Released | BudgetCallState::Cancelled => {
                Ok(undispatched_terminal_response(request, &call))
            }
            BudgetCallState::Reserved => Err(Error::Internal),
        }
    }

    /// The refusal of a request frozen for a model the transport does not serve,
    /// answered as a released `configuration_mismatch` would be, before anything
    /// is reserved.
    fn unserved_model_refusal(&self, request: &ModelRequest) -> Option<ModelResponse> {
        let served = self.transport.served_model_digest()?;
        (served != request.model_digest)
            .then(|| configuration_mismatch_refusal(request.request_id.clone()))
    }

    /// The refusal of a new reservation whose service is not registered and
    /// active. Read in the Session that reserves, so a retirement committed
    /// after this read makes the reservation's write fail.
    async fn registration_refusal(
        &self,
        session: &mut Session,
        ctx: &Context,
        request: &ModelRequest,
    ) -> Result<Option<ModelResponse>> {
        if let Some(policy) = &self.serve_actor_policy
            && !crate::dispatch::verify_serve_actor_policy_in_session(session, ctx, policy).await?
        {
            return Ok(Some(configuration_mismatch_refusal(
                request.request_id.clone(),
            )));
        }
        let Some(service_id) = self.transport.service_id() else {
            return Ok(None);
        };
        Ok(match session.service_state(ctx, service_id).await? {
            ServiceState::Active => None,
            ServiceState::Retired => Some(retired_service_refusal(request.request_id.clone())),
            ServiceState::Unregistered => {
                Some(configuration_mismatch_refusal(request.request_id.clone()))
            }
        })
    }

    /// Why a reservation that was never dispatched must not be sent any more.
    /// Read in the Session that releases it, so that the answer and the release
    /// are one write.
    async fn unsent_refusal(
        &self,
        session: &mut Session,
        ctx: &Context,
        request: &ModelRequest,
        call: &BudgetCallRecord,
    ) -> Result<Option<&'static str>> {
        if call.state != BudgetCallState::Reserved || call.dispatch_id.is_some() {
            return Ok(None);
        }
        if let Some(policy) = &self.serve_actor_policy
            && !crate::dispatch::verify_serve_actor_policy_in_session(session, ctx, policy).await?
        {
            return Ok(Some("configuration_mismatch"));
        }
        if self.unserved_model_refusal(request).is_some() {
            return Ok(Some("configuration_mismatch"));
        }
        let registration = match self.transport.service_id() {
            None => None,
            Some(service_id) => match session.service_state(ctx, service_id).await? {
                ServiceState::Active => None,
                ServiceState::Retired => Some("routing_service_retired"),
                ServiceState::Unregistered => Some("configuration_mismatch"),
            },
        };
        Ok(registration.or_else(|| {
            self.below_worst_case(request, call.reserved_micros)
                .then_some("configuration_mismatch")
        }))
    }

    /// Whether `micros` does not cover the most this request can cost. Judged
    /// under a live cap only: a fixed amount is the one its owner configured.
    fn below_worst_case(&self, request: &ModelRequest, micros: i64) -> bool {
        matches!(self.config.cap, PerCallCap::Live)
            && self
                .transport
                .worst_case_micros(request)
                .is_some_and(|bound| !bound.is_ok_and(|bound| bound <= micros))
    }

    /// The amount a reservation of this call asks for (plan2:AM-49). Under a live
    /// cap a call on the ledger keeps what it holds, and a new one takes the
    /// root's cap as it stands in this Session, within the stage's own limit
    /// where a plan has one. A stage the plan leaves out is not judged here: the
    /// reservation refuses it. `None` means a new call has no root to take the
    /// cap from.
    async fn reservation_micros(
        &self,
        session: &mut Session,
        ctx: &Context,
        stage: BudgetStage,
        on_ledger: Option<&BudgetCallRecord>,
    ) -> Result<Option<i64>> {
        if let PerCallCap::Fixed(micros) = self.config.cap {
            return Ok(Some(micros));
        }
        if let Some(call) = on_ledger {
            return Ok(Some(call.reserved_micros));
        }
        let scope = &self.config.billing_scope;
        let Some(root) = session.root_budget(ctx, scope).await? else {
            return Ok(None);
        };
        let live = root.per_call_cap_micros;
        Ok(Some(
            match session.root_stage_per_call_limit(ctx, scope, stage).await? {
                StagePerCallLimit::Allocated(limit) if limit > 0 => limit.min(live),
                _ => live,
            },
        ))
    }

    /// Whether this still-undispatched call may no longer be sent under the cap
    /// in force. A live cap never judges a call that has left `Reserved`.
    fn exceeds_cap(&self, call: &BudgetCallRecord, micros: i64, root: &RootBudgetRecord) -> bool {
        micros > root.per_call_cap_micros
            && (matches!(self.config.cap, PerCallCap::Fixed(_))
                || call.state == BudgetCallState::Reserved)
    }

    async fn release_pre_dispatch(
        &self,
        mut session: Session,
        ctx: &Context,
        request: &ModelRequest,
        root: &RootBudgetRecord,
        fence: &BudgetCallFence,
        code: &str,
    ) -> Result<ModelResponse> {
        let released = session
            .release_undispatched_budget_call(
                ctx,
                fence,
                &format!("{PRE_DISPATCH_REASON_PREFIX}{code}"),
            )
            .await?;
        session.commit().await?;
        // Another valid release may already have won. Replay exactly its stored
        // reason instead of replacing it with this attempted release's diagnosis.
        self.existing_response(request, root, released).await
    }

    async fn begin_pre_dispatch(
        &self,
        mut session: Session,
        ctx: &Context,
        request: &ModelRequest,
        root: &RootBudgetRecord,
        fence: &BudgetCallFence,
    ) -> Result<std::result::Result<BudgetDispatchDecision, ModelResponse>> {
        match session.begin_budget_dispatch_typed(ctx, fence).await? {
            Ok(decision) => {
                session.commit().await?;
                Ok(Ok(decision))
            }
            Err(BudgetPreDispatchRefusal::SourceRevoked) => Ok(Err(pre_dispatch_refusal(
                request,
                &BudgetPreDispatchRefusal::SourceRevoked,
            ))),
            Err(refusal) if refusal.is_stage_plan() => {
                // The begin gate judged a still-undispatched reservation. Release
                // that reservation and write the one refusal event in the same
                // Session and commit; dropping the Session would only roll back
                // this transaction while a previously committed Reserved call
                // stayed reserved forever.
                self.release_stage_plan_refusal_in_session(
                    &mut session,
                    ctx,
                    fence,
                    model_stage_budget(request.stage),
                    &refusal,
                )
                .await?;
                session.commit().await?;
                Ok(Err(pre_dispatch_refusal(request, &refusal)))
            }
            Err(refusal) => Ok(Err(self
                .release_pre_dispatch(session, ctx, request, root, fence, refusal.code())
                .await?)),
        }
    }
}

#[async_trait]
impl<T: ModelTransport> ModelPort for PersistentModelBroker<T> {
    async fn dispatch(&self, request: ModelRequest) -> Result<ModelResponse> {
        self.dispatch_with_step_registration(request, &self.step_registration)
            .await
    }
    async fn dispatch_bound(
        &self,
        bound: crate::model::BoundModelRequest,
    ) -> Result<ModelResponse> {
        self.dispatch_compiler_bound(crate::model::ReadBoundModelRequest::from_legacy(bound)?)
            .await
    }
    async fn dispatch_compiler_bound(
        &self,
        bound: crate::model::ReadBoundModelRequest,
    ) -> Result<ModelResponse> {
        self.dispatch_management_bound_with_step_registration(
            bound,
            None,
            None,
            &self.step_registration,
        )
        .await
    }

    async fn dispatch_compiler_bound_with_development_control(
        &self,
        bound: crate::model::ReadBoundModelRequest,
        selector: Option<DevelopmentControlSelector>,
    ) -> Result<ModelResponse> {
        self.dispatch_management_bound_with_step_registration(
            bound,
            None,
            selector.as_ref(),
            &self.step_registration,
        )
        .await
    }
}

impl<T: ModelTransport> PersistentModelBroker<T> {
    pub(crate) async fn dispatch_with_step_registration(
        &self,
        request: ModelRequest,
        step_registration: &StepSourceRegistration,
    ) -> Result<ModelResponse> {
        // The legacy API is a diagnostic/fixture API. A registered external
        // capability must enter through dispatch_bound or dispatch_formal_task,
        // and so must a registered service outside this machine (plan2:AM-49).
        if self.transport.formal_capability().is_some() || !self.transport.serves_unbound_dispatch()
        {
            return Err(Error::Forbidden);
        }
        crate::optimization::refuse_job_group(&request.episode_id)?;
        if matches!(
            step_registration,
            StepSourceRegistration::StopDecisionForbidden
        ) {
            return Err(Error::Conflict(
                "stop_decision_reservation_forbidden".into(),
            ));
        }
        if let Err(error) = request.validate() {
            return Ok(ModelResponse::Rejected {
                request_id: request.request_id,
                kind: ModelRejectionKind::InvalidRequest,
                reason: error.to_string(),
                dispatch: RejectedDispatch::NotDispatched,
            });
        }
        let ctx = self.broker_context(&request.namespace)?;
        let existing = match self
            .store
            .budget_call_typed(&ctx, &self.config.billing_scope, &request.request_id)
            .await?
        {
            Ok(existing) => existing,
            Err(refusal) => return Ok(pre_dispatch_refusal(&request, &refusal)),
        };
        let recorded = existing.is_some();
        if let Some(existing) = existing {
            if existing.request_artifact.as_ref().is_some_and(|artifact| {
                matches!(
                    artifact.schema_version.as_str(),
                    BOUND_REQUEST_ARTIFACT_SCHEMA | crate::model::CURRENT_BOUND_MODEL_SCHEMA
                ) || (artifact.schema_version == REDACTED_ARTIFACT_SCHEMA
                    && redacted_request_identity(artifact).is_none_or(|identity| {
                        matches!(
                            identity.original_schema.as_str(),
                            BOUND_REQUEST_ARTIFACT_SCHEMA
                                | crate::model::CURRENT_BOUND_MODEL_SCHEMA
                        )
                    }))
            }) {
                return Err(Error::Forbidden);
            }
            if existing.actual_input_digest != request.cache_key_digest {
                return Ok(pre_dispatch_refusal(
                    &request,
                    &BudgetPreDispatchRefusal::CallIdReused,
                ));
            }
            if existing.state != BudgetCallState::Reserved {
                let root = self
                    .store
                    .root_budget(&ctx, &self.config.billing_scope)
                    .await?
                    .ok_or(Error::Budget)?;
                return self.existing_response(&request, &root, existing).await;
            }
        }
        let Some(provenance) = self.transport.provenance() else {
            return Ok(ModelResponse::Rejected {
                request_id: request.request_id,
                kind: ModelRejectionKind::Unauthorized,
                reason: "model transport is disabled".into(),
                dispatch: RejectedDispatch::NotDispatched,
            });
        };
        // A call already on the ledger is judged only once it is known to be
        // unsent: a dispatched one may be paid for.
        if !recorded && let Some(refusal) = self.unserved_model_refusal(&request) {
            return Ok(refusal);
        }
        let now = self.now()?;
        let lease_until = now
            .checked_add(self.config.lease_seconds)
            .ok_or_else(|| Error::Invalid("broker lease overflow".into()))?;
        let lease_token = hash(
            format!(
                "{}\n{}\n{}\n{}",
                self.config.actor,
                self.config.billing_scope,
                request.request_id,
                request.cache_key_digest
            )
            .as_bytes(),
        );
        let mut session = self.store.session().await?;
        let source_ids = match resolve_reservation_sources_in_session(
            &mut session,
            &ctx,
            step_registration,
            &request,
            None,
            None,
        )
        .await?
        {
            ReservationSourcesOutcome::Sources(ids) => ids,
            ReservationSourcesOutcome::RevokedRefusal => {
                return Ok(pre_dispatch_refusal(
                    &request,
                    &BudgetPreDispatchRefusal::SourceRevoked,
                ));
            }
        };
        // Asked again here: the call may have been reserved since the read above.
        let on_ledger = session
            .budget_call(&ctx, &self.config.billing_scope, &request.request_id)
            .await?;
        if !recorded
            && on_ledger.is_none()
            && let Some(refusal) = self
                .registration_refusal(&mut session, &ctx, &request)
                .await?
        {
            return Ok(refusal);
        }
        let stage = model_stage_budget(request.stage);
        let Some(max_cost_micros) = self
            .reservation_micros(&mut session, &ctx, stage, on_ledger.as_ref())
            .await?
        else {
            return Ok(pre_dispatch_refusal(
                &request,
                &BudgetPreDispatchRefusal::RootAuthorizationMissing,
            ));
        };
        let reservation = BudgetCallReservation {
            billing_scope: self.config.billing_scope.clone(),
            call_id: request.request_id.clone(),
            dispatch_group_id: request.episode_id.clone(),
            stage,
            actual_input_digest: request.cache_key_digest.clone(),
            request_artifact: Some(BudgetArtifact::from_serializable(
                MODEL_REQUEST_ARTIFACT_SCHEMA,
                &request,
            )?),
            max_cost_micros,
            lease_token,
            lease_until,
            now,
        };
        let mut call = match session
            .reserve_budget_call_with_sources_typed(&ctx, &reservation, &source_ids)
            .await?
        {
            Ok(call) => call,
            Err(refusal) => {
                // A routed stage is refused by its plan on the record, as
                // through the bound entry. A fixed-cap broker writes no event.
                if refusal.is_stage_plan() && matches!(self.config.cap, PerCallCap::Live) {
                    drop(session);
                    self.append_stage_plan_refusal(
                        &ctx,
                        &reservation.billing_scope,
                        reservation.stage,
                        &refusal,
                    )
                    .await?;
                }
                return Ok(pre_dispatch_refusal(&request, &refusal));
            }
        };
        // Judged once the reservation was admitted, so that the ledger's own
        // refusals come first. Dropping the Session leaves no row.
        if on_ledger.is_none() && self.below_worst_case(&request, max_cost_micros) {
            return Ok(configuration_mismatch_refusal(request.request_id));
        }
        if call.state == BudgetCallState::Reserved && now > call.lease_until {
            let roots = source_ids
                .iter()
                .map(|id| ("run".to_string(), id.clone()))
                .collect::<Vec<_>>();
            // Refencing is the one write between the reservation's gate and the
            // dispatch gate. Judge the full closure before it, on this connection.
            if !session.revocation_sources_live(&ctx, &roots).await? {
                return Ok(pre_dispatch_refusal(
                    &request,
                    &BudgetPreDispatchRefusal::SourceRevoked,
                ));
            }
            call = session
                .refence_reserved_budget_call(
                    &ctx,
                    &BudgetCallRefence {
                        billing_scope: call.billing_scope.clone(),
                        call_id: call.call_id.clone(),
                        expected_epoch: call.lease_epoch,
                        new_lease_token: reservation.lease_token.clone(),
                        new_lease_until: lease_until,
                        now,
                    },
                )
                .await?;
        }
        let fence = BudgetCallFence {
            billing_scope: call.billing_scope.clone(),
            call_id: call.call_id.clone(),
            actual_input_digest: call.actual_input_digest.clone(),
            lease_token: call.lease_token.clone(),
            lease_epoch: call.lease_epoch,
            now,
        };
        let root = session
            .root_budget(&ctx, &self.config.billing_scope)
            .await?
            .ok_or(Error::Budget)?;
        let unsent = self
            .unsent_refusal(&mut session, &ctx, &request, &call)
            .await?;
        if let Some(code) = unsent.or_else(|| {
            (root.currency != self.config.currency
                || root.pricing_version != self.config.pricing_version
                || self.exceeds_cap(&call, max_cost_micros, &root))
            .then_some("configuration_mismatch")
        }) {
            return self
                .release_pre_dispatch(session, &ctx, &request, &root, &fence, code)
                .await;
        }
        let decision = match self
            .begin_pre_dispatch(session, &ctx, &request, &root, &fence)
            .await?
        {
            Ok(decision) => decision,
            Err(response) => return Ok(response),
        };
        if !decision.new_dispatch {
            return self.existing_response(&request, &root, decision.call).await;
        }
        self.execute_committed_model(ctx, request, root, decision, fence, provenance)
            .await
    }
}

impl<T: ModelTransport> PersistentModelBroker<T> {
    /// Records the one refusal fact in a fresh Session after the reservation
    /// Session is dropped. It writes no group, call, amount or caller fact.
    async fn append_stage_plan_refusal(
        &self,
        ctx: &Context,
        billing_scope: &str,
        stage: BudgetStage,
        refusal: &BudgetPreDispatchRefusal,
    ) -> Result<()> {
        let BudgetPreDispatchRefusal::StagePlan { kind, .. } = refusal else {
            return Ok(());
        };
        let mut session = self.store.session().await?;
        session
            .append_stage_plan_refusal(
                ctx,
                &StagePlanRefusal {
                    billing_scope: billing_scope.into(),
                    stage,
                    kind: *kind,
                },
            )
            .await?;
        session.commit().await?;
        Ok(())
    }

    /// Releases this Session's still-undispatched reservation and appends
    /// exactly one `stage_plan_refused` event in that same Session. The caller
    /// owns the single commit. A dispatched or uncertain call is never refunded:
    /// the storage release itself refuses anything but `Reserved`.
    async fn release_stage_plan_refusal_in_session(
        &self,
        session: &mut Session,
        ctx: &Context,
        fence: &BudgetCallFence,
        stage: BudgetStage,
        refusal: &BudgetPreDispatchRefusal,
    ) -> Result<()> {
        let BudgetPreDispatchRefusal::StagePlan { kind, .. } = refusal else {
            return Ok(());
        };
        session
            .release_undispatched_budget_call(
                ctx,
                fence,
                &format!("{PRE_DISPATCH_REASON_PREFIX}{}", refusal.code()),
            )
            .await?;
        session
            .append_stage_plan_refusal(
                ctx,
                &StagePlanRefusal {
                    billing_scope: fence.billing_scope.clone(),
                    stage,
                    kind: *kind,
                },
            )
            .await?;
        Ok(())
    }

    pub(crate) async fn dispatch_management_bound_with_step_registration(
        &self,
        bound: crate::model::ReadBoundModelRequest,
        management: Option<&crate::dispatch::ManagementOptimizationClaim>,
        development_control: Option<&DevelopmentControlSelector>,
        step_registration: &StepSourceRegistration,
    ) -> Result<ModelResponse> {
        bound.validate()?;
        let request = bound.request.clone();
        if management.is_none() {
            crate::optimization::refuse_job_group(&request.episode_id)?;
        }
        if matches!(
            step_registration,
            StepSourceRegistration::StopDecisionForbidden
        ) {
            return Err(Error::Conflict(
                "stop_decision_reservation_forbidden".into(),
            ));
        }
        let ctx = self.broker_context(&request.namespace)?;
        let now = self.now()?;
        let lease_until = now
            .checked_add(self.config.lease_seconds)
            .ok_or(Error::Budget)?;
        let artifact = BudgetArtifact::from_serializable(bound.schema_version.clone(), &bound)?;
        // Accounting before content (plan §11, §6.6, E04): a same-key replay of a
        // settled call records its lost close before the checks below, which may
        // refuse it; their refusal and its return value are unchanged.
        crate::boxed(|| self.close_settled_bound_execution(&ctx, &request, &artifact, now)).await?;
        // A malformed redaction has no qualified request identity. Refuse that
        // read before content authority; a valid same-key paid replay was
        // already closed above. Typed access refusals retain their original
        // later priority, while database errors still propagate.
        if let Ok(Some(call)) = crate::boxed(|| {
            self.store
                .budget_call_typed(&ctx, &self.config.billing_scope, &request.request_id)
        })
        .await?
            && call.request_artifact.as_ref().is_some_and(|stored| {
                stored.schema_version == REDACTED_ARTIFACT_SCHEMA
                    && redacted_request_identity(stored).is_none()
            })
        {
            return Ok(pre_dispatch_refusal(
                &request,
                &BudgetPreDispatchRefusal::CallIdReused,
            ));
        }
        let mut session = crate::boxed(|| self.store.session()).await?;
        crate::boxed(|| bound.verify_current(&mut session, &ctx)).await?;
        if let Some(cap) = self.transport.formal_capability() {
            crate::boxed(|| cap.validate_optimizer_in_session(&mut session, &ctx, &bound)).await?;
        }
        let source_ids: Vec<_> = request
            .source_closure
            .iter()
            .map(|s| s.id.clone())
            .collect();
        crate::boxed(|| {
            crate::evidence::validate_stored_sources(
                &mut session,
                &ctx,
                &source_ids,
                request.revoke_watermark,
            )
        })
        .await?;
        let root = crate::boxed(|| session.root_budget(&ctx, &self.config.billing_scope))
            .await?
            .ok_or(Error::Budget)?;
        let recorded = crate::boxed(|| {
            session.budget_call(&ctx, &self.config.billing_scope, &request.request_id)
        })
        .await?;
        let unrecorded = recorded.is_none();
        if let Some(call) = &recorded {
            if call.actual_input_digest != request.cache_key_digest
                || call
                    .request_artifact
                    .as_ref()
                    .map(|stored| same_request_artifact(stored, &artifact))
                    .transpose()?
                    != Some(true)
            {
                return Ok(pre_dispatch_refusal(
                    &request,
                    &BudgetPreDispatchRefusal::CallIdReused,
                ));
            }
            if let Some(claim) = management {
                crate::boxed(|| claim.require_call(&mut session, call, &artifact)).await?;
            }
            if call.state != BudgetCallState::Reserved {
                let response = bound_existing_response(&request, &root, call)?;
                session.commit().await?;
                // A late persisted response remains an accounting fact. Closing
                // execution after this read cannot authorize another dispatch.
                // The close before the Session normally recorded it already; this
                // one still covers a call that changed between that read and this.
                if call.response_artifact.is_some() && !call.execution_closed {
                    self.store
                        .close_budget_call_execution(
                            &ctx,
                            &call.billing_scope,
                            &call.call_id,
                            call.dispatch_id.as_deref().ok_or(Error::Internal)?,
                            BOUND_RECOVERY_CLOSE_REASON,
                            now,
                        )
                        .await?;
                }
                return Ok(response);
            }
        }
        if let Some(capability) = self.transport.formal_capability() {
            capability.require_new_dispatch_sampling()?;
        }
        let Some(provenance) = self.transport.provenance() else {
            return Ok(ModelResponse::Rejected {
                request_id: request.request_id,
                kind: ModelRejectionKind::Unauthorized,
                reason: "model transport is disabled".into(),
                dispatch: RejectedDispatch::NotDispatched,
            });
        };
        let stage = model_stage_budget(request.stage);
        let max_cost_micros =
            crate::boxed(|| self.reservation_micros(&mut session, &ctx, stage, recorded.as_ref()))
                .await?
                .ok_or(Error::Budget)?;
        let reservation = BudgetCallReservation {
            billing_scope: self.config.billing_scope.clone(),
            call_id: request.request_id.clone(),
            dispatch_group_id: request.episode_id.clone(),
            stage,
            actual_input_digest: request.cache_key_digest.clone(),
            request_artifact: Some(artifact.clone()),
            max_cost_micros,
            lease_token: fingerprint(&(
                self.config.actor.as_str(),
                self.config.billing_scope.as_str(),
                &bound,
            ))?,
            lease_until,
            now,
        };
        if let Some(claim) = management
            && let Err(error) = crate::boxed(|| claim.admit_new(&mut session)).await
        {
            if let Some(response) = management_pre_commit_refusal(&request, &error) {
                return Ok(response);
            }
            return Err(error);
        }
        if unrecorded && let Some(refusal) = self.unserved_model_refusal(&request) {
            return Ok(refusal);
        }
        if unrecorded
            && let Some(refusal) =
                crate::boxed(|| self.registration_refusal(&mut session, &ctx, &request)).await?
        {
            return Ok(refusal);
        }
        let attribution = match development_control {
            Some(selector) => StagePlanAttribution::Control(StagePlanControlSelector {
                control_kind: selector.kind.clone(),
                namespace: selector.namespace.clone(),
                control_id: selector.id.clone(),
            }),
            None => StagePlanAttribution::Unattributed,
        };
        let registered_source_ids = match crate::boxed(|| {
            resolve_reservation_sources_in_session(
                &mut session,
                &ctx,
                step_registration,
                &request,
                Some(&bound),
                development_control,
            )
        })
        .await?
        {
            ReservationSourcesOutcome::Sources(ids) => ids,
            ReservationSourcesOutcome::RevokedRefusal => {
                return Ok(pre_dispatch_refusal(
                    &request,
                    &BudgetPreDispatchRefusal::SourceRevoked,
                ));
            }
        };
        let mut call = match crate::boxed(|| {
            session.reserve_budget_call_with_stage_plan_typed(
                &ctx,
                &reservation,
                &registered_source_ids,
                &attribution,
            )
        })
        .await?
        {
            Ok(call) => call,
            Err(refusal) => {
                if refusal.is_stage_plan() {
                    drop(session);
                    crate::boxed(|| {
                        self.append_stage_plan_refusal(
                            &ctx,
                            &reservation.billing_scope,
                            reservation.stage,
                            &refusal,
                        )
                    })
                    .await?;
                }
                return Ok(pre_dispatch_refusal(&request, &refusal));
            }
        };
        // As in `dispatch`: only a reservation that was admitted and would be
        // committed is judged, and dropping the Session leaves no row.
        if unrecorded && self.below_worst_case(&request, max_cost_micros) {
            return Ok(configuration_mismatch_refusal(request.request_id.clone()));
        }
        if call.state == BudgetCallState::Reserved && now > call.lease_until {
            call = session
                .refence_reserved_budget_call(
                    &ctx,
                    &BudgetCallRefence {
                        billing_scope: call.billing_scope.clone(),
                        call_id: call.call_id.clone(),
                        expected_epoch: call.lease_epoch,
                        new_lease_token: reservation.lease_token.clone(),
                        new_lease_until: lease_until,
                        now,
                    },
                )
                .await?;
        }
        let fence = BudgetCallFence {
            billing_scope: call.billing_scope.clone(),
            call_id: call.call_id.clone(),
            actual_input_digest: call.actual_input_digest.clone(),
            lease_token: call.lease_token.clone(),
            lease_epoch: call.lease_epoch,
            now,
        };
        let unsent =
            crate::boxed(|| self.unsent_refusal(&mut session, &ctx, &request, &call)).await?;
        let refusal = unsent.or_else(|| {
            (root.currency != self.config.currency
                || root.pricing_version != self.config.pricing_version
                || self.exceeds_cap(&call, max_cost_micros, &root))
            .then_some("configuration_mismatch")
        });
        let decision = if let Some(reason) = refusal {
            let released = session
                .release_undispatched_budget_call(
                    &ctx,
                    &fence,
                    &format!("{PRE_DISPATCH_REASON_PREFIX}{reason}"),
                )
                .await?;
            if let Some(claim) = management
                && let Err(error) = crate::boxed(|| {
                    claim.record_call(
                        &mut session,
                        ctx.actor(),
                        crate::dispatch::ManagementOptimizationCallSource::Model(&bound),
                        &released,
                        &root,
                        &artifact,
                    )
                })
                .await
            {
                if let Some(response) = management_pre_commit_refusal(&request, &error) {
                    return Ok(response);
                }
                return Err(error);
            }
            session.commit().await?;
            return Ok(undispatched_terminal_response(&request, &released));
        } else {
            match crate::boxed(|| session.begin_budget_dispatch_typed(&ctx, &fence)).await? {
                Ok(decision) => decision,
                Err(BudgetPreDispatchRefusal::SourceRevoked) => {
                    // Drop this session, including a reservation/refence made in
                    // it. A revoked refusal is not a cancellation or a refund.
                    return Ok(pre_dispatch_refusal(
                        &request,
                        &BudgetPreDispatchRefusal::SourceRevoked,
                    ));
                }
                Err(refusal) if refusal.is_stage_plan() => {
                    // The begin gate judged a still-undispatched reservation. This
                    // Session may hold a reservation made above or an existing
                    // committed Reserved call returned by the storage early path;
                    // both are released here, with exactly one refusal event, in
                    // this same commit. A dispatched or uncertain call never
                    // reaches this branch and is never refunded.
                    crate::boxed(|| {
                        self.release_stage_plan_refusal_in_session(
                            &mut session,
                            &ctx,
                            &fence,
                            call.stage,
                            &refusal,
                        )
                    })
                    .await?;
                    session.commit().await?;
                    return Ok(pre_dispatch_refusal(&request, &refusal));
                }
                Err(refusal) => {
                    let released = session
                        .release_undispatched_budget_call(
                            &ctx,
                            &fence,
                            &format!("{PRE_DISPATCH_REASON_PREFIX}{}", refusal.code()),
                        )
                        .await?;
                    if let Some(claim) = management
                        && let Err(error) = crate::boxed(|| {
                            claim.record_call(
                                &mut session,
                                ctx.actor(),
                                crate::dispatch::ManagementOptimizationCallSource::Model(&bound),
                                &released,
                                &root,
                                &artifact,
                            )
                        })
                        .await
                    {
                        if let Some(response) = management_pre_commit_refusal(&request, &error) {
                            return Ok(response);
                        }
                        return Err(error);
                    }
                    session.commit().await?;
                    return Ok(undispatched_terminal_response(&request, &released));
                }
            }
        };
        if let Some(claim) = management
            && let Err(error) = crate::boxed(|| {
                claim.record_call(
                    &mut session,
                    ctx.actor(),
                    crate::dispatch::ManagementOptimizationCallSource::Model(&bound),
                    &decision.call,
                    &root,
                    &artifact,
                )
            })
            .await
        {
            if let Some(response) = management_pre_commit_refusal(&request, &error) {
                return Ok(response);
            }
            return Err(error);
        }
        // This commit is the single authorization linearization point: profile,
        // P/B, complete request, sources, lease and dispatch fence are one snapshot.
        session.commit().await?;
        if !decision.new_dispatch {
            return bound_existing_response(&request, &root, &decision.call);
        }
        let response = crate::boxed(|| {
            self.execute_committed_model(
                ctx.clone(),
                request.clone(),
                root,
                decision,
                fence,
                provenance,
            )
        })
        .await?;
        let mut current = crate::boxed(|| self.store.session()).await?;
        if crate::boxed(|| bound.verify_current(&mut current, &ctx))
            .await
            .is_err()
        {
            if let ModelResponse::Completed {
                execution_receipt, ..
            } = response
            {
                return Ok(ModelResponse::Rejected {
                    request_id: request.request_id,
                    kind: ModelRejectionKind::CancelledAfterDispatch,
                    reason: "compiler authority changed after charged execution; receipt retained"
                        .into(),
                    dispatch: RejectedDispatch::Dispatched {
                        receipt: execution_receipt,
                    },
                });
            }
            return Ok(response);
        }
        current.commit().await?;
        Ok(response)
    }
}

/// The request does not fit what the transport may serve; nothing was sent.
fn configuration_mismatch_refusal(request_id: String) -> ModelResponse {
    ModelResponse::Rejected {
        request_id,
        kind: ModelRejectionKind::Unauthorized,
        reason: format!("{PRE_DISPATCH_REASON_PREFIX}configuration_mismatch"),
        dispatch: RejectedDispatch::NotDispatched,
    }
}

/// Releases what an interrupted owner reserved for `request` on a service that
/// has since been retired. A dispatched call is left to settle.
pub(crate) async fn release_retired_reservation(
    store: &Store,
    ctx: &Context,
    billing_scope: &str,
    request: &ModelRequest,
) -> Result<()> {
    let mut session = store.session().await?;
    let Some(call) = session
        .budget_call(ctx, billing_scope, &request.request_id)
        .await?
    else {
        return Ok(());
    };
    if call.state != BudgetCallState::Reserved
        || call.dispatch_id.is_some()
        || call.actual_input_digest != request.cache_key_digest
    {
        return Ok(());
    }
    let fence = BudgetCallFence {
        billing_scope: call.billing_scope,
        call_id: call.call_id,
        actual_input_digest: call.actual_input_digest,
        lease_token: call.lease_token,
        lease_epoch: call.lease_epoch,
        now: evo_core::now()?,
    };
    session
        .release_undispatched_budget_call(ctx, &fence, RETIRED_SERVICE_REASON)
        .await?;
    session.commit().await
}

pub(crate) fn retired_service_refusal(request_id: String) -> ModelResponse {
    ModelResponse::Rejected {
        request_id,
        kind: ModelRejectionKind::Unauthorized,
        reason: RETIRED_SERVICE_REASON.into(),
        dispatch: RejectedDispatch::NotDispatched,
    }
}

/// Only [`retired_service_refusal`] makes this combination: a provider's answer
/// is either uncertain, completed or a rejection after dispatch.
pub(crate) fn is_retired_service_refusal(response: &ModelResponse) -> bool {
    matches!(
        response,
        ModelResponse::Rejected {
            kind: ModelRejectionKind::Unauthorized,
            reason,
            dispatch: RejectedDispatch::NotDispatched,
            ..
        } if reason == RETIRED_SERVICE_REASON
    )
}

// Only before the authorization commit and transport I/O. This actual phase
// observation is preserved by the existing recovery journal, not a caller bool.
fn management_pre_commit_refusal(request: &ModelRequest, error: &Error) -> Option<ModelResponse> {
    match error {
        Error::Cancelled => {}
        Error::Conflict(reason) if reason == "management job lease fence changed" => {}
        _ => return None, // Clock/storage/source keep their original class.
    }
    Some(ModelResponse::Rejected {
        request_id: request.request_id.clone(),
        kind: ModelRejectionKind::CancelledBeforeDispatch,
        reason: "management_job_stopped".into(),
        dispatch: RejectedDispatch::NotDispatched,
    })
}

/// Only an actual management claim can construct this closed operation port.
/// Ordinary broker constructors and public ModelPort signatures are unchanged.
pub(crate) struct ManagementOptimizationModelPort<T> {
    broker: Arc<PersistentModelBroker<T>>,
    claim: Arc<crate::dispatch::ManagementOptimizationClaim>,
    step_registration: StepSourceRegistration,
}
impl<T: ModelTransport> PersistentModelBroker<T> {
    pub(crate) fn for_management_with_step_registration(
        self: &Arc<Self>,
        claim: Arc<crate::dispatch::ManagementOptimizationClaim>,
        step_registration: StepSourceRegistration,
    ) -> ManagementOptimizationModelPort<T> {
        ManagementOptimizationModelPort {
            broker: self.clone(),
            claim,
            step_registration,
        }
    }
}
#[async_trait]
impl<T: ModelTransport> ModelPort for ManagementOptimizationModelPort<T> {
    async fn dispatch(&self, _request: ModelRequest) -> Result<ModelResponse> {
        Err(Error::Forbidden)
    }
    async fn dispatch_compiler_bound(
        &self,
        bound: crate::model::ReadBoundModelRequest,
    ) -> Result<ModelResponse> {
        self.broker
            .dispatch_management_bound_with_step_registration(
                bound,
                Some(&self.claim),
                None,
                &self.step_registration,
            )
            .await
    }

    async fn dispatch_compiler_bound_with_development_control(
        &self,
        bound: crate::model::ReadBoundModelRequest,
        selector: Option<DevelopmentControlSelector>,
    ) -> Result<ModelResponse> {
        self.broker
            .dispatch_management_bound_with_step_registration(
                bound,
                Some(&self.claim),
                selector.as_ref(),
                &self.step_registration,
            )
            .await
    }
}

impl<T: ModelTransport> PersistentModelBroker<T> {
    async fn execute_committed_model(
        &self,
        ctx: Context,
        request: ModelRequest,
        root: RootBudgetRecord,
        decision: BudgetDispatchDecision,
        fence: BudgetCallFence,
        provenance: ModelExecutionProvenance,
    ) -> Result<ModelResponse> {
        let dispatch_id = decision.call.dispatch_id.clone().ok_or(Error::Internal)?;
        let completion = match async {
            let admitted = RegisteredDispatch {
                dispatch_id: dispatch_id.clone(),
                request_digest: fingerprint(&request)?,
                formal: false,
                consumed: std::sync::atomic::AtomicBool::new(false),
            };
            REGISTERED_DISPATCH
                .scope(admitted, self.transport.execute(&request, &dispatch_id))
                .await
        }
        .await
        {
            Ok(completion) => completion,
            Err(_) => {
                let failure_fence = BudgetCallFence {
                    now: self.now()?,
                    ..fence.clone()
                };
                let uncertain = self
                    .store
                    .mark_budget_call_uncertain(
                        &ctx,
                        &failure_fence,
                        "transport_failed_after_dispatch",
                    )
                    .await?;
                // The fence's clock reading is reused: a second read could fail after
                // the mark and leave the execution open.
                self.close_returned_execution(&ctx, &fence, &dispatch_id, failure_fence.now)
                    .await?;
                return Ok(ModelResponse::Uncertain {
                    request_id: request.request_id,
                    dispatch_id,
                    root_budget_id: root.root_budget_id,
                    provider_request_id: uncertain.provider_request_id,
                    usage_record_id: uncertain.usage_record_id,
                });
            }
        };
        if let Err(error) = completion.validate() {
            let failure_fence = BudgetCallFence {
                now: self.now()?,
                ..fence.clone()
            };
            if completion.validate_accounting().is_ok() {
                let output_digest = hash(completion.output.as_bytes());
                let receipt = ModelExecutionReceipt {
                    call_id: decision.call.call_id.clone(),
                    dispatch_id: dispatch_id.clone(),
                    root_budget_id: root.root_budget_id.clone(),
                    provider_request_id: completion.provider_request_id.clone(),
                    usage_record_id: completion.usage_record_id.clone(),
                    provenance,
                };
                receipt.validate()?;
                let blocked_response = ModelResponse::Rejected {
                    request_id: request.request_id.clone(),
                    kind: ModelRejectionKind::ProviderRejected,
                    reason: "provider completion was invalid; usage retained for reconciliation"
                        .into(),
                    dispatch: RejectedDispatch::Dispatched {
                        receipt: receipt.clone(),
                    },
                };
                blocked_response.validate_against(&request)?;
                let metadata = InvalidTransportMetadata {
                    schema_version: "rsia.invalid_model_transport_metadata.v1",
                    provider_request_id: &completion.provider_request_id,
                    usage_record_id: &completion.usage_record_id,
                    actual_cost_micros: completion.actual_cost_micros,
                    currency: &completion.currency,
                    pricing_version: &completion.pricing_version,
                    response_id_bytes: completion.response_id.len(),
                    response_id_digest: hash(completion.response_id.as_bytes()),
                    actual_model_value_bytes: completion.actual_model_digest.len(),
                    actual_model_value_digest: hash(completion.actual_model_digest.as_bytes()),
                    output_bytes: completion.output.len(),
                    output_digest: output_digest.clone(),
                    validation_error: error.to_string(),
                };
                let settlement = self
                    .store
                    .settle_model_budget_call(
                        &ctx,
                        &failure_fence,
                        &UsageCharge {
                            amount_micros: completion.actual_cost_micros,
                            currency: completion.currency.clone(),
                            pricing_version: completion.pricing_version.clone(),
                            provider_request_id: completion.provider_request_id.clone(),
                            usage_record_id: completion.usage_record_id.clone(),
                            output_digest: Some(output_digest),
                        },
                        &ModelCallSettlementEvidence {
                            provenance: storage_provenance(provenance),
                            actual_model_digest: is_sha256(&completion.actual_model_digest)
                                .then(|| completion.actual_model_digest.clone()),
                            transport_artifact: BudgetArtifact::from_serializable(
                                MODEL_TRANSPORT_ARTIFACT_SCHEMA,
                                &metadata,
                            )?,
                            usable_response: None,
                            blocked_response: BudgetArtifact::from_serializable(
                                MODEL_RESPONSE_ARTIFACT_SCHEMA,
                                &blocked_response,
                            )?,
                            forced_block_reason: Some("invalid_transport_completion".into()),
                        },
                    )
                    .await?;
                self.store
                    .close_budget_call_execution(
                        &ctx,
                        &settlement.call.billing_scope,
                        &settlement.call.call_id,
                        &dispatch_id,
                        "invalid_transport_completion_persisted",
                        self.now()?,
                    )
                    .await?;
                let response: ModelResponse =
                    serde_json::from_str(&settlement.response_artifact.body)
                        .map_err(|_| Error::Internal)?;
                response.validate_against(&request)?;
                self.verify_persisted_response(&request, &response).await?;
                return Ok(response);
            }
            self.store
                .mark_budget_call_uncertain(&ctx, &failure_fence, "invalid_transport_completion")
                .await?;
            self.close_returned_execution(&ctx, &fence, &dispatch_id, failure_fence.now)
                .await?;
            return Err(error);
        }
        let model_matches = completion.actual_model_digest == request.model_digest;
        let output_digest = hash(completion.output.as_bytes());
        let charge = UsageCharge {
            amount_micros: completion.actual_cost_micros,
            currency: completion.currency.clone(),
            pricing_version: completion.pricing_version.clone(),
            provider_request_id: completion.provider_request_id.clone(),
            usage_record_id: completion.usage_record_id.clone(),
            output_digest: Some(output_digest.clone()),
        };
        let receipt = ModelExecutionReceipt {
            call_id: decision.call.call_id.clone(),
            dispatch_id: dispatch_id.clone(),
            root_budget_id: root.root_budget_id.clone(),
            provider_request_id: completion.provider_request_id.clone(),
            usage_record_id: completion.usage_record_id.clone(),
            provenance,
        };
        receipt.validate()?;
        let completed_response = model_matches.then(|| ModelResponse::Completed {
            request_id: request.request_id.clone(),
            response_id: completion.response_id.clone(),
            actual_model_digest: completion.actual_model_digest.clone(),
            input_digest: request.input_digest.clone(),
            output: completion.output.clone(),
            output_digest: output_digest.clone(),
            execution_receipt: receipt.clone(),
        });
        if let Some(response) = &completed_response {
            response.validate_against(&request)?;
        }
        let blocked_response = ModelResponse::Rejected {
            request_id: request.request_id.clone(),
            kind: if model_matches {
                ModelRejectionKind::CancelledAfterDispatch
            } else {
                ModelRejectionKind::ProviderRejected
            },
            reason: if model_matches {
                "dispatch became ineligible after provider execution; result retained for audit"
                    .into()
            } else {
                "provider used a model different from the frozen request; result retained for audit"
                    .into()
            },
            dispatch: RejectedDispatch::Dispatched {
                receipt: receipt.clone(),
            },
        };
        blocked_response.validate_against(&request)?;
        let settlement_evidence = ModelCallSettlementEvidence {
            provenance: storage_provenance(provenance),
            actual_model_digest: Some(completion.actual_model_digest.clone()),
            transport_artifact: BudgetArtifact::from_serializable(
                MODEL_TRANSPORT_ARTIFACT_SCHEMA,
                &completion,
            )?,
            usable_response: completed_response
                .as_ref()
                .map(|response| {
                    BudgetArtifact::from_serializable(MODEL_RESPONSE_ARTIFACT_SCHEMA, response)
                })
                .transpose()?,
            blocked_response: BudgetArtifact::from_serializable(
                MODEL_RESPONSE_ARTIFACT_SCHEMA,
                &blocked_response,
            )?,
            forced_block_reason: (!model_matches).then_some("actual_model_digest_mismatch".into()),
        };
        let settled_at = self.now()?;
        let settlement_fence = BudgetCallFence {
            now: settled_at,
            ..fence.clone()
        };
        let settlement = match self
            .store
            .settle_model_budget_call(&ctx, &settlement_fence, &charge, &settlement_evidence)
            .await
        {
            Ok(settlement) => settlement,
            Err(error) => {
                let _ = self
                    .store
                    .mark_budget_call_uncertain(
                        &ctx,
                        &settlement_fence,
                        "model_settlement_failed_after_dispatch",
                    )
                    .await;
                let _ = self
                    .close_returned_execution(&ctx, &fence, &dispatch_id, settled_at)
                    .await;
                return Err(error);
            }
        };
        self.store
            .close_budget_call_execution(
                &ctx,
                &settlement.call.billing_scope,
                &settlement.call.call_id,
                &dispatch_id,
                "transport_completion_persisted",
                self.now()?,
            )
            .await?;
        let response: ModelResponse = serde_json::from_str(&settlement.response_artifact.body)
            .map_err(|_| Error::Internal)?;
        response.validate_against(&request)?;
        self.verify_persisted_response(&request, &response).await?;
        Ok(response)
    }
}

fn bound_existing_response(
    request: &ModelRequest,
    root: &RootBudgetRecord,
    call: &BudgetCallRecord,
) -> Result<ModelResponse> {
    if let Some(artifact) = &call.response_artifact {
        if artifact.schema_version == "rsia.redacted.v1" {
            if let (
                Some(dispatch_id),
                Some(provider_request_id),
                Some(usage_record_id),
                Some(provenance),
            ) = (
                &call.dispatch_id,
                &call.provider_request_id,
                &call.usage_record_id,
                call.execution_provenance,
            ) {
                return Ok(ModelResponse::Rejected {
                    request_id: request.request_id.clone(),
                    kind: ModelRejectionKind::CancelledAfterDispatch,
                    reason: "model response content was revoked and cannot be reused".into(),
                    dispatch: RejectedDispatch::Dispatched {
                        receipt: ModelExecutionReceipt {
                            call_id: call.call_id.clone(),
                            dispatch_id: dispatch_id.clone(),
                            root_budget_id: root.root_budget_id.clone(),
                            provider_request_id: provider_request_id.clone(),
                            usage_record_id: usage_record_id.clone(),
                            provenance: engine_provenance(provenance),
                        },
                    },
                });
            }
        } else {
            let response: ModelResponse =
                serde_json::from_str(&artifact.body).map_err(|_| Error::Internal)?;
            response.validate_against(request)?;
            let receipt = match &response {
                ModelResponse::Completed {
                    execution_receipt, ..
                } => Some(execution_receipt),
                ModelResponse::Rejected {
                    dispatch: RejectedDispatch::Dispatched { receipt },
                    ..
                } => Some(receipt),
                _ => None,
            };
            if let Some(receipt) = receipt
                && (receipt.call_id != call.call_id
                    || call.dispatch_id.as_deref() != Some(receipt.dispatch_id.as_str())
                    || receipt.root_budget_id != root.root_budget_id
                    || call.provider_request_id.as_deref()
                        != Some(receipt.provider_request_id.as_str())
                    || call.usage_record_id.as_deref() != Some(receipt.usage_record_id.as_str())
                    || call.execution_provenance != Some(storage_provenance(receipt.provenance)))
            {
                return Err(Error::Conflict(
                    "bound cached response differs from original ledger".into(),
                ));
            }
            if let ModelResponse::Completed {
                actual_model_digest,
                output_digest,
                ..
            } = &response
                && (call.state != BudgetCallState::Finalized
                    || call.response_usable != Some(true)
                    || call.actual_model_digest.as_deref() != Some(actual_model_digest.as_str())
                    || call.output_digest.as_deref() != Some(output_digest.as_str()))
            {
                return Err(Error::Forbidden);
            }
            return Ok(response);
        }
    }
    match call.state {
        BudgetCallState::Dispatched | BudgetCallState::Uncertain => Ok(ModelResponse::Uncertain {
            request_id: request.request_id.clone(),
            dispatch_id: call.dispatch_id.clone().ok_or(Error::Internal)?,
            root_budget_id: root.root_budget_id.clone(),
            provider_request_id: call.provider_request_id.clone(),
            usage_record_id: call.usage_record_id.clone(),
        }),
        BudgetCallState::Released | BudgetCallState::Cancelled => {
            Ok(undispatched_terminal_response(request, call))
        }
        _ => Err(Error::Conflict(
            "bound execution lacks a usable original response".into(),
        )),
    }
}

fn pre_dispatch_refusal(
    request: &ModelRequest,
    refusal: &BudgetPreDispatchRefusal,
) -> ModelResponse {
    let kind = match refusal {
        BudgetPreDispatchRefusal::RootStopped
        | BudgetPreDispatchRefusal::GroupStopped
        | BudgetPreDispatchRefusal::LeaseExpired => ModelRejectionKind::CancelledBeforeDispatch,
        BudgetPreDispatchRefusal::SourceRevoked
        | BudgetPreDispatchRefusal::Unauthorized
        | BudgetPreDispatchRefusal::CallNamespaceMismatch
        | BudgetPreDispatchRefusal::GroupNamespaceMismatch => ModelRejectionKind::Unauthorized,
        BudgetPreDispatchRefusal::RootConcurrencyLimit
        | BudgetPreDispatchRefusal::RootAuthorizationMissing
        | BudgetPreDispatchRefusal::PerCallCapExceeded
        | BudgetPreDispatchRefusal::RootBudgetExhausted
        | BudgetPreDispatchRefusal::BudgetArithmeticOverflow
        | BudgetPreDispatchRefusal::StagePlan { .. }
        | BudgetPreDispatchRefusal::ActiveLeaseCapacity { .. } => {
            ModelRejectionKind::BudgetUnavailable
        }
        BudgetPreDispatchRefusal::CallIdReused
        | BudgetPreDispatchRefusal::InvalidRequest { .. }
        | BudgetPreDispatchRefusal::InvalidArtifactDigest
        | BudgetPreDispatchRefusal::DuplicateSource
        | BudgetPreDispatchRefusal::SourceClosureChanged => ModelRejectionKind::InvalidRequest,
    };
    ModelResponse::Rejected {
        request_id: request.request_id.clone(),
        kind,
        reason: format!("{PRE_DISPATCH_REASON_PREFIX}{}", refusal.code()),
        dispatch: RejectedDispatch::NotDispatched,
    }
}

fn undispatched_terminal_response(
    request: &ModelRequest,
    call: &BudgetCallRecord,
) -> ModelResponse {
    let decoded = (call.state == BudgetCallState::Released)
        .then_some(call.terminal_reason.as_deref())
        .flatten()
        .and_then(|reason| {
            reason
                .strip_prefix(PRE_DISPATCH_REASON_PREFIX)
                .map(|code| (reason, code))
        })
        .and_then(|(reason, code)| {
            let kind = match code {
                "root_stopped" | "group_stopped" | "lease_expired" => {
                    ModelRejectionKind::CancelledBeforeDispatch
                }
                "source_revoked"
                | "unauthorized"
                | "group_namespace_mismatch"
                | "configuration_mismatch"
                | "routing_service_retired" => ModelRejectionKind::Unauthorized,
                "root_concurrency_limit"
                | "root_authorization_missing"
                | "per_call_cap_exceeded"
                | "root_budget_exhausted"
                | "budget_arithmetic_overflow"
                | "active_lease_capacity" => ModelRejectionKind::BudgetUnavailable,
                "call_id_reused"
                | "invalid_request"
                | "duplicate_source"
                | "source_closure_changed" => ModelRejectionKind::InvalidRequest,
                _ => return None,
            };
            Some((kind, reason.to_owned()))
        });
    let (kind, reason) = decoded.unwrap_or((
        ModelRejectionKind::CancelledBeforeDispatch,
        "call ended before dispatch".into(),
    ));
    ModelResponse::Rejected {
        request_id: request.request_id.clone(),
        kind,
        reason,
        dispatch: RejectedDispatch::NotDispatched,
    }
}

/// The ledger stage a model call is reserved under. Exhaustive on purpose: a new
/// `ModelStage` must choose its budget stage here. A consolidation call is
/// metered as `Consolidation`, apart from reflection and ranking, yet it is
/// reserved against the same root budget like every other call.
fn model_stage_budget(stage: ModelStage) -> BudgetStage {
    match stage {
        ModelStage::ReflectFailure | ModelStage::ReflectSuccess => BudgetStage::Reflection,
        ModelStage::Merge => BudgetStage::Merge,
        ModelStage::Rank => BudgetStage::Ranking,
        ModelStage::Consolidate => BudgetStage::Consolidation,
    }
}

fn storage_provenance(value: ModelExecutionProvenance) -> BudgetExecutionProvenance {
    match value {
        ModelExecutionProvenance::Fixture => BudgetExecutionProvenance::Fixture,
        ModelExecutionProvenance::ExternalProvider => BudgetExecutionProvenance::ExternalProvider,
    }
}

fn engine_provenance(value: BudgetExecutionProvenance) -> ModelExecutionProvenance {
    match value {
        BudgetExecutionProvenance::Fixture => ModelExecutionProvenance::Fixture,
        BudgetExecutionProvenance::ExternalProvider => ModelExecutionProvenance::ExternalProvider,
    }
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

#[cfg(test)]
mod pre_dispatch_tests {
    use super::*;
    use evo_core::evaluation::{Money, OptimizationBudgetPlan, RootStageBudgetPlanV1};
    use evo_core::evidence::Purpose;
    use evo_core::optimization::{ModelInputPart, ModelInputRole, ModelRequestContext};
    use evo_core::skill_edit::EvidenceRef;
    use evo_storage::budget::{RootBudgetAuthorization, RootStagePlanBindRequest};

    struct GateFixture {
        _dir: tempfile::TempDir,
        broker: PersistentModelBroker<DisabledModelTransport>,
        ctx: Context,
        request: ModelRequest,
        call: BudgetCallRecord,
        root: RootBudgetRecord,
    }

    impl GateFixture {
        async fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(&dir.path().join("broker.sqlite3"))
                .await
                .unwrap();
            let admin = Context::new("n", "admin", Role::Admin).unwrap();
            let ctx = Context::new("n", "broker", Role::Host).unwrap();
            let root = store
                .authorize_root_budget(
                    &admin,
                    &RootBudgetAuthorization {
                        root_budget_id: "root".into(),
                        billing_scope: "scope".into(),
                        allowed_namespaces: vec!["n".into()],
                        currency: "USD".into(),
                        pricing_version: "price".into(),
                        payment_subject: "fixture".into(),
                        authorization_receipt_digest: hash(b"auth"),
                        per_call_cap_micros: 20,
                        total_limit_micros: 100,
                        created_at: 1,
                    },
                )
                .await
                .unwrap();
            let request = ModelRequest::build(
                ModelRequestContext {
                    request_id: "request".into(),
                    namespace: "n".into(),
                    purpose: Purpose::Development,
                    stage: ModelStage::Merge,
                    episode_id: "group".into(),
                    step: 1,
                    attempt: 1,
                    parent_skill_digest: hash(b"parent"),
                    bundle_digest: hash(b"bundle"),
                    source_closure: vec![EvidenceRef {
                        id: "source".into(),
                        digest: hash(b"source"),
                    }],
                    model_digest: hash(b"model"),
                    tools_digest: hash(b"tools"),
                    rules_digest: hash(b"rules"),
                    sampling_digest: hash(b"sampling"),
                    revoke_watermark: 0,
                    max_suggestions: 1,
                },
                vec![ModelInputPart {
                    role: ModelInputRole::User,
                    label: "task".into(),
                    content: "fixture".into(),
                }],
            )
            .unwrap();
            let authority = crate::evidence::StoredTraceAuthority {
                schema_version: "rsia.optimization.source.v1".into(),
                record: crate::evidence::StoredRunRecord {
                    id: "source".into(),
                    body: b"source".to_vec(),
                    parent_family: "family".into(),
                    task_origin: evo_core::evidence::TaskOrigin::TrustedRun,
                    execution_attestation: evo_core::evidence::ExecutionAttestation::TrustedHost,
                    purpose: Purpose::Development,
                },
                trace: evo_core::optimization::OptimizationTrace {
                    run_id: "source".into(),
                    parent_family: "family".into(),
                    source_digest: hash(b"source"),
                    purpose: Purpose::Development,
                    outcome: evo_core::optimization::TraceOutcome::Success,
                    diagnosis: None,
                    excerpt: "source".into(),
                    seed: 1,
                },
                excerpt_start: 0,
                excerpt_end: 6,
            };
            crate::evidence::store_trace_authority(&store, &ctx, &authority)
                .await
                .unwrap();
            let call = store
                .reserve_budget_call_with_sources(
                    &ctx,
                    &BudgetCallReservation {
                        billing_scope: "scope".into(),
                        call_id: request.request_id.clone(),
                        dispatch_group_id: "group".into(),
                        stage: BudgetStage::Merge,
                        actual_input_digest: request.cache_key_digest.clone(),
                        request_artifact: Some(
                            BudgetArtifact::from_serializable(
                                MODEL_REQUEST_ARTIFACT_SCHEMA,
                                &request,
                            )
                            .unwrap(),
                        ),
                        max_cost_micros: 20,
                        lease_token: "lease".into(),
                        lease_until: 70,
                        now: 10,
                    },
                    &["source".into()],
                )
                .await
                .unwrap();
            let broker = PersistentModelBroker::with_clock(
                store,
                DisabledModelTransport,
                BrokerConfig {
                    billing_scope: "scope".into(),
                    actor: "broker".into(),
                    currency: "USD".into(),
                    pricing_version: "price".into(),
                    max_cost_micros: 20,
                    lease_seconds: 60,
                },
                Arc::new(|| 10),
            )
            .unwrap();
            Self {
                _dir: dir,
                broker,
                ctx,
                request,
                call,
                root,
            }
        }

        fn fence(&self, now: i64) -> BudgetCallFence {
            BudgetCallFence {
                billing_scope: self.call.billing_scope.clone(),
                call_id: self.call.call_id.clone(),
                actual_input_digest: self.call.actual_input_digest.clone(),
                lease_token: self.call.lease_token.clone(),
                lease_epoch: self.call.lease_epoch,
                now,
            }
        }
    }

    fn assert_refusal(response: &ModelResponse, expected: ModelRejectionKind, code: &str) {
        match response {
            ModelResponse::Rejected {
                kind,
                reason,
                dispatch,
                ..
            } => {
                assert_eq!(*kind, expected);
                assert_eq!(reason, &format!("{PRE_DISPATCH_REASON_PREFIX}{code}"));
                assert_eq!(*dispatch, RejectedDispatch::NotDispatched);
            }
            other => panic!("expected pre-dispatch refusal, got {other:?}"),
        }
    }

    struct NoBoundTransport;

    #[async_trait::async_trait]
    impl ModelTransport for NoBoundTransport {
        fn provenance(&self) -> Option<ModelExecutionProvenance> {
            Some(ModelExecutionProvenance::Fixture)
        }

        fn worst_case_micros(&self, _: &ModelRequest) -> Option<Result<i64>> {
            Some(Err(Error::Budget))
        }

        async fn execute(&self, _: &ModelRequest, _: &str) -> Result<TransportCompletion> {
            panic!("nothing may be sent without a bound")
        }
    }

    #[tokio::test]
    async fn a_request_without_a_cost_bound_is_neither_reserved_nor_sent() {
        let fixture = GateFixture::new().await;
        let broker = PersistentModelBroker::with_live_cap(
            fixture.broker.store.clone(),
            NoBoundTransport,
            LiveCapConfig {
                billing_scope: "scope".into(),
                actor: "broker".into(),
                currency: "USD".into(),
                pricing_version: "price".into(),
                lease_seconds: 60,
            },
        )
        .unwrap();
        let mut unreserved = fixture.request.clone();
        unreserved.request_id = "unbounded".into();
        for request in [unreserved, fixture.request.clone()] {
            let response = broker.dispatch(request).await.unwrap();
            assert_refusal(
                &response,
                ModelRejectionKind::Unauthorized,
                "configuration_mismatch",
            );
        }
        let held = |id: &'static str| broker.store.budget_call(&fixture.ctx, "scope", id);
        assert!(held("unbounded").await.unwrap().is_none());
        assert_eq!(
            held("request").await.unwrap().unwrap().state,
            BudgetCallState::Released
        );
    }

    struct CountingFixtureTransport {
        sends: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl ModelTransport for CountingFixtureTransport {
        fn provenance(&self) -> Option<ModelExecutionProvenance> {
            Some(ModelExecutionProvenance::Fixture)
        }

        async fn execute(
            &self,
            request: &ModelRequest,
            _dispatch_id: &str,
        ) -> Result<TransportCompletion> {
            self.sends.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(TransportCompletion {
                response_id: "resp-mid-read".into(),
                provider_request_id: "prov-mid-read".into(),
                usage_record_id: "usage-mid-read".into(),
                actual_model_digest: request.model_digest.clone(),
                output: "settled-by-other-worker".into(),
                actual_cost_micros: 5,
                currency: "USD".into(),
                pricing_version: "price".into(),
            })
        }
    }

    struct NeverSendTransport {
        sends: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl ModelTransport for NeverSendTransport {
        fn provenance(&self) -> Option<ModelExecutionProvenance> {
            Some(ModelExecutionProvenance::Fixture)
        }

        async fn execute(
            &self,
            _request: &ModelRequest,
            _dispatch_id: &str,
        ) -> Result<TransportCompletion> {
            self.sends.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            panic!("already-dispatched call must not send again")
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unbound_live_cap_keeps_result_when_call_dispatches_and_cap_shrinks_between_reads() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let fixture = GateFixture::new().await;
        let sibling_sends = Arc::new(AtomicUsize::new(0));
        let racing_sends = Arc::new(AtomicUsize::new(0));
        let sibling_response: Arc<Mutex<Option<ModelResponse>>> = Arc::new(Mutex::new(None));
        let fired = Arc::new(AtomicBool::new(false));

        let handle = tokio::runtime::Handle::current();
        let hook_store = fixture.broker.store.clone();
        let hook_request = fixture.request.clone();
        let hook_sends = sibling_sends.clone();
        let hook_response = sibling_response.clone();
        let hook_fired = fired.clone();
        // `clock` runs right between the first unlocked ledger read and the
        // second transactional read inside `ModelPort::dispatch`.
        let clock: Arc<dyn Fn() -> Result<i64> + Send + Sync> = Arc::new(move || {
            if !hook_fired.swap(true, Ordering::SeqCst) {
                let handle = handle.clone();
                let store = hook_store.clone();
                let request = hook_request.clone();
                let sends = hook_sends.clone();
                let response_slot = hook_response.clone();
                std::thread::spawn(move || {
                    handle.block_on(async move {
                        let sibling = PersistentModelBroker {
                            store: store.clone(),
                            transport: CountingFixtureTransport { sends },
                            config: BrokerSettings {
                                billing_scope: "scope".into(),
                                actor: "broker".into(),
                                currency: "USD".into(),
                                pricing_version: "price".into(),
                                cap: PerCallCap::Live,
                                lease_seconds: 60,
                            },
                            clock: Arc::new(|| Ok(10)),
                            step_registration: StepSourceRegistration::Legacy,
                            serve_actor_policy: None,
                        };
                        let settled = sibling.dispatch(request).await.unwrap();
                        let amend =
                            evo_storage::budget::parse_root_budget_amend(&serde_json::json!({
                                "request_key": "shrink-cap-mid-read",
                                "billing_scope": "scope",
                                "reason": "tighten",
                                "new_per_call_cap_micros": 10,
                            }))
                            .unwrap();
                        let admin = Context::new("n", "admin", Role::Admin).unwrap();
                        let mut session = store.session().await.unwrap();
                        session.amend_root_budget(&admin, &amend, 11).await.unwrap();
                        session.commit().await.unwrap();
                        *response_slot.lock().unwrap() = Some(settled);
                    });
                })
                .join()
                .unwrap();
            }
            Ok(11)
        });

        let broker = PersistentModelBroker {
            store: fixture.broker.store.clone(),
            transport: NeverSendTransport {
                sends: racing_sends.clone(),
            },
            config: BrokerSettings {
                billing_scope: "scope".into(),
                actor: "broker".into(),
                currency: "USD".into(),
                pricing_version: "price".into(),
                cap: PerCallCap::Live,
                lease_seconds: 60,
            },
            clock,
            step_registration: StepSourceRegistration::Legacy,
            serve_actor_policy: None,
        };

        let replayed = broker.dispatch(fixture.request.clone()).await.unwrap();
        assert!(fired.load(Ordering::SeqCst));
        assert_eq!(sibling_sends.load(Ordering::SeqCst), 1);
        assert_eq!(racing_sends.load(Ordering::SeqCst), 0);

        let expected = sibling_response.lock().unwrap().take().unwrap();
        assert!(matches!(expected, ModelResponse::Completed { .. }));
        assert_eq!(
            serde_json::to_value(&replayed).unwrap(),
            serde_json::to_value(&expected).unwrap()
        );

        let call = broker
            .store
            .budget_call(&fixture.ctx, "scope", "request")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(call.state, BudgetCallState::Finalized);
        assert_eq!(call.reserved_micros, 20);
        assert_eq!(call.actual_cost_micros, Some(5));
        let root = broker
            .store
            .root_budget(&fixture.ctx, "scope")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(root.per_call_cap_micros, 10);
        assert_eq!((root.reserved_micros, root.spent_micros), (0, 5));
    }

    struct Q03ClockTransport;

    #[async_trait::async_trait]
    impl ModelTransport for Q03ClockTransport {
        fn provenance(&self) -> Option<ModelExecutionProvenance> {
            Some(ModelExecutionProvenance::Fixture)
        }
        async fn execute(
            &self,
            _request: &ModelRequest,
            _dispatch_id: &str,
        ) -> Result<TransportCompletion> {
            panic!("the clock refusal must precede provider dispatch")
        }
    }

    /// The legacy begin entry must release a *committed* Reserved call, not just
    /// roll back this Session, and it must write the one refusal event in the
    /// same commit. `GateFixture` has already committed the reservation through
    /// the real Store API; binding a plan afterwards makes that call's stage
    /// attribution Unknown at begin.
    #[tokio::test]
    async fn legacy_begin_stage_refusal_releases_committed_reserved_and_writes_one_event() {
        let fixture = GateFixture::new().await;
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        let mut budget = OptimizationBudgetPlan::unfunded("scope", "fixture", "USD").unwrap();
        budget.root_total = Money {
            currency: "USD".into(),
            pricing_version: "price".into(),
            amount: "0.0001".into(),
        };
        budget.admin_authorization_receipt_digest = Some(hash(b"auth"));
        for stage in &mut budget.stages {
            stage.per_call_limit = Money {
                currency: "USD".into(),
                pricing_version: "price".into(),
                amount: "0".into(),
            };
            stage.experiment_total = Money {
                currency: "USD".into(),
                pricing_version: "price".into(),
                amount: "0".into(),
            };
        }
        // The fixture's pre-committed call holds a 20-micro Merge reservation;
        // the append must not be refused for allocating below occupied usage.
        let merge = budget
            .stages
            .iter_mut()
            .find(|stage| stage.stage == evo_core::evaluation::OptimizationStage::Merge)
            .unwrap();
        merge.per_call_limit = Money {
            currency: "USD".into(),
            pricing_version: "price".into(),
            amount: "0.00002".into(),
        };
        merge.experiment_total = Money {
            currency: "USD".into(),
            pricing_version: "price".into(),
            amount: "0.00002".into(),
        };
        budget.validate().unwrap();
        fixture
            .broker
            .store
            .bind_root_stage_plan(
                &admin,
                &RootStagePlanBindRequest {
                    billing_scope: "scope".into(),
                    expected_seq: 0,
                    plan: RootStageBudgetPlanV1::from_optimization_budget(budget),
                },
            )
            .await
            .unwrap();
        let before_clock = evo_core::now().unwrap();
        let mut session = fixture.broker.store.session().await.unwrap();
        let before = session
            .root_budget_monetary_snapshot(&admin, "scope")
            .await
            .unwrap();
        session.commit().await.unwrap();
        assert_eq!(before.root.reserved_micros, 20);
        assert_eq!(before.calls.len(), 1);
        assert_eq!(before.calls[0].state, BudgetCallState::Reserved);

        let response = fixture
            .broker
            .begin_pre_dispatch(
                fixture.broker.store.session().await.unwrap(),
                &fixture.ctx,
                &fixture.request,
                &fixture.root,
                &fixture.fence(10),
            )
            .await
            .unwrap()
            .unwrap_err();
        let after_clock = evo_core::now().unwrap();
        assert_refusal(
            &response,
            ModelRejectionKind::BudgetUnavailable,
            "stage_plan_unknown",
        );

        let mut session = fixture.broker.store.session().await.unwrap();
        let after = session
            .root_budget_monetary_snapshot(&admin, "scope")
            .await
            .unwrap();
        session.commit().await.unwrap();
        assert_eq!(after.root.reserved_micros, 0);
        assert_eq!(after.calls.len(), before.calls.len());
        assert_eq!(after.dispatch_groups.len(), before.dispatch_groups.len());
        let call = after
            .calls
            .iter()
            .find(|call| call.call_id == "request")
            .unwrap();
        assert_eq!(call.state, BudgetCallState::Released);
        assert_eq!(
            call.terminal_reason.as_deref(),
            Some("broker_pre_dispatch_v1.stage_plan_unknown")
        );
        assert_eq!(call.dispatch_id, None);
        let refusals: Vec<_> = after
            .ledger_events
            .iter()
            .filter(|event| event.event_kind == "stage_plan_refused")
            .collect();
        assert_eq!(refusals.len(), 1);
        let details: serde_json::Value = serde_json::from_str(&refusals[0].details).unwrap();
        assert_eq!(details["stage"], "merge");
        assert_eq!(details["reason"], "stage_plan_unknown");
        assert_eq!(details["binding_seq"], 1);
        assert!(
            refusals[0].event_at >= before_clock && refusals[0].event_at <= after_clock,
            "event_at {} is outside the trusted interval",
            refusals[0].event_at
        );
        assert_ne!(refusals[0].event_at, 10);
        let released: Vec<_> = after
            .ledger_events
            .iter()
            .filter(|event| event.event_kind == "released")
            .collect();
        assert_eq!(released.len(), 1);
        assert_eq!(released[0].event_at, 10);
    }

    #[tokio::test]
    async fn q03_current_clock_refusal_stays_zero_write_before_source_gate() {
        let fixture = GateFixture::new().await;
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        evo_storage::lifecycle::LifecycleStore::begin_revoke(
            &admin,
            &fixture.broker.store,
            evo_storage::lifecycle::TypedObjectRef {
                kind: "run".into(),
                id: "source".into(),
            },
            "q03 fixture",
            11,
        )
        .await
        .unwrap();
        assert_eq!(fixture.broker.now().unwrap(), 10);
        let broker = PersistentModelBroker {
            store: fixture.broker.store.clone(),
            transport: Q03ClockTransport,
            config: fixture.broker.config.clone(),
            clock: Arc::new(|| Err(Error::ClockRegressed)),
            step_registration: StepSourceRegistration::Legacy,
            serve_actor_policy: None,
        };
        let call = broker
            .store
            .budget_call(&fixture.ctx, "scope", "request")
            .await
            .unwrap()
            .unwrap();
        let root = broker
            .store
            .root_budget(&fixture.ctx, "scope")
            .await
            .unwrap()
            .unwrap();
        let audit = broker.store.verify_audit(&admin).await.unwrap();
        assert!(matches!(
            broker.dispatch(fixture.request.clone()).await,
            Err(Error::ClockRegressed)
        ));
        assert_eq!(
            broker
                .store
                .budget_call(&fixture.ctx, "scope", "request")
                .await
                .unwrap()
                .unwrap(),
            call
        );
        assert_eq!(
            broker
                .store
                .root_budget(&fixture.ctx, "scope")
                .await
                .unwrap()
                .unwrap(),
            root
        );
        assert_eq!(broker.store.verify_audit(&admin).await.unwrap(), audit);
    }

    #[tokio::test]
    async fn all_typed_refusals_and_released_codes_use_the_fixed_mapping() {
        use BudgetPreDispatchRefusal as R;
        use ModelRejectionKind as K;
        let fixture = GateFixture::new().await;
        for (refusal, kind) in [
            (R::RootStopped, K::CancelledBeforeDispatch),
            (R::GroupStopped, K::CancelledBeforeDispatch),
            (R::LeaseExpired, K::CancelledBeforeDispatch),
            (R::SourceRevoked, K::Unauthorized),
            (R::RootConcurrencyLimit, K::BudgetUnavailable),
            (R::CallIdReused, K::InvalidRequest),
            (R::RootAuthorizationMissing, K::BudgetUnavailable),
            (R::PerCallCapExceeded, K::BudgetUnavailable),
            (R::RootBudgetExhausted, K::BudgetUnavailable),
            (R::BudgetArithmeticOverflow, K::BudgetUnavailable),
            (
                R::ActiveLeaseCapacity {
                    used: 10,
                    limit: 10,
                },
                K::BudgetUnavailable,
            ),
            (R::Unauthorized, K::Unauthorized),
            (R::CallNamespaceMismatch, K::Unauthorized),
            (R::GroupNamespaceMismatch, K::Unauthorized),
            (
                R::InvalidRequest {
                    message: "fixture secret omitted".into(),
                },
                K::InvalidRequest,
            ),
            (R::InvalidArtifactDigest, K::InvalidRequest),
            (R::DuplicateSource, K::InvalidRequest),
            (R::SourceClosureChanged, K::InvalidRequest),
        ] {
            let response = pre_dispatch_refusal(&fixture.request, &refusal);
            assert_refusal(&response, kind, refusal.code());
            let mut released = fixture.call.clone();
            released.state = BudgetCallState::Released;
            released.terminal_reason =
                Some(format!("{PRE_DISPATCH_REASON_PREFIX}{}", refusal.code()));
            assert_eq!(
                serde_json::to_value(undispatched_terminal_response(&fixture.request, &released))
                    .unwrap(),
                serde_json::to_value(response).unwrap()
            );
        }
    }

    #[tokio::test]
    async fn expired_owned_lease_is_classified_released_and_replayed() {
        let fixture = GateFixture::new().await;
        let response = fixture
            .broker
            .begin_pre_dispatch(
                fixture.broker.store.session().await.unwrap(),
                &fixture.ctx,
                &fixture.request,
                &fixture.root,
                &fixture.fence(71),
            )
            .await
            .unwrap()
            .unwrap_err();
        assert_refusal(
            &response,
            ModelRejectionKind::CancelledBeforeDispatch,
            "lease_expired",
        );
        let replay = fixture
            .broker
            .dispatch(fixture.request.clone())
            .await
            .unwrap();
        assert_eq!(
            serde_json::to_value(response).unwrap(),
            serde_json::to_value(replay).unwrap()
        );
        assert_eq!(
            fixture
                .broker
                .store
                .root_budget(&fixture.ctx, "scope")
                .await
                .unwrap()
                .unwrap()
                .reserved_micros,
            0
        );
    }

    #[tokio::test]
    async fn release_failure_for_stale_fence_is_propagated_and_winning_reason_is_used() {
        let fixture = GateFixture::new().await;
        let newer = fixture
            .broker
            .store
            .refence_reserved_budget_call(
                &fixture.ctx,
                &BudgetCallRefence {
                    billing_scope: "scope".into(),
                    call_id: "request".into(),
                    expected_epoch: 1,
                    new_lease_token: "new-lease".into(),
                    new_lease_until: 200,
                    now: 71,
                },
            )
            .await
            .unwrap();
        assert!(matches!(
            fixture
                .broker
                .release_pre_dispatch(
                    fixture.broker.store.session().await.unwrap(),
                    &fixture.ctx,
                    &fixture.request,
                    &fixture.root,
                    &fixture.fence(71),
                    "root_concurrency_limit"
                )
                .await,
            Err(Error::Cancelled)
        ));
        assert_eq!(
            fixture
                .broker
                .store
                .budget_call(&fixture.ctx, "scope", "request")
                .await
                .unwrap()
                .unwrap(),
            newer
        );
        assert_eq!(
            fixture
                .broker
                .store
                .root_budget(&fixture.ctx, "scope")
                .await
                .unwrap()
                .unwrap()
                .reserved_micros,
            20
        );
        let new_fence = BudgetCallFence {
            lease_token: newer.lease_token.clone(),
            lease_epoch: newer.lease_epoch,
            now: 72,
            ..fixture.fence(10)
        };
        fixture
            .broker
            .store
            .release_undispatched_budget_call(
                &fixture.ctx,
                &new_fence,
                "broker_pre_dispatch_v1.source_revoked",
            )
            .await
            .unwrap();
        let response = fixture
            .broker
            .release_pre_dispatch(
                fixture.broker.store.session().await.unwrap(),
                &fixture.ctx,
                &fixture.request,
                &fixture.root,
                &new_fence,
                "root_concurrency_limit",
            )
            .await
            .unwrap();
        assert_refusal(
            &response,
            ModelRejectionKind::Unauthorized,
            "source_revoked",
        );
        let replay = fixture
            .broker
            .dispatch(fixture.request.clone())
            .await
            .unwrap();
        assert_eq!(
            serde_json::to_value(response).unwrap(),
            serde_json::to_value(replay).unwrap()
        );
    }

    #[tokio::test]
    async fn dispatch_winning_release_race_keeps_money_and_propagates_failure() {
        let fixture = GateFixture::new().await;
        let fence = fixture.fence(11);
        let dispatched = fixture
            .broker
            .store
            .begin_budget_dispatch(&fixture.ctx, &fence)
            .await
            .unwrap()
            .call;
        assert!(
            matches!(fixture.broker.release_pre_dispatch(fixture.broker.store.session().await.unwrap(), &fixture.ctx, &fixture.request, &fixture.root, &fence,
            "root_concurrency_limit").await, Err(Error::Conflict(message)) if message == "only_undispatched_reservation_can_be_released")
        );
        assert_eq!(
            fixture
                .broker
                .store
                .budget_call(&fixture.ctx, "scope", "request")
                .await
                .unwrap()
                .unwrap(),
            dispatched
        );
        assert_eq!(
            fixture
                .broker
                .store
                .root_budget(&fixture.ctx, "scope")
                .await
                .unwrap()
                .unwrap()
                .reserved_micros,
            20
        );
    }

    #[tokio::test]
    async fn generic_begin_error_is_not_a_refusal_or_refund() {
        let fixture = GateFixture::new().await;
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        let digest =
            evo_core::fingerprint(&("rsia.budget_call_ref.v1", "n", "scope", "request")).unwrap();
        let mut session = fixture.broker.store.session().await.unwrap();
        session
            .put(
                &admin,
                "artifact",
                &format!("budget-ref-{}", &digest[..32]),
                admin.actor(),
                &serde_json::json!({}),
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
        assert!(matches!(
            fixture
                .broker
                .begin_pre_dispatch(
                    fixture.broker.store.session().await.unwrap(),
                    &fixture.ctx,
                    &fixture.request,
                    &fixture.root,
                    &fixture.fence(11)
                )
                .await,
            Err(Error::Internal)
        ));
        assert_eq!(
            fixture
                .broker
                .store
                .budget_call(&fixture.ctx, "scope", "request")
                .await
                .unwrap()
                .unwrap(),
            fixture.call
        );
        assert_eq!(
            fixture
                .broker
                .store
                .root_budget(&fixture.ctx, "scope")
                .await
                .unwrap()
                .unwrap()
                .reserved_micros,
            20
        );
    }

    #[tokio::test]
    async fn resolve_reservation_sources_unions_parent_authorization_lineage_l_when_binding_closure_is_empty()
     {
        use crate::development::projection::{
            ConfigProjectionControlV1, ConfigProjectionTaskV1, register_config_projection_control,
        };
        use crate::formal_authority::{
            CURRENT_BINDING_SCHEMA, CompilerInputRequest, CurrentFormalCompilerInputBinding,
            TypedContentClosure,
        };
        use crate::model::{CurrentBoundModelRequest, CurrentCompilerInputUse};
        use crate::release_store::{
            CurrentReleaseCandidateRecord, PersistentRelease, PersistentReleaseState,
            STORED_BINDING_SCHEMA_V2, TypedSourceRef,
        };
        use crate::step_control::{
            DevelopmentStepControlV1, StepControlOwner, StepOwnerKind, StepSourceParts,
            register_step_control,
        };
        use evo_core::Strategy;
        use evo_core::contract::{HostCapabilities, Profile, ResolvedBundleV3, SkillSnapshot};
        use evo_core::evaluation::config_precedence_generator::{
            build_descriptive_catalog, generate_case, parse_case_selector,
        };
        use evo_core::optimization::{
            ModelInputPart, ModelInputRole, ModelRequest, ModelRequestContext, ModelStage,
        };
        use evo_core::skill_edit::{EvidenceRef, skill_snapshot_digest};
        use evo_storage::budget::RootBudgetAuthorization;
        use evo_storage::lifecycle::{LifecycleStore, TypedObjectRef};

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("lineage-unit.sqlite3"))
            .await
            .unwrap();
        let admin = Context::new("ns-lin", "admin", Role::Admin).unwrap();
        let worker = Context::new("ns-lin", "optimizer", Role::Worker).unwrap();
        store
            .authorize_root_budget(
                &admin,
                &RootBudgetAuthorization {
                    root_budget_id: "root-lin".into(),
                    billing_scope: "scope-lin".into(),
                    allowed_namespaces: vec!["ns-lin".into()],
                    currency: "USD".into(),
                    pricing_version: "v1".into(),
                    payment_subject: "unit-test".into(),
                    authorization_receipt_digest: hash(b"rcpt"),
                    per_call_cap_micros: 100_000,
                    total_limit_micros: 1_000_000,
                    created_at: 1,
                },
            )
            .await
            .unwrap();

        let root_id = hash(b"empty-root-lin");
        let rel_parent_id = hash(b"rel-parent-lin");
        let env = hash(b"env-lin");
        let base_bundle = ResolvedBundleV3 {
            schema_version: "rsia.resolved_bundle.v3".into(),
            compiler_version: "rsia.bundle_compiler.v3".into(),
            profile_id: "profile-lin".into(),
            parent_digest: root_id.clone(),
            baseline_digest: hash(b"baseline-lin"),
            skill: SkillSnapshot::empty(),
            improver: Strategy::default(),
            origins: vec![],
            digest: rel_parent_id.clone(),
        };
        let cand = CurrentReleaseCandidateRecord {
            id: "cand-lin-1".into(),
            schema_version: "rsia.release_candidate.v2".into(),
            bundle: base_bundle.clone(),
            bundle_digest: rel_parent_id.clone(),
            environment_digest: env.clone(),
            profile_id: "profile-lin".into(),
            parent_digest: root_id.clone(),
            proposer_actor: "optimizer".into(),
            sources: vec![TypedSourceRef {
                kind: "run".into(),
                id: "run-lineage-only".into(),
                content_digest: hash(b"run-lineage-only"),
            }],
            revoke_watermark: 1,
        };
        let rel = PersistentRelease {
            id: "rel-lin-1".into(),
            schema_version: "rsia.persistent_release.v1".into(),
            candidate_id: cand.id.clone(),
            bundle_digest: cand.bundle_digest.clone(),
            environment_digest: env.clone(),
            profile_id: "profile-lin".into(),
            parent_digest: root_id.clone(),
            baseline_bundle_digest: hash(b"baseline-lin"),
            report_id: "rep-lin-1".into(),
            report_digest: hash(b"rep-lin-1"),
            proposer_actor: "optimizer".into(),
            evaluator_actor: "grader".into(),
            approved_by: "admin".into(),
            expected_parent_release_id: None,
            expected_pointer_epoch: 0,
            state: PersistentReleaseState::Active,
            delivery_environment_digest: None,
        };
        let persisted_binding_id = format!(
            "compiler-binding-{}",
            fingerprint(&(&cand.id, &cand.bundle_digest)).unwrap()
        );
        let persisted_binding = CurrentFormalCompilerInputBinding {
            schema_version: CURRENT_BINDING_SCHEMA.into(),
            namespace: "ns-lin".into(),
            profile_registration_id: "prof-lin".into(),
            profile_digest: hash(b"prof-lin"),
            parent_digest: root_id.clone(),
            baseline_digest: hash(b"baseline-lin"),
            parent_skill_digest: hash(b"ps"),
            parent_strategy_digest: hash(b"pst"),
            search_parent_skill_digest: hash(b"sps"),
            search_parent_strategy_digest: hash(b"spst"),
            baseline_skill_digest: hash(b"bs"),
            baseline_strategy_digest: hash(b"bst"),
            environment_digest: env.clone(),
            capabilities_digest: hash(b"caps"),
            purpose: Purpose::Development,
            application_order: vec!["mandatory_context".into(), "skill".into(), "task".into()],
            watermark: None,
            live_profile_pointer_digest: Some(hash(b"ptr")),
            closure: TypedContentClosure {
                nodes: vec![crate::formal_authority::TypedContentRef {
                    kind: "run".into(),
                    id: "run-lineage-bind-only".into(),
                    schema_version: "rsia.optimization.source.v1".into(),
                    content_digest: hash(b"run-lineage-bind-only"),
                }],
                edges: vec![],
                digest: hash(b"persisted-closure"),
            },
            binding_digest: hash(b"persisted-bind"),
        };
        {
            let mut s = store.session().await.unwrap();
            for run_id in [
                "run-direct-only",
                "run-lineage-only",
                "run-lineage-bind-only",
            ] {
                s.put(
                    &admin,
                    "run",
                    run_id,
                    "host",
                    &serde_json::json!({"id": run_id}),
                )
                .await
                .unwrap();
            }
            s.put(
                &admin,
                "formal_parent",
                &root_id,
                admin.actor(),
                &serde_json::json!({
                    "id": root_id,
                    "schema_version": "rsia.formal_parent_selection.v1",
                    "authority": { "EmptyRoot": { "id": "empty-root-1" } }
                }),
            )
            .await
            .unwrap();
            s.put(
                &admin,
                "formal_parent",
                &rel_parent_id,
                admin.actor(),
                &serde_json::json!({
                    "id": rel_parent_id,
                    "schema_version": "rsia.formal_parent_selection.v1",
                    "authority": { "ApprovedRelease": { "release_id": rel.id } }
                }),
            )
            .await
            .unwrap();
            s.put(&admin, "release", &rel.id, admin.actor(), &rel)
                .await
                .unwrap();
            s.put(&admin, "artifact", &cand.id, admin.actor(), &cand)
                .await
                .unwrap();
            s.put(
                &admin,
                "artifact",
                &persisted_binding_id,
                admin.actor(),
                &serde_json::json!({
                    "id": persisted_binding_id,
                    "schema_version": STORED_BINDING_SCHEMA_V2,
                    "candidate_id": cand.id,
                    "binding": persisted_binding,
                }),
            )
            .await
            .unwrap();
            s.commit().await.unwrap();
        }

        let selector_val = serde_json::json!({
            "template": "F",
            "layer_count": 2,
            "key_type": "B",
            "placement": "E",
            "seed": 1,
        });
        let (profile_cat, materials) = build_descriptive_catalog().unwrap();
        let case = generate_case(parse_case_selector(&selector_val).unwrap()).unwrap();
        let cluster_id = profile_cat
            .registered_cluster_id_against(&materials, case.task_id())
            .unwrap();
        let base = ConfigProjectionControlV1::registered(
            "base-lin",
            "ns-lin",
            "scope-lin",
            "root-lin",
            "dev-executor",
            "dev-grader",
            "optimizer",
            "manifest-base-lin",
            vec![ConfigProjectionTaskV1::registered(cluster_id, selector_val).unwrap()],
            env.clone(),
            hash(b"rules"),
            hash(b"tools"),
            vec![],
            1,
        )
        .unwrap();
        let base_digest = register_config_projection_control(&admin, &store, base.clone())
            .await
            .unwrap();
        let step_missing_l = DevelopmentStepControlV1::build(
            "ns-lin",
            &base.id,
            &base_digest,
            StepControlOwner {
                kind: StepOwnerKind::Job,
                id: "job-lin-miss".into(),
            },
            &StepSourceParts {
                run_ids: vec!["run-direct-only".into()],
                ..Default::default()
            },
        )
        .unwrap();
        register_step_control(&store, &admin, &step_missing_l)
            .await
            .unwrap();
        let step_with_l = DevelopmentStepControlV1::build(
            "ns-lin",
            &base.id,
            &base_digest,
            StepControlOwner {
                kind: StepOwnerKind::Job,
                id: "job-lin-ok".into(),
            },
            &StepSourceParts {
                run_ids: vec!["run-direct-only".into()],
                parent_sources: vec!["run-lineage-only".into(), "run-lineage-bind-only".into()],
                ..Default::default()
            },
        )
        .unwrap();
        register_step_control(&store, &admin, &step_with_l)
            .await
            .unwrap();

        // Bound request has EMPTY binding.closure.nodes so ONLY broker's
        // parent_source_set_l_in_session union supplies L = [run-lineage-bind-only, run-lineage-only].
        let req = ModelRequest::build(
            ModelRequestContext {
                request_id: "call-lin-unit".into(),
                namespace: "ns-lin".into(),
                purpose: Purpose::Development,
                stage: ModelStage::ReflectSuccess,
                episode_id: "ep-lin-unit".into(),
                step: 1,
                attempt: 1,
                parent_skill_digest: skill_snapshot_digest(&SkillSnapshot::empty()).unwrap(),
                bundle_digest: rel_parent_id.clone(),
                source_closure: vec![EvidenceRef {
                    id: "run-direct-only".into(),
                    digest: hash(b"run-direct-only"),
                }],
                model_digest: hash(b"model"),
                tools_digest: hash(b"tools"),
                rules_digest: hash(b"rules"),
                sampling_digest: hash(b"sampling"),
                revoke_watermark: 1,
                max_suggestions: 4,
            },
            vec![ModelInputPart {
                role: ModelInputRole::User,
                label: "trace".into(),
                content: "lineage unit".into(),
            }],
        )
        .unwrap();
        let empty_closure_binding = CurrentFormalCompilerInputBinding {
            schema_version: CURRENT_BINDING_SCHEMA.into(),
            namespace: "ns-lin".into(),
            profile_registration_id: "prof-lin".into(),
            profile_digest: hash(b"prof-lin"),
            parent_digest: rel_parent_id.clone(),
            baseline_digest: hash(b"baseline-lin"),
            parent_skill_digest: hash(b"ps"),
            parent_strategy_digest: hash(b"pst"),
            search_parent_skill_digest: hash(b"sps"),
            search_parent_strategy_digest: hash(b"spst"),
            baseline_skill_digest: hash(b"bs"),
            baseline_strategy_digest: hash(b"bst"),
            environment_digest: env.clone(),
            capabilities_digest: hash(b"caps"),
            purpose: Purpose::Development,
            application_order: vec!["mandatory_context".into(), "skill".into(), "task".into()],
            watermark: None,
            live_profile_pointer_digest: Some(hash(b"ptr")),
            closure: TypedContentClosure {
                nodes: vec![],
                edges: vec![],
                digest: hash(b"empty-closure"),
            },
            binding_digest: hash(b"empty-closure-bind"),
        };
        let compiler_req = CompilerInputRequest {
            profile: Profile {
                id: "profile-lin".into(),
                evolution_enabled: true,
                parent_digest: rel_parent_id.clone(),
                baseline_digest: hash(b"baseline-lin"),
            },
            search_parent: SkillSnapshot::empty(),
            baseline: SkillSnapshot::empty(),
            search_parent_strategy: Strategy::default(),
            expected_parent_strategy_digest: None,
            baseline_strategy: Strategy::default(),
            capabilities: HostCapabilities {
                available: std::collections::BTreeSet::new(),
                granted: std::collections::BTreeSet::new(),
            },
            environment_digest: env,
            purpose: Purpose::Development,
            revoke_watermark: 1,
        };
        let bound = crate::model::ReadBoundModelRequest::from_current(
            CurrentBoundModelRequest::new(
                req.clone(),
                CurrentCompilerInputUse::new(compiler_req, empty_closure_binding),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(bound.binding_closure_run_ids().is_empty());

        let mut s = store.session().await.unwrap();
        // RequiredStepControl with empty required_parent_sources MUST fail on step_missing_l.
        let err_req = resolve_reservation_sources_in_session(
            &mut s,
            &worker,
            &StepSourceRegistration::RequiredStepControl {
                step_control_id: step_missing_l.id.clone(),
                required_parent_sources: vec![],
            },
            &req,
            Some(&bound),
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err_req, Error::Conflict(m) if m != crate::step_control::SOURCE_REVOKED_CODE),
            "RequiredStepControl must refuse step omitting parent lineage L: {err_req:?}"
        );

        // Legacy registration refuses any selector naming a persisted step control
        // (zero reservation), while still allowing base controls and absent ids.
        let sel_missing = DevelopmentControlSelector {
            kind: crate::development::CONTROL_KIND.into(),
            namespace: "ns-lin".into(),
            id: step_missing_l.id.clone(),
        };
        let err_leg_missing = resolve_reservation_sources_in_session(
            &mut s,
            &worker,
            &StepSourceRegistration::Legacy,
            &req,
            Some(&bound),
            Some(&sel_missing),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err_leg_missing, Error::Conflict(_)),
            "Legacy must refuse selector pointing to a step control: {err_leg_missing:?}"
        );
        let sel_valid_step = DevelopmentControlSelector {
            kind: crate::development::CONTROL_KIND.into(),
            namespace: "ns-lin".into(),
            id: step_with_l.id.clone(),
        };
        let err_leg_valid = resolve_reservation_sources_in_session(
            &mut s,
            &worker,
            &StepSourceRegistration::Legacy,
            &req,
            Some(&bound),
            Some(&sel_valid_step),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err_leg_valid, Error::Conflict(_)),
            "Legacy must refuse selector pointing to a valid step control: {err_leg_valid:?}"
        );
        let sel_base = DevelopmentControlSelector {
            kind: crate::development::CONTROL_KIND.into(),
            namespace: "ns-lin".into(),
            id: step_with_l.base_control_id.clone(),
        };
        match resolve_reservation_sources_in_session(
            &mut s,
            &worker,
            &StepSourceRegistration::Legacy,
            &req,
            Some(&bound),
            Some(&sel_base),
        )
        .await
        .unwrap()
        {
            ReservationSourcesOutcome::Sources(got) => {
                assert_eq!(got, vec!["run-direct-only".to_owned()]);
            }
            ReservationSourcesOutcome::RevokedRefusal => panic!("unexpected refusal for base ctl"),
        }
        let sel_absent = DevelopmentControlSelector {
            kind: crate::development::CONTROL_KIND.into(),
            namespace: "ns-lin".into(),
            id: "nonexistent-control-id".into(),
        };
        match resolve_reservation_sources_in_session(
            &mut s,
            &worker,
            &StepSourceRegistration::Legacy,
            &req,
            Some(&bound),
            Some(&sel_absent),
        )
        .await
        .unwrap()
        {
            ReservationSourcesOutcome::Sources(got) => {
                assert_eq!(got, vec!["run-direct-only".to_owned()]);
            }
            ReservationSourcesOutcome::RevokedRefusal => {
                panic!("unexpected refusal for absent ctl")
            }
        }

        // With step_with_l, RequiredStepControl succeeds and returns all 3 sources.
        let expected = vec![
            "run-direct-only".to_owned(),
            "run-lineage-bind-only".to_owned(),
            "run-lineage-only".to_owned(),
        ];
        match resolve_reservation_sources_in_session(
            &mut s,
            &worker,
            &StepSourceRegistration::RequiredStepControl {
                step_control_id: step_with_l.id.clone(),
                required_parent_sources: vec![],
            },
            &req,
            Some(&bound),
            None,
        )
        .await
        .unwrap()
        {
            ReservationSourcesOutcome::Sources(got) => assert_eq!(got, expected),
            ReservationSourcesOutcome::RevokedRefusal => panic!("expected live sources"),
        }
        s.commit().await.unwrap();

        // Revoking run-lineage-only turns RequiredStepControl into RevokedRefusal.
        LifecycleStore::begin_revoke(
            &admin,
            &store,
            TypedObjectRef {
                kind: "run".into(),
                id: "run-lineage-only".into(),
            },
            "revoke-lin-unit",
            20,
        )
        .await
        .unwrap();
        let mut s = store.session().await.unwrap();
        assert!(matches!(
            resolve_reservation_sources_in_session(
                &mut s,
                &worker,
                &StepSourceRegistration::RequiredStepControl {
                    step_control_id: step_with_l.id.clone(),
                    required_parent_sources: vec![],
                },
                &req,
                Some(&bound),
                None,
            )
            .await
            .unwrap(),
            ReservationSourcesOutcome::RevokedRefusal
        ));
        s.commit().await.unwrap();
    }

    #[tokio::test]
    async fn step_control_reservation_refuses_when_step_source_upstream_is_revoked() {
        let fixture = GateFixture::new().await;
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        let base_ctl = crate::development::projection::ConfigProjectionControlV1::registered(
            "missing-src-base-ctl",
            "n",
            "scope",
            "root",
            "dev-exec",
            "dev-grader",
            "broker",
            "missing-src-manifest",
            vec![
                crate::development::projection::ConfigProjectionTaskV1::registered(
                    "family",
                    serde_json::json!({"template":"F","layer_count":2,"key_type":"B","placement":"E","seed":1}),
                )
                .unwrap(),
            ],
            hash(b"env-missing-src"),
            hash(b"rules-missing-src"),
            hash(b"tools-missing-src"),
            vec![],
            1,
        )
        .unwrap();
        crate::development::projection::register_config_projection_control(
            &admin,
            &fixture.broker.store,
            base_ctl.clone(),
        )
        .await
        .unwrap();
        let base_digest = fingerprint(&base_ctl).unwrap();
        // Include an `in_use_sources` run whose upstream artifact is revoked via
        // `LifecycleStore::begin_revoke` (and a directly revoked run): reservation
        // must catch non-live step-control sources via `require_step_sources_live_in_session`
        // and refuse before writing any budget reservation or invoking transport.
        let step = crate::step_control::DevelopmentStepControlV1::build(
            "n",
            &base_ctl.id,
            &base_digest,
            crate::step_control::StepControlOwner {
                kind: crate::step_control::StepOwnerKind::Job,
                id: "job-revoked-step-src".into(),
            },
            &crate::step_control::StepSourceParts {
                run_ids: vec!["source".into()],
                in_use_sources: vec!["run-in-use-revoked-upstream".into()],
                ..Default::default()
            },
        )
        .unwrap();
        let step_sid =
            crate::development::storage_id(crate::development::CONTROL_KIND, &step.id).unwrap();
        {
            let mut s = fixture.broker.store.session().await.unwrap();
            s.put(
                &admin,
                "run",
                "run-upstream-to-revoke",
                admin.actor(),
                &serde_json::json!({ "id": "run-upstream-to-revoke" }),
            )
            .await
            .unwrap();
            s.put(
                &admin,
                "run",
                "run-in-use-revoked-upstream",
                admin.actor(),
                &serde_json::json!({ "id": "run-in-use-revoked-upstream" }),
            )
            .await
            .unwrap();
            s.put_edge(
                &admin,
                "run",
                "run-in-use-revoked-upstream",
                "run",
                "run-upstream-to-revoke",
            )
            .await
            .unwrap();
            s.put(
                &admin,
                "artifact",
                &step_sid,
                admin.actor(),
                &serde_json::json!({
                    "schema_version": "rsia.typed_artifact_envelope.v1",
                    "id": step_sid,
                    "record_kind": crate::development::CONTROL_KIND,
                    "payload": step,
                }),
            )
            .await
            .unwrap();
            s.commit().await.unwrap();
        }
        evo_storage::lifecycle::LifecycleStore::begin_revoke(
            &admin,
            &fixture.broker.store,
            evo_storage::lifecycle::TypedObjectRef {
                kind: "run".into(),
                id: "run-upstream-to-revoke".into(),
            },
            "revoke-upstream-for-step-reservation",
            15,
        )
        .await
        .unwrap();
        let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let broker = PersistentModelBroker::with_clock(
            fixture.broker.store.clone(),
            NeverSendTransport {
                sends: sends.clone(),
            },
            BrokerConfig {
                billing_scope: "scope".into(),
                actor: "broker".into(),
                currency: "USD".into(),
                pricing_version: "price".into(),
                max_cost_micros: 20,
                lease_seconds: 60,
            },
            Arc::new(|| 10),
        )
        .unwrap()
        .with_step_source_registration(StepSourceRegistration::RequiredStepControl {
            step_control_id: step.id.clone(),
            required_parent_sources: vec![],
        });
        let mut req = fixture.request.clone();
        req.request_id = "req-revoked-step-source".into();
        {
            let mut s = fixture.broker.store.session().await.unwrap();
            let outcome = resolve_reservation_sources_in_session(
                &mut s,
                &fixture.ctx,
                &StepSourceRegistration::RequiredStepControl {
                    step_control_id: step.id.clone(),
                    required_parent_sources: vec![],
                },
                &req,
                None,
                None,
            )
            .await
            .unwrap();
            assert!(
                matches!(outcome, ReservationSourcesOutcome::RevokedRefusal),
                "resolve_reservation_sources_in_session must refuse revoked step source directly"
            );
            s.commit().await.unwrap();
        }
        let response = broker.dispatch(req).await.unwrap();
        match &response {
            ModelResponse::Rejected {
                reason, dispatch, ..
            } => {
                assert_eq!(
                    reason,
                    &format!("{PRE_DISPATCH_REASON_PREFIX}source_revoked")
                );
                assert_eq!(*dispatch, RejectedDispatch::NotDispatched);
            }
            other => panic!("expected pre-dispatch source_revoked refusal, got {other:?}"),
        }
        assert_eq!(sends.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(
            broker
                .store
                .budget_call(&fixture.ctx, "scope", "req-revoked-step-source")
                .await
                .unwrap()
                .is_none(),
            "revoked step-control source run must leave zero budget reservations"
        );
        // Also verify `broker.rs:resolve_reservation_sources_in_session` catches the revoked
        // step-control source BEFORE live-cap root-budget lookup (using a scope without a
        // root authorization under `PerCallCap::Live` so bypassing
        // `require_step_sources_live_in_session` returns `root_authorization_missing`
        // instead of `source_revoked`).
        let broker_no_root = PersistentModelBroker {
            store: fixture.broker.store.clone(),
            transport: NeverSendTransport {
                sends: sends.clone(),
            },
            config: BrokerSettings {
                billing_scope: "no-root-scope".into(),
                actor: "broker".into(),
                currency: "USD".into(),
                pricing_version: "price".into(),
                cap: PerCallCap::Live,
                lease_seconds: 60,
            },
            clock: Arc::new(|| Ok(10)),
            step_registration: StepSourceRegistration::RequiredStepControl {
                step_control_id: step.id.clone(),
                required_parent_sources: vec![],
            },
            serve_actor_policy: None,
        };
        let mut req_no_root = fixture.request.clone();
        req_no_root.request_id = "req-revoked-step-source-no-root".into();
        let response_no_root = broker_no_root.dispatch(req_no_root).await.unwrap();
        match &response_no_root {
            ModelResponse::Rejected {
                reason, dispatch, ..
            } => {
                assert_eq!(
                    reason,
                    &format!("{PRE_DISPATCH_REASON_PREFIX}source_revoked")
                );
                assert_eq!(*dispatch, RejectedDispatch::NotDispatched);
            }
            other => {
                panic!("expected pre-dispatch source_revoked before root lookup, got {other:?}")
            }
        }
        assert_eq!(sends.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn unsent_refusal_rechecks_serve_actor_policy_on_existing_reserved_call_and_releases() {
        let fixture = GateFixture::new().await;
        // `fixture.call` is already `Reserved` with `dispatch_id == None`. With zero formal
        // host registrations and `dev_bootstrap_enabled = false`, `verify_serve_actor_policy_in_session`
        // returns false; `unsent_refusal` must release the undispatched reservation cleanly
        // without dispatching.
        let policy = crate::dispatch::ServeActorPolicy {
            dev_bootstrap_enabled: false,
            proposer_actor: "revoked-formal-worker".into(),
            executor_actor: "rsia-engine-dev-executor".into(),
            grader_actor: "rsia-engine-dev-grader".into(),
        };
        let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let broker = PersistentModelBroker::with_clock(
            fixture.broker.store.clone(),
            NeverSendTransport {
                sends: sends.clone(),
            },
            BrokerConfig {
                billing_scope: "scope".into(),
                actor: "broker".into(),
                currency: "USD".into(),
                pricing_version: "price".into(),
                max_cost_micros: 20,
                lease_seconds: 60,
            },
            Arc::new(|| 10),
        )
        .unwrap()
        .with_serve_actor_policy(policy);
        let response = broker.dispatch(fixture.request.clone()).await.unwrap();
        assert_refusal(
            &response,
            ModelRejectionKind::Unauthorized,
            "configuration_mismatch",
        );
        assert_eq!(sends.load(std::sync::atomic::Ordering::SeqCst), 0);
        let updated = broker
            .store
            .budget_call(&fixture.ctx, "scope", &fixture.call.call_id)
            .await
            .unwrap()
            .expect("pre-seeded reservation must remain in ledger");
        assert_eq!(updated.state, BudgetCallState::Released);
        assert_eq!(
            updated.terminal_reason.as_deref(),
            Some("broker_pre_dispatch_v1.configuration_mismatch")
        );
        assert!(updated.dispatch_id.is_none());
    }
}

// Private task-local scope of the two original, already-committed dispatch
// decisions. It grants no budget and cannot be serialized or caller-constructed.
struct RegisteredDispatch {
    dispatch_id: String,
    request_digest: String,
    formal: bool,
    consumed: std::sync::atomic::AtomicBool,
}
tokio::task_local! {
    static REGISTERED_DISPATCH: RegisteredDispatch;
}
pub(crate) fn require_registered_model_dispatch(
    request: &ModelRequest,
    dispatch_id: &str,
) -> Result<()> {
    require_registered_dispatch(fingerprint(request)?, dispatch_id, false)
}
pub(crate) fn require_registered_formal_dispatch(
    request: &crate::model::FormalTaskRequest,
    dispatch_id: &str,
) -> Result<()> {
    require_registered_dispatch(fingerprint(request)?, dispatch_id, true)
}
fn require_registered_dispatch(digest: String, dispatch_id: &str, formal: bool) -> Result<()> {
    REGISTERED_DISPATCH
        .try_with(|admission| {
            if admission.dispatch_id != dispatch_id
                || admission.request_digest != digest
                || admission.formal != formal
            {
                return Err(Error::Forbidden);
            }
            admission
                .consumed
                .compare_exchange(
                    false,
                    true,
                    std::sync::atomic::Ordering::AcqRel,
                    std::sync::atomic::Ordering::Acquire,
                )
                .map_err(|_| Error::Conflict("registered dispatch already consumed".into()))?;
            Ok(())
        })
        .map_err(|_| Error::Forbidden)?
}
