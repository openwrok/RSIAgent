//! The registered development evaluators, and the choice of one from the type
//! of a stored control record (plan2:D-97, plan2:D-123).
use crate::development::model_projection::{
    MODEL_PROJECTION_TARGET, ModelProjectionControlV1, model_projection_runner_digest,
};
use crate::development::projection::{
    CONFIG_PROJECTION_TARGET, ConfigProjectionControlV1, config_projection_runner_digest,
};
use crate::development::{CandidateConsumption, DevelopmentControlV1, registered_runner_digest};
use crate::step_control::{
    ControlReadMode, ResolvedBaseControl, resolve_development_control_in_session,
};
use evo_core::{Context, Result, identifier};
use evo_storage::{OwnedConfigWorkspace, Store};

/// One registered evaluation contract.
#[derive(Debug)]
pub struct RegisteredEvaluator {
    /// The name a registration request selects it by, if it has one.
    pub name: Option<&'static str>,
    pub consumption: CandidateConsumption,
    contract_digest: fn() -> Result<String>,
}

impl RegisteredEvaluator {
    pub fn contract_digest(&self) -> Result<String> {
        (self.contract_digest)()
    }
}

/// The frozen v1 runner contract declares no consumption and is not listed.
static EVALUATORS: [RegisteredEvaluator; 3] = [
    RegisteredEvaluator {
        name: None,
        consumption: CandidateConsumption::IdentityOnly,
        contract_digest: registered_runner_digest,
    },
    RegisteredEvaluator {
        name: Some(CONFIG_PROJECTION_TARGET),
        consumption: CandidateConsumption::ProjectionConsumed,
        contract_digest: config_projection_runner_digest,
    },
    RegisteredEvaluator {
        name: Some(MODEL_PROJECTION_TARGET),
        consumption: CandidateConsumption::ProjectionConsumed,
        contract_digest: model_projection_runner_digest,
    },
];

pub fn evaluator_by_digest(digest: &str) -> Result<Option<&'static RegisteredEvaluator>> {
    for evaluator in &EVALUATORS {
        if evaluator.contract_digest()? == digest {
            return Ok(Some(evaluator));
        }
    }
    Ok(None)
}

/// `None` for an unregistered name. Only a `ProjectionConsumed` entry may be
/// registered against by name; the caller checks `consumption`.
pub fn evaluator_by_name(name: &str) -> Option<&'static RegisteredEvaluator> {
    EVALUATORS.iter().find(|e| e.name == Some(name))
}

/// What a stored control selects.
#[derive(Debug)]
pub enum SelectedEvaluator {
    ConfigProjection(Box<ConfigProjectionControlV1>),
    ModelProjection(Box<ModelProjectionControlV1>),
    IdentityOnly(Box<DevelopmentControlV1>),
    /// A control of any other type: identity-only too, and read by no parser,
    /// since this build has no evaluator for it.
    OtherType,
}

impl SelectedEvaluator {
    /// The code a step ends with because its control cannot select candidates.
    /// `None` exactly when the control can be used for candidate selection.
    pub fn terminal_code(&self) -> Option<&'static str> {
        match self {
            Self::IdentityOnly(_) | Self::OtherType => Some("development_runner_identity_only"),
            Self::ConfigProjection(_) | Self::ModelProjection(_) => None,
        }
    }
}

/// Pure UID refusal predicate for the local config target (`plan2:H2-11`).
pub fn uid_is_refused(real_uid: u32, effective_uid: u32) -> bool {
    !OwnedConfigWorkspace::uids_are_supported(real_uid, effective_uid)
}

/// Thin OS UID reader used as the default source for [`process_uid_is_refused`].
pub(crate) fn current_process_uids() -> (u32, u32) {
    OwnedConfigWorkspace::current_process_uids()
}

/// Whether the local config target refuses this process: thin OS UID fetch
/// delegating directly to [`uid_is_refused`].
pub fn process_uid_is_refused() -> bool {
    let (real_uid, effective_uid) = current_process_uids();
    uid_is_refused(real_uid, effective_uid)
}

/// Picks by the record's own `schema_version` through the unified control
/// resolver (plan2:D-97, plan2:D-123). A persisted step control resolves to
/// its verified base control type with the step control's `id` and `source_ids`.
pub async fn select_evaluator(
    store: &Store,
    ctx: &Context,
    control_id: &str,
) -> Result<SelectedEvaluator> {
    identifier(control_id)?;
    let mut session = store.session().await?;
    let resolved = resolve_development_control_in_session(
        &mut session,
        ctx,
        control_id,
        ControlReadMode::RequireLiveSources,
    )
    .await?;
    session.commit().await?;
    let selected = match resolved.base {
        ResolvedBaseControl::ConfigProjection(mut record) => {
            if let Some(step) = resolved.step_control {
                record.id = step.id;
                record.source_ids = step.source_ids;
            }
            SelectedEvaluator::ConfigProjection(record)
        }
        ResolvedBaseControl::ModelProjection(mut record) => {
            if let Some(step) = resolved.step_control {
                record.id = step.id;
                record.source_ids = step.source_ids;
            }
            SelectedEvaluator::ModelProjection(record)
        }
        ResolvedBaseControl::IdentityOnly(mut record) => {
            if let Some(step) = resolved.step_control {
                record.id = step.id;
                record.source_ids = step.source_ids;
            }
            SelectedEvaluator::IdentityOnly(record)
        }
        ResolvedBaseControl::OtherType(_) => SelectedEvaluator::OtherType,
    };
    Ok(selected)
}
