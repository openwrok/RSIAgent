//! The registered development evaluators, and the choice of one from the type
//! of a stored control record (plan2:D-97).
use crate::development::model_projection::{
    MODEL_PROJECTION_CONTROL_SCHEMA, MODEL_PROJECTION_TARGET, ModelProjectionControlV1,
    load_model_projection_control, model_projection_runner_digest,
};
use crate::development::projection::{
    CONFIG_PROJECTION_CONTROL_SCHEMA, CONFIG_PROJECTION_TARGET, ConfigProjectionControlV1,
    config_projection_runner_digest, load_config_projection_control,
};
use crate::development::{
    CONTROL_KIND, CandidateConsumption, DevelopmentControlV1, load_development_control,
    need_record, registered_runner_digest,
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

/// Whether the local config target refuses this process: it runs in an
/// `OwnedConfigWorkspace`, so that type's condition is the answer.
pub(crate) fn process_uid_is_refused() -> bool {
    !OwnedConfigWorkspace::process_is_supported()
}

/// Picks by the record's own `schema_version`; each parser is strict, so a body
/// of one type does not pass as another.
pub async fn select_evaluator(
    store: &Store,
    ctx: &Context,
    control_id: &str,
) -> Result<SelectedEvaluator> {
    identifier(control_id)?;
    let mut session = store.session().await?;
    let record: serde_json::Value =
        need_record(&mut session, ctx, CONTROL_KIND, control_id).await?;
    session.commit().await?;
    Ok(match record["schema_version"].as_str() {
        Some(CONFIG_PROJECTION_CONTROL_SCHEMA) => SelectedEvaluator::ConfigProjection(Box::new(
            load_config_projection_control(store, ctx, control_id).await?,
        )),
        Some(MODEL_PROJECTION_CONTROL_SCHEMA) => SelectedEvaluator::ModelProjection(Box::new(
            load_model_projection_control(store, ctx, control_id).await?,
        )),
        Some(other) if other != DevelopmentControlV1::SCHEMA => SelectedEvaluator::OtherType,
        // Without a type string, the original loader reports the error.
        _ => SelectedEvaluator::IdentityOnly(Box::new(
            load_development_control(store, ctx, control_id).await?,
        )),
    })
}
