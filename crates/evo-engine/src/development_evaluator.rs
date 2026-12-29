//! The registered development evaluators, and the choice of one from the type
//! of a stored control record (plan2:D-97).
use crate::development::projection::{
    CONFIG_PROJECTION_CONTROL_SCHEMA, CONFIG_PROJECTION_TARGET, ConfigProjectionControlV1,
    config_projection_runner_digest, load_config_projection_control,
};
use crate::development::{
    CONTROL_KIND, CandidateConsumption, DevelopmentControlV1, load_development_control,
    need_record, registered_runner_digest,
};
use evo_core::{Context, Result, identifier};
use evo_storage::Store;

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
static EVALUATORS: [RegisteredEvaluator; 2] = [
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
            Self::ConfigProjection(_) => None,
        }
    }
}

/// Whether the local config target refuses a process with these user ids: it
/// runs only when neither the real nor the effective one is 0.
fn uid_is_refused(real: u32, effective: u32) -> bool {
    real == 0 || effective == 0
}

/// Read from `/proc`, so Linux only; elsewhere the target's own check still
/// refuses, though only once it is run. An unreadable status refuses.
pub(crate) fn process_uid_is_refused() -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| status_uids(&status))
        .is_none_or(|(real, effective)| uid_is_refused(real, effective))
}

fn status_uids(status: &str) -> Option<(u32, u32)> {
    let mut ids = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))?
        .split_whitespace()
        .map(str::parse);
    Some((ids.next()?.ok()?, ids.next()?.ok()?))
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
        Some(other) if other != DevelopmentControlV1::SCHEMA => SelectedEvaluator::OtherType,
        // Without a type string, the original loader reports the error.
        _ => SelectedEvaluator::IdentityOnly(Box::new(
            load_development_control(store, ctx, control_id).await?,
        )),
    })
}

#[cfg(test)]
mod tests {
    use super::{status_uids, uid_is_refused};

    #[test]
    fn a_real_or_effective_uid_of_zero_is_refused() {
        for (real, effective, refused) in [
            (0, 0, true),
            (0, 1000, true),
            (1000, 0, true),
            (1000, 1000, false),
            (65534, 65534, false),
        ] {
            assert_eq!(uid_is_refused(real, effective), refused);
        }
    }

    #[test]
    fn the_uid_line_gives_the_real_and_effective_ids() {
        let status = "Name:\tx\nUid:\t1000\t0\t0\t0\nGid:\t7\t7\t7\t7\n";
        assert_eq!(status_uids(status), Some((1000, 0)));
        assert_eq!(status_uids("Name:\tx\n"), None);
    }
}
