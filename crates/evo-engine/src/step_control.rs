//! The per-step control record and the bounds judged from it
//! (plan2:D-123, plan2:AM-49). Pure: nothing here reads or writes the store,
//! and the caller computes the source parts from stored records.

use std::collections::BTreeSet;

use evo_core::optimization::{
    MAX_TRACES_PER_BATCH, SkillFailureKind, TraceOutcome, reflection_slots,
};
use evo_core::{Error, Result, canonical_fingerprint, identifier};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::packages::validate_digest;

const STEP_CONTROL_SCHEMA: &str = "rsia.development_step_control.v1";

pub const MAX_LINEAGE_DEPTH: u64 = 16;
pub const MAX_STEP_CONTROL_SOURCES: usize = 256;
/// Runs one step may select, excluded traces included.
pub const MAX_STEP_SOURCES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepOwnerKind {
    Job,
    World,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepControlOwner {
    pub kind: StepOwnerKind,
    pub id: String,
}

/// The four parts whose union is a step's source set.
#[derive(Debug, Clone, Default)]
pub struct StepSourceParts {
    pub run_ids: Vec<String>,
    pub closure_sources: Vec<String>,
    /// In-use content sources of the two parts above.
    pub in_use_sources: Vec<String>,
    /// The source set of the step's parent bundle.
    pub parent_sources: Vec<String>,
}

impl StepSourceParts {
    fn union(&self) -> Result<Vec<String>> {
        sorted_identifiers(
            [
                &self.run_ids,
                &self.closure_sources,
                &self.in_use_sources,
                &self.parent_sources,
            ]
            .into_iter()
            .flatten(),
        )
    }
}

fn sorted_identifiers<'a>(values: impl Iterator<Item = &'a String>) -> Result<Vec<String>> {
    let mut sorted = BTreeSet::new();
    for value in values {
        identifier(value)?;
        sorted.insert(value.clone());
    }
    Ok(sorted.into_iter().collect())
}

/// Field order is the stored byte order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevelopmentStepControlV1 {
    pub schema_version: String,
    pub id: String,
    pub namespace: String,
    pub base_control_id: String,
    pub base_control_digest: String,
    pub owner: StepControlOwner,
    pub source_ids: Vec<String>,
    pub in_use_source_ids: Vec<String>,
}

/// One record per base control and owner, shared by every step of a world.
pub fn step_control_id(
    namespace: &str,
    base_control_id: &str,
    owner: &StepControlOwner,
) -> Result<String> {
    identifier(namespace)?;
    identifier(base_control_id)?;
    identifier(&owner.id)?;
    let digest = canonical_fingerprint(&json!({
        "schema": "rsia.development_step_control_id.v1",
        "namespace": namespace,
        "base_control_id": base_control_id,
        "owner_kind": owner.kind,
        "owner_id": owner.id,
    }))?;
    Ok(format!("devstepctl-{}", &digest[..32]))
}

impl DevelopmentStepControlV1 {
    pub fn build(
        namespace: &str,
        base_control_id: &str,
        base_control_digest: &str,
        owner: StepControlOwner,
        parts: &StepSourceParts,
    ) -> Result<Self> {
        let record = Self {
            schema_version: STEP_CONTROL_SCHEMA.into(),
            id: step_control_id(namespace, base_control_id, &owner)?,
            namespace: namespace.into(),
            base_control_id: base_control_id.into(),
            base_control_digest: base_control_digest.into(),
            owner,
            source_ids: parts.union()?,
            in_use_source_ids: sorted_identifiers(parts.in_use_sources.iter())?,
        };
        record.validate()?;
        Ok(record)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != STEP_CONTROL_SCHEMA {
            return Err(Error::Invalid("step control schema is unknown".into()));
        }
        // Also checks the three identifiers the id is derived from.
        if self.id != step_control_id(&self.namespace, &self.base_control_id, &self.owner)? {
            return Err(Error::Invalid("step control id does not match".into()));
        }
        validate_digest(&self.base_control_digest, "base control digest")?;
        for ids in [&self.source_ids, &self.in_use_source_ids] {
            for id in ids {
                identifier(id)?;
            }
            if ids.windows(2).any(|pair| pair[0] >= pair[1]) {
                return Err(Error::Invalid(
                    "step control sources must be sorted and unique".into(),
                ));
            }
        }
        if self
            .in_use_source_ids
            .iter()
            .any(|id| self.source_ids.binary_search(id).is_err())
        {
            return Err(Error::Invalid(
                "in-use sources must be among the step sources".into(),
            ));
        }
        Ok(())
    }

    /// Whether this stored record may admit another step, or give the sources
    /// of the candidate under evaluation. Only there: a record over the bound
    /// still parses and validates, so that it can be read and cleaned up.
    pub fn judge_admission(&self) -> std::result::Result<(), StepLimitExceeded> {
        judge_source_count(self.source_ids.len())
    }

    /// A record that already exists under this id must be, byte for byte,
    /// what would be written now.
    pub fn require_stored_bytes(&self, stored: &str) -> Result<()> {
        if serde_json::to_string(self).map_err(|_| Error::Internal)? != stored {
            return Err(Error::Conflict("step control differs".into()));
        }
        Ok(())
    }

    /// The observation gate: the recomputed union must be exactly the stored
    /// source set.
    pub fn require_same_sources(&self, parts: &StepSourceParts) -> Result<()> {
        if parts.union()? != self.source_ids {
            return Err(Error::Conflict("step control sources differ".into()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepLimit {
    LineageDepth,
    LineageSources,
    StepSources,
    ReflectionBatchTraces,
}

impl StepLimit {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LineageDepth => "lineage_depth",
            Self::LineageSources => "lineage_sources",
            Self::StepSources => "step_sources",
            Self::ReflectionBatchTraces => "reflection_batch_traces",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepLimitExceeded {
    pub limit_name: StepLimit,
    pub limit: u64,
    pub actual: u64,
}

fn exceeded(limit_name: StepLimit, limit: usize, actual: usize) -> StepLimitExceeded {
    StepLimitExceeded {
        limit_name,
        limit: limit as u64,
        actual: actual as u64,
    }
}

/// Judges the candidate a step would produce and returns its generation.
/// Depth is judged first.
pub fn judge_lineage(
    parent_generation: u64,
    source_count: usize,
) -> std::result::Result<u64, StepLimitExceeded> {
    let generation = parent_generation.saturating_add(1);
    if generation > MAX_LINEAGE_DEPTH {
        return Err(StepLimitExceeded {
            limit_name: StepLimit::LineageDepth,
            limit: MAX_LINEAGE_DEPTH,
            actual: generation,
        });
    }
    judge_source_count(source_count)?;
    Ok(generation)
}

fn judge_source_count(source_count: usize) -> std::result::Result<(), StepLimitExceeded> {
    if source_count > MAX_STEP_CONTROL_SOURCES {
        return Err(exceeded(
            StepLimit::LineageSources,
            MAX_STEP_CONTROL_SOURCES,
            source_count,
        ));
    }
    Ok(())
}

/// Judges a step's source selection, one entry per selected run. The run count
/// is judged before the batches.
pub fn judge_step_sources(
    runs: &[(TraceOutcome, Option<SkillFailureKind>)],
) -> std::result::Result<(), StepLimitExceeded> {
    if runs.is_empty() || runs.len() > MAX_STEP_SOURCES {
        return Err(exceeded(
            StepLimit::StepSources,
            MAX_STEP_SOURCES,
            runs.len(),
        ));
    }
    reflection_slots(runs.iter().copied()).map_err(|overflow| {
        exceeded(
            StepLimit::ReflectionBatchTraces,
            MAX_TRACES_PER_BATCH,
            overflow.actual,
        )
    })?;
    Ok(())
}
