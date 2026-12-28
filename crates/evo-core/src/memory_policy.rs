//! The memory policy carried by a V4 bundle, and its in-memory compiler patch
//! (plan2:AM-48, plan2:RV-44, plan2:D-121).
use crate::contract::PatchOp;
use crate::{Error, Result, canonical_fingerprint};
use serde::{Deserialize, Serialize};

pub const MEMORY_POLICY_SCHEMA: &str = "rsia.memory_policy.v1";
pub const MEMORY_POLICY_PATCH_SCHEMA: &str = "rsia.memory_policy_patch.v1";

// Field order is part of the bundle digest preimage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bm25PlusV1 {
    pub k1_milli: u32,
    pub b_milli: u32,
    pub delta_milli: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryPolicyV1 {
    pub schema: String,
    pub bm25plus: Bm25PlusV1,
    pub max_delivered: u32,
    pub max_context_bytes: u32,
}

impl MemoryPolicyV1 {
    pub fn validate(&self) -> Result<()> {
        if self.schema != MEMORY_POLICY_SCHEMA
            || !(500..=2000).contains(&self.bm25plus.k1_milli)
            || self.bm25plus.b_milli > 1000
            || self.bm25plus.delta_milli > 2000
            || !(1..=5).contains(&self.max_delivered)
            || !(512..=4096).contains(&self.max_context_bytes)
        {
            return Err(Error::Invalid("unsupported memory policy".into()));
        }
        Ok(())
    }

    /// `memory_policy_digest`: over the canonical (sorted-key) form, unlike the
    /// declaration-order fingerprint of the other bundle leaves.
    pub fn digest(&self) -> Result<String> {
        canonical_fingerprint(self)
    }
}

/// Compiler input only. It is never stored; replay recovers it from the ninth
/// origin and the bundle's policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryPolicyPatch {
    pub schema_version: String,
    pub memory_policy: PatchOp<Option<MemoryPolicyV1>>,
}

impl MemoryPolicyPatch {
    pub fn new(memory_policy: PatchOp<Option<MemoryPolicyV1>>) -> Self {
        Self {
            schema_version: MEMORY_POLICY_PATCH_SCHEMA.into(),
            memory_policy,
        }
    }
}
