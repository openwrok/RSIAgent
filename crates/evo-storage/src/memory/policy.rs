//! Memory policy enablement records (plan2:AM-51, plan2:D-93): append-only
//! artifacts, one sequence per pointer in a namespace; the record with the
//! largest `seq` is the one in force.
//!
//! Every method runs in the caller's session. A refusal writes nothing. A row
//! under the record prefix that does not read back as a sound record is an
//! error, never "no record".
use super::banks::admit;
use super::error::MemoryError;
use crate::lifecycle::parse_strict_json;
use crate::{Session, internal};
use evo_core::capacity::MemoryLimit;
use evo_core::memory_policy::{MemoryPolicyV1, is_sha256};
use evo_core::{Context, Error, Result, canonical_fingerprint};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use std::collections::BTreeSet;

pub const ENABLEMENT_SCHEMA: &str = "rsia.memory_policy_enablement.v1";
const ENABLEMENT_ID_SCHEMA: &str = "rsia.memory_policy_enablement_id.v1";
// `.` follows `-`, so the half-open range is exactly the `mpe-` prefix.
const ID_FROM: &str = "mpe-";
const ID_BELOW: &str = "mpe.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    Enable,
    Disable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenefitEvidence {
    Report,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyApprovalPresence {
    Enforced,
    Unenforced,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyEnablement {
    pub schema_version: String,
    pub id: String,
    pub seq: u64,
    pub pointer: String,
    pub action: PolicyAction,
    pub policy_digest: String,
    pub policy: MemoryPolicyV1,
    // Present even when `null`.
    #[serde(deserialize_with = "Option::deserialize")]
    pub report_sha256: Option<String>,
    pub benefit_evidence: BenefitEvidence,
    pub unverified_host_class: bool,
    pub approval_presence: PolicyApprovalPresence,
    pub actor: String,
    pub created_at_ms: i64,
}

/// What a caller decides about a new record; the store assigns the rest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewPolicyEnablement {
    pub pointer: String,
    pub request_key: String,
    pub action: PolicyAction,
    pub policy: MemoryPolicyV1,
    pub report_sha256: Option<String>,
    pub benefit_evidence: BenefitEvidence,
    pub unverified_host_class: bool,
    pub approval_presence: PolicyApprovalPresence,
}

/// `mpe-` and the first 32 hex characters of the digest of the sorted-key form
/// of `{schema, pointer, request_key}`.
pub fn enablement_id(pointer: &str, request_key: &str) -> Result<String> {
    let digest = canonical_fingerprint(&json!({
        "schema": ENABLEMENT_ID_SCHEMA,
        "pointer": pointer,
        "request_key": request_key,
    }))?;
    Ok(format!("{ID_FROM}{}", &digest[..32]))
}

fn unreadable() -> Error {
    Error::Conflict("unreadable memory policy enablement record".into())
}

fn decode(id: &str, body: &str) -> Result<PolicyEnablement> {
    let value = parse_strict_json(body).map_err(|_| unreadable())?;
    let record: PolicyEnablement = serde_json::from_value(value).map_err(|_| unreadable())?;
    if record.schema_version != ENABLEMENT_SCHEMA
        || record.id != id
        || record.seq == 0
        || record.policy.validate().is_err()
        || record.policy.digest()? != record.policy_digest
        || record.report_sha256.is_some() != (record.benefit_evidence == BenefitEvidence::Report)
        || record
            .report_sha256
            .as_deref()
            .is_some_and(|digest| !is_sha256(digest))
    {
        return Err(unreadable());
    }
    Ok(record)
}

impl Session {
    /// The record in force for `pointer`: the largest `seq`, whichever action
    /// it carries. `None` when the pointer has never been enabled.
    pub async fn latest_memory_policy_enablement(
        &mut self,
        ctx: &Context,
        pointer: &str,
    ) -> Result<Option<PolicyEnablement>> {
        let rows = sqlx::query(
            "SELECT id, body FROM objects WHERE namespace=? AND kind='artifact' AND id>=? AND id<?",
        )
        .bind(ctx.namespace())
        .bind(ID_FROM)
        .bind(ID_BELOW)
        .fetch_all(&mut *self.tx)
        .await
        .map_err(internal)?;
        let mut latest: Option<PolicyEnablement> = None;
        let mut seen = BTreeSet::new();
        for row in rows {
            let id: String = row.try_get("id").map_err(internal)?;
            let body: String = row.try_get("body").map_err(internal)?;
            let record = decode(&id, &body)?;
            if record.pointer != pointer {
                continue;
            }
            if !seen.insert(record.seq) {
                return Err(unreadable());
            }
            if latest.as_ref().is_none_or(|held| held.seq < record.seq) {
                latest = Some(record);
            }
        }
        Ok(latest)
    }

    /// `enable` records in every namespace.
    async fn count_memory_policy_enables(&mut self) -> Result<u64> {
        let rows =
            sqlx::query("SELECT id, body FROM objects WHERE kind='artifact' AND id>=? AND id<?")
                .bind(ID_FROM)
                .bind(ID_BELOW)
                .fetch_all(&mut *self.tx)
                .await
                .map_err(internal)?;
        let mut enables = 0;
        for row in rows {
            let id: String = row.try_get("id").map_err(internal)?;
            let body: String = row.try_get("body").map_err(internal)?;
            if decode(&id, &body)?.action == PolicyAction::Enable {
                enables += 1;
            }
        }
        Ok(enables)
    }

    /// Appends the next record of a pointer. Only `enable` counts against the
    /// instance bound, so disabling always has room. The caller audits.
    pub async fn append_memory_policy_enablement(
        &mut self,
        ctx: &Context,
        new: NewPolicyEnablement,
    ) -> std::result::Result<PolicyEnablement, MemoryError> {
        let seq = match self
            .latest_memory_policy_enablement(ctx, &new.pointer)
            .await?
        {
            Some(held) => held.seq.checked_add(1).ok_or(Error::Internal)?,
            None => 1,
        };
        if new.action == PolicyAction::Enable {
            let limit = MemoryLimit::PolicyEnablements;
            let used = self.count_memory_policy_enables().await?;
            admit(limit, used, limit.limit(), 1)?;
        }
        let id = enablement_id(&new.pointer, &new.request_key)?;
        // The identity carries neither the caller nor the action, so a reused
        // request key must not overwrite an earlier record.
        if self
            .get::<serde_json::Value>(ctx, "artifact", &id)
            .await?
            .is_some()
        {
            return Err(Error::Conflict("memory policy enablement already exists".into()).into());
        }
        let record = PolicyEnablement {
            schema_version: ENABLEMENT_SCHEMA.into(),
            id,
            seq,
            pointer: new.pointer,
            action: new.action,
            policy_digest: new.policy.digest()?,
            policy: new.policy,
            report_sha256: new.report_sha256,
            benefit_evidence: new.benefit_evidence,
            unverified_host_class: new.unverified_host_class,
            approval_presence: new.approval_presence,
            actor: ctx.actor().into(),
            created_at_ms: self.now_millis()?,
        };
        // A record that would not read back is not written.
        decode(
            &record.id,
            &serde_json::to_string(&record).map_err(internal)?,
        )?;
        self.put(ctx, "artifact", &record.id, ctx.actor(), &record)
            .await?;
        Ok(record)
    }
}
