//! Wire types and digests of the v2 `prepare` operation (plan2:A2-13,
//! plan2:A2-14, plan2:AM-12, plan2:D-64). Pure: no storage, no clock.
//!
//! The v1 [`crate::Prepare`] type and its bytes are not touched here.
//!
//! # Who calls what
//!
//! **HTTP route and MCP adapter (before the engine):**
//! 1. [`dispatch_prepare`] on the raw request bytes. It rejects duplicate keys
//!    at every depth and selects the protocol version.
//!    * [`PrepareDispatch::V1`] carries the request object with
//!      `protocol_version` removed; hand it to the existing v1 path (including
//!      its existing body checks) so that an absent key and the integer `1`
//!      replay each other.
//!    * [`PrepareDispatch::V2`] carries a validated [`PrepareV2Request`].
//!    * On `Err`, answer HTTP 400 with [`PrepareRefusal::code`]; nothing is
//!      written.
//!
//! The 64 KiB request limit belongs to the transport, not to this module.
//!
//! **Engine, in the order of the prepare steps:**
//! 1. A request built without [`dispatch_prepare`] must pass
//!    [`PrepareV2Request::validate`] first.
//! 2. With `memory`, check `bank_epoch_id` (`epoch_mismatch`).
//! 3. Look up the idempotency row under operation [`PREPARE_V2_OPERATION`] and
//!    the request key, passing [`PrepareV2Request::idempotency_preimage`] as the
//!    payload. Its stored hash is [`PrepareV2Request::payload_hash`]. The same
//!    preimage is used when the row is written. It holds client fields only.
//! 4. Derive the run id with component [`PREPARE_V2_RUN_COMPONENT`]. The session
//!    scope layer is derived by the engine from `session_id`; it can never be
//!    named by the client in `scope_chain`.
//! 5. After the memory text is assembled, compute `base` by the unchanged v1
//!    rule and call [`request_digest_v2`] with the digest from
//!    [`MemoryContext::sha256`] (or `None` without memory text).
//! 6. Build [`PrepareV2Response`] and call [`PrepareV2Response::validate`]
//!    before it is committed or returned. The idempotency row must not store
//!    the memory text.

use crate::contract::StrictJsonValue;
use crate::{Error, Result, Run, Skill, canonical_fingerprint, identifier, text};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value, json};

/// Idempotency `operation` of a v2 prepare.
pub const PREPARE_V2_OPERATION: &str = "prepare_v2";
/// Run id component of a v2 prepare (v1 uses `prepare.v3`).
pub const PREPARE_V2_RUN_COMPONENT: &str = "prepare.v4";
/// Schema label inside the idempotency payload preimage.
pub const PREPARE_V2_PAYLOAD_SCHEMA: &str = "rsia.prepare_operation.v4";
/// Schema label inside the v2 request digest preimage.
pub const REQUEST_DIGEST_V2_SCHEMA: &str = "rsia.request_digest.v2";

const MAX_GOAL_BYTES: usize = 4096;
const MAX_CAPABILITIES: usize = 32;
const MAX_HOST_MODEL_BYTES: usize = 128;
const MAX_ID_BYTES: usize = 128;
const MAX_SCOPE_CHAIN: usize = 8;
const MAX_OFFERED: usize = 50;
const MAX_DELIVERED: usize = 5;

/// Why a prepare request is refused before any write. All map to HTTP 400.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PrepareRefusal {
    /// Not a JSON object of the closed request shape.
    #[error("invalid_prepare_payload")]
    InvalidPayload,
    /// Well-formed but semantically invalid; carries the offending field.
    #[error("invalid_input: {0}")]
    InvalidInput(&'static str),
    #[error("unsupported_protocol_version")]
    UnsupportedProtocolVersion,
    /// `scope_chain` named a session scope.
    #[error("reserved_scope_prefix")]
    ReservedScopePrefix,
}

impl PrepareRefusal {
    /// Registered wire error code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidPayload => "invalid_prepare_payload",
            Self::InvalidInput(_) => "invalid_input",
            Self::UnsupportedProtocolVersion => "unsupported_protocol_version",
            Self::ReservedScopePrefix => "reserved_scope_prefix",
        }
    }
}

/// Version-selected prepare request.
#[derive(Debug, Clone, PartialEq)]
pub enum PrepareDispatch {
    /// The request object without `protocol_version`.
    V1(Value),
    V2(Box<PrepareV2Request>),
}

/// Parses raw request bytes and selects the protocol version: no
/// `protocol_version` or the integer `1` is v1, the integer `2` is v2, anything
/// else (`"1"`, `1.0`, `null`, `3`, ...) is refused.
pub fn dispatch_prepare(body: &[u8]) -> std::result::Result<PrepareDispatch, PrepareRefusal> {
    let value = serde_json::from_slice::<StrictJsonValue>(body)
        .map_err(|_| PrepareRefusal::InvalidPayload)?
        .0;
    let Value::Object(mut object) = value else {
        return Err(PrepareRefusal::InvalidPayload);
    };
    match object.remove("protocol_version") {
        None => Ok(PrepareDispatch::V1(Value::Object(object))),
        // `as_u64` is `None` for floats such as `1.0`.
        Some(version) => match version.as_u64() {
            Some(1) => Ok(PrepareDispatch::V1(Value::Object(object))),
            Some(2) => {
                PrepareV2Request::from_object(object).map(|v| PrepareDispatch::V2(Box::new(v)))
            }
            _ => Err(PrepareRefusal::UnsupportedProtocolVersion),
        },
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecallMode {
    /// BM25Plus ordering.
    #[default]
    Relevance,
    /// Newest `commit_seq` first, without scoring.
    Recent,
}

/// Normalized `memory` selector. Every field serializes, including `null`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemorySelector {
    pub bank_id: String,
    pub bank_epoch_id: String,
    /// Client order, earlier entries first.
    pub scope_chain: Vec<String>,
    pub snapshot_id: Option<String>,
    pub mode: RecallMode,
}

/// Normalized v2 request without `protocol_version`, which is always 2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PrepareV2Request {
    pub request_key: String,
    pub goal: String,
    pub capabilities: Vec<String>,
    pub session_id: Option<String>,
    pub host_model: Option<String>,
    pub memory: Option<MemorySelector>,
}

/// Removes an optional key. An explicit `null` is not an omission.
fn optional(
    object: &mut Map<String, Value>,
    key: &str,
) -> std::result::Result<Option<Value>, PrepareRefusal> {
    match object.remove(key) {
        Some(Value::Null) => Err(PrepareRefusal::InvalidPayload),
        value => Ok(value),
    }
}

fn string(value: Value) -> std::result::Result<String, PrepareRefusal> {
    match value {
        Value::String(value) => Ok(value),
        _ => Err(PrepareRefusal::InvalidPayload),
    }
}

fn required_string(
    object: &mut Map<String, Value>,
    key: &str,
) -> std::result::Result<String, PrepareRefusal> {
    object
        .remove(key)
        .ok_or(PrepareRefusal::InvalidPayload)
        .and_then(string)
}

fn strings(value: Value) -> std::result::Result<Vec<String>, PrepareRefusal> {
    match value {
        Value::Array(values) => values.into_iter().map(string).collect(),
        _ => Err(PrepareRefusal::InvalidPayload),
    }
}

fn closed(object: &Map<String, Value>) -> std::result::Result<(), PrepareRefusal> {
    if object.is_empty() {
        Ok(())
    } else {
        Err(PrepareRefusal::InvalidPayload)
    }
}

impl MemorySelector {
    fn from_value(value: Value) -> std::result::Result<Self, PrepareRefusal> {
        let Value::Object(mut object) = value else {
            return Err(PrepareRefusal::InvalidPayload);
        };
        let selector = Self {
            bank_id: required_string(&mut object, "bank_id")?,
            bank_epoch_id: required_string(&mut object, "bank_epoch_id")?,
            scope_chain: strings(
                object
                    .remove("scope_chain")
                    .ok_or(PrepareRefusal::InvalidPayload)?,
            )?,
            snapshot_id: optional(&mut object, "snapshot_id")?
                .map(string)
                .transpose()?,
            mode: match optional(&mut object, "mode")?.map(string).transpose()? {
                None => RecallMode::Relevance,
                Some(mode) => match mode.as_str() {
                    "relevance" => RecallMode::Relevance,
                    "recent" => RecallMode::Recent,
                    _ => return Err(PrepareRefusal::InvalidInput("mode")),
                },
            },
        };
        closed(&object)?;
        Ok(selector)
    }

    fn validate(&self) -> std::result::Result<(), PrepareRefusal> {
        // The reserved prefix is reported before any other scope problem.
        if self
            .scope_chain
            .iter()
            .any(|s| s.starts_with("sess:") || s == "@session")
        {
            return Err(PrepareRefusal::ReservedScopePrefix);
        }
        bounded(&self.bank_id, "bank_id")?;
        bounded(&self.bank_epoch_id, "bank_epoch_id")?;
        if self.scope_chain.is_empty() || self.scope_chain.len() > MAX_SCOPE_CHAIN {
            return Err(PrepareRefusal::InvalidInput("scope_chain"));
        }
        for scope in &self.scope_chain {
            if scope.is_empty() || scope.len() > MAX_ID_BYTES || scope.chars().any(char::is_control)
            {
                return Err(PrepareRefusal::InvalidInput("scope_chain"));
            }
        }
        if let Some(id) = &self.snapshot_id
            && !id
                .strip_prefix("snap_")
                .is_some_and(|hex| is_lower_hex(hex, 32))
        {
            return Err(PrepareRefusal::InvalidInput("snapshot_id"));
        }
        Ok(())
    }
}

fn bounded(value: &str, field: &'static str) -> std::result::Result<(), PrepareRefusal> {
    text(value, field, MAX_ID_BYTES).map_err(|_| PrepareRefusal::InvalidInput(field))
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl PrepareV2Request {
    /// `object` is the request without `protocol_version`.
    fn from_object(mut object: Map<String, Value>) -> std::result::Result<Self, PrepareRefusal> {
        let request = Self {
            request_key: required_string(&mut object, "request_key")?,
            goal: required_string(&mut object, "goal")?,
            capabilities: optional(&mut object, "capabilities")?
                .map(strings)
                .transpose()?
                .unwrap_or_default(),
            session_id: optional(&mut object, "session_id")?
                .map(string)
                .transpose()?,
            // `host_model` alone may be an explicit `null`.
            host_model: match object.remove("host_model") {
                None | Some(Value::Null) => None,
                Some(value) => Some(string(value)?),
            },
            memory: optional(&mut object, "memory")?
                .map(MemorySelector::from_value)
                .transpose()?,
        };
        closed(&object)?;
        request.validate()?;
        Ok(request)
    }

    /// Semantic checks; already applied by [`dispatch_prepare`].
    pub fn validate(&self) -> std::result::Result<(), PrepareRefusal> {
        use PrepareRefusal::InvalidInput;
        if let Some(memory) = &self.memory {
            memory.validate()?;
        }
        identifier(&self.request_key).map_err(|_| InvalidInput("request_key"))?;
        text(&self.goal, "goal", MAX_GOAL_BYTES).map_err(|_| InvalidInput("goal"))?;
        if self.capabilities.len() > MAX_CAPABILITIES
            || self.capabilities.iter().any(|c| identifier(c).is_err())
        {
            return Err(InvalidInput("capabilities"));
        }
        if let Some(session) = &self.session_id {
            identifier(session).map_err(|_| InvalidInput("session_id"))?;
        }
        if let Some(model) = &self.host_model {
            text(model, "host_model", MAX_HOST_MODEL_BYTES)
                .map_err(|_| InvalidInput("host_model"))?;
        }
        Ok(())
    }

    /// The idempotency payload: client fields only, defaults filled in, every
    /// key present. Passing this value to the idempotency store makes the
    /// stored hash equal [`Self::payload_hash`].
    pub fn idempotency_preimage(&self) -> Result<Value> {
        let mut request = serde_json::to_value(self).map_err(|_| Error::Internal)?;
        request
            .as_object_mut()
            .ok_or(Error::Internal)?
            .insert("protocol_version".into(), 2.into());
        Ok(json!({ "schema_version": PREPARE_V2_PAYLOAD_SCHEMA, "request": request }))
    }

    /// `idempotency.payload_hash`.
    pub fn payload_hash(&self) -> Result<String> {
        canonical_fingerprint(&self.idempotency_preimage()?)
    }
}

/// The v2 response `request_digest`. `base` is the digest by the unchanged v1
/// rule; `memory_context_sha256` is `None` when no memory text is delivered.
pub fn request_digest_v2(base: &str, memory_context_sha256: Option<&str>) -> Result<String> {
    if !is_lower_hex(base, 64) || memory_context_sha256.is_some_and(|d| !is_lower_hex(d, 64)) {
        return Err(Error::Invalid(
            "request digest input is not a SHA-256".into(),
        ));
    }
    canonical_fingerprint(&json!({
        "schema": REQUEST_DIGEST_V2_SCHEMA,
        "base": base,
        "memory_context_sha256": memory_context_sha256,
    }))
}

/// Requires the key to be present; `null` is still accepted.
fn present<'de, D, T>(deserializer: D) -> std::result::Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryContext {
    /// The whole wrapped text, tags included.
    pub text: String,
    /// Digest of the bytes between the two tags, including both newlines.
    pub sha256: String,
    /// Length of those same bytes.
    pub bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachedStatus {
    NotClaimed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecallReceipt {
    pub receipt_id: String,
    #[serde(deserialize_with = "present")]
    pub snapshot_id: Option<String>,
    pub bank_id: String,
    pub bank_epoch_id: String,
    pub read_watermark_seq: u64,
    pub ns_revoke_seq: u64,
    /// 64 hex digits, or `none` without a usable policy.
    pub policy_digest: String,
    pub offered_ids: Vec<String>,
    pub delivered_ids: Vec<String>,
    pub attached_status: AttachedStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoticeSeverity {
    Warn,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Notice {
    pub finding_key: String,
    pub kind: String,
    pub severity: NoticeSeverity,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrepareV2Response {
    /// Always 2.
    pub protocol_version: u8,
    pub run: Run,
    pub skills: Vec<Skill>,
    pub limitations: Vec<String>,
    #[serde(deserialize_with = "present")]
    pub memory_context: Option<MemoryContext>,
    #[serde(deserialize_with = "present")]
    pub receipt: Option<RecallReceipt>,
    /// Omitted when there is nothing to report; never part of any digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notices: Option<Vec<Notice>>,
    pub request_digest: String,
    pub replayed: bool,
}

impl PrepareV2Response {
    /// Cross-field invariants: memory text exists exactly when something was
    /// delivered, and the receipt lists stay within their bounds.
    pub fn validate(&self) -> Result<()> {
        let bad = |what: &str| Err(Error::Invalid(format!("prepare v2 response: {what}")));
        if self.protocol_version != 2 {
            return bad("protocol_version");
        }
        if !is_lower_hex(&self.request_digest, 64) {
            return bad("request_digest");
        }
        let Some(receipt) = &self.receipt else {
            return if self.memory_context.is_some() {
                bad("memory text without a receipt")
            } else {
                Ok(())
            };
        };
        if receipt.offered_ids.len() > MAX_OFFERED
            || receipt.delivered_ids.len() > MAX_DELIVERED
            || receipt.delivered_ids.len() > receipt.offered_ids.len()
        {
            return bad("receipt item counts");
        }
        if receipt.policy_digest == "none" {
            if !receipt.offered_ids.is_empty() {
                return bad("items offered without a policy");
            }
        } else if !is_lower_hex(&receipt.policy_digest, 64) {
            return bad("policy_digest");
        }
        if self.memory_context.is_some() == receipt.delivered_ids.is_empty() {
            return bad("memory text and delivered ids disagree");
        }
        if self
            .memory_context
            .as_ref()
            .is_some_and(|c| !is_lower_hex(&c.sha256, 64))
        {
            return bad("memory_context.sha256");
        }
        Ok(())
    }
}
