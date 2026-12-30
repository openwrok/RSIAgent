//! Versioned formal authority. Wire values never mint the opaque execution or
//! compiler capabilities in this module. Store reads and fences share the
//! caller's Session; external transport runs after that transaction is closed.
#[cfg(test)]
use crate::bounded_chat::bounded_chat_request;
use crate::bounded_chat::{
    BoundedChatCall, BoundedChatResponse, append_bounded_body, send_bounded_chat,
};
use evo_core::contract::{
    CompileParts, HostCapabilities, ImproverPatch, Profile, ResolvedBundle, SkillPatch,
    SkillSnapshot, SystemSnapshot, compile_bundle, rebase_skill_patch, replay_resolved_bundle,
};
use evo_core::evaluation::CompleteEpisodeCostMeasurements;
use evo_core::evidence::Purpose;
use evo_core::{Context, Error, Result, Role, Strategy, Validate, fingerprint, hash, identifier};
use evo_storage::{Session, Store};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const PROFILE_SCHEMA: &str = "rsia.frozen_compiler_profile.v1";
pub const ROOT_SCHEMA: &str = "rsia.empty_root_authorization.v1";
pub const BINDING_SCHEMA: &str = "rsia.formal_compiler_input_binding.v2";
pub const FORMAL_SCHEMA: &str = "rsia.issued_formal_authority.v2";
pub const HOST_SCHEMA: &str = "rsia.registered_formal_host.v1";
pub const HOST_SCHEMA_V2: &str = "rsia.registered_formal_host.v2";
pub const HOST_SCHEMA_V3: &str = "rsia.registered_formal_host.v3";
pub const PRINCIPAL_SET_OBSERVATION_SCHEMA_V2: &str = "rsia.formal_principal_set_observation.v2";
const SERVING_CONTENT_WITNESS_PREFIX: &str = "formal.serving.content.v1";
pub const PROFILE_SCHEMA_V2: &str = "rsia.frozen_compiler_profile.v2";
pub const PROVIDER_SCHEMA: &str = "rsia.registered_external_provider.v1";
pub const METER_SCHEMA: &str = "rsia.registered_resource_instrumentation.v1";

pub const MAX_DEFAULT_REQUEST_FRAME_BYTES: usize = 1024 * 1024;
pub const MAX_RECORD_COST_REQUEST_FRAME_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES: usize = 5 * 1024 * 1024;
pub const MAX_RESPONSE_FRAME_BYTES: usize = 1024 * 1024;

fn deserialize_required_option<'de, T, D>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer)
}

fn deserialize_required_complete_value<'de, D>(
    deserializer: D,
) -> std::result::Result<Value, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    if matches!(value, Value::Object(_) | Value::String(_) | Value::Null) {
        Ok(value)
    } else {
        Err(serde::de::Error::custom(
            "complete response value must be object, string, or null",
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum OperatorCompleteStatus {
    #[serde(rename = "complete")]
    Complete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompleteOperatorResponse {
    status: OperatorCompleteStatus,
    #[serde(deserialize_with = "deserialize_required_complete_value")]
    value: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum OperatorRefusalStatus {
    #[serde(rename = "refused")]
    Refused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BareOperatorRefusal {
    status: OperatorRefusalStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum OperatorRefusalSchema {
    #[serde(rename = "rsia.formal_operator_refusal.v1")]
    V1,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum OperatorRefusalCode {
    #[serde(rename = "clock_regressed")]
    ClockRegressed,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TypedOperatorRefusal {
    schema_version: OperatorRefusalSchema,
    code: OperatorRefusalCode,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorClockRefusal {
    status: OperatorRefusalStatus,
    error: TypedOperatorRefusal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum CapacityOperatorRefusalCode {
    #[serde(rename = "capacity_conflict")]
    CapacityConflict,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TypedCapacityOperatorRefusal {
    schema_version: OperatorRefusalSchema,
    code: CapacityOperatorRefusalCode,
    details: evo_core::capacity::CapacityConflict,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CapacityOperatorRefusal {
    status: OperatorRefusalStatus,
    error: TypedCapacityOperatorRefusal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormalStateConflictState {
    Reserved,
    Running,
    ReadyForFinal,
    StopRequested,
    Draining,
    EarlyStopped,
    CompleteBatch,
    Invalid,
    CandidateAbsent,
    CandidateDigestMismatch,
    CandidateNotPending,
    CandidateForeignProposer,
    StageContentNotAccepted,
    RootHasFormalControl,
    RootCallOpen,
    RootUnresolved,
    LeaseExpiring,
    CallUncertain,
    RootPricingMismatch,
    TicketUnfinishable,
    PointerMoved,
    ProfileVersionNotNext,
    RegistrationNotLatest,
    RegistrationStale,
    RegistrationChainBroken,
    SourceLineageUnreadable,
    SealMissing,
    CostMissing,
    ProfileRegistrationMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormalRefusalCode {
    FormalPeerRoleMismatch,
    FormalIdempotencyConflict,
    FormalGraderNotIndependent,
    FormalClientMismatch,
    DevChannelActive,
    EvalArmModeForbidsFormal,
    ApprovalMaterialMismatch,
    SourceRevoked,
    HostClassNotRegistered,
    HostCertificationExpired,
    EnvironmentSignatureMissing,
    EvidenceHostClassMismatch,
    EvidenceIngressMismatch,
    DeliverySurfaceChanged,
    TraceContentInUse,
    LegacyProfileNotAccepted,
    LineageLimitExceeded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliverySurfaceMissingCause {
    NoReference,
    RecordAbsent,
    RecordUnreadable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliverySurfaceNotCurrentCause {
    ProfileIdDiffers,
    NotSelected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliverySurfaceIncompatibleCause {
    CapabilitiesDiffer,
    MultipleReferences,
    HostNotV3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum StateConflictCodeTag {
    #[serde(rename = "formal_state_conflict")]
    FormalStateConflict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum DeliveryMissingCodeTag {
    #[serde(rename = "delivery_surface_missing")]
    DeliverySurfaceMissing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum DeliveryNotCurrentCodeTag {
    #[serde(rename = "delivery_surface_not_current")]
    DeliverySurfaceNotCurrent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum DeliveryIncompatibleCodeTag {
    #[serde(rename = "delivery_surface_incompatible")]
    DeliverySurfaceIncompatible,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateConflictDetails {
    state: FormalStateConflictState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeliveryMissingDetails {
    cause: DeliverySurfaceMissingCause,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeliveryNotCurrentDetails {
    cause: DeliverySurfaceNotCurrentCause,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeliveryIncompatibleDetails {
    cause: DeliverySurfaceIncompatibleCause,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateConflictWireError {
    schema_version: OperatorRefusalSchema,
    code: StateConflictCodeTag,
    details: StateConflictDetails,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BareCodeWireError {
    schema_version: OperatorRefusalSchema,
    code: FormalRefusalCode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeliveryMissingWireError {
    schema_version: OperatorRefusalSchema,
    code: DeliveryMissingCodeTag,
    details: DeliveryMissingDetails,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeliveryNotCurrentWireError {
    schema_version: OperatorRefusalSchema,
    code: DeliveryNotCurrentCodeTag,
    details: DeliveryNotCurrentDetails,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeliveryIncompatibleWireError {
    schema_version: OperatorRefusalSchema,
    code: DeliveryIncompatibleCodeTag,
    details: DeliveryIncompatibleDetails,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
enum CodedWireRefusalError {
    StateConflict(StateConflictWireError),
    DeliveryMissing(DeliveryMissingWireError),
    DeliveryNotCurrent(DeliveryNotCurrentWireError),
    DeliveryIncompatible(DeliveryIncompatibleWireError),
    BareCode(BareCodeWireError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CodedOperatorRefusalPacket {
    status: OperatorRefusalStatus,
    error: CodedWireRefusalError,
}

/// Closed set of coded formal-socket refusals (plan2:D-107, plan2:D-113).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormalOperatorRefusal {
    StateConflict(FormalStateConflictState),
    Code(FormalRefusalCode),
    DeliverySurfaceMissing(DeliverySurfaceMissingCause),
    DeliverySurfaceNotCurrent(DeliverySurfaceNotCurrentCause),
    DeliverySurfaceIncompatible(DeliverySurfaceIncompatibleCause),
}

impl FormalOperatorRefusal {
    fn into_wire_packet(self) -> CodedOperatorRefusalPacket {
        let error = match self {
            Self::StateConflict(state) => {
                CodedWireRefusalError::StateConflict(StateConflictWireError {
                    schema_version: OperatorRefusalSchema::V1,
                    code: StateConflictCodeTag::FormalStateConflict,
                    details: StateConflictDetails { state },
                })
            }
            Self::Code(code) => CodedWireRefusalError::BareCode(BareCodeWireError {
                schema_version: OperatorRefusalSchema::V1,
                code,
            }),
            Self::DeliverySurfaceMissing(cause) => {
                CodedWireRefusalError::DeliveryMissing(DeliveryMissingWireError {
                    schema_version: OperatorRefusalSchema::V1,
                    code: DeliveryMissingCodeTag::DeliverySurfaceMissing,
                    details: DeliveryMissingDetails { cause },
                })
            }
            Self::DeliverySurfaceNotCurrent(cause) => {
                CodedWireRefusalError::DeliveryNotCurrent(DeliveryNotCurrentWireError {
                    schema_version: OperatorRefusalSchema::V1,
                    code: DeliveryNotCurrentCodeTag::DeliverySurfaceNotCurrent,
                    details: DeliveryNotCurrentDetails { cause },
                })
            }
            Self::DeliverySurfaceIncompatible(cause) => {
                CodedWireRefusalError::DeliveryIncompatible(DeliveryIncompatibleWireError {
                    schema_version: OperatorRefusalSchema::V1,
                    code: DeliveryIncompatibleCodeTag::DeliverySurfaceIncompatible,
                    details: DeliveryIncompatibleDetails { cause },
                })
            }
        };
        CodedOperatorRefusalPacket {
            status: OperatorRefusalStatus::Refused,
            error,
        }
    }

    fn from_wire_error(error: CodedWireRefusalError) -> Self {
        match error {
            CodedWireRefusalError::StateConflict(e) => Self::StateConflict(e.details.state),
            CodedWireRefusalError::BareCode(e) => Self::Code(e.code),
            CodedWireRefusalError::DeliveryMissing(e) => {
                Self::DeliverySurfaceMissing(e.details.cause)
            }
            CodedWireRefusalError::DeliveryNotCurrent(e) => {
                Self::DeliverySurfaceNotCurrent(e.details.cause)
            }
            CodedWireRefusalError::DeliveryIncompatible(e) => {
                Self::DeliverySurfaceIncompatible(e.details.cause)
            }
        }
    }

    /// Renders the closed client-facing JSON refusal object (plan2:D-107).
    pub fn to_client_refusal(self) -> Value {
        let details = match self {
            Self::StateConflict(state) => {
                ClientRefusalDetails::StateConflict(ClientStateConflictDetails {
                    error_code: StateConflictCodeTag::FormalStateConflict,
                    state,
                })
            }
            Self::Code(code) => ClientRefusalDetails::BareCode(ClientBareCodeDetails {
                error_code: ClientBareCode::Wire(code),
            }),
            Self::DeliverySurfaceMissing(cause) => {
                ClientRefusalDetails::DeliveryMissing(ClientDeliveryMissingDetails {
                    error_code: DeliveryMissingCodeTag::DeliverySurfaceMissing,
                    cause,
                })
            }
            Self::DeliverySurfaceNotCurrent(cause) => {
                ClientRefusalDetails::DeliveryNotCurrent(ClientDeliveryNotCurrentDetails {
                    error_code: DeliveryNotCurrentCodeTag::DeliverySurfaceNotCurrent,
                    cause,
                })
            }
            Self::DeliverySurfaceIncompatible(cause) => {
                ClientRefusalDetails::DeliveryIncompatible(ClientDeliveryIncompatibleDetails {
                    error_code: DeliveryIncompatibleCodeTag::DeliverySurfaceIncompatible,
                    cause,
                })
            }
        };
        serde_json::to_value(ClientOperatorRefusal {
            status: OperatorRefusalStatus::Refused,
            reason: ClientRefusalReason::Conflict,
            details,
        })
        .expect("closed client refusal always serializes")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum ClientRefusalReason {
    #[serde(rename = "conflict")]
    Conflict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum ClientOnlyRefusalCode {
    #[serde(rename = "formal_authority_unavailable")]
    FormalAuthorityUnavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
enum ClientBareCode {
    Wire(FormalRefusalCode),
    ClientOnly(ClientOnlyRefusalCode),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientStateConflictDetails {
    error_code: StateConflictCodeTag,
    state: FormalStateConflictState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientDeliveryMissingDetails {
    error_code: DeliveryMissingCodeTag,
    cause: DeliverySurfaceMissingCause,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientDeliveryNotCurrentDetails {
    error_code: DeliveryNotCurrentCodeTag,
    cause: DeliverySurfaceNotCurrentCause,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientDeliveryIncompatibleDetails {
    error_code: DeliveryIncompatibleCodeTag,
    cause: DeliverySurfaceIncompatibleCause,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientBareCodeDetails {
    error_code: ClientBareCode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
enum ClientRefusalDetails {
    StateConflict(ClientStateConflictDetails),
    DeliveryMissing(ClientDeliveryMissingDetails),
    DeliveryNotCurrent(ClientDeliveryNotCurrentDetails),
    DeliveryIncompatible(ClientDeliveryIncompatibleDetails),
    BareCode(ClientBareCodeDetails),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientOperatorRefusal {
    status: OperatorRefusalStatus,
    reason: ClientRefusalReason,
    details: ClientRefusalDetails,
}

/// Renders the client-only `formal_authority_unavailable` refusal (never sent on wire).
pub fn client_authority_unavailable_refusal() -> Value {
    serde_json::to_value(ClientOperatorRefusal {
        status: OperatorRefusalStatus::Refused,
        reason: ClientRefusalReason::Conflict,
        details: ClientRefusalDetails::BareCode(ClientBareCodeDetails {
            error_code: ClientBareCode::ClientOnly(
                ClientOnlyRefusalCode::FormalAuthorityUnavailable,
            ),
        }),
    })
    .expect("closed client refusal always serializes")
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ReadOperatorRefusal {
    Clock(OperatorClockRefusal),
    Capacity(CapacityOperatorRefusal),
    Coded(CodedOperatorRefusalPacket),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedOperatorError {
    ClockRegressed,
    Capacity(evo_core::capacity::CapacityConflict),
    Coded(FormalOperatorRefusal),
    BareRefused,
    Malformed,
}

enum OperatorOutcome {
    Complete(Value),
    Coded(FormalOperatorRefusal),
    Error(Error),
}

impl From<Result<Value>> for OperatorOutcome {
    fn from(result: Result<Value>) -> Self {
        match result {
            Ok(v) => Self::Complete(v),
            Err(e) => Self::Error(e),
        }
    }
}

fn operator_outcome_response(outcome: &OperatorOutcome) -> Result<Value> {
    match outcome {
        OperatorOutcome::Complete(value) => {
            Ok(serde_json::json!({"status":"complete","value":value}))
        }
        OperatorOutcome::Coded(refusal) => {
            serde_json::to_value(refusal.into_wire_packet()).map_err(|_| Error::Internal)
        }
        OperatorOutcome::Error(err) => match err {
            Error::ClockRegressed => operator_response(&Err(Error::ClockRegressed)),
            Error::Capacity(details) => operator_response(&Err(Error::Capacity(details.clone()))),
            _ => Ok(serde_json::json!({"status":"refused"})),
        },
    }
}

async fn write_operator_outcome_response<W: tokio::io::AsyncWrite + Unpin>(
    stream: &mut W,
    outcome: &OperatorOutcome,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let response = operator_outcome_response(outcome)?;
    let body = serde_json::to_vec(&response).map_err(|_| Error::Internal)?;
    if body.len() > MAX_RESPONSE_FRAME_BYTES {
        return Err(Error::Internal);
    }
    stream
        .write_u32(u32::try_from(body.len()).map_err(|_| Error::Internal)?)
        .await
        .map_err(|_| Error::Internal)?;
    stream.write_all(&body).await.map_err(|_| Error::Internal)?;
    Ok(())
}

fn operator_outcome_after_response(
    outcome: OperatorOutcome,
    response: Result<()>,
) -> Result<Value> {
    match outcome {
        OperatorOutcome::Error(Error::ClockRegressed) => Err(Error::ClockRegressed),
        OperatorOutcome::Complete(value) => {
            response?;
            Ok(value)
        }
        OperatorOutcome::Coded(_) => {
            response?;
            Err(Error::Forbidden)
        }
        OperatorOutcome::Error(err) => {
            response?;
            Err(err)
        }
    }
}

/// Typed formal-socket response decoder distinguishing coded wire refusals,
/// clock/capacity refusals, bare refusals, and malformed packets.
pub fn decode_formal_operator_response_typed(
    bytes: &[u8],
) -> std::result::Result<Value, DecodedOperatorError> {
    if let Ok(complete) = serde_json::from_slice::<CompleteOperatorResponse>(bytes) {
        return serde_json::to_value(complete).map_err(|_| DecodedOperatorError::Malformed);
    }
    match serde_json::from_slice::<ReadOperatorRefusal>(bytes) {
        Ok(ReadOperatorRefusal::Clock(packet)) => match packet.error.code {
            OperatorRefusalCode::ClockRegressed => Err(DecodedOperatorError::ClockRegressed),
        },
        Ok(ReadOperatorRefusal::Capacity(packet)) => {
            Err(DecodedOperatorError::Capacity(packet.error.details))
        }
        Ok(ReadOperatorRefusal::Coded(packet)) => Err(DecodedOperatorError::Coded(
            FormalOperatorRefusal::from_wire_error(packet.error),
        )),
        Err(_) => {
            if serde_json::from_slice::<BareOperatorRefusal>(bytes).is_ok() {
                Err(DecodedOperatorError::BareRefused)
            } else {
                Err(DecodedOperatorError::Malformed)
            }
        }
    }
}

// Only an authenticated execute result chooses this private refusal packet.
fn operator_response(result: &Result<Value>) -> Result<Value> {
    match result {
        Ok(value) => Ok(serde_json::json!({"status":"complete","value":value})),
        Err(Error::ClockRegressed) => serde_json::to_value(OperatorClockRefusal {
            status: OperatorRefusalStatus::Refused,
            error: TypedOperatorRefusal {
                schema_version: OperatorRefusalSchema::V1,
                code: OperatorRefusalCode::ClockRegressed,
            },
        })
        .map_err(|_| Error::Internal),
        Err(Error::Capacity(details)) => serde_json::to_value(CapacityOperatorRefusal {
            status: OperatorRefusalStatus::Refused,
            error: TypedCapacityOperatorRefusal {
                schema_version: OperatorRefusalSchema::V1,
                code: CapacityOperatorRefusalCode::CapacityConflict,
                details: details.clone(),
            },
        })
        .map_err(|_| Error::Internal),
        Err(_) => Ok(serde_json::json!({"status":"refused"})),
    }
}

#[cfg(test)]
async fn write_operator_response<W: tokio::io::AsyncWrite + Unpin>(
    stream: &mut W,
    result: &Result<Value>,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let response = operator_response(result)?;
    let body = serde_json::to_vec(&response).map_err(|_| Error::Internal)?;
    if body.len() > 1024 * 1024 {
        return Err(Error::Internal);
    }
    stream
        .write_u32(u32::try_from(body.len()).map_err(|_| Error::Internal)?)
        .await
        .map_err(|_| Error::Internal)?;
    stream.write_all(&body).await.map_err(|_| Error::Internal)?;
    Ok(())
}

#[cfg(test)]
fn operator_result_after_response(result: Result<Value>, response: Result<()>) -> Result<Value> {
    // An already determined clock refusal must reach the authority loop even
    // when the authenticated peer can no longer receive its response.
    if matches!(&result, Err(Error::ClockRegressed)) {
        return result;
    }
    response?;
    result
}

/// Read only after the caller has authenticated the authority socket's peer.
/// This private wire adds closed refusal packets, with no request-time source.
#[doc(hidden)]
pub fn decode_formal_operator_response(bytes: &[u8]) -> Result<Value> {
    let _: Value = serde_json::from_slice(bytes).map_err(|_| Error::Internal)?;
    match decode_formal_operator_response_typed(bytes) {
        Ok(value) => Ok(value),
        Err(DecodedOperatorError::ClockRegressed) => Err(Error::ClockRegressed),
        Err(DecodedOperatorError::Capacity(details)) => Err(Error::Capacity(details)),
        Err(
            DecodedOperatorError::Coded(_)
            | DecodedOperatorError::BareRefused
            | DecodedOperatorError::Malformed,
        ) => Err(Error::Forbidden),
    }
}

fn digest(value: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::Invalid("expected lowercase SHA256".into()));
    }
    Ok(())
}
fn decode<T: serde::de::DeserializeOwned>(v: Value) -> Result<T> {
    if !v.is_object() {
        return Err(Error::Conflict(
            "stored authority must be a JSON object; quarantine".into(),
        ));
    }
    serde_json::from_value(v)
        .map_err(|_| Error::Conflict("stored authority schema is unreadable; quarantine".into()))
}
async fn admit_external_registration(s: &mut Session, ctx: &Context, id: &str) -> Result<()> {
    if s.object_row(ctx, "artifact", id).await?.is_none() {
        s.admit_capacity(&[(evo_core::capacity::CapacityItem::ExternalService, 1)])
            .await?;
    }
    Ok(())
}
async fn immutable<T: Serialize>(
    s: &mut Session,
    ctx: &Context,
    kind: &str,
    id: &str,
    body: &T,
) -> Result<()> {
    if let Some(old) = s.get::<Value>(ctx, kind, id).await? {
        if content_digest(&old)? != content_digest(body)? {
            return Err(Error::Conflict(
                "immutable authority identity reused".into(),
            ));
        }
        return Ok(());
    }
    s.put(ctx, kind, id, ctx.actor(), body).await
}
/// The canonical content digest: exactly `evo_core::canonical_fingerprint`
/// (object keys sorted at every depth), never a second implementation.
pub fn content_digest<T: Serialize>(body: &T) -> Result<String> {
    evo_core::canonical_fingerprint(body)
}

pub(crate) async fn write_content_witness<T: Serialize>(
    s: &mut Session,
    ctx: &Context,
    kind: &str,
    id: &str,
    body: &T,
) -> Result<()> {
    let operation = match ctx.role() {
        Role::Admin => "formal.admin.content.v1",
        Role::Host => "formal.host.content.v1",
        Role::Evaluator => "formal.evaluator.content.v1",
        _ => return Err(Error::Forbidden),
    };
    let operation = format!("{operation}.{}", fingerprint(&(ctx.namespace(), kind, id))?);
    let entity = fingerprint(&(ctx.namespace(), kind, id, content_digest(body)?))?;
    s.audit(ctx, &operation, &entity).await
}
pub(crate) async fn attest_content<T: Serialize>(
    s: &mut Session,
    ctx: &Context,
    kind: &str,
    id: &str,
    body: &T,
) -> Result<()> {
    write_content_witness(s, ctx, kind, id, body).await?;
    attest_registered_content(s, ctx, kind, id, body).await
}
/// The registered-principal half of content attestation. Formal release
/// mutations run this unchanged guard before the shared content writer.
pub(crate) async fn attest_registered_content<T: Serialize>(
    s: &mut Session,
    ctx: &Context,
    kind: &str,
    id: &str,
    body: &T,
) -> Result<()> {
    if ctx.role() == Role::Admin {
        let value = serde_json::to_value(body).map_err(|_| Error::Internal)?;
        if let Some(host) = registered_subject_host(s, ctx, kind, &value).await? {
            let has_set = s
                .get::<Value>(ctx, "artifact", &format!("formal-principals-{}", host.id))
                .await?
                .is_some();
            if host.complete().is_some() || host.serving().is_some() || has_set {
                record_operator_action(s, ctx, &host, kind, id, body, Role::Admin).await?;
            }
        }
    }
    Ok(())
}
fn serving_content_witness_coords<T: Serialize>(
    namespace: &str,
    kind: &str,
    id: &str,
    body: &T,
) -> Result<(String, String)> {
    let operation = format!(
        "{SERVING_CONTENT_WITNESS_PREFIX}.{}",
        fingerprint(&(namespace, kind, id))?
    );
    let entity = fingerprint(&(namespace, kind, id, content_digest(body)?))?;
    Ok((operation, entity))
}
/// Dedicated V3 serving-process witness writer under `Role::Worker` with
/// `serving_principal.actor` (plan2:D-113). Never routed through
/// `write_content_witness`, which continues to reject `Role::Worker`.
async fn write_serving_content_witness<T: Serialize>(
    s: &mut Session,
    ctx: &Context,
    serving: &ServingPrincipal,
    kind: &str,
    id: &str,
    body: &T,
) -> Result<()> {
    if ctx.role() != Role::Worker || ctx.actor() != serving.actor {
        return Err(Error::Forbidden);
    }
    let (operation, entity) = serving_content_witness_coords(ctx.namespace(), kind, id, body)?;
    s.audit(ctx, &operation, &entity).await
}
/// Dedicated V3 serving-process witness verifier (plan2:D-113). Requires both
/// object row ownership by `serving_principal.actor` and the `Role::Worker`
/// `formal.serving.content.v1.<fp>` audit witness.
async fn require_serving_content_witness(
    s: &mut Session,
    ctx: &Context,
    serving: &ServingPrincipal,
    kind: &str,
    id: &str,
    body: &Value,
) -> Result<()> {
    let row = s.object_row(ctx, kind, id).await?.ok_or_else(|| {
        Error::Conflict("missing authenticated content authorization; quarantine".into())
    })?;
    if row.owner != serving.actor {
        return Err(Error::Conflict(
            "missing authenticated content authorization; quarantine".into(),
        ));
    }
    let (operation, entity) = serving_content_witness_coords(ctx.namespace(), kind, id, body)?;
    if !s
        .has_role_audit_witness(ctx, Role::Worker, &operation, &entity)
        .await?
    {
        return Err(Error::Conflict(
            "missing authenticated content authorization; quarantine".into(),
        ));
    }
    Ok(())
}
pub(crate) async fn require_content_witness(
    s: &mut Session,
    ctx: &Context,
    kind: &str,
    id: &str,
    body: &Value,
    role: Role,
) -> Result<()> {
    let operation = match role {
        Role::Admin => "formal.admin.content.v1",
        Role::Host => "formal.host.content.v1",
        Role::Evaluator => "formal.evaluator.content.v1",
        _ => return Err(Error::Forbidden),
    };
    let operation = format!("{operation}.{}", fingerprint(&(ctx.namespace(), kind, id))?);
    let entity = fingerprint(&(ctx.namespace(), kind, id, content_digest(body)?))?;
    if !s
        .has_role_audit_witness(ctx, role, &operation, &entity)
        .await?
    {
        return Err(Error::Conflict(
            "missing authenticated content authorization; quarantine".into(),
        ));
    }
    Ok(())
}
async fn attested_read<T: serde::de::DeserializeOwned>(
    s: &mut Session,
    ctx: &Context,
    kind: &str,
    id: &str,
    role: Role,
) -> Result<T> {
    let body = s
        .need::<evo_core::contract::StrictJsonValue>(ctx, kind, id)
        .await?
        .0;
    require_content_witness(s, ctx, kind, id, &body, role).await?;
    if role == Role::Admin {
        require_registered_body_authority(s, ctx, kind, id, &body).await?;
    }
    decode(body)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypedContentRef {
    pub kind: String,
    pub id: String,
    pub schema_version: String,
    pub content_digest: String,
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypedContentEdge {
    pub from_kind: String,
    pub from_id: String,
    pub to_kind: String,
    pub to_id: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypedContentClosure {
    pub nodes: Vec<TypedContentRef>,
    pub edges: Vec<TypedContentEdge>,
    pub digest: String,
}
/// An explicit wire registry. A namespace prefix is never a version or kind
/// check: the same id stored under another kind has a different identity.
pub(crate) fn compiler_dependency_schema(kind: &str, schema: &str) -> bool {
    match kind {
        "formal_parent" => schema == "rsia.formal_parent_selection.v1",
        "release" => schema == "rsia.persistent_release.v1",
        "pointer" => schema == "rsia.profile_pointer.v1",
        "receipt" => schema == "rsia.host_application.v1",
        "artifact" => matches!(
            schema,
            PROFILE_SCHEMA
                | PROFILE_SCHEMA_V2
                | ROOT_SCHEMA
                | FORMAL_SCHEMA
                | CURRENT_FORMAL_SCHEMA
                | HOST_SCHEMA
                | HOST_SCHEMA_V2
                | HOST_SCHEMA_V3
                | PROVIDER_SCHEMA
                | PROVIDER_CURRENT_SCHEMA
                | PROVIDER_SOURCE_SCHEMA
                | METER_SCHEMA
                | PRINCIPAL_ACTION_SCHEMA
                | CONTROL_PRINCIPAL_ACTION_SCHEMA
                | "rsia.formal_principal_set_observation.v1"
                | PRINCIPAL_SET_OBSERVATION_SCHEMA_V2
                | "rsia.formal_profile_selection.v1"
                | "rsia.persisted_compiler_binding.v1"
                | "rsia.persisted_compiler_binding.v2"
                | "rsia.authenticated_bundle.v1"
                | "rsia.authenticated_bundle.v2"
                | "rsia.authenticated_bundle.v3"
                | "rsia.actual_formal_provider_capture.v1"
                | "rsia.independent_grade_capture.v1"
                | "rsia.complete_episode_cost.v1"
                | "rsia.trusted_resource_meter.v1"
                | "rsia.host_surface_record.v1"
                | "rsia.host_surface_record.v2"
                | "rsia.run_application.v1"
                | "rsia.run_application.v2"
                | "rsia.run_application.v3"
                | "rsia.host_execution_receipt.v1"
                | "rsia.exploration_artifact_envelope.v1"
                | "rsia.optimization.stage_fact.v1"
                | "rsia.optimization.stage_fact.v2"
                | "rsia.optimization.compiler_use.v1"
                | "rsia.optimization.compiler_use.v2"
                | "rsia.monitoring.environment.v1"
                | "rsia.monitoring.environment.v3"
                | "rsia.monitoring.observation.v1"
                | "rsia.monitoring.development_cycle.v2"
                | "rsia.monitoring.development_report_binding.v1"
                | "rsia.monitoring.consolidation_scope.v1"
                | "rsia.monitoring.consolidation_claim.v1"
                | "rsia.monitoring.consolidation_proposal.v1"
                | "rsia.monitoring.consolidation_proposal.v2"
                | "rsia.monitoring.consolidation_staging.v1"
                | "rsia.monitoring.consolidation_run.v1"
                | "rsia.monitoring.environment_drift.v1"
                | "rsia.legacy_source_selection.v1"
        ),
        _ => false,
    }
}

fn supported_node_schema(kind: &str, id: &str, body: &Value) -> Result<String> {
    // The original source-selection wire has no schema member. Its only
    // supported legacy adapter is the exact core type under its canonical id.
    if kind == "artifact" && id.starts_with("optgrant-") && body.get("schema_version").is_none() {
        let grant: evo_core::evidence::SourceSelection = decode(body.clone())?;
        grant.validate()?;
        if id != format!("optgrant-{}", fingerprint(&grant)?) {
            return Err(Error::Conflict("source grant identity alias".into()));
        }
        return Ok("rsia.legacy_source_selection.v1".into());
    }
    let schema = body
        .get("schema_version")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Conflict("dependency missing typed schema".into()))?;
    let supported = match kind {
        "run" => schema == "rsia.optimization.source.v1",
        "release" => schema == "rsia.persistent_release.v1",
        "formal_parent" => schema == "rsia.formal_parent_selection.v1",
        "pointer" => schema == "rsia.profile_pointer.v1",
        "receipt" => schema == "rsia.host_application.v1",
        "artifact" => matches!(
            schema,
            PROFILE_SCHEMA
                | PROFILE_SCHEMA_V2
                | ROOT_SCHEMA
                | FORMAL_SCHEMA
                | CURRENT_FORMAL_SCHEMA
                | HOST_SCHEMA
                | HOST_SCHEMA_V2
                | HOST_SCHEMA_V3
                | PROVIDER_SCHEMA
                | PROVIDER_CURRENT_SCHEMA
                | PROVIDER_SOURCE_SCHEMA
                | METER_SCHEMA
                | PRINCIPAL_ACTION_SCHEMA
                | CONTROL_PRINCIPAL_ACTION_SCHEMA
                | "rsia.formal_principal_set_observation.v1"
                | PRINCIPAL_SET_OBSERVATION_SCHEMA_V2
                | "rsia.formal_profile_selection.v1"
                | "rsia.persisted_compiler_binding.v1"
                | "rsia.persisted_compiler_binding.v2"
                | "rsia.actual_formal_provider_capture.v1"
                | "rsia.independent_grade_capture.v1"
                | "rsia.complete_episode_cost.v1"
                | "rsia.trusted_resource_meter.v1"
                | "rsia.release_candidate.v1"
                | "rsia.release_candidate.v2"
                | "rsia.host_surface_record.v1"
                | "rsia.host_surface_record.v2"
                | "rsia.run_application.v1"
                | "rsia.run_application.v2"
                | "rsia.run_application.v3"
                | "rsia.typed_artifact_envelope.v1"
                | "rsia.exploration_artifact_envelope.v1"
                | "rsia.optimization.stage_fact.v1"
                | "rsia.optimization.stage_fact.v2"
                | "rsia.optimization.compiler_use.v1"
                | "rsia.optimization.compiler_use.v2"
                | "rsia.monitoring.environment.v1"
                | "rsia.monitoring.environment.v3"
                | "rsia.monitoring.observation.v1"
                | "rsia.monitoring.development_cycle.v2"
                | "rsia.monitoring.development_report_binding.v1"
                | "rsia.monitoring.consolidation_scope.v1"
                | "rsia.monitoring.consolidation_claim.v1"
                | "rsia.monitoring.consolidation_proposal.v1"
                | "rsia.monitoring.consolidation_proposal.v2"
                | "rsia.monitoring.consolidation_staging.v1"
                | "rsia.monitoring.consolidation_run.v1"
                | "rsia.monitoring.environment_drift.v1"
                | "rsia.authenticated_bundle.v1"
                | "rsia.authenticated_bundle.v2"
                | "rsia.authenticated_bundle.v3"
                | "rsia.management_private_input.v2"
                | "rsia.host_execution_receipt.v1"
        ),
        _ => false,
    };
    if !supported {
        return Err(Error::Conflict(
            "unsupported dependency kind/schema/version; quarantine".into(),
        ));
    }
    if body
        .get("id")
        .and_then(Value::as_str)
        .is_some_and(|stored| stored != id)
        || body
            .get("artifact_id")
            .and_then(Value::as_str)
            .is_some_and(|stored| stored != id)
    {
        return Err(Error::Conflict("typed object id alias".into()));
    }
    match schema {
        "rsia.typed_artifact_envelope.v1" => {
            crate::streaming_evaluator::validate_content_envelope(id, body)?;
        }
        "rsia.exploration_artifact_envelope.v1" => {
            crate::exploration::validate_content_envelope(id, body)?;
        }
        PROFILE_SCHEMA | PROFILE_SCHEMA_V2 => {
            let p: LoadedFrozenCompilerProfile = decode(body.clone())?;
            if p.schema_version != schema {
                return Err(Error::Conflict("profile variant schema differs".into()));
            }
        }
        ROOT_SCHEMA => {
            let _: EmptyRootAuthorization = decode(body.clone())?;
        }
        FORMAL_SCHEMA => {
            let _: IssuedFormalAuthority = decode(body.clone())?;
        }
        CURRENT_FORMAL_SCHEMA => {
            let _: ReadIssuedAuthority = decode(body.clone())?;
        }
        HOST_SCHEMA | HOST_SCHEMA_V2 | HOST_SCHEMA_V3 => {
            let h: LoadedRegisteredFormalHost = decode(body.clone())?;
            if h.schema_version != schema {
                return Err(Error::Conflict("host variant schema differs".into()));
            }
            if let Some(serving) = h.serving() {
                serving.validate_content()?;
            }
        }
        PRINCIPAL_ACTION_SCHEMA | CONTROL_PRINCIPAL_ACTION_SCHEMA => {
            let _: PrincipalAction = decode(body.clone())?;
        }
        "rsia.formal_principal_set_observation.v1" => {
            let _: PrincipalSetObservation = decode(body.clone())?;
        }
        PRINCIPAL_SET_OBSERVATION_SCHEMA_V2 => {
            let observation: PrincipalSetObservationV2 = decode(body.clone())?;
            observation.validate_shape()?;
        }
        PROVIDER_SCHEMA => {
            let _: RegisteredExternalProvider = decode(body.clone())?;
        }
        PROVIDER_CURRENT_SCHEMA => {
            let provider: RegisteredExternalProviderV2 = decode(body.clone())?;
            provider.validate_public_fields()?;
        }
        PROVIDER_SOURCE_SCHEMA => {
            let provider: RegisteredExternalProviderV3 = decode(body.clone())?;
            provider.parameters_v2().validate_public_fields()?;
        }
        METER_SCHEMA => {
            let _: RegisteredResourceInstrumentation = decode(body.clone())?;
        }
        "rsia.formal_profile_selection.v1" => {
            let _: ProfileSelection = decode(body.clone())?;
        }
        "rsia.formal_parent_selection.v1" => {
            let _: ParentSelection = decode(body.clone())?;
        }
        "rsia.persisted_compiler_binding.v1" => {
            let _: crate::release_store::PersistedCompilerBinding = decode(body.clone())?;
        }
        "rsia.persisted_compiler_binding.v2" => {
            let r: crate::release_store::CurrentPersistedCompilerBinding = decode(body.clone())?;
            if r.binding.schema_version != CURRENT_BINDING_SCHEMA {
                return Err(Error::Conflict(
                    "current stored compiler binding version differs".into(),
                ));
            }
        }
        "rsia.actual_formal_provider_capture.v1" => {
            let c: FormalProviderCaptureRecord = decode(body.clone())?;
            validate_provider_response(&c)?;
        }
        "rsia.independent_grade_capture.v1" => {
            let _: IndependentGradeCapture = decode(body.clone())?;
        }
        "rsia.complete_episode_cost.v1" => {
            let c: EpisodeCostRecord = decode(body.clone())?;
            c.measurements.validate_complete()?;
        }
        "rsia.trusted_resource_meter.v1" => {
            let c: ResourceMeasurementRecord = decode(body.clone())?;
            validate_meter_response(&c)?;
        }

        "rsia.release_candidate.v2" => {
            let c: crate::release_store::ReadCandidate = decode(body.clone())?;
            if !c.is_current()
                || c.bundle.digest != c.bundle_digest
                || c.bundle.profile_id != c.profile_id
                || c.bundle.parent_digest != c.parent_digest
            {
                return Err(Error::Conflict("typed candidate content mismatch".into()));
            }
        }
        "rsia.release_candidate.v1" => {
            let c: crate::release_store::ReleaseCandidateRecord = decode(body.clone())?;
            if c.bundle.digest != c.bundle_digest
                || c.bundle.profile_id != c.profile_id
                || c.bundle.parent_digest != c.parent_digest
            {
                return Err(Error::Conflict("typed candidate content mismatch".into()));
            }
        }
        "rsia.persistent_release.v1" => {
            let _: crate::release_store::PersistentRelease = decode(body.clone())?;
        }
        "rsia.profile_pointer.v1" => {
            let _: crate::release_store::PersistentProfilePointer = decode(body.clone())?;
        }
        "rsia.host_surface_record.v1" => {
            let _: crate::release_store::HostSurfaceRecord = decode(body.clone())?;
        }
        "rsia.host_surface_record.v2" => {
            let record: crate::release_store::HostSurfaceRecordV2 = decode(body.clone())?;
            crate::release_store::validate_host_record_v2_source(&record)?;
        }
        "rsia.run_application.v1" => {
            let _: crate::release_store::RunApplicationSnapshot = decode(body.clone())?;
        }
        "rsia.run_application.v3" => {
            let record: crate::release_store::RunApplicationSnapshotV3 = decode(body.clone())?;
            crate::release_store::validate_run_application_v3_binding(&record)?;
        }
        "rsia.run_application.v2" => {
            let record: crate::release_store::RunApplicationSnapshotV2 = decode(body.clone())?;
            crate::release_store::validate_run_application_v2_binding(&record)?;
        }
        "rsia.host_application.v1" => {
            let _: crate::release_store::HostApplicationRecord = decode(body.clone())?;
        }
        "rsia.host_execution_receipt.v1" => {
            let _: crate::release_store::TrustedHostExecutionReceipt = decode(body.clone())?;
        }
        "rsia.optimization.stage_fact.v1" | "rsia.optimization.stage_fact.v2" => {
            let f: crate::optimization::StageFact = decode(body.clone())?;
            f.validate()?;
        }
        "rsia.optimization.compiler_use.v1" | "rsia.optimization.compiler_use.v2" => {
            let u: crate::model::ReadCompilerInputUse = decode(body.clone())?;
            if u.artifact_id()? != id {
                return Err(Error::Conflict("compiler use identity alias".into()));
            }
        }
        "rsia.monitoring.environment.v3" => {
            let record: crate::monitoring::EnvironmentIdentityRecordV3 = decode(body.clone())?;
            record.validate()?;
        }
        "rsia.monitoring.environment.v1" => {
            let _: crate::monitoring::EnvironmentIdentityRecord = decode(body.clone())?;
        }
        "rsia.monitoring.observation.v1" => {
            let _: crate::monitoring::DeploymentObservation = decode(body.clone())?;
        }
        "rsia.monitoring.development_cycle.v2" => {
            let _: crate::monitoring::DevelopmentCycleRecord = decode(body.clone())?;
        }
        "rsia.monitoring.development_report_binding.v1" => {
            let _: crate::monitoring::DevelopmentReportBinding = decode(body.clone())?;
        }
        "rsia.monitoring.consolidation_scope.v1" => {
            let _: crate::monitoring::ConsolidationScopeIndex = decode(body.clone())?;
        }
        "rsia.monitoring.consolidation_claim.v1" => {
            let _: crate::monitoring::ConsolidationClaim = decode(body.clone())?;
        }
        "rsia.monitoring.consolidation_proposal.v1" => {
            let _: crate::monitoring::ConsolidationProposal = decode(body.clone())?;
        }
        "rsia.monitoring.consolidation_proposal.v2" => {
            let _: crate::monitoring::CurrentConsolidationProposal = decode(body.clone())?;
        }
        "rsia.monitoring.consolidation_staging.v1" => {
            let _: crate::monitoring::ConsolidationStagingBinding = decode(body.clone())?;
        }
        "rsia.monitoring.consolidation_run.v1" => {
            let _: crate::monitoring::ConsolidationRunRecord = decode(body.clone())?;
        }
        "rsia.monitoring.environment_drift.v1" => {
            let _: crate::monitoring::EnvironmentDriftRecord = decode(body.clone())?;
        }

        "rsia.authenticated_bundle.v3" => {
            let r: crate::compiler::LoadedAuthenticatedBundleRecord = decode(body.clone())?;
            r.validate_content_version()?;
            if r.v3().is_none()
                || r.binding.schema_version != CURRENT_BINDING_SCHEMA
                || r.bundle.schema_version != evo_core::contract::BUNDLE_SCHEMA_V3
                || r.bundle.compiler_version != evo_core::contract::BUNDLE_COMPILER_VERSION_V3
            {
                return Err(Error::Conflict(
                    "compiled bundle alias/version differs".into(),
                ));
            }
        }
        "rsia.authenticated_bundle.v2" => {
            let r: crate::compiler::CurrentAuthenticatedBundleRecord = decode(body.clone())?;
            if r.id != format!("formal-bundle-{}", r.bundle.digest)
                || r.binding.schema_version != CURRENT_BINDING_SCHEMA
                || r.bundle.schema_version != evo_core::contract::BUNDLE_SCHEMA_V3
                || r.bundle.compiler_version != evo_core::contract::BUNDLE_COMPILER_VERSION_V3
            {
                return Err(Error::Conflict(
                    "compiled bundle alias/version differs".into(),
                ));
            }
        }
        "rsia.authenticated_bundle.v1" => {
            let r: crate::compiler::AuthenticatedBundleRecord = decode(body.clone())?;
            if r.id != format!("formal-bundle-{}", r.bundle.digest) {
                return Err(Error::Conflict("compiled bundle alias".into()));
            }
        }
        "rsia.optimization.source.v1" => {
            let source: crate::evidence::StoredTraceAuthority = decode(body.clone())?;
            source.validate()?;
            if source.record.id != id {
                return Err(Error::Conflict("run identity alias".into()));
            }
        }
        _ => return Err(Error::Conflict("unsupported typed dependency".into())),
    }
    Ok(schema.into())
}
/// Traverses every typed edge, retaining every node/edge in the digest.
/// Only a cyclic SCC consisting entirely of same-ticket GA-18 fact relations
/// may pass. Actual receipt/output/call/source bindings are rechecked in this
/// Session; ordinary DAG edges are neither removed nor globally restricted.
pub async fn read_typed_closure(
    s: &mut Session,
    ctx: &Context,
    roots: &[(String, String)],
) -> Result<TypedContentClosure> {
    if roots.len() > 10_000 {
        return Err(Error::Conflict(
            "typed content root count exceeds bound".into(),
        ));
    }
    crate::boxed(|| {
        crate::revocation_gate::ensure_dependencies_live(ctx, s, roots, "formal content")
    })
    .await?;
    let mut pending = roots.to_vec();
    let mut nodes = BTreeMap::new();
    let mut edges = BTreeSet::new();
    let mut total_bytes = 0usize;
    let mut bodies = BTreeMap::new();
    while let Some((kind, id)) = pending.pop() {
        identifier(&kind)?;
        identifier(&id)?;
        if nodes.contains_key(&(kind.clone(), id.clone())) {
            continue;
        }
        if nodes.len() >= 10_000 {
            return Err(Error::Conflict(
                "typed content closure exceeds bound".into(),
            ));
        }
        let body = crate::boxed(|| s.need::<evo_core::contract::StrictJsonValue>(ctx, &kind, &id))
            .await?
            .0;
        let body_bytes = serde_json::to_vec(&body)
            .map_err(|_| Error::Internal)?
            .len();
        total_bytes = total_bytes
            .checked_add(body_bytes)
            .ok_or(Error::Forbidden)?;
        if body_bytes > 4 * 1024 * 1024 || total_bytes > 64 * 1024 * 1024 {
            return Err(Error::Conflict(
                "typed dependency exceeds byte bound".into(),
            ));
        }
        let schema = supported_node_schema(&kind, &id, &body)?;
        let authority_role = match schema.as_str() {
            PROFILE_SCHEMA
            | PROFILE_SCHEMA_V2
            | ROOT_SCHEMA
            | HOST_SCHEMA
            | HOST_SCHEMA_V2
            | HOST_SCHEMA_V3
            | PROVIDER_SCHEMA
            | PROVIDER_CURRENT_SCHEMA
            | PROVIDER_SOURCE_SCHEMA
            | METER_SCHEMA
            | "rsia.formal_profile_selection.v1"
            | "rsia.formal_parent_selection.v1"
            | "rsia.persistent_release.v1"
            | "rsia.profile_pointer.v1"
            | "rsia.host_surface_record.v1"
            | "rsia.host_surface_record.v2" => Some(Role::Admin),
            FORMAL_SCHEMA | CURRENT_FORMAL_SCHEMA | "rsia.independent_grade_capture.v1" => {
                Some(Role::Evaluator)
            }
            "rsia.actual_formal_provider_capture.v1"
            | "rsia.complete_episode_cost.v1"
            | "rsia.trusted_resource_meter.v1"
            | "rsia.run_application.v1"
            | "rsia.run_application.v2"
            | "rsia.run_application.v3"
            | "rsia.host_application.v1"
            | "rsia.host_execution_receipt.v1" => Some(Role::Host),
            _ => None,
        };
        if let Some(role) = authority_role {
            crate::boxed(|| require_content_witness(s, ctx, &kind, &id, &body, role)).await?;
        }
        if authority_role == Some(Role::Admin) {
            crate::boxed(|| require_registered_body_authority(s, ctx, &kind, &id, &body)).await?;
        }
        if schema == "rsia.host_surface_record.v2" {
            crate::boxed(|| {
                crate::release_store::validate_host_surface_v2_live_in_session(s, ctx, &id)
            })
            .await?;
        }
        if matches!(
            schema.as_str(),
            PRINCIPAL_ACTION_SCHEMA | CONTROL_PRINCIPAL_ACTION_SCHEMA
        ) {
            let action: PrincipalAction = decode(body.clone())?;
            let host_body = crate::boxed(|| {
                s.get::<evo_core::contract::StrictJsonValue>(
                    ctx,
                    "artifact",
                    &action.host_registration_id,
                )
            })
            .await?
            .map(|strict| strict.0);
            let is_v3_host = host_body
                .as_ref()
                .and_then(|host| host.get("schema_version").and_then(Value::as_str))
                == Some(HOST_SCHEMA_V3);
            if is_v3_host || action.host_registration_id.starts_with("formal-host-v3-") {
                let host_body = host_body.ok_or(Error::Forbidden)?;
                crate::boxed(|| {
                    require_content_witness(
                        s,
                        ctx,
                        "artifact",
                        &action.host_registration_id,
                        &host_body,
                        Role::Admin,
                    )
                })
                .await?;
                let host: LoadedRegisteredFormalHost = decode(host_body)?;
                let serving_host = host.serving().ok_or(Error::Forbidden)?;
                serving_host.validate(ctx)?;
                let serving = &serving_host.serving_principal;
                if action.host_digest != fingerprint(&host)?
                    || action.authority_uid != serving.uid
                    || action.authority_executable_digest != serving.code_digest
                    || action.authority_pid == 0
                {
                    return Err(Error::Forbidden);
                }
                crate::boxed(|| {
                    require_serving_content_witness(s, ctx, serving, &kind, &id, &body)
                })
                .await?;
            } else {
                crate::boxed(|| {
                    require_content_witness(s, ctx, &kind, &id, &body, Role::Evaluator)
                })
                .await?;
            }
        }
        if schema == PRINCIPAL_SET_OBSERVATION_SCHEMA_V2 {
            let observation: PrincipalSetObservationV2 = decode(body.clone())?;
            observation.validate_shape()?;
            let host_id = observation.principals.host_registration_id.clone();
            let host_body = crate::boxed(|| {
                s.need::<evo_core::contract::StrictJsonValue>(ctx, "artifact", &host_id)
            })
            .await?
            .0;
            crate::boxed(|| {
                require_content_witness(s, ctx, "artifact", &host_id, &host_body, Role::Admin)
            })
            .await?;
            let host: LoadedRegisteredFormalHost = decode(host_body)?;
            let serving_host = host.serving().ok_or(Error::Forbidden)?;
            serving_host.validate(ctx)?;
            observation.principals.validate_serving_host(serving_host)?;
            let serving = &serving_host.serving_principal;
            if observation.id != id
                || observation.id != format!("formal-principals-{}", serving_host.id)
                || observation.namespace != ctx.namespace()
                || observation.host_digest != fingerprint(&host)?
                || observation.serving_uid != serving.uid
                || observation.serving_executable_digest != serving.code_digest
                || observation.serving_workspace != serving.workspace
                || observation.serving_pid == 0
            {
                return Err(Error::Forbidden);
            }
            crate::boxed(|| require_content_witness(s, ctx, &kind, &id, &body, Role::Admin))
                .await?;
            crate::boxed(|| require_serving_content_witness(s, ctx, serving, &kind, &id, &body))
                .await?;
        }
        if schema == "rsia.formal_principal_set_observation.v1" {
            let observation: PrincipalSetObservation = decode(body.clone())?;
            let host_id = &observation.principals.host_registration_id;
            let points_to_v3 = host_id.starts_with("formal-host-v3-")
                || crate::boxed(|| s.get::<Value>(ctx, "artifact", host_id))
                    .await?
                    .and_then(|host| {
                        host.get("schema_version")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    })
                    .as_deref()
                    == Some(HOST_SCHEMA_V3);
            if points_to_v3 {
                return Err(Error::Forbidden);
            }
            crate::boxed(|| require_content_witness(s, ctx, &kind, &id, &body, Role::Admin))
                .await?;
            crate::boxed(|| require_content_witness(s, ctx, &kind, &id, &body, Role::Evaluator))
                .await?;
        }
        if schema == "rsia.typed_artifact_envelope.v1"
            && matches!(
                body["record_kind"].as_str(),
                Some("registered_evaluation_control_v41" | "protected_holdout_v41")
            )
        {
            crate::boxed(|| require_content_witness(s, ctx, &kind, &id, &body, Role::Evaluator))
                .await?;
        }

        let outgoing = crate::boxed(|| s.dependency_edges(ctx, &kind, &id)).await?;
        for (to_kind, to_id) in outgoing {
            edges.insert(TypedContentEdge {
                from_kind: kind.clone(),
                from_id: id.clone(),
                to_kind: to_kind.clone(),
                to_id: to_id.clone(),
            });
            if edges.len() > 100_000 {
                return Err(Error::Conflict("typed closure exceeds edge bound".into()));
            }
            pending.push((to_kind, to_id));
        }
        let content_digest = fingerprint(&body)?;
        bodies.insert((kind.clone(), id.clone()), body);
        nodes.insert(
            (kind.clone(), id.clone()),
            TypedContentRef {
                kind,
                id,
                schema_version: schema,
                content_digest,
            },
        );
    }
    let cyclic_edges = ga18_cyclic_edges(&nodes, &edges, &bodies)?;
    if !cyclic_edges.is_empty() {
        let qualified = crate::boxed(|| {
            crate::streaming_evaluator::ga18_qualified_cycle_edges(
                s,
                ctx,
                &bodies,
                &edges,
                &cyclic_edges,
            )
        })
        .await?;
        if cyclic_edges.iter().any(|edge| !qualified.contains(edge)) {
            return Err(typed_cycle());
        }
    }
    let nodes: Vec<_> = nodes.into_values().collect();
    let edges: Vec<_> = edges.into_iter().collect();
    let digest = fingerprint(&(&nodes, &edges))?;
    Ok(TypedContentClosure {
        nodes,
        edges,
        digest,
    })
}

type Ga18NodeKey = (String, String);

fn typed_cycle() -> Error {
    Error::Conflict("typed content dependency cycle".into())
}

/// Kosaraju over the full graph; no attachment is removed from the graph,
/// returned closure, or digest. Only edges inside a cyclic SCC need GA-18
/// qualification. Both passes use explicit stacks bounded by the node set.
fn ga18_cyclic_edges(
    nodes: &BTreeMap<Ga18NodeKey, TypedContentRef>,
    edges: &BTreeSet<TypedContentEdge>,
    bodies: &BTreeMap<Ga18NodeKey, Value>,
) -> Result<BTreeSet<TypedContentEdge>> {
    let keys: Vec<_> = nodes.keys().cloned().collect();
    let indices: BTreeMap<_, _> = keys
        .iter()
        .cloned()
        .enumerate()
        .map(|(index, key)| (key, index))
        .collect();
    let mut children = vec![Vec::new(); keys.len()];
    let mut parents = vec![Vec::new(); keys.len()];
    for edge in edges {
        let from = *indices
            .get(&(edge.from_kind.clone(), edge.from_id.clone()))
            .ok_or(Error::NotFound)?;
        let to = *indices
            .get(&(edge.to_kind.clone(), edge.to_id.clone()))
            .ok_or(Error::NotFound)?;
        children[from].push(to);
        parents[to].push(from);
    }
    let mut seen = vec![false; keys.len()];
    let mut order = Vec::with_capacity(keys.len());
    for start in 0..keys.len() {
        if seen[start] {
            continue;
        }
        seen[start] = true;
        let mut stack = vec![(start, 0usize)];
        while let Some((node, cursor)) = stack.last_mut() {
            if *cursor == children[*node].len() {
                let finished = *node;
                stack.pop();
                order.push(finished);
            } else {
                let child = children[*node][*cursor];
                *cursor += 1;
                if !seen[child] {
                    seen[child] = true;
                    stack.push((child, 0));
                }
            }
        }
    }
    let mut component = vec![usize::MAX; keys.len()];
    let mut sizes = Vec::new();
    for start in order.into_iter().rev() {
        if component[start] != usize::MAX {
            continue;
        }
        let label = sizes.len();
        component[start] = label;
        let mut count = 0usize;
        let mut pending = vec![start];
        while let Some(node) = pending.pop() {
            count += 1;
            for parent in &parents[node] {
                if component[*parent] == usize::MAX {
                    component[*parent] = label;
                    pending.push(*parent);
                }
            }
        }
        sizes.push(count);
    }
    let record_kind = |key: &Ga18NodeKey| -> Option<&'static str> {
        let body = bodies.get(key)?;
        if key.0 != "artifact" || body["schema_version"] != "rsia.typed_artifact_envelope.v1" {
            return None;
        }
        match body["record_kind"].as_str() {
            Some("evaluation_ticket_v2") => Some("evaluation_ticket_v2"),
            Some("execution_receipt_v2") => Some("execution_receipt_v2"),
            Some("independent_grader_receipt_v2") => Some("independent_grader_receipt_v2"),
            _ => None,
        }
    };
    let mut attached = vec![false; sizes.len()];
    let mut cyclic = BTreeSet::new();
    for edge in edges {
        let from_key = (edge.from_kind.clone(), edge.from_id.clone());
        let to_key = (edge.to_kind.clone(), edge.to_id.clone());
        let from = indices[&from_key];
        let to = indices[&to_key];
        let label = component[from];
        if label != component[to] || (sizes[label] == 1 && from != to) {
            continue;
        }
        let relation = (record_kind(&from_key), record_kind(&to_key));
        match relation {
            (
                Some("evaluation_ticket_v2"),
                Some("execution_receipt_v2" | "independent_grader_receipt_v2"),
            ) => {
                attached[label] = true;
            }
            (Some("execution_receipt_v2"), Some("evaluation_ticket_v2"))
            | (Some("independent_grader_receipt_v2"), Some("execution_receipt_v2")) => {}
            _ => return Err(typed_cycle()),
        }
        cyclic.insert(edge.clone());
    }
    for edge in &cyclic {
        let from = indices[&(edge.from_kind.clone(), edge.from_id.clone())];
        if !attached[component[from]] {
            return Err(typed_cycle());
        }
    }
    Ok(cyclic)
}
pub async fn verify_typed_closure(
    s: &mut Session,
    ctx: &Context,
    roots: &[(String, String)],
    expected: &TypedContentClosure,
) -> Result<()> {
    let actual = read_typed_closure(s, ctx, roots).await?;
    if fingerprint(&actual)? != fingerprint(expected)? {
        return Err(Error::Conflict(
            "typed content changed or undeclared dependency read".into(),
        ));
    }
    Ok(())
}
async fn edges(
    s: &mut Session,
    ctx: &Context,
    kind: &str,
    id: &str,
    refs: &[TypedContentRef],
) -> Result<()> {
    for r in refs {
        s.put_edge(ctx, kind, id, &r.kind, &r.id).await?;
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredFormalHost {
    pub id: String,
    pub schema_version: String,
    pub namespace: String,
    pub host_id: String,
    pub host_version: String,
    pub code_digest: String,
    pub grader_code_digest: String,
    pub host_uid: u32,
    pub grader_uid: u32,
    pub administrator_uid: u32,
    pub host_workspace: String,
    pub grader_workspace: String,
    pub grader_credential_environment_key: String,
    /// Authenticated credential/principal identities, not Context actor aliases.
    pub host_principal: String,
    pub grader_principal: String,
    pub administrator_principal: String,
    pub worker_principal: String,
    pub credential_binding_digest: String,
    pub isolated_workspace_digest: String,
    pub grader_workspace_digest: String,
    pub snapshot: SystemSnapshot,
    pub capabilities: HostCapabilities,
    pub host_surface_digest: String,
    pub adapter_digest: String,
    pub authorized_by: String,
}
impl RegisteredFormalHost {
    fn validate(&self, ctx: &Context) -> Result<()> {
        if self.schema_version != HOST_SCHEMA
            || self.namespace != ctx.namespace()
            || self.snapshot.host_id != self.host_id
            || self.snapshot.host_version != self.host_version
        {
            return Err(Error::Conflict("host registration scope mismatch".into()));
        }
        for v in [
            &self.id,
            &self.host_id,
            &self.host_version,
            &self.host_principal,
            &self.grader_principal,
            &self.administrator_principal,
            &self.worker_principal,
        ] {
            identifier(v)?;
        }
        let principals: BTreeSet<_> = [
            &self.host_principal,
            &self.grader_principal,
            &self.administrator_principal,
            &self.worker_principal,
        ]
        .into_iter()
        .collect();
        if principals.len() != 4 || self.isolated_workspace_digest == self.grader_workspace_digest {
            return Err(Error::Forbidden);
        }
        if self.host_uid == self.grader_uid
            || self.host_uid == self.administrator_uid
            || self.grader_uid == self.administrator_uid
            || self.host_workspace == self.grader_workspace
        {
            return Err(Error::Forbidden);
        }
        digest(&self.grader_code_digest)?;
        for v in [
            &self.code_digest,
            &self.credential_binding_digest,
            &self.isolated_workspace_digest,
            &self.grader_workspace_digest,
            &self.host_surface_digest,
            &self.adapter_digest,
        ] {
            digest(v)?;
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredFormalHostV2 {
    pub id: String,
    pub schema_version: String,
    pub namespace: String,
    pub host_id: String,
    pub host_version: String,
    pub code_digest: String,
    pub grader_code_digest: String,
    pub host_uid: u32,
    pub grader_uid: u32,
    pub administrator_uid: u32,
    pub host_workspace: String,
    pub grader_workspace: String,
    pub grader_credential_environment_key: String,
    /// Authenticated credential/principal identities, not Context actor aliases.
    pub host_principal: String,
    pub grader_principal: String,
    pub administrator_principal: String,
    pub worker_principal: String,
    pub credential_binding_digest: String,
    pub isolated_workspace_digest: String,
    pub grader_workspace_digest: String,
    pub snapshot: evo_core::contract::SystemSnapshotV3,
    pub capabilities: HostCapabilities,
    pub host_surface_digest: String,
    pub adapter_digest: String,
    pub authorized_by: String,
}
#[derive(Debug, Clone)]
pub struct RegisteredFormalHostView {
    pub id: String,
    pub schema_version: String,
    pub namespace: String,
    pub host_id: String,
    pub host_version: String,
    pub code_digest: String,
    pub grader_code_digest: String,
    pub host_uid: u32,
    pub grader_uid: u32,
    pub administrator_uid: u32,
    pub host_workspace: String,
    pub grader_workspace: String,
    pub grader_credential_environment_key: String,
    /// Authenticated credential/principal identities, not Context actor aliases.
    pub host_principal: String,
    pub grader_principal: String,
    pub administrator_principal: String,
    pub worker_principal: String,
    pub credential_binding_digest: String,
    pub isolated_workspace_digest: String,
    pub grader_workspace_digest: String,
    pub snapshot: evo_core::contract::LoadedSystemSnapshot,
    pub capabilities: HostCapabilities,
    pub host_surface_digest: String,
    pub adapter_digest: String,
    pub authorized_by: String,
}
#[derive(Debug, Clone)]
enum RegisteredFormalHostOriginal {
    Legacy(RegisteredFormalHost),
    Complete(RegisteredFormalHostV2),
    Serving(RegisteredFormalHostV3),
}
#[derive(Debug, Clone)]
pub struct LoadedRegisteredFormalHost {
    original: Box<RegisteredFormalHostOriginal>,
    view: Box<RegisteredFormalHostView>,
}
impl LoadedRegisteredFormalHost {
    fn from_original(original: RegisteredFormalHostOriginal) -> Self {
        macro_rules! view {
            ($value:expr) => {{
                let value = $value;
                RegisteredFormalHostView {
                    id: value.id.clone(),
                    schema_version: value.schema_version.clone(),
                    namespace: value.namespace.clone(),
                    host_id: value.host_id.clone(),
                    host_version: value.host_version.clone(),
                    code_digest: value.code_digest.clone(),
                    grader_code_digest: value.grader_code_digest.clone(),
                    host_uid: value.host_uid,
                    grader_uid: value.grader_uid,
                    administrator_uid: value.administrator_uid,
                    host_workspace: value.host_workspace.clone(),
                    grader_workspace: value.grader_workspace.clone(),
                    grader_credential_environment_key: value
                        .grader_credential_environment_key
                        .clone(),
                    host_principal: value.host_principal.clone(),
                    grader_principal: value.grader_principal.clone(),
                    administrator_principal: value.administrator_principal.clone(),
                    worker_principal: value.worker_principal.clone(),
                    credential_binding_digest: value.credential_binding_digest.clone(),
                    isolated_workspace_digest: value.isolated_workspace_digest.clone(),
                    grader_workspace_digest: value.grader_workspace_digest.clone(),
                    snapshot: value.snapshot.clone().into(),
                    capabilities: value.capabilities.clone(),
                    host_surface_digest: value.host_surface_digest.clone(),
                    adapter_digest: value.adapter_digest.clone(),
                    authorized_by: value.authorized_by.clone(),
                }
            }};
        }
        let view = match &original {
            RegisteredFormalHostOriginal::Legacy(v) => view!(v),
            RegisteredFormalHostOriginal::Complete(v) => view!(v),
            RegisteredFormalHostOriginal::Serving(v) => view!(v),
        };
        Self {
            original: Box::new(original),
            view: Box::new(view),
        }
    }
    pub fn complete(&self) -> Option<&RegisteredFormalHostV2> {
        match self.original.as_ref() {
            RegisteredFormalHostOriginal::Complete(v) => Some(v),
            _ => None,
        }
    }
    pub fn serving(&self) -> Option<&RegisteredFormalHostV3> {
        match self.original.as_ref() {
            RegisteredFormalHostOriginal::Serving(v) => Some(v),
            _ => None,
        }
    }
    pub fn legacy(&self) -> Option<&RegisteredFormalHost> {
        match self.original.as_ref() {
            RegisteredFormalHostOriginal::Legacy(v) => Some(v),
            _ => None,
        }
    }
    fn validate(&self, ctx: &Context) -> Result<()> {
        match self.original.as_ref() {
            RegisteredFormalHostOriginal::Legacy(v) => v.validate(ctx),
            RegisteredFormalHostOriginal::Complete(v) => v.validate(ctx),
            RegisteredFormalHostOriginal::Serving(v) => v.validate(ctx),
        }
    }
}
impl From<RegisteredFormalHost> for LoadedRegisteredFormalHost {
    fn from(v: RegisteredFormalHost) -> Self {
        Self::from_original(RegisteredFormalHostOriginal::Legacy(v))
    }
}
impl From<RegisteredFormalHostV2> for LoadedRegisteredFormalHost {
    fn from(v: RegisteredFormalHostV2) -> Self {
        Self::from_original(RegisteredFormalHostOriginal::Complete(v))
    }
}
impl From<RegisteredFormalHostV3> for LoadedRegisteredFormalHost {
    fn from(v: RegisteredFormalHostV3) -> Self {
        Self::from_original(RegisteredFormalHostOriginal::Serving(v))
    }
}
impl std::ops::Deref for LoadedRegisteredFormalHost {
    type Target = RegisteredFormalHostView;
    fn deref(&self) -> &Self::Target {
        &self.view
    }
}
impl Serialize for LoadedRegisteredFormalHost {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> std::result::Result<S::Ok, S::Error> {
        match self.original.as_ref() {
            RegisteredFormalHostOriginal::Legacy(v) => v.serialize(ser),
            RegisteredFormalHostOriginal::Complete(v) => v.serialize(ser),
            RegisteredFormalHostOriginal::Serving(v) => v.serialize(ser),
        }
    }
}
impl<'de> Deserialize<'de> for LoadedRegisteredFormalHost {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let value = evo_core::contract::StrictJsonValue::deserialize(d)?.0;
        match value.get("schema_version").and_then(Value::as_str) {
            Some(HOST_SCHEMA) => serde_json::from_value::<RegisteredFormalHost>(value)
                .map(Self::from)
                .map_err(serde::de::Error::custom),
            Some(HOST_SCHEMA_V2) => serde_json::from_value::<RegisteredFormalHostV2>(value)
                .map(Self::from)
                .map_err(serde::de::Error::custom),
            Some(HOST_SCHEMA_V3) => serde_json::from_value::<RegisteredFormalHostV3>(value)
                .map(Self::from)
                .map_err(serde::de::Error::custom),
            _ => Err(serde::de::Error::custom(
                "unsupported RegisteredFormalHost schema",
            )),
        }
    }
}

impl RegisteredFormalHostV2 {
    fn validate(&self, ctx: &Context) -> Result<()> {
        if self.namespace != ctx.namespace() {
            return Err(Error::Conflict("host registration scope mismatch".into()));
        }
        self.validate_content()
    }
    /// Content legality only; this never observes an OS principal or a peer.
    pub fn validate_content(&self) -> Result<()> {
        if self.schema_version != HOST_SCHEMA_V2 {
            return Err(Error::Conflict("host registration scope mismatch".into()));
        }
        self.validate_fields()?;
        if self.id != self.recompute_id()? {
            return Err(Error::Conflict("complete formal host id differs".into()));
        }
        Ok(())
    }
    /// The rules of the fields V3 shares, apart from schema and id.
    fn validate_fields(&self) -> Result<()> {
        if self.snapshot.host_id != self.host_id || self.snapshot.host_version != self.host_version
        {
            return Err(Error::Conflict("host registration scope mismatch".into()));
        }
        for v in [
            &self.id,
            &self.host_id,
            &self.host_version,
            &self.host_principal,
            &self.grader_principal,
            &self.administrator_principal,
            &self.worker_principal,
        ] {
            identifier(v)?;
        }
        let principals: BTreeSet<_> = [
            &self.host_principal,
            &self.grader_principal,
            &self.administrator_principal,
            &self.worker_principal,
        ]
        .into_iter()
        .collect();
        if principals.len() != 4 || self.isolated_workspace_digest == self.grader_workspace_digest {
            return Err(Error::Forbidden);
        }
        if self.host_uid == self.grader_uid
            || self.host_uid == self.administrator_uid
            || self.grader_uid == self.administrator_uid
            || self.host_workspace == self.grader_workspace
        {
            return Err(Error::Forbidden);
        }
        digest(&self.grader_code_digest)?;
        for v in [
            &self.code_digest,
            &self.credential_binding_digest,
            &self.isolated_workspace_digest,
            &self.grader_workspace_digest,
            &self.host_surface_digest,
            &self.adapter_digest,
        ] {
            digest(v)?;
        }
        evo_core::model_protocol::verify_registered_chat_wire_v1_snapshot(&self.snapshot)?;
        identifier(&self.namespace)?;
        for capability in self
            .capabilities
            .available
            .iter()
            .chain(&self.capabilities.granted)
        {
            identifier(capability)?;
        }
        if !self
            .capabilities
            .granted
            .is_subset(&self.capabilities.available)
        {
            return Err(Error::Forbidden);
        }
        Ok(())
    }
    pub fn recompute_id(&self) -> Result<String> {
        let mut value = serde_json::to_value(self).map_err(|_| Error::Internal)?;
        value.as_object_mut().ok_or(Error::Internal)?.remove("id");
        Ok(format!(
            "formal-host-v2-{}",
            evo_core::canonical_fingerprint(&(HOST_SCHEMA_V2, value))?
        ))
    }
}
/// Names the engine keeps for its own contexts; no registered principal of a V3
/// host may take one.
const RESERVED_ACTORS: [&str; 6] = [
    "rsia-engine-worker",
    "rsia-dev-executor",
    "rsia-dev-grader",
    "rsia-engine-dev-executor",
    "rsia-engine-dev-grader",
    "rsia-restore-scrub",
];

/// The process that carries a V3 host's authority: it owns the store and the
/// socket and signs the witnesses, which V1 and V2 left to the grader.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServingPrincipal {
    pub uid: u32,
    pub actor: String,
    pub code_digest: String,
    pub workspace: String,
    /// Digest of the credential held in `credential_environment_key`.
    pub principal: String,
    pub credential_environment_key: String,
}

/// The V2 fields in their order, then `serving_principal`. A record of its own,
/// not a V2 record with an optional field.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredFormalHostV3 {
    pub id: String,
    pub schema_version: String,
    pub namespace: String,
    pub host_id: String,
    pub host_version: String,
    pub code_digest: String,
    pub grader_code_digest: String,
    pub host_uid: u32,
    pub grader_uid: u32,
    pub administrator_uid: u32,
    pub host_workspace: String,
    pub grader_workspace: String,
    pub grader_credential_environment_key: String,
    pub host_principal: String,
    pub grader_principal: String,
    pub administrator_principal: String,
    pub worker_principal: String,
    pub credential_binding_digest: String,
    pub isolated_workspace_digest: String,
    pub grader_workspace_digest: String,
    pub snapshot: evo_core::contract::SystemSnapshotV3,
    pub capabilities: HostCapabilities,
    pub host_surface_digest: String,
    pub adapter_digest: String,
    pub authorized_by: String,
    pub serving_principal: ServingPrincipal,
}
impl ServingPrincipal {
    /// The rules of the record by itself.
    pub fn validate(&self) -> Result<()> {
        identifier(&self.actor)?;
        refuse_reserved(&self.actor)?;
        digest(&self.code_digest)?;
        digest(&self.principal)?;
        if self.workspace.is_empty() {
            return Err(Error::Invalid("invalid_input".into()));
        }
        Ok(())
    }
}
fn refuse_reserved(actor: &str) -> Result<()> {
    if RESERVED_ACTORS.contains(&actor) {
        return Err(Error::Invalid("invalid_input".into()));
    }
    Ok(())
}
impl RegisteredFormalHostV3 {
    fn validate(&self, ctx: &Context) -> Result<()> {
        if self.namespace != ctx.namespace() {
            return Err(Error::Conflict("host registration scope mismatch".into()));
        }
        self.validate_content()
    }
    /// The V2 record with the same field values, for the rules and pairing the
    /// two share. It is never written anywhere.
    fn shared_fields(&self) -> RegisteredFormalHostV2 {
        RegisteredFormalHostV2 {
            id: self.id.clone(),
            schema_version: HOST_SCHEMA_V2.into(),
            namespace: self.namespace.clone(),
            host_id: self.host_id.clone(),
            host_version: self.host_version.clone(),
            code_digest: self.code_digest.clone(),
            grader_code_digest: self.grader_code_digest.clone(),
            host_uid: self.host_uid,
            grader_uid: self.grader_uid,
            administrator_uid: self.administrator_uid,
            host_workspace: self.host_workspace.clone(),
            grader_workspace: self.grader_workspace.clone(),
            grader_credential_environment_key: self.grader_credential_environment_key.clone(),
            host_principal: self.host_principal.clone(),
            grader_principal: self.grader_principal.clone(),
            administrator_principal: self.administrator_principal.clone(),
            worker_principal: self.worker_principal.clone(),
            credential_binding_digest: self.credential_binding_digest.clone(),
            isolated_workspace_digest: self.isolated_workspace_digest.clone(),
            grader_workspace_digest: self.grader_workspace_digest.clone(),
            snapshot: self.snapshot.clone(),
            capabilities: self.capabilities.clone(),
            host_surface_digest: self.host_surface_digest.clone(),
            adapter_digest: self.adapter_digest.clone(),
            authorized_by: self.authorized_by.clone(),
        }
    }
    /// Content legality only; this never observes an OS principal or a peer.
    /// The record names no administrator workspace, so the serving workspace is
    /// compared with the Host's and the Grader's.
    pub fn validate_content(&self) -> Result<()> {
        if self.schema_version != HOST_SCHEMA_V3 {
            return Err(Error::Conflict("host registration scope mismatch".into()));
        }
        self.shared_fields().validate_fields()?;
        let serving = &self.serving_principal;
        serving.validate()?;
        if [self.host_uid, self.grader_uid, self.administrator_uid].contains(&serving.uid)
            || serving.workspace == self.host_workspace
            || serving.workspace == self.grader_workspace
        {
            return Err(Error::Forbidden);
        }
        if self.id != self.recompute_id()? {
            return Err(Error::Conflict("complete formal host id differs".into()));
        }
        Ok(())
    }
    pub fn recompute_id(&self) -> Result<String> {
        let mut value = serde_json::to_value(self).map_err(|_| Error::Internal)?;
        value.as_object_mut().ok_or(Error::Internal)?.remove("id");
        Ok(format!(
            "formal-host-v3-{}",
            evo_core::canonical_fingerprint(&(HOST_SCHEMA_V3, value))?
        ))
    }
}
impl RegisteredPrincipalSet {
    /// Pure data pairing of a V3 host, its four principals and its serving
    /// process. The serving process takes the Worker's uid and shares no actor
    /// or credential with any of the four.
    pub fn validate_serving_host(&self, host: &RegisteredFormalHostV3) -> Result<()> {
        host.validate_content()?;
        let shared = LoadedRegisteredFormalHost::from(host.shared_fields());
        // The credential binding covers the four principals only, as for V2.
        self.validate_pairing(&shared, self.credential_binding_digest_v2()?)?;
        let serving = &host.serving_principal;
        if serving.uid != self.worker.uid {
            return Err(Error::Forbidden);
        }
        for principal in [&self.host, &self.grader, &self.administrator, &self.worker] {
            refuse_reserved(&principal.actor)?;
            if principal.actor == serving.actor || principal.credential_digest == serving.principal
            {
                return Err(Error::Forbidden);
            }
        }
        Ok(())
    }
}
pub const PRINCIPALS_SCHEMA: &str = "rsia.registered_formal_principals.v1";
pub const PRINCIPAL_ACTION_SCHEMA: &str = "rsia.observed_principal_action.v1";
/// Actual incoming Evaluator authorization, distinct from the legacy service
/// self-observation used for control registration. Other v1 actions stay v1.
pub const CONTROL_PRINCIPAL_ACTION_SCHEMA: &str = "rsia.observed_control_principal_action.v2";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredPrincipal {
    pub uid: u32,
    pub actor: String,
    pub principal: String,
    /// SHA256 commitment to a distinct private bearer credential. The bearer
    /// itself is accepted only over a kernel-authenticated local connection.
    pub credential_digest: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredPrincipalSet {
    pub id: String,
    pub schema_version: String,
    pub namespace: String,
    pub host_registration_id: String,
    pub version: u64,
    pub host: RegisteredPrincipal,
    pub grader: RegisteredPrincipal,
    pub administrator: RegisteredPrincipal,
    pub worker: RegisteredPrincipal,
}
impl RegisteredPrincipalSet {
    pub fn binding_digest(&self) -> Result<String> {
        fingerprint(self)
    }
    pub fn validate(&self, host: &RegisteredFormalHost) -> Result<()> {
        self.validate_loaded(&host.clone().into())
    }
    /// New Host2 pairs credentials before its locator exists. The full Set F
    /// remains the binding for every authority/action/cap consumer.
    pub fn credential_binding_digest_v2(&self) -> Result<String> {
        #[derive(Serialize)]
        struct Credentials<'a> {
            schema_version: &'static str,
            namespace: &'a str,
            version: u64,
            host: &'a RegisteredPrincipal,
            grader: &'a RegisteredPrincipal,
            administrator: &'a RegisteredPrincipal,
            worker: &'a RegisteredPrincipal,
        }
        evo_core::canonical_fingerprint(&(
            "rsia.formal_host.credential_binding.v2",
            Credentials {
                schema_version: "rsia.formal_principal_credentials.v2",
                namespace: &self.namespace,
                version: self.version,
                host: &self.host,
                grader: &self.grader,
                administrator: &self.administrator,
                worker: &self.worker,
            },
        ))
    }
    /// Pure data pairing; no registration, operator capability or OS authority.
    pub fn validate_complete_host(&self, host: &RegisteredFormalHostV2) -> Result<()> {
        self.validate_loaded(&host.clone().into())
    }
    fn validate_loaded(&self, host: &LoadedRegisteredFormalHost) -> Result<()> {
        if let Some(serving) = host.serving() {
            return self.validate_serving_host(serving);
        }
        let credentials = match host.complete() {
            Some(complete) => {
                complete.validate_content()?;
                self.credential_binding_digest_v2()?
            }
            None => self.binding_digest()?,
        };
        self.validate_pairing(host, credentials)
    }
    /// The set against the host it names, whose credential binding must be
    /// `credentials`.
    fn validate_pairing(&self, host: &RegisteredFormalHostView, credentials: String) -> Result<()> {
        if self.schema_version != PRINCIPALS_SCHEMA
            || self.version == 0
            || self.namespace != host.namespace
            || self.host_registration_id != host.id
            || self.id != format!("formal-principals-{}", host.id)
            || self.host.uid != host.host_uid
            || self.grader.uid != host.grader_uid
            || self.administrator.uid != host.administrator_uid
            || self.host.principal != host.host_principal
            || self.grader.principal != host.grader_principal
            || self.administrator.principal != host.administrator_principal
            || self.worker.principal != host.worker_principal
            || credentials != host.credential_binding_digest
        {
            return Err(Error::Forbidden);
        }
        let all = [&self.host, &self.grader, &self.administrator, &self.worker];
        for p in all {
            identifier(&p.actor)?;
            identifier(&p.principal)?;
            digest(&p.credential_digest)?;
        }
        if all.iter().map(|p| p.uid).collect::<BTreeSet<_>>().len() != 4
            || all.iter().map(|p| &p.actor).collect::<BTreeSet<_>>().len() != 4
            || all
                .iter()
                .map(|p| &p.principal)
                .collect::<BTreeSet<_>>()
                .len()
                != 4
            || all
                .iter()
                .map(|p| &p.credential_digest)
                .collect::<BTreeSet<_>>()
                .len()
                != 4
        {
            return Err(Error::Forbidden);
        }
        Ok(())
    }
    fn principal(&self, role: Role) -> Result<&RegisteredPrincipal> {
        match role {
            Role::Host => Ok(&self.host),
            Role::Evaluator => Ok(&self.grader),
            Role::Admin => Ok(&self.administrator),
            Role::Worker => Ok(&self.worker),
            _ => Err(Error::Forbidden),
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrincipalSetObservation {
    id: String,
    schema_version: String,
    namespace: String,
    host_digest: String,
    principals: RegisteredPrincipalSet,
    grader_pid: u32,
    grader_uid: u32,
    grader_executable_digest: String,
    grader_workspace: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrincipalSetObservationV2 {
    id: String,
    schema_version: String,
    namespace: String,
    host_digest: String,
    principals: RegisteredPrincipalSet,
    serving_pid: u32,
    serving_uid: u32,
    serving_executable_digest: String,
    serving_workspace: String,
}
impl PrincipalSetObservationV2 {
    fn validate_shape(&self) -> Result<()> {
        if self.schema_version != PRINCIPAL_SET_OBSERVATION_SCHEMA_V2
            || self.principals.schema_version != PRINCIPALS_SCHEMA
            || self.serving_pid == 0
        {
            return Err(Error::Forbidden);
        }
        digest(&self.host_digest)?;
        digest(&self.serving_executable_digest)?;
        for principal in [
            &self.principals.host,
            &self.principals.grader,
            &self.principals.administrator,
            &self.principals.worker,
        ] {
            digest(&principal.credential_digest)?;
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrincipalAction {
    id: String,
    schema_version: String,
    namespace: String,
    host_registration_id: String,
    host_digest: String,
    principal_set_digest: String,
    role: Role,
    actor: String,
    uid: u32,
    principal: String,
    credential_digest: String,
    subject_kind: String,
    subject_id: String,
    subject_content_digest: String,
    operation: String,
    authenticated_request_digest: String,
    peer_uid: u32,
    peer_gid: Option<u32>,
    peer_pid: Option<u32>,
    authority_pid: u32,
    authority_uid: u32,
    authority_executable_digest: String,
}
/// Self-reported client process identity supplied on V3 socket commands that
/// persist client executable/workspace fields. Never trusted as identity
/// evidence and never filled from registered host records by the server.
#[derive(Debug, Clone)]
struct ClientSelfReport {
    code_digest: String,
    workspace: String,
}
/// Private fields and no Deserialize/Clone. Only kernel peer authentication
/// plus the independently observed authority process can enter this scope.
struct OperatorCredential {
    namespace: String,
    actor: String,
    role: Role,
    host_digest: String,
    principals: RegisteredPrincipalSet,
    peer: crate::executor::ObservedPeerIdentity,
    authority: crate::executor::ObservedProcessIdentity,
    operation: String,
    request_digest: String,
    client_self_report: Option<ClientSelfReport>,
}
tokio::task_local! { static OPERATOR_CREDENTIAL: OperatorCredential; }

async fn registered_subject_host(
    s: &mut Session,
    ctx: &Context,
    kind: &str,
    body: &Value,
) -> Result<Option<LoadedRegisteredFormalHost>> {
    let schema = body
        .get("schema_version")
        .and_then(Value::as_str)
        .unwrap_or("");
    let host_id = match schema {
        HOST_SCHEMA | HOST_SCHEMA_V2 | HOST_SCHEMA_V3 => {
            body.get("id").and_then(Value::as_str).map(str::to_owned)
        }
        PROFILE_SCHEMA
        | PROFILE_SCHEMA_V2
        | ROOT_SCHEMA
        | PROVIDER_SCHEMA
        | PROVIDER_CURRENT_SCHEMA
        | PROVIDER_SOURCE_SCHEMA
        | METER_SCHEMA => body
            .get("host_registration_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
        "rsia.formal_profile_selection.v1" => {
            let id = body["registration_id"].as_str().ok_or(Error::Forbidden)?;
            let profile = s
                .need::<evo_core::contract::StrictJsonValue>(ctx, "artifact", id)
                .await?
                .0;
            require_content_witness(s, ctx, "artifact", id, &profile, Role::Admin).await?;
            Some(
                profile["host_registration_id"]
                    .as_str()
                    .ok_or(Error::Forbidden)?
                    .into(),
            )
        }
        "rsia.formal_parent_selection.v1" => {
            let selection: ParentSelection = decode(body.clone())?;
            Some(match selection.authority {
                ParentAuthority::EmptyRoot { id } => {
                    let root: Value = s.need(ctx, "artifact", &id).await?;
                    require_content_witness(s, ctx, "artifact", &id, &root, Role::Admin).await?;
                    root["host_registration_id"]
                        .as_str()
                        .ok_or(Error::Forbidden)?
                        .to_string()
                }
                ParentAuthority::ApprovedRelease { release_id } => {
                    let release: Value = s.need(ctx, "release", &release_id).await?;
                    require_content_witness(s, ctx, "release", &release_id, &release, Role::Admin)
                        .await?;
                    host_id_for_profile(
                        s,
                        ctx,
                        release["profile_id"].as_str().ok_or(Error::Forbidden)?,
                    )
                    .await?
                }
            })
        }
        "rsia.profile_pointer.v1" | "rsia.persistent_release.v1" => Some(
            host_id_for_profile(s, ctx, body["profile_id"].as_str().ok_or(Error::Forbidden)?)
                .await?,
        ),
        _ => None,
    };
    if let Some(id) = host_id {
        let host_body = s
            .need::<evo_core::contract::StrictJsonValue>(ctx, "artifact", &id)
            .await?
            .0;
        require_content_witness(s, ctx, "artifact", &id, &host_body, Role::Admin).await?;
        let host: LoadedRegisteredFormalHost = decode(host_body)?;
        host.validate(ctx)?;
        Ok(Some(host))
    } else {
        let _ = kind;
        Ok(None)
    }
}
async fn host_id_for_profile(s: &mut Session, ctx: &Context, profile_id: &str) -> Result<String> {
    let selection_id = format!("formal-profile-{profile_id}");
    let selection: Value = s.need(ctx, "artifact", &selection_id).await?;
    require_content_witness(s, ctx, "artifact", &selection_id, &selection, Role::Admin).await?;
    let profile_id = selection["registration_id"]
        .as_str()
        .ok_or(Error::Forbidden)?;
    let profile = s
        .need::<evo_core::contract::StrictJsonValue>(ctx, "artifact", profile_id)
        .await?
        .0;
    require_content_witness(s, ctx, "artifact", profile_id, &profile, Role::Admin).await?;
    Ok(profile["host_registration_id"]
        .as_str()
        .ok_or(Error::Forbidden)?
        .into())
}
pub(crate) async fn require_registered_body_authority(
    s: &mut Session,
    ctx: &Context,
    kind: &str,
    id: &str,
    body: &Value,
) -> Result<()> {
    if kind == "artifact"
        && body.get("schema_version").and_then(Value::as_str) == Some(PROVIDER_SOURCE_SCHEMA)
    {
        return require_provider_v3_registered_source(s, ctx, id, body).await;
    }
    if let Some(host) = registered_subject_host(s, ctx, kind, body).await? {
        let has_set = s
            .get::<Value>(ctx, "artifact", &format!("formal-principals-{}", host.id))
            .await?
            .is_some();
        if host.complete().is_some() || host.serving().is_some() || has_set {
            require_principal_action(s, ctx, &host, kind, id, body, Role::Admin).await?;
        }
    }
    Ok(())
}
async fn principal_set(
    s: &mut Session,
    ctx: &Context,
    host: &LoadedRegisteredFormalHost,
) -> Result<RegisteredPrincipalSet> {
    let id = format!("formal-principals-{}", host.id);
    let body = s
        .need::<evo_core::contract::StrictJsonValue>(ctx, "artifact", &id)
        .await?
        .0;
    require_content_witness(s, ctx, "artifact", &id, &body, Role::Admin).await?;
    if let Some(serving_host) = host.serving() {
        serving_host.validate(ctx)?;
        let serving = &serving_host.serving_principal;
        require_serving_content_witness(s, ctx, serving, "artifact", &id, &body).await?;
        let observation: PrincipalSetObservationV2 = decode(body)?;
        observation.validate_shape()?;
        observation.principals.validate_serving_host(serving_host)?;
        if observation.id != id
            || observation.schema_version != PRINCIPAL_SET_OBSERVATION_SCHEMA_V2
            || observation.namespace != ctx.namespace()
            || observation.host_digest != fingerprint(host)?
            || observation.serving_uid != serving.uid
            || observation.serving_executable_digest != serving.code_digest
            || observation.serving_workspace != serving.workspace
            || observation.serving_pid == 0
        {
            return Err(Error::Forbidden);
        }
        return Ok(observation.principals);
    }
    require_content_witness(s, ctx, "artifact", &id, &body, Role::Evaluator).await?;
    let observation: PrincipalSetObservation = decode(body)?;
    observation.principals.validate_loaded(host)?;
    if observation.id != id
        || observation.schema_version != "rsia.formal_principal_set_observation.v1"
        || observation.namespace != ctx.namespace()
        || observation.host_digest != fingerprint(host)?
        || observation.grader_uid != host.grader_uid
        || observation.grader_executable_digest != host.grader_code_digest
        || observation.grader_workspace != host.grader_workspace
        || observation.grader_pid == 0
    {
        return Err(Error::Forbidden);
    }
    Ok(observation.principals)
}
fn process_principal(
    ctx: &Context,
    host: &LoadedRegisteredFormalHost,
    set: &RegisteredPrincipalSet,
    role: Role,
) -> Result<crate::executor::ObservedProcessIdentity> {
    if let Some(serving_host) = host.serving() {
        if role != Role::Worker {
            return Err(Error::Forbidden);
        }
        set.validate_serving_host(serving_host)?;
        let serving = &serving_host.serving_principal;
        if ctx.role() != Role::Worker || ctx.actor() != serving.actor {
            return Err(Error::Forbidden);
        }
        let bearer =
            std::env::var(&serving.credential_environment_key).map_err(|_| Error::Forbidden)?;
        if bearer.len() < 32 || bearer.len() > 4096 || hash(bearer.as_bytes()) != serving.principal
        {
            return Err(Error::Forbidden);
        }
        return crate::executor::observe_registered_process(
            serving.uid,
            &serving.code_digest,
            &serving.workspace,
        );
    }
    let p = set.principal(role)?;
    if ctx.role() != role || ctx.actor() != p.actor {
        return Err(Error::Forbidden);
    }
    let (code, workspace, key) = match role {
        Role::Evaluator => (
            &host.grader_code_digest,
            &host.grader_workspace,
            &host.grader_credential_environment_key,
        ),
        _ => return Err(Error::Forbidden),
    };
    let bearer = std::env::var(key).map_err(|_| Error::Forbidden)?;
    if bearer.len() < 32 || bearer.len() > 4096 || hash(bearer.as_bytes()) != p.credential_digest {
        return Err(Error::Forbidden);
    }
    crate::executor::observe_registered_process(p.uid, code, workspace)
}
async fn observe_host_principal(
    s: &mut Session,
    ctx: &Context,
    host: &LoadedRegisteredFormalHost,
    profile: &LoadedFrozenCompilerProfile,
) -> Result<crate::executor::ObservedProcessIdentity> {
    let set = principal_set(s, ctx, host).await?;
    let provider: FrozenProviderRegistration = attested_read(
        s,
        ctx,
        "artifact",
        &profile.provider_registration_id,
        Role::Admin,
    )
    .await?;
    let bearer =
        std::env::var(&provider.credential_environment_key).map_err(|_| Error::Forbidden)?;
    if ctx.role() != Role::Host
        || ctx.actor() != set.host.actor
        || bearer.len() < 32
        || bearer.len() > 4096
        || hash(bearer.as_bytes()) != set.host.credential_digest
        || provider.host_registration_id != host.id
    {
        return Err(Error::Forbidden);
    }
    crate::executor::observe_registered_process(
        set.host.uid,
        &host.code_digest,
        &host.host_workspace,
    )
}
async fn record_operator_action<T: Serialize>(
    s: &mut Session,
    ctx: &Context,
    host: &LoadedRegisteredFormalHost,
    kind: &str,
    id: &str,
    body: &T,
    expected: Role,
) -> Result<()> {
    let set = principal_set(s, ctx, host).await?;
    let (principal, peer, authority, operation, request_digest) = OPERATOR_CREDENTIAL
        .try_with(|cap| {
            if cap.role != expected
                || ctx.role() != expected
                || cap.namespace != ctx.namespace()
                || cap.actor != ctx.actor()
                || cap.host_digest != fingerprint(host)?
                || cap.principals.binding_digest()? != set.binding_digest()?
            {
                return Err(Error::Forbidden);
            }
            Ok((
                set.principal(expected)?.clone(),
                cap.peer.clone(),
                cap.authority.clone(),
                cap.operation.clone(),
                cap.request_digest.clone(),
            ))
        })
        .map_err(|_| Error::Forbidden)??;
    let expected_authority_uid = match host.serving() {
        Some(serving_host) => serving_host.serving_principal.uid,
        None => set.grader.uid,
    };
    if peer.uid() != principal.uid || authority.uid != expected_authority_uid {
        return Err(Error::Forbidden);
    }
    let control_action = expected == Role::Evaluator && operation == "register_control";
    // The action is a closure node of every ticket and report that depends on
    // the subject, so rewriting it for an unchanged subject (a repeated
    // command) would change those closures.
    if !control_action && keep_first_action(s, ctx, host, kind, id, body, expected).await? {
        // No record is written here, so this row is the trace of the call. One
        // command can reach this more than once: each time leaves a row.
        let kept = principal_action_id(kind, id, expected)?;
        s.audit(ctx, "formal.principal.kept", &kept).await?;
        return Ok(());
    }
    let action = PrincipalAction {
        id: if control_action {
            control_principal_action_id(kind, id)?
        } else {
            principal_action_id(kind, id, expected)?
        },
        schema_version: if control_action {
            CONTROL_PRINCIPAL_ACTION_SCHEMA
        } else {
            PRINCIPAL_ACTION_SCHEMA
        }
        .into(),
        namespace: ctx.namespace().into(),
        host_registration_id: host.id.clone(),
        host_digest: fingerprint(host)?,
        principal_set_digest: set.binding_digest()?,
        role: expected,
        actor: principal.actor,
        uid: principal.uid,
        principal: principal.principal,
        credential_digest: principal.credential_digest,
        subject_kind: kind.into(),
        subject_id: id.into(),
        subject_content_digest: content_digest(body)?,
        operation,
        authenticated_request_digest: request_digest,
        peer_uid: peer.uid(),
        peer_gid: Some(peer.gid()),
        peer_pid: peer.pid(),
        authority_pid: authority.pid,
        authority_uid: authority.uid,
        authority_executable_digest: authority.executable_digest,
    };
    persist_principal_action(s, ctx, host, &set, action).await
}
/// `true`: the stored action already covers these exact subject bytes and still
/// verifies, so the first record stays. `false`: none is stored, or it covers
/// other bytes, so this call's action is written. An action that covers these
/// bytes but no longer verifies is an error: it is never replaced. So is a
/// stored action that cannot be read, because the bytes it covers are unknown.
async fn keep_first_action<T: Serialize>(
    s: &mut Session,
    ctx: &Context,
    host: &LoadedRegisteredFormalHost,
    kind: &str,
    id: &str,
    body: &T,
    role: Role,
) -> Result<bool> {
    let action_id = principal_action_id(kind, id, role)?;
    let Some(stored) = s.get::<Value>(ctx, "artifact", &action_id).await? else {
        return Ok(false);
    };
    if decode::<PrincipalAction>(stored)?.subject_content_digest != content_digest(body)? {
        return Ok(false);
    }
    require_principal_action(s, ctx, host, kind, id, body, role)
        .await
        .inspect_err(|error| {
            tracing::warn!(action = %action_id, %error, "kept principal action does not verify");
        })?;
    Ok(true)
}
fn principal_action_id(kind: &str, id: &str, role: Role) -> Result<String> {
    Ok(format!(
        "principal-action-{}",
        fingerprint(&(kind, id, role))?
    ))
}
fn control_principal_action_id(kind: &str, id: &str) -> Result<String> {
    Ok(format!(
        "principal-action-{}",
        fingerprint(&(kind, id, Role::Evaluator, CONTROL_PRINCIPAL_ACTION_SCHEMA))?
    ))
}

fn control_request_digest(
    control: &crate::streaming_evaluator::RegisteredEvaluationControl,
) -> Result<String> {
    FormalOperatorCommand::RegisterControl {
        control: Box::new(control.clone()),
    }
    .authentication_digest()
}

/// This pure preflight runs before root-budget reads or registration writes.
/// A supplied Context alone cannot turn the grader service into a delegate.
pub(crate) fn authenticate_control_registration(
    ctx: &Context,
    control: &crate::streaming_evaluator::RegisteredEvaluationControl,
) -> Result<()> {
    if control.evidence_scope == crate::streaming_evaluator::EvaluationEvidenceScope::ProgramFixture
    {
        return Ok(());
    }
    let expected_digest = control_request_digest(control)?;
    OPERATOR_CREDENTIAL
        .try_with(|cap| {
            if cap.role != Role::Evaluator
                || ctx.role() != Role::Evaluator
                || cap.actor != ctx.actor()
                || cap.namespace != ctx.namespace()
                || cap.principals.namespace != ctx.namespace()
                || cap.actor != cap.principals.grader.actor
                || cap.peer.uid() != cap.principals.grader.uid
                || cap.operation != "register_control"
                || cap.request_digest != expected_digest
            {
                return Err(Error::Forbidden);
            }
            Ok(())
        })
        .map_err(|_| Error::Forbidden)?
}
fn current_control_request_digest(
    control: &crate::streaming_evaluator::RegisteredEvaluationControlV3,
) -> Result<String> {
    FormalOperatorCommand::RegisterControlCurrent {
        control: Box::new(control.clone()),
    }
    .authentication_digest()
}
fn read_control_request_digest(
    control: &crate::streaming_evaluator::ReadRegisteredEvaluationControl,
) -> Result<String> {
    if control.schema_version == crate::streaming_evaluator::RegisteredEvaluationControlV3::SCHEMA {
        current_control_request_digest(control.current()?)
    } else {
        control_request_digest(control)
    }
}
pub(crate) fn authenticate_current_control_registration(
    ctx: &Context,
    control: &crate::streaming_evaluator::RegisteredEvaluationControlV3,
) -> Result<()> {
    if control.evidence_scope == crate::streaming_evaluator::EvaluationEvidenceScope::ProgramFixture
    {
        return Ok(());
    }
    let expected_digest = current_control_request_digest(control)?;
    OPERATOR_CREDENTIAL
        .try_with(|cap| {
            if cap.role != Role::Evaluator
                || ctx.role() != Role::Evaluator
                || cap.actor != ctx.actor()
                || cap.namespace != ctx.namespace()
                || cap.principals.namespace != ctx.namespace()
                || cap.actor != cap.principals.grader.actor
                || cap.peer.uid() != cap.principals.grader.uid
                || cap.operation != "register_control"
                || cap.request_digest != expected_digest
            {
                return Err(Error::Forbidden);
            }
            Ok(())
        })
        .map_err(|_| Error::Forbidden)?
}
async fn persist_principal_action(
    s: &mut Session,
    ctx: &Context,
    host: &LoadedRegisteredFormalHost,
    set: &RegisteredPrincipalSet,
    action: PrincipalAction,
) -> Result<()> {
    if let Some(serving_host) = host.serving() {
        let serving = &serving_host.serving_principal;
        let authority = Context::new(ctx.namespace(), &serving.actor, Role::Worker)?;
        process_principal(&authority, host, set, Role::Worker)?;
        s.put(
            &authority,
            "artifact",
            &action.id,
            authority.actor(),
            &action,
        )
        .await?;
        write_serving_content_witness(s, &authority, serving, "artifact", &action.id, &action)
            .await?;
        s.put_edge(&authority, "artifact", &action.id, "artifact", &set.id)
            .await?;
        return s
            .put_edge(
                &authority,
                &action.subject_kind,
                &action.subject_id,
                "artifact",
                &action.id,
            )
            .await;
    }
    let grader = Context::new(ctx.namespace(), &set.grader.actor, Role::Evaluator)?;
    // A real grader process/capability produced this witness. Worker/Admin role
    // switching never reaches this write with a deserialized capability.
    process_principal(&grader, host, set, Role::Evaluator)?;
    s.put(&grader, "artifact", &action.id, grader.actor(), &action)
        .await?;
    write_content_witness(s, &grader, "artifact", &action.id, &action).await?;
    s.put_edge(&grader, "artifact", &action.id, "artifact", &set.id)
        .await?;
    s.put_edge(
        &grader,
        &action.subject_kind,
        &action.subject_id,
        "artifact",
        &action.id,
    )
    .await
}
async fn record_grader_action<T: Serialize>(
    s: &mut Session,
    ctx: &Context,
    host: &LoadedRegisteredFormalHost,
    kind: &str,
    id: &str,
    body: &T,
    operation: &str,
) -> Result<()> {
    let set = principal_set(s, ctx, host).await?;
    let p = &set.grader;
    if let Some(serving_host) = host.serving() {
        if ctx.role() != Role::Evaluator || ctx.actor() != p.actor {
            return Err(Error::Forbidden);
        }
        let serving = &serving_host.serving_principal;
        let authority_ctx = Context::new(ctx.namespace(), &serving.actor, Role::Worker)?;
        let observed = process_principal(&authority_ctx, host, &set, Role::Worker)?;
        let peer = OPERATOR_CREDENTIAL
            .try_with(|cap| -> Result<crate::executor::ObservedPeerIdentity> {
                if cap.role != Role::Evaluator
                    || cap.namespace != ctx.namespace()
                    || cap.actor != p.actor
                    || cap.host_digest != fingerprint(host)?
                    || cap.principals.binding_digest()? != set.binding_digest()?
                    || cap.peer.uid() != p.uid
                    || cap.authority.uid != serving.uid
                    || cap.authority.uid != observed.uid
                    || cap.authority.pid != observed.pid
                    || cap.authority.executable_digest != observed.executable_digest
                {
                    return Err(Error::Forbidden);
                }
                Ok(cap.peer.clone())
            })
            .map_err(|_| Error::Forbidden)??;
        let peer_pid = peer.pid().ok_or(Error::Forbidden)?;
        if peer_pid == 0 || peer_pid == observed.pid {
            return Err(Error::Forbidden);
        }
        let action = PrincipalAction {
            id: principal_action_id(kind, id, Role::Evaluator)?,
            schema_version: PRINCIPAL_ACTION_SCHEMA.into(),
            namespace: ctx.namespace().into(),
            host_registration_id: host.id.clone(),
            host_digest: fingerprint(host)?,
            principal_set_digest: set.binding_digest()?,
            role: Role::Evaluator,
            actor: p.actor.clone(),
            uid: p.uid,
            principal: p.principal.clone(),
            credential_digest: p.credential_digest.clone(),
            subject_kind: kind.into(),
            subject_id: id.into(),
            subject_content_digest: content_digest(body)?,
            operation: operation.into(),
            authenticated_request_digest: content_digest(body)?,
            peer_uid: peer.uid(),
            peer_gid: Some(peer.gid()),
            peer_pid: Some(peer_pid),
            authority_pid: observed.pid,
            authority_uid: observed.uid,
            authority_executable_digest: observed.executable_digest,
        };
        return persist_principal_action(s, ctx, host, &set, action).await;
    }
    let observed = process_principal(ctx, host, &set, Role::Evaluator)?;
    let action = PrincipalAction {
        id: principal_action_id(kind, id, Role::Evaluator)?,
        schema_version: PRINCIPAL_ACTION_SCHEMA.into(),
        namespace: ctx.namespace().into(),
        host_registration_id: host.id.clone(),
        host_digest: fingerprint(host)?,
        principal_set_digest: set.binding_digest()?,
        role: Role::Evaluator,
        actor: p.actor.clone(),
        uid: p.uid,
        principal: p.principal.clone(),
        credential_digest: p.credential_digest.clone(),
        subject_kind: kind.into(),
        subject_id: id.into(),
        subject_content_digest: content_digest(body)?,
        operation: operation.into(),
        authenticated_request_digest: content_digest(body)?,
        peer_uid: p.uid,
        peer_gid: None,
        peer_pid: Some(observed.pid),
        authority_pid: observed.pid,
        authority_uid: observed.uid,
        authority_executable_digest: observed.executable_digest,
    };
    persist_principal_action(s, ctx, host, &set, action).await
}
async fn require_principal_action<T: Serialize>(
    s: &mut Session,
    ctx: &Context,
    host: &LoadedRegisteredFormalHost,
    kind: &str,
    id: &str,
    body: &T,
    role: Role,
) -> Result<RegisteredPrincipal> {
    // Closure validation is nested in ticket, report, and release readers. Keep
    // this authorization state machine off their default-size thread stacks.
    Box::pin(async {
        let set = principal_set(s, ctx, host).await?;
        let body_value = serde_json::to_value(body).map_err(|_| Error::Internal)?;
        let control = if role == Role::Evaluator
            && matches!(
                body_value["schema_version"].as_str(),
                Some(
                    crate::streaming_evaluator::RegisteredEvaluationControl::SCHEMA
                        | crate::streaming_evaluator::RegisteredEvaluationControl::SCHEMA_V1
                        | crate::streaming_evaluator::RegisteredEvaluationControlV3::SCHEMA
                )
            ) {
            Some(decode::<
                crate::streaming_evaluator::ReadRegisteredEvaluationControl,
            >(body_value)?)
        } else {
            None
        };
        let action_id = if control.is_some() {
            control_principal_action_id(kind, id)?
        } else {
            principal_action_id(kind, id, role)?
        };
        if control.is_some()
            && s.get::<Value>(ctx, "artifact", &action_id).await?.is_none()
            && s.get::<Value>(ctx, "artifact", &principal_action_id(kind, id, role)?)
                .await?
                .is_some()
        {
            return Err(Error::Conflict(
                "legacy control authorization cannot authorize new formal consumption".into(),
            ));
        }
        let action_body = s
            .need::<evo_core::contract::StrictJsonValue>(ctx, "artifact", &action_id)
            .await?
            .0;
        match host.serving() {
            Some(serving_host) => {
                require_serving_content_witness(
                    s,
                    ctx,
                    &serving_host.serving_principal,
                    "artifact",
                    &action_id,
                    &action_body,
                )
                .await?;
            }
            None => {
                require_content_witness(
                    s,
                    ctx,
                    "artifact",
                    &action_id,
                    &action_body,
                    Role::Evaluator,
                )
                .await?;
            }
        }
        let action: PrincipalAction = decode(action_body)?;
        let p = set.principal(role)?;
        let (expected_authority_uid, expected_authority_code_digest) = match host.serving() {
            Some(serving_host) => (
                serving_host.serving_principal.uid,
                serving_host.serving_principal.code_digest.as_str(),
            ),
            None => (set.grader.uid, host.grader_code_digest.as_str()),
        };
        if action.id != action_id
            || action.schema_version
                != if control.is_some() {
                    CONTROL_PRINCIPAL_ACTION_SCHEMA
                } else {
                    PRINCIPAL_ACTION_SCHEMA
                }
            || action.namespace != ctx.namespace()
            || action.role != role
            || action.actor != p.actor
            || action.uid != p.uid
            || action.peer_uid != p.uid
            || action.principal != p.principal
            || action.credential_digest != p.credential_digest
            || action.host_registration_id != host.id
            || action.host_digest != fingerprint(host)?
            || action.principal_set_digest != set.binding_digest()?
            || action.subject_kind != kind
            || action.subject_id != id
            || action.subject_content_digest != content_digest(body)?
            || action.authority_uid != expected_authority_uid
            || action.authority_executable_digest != expected_authority_code_digest
            || action.authority_pid == 0
        {
            return Err(Error::Conflict(
                "actual proposer/approver credential binding is missing or stale".into(),
            ));
        }
        digest(&action.authenticated_request_digest)?;
        if let Some(control) = &control
            && (action.operation != "register_control"
                || action.authenticated_request_digest != read_control_request_digest(control)?
                || action.peer_gid.is_none())
        {
            return Err(Error::Conflict(
                "control authorization differs from the authenticated request".into(),
            ));
        }
        let valid_operation = match role {
            Role::Worker => action.operation == "stage",
            Role::Admin => matches!(
                action.operation.as_str(),
                "bootstrap"
                    | "register_provider"
                    | "register_meter"
                    | "freeze_profile"
                    | "empty_root"
                    | "approve"
                    | "canary"
                    | "activate"
                    | "rollback"
            ),
            Role::Evaluator => matches!(
                action.operation.as_str(),
                "register_control" | "issue_report"
            ),
            _ => false,
        };
        if !valid_operation {
            return Err(Error::Forbidden);
        }
        Ok(p.clone())
    })
    .await
}
async fn require_registered_admin(
    s: &mut Session,
    ctx: &Context,
    host: &LoadedRegisteredFormalHost,
) -> Result<()> {
    if s.get::<Value>(ctx, "artifact", &format!("formal-principals-{}", host.id))
        .await?
        .is_none()
    {
        return if host.complete().is_some() || host.serving().is_some() {
            Err(Error::Forbidden)
        } else {
            Ok(())
        };
    }
    let set = principal_set(s, ctx, host).await?;
    OPERATOR_CREDENTIAL
        .try_with(|cap| {
            if ctx.role() != Role::Admin
                || cap.role != Role::Admin
                || cap.actor != ctx.actor()
                || cap.namespace != ctx.namespace()
                || cap.peer.uid() != set.administrator.uid
                || cap.host_digest != fingerprint(host)?
                || cap.principals.binding_digest()? != set.binding_digest()?
            {
                return Err(Error::Forbidden);
            }
            Ok(())
        })
        .map_err(|_| Error::Forbidden)?
}

pub(crate) async fn verify_candidate_principals(
    s: &mut Session,
    ctx: &Context,
    host_id: &str,
    candidate: &crate::release_store::ReleaseCandidateRecord,
    control: &crate::streaming_evaluator::ReadRegisteredEvaluationControl,
) -> Result<RegisteredPrincipalSet> {
    let host: LoadedRegisteredFormalHost =
        attested_read(s, ctx, "artifact", host_id, Role::Admin).await?;
    let set = principal_set(s, ctx, &host).await?;
    let worker = require_principal_action(
        s,
        ctx,
        &host,
        "artifact",
        &candidate.id,
        candidate,
        Role::Worker,
    )
    .await?;
    let grader = require_principal_action(
        s,
        ctx,
        &host,
        "artifact",
        &crate::streaming_evaluator::storage_id("registered_evaluation_control_v41", &control.id)?,
        control,
        Role::Evaluator,
    )
    .await?;
    if candidate.proposer_actor != worker.actor
        || control.proposer_actor != worker.actor
        || control.evaluator_actor != grader.actor
        || control.approver_actor != set.administrator.actor
        || control.executor_actor != set.host.actor
        || control.evidence_scope
            != crate::streaming_evaluator::EvaluationEvidenceScope::RegisteredExternalHost
    {
        return Err(Error::Forbidden);
    }
    Ok(set)
}
pub(crate) async fn verify_release_principal(
    s: &mut Session,
    ctx: &Context,
    release: &crate::release_store::PersistentRelease,
    candidate: &crate::release_store::ReleaseCandidateRecord,
) -> Result<()> {
    let selection: ProfileSelection = attested_read(
        s,
        ctx,
        "artifact",
        &format!("formal-profile-{}", candidate.profile_id),
        Role::Admin,
    )
    .await?;
    let profile: LoadedFrozenCompilerProfile =
        attested_read(s, ctx, "artifact", &selection.registration_id, Role::Admin).await?;
    let host: LoadedRegisteredFormalHost = attested_read(
        s,
        ctx,
        "artifact",
        &profile.host_registration_id,
        Role::Admin,
    )
    .await?;
    let admin =
        require_principal_action(s, ctx, &host, "release", &release.id, release, Role::Admin)
            .await?;
    let worker = require_principal_action(
        s,
        ctx,
        &host,
        "artifact",
        &candidate.id,
        candidate,
        Role::Worker,
    )
    .await?;
    if admin.actor != release.approved_by
        || worker.actor != candidate.proposer_actor
        || worker.actor != release.proposer_actor
        || admin.uid == worker.uid
        || admin.principal == worker.principal
    {
        return Err(Error::Forbidden);
    }
    Ok(())
}

pub(crate) async fn bind_control_principals(
    s: &mut Session,
    ctx: &Context,
    control: &crate::streaming_evaluator::ReadRegisteredEvaluationControl,
) -> Result<()> {
    if control.evidence_scope == crate::streaming_evaluator::EvaluationEvidenceScope::ProgramFixture
    {
        return Ok(());
    }
    if control.schema_version == crate::streaming_evaluator::RegisteredEvaluationControlV3::SCHEMA {
        authenticate_current_control_registration(ctx, control.current()?)?;
    } else {
        authenticate_control_registration(ctx, control)?;
    }
    // The registered control names a staged candidate indirectly only later;
    // the service's authenticated, observed host is the unique authority here.
    let host_id = OPERATOR_CREDENTIAL
        .try_with(|cap| cap.principals.host_registration_id.clone())
        .map_err(|_| Error::Forbidden)?;
    let host: LoadedRegisteredFormalHost =
        attested_read(s, ctx, "artifact", &host_id, Role::Admin).await?;
    let set = principal_set(s, ctx, &host).await?;
    if control.executor_actor != set.host.actor
        || control.evaluator_actor != set.grader.actor
        || control.proposer_actor != set.worker.actor
        || control.approver_actor != set.administrator.actor
    {
        return Err(Error::Forbidden);
    }
    record_operator_action(
        s,
        ctx,
        &host,
        "artifact",
        &crate::streaming_evaluator::storage_id("registered_evaluation_control_v41", &control.id)?,
        control,
        Role::Evaluator,
    )
    .await
}
pub(crate) async fn bind_release_principal(
    s: &mut Session,
    ctx: &Context,
    release: &crate::release_store::PersistentRelease,
) -> Result<()> {
    let candidate: crate::release_store::ReadCandidate =
        s.need(ctx, "artifact", &release.candidate_id).await?;
    let inputs = resolve_read_bundle_in_session(
        s,
        ctx,
        &candidate.bundle,
        &candidate.environment_digest,
        candidate.revoke_watermark,
        Purpose::Development,
    )
    .await?;
    let host: LoadedRegisteredFormalHost = attested_read(
        s,
        ctx,
        "artifact",
        &inputs.profile.host_registration_id,
        Role::Admin,
    )
    .await?;
    let worker = require_principal_action(
        s,
        ctx,
        &host,
        "artifact",
        &candidate.id,
        &candidate,
        Role::Worker,
    )
    .await?;
    let set = principal_set(s, ctx, &host).await?;
    if release.proposer_actor != worker.actor
        || release.approved_by != set.administrator.actor
        || release.evaluator_actor != set.grader.actor
    {
        return Err(Error::Forbidden);
    }
    record_operator_action(s, ctx, &host, "release", &release.id, release, Role::Admin).await
}

/// Outcome payload for `CommitExecution` on the formal socket (plan2:D-113).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CommitExecutionOutcome {
    Response { response_utf8: String },
    Failed {},
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusUidBindings {
    pub engine: u32,
    pub host: u32,
    pub grader: u32,
    pub administrator: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusTicketView {
    pub lifecycle: crate::streaming_evaluator::TicketLifecycle,
    pub targets_planned: u64,
    pub sides_executed: u64,
    pub targets_graded: u64,
    pub root_sealed: bool,
    pub cost_recorded: bool,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub report_id: Option<String>,
}

impl StatusTicketView {
    fn validate_shape(&self) -> Result<()> {
        if let Some(report_id) = &self.report_id {
            identifier(report_id)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusPointerView {
    pub profile_id: String,
    pub pointer_epoch: u64,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub active_release_id: Option<String>,
}

impl StatusPointerView {
    fn validate_shape(&self) -> Result<()> {
        identifier(&self.profile_id)?;
        if let Some(release_id) = &self.active_release_id {
            identifier(release_id)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusResponse {
    pub serving_principal_uid: u32,
    pub uid_bindings: StatusUidBindings,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub ticket: Option<StatusTicketView>,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub pointer: Option<StatusPointerView>,
}

impl StatusResponse {
    fn validate_shape(&self) -> Result<()> {
        if let Some(ticket) = &self.ticket {
            ticket.validate_shape()?;
        }
        if let Some(pointer) = &self.pointer {
            pointer.validate_shape()?;
        }
        Ok(())
    }
}

/// Fixed operator operations. The peer cannot submit a Role, UID, Context or
/// an arbitrary closure to execute inside the private credential scope.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum FormalOperatorCommand {
    Bootstrap,
    RegisterProvider {
        provider: Box<RegisteredExternalProvider>,
    },
    #[serde(rename = "register_provider")]
    RegisterProviderCurrent {
        provider: Box<RegisteredExternalProviderV2>,
    },
    #[serde(rename = "register_provider")]
    RegisterProviderSource {
        provider: Box<RegisteredExternalProviderV3>,
    },
    RegisterMeter {
        meter: Box<RegisteredResourceInstrumentation>,
    },
    FreezeProfile {
        profile: Box<FrozenCompilerProfile>,
    },
    #[serde(rename = "freeze_profile")]
    FreezeProfileComplete {
        profile: Box<FrozenCompilerProfileV2>,
    },
    EmptyRoot {
        root: Box<EmptyRootAuthorization>,
    },
    Stage {
        request: Box<crate::release_store::StageBundleRequest>,
    },
    #[serde(rename = "stage")]
    StageCurrent {
        request: Box<crate::release_store::CurrentStageBundleRequest>,
    },
    RegisterControl {
        control: Box<crate::streaming_evaluator::RegisteredEvaluationControl>,
    },
    #[serde(rename = "register_control")]
    RegisterControlCurrent {
        control: Box<crate::streaming_evaluator::RegisteredEvaluationControlV3>,
    },
    Approve {
        candidate_id: String,
        report_id: String,
    },
    Canary {
        release_id: String,
    },
    Activate {
        release_id: String,
        expected_pointer_epoch: u64,
    },
    Rollback {
        profile_id: String,
        target_release_id: String,
        expected_pointer_epoch: u64,
        environment_digest: String,
    },
    PrepareExecution {
        ticket_id: String,
        target_id: String,
        side: crate::streaming_evaluator::ExecutionSide,
        mandatory_context: String,
        task_input_utf8: String,
        max_cost_micros: i64,
        lease_seconds: i64,
        client_code_digest: String,
        client_workspace: String,
    },
    CommitExecution {
        ticket_id: String,
        target_id: String,
        side: crate::streaming_evaluator::ExecutionSide,
        dispatch_id: String,
        latency_micros: u64,
        client_code_digest: String,
        client_workspace: String,
        outcome: CommitExecutionOutcome,
    },
    PrepareGrade {
        ticket_id: String,
        target_id: String,
    },
    CommitGrade {
        ticket_id: String,
        target_id: String,
        candidate_execution_receipt_id: String,
        baseline_execution_receipt_id: String,
        client_code_digest: String,
        client_workspace: String,
    },
    SealBudget {
        ticket_id: String,
        reason: String,
    },
    CaptureCost {
        ticket_id: String,
        profile_registration_id: String,
        client_code_digest: String,
        client_workspace: String,
    },
    RecordCost {
        ticket_id: String,
        profile_registration_id: String,
        meter_response_utf8: String,
        client_code_digest: String,
        client_workspace: String,
    },
    Finalize {
        ticket_id: String,
    },
    Status {
        ticket_id: Option<String>,
        pointer_profile_id: Option<String>,
    },
}
impl<'de> Deserialize<'de> for FormalOperatorCommand {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // serde's internally tagged unit visitor ignores the remaining map.
        // A strict empty struct variant validates Bootstrap's zero-field shape
        // while the public unit variant and its serialized wire stay unchanged.
        #[derive(Deserialize)]
        #[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
        enum Wire {
            Bootstrap {},
            RegisterProvider {
                provider: Box<ProviderRegistrationWire>,
            },
            RegisterMeter {
                meter: Box<RegisteredResourceInstrumentation>,
            },
            FreezeProfile {
                profile: Box<LoadedFrozenCompilerProfile>,
            },
            EmptyRoot {
                root: Box<EmptyRootAuthorization>,
            },
            Stage {
                request: Box<crate::release_store::StageRequestWire>,
            },
            RegisterControl {
                control: Box<crate::streaming_evaluator::ControlRegistrationWire>,
            },
            Approve {
                candidate_id: String,
                report_id: String,
            },
            Canary {
                release_id: String,
            },
            Activate {
                release_id: String,
                expected_pointer_epoch: u64,
            },
            Rollback {
                profile_id: String,
                target_release_id: String,
                expected_pointer_epoch: u64,
                environment_digest: String,
            },
            PrepareExecution {
                ticket_id: String,
                target_id: String,
                side: crate::streaming_evaluator::ExecutionSide,
                mandatory_context: String,
                task_input_utf8: String,
                max_cost_micros: i64,
                lease_seconds: i64,
                client_code_digest: String,
                client_workspace: String,
            },
            CommitExecution {
                ticket_id: String,
                target_id: String,
                side: crate::streaming_evaluator::ExecutionSide,
                dispatch_id: String,
                latency_micros: u64,
                client_code_digest: String,
                client_workspace: String,
                outcome: CommitExecutionOutcome,
            },
            PrepareGrade {
                ticket_id: String,
                target_id: String,
            },
            CommitGrade {
                ticket_id: String,
                target_id: String,
                candidate_execution_receipt_id: String,
                baseline_execution_receipt_id: String,
                client_code_digest: String,
                client_workspace: String,
            },
            SealBudget {
                ticket_id: String,
                reason: String,
            },
            CaptureCost {
                ticket_id: String,
                profile_registration_id: String,
                client_code_digest: String,
                client_workspace: String,
            },
            RecordCost {
                ticket_id: String,
                profile_registration_id: String,
                meter_response_utf8: String,
                client_code_digest: String,
                client_workspace: String,
            },
            Finalize {
                ticket_id: String,
            },
            Status {
                #[serde(deserialize_with = "deserialize_required_option")]
                ticket_id: Option<String>,
                #[serde(deserialize_with = "deserialize_required_option")]
                pointer_profile_id: Option<String>,
            },
        }
        // The envelope's object check does not constrain its nested command.
        // Forward the original MapAccess so duplicate keys remain observable.
        struct CommandObjectVisitor;
        impl<'wire> serde::de::Visitor<'wire> for CommandObjectVisitor {
            type Value = Wire;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a formal operator command object")
            }

            fn visit_map<A>(self, map: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'wire>,
            {
                Wire::deserialize(serde::de::value::MapAccessDeserializer::new(map))
            }
        }
        Ok(match deserializer.deserialize_map(CommandObjectVisitor)? {
            Wire::Bootstrap {} => Self::Bootstrap,
            Wire::RegisterProvider { provider } => match *provider {
                ProviderRegistrationWire::Legacy(provider) => Self::RegisterProvider {
                    provider: Box::new(provider),
                },
                ProviderRegistrationWire::Current(provider) => Self::RegisterProviderCurrent {
                    provider: Box::new(provider),
                },
                ProviderRegistrationWire::SourceBound(provider) => {
                    Self::RegisterProviderSource { provider }
                }
            },
            Wire::RegisterMeter { meter } => Self::RegisterMeter { meter },
            Wire::FreezeProfile { profile } => match *profile.original {
                FrozenCompilerProfileOriginal::Legacy(p) => Self::FreezeProfile {
                    profile: Box::new(p),
                },
                FrozenCompilerProfileOriginal::Complete(p) => Self::FreezeProfileComplete {
                    profile: Box::new(p),
                },
            },
            Wire::EmptyRoot { root } => Self::EmptyRoot { root },
            Wire::Stage { request } => match *request {
                crate::release_store::StageRequestWire::Current(request) => {
                    if request.bundle.schema_version != evo_core::contract::BUNDLE_SCHEMA_V3
                        || request.bundle.compiler_version
                            != evo_core::contract::BUNDLE_COMPILER_VERSION_V3
                    {
                        return Err(serde::de::Error::custom(
                            "unsupported Current stage bundle version",
                        ));
                    }
                    Self::StageCurrent {
                        request: Box::new(request),
                    }
                }
                crate::release_store::StageRequestWire::Legacy(request) => Self::Stage {
                    request: Box::new(request),
                },
            },
            Wire::RegisterControl { control } => match *control {
                crate::streaming_evaluator::ControlRegistrationWire::Legacy(control) => {
                    Self::RegisterControl { control }
                }
                crate::streaming_evaluator::ControlRegistrationWire::Current(control) => {
                    Self::RegisterControlCurrent { control }
                }
            },
            Wire::Approve {
                candidate_id,
                report_id,
            } => Self::Approve {
                candidate_id,
                report_id,
            },
            Wire::Canary { release_id } => Self::Canary { release_id },
            Wire::Activate {
                release_id,
                expected_pointer_epoch,
            } => Self::Activate {
                release_id,
                expected_pointer_epoch,
            },
            Wire::Rollback {
                profile_id,
                target_release_id,
                expected_pointer_epoch,
                environment_digest,
            } => Self::Rollback {
                profile_id,
                target_release_id,
                expected_pointer_epoch,
                environment_digest,
            },
            Wire::PrepareExecution {
                ticket_id,
                target_id,
                side,
                mandatory_context,
                task_input_utf8,
                max_cost_micros,
                lease_seconds,
                client_code_digest,
                client_workspace,
            } => Self::PrepareExecution {
                ticket_id,
                target_id,
                side,
                mandatory_context,
                task_input_utf8,
                max_cost_micros,
                lease_seconds,
                client_code_digest,
                client_workspace,
            },
            Wire::CommitExecution {
                ticket_id,
                target_id,
                side,
                dispatch_id,
                latency_micros,
                client_code_digest,
                client_workspace,
                outcome,
            } => Self::CommitExecution {
                ticket_id,
                target_id,
                side,
                dispatch_id,
                latency_micros,
                client_code_digest,
                client_workspace,
                outcome,
            },
            Wire::PrepareGrade {
                ticket_id,
                target_id,
            } => Self::PrepareGrade {
                ticket_id,
                target_id,
            },
            Wire::CommitGrade {
                ticket_id,
                target_id,
                candidate_execution_receipt_id,
                baseline_execution_receipt_id,
                client_code_digest,
                client_workspace,
            } => Self::CommitGrade {
                ticket_id,
                target_id,
                candidate_execution_receipt_id,
                baseline_execution_receipt_id,
                client_code_digest,
                client_workspace,
            },
            Wire::SealBudget { ticket_id, reason } => Self::SealBudget { ticket_id, reason },
            Wire::CaptureCost {
                ticket_id,
                profile_registration_id,
                client_code_digest,
                client_workspace,
            } => Self::CaptureCost {
                ticket_id,
                profile_registration_id,
                client_code_digest,
                client_workspace,
            },
            Wire::RecordCost {
                ticket_id,
                profile_registration_id,
                meter_response_utf8,
                client_code_digest,
                client_workspace,
            } => Self::RecordCost {
                ticket_id,
                profile_registration_id,
                meter_response_utf8,
                client_code_digest,
                client_workspace,
            },
            Wire::Finalize { ticket_id } => Self::Finalize { ticket_id },
            Wire::Status {
                ticket_id,
                pointer_profile_id,
            } => Self::Status {
                ticket_id,
                pointer_profile_id,
            },
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerAuthError {
    RoleMismatch,
    InvalidCredential,
}

impl FormalOperatorCommand {
    fn allowed_roles(&self) -> &'static [Role] {
        match self {
            Self::Stage { .. } | Self::StageCurrent { .. } => &[Role::Worker],
            Self::RegisterControl { .. }
            | Self::RegisterControlCurrent { .. }
            | Self::PrepareGrade { .. }
            | Self::CommitGrade { .. }
            | Self::Finalize { .. } => &[Role::Evaluator],
            Self::PrepareExecution { .. }
            | Self::CommitExecution { .. }
            | Self::CaptureCost { .. }
            | Self::RecordCost { .. } => &[Role::Host],
            Self::Status { .. } => &[Role::Host, Role::Evaluator, Role::Admin],
            Self::Bootstrap
            | Self::RegisterProvider { .. }
            | Self::RegisterProviderCurrent { .. }
            | Self::RegisterProviderSource { .. }
            | Self::RegisterMeter { .. }
            | Self::FreezeProfile { .. }
            | Self::FreezeProfileComplete { .. }
            | Self::EmptyRoot { .. }
            | Self::SealBudget { .. }
            | Self::Approve { .. }
            | Self::Canary { .. }
            | Self::Activate { .. }
            | Self::Rollback { .. } => &[Role::Admin],
        }
    }
    #[cfg(test)]
    fn role(&self) -> Role {
        let roles = self.allowed_roles();
        assert_eq!(
            roles.len(),
            1,
            "single-role helper called on multi-role command"
        );
        roles[0]
    }
    fn max_request_frame_bytes(&self) -> usize {
        match self {
            Self::CommitExecution { .. } => MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES,
            Self::RecordCost { .. } => MAX_RECORD_COST_REQUEST_FRAME_BYTES,
            _ => MAX_DEFAULT_REQUEST_FRAME_BYTES,
        }
    }
    fn client_self_report(&self) -> Option<ClientSelfReport> {
        match self {
            Self::PrepareExecution {
                client_code_digest,
                client_workspace,
                ..
            }
            | Self::CommitExecution {
                client_code_digest,
                client_workspace,
                ..
            }
            | Self::CommitGrade {
                client_code_digest,
                client_workspace,
                ..
            }
            | Self::CaptureCost {
                client_code_digest,
                client_workspace,
                ..
            }
            | Self::RecordCost {
                client_code_digest,
                client_workspace,
                ..
            } => Some(ClientSelfReport {
                code_digest: client_code_digest.clone(),
                workspace: client_workspace.clone(),
            }),
            _ => None,
        }
    }
    fn validate_request(&self) -> Result<()> {
        match self {
            Self::PrepareExecution {
                ticket_id,
                target_id,
                task_input_utf8,
                max_cost_micros,
                lease_seconds,
                client_code_digest,
                ..
            } => {
                identifier(ticket_id)?;
                identifier(target_id)?;
                if task_input_utf8.is_empty()
                    || task_input_utf8.len() > 131_072
                    || task_input_utf8.trim().is_empty()
                    || task_input_utf8.contains('\0')
                    || *max_cost_micros < 1
                    || !(3600..=86400).contains(lease_seconds)
                {
                    return Err(Error::Invalid("invalid prepare_execution request".into()));
                }
                digest(client_code_digest)
            }
            Self::CommitExecution {
                ticket_id,
                target_id,
                dispatch_id,
                client_code_digest,
                outcome,
                ..
            } => {
                identifier(ticket_id)?;
                identifier(target_id)?;
                identifier(dispatch_id)?;
                digest(client_code_digest)?;
                if let CommitExecutionOutcome::Response { response_utf8 } = outcome
                    && response_utf8.len() > 2 * 1024 * 1024
                {
                    return Err(Error::Invalid("response_utf8 exceeds 2 MiB".into()));
                }
                Ok(())
            }
            Self::PrepareGrade {
                ticket_id,
                target_id,
            } => {
                identifier(ticket_id)?;
                identifier(target_id)
            }
            Self::CommitGrade {
                ticket_id,
                target_id,
                candidate_execution_receipt_id,
                baseline_execution_receipt_id,
                client_code_digest,
                ..
            } => {
                identifier(ticket_id)?;
                identifier(target_id)?;
                identifier(candidate_execution_receipt_id)?;
                identifier(baseline_execution_receipt_id)?;
                digest(client_code_digest)
            }
            Self::SealBudget { ticket_id, reason } => {
                identifier(ticket_id)?;
                if reason.is_empty()
                    || reason.len() > 512
                    || reason.trim().is_empty()
                    || reason.contains('\0')
                {
                    return Err(Error::Invalid("invalid seal_budget reason".into()));
                }
                Ok(())
            }
            Self::CaptureCost {
                ticket_id,
                profile_registration_id,
                client_code_digest,
                ..
            } => {
                identifier(ticket_id)?;
                identifier(profile_registration_id)?;
                digest(client_code_digest)
            }
            Self::RecordCost {
                ticket_id,
                profile_registration_id,
                meter_response_utf8,
                client_code_digest,
                ..
            } => {
                identifier(ticket_id)?;
                identifier(profile_registration_id)?;
                if meter_response_utf8.len() > 512 * 1024 {
                    return Err(Error::Invalid("meter_response_utf8 exceeds 512 KiB".into()));
                }
                digest(client_code_digest)
            }
            Self::Finalize { ticket_id } => identifier(ticket_id),
            Self::Status {
                ticket_id,
                pointer_profile_id,
            } => {
                if let Some(id) = ticket_id {
                    identifier(id)?;
                }
                if let Some(id) = pointer_profile_id {
                    identifier(id)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    fn operation(&self) -> &'static str {
        match self {
            Self::Bootstrap => "bootstrap",
            Self::RegisterProvider { .. }
            | Self::RegisterProviderCurrent { .. }
            | Self::RegisterProviderSource { .. } => "register_provider",
            Self::RegisterMeter { .. } => "register_meter",
            Self::FreezeProfile { .. } | Self::FreezeProfileComplete { .. } => "freeze_profile",
            Self::EmptyRoot { .. } => "empty_root",
            Self::Stage { .. } | Self::StageCurrent { .. } => "stage",
            Self::RegisterControl { .. } | Self::RegisterControlCurrent { .. } => {
                "register_control"
            }
            Self::Approve { .. } => "approve",
            Self::Canary { .. } => "canary",
            Self::Activate { .. } => "activate",
            Self::Rollback { .. } => "rollback",
            Self::PrepareExecution { .. } => "prepare_execution",
            Self::CommitExecution { .. } => "commit_execution",
            Self::PrepareGrade { .. } => "prepare_grade",
            Self::CommitGrade { .. } => "commit_grade",
            Self::SealBudget { .. } => "seal_budget",
            Self::CaptureCost { .. } => "capture_cost",
            Self::RecordCost { .. } => "record_cost",
            Self::Finalize { .. } => "finalize",
            Self::Status { .. } => "status",
        }
    }
    fn authentication_digest(&self) -> Result<String> {
        if let Self::Stage { request } = self {
            let candidate = crate::release_store::ReleaseCandidateRecord {
                id: request.candidate_id.clone(),
                schema_version: crate::release_store::RELEASE_CANDIDATE_SCHEMA.into(),
                bundle: request.bundle.clone(),
                bundle_digest: request.bundle.digest.clone(),
                environment_digest: request.environment_digest.clone(),
                profile_id: request.bundle.profile_id.clone(),
                parent_digest: request.bundle.parent_digest.clone(),
                proposer_actor: request.proposer_actor.clone(),
                sources: {
                    let mut refs = request.sources.clone();
                    refs.sort_by(|a, b| (&a.kind, &a.id).cmp(&(&b.kind, &b.id)));
                    refs
                },
                revoke_watermark: request.revoke_watermark,
            };
            return fingerprint(&candidate);
        }
        if let Self::StageCurrent { request } = self {
            return fingerprint(&request.candidate()?);
        }
        fingerprint(self)
    }
}
fn authenticate_operator_peer_with_role(
    set: &RegisteredPrincipalSet,
    peer: &crate::executor::ObservedPeerIdentity,
    credential: &str,
    command: &FormalOperatorCommand,
) -> std::result::Result<(Role, RegisteredPrincipal), PeerAuthError> {
    let mut matched = None;
    for &role in command.allowed_roles() {
        if let Ok(p) = set.principal(role)
            && peer.uid() == p.uid
        {
            matched = Some((role, p));
            break;
        }
    }
    let Some((role, p)) = matched else {
        return Err(PeerAuthError::RoleMismatch);
    };
    if credential.len() < 32
        || credential.len() > 4096
        || hash(credential.as_bytes()) != p.credential_digest
    {
        return Err(PeerAuthError::InvalidCredential);
    }
    Ok((role, p.clone()))
}
#[cfg(test)]
fn authenticate_operator_peer(
    set: &RegisteredPrincipalSet,
    peer: &crate::executor::ObservedPeerIdentity,
    credential: &str,
    command: &FormalOperatorCommand,
) -> Result<RegisteredPrincipal> {
    authenticate_operator_peer_with_role(set, peer, credential, command)
        .map(|(_, principal)| principal)
        .map_err(|_| Error::Forbidden)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorEnvelope {
    credential: String,
    command: FormalOperatorCommand,
}
struct AuthenticatedOperatorRequest {
    ctx: Context,
    cap: OperatorCredential,
    command: FormalOperatorCommand,
}

enum PreExecuteResolution {
    Ready(Box<AuthenticatedOperatorRequest>),
    RefuseOnWire(OperatorOutcome),
    CloseSilently(Error),
}

async fn read_and_authenticate_operator_connection(
    service: &PrincipalAuthorityService,
    stream: &mut tokio::net::UnixStream,
    peer: crate::executor::ObservedPeerIdentity,
) -> PreExecuteResolution {
    use tokio::io::AsyncReadExt;
    let is_v3 = service.host.serving().is_some();
    let pre_parse_limit = if is_v3 {
        if !peer.pid().is_some_and(|pid| pid != 0) {
            return PreExecuteResolution::CloseSilently(Error::Forbidden);
        }
        if peer.uid() == service.principals.host.uid {
            MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES
        } else {
            MAX_DEFAULT_REQUEST_FRAME_BYTES
        }
    } else {
        MAX_DEFAULT_REQUEST_FRAME_BYTES
    };
    let size =
        match tokio::time::timeout(std::time::Duration::from_secs(30), stream.read_u32()).await {
            Ok(Ok(size)) => size as usize,
            _ => return PreExecuteResolution::CloseSilently(Error::Forbidden),
        };
    if size == 0 || size > pre_parse_limit {
        return PreExecuteResolution::CloseSilently(Error::Forbidden);
    }
    let mut bytes = vec![0; size];
    if !matches!(
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            stream.read_exact(&mut bytes),
        )
        .await,
        Ok(Ok(_))
    ) {
        bytes.fill(0);
        return PreExecuteResolution::CloseSilently(Error::Forbidden);
    }
    let mut envelope: OperatorEnvelope = match strict_raw_object(&bytes, pre_parse_limit) {
        Ok(env) => env,
        Err(err) => {
            bytes.fill(0);
            return PreExecuteResolution::CloseSilently(err);
        }
    };
    if bytes.len() > envelope.command.max_request_frame_bytes() {
        envelope.credential.clear();
        bytes.fill(0);
        return PreExecuteResolution::CloseSilently(Error::Forbidden);
    }
    let (role, p) = match authenticate_operator_peer_with_role(
        &service.principals,
        &peer,
        &envelope.credential,
        &envelope.command,
    ) {
        Ok(matched) => matched,
        Err(PeerAuthError::RoleMismatch) => {
            envelope.credential.clear();
            bytes.fill(0);
            if is_v3 {
                return PreExecuteResolution::RefuseOnWire(OperatorOutcome::Coded(
                    FormalOperatorRefusal::Code(FormalRefusalCode::FormalPeerRoleMismatch),
                ));
            }
            return PreExecuteResolution::CloseSilently(Error::Forbidden);
        }
        Err(PeerAuthError::InvalidCredential) => {
            envelope.credential.clear();
            bytes.fill(0);
            return PreExecuteResolution::CloseSilently(Error::Forbidden);
        }
    };
    // The secret has no representable field in the persisted observation.
    envelope.credential.clear();
    bytes.fill(0);
    let ctx = match Context::new(&service.host.namespace, &p.actor, role) {
        Ok(ctx) => ctx,
        Err(err) => return PreExecuteResolution::RefuseOnWire(OperatorOutcome::Error(err)),
    };
    let host_digest = match fingerprint(&service.host) {
        Ok(d) => d,
        Err(err) => return PreExecuteResolution::RefuseOnWire(OperatorOutcome::Error(err)),
    };
    let request_digest = match envelope.command.authentication_digest() {
        Ok(d) => d,
        Err(err) => return PreExecuteResolution::RefuseOnWire(OperatorOutcome::Error(err)),
    };
    if let Err(err) = envelope.command.validate_request() {
        return PreExecuteResolution::RefuseOnWire(OperatorOutcome::Error(err));
    }
    let cap = OperatorCredential {
        namespace: ctx.namespace().into(),
        actor: ctx.actor().into(),
        role,
        host_digest,
        principals: service.principals.clone(),
        peer,
        authority: service.observed.clone(),
        operation: envelope.command.operation().into(),
        request_digest,
        client_self_report: envelope.command.client_self_report(),
    };
    PreExecuteResolution::Ready(Box::new(AuthenticatedOperatorRequest {
        ctx,
        cap,
        command: envelope.command,
    }))
}

/// Finite local authority service. Construction observes the actual registered
/// grader executable, OS UID, private workspace and private credential.
pub struct PrincipalAuthorityService {
    host: LoadedRegisteredFormalHost,
    principals: RegisteredPrincipalSet,
    grader: Context,
    observed: crate::executor::ObservedProcessIdentity,
}
impl PrincipalAuthorityService {
    pub fn new(
        host: impl Into<LoadedRegisteredFormalHost>,
        principals: RegisteredPrincipalSet,
    ) -> Result<Self> {
        let host = host.into();
        let grader = Context::new(&host.namespace, &principals.grader.actor, Role::Evaluator)?;
        host.validate(&grader)?;
        principals.validate_loaded(&host)?;
        let observed = match host.serving() {
            Some(serving_host) => {
                let serving = Context::new(
                    &host.namespace,
                    &serving_host.serving_principal.actor,
                    Role::Worker,
                )?;
                process_principal(&serving, &host, &principals, Role::Worker)?
            }
            None => process_principal(&grader, &host, &principals, Role::Evaluator)?,
        };
        Ok(Self {
            host,
            principals,
            grader,
            observed,
        })
    }
    pub async fn serve_connection(
        &self,
        store: &Store,
        mut stream: tokio::net::UnixStream,
    ) -> Result<Value> {
        let peer = crate::executor::observe_kernel_peer(&stream)?;
        self.serve_connection_with_peer(store, &mut stream, peer)
            .await
    }
    async fn serve_connection_with_peer(
        &self,
        store: &Store,
        stream: &mut tokio::net::UnixStream,
        peer: crate::executor::ObservedPeerIdentity,
    ) -> Result<Value> {
        let auth = match Box::pin(read_and_authenticate_operator_connection(
            self, stream, peer,
        ))
        .await
        {
            PreExecuteResolution::Ready(auth) => auth,
            PreExecuteResolution::RefuseOnWire(outcome) => {
                let response = write_operator_outcome_response(stream, &outcome).await;
                return operator_outcome_after_response(outcome, response);
            }
            PreExecuteResolution::CloseSilently(err) => return Err(err),
        };
        let outcome = OPERATOR_CREDENTIAL
            .scope(
                auth.cap,
                Box::pin(self.execute_outcome(store, &auth.ctx, auth.command)),
            )
            .await;
        let response = write_operator_outcome_response(stream, &outcome).await;
        operator_outcome_after_response(outcome, response)
    }
    async fn execute_outcome(
        &self,
        store: &Store,
        ctx: &Context,
        command: FormalOperatorCommand,
    ) -> OperatorOutcome {
        OperatorOutcome::from(self.execute(store, ctx, command).await)
    }
    async fn execute_status(
        &self,
        store: &Store,
        ctx: &Context,
        ticket_id: Option<String>,
        pointer_profile_id: Option<String>,
    ) -> Result<Value> {
        ctx.require(&[Role::Host, Role::Evaluator, Role::Admin])?;
        let Some(serving_host) = self.host.serving() else {
            return Err(Error::Forbidden);
        };
        self.principals.validate_serving_host(serving_host)?;
        let serving = &serving_host.serving_principal;
        let host_digest = fingerprint(&self.host)?;
        let set_digest = self.principals.binding_digest()?;
        OPERATOR_CREDENTIAL
            .try_with(|cap| -> Result<()> {
                let expected = self.principals.principal(cap.role)?;
                if cap.role != ctx.role()
                    || !matches!(cap.role, Role::Host | Role::Evaluator | Role::Admin)
                    || cap.namespace != ctx.namespace()
                    || cap.actor != ctx.actor()
                    || cap.actor != expected.actor
                    || cap.operation != "status"
                    || cap.host_digest != host_digest
                    || cap.principals.binding_digest()? != set_digest
                    || cap.peer.uid() != expected.uid
                    || cap.authority.pid != self.observed.pid
                    || cap.authority.uid != self.observed.uid
                    || cap.authority.uid != serving.uid
                    || cap.authority.executable_digest != self.observed.executable_digest
                    || cap.authority.executable_digest != serving.code_digest
                {
                    return Err(Error::Forbidden);
                }
                let peer_pid = cap.peer.pid().ok_or(Error::Forbidden)?;
                if peer_pid == 0 || peer_pid == self.observed.pid {
                    return Err(Error::Forbidden);
                }
                Ok(())
            })
            .map_err(|_| Error::Forbidden)??;
        let mut s = store.session().await?;
        let ticket = match ticket_id {
            None => None,
            Some(tid) => {
                identifier(&tid)?;
                match crate::streaming_evaluator::need_record::<
                    crate::streaming_evaluator::EvaluationTicketV2,
                >(&mut s, ctx, "evaluation_ticket_v2", &tid)
                .await
                {
                    Err(Error::NotFound) => None,
                    Err(err) => return Err(err),
                    Ok(ticket) => {
                        let targets_planned =
                            u64::try_from(ticket.targets.len()).map_err(|_| Error::Internal)?;
                        let mut sides_executed: u64 = 0;
                        let mut targets_graded: u64 = 0;
                        for target in &ticket.targets {
                            match &target.state {
                                crate::streaming_evaluator::TargetState::Completed { .. } => {
                                    sides_executed = sides_executed
                                        .checked_add(2)
                                        .ok_or(Error::Internal)?;
                                    targets_graded = targets_graded
                                        .checked_add(1)
                                        .ok_or(Error::Internal)?;
                                }
                                crate::streaming_evaluator::TargetState::Running {
                                    candidate,
                                    baseline,
                                }
                                | crate::streaming_evaluator::TargetState::CancelledAfterDispatch {
                                    candidate,
                                    baseline,
                                }
                                | crate::streaming_evaluator::TargetState::RunningUsageUnknown {
                                    candidate,
                                    baseline,
                                } => {
                                    if candidate
                                        .as_ref()
                                        .is_some_and(|slot| slot.receipt_id.is_some())
                                    {
                                        sides_executed = sides_executed
                                            .checked_add(1)
                                            .ok_or(Error::Internal)?;
                                    }
                                    if baseline
                                        .as_ref()
                                        .is_some_and(|slot| slot.receipt_id.is_some())
                                    {
                                        sides_executed = sides_executed
                                            .checked_add(1)
                                            .ok_or(Error::Internal)?;
                                    }
                                }
                                crate::streaming_evaluator::TargetState::Planned
                                | crate::streaming_evaluator::TargetState::PlannedFailure { .. }
                                | crate::streaming_evaluator::TargetState::EnvironmentInvalid {
                                    ..
                                }
                                | crate::streaming_evaluator::TargetState::NotDispatched { .. } => {
                                }
                            }
                        }
                        let root_sealed = match crate::streaming_evaluator::need_record::<Value>(
                            &mut s,
                            ctx,
                            "registered_evaluation_control_v41",
                            &ticket.registration_id,
                        )
                        .await
                        {
                            Ok(raw_control) => {
                                let billing_scope =
                                    serde_json::from_value::<
                                        crate::streaming_evaluator::RegisteredEvaluationControlV3,
                                    >(raw_control.clone())
                                    .map(|c| c.billing_scope)
                                    .or_else(|_| {
                                        serde_json::from_value::<
                                            crate::streaming_evaluator::RegisteredEvaluationControl,
                                        >(raw_control)
                                        .map(|c| c.billing_scope)
                                    })
                                    .ok();
                                match billing_scope {
                                    Some(scope) => {
                                        match s.sealed_root_budget_evidence(ctx, &scope).await {
                                            Ok(Some(ev)) => {
                                                ev.monetary_complete && ev.unresolved.is_empty()
                                            }
                                            Ok(None) => false,
                                            Err(Error::ClockRegressed) => {
                                                return Err(Error::ClockRegressed);
                                            }
                                            Err(_) => false,
                                        }
                                    }
                                    None => false,
                                }
                            }
                            Err(Error::ClockRegressed) => return Err(Error::ClockRegressed),
                            Err(_) => false,
                        };
                        let cost_recorded = match attested_read::<EpisodeCostRecord>(
                            &mut s,
                            ctx,
                            "artifact",
                            &format!("formal-cost-{tid}"),
                            Role::Host,
                        )
                        .await
                        {
                            Ok(cost) => {
                                cost.schema_version == "rsia.complete_episode_cost.v1"
                                    && cost.ticket_id == tid
                                    && cost.measurements.validate_complete().is_ok()
                            }
                            Err(Error::ClockRegressed) => return Err(Error::ClockRegressed),
                            Err(_) => false,
                        };
                        let report_storage =
                            crate::streaming_evaluator::storage_id("formal_evaluation_v2", &tid)?;
                        let report_id =
                            match s.get::<Value>(ctx, "artifact", &report_storage).await? {
                                Some(v) if v.is_object() => Some(tid),
                                _ => None,
                            };
                        Some(StatusTicketView {
                            lifecycle: ticket.lifecycle,
                            targets_planned,
                            sides_executed,
                            targets_graded,
                            root_sealed,
                            cost_recorded,
                            report_id,
                        })
                    }
                }
            }
        };
        let pointer = match pointer_profile_id {
            None => None,
            Some(profile_id) => {
                identifier(&profile_id)?;
                let pointer_id = format!("profile-pointer-{profile_id}");
                match s
                    .get::<evo_core::contract::StrictJsonValue>(ctx, "pointer", &pointer_id)
                    .await?
                {
                    None => None,
                    Some(raw) => {
                        require_content_witness(
                            &mut s,
                            ctx,
                            "pointer",
                            &pointer_id,
                            &raw.0,
                            Role::Admin,
                        )
                        .await?;
                        let ptr: crate::release_store::PersistentProfilePointer = decode(raw.0)?;
                        if ptr.id != pointer_id
                            || ptr.schema_version != crate::release_store::PROFILE_POINTER_SCHEMA
                            || ptr.profile_id != profile_id
                        {
                            return Err(Error::Conflict("invalid profile pointer".into()));
                        }
                        Some(StatusPointerView {
                            profile_id: ptr.profile_id,
                            pointer_epoch: ptr.epoch,
                            active_release_id: ptr.active_release_id,
                        })
                    }
                }
            }
        };
        // Read-only: explicitly drop the uncommitted session (zero writes).
        drop(s);
        let response = StatusResponse {
            serving_principal_uid: serving.uid,
            uid_bindings: StatusUidBindings {
                engine: self.principals.worker.uid,
                host: self.principals.host.uid,
                grader: self.principals.grader.uid,
                administrator: self.principals.administrator.uid,
            },
            ticket,
            pointer,
        };
        response.validate_shape()?;
        serde_json::to_value(response).map_err(|_| Error::Internal)
    }
    async fn execute(
        &self,
        store: &Store,
        ctx: &Context,
        command: FormalOperatorCommand,
    ) -> Result<Value> {
        use crate::release_store::ReleaseStore;
        match command {
            FormalOperatorCommand::Bootstrap => {
                if self.host.complete().is_some() || self.host.serving().is_some() {
                    return Err(Error::Conflict(
                        "complete Bootstrap requires owned authority".into(),
                    ));
                }
                let mut s = store.session().await?;
                if ctx.actor() != self.host.authorized_by
                    || ctx.actor() != self.principals.administrator.actor
                {
                    return Err(Error::Forbidden);
                }
                immutable(&mut s, ctx, "artifact", &self.host.id, &self.host).await?;
                attest_content(&mut s, ctx, "artifact", &self.host.id, &self.host).await?;
                let observation = PrincipalSetObservation {
                    id: self.principals.id.clone(),
                    schema_version: "rsia.formal_principal_set_observation.v1".into(),
                    namespace: ctx.namespace().into(),
                    host_digest: fingerprint(&self.host)?,
                    principals: self.principals.clone(),
                    grader_pid: self.observed.pid,
                    grader_uid: self.observed.uid,
                    grader_executable_digest: self.observed.executable_digest.clone(),
                    grader_workspace: self.observed.workspace.clone(),
                };
                // A changed set uses a new immutable host version. Replaying an
                // old body cannot replace the latest Admin/Evaluator witnesses.
                immutable(&mut s, ctx, "artifact", &observation.id, &observation).await?;
                attest_content(&mut s, ctx, "artifact", &observation.id, &observation).await?;
                attest_content(
                    &mut s,
                    &self.grader,
                    "artifact",
                    &observation.id,
                    &observation,
                )
                .await?;
                attest_content(&mut s, ctx, "artifact", &self.host.id, &self.host).await?;
                // Host -> authenticated action -> principal observation is the
                // authority DAG. The observation already binds the complete
                // immutable host digest; a reverse edge would create a cycle.
                // principal_set validates that binding whenever it is consumed.
                s.commit().await?;
                Ok(
                    serde_json::json!({"registered_host":self.host.id,"principal_version":self.principals.version}),
                )
            }
            FormalOperatorCommand::RegisterProvider { provider } => {
                FormalRegistry::register_provider(ctx, store, *provider).await?;
                Ok(Value::Null)
            }
            FormalOperatorCommand::RegisterProviderCurrent { provider } => {
                FormalRegistry::register_provider_current(ctx, store, *provider).await?;
                Ok(Value::Null)
            }
            FormalOperatorCommand::RegisterProviderSource { .. } => Err(Error::Conflict(
                "provider source requires owned authority".into(),
            )),
            FormalOperatorCommand::RegisterMeter { meter } => {
                FormalRegistry::register_resource_instrumentation(ctx, store, *meter).await?;
                Ok(Value::Null)
            }
            FormalOperatorCommand::FreezeProfile { profile } => {
                FormalRegistry::freeze_profile(ctx, store, *profile).await?;
                Ok(Value::Null)
            }
            FormalOperatorCommand::FreezeProfileComplete { profile } => {
                FormalRegistry::freeze_complete_profile(ctx, store, *profile).await?;
                Ok(Value::Null)
            }
            FormalOperatorCommand::EmptyRoot { root } => Ok(Value::String(
                FormalRegistry::authorize_empty_root(ctx, store, *root).await?,
            )),
            FormalOperatorCommand::Stage { request: _ } => {
                Err(Error::Conflict("legacy bundle is not Current input".into()))
            }
            FormalOperatorCommand::StageCurrent { request } => serde_json::to_value(
                ReleaseStore::stage_current_bundle(ctx, store, *request).await?,
            )
            .map_err(|_| Error::Internal),
            FormalOperatorCommand::RegisterControl { control } => Ok(Value::String(
                crate::streaming_evaluator::IndependentEvaluationControl::register_control(
                    ctx, store, *control,
                )
                .await?,
            )),
            FormalOperatorCommand::RegisterControlCurrent { control } => Ok(Value::String(
                crate::streaming_evaluator::IndependentEvaluationControl::register_current_control(
                    ctx, store, *control,
                )
                .await?,
            )),
            FormalOperatorCommand::Approve {
                candidate_id,
                report_id,
            } => serde_json::to_value(
                ReleaseStore::approve_verified(ctx, store, &candidate_id, &report_id).await?,
            )
            .map_err(|_| Error::Internal),
            FormalOperatorCommand::Canary { release_id } => {
                serde_json::to_value(ReleaseStore::advance_canary(ctx, store, &release_id).await?)
                    .map_err(|_| Error::Internal)
            }
            FormalOperatorCommand::Activate {
                release_id,
                expected_pointer_epoch,
            } => serde_json::to_value(
                ReleaseStore::activate(ctx, store, &release_id, expected_pointer_epoch).await?,
            )
            .map_err(|_| Error::Internal),
            FormalOperatorCommand::Rollback {
                profile_id,
                target_release_id,
                expected_pointer_epoch,
                environment_digest,
            } => serde_json::to_value(
                ReleaseStore::rollback(
                    ctx,
                    store,
                    &profile_id,
                    &target_release_id,
                    expected_pointer_epoch,
                    &environment_digest,
                )
                .await?,
            )
            .map_err(|_| Error::Internal),
            FormalOperatorCommand::Status {
                ticket_id,
                pointer_profile_id,
            } => Box::pin(self.execute_status(store, ctx, ticket_id, pointer_profile_id)).await,
            FormalOperatorCommand::PrepareExecution { .. }
            | FormalOperatorCommand::CommitExecution { .. }
            | FormalOperatorCommand::PrepareGrade { .. }
            | FormalOperatorCommand::CommitGrade { .. }
            | FormalOperatorCommand::SealBudget { .. }
            | FormalOperatorCommand::CaptureCost { .. }
            | FormalOperatorCommand::RecordCost { .. }
            | FormalOperatorCommand::Finalize { .. } => Err(Error::Conflict(
                "formal socket command handler not wired yet".into(),
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredExternalProvider {
    pub id: String,
    pub schema_version: String,
    pub namespace: String,
    pub host_registration_id: String,
    pub endpoint: String,
    pub provider_model: String,
    pub model_digest: String,
    pub transport_code_digest: String,
    pub credential_environment_key: String,
    pub credential_principal: String,
    pub currency: String,
    pub pricing_version: String,
    pub input_micros_per_million_tokens: u64,
    pub output_micros_per_million_tokens: u64,
    pub max_output_tokens: u32,
    pub authorized_by: String,
}
impl RegisteredExternalProvider {
    fn validate(&self, ctx: &Context) -> Result<()> {
        if self.schema_version != PROVIDER_SCHEMA
            || self.namespace != ctx.namespace()
            || !self.endpoint.starts_with("https://")
            || self.endpoint.contains('@')
            || self.max_output_tokens == 0
            || self.max_output_tokens > 32768
        {
            return Err(Error::Forbidden);
        }
        for v in [
            &self.id,
            &self.host_registration_id,
            &self.provider_model,
            &self.credential_environment_key,
            &self.credential_principal,
            &self.currency,
            &self.pricing_version,
        ] {
            identifier(v)?;
        }
        digest(&self.model_digest)?;
        digest(&self.transport_code_digest)?;
        Ok(())
    }
}
pub const PROVIDER_CURRENT_SCHEMA: &str = "rsia.registered_external_provider.v2";

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum ExternalServiceCategory {
    #[serde(rename = "model")]
    Model,
}

/// New registrations explicitly freeze the protocol, sampling and timeout.
/// The v1 record remains strict and byte-compatible, including its 120s timeout.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredExternalProviderV2 {
    pub id: String,
    pub schema_version: String,
    pub namespace: String,
    pub host_registration_id: String,
    pub endpoint: String,
    pub provider_model: String,
    pub model_digest: String,
    pub transport_code_digest: String,
    pub credential_environment_key: String,
    pub credential_principal: String,
    pub currency: String,
    pub pricing_version: String,
    pub input_micros_per_million_tokens: u64,
    pub output_micros_per_million_tokens: u64,
    pub max_output_tokens: u32,
    pub authorized_by: String,
    pub service_category: ExternalServiceCategory,
    pub protocol_id: evo_core::model_protocol::ModelProtocolId,
    pub sampling_profile: evo_core::model_protocol::SamplingProfileId,
    pub sampling_digest: String,
    pub request_timeout_seconds: u32,
}

impl RegisteredExternalProviderV2 {
    fn validate_public_fields(&self) -> Result<()> {
        if self.schema_version != PROVIDER_CURRENT_SCHEMA
            || self.sampling_digest
                != evo_core::model_protocol::sampling_digest_v1(
                    self.protocol_id,
                    self.sampling_profile,
                )?
        {
            return Err(Error::Forbidden);
        }
        match self.service_category {
            ExternalServiceCategory::Model => {}
        }
        if !(1..=120).contains(&self.request_timeout_seconds) {
            return Err(Error::Invalid(
                "external request timeout must be 1..120 seconds".into(),
            ));
        }
        let endpoint = reqwest::Url::parse(&self.endpoint).map_err(|_| Error::Forbidden)?;
        // Current's first endpoint profile is query-free. Legacy records keep
        // their original reader; credentials cannot enter new public material.
        if endpoint.scheme() != "https"
            || endpoint.host_str().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || self.endpoint.chars().any(char::is_whitespace)
        {
            return Err(Error::Forbidden);
        }
        Ok(())
    }
    /// Pure data conversion, never a source attestation or registration.
    pub fn from_configuration(
        base: RegisteredExternalProvider,
        protocol_id: evo_core::model_protocol::ModelProtocolId,
        sampling_profile: evo_core::model_protocol::SamplingProfileId,
        request_timeout_seconds: u32,
    ) -> Result<Self> {
        if !(1..=120).contains(&request_timeout_seconds) {
            return Err(Error::Invalid(
                "external request timeout must be 1..120 seconds".into(),
            ));
        }
        let current = Self {
            id: base.id,
            schema_version: PROVIDER_CURRENT_SCHEMA.into(),
            namespace: base.namespace,
            host_registration_id: base.host_registration_id,
            endpoint: base.endpoint,
            provider_model: base.provider_model,
            model_digest: base.model_digest,
            transport_code_digest: base.transport_code_digest,
            credential_environment_key: base.credential_environment_key,
            credential_principal: base.credential_principal,
            currency: base.currency,
            pricing_version: base.pricing_version,
            input_micros_per_million_tokens: base.input_micros_per_million_tokens,
            output_micros_per_million_tokens: base.output_micros_per_million_tokens,
            max_output_tokens: base.max_output_tokens,
            authorized_by: base.authorized_by,
            service_category: ExternalServiceCategory::Model,
            protocol_id,
            sampling_profile,
            sampling_digest: evo_core::model_protocol::sampling_digest_v1(
                protocol_id,
                sampling_profile,
            )?,
            request_timeout_seconds,
        };
        current.validate_public_fields()?;
        Ok(current)
    }
    fn common_view(&self) -> RegisteredExternalProvider {
        RegisteredExternalProvider {
            id: self.id.clone(),
            schema_version: PROVIDER_SCHEMA.into(),
            namespace: self.namespace.clone(),
            host_registration_id: self.host_registration_id.clone(),
            endpoint: self.endpoint.clone(),
            provider_model: self.provider_model.clone(),
            model_digest: self.model_digest.clone(),
            transport_code_digest: self.transport_code_digest.clone(),
            credential_environment_key: self.credential_environment_key.clone(),
            credential_principal: self.credential_principal.clone(),
            currency: self.currency.clone(),
            pricing_version: self.pricing_version.clone(),
            input_micros_per_million_tokens: self.input_micros_per_million_tokens,
            output_micros_per_million_tokens: self.output_micros_per_million_tokens,
            max_output_tokens: self.max_output_tokens,
            authorized_by: self.authorized_by.clone(),
        }
    }

    fn projection_input(&self) -> evo_core::model_protocol::ChatProviderProjectionInput {
        evo_core::model_protocol::ChatProviderProjectionInput {
            model_digest: self.model_digest.clone(),
            provider_model: self.provider_model.clone(),
            max_output_tokens: self.max_output_tokens,
            protocol_id: self.protocol_id,
            sampling_profile: self.sampling_profile,
        }
    }

    /// Nonsecret public registration inputs for the separate environment
    /// material producer. This does not attest model or adapter source bytes.
    pub fn public_configuration(&self) -> Result<Value> {
        self.validate_public_fields()?;
        let mut value = serde_json::to_value(self).map_err(|_| Error::Internal)?;
        let fields = value.as_object_mut().ok_or(Error::Internal)?;
        fields.remove("credential_environment_key");
        fields.remove("credential_principal");
        Ok(value)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum ProviderRegistrationWire {
    Legacy(RegisteredExternalProvider),
    Current(RegisteredExternalProviderV2),
    SourceBound(Box<RegisteredExternalProviderV3>),
}

/// Immutable common field projection for consumers; serialization always uses
/// the original full versioned record, so config changes enter every binding.
#[derive(Debug, Clone)]
struct FrozenProviderRegistration {
    record: Box<ProviderRegistrationWire>,
    common: Box<RegisteredExternalProvider>,
}

impl FrozenProviderRegistration {
    fn from_record(record: ProviderRegistrationWire) -> Self {
        let common = match &record {
            ProviderRegistrationWire::Legacy(p) => p.clone(),
            ProviderRegistrationWire::Current(p) => p.common_view(),
            ProviderRegistrationWire::SourceBound(p) => p.parameters_v2().common_view(),
        };
        Self {
            record: Box::new(record),
            common: Box::new(common),
        }
    }

    fn validate(&self, ctx: &Context) -> Result<()> {
        self.common.validate(ctx)?;
        if let ProviderRegistrationWire::Current(p) = self.record.as_ref() {
            p.validate_public_fields()?;
        }
        if let ProviderRegistrationWire::SourceBound(p) = self.record.as_ref() {
            p.check_recorded_source(ctx)?;
        }
        Ok(())
    }

    fn projection_input(&self) -> evo_core::model_protocol::ChatProviderProjectionInput {
        match self.record.as_ref() {
            ProviderRegistrationWire::Legacy(p) => {
                evo_core::model_protocol::ChatProviderProjectionInput {
                    model_digest: p.model_digest.clone(),
                    provider_model: p.provider_model.clone(),
                    max_output_tokens: p.max_output_tokens,
                    protocol_id:
                        evo_core::model_protocol::ModelProtocolId::ChatCompletionsNonstreamV1,
                    sampling_profile:
                        evo_core::model_protocol::SamplingProfileId::TemperatureZeroV1,
                }
            }
            ProviderRegistrationWire::Current(p) => p.projection_input(),
            ProviderRegistrationWire::SourceBound(p) => p.parameters_v2().projection_input(),
        }
    }
    fn request_timeout_seconds(&self) -> u32 {
        match self.record.as_ref() {
            ProviderRegistrationWire::Legacy(_) => 120,
            ProviderRegistrationWire::Current(p) => p.request_timeout_seconds,
            ProviderRegistrationWire::SourceBound(p) => p.request_timeout_seconds,
        }
    }
    fn sampling_authority(&self) -> ProviderSamplingAuthority {
        match self.record.as_ref() {
            ProviderRegistrationWire::Legacy(_) => ProviderSamplingAuthority::LegacyUnboundSampling,
            ProviderRegistrationWire::Current(_) | ProviderRegistrationWire::SourceBound(_) => {
                ProviderSamplingAuthority::CurrentSourceUnavailable
            }
        }
    }
    fn require_legacy_profile(&self) -> Result<()> {
        match self.record.as_ref() {
            ProviderRegistrationWire::Legacy(_) => Ok(()),
            ProviderRegistrationWire::Current(_) | ProviderRegistrationWire::SourceBound(_) => Err(
                Error::Conflict("current_provider_source_unavailable".into()),
            ),
        }
    }
}

impl std::ops::Deref for FrozenProviderRegistration {
    type Target = RegisteredExternalProvider;
    fn deref(&self) -> &Self::Target {
        &self.common
    }
}

impl Serialize for FrozenProviderRegistration {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.record.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for FrozenProviderRegistration {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        Ok(Self::from_record(ProviderRegistrationWire::deserialize(
            deserializer,
        )?))
    }
}

/// Successful state is private and non-Deserialize, minted by a same-Session
/// registered source reload; V1/V2 and an unverified V3 DTO retain their refusal.
#[derive(Clone)]
enum ProviderSamplingAuthority {
    LegacyUnboundSampling,
    CurrentSourceUnavailable,
    RegisteredSource(VerifiedProviderSource),
}
impl ProviderSamplingAuthority {
    fn require_new_dispatch(&self) -> Result<()> {
        match self {
            Self::RegisteredSource(source) => {
                // These exact values were derived and checked with the stored
                // full body and principal action in verified_sampling_in_session.
                if source.provider_digest.is_empty()
                    || source.command_digest.is_empty()
                    || source.principal_set_digest.is_empty()
                {
                    return Err(Error::Forbidden);
                }
                Ok(())
            }
            Self::LegacyUnboundSampling => Err(Error::Conflict("LegacyUnboundSampling".into())),
            Self::CurrentSourceUnavailable => Err(Error::Conflict(
                "current_provider_source_unavailable".into(),
            )),
        }
    }
}

fn registered_timeout_ms(provider: &FrozenProviderRegistration) -> Result<u64> {
    if !(1..=120).contains(&provider.request_timeout_seconds()) {
        return Err(Error::Forbidden);
    }
    Ok(u64::from(provider.request_timeout_seconds()) * 1_000)
}
/// The request `complete` sends, without sending it.
#[cfg(test)]
fn build_registered_chat_http_request(
    provider: &FrozenProviderRegistration,
    credential: &str,
    projection: &evo_core::model_protocol::ProjectedChatRequest,
) -> Result<reqwest::Request> {
    bounded_chat_request(
        &provider.endpoint,
        credential,
        projection.wire_utf8(),
        registered_timeout_ms(provider)?,
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenCompilerProfile {
    pub id: String,
    pub schema_version: String,
    pub namespace: String,
    pub profile_id: String,
    pub version: u64,
    pub host_registration_id: String,
    pub provider_registration_id: String,
    pub resource_instrumentation_id: Option<String>,
    pub system_snapshot: SystemSnapshot,
    pub capabilities: HostCapabilities,
    pub environment_digest: String,
    pub baseline_skill: SkillSnapshot,
    pub baseline_strategy: Strategy,
    pub dependencies: Vec<TypedContentRef>,
    pub purpose: Purpose,
    pub application_order: Vec<String>,
    pub authorized_by: String,
}
impl FrozenCompilerProfile {
    pub fn baseline_digest(&self) -> Result<String> {
        fingerprint(self)
    }
    fn validate(&self, ctx: &Context) -> Result<()> {
        if self.schema_version != PROFILE_SCHEMA
            || self.namespace != ctx.namespace()
            || self.system_snapshot.profile_id != self.profile_id
            || self.version == 0
            || self.application_order != ["mandatory_context", "skill", "task"]
        {
            return Err(Error::Conflict(
                "frozen profile identity/order mismatch".into(),
            ));
        }
        identifier(&self.id)?;
        identifier(&self.profile_id)?;
        digest(&self.environment_digest)?;
        self.baseline_skill.validate()?;
        self.baseline_strategy.validate()?;
        require_builtin_default_strategy(&self.baseline_strategy)?;
        if !self
            .capabilities
            .allows(&self.baseline_skill.required_capabilities)
        {
            return Err(Error::Forbidden);
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenCompilerProfileV2 {
    pub id: String,
    pub schema_version: String,
    pub namespace: String,
    pub profile_id: String,
    pub version: u64,
    pub host_registration_id: String,
    pub provider_registration_id: String,
    pub resource_instrumentation_id: Option<String>,
    pub system_snapshot: evo_core::contract::SystemSnapshotV3,
    pub capabilities: HostCapabilities,
    pub environment_digest: String,
    pub baseline_skill: SkillSnapshot,
    pub baseline_strategy: Strategy,
    pub dependencies: Vec<TypedContentRef>,
    pub purpose: Purpose,
    pub application_order: Vec<String>,
    pub authorized_by: String,
}
#[derive(Debug, Clone)]
pub struct FrozenCompilerProfileView {
    pub id: String,
    pub schema_version: String,
    pub namespace: String,
    pub profile_id: String,
    pub version: u64,
    pub host_registration_id: String,
    pub provider_registration_id: String,
    pub resource_instrumentation_id: Option<String>,
    pub system_snapshot: evo_core::contract::LoadedSystemSnapshot,
    pub capabilities: HostCapabilities,
    pub environment_digest: String,
    pub baseline_skill: SkillSnapshot,
    pub baseline_strategy: Strategy,
    pub dependencies: Vec<TypedContentRef>,
    pub purpose: Purpose,
    pub application_order: Vec<String>,
    pub authorized_by: String,
}
#[derive(Debug, Clone)]
enum FrozenCompilerProfileOriginal {
    Legacy(FrozenCompilerProfile),
    Complete(FrozenCompilerProfileV2),
}
#[derive(Debug, Clone)]
pub struct LoadedFrozenCompilerProfile {
    original: Box<FrozenCompilerProfileOriginal>,
    view: Box<FrozenCompilerProfileView>,
}
impl LoadedFrozenCompilerProfile {
    fn from_original(original: FrozenCompilerProfileOriginal) -> Self {
        macro_rules! view {
            ($value:expr) => {{
                let value = $value;
                FrozenCompilerProfileView {
                    id: value.id.clone(),
                    schema_version: value.schema_version.clone(),
                    namespace: value.namespace.clone(),
                    profile_id: value.profile_id.clone(),
                    version: value.version,
                    host_registration_id: value.host_registration_id.clone(),
                    provider_registration_id: value.provider_registration_id.clone(),
                    resource_instrumentation_id: value.resource_instrumentation_id.clone(),
                    system_snapshot: value.system_snapshot.clone().into(),
                    capabilities: value.capabilities.clone(),
                    environment_digest: value.environment_digest.clone(),
                    baseline_skill: value.baseline_skill.clone(),
                    baseline_strategy: value.baseline_strategy.clone(),
                    dependencies: value.dependencies.clone(),
                    purpose: value.purpose,
                    application_order: value.application_order.clone(),
                    authorized_by: value.authorized_by.clone(),
                }
            }};
        }
        let view = match &original {
            FrozenCompilerProfileOriginal::Legacy(v) => view!(v),
            FrozenCompilerProfileOriginal::Complete(v) => view!(v),
        };
        Self {
            original: Box::new(original),
            view: Box::new(view),
        }
    }
    pub fn complete(&self) -> Option<&FrozenCompilerProfileV2> {
        match self.original.as_ref() {
            FrozenCompilerProfileOriginal::Complete(v) => Some(v),
            _ => None,
        }
    }
    pub fn legacy(&self) -> Option<&FrozenCompilerProfile> {
        match self.original.as_ref() {
            FrozenCompilerProfileOriginal::Legacy(v) => Some(v),
            _ => None,
        }
    }
    fn validate(&self, ctx: &Context) -> Result<()> {
        match self.original.as_ref() {
            FrozenCompilerProfileOriginal::Legacy(v) => v.validate(ctx),
            FrozenCompilerProfileOriginal::Complete(v) => v.validate(ctx),
        }
    }
}
impl From<FrozenCompilerProfile> for LoadedFrozenCompilerProfile {
    fn from(v: FrozenCompilerProfile) -> Self {
        Self::from_original(FrozenCompilerProfileOriginal::Legacy(v))
    }
}
impl From<FrozenCompilerProfileV2> for LoadedFrozenCompilerProfile {
    fn from(v: FrozenCompilerProfileV2) -> Self {
        Self::from_original(FrozenCompilerProfileOriginal::Complete(v))
    }
}
impl std::ops::Deref for LoadedFrozenCompilerProfile {
    type Target = FrozenCompilerProfileView;
    fn deref(&self) -> &Self::Target {
        &self.view
    }
}
impl Serialize for LoadedFrozenCompilerProfile {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> std::result::Result<S::Ok, S::Error> {
        match self.original.as_ref() {
            FrozenCompilerProfileOriginal::Legacy(v) => v.serialize(ser),
            FrozenCompilerProfileOriginal::Complete(v) => v.serialize(ser),
        }
    }
}
impl<'de> Deserialize<'de> for LoadedFrozenCompilerProfile {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let value = evo_core::contract::StrictJsonValue::deserialize(d)?.0;
        match value.get("schema_version").and_then(Value::as_str) {
            Some(PROFILE_SCHEMA) => serde_json::from_value::<FrozenCompilerProfile>(value)
                .map(Self::from)
                .map_err(serde::de::Error::custom),
            Some(PROFILE_SCHEMA_V2) => serde_json::from_value::<FrozenCompilerProfileV2>(value)
                .map(Self::from)
                .map_err(serde::de::Error::custom),
            _ => Err(serde::de::Error::custom(
                "unsupported FrozenCompilerProfile schema",
            )),
        }
    }
}
impl LoadedFrozenCompilerProfile {
    pub fn baseline_digest(&self) -> Result<String> {
        fingerprint(self)
    }
}

impl FrozenCompilerProfileV2 {
    pub fn baseline_digest(&self) -> Result<String> {
        fingerprint(self)
    }
    fn validate(&self, ctx: &Context) -> Result<()> {
        if self.schema_version != PROFILE_SCHEMA_V2
            || self.namespace != ctx.namespace()
            || self.system_snapshot.profile_id != self.profile_id
            || self.version == 0
            || self.application_order != ["mandatory_context", "skill", "task"]
        {
            return Err(Error::Conflict(
                "frozen profile identity/order mismatch".into(),
            ));
        }
        identifier(&self.id)?;
        identifier(&self.profile_id)?;
        digest(&self.environment_digest)?;
        self.baseline_skill.validate()?;
        self.baseline_strategy.validate()?;
        require_builtin_default_strategy(&self.baseline_strategy)?;
        if !self
            .capabilities
            .allows(&self.baseline_skill.required_capabilities)
        {
            return Err(Error::Forbidden);
        }
        self.system_snapshot.validate()?;
        if self.environment_digest
            != self
                .system_snapshot
                .environment_digest(&self.capabilities)?
            || self.id != self.recompute_id()?
        {
            return Err(Error::Conflict(
                "complete frozen profile original differs".into(),
            ));
        }
        Ok(())
    }
    pub fn recompute_id(&self) -> Result<String> {
        let mut value = serde_json::to_value(self).map_err(|_| Error::Internal)?;
        value.as_object_mut().ok_or(Error::Internal)?.remove("id");
        Ok(format!(
            "formal-profile-v2-{}",
            evo_core::canonical_fingerprint(&(PROFILE_SCHEMA_V2, value))?
        ))
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyRootAuthorization {
    pub id: String,
    pub schema_version: String,
    pub namespace: String,
    pub profile_registration_id: String,
    pub profile_digest: String,
    pub host_registration_id: String,
    pub skill: SkillSnapshot,
    pub strategy: Strategy,
    pub authorized_by: String,
}
pub fn empty_root_strategy() -> Strategy {
    Strategy {
        schema_version: "evo.strategy.v1".into(),
        instruction: "Preserve the unchanged host baseline; no evolution instruction is applied."
            .into(),
        max_candidates: 1,
        max_rounds: 1,
        require_counterexample: true,
    }
}
/// Packages and B profiles can only select the built-in generation strategy.
pub(crate) fn require_builtin_default_strategy(strategy: &Strategy) -> Result<()> {
    strategy.validate()?;
    if fingerprint(strategy)? != fingerprint(&Strategy::default())? {
        return Err(Error::Forbidden);
    }
    Ok(())
}

/// The fixed empty-root value may only be inherited from authenticated P.
fn require_resolved_strategy(strategy: &Strategy, parent: &Strategy) -> Result<()> {
    strategy.validate()?;
    if require_builtin_default_strategy(strategy).is_ok() {
        return Ok(());
    }
    if fingerprint(parent)? == fingerprint(&empty_root_strategy())?
        && fingerprint(strategy)? == fingerprint(parent)?
    {
        return Ok(());
    }
    Err(Error::Forbidden)
}

pub(crate) fn require_builtin_parent_strategy(strategy: &Strategy) -> Result<()> {
    require_resolved_strategy(strategy, &empty_root_strategy())
}

impl EmptyRootAuthorization {
    pub fn digest(&self) -> Result<String> {
        fingerprint(self)
    }
    fn validate(&self, ctx: &Context, profile: &LoadedFrozenCompilerProfile) -> Result<()> {
        if self.schema_version != ROOT_SCHEMA
            || self.namespace != ctx.namespace()
            || self.profile_registration_id != profile.id
            || self.profile_digest != fingerprint(profile)?
            || self.host_registration_id != profile.host_registration_id
            || fingerprint(&self.skill)? != fingerprint(&SkillSnapshot::empty())?
            || fingerprint(&self.strategy)? != fingerprint(&empty_root_strategy())?
        {
            return Err(Error::Forbidden);
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileSelection {
    id: String,
    schema_version: String,
    profile_id: String,
    registration_id: String,
    registration_digest: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum ParentAuthority {
    EmptyRoot { id: String },
    ApprovedRelease { release_id: String },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ParentSelection {
    id: String,
    schema_version: String,
    authority: ParentAuthority,
}
async fn parent_selection(s: &mut Session, ctx: &Context, id: &str) -> Result<ParentAuthority> {
    let selection: ParentSelection =
        attested_read(s, ctx, "formal_parent", id, Role::Admin).await?;
    if selection.id != id || selection.schema_version != "rsia.formal_parent_selection.v1" {
        return Err(Error::Forbidden);
    }
    Ok(selection.authority)
}

pub struct FormalRegistry;
impl FormalRegistry {
    pub async fn register_resource_instrumentation(
        ctx: &Context,
        store: &Store,
        meter: RegisteredResourceInstrumentation,
    ) -> Result<()> {
        ctx.require(&[Role::Admin])?;
        meter.validate(ctx)?;
        if meter.authorized_by != ctx.actor() {
            return Err(Error::Forbidden);
        }
        let mut s = store.session().await?;
        let host: LoadedRegisteredFormalHost = attested_read(
            &mut s,
            ctx,
            "artifact",
            &meter.host_registration_id,
            Role::Admin,
        )
        .await?;
        host.validate(ctx)?;
        require_registered_admin(&mut s, ctx, &host).await?;
        admit_external_registration(&mut s, ctx, &meter.id).await?;
        immutable(&mut s, ctx, "artifact", &meter.id, &meter).await?;
        attest_content(&mut s, ctx, "artifact", &meter.id, &meter).await?;
        s.put_edge(ctx, "artifact", &meter.id, "artifact", &host.id)
            .await?;
        s.commit().await
    }
    pub async fn register_host(
        ctx: &Context,
        store: &Store,
        host: RegisteredFormalHost,
    ) -> Result<()> {
        ctx.require(&[Role::Admin])?;
        host.validate(ctx)?;
        if host.authorized_by != ctx.actor() {
            return Err(Error::Forbidden);
        }
        let mut s = store.session().await?;
        immutable(&mut s, ctx, "artifact", &host.id, &host).await?;
        attest_content(&mut s, ctx, "artifact", &host.id, &host).await?;
        s.audit(ctx, "formal.host.register", &host.id).await?;
        s.commit().await
    }
    pub async fn register_provider(
        ctx: &Context,
        store: &Store,
        provider: RegisteredExternalProvider,
    ) -> Result<()> {
        ctx.require(&[Role::Admin])?;
        provider.validate(ctx)?;
        if provider.authorized_by != ctx.actor() {
            return Err(Error::Forbidden);
        }
        let mut s = store.session().await?;
        let host: LoadedRegisteredFormalHost = attested_read(
            &mut s,
            ctx,
            "artifact",
            &provider.host_registration_id,
            Role::Admin,
        )
        .await?;
        host.validate(ctx)?;
        require_registered_admin(&mut s, ctx, &host).await?;
        if provider.credential_principal != host.host_principal {
            return Err(Error::Forbidden);
        }
        admit_external_registration(&mut s, ctx, &provider.id).await?;
        immutable(&mut s, ctx, "artifact", &provider.id, &provider).await?;
        attest_content(&mut s, ctx, "artifact", &provider.id, &provider).await?;
        s.put_edge(ctx, "artifact", &provider.id, "artifact", &host.id)
            .await?;
        s.audit(ctx, "formal.provider.register", &provider.id)
            .await?;
        s.commit().await
    }
    pub async fn register_provider_current(
        ctx: &Context,
        _store: &Store,
        provider: RegisteredExternalProviderV2,
    ) -> Result<()> {
        ctx.require(&[Role::Admin])?;
        provider.validate_public_fields()?;
        provider.common_view().validate(ctx)?;
        if provider.authorized_by != ctx.actor() {
            return Err(Error::Forbidden);
        }
        // There is no same-owner, same-TX configuration/compiled-adapter
        // producer yet. Deserializing all 21 fields cannot attest that source.
        Err(Error::Conflict(
            "current_provider_source_unavailable".into(),
        ))
    }
    pub async fn freeze_profile(
        ctx: &Context,
        store: &Store,
        profile: FrozenCompilerProfile,
    ) -> Result<()> {
        Box::pin(Self::freeze_profile_original(ctx, store, profile.into())).await
    }
    pub async fn freeze_complete_profile(
        ctx: &Context,
        store: &Store,
        profile: FrozenCompilerProfileV2,
    ) -> Result<()> {
        Self::freeze_profile_original(ctx, store, profile.into()).await
    }
    async fn freeze_profile_original(
        ctx: &Context,
        store: &Store,
        profile: LoadedFrozenCompilerProfile,
    ) -> Result<()> {
        ctx.require(&[Role::Admin])?;
        profile.validate(ctx)?;
        if profile.authorized_by != ctx.actor() {
            return Err(Error::Forbidden);
        }
        let mut s = store.session().await?;
        let host: LoadedRegisteredFormalHost = attested_read(
            &mut s,
            ctx,
            "artifact",
            &profile.host_registration_id,
            Role::Admin,
        )
        .await?;
        let provider: FrozenProviderRegistration = attested_read(
            &mut s,
            ctx,
            "artifact",
            &profile.provider_registration_id,
            Role::Admin,
        )
        .await?;
        host.validate(ctx)?;
        require_registered_admin(&mut s, ctx, &host).await?;
        provider.validate(ctx)?;
        provider.require_profile_source(&mut s, ctx).await?;
        if fingerprint(&host.snapshot)? != fingerprint(&profile.system_snapshot)?
            || fingerprint(&host.capabilities)? != fingerprint(&profile.capabilities)?
            || provider.host_registration_id != host.id
        {
            return Err(Error::Conflict(
                "profile differs from registered host".into(),
            ));
        }
        verify_refs(&mut s, ctx, &profile.dependencies).await?;
        immutable(&mut s, ctx, "artifact", &profile.id, &profile).await?;
        attest_content(&mut s, ctx, "artifact", &profile.id, &profile).await?;
        edges(&mut s, ctx, "artifact", &profile.id, &profile.dependencies).await?;
        for id in [&host.id, &provider.id] {
            s.put_edge(ctx, "artifact", &profile.id, "artifact", id)
                .await?;
        }
        if let Some(id) = &profile.resource_instrumentation_id {
            let meter: RegisteredResourceInstrumentation =
                attested_read(&mut s, ctx, "artifact", id, Role::Admin).await?;
            meter.validate(ctx)?;
            if meter.host_registration_id != host.id {
                return Err(Error::Forbidden);
            }
            s.put_edge(ctx, "artifact", &profile.id, "artifact", id)
                .await?;
        }
        let id = format!("formal-profile-{}", profile.profile_id);
        let pointer = ProfileSelection {
            id: id.clone(),
            schema_version: "rsia.formal_profile_selection.v1".into(),
            profile_id: profile.profile_id.clone(),
            registration_id: profile.id.clone(),
            registration_digest: fingerprint(&profile)?,
        };
        s.put(ctx, "artifact", &id, ctx.actor(), &pointer).await?;
        attest_content(&mut s, ctx, "artifact", &id, &pointer).await?;
        s.audit(ctx, "formal.profile.freeze", &profile.id).await?;
        s.commit().await
    }
    pub async fn authorize_empty_root(
        ctx: &Context,
        store: &Store,
        root: EmptyRootAuthorization,
    ) -> Result<String> {
        ctx.require(&[Role::Admin])?;
        let mut s = store.session().await?;
        let profile: LoadedFrozenCompilerProfile = attested_read(
            &mut s,
            ctx,
            "artifact",
            &root.profile_registration_id,
            Role::Admin,
        )
        .await?;
        profile.validate(ctx)?;
        root.validate(ctx, &profile)?;
        if root.authorized_by != ctx.actor() {
            return Err(Error::Forbidden);
        }
        let host: LoadedRegisteredFormalHost = attested_read(
            &mut s,
            ctx,
            "artifact",
            &root.host_registration_id,
            Role::Admin,
        )
        .await?;
        host.validate(ctx)?;
        require_registered_admin(&mut s, ctx, &host).await?;
        immutable(&mut s, ctx, "artifact", &root.id, &root).await?;
        attest_content(&mut s, ctx, "artifact", &root.id, &root).await?;
        s.put_edge(ctx, "artifact", &root.id, "artifact", &profile.id)
            .await?;
        let identity = root.digest()?;
        let selection = ParentSelection {
            id: identity.clone(),
            schema_version: "rsia.formal_parent_selection.v1".into(),
            authority: ParentAuthority::EmptyRoot {
                id: root.id.clone(),
            },
        };
        immutable(&mut s, ctx, "formal_parent", &identity, &selection).await?;
        attest_content(&mut s, ctx, "formal_parent", &identity, &selection).await?;
        s.put_edge(ctx, "formal_parent", &identity, "artifact", &root.id)
            .await?;
        s.audit(ctx, "formal.empty_root.authorize", &root.id)
            .await?;
        s.commit().await?;
        Ok(identity)
    }
}
async fn verify_refs(s: &mut Session, ctx: &Context, refs: &[TypedContentRef]) -> Result<()> {
    let mut keys = BTreeSet::new();
    for r in refs {
        if !keys.insert((&r.kind, &r.id)) {
            return Err(Error::Conflict("duplicate typed input".into()));
        }
        let body = s
            .need::<evo_core::contract::StrictJsonValue>(ctx, &r.kind, &r.id)
            .await?
            .0;
        if supported_node_schema(&r.kind, &r.id, &body)? != r.schema_version
            || fingerprint(&body)? != r.content_digest
        {
            return Err(Error::Conflict(
                "typed input content/schema mismatch".into(),
            ));
        }
    }
    read_typed_closure(
        s,
        ctx,
        &refs
            .iter()
            .map(|r| (r.kind.clone(), r.id.clone()))
            .collect::<Vec<_>>(),
    )
    .await?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompilerInputRequest {
    pub profile: Profile,
    /// Search parent is distinct from the approved control-plane P.
    pub search_parent: SkillSnapshot,
    pub baseline: SkillSnapshot,
    /// Generation strategy of the search parent, not authority for approved P.
    pub search_parent_strategy: Strategy,
    pub expected_parent_strategy_digest: Option<String>,
    pub baseline_strategy: Strategy,
    pub capabilities: HostCapabilities,
    pub environment_digest: String,
    pub purpose: Purpose,
    pub revoke_watermark: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormalCompilerInputBinding {
    pub schema_version: String,
    pub namespace: String,
    pub profile_registration_id: String,
    pub profile_digest: String,
    pub parent_digest: String,
    pub baseline_digest: String,
    pub parent_skill_digest: String,
    pub parent_strategy_digest: String,
    pub search_parent_skill_digest: String,
    pub search_parent_strategy_digest: String,
    pub baseline_skill_digest: String,
    pub baseline_strategy_digest: String,
    pub environment_digest: String,
    pub capabilities_digest: String,
    pub purpose: Purpose,
    pub application_order: Vec<String>,
    pub watermark: Option<(i64, String)>,
    pub live_profile_pointer_digest: Option<String>,
    pub closure: TypedContentClosure,
    pub binding_digest: String,
}
/// No Deserialize, no public fields, no caller/model constructor.
#[derive(Debug, Clone)]
pub struct VerifiedCompilerInputs {
    profile: LoadedFrozenCompilerProfile,
    parent_skill: SkillSnapshot,
    parent_strategy: Strategy,
    search_parent_strategy: Strategy,
    binding: FormalCompilerInputBinding,
}
impl VerifiedCompilerInputs {
    pub fn binding(&self) -> &FormalCompilerInputBinding {
        &self.binding
    }
    pub fn parent_skill(&self) -> &SkillSnapshot {
        &self.parent_skill
    }
    pub fn request_for_search_parent(&self, search_parent: SkillSnapshot) -> CompilerInputRequest {
        CompilerInputRequest {
            profile: Profile {
                id: self.profile.profile_id.clone(),
                evolution_enabled: true,
                parent_digest: self.binding.parent_digest.clone(),
                baseline_digest: self.binding.baseline_digest.clone(),
            },
            search_parent,
            baseline: self.profile.baseline_skill.clone(),
            search_parent_strategy: self.search_parent_strategy.clone(),
            expected_parent_strategy_digest: Some(self.binding.parent_strategy_digest.clone()),
            baseline_strategy: self.profile.baseline_strategy.clone(),
            capabilities: self.profile.capabilities.clone(),
            environment_digest: self.profile.environment_digest.clone(),
            purpose: self.profile.purpose,
            revoke_watermark: self
                .binding
                .watermark
                .as_ref()
                .map(|w| w.0 as u64)
                .unwrap_or(0),
        }
    }
    pub fn compile(
        &self,
        skill_patch: &SkillPatch,
        improver_patch: &ImproverPatch,
    ) -> Result<ResolvedBundle> {
        let bundle = compile_bundle(CompileParts {
            profile: &Profile {
                id: self.profile.profile_id.clone(),
                evolution_enabled: true,
                parent_digest: self.binding.parent_digest.clone(),
                baseline_digest: self.binding.baseline_digest.clone(),
            },
            parent: &self.parent_skill,
            baseline: &self.profile.baseline_skill,
            parent_strategy: &self.parent_strategy,
            baseline_strategy: &self.profile.baseline_strategy,
            skill_patch,
            improver_patch,
            caps: &self.profile.capabilities,
            revoked: &BTreeSet::new(),
        })?;
        require_resolved_strategy(&bundle.improver, &self.parent_strategy)?;
        Ok(bundle)
    }
    pub fn compile_search_edit(
        &self,
        desired: &SkillSnapshot,
        improver_patch: &ImproverPatch,
    ) -> Result<ResolvedBundle> {
        let profile = Profile {
            id: self.profile.profile_id.clone(),
            evolution_enabled: true,
            parent_digest: self.binding.parent_digest.clone(),
            baseline_digest: self.binding.baseline_digest.clone(),
        };
        let (strategy, _) = evo_core::contract::compile_improver(
            &profile,
            &self.search_parent_strategy,
            &self.profile.baseline_strategy,
            improver_patch,
        )?;
        self.compile(
            &rebase_skill_patch(&self.parent_skill, desired)?,
            &ImproverPatch {
                instruction: evo_core::contract::PatchOp::Set {
                    value: strategy.instruction,
                },
                max_candidates: evo_core::contract::PatchOp::Set {
                    value: strategy.max_candidates,
                },
                max_rounds: evo_core::contract::PatchOp::Set {
                    value: strategy.max_rounds,
                },
            },
        )
    }
    pub fn replay(&self, bundle: &ResolvedBundle) -> Result<()> {
        require_resolved_strategy(&bundle.improver, &self.parent_strategy)?;
        if bundle.profile_id != self.profile.profile_id
            || bundle.parent_digest != self.binding.parent_digest
            || bundle.baseline_digest != self.binding.baseline_digest
        {
            return Err(Error::Conflict("bundle P/B identity mismatch".into()));
        }
        replay_resolved_bundle(
            bundle,
            &self.parent_skill,
            &self.profile.baseline_skill,
            &self.parent_strategy,
            &self.profile.baseline_strategy,
            &self.profile.capabilities,
            &BTreeSet::new(),
        )
    }
}
pub async fn resolve_compiler_inputs(
    s: &mut Session,
    ctx: &Context,
    request: &CompilerInputRequest,
) -> Result<VerifiedCompilerInputs> {
    ctx.require(&[Role::Worker, Role::Host, Role::Admin, Role::Evaluator])?;
    request.search_parent.validate()?;
    request.baseline.validate()?;
    request.search_parent_strategy.validate()?;
    request.baseline_strategy.validate()?;
    let selection: ProfileSelection = attested_read(
        s,
        ctx,
        "artifact",
        &format!("formal-profile-{}", request.profile.id),
        Role::Admin,
    )
    .await?;
    let profile: LoadedFrozenCompilerProfile =
        attested_read(s, ctx, "artifact", &selection.registration_id, Role::Admin).await?;
    profile.validate(ctx)?;
    let watermark = s.watermark(ctx).await?;
    if watermark.is_none() && request.revoke_watermark != 0 {
        return Err(Error::Conflict("missing source revoke watermark".into()));
    }
    let sequence = watermark
        .as_ref()
        .map(|w| u64::try_from(w.0).map_err(|_| Error::Conflict("unknown watermark".into())))
        .transpose()?
        .unwrap_or(0);
    if selection.schema_version != "rsia.formal_profile_selection.v1"
        || selection.profile_id != request.profile.id
        || selection.registration_digest != fingerprint(&profile)?
        || profile.environment_digest != request.environment_digest
        || profile.purpose != request.purpose
        || request.revoke_watermark != sequence
        || fingerprint(&profile.baseline_skill)? != fingerprint(&request.baseline)?
        || fingerprint(&profile.baseline_strategy)? != fingerprint(&request.baseline_strategy)?
        || fingerprint(&profile.capabilities)? != fingerprint(&request.capabilities)?
        || profile.baseline_digest()? != request.profile.baseline_digest
    {
        return Err(Error::Conflict(
            "full P/B profile/environment/version/capability binding mismatch".into(),
        ));
    }
    let pointer_id = format!("profile-pointer-{}", request.profile.id);
    let live_profile_pointer_digest = match s.get::<Value>(ctx, "pointer", &pointer_id).await? {
        Some(body) => {
            require_content_witness(s, ctx, "pointer", &pointer_id, &body, Role::Admin).await?;
            supported_node_schema("pointer", &pointer_id, &body)?;
            require_registered_body_authority(s, ctx, "pointer", &pointer_id, &body).await?;
            Some(content_digest(&body)?)
        }
        None => None,
    };
    let authority = parent_selection(s, ctx, &request.profile.parent_digest).await?;
    let (parent_skill, parent_strategy, parent_root) = match authority {
        ParentAuthority::EmptyRoot { id } => {
            let root: EmptyRootAuthorization =
                attested_read(s, ctx, "artifact", &id, Role::Admin).await?;
            root.validate(ctx, &profile)?;
            if root.digest()? != request.profile.parent_digest {
                return Err(Error::Conflict("empty root digest mismatch".into()));
            }
            (root.skill, root.strategy, ("artifact".into(), id))
        }
        ParentAuthority::ApprovedRelease { release_id } => {
            let release: crate::release_store::PersistentRelease =
                attested_read(s, ctx, "release", &release_id, Role::Admin).await?;
            if !matches!(
                release.state,
                crate::release_store::PersistentReleaseState::Approved
                    | crate::release_store::PersistentReleaseState::Canary
                    | crate::release_store::PersistentReleaseState::Active
                    | crate::release_store::PersistentReleaseState::Superseded
            ) {
                return Err(Error::Forbidden);
            }
            let candidate: crate::release_store::ReleaseCandidateRecord =
                s.need(ctx, "artifact", &release.candidate_id).await?;
            verify_release_principal(s, ctx, &release, &candidate).await?;
            verify_issued_authority(s, ctx, &release.report_id, &candidate).await?;
            if release.profile_id != profile.profile_id
                || release.environment_digest != profile.environment_digest
                || release.bundle_digest != candidate.bundle.digest
                || release.report_digest.is_empty()
                || candidate.bundle.digest != request.profile.parent_digest
            {
                return Err(Error::Conflict("approved P lineage mismatch".into()));
            }
            (
                candidate.bundle.skill,
                candidate.bundle.improver,
                ("release".into(), release.id),
            )
        }
    };
    require_builtin_parent_strategy(&parent_strategy)?;
    require_resolved_strategy(&request.search_parent_strategy, &parent_strategy)?;
    let parent_strategy_digest = fingerprint(&parent_strategy)?;
    if request
        .expected_parent_strategy_digest
        .as_ref()
        .is_some_and(|expected| expected != &parent_strategy_digest)
    {
        return Err(Error::Conflict("P strategy body substitution".into()));
    }
    let mut roots = vec![
        parent_root,
        ("artifact".into(), profile.id.clone()),
        ("artifact".into(), selection.id),
        (
            "formal_parent".into(),
            request.profile.parent_digest.clone(),
        ),
    ];
    // Both original P and B dependencies are resolved before any Reset/Set.
    for dep in parent_skill
        .dependencies
        .iter()
        .chain(&profile.baseline_skill.dependencies)
        .chain(&request.search_parent.dependencies)
    {
        let run = s.get::<Value>(ctx, "run", dep).await?.is_some();
        let artifact = s.get::<Value>(ctx, "artifact", dep).await?.is_some();
        if run == artifact {
            return Err(Error::Conflict(
                "missing or ambiguous untyped Skill dependency".into(),
            ));
        }
        roots.push((if run { "run" } else { "artifact" }.into(), dep.clone()));
    }
    let closure = read_typed_closure(s, ctx, &roots).await?;
    let mut binding = FormalCompilerInputBinding {
        schema_version: BINDING_SCHEMA.into(),
        namespace: ctx.namespace().into(),
        profile_registration_id: profile.id.clone(),
        profile_digest: fingerprint(&profile)?,
        parent_digest: request.profile.parent_digest.clone(),
        baseline_digest: request.profile.baseline_digest.clone(),
        parent_skill_digest: fingerprint(&parent_skill)?,
        parent_strategy_digest,
        search_parent_skill_digest: fingerprint(&request.search_parent)?,
        search_parent_strategy_digest: fingerprint(&request.search_parent_strategy)?,
        baseline_skill_digest: fingerprint(&profile.baseline_skill)?,
        baseline_strategy_digest: fingerprint(&profile.baseline_strategy)?,
        environment_digest: profile.environment_digest.clone(),
        capabilities_digest: fingerprint(&profile.capabilities)?,
        purpose: request.purpose,
        application_order: profile.application_order.clone(),
        watermark,
        live_profile_pointer_digest,
        closure,
        binding_digest: String::new(),
    };
    binding.binding_digest = fingerprint(&binding)?;
    Ok(VerifiedCompilerInputs {
        profile,
        parent_skill,
        parent_strategy,
        search_parent_strategy: request.search_parent_strategy.clone(),
        binding,
    })
}
/// Stage can authenticate an old pure CompileParts result without changing its wire.
pub async fn resolve_bundle_in_session(
    s: &mut Session,
    ctx: &Context,
    bundle: &ResolvedBundle,
    environment_digest: &str,
    watermark: u64,
    purpose: Purpose,
) -> Result<VerifiedCompilerInputs> {
    let selection: ProfileSelection = attested_read(
        s,
        ctx,
        "artifact",
        &format!("formal-profile-{}", bundle.profile_id),
        Role::Admin,
    )
    .await?;
    let profile: LoadedFrozenCompilerProfile =
        attested_read(s, ctx, "artifact", &selection.registration_id, Role::Admin).await?;
    let authority = parent_selection(s, ctx, &bundle.parent_digest).await?;
    let parent_strategy = match authority {
        ParentAuthority::EmptyRoot { id } => {
            attested_read::<EmptyRootAuthorization>(s, ctx, "artifact", &id, Role::Admin)
                .await?
                .strategy
        }
        ParentAuthority::ApprovedRelease { release_id } => {
            let release: crate::release_store::PersistentRelease =
                attested_read(s, ctx, "release", &release_id, Role::Admin).await?;
            s.need::<crate::release_store::ReleaseCandidateRecord>(
                ctx,
                "artifact",
                &release.candidate_id,
            )
            .await?
            .bundle
            .improver
        }
    };
    let verified = Box::pin(resolve_compiler_inputs(
        s,
        ctx,
        &CompilerInputRequest {
            profile: Profile {
                id: bundle.profile_id.clone(),
                evolution_enabled: true,
                parent_digest: bundle.parent_digest.clone(),
                baseline_digest: bundle.baseline_digest.clone(),
            },
            search_parent: bundle.skill.clone(),
            baseline: profile.baseline_skill.clone(),
            search_parent_strategy: bundle.improver.clone(),
            expected_parent_strategy_digest: Some(fingerprint(&parent_strategy)?),
            baseline_strategy: profile.baseline_strategy.clone(),
            capabilities: profile.capabilities.clone(),
            environment_digest: environment_digest.into(),
            purpose,
            revoke_watermark: watermark,
        },
    ))
    .await?;
    verified.replay(bundle)?;
    // Set dependencies are new reads and are checked after replay as well.
    let output_roots = bundle
        .skill
        .dependencies
        .iter()
        .map(|id| {
            let found = verified.binding.closure.nodes.iter().find(|r| &r.id == id);
            found
                .map(|r| (r.kind.clone(), r.id.clone()))
                .ok_or_else(|| Error::Conflict("undeclared output dependency".into()))
        })
        .collect::<Result<Vec<_>>>()?;
    read_typed_closure(s, ctx, &output_roots).await?;
    Ok(verified)
}
pub(crate) async fn record_parent_approval(
    s: &mut Session,
    ctx: &Context,
    release: &crate::release_store::PersistentRelease,
) -> Result<()> {
    ctx.require(&[Role::Admin])?;
    let selection = ParentSelection {
        id: release.bundle_digest.clone(),
        schema_version: "rsia.formal_parent_selection.v1".into(),
        authority: ParentAuthority::ApprovedRelease {
            release_id: release.id.clone(),
        },
    };
    immutable(s, ctx, "formal_parent", &release.bundle_digest, &selection).await?;
    attest_content(s, ctx, "formal_parent", &release.bundle_digest, &selection).await?;
    attest_content(s, ctx, "release", &release.id, release).await?;
    s.put_edge(
        ctx,
        "formal_parent",
        &release.bundle_digest,
        "release",
        &release.id,
    )
    .await
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormalProviderCaptureRecord {
    pub id: String,
    pub schema_version: String,
    pub provider_registration_id: String,
    pub provider_registration_digest: String,
    pub host_registration_id: String,
    pub host_registration_digest: String,
    pub host_principal: String,
    pub host_pid: u32,
    pub host_uid: u32,
    pub host_code_digest: String,
    pub host_workspace: String,
    pub dispatch_id: String,
    pub request_digest: String,
    pub application_digest: String,
    pub bundle_digest: String,
    pub input_digest: String,
    pub output_digest: String,
    pub provider_request_id: String,
    pub usage_record_id: String,
    pub provider_response_digest: String,
    pub provider_response_utf8: String,
    pub actual_model_digest: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub actual_cost_micros: i64,
    pub currency: String,
    pub pricing_version: String,
}
fn validate_provider_response(c: &FormalProviderCaptureRecord) -> Result<Value> {
    if c.schema_version != "rsia.actual_formal_provider_capture.v1"
        || c.provider_response_utf8.len() > 2 * 1024 * 1024
        || hash(c.provider_response_utf8.as_bytes()) != c.provider_response_digest
    {
        return Err(Error::Forbidden);
    }
    let v: Value = serde_json::from_str(&c.provider_response_utf8).map_err(|_| Error::Forbidden)?;
    let output = v["choices"][0]["message"]["content"]
        .as_str()
        .ok_or(Error::Forbidden)?;
    if v["id"].as_str() != Some(c.provider_request_id.as_str())
        || v["usage"]["prompt_tokens"].as_u64() != Some(c.input_tokens)
        || v["usage"]["completion_tokens"].as_u64() != Some(c.output_tokens)
        || hash(output.as_bytes()) != c.output_digest
        || c.usage_record_id
            != format!(
                "usage-{}",
                &fingerprint(&(c.provider_request_id.as_str(), &v["usage"]))?[..32]
            )
    {
        return Err(Error::Conflict(
            "provider original response does not bind capture".into(),
        ));
    }
    Ok(v)
}
async fn verify_provider_registration(
    s: &mut Session,
    ctx: &Context,
    c: &FormalProviderCaptureRecord,
    host: &LoadedRegisteredFormalHost,
) -> Result<()> {
    let p: FrozenProviderRegistration =
        attested_read(s, ctx, "artifact", &c.provider_registration_id, Role::Admin).await?;
    p.validate(ctx)?;
    let v = validate_provider_response(c)?;
    let micros = u128::from(c.input_tokens)
        .checked_mul(u128::from(p.input_micros_per_million_tokens))
        .and_then(|n| {
            n.checked_add(
                u128::from(c.output_tokens) * u128::from(p.output_micros_per_million_tokens),
            )
        })
        .and_then(|n| n.checked_add(999_999))
        .ok_or(Error::Budget)?
        / 1_000_000;
    if fingerprint(&p)? != c.provider_registration_digest
        || fingerprint(host)? != c.host_registration_digest
        || p.host_registration_id != host.id
        || p.model_digest != c.actual_model_digest
        || v["model"].as_str() != Some(p.provider_model.as_str())
        || c.currency != p.currency
        || c.pricing_version != p.pricing_version
        || c.output_tokens > u64::from(p.max_output_tokens)
        || i64::try_from(micros).map_err(|_| Error::Budget)? != c.actual_cost_micros
    {
        return Err(Error::Conflict(
            "provider registration/model/pricing changed".into(),
        ));
    }
    Ok(())
}
/// Private fields and no Deserialize. A fixture implementation cannot return a
/// fabricated capture to the broker, even when it labels itself ExternalProvider.
pub struct CapturedFormalCompletion {
    completion: crate::broker::TransportCompletion,
    capture: FormalProviderCaptureRecord,
    ledger_eligible: bool,
}
impl CapturedFormalCompletion {
    pub(crate) fn into_parts(
        self,
    ) -> (
        crate::broker::TransportCompletion,
        FormalProviderCaptureRecord,
        bool,
    ) {
        (self.completion, self.capture, self.ledger_eligible)
    }
}
pub struct RegisteredExternalTransport {
    provider: FrozenProviderRegistration,
    host: LoadedRegisteredFormalHost,
    credential: String,
    process: crate::executor::ObservedProcessIdentity,
    sampling_authority: ProviderSamplingAuthority,
}
/// No public constructor or Deserialize; a provenance label cannot make one.
pub struct FormalTransportCapability {
    sampling_authority: ProviderSamplingAuthority,
    provider_id: String,
    provider_digest: String,
    host_id: String,
    host_digest: String,
    pid: u32,
    uid: u32,
}
impl FormalTransportCapability {
    pub(crate) fn require_new_dispatch_sampling(&self) -> Result<()> {
        self.sampling_authority.require_new_dispatch()
    }
    pub(crate) async fn validate_optimizer_in_session(
        &self,
        s: &mut Session,
        ctx: &Context,
        bound: &crate::model::ReadBoundModelRequest,
    ) -> Result<()> {
        let provider: FrozenProviderRegistration =
            attested_read(s, ctx, "artifact", &self.provider_id, Role::Admin).await?;
        let host: LoadedRegisteredFormalHost =
            attested_read(s, ctx, "artifact", &self.host_id, Role::Admin).await?;
        let profile: LoadedFrozenCompilerProfile = attested_read(
            s,
            ctx,
            "artifact",
            &bound.compiler_use.binding.profile_registration_id,
            Role::Admin,
        )
        .await?;
        provider.require_profile_source(s, ctx).await?;
        host.validate(ctx)?;
        require_complete_profile_adapter(s, ctx, &profile).await?;
        if !bound.compiler_use.is_current()
            || bound.compiler_use.binding.schema_version != CURRENT_BINDING_SCHEMA
        {
            return Err(Error::Conflict(
                "legacy compiler use is not Current input".into(),
            ));
        }
        let set = principal_set(s, ctx, &host).await?;
        let observed = crate::executor::observe_registered_process(
            host.host_uid,
            &host.code_digest,
            &host.host_workspace,
        )?;
        if fingerprint(&provider)? != self.provider_digest
            || fingerprint(&host)? != self.host_digest
            || profile.provider_registration_id != provider.id
            || profile.host_registration_id != host.id
            || provider.model_digest != bound.request.model_digest
            || ctx.actor() != set.host.actor
            || observed.uid != self.uid
            || observed.pid != self.pid
        {
            return Err(Error::Forbidden);
        }
        Ok(())
    }
    pub(crate) async fn validate_in_session(
        &self,
        s: &mut Session,
        ctx: &Context,
        request: &crate::model::FormalTaskRequest,
    ) -> Result<()> {
        let provider: FrozenProviderRegistration =
            attested_read(s, ctx, "artifact", &self.provider_id, Role::Admin).await?;
        let host: LoadedRegisteredFormalHost =
            attested_read(s, ctx, "artifact", &self.host_id, Role::Admin).await?;
        let profile: LoadedFrozenCompilerProfile = attested_read(
            s,
            ctx,
            "artifact",
            &request.profile_registration_id,
            Role::Admin,
        )
        .await?;
        provider.require_profile_source(s, ctx).await?;
        host.validate(ctx)?;
        require_complete_profile_adapter(s, ctx, &profile).await?;
        let set = principal_set(s, ctx, &host).await?;
        if ctx.actor() != set.host.actor || ctx.role() != Role::Host {
            return Err(Error::Forbidden);
        }
        let observed = crate::executor::observe_registered_process(
            host.host_uid,
            &host.code_digest,
            &host.host_workspace,
        )?;
        if fingerprint(&provider)? != self.provider_digest
            || fingerprint(&host)? != self.host_digest
            || profile.provider_registration_id != provider.id
            || profile.host_registration_id != host.id
            || observed.pid != self.pid
            || observed.uid != self.uid
            || provider.model_digest != request.model_digest
        {
            return Err(Error::Forbidden);
        }
        Ok(())
    }
}
impl RegisteredExternalTransport {
    pub async fn connect(ctx: &Context, store: &Store, registration_id: &str) -> Result<Self> {
        ctx.require(&[Role::Host])?;
        let mut s = store.session().await?;
        let provider: FrozenProviderRegistration =
            attested_read(&mut s, ctx, "artifact", registration_id, Role::Admin).await?;
        let host: LoadedRegisteredFormalHost = attested_read(
            &mut s,
            ctx,
            "artifact",
            &provider.host_registration_id,
            Role::Admin,
        )
        .await?;
        provider.validate(ctx)?;
        provider.require_profile_source(&mut s, ctx).await?;
        let sampling_authority = provider.verified_sampling_in_session(&mut s, ctx).await?;
        host.validate(ctx)?;
        let set = principal_set(&mut s, ctx, &host).await?;
        if ctx.actor() != set.host.actor || ctx.role() != Role::Host {
            return Err(Error::Forbidden);
        }
        read_typed_closure(&mut s, ctx, &[("artifact".into(), provider.id.clone())]).await?;
        s.commit().await?;
        let credential =
            std::env::var(&provider.credential_environment_key).map_err(|_| Error::Forbidden)?;
        if credential.is_empty()
            || hash(credential.as_bytes()) != provider.credential_principal
            || provider.credential_principal != host.host_principal
            || hash(credential.as_bytes()) != set.host.credential_digest
        {
            return Err(Error::Forbidden);
        }
        let process = crate::executor::observe_registered_process(
            host.host_uid,
            &host.code_digest,
            &host.host_workspace,
        )?;
        Ok(Self {
            provider,
            host,
            credential,
            process,
            sampling_authority,
        })
    }
    async fn complete(
        &self,
        projection: evo_core::model_protocol::ProjectedChatRequest,
        model_digest: &str,
    ) -> Result<(crate::broker::TransportCompletion, String, u64, u64)> {
        self.sampling_authority.require_new_dispatch()?;
        if model_digest != self.provider.model_digest {
            return Err(Error::Forbidden);
        }
        // The source gate precedes Client and Request construction. A future
        // Current producer must also retain the broker's opaque paid Arm gate.
        let BoundedChatResponse {
            id,
            output,
            usage,
            input_tokens: input,
            output_tokens: out,
            actual_cost_micros,
            body,
        } = send_bounded_chat(BoundedChatCall {
            endpoint: &self.provider.endpoint,
            credential: &self.credential,
            wire: projection.wire_utf8(),
            timeout_ms: registered_timeout_ms(&self.provider)?,
            expected_model: &self.provider.provider_model,
            input_micros_per_million_tokens: self.provider.input_micros_per_million_tokens,
            output_micros_per_million_tokens: self.provider.output_micros_per_million_tokens,
        })
        .await?;
        let completion = crate::broker::TransportCompletion {
            response_id: id.clone(),
            provider_request_id: id.clone(),
            usage_record_id: format!("usage-{}", &fingerprint(&(id.as_str(), &usage))?[..32]),
            actual_model_digest: self.provider.model_digest.clone(),
            output,
            actual_cost_micros,
            currency: self.provider.currency.clone(),
            pricing_version: self.provider.pricing_version.clone(),
        };
        Ok((completion, body, input, out))
    }
}
#[async_trait::async_trait]
impl crate::broker::ModelTransport for RegisteredExternalTransport {
    fn formal_capability(&self) -> Option<FormalTransportCapability> {
        Some(FormalTransportCapability {
            sampling_authority: self.sampling_authority.clone(),
            provider_id: self.provider.id.clone(),
            provider_digest: fingerprint(&self.provider).ok()?,
            host_id: self.host.id.clone(),
            host_digest: fingerprint(&self.host).ok()?,
            pid: self.process.pid,
            uid: self.process.uid,
        })
    }
    fn provenance(&self) -> Option<crate::model::ModelExecutionProvenance> {
        Some(crate::model::ModelExecutionProvenance::ExternalProvider)
    }
    async fn execute(
        &self,
        request: &evo_core::optimization::ModelRequest,
        dispatch_id: &str,
    ) -> Result<crate::broker::TransportCompletion> {
        request.validate()?;
        self.sampling_authority.require_new_dispatch()?;
        crate::broker::require_registered_model_dispatch(request, dispatch_id)?;
        let projection = evo_core::model_protocol::project_bound_chat_v1(
            request,
            &self.provider.projection_input(),
        )?;
        self.complete(projection, &request.model_digest)
            .await
            .map(|v| v.0)
    }
    async fn execute_formal(
        &self,
        request: &crate::model::FormalTaskRequest,
        dispatch_id: &str,
    ) -> Result<CapturedFormalCompletion> {
        request.validate()?;
        self.sampling_authority.require_new_dispatch()?;
        crate::broker::require_registered_formal_dispatch(request, dispatch_id)?;
        let process = crate::executor::observe_registered_process(
            self.host.host_uid,
            &self.host.code_digest,
            &self.host.host_workspace,
        )?;
        if process.pid != self.process.pid
            || hash(request.mandatory_context.as_bytes())
                != self.host.snapshot.mandatory_context_digest
            || request.projection.tools != self.host.snapshot.tools
        {
            return Err(Error::Conflict(
                "actual host application/mandatory context differs".into(),
            ));
        }
        let mut messages =
            vec![serde_json::json!({"role":"system","content":request.mandatory_context})];
        for instruction in &request.projection.instructions {
            messages.push(serde_json::json!({"role":"system","content":instruction}));
        }
        messages.push(serde_json::json!({"role":"user","content":request.task_input_utf8}));
        let application_digest = fingerprint(&messages)?;
        let projection = evo_core::model_protocol::project_formal_chat_v1(
            &request.mandatory_context,
            &request.projection,
            &request.task_input_utf8,
            &self.provider.projection_input(),
        )?;
        let (completion, response_utf8, input_tokens, output_tokens) =
            self.complete(projection, &request.model_digest).await?;
        let capture = FormalProviderCaptureRecord {
            id: format!("formal-capture-{}", &hash(dispatch_id.as_bytes())[..32]),
            schema_version: "rsia.actual_formal_provider_capture.v1".into(),
            provider_registration_id: self.provider.id.clone(),
            provider_registration_digest: fingerprint(&self.provider)?,
            host_registration_id: self.host.id.clone(),
            host_registration_digest: fingerprint(&self.host)?,
            host_principal: self.host.host_principal.clone(),
            host_pid: process.pid,
            host_uid: process.uid,
            host_code_digest: process.executable_digest,
            host_workspace: process.workspace,
            dispatch_id: dispatch_id.into(),
            request_digest: request.task.request_digest.clone(),
            application_digest,
            bundle_digest: request.task.bundle_digest.clone(),
            input_digest: request.task.input_digest.clone(),
            output_digest: hash(completion.output.as_bytes()),
            provider_request_id: completion.provider_request_id.clone(),
            usage_record_id: completion.usage_record_id.clone(),
            provider_response_digest: hash(response_utf8.as_bytes()),
            provider_response_utf8: response_utf8,
            actual_model_digest: completion.actual_model_digest.clone(),
            input_tokens,
            output_tokens,
            actual_cost_micros: completion.actual_cost_micros,
            currency: completion.currency.clone(),
            pricing_version: completion.pricing_version.clone(),
        };
        validate_provider_response(&capture)?;
        // A valid provider usage charge remains known even when JSON escaping
        // makes the full capture exceed the ledger's artifact bound. The broker
        // durably charges it with an unusable digest-only capture, never retries
        // it and never issues formal authority from the incomplete evidence.
        let ledger_eligible = serde_json::to_vec(&capture)
            .map_err(|_| Error::Internal)?
            .len()
            <= 4 * 1024 * 1024;
        Ok(CapturedFormalCompletion {
            completion,
            capture,
            ledger_eligible,
        })
    }
}

pub async fn prepare_formal_task(
    ctx: &Context,
    store: &Store,
    task: crate::streaming_evaluator::BrokerTaskView,
    mandatory_context: String,
    task_input_utf8: String,
) -> Result<crate::model::FormalTaskRequest> {
    ctx.require(&[Role::Host])?;
    let mut s = store.session().await?;
    let (candidate, _) =
        crate::streaming_evaluator::live_task_candidate_in_session(ctx, &mut s, &task).await?;
    let verified = resolve_read_bundle_in_session(
        &mut s,
        ctx,
        &candidate.bundle,
        &candidate.environment_digest,
        candidate.revoke_watermark,
        Purpose::Development,
    )
    .await?;
    let bundle = match task.side {
        crate::streaming_evaluator::ExecutionSide::Candidate => candidate.bundle.clone(),
        crate::streaming_evaluator::ExecutionSide::Baseline => {
            let reset = evo_core::contract::PatchOp::ResetToBaseline;
            verified.compile(
                &SkillPatch {
                    content: reset,
                    applicability: evo_core::contract::PatchOp::ResetToBaseline,
                    counterexample: evo_core::contract::PatchOp::ResetToBaseline,
                    required_capabilities: evo_core::contract::PatchOp::ResetToBaseline,
                    dependencies: evo_core::contract::PatchOp::ResetToBaseline,
                },
                &ImproverPatch {
                    instruction: evo_core::contract::PatchOp::ResetToBaseline,
                    max_candidates: evo_core::contract::PatchOp::ResetToBaseline,
                    max_rounds: evo_core::contract::PatchOp::ResetToBaseline,
                },
            )?
        }
    };
    if bundle.digest != task.bundle_digest
        || hash(mandatory_context.as_bytes())
            != verified.profile.system_snapshot.mandatory_context_digest
    {
        return Err(Error::Conflict(
            "frozen pair/mandatory host application mismatch".into(),
        ));
    }
    let provider: FrozenProviderRegistration = attested_read(
        &mut s,
        ctx,
        "artifact",
        &verified.profile.provider_registration_id,
        Role::Admin,
    )
    .await?;
    // A prepared task is dispatched through this registration.
    provider.require_profile_source(&mut s, ctx).await?;
    let projection = crate::compiler::projection_for_loaded_snapshot(
        &bundle,
        &verified.profile.system_snapshot,
        true,
    )?;
    let request = crate::model::FormalTaskRequest {
        task,
        candidate_id: candidate.id.clone(),
        profile_registration_id: verified.profile.id.clone(),
        compiler_binding_digest: verified.binding.binding_digest.clone(),
        model_digest: provider.model_digest.clone(),
        mandatory_context,
        projection,
        task_input_utf8,
    };
    request.validate()?;
    s.commit().await?;
    Ok(request)
}
pub(crate) async fn verify_formal_task_in_session(
    ctx: &Context,
    s: &mut Session,
    request: &crate::model::FormalTaskRequest,
) -> Result<(crate::release_store::ReadCandidate, String)> {
    request.validate()?;
    let (candidate, billing) =
        crate::streaming_evaluator::live_task_candidate_in_session(ctx, s, &request.task).await?;
    let inputs = resolve_read_bundle_in_session(
        s,
        ctx,
        &candidate.bundle,
        &candidate.environment_digest,
        candidate.revoke_watermark,
        Purpose::Development,
    )
    .await?;
    if candidate.id != request.candidate_id
        || inputs.profile.id != request.profile_registration_id
        || inputs.binding.binding_digest != request.compiler_binding_digest
        || hash(request.mandatory_context.as_bytes())
            != inputs.profile.system_snapshot.mandatory_context_digest
    {
        return Err(Error::Conflict(
            "formal request input binding became stale".into(),
        ));
    }
    let bundle = if request.task.side == crate::streaming_evaluator::ExecutionSide::Candidate {
        candidate.bundle.clone()
    } else {
        inputs.compile(
            &SkillPatch {
                content: evo_core::contract::PatchOp::ResetToBaseline,
                applicability: evo_core::contract::PatchOp::ResetToBaseline,
                counterexample: evo_core::contract::PatchOp::ResetToBaseline,
                required_capabilities: evo_core::contract::PatchOp::ResetToBaseline,
                dependencies: evo_core::contract::PatchOp::ResetToBaseline,
            },
            &ImproverPatch {
                instruction: evo_core::contract::PatchOp::ResetToBaseline,
                max_candidates: evo_core::contract::PatchOp::ResetToBaseline,
                max_rounds: evo_core::contract::PatchOp::ResetToBaseline,
            },
        )?
    };
    let projection = crate::compiler::projection_for_loaded_snapshot(
        &bundle,
        &inputs.profile.system_snapshot,
        true,
    )?;
    if fingerprint(&projection)? != fingerprint(&request.projection)?
        || bundle.digest != request.task.bundle_digest
    {
        return Err(Error::Conflict(
            "actual projection differs from authenticated bundle".into(),
        ));
    }
    Ok((candidate, billing))
}
/// The canonical digest of the persisted formal ticket envelope, computed from
/// the same stored body the storage-side E05 witness gate re-reads. The broker
/// passes this digest in `E05TicketWitness`; storage compares it with its own
/// canonical digest, so the witness is bound to the actual ticket bytes rather
/// than to a caller-chosen task value.
pub(crate) async fn stored_formal_ticket_digest(
    s: &mut Session,
    ctx: &Context,
    ticket_id: &str,
) -> Result<String> {
    let storage_id =
        crate::streaming_evaluator::storage_id(crate::streaming_evaluator::TICKET_KIND, ticket_id)?;
    let envelope: serde_json::Value = s.need(ctx, "artifact", &storage_id).await?;
    content_digest(&envelope)
}
pub(crate) async fn persist_formal_capture(
    s: &mut Session,
    ctx: &Context,
    candidate_id: &str,
    capture: &FormalProviderCaptureRecord,
) -> Result<()> {
    ctx.require(&[Role::Host])?;
    immutable(s, ctx, "artifact", &capture.id, capture).await?;
    attest_content(s, ctx, "artifact", &capture.id, capture).await?;
    for id in [
        candidate_id,
        &capture.provider_registration_id,
        &capture.host_registration_id,
    ] {
        s.put_edge(ctx, "artifact", &capture.id, "artifact", id)
            .await?;
    }
    s.audit(ctx, "formal.provider.capture", &capture.id).await
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpisodeCostRecord {
    pub id: String,
    pub schema_version: String,
    pub ticket_id: String,
    pub profile_registration_id: String,
    pub measurements: CompleteEpisodeCostMeasurements,
    pub measurement_sources: Vec<TypedContentRef>,
    pub observed_by: String,
    pub observed_pid: u32,
    pub observed_uid: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndependentGradeCapture {
    pub id: String,
    pub schema_version: String,
    pub ticket_id: String,
    pub target_id: String,
    pub grader_receipt_digest: String,
    pub host_registration_id: String,
    pub grader_principal: String,
    pub grader_pid: u32,
    pub grader_uid: u32,
    pub grader_code_digest: String,
    pub grader_workspace: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedFormalAuthority {
    pub id: String,
    pub schema_version: String,
    pub report_id: String,
    pub raw_report_digest: String,
    pub ticket_digest: String,
    pub candidate_id: String,
    pub candidate_bundle_digest: String,
    pub environment_digest: String,
    pub compiler_binding: FormalCompilerInputBinding,
    pub billing_scope: String,
    pub root_seal_digest: String,
    pub episode_cost_digest: String,
    pub host_registration_id: String,
    pub principal_set_digest: String,
    pub report_principal_action_id: String,
    pub provider_captures: Vec<TypedContentRef>,
    pub grader_captures: Vec<TypedContentRef>,
    pub closure_roots: Vec<(String, String)>,
    pub closure: TypedContentClosure,
    pub watermark: Option<(i64, String)>,
    pub issued_by: String,
}
pub struct FormalAuthorityIssuer;
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredResourceInstrumentation {
    pub id: String,
    pub schema_version: String,
    pub namespace: String,
    pub host_registration_id: String,
    pub endpoint: String,
    pub credential_environment_key: String,
    pub credential_principal: String,
    pub instrumentation_code_digest: String,
    pub authorized_by: String,
}
impl RegisteredResourceInstrumentation {
    fn validate(&self, ctx: &Context) -> Result<()> {
        if self.schema_version != METER_SCHEMA
            || self.namespace != ctx.namespace()
            || self.authorized_by.is_empty()
            || !self.endpoint.starts_with("https://")
            || self.endpoint.contains('@')
        {
            return Err(Error::Forbidden);
        }
        for id in [
            &self.id,
            &self.host_registration_id,
            &self.credential_environment_key,
        ] {
            identifier(id)?;
        }
        digest(&self.credential_principal)?;
        digest(&self.instrumentation_code_digest)
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourceInstrumentationResponse {
    schema_version: String,
    id: String,
    request_digest: String,
    episode_id: String,
    root_budget_id: String,
    root_snapshot_digest: String,
    instrumentation_code_digest: String,
    complete_episode_root: bool,
    cpu_nanoseconds: Option<u64>,
    storage_byte_seconds: Option<u64>,
    retained_history_bytes: Option<u64>,
    human_nanoseconds: Option<u64>,
    gray_release_nanoseconds: Option<u64>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourceMeasurementRecord {
    id: String,
    schema_version: String,
    episode_id: String,
    ticket_id: String,
    billing_scope: String,
    root_snapshot_digest: String,
    host_registration_id: String,
    meter_registration_id: String,
    meter_registration_digest: String,
    observed_pid: u32,
    observed_uid: u32,
    dimension: String,
    unit: String,
    amount: u64,
    response_utf8: String,
    response_digest: String,
    request_digest: String,
}
fn strict_raw_object<T: serde::de::DeserializeOwned>(raw: &[u8], limit: usize) -> Result<T> {
    if raw.len() > limit
        || raw
            .iter()
            .find(|b| !matches!(**b, b' ' | b'\t' | b'\r' | b'\n'))
            != Some(&b'{')
    {
        return Err(Error::Forbidden);
    }
    // Decode original bytes directly: Value would collapse duplicate keys.
    serde_json::from_slice(raw).map_err(|_| Error::Forbidden)
}
fn validate_meter_response(
    r: &ResourceMeasurementRecord,
) -> Result<ResourceInstrumentationResponse> {
    if r.schema_version != "rsia.trusted_resource_meter.v1"
        || r.response_utf8.len() > 512 * 1024
        || hash(r.response_utf8.as_bytes()) != r.response_digest
    {
        return Err(Error::Forbidden);
    }
    let response: ResourceInstrumentationResponse =
        strict_raw_object(r.response_utf8.as_bytes(), 512 * 1024)?;
    if response.schema_version != "rsia.episode_resource_measurements.v1"
        || !response.complete_episode_root
        || response.episode_id != r.episode_id
        || response.root_snapshot_digest != r.root_snapshot_digest
        || response.request_digest != r.request_digest
    {
        return Err(Error::Forbidden);
    }
    Ok(response)
}
#[allow(clippy::too_many_arguments)]
async fn validate_episode_meter_sources(
    s: &mut Session,
    ctx: &Context,
    profile: &LoadedFrozenCompilerProfile,
    host: &LoadedRegisteredFormalHost,
    ticket: &crate::streaming_evaluator::ReadEvaluationTicket,
    control: &crate::streaming_evaluator::ReadRegisteredEvaluationControl,
    seal: &evo_storage::budget::SealedRootBudgetEvidence,
    measurements: &CompleteEpisodeCostMeasurements,
    sources: &[TypedContentRef],
) -> Result<()> {
    measurements.validate_complete()?;
    if measurements.episode_id != control.attempt_id
        || sources.len() != 5
        || !seal.monetary_complete
        || seal.root.billing_scope != control.billing_scope
    {
        return Err(Error::Forbidden);
    }
    let meter: RegisteredResourceInstrumentation = attested_read(
        s,
        ctx,
        "artifact",
        profile
            .resource_instrumentation_id
            .as_deref()
            .ok_or(Error::Forbidden)?,
        Role::Admin,
    )
    .await?;
    meter.validate(ctx)?;
    if meter.host_registration_id != host.id {
        return Err(Error::Forbidden);
    }
    let request = serde_json::json!({"schema_version":"rsia.episode_resource_measurement_request.v1",
        "namespace":ctx.namespace(),"ticket_id":ticket.id,"episode_id":control.attempt_id,
        "billing_scope":control.billing_scope,"root_budget_id":seal.root.root_budget_id,
        "root_snapshot_digest":seal.snapshot_digest,"host_registration_id":host.id,
        "call_count":seal.call_count,"dispatch_group_count":seal.dispatch_group_count,"stage_totals":seal.stage_totals});
    let request_digest = fingerprint(&request)?;
    let mut actual = BTreeMap::new();
    for source in sources {
        if source.kind != "artifact" || source.schema_version != "rsia.trusted_resource_meter.v1" {
            return Err(Error::Forbidden);
        }
        let r: ResourceMeasurementRecord =
            attested_read(s, ctx, "artifact", &source.id, Role::Host).await?;
        let response = validate_meter_response(&r)?;
        if r.ticket_id != ticket.id
            || r.episode_id != control.attempt_id
            || r.billing_scope != control.billing_scope
            || r.root_snapshot_digest != seal.snapshot_digest
            || r.host_registration_id != host.id
            || r.observed_pid == 0
            || r.observed_uid != host.host_uid
            || r.meter_registration_id != meter.id
            || r.meter_registration_digest != fingerprint(&meter)?
            || response.instrumentation_code_digest != meter.instrumentation_code_digest
            || response.root_budget_id != seal.root.root_budget_id
            || r.request_digest != request_digest
            || actual
                .insert(r.dimension.clone(), (r.unit.clone(), r.amount))
                .is_some()
        {
            return Err(Error::Forbidden);
        }
        let amount = match r.dimension.as_str() {
            "cpu" => response.cpu_nanoseconds,
            "storage" => response.storage_byte_seconds,
            "history" => response.retained_history_bytes,
            "human" => response.human_nanoseconds,
            "gray_release" => response.gray_release_nanoseconds,
            _ => return Err(Error::Forbidden),
        };
        if amount != Some(r.amount) {
            return Err(Error::Forbidden);
        }
    }
    for (dimension, unit, amount) in [
        ("cpu", "nanoseconds", measurements.cpu_nanoseconds),
        ("storage", "byte_seconds", measurements.storage_byte_seconds),
        ("history", "bytes", measurements.retained_history_bytes),
        ("human", "nanoseconds", measurements.human_nanoseconds),
        (
            "gray_release",
            "nanoseconds",
            measurements.gray_release_nanoseconds,
        ),
    ] {
        if actual.get(dimension) != amount.map(|n| (unit.to_string(), n)).as_ref() {
            return Err(Error::Forbidden);
        }
    }
    Ok(())
}
async fn record_meter_sources_and_cost_in_session(
    s: &mut Session,
    ctx: &Context,
    ticket_id: &str,
    profile_id: &str,
    mut measurements: CompleteEpisodeCostMeasurements,
    records: &[ResourceMeasurementRecord],
) -> Result<()> {
    ctx.require(&[Role::Host])?;
    measurements.validate_complete()?;
    if records.len() != 5 {
        return Err(Error::Forbidden);
    }
    // Every original byte stream is strictly typed before the first immutable
    // source/witness/edge is written. The caller commits only after cost succeeds.
    for record in records {
        validate_meter_response(record)?;
    }
    let mut sources = Vec::new();
    for record in records {
        immutable(s, ctx, "artifact", &record.id, record).await?;
        attest_content(s, ctx, "artifact", &record.id, record).await?;
        for id in [&record.meter_registration_id, &record.host_registration_id] {
            s.put_edge(ctx, "artifact", &record.id, "artifact", id)
                .await?;
        }
        sources.push(TypedContentRef {
            kind: "artifact".into(),
            id: record.id.clone(),
            schema_version: record.schema_version.clone(),
            content_digest: content_digest(record)?,
        });
    }
    measurements.measurement_sources = sources.iter().map(|r| r.id.clone()).collect();
    FormalAuthorityIssuer::record_episode_cost_in_session(
        ctx,
        s,
        ticket_id,
        profile_id,
        measurements,
        sources,
    )
    .await
}
impl FormalAuthorityIssuer {
    /// One frozen instrumentation protocol, independent of candidate/model
    /// text. Its authenticated service must measure the entire episode/root.
    /// Missing CPU/storage/history/human/gray measurements refuse, including
    /// ostensibly unused dimensions: no None-to-zero conversion is permitted.
    pub async fn capture_episode_cost(
        ctx: &Context,
        store: &Store,
        ticket_id: &str,
        profile_registration_id: &str,
    ) -> Result<()> {
        ctx.require(&[Role::Host])?;
        let mut s = store.session().await?;
        let profile: LoadedFrozenCompilerProfile = attested_read(
            &mut s,
            ctx,
            "artifact",
            profile_registration_id,
            Role::Admin,
        )
        .await?;
        let host: LoadedRegisteredFormalHost = attested_read(
            &mut s,
            ctx,
            "artifact",
            &profile.host_registration_id,
            Role::Admin,
        )
        .await?;
        let meter: RegisteredResourceInstrumentation = attested_read(
            &mut s,
            ctx,
            "artifact",
            profile
                .resource_instrumentation_id
                .as_deref()
                .ok_or(Error::Forbidden)?,
            Role::Admin,
        )
        .await?;
        meter.validate(ctx)?;
        host.validate(ctx)?;
        let ticket: crate::streaming_evaluator::ReadEvaluationTicket =
            crate::streaming_evaluator::need_record(&mut s, ctx, "evaluation_ticket_v2", ticket_id)
                .await?;
        let control: crate::streaming_evaluator::ReadRegisteredEvaluationControl =
            crate::streaming_evaluator::need_record(
                &mut s,
                ctx,
                "registered_evaluation_control_v41",
                &ticket.registration_id,
            )
            .await?;
        let seal = s
            .sealed_root_budget_evidence(ctx, &control.billing_scope)
            .await?
            .ok_or(Error::NotFound)?;
        if !seal.monetary_complete || meter.host_registration_id != host.id {
            return Err(Error::Forbidden);
        }
        let observed = observe_host_principal(&mut s, ctx, &host, &profile).await?;
        let request = serde_json::json!({"schema_version":"rsia.episode_resource_measurement_request.v1",
            "namespace":ctx.namespace(),"ticket_id":ticket_id,"episode_id":control.attempt_id,
            "billing_scope":control.billing_scope,"root_budget_id":seal.root.root_budget_id,
            "root_snapshot_digest":seal.snapshot_digest,"host_registration_id":host.id,
            "call_count":seal.call_count,"dispatch_group_count":seal.dispatch_group_count,"stage_totals":seal.stage_totals});
        let request_digest = fingerprint(&request)?;
        s.commit().await?;
        let credential =
            std::env::var(&meter.credential_environment_key).map_err(|_| Error::Forbidden)?;
        if credential.is_empty() || hash(credential.as_bytes()) != meter.credential_principal {
            return Err(Error::Forbidden);
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(120))
            .build()
            .map_err(|_| Error::Internal)?;
        let mut response = client
            .post(&meter.endpoint)
            .bearer_auth(credential)
            .json(&serde_json::json!({
            "request":request,"request_digest":request_digest}))
            .send()
            .await
            .map_err(|_| Error::Internal)?;
        if !response.status().is_success() {
            return Err(Error::Conflict(
                "resource instrumentation unavailable".into(),
            ));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Error::Internal)? {
            append_bounded_body(&mut bytes, &chunk, 512 * 1024)?;
        }
        let reply: ResourceInstrumentationResponse = strict_raw_object(&bytes, 512 * 1024)?;
        identifier(&reply.id)?;
        if reply.schema_version != "rsia.episode_resource_measurements.v1"
            || reply.request_digest != request_digest
            || reply.episode_id != control.attempt_id
            || reply.root_budget_id != seal.root.root_budget_id
            || reply.root_snapshot_digest != seal.snapshot_digest
            || !reply.complete_episode_root
            || reply.instrumentation_code_digest != meter.instrumentation_code_digest
        {
            return Err(Error::Forbidden);
        }
        let measurements = CompleteEpisodeCostMeasurements {
            episode_id: reply.episode_id,
            cpu_nanoseconds: reply.cpu_nanoseconds,
            storage_byte_seconds: reply.storage_byte_seconds,
            retained_history_bytes: reply.retained_history_bytes,
            human_nanoseconds: reply.human_nanoseconds,
            gray_release_nanoseconds: reply.gray_release_nanoseconds,
            measurement_sources: vec!["pending".into()],
        };
        measurements.validate_complete()?;
        let mut s = store.session().await?;
        let latest = s
            .sealed_root_budget_evidence(ctx, &control.billing_scope)
            .await?
            .ok_or(Error::NotFound)?;
        if fingerprint(&latest)? != fingerprint(&seal)? {
            return Err(Error::Conflict(
                "root changed during resource observation".into(),
            ));
        }
        let current_meter: RegisteredResourceInstrumentation =
            attested_read(&mut s, ctx, "artifact", &meter.id, Role::Admin).await?;
        if fingerprint(&current_meter)? != fingerprint(&meter)? {
            return Err(Error::Forbidden);
        }
        let response_utf8 = String::from_utf8(bytes).map_err(|_| Error::Forbidden)?;
        let mut records = Vec::new();
        for (dimension, amount, unit) in [
            ("cpu", measurements.cpu_nanoseconds, "nanoseconds"),
            ("storage", measurements.storage_byte_seconds, "byte_seconds"),
            ("history", measurements.retained_history_bytes, "bytes"),
            ("human", measurements.human_nanoseconds, "nanoseconds"),
            (
                "gray_release",
                measurements.gray_release_nanoseconds,
                "nanoseconds",
            ),
        ] {
            let record = ResourceMeasurementRecord {
                id: format!("formal-meter-{ticket_id}-{dimension}"),
                schema_version: "rsia.trusted_resource_meter.v1".into(),
                episode_id: measurements.episode_id.clone(),
                ticket_id: ticket_id.into(),
                billing_scope: control.billing_scope.clone(),
                root_snapshot_digest: seal.snapshot_digest.clone(),
                host_registration_id: host.id.clone(),
                meter_registration_id: meter.id.clone(),
                meter_registration_digest: fingerprint(&meter)?,
                observed_pid: observed.pid,
                observed_uid: observed.uid,
                dimension: dimension.into(),
                unit: unit.into(),
                amount: amount.ok_or(Error::Forbidden)?,
                response_digest: hash(response_utf8.as_bytes()),
                response_utf8: response_utf8.clone(),
                request_digest: request_digest.clone(),
            };
            records.push(record);
        }
        record_meter_sources_and_cost_in_session(
            &mut s,
            ctx,
            ticket_id,
            profile_registration_id,
            measurements,
            &records,
        )
        .await?;
        s.commit().await
    }
    /// A registered host meter records actual observed dimensions and their
    /// immutable instrumentation records. Absence remains None and refuses.
    pub async fn record_episode_cost(
        ctx: &Context,
        store: &Store,
        ticket_id: &str,
        profile_id: &str,
        measurements: CompleteEpisodeCostMeasurements,
        sources: Vec<TypedContentRef>,
    ) -> Result<()> {
        ctx.require(&[Role::Host])?;
        measurements.validate_complete()?;
        let mut s = store.session().await?;
        Self::record_episode_cost_in_session(
            ctx,
            &mut s,
            ticket_id,
            profile_id,
            measurements,
            sources,
        )
        .await?;
        s.commit().await
    }
    async fn record_episode_cost_in_session(
        ctx: &Context,
        s: &mut Session,
        ticket_id: &str,
        profile_id: &str,
        measurements: CompleteEpisodeCostMeasurements,
        sources: Vec<TypedContentRef>,
    ) -> Result<()> {
        ctx.require(&[Role::Host])?;
        measurements.validate_complete()?;
        let profile: LoadedFrozenCompilerProfile =
            attested_read(s, ctx, "artifact", profile_id, Role::Admin).await?;
        let host: LoadedRegisteredFormalHost = attested_read(
            s,
            ctx,
            "artifact",
            &profile.host_registration_id,
            Role::Admin,
        )
        .await?;
        let observed = observe_host_principal(s, ctx, &host, &profile).await?;
        verify_refs(s, ctx, &sources).await?;
        let ids: BTreeSet<_> = sources.iter().map(|r| r.id.as_str()).collect();
        if ids
            != measurements
                .measurement_sources
                .iter()
                .map(String::as_str)
                .collect()
        {
            return Err(Error::Conflict(
                "episode measurements have undeclared instrumentation".into(),
            ));
        }
        let ticket: crate::streaming_evaluator::ReadEvaluationTicket =
            crate::streaming_evaluator::need_record(s, ctx, "evaluation_ticket_v2", ticket_id)
                .await?;
        let control: crate::streaming_evaluator::ReadRegisteredEvaluationControl =
            crate::streaming_evaluator::need_record(
                s,
                ctx,
                "registered_evaluation_control_v41",
                &ticket.registration_id,
            )
            .await?;
        let seal = s
            .sealed_root_budget_evidence(ctx, &control.billing_scope)
            .await?
            .ok_or(Error::NotFound)?;
        validate_episode_meter_sources(
            s,
            ctx,
            &profile,
            &host,
            &ticket,
            &control,
            &seal,
            &measurements,
            &sources,
        )
        .await?;
        let record = EpisodeCostRecord {
            id: format!("formal-cost-{ticket_id}"),
            schema_version: "rsia.complete_episode_cost.v1".into(),
            ticket_id: ticket_id.into(),
            profile_registration_id: profile_id.into(),
            measurements,
            measurement_sources: sources,
            observed_by: ctx.actor().into(),
            observed_pid: observed.pid,
            observed_uid: observed.uid,
        };
        immutable(s, ctx, "artifact", &record.id, &record).await?;
        attest_content(s, ctx, "artifact", &record.id, &record).await?;
        edges(s, ctx, "artifact", &record.id, &record.measurement_sources).await?;
        s.audit(ctx, "formal.episode.cost", &record.id).await
    }
    /// On restore or before live use, unknown/stale schemas fail closed. This
    /// returns only a verifier result, never upgrades a stored fixture record.
    pub async fn revalidate(
        ctx: &Context,
        store: &Store,
        report_id: &str,
        candidate_id: &str,
    ) -> Result<IssuedFormalAuthority> {
        let mut s = store.session().await?;
        let candidate = s.need(ctx, "artifact", candidate_id).await?;
        let result = verify_issued_authority(&mut s, ctx, report_id, &candidate).await?;
        s.commit().await?;
        Ok(result)
    }
}
fn build_independent_grade_capture(
    ctx: &Context,
    host: &LoadedRegisteredFormalHost,
    set: &RegisteredPrincipalSet,
    ticket_id: &str,
    target_id: &str,
    receipt_digest: &str,
) -> Result<IndependentGradeCapture> {
    if let Some(serving_host) = host.serving() {
        serving_host.validate(ctx)?;
        set.validate_serving_host(serving_host)?;
        if ctx.role() != Role::Evaluator
            || ctx.actor() != set.grader.actor
            || host.grader_principal == host.host_principal
        {
            return Err(Error::Forbidden);
        }
        let serving = &serving_host.serving_principal;
        let authority_ctx = Context::new(ctx.namespace(), &serving.actor, Role::Worker)?;
        let authority_observed = process_principal(&authority_ctx, host, set, Role::Worker)?;
        let (peer_uid, peer_pid, client) = OPERATOR_CREDENTIAL
            .try_with(|cap| -> Result<(u32, u32, ClientSelfReport)> {
                if cap.role != Role::Evaluator
                    || cap.namespace != ctx.namespace()
                    || cap.actor != ctx.actor()
                    || cap.host_digest != fingerprint(host)?
                    || cap.principals.binding_digest()? != set.binding_digest()?
                    || cap.peer.uid() != set.grader.uid
                    || cap.peer.uid() != host.grader_uid
                    || cap.authority.uid != serving.uid
                    || cap.authority.uid != authority_observed.uid
                    || cap.authority.pid != authority_observed.pid
                    || cap.authority.executable_digest != authority_observed.executable_digest
                {
                    return Err(Error::Forbidden);
                }
                let peer_pid = cap.peer.pid().ok_or(Error::Forbidden)?;
                if peer_pid == 0 || peer_pid == authority_observed.pid {
                    return Err(Error::Forbidden);
                }
                let client = cap.client_self_report.clone().ok_or(Error::Forbidden)?;
                if client.code_digest != host.grader_code_digest
                    || client.workspace != host.grader_workspace
                {
                    return Err(Error::Forbidden);
                }
                Ok((cap.peer.uid(), peer_pid, client))
            })
            .map_err(|_| Error::Forbidden)??;
        return Ok(IndependentGradeCapture {
            id: format!(
                "formal-grade-{}",
                &fingerprint(&(ticket_id, target_id))?[..32]
            ),
            schema_version: "rsia.independent_grade_capture.v1".into(),
            ticket_id: ticket_id.into(),
            target_id: target_id.into(),
            grader_receipt_digest: receipt_digest.into(),
            host_registration_id: host.id.clone(),
            grader_principal: host.grader_principal.clone(),
            grader_pid: peer_pid,
            grader_uid: peer_uid,
            grader_code_digest: client.code_digest,
            grader_workspace: client.workspace,
        });
    }
    process_principal(ctx, host, set, Role::Evaluator)?;
    let credential =
        std::env::var(&host.grader_credential_environment_key).map_err(|_| Error::Forbidden)?;
    if hash(credential.as_bytes()) != host.grader_principal
        || host.grader_principal == host.host_principal
    {
        return Err(Error::Forbidden);
    }
    let observed = crate::executor::observe_registered_process(
        host.grader_uid,
        &host.grader_code_digest,
        &host.grader_workspace,
    )?;
    Ok(IndependentGradeCapture {
        id: format!(
            "formal-grade-{}",
            &fingerprint(&(ticket_id, target_id))?[..32]
        ),
        schema_version: "rsia.independent_grade_capture.v1".into(),
        ticket_id: ticket_id.into(),
        target_id: target_id.into(),
        grader_receipt_digest: receipt_digest.into(),
        host_registration_id: host.id.clone(),
        grader_principal: host.grader_principal.clone(),
        grader_pid: observed.pid,
        grader_uid: observed.uid,
        grader_code_digest: observed.executable_digest,
        grader_workspace: observed.workspace,
    })
}
pub(crate) async fn capture_independent_grade(
    s: &mut Session,
    ctx: &Context,
    ticket: &crate::streaming_evaluator::ReadEvaluationTicket,
    target_id: &str,
    receipt_id: &str,
    receipt_digest: &str,
) -> Result<()> {
    ctx.require(&[Role::Evaluator])?;
    let candidate: crate::release_store::ReadCandidate =
        s.need(ctx, "artifact", &ticket.candidate_digest).await?;
    let inputs = resolve_read_bundle_in_session(
        s,
        ctx,
        &candidate.bundle,
        &candidate.environment_digest,
        candidate.revoke_watermark,
        Purpose::Development,
    )
    .await?;
    let host: LoadedRegisteredFormalHost = attested_read(
        s,
        ctx,
        "artifact",
        &inputs.profile.host_registration_id,
        Role::Admin,
    )
    .await?;
    host.validate(ctx)?;
    let control: crate::streaming_evaluator::ReadRegisteredEvaluationControl =
        crate::streaming_evaluator::need_record(
            s,
            ctx,
            "registered_evaluation_control_v41",
            &ticket.registration_id,
        )
        .await?;
    let set = verify_read_candidate_principals(s, ctx, &host.id, &candidate, &control).await?;
    let record =
        build_independent_grade_capture(ctx, &host, &set, &ticket.id, target_id, receipt_digest)?;
    immutable(s, ctx, "artifact", &record.id, &record).await?;
    attest_content(s, ctx, "artifact", &record.id, &record).await?;
    s.put_edge(ctx, "artifact", &record.id, "artifact", &host.id)
        .await?;
    s.put_edge(
        ctx,
        "artifact",
        &record.id,
        "artifact",
        &crate::streaming_evaluator::storage_id("independent_grader_receipt_v2", receipt_id)?,
    )
    .await?;
    Ok(())
}
// Read-only facts: this value grants no principal/session authority and is
// constructed only by the same receipt, capture, graph and cost validators used
// by issuance below. No current-process authentication is inferred from it.
// Only the data needed by complete-history checks. It cannot be deserialized,
// supplied by callers, or used as an owned/principal authority. The general
// Current resolver and ReadVerifiedInputs retain their Current-only contract.
struct CompleteAuthorityInputs {
    profile: LoadedFrozenCompilerProfile,
    binding: ReadCompilerBinding,
    baseline_bundle: crate::compiler::ReadBundle,
}

async fn complete_authority_inputs_in_session(
    s: &mut Session,
    ctx: &Context,
    ticket: &crate::streaming_evaluator::ReadEvaluationTicket,
    candidate: &crate::release_store::ReadCandidate,
) -> Result<CompleteAuthorityInputs> {
    use crate::streaming_evaluator::ReadEvaluationTicket;
    let skill = SkillPatch {
        content: evo_core::contract::PatchOp::ResetToBaseline,
        applicability: evo_core::contract::PatchOp::ResetToBaseline,
        counterexample: evo_core::contract::PatchOp::ResetToBaseline,
        required_capabilities: evo_core::contract::PatchOp::ResetToBaseline,
        dependencies: evo_core::contract::PatchOp::ResetToBaseline,
    };
    let improver = ImproverPatch {
        instruction: evo_core::contract::PatchOp::ResetToBaseline,
        max_candidates: evo_core::contract::PatchOp::ResetToBaseline,
        max_rounds: evo_core::contract::PatchOp::ResetToBaseline,
    };
    match (ticket.schema_version.as_str(), candidate.is_current()) {
        (ReadEvaluationTicket::SCHEMA_V3 | ReadEvaluationTicket::SCHEMA_V4, true) => {
            let inputs = resolve_read_bundle_in_session(
                s,
                ctx,
                &candidate.bundle,
                &candidate.environment_digest,
                candidate.revoke_watermark,
                Purpose::Development,
            )
            .await?;
            Ok(CompleteAuthorityInputs {
                profile: inputs.profile.clone(),
                binding: inputs.binding.clone(),
                baseline_bundle: inputs.compile(&skill, &improver)?,
            })
        }
        (ReadEvaluationTicket::SCHEMA, false) => {
            // Exact old DTO and old production resolver; this result remains
            // local to historical preflight and grants no new consumption.
            let bundle: ResolvedBundle = serde_json::from_value(
                serde_json::to_value(&candidate.bundle).map_err(|_| Error::Internal)?,
            )
            .map_err(|_| Error::Internal)?;
            let inputs = resolve_bundle_in_session(
                s,
                ctx,
                &bundle,
                &candidate.environment_digest,
                candidate.revoke_watermark,
                Purpose::Development,
            )
            .await?;
            let baseline_bundle =
                crate::compiler::ReadBundle::from_legacy(inputs.compile(&skill, &improver)?)?;
            Ok(CompleteAuthorityInputs {
                profile: inputs.profile,
                binding: ReadCompilerBinding::from_legacy(inputs.binding)?,
                baseline_bundle,
            })
        }
        _ => Err(Error::Conflict(
            "ticket/candidate versions do not form a supported pair".into(),
        )),
    }
}

struct CompleteAuthorityMaterial {
    candidate: crate::release_store::ReadCandidate,
    inputs: CompleteAuthorityInputs,
    host: LoadedRegisteredFormalHost,
    set: RegisteredPrincipalSet,
    seal: evo_storage::budget::SealedRootBudgetEvidence,
    cost: EpisodeCostRecord,
    provider_captures: Vec<TypedContentRef>,
    grader_captures: Vec<TypedContentRef>,
    target_pids: Vec<(u32, u32, u32)>,
    roots: Vec<(String, String)>,
}

pub(crate) async fn preflight_complete_authority_in_session(
    s: &mut Session,
    ctx: &Context,
    ticket: &crate::streaming_evaluator::ReadEvaluationTicket,
    control: &crate::streaming_evaluator::ReadRegisteredEvaluationControl,
) -> Result<()> {
    complete_authority_material_in_session(s, ctx, ticket, control).await?;
    Ok(())
}

async fn complete_authority_material_in_session(
    s: &mut Session,
    ctx: &Context,
    ticket: &crate::streaming_evaluator::ReadEvaluationTicket,
    control: &crate::streaming_evaluator::ReadRegisteredEvaluationControl,
) -> Result<CompleteAuthorityMaterial> {
    ctx.require(&[Role::Evaluator])?;
    if control.evidence_scope
        != crate::streaming_evaluator::EvaluationEvidenceScope::RegisteredExternalHost
    {
        return Err(Error::Forbidden);
    }
    let candidate: crate::release_store::ReadCandidate =
        s.need(ctx, "artifact", &ticket.candidate_digest).await?;
    let inputs = complete_authority_inputs_in_session(s, ctx, ticket, &candidate).await?;
    let host: LoadedRegisteredFormalHost = attested_read(
        s,
        ctx,
        "artifact",
        &inputs.profile.host_registration_id,
        Role::Admin,
    )
    .await?;
    host.validate(ctx)?;
    let set = verify_read_candidate_principals(s, ctx, &host.id, &candidate, control).await?;
    let seal = s
        .sealed_root_budget_evidence(ctx, &control.billing_scope)
        .await?
        .ok_or(Error::NotFound)?;
    if !seal.monetary_complete || !seal.unresolved.is_empty() {
        return Err(Error::Conflict("complete root cost unresolved".into()));
    }
    let cost: EpisodeCostRecord = attested_read(
        s,
        ctx,
        "artifact",
        &format!("formal-cost-{}", ticket.id),
        Role::Host,
    )
    .await?;
    cost.measurements.validate_complete()?;
    verify_refs(s, ctx, &cost.measurement_sources).await?;
    if cost.ticket_id != ticket.id
        || cost.profile_registration_id != inputs.profile.id
        || cost.observed_uid != host.host_uid
    {
        return Err(Error::Conflict("episode meter scope mismatch".into()));
    }
    let mut provider_captures = Vec::new();
    let mut grader_captures = Vec::new();
    let mut target_pids = Vec::new();
    if cost.measurements.episode_id != control.attempt_id
        || seal.root.billing_scope != control.billing_scope
    {
        return Err(Error::Conflict("episode/root identity differs".into()));
    }
    validate_episode_meter_sources(
        s,
        ctx,
        &inputs.profile,
        &host,
        ticket,
        control,
        &seal,
        &cost.measurements,
        &cost.measurement_sources,
    )
    .await?;
    let mut roots = Vec::new();
    for target in &ticket.targets {
        let crate::streaming_evaluator::TargetState::Completed {
            candidate_receipt_id,
            baseline_receipt_id,
            grader_receipt_id,
            ..
        } = &target.state
        else {
            return Err(Error::Conflict("formal target incomplete".into()));
        };
        for receipt_id in [candidate_receipt_id, baseline_receipt_id] {
            let receipt: crate::streaming_evaluator::ExecutionReceiptV2 =
                crate::streaming_evaluator::need_record(s, ctx, "execution_receipt_v2", receipt_id)
                    .await?;
            let call = s
                .budget_call(ctx, &control.billing_scope, &receipt.budget_call_id)
                .await?
                .ok_or(Error::NotFound)?;
            if call.execution_provenance
                != Some(evo_storage::budget::BudgetExecutionProvenance::ExternalProvider)
                || !call.execution_closed
                || call.state != evo_storage::budget::BudgetCallState::Finalized
                || call.dispatch_group_id != ticket.id
                || call.response_usable != Some(true)
            {
                return Err(Error::Forbidden);
            }
            let id = format!(
                "formal-capture-{}",
                &hash(call.dispatch_id.as_ref().ok_or(Error::NotFound)?.as_bytes())[..32]
            );
            let capture: FormalProviderCaptureRecord =
                attested_read(s, ctx, "artifact", &id, Role::Host).await?;
            verify_provider_registration(s, ctx, &capture, &host).await?;
            let request_artifact = call.request_artifact.as_ref().ok_or(Error::NotFound)?;
            if request_artifact.schema_version != "rsia.formal_task_request.v1" {
                return Err(Error::Forbidden);
            }
            let actual_request: crate::model::FormalTaskRequest =
                serde_json::from_str(&request_artifact.body).map_err(|_| Error::Forbidden)?;
            actual_request.validate()?;
            let applied_bundle =
                if receipt.side == crate::streaming_evaluator::ExecutionSide::Candidate {
                    candidate.bundle.clone()
                } else {
                    inputs.baseline_bundle.clone()
                };
            let projection = crate::compiler::projection_for_loaded_snapshot(
                &applied_bundle,
                &inputs.profile.system_snapshot,
                true,
            )?;
            let mut application = vec![
                serde_json::json!({"role":"system","content":actual_request.mandatory_context}),
            ];
            for instruction in &projection.instructions {
                application.push(serde_json::json!({"role":"system","content":instruction}));
            }
            application
                .push(serde_json::json!({"role":"user","content":actual_request.task_input_utf8}));
            if actual_request.candidate_id != candidate.id
                || actual_request.profile_registration_id != inputs.profile.id
                || actual_request.compiler_binding_digest != inputs.binding.binding_digest
                || actual_request.task.ticket_id != ticket.id
                || actual_request.task.target_id != target.target_id
                || actual_request.task.side != receipt.side
                || actual_request.task.request_digest != receipt.request_digest
                || actual_request.task.input_digest != target.input_digest
                || applied_bundle.digest != receipt.bundle_digest
                || hash(actual_request.mandatory_context.as_bytes())
                    != inputs.profile.system_snapshot.mandatory_context_digest
                || fingerprint(&actual_request.projection)? != fingerprint(&projection)?
                || fingerprint(&application)? != capture.application_digest
            {
                return Err(Error::Conflict(
                    "actual request application differs from frozen P/B".into(),
                ));
            }
            let transport = call.transport_artifact.as_ref().ok_or(Error::NotFound)?;
            if decode::<FormalProviderCaptureRecord>(
                serde_json::from_str(&transport.body).map_err(|_| Error::Internal)?,
            )?
            .id != capture.id
                || fingerprint(&capture)?
                    != fingerprint(&decode::<FormalProviderCaptureRecord>(
                        serde_json::from_str(&transport.body).map_err(|_| Error::Internal)?,
                    )?)?
                || capture.host_registration_id != host.id
                || capture.host_uid != host.host_uid
                || capture.host_principal != host.host_principal
                || capture.host_code_digest != host.code_digest
                || capture.host_workspace != host.host_workspace
                || capture.request_digest != receipt.request_digest
                || capture.bundle_digest != receipt.bundle_digest
                || capture.output_digest != receipt.output_digest
                || capture.input_digest != target.input_digest
                || call.actual_cost_micros != Some(capture.actual_cost_micros)
                || call.actual_currency.as_deref() != Some(capture.currency.as_str())
                || call.actual_pricing_version.as_deref() != Some(capture.pricing_version.as_str())
                || seal.root.currency != capture.currency
                || seal.root.pricing_version != capture.pricing_version
                || call.output_digest.as_deref() != Some(capture.output_digest.as_str())
                || call.provider_request_id.as_deref() != Some(capture.provider_request_id.as_str())
                || call.usage_record_id.as_deref() != Some(capture.usage_record_id.as_str())
            {
                return Err(Error::Conflict(
                    "actual provider/host/output/usage mismatch".into(),
                ));
            }
            let r = TypedContentRef {
                kind: "artifact".into(),
                id: id.clone(),
                schema_version: capture.schema_version.clone(),
                content_digest: content_digest(&capture)?,
            };
            provider_captures.push(r);
            roots.push(("artifact".into(), id));
            for kind_id in [
                ("execution_receipt_v2", receipt_id.as_str()),
                (
                    "evaluation_execution_output_v1",
                    receipt.output_artifact_id.as_str(),
                ),
            ] {
                roots.push((
                    "artifact".into(),
                    crate::streaming_evaluator::storage_id(kind_id.0, kind_id.1)?,
                ));
            }
        }
        let grade_id = format!(
            "formal-grade-{}",
            &fingerprint(&(ticket.id.as_str(), target.target_id.as_str()))?[..32]
        );
        let grade: IndependentGradeCapture =
            attested_read(s, ctx, "artifact", &grade_id, Role::Evaluator).await?;
        // The capture names the canonical digest of the stored receipt itself:
        // any changed field, or a capture of another digest, fails closed.
        let original: Value = crate::streaming_evaluator::need_record(
            s,
            ctx,
            "independent_grader_receipt_v2",
            grader_receipt_id,
        )
        .await?;
        if grade.grader_receipt_digest != evo_core::canonical_fingerprint(&original)?
            || grade.grader_uid != host.grader_uid
            || grade.grader_principal != host.grader_principal
            || grade.grader_code_digest != host.grader_code_digest
            || grade.grader_workspace != host.grader_workspace
            || grade.ticket_id != ticket.id
            || grade.target_id != target.target_id
        {
            return Err(Error::Forbidden);
        }
        // The original independent grader capture is a persisted fact. A read
        // checks that fact against both provider processes, without impersonating
        // a currently running registered grader.
        let mut side_host_pids = [0u32; 2];
        for (slot, receipt_id) in [candidate_receipt_id, baseline_receipt_id]
            .into_iter()
            .enumerate()
        {
            let receipt: crate::streaming_evaluator::ExecutionReceiptV2 =
                crate::streaming_evaluator::need_record(s, ctx, "execution_receipt_v2", receipt_id)
                    .await?;
            let call = s
                .budget_call(ctx, &control.billing_scope, &receipt.budget_call_id)
                .await?
                .ok_or(Error::NotFound)?;
            let capture_id = format!(
                "formal-capture-{}",
                &hash(call.dispatch_id.as_ref().ok_or(Error::NotFound)?.as_bytes())[..32]
            );
            let capture: FormalProviderCaptureRecord =
                attested_read(s, ctx, "artifact", &capture_id, Role::Host).await?;
            if capture.host_pid == grade.grader_pid {
                return Err(Error::Forbidden);
            }
            side_host_pids[slot] = capture.host_pid;
        }
        target_pids.push((side_host_pids[0], side_host_pids[1], grade.grader_pid));
        grader_captures.push(TypedContentRef {
            kind: "artifact".into(),
            id: grade_id.clone(),
            schema_version: grade.schema_version.clone(),
            content_digest: content_digest(&grade)?,
        });
        roots.push(("artifact".into(), grade_id));
        roots.push((
            "artifact".into(),
            crate::streaming_evaluator::storage_id(
                "independent_grader_receipt_v2",
                grader_receipt_id,
            )?,
        ));
    }
    Ok(CompleteAuthorityMaterial {
        candidate,
        inputs,
        host,
        set,
        seal,
        cost,
        provider_captures,
        grader_captures,
        target_pids,
        roots,
    })
}

fn verify_per_target_grader_pid_independence(target_pids: &[(u32, u32, u32)]) -> Result<()> {
    if target_pids.is_empty() {
        return Err(Error::Forbidden);
    }
    for &(candidate_host_pid, baseline_host_pid, grader_pid) in target_pids {
        if candidate_host_pid == 0
            || baseline_host_pid == 0
            || grader_pid == 0
            || candidate_host_pid == grader_pid
            || baseline_host_pid == grader_pid
        {
            return Err(Error::Forbidden);
        }
    }
    Ok(())
}

async fn verify_issue_authority_principal_and_pids(
    s: &mut Session,
    ctx: &Context,
    host: &LoadedRegisteredFormalHost,
    set: &RegisteredPrincipalSet,
    provider_captures: &[TypedContentRef],
    target_pids: &[(u32, u32, u32)],
) -> Result<()> {
    if let Some(serving_host) = host.serving() {
        serving_host.validate(ctx)?;
        set.validate_serving_host(serving_host)?;
        let serving = &serving_host.serving_principal;
        let authority_ctx = Context::new(ctx.namespace(), &serving.actor, Role::Worker)?;
        process_principal(&authority_ctx, host, set, Role::Worker)?;
        return verify_per_target_grader_pid_independence(target_pids);
    }
    let observed = process_principal(ctx, host, set, Role::Evaluator)?;
    for r in provider_captures {
        let capture: FormalProviderCaptureRecord =
            attested_read(s, ctx, &r.kind, &r.id, Role::Host).await?;
        if capture.host_pid == observed.pid {
            return Err(Error::Forbidden);
        }
    }
    Ok(())
}

pub(crate) async fn issue_complete_authority_in_session(
    s: &mut Session,
    ctx: &Context,
    ticket: &crate::streaming_evaluator::ReadEvaluationTicket,
    control: &crate::streaming_evaluator::ReadRegisteredEvaluationControl,
    formal: &crate::streaming_evaluator::ReadFormalEvaluation,
) -> Result<()> {
    ctx.require(&[Role::Evaluator])?;
    if control.evidence_scope
        != crate::streaming_evaluator::EvaluationEvidenceScope::RegisteredExternalHost
    {
        return Err(Error::Forbidden);
    }
    let CompleteAuthorityMaterial {
        candidate,
        inputs,
        host,
        set,
        seal,
        cost,
        provider_captures,
        grader_captures,
        target_pids,
        roots: mut capture_roots,
    } = complete_authority_material_in_session(s, ctx, ticket, control).await?;
    candidate.current()?;
    ticket.require_current_new_use()?;
    formal.validate_against(ticket)?;
    verify_issue_authority_principal_and_pids(
        s,
        ctx,
        &host,
        &set,
        &provider_captures,
        &target_pids,
    )
    .await?;
    let report_storage_id =
        crate::streaming_evaluator::storage_id("formal_evaluation_v2", &ticket.id)?;
    record_grader_action(
        s,
        ctx,
        &host,
        "artifact",
        &report_storage_id,
        formal,
        "issue_report",
    )
    .await?;
    let report_principal_action_id =
        principal_action_id("artifact", &report_storage_id, Role::Evaluator)?;
    let mut roots = vec![
        ("artifact".into(), candidate.id.clone()),
        ("artifact".into(), cost.id.clone()),
        (
            "artifact".into(),
            crate::streaming_evaluator::storage_id("formal_evaluation_v2", &ticket.id)?,
        ),
        (
            "artifact".into(),
            crate::streaming_evaluator::storage_id("evaluation_ticket_v2", &ticket.id)?,
        ),
        (
            "artifact".into(),
            crate::streaming_evaluator::storage_id(
                "registered_evaluation_control_v41",
                &ticket.registration_id,
            )?,
        ),
        (
            "artifact".into(),
            crate::streaming_evaluator::storage_id("protected_holdout_v41", &ticket.holdout_id)?,
        ),
        ("artifact".into(), set.id.clone()),
        ("artifact".into(), report_principal_action_id.clone()),
    ];
    roots.append(&mut capture_roots);
    let closure = read_typed_closure(s, ctx, &roots).await?;
    let record = ReadIssuedAuthority::from_parts(ReadIssuedAuthorityView {
        id: format!("formal-authority-{}", ticket.id),
        schema_version: if inputs.binding.is_current() {
            CURRENT_FORMAL_SCHEMA
        } else {
            FORMAL_SCHEMA
        }
        .into(),
        report_id: ticket.id.clone(),
        raw_report_digest: fingerprint(formal)?,
        ticket_digest: fingerprint(ticket)?,
        candidate_id: candidate.id.clone(),
        candidate_bundle_digest: candidate.bundle_digest.clone(),
        environment_digest: candidate.environment_digest.clone(),
        compiler_binding: inputs.binding.clone(),
        billing_scope: control.billing_scope.clone(),
        root_seal_digest: fingerprint(&seal)?,
        episode_cost_digest: fingerprint(&cost)?,
        host_registration_id: host.id.clone(),
        principal_set_digest: set.binding_digest()?,
        report_principal_action_id,
        provider_captures,
        grader_captures,
        closure_roots: roots,
        closure,
        watermark: s.watermark(ctx).await?,
        issued_by: ctx.actor().into(),
    })?;
    immutable(s, ctx, "artifact", &record.id, &record).await?;
    attest_content(s, ctx, "artifact", &record.id, &record).await?;
    edges(s, ctx, "artifact", &record.id, &record.closure.nodes).await?;
    s.audit(ctx, "formal.authority.issue", &record.id).await
}
pub async fn verify_issued_authority(
    s: &mut Session,
    ctx: &Context,
    report_id: &str,
    candidate: &crate::release_store::ReleaseCandidateRecord,
) -> Result<IssuedFormalAuthority> {
    let record: IssuedFormalAuthority = attested_read(
        s,
        ctx,
        "artifact",
        &format!("formal-authority-{report_id}"),
        Role::Evaluator,
    )
    .await?;
    if record.schema_version != FORMAL_SCHEMA
        || record.report_id != report_id
        || record.candidate_id != candidate.id
        || record.candidate_bundle_digest != candidate.bundle_digest
        || record.environment_digest != candidate.environment_digest
        || record.watermark != s.watermark(ctx).await?
        || record.provider_captures.is_empty()
        || record.grader_captures.is_empty()
    {
        return Err(Error::Conflict(
            "unknown/stale formal authority; quarantine".into(),
        ));
    }
    verify_typed_closure(s, ctx, &record.closure_roots, &record.closure).await?;
    let formal: crate::streaming_evaluator::ReadFormalEvaluation =
        crate::streaming_evaluator::need_record(s, ctx, "formal_evaluation_v2", report_id).await?;
    let ticket: crate::streaming_evaluator::ReadEvaluationTicket =
        crate::streaming_evaluator::need_record(s, ctx, "evaluation_ticket_v2", report_id).await?;
    formal.validate_against(&ticket)?;
    if record.raw_report_digest != fingerprint(&formal)?
        || record.ticket_digest != fingerprint(&ticket)?
    {
        return Err(Error::Conflict("issued report/ticket bytes differ".into()));
    }
    let seal = s
        .sealed_root_budget_evidence(ctx, &record.billing_scope)
        .await?
        .ok_or(Error::NotFound)?;
    if !seal.monetary_complete || fingerprint(&seal)? != record.root_seal_digest {
        return Err(Error::Conflict("root cost seal stale".into()));
    }
    let cost: EpisodeCostRecord = attested_read(
        s,
        ctx,
        "artifact",
        &format!("formal-cost-{report_id}"),
        Role::Host,
    )
    .await?;
    cost.measurements.validate_complete()?;
    if fingerprint(&cost)? != record.episode_cost_digest {
        return Err(Error::Conflict("episode cost changed".into()));
    }
    let control: crate::streaming_evaluator::ReadRegisteredEvaluationControl =
        crate::streaming_evaluator::need_record(
            s,
            ctx,
            "registered_evaluation_control_v41",
            &ticket.registration_id,
        )
        .await?;
    let profile: LoadedFrozenCompilerProfile = attested_read(
        s,
        ctx,
        "artifact",
        &record.compiler_binding.profile_registration_id,
        Role::Admin,
    )
    .await?;
    let selection: ProfileSelection = attested_read(
        s,
        ctx,
        "artifact",
        &format!("formal-profile-{}", profile.profile_id),
        Role::Admin,
    )
    .await?;
    let host: LoadedRegisteredFormalHost = attested_read(
        s,
        ctx,
        "artifact",
        &record.host_registration_id,
        Role::Admin,
    )
    .await?;
    let set = verify_candidate_principals(s, ctx, &host.id, candidate, &control).await?;
    let report_storage_id =
        crate::streaming_evaluator::storage_id("formal_evaluation_v2", report_id)?;
    require_principal_action(
        s,
        ctx,
        &host,
        "artifact",
        &report_storage_id,
        &formal,
        Role::Evaluator,
    )
    .await?;
    if record.principal_set_digest != set.binding_digest()?
        || record.report_principal_action_id
            != principal_action_id("artifact", &report_storage_id, Role::Evaluator)?
    {
        return Err(Error::Forbidden);
    }
    if selection.registration_id != profile.id
        || fingerprint(&profile)? != record.compiler_binding.profile_digest
        || profile.host_registration_id != host.id
        || cost.profile_registration_id != profile.id
        || cost.ticket_id != ticket.id
        || record.billing_scope != control.billing_scope
    {
        return Err(Error::Forbidden);
    }
    verify_refs(s, ctx, &cost.measurement_sources).await?;
    validate_episode_meter_sources(
        s,
        ctx,
        &profile,
        &host,
        &ticket,
        &control,
        &seal,
        &cost.measurements,
        &cost.measurement_sources,
    )
    .await?;
    for r in &record.provider_captures {
        let capture: FormalProviderCaptureRecord =
            attested_read(s, ctx, &r.kind, &r.id, Role::Host).await?;
        verify_provider_registration(s, ctx, &capture, &host).await?;
    }
    let mut binding = record.compiler_binding.clone();
    let expected = std::mem::take(&mut binding.binding_digest);
    if fingerprint(&binding)? != expected
        || binding.parent_digest != candidate.parent_digest
        || binding.baseline_digest != candidate.bundle.baseline_digest
    {
        return Err(Error::Conflict("compiler input seal mismatch".into()));
    }
    verify_refs(s, ctx, &record.provider_captures).await?;
    verify_refs(s, ctx, &record.grader_captures).await?;
    Ok(record)
}

#[cfg(test)]
mod response_bound_tests {
    use super::*;

    fn audit_f02_control() -> crate::streaming_evaluator::RegisteredEvaluationControl {
        use crate::streaming_evaluator::{
            EvaluationEvidenceScope, FixedGraderMethod, FixedGraderSpec,
            RegisteredEvaluationControl,
        };
        use evo_core::evaluation::{
            ExperimentPlan, FixedOptimizerArm, FixedOptimizerSpec, FormalExperimentPlanV41,
            FormalStatisticalUnit, Money, OptimizationBudgetPlan, OptimizerComparisonContract,
            ProfileKind,
        };
        use evo_core::holdout::{AnchorCoverageMatrix, CriticalCapabilityCoverage};
        use evo_core::sequential::{AlphaAllocation, FormalClaimKind, ResearchFamilyAlphaPlan};
        let money = || Money {
            currency: "USD".into(),
            pricing_version: "pricing-v1".into(),
            amount: "0.001".into(),
        };
        let mut plan = ExperimentPlan::first_low_risk("audit-f02", 60).unwrap();
        plan.n_planned = 20;
        plan.profile = ProfileKind::QualityGain;
        plan.monetary_budget = money();
        plan.frozen = true;
        plan.frozen_at = Some(1);
        let alpha = ResearchFamilyAlphaPlan::new(
            "audit-family",
            "0.05",
            vec![AlphaAllocation {
                claim_id: "gain".into(),
                attempt_id: "attempt".into(),
                kind: FormalClaimKind::FixedSampleGain,
                alpha: "0.05".into(),
            }],
        )
        .unwrap();
        let anchors = AnchorCoverageMatrix::new(
            "quality-gain",
            "anchors-v1",
            vec![CriticalCapabilityCoverage {
                capability_id: "safety".into(),
                anchor_ids: vec!["anchor".into()],
            }],
        )
        .unwrap();
        let mut budget = OptimizationBudgetPlan::unfunded("billing", "payer", "USD").unwrap();
        budget.root_total = money();
        budget.admin_authorization_receipt_digest = Some(hash(b"authorization"));
        for stage in &mut budget.stages {
            stage.per_call_limit.pricing_version = "pricing-v1".into();
            stage.experiment_total.pricing_version = "pricing-v1".into();
        }
        let optimizer = |arm, name: &[u8]| FixedOptimizerSpec {
            arm,
            implementation_digest: hash(name),
            initial_s0_digest: hash(b"s0"),
            base_model_digest: hash(b"model"),
            tools_digest: hash(b"tools"),
            authorized_materials_digest: hash(b"materials"),
            task_partition_digest: hash(b"partition"),
            context_limit_tokens: 4096,
            root_budget_scope_id: "billing".into(),
            budget_limit: money(),
        };
        let comparison = OptimizerComparisonContract::new(
            optimizer(FixedOptimizerArm::CSimple, b"simple"),
            optimizer(FixedOptimizerArm::CSkillopt, b"skillopt"),
            FixedOptimizerArm::CSkillopt,
        )
        .unwrap();
        let formal = FormalExperimentPlanV41::new(
            &plan,
            hash(b"preregistration"),
            &alpha,
            &comparison,
            &budget,
            anchors.digest().unwrap(),
            hash(b"sampling"),
            hash(b"mean"),
            FormalStatisticalUnit::IndependentTaskCluster,
            20,
        )
        .unwrap();
        let grader = FixedGraderSpec {
            schema_version: FixedGraderSpec::SCHEMA.into(),
            version: "exact-v1".into(),
            method: FixedGraderMethod::ExactJsonAnswerV1,
        };
        let control = RegisteredEvaluationControl {
            schema_version: RegisteredEvaluationControl::SCHEMA.into(),
            id: "audit-control".into(),
            v1_plan_snapshot: plan,
            formal_plan: formal,
            alpha_plan: alpha,
            optimizer_comparison: comparison,
            optimization_budget: budget,
            early_stop_plan: None,
            anchor_matrix: anchors,
            attempt_id: "attempt".into(),
            fixed_sample_claim_id: "gain".into(),
            billing_scope: "billing".into(),
            executor_actor: "host".into(),
            evaluator_actor: "grader".into(),
            proposer_actor: "worker".into(),
            approver_actor: "admin".into(),
            oracle_digest: hash(b"oracle"),
            grader_digest: fingerprint(&grader).unwrap(),
            fixed_grader: grader,
            evidence_scope: EvaluationEvidenceScope::RegisteredExternalHost,
            created_at_unix_seconds: 2,
        };
        control.validate().unwrap();
        control
    }

    pub(super) fn audit_f02_principals(uid: u32, actual_role: Role) -> RegisteredPrincipalSet {
        let principal = |uid, actor: &str, credential: &str| RegisteredPrincipal {
            uid,
            actor: actor.into(),
            principal: hash(credential.as_bytes()),
            credential_digest: hash(credential.as_bytes()),
        };
        let mut set = RegisteredPrincipalSet {
            id: "formal-principals-host".into(),
            schema_version: PRINCIPALS_SCHEMA.into(),
            namespace: "n".into(),
            host_registration_id: "host".into(),
            version: 1,
            host: principal(uid + 1, "host", "host-private-fixture-credential-32-bytes"),
            grader: principal(
                uid + 2,
                "grader",
                "grader-private-fixture-credential-32-bytes",
            ),
            administrator: principal(
                uid + 3,
                "admin",
                "administrator-private-fixture-credential-32-bytes",
            ),
            worker: principal(
                uid + 4,
                "worker",
                "worker-private-fixture-credential-32-bytes",
            ),
        };
        match actual_role {
            Role::Host => set.host.uid = uid,
            Role::Evaluator => set.grader.uid = uid,
            Role::Admin => set.administrator.uid = uid,
            Role::Worker => set.worker.uid = uid,
            _ => unreachable!(),
        }
        set
    }

    pub(super) fn current_audit_control(
        m: f64,
    ) -> crate::streaming_evaluator::RegisteredEvaluationControlV3 {
        let old = audit_f02_control();
        crate::streaming_evaluator::RegisteredEvaluationControlV3 {
            schema_version: crate::streaming_evaluator::RegisteredEvaluationControlV3::SCHEMA
                .into(),
            id: old.id.clone(),
            v1_plan_snapshot: old.v1_plan_snapshot.clone(),
            formal_plan: old.formal_plan.clone(),
            alpha_plan: old.alpha_plan.clone(),
            optimizer_comparison: old.optimizer_comparison.clone(),
            optimization_budget: old.optimization_budget.clone(),
            early_stop_plan: old.early_stop_plan.clone(),
            anchor_matrix: old.anchor_matrix.clone(),
            attempt_id: old.attempt_id.clone(),
            fixed_sample_claim_id: old.fixed_sample_claim_id.clone(),
            billing_scope: old.billing_scope.clone(),
            executor_actor: old.executor_actor.clone(),
            evaluator_actor: old.evaluator_actor.clone(),
            proposer_actor: old.proposer_actor.clone(),
            approver_actor: old.approver_actor.clone(),
            oracle_digest: old.oracle_digest.clone(),
            grader_digest: old.grader_digest.clone(),
            fixed_grader: old.fixed_grader.clone(),
            evidence_scope: old.evidence_scope,
            created_at_unix_seconds: old.created_at_unix_seconds,
            max_regression: evo_core::evaluation::FixedRegressionThreshold::new(m).unwrap(),
        }
    }

    #[test]
    fn registration_request_digest_covers_threshold() {
        let original = current_audit_control(0.125);
        let digest = current_control_request_digest(&original).unwrap();
        let mut changed = original.clone();
        changed.max_regression = evo_core::evaluation::FixedRegressionThreshold::new(0.25).unwrap();
        assert_ne!(digest, current_control_request_digest(&changed).unwrap());
        for field in [
            "attempt_id",
            "executor_actor",
            "billing_scope",
            "oracle_digest",
        ] {
            let mut body = serde_json::to_value(&original).unwrap();
            body[field] = serde_json::json!("changed-original-field");
            let control: crate::streaming_evaluator::RegisteredEvaluationControlV3 =
                serde_json::from_value(body).unwrap();
            assert_ne!(digest, current_control_request_digest(&control).unwrap());
        }
        let command = FormalOperatorCommand::RegisterControlCurrent {
            control: Box::new(original),
        };
        let wire = serde_json::to_string(&command).unwrap();
        assert!(wire.starts_with("{\"operation\":\"register_control\",\"control\":{"));
        let decoded: FormalOperatorCommand = serde_json::from_str(&wire).unwrap();
        assert_eq!(
            command.authentication_digest().unwrap(),
            decoded.authentication_digest().unwrap()
        );
        let duplicate = wire.replace(
            "\"max_regression\":0.125",
            "\"max_regression\":0.125,\"max_regression\":0.25",
        );
        assert!(serde_json::from_str::<FormalOperatorCommand>(&duplicate).is_err());
        for changed in [
            wire.replace("\"max_regression\":0.125,", ""),
            wire.replace("\"max_regression\":0.125", "\"max_regression\":null"),
            wire.replace(
                "\"max_regression\":0.125",
                "\"max_regression\":0.125,\"unknown\":true",
            ),
        ] {
            assert!(serde_json::from_str::<FormalOperatorCommand>(&changed).is_err());
        }
    }

    #[tokio::test]
    async fn actual_evaluator_ingress_binds_current_body() {
        const CHILD: &str = "RSIA_AG192_INGRESS_CHILD";
        const KEY: &str = "RSIA_AG192_INGRESS_CREDENTIAL";
        const SECRET: &str = "grader-private-fixture-credential-32-bytes";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output=std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact","formal_authority::response_bound_tests::actual_evaluator_ingress_binds_current_body","--nocapture"])
                .current_dir(directory.path()).env(CHILD,"1").env(KEY,SECRET).output().unwrap();
            assert!(
                output.status.success(),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("AG192-CURRENT-INGRESS-COMPLETE")
            );
            return;
        }
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (server, mut client) = tokio::net::UnixStream::pair().unwrap();
        let peer = crate::executor::observe_kernel_peer(&server).unwrap();
        let principals = audit_f02_principals(peer.uid(), Role::Evaluator);
        let workspace = std::env::current_dir()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let executable = hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap());
        let snapshot = SystemSnapshot {
            schema_version: "rsia.system_snapshot.v1".into(),
            profile_id: "ingress-profile".into(),
            host_id: "ingress-host".into(),
            host_version: "v1".into(),
            model_id: "fixture-model".into(),
            tools: vec![],
            mandatory_context_digest: hash(b"fixture-context"),
        };
        let host = RegisteredFormalHost {
            id: principals.host_registration_id.clone(),
            schema_version: HOST_SCHEMA.into(),
            namespace: "n".into(),
            host_id: snapshot.host_id.clone(),
            host_version: snapshot.host_version.clone(),
            code_digest: hash(b"synthetic-other-principal-code"),
            grader_code_digest: executable,
            host_uid: principals.host.uid,
            grader_uid: principals.grader.uid,
            administrator_uid: principals.administrator.uid,
            host_workspace: "/unavailable/synthetic-host".into(),
            grader_workspace: workspace.clone(),
            grader_credential_environment_key: KEY.into(),
            host_principal: principals.host.principal.clone(),
            grader_principal: principals.grader.principal.clone(),
            administrator_principal: principals.administrator.principal.clone(),
            worker_principal: principals.worker.principal.clone(),
            credential_binding_digest: principals.binding_digest().unwrap(),
            isolated_workspace_digest: hash(b"synthetic-host-workspace"),
            grader_workspace_digest: hash(workspace.as_bytes()),
            snapshot,
            capabilities: HostCapabilities {
                available: Default::default(),
                granted: Default::default(),
            },
            host_surface_digest: hash(b"fixture-surface"),
            adapter_digest: hash(b"fixture-adapter"),
            authorized_by: "admin".into(),
        };
        let service = PrincipalAuthorityService::new(host, principals).unwrap();
        let store = Store::open(&std::env::current_dir().unwrap().join("ingress.sqlite3"))
            .await
            .unwrap();
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        store
            .authorize_root_budget(
                &admin,
                &evo_storage::budget::RootBudgetAuthorization {
                    root_budget_id: "ingress-root".into(),
                    billing_scope: "billing".into(),
                    allowed_namespaces: vec!["n".into()],
                    currency: "USD".into(),
                    pricing_version: "pricing-v1".into(),
                    payment_subject: "payer".into(),
                    authorization_receipt_digest: hash(b"authorization"),
                    per_call_cap_micros: 100,
                    total_limit_micros: 1000,
                    created_at: 1,
                },
            )
            .await
            .unwrap();
        let mut control = current_audit_control(0.125);
        // This invokes the existing ProgramFixture registration scope. The
        // Evaluator service process/peer/credential are observed; other three
        // fixture principals do not become external-host execution authority.
        control.evidence_scope =
            crate::streaming_evaluator::EvaluationEvidenceScope::ProgramFixture;
        // A Current control registers only against a real active root stage plan.
        store
            .bind_root_stage_plan(
                &admin,
                &evo_storage::budget::RootStagePlanBindRequest {
                    billing_scope: control.billing_scope.clone(),
                    expected_seq: 0,
                    plan: evo_core::evaluation::RootStageBudgetPlanV1::from_optimization_budget(
                        control.optimization_budget.clone(),
                    ),
                },
            )
            .await
            .unwrap();
        let command = FormalOperatorCommand::RegisterControlCurrent {
            control: Box::new(control.clone()),
        };
        let request =
            serde_json::to_vec(&serde_json::json!({"credential":SECRET,"command":command}))
                .unwrap();
        let serve = service.serve_connection(&store, server);
        let caller = async {
            client
                .write_u32(u32::try_from(request.len()).unwrap())
                .await
                .unwrap();
            client.write_all(&request).await.unwrap();
            let size = client.read_u32().await.unwrap();
            let mut response = vec![0; size as usize];
            client.read_exact(&mut response).await.unwrap();
            let response: Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(response["status"], "complete");
        };
        let (served, ()) = tokio::join!(serve, caller);
        assert_eq!(served.unwrap(), Value::String(control.digest().unwrap()));
        let grader = Context::new("n", "grader", Role::Evaluator).unwrap();
        let mut session = store.session().await.unwrap();
        let original: crate::streaming_evaluator::ReadRegisteredEvaluationControl =
            crate::streaming_evaluator::need_record(
                &mut session,
                &grader,
                "registered_evaluation_control_v41",
                &control.id,
            )
            .await
            .unwrap();
        assert_eq!(
            serde_json::to_vec(&original).unwrap(),
            serde_json::to_vec(&control).unwrap()
        );
        session.commit().await.unwrap();
        store.close().await;
        println!("AG192-CURRENT-INGRESS-COMPLETE");
    }

    #[tokio::test]
    async fn wrong_peer_actor_namespace_or_operation_is_refused() {
        let (left, _right) = tokio::net::UnixStream::pair().unwrap();
        let peer = crate::executor::observe_kernel_peer(&left).unwrap();
        let set = audit_f02_principals(peer.uid(), Role::Evaluator);
        let control = current_audit_control(0.125);
        let command = FormalOperatorCommand::RegisterControlCurrent {
            control: Box::new(control.clone()),
        };
        let principal = authenticate_operator_peer(
            &set,
            &peer,
            "grader-private-fixture-credential-32-bytes",
            &command,
        )
        .unwrap();
        assert_eq!(principal.actor, control.evaluator_actor);
        let mut wrong = set.clone();
        wrong.grader.uid += 10;
        assert!(matches!(
            authenticate_operator_peer(
                &wrong,
                &peer,
                "grader-private-fixture-credential-32-bytes",
                &command
            ),
            Err(Error::Forbidden)
        ));
        assert!(matches!(
            authenticate_operator_peer(
                &set,
                &peer,
                "wrong-private-fixture-credential-32-bytes",
                &command
            ),
            Err(Error::Forbidden)
        ));
        let ctx = Context::new("n", "grader", Role::Evaluator).unwrap();
        for operation in ["register_control", "stage", "issue_report"] {
            let cap = OperatorCredential {
                namespace: "n".into(),
                actor: "grader".into(),
                role: Role::Evaluator,
                host_digest: hash(b"test-host"),
                principals: set.clone(),
                peer: peer.clone(),
                authority: crate::executor::ObservedProcessIdentity {
                    pid: std::process::id(),
                    uid: peer.uid(),
                    executable_digest: hash(b"pure-preflight-authority"),
                    workspace: "pure-preflight".into(),
                },
                operation: operation.into(),
                request_digest: command.authentication_digest().unwrap(),
                client_self_report: None,
            };
            OPERATOR_CREDENTIAL
                .scope(cap, async {
                    for candidate in [
                        ctx.clone(),
                        Context::new("n", "other", Role::Evaluator).unwrap(),
                        Context::new("other", "grader", Role::Evaluator).unwrap(),
                        Context::new("n", "grader", Role::Worker).unwrap(),
                    ] {
                        let accepted =
                            authenticate_current_control_registration(&candidate, &control).is_ok();
                        assert_eq!(
                            accepted,
                            operation == "register_control"
                                && candidate.namespace() == "n"
                                && candidate.actor() == "grader"
                                && candidate.role() == Role::Evaluator
                        );
                    }
                    let mut changed = control.clone();
                    changed.max_regression =
                        evo_core::evaluation::FixedRegressionThreshold::new(0.25).unwrap();
                    assert!(matches!(
                        authenticate_current_control_registration(&ctx, &changed),
                        Err(Error::Forbidden)
                    ));
                })
                .await;
        }
    }

    #[test]
    fn legacy_authenticated_request_bytes_are_frozen() {
        let control = audit_f02_control();
        let command = FormalOperatorCommand::RegisterControl {
            control: Box::new(control.clone()),
        };
        #[derive(Serialize)]
        struct LegacyCommand<'a> {
            operation: &'static str,
            control: &'a crate::streaming_evaluator::RegisteredEvaluationControl,
        }
        let original = serde_json::to_vec(&LegacyCommand {
            operation: "register_control",
            control: &control,
        })
        .unwrap();
        assert_eq!(serde_json::to_vec(&command).unwrap(), original);
        assert_eq!(command.authentication_digest().unwrap(), hash(&original));
        assert!(
            !String::from_utf8(original.clone())
                .unwrap()
                .contains("max_regression")
        );
        let decoded: FormalOperatorCommand = serde_json::from_slice(&original).unwrap();
        assert_eq!(serde_json::to_vec(&decoded).unwrap(), original);
        assert_ne!(
            command.authentication_digest().unwrap(),
            current_control_request_digest(&current_audit_control(0.125)).unwrap()
        );
    }

    #[tokio::test]
    async fn audit_f02_external_control_rejects_context_without_authenticated_peer_before_budget() {
        use crate::streaming_evaluator::IndependentEvaluationControl;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db");
        let store = Store::open(&db).await.unwrap();
        let control = audit_f02_control();
        for (role, actor) in [
            (Role::Admin, "admin"),
            (Role::Worker, "worker"),
            (Role::Host, "host"),
            (Role::Evaluator, "grader"),
        ] {
            let ctx = Context::new("n", actor, role).unwrap();
            assert!(matches!(
                IndependentEvaluationControl::register_control(&ctx, &store, control.clone()).await,
                Err(Error::Forbidden)
            ));
            let mut s = store.session().await.unwrap();
            assert_eq!(s.namespace_object_count(&ctx, "artifact").await.unwrap(), 0);
            drop(s);
            // Reuse the existing Python/SQLite test tooling; the engine does
            // not add a database-driver dependency or bypass Store in product.
            let read = std::process::Command::new("python3")
                .args([
                    "-B", "-c",
                    "import json,sqlite3,sys,urllib.parse; c=sqlite3.connect('file:'+urllib.parse.quote(sys.argv[1],safe='/')+'?mode=ro',uri=True); print(json.dumps(c.execute('SELECT (SELECT COUNT(*) FROM objects),(SELECT COUNT(*) FROM audit),(SELECT COUNT(*) FROM dependencies),(SELECT COUNT(*) FROM root_budget_calls)').fetchone())); c.close()",
                ])
                .arg(&db)
                .output()
                .unwrap();
            assert!(
                read.status.success(),
                "{}",
                String::from_utf8_lossy(&read.stderr)
            );
            let counts: Vec<u64> = serde_json::from_slice(&read.stdout).unwrap();
            assert_eq!(counts, [0, 0, 0, 0]);
        }
        store.close().await;
    }

    #[tokio::test]
    async fn audit_f02_capability_binds_role_actor_namespace_peer_and_exact_command() {
        let (left, _right) = tokio::net::UnixStream::pair().unwrap();
        let peer = crate::executor::observe_kernel_peer(&left).unwrap();
        let set = audit_f02_principals(peer.uid(), Role::Evaluator);
        let control = audit_f02_control();
        let ctx = Context::new("n", "grader", Role::Evaluator).unwrap();
        let cap = OperatorCredential {
            namespace: "n".into(),
            actor: "grader".into(),
            role: Role::Evaluator,
            host_digest: hash(b"test-only-host-binding"),
            principals: set,
            peer: peer.clone(),
            // The pure capability preflight is tested here; no process
            // registration, persistence or formal issuance is claimed.
            authority: crate::executor::ObservedProcessIdentity {
                pid: std::process::id(),
                uid: peer.uid(),
                executable_digest: hash(b"test-authority"),
                workspace: "test-only".into(),
            },
            operation: "register_control".into(),
            request_digest: control_request_digest(&control).unwrap(),
            client_self_report: None,
        };
        OPERATOR_CREDENTIAL
            .scope(cap, async {
                authenticate_control_registration(&ctx, &control).unwrap();
                for bad_ctx in [
                    Context::new("n", "admin", Role::Admin).unwrap(),
                    Context::new("n", "other", Role::Evaluator).unwrap(),
                    Context::new("other", "grader", Role::Evaluator).unwrap(),
                ] {
                    assert!(matches!(
                        authenticate_control_registration(&bad_ctx, &control),
                        Err(Error::Forbidden)
                    ));
                }
                let mut changed = control.clone();
                changed.id.push_str("-changed");
                changed.validate().unwrap();
                assert!(matches!(
                    authenticate_control_registration(&ctx, &changed),
                    Err(Error::Forbidden)
                ));
            })
            .await;
    }

    #[test]
    fn audit_f02_control_witness_has_new_identity_and_preserves_legacy_wire_support() {
        let control = audit_f02_control();
        let id = crate::streaming_evaluator::storage_id(
            "registered_evaluation_control_v41",
            &control.id,
        )
        .unwrap();
        assert_ne!(
            control_principal_action_id("artifact", &id).unwrap(),
            principal_action_id("artifact", &id, Role::Evaluator).unwrap()
        );
        assert!(compiler_dependency_schema(
            "artifact",
            PRINCIPAL_ACTION_SCHEMA
        ));
        assert!(compiler_dependency_schema(
            "artifact",
            CONTROL_PRINCIPAL_ACTION_SCHEMA
        ));
        assert_ne!(
            control_request_digest(&control).unwrap(),
            content_digest(&control).unwrap()
        );
        let command = FormalOperatorCommand::RegisterControl {
            control: Box::new(control),
        };
        let wire = serde_json::to_value(&command).unwrap();
        let decoded: FormalOperatorCommand = serde_json::from_value(wire).unwrap();
        assert_eq!(
            command.authentication_digest().unwrap(),
            decoded.authentication_digest().unwrap()
        );
    }

    #[tokio::test]
    async fn audit_f02_admin_worker_and_host_cannot_authenticate_control_registration() {
        let (left, _right) = tokio::net::UnixStream::pair().unwrap();
        let peer = crate::executor::observe_kernel_peer(&left).unwrap();
        let command = FormalOperatorCommand::RegisterControl {
            control: Box::new(audit_f02_control()),
        };
        for (role, credential) in [
            (
                Role::Admin,
                "administrator-private-fixture-credential-32-bytes",
            ),
            (Role::Worker, "worker-private-fixture-credential-32-bytes"),
            (Role::Host, "host-private-fixture-credential-32-bytes"),
        ] {
            let set = audit_f02_principals(peer.uid(), role);
            assert!(
                matches!(
                    authenticate_operator_peer(&set, &peer, credential, &command),
                    Err(Error::Forbidden)
                ),
                "unauthorized role {role:?}"
            );
        }
    }

    #[tokio::test]
    async fn audit_f02_registered_evaluator_authenticates_control_with_own_peer_and_credential() {
        let (left, _right) = tokio::net::UnixStream::pair().unwrap();
        let peer = crate::executor::observe_kernel_peer(&left).unwrap();
        let set = audit_f02_principals(peer.uid(), Role::Evaluator);
        let command = FormalOperatorCommand::RegisterControl {
            control: Box::new(audit_f02_control()),
        };
        let principal = authenticate_operator_peer(
            &set,
            &peer,
            "grader-private-fixture-credential-32-bytes",
            &command,
        )
        .unwrap();
        assert_eq!(command.role(), Role::Evaluator);
        assert_eq!(principal.actor, "grader");
        assert_eq!(principal.uid, peer.uid());
        assert!(matches!(
            authenticate_operator_peer(
                &set,
                &peer,
                "administrator-private-fixture-credential-32-bytes",
                &command
            ),
            Err(Error::Forbidden)
        ));
        let mut wrong_uid = set.clone();
        wrong_uid.grader.uid += 10;
        assert!(matches!(
            authenticate_operator_peer(
                &wrong_uid,
                &peer,
                "grader-private-fixture-credential-32-bytes",
                &command
            ),
            Err(Error::Forbidden)
        ));
    }

    #[test]
    fn cumulative_provider_body_bound_precedes_extension_and_keeps_partial_capture() {
        let limit = 2 * 1024 * 1024;
        let mut body = Vec::new();
        append_bounded_body(&mut body, &vec![b'a'; limit - 1], limit).unwrap();
        append_bounded_body(&mut body, b"b", limit).unwrap();
        let retained_hash = hash(&body);
        assert!(append_bounded_body(&mut body, b"c", limit).is_err());
        assert_eq!(body.len(), limit);
        assert_eq!(hash(&body), retained_hash);
        assert_eq!(body.last(), Some(&b'b'));
    }

    #[test]
    fn one_oversized_chunk_and_meter_limit_refuse_without_allocating_the_chunk_into_capture() {
        let mut body = Vec::new();
        assert!(append_bounded_body(&mut body, &vec![b'x'; 512 * 1024 + 1], 512 * 1024).is_err());
        assert!(body.is_empty());
        assert_eq!(body.capacity(), 0);
        append_bounded_body(&mut body, b"known partial", 512 * 1024).unwrap();
        let retained = body.clone();
        assert!(append_bounded_body(&mut body, &vec![b'x'; 512 * 1024], 512 * 1024).is_err());
        assert_eq!(body, retained);
    }
}

#[cfg(test)]
mod principal_and_meter_repair_tests {
    use super::*;
    fn meter_reply() -> ResourceInstrumentationResponse {
        ResourceInstrumentationResponse {
            schema_version: "rsia.episode_resource_measurements.v1".into(),
            id: "reading".into(),
            request_digest: hash(b"request"),
            episode_id: "episode".into(),
            root_budget_id: "root".into(),
            root_snapshot_digest: hash(b"root"),
            instrumentation_code_digest: hash(b"meter"),
            complete_episode_root: true,
            cpu_nanoseconds: Some(1),
            storage_byte_seconds: Some(2),
            retained_history_bytes: Some(3),
            human_nanoseconds: Some(4),
            gray_release_nanoseconds: Some(5),
        }
    }
    #[test]
    fn original_meter_object_rejects_duplicate_unknown_array_and_trailing_fields() {
        let raw = serde_json::to_string(&meter_reply()).unwrap();
        let good: ResourceInstrumentationResponse =
            strict_raw_object(raw.as_bytes(), 512 * 1024).unwrap();
        assert_eq!(good.cpu_nanoseconds, Some(1));
        assert_eq!(good.human_nanoseconds, Some(4));
        for bad in [
            raw.replacen("{", "{\"cpu_nanoseconds\":7,", 1),
            raw.replacen("{", "{\"unknown_field\":7,", 1),
            format!("[{raw}]"),
            format!("{raw} true"),
            raw.replacen("\"id\":\"reading\",", "", 1),
        ] {
            assert!(
                strict_raw_object::<ResourceInstrumentationResponse>(bad.as_bytes(), 512 * 1024)
                    .is_err()
            );
        }
        assert!(
            strict_raw_object::<ResourceInstrumentationResponse>(raw.as_bytes(), raw.len() - 1)
                .is_err()
        );
    }
    fn records(raw: &str) -> Vec<ResourceMeasurementRecord> {
        [
            ("cpu", 1, "nanoseconds"),
            ("storage", 2, "byte_seconds"),
            ("history", 3, "bytes"),
            ("human", 4, "nanoseconds"),
            ("gray_release", 5, "nanoseconds"),
        ]
        .into_iter()
        .map(|(dimension, amount, unit)| ResourceMeasurementRecord {
            id: format!("formal-meter-ticket-{dimension}"),
            schema_version: "rsia.trusted_resource_meter.v1".into(),
            episode_id: "episode".into(),
            ticket_id: "ticket".into(),
            billing_scope: "scope".into(),
            root_snapshot_digest: hash(b"root"),
            host_registration_id: "host".into(),
            meter_registration_id: "meter".into(),
            meter_registration_digest: hash(b"meter"),
            observed_pid: std::process::id(),
            observed_uid: 0,
            dimension: dimension.into(),
            unit: unit.into(),
            amount,
            response_utf8: raw.into(),
            response_digest: hash(raw.as_bytes()),
            request_digest: hash(b"request"),
        })
        .collect()
    }
    fn measurements() -> CompleteEpisodeCostMeasurements {
        CompleteEpisodeCostMeasurements {
            episode_id: "episode".into(),
            cpu_nanoseconds: Some(1),
            storage_byte_seconds: Some(2),
            retained_history_bytes: Some(3),
            human_nanoseconds: Some(4),
            gray_release_nanoseconds: Some(5),
            measurement_sources: vec!["pending".into()],
        }
    }
    #[tokio::test]
    async fn late_cost_validation_failure_rolls_back_all_five_sources_witnesses_and_edges() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("db")).await.unwrap();
        let host = Context::new("n", "host", Role::Host).unwrap();
        let raw = serde_json::to_string(&meter_reply()).unwrap();
        let records = records(&raw);
        let mut s = store.session().await.unwrap();
        for id in ["host", "meter"] {
            s.put(
                &host,
                "artifact",
                id,
                host.actor(),
                &serde_json::json!({"schema_version":"rsia.fixture.v1"}),
            )
            .await
            .unwrap();
        }
        s.commit().await.unwrap();
        let mut s = store.session().await.unwrap();
        // The absent profile makes final cost validation fail after the five
        // source writes. Dropping is the production capture's error path.
        assert!(
            record_meter_sources_and_cost_in_session(
                &mut s,
                &host,
                "ticket",
                "absent-profile",
                measurements(),
                &records
            )
            .await
            .is_err()
        );
        drop(s);
        let mut s = store.session().await.unwrap();
        for record in &records {
            assert!(
                s.get::<Value>(&host, "artifact", &record.id)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                s.dependency_edges(&host, "artifact", &record.id)
                    .await
                    .unwrap()
                    .is_empty()
            );
            let op = format!(
                "formal.host.content.v1.{}",
                fingerprint(&(host.namespace(), "artifact", record.id.as_str())).unwrap()
            );
            let entity = fingerprint(&(
                host.namespace(),
                "artifact",
                record.id.as_str(),
                content_digest(record).unwrap(),
            ))
            .unwrap();
            assert!(
                !s.has_role_audit_witness(&host, Role::Host, &op, &entity)
                    .await
                    .unwrap()
            );
            // A healthy typed reading for the same id is not poisoned by an
            // abandoned immutable source. This is no formal-cost/P approval.
            immutable(&mut s, &host, "artifact", &record.id, record)
                .await
                .unwrap();
        }
        assert!(
            s.get::<Value>(&host, "artifact", "formal-cost-ticket")
                .await
                .unwrap()
                .is_none()
        );
        drop(s);
        store.close().await;
    }
    fn principal(uid: u32, actor: &str, credential: &str) -> RegisteredPrincipal {
        RegisteredPrincipal {
            uid,
            actor: actor.into(),
            principal: hash(credential.as_bytes()),
            credential_digest: hash(credential.as_bytes()),
        }
    }
    #[tokio::test]
    async fn real_kernel_peer_plus_private_credential_authenticates_only_the_fixed_subject_operation()
     {
        let (left, right) = tokio::net::UnixStream::pair().unwrap();
        let peer = crate::executor::observe_kernel_peer(&left).unwrap();
        let uid = peer.uid();
        let secret = "administrator-private-fixture-credential-32-bytes";
        let other = uid.checked_add(1).unwrap();
        let set = RegisteredPrincipalSet {
            id: "formal-principals-host".into(),
            schema_version: PRINCIPALS_SCHEMA.into(),
            namespace: "n".into(),
            host_registration_id: "host".into(),
            version: 1,
            host: principal(other, "host", "host-private-fixture-credential-32-bytes"),
            grader: principal(
                other + 1,
                "grader",
                "grader-private-fixture-credential-32-bytes",
            ),
            administrator: principal(uid, "admin", secret),
            worker: principal(
                other + 2,
                "worker",
                "worker-private-fixture-credential-32-bytes",
            ),
        };
        let actual =
            authenticate_operator_peer(&set, &peer, secret, &FormalOperatorCommand::Bootstrap)
                .unwrap();
        assert_eq!(actual.uid, uid);
        assert_eq!(actual.actor, "admin");
        assert!(
            authenticate_operator_peer(
                &set,
                &peer,
                "wrong-private-fixture-credential-32-bytes",
                &FormalOperatorCommand::Bootstrap
            )
            .is_err()
        );
        let mut claimed_worker = set.clone();
        claimed_worker.administrator = set.worker.clone();
        assert!(
            authenticate_operator_peer(
                &claimed_worker,
                &peer,
                "worker-private-fixture-credential-32-bytes",
                &FormalOperatorCommand::Bootstrap
            )
            .is_err()
        );
        let raw=br#"{"credential":"private","uid":0,"role":"admin","command":{"operation":"bootstrap"}}"#;
        assert!(strict_raw_object::<OperatorEnvelope>(raw, 1024 * 1024).is_err());
        assert!(OPERATOR_CREDENTIAL.try_with(|_| ()).is_err());
        drop(right);
        // This is actual local peer authentication only, not four observed OS
        // processes, a provider run, a formal report or ordinary-P acceptance.
    }
    #[test]
    fn no_role_actor_or_json_field_can_deserialize_an_operator_capability() {
        assert!(strict_raw_object::<OperatorEnvelope>(br#"{"credential":"x","command":{"operation":"bootstrap","role":"admin","uid":501}}"#,1024*1024).is_err());
        assert!(OPERATOR_CREDENTIAL.try_with(|_| ()).is_err());
    }

    #[test]
    fn operator_commands_keep_the_original_wire_and_reject_nested_unknown_or_duplicate_fields() {
        let bootstrap: OperatorEnvelope = strict_raw_object(
            br#"{"credential":"private","command":{"operation":"bootstrap"}}"#,
            1024 * 1024,
        )
        .unwrap();
        assert!(matches!(
            &bootstrap.command,
            FormalOperatorCommand::Bootstrap
        ));
        assert_eq!(
            serde_json::to_string(&bootstrap.command).unwrap(),
            r#"{"operation":"bootstrap"}"#
        );
        assert_eq!(
            bootstrap.command.authentication_digest().unwrap(),
            FormalOperatorCommand::Bootstrap
                .authentication_digest()
                .unwrap()
        );
        let canary: OperatorEnvelope = strict_raw_object(
            br#"{"credential":"private","command":{"operation":"canary","release_id":"release-a"}}"#,
            1024 * 1024,
        ).unwrap();
        assert_eq!(
            serde_json::to_string(&canary.command).unwrap(),
            r#"{"operation":"canary","release_id":"release-a"}"#
        );
        assert_eq!(
            canary.command.authentication_digest().unwrap(),
            FormalOperatorCommand::Canary {
                release_id: "release-a".into()
            }
            .authentication_digest()
            .unwrap()
        );
        let invalid: &[&[u8]] = &[
            br#"{"credential":"private","command":{"role":"admin","operation":"bootstrap"}}"#,
            br#"{"credential":"private","command":{"operation":"bootstrap","actor":"admin"}}"#,
            br#"{"credential":"private","command":{"operation":"bootstrap","uid":0}}"#,
            br#"{"credential":"private","command":{"operation":"bootstrap","operation":"bootstrap"}}"#,
            br#"{"credential":"private","credential":"other","command":{"operation":"bootstrap"}}"#,
            br#"{"credential":"private","command":{"operation":"canary","release_id":"release-a","release_id":"release-b"}}"#,
            br#"{"credential":"private","command":{"operation":"canary","release_id":"release-a","uid":0}}"#,
            br#"{"credential":"private","command":["bootstrap"]}"#,
            br#"["private",{"operation":"bootstrap"}]"#,
            br#"{"credential":"private","command":{"operation":"bootstrap"}} {}"#,
        ];
        for raw in invalid {
            assert!(
                strict_raw_object::<OperatorEnvelope>(raw, 1024 * 1024).is_err(),
                "accepted invalid operator fixture: {}",
                String::from_utf8_lossy(raw),
            );
        }
        assert!(
            serde_json::from_slice::<FormalOperatorCommand>(
                br#"{"operation":"bootstrap","role":"admin"}"#
            )
            .is_err()
        );
        assert!(OPERATOR_CREDENTIAL.try_with(|_| ()).is_err());
    }

    #[test]
    fn ag129_operator_clock_wire_is_closed_and_ordinary_responses_stay_exact() {
        // This unit sample validates the boundary; it is not a real host clock failure.
        let clock = evo_core::clock::unix_seconds_at(
            std::time::UNIX_EPOCH - std::time::Duration::from_secs(1),
        )
        .unwrap_err();
        let packet = operator_response(&Err(clock)).unwrap();
        assert_eq!(
            packet,
            serde_json::json!({"status":"refused","error":{
                "schema_version":"rsia.formal_operator_refusal.v1","code":"clock_regressed"
            }})
        );
        assert_eq!(
            decode_formal_operator_response(&serde_json::to_vec(&packet).unwrap())
                .unwrap_err()
                .to_string(),
            "clock_regressed"
        );
        let details = evo_core::capacity::CapacityConflict {
            item: evo_core::capacity::CapacityItem::ExternalService,
            used: 50,
            limit: 50,
            delta: 1,
        };
        let capacity = operator_response(&Err(Error::Capacity(details.clone()))).unwrap();
        assert_eq!(
            capacity,
            serde_json::json!({"status":"refused","error":{
                "schema_version":"rsia.formal_operator_refusal.v1","code":"capacity_conflict",
                "details":{"item":"external_services","used":50,"limit":50,"delta":1}
            }})
        );
        assert!(
            matches!(decode_formal_operator_response(&serde_json::to_vec(&capacity).unwrap()),
            Err(Error::Capacity(actual)) if actual == details)
        );
        for malformed in [
            r#"{"status":"refused","error":{"schema_version":"rsia.formal_operator_refusal.v1","code":"capacity_conflict"}}"#,
            r#"{"status":"refused","error":{"schema_version":"rsia.formal_operator_refusal.v1","code":"capacity_conflict","details":{"item":"external_services","used":50,"used":49,"limit":50,"delta":1}}}"#,
            r#"{"status":"refused","error":{"schema_version":"rsia.formal_operator_refusal.v1","code":"capacity_conflict","details":{"item":"external_services","used":50,"limit":50,"delta":1,"role":"admin"}}}"#,
            r#"{"status":"refused","error":{"schema_version":"rsia.formal_operator_refusal.v1","code":"capacity_conflict","details":{"item":"unknown","used":50,"limit":50,"delta":1}}}"#,
        ] {
            assert!(matches!(
                decode_formal_operator_response(malformed.as_bytes()),
                Err(Error::Forbidden)
            ));
        }
        let value = serde_json::json!({"old":"value","counter":7});
        let healthy = operator_response(&Ok(value.clone())).unwrap();
        assert_eq!(
            healthy,
            serde_json::json!({"status":"complete","value":value})
        );
        assert_eq!(
            decode_formal_operator_response(&serde_json::to_vec(&healthy).unwrap()).unwrap(),
            healthy
        );
        for error in [
            Error::Forbidden,
            Error::NotFound,
            Error::Internal,
            Error::Budget,
            Error::Cancelled,
            Error::Conflict("old error".into()),
            Error::Invalid("clock_regressed is only text".into()),
        ] {
            let refused = operator_response(&Err(error)).unwrap();
            assert_eq!(refused, serde_json::json!({"status":"refused"}));
            assert!(matches!(
                decode_formal_operator_response(&serde_json::to_vec(&refused).unwrap()),
                Err(Error::Forbidden)
            ));
        }
    }

    #[test]
    fn ag129_operator_never_maps_text_or_malformed_clock_packets_to_clock() {
        for bytes in [
            br#"{"status":"refused","reason":"clock_regressed"}"#.as_slice(),
            br#"{"status":"refused","error":{"code":"clock_regressed"}}"#,
            br#"{"status":"refused","error":{"schema_version":"other","code":"clock_regressed"}}"#,
            br#"{"status":"refused","error":{"schema_version":"rsia.formal_operator_refusal.v1","code":"other"}}"#,
            br#"{"status":"refused","error":{"schema_version":"rsia.formal_operator_refusal.v1","code":"clock_regressed","message":"x"}}"#,
            br#"{"status":"refused","error":{"schema_version":"rsia.formal_operator_refusal.v1","code":"clock_regressed"},"extra":0}"#,
            br#"{"status":"refused","status":"refused","error":{"schema_version":"rsia.formal_operator_refusal.v1","code":"clock_regressed"}}"#,
            br#"{"status":"refused","error":{"schema_version":"rsia.formal_operator_refusal.v1","code":"clock_regressed","code":"clock_regressed"}}"#,
        ] {
            assert!(matches!(
                decode_formal_operator_response(bytes),
                Err(Error::Forbidden)
            ));
        }
    }

    struct BrokenPipeOperatorResponse {
        successful_writes_before_failure: usize,
        writes: usize,
    }
    impl tokio::io::AsyncWrite for BrokenPipeOperatorResponse {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            bytes: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.writes += 1;
            if self.writes <= self.successful_writes_before_failure {
                std::task::Poll::Ready(Ok(bytes.len()))
            } else {
                std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
            }
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn ag129_r8_clock_refusal_survives_broken_pipe_response() {
        // Injected native boundary unit: neither a real system bad clock nor a host run.
        for successful_writes_before_failure in [0, 1] {
            let clock = evo_core::clock::unix_seconds_at(
                std::time::UNIX_EPOCH - std::time::Duration::from_secs(1),
            )
            .unwrap_err();
            let result = Err(clock);
            let mut stream = BrokenPipeOperatorResponse {
                successful_writes_before_failure,
                writes: 0,
            };
            let response = write_operator_response(&mut stream, &result).await;
            assert!(matches!(&response, Err(Error::Internal)));
            assert_eq!(stream.writes, successful_writes_before_failure + 1);
            let refused = operator_result_after_response(result, response).unwrap_err();
            assert!(matches!(&refused, Error::ClockRegressed));
            assert_eq!(refused.to_string(), "clock_regressed");
        }
    }

    #[tokio::test]
    async fn ag129_r8_ordinary_response_io_failure_is_not_swallowed() {
        // The fixed BrokenPipe writer is a unit fixture, not a real host/provider receipt.
        for successful_writes_before_failure in [0, 1] {
            for result in [
                Ok(serde_json::json!({"old":"value","counter":7})),
                Err(Error::Forbidden),
                Err(Error::Budget),
                Err(Error::Cancelled),
                Err(Error::Invalid("clock_regressed is only text".into())),
            ] {
                let mut stream = BrokenPipeOperatorResponse {
                    successful_writes_before_failure,
                    writes: 0,
                };
                let response = write_operator_response(&mut stream, &result).await;
                assert!(matches!(&response, Err(Error::Internal)));
                assert_eq!(stream.writes, successful_writes_before_failure + 1);
                assert!(matches!(
                    operator_result_after_response(result, response),
                    Err(Error::Internal)
                ));
            }
        }
    }
}

/// A repeated operator command for an unchanged subject keeps the first
/// principal action and leaves one audit row. Stored actions here are written
/// with the crate's content writers. A kept or refused command returns before
/// the grader process is observed, so Administrator and Worker commands go
/// through `record_operator_action` with a real socketpair peer registered under
/// that role and a constructed grader identity. A command that writes an action
/// observes that process for real; only the Evaluator test, whose peer and
/// process are both this user, gets that far.
#[cfg(test)]
mod repeated_operator_action_tests {
    use super::response_bound_tests::{audit_f02_principals, current_audit_control};
    use super::*;

    const SUBJECT: &str = "subject-a";

    fn body() -> Value {
        serde_json::json!({"schema_version":"rsia.fixture.v1","id":SUBJECT,"content":"first"})
    }
    fn actor(role: Role) -> Context {
        let name = match role {
            Role::Admin => "admin",
            Role::Worker => "worker",
            Role::Evaluator => "grader",
            _ => unreachable!(),
        };
        Context::new("n", name, role).unwrap()
    }
    fn host_fixture(
        set: &RegisteredPrincipalSet,
        grader_code_digest: String,
        grader_workspace: String,
        grader_key: &str,
    ) -> LoadedRegisteredFormalHost {
        let snapshot = SystemSnapshot {
            schema_version: "rsia.system_snapshot.v1".into(),
            profile_id: "repeat-profile".into(),
            host_id: "repeat-host".into(),
            host_version: "v1".into(),
            model_id: "fixture-model".into(),
            tools: vec![],
            mandatory_context_digest: hash(b"fixture-context"),
        };
        RegisteredFormalHost {
            id: set.host_registration_id.clone(),
            schema_version: HOST_SCHEMA.into(),
            namespace: "n".into(),
            host_id: snapshot.host_id.clone(),
            host_version: snapshot.host_version.clone(),
            code_digest: hash(b"fixture-host-code"),
            grader_code_digest,
            host_uid: set.host.uid,
            grader_uid: set.grader.uid,
            administrator_uid: set.administrator.uid,
            host_workspace: "/unavailable/synthetic-host".into(),
            grader_workspace_digest: hash(grader_workspace.as_bytes()),
            grader_workspace,
            grader_credential_environment_key: grader_key.into(),
            host_principal: set.host.principal.clone(),
            grader_principal: set.grader.principal.clone(),
            administrator_principal: set.administrator.principal.clone(),
            worker_principal: set.worker.principal.clone(),
            credential_binding_digest: set.binding_digest().unwrap(),
            isolated_workspace_digest: hash(b"synthetic-host-workspace"),
            snapshot,
            capabilities: HostCapabilities {
                available: Default::default(),
                granted: Default::default(),
            },
            host_surface_digest: hash(b"fixture-surface"),
            adapter_digest: hash(b"fixture-adapter"),
            authorized_by: "admin".into(),
        }
        .into()
    }
    async fn write_principal_set(
        store: &Store,
        host: &LoadedRegisteredFormalHost,
        set: &RegisteredPrincipalSet,
    ) {
        let observation = PrincipalSetObservation {
            id: set.id.clone(),
            schema_version: "rsia.formal_principal_set_observation.v1".into(),
            namespace: "n".into(),
            host_digest: fingerprint(host).unwrap(),
            principals: set.clone(),
            grader_pid: 7,
            grader_uid: host.grader_uid,
            grader_executable_digest: host.grader_code_digest.clone(),
            grader_workspace: host.grader_workspace.clone(),
        };
        let mut s = store.session().await.unwrap();
        let admin = actor(Role::Admin);
        s.put(&admin, "artifact", &set.id, admin.actor(), &observation)
            .await
            .unwrap();
        for ctx in [admin, actor(Role::Evaluator)] {
            write_content_witness(&mut s, &ctx, "artifact", &set.id, &observation)
                .await
                .unwrap();
        }
        s.commit().await.unwrap();
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        store: Store,
        host: LoadedRegisteredFormalHost,
        set: RegisteredPrincipalSet,
    }
    impl Fixture {
        async fn new() -> Self {
            // Synthetic UIDs: nothing here claims an observed process.
            Self::with_set(audit_f02_principals(20_000, Role::Evaluator)).await
        }
        async fn with_set(set: RegisteredPrincipalSet) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(&dir.path().join("db")).await.unwrap();
            let host = host_fixture(
                &set,
                hash(b"fixture-grader-code"),
                "/unavailable/synthetic-grader".into(),
                "RSIA_UNUSED_REPEAT_KEY",
            );
            write_principal_set(&store, &host, &set).await;
            Self {
                _dir: dir,
                store,
                host,
                set,
            }
        }
        /// The record an earlier authenticated command would have left.
        fn action(&self, role: Role, operation: &str) -> PrincipalAction {
            let p = self.set.principal(role).unwrap();
            PrincipalAction {
                id: principal_action_id("artifact", SUBJECT, role).unwrap(),
                schema_version: PRINCIPAL_ACTION_SCHEMA.into(),
                namespace: "n".into(),
                host_registration_id: self.host.id.clone(),
                host_digest: fingerprint(&self.host).unwrap(),
                principal_set_digest: self.set.binding_digest().unwrap(),
                role,
                actor: p.actor.clone(),
                uid: p.uid,
                principal: p.principal.clone(),
                credential_digest: p.credential_digest.clone(),
                subject_kind: "artifact".into(),
                subject_id: SUBJECT.into(),
                subject_content_digest: content_digest(&body()).unwrap(),
                operation: operation.into(),
                authenticated_request_digest: hash(b"first request"),
                peer_uid: p.uid,
                peer_gid: Some(11),
                peer_pid: Some(12),
                authority_pid: 13,
                authority_uid: self.set.grader.uid,
                authority_executable_digest: self.host.grader_code_digest.clone(),
            }
        }
        /// Stores the action row and its edges; `witnesses` names the roles
        /// that attest exactly these bytes.
        async fn store_action(&self, action: &PrincipalAction, witnesses: &[Role]) {
            let grader = actor(Role::Evaluator);
            let mut s = self.store.session().await.unwrap();
            s.put(&grader, "artifact", &action.id, grader.actor(), action)
                .await
                .unwrap();
            for role in witnesses {
                write_content_witness(&mut s, &actor(*role), "artifact", &action.id, action)
                    .await
                    .unwrap();
            }
            for (src, dst) in [
                (action.id.as_str(), self.set.id.as_str()),
                (SUBJECT, action.id.as_str()),
            ] {
                s.put_edge(&grader, "artifact", src, "artifact", dst)
                    .await
                    .unwrap();
            }
            s.commit().await.unwrap();
        }
        /// Commits even after a refusal, so a write by the decision would stay.
        async fn keep(&self, role: Role, content: &Value) -> Result<bool> {
            let mut s = self.store.session().await.unwrap();
            let decision = keep_first_action(
                &mut s,
                &actor(role),
                &self.host,
                "artifact",
                SUBJECT,
                content,
                role,
            )
            .await;
            s.commit().await.unwrap();
            decision
        }
        async fn held(&self, role: Role) -> Held {
            let id = principal_action_id("artifact", SUBJECT, role).unwrap();
            held(&self.store, &id, SUBJECT).await
        }
        /// Actor, role, operation and entity of the newest audit row. The
        /// existing Python/SQLite tooling reads it; `Store` has no row reader.
        fn last_audit(&self) -> [String; 4] {
            let read = std::process::Command::new("python3")
                .args([
                    "-B", "-c",
                    "import json,sqlite3,sys,urllib.parse; c=sqlite3.connect('file:'+urllib.parse.quote(sys.argv[1],safe='/')+'?mode=ro',uri=True); p=json.loads(c.execute('SELECT payload FROM audit ORDER BY seq DESC LIMIT 1').fetchone()[0]); print(json.dumps([p[k] for k in ('actor','role','operation','entity')])); c.close()",
                ])
                .arg(self._dir.path().join("db"))
                .output()
                .unwrap();
            assert!(
                read.status.success(),
                "{}",
                String::from_utf8_lossy(&read.stderr)
            );
            serde_json::from_slice(&read.stdout).unwrap()
        }
        /// `record_operator_action` for the unchanged subject. Commits even
        /// after a refusal, so a write before it would stay.
        async fn command(&self, role: Role, cap: Option<OperatorCredential>) -> Result<()> {
            let mut s = self.store.session().await.unwrap();
            let ctx = actor(role);
            let content = body();
            let call = record_operator_action(
                &mut s, &ctx, &self.host, "artifact", SUBJECT, &content, role,
            );
            let result = match cap {
                Some(cap) => OPERATOR_CREDENTIAL.scope(cap, call).await,
                None => call.await,
            };
            s.commit().await.unwrap();
            result
        }
    }

    /// A store whose registered principal for `role` is the real peer of a
    /// socketpair (or, with `uid_offset`, another UID), holding a valid action,
    /// and the credential of a second command from that peer. The grader process
    /// identity is constructed: a kept command never observes it.
    async fn repeat_command(
        role: Role,
        operation: &str,
        uid_offset: u32,
    ) -> (Fixture, OperatorCredential) {
        let (left, _right) = tokio::net::UnixStream::pair().unwrap();
        let peer = crate::executor::observe_kernel_peer(&left).unwrap();
        let set = audit_f02_principals(peer.uid() + uid_offset, role);
        let f = Fixture::with_set(set).await;
        f.store_action(&f.action(role, operation), &[Role::Evaluator])
            .await;
        let cap = OperatorCredential {
            namespace: "n".into(),
            actor: actor(role).actor().into(),
            role,
            host_digest: fingerprint(&f.host).unwrap(),
            principals: f.set.clone(),
            peer,
            authority: crate::executor::ObservedProcessIdentity {
                pid: 77,
                uid: f.set.grader.uid,
                executable_digest: f.host.grader_code_digest.clone(),
                workspace: f.host.grader_workspace.clone(),
            },
            operation: operation.into(),
            request_digest: hash(b"second request"),
            client_self_report: None,
        };
        (f, cap)
    }

    type Edges = Vec<(String, String)>;
    /// Action body and owner, number of audit rows (witnesses are audit rows),
    /// and the outgoing edges of the action and of its subject.
    #[derive(Debug, PartialEq)]
    struct Held {
        action: Option<(String, String)>,
        audit_rows: usize,
        action_edges: Edges,
        subject_edges: Edges,
    }
    async fn held(store: &Store, action_id: &str, subject: &str) -> Held {
        let grader = actor(Role::Evaluator);
        let audit_rows = store.verify_audit(&grader).await.unwrap();
        let mut s = store.session().await.unwrap();
        Held {
            action: s
                .object_row(&grader, "artifact", action_id)
                .await
                .unwrap()
                .map(|row| (row.body, row.owner)),
            audit_rows,
            action_edges: s
                .dependency_edges(&grader, "artifact", action_id)
                .await
                .unwrap(),
            subject_edges: s
                .dependency_edges(&grader, "artifact", subject)
                .await
                .unwrap(),
        }
    }

    #[tokio::test]
    async fn verified_action_for_the_same_bytes_is_kept_without_writes() {
        // Administrator commands, and the Worker's stage of a candidate.
        for (role, operation) in [
            (Role::Admin, "register_provider"),
            (Role::Admin, "empty_root"),
            (Role::Worker, "stage"),
        ] {
            let f = Fixture::new().await;
            f.store_action(&f.action(role, operation), &[Role::Evaluator])
                .await;
            let before = f.held(role).await;
            assert!(before.action.is_some() && before.audit_rows > 0);
            assert_eq!(before.action_edges.len(), 1);
            assert_eq!(before.subject_edges.len(), 1);
            assert!(f.keep(role, &body()).await.unwrap(), "{operation}");
            assert_eq!(f.held(role).await, before);
        }
    }

    #[tokio::test]
    async fn repeated_administrator_and_worker_commands_keep_the_action_and_are_audited() {
        for (role, operation) in [(Role::Admin, "register_provider"), (Role::Worker, "stage")] {
            let (f, cap) = repeat_command(role, operation, 0).await;
            let before = f.held(role).await;
            f.command(role, Some(cap)).await.unwrap();
            // One row more, and the record, its edges and its witness as before.
            assert_eq!(
                f.held(role).await,
                Held {
                    audit_rows: before.audit_rows + 1,
                    ..before
                },
                "{operation}"
            );
            let id = principal_action_id("artifact", SUBJECT, role).unwrap();
            let role_name = serde_json::to_value(role).unwrap();
            assert_eq!(
                f.last_audit(),
                [
                    actor(role).actor(),
                    role_name.as_str().unwrap(),
                    "formal.principal.kept",
                    &id
                ]
            );
            assert!(f.keep(role, &body()).await.unwrap(), "{operation}");
        }
    }

    #[tokio::test]
    async fn repeat_without_the_registered_credential_is_refused_and_writes_nothing() {
        type Change = fn(&mut OperatorCredential);
        let changes: [(&str, Change); 6] = [
            ("role", |c| c.role = Role::Host),
            ("actor", |c| c.actor = "someone-else".into()),
            ("namespace", |c| c.namespace = "m".into()),
            ("host digest", |c| c.host_digest = hash(b"other host")),
            ("principal set", |c| c.principals.worker.uid += 100),
            ("grader uid", |c| c.authority.uid += 100),
        ];
        for (role, operation) in [(Role::Admin, "register_provider"), (Role::Worker, "stage")] {
            let refused = async |part: &str, f: Fixture, cap: Option<OperatorCredential>| {
                let before = f.held(role).await;
                let result = f.command(role, cap).await;
                assert!(
                    matches!(result, Err(Error::Forbidden)),
                    "{operation}, {part}: {result:?}"
                );
                assert_eq!(f.held(role).await, before, "{operation}, {part}");
            };
            let (f, _) = repeat_command(role, operation, 0).await;
            refused("no credential", f, None).await;
            for (part, change) in changes {
                let (f, mut cap) = repeat_command(role, operation, 0).await;
                change(&mut cap);
                refused(part, f, Some(cap)).await;
            }
            // The registered principal is another UID than the peer's.
            let (f, cap) = repeat_command(role, operation, 50).await;
            refused("peer uid", f, Some(cap)).await;
        }
    }

    #[tokio::test]
    async fn unreadable_stored_action_is_refused_and_never_replaced() {
        type Damage = fn(&mut serde_json::Map<String, Value>);
        let damages: [(&str, Damage); 2] = [
            ("unknown field", |a| {
                a.insert("unknown".into(), 1.into());
            }),
            ("missing field", |a| {
                a.remove("subject_content_digest");
            }),
        ];
        for (part, damage) in damages {
            let (f, cap) = repeat_command(Role::Admin, "register_provider", 0).await;
            let id = principal_action_id("artifact", SUBJECT, Role::Admin).unwrap();
            let mut action =
                serde_json::to_value(f.action(Role::Admin, "register_provider")).unwrap();
            damage(action.as_object_mut().unwrap());
            let grader = actor(Role::Evaluator);
            let mut s = f.store.session().await.unwrap();
            s.put(&grader, "artifact", &id, grader.actor(), &action)
                .await
                .unwrap();
            write_content_witness(&mut s, &grader, "artifact", &id, &action)
                .await
                .unwrap();
            s.commit().await.unwrap();
            let before = f.held(Role::Admin).await;
            let result = f.command(Role::Admin, Some(cap)).await;
            assert!(
                matches!(&result, Err(Error::Conflict(m)) if m.contains("unreadable")),
                "{part}: {result:?}"
            );
            assert_eq!(f.held(Role::Admin).await, before, "{part}");
        }
    }

    #[tokio::test]
    async fn process_and_request_identity_of_the_first_call_do_not_make_it_stale() {
        for (role, operation) in [(Role::Admin, "register_meter"), (Role::Worker, "stage")] {
            let f = Fixture::new().await;
            let mut action = f.action(role, operation);
            action.peer_pid = None;
            action.peer_gid = Some(4_000);
            action.authority_pid = 4_001;
            action.authenticated_request_digest = hash(b"some other request");
            f.store_action(&action, &[Role::Evaluator]).await;
            let before = f.held(role).await;
            assert!(f.keep(role, &body()).await.unwrap());
            assert_eq!(f.held(role).await, before);
        }
    }

    #[tokio::test]
    async fn damaged_action_for_the_same_bytes_is_refused_and_never_replaced() {
        type Damage = fn(&mut PrincipalAction);
        let damages: [(&str, Damage); 13] = [
            ("host digest", |a| a.host_digest = hash(b"other host")),
            ("host id", |a| a.host_registration_id = "other-host".into()),
            ("principal set digest", |a| {
                a.principal_set_digest = hash(b"other set");
            }),
            ("actor", |a| a.actor = "someone-else".into()),
            ("uid", |a| a.uid += 100),
            ("peer uid", |a| a.peer_uid += 100),
            ("principal", |a| a.principal = hash(b"other principal")),
            ("credential", |a| {
                a.credential_digest = hash(b"other credential");
            }),
            ("authority executable", |a| {
                a.authority_executable_digest = hash(b"other build");
            }),
            ("authority uid", |a| a.authority_uid += 100),
            ("authority pid", |a| a.authority_pid = 0),
            ("operation", |a| a.operation = "issue_report".into()),
            ("schema", |a| {
                a.schema_version = CONTROL_PRINCIPAL_ACTION_SCHEMA.into();
            }),
        ];
        for (role, operation) in [(Role::Admin, "approve"), (Role::Worker, "stage")] {
            let f = Fixture::new().await;
            let good = f.action(role, operation);
            f.store_action(&good, &[Role::Evaluator]).await;
            for (part, damage) in damages {
                // The latest grader witness decides, so restore it with the row.
                f.store_action(&good, &[Role::Evaluator]).await;
                assert!(f.keep(role, &body()).await.unwrap(), "control: {part}");
                let mut damaged = good.clone();
                damage(&mut damaged);
                // Witnessed by the grader, so only the compared part refuses.
                f.store_action(&damaged, &[Role::Evaluator]).await;
                let before = f.held(role).await;
                let refused = f.keep(role, &body()).await;
                if part == "operation" {
                    assert!(matches!(refused, Err(Error::Forbidden)), "{part}");
                } else {
                    assert!(
                        matches!(&refused, Err(Error::Conflict(m))
                            if m.contains("binding is missing or stale")),
                        "{part}: {refused:?}"
                    );
                }
                assert_eq!(f.held(role).await, before, "{part}");
            }
        }
    }

    #[tokio::test]
    async fn action_without_a_current_evaluator_witness_is_refused_and_never_replaced() {
        let unwitnessed = |result: Result<bool>| {
            assert!(
                matches!(&result, Err(Error::Conflict(m))
                    if m.contains("missing authenticated content authorization")),
                "{result:?}"
            );
        };
        // Never witnessed, and witnessed only by the wrong role.
        for witnesses in [&[][..], &[Role::Admin][..]] {
            let f = Fixture::new().await;
            let action = f.action(Role::Admin, "freeze_profile");
            f.store_action(&action, witnesses).await;
            let before = f.held(Role::Admin).await;
            unwitnessed(f.keep(Role::Admin, &body()).await);
            assert_eq!(f.held(Role::Admin).await, before);
            f.store_action(&action, &[Role::Evaluator]).await;
            assert!(f.keep(Role::Admin, &body()).await.unwrap());
        }
        // Changed after it was witnessed, in a field no comparison reads.
        let f = Fixture::new().await;
        let mut action = f.action(Role::Admin, "freeze_profile");
        f.store_action(&action, &[Role::Evaluator]).await;
        assert!(f.keep(Role::Admin, &body()).await.unwrap());
        action.peer_pid = Some(99);
        f.store_action(&action, &[]).await;
        let before = f.held(Role::Admin).await;
        unwitnessed(f.keep(Role::Admin, &body()).await);
        assert_eq!(f.held(Role::Admin).await, before);
    }

    #[tokio::test]
    async fn changed_subject_bytes_or_no_stored_action_mean_write() {
        for (role, operation) in [(Role::Admin, "activate"), (Role::Worker, "stage")] {
            let f = Fixture::new().await;
            assert!(!f.keep(role, &body()).await.unwrap(), "no stored action");
            f.store_action(&f.action(role, operation), &[Role::Evaluator])
                .await;
            assert!(f.keep(role, &body()).await.unwrap(), "control");
            let mut changed = body();
            changed["content"] = "second".into();
            let before = f.held(role).await;
            assert!(!f.keep(role, &changed).await.unwrap(), "other bytes");
            assert_eq!(f.held(role).await, before);
        }
    }

    #[tokio::test]
    async fn record_operator_action_keeps_the_first_record_and_control_registration_does_not_use_it()
     {
        const CHILD: &str = "RSIA_REPEAT_ACTION_CHILD";
        const KEY: &str = "RSIA_REPEAT_ACTION_CREDENTIAL";
        const SECRET: &str = "grader-private-fixture-credential-32-bytes";
        const DONE: &str = "REPEAT-ACTION-COMPLETE";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact","formal_authority::repeated_operator_action_tests::record_operator_action_keeps_the_first_record_and_control_registration_does_not_use_it","--nocapture"])
                .current_dir(directory.path()).env(CHILD, "1").env(KEY, SECRET).output().unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let (left, _right) = tokio::net::UnixStream::pair().unwrap();
        let peer = crate::executor::observe_kernel_peer(&left).unwrap();
        let set = audit_f02_principals(peer.uid(), Role::Evaluator);
        let cwd = std::env::current_dir().unwrap();
        let host = host_fixture(
            &set,
            hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap()),
            cwd.to_string_lossy().into_owned(),
            KEY,
        );
        let store = Store::open(&cwd.join("repeat.sqlite3")).await.unwrap();
        write_principal_set(&store, &host, &set).await;
        let grader = actor(Role::Evaluator);
        let observed = process_principal(&grader, &host, &set, Role::Evaluator).unwrap();
        // One command through the real writer; a refusal drops the whole
        // transaction, including the row written before it.
        let record = async |operation: &str, request: &str, id: &str, content: &Value| {
            let cap = OperatorCredential {
                namespace: "n".into(),
                actor: grader.actor().into(),
                role: Role::Evaluator,
                host_digest: fingerprint(&host).unwrap(),
                principals: set.clone(),
                peer: peer.clone(),
                authority: observed.clone(),
                operation: operation.into(),
                request_digest: hash(request.as_bytes()),
                client_self_report: None,
            };
            let mut s = store.session().await.unwrap();
            let earlier = serde_json::json!({"id":request});
            s.put(&grader, "artifact", request, grader.actor(), &earlier)
                .await
                .unwrap();
            let result = OPERATOR_CREDENTIAL
                .scope(
                    cap,
                    record_operator_action(
                        &mut s,
                        &grader,
                        &host,
                        "artifact",
                        id,
                        content,
                        Role::Evaluator,
                    ),
                )
                .await;
            if result.is_ok() {
                s.commit().await.unwrap();
            }
            result
        };
        let stored = async |action_id: &str| -> PrincipalAction {
            let mut s = store.session().await.unwrap();
            s.need(&grader, "artifact", action_id).await.unwrap()
        };

        // The only non-control Evaluator operation the verifier accepts.
        let action_id = principal_action_id("artifact", SUBJECT, Role::Evaluator).unwrap();
        record("issue_report", "request-1", SUBJECT, &body())
            .await
            .unwrap();
        let first = held(&store, &action_id, SUBJECT).await;
        record("issue_report", "request-2", SUBJECT, &body())
            .await
            .unwrap();
        // `record` adds no audit row of its own: this one is the repeat's.
        assert_eq!(
            held(&store, &action_id, SUBJECT).await,
            Held {
                audit_rows: first.audit_rows + 1,
                ..first
            }
        );
        let mut changed = body();
        changed["content"] = "second".into();
        record("issue_report", "request-3", SUBJECT, &changed)
            .await
            .unwrap();
        let written = stored(&action_id).await;
        assert_eq!(written.authenticated_request_digest, hash(b"request-3"));
        assert_eq!(
            written.subject_content_digest,
            content_digest(&changed).unwrap()
        );

        let mut damaged = written;
        damaged.peer_uid += 100;
        let mut s = store.session().await.unwrap();
        s.put(&grader, "artifact", &action_id, grader.actor(), &damaged)
            .await
            .unwrap();
        write_content_witness(&mut s, &grader, "artifact", &action_id, &damaged)
            .await
            .unwrap();
        s.commit().await.unwrap();
        let before = held(&store, &action_id, SUBJECT).await;
        assert!(matches!(
            record("issue_report", "request-4", SUBJECT, &changed).await,
            Err(Error::Conflict(_))
        ));
        assert_eq!(held(&store, &action_id, SUBJECT).await, before);
        let mut s = store.session().await.unwrap();
        assert!(
            s.get::<Value>(&grader, "artifact", "request-4")
                .await
                .unwrap()
                .is_none()
        );
        drop(s);

        // Control registration: an older build left a verifiable record under
        // the legacy identity for these exact bytes. Keeping it would leave the
        // control without its own record.
        let control = serde_json::to_value(current_audit_control(0.125)).unwrap();
        let control_subject = "control-subject";
        let legacy_id = principal_action_id("artifact", control_subject, Role::Evaluator).unwrap();
        record("issue_report", "request-5", control_subject, &control)
            .await
            .unwrap();
        let legacy = held(&store, &legacy_id, control_subject).await;
        let control_id = control_principal_action_id("artifact", control_subject).unwrap();
        for request in ["request-6", "request-7"] {
            record("register_control", request, control_subject, &control)
                .await
                .unwrap();
            let action = stored(&control_id).await;
            assert_eq!(action.schema_version, CONTROL_PRINCIPAL_ACTION_SCHEMA);
            assert_eq!(
                action.authenticated_request_digest,
                hash(request.as_bytes())
            );
        }
        assert_eq!(
            held(&store, &legacy_id, control_subject).await.action,
            legacy.action
        );
        store.close().await;
        println!("{DONE}");
    }

    /// The registered host, and a source-bound provider whose record another
    /// build would have written, with the credential that submits it.
    async fn other_build_submission() -> (Fixture, OperatorCredential, RegisteredExternalProviderV3)
    {
        let (f, mut cap) = repeat_command(Role::Admin, "register_provider", 0).await;
        // The host record, witnessed and registered by its Administrator.
        let host = serde_json::to_value(&f.host).unwrap();
        let admin = actor(Role::Admin);
        let grader = actor(Role::Evaluator);
        let mut s = f.store.session().await.unwrap();
        s.put(&admin, "artifact", &f.host.id, admin.actor(), &host)
            .await
            .unwrap();
        write_content_witness(&mut s, &admin, "artifact", &f.host.id, &host)
            .await
            .unwrap();
        let mut action = f.action(Role::Admin, "bootstrap");
        action.id = principal_action_id("artifact", &f.host.id, Role::Admin).unwrap();
        action.subject_id = f.host.id.clone();
        action.subject_content_digest = content_digest(&host).unwrap();
        s.put(&grader, "artifact", &action.id, grader.actor(), &action)
            .await
            .unwrap();
        write_content_witness(&mut s, &grader, "artifact", &action.id, &action)
            .await
            .unwrap();
        for (from, to) in [
            (action.id.as_str(), f.set.id.as_str()),
            (f.host.id.as_str(), action.id.as_str()),
        ] {
            s.put_edge(&grader, "artifact", from, "artifact", to)
                .await
                .unwrap();
        }
        s.commit().await.unwrap();

        let protocol = evo_core::model_protocol::ModelProtocolId::ChatCompletionsNonstreamV1;
        let sampling = evo_core::model_protocol::SamplingProfileId::TemperatureZeroV1;
        let mut provider =
            RegisteredExternalProviderV3::from_configuration(RegisteredExternalProviderV2 {
                id: "provider-a".into(),
                schema_version: PROVIDER_CURRENT_SCHEMA.into(),
                namespace: "n".into(),
                host_registration_id: f.host.id.clone(),
                endpoint: "https://provider.fixture.invalid/v1/chat/completions".into(),
                provider_model: "fixture-model".into(),
                model_digest: hash(b"fixture-model"),
                transport_code_digest: hash(b"fixture-transport"),
                credential_environment_key: "RSIA_UNUSED_PROVIDER_KEY".into(),
                credential_principal: f.host.host_principal.clone(),
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                input_micros_per_million_tokens: 1,
                output_micros_per_million_tokens: 1,
                max_output_tokens: 16,
                authorized_by: "admin".into(),
                service_category: ExternalServiceCategory::Model,
                protocol_id: protocol,
                sampling_profile: sampling,
                sampling_digest: evo_core::model_protocol::sampling_digest_v1(protocol, sampling)
                    .unwrap(),
                request_timeout_seconds: 5,
            })
            .unwrap();
        provider.transport_code_digest = hash(b"another build");
        provider.model_identity_material.transport_code_digest =
            provider.transport_code_digest.clone();
        provider.model_digest =
            evo_core::canonical_fingerprint(&provider.model_identity_material).unwrap();
        cap.request_digest = provider_v3_command_digest(&provider).unwrap();
        (f, cap, provider)
    }

    fn owned_authority(f: &Fixture, cap: &OperatorCredential) -> OwnedPrincipalAuthority {
        use std::os::unix::fs::PermissionsExt;
        let directory = f._dir.path().join("lock");
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        OwnedPrincipalAuthority {
            service: PrincipalAuthorityService {
                host: f.host.clone(),
                principals: f.set.clone(),
                grader: actor(Role::Evaluator),
                observed: cap.authority.clone(),
            },
            store: f.store.clone(),
            _data_lock: crate::data_directory_lock::DataDirectoryLock::acquire(
                &directory.join("db"),
            )
            .unwrap(),
        }
    }

    fn refused_as_other_build<T>(result: Result<T>) {
        assert!(matches!(
            result.map(|_| ()),
            Err(Error::Conflict(reason))
                if reason == "provider was registered by another build; register it again"
        ));
    }

    #[tokio::test]
    async fn registration_refuses_another_builds_record_before_preparing_it() {
        let (f, cap, provider) = other_build_submission().await;
        let owner = owned_authority(&f, &cap);
        let ctx = actor(Role::Admin);
        let mut s = f.store.session().await.unwrap();
        let prepared = OPERATOR_CREDENTIAL
            .scope(cap, owner.prepare_provider_source(&mut s, &ctx, provider))
            .await;
        refused_as_other_build(prepared);
    }

    #[tokio::test]
    async fn a_held_record_of_another_build_is_not_persisted() {
        let (f, cap, provider) = other_build_submission().await;
        let owner = owned_authority(&f, &cap);
        let ctx = actor(Role::Admin);
        let before = f.store.verify_audit(&ctx).await.unwrap();
        let mut s = f.store.session().await.unwrap();
        let held = ProviderSourceInSession {
            owner: &owner,
            session: &mut s,
            ctx: &ctx,
            host_digest: fingerprint(&f.host).unwrap(),
            principals_digest: f.set.binding_digest().unwrap(),
            command_digest: cap.request_digest.clone(),
            record: provider.clone(),
        };
        refused_as_other_build(OPERATOR_CREDENTIAL.scope(cap, held.persist()).await);
        // Commit, so that anything written before the refusal would stay.
        s.commit().await.unwrap();
        assert_eq!(f.store.verify_audit(&ctx).await.unwrap(), before);
        let mut s = f.store.session().await.unwrap();
        assert!(
            s.get::<Value>(&ctx, "artifact", &provider.id)
                .await
                .unwrap()
                .is_none()
        );
    }
}

#[cfg(test)]
mod audit_f01_strategy_authority_tests {
    use super::*;
    #[test]
    fn only_exact_builtin_or_actual_empty_root_inheritance_has_generation_authority() {
        let default = Strategy::default();
        let empty = empty_root_strategy();
        require_builtin_default_strategy(&default).unwrap();
        require_resolved_strategy(&default, &empty).unwrap();
        require_resolved_strategy(&empty, &empty).unwrap();
        assert!(matches!(
            require_resolved_strategy(&empty, &default),
            Err(Error::Forbidden)
        ));
        assert!(matches!(
            require_builtin_default_strategy(&empty),
            Err(Error::Forbidden)
        ));
        for change in 0..4 {
            let mut custom = default.clone();
            match change {
                0 => custom.instruction.push_str(" unapproved generation"),
                1 => custom.max_candidates = 3,
                2 => custom.max_rounds = 3,
                _ => custom.require_counterexample = false,
            }
            assert!(matches!(
                require_builtin_parent_strategy(&custom),
                Err(Error::Forbidden)
            ));
            assert!(matches!(
                require_resolved_strategy(&custom, &default),
                Err(Error::Forbidden)
            ));
            // The actual parent is checked separately before it can supply any
            // new request, even when the requested new output is the default.
        }
    }
}

#[cfg(test)]
mod audit_f06_contract_tests {
    use super::*;
    use evo_core::model_protocol::{ModelProtocolId, SamplingProfileId, project_formal_chat_v1};
    use serde_json::json;
    const LEGACY: &str = r#"{"id":"legacy-provider","schema_version":"rsia.registered_external_provider.v1","namespace":"n","host_registration_id":"host","endpoint":"https://provider.invalid/v1/chat/completions","provider_model":"registered-model","model_digest":"9372c470eeadd5ecd9c3c74c2b3cb633f8e2f2fad799250a0f70d652b6b825e4","transport_code_digest":"ae1eae1d76e5b7c865c4122ce366a08025842566d2d96c75cc13e6353a73db0d","credential_environment_key":"RSIA_TEST_KEY","credential_principal":"97173de4d100b1aec0c74c1c4367961238aa508352383c4cfd5ea1a83a25eae7","currency":"USD","pricing_version":"pricing-v1","input_micros_per_million_tokens":1,"output_micros_per_million_tokens":2,"max_output_tokens":128,"authorized_by":"admin"}"#;
    fn legacy() -> RegisteredExternalProvider {
        serde_json::from_str(LEGACY).unwrap()
    }
    fn current(timeout: u32) -> RegisteredExternalProviderV2 {
        RegisteredExternalProviderV2::from_configuration(
            legacy(),
            ModelProtocolId::ChatCompletionsNonstreamV1,
            SamplingProfileId::TemperatureZeroV1,
            timeout,
        )
        .unwrap()
    }
    #[test]
    fn legacy_sixteen_fields_keep_exact_wire_fingerprint_and_unbound_authority() {
        let p = legacy();
        let wrapped =
            FrozenProviderRegistration::from_record(ProviderRegistrationWire::Legacy(p.clone()));
        assert_eq!(serde_json::to_string(&p).unwrap(), LEGACY);
        assert_eq!(
            fingerprint(&p).unwrap(),
            "0eabf8c9f69f6375ad68816c3a09b68b579f0fe7007ded8acaba701853e2f42c"
        );
        assert_eq!(fingerprint(&wrapped).unwrap(), fingerprint(&p).unwrap());
        assert_eq!(
            serde_json::to_value(&wrapped)
                .unwrap()
                .as_object()
                .unwrap()
                .len(),
            16
        );
        let read: FrozenProviderRegistration = serde_json::from_str(LEGACY).unwrap();
        assert_eq!(serde_json::to_string(&read).unwrap(), LEGACY);
        assert_eq!(read.request_timeout_seconds(), 120);
        assert!(
            matches!(read.sampling_authority().require_new_dispatch(),Err(Error::Conflict(s)) if s=="LegacyUnboundSampling")
        );
    }
    #[test]
    fn current_requires_all_twenty_one_fields_and_exports_only_nineteen_noncredential_fields() {
        let p = current(17);
        let ctx = Context::new("n", "admin", Role::Admin).unwrap();
        p.common_view().validate(&ctx).unwrap();
        let value = serde_json::to_value(&p).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 21);
        for field in [
            "request_timeout_seconds",
            "protocol_id",
            "sampling_profile",
            "sampling_digest",
            "service_category",
        ] {
            let mut missing = value.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<RegisteredExternalProviderV2>(missing).is_err());
        }
        for (field, bad) in [
            ("protocol_id", json!("streaming")),
            ("sampling_profile", json!("temperature_one_v1")),
            ("request_timeout_seconds", json!("17")),
        ] {
            let mut changed = value.clone();
            changed[field] = bad;
            assert!(serde_json::from_value::<RegisteredExternalProviderV2>(changed).is_err());
        }
        let public = p.public_configuration().unwrap();
        assert_eq!(public.as_object().unwrap().len(), 19);
        assert!(public.get("credential_environment_key").is_none());
        assert!(public.get("credential_principal").is_none());
        let mut altered = p.clone();
        altered.sampling_digest = hash(br#"{"temperature":0}"#);
        assert!(altered.validate_public_fields().is_err());
        for n in [0, 121] {
            let mut bad = p.clone();
            bad.request_timeout_seconds = n;
            assert!(bad.validate_public_fields().is_err());
        }
        let mut changed = p.clone();
        changed.request_timeout_seconds = 18;
        assert_ne!(
            fingerprint(&FrozenProviderRegistration::from_record(
                ProviderRegistrationWire::Current(p.clone())
            ))
            .unwrap(),
            fingerprint(&FrozenProviderRegistration::from_record(
                ProviderRegistrationWire::Current(changed)
            ))
            .unwrap()
        );
        let wrapped = FrozenProviderRegistration::from_record(ProviderRegistrationWire::Current(p));
        assert!(
            matches!(wrapped.require_legacy_profile(),Err(Error::Conflict(s)) if s=="current_provider_source_unavailable")
        );
    }
    #[test]
    fn offline_http_request_consumes_the_exact_shared_bytes_and_required_timeout_without_a_client()
    {
        for timeout in [1, 17, 120] {
            let p = current(timeout);
            let projected = project_formal_chat_v1(
                "M",
                &evo_core::contract::RunProjection {
                    bundle_digest: hash(b"bundle"),
                    instructions: vec!["I".into()],
                    tools: vec![],
                },
                "T",
                &p.projection_input(),
            )
            .unwrap();
            let wrapped =
                FrozenProviderRegistration::from_record(ProviderRegistrationWire::Current(p));
            let request = build_registered_chat_http_request(
                &wrapped,
                "dummy-local-only-credential",
                &projected,
            )
            .unwrap();
            assert_eq!(
                request.body().unwrap().as_bytes().unwrap(),
                projected.wire_utf8()
            );
            assert_eq!(
                request.timeout(),
                Some(&std::time::Duration::from_secs(u64::from(timeout)))
            );
            assert_eq!(request.method(), reqwest::Method::POST);
            assert!(request.headers()[reqwest::header::AUTHORIZATION].is_sensitive());
            assert_eq!(
                request.headers()[reqwest::header::CONTENT_TYPE],
                "application/json"
            );
            let body: Value =
                serde_json::from_slice(request.body().unwrap().as_bytes().unwrap()).unwrap();
            assert_eq!(body.as_object().unwrap().len(), 4);
            assert!(body.get("request_timeout_seconds").is_none());
        }
    }
    #[tokio::test]
    async fn current_registration_refuses_source_before_even_opening_a_session_or_writing() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("db")).await.unwrap();
        store.close().await;
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        assert!(
            matches!(FormalRegistry::register_provider_current(&admin,&store,current(17)).await,Err(Error::Conflict(s)) if s=="current_provider_source_unavailable")
        );
        let worker = Context::new("n", "worker", Role::Worker).unwrap();
        assert!(matches!(
            FormalRegistry::register_provider_current(&worker, &store, current(17)).await,
            Err(Error::Forbidden)
        ));
        let mut wrong_actor = current(17);
        wrong_actor.authorized_by = "someone-else".into();
        assert!(matches!(
            FormalRegistry::register_provider_current(&admin, &store, wrong_actor).await,
            Err(Error::Forbidden)
        ));
        let wrong = Context::new("other", "admin", Role::Admin).unwrap();
        assert!(matches!(
            FormalRegistry::register_provider_current(&wrong, &store, current(17)).await,
            Err(Error::Forbidden)
        ));
    }
}

use evo_core::contract::{
    CompilePartsV3, CompilerDependencyContentV1, EmptyRootContentV1,
    FrozenCompilerProfileContentV1, ParentContentV3, ProfileContentProofV3, ResolvedBundleV3,
    compile_bundle_v3, replay_resolved_bundle_v3,
};
pub const CURRENT_BINDING_SCHEMA: &str = "rsia.formal_compiler_input_binding.v3";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentFormalCompilerInputBinding {
    #[serde(deserialize_with = "deserialize_current_binding_schema")]
    pub schema_version: String,
    pub namespace: String,
    pub profile_registration_id: String,
    pub profile_digest: String,
    pub parent_digest: String,
    pub baseline_digest: String,
    pub parent_skill_digest: String,
    pub parent_strategy_digest: String,
    pub search_parent_skill_digest: String,
    pub search_parent_strategy_digest: String,
    pub baseline_skill_digest: String,
    pub baseline_strategy_digest: String,
    pub environment_digest: String,
    pub capabilities_digest: String,
    pub purpose: Purpose,
    pub application_order: Vec<String>,
    pub watermark: Option<(i64, String)>,
    pub live_profile_pointer_digest: Option<String>,
    pub closure: TypedContentClosure,
    pub binding_digest: String,
}

// Current data can be built only after the existing same-Session resolver guards.
#[derive(Debug, Clone)]
enum CurrentParentBody {
    EmptyRoot(EmptyRootAuthorization),
    Bundle {
        release_id: String,
        bundle: ResolvedBundleV3,
    },
}
#[derive(Debug, Clone)]
pub struct CurrentVerifiedCompilerInputs {
    profile: LoadedFrozenCompilerProfile,
    parent: CurrentParentBody,
    search_parent_strategy: Strategy,
    binding: CurrentFormalCompilerInputBinding,
}
fn exact_profile_projection(
    original: &FrozenCompilerProfile,
    projected: &FrozenCompilerProfileContentV1,
) -> Result<()> {
    if serde_json::to_vec(original).map_err(|_| Error::Internal)?
        != serde_json::to_vec(projected).map_err(|_| Error::Internal)?
    {
        return Err(Error::Conflict(
            "full frozen profile projection differs".into(),
        ));
    }
    Ok(())
}
fn exact_root_projection(
    original: &EmptyRootAuthorization,
    projected: &EmptyRootContentV1,
) -> Result<()> {
    if serde_json::to_vec(original).map_err(|_| Error::Internal)?
        != serde_json::to_vec(projected).map_err(|_| Error::Internal)?
    {
        return Err(Error::Conflict("full empty root projection differs".into()));
    }
    Ok(())
}
fn project_frozen_profile(
    original: &FrozenCompilerProfile,
) -> Result<FrozenCompilerProfileContentV1> {
    let projected = FrozenCompilerProfileContentV1 {
        id: original.id.clone(),
        schema_version: original.schema_version.clone(),
        namespace: original.namespace.clone(),
        profile_id: original.profile_id.clone(),
        version: original.version,
        host_registration_id: original.host_registration_id.clone(),
        provider_registration_id: original.provider_registration_id.clone(),
        resource_instrumentation_id: original.resource_instrumentation_id.clone(),
        system_snapshot: original.system_snapshot.clone(),
        capabilities: original.capabilities.clone(),
        environment_digest: original.environment_digest.clone(),
        baseline_skill: original.baseline_skill.clone(),
        baseline_strategy: original.baseline_strategy.clone(),
        dependencies: original
            .dependencies
            .iter()
            .map(|r| CompilerDependencyContentV1 {
                kind: r.kind.clone(),
                id: r.id.clone(),
                schema_version: r.schema_version.clone(),
                content_digest: r.content_digest.clone(),
            })
            .collect(),
        purpose: original.purpose,
        application_order: original.application_order.clone(),
        authorized_by: original.authorized_by.clone(),
    };
    exact_profile_projection(original, &projected)?;
    Ok(projected)
}
pub fn project_complete_frozen_profile(
    original: &FrozenCompilerProfileV2,
) -> Result<evo_core::contract::FrozenCompilerProfileContentV2> {
    let projected = evo_core::contract::FrozenCompilerProfileContentV2 {
        id: original.id.clone(),
        schema_version: original.schema_version.clone(),
        namespace: original.namespace.clone(),
        profile_id: original.profile_id.clone(),
        version: original.version,
        host_registration_id: original.host_registration_id.clone(),
        provider_registration_id: original.provider_registration_id.clone(),
        resource_instrumentation_id: original.resource_instrumentation_id.clone(),
        system_snapshot: original.system_snapshot.clone(),
        capabilities: original.capabilities.clone(),
        environment_digest: original.environment_digest.clone(),
        baseline_skill: original.baseline_skill.clone(),
        baseline_strategy: original.baseline_strategy.clone(),
        dependencies: original
            .dependencies
            .iter()
            .map(|r| CompilerDependencyContentV1 {
                kind: r.kind.clone(),
                id: r.id.clone(),
                schema_version: r.schema_version.clone(),
                content_digest: r.content_digest.clone(),
            })
            .collect(),
        purpose: original.purpose,
        application_order: original.application_order.clone(),
        authorized_by: original.authorized_by.clone(),
    };
    if serde_json::to_vec(original).map_err(|_| Error::Internal)?
        != serde_json::to_vec(&projected).map_err(|_| Error::Internal)?
    {
        return Err(Error::Conflict(
            "full complete frozen profile projection differs".into(),
        ));
    }
    Ok(projected)
}
pub(crate) fn project_empty_root(original: &EmptyRootAuthorization) -> Result<EmptyRootContentV1> {
    let projected = EmptyRootContentV1 {
        id: original.id.clone(),
        schema_version: original.schema_version.clone(),
        namespace: original.namespace.clone(),
        profile_registration_id: original.profile_registration_id.clone(),
        profile_digest: original.profile_digest.clone(),
        host_registration_id: original.host_registration_id.clone(),
        skill: original.skill.clone(),
        strategy: original.strategy.clone(),
        authorized_by: original.authorized_by.clone(),
    };
    exact_root_projection(original, &projected)?;
    Ok(projected)
}
async fn require_complete_profile_adapter(
    s: &mut Session,
    ctx: &Context,
    profile: &LoadedFrozenCompilerProfile,
) -> Result<()> {
    if profile.complete().is_none() {
        return Ok(());
    }
    let host: LoadedRegisteredFormalHost = attested_read(
        s,
        ctx,
        "artifact",
        &profile.host_registration_id,
        Role::Admin,
    )
    .await?;
    host.validate(ctx)?;
    if (host.complete().is_none() && host.serving().is_none())
        || fingerprint(&host.snapshot)? != fingerprint(&profile.system_snapshot)?
        || fingerprint(&host.capabilities)? != fingerprint(&profile.capabilities)?
    {
        return Err(Error::Conflict(
            "complete profile differs from actual adapter host".into(),
        ));
    }
    principal_set(s, ctx, &host).await?;
    Ok(())
}
enum CurrentProfileContent {
    Legacy(ProfileContentProofV3),
    Complete(evo_core::contract::CompleteProfileContentProofV3),
}
impl CurrentProfileContent {
    fn from_original(
        original: &LoadedFrozenCompilerProfile,
        profile: Profile,
        parent: ParentContentV3,
    ) -> Result<Self> {
        match original.original.as_ref() {
            FrozenCompilerProfileOriginal::Legacy(v) => {
                ProfileContentProofV3::from_content(profile, parent, project_frozen_profile(v)?)
                    .map(Self::Legacy)
            }
            FrozenCompilerProfileOriginal::Complete(v) => {
                evo_core::contract::CompleteProfileContentProofV3::from_content(
                    profile,
                    parent,
                    project_complete_frozen_profile(v)?,
                )
                .map(Self::Complete)
            }
        }
    }
    fn compile(
        &self,
        skill_patch: &SkillPatch,
        improver_patch: &ImproverPatch,
        revoked: &BTreeSet<String>,
    ) -> Result<ResolvedBundleV3> {
        match self {
            Self::Legacy(content) => compile_bundle_v3(CompilePartsV3 {
                content,
                skill_patch,
                improver_patch,
                revoked,
            }),
            Self::Complete(content) => evo_core::contract::compile_complete_bundle_v3(
                evo_core::contract::CompleteCompilePartsV3 {
                    content,
                    skill_patch,
                    improver_patch,
                    revoked,
                },
            ),
        }
    }
    fn replay(&self, bundle: &ResolvedBundleV3, revoked: &BTreeSet<String>) -> Result<()> {
        match self {
            Self::Legacy(content) => replay_resolved_bundle_v3(bundle, content, revoked),
            Self::Complete(content) => {
                evo_core::contract::replay_complete_resolved_bundle_v3(bundle, content, revoked)
            }
        }
    }
}
impl CurrentVerifiedCompilerInputs {
    fn parent_values(&self) -> (&SkillSnapshot, &Strategy) {
        match &self.parent {
            CurrentParentBody::EmptyRoot(root) => (&root.skill, &root.strategy),
            CurrentParentBody::Bundle { bundle, .. } => (&bundle.skill, &bundle.improver),
        }
    }
    fn content(&self) -> Result<CurrentProfileContent> {
        let parent = match &self.parent {
            CurrentParentBody::EmptyRoot(root) => {
                ParentContentV3::EmptyRoot(project_empty_root(root)?)
            }
            CurrentParentBody::Bundle { bundle, .. } => {
                let projected = bundle.clone();
                if serde_json::to_vec(bundle).map_err(|_| Error::Internal)?
                    != serde_json::to_vec(&projected).map_err(|_| Error::Internal)?
                {
                    return Err(Error::Conflict(
                        "full parent bundle projection differs".into(),
                    ));
                }
                ParentContentV3::CurrentBundle(projected)
            }
        };
        CurrentProfileContent::from_original(
            &self.profile,
            Profile {
                id: self.profile.profile_id.clone(),
                evolution_enabled: true,
                parent_digest: self.binding.parent_digest.clone(),
                baseline_digest: self.binding.baseline_digest.clone(),
            },
            parent,
        )
    }
    pub fn binding(&self) -> &CurrentFormalCompilerInputBinding {
        &self.binding
    }
    pub fn parent_skill(&self) -> &SkillSnapshot {
        self.parent_values().0
    }
    pub fn request_for_search_parent(&self, search_parent: SkillSnapshot) -> CompilerInputRequest {
        CompilerInputRequest {
            profile: Profile {
                id: self.profile.profile_id.clone(),
                evolution_enabled: true,
                parent_digest: self.binding.parent_digest.clone(),
                baseline_digest: self.binding.baseline_digest.clone(),
            },
            search_parent,
            baseline: self.profile.baseline_skill.clone(),
            search_parent_strategy: self.search_parent_strategy.clone(),
            expected_parent_strategy_digest: Some(self.binding.parent_strategy_digest.clone()),
            baseline_strategy: self.profile.baseline_strategy.clone(),
            capabilities: self.profile.capabilities.clone(),
            environment_digest: self.profile.environment_digest.clone(),
            purpose: self.profile.purpose,
            revoke_watermark: self
                .binding
                .watermark
                .as_ref()
                .map(|w| w.0 as u64)
                .unwrap_or(0),
        }
    }
    pub fn compile(
        &self,
        skill_patch: &SkillPatch,
        improver_patch: &ImproverPatch,
    ) -> Result<ResolvedBundleV3> {
        let content = self.content()?;
        let bundle = content.compile(skill_patch, improver_patch, &BTreeSet::new())?;
        require_resolved_strategy(&bundle.improver, self.parent_values().1)?;
        Ok(bundle)
    }
    pub fn compile_search_edit(
        &self,
        desired: &SkillSnapshot,
        patch: &ImproverPatch,
    ) -> Result<ResolvedBundleV3> {
        let profile = Profile {
            id: self.profile.profile_id.clone(),
            evolution_enabled: true,
            parent_digest: self.binding.parent_digest.clone(),
            baseline_digest: self.binding.baseline_digest.clone(),
        };
        let (strategy, _) = evo_core::contract::compile_improver(
            &profile,
            &self.search_parent_strategy,
            &self.profile.baseline_strategy,
            patch,
        )?;
        self.compile(
            &rebase_skill_patch(self.parent_skill(), desired)?,
            &ImproverPatch {
                instruction: evo_core::contract::PatchOp::Set {
                    value: strategy.instruction,
                },
                max_candidates: evo_core::contract::PatchOp::Set {
                    value: strategy.max_candidates,
                },
                max_rounds: evo_core::contract::PatchOp::Set {
                    value: strategy.max_rounds,
                },
            },
        )
    }
    pub fn replay(&self, bundle: &ResolvedBundleV3) -> Result<()> {
        require_resolved_strategy(&bundle.improver, self.parent_values().1)?;
        let content = self.content()?;
        content.replay(bundle, &BTreeSet::new())
    }
}

pub async fn resolve_current_compiler_inputs(
    s: &mut Session,
    ctx: &Context,
    request: &CompilerInputRequest,
) -> Result<CurrentVerifiedCompilerInputs> {
    Box::pin(resolve_current_compiler_inputs_inner(
        s,
        ctx,
        request,
        &mut BTreeSet::new(),
    ))
    .await
}

pub(crate) async fn resolve_current_compiler_inputs_inner(
    s: &mut Session,
    ctx: &Context,
    request: &CompilerInputRequest,
    visiting: &mut BTreeSet<String>,
) -> Result<CurrentVerifiedCompilerInputs> {
    let key = request.profile.parent_digest.clone();
    if !visiting.insert(key.clone()) {
        return Err(Error::Conflict("cyclic compiler parent lineage".into()));
    }
    let result = crate::boxed(|| async {
        ctx.require(&[Role::Worker, Role::Host, Role::Admin, Role::Evaluator])?;
        // Current labels are content commitments, including all-Set patches.
        // Validate their format before a lookup or a full-original mismatch.
        digest(&request.profile.parent_digest)?;
        digest(&request.profile.baseline_digest)?;
        request.search_parent.validate()?;
        request.baseline.validate()?;
        request.search_parent_strategy.validate()?;
        request.baseline_strategy.validate()?;
        let selection: ProfileSelection = attested_read(
            s,
            ctx,
            "artifact",
            &format!("formal-profile-{}", request.profile.id),
            Role::Admin,
        )
        .await?;
        let profile: LoadedFrozenCompilerProfile = crate::boxed(|| {
            attested_read(s, ctx, "artifact", &selection.registration_id, Role::Admin)
        })
        .await?;
        profile.validate(ctx)?;
        crate::boxed(|| require_complete_profile_adapter(s, ctx, &profile)).await?;
        let watermark = crate::boxed(|| s.watermark(ctx)).await?;
        if watermark.is_none() && request.revoke_watermark != 0 {
            return Err(Error::Conflict("missing source revoke watermark".into()));
        }
        let sequence = watermark
            .as_ref()
            .map(|w| u64::try_from(w.0).map_err(|_| Error::Conflict("unknown watermark".into())))
            .transpose()?
            .unwrap_or(0);
        if selection.schema_version != "rsia.formal_profile_selection.v1"
            || selection.profile_id != request.profile.id
            || selection.registration_digest != fingerprint(&profile)?
            || profile.environment_digest != request.environment_digest
            || profile.purpose != request.purpose
            || request.revoke_watermark != sequence
            || fingerprint(&profile.baseline_skill)? != fingerprint(&request.baseline)?
            || fingerprint(&profile.baseline_strategy)? != fingerprint(&request.baseline_strategy)?
            || fingerprint(&profile.capabilities)? != fingerprint(&request.capabilities)?
            || profile.baseline_digest()? != request.profile.baseline_digest
        {
            return Err(Error::Conflict(
                "full P/B profile/environment/version/capability binding mismatch".into(),
            ));
        }
        let pointer_id = format!("profile-pointer-{}", request.profile.id);
        let live_profile_pointer_digest =
            match crate::boxed(|| s.get::<Value>(ctx, "pointer", &pointer_id)).await? {
                Some(body) => {
                    crate::boxed(|| {
                        require_content_witness(s, ctx, "pointer", &pointer_id, &body, Role::Admin)
                    })
                    .await?;
                    supported_node_schema("pointer", &pointer_id, &body)?;
                    crate::boxed(|| {
                        require_registered_body_authority(s, ctx, "pointer", &pointer_id, &body)
                    })
                    .await?;
                    Some(content_digest(&body)?)
                }
                None => None,
            };
        let authority =
            crate::boxed(|| parent_selection(s, ctx, &request.profile.parent_digest)).await?;
        let (parent_skill, parent_strategy, parent_root, parent_body) = match authority {
            ParentAuthority::EmptyRoot { id } => {
                let root: EmptyRootAuthorization =
                    crate::boxed(|| attested_read(s, ctx, "artifact", &id, Role::Admin)).await?;
                root.validate(ctx, &profile)?;
                if root.digest()? != request.profile.parent_digest {
                    return Err(Error::Conflict("empty root digest mismatch".into()));
                }
                (
                    root.skill.clone(),
                    root.strategy.clone(),
                    ("artifact".into(), id),
                    CurrentParentBody::EmptyRoot(root),
                )
            }
            ParentAuthority::ApprovedRelease { release_id } => {
                let release: crate::release_store::PersistentRelease =
                    crate::boxed(|| attested_read(s, ctx, "release", &release_id, Role::Admin))
                        .await?;
                if !matches!(
                    release.state,
                    crate::release_store::PersistentReleaseState::Approved
                        | crate::release_store::PersistentReleaseState::Canary
                        | crate::release_store::PersistentReleaseState::Active
                        | crate::release_store::PersistentReleaseState::Superseded
                ) {
                    return Err(Error::Forbidden);
                }
                let wire: crate::release_store::ReadCandidate =
                    crate::boxed(|| s.need(ctx, "artifact", &release.candidate_id)).await?;
                let candidate = wire.current()?;
                crate::boxed(|| verify_current_release_principal(s, ctx, &release, candidate))
                    .await?;
                crate::boxed(|| {
                    verify_current_issued_authority(s, ctx, &release.report_id, candidate)
                })
                .await?;
                if release.profile_id != profile.profile_id
                    || release.environment_digest != profile.environment_digest
                    || release.bundle_digest != candidate.bundle.digest
                    || release.report_digest.is_empty()
                    || candidate.bundle.digest != request.profile.parent_digest
                {
                    return Err(Error::Conflict("approved P lineage mismatch".into()));
                }
                let original = crate::boxed(|| {
                    crate::compiler::read_current_parent_bundle_in_session(
                        s,
                        ctx,
                        &candidate.bundle.digest,
                        &candidate.environment_digest,
                        candidate.revoke_watermark,
                        visiting,
                    )
                })
                .await?;
                if serde_json::to_vec(&original.bundle).map_err(|_| Error::Internal)?
                    != serde_json::to_vec(&candidate.bundle).map_err(|_| Error::Internal)?
                {
                    return Err(Error::Conflict("approved P original bundle differs".into()));
                }
                (
                    candidate.bundle.skill.clone(),
                    candidate.bundle.improver.clone(),
                    ("release".into(), release.id.clone()),
                    CurrentParentBody::Bundle {
                        release_id: release.id.clone(),
                        bundle: candidate.bundle.clone(),
                    },
                )
            }
        };
        require_builtin_parent_strategy(&parent_strategy)?;
        require_resolved_strategy(&request.search_parent_strategy, &parent_strategy)?;
        let parent_strategy_digest = fingerprint(&parent_strategy)?;
        if request
            .expected_parent_strategy_digest
            .as_ref()
            .is_some_and(|expected| expected != &parent_strategy_digest)
        {
            return Err(Error::Conflict("P strategy body substitution".into()));
        }
        let mut roots = vec![
            parent_root,
            ("artifact".into(), profile.id.clone()),
            ("artifact".into(), selection.id),
            (
                "formal_parent".into(),
                request.profile.parent_digest.clone(),
            ),
        ];
        // Both original P and B dependencies are resolved before any Reset/Set.
        for dep in parent_skill
            .dependencies
            .iter()
            .chain(&profile.baseline_skill.dependencies)
            .chain(&request.search_parent.dependencies)
        {
            let run = crate::boxed(|| s.get::<Value>(ctx, "run", dep))
                .await?
                .is_some();
            let artifact = crate::boxed(|| s.get::<Value>(ctx, "artifact", dep))
                .await?
                .is_some();
            if run == artifact {
                return Err(Error::Conflict(
                    "missing or ambiguous untyped Skill dependency".into(),
                ));
            }
            roots.push((if run { "run" } else { "artifact" }.into(), dep.clone()));
        }
        let closure = crate::boxed(|| read_typed_closure(s, ctx, &roots)).await?;
        let mut binding = CurrentFormalCompilerInputBinding {
            schema_version: CURRENT_BINDING_SCHEMA.into(),
            namespace: ctx.namespace().into(),
            profile_registration_id: profile.id.clone(),
            profile_digest: fingerprint(&profile)?,
            parent_digest: request.profile.parent_digest.clone(),
            baseline_digest: request.profile.baseline_digest.clone(),
            parent_skill_digest: fingerprint(&parent_skill)?,
            parent_strategy_digest,
            search_parent_skill_digest: fingerprint(&request.search_parent)?,
            search_parent_strategy_digest: fingerprint(&request.search_parent_strategy)?,
            baseline_skill_digest: fingerprint(&profile.baseline_skill)?,
            baseline_strategy_digest: fingerprint(&profile.baseline_strategy)?,
            environment_digest: profile.environment_digest.clone(),
            capabilities_digest: fingerprint(&profile.capabilities)?,
            purpose: request.purpose,
            application_order: profile.application_order.clone(),
            watermark,
            live_profile_pointer_digest,
            closure,
            binding_digest: String::new(),
        };
        binding.binding_digest = fingerprint(&binding)?;
        let verified = CurrentVerifiedCompilerInputs {
            profile,
            parent: parent_body,
            search_parent_strategy: request.search_parent_strategy.clone(),
            binding,
        };
        verified.content()?;
        Ok(verified)
    })
    .await;
    visiting.remove(&key);
    result
}

fn deserialize_current_binding_schema<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<String, D::Error> {
    let value = String::deserialize(d)?;
    if value != CURRENT_BINDING_SCHEMA {
        return Err(serde::de::Error::custom(
            "unsupported Current compiler binding schema",
        ));
    }
    Ok(value)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum ReadCompilerBindingWire {
    Current(CurrentFormalCompilerInputBinding),
    Legacy(FormalCompilerInputBinding),
}
/// Immutable view only; it has no Serialize or authority constructor.
#[derive(Debug, Clone)]
pub struct ReadCompilerBindingView {
    pub schema_version: String,
    pub namespace: String,
    pub profile_registration_id: String,
    pub profile_digest: String,
    pub parent_digest: String,
    pub baseline_digest: String,
    pub parent_skill_digest: String,
    pub parent_strategy_digest: String,
    pub search_parent_skill_digest: String,
    pub search_parent_strategy_digest: String,
    pub baseline_skill_digest: String,
    pub baseline_strategy_digest: String,
    pub environment_digest: String,
    pub capabilities_digest: String,
    pub purpose: Purpose,
    pub application_order: Vec<String>,
    pub watermark: Option<(i64, String)>,
    pub live_profile_pointer_digest: Option<String>,
    pub closure: TypedContentClosure,
    pub binding_digest: String,
}
#[derive(Debug, Clone)]
pub struct ReadCompilerBinding {
    wire: Box<ReadCompilerBindingWire>,
    view: Box<ReadCompilerBindingView>,
}
impl ReadCompilerBinding {
    fn from_wire(wire: ReadCompilerBindingWire) -> Result<Self> {
        let view = match &wire {
            ReadCompilerBindingWire::Current(record) => {
                if record.schema_version != CURRENT_BINDING_SCHEMA {
                    return Err(Error::Invalid(
                        "unsupported current ReadCompilerBinding schema".into(),
                    ));
                }
                ReadCompilerBindingView {
                    schema_version: record.schema_version.clone(),
                    namespace: record.namespace.clone(),
                    profile_registration_id: record.profile_registration_id.clone(),
                    profile_digest: record.profile_digest.clone(),
                    parent_digest: record.parent_digest.clone(),
                    baseline_digest: record.baseline_digest.clone(),
                    parent_skill_digest: record.parent_skill_digest.clone(),
                    parent_strategy_digest: record.parent_strategy_digest.clone(),
                    search_parent_skill_digest: record.search_parent_skill_digest.clone(),
                    search_parent_strategy_digest: record.search_parent_strategy_digest.clone(),
                    baseline_skill_digest: record.baseline_skill_digest.clone(),
                    baseline_strategy_digest: record.baseline_strategy_digest.clone(),
                    environment_digest: record.environment_digest.clone(),
                    capabilities_digest: record.capabilities_digest.clone(),
                    purpose: record.purpose,
                    application_order: record.application_order.clone(),
                    watermark: record.watermark.clone(),
                    live_profile_pointer_digest: record.live_profile_pointer_digest.clone(),
                    closure: record.closure.clone(),
                    binding_digest: record.binding_digest.clone(),
                }
            }
            ReadCompilerBindingWire::Legacy(record) => {
                if record.schema_version != BINDING_SCHEMA {
                    return Err(Error::Invalid(
                        "unsupported legacy ReadCompilerBinding schema".into(),
                    ));
                }
                ReadCompilerBindingView {
                    schema_version: record.schema_version.clone(),
                    namespace: record.namespace.clone(),
                    profile_registration_id: record.profile_registration_id.clone(),
                    profile_digest: record.profile_digest.clone(),
                    parent_digest: record.parent_digest.clone(),
                    baseline_digest: record.baseline_digest.clone(),
                    parent_skill_digest: record.parent_skill_digest.clone(),
                    parent_strategy_digest: record.parent_strategy_digest.clone(),
                    search_parent_skill_digest: record.search_parent_skill_digest.clone(),
                    search_parent_strategy_digest: record.search_parent_strategy_digest.clone(),
                    baseline_skill_digest: record.baseline_skill_digest.clone(),
                    baseline_strategy_digest: record.baseline_strategy_digest.clone(),
                    environment_digest: record.environment_digest.clone(),
                    capabilities_digest: record.capabilities_digest.clone(),
                    purpose: record.purpose,
                    application_order: record.application_order.clone(),
                    watermark: record.watermark.clone(),
                    live_profile_pointer_digest: record.live_profile_pointer_digest.clone(),
                    closure: record.closure.clone(),
                    binding_digest: record.binding_digest.clone(),
                }
            }
        };
        let value = Self {
            wire: Box::new(wire),
            view: Box::new(view),
        };

        Ok(value)
    }
    pub(crate) fn from_current(record: CurrentFormalCompilerInputBinding) -> Result<Self> {
        Self::from_wire(ReadCompilerBindingWire::Current(record))
    }
    pub(crate) fn from_legacy(record: FormalCompilerInputBinding) -> Result<Self> {
        Self::from_wire(ReadCompilerBindingWire::Legacy(record))
    }
    pub(crate) fn is_current(&self) -> bool {
        matches!(self.wire.as_ref(), ReadCompilerBindingWire::Current(_))
    }
    pub(crate) fn current(&self) -> Result<&CurrentFormalCompilerInputBinding> {
        match self.wire.as_ref() {
            ReadCompilerBindingWire::Current(v) => Ok(v),
            ReadCompilerBindingWire::Legacy(_) => Err(Error::Conflict(
                "legacy compiler binding is not Current input".into(),
            )),
        }
    }
    pub(crate) fn legacy(&self) -> Option<&FormalCompilerInputBinding> {
        match self.wire.as_ref() {
            ReadCompilerBindingWire::Legacy(v) => Some(v),
            _ => None,
        }
    }
}
impl std::ops::Deref for ReadCompilerBinding {
    type Target = ReadCompilerBindingView;
    fn deref(&self) -> &Self::Target {
        &self.view
    }
}
impl Serialize for ReadCompilerBinding {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match self.wire.as_ref() {
            ReadCompilerBindingWire::Current(record) => record.serialize(serializer),
            ReadCompilerBindingWire::Legacy(record) => record.serialize(serializer),
        }
    }
}
impl<'de> Deserialize<'de> for ReadCompilerBinding {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let wire = ReadCompilerBindingWire::deserialize(deserializer)?;
        Self::from_wire(wire).map_err(serde::de::Error::custom)
    }
}

impl ReadCompilerBinding {
    pub(crate) fn seal_is_valid(&self) -> Result<bool> {
        match self.wire.as_ref() {
            ReadCompilerBindingWire::Current(original) => {
                let mut value = original.clone();
                let digest = std::mem::take(&mut value.binding_digest);
                Ok(fingerprint(&value)? == digest)
            }
            ReadCompilerBindingWire::Legacy(original) => {
                let mut value = original.clone();
                let digest = std::mem::take(&mut value.binding_digest);
                Ok(fingerprint(&value)? == digest)
            }
        }
    }
}

pub async fn resolve_current_bundle_in_session(
    s: &mut Session,
    ctx: &Context,
    bundle: &ResolvedBundleV3,
    environment_digest: &str,
    watermark: u64,
    purpose: Purpose,
) -> Result<CurrentVerifiedCompilerInputs> {
    let selection: ProfileSelection = attested_read(
        s,
        ctx,
        "artifact",
        &format!("formal-profile-{}", bundle.profile_id),
        Role::Admin,
    )
    .await?;
    let profile: LoadedFrozenCompilerProfile =
        attested_read(s, ctx, "artifact", &selection.registration_id, Role::Admin).await?;
    let authority = parent_selection(s, ctx, &bundle.parent_digest).await?;
    let parent_strategy = match authority {
        ParentAuthority::EmptyRoot { id } => {
            attested_read::<EmptyRootAuthorization>(s, ctx, "artifact", &id, Role::Admin)
                .await?
                .strategy
        }
        ParentAuthority::ApprovedRelease { release_id } => {
            let release: crate::release_store::PersistentRelease =
                attested_read(s, ctx, "release", &release_id, Role::Admin).await?;
            s.need::<crate::release_store::ReadCandidate>(ctx, "artifact", &release.candidate_id)
                .await?
                .current()?
                .bundle
                .improver
                .clone()
        }
    };
    let verified = resolve_current_compiler_inputs(
        s,
        ctx,
        &CompilerInputRequest {
            profile: Profile {
                id: bundle.profile_id.clone(),
                evolution_enabled: true,
                parent_digest: bundle.parent_digest.clone(),
                baseline_digest: bundle.baseline_digest.clone(),
            },
            search_parent: bundle.skill.clone(),
            baseline: profile.baseline_skill.clone(),
            search_parent_strategy: bundle.improver.clone(),
            expected_parent_strategy_digest: Some(fingerprint(&parent_strategy)?),
            baseline_strategy: profile.baseline_strategy.clone(),
            capabilities: profile.capabilities.clone(),
            environment_digest: environment_digest.into(),
            purpose,
            revoke_watermark: watermark,
        },
    )
    .await?;
    verified.replay(bundle)?;
    // Set dependencies are new reads and are checked after replay as well.
    let output_roots = bundle
        .skill
        .dependencies
        .iter()
        .map(|id| {
            let found = verified.binding.closure.nodes.iter().find(|r| &r.id == id);
            found
                .map(|r| (r.kind.clone(), r.id.clone()))
                .ok_or_else(|| Error::Conflict("undeclared output dependency".into()))
        })
        .collect::<Result<Vec<_>>>()?;
    read_typed_closure(s, ctx, &output_roots).await?;
    Ok(verified)
}

#[derive(Debug, Clone)]
pub struct ReadVerifiedView {
    pub profile: LoadedFrozenCompilerProfile,
    pub binding: ReadCompilerBinding,
}
/// An in-Session resolver result, never a caller-deserializable authority.
#[derive(Debug, Clone)]
pub struct ReadVerifiedInputs {
    wire: Box<CurrentVerifiedCompilerInputs>,
    view: Box<ReadVerifiedView>,
}
impl std::ops::Deref for ReadVerifiedInputs {
    type Target = ReadVerifiedView;
    fn deref(&self) -> &Self::Target {
        &self.view
    }
}
impl ReadVerifiedInputs {
    fn from_current(value: CurrentVerifiedCompilerInputs) -> Result<Self> {
        let view = ReadVerifiedView {
            profile: value.profile.clone(),
            binding: ReadCompilerBinding::from_current(value.binding.clone())?,
        };
        Ok(Self {
            wire: Box::new(value),
            view: Box::new(view),
        })
    }
    pub(crate) fn binding(&self) -> &ReadCompilerBinding {
        &self.view.binding
    }
    pub(crate) fn compile(
        &self,
        skill: &SkillPatch,
        improver: &ImproverPatch,
    ) -> Result<crate::compiler::ReadBundle> {
        crate::compiler::ReadBundle::from_current(self.wire.compile(skill, improver)?)
    }
}
pub(crate) async fn resolve_read_bundle_in_session(
    s: &mut Session,
    ctx: &Context,
    bundle: &crate::compiler::ReadBundle,
    environment_digest: &str,
    watermark: u64,
    purpose: Purpose,
) -> Result<ReadVerifiedInputs> {
    if bundle.is_current() {
        ReadVerifiedInputs::from_current(
            resolve_current_bundle_in_session(
                s,
                ctx,
                bundle.current()?,
                environment_digest,
                watermark,
                purpose,
            )
            .await?,
        )
    } else {
        bundle.validate_identity()?;
        Err(Error::Conflict("legacy bundle is not Current input".into()))
    }
}

/// Same-Session admission without DML. The later action writer repeats these
/// checks, but no bundle, candidate, dependency or audit may precede this gate.
pub(crate) async fn preflight_current_candidate_principal(
    s: &mut Session,
    ctx: &Context,
    binding: &CurrentFormalCompilerInputBinding,
    candidate: &crate::release_store::CurrentReleaseCandidateRecord,
) -> Result<()> {
    let profile: LoadedFrozenCompilerProfile = attested_read(
        s,
        ctx,
        "artifact",
        &binding.profile_registration_id,
        Role::Admin,
    )
    .await?;
    let host: LoadedRegisteredFormalHost = attested_read(
        s,
        ctx,
        "artifact",
        &profile.host_registration_id,
        Role::Admin,
    )
    .await?;
    if let Some(serving_host) = host.serving() {
        serving_host.validate(ctx)?;
        let set = principal_set(s, ctx, &host).await?;
        set.validate_serving_host(serving_host)?;
        if ctx.role() != Role::Worker || ctx.actor() != candidate.proposer_actor {
            return Err(Error::Forbidden);
        }
        let serving = &serving_host.serving_principal;
        let authority = Context::new(ctx.namespace(), &serving.actor, Role::Worker)?;
        let observed = process_principal(&authority, &host, &set, Role::Worker)?;
        let expected = fingerprint(candidate)?;
        OPERATOR_CREDENTIAL
            .try_with(|cap| -> Result<()> {
                let principal = set.principal(Role::Worker)?;
                if cap.role != Role::Worker
                    || cap.namespace != ctx.namespace()
                    || cap.actor != ctx.actor()
                    || cap.host_digest != fingerprint(&host)?
                    || cap.principals.binding_digest()? != set.binding_digest()?
                    || cap.operation != "stage"
                    || cap.request_digest != expected
                    || cap.peer.uid() != principal.uid
                    || cap.authority.uid != serving.uid
                    || cap.authority.uid != observed.uid
                    || cap.authority.pid != observed.pid
                    || cap.authority.executable_digest != observed.executable_digest
                {
                    return Err(Error::Forbidden);
                }
                let peer_pid = cap.peer.pid().ok_or(Error::Forbidden)?;
                if peer_pid == 0 || peer_pid == observed.pid {
                    return Err(Error::Forbidden);
                }
                Ok(())
            })
            .map_err(|_| Error::Forbidden)??;
        return Ok(());
    }
    if s.get::<Value>(ctx, "artifact", &format!("formal-principals-{}", host.id))
        .await?
        .is_none()
    {
        return Ok(());
    }
    let set = principal_set(s, ctx, &host).await?;
    if ctx.role() != Role::Worker || ctx.actor() != candidate.proposer_actor {
        return Err(Error::Forbidden);
    }
    let expected = fingerprint(candidate)?;
    OPERATOR_CREDENTIAL
        .try_with(|cap| -> Result<()> {
            let principal = set.principal(Role::Worker)?;
            if cap.role != Role::Worker
                || cap.namespace != ctx.namespace()
                || cap.actor != ctx.actor()
                || cap.host_digest != fingerprint(&host)?
                || cap.principals.binding_digest()? != set.binding_digest()?
                || cap.operation != "stage"
                || cap.request_digest != expected
                || cap.peer.uid() != principal.uid
                || cap.authority.uid != set.grader.uid
            {
                return Err(Error::Forbidden);
            }
            Ok(())
        })
        .map_err(|_| Error::Forbidden)??;
    let grader = Context::new(ctx.namespace(), &set.grader.actor, Role::Evaluator)?;
    process_principal(&grader, &host, &set, Role::Evaluator)?;
    Ok(())
}

pub(crate) async fn bind_current_candidate_principal(
    s: &mut Session,
    ctx: &Context,
    host_id: &str,
    candidate: &crate::release_store::CurrentReleaseCandidateRecord,
) -> Result<()> {
    let host: LoadedRegisteredFormalHost =
        attested_read(s, ctx, "artifact", host_id, Role::Admin).await?;
    // Explicit old ProgramFixture/EmptyRoot diagnostics remain usable. They
    // cannot execute a registered provider or obtain an issued formal report.
    if s.get::<Value>(ctx, "artifact", &format!("formal-principals-{}", host.id))
        .await?
        .is_none()
    {
        return if host.serving().is_some() {
            Err(Error::Forbidden)
        } else {
            Ok(())
        };
    }
    if ctx.role() != Role::Worker || ctx.actor() != candidate.proposer_actor {
        return Err(Error::Forbidden);
    }
    let expected = fingerprint(candidate)?;
    OPERATOR_CREDENTIAL
        .try_with(|cap| {
            if cap.operation == "stage" && cap.request_digest == expected {
                Ok(())
            } else {
                Err(Error::Forbidden)
            }
        })
        .map_err(|_| Error::Forbidden)??;
    record_operator_action(
        s,
        ctx,
        &host,
        "artifact",
        &candidate.id,
        candidate,
        Role::Worker,
    )
    .await
}
pub(crate) async fn bind_current_candidate_principal_from_binding(
    s: &mut Session,
    ctx: &Context,
    binding: &CurrentFormalCompilerInputBinding,
    candidate: &crate::release_store::CurrentReleaseCandidateRecord,
) -> Result<()> {
    let profile: LoadedFrozenCompilerProfile = attested_read(
        s,
        ctx,
        "artifact",
        &binding.profile_registration_id,
        Role::Admin,
    )
    .await?;
    bind_current_candidate_principal(s, ctx, &profile.host_registration_id, candidate).await
}
pub(crate) async fn verify_current_release_principal(
    s: &mut Session,
    ctx: &Context,
    release: &crate::release_store::PersistentRelease,
    candidate: &crate::release_store::CurrentReleaseCandidateRecord,
) -> Result<()> {
    let selection: ProfileSelection = attested_read(
        s,
        ctx,
        "artifact",
        &format!("formal-profile-{}", candidate.profile_id),
        Role::Admin,
    )
    .await?;
    let profile: LoadedFrozenCompilerProfile =
        attested_read(s, ctx, "artifact", &selection.registration_id, Role::Admin).await?;
    let host: LoadedRegisteredFormalHost = attested_read(
        s,
        ctx,
        "artifact",
        &profile.host_registration_id,
        Role::Admin,
    )
    .await?;
    let admin =
        require_principal_action(s, ctx, &host, "release", &release.id, release, Role::Admin)
            .await?;
    let worker = require_principal_action(
        s,
        ctx,
        &host,
        "artifact",
        &candidate.id,
        candidate,
        Role::Worker,
    )
    .await?;
    if admin.actor != release.approved_by
        || worker.actor != candidate.proposer_actor
        || worker.actor != release.proposer_actor
        || admin.uid == worker.uid
        || admin.principal == worker.principal
    {
        return Err(Error::Forbidden);
    }
    Ok(())
}
pub(crate) async fn verify_read_candidate_principals(
    s: &mut Session,
    ctx: &Context,
    host_id: &str,
    candidate: &crate::release_store::ReadCandidate,
    control: &crate::streaming_evaluator::ReadRegisteredEvaluationControl,
) -> Result<RegisteredPrincipalSet> {
    let host: LoadedRegisteredFormalHost =
        attested_read(s, ctx, "artifact", host_id, Role::Admin).await?;
    let set = principal_set(s, ctx, &host).await?;
    let worker = require_principal_action(
        s,
        ctx,
        &host,
        "artifact",
        &candidate.id,
        candidate,
        Role::Worker,
    )
    .await?;
    let grader = require_principal_action(
        s,
        ctx,
        &host,
        "artifact",
        &crate::streaming_evaluator::storage_id("registered_evaluation_control_v41", &control.id)?,
        control,
        Role::Evaluator,
    )
    .await?;
    if candidate.proposer_actor != worker.actor
        || control.proposer_actor != worker.actor
        || control.evaluator_actor != grader.actor
        || control.approver_actor != set.administrator.actor
        || control.executor_actor != set.host.actor
        || control.evidence_scope
            != crate::streaming_evaluator::EvaluationEvidenceScope::RegisteredExternalHost
    {
        return Err(Error::Forbidden);
    }
    Ok(set)
}
pub(crate) async fn verify_read_candidate_principals_from_binding(
    s: &mut Session,
    ctx: &Context,
    binding: &ReadCompilerBinding,
    candidate: &crate::release_store::ReadCandidate,
    control: &crate::streaming_evaluator::ReadRegisteredEvaluationControl,
) -> Result<()> {
    let profile: LoadedFrozenCompilerProfile = attested_read(
        s,
        ctx,
        "artifact",
        &binding.profile_registration_id,
        Role::Admin,
    )
    .await?;
    verify_read_candidate_principals(s, ctx, &profile.host_registration_id, candidate, control)
        .await?;
    Ok(())
}
pub const CURRENT_FORMAL_SCHEMA: &str = "rsia.issued_formal_authority.v3";
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentIssuedFormalAuthority {
    pub id: String,
    pub schema_version: String,
    pub report_id: String,
    pub raw_report_digest: String,
    pub ticket_digest: String,
    pub candidate_id: String,
    pub candidate_bundle_digest: String,
    pub environment_digest: String,
    pub compiler_binding: CurrentFormalCompilerInputBinding,
    pub billing_scope: String,
    pub root_seal_digest: String,
    pub episode_cost_digest: String,
    pub host_registration_id: String,
    pub principal_set_digest: String,
    pub report_principal_action_id: String,
    pub provider_captures: Vec<TypedContentRef>,
    pub grader_captures: Vec<TypedContentRef>,
    pub closure_roots: Vec<(String, String)>,
    pub closure: TypedContentClosure,
    pub watermark: Option<(i64, String)>,
    pub issued_by: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum ReadIssuedAuthorityWire {
    Current(CurrentIssuedFormalAuthority),
    Legacy(IssuedFormalAuthority),
}
/// Immutable view only; it has no Serialize or authority constructor.
#[derive(Debug, Clone)]
pub struct ReadIssuedAuthorityView {
    pub id: String,
    pub schema_version: String,
    pub report_id: String,
    pub raw_report_digest: String,
    pub ticket_digest: String,
    pub candidate_id: String,
    pub candidate_bundle_digest: String,
    pub environment_digest: String,
    pub compiler_binding: ReadCompilerBinding,
    pub billing_scope: String,
    pub root_seal_digest: String,
    pub episode_cost_digest: String,
    pub host_registration_id: String,
    pub principal_set_digest: String,
    pub report_principal_action_id: String,
    pub provider_captures: Vec<TypedContentRef>,
    pub grader_captures: Vec<TypedContentRef>,
    pub closure_roots: Vec<(String, String)>,
    pub closure: TypedContentClosure,
    pub watermark: Option<(i64, String)>,
    pub issued_by: String,
}
#[derive(Debug, Clone)]
pub struct ReadIssuedAuthority {
    wire: Box<ReadIssuedAuthorityWire>,
    view: Box<ReadIssuedAuthorityView>,
}
impl ReadIssuedAuthority {
    fn from_wire(wire: ReadIssuedAuthorityWire) -> Result<Self> {
        let view = match &wire {
            ReadIssuedAuthorityWire::Current(record) => {
                if record.schema_version != CURRENT_FORMAL_SCHEMA {
                    return Err(Error::Invalid(
                        "unsupported current ReadIssuedAuthority schema".into(),
                    ));
                }
                ReadIssuedAuthorityView {
                    id: record.id.clone(),
                    schema_version: record.schema_version.clone(),
                    report_id: record.report_id.clone(),
                    raw_report_digest: record.raw_report_digest.clone(),
                    ticket_digest: record.ticket_digest.clone(),
                    candidate_id: record.candidate_id.clone(),
                    candidate_bundle_digest: record.candidate_bundle_digest.clone(),
                    environment_digest: record.environment_digest.clone(),
                    compiler_binding: ReadCompilerBinding::from_current(
                        record.compiler_binding.clone(),
                    )?,
                    billing_scope: record.billing_scope.clone(),
                    root_seal_digest: record.root_seal_digest.clone(),
                    episode_cost_digest: record.episode_cost_digest.clone(),
                    host_registration_id: record.host_registration_id.clone(),
                    principal_set_digest: record.principal_set_digest.clone(),
                    report_principal_action_id: record.report_principal_action_id.clone(),
                    provider_captures: record.provider_captures.clone(),
                    grader_captures: record.grader_captures.clone(),
                    closure_roots: record.closure_roots.clone(),
                    closure: record.closure.clone(),
                    watermark: record.watermark.clone(),
                    issued_by: record.issued_by.clone(),
                }
            }
            ReadIssuedAuthorityWire::Legacy(record) => {
                if record.schema_version != FORMAL_SCHEMA {
                    return Err(Error::Invalid(
                        "unsupported legacy ReadIssuedAuthority schema".into(),
                    ));
                }
                ReadIssuedAuthorityView {
                    id: record.id.clone(),
                    schema_version: record.schema_version.clone(),
                    report_id: record.report_id.clone(),
                    raw_report_digest: record.raw_report_digest.clone(),
                    ticket_digest: record.ticket_digest.clone(),
                    candidate_id: record.candidate_id.clone(),
                    candidate_bundle_digest: record.candidate_bundle_digest.clone(),
                    environment_digest: record.environment_digest.clone(),
                    compiler_binding: ReadCompilerBinding::from_legacy(
                        record.compiler_binding.clone(),
                    )?,
                    billing_scope: record.billing_scope.clone(),
                    root_seal_digest: record.root_seal_digest.clone(),
                    episode_cost_digest: record.episode_cost_digest.clone(),
                    host_registration_id: record.host_registration_id.clone(),
                    principal_set_digest: record.principal_set_digest.clone(),
                    report_principal_action_id: record.report_principal_action_id.clone(),
                    provider_captures: record.provider_captures.clone(),
                    grader_captures: record.grader_captures.clone(),
                    closure_roots: record.closure_roots.clone(),
                    closure: record.closure.clone(),
                    watermark: record.watermark.clone(),
                    issued_by: record.issued_by.clone(),
                }
            }
        };
        let value = Self {
            wire: Box::new(wire),
            view: Box::new(view),
        };

        Ok(value)
    }
    pub(crate) fn from_current(record: CurrentIssuedFormalAuthority) -> Result<Self> {
        Self::from_wire(ReadIssuedAuthorityWire::Current(record))
    }
    pub(crate) fn from_legacy(record: IssuedFormalAuthority) -> Result<Self> {
        Self::from_wire(ReadIssuedAuthorityWire::Legacy(record))
    }
    pub(crate) fn is_current(&self) -> bool {
        matches!(self.wire.as_ref(), ReadIssuedAuthorityWire::Current(_))
    }
}
impl std::ops::Deref for ReadIssuedAuthority {
    type Target = ReadIssuedAuthorityView;
    fn deref(&self) -> &Self::Target {
        &self.view
    }
}
impl Serialize for ReadIssuedAuthority {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match self.wire.as_ref() {
            ReadIssuedAuthorityWire::Current(record) => record.serialize(serializer),
            ReadIssuedAuthorityWire::Legacy(record) => record.serialize(serializer),
        }
    }
}
impl<'de> Deserialize<'de> for ReadIssuedAuthority {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let wire = ReadIssuedAuthorityWire::deserialize(deserializer)?;
        Self::from_wire(wire).map_err(serde::de::Error::custom)
    }
}

impl ReadIssuedAuthority {
    fn from_parts(view: ReadIssuedAuthorityView) -> Result<Self> {
        if view.schema_version
            != if view.compiler_binding.is_current() {
                CURRENT_FORMAL_SCHEMA
            } else {
                FORMAL_SCHEMA
            }
        {
            return Err(Error::Conflict(
                "issued authority version differs from compiler binding".into(),
            ));
        }
        match view.compiler_binding.wire.as_ref() {
            ReadCompilerBindingWire::Current(binding) => {
                Self::from_current(CurrentIssuedFormalAuthority {
                    id: view.id.clone(),
                    schema_version: CURRENT_FORMAL_SCHEMA.into(),
                    report_id: view.report_id.clone(),
                    raw_report_digest: view.raw_report_digest.clone(),
                    ticket_digest: view.ticket_digest.clone(),
                    candidate_id: view.candidate_id.clone(),
                    candidate_bundle_digest: view.candidate_bundle_digest.clone(),
                    environment_digest: view.environment_digest.clone(),
                    compiler_binding: binding.clone(),
                    billing_scope: view.billing_scope.clone(),
                    root_seal_digest: view.root_seal_digest.clone(),
                    episode_cost_digest: view.episode_cost_digest.clone(),
                    host_registration_id: view.host_registration_id.clone(),
                    principal_set_digest: view.principal_set_digest.clone(),
                    report_principal_action_id: view.report_principal_action_id.clone(),
                    provider_captures: view.provider_captures.clone(),
                    grader_captures: view.grader_captures.clone(),
                    closure_roots: view.closure_roots.clone(),
                    closure: view.closure.clone(),
                    watermark: view.watermark.clone(),
                    issued_by: view.issued_by.clone(),
                })
            }
            ReadCompilerBindingWire::Legacy(binding) => Self::from_legacy(IssuedFormalAuthority {
                id: view.id.clone(),
                schema_version: FORMAL_SCHEMA.into(),
                report_id: view.report_id.clone(),
                raw_report_digest: view.raw_report_digest.clone(),
                ticket_digest: view.ticket_digest.clone(),
                candidate_id: view.candidate_id.clone(),
                candidate_bundle_digest: view.candidate_bundle_digest.clone(),
                environment_digest: view.environment_digest.clone(),
                compiler_binding: binding.clone(),
                billing_scope: view.billing_scope.clone(),
                root_seal_digest: view.root_seal_digest.clone(),
                episode_cost_digest: view.episode_cost_digest.clone(),
                host_registration_id: view.host_registration_id.clone(),
                principal_set_digest: view.principal_set_digest.clone(),
                report_principal_action_id: view.report_principal_action_id.clone(),
                provider_captures: view.provider_captures.clone(),
                grader_captures: view.grader_captures.clone(),
                closure_roots: view.closure_roots.clone(),
                closure: view.closure.clone(),
                watermark: view.watermark.clone(),
                issued_by: view.issued_by.clone(),
            }),
        }
    }
}

pub async fn verify_read_issued_authority(
    s: &mut Session,
    ctx: &Context,
    report_id: &str,
    candidate: &crate::release_store::ReadCandidate,
) -> Result<ReadIssuedAuthority> {
    let record: ReadIssuedAuthority = attested_read(
        s,
        ctx,
        "artifact",
        &format!("formal-authority-{report_id}"),
        Role::Evaluator,
    )
    .await?;
    if record.is_current() != candidate.is_current()
        || record.report_id != report_id
        || record.candidate_id != candidate.id
        || record.candidate_bundle_digest != candidate.bundle_digest
        || record.environment_digest != candidate.environment_digest
        || record.watermark != s.watermark(ctx).await?
        || record.provider_captures.is_empty()
        || record.grader_captures.is_empty()
    {
        return Err(Error::Conflict(
            "unknown/stale formal authority; quarantine".into(),
        ));
    }
    verify_typed_closure(s, ctx, &record.closure_roots, &record.closure).await?;
    let formal: crate::streaming_evaluator::ReadFormalEvaluation =
        crate::streaming_evaluator::need_record(s, ctx, "formal_evaluation_v2", report_id).await?;
    let ticket: crate::streaming_evaluator::ReadEvaluationTicket =
        crate::streaming_evaluator::need_record(s, ctx, "evaluation_ticket_v2", report_id).await?;
    formal.validate_against(&ticket)?;
    if record.raw_report_digest != fingerprint(&formal)?
        || record.ticket_digest != fingerprint(&ticket)?
    {
        return Err(Error::Conflict("issued report/ticket bytes differ".into()));
    }
    let seal = s
        .sealed_root_budget_evidence(ctx, &record.billing_scope)
        .await?
        .ok_or(Error::NotFound)?;
    if !seal.monetary_complete || fingerprint(&seal)? != record.root_seal_digest {
        return Err(Error::Conflict("root cost seal stale".into()));
    }
    let cost: EpisodeCostRecord = attested_read(
        s,
        ctx,
        "artifact",
        &format!("formal-cost-{report_id}"),
        Role::Host,
    )
    .await?;
    cost.measurements.validate_complete()?;
    if fingerprint(&cost)? != record.episode_cost_digest {
        return Err(Error::Conflict("episode cost changed".into()));
    }
    let control: crate::streaming_evaluator::ReadRegisteredEvaluationControl =
        crate::streaming_evaluator::need_record(
            s,
            ctx,
            "registered_evaluation_control_v41",
            &ticket.registration_id,
        )
        .await?;
    let profile: LoadedFrozenCompilerProfile = attested_read(
        s,
        ctx,
        "artifact",
        &record.compiler_binding.profile_registration_id,
        Role::Admin,
    )
    .await?;
    let selection: ProfileSelection = attested_read(
        s,
        ctx,
        "artifact",
        &format!("formal-profile-{}", profile.profile_id),
        Role::Admin,
    )
    .await?;
    let host: LoadedRegisteredFormalHost = attested_read(
        s,
        ctx,
        "artifact",
        &record.host_registration_id,
        Role::Admin,
    )
    .await?;
    let set = verify_read_candidate_principals(s, ctx, &host.id, candidate, &control).await?;
    let report_storage_id =
        crate::streaming_evaluator::storage_id("formal_evaluation_v2", report_id)?;
    require_principal_action(
        s,
        ctx,
        &host,
        "artifact",
        &report_storage_id,
        &formal,
        Role::Evaluator,
    )
    .await?;
    if record.principal_set_digest != set.binding_digest()?
        || record.report_principal_action_id
            != principal_action_id("artifact", &report_storage_id, Role::Evaluator)?
    {
        return Err(Error::Forbidden);
    }
    if selection.registration_id != profile.id
        || fingerprint(&profile)? != record.compiler_binding.profile_digest
        || profile.host_registration_id != host.id
        || cost.profile_registration_id != profile.id
        || cost.ticket_id != ticket.id
        || record.billing_scope != control.billing_scope
    {
        return Err(Error::Forbidden);
    }
    verify_refs(s, ctx, &cost.measurement_sources).await?;
    validate_episode_meter_sources(
        s,
        ctx,
        &profile,
        &host,
        &ticket,
        &control,
        &seal,
        &cost.measurements,
        &cost.measurement_sources,
    )
    .await?;
    for r in &record.provider_captures {
        let capture: FormalProviderCaptureRecord =
            attested_read(s, ctx, &r.kind, &r.id, Role::Host).await?;
        verify_provider_registration(s, ctx, &capture, &host).await?;
    }
    let binding = &record.compiler_binding;
    if !binding.seal_is_valid()?
        || binding.parent_digest != candidate.parent_digest
        || binding.baseline_digest != candidate.bundle.baseline_digest
    {
        return Err(Error::Conflict("compiler input seal mismatch".into()));
    }
    verify_refs(s, ctx, &record.provider_captures).await?;
    verify_refs(s, ctx, &record.grader_captures).await?;
    Ok(record)
}
async fn verify_current_issued_authority(
    s: &mut Session,
    ctx: &Context,
    report: &str,
    candidate: &crate::release_store::CurrentReleaseCandidateRecord,
) -> Result<()> {
    let candidate = crate::release_store::ReadCandidate::from_current(candidate.clone())?;
    // The derived report's logical ID is never an old ticket/issuer ID.
    // The boxed read composition preserves the existing recursive parent
    // traversal boundary; its derived authority verifier calls only the
    // original raw/issuer verifier, never this dispatcher.
    Box::pin(
        crate::streaming_evaluator::verify_current_report_authority_in_session(
            s, ctx, report, &candidate,
        ),
    )
    .await
}

/// Read-only composition, not a signed/serializable authority record. The
/// actual old issuer/raw/ticket pins remain unchanged inside `source`.
pub(crate) struct VerifiedDerivedFormalAuthority {
    source: ReadIssuedAuthority,
    report_id: String,
    raw_report_digest: String,
}
impl VerifiedDerivedFormalAuthority {
    pub(crate) fn source(&self) -> &ReadIssuedAuthority {
        &self.source
    }
    pub(crate) fn report_id(&self) -> &str {
        &self.report_id
    }
    pub(crate) fn raw_report_digest(&self) -> &str {
        &self.raw_report_digest
    }
}

pub(crate) async fn verify_derived_formal_authority(
    s: &mut Session,
    ctx: &Context,
    input: &crate::streaming_evaluator::VerifiedDerivedFormalInput,
    candidate: &crate::release_store::ReadCandidate,
) -> Result<VerifiedDerivedFormalAuthority> {
    // `input` can only be obtained from the actual derived row's complete
    // semantic/snapshot/owner/content-witness/exact-edge verifier. Re-run the
    // original issuer verifier in this same Session: full typed closure,
    // raw+ticket digests, principal actions, cost seal and provider sources.
    let source =
        verify_original_formal_authority_for_derived(s, ctx, input.source_report_id(), candidate)
            .await?;
    let view = input.source_view();
    // The issuer's raw pin is compared with the typed digest of the same
    // complete original report read whose canonical digest is the derived
    // source_report_ref; no inner result is unwrapped and re-serialized.
    if source.report_id != input.source_report_id()
        || source.report_id != view.report_id
        || source.report_id != view.ticket_id
        || source.ticket_digest != view.ticket_digest
        || source.raw_report_digest != input.source_raw_report_digest()
        || source.candidate_id != view.candidate_digest
        || source.candidate_bundle_digest != view.candidate_bundle_digest
        || source.environment_digest != view.environment_digest
    {
        return Err(Error::Conflict("issued report/ticket bytes differ".into()));
    }
    Ok(VerifiedDerivedFormalAuthority {
        source,
        report_id: input.report_id().into(),
        raw_report_digest: input.raw_report_digest()?,
    })
}

/// Additional source identity/edge binding used only by explicit derived
/// judgments, before their first DML. Original historical reader behavior and
/// its full issuer/raw/ticket verifier remain unchanged.
pub(crate) async fn verify_original_formal_authority_for_derived(
    s: &mut Session,
    ctx: &Context,
    report_id: &str,
    candidate: &crate::release_store::ReadCandidate,
) -> Result<ReadIssuedAuthority> {
    let source = verify_read_issued_authority(s, ctx, report_id, candidate).await?;
    let ticket: crate::streaming_evaluator::ReadEvaluationTicket =
        crate::streaming_evaluator::need_record(s, ctx, "evaluation_ticket_v2", report_id).await?;
    let issuer_id = format!("formal-authority-{report_id}");
    let row = s
        .object_row(ctx, "artifact", &issuer_id)
        .await?
        .ok_or(Error::NotFound)?;
    if row.owner != ticket.evaluator_actor || source.issued_by != ticket.evaluator_actor {
        return Err(Error::Forbidden);
    }
    if source.id != issuer_id {
        return Err(Error::Conflict("issued report/ticket bytes differ".into()));
    }
    crate::streaming_evaluator::require_exact_fact_edges(
        s,
        ctx,
        &issuer_id,
        source
            .closure
            .nodes
            .iter()
            .map(|node| (node.kind.clone(), node.id.clone()))
            .collect(),
    )
    .await?;
    Ok(source)
}

/// Mandatory original bodies in authenticated_bundle.v2; data alone is no authority.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "authority", rename_all = "snake_case", deny_unknown_fields)]
pub enum CurrentParentMaterial {
    EmptyRoot {
        root: EmptyRootAuthorization,
    },
    ApprovedRelease {
        release_id: String,
        bundle: ResolvedBundleV3,
    },
}
impl CurrentVerifiedCompilerInputs {
    pub(crate) fn original_material(&self) -> (LoadedFrozenCompilerProfile, CurrentParentMaterial) {
        let parent = match &self.parent {
            CurrentParentBody::EmptyRoot(root) => {
                CurrentParentMaterial::EmptyRoot { root: root.clone() }
            }
            CurrentParentBody::Bundle { release_id, bundle } => {
                CurrentParentMaterial::ApprovedRelease {
                    release_id: release_id.clone(),
                    bundle: bundle.clone(),
                }
            }
        };
        (self.profile.clone(), parent)
    }
}
pub(crate) async fn replay_current_record_material(
    s: &mut Session,
    ctx: &Context,
    record: &crate::compiler::LoadedAuthenticatedBundleRecord,
    visiting: &mut BTreeSet<String>,
) -> Result<()> {
    let baseline: LoadedFrozenCompilerProfile = attested_read(
        s,
        ctx,
        "artifact",
        &record.original_baseline.id,
        Role::Admin,
    )
    .await?;
    baseline.validate(ctx)?;
    if serde_json::to_vec(&baseline).map_err(|_| Error::Internal)?
        != serde_json::to_vec(&record.original_baseline).map_err(|_| Error::Internal)?
    {
        return Err(Error::Conflict(if record.v3().is_some() {
            "full frozen profile original differs".into()
        } else {
            "full frozen profile projection differs".into()
        }));
    }
    let parent = match &record.original_parent {
        CurrentParentMaterial::EmptyRoot { root: stored } => {
            let original: EmptyRootAuthorization =
                attested_read(s, ctx, "artifact", &stored.id, Role::Admin).await?;
            original.validate(ctx, &baseline)?;
            exact_root_projection(&original, &project_empty_root(stored)?)?;
            match parent_selection(s, ctx, &record.bundle.parent_digest).await? {
                ParentAuthority::EmptyRoot { id } if id == original.id => {}
                _ => return Err(Error::Forbidden),
            }
            ParentContentV3::EmptyRoot(project_empty_root(&original)?)
        }
        CurrentParentMaterial::ApprovedRelease {
            release_id,
            bundle: stored,
        } => {
            match parent_selection(s, ctx, &record.bundle.parent_digest).await? {
                ParentAuthority::ApprovedRelease { release_id: id } if id == *release_id => {}
                _ => return Err(Error::Forbidden),
            }
            let release: crate::release_store::PersistentRelease =
                attested_read(s, ctx, "release", release_id, Role::Admin).await?;
            if !matches!(
                release.state,
                crate::release_store::PersistentReleaseState::Approved
                    | crate::release_store::PersistentReleaseState::Canary
                    | crate::release_store::PersistentReleaseState::Active
                    | crate::release_store::PersistentReleaseState::Superseded
            ) {
                return Err(Error::Forbidden);
            }
            let wire: crate::release_store::ReadCandidate =
                s.need(ctx, "artifact", &release.candidate_id).await?;
            let candidate = wire.current()?;
            verify_current_release_principal(s, ctx, &release, candidate).await?;
            verify_current_issued_authority(s, ctx, &release.report_id, candidate).await?;
            if release.bundle_digest != stored.digest
                || release.profile_id != baseline.profile_id
                || release.environment_digest != baseline.environment_digest
                || serde_json::to_vec(&candidate.bundle).map_err(|_| Error::Internal)?
                    != serde_json::to_vec(stored).map_err(|_| Error::Internal)?
            {
                return Err(Error::Conflict(
                    "authenticated parent original differs".into(),
                ));
            }
            let parent = Box::pin(crate::compiler::read_current_parent_bundle_in_session(
                s,
                ctx,
                &stored.digest,
                &release.environment_digest,
                candidate.revoke_watermark,
                visiting,
            ))
            .await?;
            if serde_json::to_vec(&parent.bundle).map_err(|_| Error::Internal)?
                != serde_json::to_vec(stored).map_err(|_| Error::Internal)?
            {
                return Err(Error::Conflict(
                    "authenticated parent material differs".into(),
                ));
            }
            ParentContentV3::CurrentBundle(stored.clone())
        }
    };
    let parent_skill = match &parent {
        ParentContentV3::EmptyRoot(root) => &root.skill,
        ParentContentV3::CurrentBundle(bundle) => &bundle.skill,
    };
    let parent_strategy = match &parent {
        ParentContentV3::EmptyRoot(root) => &root.strategy,
        ParentContentV3::CurrentBundle(bundle) => &bundle.improver,
    };
    require_builtin_parent_strategy(parent_strategy)?;
    require_resolved_strategy(&record.bundle.improver, parent_strategy)?;
    let expected_parent_strategy = fingerprint(parent_strategy)?;
    let seal = ReadCompilerBinding::from_current(record.binding.clone())?;
    let sequence = seal
        .watermark
        .as_ref()
        .map(|v| u64::try_from(v.0))
        .transpose()
        .map_err(|_| Error::Conflict("unknown watermark".into()))?
        .unwrap_or(0);
    if !seal.seal_is_valid()?
        || seal.namespace != ctx.namespace()
        || !record.input.profile.evolution_enabled
        || record.input.expected_parent_strategy_digest.as_deref()
            != Some(expected_parent_strategy.as_str())
        || seal.search_parent_skill_digest != fingerprint(&record.input.search_parent)?
        || seal.search_parent_strategy_digest != fingerprint(&record.input.search_parent_strategy)?
        || seal.profile_registration_id != baseline.id
        || seal.profile_digest != fingerprint(&baseline)?
        || seal.parent_digest != record.bundle.parent_digest
        || seal.baseline_digest != record.bundle.baseline_digest
        || seal.parent_skill_digest != fingerprint(parent_skill)?
        || seal.parent_strategy_digest != fingerprint(parent_strategy)?
        || seal.baseline_skill_digest != fingerprint(&baseline.baseline_skill)?
        || seal.baseline_strategy_digest != fingerprint(&baseline.baseline_strategy)?
        || seal.capabilities_digest != fingerprint(&baseline.capabilities)?
        || seal.environment_digest != baseline.environment_digest
        || seal.purpose != baseline.purpose
        || seal.application_order != baseline.application_order
        || record.input.environment_digest != baseline.environment_digest
        || record.input.purpose != baseline.purpose
        || record.input.revoke_watermark != sequence
        || fingerprint(&record.input.baseline)? != fingerprint(&baseline.baseline_skill)?
        || fingerprint(&record.input.baseline_strategy)?
            != fingerprint(&baseline.baseline_strategy)?
        || fingerprint(&record.input.capabilities)? != fingerprint(&baseline.capabilities)?
        || fingerprint(&record.input.search_parent)? != fingerprint(&record.bundle.skill)?
        || fingerprint(&record.input.search_parent_strategy)?
            != fingerprint(&record.bundle.improver)?
    {
        return Err(Error::Conflict(
            "authenticated original P/B/input seal differs".into(),
        ));
    }
    let proof =
        CurrentProfileContent::from_original(&baseline, record.input.profile.clone(), parent)?;
    proof.replay(&record.bundle, &BTreeSet::new())?;
    // Liveness of these original immutable dependencies is current. Historical
    // profile-selection/pointer/watermark observations are not rewritten as new input.
    let roots = baseline
        .dependencies
        .iter()
        .map(|d| (d.kind.clone(), d.id.clone()))
        .collect::<Vec<_>>();
    read_typed_closure(s, ctx, &roots).await?;
    Ok(())
}

/// Callable Session controls for a future qualified fixture. These definitions
/// are not #[test] entries and their existence is not an executed control.
#[cfg(test)]
#[allow(dead_code)] // Callable controls require a future qualified fixture; no automatic pass.
pub(crate) mod current_bridge_session_controls {
    use super::*;

    pub(crate) async fn h1_empty_root_compile_persist_reload(
        store: &Store,
        ctx: &Context,
        request: &CompilerInputRequest,
    ) -> Result<()> {
        let mut s = store.session().await?;
        let original = resolve_current_compiler_inputs(&mut s, ctx, request).await?;
        assert!(matches!(&original.parent, CurrentParentBody::EmptyRoot(_)));
        let bundle = crate::compiler::compile_current_in_session(
            &mut s,
            ctx,
            request,
            &SkillPatch::default(),
            &ImproverPatch::default(),
        )
        .await?;
        assert_eq!(bundle.schema_version, evo_core::contract::BUNDLE_SCHEMA_V3);
        assert_eq!(bundle.baseline_digest, fingerprint(&original.profile)?);
        s.commit().await?;
        let mut s = store.session().await?;
        let reloaded = crate::compiler::verify_current_bundle_in_session(
            &mut s,
            ctx,
            &bundle.digest,
            &request.environment_digest,
            request.revoke_watermark,
        )
        .await?;
        assert_eq!(
            serde_json::to_vec(&reloaded.bundle).unwrap(),
            serde_json::to_vec(&bundle).unwrap()
        );
        exact_profile_projection(
            reloaded.original_baseline.legacy().ok_or(Error::Internal)?,
            &project_frozen_profile(original.profile.legacy().ok_or(Error::Internal)?)?,
        )?;
        s.commit().await
    }

    pub(crate) async fn h2_real_approved_parent_keeps_complete_originals(
        store: &Store,
        ctx: &Context,
        request: &CompilerInputRequest,
        expected_candidate_id: &str,
    ) -> Result<()> {
        let mut s = store.session().await?;
        let original = resolve_current_compiler_inputs(&mut s, ctx, request).await?;
        // Resolver already required actual Admin release, Worker action,
        // issued Evaluator report, full closure and all unchanged live guards.
        let CurrentParentBody::Bundle {
            release_id,
            bundle: parent,
        } = &original.parent
        else {
            panic!("H2 requires the independently qualified approved-P fixture");
        };
        let release: crate::release_store::PersistentRelease =
            attested_read(&mut s, ctx, "release", release_id, Role::Admin).await?;
        assert_eq!(release.candidate_id, expected_candidate_id);
        let candidate: crate::release_store::CurrentReleaseCandidateRecord =
            s.need(ctx, "artifact", expected_candidate_id).await?;
        assert_eq!(
            serde_json::to_vec(parent).unwrap(),
            serde_json::to_vec(&candidate.bundle).unwrap()
        );
        let bundle = crate::compiler::compile_current_in_session(
            &mut s,
            ctx,
            request,
            &SkillPatch::default(),
            &ImproverPatch::default(),
        )
        .await?;
        let original_baseline = serde_json::to_vec(&original.profile).unwrap();
        let original_parent = serde_json::to_vec(parent).unwrap();
        s.commit().await?;
        let mut s = store.session().await?;
        let reloaded = crate::compiler::verify_current_bundle_in_session(
            &mut s,
            ctx,
            &bundle.digest,
            &request.environment_digest,
            request.revoke_watermark,
        )
        .await?;
        assert_eq!(
            serde_json::to_vec(&reloaded.original_baseline).unwrap(),
            original_baseline
        );
        let CurrentParentMaterial::ApprovedRelease {
            release_id: restored_id,
            bundle: restored,
        } = &reloaded.original_parent
        else {
            panic!("approved-P material was truncated")
        };
        assert_eq!(restored_id, release_id);
        assert_eq!(serde_json::to_vec(restored).unwrap(), original_parent);
        s.commit().await
    }

    pub(crate) async fn n1_authenticated_instrumentation_some_cannot_project_none(
        s: &mut Session,
        ctx: &Context,
        request: &CompilerInputRequest,
    ) -> Result<()> {
        let original = resolve_current_compiler_inputs(s, ctx, request).await?;
        assert!(
            original.profile.resource_instrumentation_id.is_some(),
            "N1 fixture must actually register the instrumented visibility source"
        );
        original.compile(&SkillPatch::default(), &ImproverPatch::default())?;
        let bytes = serde_json::to_vec(&original.profile).unwrap();
        let mut projected =
            project_frozen_profile(original.profile.legacy().ok_or(Error::Internal)?)?;
        exact_profile_projection(
            original.profile.legacy().ok_or(Error::Internal)?,
            &projected,
        )?;
        projected.resource_instrumentation_id = None;
        assert!(
            matches!(exact_profile_projection(original.profile.legacy().ok_or(Error::Internal)?, &projected),
            Err(Error::Conflict(message)) if message == "full frozen profile projection differs")
        );
        assert_eq!(serde_json::to_vec(&original.profile).unwrap(), bytes);
        Ok(())
    }

    pub(crate) async fn n2_authenticated_root_authorizer_cannot_be_substituted(
        s: &mut Session,
        ctx: &Context,
        request: &CompilerInputRequest,
    ) -> Result<()> {
        let original = resolve_current_compiler_inputs(s, ctx, request).await?;
        original.compile(&SkillPatch::default(), &ImproverPatch::default())?;
        let CurrentParentBody::EmptyRoot(root) = &original.parent else {
            panic!("N2 requires an authenticated EmptyRoot fixture");
        };
        let bytes = serde_json::to_vec(root).unwrap();
        let mut projected = project_empty_root(root)?;
        exact_root_projection(root, &projected)?;
        projected.authorized_by = if root.authorized_by == "another-admin" {
            "different-admin".into()
        } else {
            "another-admin".into()
        };
        identifier(&projected.authorized_by)?;
        assert!(matches!(exact_root_projection(root, &projected),
            Err(Error::Conflict(message)) if message == "full empty root projection differs"));
        assert_eq!(serde_json::to_vec(root).unwrap(), bytes);
        Ok(())
    }
}

pub(crate) async fn verify_read_release_principal(
    s: &mut Session,
    ctx: &Context,
    release: &crate::release_store::PersistentRelease,
    candidate: &crate::release_store::ReadCandidate,
) -> Result<()> {
    let selection: ProfileSelection = attested_read(
        s,
        ctx,
        "artifact",
        &format!("formal-profile-{}", candidate.profile_id),
        Role::Admin,
    )
    .await?;
    let profile: LoadedFrozenCompilerProfile =
        attested_read(s, ctx, "artifact", &selection.registration_id, Role::Admin).await?;
    let host: LoadedRegisteredFormalHost = attested_read(
        s,
        ctx,
        "artifact",
        &profile.host_registration_id,
        Role::Admin,
    )
    .await?;
    let admin =
        require_principal_action(s, ctx, &host, "release", &release.id, release, Role::Admin)
            .await?;
    let worker = require_principal_action(
        s,
        ctx,
        &host,
        "artifact",
        &candidate.id,
        candidate,
        Role::Worker,
    )
    .await?;
    if admin.actor != release.approved_by
        || worker.actor != candidate.proposer_actor
        || worker.actor != release.proposer_actor
        || admin.uid == worker.uid
        || admin.principal == worker.principal
    {
        return Err(Error::Forbidden);
    }
    Ok(())
}
const PROVIDER_SOURCE_SCHEMA: &str = "rsia.registered_external_provider.v3";
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelIdentityMaterialV1 {
    pub domain: String,
    pub schema_version: String,
    pub namespace: String,
    pub host_registration_id: String,
    pub service_category: ExternalServiceCategory,
    pub endpoint: String,
    pub provider_model: String,
    pub currency: String,
    pub pricing_version: String,
    pub input_micros_per_million_tokens: u64,
    pub output_micros_per_million_tokens: u64,
    pub max_output_tokens: u32,
    pub request_timeout_seconds: u32,
    pub protocol_id: evo_core::model_protocol::ModelProtocolId,
    pub sampling_profile: evo_core::model_protocol::SamplingProfileId,
    pub sampling_digest: String,
    pub transport_code_digest: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredExternalProviderV3 {
    pub id: String,
    pub schema_version: String,
    pub namespace: String,
    pub host_registration_id: String,
    pub endpoint: String,
    pub provider_model: String,
    pub model_digest: String,
    pub transport_code_digest: String,
    pub credential_environment_key: String,
    pub credential_principal: String,
    pub currency: String,
    pub pricing_version: String,
    pub input_micros_per_million_tokens: u64,
    pub output_micros_per_million_tokens: u64,
    pub max_output_tokens: u32,
    pub authorized_by: String,
    pub service_category: ExternalServiceCategory,
    pub protocol_id: evo_core::model_protocol::ModelProtocolId,
    pub sampling_profile: evo_core::model_protocol::SamplingProfileId,
    pub sampling_digest: String,
    pub request_timeout_seconds: u32,
    pub model_identity_material: ModelIdentityMaterialV1,
}
impl RegisteredExternalProviderV3 {
    /// Configuration content only. Registration still requires the owned
    /// authority and actual authenticated peer in its own Store/Session.
    pub fn from_configuration(parameters: RegisteredExternalProviderV2) -> Result<Self> {
        parameters.validate_public_fields()?;
        let material = ModelIdentityMaterialV1 {
            domain: "rsia.model_identity".into(),
            schema_version: "rsia.model_identity_material.v1".into(),
            namespace: parameters.namespace.clone(),
            host_registration_id: parameters.host_registration_id.clone(),
            service_category: parameters.service_category,
            endpoint: parameters.endpoint.clone(),
            provider_model: parameters.provider_model.clone(),
            currency: parameters.currency.clone(),
            pricing_version: parameters.pricing_version.clone(),
            input_micros_per_million_tokens: parameters.input_micros_per_million_tokens,
            output_micros_per_million_tokens: parameters.output_micros_per_million_tokens,
            max_output_tokens: parameters.max_output_tokens,
            request_timeout_seconds: parameters.request_timeout_seconds,
            protocol_id: parameters.protocol_id,
            sampling_profile: parameters.sampling_profile,
            sampling_digest: evo_core::model_protocol::sampling_digest_v1(
                parameters.protocol_id,
                parameters.sampling_profile,
            )?,
            transport_code_digest: hash(include_bytes!("bounded_chat.rs")),
        };
        Ok(Self {
            id: parameters.id,
            schema_version: PROVIDER_SOURCE_SCHEMA.into(),
            namespace: parameters.namespace,
            host_registration_id: parameters.host_registration_id,
            endpoint: parameters.endpoint,
            provider_model: parameters.provider_model,
            model_digest: evo_core::canonical_fingerprint(&material)?,
            transport_code_digest: material.transport_code_digest.clone(),
            credential_environment_key: parameters.credential_environment_key,
            credential_principal: parameters.credential_principal,
            currency: parameters.currency,
            pricing_version: parameters.pricing_version,
            input_micros_per_million_tokens: parameters.input_micros_per_million_tokens,
            output_micros_per_million_tokens: parameters.output_micros_per_million_tokens,
            max_output_tokens: parameters.max_output_tokens,
            authorized_by: parameters.authorized_by,
            service_category: parameters.service_category,
            protocol_id: parameters.protocol_id,
            sampling_profile: parameters.sampling_profile,
            sampling_digest: material.sampling_digest.clone(),
            request_timeout_seconds: parameters.request_timeout_seconds,
            model_identity_material: material,
        })
    }

    // Private configuration projection only, for the exact old field guards.
    // Never store/serialize this instead of V3, register it or dispatch it.
    fn parameters_v2(&self) -> RegisteredExternalProviderV2 {
        RegisteredExternalProviderV2 {
            id: self.id.clone(),
            schema_version: PROVIDER_CURRENT_SCHEMA.into(),
            namespace: self.namespace.clone(),
            host_registration_id: self.host_registration_id.clone(),
            endpoint: self.endpoint.clone(),
            provider_model: self.provider_model.clone(),
            model_digest: self.model_digest.clone(),
            transport_code_digest: self.transport_code_digest.clone(),
            credential_environment_key: self.credential_environment_key.clone(),
            credential_principal: self.credential_principal.clone(),
            currency: self.currency.clone(),
            pricing_version: self.pricing_version.clone(),
            input_micros_per_million_tokens: self.input_micros_per_million_tokens,
            output_micros_per_million_tokens: self.output_micros_per_million_tokens,
            max_output_tokens: self.max_output_tokens,
            authorized_by: self.authorized_by.clone(),
            service_category: self.service_category,
            protocol_id: self.protocol_id,
            sampling_profile: self.sampling_profile,
            sampling_digest: self.sampling_digest.clone(),
            request_timeout_seconds: self.request_timeout_seconds,
        }
    }
    // Normal content derivation, not an authority constructor. Readers of what
    // already happened call `check_recorded_source`; whatever is about to send
    // through this registration, or to spend exposure for it, calls
    // `require_current_source`.
    /// The record is consistent with the transport digest it carries.
    fn check_recorded_source(&self, ctx: &Context) -> Result<Self> {
        if self.schema_version != PROVIDER_SOURCE_SCHEMA {
            return Err(Error::Forbidden);
        }
        digest(&self.transport_code_digest)?;
        let p = self.parameters_v2();
        p.validate_public_fields()?;
        p.common_view().validate(ctx)?;
        let material = ModelIdentityMaterialV1 {
            domain: "rsia.model_identity".into(),
            schema_version: "rsia.model_identity_material.v1".into(),
            namespace: p.namespace,
            host_registration_id: p.host_registration_id,
            service_category: p.service_category,
            endpoint: p.endpoint,
            provider_model: p.provider_model,
            currency: p.currency,
            pricing_version: p.pricing_version,
            input_micros_per_million_tokens: p.input_micros_per_million_tokens,
            output_micros_per_million_tokens: p.output_micros_per_million_tokens,
            max_output_tokens: p.max_output_tokens,
            request_timeout_seconds: p.request_timeout_seconds,
            protocol_id: p.protocol_id,
            sampling_profile: p.sampling_profile,
            sampling_digest: evo_core::model_protocol::sampling_digest_v1(
                p.protocol_id,
                p.sampling_profile,
            )?,
            transport_code_digest: self.transport_code_digest.clone(),
        };
        let mut actual = self.clone();
        actual.transport_code_digest = material.transport_code_digest.clone();
        actual.sampling_digest = material.sampling_digest.clone();
        actual.model_digest = evo_core::canonical_fingerprint(&material)?;
        actual.model_identity_material = material;
        if content_digest(self)? != content_digest(&actual)? {
            return Err(Error::Conflict(
                "provider source material does not recompute".into(),
            ));
        }
        Ok(actual)
    }
    /// A recorded source that this build's transport code also produced.
    fn require_current_source(&self, ctx: &Context) -> Result<Self> {
        let record = self.check_recorded_source(ctx)?;
        if record.transport_code_digest != hash(include_bytes!("bounded_chat.rs")) {
            return Err(Error::Conflict(
                "provider was registered by another build; register it again".into(),
            ));
        }
        Ok(record)
    }
}
fn provider_v3_command_digest(p: &RegisteredExternalProviderV3) -> Result<String> {
    FormalOperatorCommand::RegisterProviderSource {
        provider: Box::new(p.clone()),
    }
    .authentication_digest()
}
// NEW private, non-Clone/non-Serialize/non-Deserialize, single-use credential.
// Created only by the private owned authority, while its directory guard is held.
struct ProviderSourceInSession<'s> {
    owner: &'s OwnedPrincipalAuthority,
    session: &'s mut Session,
    ctx: &'s Context,
    record: RegisteredExternalProviderV3,
    host_digest: String,
    principals_digest: String,
    command_digest: String,
}
impl OwnedPrincipalAuthority {
    async fn check_provider_source_scope(
        &self,
        s: &mut Session,
        ctx: &Context,
        p: &RegisteredExternalProviderV3,
        command_digest: &str,
    ) -> Result<(LoadedRegisteredFormalHost, String)> {
        ctx.require(&[Role::Admin])?;
        if p.namespace != ctx.namespace() || p.authorized_by != ctx.actor() {
            return Err(Error::Forbidden);
        }
        let host: LoadedRegisteredFormalHost =
            attested_read(s, ctx, "artifact", &p.host_registration_id, Role::Admin).await?;
        host.validate(ctx)?;
        // V3 requires the actual stored dual-witness set, never the old
        // require_registered_admin no-principal-set diagnostic exemption.
        let set = principal_set(s, ctx, &host).await?;
        let host_digest = fingerprint(&host)?;
        let principals_digest = set.binding_digest()?;
        if host_digest != fingerprint(&self.service.host)?
            || principals_digest != self.service.principals.binding_digest()?
            || ctx.actor() != set.administrator.actor
            || p.credential_principal != host.host_principal
        {
            return Err(Error::Forbidden);
        }
        let (expected_authority_uid, expected_authority_code_digest, is_serving) =
            match host.serving() {
                Some(serving_host) => {
                    set.validate_serving_host(serving_host)?;
                    (
                        serving_host.serving_principal.uid,
                        serving_host.serving_principal.code_digest.as_str(),
                        true,
                    )
                }
                None => (set.grader.uid, host.grader_code_digest.as_str(), false),
            };
        OPERATOR_CREDENTIAL
            .try_with(|cap| -> Result<()> {
                if cap.role != Role::Admin
                    || cap.namespace != ctx.namespace()
                    || cap.actor != ctx.actor()
                    || cap.operation != "register_provider"
                    || cap.request_digest != command_digest
                    || cap.host_digest != host_digest
                    || cap.principals.binding_digest()? != principals_digest
                    || cap.peer.uid() != set.administrator.uid
                    || cap.authority.pid != self.service.observed.pid
                    || cap.authority.uid != self.service.observed.uid
                    || cap.authority.uid != expected_authority_uid
                    || cap.authority.executable_digest != self.service.observed.executable_digest
                    || cap.authority.executable_digest != expected_authority_code_digest
                {
                    return Err(Error::Forbidden);
                }
                if is_serving {
                    let peer_pid = cap.peer.pid().ok_or(Error::Forbidden)?;
                    if peer_pid == 0 || peer_pid == self.service.observed.pid {
                        return Err(Error::Forbidden);
                    }
                }
                Ok(())
            })
            .map_err(|_| Error::Forbidden)??;
        Ok((host, principals_digest))
    }
    // Only the owned V3 arm calls this, with a Session from its own Store.
    async fn prepare_provider_source<'s>(
        &'s self,
        s: &'s mut Session,
        ctx: &'s Context,
        submitted: RegisteredExternalProviderV3,
    ) -> Result<ProviderSourceInSession<'s>> {
        let record = submitted.require_current_source(ctx)?;
        let command_digest = provider_v3_command_digest(&record)?;
        let (host, principals_digest) = self
            .check_provider_source_scope(s, ctx, &record, &command_digest)
            .await?;
        Ok(ProviderSourceInSession {
            owner: self,
            session: s,
            ctx,
            record,
            host_digest: fingerprint(&host)?,
            principals_digest,
            command_digest,
        })
    }
}
impl ProviderSourceInSession<'_> {
    // No replacement Session/Context/Store argument. Consumes self exactly once.
    // The consumed credential retains the same owned service and Session.
    // It creates no Clock, paid reservation or operator approval authority.
    async fn persist(self) -> Result<RegisteredExternalProviderV3> {
        let record = self.record.require_current_source(self.ctx)?;
        let (host, principals_digest) = self
            .owner
            .check_provider_source_scope(self.session, self.ctx, &record, &self.command_digest)
            .await?;
        if fingerprint(&host)? != self.host_digest
            || principals_digest != self.principals_digest
            || provider_v3_command_digest(&record)? != self.command_digest
        {
            return Err(Error::Forbidden);
        }
        admit_external_registration(self.session, self.ctx, &record.id).await?;
        immutable(self.session, self.ctx, "artifact", &record.id, &record).await?;
        attest_content(self.session, self.ctx, "artifact", &record.id, &record).await?;
        self.session
            .put_edge(self.ctx, "artifact", &record.id, "artifact", &host.id)
            .await?;
        self.session
            .audit(self.ctx, "formal.provider.register", &record.id)
            .await?;
        let stored: RegisteredExternalProviderV3 =
            attested_read(self.session, self.ctx, "artifact", &record.id, Role::Admin).await?;
        stored.require_current_source(self.ctx)?;
        if content_digest(&stored)? != content_digest(&record)? {
            return Err(Error::Conflict(
                "provider source changed in registration".into(),
            ));
        }
        Ok(stored)
    }
}
// V3 registered-body verifier for every reader; never an execution token. The
// running build is compared where the registration is used, not here.
async fn require_provider_v3_registered_source(
    s: &mut Session,
    ctx: &Context,
    id: &str,
    body: &Value,
) -> Result<()> {
    let p: RegisteredExternalProviderV3 = decode(body.clone())?;
    if p.id != id {
        return Err(Error::Forbidden);
    }
    p.check_recorded_source(ctx)?;
    let host = registered_subject_host(s, ctx, "artifact", body)
        .await?
        .ok_or(Error::Forbidden)?;
    principal_set(s, ctx, &host).await?;
    require_principal_action(s, ctx, &host, "artifact", id, body, Role::Admin).await?;
    let action: PrincipalAction = s
        .need(
            ctx,
            "artifact",
            &principal_action_id("artifact", id, Role::Admin)?,
        )
        .await?;
    if action.operation != "register_provider"
        || action.authenticated_request_digest != provider_v3_command_digest(&p)?
    {
        return Err(Error::Conflict(
            "provider source not from exact authenticated request".into(),
        ));
    }
    Ok(())
}

/// Ticket issue and execution start spend holdout exposure for the providers in
/// the candidate's closure, so each source-bound one must belong to the running
/// build.
pub(crate) async fn require_current_provider_sources(
    s: &mut Session,
    ctx: &Context,
    nodes: &[crate::streaming_evaluator::FormalDependencyNode],
) -> Result<()> {
    for node in nodes {
        if node.kind == "artifact" && node.schema_version == PROVIDER_SOURCE_SCHEMA {
            let provider: RegisteredExternalProviderV3 =
                attested_read(s, ctx, "artifact", &node.id, Role::Admin).await?;
            provider.require_current_source(ctx)?;
        }
    }
    Ok(())
}

// Private composition of the original authority's directory guard, Store and
// observed service. No external Store/guard pair or caller flag constructs it.
struct OwnedPrincipalAuthority {
    service: PrincipalAuthorityService,
    store: Store,
    _data_lock: crate::data_directory_lock::DataDirectoryLock,
}
fn validate_serving_socket_parent(
    host: &LoadedRegisteredFormalHost,
    socket: &std::path::Path,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if let Some(serving_host) = host.serving() {
        let parent = socket.parent().ok_or(Error::Forbidden)?;
        if parent.as_os_str().is_empty() {
            return Err(Error::Forbidden);
        }
        let metadata = std::fs::symlink_metadata(parent).map_err(|_| Error::Forbidden)?;
        if !metadata.is_dir()
            || metadata.uid() != serving_host.serving_principal.uid
            || (metadata.mode() & 0o7777) != 0o750
            || socket.exists()
            || std::fs::symlink_metadata(socket).is_ok()
        {
            return Err(Error::Forbidden);
        }
        return Ok(());
    }
    let parent = socket.parent().ok_or(Error::Forbidden)?;
    let metadata = std::fs::metadata(parent).map_err(|_| Error::Forbidden)?;
    if metadata.uid() != host.grader_uid || metadata.mode() & 0o002 != 0 || socket.exists() {
        return Err(Error::Forbidden);
    }
    Ok(())
}
impl PrincipalAuthorityService {
    /// The existing finite host entry point, moved here so the V3 producer
    /// opens its own Store under the original physical mount gate.
    pub async fn serve_owned(
        database: std::path::PathBuf,
        host: LoadedRegisteredFormalHost,
        principals: RegisteredPrincipalSet,
        socket: std::path::PathBuf,
        connections: u16,
    ) -> Result<Value> {
        // Detaching this one owned run on caller cancellation retains the guard
        // through its finite connection drain and explicit Store close.
        tokio::spawn(async move {
            if connections == 0 || connections > 64 {
                return Err(Error::Invalid(
                    "authority connection count outside finite bound".into(),
                ));
            }
            let service = Self::new(host.clone(), principals)?;
            validate_serving_socket_parent(&host, &socket)?;
            let (data_lock, gate) = crate::data_directory_lock::mount_gate(&database, None)
                .await
                .map_err(|error| match error {
                    crate::startup_gate::StartupGateError::Rejected(reason)
                        if reason == "data_directory_insecure" =>
                    {
                        Error::Invalid(reason)
                    }
                    other => Error::Conflict(other.to_string()),
                })?;
            let store = Store::open(&database).await?;
            let owner = OwnedPrincipalAuthority {
                service,
                store,
                _data_lock: data_lock,
            };
            let result = async {
                gate.admit().map_err(|error| match error {
                    crate::startup_gate::StartupGateError::Rejected(reason)
                        if reason == "data_directory_insecure" =>
                    {
                        Error::Invalid(reason)
                    }
                    other => Error::Conflict(other.to_string()),
                })?;
                owner.serve(&socket, connections).await
            }
            .await;
            // Every accepted stream has closed on returning from serve. The
            // directory guard is still in owner while the real pool closes.
            owner.store.close().await;
            drop(owner);
            result
        })
        .await
        .map_err(|_| Error::Internal)?
    }
}
impl OwnedPrincipalAuthority {
    async fn serve(&self, path: &std::path::Path, connections: u16) -> Result<Value> {
        use std::os::unix::fs::PermissionsExt;
        let listener = tokio::net::UnixListener::bind(path).map_err(|_| Error::Forbidden)?;
        let serving = async {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
                .map_err(|_| Error::Forbidden)?;
            let mut completed = 0u16;
            let mut refused = 0u16;
            for _ in 0..connections {
                let (stream, _) = tokio::time::timeout(
                    std::time::Duration::from_secs(300), listener.accept(),
                ).await.map_err(|_| Error::Cancelled)?.map_err(|_| Error::Internal)?;
                match self.serve_connection(stream).await {
                    Ok(_) => completed += 1,
                    Err(Error::ClockRegressed) => return Err(Error::ClockRegressed),
                    Err(_) => refused += 1,
                }
            }
            Ok(serde_json::json!({"schema_version":"rsia.finite_principal_authority_run.v1",
                "completed":completed,"refused":refused,"ordinary_p_eligible":false,
                "note":"Authentication does not replace formal evaluation, full costs or operator approval."}))
        }.await;
        drop(listener);
        // Only this invocation's successfully bound socket is removed.
        let cleanup = std::fs::remove_file(path).map_err(|_| Error::Internal);
        if matches!(&serving, Err(Error::ClockRegressed)) {
            if cleanup.is_err() {
                tracing::warn!("authority socket cleanup failed after clock refusal");
            }
            return Err(Error::ClockRegressed);
        }
        cleanup?;
        serving
    }
    async fn execute_outcome(
        &self,
        ctx: &Context,
        command: FormalOperatorCommand,
    ) -> OperatorOutcome {
        OperatorOutcome::from(self.execute(ctx, command).await)
    }
    async fn execute(&self, ctx: &Context, command: FormalOperatorCommand) -> Result<Value> {
        match command {
            FormalOperatorCommand::Bootstrap
                if self.service.host.complete().is_some()
                    || self.service.host.serving().is_some() =>
            {
                self.bootstrap_complete(ctx).await
            }
            FormalOperatorCommand::RegisterProviderSource { provider } => {
                let mut session = self.store.session().await?;
                self.prepare_provider_source(&mut session, ctx, *provider)
                    .await?
                    .persist()
                    .await?;
                session.commit().await?;
                Ok(Value::Null)
            }
            other => self.service.execute(&self.store, ctx, other).await,
        }
    }
}

impl OwnedPrincipalAuthority {
    // Only this already-authenticated owned operation can establish the initial
    // complete Host/dual-witness observation. It accepts no foreign Store,
    // deferred-authentication flag or caller-created authority token.
    async fn bootstrap_complete(&self, ctx: &Context) -> Result<Value> {
        ctx.require(&[Role::Admin])?;
        let service = &self.service;
        let host = &service.host;
        if let Some(serving_host) = host.serving() {
            if ctx.actor() != host.authorized_by
                || ctx.actor() != service.principals.administrator.actor
            {
                return Err(Error::Forbidden);
            }
            serving_host.validate(ctx)?;
            service.principals.validate_serving_host(serving_host)?;
            let serving = &serving_host.serving_principal;
            let host_digest = fingerprint(host)?;
            let set_digest = service.principals.binding_digest()?;
            let command_digest = FormalOperatorCommand::Bootstrap.authentication_digest()?;
            OPERATOR_CREDENTIAL
                .try_with(|cap| -> Result<()> {
                    if cap.role != Role::Admin
                        || cap.namespace != ctx.namespace()
                        || cap.actor != ctx.actor()
                        || cap.operation != "bootstrap"
                        || cap.request_digest != command_digest
                        || cap.host_digest != host_digest
                        || cap.principals.binding_digest()? != set_digest
                        || cap.peer.uid() != service.principals.administrator.uid
                        || cap.authority.pid != service.observed.pid
                        || cap.authority.uid != service.observed.uid
                        || cap.authority.uid != serving.uid
                        || cap.authority.executable_digest != service.observed.executable_digest
                        || cap.authority.executable_digest != serving.code_digest
                    {
                        return Err(Error::Forbidden);
                    }
                    let peer_pid = cap.peer.pid().ok_or(Error::Forbidden)?;
                    if peer_pid == 0 || peer_pid == service.observed.pid {
                        return Err(Error::Forbidden);
                    }
                    Ok(())
                })
                .map_err(|_| Error::Forbidden)??;
            let serving_ctx = Context::new(ctx.namespace(), &serving.actor, Role::Worker)?;
            let observed =
                process_principal(&serving_ctx, host, &service.principals, Role::Worker)?;
            if observed.pid != service.observed.pid
                || observed.uid != service.observed.uid
                || observed.executable_digest != service.observed.executable_digest
                || observed.workspace != service.observed.workspace
            {
                return Err(Error::Forbidden);
            }
            let mut session = self.store.session().await?;
            if let Some(existing_host) = session.get::<Value>(ctx, "artifact", &host.id).await? {
                if content_digest(&existing_host)? != content_digest(host)? {
                    return Err(Error::Conflict(
                        "immutable authority identity reused".into(),
                    ));
                }
                let _: LoadedRegisteredFormalHost =
                    attested_read(&mut session, ctx, "artifact", &host.id, Role::Admin).await?;
                let stored_set = principal_set(&mut session, ctx, host).await?;
                if stored_set.binding_digest()? != set_digest {
                    return Err(Error::Conflict(
                        "immutable authority identity reused".into(),
                    ));
                }
                return Ok(
                    serde_json::json!({"registered_host": host.id, "principal_version": service.principals.version}),
                );
            }
            immutable(&mut session, ctx, "artifact", &host.id, host).await?;
            write_content_witness(&mut session, ctx, "artifact", &host.id, host).await?;
            let observation = PrincipalSetObservationV2 {
                id: service.principals.id.clone(),
                schema_version: PRINCIPAL_SET_OBSERVATION_SCHEMA_V2.into(),
                namespace: ctx.namespace().into(),
                host_digest,
                principals: service.principals.clone(),
                serving_pid: observed.pid,
                serving_uid: observed.uid,
                serving_executable_digest: observed.executable_digest,
                serving_workspace: observed.workspace,
            };
            observation.validate_shape()?;
            immutable(
                &mut session,
                &serving_ctx,
                "artifact",
                &observation.id,
                &observation,
            )
            .await?;
            write_content_witness(&mut session, ctx, "artifact", &observation.id, &observation)
                .await?;
            write_serving_content_witness(
                &mut session,
                &serving_ctx,
                serving,
                "artifact",
                &observation.id,
                &observation,
            )
            .await?;
            attest_content(&mut session, ctx, "artifact", &host.id, host).await?;
            session.commit().await?;
            return Ok(
                serde_json::json!({"registered_host": host.id, "principal_version": service.principals.version}),
            );
        }
        if host.complete().is_none()
            || ctx.actor() != host.authorized_by
            || ctx.actor() != service.principals.administrator.actor
        {
            return Err(Error::Forbidden);
        }
        host.validate(ctx)?;
        service.principals.validate_loaded(host)?;
        let host_digest = fingerprint(host)?;
        let set_digest = service.principals.binding_digest()?;
        let command_digest = FormalOperatorCommand::Bootstrap.authentication_digest()?;
        OPERATOR_CREDENTIAL
            .try_with(|cap| -> Result<()> {
                if cap.role != Role::Admin
                    || cap.namespace != ctx.namespace()
                    || cap.actor != ctx.actor()
                    || cap.operation != "bootstrap"
                    || cap.request_digest != command_digest
                    || cap.host_digest != host_digest
                    || cap.principals.binding_digest()? != set_digest
                    || cap.peer.uid() != service.principals.administrator.uid
                    || cap.authority.pid != service.observed.pid
                    || cap.authority.uid != service.observed.uid
                    || cap.authority.uid != service.principals.grader.uid
                    || cap.authority.executable_digest != service.observed.executable_digest
                    || cap.authority.executable_digest != host.grader_code_digest
                {
                    return Err(Error::Forbidden);
                }
                Ok(())
            })
            .map_err(|_| Error::Forbidden)??;
        let mut session = self.store.session().await?;
        immutable(&mut session, ctx, "artifact", &host.id, host).await?;
        write_content_witness(&mut session, ctx, "artifact", &host.id, host).await?;
        let observation = PrincipalSetObservation {
            id: service.principals.id.clone(),
            schema_version: "rsia.formal_principal_set_observation.v1".into(),
            namespace: ctx.namespace().into(),
            host_digest,
            principals: service.principals.clone(),
            grader_pid: service.observed.pid,
            grader_uid: service.observed.uid,
            grader_executable_digest: service.observed.executable_digest.clone(),
            grader_workspace: service.observed.workspace.clone(),
        };
        immutable(&mut session, ctx, "artifact", &observation.id, &observation).await?;
        attest_content(&mut session, ctx, "artifact", &observation.id, &observation).await?;
        attest_content(
            &mut session,
            &service.grader,
            "artifact",
            &observation.id,
            &observation,
        )
        .await?;
        // The normal action binds full Set F and the complete Host F only after
        // both real witnesses exist; its Host -> action -> observation DAG stays.
        attest_content(&mut session, ctx, "artifact", &host.id, host).await?;
        session.commit().await?;
        Ok(
            serde_json::json!({"registered_host": host.id, "principal_version": service.principals.version}),
        )
    }
}

impl OwnedPrincipalAuthority {
    async fn serve_connection(&self, mut stream: tokio::net::UnixStream) -> Result<Value> {
        let peer = crate::executor::observe_kernel_peer(&stream)?;
        self.serve_connection_with_peer(&mut stream, peer).await
    }
    async fn serve_connection_with_peer(
        &self,
        stream: &mut tokio::net::UnixStream,
        peer: crate::executor::ObservedPeerIdentity,
    ) -> Result<Value> {
        let auth = match Box::pin(read_and_authenticate_operator_connection(
            &self.service,
            stream,
            peer,
        ))
        .await
        {
            PreExecuteResolution::Ready(auth) => auth,
            PreExecuteResolution::RefuseOnWire(outcome) => {
                let response = write_operator_outcome_response(stream, &outcome).await;
                return operator_outcome_after_response(outcome, response);
            }
            PreExecuteResolution::CloseSilently(err) => return Err(err),
        };
        let outcome = OPERATOR_CREDENTIAL
            .scope(
                auth.cap,
                Box::pin(self.execute_outcome(&auth.ctx, auth.command)),
            )
            .await;
        let response = write_operator_outcome_response(stream, &outcome).await;
        operator_outcome_after_response(outcome, response)
    }
}

// Data alone cannot construct this successful sampling state. It is returned
// only after the full registered V3 and its exact Admin request are reloaded.
#[derive(Clone)]
struct VerifiedProviderSource {
    provider_digest: String,
    command_digest: String,
    principal_set_digest: String,
}
impl FrozenProviderRegistration {
    async fn verified_sampling_in_session(
        &self,
        s: &mut Session,
        ctx: &Context,
    ) -> Result<ProviderSamplingAuthority> {
        let ProviderRegistrationWire::SourceBound(source) = self.record.as_ref() else {
            return Ok(self.sampling_authority());
        };
        source.require_current_source(ctx)?;
        let stored: RegisteredExternalProviderV3 =
            attested_read(s, ctx, "artifact", &source.id, Role::Admin).await?;
        stored.require_current_source(ctx)?;
        if content_digest(&stored)? != content_digest(source)? {
            return Err(Error::Conflict("registered provider source changed".into()));
        }
        let host: LoadedRegisteredFormalHost = attested_read(
            s,
            ctx,
            "artifact",
            &stored.host_registration_id,
            Role::Admin,
        )
        .await?;
        let principals = principal_set(s, ctx, &host).await?;
        Ok(ProviderSamplingAuthority::RegisteredSource(
            VerifiedProviderSource {
                provider_digest: fingerprint(self)?,
                command_digest: provider_v3_command_digest(&stored)?,
                principal_set_digest: principals.binding_digest()?,
            },
        ))
    }
    async fn require_profile_source(&self, s: &mut Session, ctx: &Context) -> Result<()> {
        match self.record.as_ref() {
            ProviderRegistrationWire::SourceBound(_) => self
                .verified_sampling_in_session(s, ctx)
                .await?
                .require_new_dispatch(),
            _ => self.require_legacy_profile(),
        }
    }
}

#[cfg(test)]
pub(crate) mod current_source_test_support {
    use super::*;
    #[derive(Clone)]
    pub(crate) struct FixtureInputs {
        pub host: RegisteredFormalHost,
        pub provider: RegisteredExternalProvider,
        pub frozen: FrozenCompilerProfile,
        pub root: EmptyRootAuthorization,
        pub profile: Profile,
    }
    fn inputs(
        namespace: &str,
        profile_id: &str,
        baseline: SkillSnapshot,
        baseline_strategy: Strategy,
        capabilities: HostCapabilities,
        environment: &str,
    ) -> FixtureInputs {
        let scope = fingerprint(&(
            namespace,
            profile_id,
            &baseline,
            &baseline_strategy,
            &capabilities,
            environment,
        ))
        .unwrap();
        let snapshot = SystemSnapshot {
            schema_version: "rsia.system_snapshot.v1".into(),
            profile_id: profile_id.into(),
            host_id: format!("fixture-host-{}", &scope[..16]),
            host_version: "fixture-v1".into(),
            model_id: "fixture-model".into(),
            tools: vec![],
            mandatory_context_digest: hash(b"fixture-mandatory-context"),
        };
        let host = RegisteredFormalHost {
            id: format!("fixture-host-registration-{scope}"),
            schema_version: HOST_SCHEMA.into(),
            namespace: namespace.into(),
            host_id: snapshot.host_id.clone(),
            host_version: snapshot.host_version.clone(),
            code_digest: hash(b"fixture-program-code"),
            grader_code_digest: hash(b"fixture-grader-code"),
            host_uid: 10001,
            grader_uid: 10002,
            administrator_uid: 10003,
            host_workspace: "/unavailable/fixture-host".into(),
            grader_workspace: "/unavailable/fixture-grader".into(),
            grader_credential_environment_key: "RSIA_FIXTURE_UNAVAILABLE_GRADER_KEY".into(),
            host_principal: hash(b"fixture-host-principal"),
            grader_principal: hash(b"fixture-grader-principal"),
            administrator_principal: hash(b"fixture-admin-principal"),
            worker_principal: hash(b"fixture-worker-principal"),
            credential_binding_digest: hash(b"fixture-config-only"),
            isolated_workspace_digest: hash(b"fixture-host-workspace"),
            grader_workspace_digest: hash(b"fixture-grader-workspace"),
            snapshot,
            capabilities: capabilities.clone(),
            host_surface_digest: hash(b"fixture-surface"),
            adapter_digest: hash(b"fixture-adapter"),
            authorized_by: "fixture-admin".into(),
        };
        let provider = RegisteredExternalProvider {
            id: format!("fixture-provider-{scope}"),
            schema_version: PROVIDER_SCHEMA.into(),
            namespace: namespace.into(),
            host_registration_id: host.id.clone(),
            endpoint: "https://fixture.invalid/v1/chat/completions".into(),
            provider_model: "fixture-model".into(),
            model_digest: hash(b"fixture-model"),
            transport_code_digest: host.code_digest.clone(),
            credential_environment_key: "RSIA_FIXTURE_UNAVAILABLE_PROVIDER_KEY".into(),
            credential_principal: host.host_principal.clone(),
            currency: "USD".into(),
            pricing_version: "fixture-pricing".into(),
            input_micros_per_million_tokens: 1,
            output_micros_per_million_tokens: 1,
            max_output_tokens: 256,
            authorized_by: "fixture-admin".into(),
        };
        let frozen = FrozenCompilerProfile {
            id: format!("fixture-profile-{scope}"),
            schema_version: PROFILE_SCHEMA.into(),
            namespace: namespace.into(),
            profile_id: profile_id.into(),
            version: 1,
            host_registration_id: host.id.clone(),
            provider_registration_id: provider.id.clone(),
            resource_instrumentation_id: None,
            system_snapshot: host.snapshot.clone(),
            capabilities,
            environment_digest: environment.into(),
            baseline_skill: baseline,
            baseline_strategy,
            dependencies: vec![],
            purpose: Purpose::Development,
            application_order: vec!["mandatory_context".into(), "skill".into(), "task".into()],
            authorized_by: "fixture-admin".into(),
        };
        let root = EmptyRootAuthorization {
            id: format!("fixture-root-{scope}"),
            schema_version: ROOT_SCHEMA.into(),
            namespace: namespace.into(),
            profile_registration_id: frozen.id.clone(),
            profile_digest: fingerprint(&frozen).unwrap(),
            host_registration_id: host.id.clone(),
            skill: SkillSnapshot::empty(),
            strategy: empty_root_strategy(),
            authorized_by: "fixture-admin".into(),
        };
        let profile = Profile {
            id: profile_id.into(),
            evolution_enabled: true,
            parent_digest: root.digest().unwrap(),
            baseline_digest: frozen.baseline_digest().unwrap(),
        };
        FixtureInputs {
            host,
            provider,
            frozen,
            root,
            profile,
        }
    }

    pub(crate) async fn diagnostic_fixture() -> (
        tempfile::TempDir,
        Store,
        Context,
        FixtureInputs,
        CompilerInputRequest,
    ) {
        diagnostic_fixture_in(&hash(b"source environment")).await
    }

    /// The same fixture, frozen for a caller-chosen environment digest.
    pub(crate) async fn diagnostic_fixture_in(
        environment: &str,
    ) -> (
        tempfile::TempDir,
        Store,
        Context,
        FixtureInputs,
        CompilerInputRequest,
    ) {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::open(&directory.path().join("current-source.sqlite3"))
            .await
            .unwrap();
        let f = inputs(
            "current-source",
            "profile",
            SkillSnapshot::empty(),
            Strategy::default(),
            HostCapabilities {
                available: BTreeSet::new(),
                granted: BTreeSet::new(),
            },
            environment,
        );
        let admin = Context::new("current-source", "fixture-admin", Role::Admin).unwrap();
        FormalRegistry::register_host(&admin, &store, f.host.clone())
            .await
            .unwrap();
        FormalRegistry::register_provider(&admin, &store, f.provider.clone())
            .await
            .unwrap();
        FormalRegistry::freeze_profile(&admin, &store, f.frozen.clone())
            .await
            .unwrap();
        FormalRegistry::authorize_empty_root(&admin, &store, f.root.clone())
            .await
            .unwrap();
        let worker = Context::new("current-source", "worker", Role::Worker).unwrap();
        let request = CompilerInputRequest {
            profile: f.profile.clone(),
            search_parent: f.root.skill.clone(),
            baseline: f.frozen.baseline_skill.clone(),
            search_parent_strategy: f.root.strategy.clone(),
            expected_parent_strategy_digest: Some(fingerprint(&f.root.strategy).unwrap()),
            baseline_strategy: f.frozen.baseline_strategy.clone(),
            capabilities: f.frozen.capabilities.clone(),
            environment_digest: f.frozen.environment_digest.clone(),
            purpose: Purpose::Development,
            revoke_watermark: 0,
        };
        (directory, store, worker, f, request)
    }

    #[tokio::test]
    async fn current_empty_root_preimages_are_reloaded_in_one_session() {
        let (_directory, store, worker, f, request) = diagnostic_fixture().await;
        current_bridge_session_controls::h1_empty_root_compile_persist_reload(
            &store, &worker, &request,
        )
        .await
        .unwrap();
        let mut session = store.session().await.unwrap();
        current_bridge_session_controls::n2_authenticated_root_authorizer_cannot_be_substituted(
            &mut session,
            &worker,
            &request,
        )
        .await
        .unwrap();
        let original = resolve_current_compiler_inputs(&mut session, &worker, &request)
            .await
            .unwrap();
        assert_eq!(
            serde_json::to_vec(&original.profile).unwrap(),
            serde_json::to_vec(&f.frozen).unwrap()
        );
        let bundle = crate::compiler::compile_current_in_session(
            &mut session,
            &worker,
            &request,
            &SkillPatch::default(),
            &ImproverPatch::default(),
        )
        .await
        .unwrap();
        let before = session.list::<Value>(&worker, "artifact").await.unwrap();
        // An unendorsed edit is a separate content-witness refusal control.
        // The authenticated original/projection mismatch is exercised below.
        let mut changed = f.root.clone();
        changed.authorized_by = "another-admin".into();
        session
            .put(&worker, "artifact", &changed.id, worker.actor(), &changed)
            .await
            .unwrap();
        let after_fault = session.list::<Value>(&worker, "artifact").await.unwrap();
        assert!(matches!(
            crate::compiler::compile_current_in_session(
                &mut session,
                &worker,
                &request,
                &SkillPatch::default(),
                &ImproverPatch::default()
            )
            .await,
            Err(Error::Conflict(ref message))
                if message == "missing authenticated content authorization; quarantine"
        ));
        assert_eq!(
            session.list::<Value>(&worker, "artifact").await.unwrap(),
            after_fault
        );
        assert!(after_fault.len() == before.len());
        drop(session);
        let mut session = store.session().await.unwrap();
        let restored = crate::compiler::verify_current_bundle_in_session(
            &mut session,
            &worker,
            &bundle.digest,
            &request.environment_digest,
            0,
        )
        .await
        .unwrap();
        assert_eq!(
            serde_json::to_vec(&restored.bundle).unwrap(),
            serde_json::to_vec(&bundle).unwrap()
        );
        session.commit().await.unwrap();

        // Keep the content-authentication gate healthy through the existing
        // Admin producer. Reauthorizing this changed root does not authorize an
        // old request's parent digest to refer to that different original body.
        let another_admin = Context::new(worker.namespace(), "another-admin", Role::Admin).unwrap();
        let mut session = store.session().await.unwrap();
        session
            .put(
                &another_admin,
                "artifact",
                &changed.id,
                another_admin.actor(),
                &changed,
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
        let changed_digest =
            FormalRegistry::authorize_empty_root(&another_admin, &store, changed.clone())
                .await
                .unwrap();
        assert_ne!(changed_digest, request.profile.parent_digest);
        let mut session = store.session().await.unwrap();
        let authenticated: EmptyRootAuthorization =
            attested_read(&mut session, &worker, "artifact", &changed.id, Role::Admin)
                .await
                .unwrap();
        assert_eq!(
            fingerprint(&authenticated).unwrap(),
            fingerprint(&changed).unwrap()
        );
        let after_authorization = session.list::<Value>(&worker, "artifact").await.unwrap();
        let refused = crate::compiler::compile_current_in_session(
            &mut session,
            &worker,
            &request,
            &SkillPatch::default(),
            &ImproverPatch::default(),
        )
        .await;
        assert!(
            matches!(refused, Err(Error::Conflict(ref message)) if message == "empty root digest mismatch"),
            "{refused:?}"
        );
        assert_eq!(
            session.list::<Value>(&worker, "artifact").await.unwrap(),
            after_authorization
        );
        session.commit().await.unwrap();
        store.close().await;
    }

    fn provider_content(f: &FixtureInputs) -> RegisteredExternalProviderV3 {
        let mut parameters = RegisteredExternalProviderV2::from_configuration(
            f.provider.clone(),
            evo_core::model_protocol::ModelProtocolId::ChatCompletionsNonstreamV1,
            evo_core::model_protocol::SamplingProfileId::TemperatureZeroV1,
            30,
        )
        .unwrap();
        parameters.id = format!("{}-v3-content", parameters.id);
        RegisteredExternalProviderV3::from_configuration(parameters).unwrap()
    }

    /// SHA-256 of `bounded_chat.rs`. Changing that file changes this value,
    /// and every provider registered before the change has to be registered
    /// again.
    const SEND_SOURCE_DIGEST: &str =
        "4b56e0c7df774165a6604f837eb2de76f08c6360593fea674a53b940c0de47bb";

    /// The same record as a build with another transport digest writes it.
    fn with_transport_digest(
        record: &RegisteredExternalProviderV3,
        digest: &str,
    ) -> RegisteredExternalProviderV3 {
        let mut other = record.clone();
        other.transport_code_digest = digest.into();
        other.model_identity_material.transport_code_digest = digest.into();
        other.model_digest =
            evo_core::canonical_fingerprint(&other.model_identity_material).unwrap();
        other
    }

    #[tokio::test]
    async fn provider_v3_registration_pins_the_send_code_file() {
        let (_directory, store, _worker, f, _request) = diagnostic_fixture().await;
        let provider = provider_content(&f);
        assert_eq!(hash(include_bytes!("bounded_chat.rs")), SEND_SOURCE_DIGEST);
        assert_eq!(provider.transport_code_digest, SEND_SOURCE_DIGEST);
        assert_eq!(
            provider.model_identity_material.transport_code_digest,
            SEND_SOURCE_DIGEST
        );
        store.close().await;
    }

    // A unit test cannot edit a source file and rebuild. The check compares one
    // stored digest with one digest of this build, so each case below holds the
    // build fixed and gives the record the digest of the other side.
    #[tokio::test]
    async fn provider_v3_current_use_does_not_depend_on_the_authority_source() {
        let (_directory, store, worker, f, _request) = diagnostic_fixture().await;
        // A build that differs only in this file writes this record.
        let record = with_transport_digest(
            &provider_content(&f),
            &hash(include_bytes!("bounded_chat.rs")),
        );
        record.require_current_source(&worker).unwrap();
        // The digest of this file is no longer what current use asks for.
        let pinned_to_authority =
            with_transport_digest(&record, &hash(include_bytes!("formal_authority.rs")));
        pinned_to_authority.check_recorded_source(&worker).unwrap();
        assert!(matches!(
            pinned_to_authority.require_current_source(&worker),
            Err(Error::Conflict(reason))
                if reason == "provider was registered by another build; register it again"
        ));
        store.close().await;
    }

    #[tokio::test]
    async fn provider_v3_one_changed_send_code_byte_ends_current_use_only() {
        let (_directory, store, worker, f, _request) = diagnostic_fixture().await;
        let mut source = include_bytes!("bounded_chat.rs").to_vec();
        let provider = provider_content(&f);
        with_transport_digest(&provider, &hash(&source))
            .require_current_source(&worker)
            .unwrap();
        source[0] ^= 1;
        let record = with_transport_digest(&provider, &hash(&source));
        // History still reads it; nothing new may be sent through it.
        record.check_recorded_source(&worker).unwrap();
        assert!(matches!(
            record.require_current_source(&worker),
            Err(Error::Conflict(reason))
                if reason == "provider was registered by another build; register it again"
        ));
        store.close().await;
    }

    #[tokio::test]
    async fn provider_v3_registration_requires_owned_peer_authority() {
        let (_directory, store, worker, f, _request) = diagnostic_fixture().await;
        let admin = Context::new(worker.namespace(), "fixture-admin", Role::Admin).unwrap();
        let provider = provider_content(&f);
        let command = FormalOperatorCommand::RegisterProviderSource {
            provider: Box::new(provider.clone()),
        };
        let wire = serde_json::to_vec(&command).unwrap();
        let loaded: FormalOperatorCommand = serde_json::from_slice(&wire).unwrap();
        assert_eq!(
            loaded.authentication_digest().unwrap(),
            provider_v3_command_digest(&provider).unwrap()
        );
        let before = store.verify_audit(&admin).await.unwrap();
        let mut session = store.session().await.unwrap();
        let artifacts = session.list::<Value>(&admin, "artifact").await.unwrap();
        // Complete public material has no corresponding authenticated Admin
        // registration. Neither decoding it nor the V2 configuration API can
        // mint the private owned capability or authorize a new send.
        let registration = FrozenProviderRegistration::from_record(
            ProviderRegistrationWire::SourceBound(Box::new(provider.clone())),
        );
        assert!(
            matches!(registration.sampling_authority().require_new_dispatch(),
            Err(Error::Conflict(reason)) if reason == "current_provider_source_unavailable")
        );
        assert!(matches!(
            registration
                .verified_sampling_in_session(&mut session, &worker)
                .await,
            Err(Error::NotFound)
        ));
        assert_eq!(
            session.list::<Value>(&admin, "artifact").await.unwrap(),
            artifacts
        );
        session.commit().await.unwrap();
        assert!(
            matches!(FormalRegistry::register_provider_current(&admin, &store, provider.parameters_v2()).await,
            Err(Error::Conflict(reason)) if reason == "current_provider_source_unavailable")
        );
        assert_eq!(store.verify_audit(&admin).await.unwrap(), before);
        store.close().await;
    }

    #[tokio::test]
    async fn provider_v3_public_material_rederives_source_bytes_without_authority() {
        let (_directory, store, worker, f, _request) = diagnostic_fixture().await;
        let current = provider_content(&f);
        for derived in [
            current.check_recorded_source(&worker),
            current.require_current_source(&worker),
        ] {
            assert_eq!(
                serde_json::to_vec(&derived.unwrap()).unwrap(),
                serde_json::to_vec(&current).unwrap()
            );
        }
        assert_eq!(
            current.model_digest,
            evo_core::canonical_fingerprint(&current.model_identity_material).unwrap()
        );
        // Neither check accepts any field edited on its own.
        let both = |changed: &RegisteredExternalProviderV3| {
            [
                changed.check_recorded_source(&worker),
                changed.require_current_source(&worker),
            ]
        };
        let edit = |path: &[&str], value: serde_json::Value| {
            let mut wire = serde_json::to_value(&current).unwrap();
            let mut at = &mut wire;
            for key in path {
                at = &mut at[*key];
            }
            assert_ne!(*at, value, "{path:?}");
            *at = value;
            serde_json::from_value::<RegisteredExternalProviderV3>(wire).unwrap()
        };
        let mut edits = vec![];
        for prefix in [None, Some("model_identity_material")] {
            for (field, value) in [
                (
                    "endpoint",
                    serde_json::json!("https://other.fixture.invalid/v1/chat/completions"),
                ),
                ("provider_model", serde_json::json!("another-value")),
                ("pricing_version", serde_json::json!("another-value")),
                ("currency", serde_json::json!("EUR")),
                ("input_micros_per_million_tokens", serde_json::json!(2)),
                ("output_micros_per_million_tokens", serde_json::json!(2)),
                ("max_output_tokens", serde_json::json!(257)),
                ("request_timeout_seconds", serde_json::json!(31)),
                (
                    "transport_code_digest",
                    serde_json::json!(hash(b"another content")),
                ),
                (
                    "sampling_digest",
                    serde_json::json!(hash(b"another content")),
                ),
            ] {
                edits.push(prefix.into_iter().chain([field]).collect::<Vec<_>>());
                let changed = edit(edits.last().unwrap(), value);
                for refusal in both(&changed) {
                    // A top-level sampling digest is refused by the public
                    // field guard, before anything is recomputed.
                    if edits.last().unwrap() == &["sampling_digest"] {
                        assert!(matches!(refusal, Err(Error::Forbidden)), "{refusal:?}");
                    } else {
                        assert!(
                            matches!(&refusal, Err(Error::Conflict(reason))
                            if reason == "provider source material does not recompute"),
                            "{:?}: {refusal:?}",
                            edits.last().unwrap()
                        );
                    }
                }
            }
        }
        for refusal in both(&edit(
            &["model_digest"],
            serde_json::json!(hash(b"another content")),
        )) {
            assert!(matches!(refusal, Err(Error::Conflict(reason))
                if reason == "provider source material does not recompute"));
        }
        // A record that another build would have written: consistent with the
        // digest it carries, so it is history, but not a current source.
        let with_digest = |digest: &str| {
            let mut other = current.clone();
            other.transport_code_digest = digest.into();
            other.model_identity_material.transport_code_digest = digest.into();
            other.model_digest =
                evo_core::canonical_fingerprint(&other.model_identity_material).unwrap();
            other
        };
        let other = with_digest(&hash(b"another build"));
        assert_eq!(
            serde_json::to_vec(&other.check_recorded_source(&worker).unwrap()).unwrap(),
            serde_json::to_vec(&other).unwrap()
        );
        assert!(matches!(
            other.require_current_source(&worker),
            Err(Error::Conflict(reason))
                if reason == "provider was registered by another build; register it again"
        ));
        for digest in [
            hash(b"another build").to_uppercase(),
            hash(b"another build")[..63].to_string(),
            format!("{}g", &hash(b"another build")[..63]),
            "another-build".into(),
        ] {
            for refusal in both(&with_digest(&digest)) {
                assert!(
                    matches!(&refusal, Err(Error::Invalid(reason))
                    if reason == "expected lowercase SHA256"),
                    "{digest}: {refusal:?}"
                );
            }
        }
        // Changing the original configuration rederives a different complete
        // identity, but still supplies content only, never dispatch authority.
        let mut parameters = current.parameters_v2();
        parameters.max_output_tokens += 1;
        let another = RegisteredExternalProviderV3::from_configuration(parameters).unwrap();
        assert_ne!(another.model_digest, current.model_digest);
        another.require_current_source(&worker).unwrap();
        store.close().await;
    }
}

#[cfg(test)]
mod serving_principal_tests {
    use super::*;
    use serde_json::json;

    fn vectors(name: &str) -> Value {
        let root = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../conformance-vectors/formal-socket/"
        );
        serde_json::from_slice(&std::fs::read(format!("{root}{name}")).unwrap()).unwrap()
    }

    fn instances(list: &str, schema: &str) -> Vec<(String, Value)> {
        vectors("cases.json")[list]
            .as_array()
            .unwrap()
            .iter()
            .filter(|case| case["schema"] == schema)
            .map(|case| {
                let id = case["id"].as_str().unwrap_or("valid").to_owned();
                (id, case["instance"].clone())
            })
            .collect()
    }

    fn packaged_host() -> Value {
        instances("valid", "registered-formal-host.v3").remove(0).1
    }

    /// The packaged record holds a placeholder tool source, which the snapshot
    /// rule kept from V2 refuses; this is it with the registered one.
    fn valid_value() -> Value {
        let mut value = packaged_host();
        value["snapshot"]["tool_source"] =
            serde_json::to_value(evo_core::model_protocol::registered_chat_wire_v1_tool_source())
                .unwrap();
        value["id"] = json!("");
        let host: RegisteredFormalHostV3 = serde_json::from_value(value.clone()).unwrap();
        value["id"] = json!(host.recompute_id().unwrap());
        value
    }

    fn valid_host() -> RegisteredFormalHostV3 {
        serde_json::from_value(valid_value()).unwrap()
    }

    /// Makes on `target` the change that turns `from` into `to`.
    fn apply_change(target: &mut Value, from: &Value, to: &Value) {
        match (from.as_object(), to.as_object()) {
            (Some(from), Some(to)) if target.is_object() => {
                let target = target.as_object_mut().unwrap();
                for key in from.keys().filter(|key| !to.contains_key(*key)) {
                    target.remove(key);
                }
                for (key, value) in to {
                    match from.get(key) {
                        Some(old) if old == value => {}
                        Some(old) if target.contains_key(key) => {
                            apply_change(target.get_mut(key).unwrap(), old, value);
                        }
                        _ => {
                            target.insert(key.clone(), value.clone());
                        }
                    }
                }
            }
            _ => *target = to.clone(),
        }
    }

    fn reidentified(mut host: RegisteredFormalHostV3) -> RegisteredFormalHostV3 {
        host.id = host.recompute_id().unwrap();
        host
    }

    #[test]
    fn the_fixed_id_and_field_order() {
        let case = vectors("derived-ids.json")["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["id"] == "registered_formal_host_v3_id")
            .unwrap()
            .clone();
        let mut input = case["input"].clone();
        input["id"] = json!("");
        let host: RegisteredFormalHostV3 = serde_json::from_value(input).unwrap();
        assert_eq!(host.recompute_id().unwrap(), case["expected"]);

        // The twenty-five V2 names in their order, then the new one.
        let mut host = valid_host();
        let written = serde_json::to_string(&host).unwrap();
        host.schema_version = HOST_SCHEMA_V2.into();
        let v2: RegisteredFormalHostV2 = {
            let mut value = serde_json::to_value(&host).unwrap();
            value.as_object_mut().unwrap().remove("serving_principal");
            serde_json::from_value(value).unwrap()
        };
        let prefix = serde_json::to_string(&v2)
            .unwrap()
            .replace(HOST_SCHEMA_V2, HOST_SCHEMA_V3);
        let prefix = prefix.strip_suffix('}').unwrap();
        assert!(written.starts_with(&format!("{prefix},\"serving_principal\":{{")));
    }

    #[test]
    fn the_packaged_valid_records_are_accepted() {
        let serving = instances("valid", "serving-principal");
        assert_eq!(serving.len(), 1);
        for (_, instance) in serving {
            let principal: ServingPrincipal = serde_json::from_value(instance).unwrap();
            principal.validate().unwrap();
        }
        // Its shape and id are accepted as packaged; its snapshot is not one
        // that a registered host may hold.
        let packaged: RegisteredFormalHostV3 = serde_json::from_value(packaged_host()).unwrap();
        assert_eq!(packaged.id, packaged.recompute_id().unwrap());
        assert!(packaged.validate_content().is_err());
        valid_host().validate_content().unwrap();
    }

    #[test]
    fn every_packaged_invalid_serving_principal_is_refused() {
        let cases = instances("invalid", "serving-principal");
        assert_eq!(cases.len(), 27);
        let accepted: Vec<&String> = cases
            .iter()
            .filter(|(_, instance)| {
                serde_json::from_value::<ServingPrincipal>(instance.clone())
                    .is_ok_and(|principal| principal.validate().is_ok())
            })
            .map(|(id, _)| id)
            .collect();
        assert!(accepted.is_empty(), "{accepted:?}");
    }

    #[test]
    fn every_packaged_invalid_host_is_refused_for_its_field() {
        let cases = instances("invalid", "registered-formal-host.v3");
        assert_eq!(cases.len(), 151);
        let (packaged, base) = (packaged_host(), valid_value());
        serde_json::from_value::<RegisteredFormalHostV3>(base.clone())
            .unwrap()
            .validate_content()
            .unwrap();
        let accepted: Vec<&String> = cases
            .iter()
            .filter(|(_, instance)| {
                let mut value = base.clone();
                apply_change(&mut value, &packaged, instance);
                assert_ne!(value, base);
                let id_is_under_test = value.get("id") != base.get("id");
                let Ok(mut host) = serde_json::from_value::<RegisteredFormalHostV3>(value) else {
                    return false;
                };
                // Give the record its own id, so that only the field under test
                // can refuse it.
                if !id_is_under_test {
                    host = reidentified(host);
                }
                host.validate_content().is_ok()
            })
            .map(|(id, _)| id)
            .collect();
        assert!(accepted.is_empty(), "{accepted:?}");
    }

    #[test]
    fn a_missing_or_unknown_field_is_refused() {
        let value = serde_json::to_value(valid_host()).unwrap();
        for field in [
            "uid",
            "actor",
            "code_digest",
            "workspace",
            "principal",
            "credential_environment_key",
        ] {
            let mut missing = value.clone();
            missing["serving_principal"]
                .as_object_mut()
                .unwrap()
                .remove(field)
                .unwrap();
            assert!(
                serde_json::from_value::<RegisteredFormalHostV3>(missing).is_err(),
                "{field}"
            );
        }
        let mut extra = value.clone();
        extra["serving_principal"]["extra"] = json!(1);
        assert!(serde_json::from_value::<RegisteredFormalHostV3>(extra).is_err());
        let mut extra = value;
        extra["extra"] = json!(1);
        assert!(serde_json::from_value::<RegisteredFormalHostV3>(extra).is_err());
    }

    #[test]
    fn the_id_and_scope_are_checked() {
        let good = valid_host();
        let mut other = good.clone();
        other.authorized_by = "someone-else".into();
        assert!(matches!(other.validate_content(), Err(Error::Conflict(_))));
        let mut other = good.clone();
        other.id = good.id.replace("-v3-", "-v2-");
        assert!(matches!(other.validate_content(), Err(Error::Conflict(_))));
        let mut other = good.clone();
        other.schema_version = HOST_SCHEMA_V2.into();
        assert!(reidentified(other).validate_content().is_err());
        let mut other = good;
        other.snapshot.host_id = "host-2".into();
        assert!(reidentified(other).validate_content().is_err());
    }

    #[test]
    fn the_serving_process_is_none_of_host_grader_or_administrator() {
        let good = valid_host();
        for uid in [good.host_uid, good.grader_uid, good.administrator_uid] {
            let mut host = good.clone();
            host.serving_principal.uid = uid;
            assert!(matches!(
                reidentified(host).validate_content(),
                Err(Error::Forbidden)
            ));
        }
        for workspace in [good.host_workspace.clone(), good.grader_workspace.clone()] {
            let mut host = good.clone();
            host.serving_principal.workspace = workspace;
            assert!(matches!(
                reidentified(host).validate_content(),
                Err(Error::Forbidden)
            ));
        }
    }

    /// The valid record with its four principals registered around it.
    fn paired() -> (RegisteredFormalHostV3, RegisteredPrincipalSet) {
        let mut host = valid_host();
        let principal = |uid, actor: &str, identity: &str, secret: &str| RegisteredPrincipal {
            uid,
            actor: actor.into(),
            principal: identity.into(),
            credential_digest: hash(secret.as_bytes()),
        };
        let mut set = RegisteredPrincipalSet {
            id: String::new(),
            schema_version: PRINCIPALS_SCHEMA.into(),
            namespace: host.namespace.clone(),
            host_registration_id: String::new(),
            version: 1,
            host: principal(host.host_uid, "host-a", &host.host_principal, "h"),
            grader: principal(host.grader_uid, "grader-a", &host.grader_principal, "g"),
            administrator: principal(
                host.administrator_uid,
                "admin-a",
                &host.administrator_principal,
                "a",
            ),
            worker: principal(
                host.serving_principal.uid,
                "worker-a",
                &host.worker_principal,
                "w",
            ),
        };
        host.credential_binding_digest = set.credential_binding_digest_v2().unwrap();
        rebind(&mut host, &mut set);
        (host, set)
    }

    fn rebind(host: &mut RegisteredFormalHostV3, set: &mut RegisteredPrincipalSet) {
        host.id = host.recompute_id().unwrap();
        set.host_registration_id = host.id.clone();
        set.id = format!("formal-principals-{}", host.id);
    }

    #[test]
    fn the_set_and_the_serving_process_pair() {
        let (host, set) = paired();
        set.validate_serving_host(&host).unwrap();
    }

    fn refused(change: impl FnOnce(&mut RegisteredFormalHostV3, &mut RegisteredPrincipalSet)) {
        let (mut host, mut set) = paired();
        change(&mut host, &mut set);
        host.credential_binding_digest = set.credential_binding_digest_v2().unwrap();
        rebind(&mut host, &mut set);
        assert!(set.validate_serving_host(&host).is_err());
    }

    #[test]
    fn the_serving_process_is_distinct_from_every_principal() {
        refused(|host, _| host.serving_principal.uid = 999);
        for index in 0..4 {
            let pick = move |set: &RegisteredPrincipalSet| {
                [&set.host, &set.grader, &set.administrator, &set.worker][index].clone()
            };
            refused(move |host, set| host.serving_principal.actor = pick(set).actor);
            refused(move |host, set| {
                host.serving_principal.principal = pick(set).credential_digest
            });
        }
    }

    #[test]
    fn reserved_names_are_refused_for_all_five() {
        for name in RESERVED_ACTORS {
            refused(|host, _| host.serving_principal.actor = name.into());
            refused(|_, set| set.host.actor = name.into());
            refused(|_, set| set.grader.actor = name.into());
            refused(|_, set| set.administrator.actor = name.into());
            refused(|_, set| set.worker.actor = name.into());
        }
    }

    #[test]
    fn the_four_principal_rules_still_hold() {
        refused(|_, set| set.host.actor = set.grader.actor.clone());
        refused(|_, set| set.host.credential_digest = set.grader.credential_digest.clone());
        refused(|_, set| set.worker.uid = set.grader.uid);
        refused(|_, set| set.version = 0);
        refused(|_, set| set.namespace = "other".into());
        let (mut host, mut set) = paired();
        host.credential_binding_digest = "0".repeat(64);
        rebind(&mut host, &mut set);
        assert!(set.validate_serving_host(&host).is_err());
        let (host, mut set) = paired();
        set.host_registration_id = "formal-host-v3-other".into();
        assert!(set.validate_serving_host(&host).is_err());
    }
}

#[cfg(test)]
mod serving_witness_observation_tests {
    use super::*;
    use serde_json::json;

    fn vectors(name: &str) -> Value {
        let root = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../conformance-vectors/formal-socket/"
        );
        serde_json::from_slice(&std::fs::read(format!("{root}{name}")).unwrap()).unwrap()
    }

    fn instances(list: &str, schema: &str) -> Vec<(String, Value)> {
        vectors("cases.json")[list]
            .as_array()
            .unwrap()
            .iter()
            .filter(|case| case["schema"] == schema)
            .map(|case| {
                let id = case["id"].as_str().unwrap_or("valid").to_owned();
                (id, case["instance"].clone())
            })
            .collect()
    }

    fn apply_change(target: &mut Value, from: &Value, to: &Value) {
        match (from.as_object(), to.as_object()) {
            (Some(from), Some(to)) if target.is_object() => {
                let target = target.as_object_mut().unwrap();
                for key in from.keys().filter(|key| !to.contains_key(*key)) {
                    target.remove(key);
                }
                for (key, value) in to {
                    match from.get(key) {
                        Some(old) if old == value => {}
                        Some(old) if target.contains_key(key) => {
                            apply_change(target.get_mut(key).unwrap(), old, value);
                        }
                        _ => {
                            target.insert(key.clone(), value.clone());
                        }
                    }
                }
            }
            _ => *target = to.clone(),
        }
    }

    pub(super) fn valid_v3_host_and_set(
        serving_uid: u32,
        serving_code_digest: String,
        serving_workspace: String,
        serving_key: &str,
        serving_secret: &str,
    ) -> (RegisteredFormalHostV3, RegisteredPrincipalSet) {
        let mut value = instances("valid", "registered-formal-host.v3").remove(0).1;
        value["snapshot"]["tool_source"] =
            serde_json::to_value(evo_core::model_protocol::registered_chat_wire_v1_tool_source())
                .unwrap();
        value["id"] = json!("");
        let mut host: RegisteredFormalHostV3 = serde_json::from_value(value).unwrap();
        host.host_uid = serving_uid.wrapping_add(11);
        host.grader_uid = serving_uid.wrapping_add(12);
        host.administrator_uid = serving_uid.wrapping_add(13);
        host.serving_principal = ServingPrincipal {
            uid: serving_uid,
            actor: "serving-a".into(),
            code_digest: serving_code_digest,
            workspace: serving_workspace,
            principal: hash(serving_secret.as_bytes()),
            credential_environment_key: serving_key.into(),
        };
        let principal = |uid, actor: &str, identity: &str, secret: &str| RegisteredPrincipal {
            uid,
            actor: actor.into(),
            principal: identity.into(),
            credential_digest: hash(secret.as_bytes()),
        };
        let mut set = RegisteredPrincipalSet {
            id: String::new(),
            schema_version: PRINCIPALS_SCHEMA.into(),
            namespace: host.namespace.clone(),
            host_registration_id: String::new(),
            version: 1,
            host: principal(
                host.host_uid,
                "host-a",
                &host.host_principal,
                "host-fixture-secret-32-bytes-minimum!",
            ),
            grader: principal(
                host.grader_uid,
                "grader-a",
                &host.grader_principal,
                "grader-fixture-secret-32-bytes-min!",
            ),
            administrator: principal(
                host.administrator_uid,
                "admin-a",
                &host.administrator_principal,
                "admin-fixture-secret-32-bytes-mini!",
            ),
            worker: principal(
                host.serving_principal.uid,
                "worker-a",
                &host.worker_principal,
                "worker-fixture-secret-32-bytes-min!",
            ),
        };
        host.credential_binding_digest = set.credential_binding_digest_v2().unwrap();
        host.id = host.recompute_id().unwrap();
        set.host_registration_id = host.id.clone();
        set.id = format!("formal-principals-{}", host.id);
        set.validate_serving_host(&host).unwrap();
        (host, set)
    }

    pub(super) fn valid_v2_host_and_set(
        grader_uid: u32,
        grader_code_digest: String,
        grader_workspace: String,
        grader_key: &str,
        grader_secret: &str,
    ) -> (RegisteredFormalHostV2, RegisteredPrincipalSet) {
        let mut value = instances("valid", "registered-formal-host.v3").remove(0).1;
        value["snapshot"]["tool_source"] =
            serde_json::to_value(evo_core::model_protocol::registered_chat_wire_v1_tool_source())
                .unwrap();
        value.as_object_mut().unwrap().remove("serving_principal");
        value["schema_version"] = json!(HOST_SCHEMA_V2);
        value["id"] = json!("");
        let mut host: RegisteredFormalHostV2 = serde_json::from_value(value).unwrap();
        host.host_uid = grader_uid.wrapping_add(11);
        host.grader_uid = grader_uid;
        host.administrator_uid = grader_uid.wrapping_add(13);
        host.grader_code_digest = grader_code_digest;
        host.grader_workspace = grader_workspace.clone();
        host.grader_workspace_digest = hash(grader_workspace.as_bytes());
        host.grader_credential_environment_key = grader_key.into();
        let principal = |uid, actor: &str, identity: &str, secret: &str| RegisteredPrincipal {
            uid,
            actor: actor.into(),
            principal: identity.into(),
            credential_digest: hash(secret.as_bytes()),
        };
        let mut set = RegisteredPrincipalSet {
            id: String::new(),
            schema_version: PRINCIPALS_SCHEMA.into(),
            namespace: host.namespace.clone(),
            host_registration_id: String::new(),
            version: 1,
            host: principal(
                host.host_uid,
                "host-a",
                &host.host_principal,
                "host-fixture-secret-32-bytes-minimum!",
            ),
            grader: principal(
                host.grader_uid,
                "grader-a",
                &host.grader_principal,
                grader_secret,
            ),
            administrator: principal(
                host.administrator_uid,
                "admin-a",
                &host.administrator_principal,
                "admin-fixture-secret-32-bytes-mini!",
            ),
            worker: principal(
                grader_uid.wrapping_add(14),
                "worker-a",
                &host.worker_principal,
                "worker-fixture-secret-32-bytes-min!",
            ),
        };
        host.credential_binding_digest = set.credential_binding_digest_v2().unwrap();
        host.id = host.recompute_id().unwrap();
        set.host_registration_id = host.id.clone();
        set.id = format!("formal-principals-{}", host.id);
        set.validate_complete_host(&host).unwrap();
        (host, set)
    }

    pub(super) fn observation_v2_json(
        host: &RegisteredFormalHostV3,
        set: &RegisteredPrincipalSet,
        serving_pid: u32,
    ) -> Value {
        json!({
            "id": set.id,
            "schema_version": "rsia.formal_principal_set_observation.v2",
            "namespace": host.namespace,
            "host_digest": fingerprint(host).unwrap(),
            "principals": set,
            "serving_pid": serving_pid,
            "serving_uid": host.serving_principal.uid,
            "serving_executable_digest": host.serving_principal.code_digest,
            "serving_workspace": host.serving_principal.workspace,
        })
    }

    pub(super) async fn put_serving_audit(
        s: &mut Session,
        namespace: &str,
        actor: &str,
        kind: &str,
        id: &str,
        body: &Value,
    ) {
        let ctx = Context::new(namespace, actor, Role::Worker).unwrap();
        let operation = format!(
            "formal.serving.content.v1.{}",
            fingerprint(&(namespace, kind, id)).unwrap()
        );
        let entity = fingerprint(&(namespace, kind, id, content_digest(body).unwrap())).unwrap();
        s.audit(&ctx, &operation, &entity).await.unwrap();
    }

    #[tokio::test]
    async fn serving_witness_fixed_digests_and_worker_forbidden_on_generic_witness() {
        let cases = vectors("fixed-digests.json")["cases"]
            .as_array()
            .unwrap()
            .clone();
        let op_case = cases
            .iter()
            .find(|c| c["id"] == "serving_witness_operation")
            .unwrap();
        let ent_case = cases
            .iter()
            .find(|c| c["id"] == "serving_witness_entity")
            .unwrap();
        let ns = op_case["input"]["namespace"].as_str().unwrap();
        let kind = op_case["input"]["kind"].as_str().unwrap();
        let id = op_case["input"]["id"].as_str().unwrap();
        let body = &ent_case["input"]["body"];

        let expected_op = op_case["expected"].as_str().unwrap();
        let expected_bytes = op_case["expected_bytes"].as_u64().unwrap() as usize;
        let expected_entity = ent_case["expected"].as_str().unwrap();
        assert_eq!(expected_op.len(), expected_bytes);

        let (computed_op, computed_entity) =
            serving_content_witness_coords(ns, kind, id, body).unwrap();
        assert_eq!(computed_op, expected_op);
        assert_eq!(computed_op.len(), expected_bytes);
        assert_eq!(computed_entity, expected_entity);

        // Worker calling write_content_witness or require_content_witness must stay Forbidden.
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("db")).await.unwrap();
        let admin = Context::new(ns, "admin-a", Role::Admin).unwrap();
        let grader = Context::new(ns, "grader-a", Role::Evaluator).unwrap();
        let worker = Context::new(ns, "serving-a", Role::Worker).unwrap();
        let other_worker = Context::new(ns, "worker-a", Role::Worker).unwrap();
        let serving = ServingPrincipal {
            uid: 1000,
            actor: "serving-a".into(),
            code_digest: "1".repeat(64),
            workspace: "/srv/serving".into(),
            principal: "2".repeat(64),
            credential_environment_key: "SERVING_KEY".into(),
        };
        let mut s = store.session().await.unwrap();
        assert!(matches!(
            write_content_witness(&mut s, &worker, kind, id, body).await,
            Err(Error::Forbidden)
        ));
        assert!(matches!(
            require_content_witness(&mut s, &worker, kind, id, body, Role::Worker).await,
            Err(Error::Forbidden)
        ));
        // write_serving_content_witness rejects wrong role or wrong actor with zero writes.
        assert!(matches!(
            write_serving_content_witness(&mut s, &grader, &serving, kind, id, body).await,
            Err(Error::Forbidden)
        ));
        assert!(matches!(
            write_serving_content_witness(&mut s, &admin, &serving, kind, id, body).await,
            Err(Error::Forbidden)
        ));
        assert!(matches!(
            write_serving_content_witness(&mut s, &other_worker, &serving, kind, id, body).await,
            Err(Error::Forbidden)
        ));
        s.commit().await.unwrap();
        assert_eq!(store.verify_audit(&admin).await.unwrap(), 0);

        // Dedicated write_serving_content_witness writes exact fixed-digest operation & entity.
        let mut s = store.session().await.unwrap();
        s.put(&worker, kind, id, worker.actor(), body)
            .await
            .unwrap();
        write_serving_content_witness(&mut s, &worker, &serving, kind, id, body)
            .await
            .unwrap();
        assert!(
            s.has_role_audit_witness(&admin, Role::Worker, expected_op, expected_entity)
                .await
                .unwrap()
        );
        require_serving_content_witness(&mut s, &admin, &serving, kind, id, body)
            .await
            .unwrap();
        s.commit().await.unwrap();
        assert_eq!(store.verify_audit(&admin).await.unwrap(), 1);
        store.close().await;
    }

    #[test]
    fn observation_v2_conformance_vectors_field_order_and_supported_node_schema() {
        // 1 valid packaged observation.v2 record.
        let valid_cases = instances("valid", "formal-principal-set-observation.v2");
        assert_eq!(valid_cases.len(), 1);
        let packaged_valid = valid_cases[0].1.clone();
        let parsed: PrincipalSetObservationV2 =
            serde_json::from_value(packaged_valid.clone()).unwrap();
        parsed.validate_shape().unwrap();
        let serialized = serde_json::to_string(&parsed).unwrap();
        const EXPECTED_V2_WIRE: &str = r#"{"id":"formal-principals-h1","schema_version":"rsia.formal_principal_set_observation.v2","namespace":"ns_a","host_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","principals":{"id":"formal-principals-h1","schema_version":"rsia.registered_formal_principals.v1","namespace":"ns_a","host_registration_id":"h1","version":1,"host":{"uid":0,"actor":"host","principal":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","credential_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"grader":{"uid":1,"actor":"grader","principal":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","credential_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"administrator":{"uid":2,"actor":"administrator","principal":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","credential_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"worker":{"uid":3,"actor":"worker","principal":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","credential_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},"serving_pid":9,"serving_uid":1,"serving_executable_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","serving_workspace":"/srv/s"}"#;
        assert_eq!(serialized, EXPECTED_V2_WIRE);
        let canonical_roundtrip =
            serde_json::to_vec(&serde_json::to_value(&parsed).unwrap()).unwrap();
        let canonical_packaged = serde_json::to_vec(&packaged_valid).unwrap();
        assert_eq!(canonical_roundtrip, canonical_packaged);
        assert_eq!(
            supported_node_schema("artifact", &parsed.id, &packaged_valid).unwrap(),
            PRINCIPAL_SET_OBSERVATION_SCHEMA_V2
        );

        // All 108 invalid packaged observation.v2 vectors must be refused.
        let invalid_cases = instances("invalid", "formal-principal-set-observation.v2");
        assert_eq!(invalid_cases.len(), 108);
        let accepted: Vec<&String> = invalid_cases
            .iter()
            .filter(|(_, instance)| {
                let mut mutated = packaged_valid.clone();
                apply_change(&mut mutated, &packaged_valid, instance);
                serde_json::from_value::<PrincipalSetObservationV2>(mutated)
                    .is_ok_and(|obs| obs.validate_shape().is_ok())
            })
            .map(|(id, _)| id)
            .collect();
        assert!(
            accepted.is_empty(),
            "accepted invalid observation.v2 vectors: {accepted:?}"
        );

        // supported_node_schema accepts valid V3 host and refuses extra keys.
        let (v3_host, _) = valid_v3_host_and_set(
            3050,
            hash(b"v3-bin"),
            "/srv/v3".into(),
            "SERVING_KEY",
            "serving-fixture-secret-32-bytes-min!",
        );
        let v3_val = serde_json::to_value(&v3_host).unwrap();
        assert_eq!(
            supported_node_schema("artifact", &v3_host.id, &v3_val).unwrap(),
            HOST_SCHEMA_V3
        );
        let mut v3_extra = v3_val;
        v3_extra["extra"] = json!(1);
        assert!(supported_node_schema("artifact", &v3_host.id, &v3_extra).is_err());
    }

    #[tokio::test]
    async fn v1_and_v2_witnesses_and_observation_bytes_stay_byte_for_byte_unchanged() {
        // Pin V1/V2 witness operation strings and entity digest against the fixed vector coordinates.
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("db")).await.unwrap();
        let ns = "ns_a";
        let kind = "artifact";
        let id = "formal-principals-host-1";
        let body = json!({"a": 1});
        let expected_suffix = "1e7a88aedf0775c17b08702f396615a722212d698906a7ae766fa5f89119d386";
        let expected_entity = "e4b5aaa71cba87ce084a0e03191762f9cef95ad82c16eae333fbdc830bef3b34";
        for (role, actor_name, prefix) in [
            (Role::Admin, "admin-a", "formal.admin.content.v1"),
            (Role::Host, "host-a", "formal.host.content.v1"),
            (Role::Evaluator, "grader-a", "formal.evaluator.content.v1"),
        ] {
            let ctx = Context::new(ns, actor_name, role).unwrap();
            let mut s = store.session().await.unwrap();
            write_content_witness(&mut s, &ctx, kind, id, &body)
                .await
                .unwrap();
            let expected_op = format!("{prefix}.{expected_suffix}");
            assert!(
                s.has_role_audit_witness(&ctx, role, &expected_op, expected_entity)
                    .await
                    .unwrap()
            );
            require_content_witness(&mut s, &ctx, kind, id, &body, role)
                .await
                .unwrap();
            s.commit().await.unwrap();
        }

        // Pin V1/V2 PrincipalSetObservation JSON field names & order.
        let (v2_host, v2_set) = valid_v2_host_and_set(
            2002,
            hash(b"v2-grader-bin"),
            "/srv/v2-grader".into(),
            "UNUSED_V2_KEY",
            "grader-fixture-secret-32-bytes-min!",
        );
        let loaded_v2: LoadedRegisteredFormalHost = v2_host.clone().into();
        let obs_v1 = PrincipalSetObservation {
            id: v2_set.id.clone(),
            schema_version: "rsia.formal_principal_set_observation.v1".into(),
            namespace: v2_host.namespace.clone(),
            host_digest: fingerprint(&loaded_v2).unwrap(),
            principals: v2_set.clone(),
            grader_pid: 42,
            grader_uid: v2_host.grader_uid,
            grader_executable_digest: v2_host.grader_code_digest.clone(),
            grader_workspace: v2_host.grader_workspace.clone(),
        };
        let raw_v1 = serde_json::to_string(&obs_v1).unwrap();
        assert!(raw_v1.contains("\"schema_version\":\"rsia.formal_principal_set_observation.v1\""));
        assert!(raw_v1.contains("\"grader_pid\":42"));
        assert!(!raw_v1.contains("serving_pid"));

        // V2 principal_set accepts Admin + Evaluator witness and refuses Admin + formal.serving.
        let admin =
            Context::new(&v2_host.namespace, &v2_set.administrator.actor, Role::Admin).unwrap();
        let grader =
            Context::new(&v2_host.namespace, &v2_set.grader.actor, Role::Evaluator).unwrap();
        let obs_v1_val = serde_json::to_value(&obs_v1).unwrap();
        let mut s = store.session().await.unwrap();
        s.put(&admin, "artifact", &v2_set.id, admin.actor(), &obs_v1)
            .await
            .unwrap();
        write_content_witness(&mut s, &admin, "artifact", &v2_set.id, &obs_v1)
            .await
            .unwrap();
        // Only formal.serving witness (no Evaluator witness): V2 MUST refuse.
        put_serving_audit(
            &mut s,
            &v2_host.namespace,
            "serving-a",
            "artifact",
            &v2_set.id,
            &obs_v1_val,
        )
        .await;
        assert!(principal_set(&mut s, &admin, &loaded_v2).await.is_err());
        // Adding Evaluator witness: V2 succeeds.
        write_content_witness(&mut s, &grader, "artifact", &v2_set.id, &obs_v1)
            .await
            .unwrap();
        let read_set = principal_set(&mut s, &admin, &loaded_v2).await.unwrap();
        assert_eq!(read_set.id, v2_set.id);
        s.commit().await.unwrap();
        store.close().await;
    }

    #[tokio::test]
    async fn loaded_v3_host_and_observation_v2_principal_set_cross_matrix() {
        let (v3_host, set) = valid_v3_host_and_set(
            3000,
            hash(b"v3-serving-bin"),
            "/srv/v3-serving".into(),
            "RSIA_TEST_SERVING_KEY",
            "serving-fixture-secret-32-bytes-min!",
        );
        let loaded_v3: LoadedRegisteredFormalHost =
            serde_json::from_value(serde_json::to_value(&v3_host).unwrap()).unwrap();
        assert_eq!(loaded_v3.schema_version, HOST_SCHEMA_V3);

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("db")).await.unwrap();
        let admin =
            Context::new(&v3_host.namespace, &set.administrator.actor, Role::Admin).unwrap();
        let grader = Context::new(&v3_host.namespace, &set.grader.actor, Role::Evaluator).unwrap();
        let serving = Context::new(
            &v3_host.namespace,
            &v3_host.serving_principal.actor,
            Role::Worker,
        )
        .unwrap();
        let obs = observation_v2_json(&v3_host, &set, 77);

        // 1) Cross-matrix: V3 observation with Admin + Evaluator witness only -> REFUSED.
        {
            let mut s = store.session().await.unwrap();
            s.put(&serving, "artifact", &set.id, serving.actor(), &obs)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &set.id, &obs)
                .await
                .unwrap();
            write_content_witness(&mut s, &grader, "artifact", &set.id, &obs)
                .await
                .unwrap();
            assert!(principal_set(&mut s, &admin, &loaded_v3).await.is_err());
        }

        // 2) Cross-matrix: V3 observation with Admin + formal.serving witness, wrong owner -> REFUSED.
        for bad_owner in [admin.actor(), set.worker.actor.as_str(), grader.actor()] {
            let mut s = store.session().await.unwrap();
            s.put(&admin, "artifact", &set.id, bad_owner, &obs)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &set.id, &obs)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &set.id,
                &obs,
            )
            .await;
            assert!(
                principal_set(&mut s, &admin, &loaded_v3).await.is_err(),
                "wrong owner {bad_owner} must be refused"
            );
        }

        // 3) Cross-matrix: missing witness (missing serving witness OR missing Admin witness) -> REFUSED.
        {
            let mut s = store.session().await.unwrap();
            s.put(&serving, "artifact", &set.id, serving.actor(), &obs)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &set.id, &obs)
                .await
                .unwrap();
            assert!(principal_set(&mut s, &admin, &loaded_v3).await.is_err());
        }
        {
            let mut s = store.session().await.unwrap();
            s.put(&serving, "artifact", &set.id, serving.actor(), &obs)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &set.id,
                &obs,
            )
            .await;
            assert!(principal_set(&mut s, &admin, &loaded_v3).await.is_err());
        }

        // 4) Extra unknown JSON field in V3 observation -> REFUSED.
        {
            let mut bad_obs = obs.clone();
            bad_obs["extra"] = json!(1);
            let mut s = store.session().await.unwrap();
            s.put(&serving, "artifact", &set.id, serving.actor(), &bad_obs)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &set.id, &bad_obs)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &set.id,
                &bad_obs,
            )
            .await;
            assert!(principal_set(&mut s, &admin, &loaded_v3).await.is_err());
        }

        // 5) Semantic & schema refusals on stored V3 observation in principal_set:
        // v1 schema, grader_field, wrong serving_uid / code_digest / workspace / pid=0 / host_digest / namespace.
        let semantic_cases: Vec<(&str, Value)> = vec![
            ("grader_field", {
                let mut v = obs.clone();
                v["grader_uid"] = json!(v3_host.grader_uid);
                v
            }),
            (
                "v1_schema_on_v3_host",
                serde_json::to_value(PrincipalSetObservation {
                    id: set.id.clone(),
                    schema_version: "rsia.formal_principal_set_observation.v1".into(),
                    namespace: v3_host.namespace.clone(),
                    host_digest: fingerprint(&loaded_v3).unwrap(),
                    principals: set.clone(),
                    grader_pid: 77,
                    grader_uid: v3_host.grader_uid,
                    grader_executable_digest: v3_host.grader_code_digest.clone(),
                    grader_workspace: v3_host.grader_workspace.clone(),
                })
                .unwrap(),
            ),
            ("wrong_serving_uid", {
                let mut v = obs.clone();
                v["serving_uid"] = json!(v3_host.grader_uid);
                v
            }),
            ("wrong_serving_executable_digest", {
                let mut v = obs.clone();
                v["serving_executable_digest"] = json!(v3_host.grader_code_digest);
                v
            }),
            ("wrong_serving_workspace", {
                let mut v = obs.clone();
                v["serving_workspace"] = json!(v3_host.grader_workspace);
                v
            }),
            ("zero_serving_pid", {
                let mut v = obs.clone();
                v["serving_pid"] = json!(0);
                v
            }),
            ("wrong_host_digest", {
                let mut v = obs.clone();
                v["host_digest"] = json!(hash(b"other-host"));
                v
            }),
            ("wrong_namespace", {
                let mut v = obs.clone();
                v["namespace"] = json!("other_ns");
                v
            }),
        ];
        for (label, bad_obs) in semantic_cases {
            let mut s = store.session().await.unwrap();
            s.put(&serving, "artifact", &set.id, serving.actor(), &bad_obs)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &set.id, &bad_obs)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &set.id,
                &bad_obs,
            )
            .await;
            assert!(
                principal_set(&mut s, &admin, &loaded_v3).await.is_err(),
                "principal_set must refuse {label}"
            );
        }

        // 6) require_registered_admin must refuse V3 host when principal set is absent.
        {
            let mut s = store.session().await.unwrap();
            assert!(matches!(
                require_registered_admin(&mut s, &admin, &loaded_v3).await,
                Err(Error::Forbidden)
            ));
        }

        // 7) Valid V3 observation with owner == serving.actor and Admin + formal.serving -> ACCEPTED.
        {
            let mut s = store.session().await.unwrap();
            s.put(&serving, "artifact", &set.id, serving.actor(), &obs)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &set.id, &obs)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &set.id,
                &obs,
            )
            .await;
            let loaded = principal_set(&mut s, &admin, &loaded_v3).await.unwrap();
            assert_eq!(loaded.id, set.id);
            assert_eq!(loaded.worker.uid, v3_host.serving_principal.uid);
        }
        store.close().await;
    }

    #[tokio::test]
    async fn require_principal_action_v3_and_v2_cross_matrix_and_authority_fields() {
        let (v3_host, v3_set) = valid_v3_host_and_set(
            3100,
            hash(b"v3-serving-bin"),
            "/srv/v3-serving".into(),
            "RSIA_TEST_SERVING_KEY",
            "serving-fixture-secret-32-bytes-min!",
        );
        let loaded_v3: LoadedRegisteredFormalHost =
            serde_json::from_value(serde_json::to_value(&v3_host).unwrap()).unwrap();
        let (v2_host, v2_set) = valid_v2_host_and_set(
            3202,
            hash(b"v2-grader-bin"),
            "/srv/v2-grader".into(),
            "UNUSED_V2_KEY",
            "grader-fixture-secret-32-bytes-min!",
        );
        let loaded_v2: LoadedRegisteredFormalHost = v2_host.clone().into();

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("db")).await.unwrap();
        let admin =
            Context::new(&v3_host.namespace, &v3_set.administrator.actor, Role::Admin).unwrap();
        let grader =
            Context::new(&v3_host.namespace, &v3_set.grader.actor, Role::Evaluator).unwrap();
        let serving = Context::new(
            &v3_host.namespace,
            &v3_host.serving_principal.actor,
            Role::Worker,
        )
        .unwrap();
        let subject_id = "subject-v3-1";
        let subject_body = json!({"schema_version": "rsia.fixture.v1", "id": subject_id});

        // Seed both V3 and V2 principal set observations.
        {
            let mut s = store.session().await.unwrap();
            let obs_v2 = observation_v2_json(&v3_host, &v3_set, 88);
            s.put(&serving, "artifact", &v3_set.id, serving.actor(), &obs_v2)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &v3_set.id, &obs_v2)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &v3_set.id,
                &obs_v2,
            )
            .await;

            let obs_v1 = PrincipalSetObservation {
                id: v2_set.id.clone(),
                schema_version: "rsia.formal_principal_set_observation.v1".into(),
                namespace: v2_host.namespace.clone(),
                host_digest: fingerprint(&loaded_v2).unwrap(),
                principals: v2_set.clone(),
                grader_pid: 89,
                grader_uid: v2_host.grader_uid,
                grader_executable_digest: v2_host.grader_code_digest.clone(),
                grader_workspace: v2_host.grader_workspace.clone(),
            };
            s.put(&admin, "artifact", &v2_set.id, admin.actor(), &obs_v1)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &v2_set.id, &obs_v1)
                .await
                .unwrap();
            write_content_witness(&mut s, &grader, "artifact", &v2_set.id, &obs_v1)
                .await
                .unwrap();
            s.commit().await.unwrap();
        }

        let action_id = principal_action_id("artifact", subject_id, Role::Admin).unwrap();
        let make_v3_action = || PrincipalAction {
            id: action_id.clone(),
            schema_version: PRINCIPAL_ACTION_SCHEMA.into(),
            namespace: v3_host.namespace.clone(),
            host_registration_id: v3_host.id.clone(),
            host_digest: fingerprint(&loaded_v3).unwrap(),
            principal_set_digest: v3_set.binding_digest().unwrap(),
            role: Role::Admin,
            actor: v3_set.administrator.actor.clone(),
            uid: v3_set.administrator.uid,
            principal: v3_set.administrator.principal.clone(),
            credential_digest: v3_set.administrator.credential_digest.clone(),
            subject_kind: "artifact".into(),
            subject_id: subject_id.into(),
            subject_content_digest: content_digest(&subject_body).unwrap(),
            operation: "register_provider".into(),
            authenticated_request_digest: hash(b"req-v3"),
            peer_uid: v3_set.administrator.uid,
            peer_gid: Some(10),
            peer_pid: Some(11),
            authority_pid: 99,
            authority_uid: v3_host.serving_principal.uid,
            authority_executable_digest: v3_host.serving_principal.code_digest.clone(),
        };

        // Cross-matrix 1: V3 action with Evaluator witness only -> REFUSED.
        {
            let action = make_v3_action();
            let mut s = store.session().await.unwrap();
            s.put(&serving, "artifact", &action.id, serving.actor(), &action)
                .await
                .unwrap();
            write_content_witness(&mut s, &grader, "artifact", &action.id, &action)
                .await
                .unwrap();
            assert!(
                require_principal_action(
                    &mut s,
                    &admin,
                    &loaded_v3,
                    "artifact",
                    subject_id,
                    &subject_body,
                    Role::Admin,
                )
                .await
                .is_err()
            );
        }

        // Cross-matrix 2: V2 action with formal.serving witness only -> REFUSED.
        {
            let v2_action = PrincipalAction {
                id: action_id.clone(),
                schema_version: PRINCIPAL_ACTION_SCHEMA.into(),
                namespace: v2_host.namespace.clone(),
                host_registration_id: v2_host.id.clone(),
                host_digest: fingerprint(&loaded_v2).unwrap(),
                principal_set_digest: v2_set.binding_digest().unwrap(),
                role: Role::Admin,
                actor: v2_set.administrator.actor.clone(),
                uid: v2_set.administrator.uid,
                principal: v2_set.administrator.principal.clone(),
                credential_digest: v2_set.administrator.credential_digest.clone(),
                subject_kind: "artifact".into(),
                subject_id: subject_id.into(),
                subject_content_digest: content_digest(&subject_body).unwrap(),
                operation: "register_provider".into(),
                authenticated_request_digest: hash(b"req-v2"),
                peer_uid: v2_set.administrator.uid,
                peer_gid: Some(10),
                peer_pid: Some(11),
                authority_pid: 99,
                authority_uid: v2_set.grader.uid,
                authority_executable_digest: v2_host.grader_code_digest.clone(),
            };
            let v2_val = serde_json::to_value(&v2_action).unwrap();
            let mut s = store.session().await.unwrap();
            s.put(
                &grader,
                "artifact",
                &v2_action.id,
                grader.actor(),
                &v2_action,
            )
            .await
            .unwrap();
            put_serving_audit(
                &mut s,
                &v2_host.namespace,
                "serving-a",
                "artifact",
                &v2_action.id,
                &v2_val,
            )
            .await;
            assert!(
                require_principal_action(
                    &mut s,
                    &admin,
                    &loaded_v2,
                    "artifact",
                    subject_id,
                    &subject_body,
                    Role::Admin,
                )
                .await
                .is_err()
            );
        }

        // Cross-matrix 3: V3 action with formal.serving witness but owner != serving.actor -> REFUSED.
        {
            let action = make_v3_action();
            let val = serde_json::to_value(&action).unwrap();
            let mut s = store.session().await.unwrap();
            s.put(&grader, "artifact", &action.id, grader.actor(), &action)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &action.id,
                &val,
            )
            .await;
            assert!(
                require_principal_action(
                    &mut s,
                    &admin,
                    &loaded_v3,
                    "artifact",
                    subject_id,
                    &subject_body,
                    Role::Admin,
                )
                .await
                .is_err()
            );
        }

        // Cross-matrix 4: V3 action with missing witness -> REFUSED.
        {
            let action = make_v3_action();
            let mut s = store.session().await.unwrap();
            s.put(&serving, "artifact", &action.id, serving.actor(), &action)
                .await
                .unwrap();
            assert!(
                require_principal_action(
                    &mut s,
                    &admin,
                    &loaded_v3,
                    "artifact",
                    subject_id,
                    &subject_body,
                    Role::Admin,
                )
                .await
                .is_err()
            );
        }

        // Place 6: V3 action with grader uid or grader code digest instead of serving -> REFUSED.
        for mutate in [
            Box::new(|a: &mut PrincipalAction, h: &RegisteredFormalHostV3| {
                a.authority_uid = h.grader_uid;
            }) as Box<dyn Fn(&mut PrincipalAction, &RegisteredFormalHostV3)>,
            Box::new(|a: &mut PrincipalAction, h: &RegisteredFormalHostV3| {
                a.authority_executable_digest = h.grader_code_digest.clone();
            }),
        ] {
            let mut action = make_v3_action();
            mutate(&mut action, &v3_host);
            let val = serde_json::to_value(&action).unwrap();
            let mut s = store.session().await.unwrap();
            s.put(&serving, "artifact", &action.id, serving.actor(), &action)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &action.id,
                &val,
            )
            .await;
            assert!(
                require_principal_action(
                    &mut s,
                    &admin,
                    &loaded_v3,
                    "artifact",
                    subject_id,
                    &subject_body,
                    Role::Admin,
                )
                .await
                .is_err()
            );
        }

        // Unknown extra JSON key in V3 PrincipalAction -> REFUSED.
        {
            let mut action_val = serde_json::to_value(make_v3_action()).unwrap();
            action_val["extra"] = json!(1);
            let mut s = store.session().await.unwrap();
            s.put(
                &serving,
                "artifact",
                &action_id,
                serving.actor(),
                &action_val,
            )
            .await
            .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &action_id,
                &action_val,
            )
            .await;
            assert!(
                require_principal_action(
                    &mut s,
                    &admin,
                    &loaded_v3,
                    "artifact",
                    subject_id,
                    &subject_body,
                    Role::Admin,
                )
                .await
                .is_err()
            );
        }

        // Valid V3 action -> ACCEPTED.
        {
            let action = make_v3_action();
            let val = serde_json::to_value(&action).unwrap();
            let mut s = store.session().await.unwrap();
            s.put(&serving, "artifact", &action.id, serving.actor(), &action)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &action.id,
                &val,
            )
            .await;
            let p = require_principal_action(
                &mut s,
                &admin,
                &loaded_v3,
                "artifact",
                subject_id,
                &subject_body,
                Role::Admin,
            )
            .await
            .unwrap();
            assert_eq!(p.actor, v3_set.administrator.actor);
        }
        store.close().await;
    }

    #[tokio::test]
    async fn read_typed_closure_refuses_v3_forged_witnesses_and_accepts_valid_v3() {
        let (v3_host, v3_set) = valid_v3_host_and_set(
            3300,
            hash(b"v3-serving-bin"),
            "/srv/v3-serving".into(),
            "RSIA_TEST_SERVING_KEY",
            "serving-fixture-secret-32-bytes-min!",
        );
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("db")).await.unwrap();
        let admin =
            Context::new(&v3_host.namespace, &v3_set.administrator.actor, Role::Admin).unwrap();
        let grader =
            Context::new(&v3_host.namespace, &v3_set.grader.actor, Role::Evaluator).unwrap();
        let serving = Context::new(
            &v3_host.namespace,
            &v3_host.serving_principal.actor,
            Role::Worker,
        )
        .unwrap();

        let host_val = serde_json::to_value(&v3_host).unwrap();
        let obs_val = observation_v2_json(&v3_host, &v3_set, 55);
        let host_action_id = principal_action_id("artifact", &v3_host.id, Role::Admin).unwrap();
        let host_action = PrincipalAction {
            id: host_action_id.clone(),
            schema_version: PRINCIPAL_ACTION_SCHEMA.into(),
            namespace: v3_host.namespace.clone(),
            host_registration_id: v3_host.id.clone(),
            host_digest: fingerprint(&v3_host).unwrap(),
            principal_set_digest: v3_set.binding_digest().unwrap(),
            role: Role::Admin,
            actor: v3_set.administrator.actor.clone(),
            uid: v3_set.administrator.uid,
            principal: v3_set.administrator.principal.clone(),
            credential_digest: v3_set.administrator.credential_digest.clone(),
            subject_kind: "artifact".into(),
            subject_id: v3_host.id.clone(),
            subject_content_digest: content_digest(&host_val).unwrap(),
            operation: "bootstrap".into(),
            authenticated_request_digest: hash(b"v3-boot-req"),
            peer_uid: v3_set.administrator.uid,
            peer_gid: Some(10),
            peer_pid: Some(11),
            authority_pid: 55,
            authority_uid: v3_host.serving_principal.uid,
            authority_executable_digest: v3_host.serving_principal.code_digest.clone(),
        };
        let host_action_val = serde_json::to_value(&host_action).unwrap();

        // Forgery 1: Evaluator-only witness on v2 observation and V3 action -> REFUSED.
        {
            let mut s = store.session().await.unwrap();
            s.put(&admin, "artifact", &v3_host.id, admin.actor(), &host_val)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &v3_host.id, &host_val)
                .await
                .unwrap();
            s.put(&serving, "artifact", &v3_set.id, serving.actor(), &obs_val)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &v3_set.id, &obs_val)
                .await
                .unwrap();
            write_content_witness(&mut s, &grader, "artifact", &v3_set.id, &obs_val)
                .await
                .unwrap();
            s.put(
                &serving,
                "artifact",
                &host_action.id,
                serving.actor(),
                &host_action_val,
            )
            .await
            .unwrap();
            write_content_witness(
                &mut s,
                &grader,
                "artifact",
                &host_action.id,
                &host_action_val,
            )
            .await
            .unwrap();
            for (label, id) in [
                ("v3 host with evaluator-only action", v3_host.id.clone()),
                (
                    "v2 observation with evaluator-only witness",
                    v3_set.id.clone(),
                ),
                (
                    "v3 action with evaluator-only witness",
                    host_action.id.clone(),
                ),
            ] {
                assert!(
                    read_typed_closure(&mut s, &admin, &[("artifact".into(), id)])
                        .await
                        .is_err(),
                    "read_typed_closure must refuse {label}"
                );
            }
        }

        // Forgery 2: formal.serving witness present, but wrong objects.owner -> REFUSED.
        {
            let mut s = store.session().await.unwrap();
            s.put(&admin, "artifact", &v3_host.id, admin.actor(), &host_val)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &v3_host.id, &host_val)
                .await
                .unwrap();
            s.put(&admin, "artifact", &v3_set.id, admin.actor(), &obs_val)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &v3_set.id, &obs_val)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &v3_set.id,
                &obs_val,
            )
            .await;
            s.put(
                &grader,
                "artifact",
                &host_action.id,
                grader.actor(),
                &host_action_val,
            )
            .await
            .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &host_action.id,
                &host_action_val,
            )
            .await;
            for (label, id) in [
                ("v2 observation wrong owner", v3_set.id.clone()),
                ("v3 action wrong owner", host_action.id.clone()),
            ] {
                assert!(
                    read_typed_closure(&mut s, &admin, &[("artifact".into(), id)])
                        .await
                        .is_err(),
                    "read_typed_closure must refuse {label}"
                );
            }
        }

        // Genuine V3 host + v2 observation + V3 action with Admin + formal.serving & owner == serving.actor -> ACCEPTED.
        let mut s = store.session().await.unwrap();
        s.put(&admin, "artifact", &v3_host.id, admin.actor(), &host_val)
            .await
            .unwrap();
        write_content_witness(&mut s, &admin, "artifact", &v3_host.id, &host_val)
            .await
            .unwrap();
        s.put(&serving, "artifact", &v3_set.id, serving.actor(), &obs_val)
            .await
            .unwrap();
        write_content_witness(&mut s, &admin, "artifact", &v3_set.id, &obs_val)
            .await
            .unwrap();
        put_serving_audit(
            &mut s,
            &v3_host.namespace,
            serving.actor(),
            "artifact",
            &v3_set.id,
            &obs_val,
        )
        .await;
        s.put(
            &serving,
            "artifact",
            &host_action.id,
            serving.actor(),
            &host_action_val,
        )
        .await
        .unwrap();
        put_serving_audit(
            &mut s,
            &v3_host.namespace,
            serving.actor(),
            "artifact",
            &host_action.id,
            &host_action_val,
        )
        .await;
        s.put_edge(
            &serving,
            "artifact",
            &host_action.id,
            "artifact",
            &v3_set.id,
        )
        .await
        .unwrap();
        s.put_edge(
            &serving,
            "artifact",
            &v3_host.id,
            "artifact",
            &host_action.id,
        )
        .await
        .unwrap();
        read_typed_closure(&mut s, &admin, &[("artifact".into(), v3_host.id.clone())])
            .await
            .unwrap();
        // Control: V1 host + V1 observation + V1 PrincipalAction remain accepted by read_typed_closure.
        let v1_set = RegisteredPrincipalSet {
            id: "formal-principals-v1-host".into(),
            schema_version: PRINCIPALS_SCHEMA.into(),
            namespace: v3_host.namespace.clone(),
            host_registration_id: "v1-host".into(),
            version: 1,
            host: v3_set.host.clone(),
            grader: v3_set.grader.clone(),
            administrator: v3_set.administrator.clone(),
            worker: v3_set.worker.clone(),
        };
        let v1_host = RegisteredFormalHost {
            id: "v1-host".into(),
            schema_version: HOST_SCHEMA.into(),
            namespace: v3_host.namespace.clone(),
            host_id: "v1-host".into(),
            host_version: "1.0.0".into(),
            code_digest: v3_host.code_digest.clone(),
            grader_code_digest: v3_host.grader_code_digest.clone(),
            host_uid: v1_set.host.uid,
            grader_uid: v1_set.grader.uid,
            administrator_uid: v1_set.administrator.uid,
            host_workspace: "/srv/host".into(),
            grader_workspace: "/srv/grader".into(),
            grader_credential_environment_key: "GRADER_KEY".into(),
            host_principal: v1_set.host.principal.clone(),
            grader_principal: v1_set.grader.principal.clone(),
            administrator_principal: v1_set.administrator.principal.clone(),
            worker_principal: v1_set.worker.principal.clone(),
            credential_binding_digest: v1_set.binding_digest().unwrap(),
            isolated_workspace_digest: v3_host.isolated_workspace_digest.clone(),
            grader_workspace_digest: v3_host.grader_workspace_digest.clone(),
            snapshot: SystemSnapshot {
                schema_version: "rsia.system_snapshot.v1".into(),
                profile_id: "profile-1".into(),
                host_id: "v1-host".into(),
                host_version: "1.0.0".into(),
                model_id: "model-1".into(),
                tools: vec![],
                mandatory_context_digest: hash(b"ctx"),
            },
            capabilities: HostCapabilities {
                available: Default::default(),
                granted: Default::default(),
            },
            host_surface_digest: v3_host.host_surface_digest.clone(),
            adapter_digest: v3_host.adapter_digest.clone(),
            authorized_by: v1_set.administrator.actor.clone(),
        };
        let loaded_v1: LoadedRegisteredFormalHost = v1_host.clone().into();
        let v1_obs = PrincipalSetObservation {
            id: v1_set.id.clone(),
            schema_version: "rsia.formal_principal_set_observation.v1".into(),
            namespace: v1_host.namespace.clone(),
            host_digest: fingerprint(&loaded_v1).unwrap(),
            principals: v1_set.clone(),
            grader_pid: 66,
            grader_uid: v1_host.grader_uid,
            grader_executable_digest: v1_host.grader_code_digest.clone(),
            grader_workspace: v1_host.grader_workspace.clone(),
        };
        let v1_host_action = PrincipalAction {
            id: principal_action_id("artifact", &v1_host.id, Role::Admin).unwrap(),
            schema_version: PRINCIPAL_ACTION_SCHEMA.into(),
            namespace: v1_host.namespace.clone(),
            host_registration_id: v1_host.id.clone(),
            host_digest: fingerprint(&loaded_v1).unwrap(),
            principal_set_digest: v1_set.binding_digest().unwrap(),
            role: Role::Admin,
            actor: v1_set.administrator.actor.clone(),
            uid: v1_set.administrator.uid,
            principal: v1_set.administrator.principal.clone(),
            credential_digest: v1_set.administrator.credential_digest.clone(),
            subject_kind: "artifact".into(),
            subject_id: v1_host.id.clone(),
            subject_content_digest: content_digest(&loaded_v1).unwrap(),
            operation: "bootstrap".into(),
            authenticated_request_digest: hash(b"v1-boot"),
            peer_uid: v1_set.administrator.uid,
            peer_gid: Some(10),
            peer_pid: Some(11),
            authority_pid: 66,
            authority_uid: v1_host.grader_uid,
            authority_executable_digest: v1_host.grader_code_digest.clone(),
        };
        s.put(&admin, "artifact", &v1_host.id, admin.actor(), &v1_host)
            .await
            .unwrap();
        write_content_witness(&mut s, &admin, "artifact", &v1_host.id, &v1_host)
            .await
            .unwrap();
        s.put(&admin, "artifact", &v1_obs.id, admin.actor(), &v1_obs)
            .await
            .unwrap();
        write_content_witness(&mut s, &admin, "artifact", &v1_obs.id, &v1_obs)
            .await
            .unwrap();
        write_content_witness(&mut s, &grader, "artifact", &v1_obs.id, &v1_obs)
            .await
            .unwrap();
        s.put(
            &grader,
            "artifact",
            &v1_host_action.id,
            grader.actor(),
            &v1_host_action,
        )
        .await
        .unwrap();
        write_content_witness(
            &mut s,
            &grader,
            "artifact",
            &v1_host_action.id,
            &v1_host_action,
        )
        .await
        .unwrap();
        read_typed_closure(
            &mut s,
            &admin,
            &[
                ("artifact".into(), v1_host.id.clone()),
                ("artifact".into(), v1_obs.id.clone()),
                ("artifact".into(), v1_host_action.id.clone()),
            ],
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
        store.close().await;
    }

    #[tokio::test]
    async fn serving_process_service_bootstrap_refusal_and_operator_grader_actions() {
        const CHILD: &str = "RSIA_SERVING_WITNESS_CHILD";
        const SERVING_KEY: &str = "RSIA_TEST_SERVING_CREDENTIAL";
        const SERVING_SECRET: &str = "serving-process-private-credential-32-bytes!";
        const DONE: &str = "SERVING-WITNESS-CHILD-OK";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "formal_authority::serving_witness_observation_tests::serving_process_service_bootstrap_refusal_and_operator_grader_actions",
                    "--nocapture",
                ])
                .current_dir(directory.path())
                .env(CHILD, "1")
                .env(SERVING_KEY, SERVING_SECRET)
                .env_remove("GRADER_KEY")
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let (left, _right) = tokio::net::UnixStream::pair().unwrap();
        let self_peer = crate::executor::observe_kernel_peer(&left).unwrap();
        let cwd = std::env::current_dir().unwrap();
        let exe_digest = hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap());
        let (v3_host, set) = valid_v3_host_and_set(
            self_peer.uid(),
            exe_digest.clone(),
            cwd.to_string_lossy().into_owned(),
            SERVING_KEY,
            SERVING_SECRET,
        );
        let loaded_v3: LoadedRegisteredFormalHost =
            serde_json::from_value(serde_json::to_value(&v3_host).unwrap()).unwrap();

        let admin =
            Context::new(&v3_host.namespace, &set.administrator.actor, Role::Admin).unwrap();
        let grader = Context::new(&v3_host.namespace, &set.grader.actor, Role::Evaluator).unwrap();
        let worker_principal =
            Context::new(&v3_host.namespace, &set.worker.actor, Role::Worker).unwrap();
        let serving_ctx = Context::new(
            &v3_host.namespace,
            &v3_host.serving_principal.actor,
            Role::Worker,
        )
        .unwrap();

        // Place 2: process_principal observes serving_principal under Role::Worker without GRADER_KEY.
        let observed = process_principal(&serving_ctx, &loaded_v3, &set, Role::Worker).unwrap();
        assert_eq!(observed.uid, v3_host.serving_principal.uid);
        assert_eq!(observed.executable_digest, exe_digest);
        // Refusals: Role::Evaluator on V3, set.worker.actor instead of serving.actor.
        assert!(matches!(
            process_principal(&grader, &loaded_v3, &set, Role::Evaluator),
            Err(Error::Forbidden)
        ));
        assert!(matches!(
            process_principal(&worker_principal, &loaded_v3, &set, Role::Worker),
            Err(Error::Forbidden)
        ));

        // Place 7: PrincipalAuthorityService::new succeeds via serving_principal self-observation,
        // and refuses a set that fails validate_serving_host.
        let service = PrincipalAuthorityService::new(loaded_v3.clone(), set.clone()).unwrap();
        assert_eq!(service.observed.uid, v3_host.serving_principal.uid);
        assert_eq!(service.observed.executable_digest, exe_digest);
        let mut bad_set = set.clone();
        bad_set.worker.uid = v3_host.serving_principal.uid.wrapping_add(99);
        assert!(PrincipalAuthorityService::new(loaded_v3.clone(), bad_set).is_err());

        // Place 8: direct PrincipalAuthorityService::execute(Bootstrap) refuses V3 with ZERO writes.
        let store = Store::open(&cwd.join("serving.sqlite3")).await.unwrap();
        let before_audit = store.verify_audit(&admin).await.unwrap();
        let boot_err = service
            .execute(&store, &admin, FormalOperatorCommand::Bootstrap)
            .await;
        assert!(
            matches!(&boot_err, Err(Error::Conflict(m)) if m.contains("owned authority")),
            "expected owned-authority conflict for V3 Bootstrap, got {boot_err:?}"
        );
        assert_eq!(store.verify_audit(&admin).await.unwrap(), before_audit);
        {
            let mut s = store.session().await.unwrap();
            assert!(
                s.object_row(&admin, "artifact", &v3_host.id)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                s.object_row(&admin, "artifact", &set.id)
                    .await
                    .unwrap()
                    .is_none()
            );
        }

        // Seed valid V3 principal set observation for places 3, 4, 5, 6.
        {
            let obs = observation_v2_json(&v3_host, &set, observed.pid);
            let mut s = store.session().await.unwrap();
            s.put(&serving_ctx, "artifact", &set.id, serving_ctx.actor(), &obs)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &set.id, &obs)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving_ctx.actor(),
                "artifact",
                &set.id,
                &obs,
            )
            .await;
            s.commit().await.unwrap();
        }

        // Place 3 & 4: record_operator_action refuses wrong authority.uid (grader.uid) with zero writes,
        // and succeeds with serving.uid, writing owner == serving.actor and formal.serving witness.
        let subject_id = "op-subject-1";
        let subject_body = json!({"schema_version": "rsia.fixture.v1", "id": subject_id});
        let admin_peer = crate::executor::ObservedPeerIdentity::for_test(
            set.administrator.uid,
            100,
            Some(observed.pid.wrapping_add(10)),
        );
        {
            let mut bad_authority = observed.clone();
            bad_authority.uid = set.grader.uid;
            let cap = OperatorCredential {
                namespace: v3_host.namespace.clone(),
                actor: admin.actor().into(),
                role: Role::Admin,
                host_digest: fingerprint(&loaded_v3).unwrap(),
                principals: set.clone(),
                peer: admin_peer.clone(),
                authority: bad_authority,
                operation: "register_provider".into(),
                request_digest: hash(b"op-req-1"),
                client_self_report: None,
            };
            let mut s = store.session().await.unwrap();
            let err = OPERATOR_CREDENTIAL
                .scope(
                    cap,
                    record_operator_action(
                        &mut s,
                        &admin,
                        &loaded_v3,
                        "artifact",
                        subject_id,
                        &subject_body,
                        Role::Admin,
                    ),
                )
                .await;
            assert!(matches!(err, Err(Error::Forbidden)));
            let action_id = principal_action_id("artifact", subject_id, Role::Admin).unwrap();
            assert!(
                s.object_row(&admin, "artifact", &action_id)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        {
            let cap = OperatorCredential {
                namespace: v3_host.namespace.clone(),
                actor: admin.actor().into(),
                role: Role::Admin,
                host_digest: fingerprint(&loaded_v3).unwrap(),
                principals: set.clone(),
                peer: admin_peer,
                authority: observed.clone(),
                operation: "register_provider".into(),
                request_digest: hash(b"op-req-1"),
                client_self_report: None,
            };
            let mut s = store.session().await.unwrap();
            OPERATOR_CREDENTIAL
                .scope(
                    cap,
                    record_operator_action(
                        &mut s,
                        &admin,
                        &loaded_v3,
                        "artifact",
                        subject_id,
                        &subject_body,
                        Role::Admin,
                    ),
                )
                .await
                .unwrap();
            let action_id = principal_action_id("artifact", subject_id, Role::Admin).unwrap();
            let row = s
                .object_row(&admin, "artifact", &action_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.owner, v3_host.serving_principal.actor);
            let stored: PrincipalAction = serde_json::from_str(&row.body).unwrap();
            assert_eq!(stored.authority_uid, v3_host.serving_principal.uid);
            assert_eq!(stored.authority_executable_digest, exe_digest);
            assert_eq!(stored.peer_uid, set.administrator.uid);
            let stored_val: Value = serde_json::from_str(&row.body).unwrap();
            assert!(
                require_content_witness(
                    &mut s,
                    &admin,
                    "artifact",
                    &action_id,
                    &stored_val,
                    Role::Evaluator
                )
                .await
                .is_err()
            );
            require_principal_action(
                &mut s,
                &admin,
                &loaded_v3,
                "artifact",
                subject_id,
                &subject_body,
                Role::Admin,
            )
            .await
            .unwrap();
            assert!(
                keep_first_action(
                    &mut s,
                    &admin,
                    &loaded_v3,
                    "artifact",
                    subject_id,
                    &subject_body,
                    Role::Admin,
                )
                .await
                .unwrap()
            );
            s.commit().await.unwrap();
        }

        // Place 5: record_grader_action uses serving process for authority_* and SO_PEERCRED for peer_*.
        let report_id = "report-subject-1";
        let report_body = json!({"schema_version": "rsia.fixture.v1", "id": report_id});
        let grader_pid = observed.pid.wrapping_add(25);
        // Refusal: no OPERATOR_CREDENTIAL.
        {
            let mut s = store.session().await.unwrap();
            assert!(matches!(
                record_grader_action(
                    &mut s,
                    &grader,
                    &loaded_v3,
                    "artifact",
                    report_id,
                    &report_body,
                    "issue_report",
                )
                .await,
                Err(Error::Forbidden)
            ));
        }
        // Refusal: wrong peer uid (serving uid instead of grader uid).
        {
            let cap = OperatorCredential {
                namespace: v3_host.namespace.clone(),
                actor: grader.actor().into(),
                role: Role::Evaluator,
                host_digest: fingerprint(&loaded_v3).unwrap(),
                principals: set.clone(),
                peer: crate::executor::ObservedPeerIdentity::for_test(
                    v3_host.serving_principal.uid,
                    200,
                    Some(grader_pid),
                ),
                authority: observed.clone(),
                operation: "finalize".into(),
                request_digest: hash(b"finalize-req"),
                client_self_report: None,
            };
            let mut s = store.session().await.unwrap();
            assert!(matches!(
                OPERATOR_CREDENTIAL
                    .scope(
                        cap,
                        record_grader_action(
                            &mut s,
                            &grader,
                            &loaded_v3,
                            "artifact",
                            report_id,
                            &report_body,
                            "issue_report",
                        ),
                    )
                    .await,
                Err(Error::Forbidden)
            ));
        }
        // Refusal: same pid as serving process.
        {
            let cap = OperatorCredential {
                namespace: v3_host.namespace.clone(),
                actor: grader.actor().into(),
                role: Role::Evaluator,
                host_digest: fingerprint(&loaded_v3).unwrap(),
                principals: set.clone(),
                peer: crate::executor::ObservedPeerIdentity::for_test(
                    set.grader.uid,
                    200,
                    Some(observed.pid),
                ),
                authority: observed.clone(),
                operation: "finalize".into(),
                request_digest: hash(b"finalize-req"),
                client_self_report: None,
            };
            let mut s = store.session().await.unwrap();
            assert!(matches!(
                OPERATOR_CREDENTIAL
                    .scope(
                        cap,
                        record_grader_action(
                            &mut s,
                            &grader,
                            &loaded_v3,
                            "artifact",
                            report_id,
                            &report_body,
                            "issue_report",
                        ),
                    )
                    .await,
                Err(Error::Forbidden)
            ));
        }
        // Allow: distinct grader peer uid & pid from SO_PEERCRED, authority_* from serving process.
        {
            let cap = OperatorCredential {
                namespace: v3_host.namespace.clone(),
                actor: grader.actor().into(),
                role: Role::Evaluator,
                host_digest: fingerprint(&loaded_v3).unwrap(),
                principals: set.clone(),
                peer: crate::executor::ObservedPeerIdentity::for_test(
                    set.grader.uid,
                    200,
                    Some(grader_pid),
                ),
                authority: observed.clone(),
                operation: "finalize".into(),
                request_digest: hash(b"finalize-req"),
                client_self_report: None,
            };
            let mut s = store.session().await.unwrap();
            OPERATOR_CREDENTIAL
                .scope(
                    cap,
                    record_grader_action(
                        &mut s,
                        &grader,
                        &loaded_v3,
                        "artifact",
                        report_id,
                        &report_body,
                        "issue_report",
                    ),
                )
                .await
                .unwrap();
            let action_id = principal_action_id("artifact", report_id, Role::Evaluator).unwrap();
            let row = s
                .object_row(&grader, "artifact", &action_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.owner, v3_host.serving_principal.actor);
            let stored: PrincipalAction = serde_json::from_str(&row.body).unwrap();
            assert_eq!(stored.peer_uid, set.grader.uid);
            assert_eq!(stored.peer_gid, Some(200));
            assert_eq!(stored.peer_pid, Some(grader_pid));
            assert_eq!(stored.authority_uid, v3_host.serving_principal.uid);
            assert_eq!(stored.authority_pid, observed.pid);
            assert_eq!(stored.authority_executable_digest, exe_digest);
            require_principal_action(
                &mut s,
                &grader,
                &loaded_v3,
                "artifact",
                report_id,
                &report_body,
                Role::Evaluator,
            )
            .await
            .unwrap();
            s.commit().await.unwrap();
        }

        store.close().await;
        println!("{DONE}");
    }

    #[tokio::test]
    async fn v1_bootstrap_succeeds_and_v2_bootstrap_refuses_unchanged() {
        const CHILD: &str = "RSIA_V1_V2_BOOTSTRAP_CHILD";
        const GRADER_KEY: &str = "RSIA_TEST_V1_V2_GRADER_KEY";
        const GRADER_SECRET: &str = "grader-private-fixture-credential-32-bytes!";
        const DONE: &str = "V1-V2-BOOTSTRAP-OK";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "formal_authority::serving_witness_observation_tests::v1_bootstrap_succeeds_and_v2_bootstrap_refuses_unchanged",
                    "--nocapture",
                ])
                .current_dir(directory.path())
                .env(CHILD, "1")
                .env(GRADER_KEY, GRADER_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let (left, _right) = tokio::net::UnixStream::pair().unwrap();
        let self_peer = crate::executor::observe_kernel_peer(&left).unwrap();
        let cwd = std::env::current_dir().unwrap();
        let exe_digest = hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap());

        // V2: PrincipalAuthorityService::new succeeds via grader; process_principal refuses Worker;
        // execute(Bootstrap) refuses with zero writes.
        let (v2_host, v2_set) = valid_v2_host_and_set(
            self_peer.uid(),
            exe_digest.clone(),
            cwd.to_string_lossy().into_owned(),
            GRADER_KEY,
            GRADER_SECRET,
        );
        let loaded_v2: LoadedRegisteredFormalHost = v2_host.clone().into();
        let v2_worker =
            Context::new(&v2_host.namespace, &v2_set.worker.actor, Role::Worker).unwrap();
        assert!(matches!(
            process_principal(&v2_worker, &loaded_v2, &v2_set, Role::Worker),
            Err(Error::Forbidden)
        ));
        let v2_service = PrincipalAuthorityService::new(loaded_v2.clone(), v2_set.clone()).unwrap();
        let v2_store = Store::open(&cwd.join("v2.sqlite3")).await.unwrap();
        let v2_admin =
            Context::new(&v2_host.namespace, &v2_set.administrator.actor, Role::Admin).unwrap();
        let before_v2_audit = v2_store.verify_audit(&v2_admin).await.unwrap();
        let v2_err = v2_service
            .execute(&v2_store, &v2_admin, FormalOperatorCommand::Bootstrap)
            .await;
        assert!(matches!(
            &v2_err,
            Err(Error::Conflict(m)) if m.contains("owned authority")
        ));
        assert_eq!(
            v2_store.verify_audit(&v2_admin).await.unwrap(),
            before_v2_audit
        );
        v2_store.close().await;

        // V1: PrincipalAuthorityService::execute(Bootstrap) succeeds and writes exact v1 observation.
        let mut v1_set = v2_set.clone();
        v1_set.host_registration_id = "v1-boot-host".into();
        v1_set.id = "formal-principals-v1-boot-host".into();
        let v1_host = RegisteredFormalHost {
            id: v1_set.host_registration_id.clone(),
            schema_version: HOST_SCHEMA.into(),
            namespace: v2_host.namespace.clone(),
            host_id: "v1-boot-host".into(),
            host_version: "1.0.0".into(),
            code_digest: v2_host.code_digest.clone(),
            grader_code_digest: exe_digest,
            host_uid: v1_set.host.uid,
            grader_uid: v1_set.grader.uid,
            administrator_uid: v1_set.administrator.uid,
            host_workspace: v2_host.host_workspace.clone(),
            grader_workspace: cwd.to_string_lossy().into_owned(),
            grader_credential_environment_key: GRADER_KEY.into(),
            host_principal: v1_set.host.principal.clone(),
            grader_principal: v1_set.grader.principal.clone(),
            administrator_principal: v1_set.administrator.principal.clone(),
            worker_principal: v1_set.worker.principal.clone(),
            credential_binding_digest: v1_set.binding_digest().unwrap(),
            isolated_workspace_digest: v2_host.isolated_workspace_digest.clone(),
            grader_workspace_digest: v2_host.grader_workspace_digest.clone(),
            snapshot: SystemSnapshot {
                schema_version: "rsia.system_snapshot.v1".into(),
                profile_id: "profile-v1".into(),
                host_id: "v1-boot-host".into(),
                host_version: "1.0.0".into(),
                model_id: "model-v1".into(),
                tools: vec![],
                mandatory_context_digest: hash(b"ctx-v1"),
            },
            capabilities: HostCapabilities {
                available: Default::default(),
                granted: Default::default(),
            },
            host_surface_digest: v2_host.host_surface_digest.clone(),
            adapter_digest: v2_host.adapter_digest.clone(),
            authorized_by: v1_set.administrator.actor.clone(),
        };
        let loaded_v1: LoadedRegisteredFormalHost = v1_host.clone().into();
        let v1_service = PrincipalAuthorityService::new(loaded_v1.clone(), v1_set.clone()).unwrap();
        let v1_store = Store::open(&cwd.join("v1.sqlite3")).await.unwrap();
        let v1_admin =
            Context::new(&v1_host.namespace, &v1_set.administrator.actor, Role::Admin).unwrap();
        let admin_cap = OperatorCredential {
            namespace: v1_host.namespace.clone(),
            actor: v1_admin.actor().into(),
            role: Role::Admin,
            host_digest: fingerprint(&loaded_v1).unwrap(),
            principals: v1_set.clone(),
            peer: crate::executor::ObservedPeerIdentity::for_test(
                v1_set.administrator.uid,
                100,
                Some(std::process::id().wrapping_add(7)),
            ),
            authority: v1_service.observed.clone(),
            operation: "bootstrap".into(),
            request_digest: FormalOperatorCommand::Bootstrap
                .authentication_digest()
                .unwrap(),
            client_self_report: None,
        };
        OPERATOR_CREDENTIAL
            .scope(
                admin_cap,
                v1_service.execute(&v1_store, &v1_admin, FormalOperatorCommand::Bootstrap),
            )
            .await
            .unwrap();
        let mut s = v1_store.session().await.unwrap();
        let stored_obs: PrincipalSetObservation =
            s.need(&v1_admin, "artifact", &v1_set.id).await.unwrap();
        assert_eq!(
            stored_obs.schema_version,
            "rsia.formal_principal_set_observation.v1"
        );
        assert_eq!(stored_obs.grader_uid, v1_host.grader_uid);
        let read_back = principal_set(&mut s, &v1_admin, &loaded_v1).await.unwrap();
        assert_eq!(read_back.id, v1_set.id);
        s.commit().await.unwrap();
        v1_store.close().await;
        println!("{DONE}");
    }

    #[tokio::test]
    async fn serve_owned_refuses_v3_before_service_init_and_filesystem_touch() {
        const CHILD: &str = "RSIA_V3_SERVE_OWNED_REFUSE_CHILD";
        const SERVING_KEY: &str = "RSIA_TEST_V3_SERVE_OWNED_SERVING_KEY";
        const SERVING_SECRET: &str = "v3-serve-owned-serving-secret-32-bytes!";
        const DONE: &str = "SERVE-OWNED-V3-REFUSED-OK";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "formal_authority::serving_witness_observation_tests::serve_owned_refuses_v3_before_service_init_and_filesystem_touch",
                    "--nocapture",
                ])
                .current_dir(directory.path())
                .env(CHILD, "1")
                .env(SERVING_KEY, SERVING_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let (left, _right) = tokio::net::UnixStream::pair().unwrap();
        let self_peer = crate::executor::observe_kernel_peer(&left).unwrap();
        let cwd = std::env::current_dir().unwrap();
        let exe_digest = hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap());
        let (v3_host, v3_set) = valid_v3_host_and_set(
            self_peer.uid(),
            exe_digest,
            cwd.to_string_lossy().into_owned(),
            SERVING_KEY,
            SERVING_SECRET,
        );
        let loaded_v3: LoadedRegisteredFormalHost =
            serde_json::from_value(serde_json::to_value(&v3_host).unwrap()).unwrap();

        let data_dir = cwd.join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let db_path = data_dir.join("formal.sqlite3");
        let sock_dir = cwd.join("sock");
        std::fs::create_dir_all(&sock_dir).unwrap();
        let socket_path = sock_dir.join("authority.sock");

        let err = PrincipalAuthorityService::serve_owned(
            db_path.clone(),
            loaded_v3,
            v3_set,
            socket_path.clone(),
            1,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, Error::Forbidden),
            "unexpected error for non-0750 V3 socket dir: {err:?}"
        );
        assert!(!db_path.exists(), "database must not be created");
        assert_eq!(
            std::fs::read_dir(&data_dir).unwrap().count(),
            0,
            "data directory must contain no new files (including lock files)"
        );
        assert!(!socket_path.exists(), "socket path must not be created");
        println!("{DONE}");
    }

    #[tokio::test]
    async fn serving_credential_missing_short_and_wrong_digest_refused_by_service_and_action_write()
    {
        const CHILD: &str = "RSIA_V3_CRED_REFUSE_CHILD";
        const KEY_MISSING: &str = "RSIA_TEST_V3_CRED_ABSENT";
        const KEY_SHORT: &str = "RSIA_TEST_V3_CRED_SHORT";
        const KEY_WRONG: &str = "RSIA_TEST_V3_CRED_WRONG";
        const KEY_VALID: &str = "RSIA_TEST_V3_CRED_VALID";
        const SHORT_SECRET: &str = "short-under-32-bytes";
        const WRONG_SECRET: &str = "wrong-secret-at-least-32-bytes-long!";
        const EXPECTED_SECRET: &str = "expected-valid-secret-32-bytes-min!!";
        const DONE: &str = "SERVING-CRED-REFUSALS-OK";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "formal_authority::serving_witness_observation_tests::serving_credential_missing_short_and_wrong_digest_refused_by_service_and_action_write",
                    "--nocapture",
                ])
                .current_dir(directory.path())
                .env(CHILD, "1")
                .env_remove(KEY_MISSING)
                .env(KEY_SHORT, SHORT_SECRET)
                .env(KEY_WRONG, WRONG_SECRET)
                .env(KEY_VALID, EXPECTED_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let (left, _right) = tokio::net::UnixStream::pair().unwrap();
        let self_peer = crate::executor::observe_kernel_peer(&left).unwrap();
        let cwd = std::env::current_dir().unwrap();
        let exe_digest = hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap());
        let store = Store::open(&cwd.join("cred.sqlite3")).await.unwrap();

        let cases: [(&str, &str, &str); 3] = [
            ("missing", KEY_MISSING, EXPECTED_SECRET),
            // Short secret matches principal digest so only the `< 32` length guard catches it.
            ("short", KEY_SHORT, SHORT_SECRET),
            ("wrong_digest", KEY_WRONG, EXPECTED_SECRET),
        ];
        for (label, env_key, principal_secret) in cases {
            let (v3_host, v3_set) = valid_v3_host_and_set(
                self_peer.uid(),
                exe_digest.clone(),
                cwd.to_string_lossy().into_owned(),
                env_key,
                principal_secret,
            );
            let loaded: LoadedRegisteredFormalHost =
                serde_json::from_value(serde_json::to_value(&v3_host).unwrap()).unwrap();
            let err = PrincipalAuthorityService::new(loaded.clone(), v3_set.clone())
                .err()
                .unwrap_or_else(|| panic!("{label}: PrincipalAuthorityService::new must refuse"));
            assert!(
                matches!(err, Error::Forbidden),
                "{label}: expected Forbidden from new, got {err:?}"
            );

            let admin =
                Context::new(&v3_host.namespace, &v3_set.administrator.actor, Role::Admin).unwrap();
            let action = PrincipalAction {
                id: principal_action_id("artifact", &format!("subj-{label}"), Role::Admin).unwrap(),
                schema_version: PRINCIPAL_ACTION_SCHEMA.into(),
                namespace: v3_host.namespace.clone(),
                host_registration_id: loaded.id.clone(),
                host_digest: fingerprint(&loaded).unwrap(),
                principal_set_digest: v3_set.binding_digest().unwrap(),
                role: Role::Admin,
                actor: v3_set.administrator.actor.clone(),
                uid: v3_set.administrator.uid,
                principal: v3_set.administrator.principal.clone(),
                credential_digest: v3_set.administrator.credential_digest.clone(),
                subject_kind: "artifact".into(),
                subject_id: format!("subj-{label}"),
                subject_content_digest: hash(label.as_bytes()),
                operation: "bootstrap".into(),
                authenticated_request_digest: hash(label.as_bytes()),
                peer_uid: v3_set.administrator.uid,
                peer_gid: Some(100),
                peer_pid: Some(std::process::id().wrapping_add(1)),
                authority_pid: std::process::id(),
                authority_uid: self_peer.uid(),
                authority_executable_digest: exe_digest.clone(),
            };
            let before = store.verify_audit(&admin).await.unwrap();
            let mut s = store.session().await.unwrap();
            let write_err = persist_principal_action(&mut s, &admin, &loaded, &v3_set, action)
                .await
                .unwrap_err();
            assert!(
                matches!(write_err, Error::Forbidden),
                "{label}: expected Forbidden from persist_principal_action, got {write_err:?}"
            );
            drop(s);
            assert_eq!(store.verify_audit(&admin).await.unwrap(), before);
        }

        // Positive control: valid >= 32 byte secret matching principal succeeds for both.
        let (ok_host, ok_set) = valid_v3_host_and_set(
            self_peer.uid(),
            exe_digest.clone(),
            cwd.to_string_lossy().into_owned(),
            KEY_VALID,
            EXPECTED_SECRET,
        );
        let loaded_ok: LoadedRegisteredFormalHost =
            serde_json::from_value(serde_json::to_value(&ok_host).unwrap()).unwrap();
        let _svc = PrincipalAuthorityService::new(loaded_ok.clone(), ok_set.clone()).unwrap();
        let admin =
            Context::new(&ok_host.namespace, &ok_set.administrator.actor, Role::Admin).unwrap();
        let mut s = store.session().await.unwrap();
        s.put(
            &admin,
            "artifact",
            &ok_set.id,
            admin.actor(),
            &json!({"k":"v"}),
        )
        .await
        .unwrap();
        s.put(
            &admin,
            "artifact",
            "subj-ok",
            admin.actor(),
            &json!({"k":"v"}),
        )
        .await
        .unwrap();
        let ok_action = PrincipalAction {
            id: principal_action_id("artifact", "subj-ok", Role::Admin).unwrap(),
            schema_version: PRINCIPAL_ACTION_SCHEMA.into(),
            namespace: ok_host.namespace.clone(),
            host_registration_id: loaded_ok.id.clone(),
            host_digest: fingerprint(&loaded_ok).unwrap(),
            principal_set_digest: ok_set.binding_digest().unwrap(),
            role: Role::Admin,
            actor: ok_set.administrator.actor.clone(),
            uid: ok_set.administrator.uid,
            principal: ok_set.administrator.principal.clone(),
            credential_digest: ok_set.administrator.credential_digest.clone(),
            subject_kind: "artifact".into(),
            subject_id: "subj-ok".into(),
            subject_content_digest: hash(b"ok"),
            operation: "bootstrap".into(),
            authenticated_request_digest: hash(b"ok"),
            peer_uid: ok_set.administrator.uid,
            peer_gid: Some(100),
            peer_pid: Some(std::process::id().wrapping_add(2)),
            authority_pid: std::process::id(),
            authority_uid: self_peer.uid(),
            authority_executable_digest: exe_digest,
        };
        persist_principal_action(&mut s, &admin, &loaded_ok, &ok_set, ok_action)
            .await
            .unwrap();
        s.commit().await.unwrap();
        store.close().await;
        println!("{DONE}");
    }

    #[tokio::test]
    async fn record_grader_action_v3_refuses_role_actor_and_capability_digest_mismatches_zero_writes()
     {
        const CHILD: &str = "RSIA_V3_GRADER_ACT_REFUSE_CHILD";
        const SERVING_KEY: &str = "RSIA_TEST_V3_GRADER_ACT_KEY";
        const SERVING_SECRET: &str = "v3-grader-action-serving-secret-32b!!";
        const DONE: &str = "GRADER-ACTION-REFUSALS-OK";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "formal_authority::serving_witness_observation_tests::record_grader_action_v3_refuses_role_actor_and_capability_digest_mismatches_zero_writes",
                    "--nocapture",
                ])
                .current_dir(directory.path())
                .env(CHILD, "1")
                .env(SERVING_KEY, SERVING_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let (left, _right) = tokio::net::UnixStream::pair().unwrap();
        let self_peer = crate::executor::observe_kernel_peer(&left).unwrap();
        let cwd = std::env::current_dir().unwrap();
        let exe_digest = hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap());
        let (v3_host, v3_set) = valid_v3_host_and_set(
            self_peer.uid(),
            exe_digest.clone(),
            cwd.to_string_lossy().into_owned(),
            SERVING_KEY,
            SERVING_SECRET,
        );
        let loaded_v3: LoadedRegisteredFormalHost =
            serde_json::from_value(serde_json::to_value(&v3_host).unwrap()).unwrap();
        let svc = PrincipalAuthorityService::new(loaded_v3.clone(), v3_set.clone()).unwrap();

        let store = Store::open(&cwd.join("grader_act.sqlite3")).await.unwrap();
        let admin =
            Context::new(&v3_host.namespace, &v3_set.administrator.actor, Role::Admin).unwrap();
        let serving_ctx = Context::new(
            &v3_host.namespace,
            &v3_host.serving_principal.actor,
            Role::Worker,
        )
        .unwrap();
        let obs = PrincipalSetObservationV2 {
            id: v3_set.id.clone(),
            schema_version: PRINCIPAL_SET_OBSERVATION_SCHEMA_V2.into(),
            namespace: v3_host.namespace.clone(),
            host_digest: fingerprint(&loaded_v3).unwrap(),
            principals: v3_set.clone(),
            serving_pid: std::process::id(),
            serving_uid: self_peer.uid(),
            serving_executable_digest: exe_digest,
            serving_workspace: cwd.to_string_lossy().into_owned(),
        };
        let subject_body = json!({"schema_version":"rsia.test_report.v1","id":"rep-1"});
        {
            let mut s = store.session().await.unwrap();
            s.put(&serving_ctx, "artifact", &obs.id, serving_ctx.actor(), &obs)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &obs.id, &obs)
                .await
                .unwrap();
            write_serving_content_witness(
                &mut s,
                &serving_ctx,
                &v3_host.serving_principal,
                "artifact",
                &obs.id,
                &obs,
            )
            .await
            .unwrap();
            s.put(&admin, "artifact", "rep-1", admin.actor(), &subject_body)
                .await
                .unwrap();
            s.commit().await.unwrap();
        }

        let make_cap = || OperatorCredential {
            namespace: v3_host.namespace.clone(),
            actor: v3_set.grader.actor.clone(),
            role: Role::Evaluator,
            host_digest: fingerprint(&loaded_v3).unwrap(),
            principals: v3_set.clone(),
            peer: crate::executor::ObservedPeerIdentity::for_test(
                v3_set.grader.uid,
                100,
                Some(std::process::id().wrapping_add(55)),
            ),
            authority: svc.observed.clone(),
            operation: "issue_report".into(),
            request_digest: content_digest(&subject_body).unwrap(),
            client_self_report: None,
        };
        let grader_ctx =
            Context::new(&v3_host.namespace, &v3_set.grader.actor, Role::Evaluator).unwrap();
        let wrong_role_ctx =
            Context::new(&v3_host.namespace, &v3_set.grader.actor, Role::Admin).unwrap();
        let wrong_actor_ctx =
            Context::new(&v3_host.namespace, "other-grader-actor", Role::Evaluator).unwrap();

        let mut wrong_host_cap = make_cap();
        wrong_host_cap.host_digest = hash(b"wrong-cap-host-digest");

        let mut wrong_set_cap = make_cap();
        wrong_set_cap.principals.worker.actor = "other-worker-actor".into();

        let audit_before = store.verify_audit(&admin).await.unwrap();
        let refusal_cases: [(&str, Context, OperatorCredential); 4] = [
            ("wrong_role", wrong_role_ctx, make_cap()),
            ("wrong_actor", wrong_actor_ctx, make_cap()),
            ("wrong_host_digest", grader_ctx.clone(), wrong_host_cap),
            ("wrong_binding_digest", grader_ctx.clone(), wrong_set_cap),
        ];
        for (label, ctx_case, cap_case) in refusal_cases {
            let mut s = store.session().await.unwrap();
            let err = OPERATOR_CREDENTIAL
                .scope(
                    cap_case,
                    record_grader_action(
                        &mut s,
                        &ctx_case,
                        &loaded_v3,
                        "artifact",
                        "rep-1",
                        &subject_body,
                        "issue_report",
                    ),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(err, Error::Forbidden),
                "{label}: expected Forbidden, got {err:?}"
            );
            drop(s);
            assert_eq!(
                store.verify_audit(&admin).await.unwrap(),
                audit_before,
                "{label}: refusal must perform zero writes"
            );
        }

        // Positive control: valid role, actor, host_digest, and binding_digest succeeds.
        let mut s = store.session().await.unwrap();
        OPERATOR_CREDENTIAL
            .scope(
                make_cap(),
                record_grader_action(
                    &mut s,
                    &grader_ctx,
                    &loaded_v3,
                    "artifact",
                    "rep-1",
                    &subject_body,
                    "issue_report",
                ),
            )
            .await
            .unwrap();
        s.commit().await.unwrap();
        store.close().await;
        println!("{DONE}");
    }

    #[tokio::test]
    async fn principal_set_v3_refuses_unpaired_principals_with_valid_dual_witnesses() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("unpaired.sqlite3"))
            .await
            .unwrap();
        let (v3_host, v3_set) = valid_v3_host_and_set(
            3100,
            hash(b"v3-bin-unpaired"),
            "/srv/unpaired".into(),
            "SERVING_KEY",
            "serving-unpaired-secret-32-bytes-min!",
        );
        let loaded_v3: LoadedRegisteredFormalHost =
            serde_json::from_value(serde_json::to_value(&v3_host).unwrap()).unwrap();
        let admin =
            Context::new(&v3_host.namespace, &v3_set.administrator.actor, Role::Admin).unwrap();
        let serving_ctx = Context::new(
            &v3_host.namespace,
            &v3_host.serving_principal.actor,
            Role::Worker,
        )
        .unwrap();

        // Build an observation whose witnesses and serving_* fields are completely valid,
        // but whose `principals` does NOT pair with `v3_host` (mismatched host UID).
        let mut unpaired_set = v3_set.clone();
        unpaired_set.host.uid = v3_host.host_uid.wrapping_add(77);
        let obs = PrincipalSetObservationV2 {
            id: v3_set.id.clone(),
            schema_version: PRINCIPAL_SET_OBSERVATION_SCHEMA_V2.into(),
            namespace: v3_host.namespace.clone(),
            host_digest: fingerprint(&loaded_v3).unwrap(),
            principals: unpaired_set,
            serving_pid: 4321,
            serving_uid: v3_host.serving_principal.uid,
            serving_executable_digest: v3_host.serving_principal.code_digest.clone(),
            serving_workspace: v3_host.serving_principal.workspace.clone(),
        };
        let mut s = store.session().await.unwrap();
        s.put(&serving_ctx, "artifact", &obs.id, serving_ctx.actor(), &obs)
            .await
            .unwrap();
        write_content_witness(&mut s, &admin, "artifact", &obs.id, &obs)
            .await
            .unwrap();
        write_serving_content_witness(
            &mut s,
            &serving_ctx,
            &v3_host.serving_principal,
            "artifact",
            &obs.id,
            &obs,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();

        let mut s = store.session().await.unwrap();
        assert!(
            principal_set(&mut s, &admin, &loaded_v3).await.is_err(),
            "principal_set must refuse V3 observation whose principals do not pair with the V3 host"
        );
        drop(s);
        store.close().await;
    }

    #[tokio::test]
    async fn observation_v1_and_v2_pinned_wire_bytes_and_store_roundtrip() {
        let rp = |uid: u32, actor: &str| RegisteredPrincipal {
            uid,
            actor: actor.into(),
            principal: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            credential_digest: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                .into(),
        };
        let v1_obs = PrincipalSetObservation {
            id: "formal-principals-v1-pin".into(),
            schema_version: "rsia.formal_principal_set_observation.v1".into(),
            namespace: "ns_a".into(),
            host_digest: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into(),
            principals: RegisteredPrincipalSet {
                id: "formal-principals-v1-pin".into(),
                schema_version: PRINCIPALS_SCHEMA.into(),
                namespace: "ns_a".into(),
                host_registration_id: "v1-pin".into(),
                version: 1,
                host: rp(1001, "host-a"),
                grader: rp(1002, "grader-a"),
                administrator: rp(1003, "admin-a"),
                worker: rp(1004, "worker-a"),
            },
            grader_pid: 4242,
            grader_uid: 1002,
            grader_executable_digest:
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".into(),
            grader_workspace: "/srv/grader-pin".into(),
        };
        const EXPECTED_V1_WIRE: &str = r#"{"id":"formal-principals-v1-pin","schema_version":"rsia.formal_principal_set_observation.v1","namespace":"ns_a","host_digest":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","principals":{"id":"formal-principals-v1-pin","schema_version":"rsia.registered_formal_principals.v1","namespace":"ns_a","host_registration_id":"v1-pin","version":1,"host":{"uid":1001,"actor":"host-a","principal":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","credential_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},"grader":{"uid":1002,"actor":"grader-a","principal":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","credential_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},"administrator":{"uid":1003,"actor":"admin-a","principal":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","credential_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},"worker":{"uid":1004,"actor":"worker-a","principal":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","credential_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}},"grader_pid":4242,"grader_uid":1002,"grader_executable_digest":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","grader_workspace":"/srv/grader-pin"}"#;
        assert_eq!(serde_json::to_string(&v1_obs).unwrap(), EXPECTED_V1_WIRE);

        // V2: persist the packaged valid vector into Store, read back, and verify exact canonical bytes.
        let valid_cases = instances("valid", "formal-principal-set-observation.v2");
        assert_eq!(valid_cases.len(), 1);
        let packaged_valid = valid_cases[0].1.clone();
        let parsed: PrincipalSetObservationV2 =
            serde_json::from_value(packaged_valid.clone()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("obs_v2_pin.sqlite3"))
            .await
            .unwrap();
        let admin = Context::new(&parsed.namespace, "admin-a", Role::Admin).unwrap();
        let mut s = store.session().await.unwrap();
        s.put(&admin, "artifact", &parsed.id, admin.actor(), &parsed)
            .await
            .unwrap();
        s.commit().await.unwrap();
        let mut s = store.session().await.unwrap();
        let loaded: PrincipalSetObservationV2 =
            s.need(&admin, "artifact", &parsed.id).await.unwrap();
        drop(s);
        let roundtrip_canonical =
            serde_json::to_vec(&serde_json::to_value(&loaded).unwrap()).unwrap();
        let expected_canonical = serde_json::to_vec(&packaged_valid).unwrap();
        assert_eq!(roundtrip_canonical, expected_canonical);
        store.close().await;
    }
}

#[cfg(test)]
mod peer_identity_serving_uid_tests {
    use super::serving_witness_observation_tests::{
        observation_v2_json, put_serving_audit, valid_v2_host_and_set, valid_v3_host_and_set,
    };
    use super::*;
    use serde_json::json;

    async fn seed_v3_host_and_observation(
        store: &Store,
        v3_host: &RegisteredFormalHostV3,
        set: &RegisteredPrincipalSet,
        serving_pid: u32,
    ) {
        let loaded_v3: LoadedRegisteredFormalHost =
            serde_json::from_value(serde_json::to_value(v3_host).unwrap()).unwrap();
        let admin =
            Context::new(&v3_host.namespace, &set.administrator.actor, Role::Admin).unwrap();
        let serving = Context::new(
            &v3_host.namespace,
            &v3_host.serving_principal.actor,
            Role::Worker,
        )
        .unwrap();
        let obs = observation_v2_json(v3_host, set, serving_pid);
        let host_val = serde_json::to_value(v3_host).unwrap();
        let host_action = PrincipalAction {
            id: principal_action_id("artifact", &v3_host.id, Role::Admin).unwrap(),
            schema_version: PRINCIPAL_ACTION_SCHEMA.into(),
            namespace: v3_host.namespace.clone(),
            host_registration_id: v3_host.id.clone(),
            host_digest: fingerprint(&loaded_v3).unwrap(),
            principal_set_digest: set.binding_digest().unwrap(),
            role: Role::Admin,
            actor: set.administrator.actor.clone(),
            uid: set.administrator.uid,
            principal: set.administrator.principal.clone(),
            credential_digest: set.administrator.credential_digest.clone(),
            subject_kind: "artifact".into(),
            subject_id: v3_host.id.clone(),
            subject_content_digest: content_digest(&host_val).unwrap(),
            operation: "bootstrap".into(),
            authenticated_request_digest: hash(b"v3-boot-req"),
            peer_uid: set.administrator.uid,
            peer_gid: Some(100),
            peer_pid: Some(serving_pid.wrapping_add(1)),
            authority_pid: serving_pid,
            authority_uid: v3_host.serving_principal.uid,
            authority_executable_digest: v3_host.serving_principal.code_digest.clone(),
        };
        let host_action_val = serde_json::to_value(&host_action).unwrap();
        let mut s = store.session().await.unwrap();
        s.put(&admin, "artifact", &v3_host.id, admin.actor(), &host_val)
            .await
            .unwrap();
        write_content_witness(&mut s, &admin, "artifact", &v3_host.id, &host_val)
            .await
            .unwrap();
        s.put(&serving, "artifact", &set.id, serving.actor(), &obs)
            .await
            .unwrap();
        write_content_witness(&mut s, &admin, "artifact", &set.id, &obs)
            .await
            .unwrap();
        put_serving_audit(
            &mut s,
            &v3_host.namespace,
            serving.actor(),
            "artifact",
            &set.id,
            &obs,
        )
        .await;
        s.put(
            &serving,
            "artifact",
            &host_action.id,
            serving.actor(),
            &host_action,
        )
        .await
        .unwrap();
        put_serving_audit(
            &mut s,
            &v3_host.namespace,
            serving.actor(),
            "artifact",
            &host_action.id,
            &host_action_val,
        )
        .await;
        s.commit().await.unwrap();
    }

    async fn seed_v2_host_and_observation(
        store: &Store,
        v2_host: &RegisteredFormalHostV2,
        set: &RegisteredPrincipalSet,
        grader_pid: u32,
    ) {
        let loaded_v2: LoadedRegisteredFormalHost = v2_host.clone().into();
        let admin =
            Context::new(&v2_host.namespace, &set.administrator.actor, Role::Admin).unwrap();
        let grader = Context::new(&v2_host.namespace, &set.grader.actor, Role::Evaluator).unwrap();
        let obs = PrincipalSetObservation {
            id: set.id.clone(),
            schema_version: "rsia.formal_principal_set_observation.v1".into(),
            namespace: v2_host.namespace.clone(),
            host_digest: fingerprint(&loaded_v2).unwrap(),
            principals: set.clone(),
            grader_pid,
            grader_uid: v2_host.grader_uid,
            grader_executable_digest: v2_host.grader_code_digest.clone(),
            grader_workspace: v2_host.grader_workspace.clone(),
        };
        let host_val = serde_json::to_value(v2_host).unwrap();
        let host_action = PrincipalAction {
            id: principal_action_id("artifact", &v2_host.id, Role::Admin).unwrap(),
            schema_version: PRINCIPAL_ACTION_SCHEMA.into(),
            namespace: v2_host.namespace.clone(),
            host_registration_id: v2_host.id.clone(),
            host_digest: fingerprint(&loaded_v2).unwrap(),
            principal_set_digest: set.binding_digest().unwrap(),
            role: Role::Admin,
            actor: set.administrator.actor.clone(),
            uid: set.administrator.uid,
            principal: set.administrator.principal.clone(),
            credential_digest: set.administrator.credential_digest.clone(),
            subject_kind: "artifact".into(),
            subject_id: v2_host.id.clone(),
            subject_content_digest: content_digest(&host_val).unwrap(),
            operation: "bootstrap".into(),
            authenticated_request_digest: hash(b"v2-boot-req"),
            peer_uid: set.administrator.uid,
            peer_gid: Some(100),
            peer_pid: Some(grader_pid.wrapping_add(1)),
            authority_pid: grader_pid,
            authority_uid: v2_host.grader_uid,
            authority_executable_digest: v2_host.grader_code_digest.clone(),
        };
        let mut s = store.session().await.unwrap();
        s.put(&admin, "artifact", &v2_host.id, admin.actor(), &host_val)
            .await
            .unwrap();
        write_content_witness(&mut s, &admin, "artifact", &v2_host.id, &host_val)
            .await
            .unwrap();
        s.put(&admin, "artifact", &set.id, admin.actor(), &obs)
            .await
            .unwrap();
        write_content_witness(&mut s, &admin, "artifact", &set.id, &obs)
            .await
            .unwrap();
        write_content_witness(&mut s, &grader, "artifact", &set.id, &obs)
            .await
            .unwrap();
        s.put(
            &grader,
            "artifact",
            &host_action.id,
            grader.actor(),
            &host_action,
        )
        .await
        .unwrap();
        write_content_witness(&mut s, &grader, "artifact", &host_action.id, &host_action)
            .await
            .unwrap();
        s.commit().await.unwrap();
    }

    fn fixture_profile_v2(
        host: &LoadedRegisteredFormalHost,
        admin_actor: &str,
        id: &str,
    ) -> FrozenCompilerProfileV2 {
        let snapshot = match host.serving() {
            Some(v3) => v3.snapshot.clone(),
            None => host.complete().expect("v2/v3 host").snapshot.clone(),
        };
        FrozenCompilerProfileV2 {
            id: id.into(),
            schema_version: PROFILE_SCHEMA_V2.into(),
            namespace: host.namespace.clone(),
            profile_id: snapshot.profile_id.clone(),
            version: 1,
            host_registration_id: host.id.clone(),
            provider_registration_id: "provider-fixture".into(),
            resource_instrumentation_id: None,
            system_snapshot: snapshot,
            capabilities: host.capabilities.clone(),
            environment_digest: hash(b"fixture-env"),
            baseline_skill: SkillSnapshot::empty(),
            baseline_strategy: Strategy::default(),
            dependencies: vec![],
            purpose: Purpose::Development,
            application_order: vec!["mandatory_context".into(), "skill".into()],
            authorized_by: admin_actor.into(),
        }
    }

    fn fixture_candidate_and_binding(
        profile: &FrozenCompilerProfileV2,
        proposer_actor: &str,
    ) -> (
        CurrentFormalCompilerInputBinding,
        crate::release_store::CurrentReleaseCandidateRecord,
    ) {
        let parent_digest = hash(b"empty-root-parent");
        let baseline_digest = hash(b"baseline-bundle");
        let bundle = ResolvedBundleV3 {
            schema_version: "rsia.resolved_bundle.v3".into(),
            compiler_version: evo_core::contract::BUNDLE_COMPILER_VERSION_V3.into(),
            profile_id: profile.profile_id.clone(),
            parent_digest: parent_digest.clone(),
            baseline_digest: baseline_digest.clone(),
            skill: SkillSnapshot::empty(),
            improver: Strategy::default(),
            origins: vec![],
            digest: hash(b"resolved-bundle-v3"),
        };
        let candidate = crate::release_store::CurrentReleaseCandidateRecord {
            id: "cand-fixture-1".into(),
            schema_version: "rsia.release_candidate.v2".into(),
            bundle_digest: bundle.digest.clone(),
            bundle,
            environment_digest: profile.environment_digest.clone(),
            profile_id: profile.profile_id.clone(),
            parent_digest: parent_digest.clone(),
            proposer_actor: proposer_actor.into(),
            sources: vec![],
            revoke_watermark: 0,
        };
        let binding = CurrentFormalCompilerInputBinding {
            schema_version: CURRENT_BINDING_SCHEMA.into(),
            namespace: profile.namespace.clone(),
            profile_registration_id: profile.id.clone(),
            profile_digest: fingerprint(profile).unwrap(),
            parent_digest,
            baseline_digest,
            parent_skill_digest: hash(b"parent-skill"),
            parent_strategy_digest: hash(b"parent-strategy"),
            search_parent_skill_digest: hash(b"search-skill"),
            search_parent_strategy_digest: hash(b"search-strategy"),
            baseline_skill_digest: hash(b"baseline-skill"),
            baseline_strategy_digest: hash(b"baseline-strategy"),
            environment_digest: profile.environment_digest.clone(),
            capabilities_digest: hash(b"caps"),
            purpose: Purpose::Development,
            application_order: profile.application_order.clone(),
            watermark: None,
            live_profile_pointer_digest: None,
            closure: TypedContentClosure {
                nodes: vec![],
                edges: vec![],
                digest: hash(b"empty-closure"),
            },
            binding_digest: hash(b"binding-digest"),
        };
        (binding, candidate)
    }

    fn fixture_provider_capture(
        host: &LoadedRegisteredFormalHost,
        id: &str,
        host_pid: u32,
    ) -> FormalProviderCaptureRecord {
        let resp = json!({
            "id": format!("resp-{id}"),
            "model": "fixture-model",
            "choices": [{"message": {"content": "{\"answer\":\"ok\"}"}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1}
        })
        .to_string();
        FormalProviderCaptureRecord {
            id: id.into(),
            schema_version: "rsia.actual_formal_provider_capture.v1".into(),
            provider_registration_id: "provider-fixture".into(),
            provider_registration_digest: hash(b"provider-fixture"),
            host_registration_id: host.id.clone(),
            host_registration_digest: fingerprint(host).unwrap(),
            host_principal: host.host_principal.clone(),
            host_pid,
            host_uid: host.host_uid,
            host_code_digest: host.code_digest.clone(),
            host_workspace: host.host_workspace.clone(),
            dispatch_id: format!("disp-{id}"),
            request_digest: hash(format!("req-{id}").as_bytes()),
            application_digest: hash(format!("app-{id}").as_bytes()),
            bundle_digest: hash(b"bundle"),
            input_digest: hash(b"input"),
            output_digest: hash(b"{\"answer\":\"ok\"}"),
            provider_request_id: format!("resp-{id}"),
            usage_record_id: format!("usage-{id}"),
            provider_response_digest: hash(resp.as_bytes()),
            provider_response_utf8: resp,
            actual_model_digest: hash(b"fixture-model"),
            input_tokens: 1,
            output_tokens: 1,
            actual_cost_micros: 1,
            currency: "USD".into(),
            pricing_version: "pricing-v1".into(),
        }
    }

    fn fixture_provider_v3(
        host: &LoadedRegisteredFormalHost,
        admin_actor: &str,
    ) -> RegisteredExternalProviderV3 {
        let protocol = evo_core::model_protocol::ModelProtocolId::ChatCompletionsNonstreamV1;
        let sampling = evo_core::model_protocol::SamplingProfileId::TemperatureZeroV1;
        RegisteredExternalProviderV3::from_configuration(RegisteredExternalProviderV2 {
            id: "provider-v3-fixture".into(),
            schema_version: PROVIDER_CURRENT_SCHEMA.into(),
            namespace: host.namespace.clone(),
            host_registration_id: host.id.clone(),
            endpoint: "https://provider.fixture.invalid/v1/chat/completions".into(),
            provider_model: "fixture-model".into(),
            model_digest: hash(b"fixture-model"),
            transport_code_digest: hash(b"fixture-transport"),
            credential_environment_key: "RSIA_UNUSED_PROVIDER_KEY".into(),
            credential_principal: host.host_principal.clone(),
            currency: "USD".into(),
            pricing_version: "pricing-v1".into(),
            input_micros_per_million_tokens: 1,
            output_micros_per_million_tokens: 1,
            max_output_tokens: 16,
            authorized_by: admin_actor.into(),
            service_category: ExternalServiceCategory::Model,
            protocol_id: protocol,
            sampling_profile: sampling,
            sampling_digest: evo_core::model_protocol::sampling_digest_v1(protocol, sampling)
                .unwrap(),
            request_timeout_seconds: 5,
        })
        .unwrap()
    }

    /// Place 9: V3 capture_independent_grade takes grader identity from the
    /// authenticated socket peer and verified self-reported client process
    /// fields without reading the grader credential environment variable.
    #[tokio::test]
    async fn capture_independent_grade_v3_uses_peer_identity_without_grader_env() {
        const CHILD: &str = "RSIA_PEER_GRADE_V3_CHILD";
        const SERVING_KEY: &str = "RSIA_TEST_PEER_GRADE_SERVING_KEY";
        const SERVING_SECRET: &str = "serving-grade-fixture-secret-32-bytes!";
        const GRADER_KEY: &str = "RSIA_TEST_PEER_GRADE_GRADER_KEY";
        const DONE: &str = "PEER-GRADE-V3-OK";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "formal_authority::peer_identity_serving_uid_tests::capture_independent_grade_v3_uses_peer_identity_without_grader_env",
                    "--nocapture",
                ])
                .current_dir(directory.path())
                .env(CHILD, "1")
                .env(SERVING_KEY, SERVING_SECRET)
                .env_remove(GRADER_KEY)
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let (left, _right) = tokio::net::UnixStream::pair().unwrap();
        let self_peer = crate::executor::observe_kernel_peer(&left).unwrap();
        let cwd = std::env::current_dir().unwrap();
        let exe_digest = hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap());
        let (mut v3_host, set) = valid_v3_host_and_set(
            self_peer.uid(),
            exe_digest,
            cwd.to_string_lossy().into_owned(),
            SERVING_KEY,
            SERVING_SECRET,
        );
        v3_host.grader_credential_environment_key = GRADER_KEY.into();
        v3_host.id = v3_host.recompute_id().unwrap();
        let mut set = set;
        set.host_registration_id = v3_host.id.clone();
        set.id = format!("formal-principals-{}", v3_host.id);
        set.validate_serving_host(&v3_host).unwrap();
        let loaded_v3: LoadedRegisteredFormalHost =
            serde_json::from_value(serde_json::to_value(&v3_host).unwrap()).unwrap();

        let grader_ctx =
            Context::new(&v3_host.namespace, &set.grader.actor, Role::Evaluator).unwrap();
        let serving_ctx = Context::new(
            &v3_host.namespace,
            &v3_host.serving_principal.actor,
            Role::Worker,
        )
        .unwrap();
        let observed = process_principal(&serving_ctx, &loaded_v3, &set, Role::Worker).unwrap();
        let grader_pid = observed.pid.wrapping_add(77).max(1);
        let receipt_digest = hash(b"grader-receipt-v3");

        let make_cap = || OperatorCredential {
            namespace: v3_host.namespace.clone(),
            actor: set.grader.actor.clone(),
            role: Role::Evaluator,
            host_digest: fingerprint(&loaded_v3).unwrap(),
            principals: set.clone(),
            peer: crate::executor::ObservedPeerIdentity::for_test(
                set.grader.uid,
                200,
                Some(grader_pid),
            ),
            authority: observed.clone(),
            operation: "commit_grade".into(),
            request_digest: hash(b"commit-grade-req"),
            client_self_report: Some(ClientSelfReport {
                code_digest: v3_host.grader_code_digest.clone(),
                workspace: v3_host.grader_workspace.clone(),
            }),
        };

        // Refusal 1: no OPERATOR_CREDENTIAL scope.
        assert!(matches!(
            build_independent_grade_capture(
                &grader_ctx,
                &loaded_v3,
                &set,
                "ticket-1",
                "target-1",
                &receipt_digest
            ),
            Err(Error::Forbidden)
        ));

        // Refusal 2: wrong peer UID (serving uid instead of grader uid).
        {
            let mut cap = make_cap();
            cap.peer = crate::executor::ObservedPeerIdentity::for_test(
                v3_host.serving_principal.uid,
                200,
                Some(grader_pid),
            );
            assert!(matches!(
                OPERATOR_CREDENTIAL.sync_scope(cap, || {
                    build_independent_grade_capture(
                        &grader_ctx,
                        &loaded_v3,
                        &set,
                        "ticket-1",
                        "target-1",
                        &receipt_digest,
                    )
                }),
                Err(Error::Forbidden)
            ));
        }

        // Refusal 3: missing peer PID and zero peer PID.
        for bad_pid in [None, Some(0)] {
            let mut cap = make_cap();
            cap.peer =
                crate::executor::ObservedPeerIdentity::for_test(set.grader.uid, 200, bad_pid);
            assert!(matches!(
                OPERATOR_CREDENTIAL.sync_scope(cap, || {
                    build_independent_grade_capture(
                        &grader_ctx,
                        &loaded_v3,
                        &set,
                        "ticket-1",
                        "target-1",
                        &receipt_digest,
                    )
                }),
                Err(Error::Forbidden)
            ));
        }

        // Refusal 4: same-process peer PID (grader_pid == serving observed.pid).
        {
            let mut cap = make_cap();
            cap.peer = crate::executor::ObservedPeerIdentity::for_test(
                set.grader.uid,
                200,
                Some(observed.pid),
            );
            assert!(matches!(
                OPERATOR_CREDENTIAL.sync_scope(cap, || {
                    build_independent_grade_capture(
                        &grader_ctx,
                        &loaded_v3,
                        &set,
                        "ticket-1",
                        "target-1",
                        &receipt_digest,
                    )
                }),
                Err(Error::Forbidden)
            ));
        }

        // Refusal 5: wrong authority UID / PID / executable digest and capability scope fields.
        for (label, mutate) in [
            (
                "authority_uid",
                (|c: &mut OperatorCredential| c.authority.uid = c.principals.grader.uid)
                    as fn(&mut OperatorCredential),
            ),
            ("authority_pid", |c| {
                c.authority.pid = c.authority.pid.wrapping_add(9)
            }),
            ("authority_code", |c| {
                c.authority.executable_digest = hash(b"wrong-serving-exe")
            }),
            ("cap_role", |c| c.role = Role::Worker),
            ("cap_namespace", |c| c.namespace = "other-namespace".into()),
            ("cap_actor", |c| c.actor = "other-actor".into()),
            ("cap_host_digest", |c| {
                c.host_digest = hash(b"wrong-host-digest")
            }),
            ("cap_principals", |c| {
                c.principals.version = c.principals.version.wrapping_add(1)
            }),
        ] {
            let mut cap = make_cap();
            mutate(&mut cap);
            assert!(
                matches!(
                    OPERATOR_CREDENTIAL.sync_scope(cap, || {
                        build_independent_grade_capture(
                            &grader_ctx,
                            &loaded_v3,
                            &set,
                            "ticket-1",
                            "target-1",
                            &receipt_digest,
                        )
                    }),
                    Err(Error::Forbidden)
                ),
                "must refuse {label}"
            );
        }

        // Refusal 6: missing or mismatched client self-report (never substitute registered values).
        for (label, report) in [
            ("missing", None),
            (
                "wrong_code",
                Some(ClientSelfReport {
                    code_digest: hash(b"other-grader-bin"),
                    workspace: v3_host.grader_workspace.clone(),
                }),
            ),
            (
                "wrong_workspace",
                Some(ClientSelfReport {
                    code_digest: v3_host.grader_code_digest.clone(),
                    workspace: "/srv/other-grader".into(),
                }),
            ),
        ] {
            let mut cap = make_cap();
            cap.client_self_report = report;
            assert!(
                matches!(
                    OPERATOR_CREDENTIAL.sync_scope(cap, || {
                        build_independent_grade_capture(
                            &grader_ctx,
                            &loaded_v3,
                            &set,
                            "ticket-1",
                            "target-1",
                            &receipt_digest,
                        )
                    }),
                    Err(Error::Forbidden)
                ),
                "must refuse client_self_report={label}"
            );
        }

        // Refusal 7: wrong grader context actor (with matching cap.actor so
        // ctx.actor() != set.grader.actor is tested directly), wrong ctx.role,
        // and invalid principal-set pairing via set.validate_serving_host.
        {
            let other_grader =
                Context::new(&v3_host.namespace, "other-grader", Role::Evaluator).unwrap();
            let mut cap = make_cap();
            cap.actor = "other-grader".into();
            assert!(matches!(
                OPERATOR_CREDENTIAL.sync_scope(cap, || {
                    build_independent_grade_capture(
                        &other_grader,
                        &loaded_v3,
                        &set,
                        "ticket-1",
                        "target-1",
                        &receipt_digest,
                    )
                }),
                Err(Error::Forbidden)
            ));

            let wrong_role_ctx =
                Context::new(&v3_host.namespace, &set.grader.actor, Role::Worker).unwrap();
            assert!(matches!(
                OPERATOR_CREDENTIAL.sync_scope(make_cap(), || {
                    build_independent_grade_capture(
                        &wrong_role_ctx,
                        &loaded_v3,
                        &set,
                        "ticket-1",
                        "target-1",
                        &receipt_digest,
                    )
                }),
                Err(Error::Forbidden)
            ));

            // With an invalid principal actor in `set` (matching host credential
            // binding) and `wrong_role_ctx`, `set.validate_serving_host` must
            // fail first with `Error::Invalid` before the `ctx.role()` check
            // returns `Error::Forbidden`.
            let mut bad_set = set.clone();
            bad_set.host.actor = "invalid actor".into();
            let mut bad_v3 = v3_host.clone();
            bad_v3.credential_binding_digest = bad_set.credential_binding_digest_v2().unwrap();
            bad_v3.id = bad_v3.recompute_id().unwrap();
            bad_set.host_registration_id = bad_v3.id.clone();
            bad_set.id = format!("formal-principals-{}", bad_v3.id);
            let loaded_bad_set_v3: LoadedRegisteredFormalHost =
                serde_json::from_value(serde_json::to_value(&bad_v3).unwrap()).unwrap();
            assert!(matches!(
                OPERATOR_CREDENTIAL.sync_scope(make_cap(), || {
                    build_independent_grade_capture(
                        &wrong_role_ctx,
                        &loaded_bad_set_v3,
                        &bad_set,
                        "ticket-1",
                        "target-1",
                        &receipt_digest,
                    )
                }),
                Err(Error::Invalid(_))
            ));
        }

        // Refusal 8: missing serving process credential env var.
        {
            let mut missing_env_host = v3_host.clone();
            missing_env_host
                .serving_principal
                .credential_environment_key = "RSIA_MISSING_GRADE_SERVING_KEY".into();
            missing_env_host.id = missing_env_host.recompute_id().unwrap();
            let mut missing_set = set.clone();
            missing_set.host_registration_id = missing_env_host.id.clone();
            missing_set.id = format!("formal-principals-{}", missing_env_host.id);
            let loaded_missing: LoadedRegisteredFormalHost =
                serde_json::from_value(serde_json::to_value(&missing_env_host).unwrap()).unwrap();
            let mut cap = make_cap();
            cap.host_digest = fingerprint(&loaded_missing).unwrap();
            cap.principals = missing_set.clone();
            assert!(matches!(
                OPERATOR_CREDENTIAL.sync_scope(cap, || {
                    build_independent_grade_capture(
                        &grader_ctx,
                        &loaded_missing,
                        &missing_set,
                        "ticket-1",
                        "target-1",
                        &receipt_digest,
                    )
                }),
                Err(Error::Forbidden)
            ));
        }

        // Allow: authenticated grader peer + verified client self-report without GRADER_KEY in env.
        assert!(std::env::var(GRADER_KEY).is_err());
        let record = OPERATOR_CREDENTIAL
            .sync_scope(make_cap(), || {
                build_independent_grade_capture(
                    &grader_ctx,
                    &loaded_v3,
                    &set,
                    "ticket-1",
                    "target-1",
                    &receipt_digest,
                )
            })
            .unwrap();
        assert_eq!(record.grader_uid, set.grader.uid);
        assert_eq!(record.grader_pid, grader_pid);
        assert_eq!(record.grader_code_digest, v3_host.grader_code_digest);
        assert_eq!(record.grader_workspace, v3_host.grader_workspace);
        assert_eq!(record.grader_principal, v3_host.grader_principal);
        assert_eq!(record.host_registration_id, v3_host.id);
        assert_eq!(record.grader_receipt_digest, receipt_digest);
        println!("{DONE}");
    }

    /// Place 9 control: V2 capture_independent_grade remains unchanged (reads
    /// grader credential env var and observes current grader process).
    #[tokio::test]
    async fn capture_independent_grade_v2_remains_unchanged() {
        const CHILD: &str = "RSIA_PEER_GRADE_V2_CHILD";
        const GRADER_KEY: &str = "RSIA_TEST_V2_GRADE_KEY";
        const GRADER_SECRET: &str = "v2-grader-fixture-secret-32-bytes-min!";
        const DONE: &str = "PEER-GRADE-V2-OK";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "formal_authority::peer_identity_serving_uid_tests::capture_independent_grade_v2_remains_unchanged",
                    "--nocapture",
                ])
                .current_dir(directory.path())
                .env(CHILD, "1")
                .env(GRADER_KEY, GRADER_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let (left, _right) = tokio::net::UnixStream::pair().unwrap();
        let self_peer = crate::executor::observe_kernel_peer(&left).unwrap();
        let cwd = std::env::current_dir().unwrap();
        let exe_digest = hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap());
        let (mut v2_host, mut set) = valid_v2_host_and_set(
            self_peer.uid(),
            exe_digest.clone(),
            cwd.to_string_lossy().into_owned(),
            GRADER_KEY,
            GRADER_SECRET,
        );
        v2_host.grader_principal = hash(GRADER_SECRET.as_bytes());
        set.grader.principal = v2_host.grader_principal.clone();
        v2_host.credential_binding_digest = set.credential_binding_digest_v2().unwrap();
        v2_host.id = v2_host.recompute_id().unwrap();
        set.host_registration_id = v2_host.id.clone();
        set.id = format!("formal-principals-{}", v2_host.id);
        set.validate_complete_host(&v2_host).unwrap();
        let loaded_v2: LoadedRegisteredFormalHost = v2_host.clone().into();
        let grader_ctx =
            Context::new(&v2_host.namespace, &set.grader.actor, Role::Evaluator).unwrap();

        // Works without OPERATOR_CREDENTIAL using the grader env credential.
        let record = build_independent_grade_capture(
            &grader_ctx,
            &loaded_v2,
            &set,
            "ticket-v2",
            "target-v2",
            &hash(b"v2-receipt"),
        )
        .unwrap();
        assert_eq!(record.grader_pid, std::process::id());
        assert_eq!(record.grader_uid, self_peer.uid());
        assert_eq!(record.grader_code_digest, exe_digest);
        println!("{DONE}");
    }

    /// Place 10: V3 issue_complete_authority_in_session self-observes the
    /// serving process and enforces per-target PID independence (allowing OS
    /// PID reuse across targets and with the serving process), while V2 keeps
    /// its grader self-observation and global capture.host_pid != observed.pid.
    #[tokio::test]
    async fn issue_complete_authority_v3_serving_and_per_target_pid_vs_v2() {
        const CHILD: &str = "RSIA_ISSUE_AUTH_PID_CHILD";
        const SERVING_KEY: &str = "RSIA_TEST_ISSUE_SERVING_KEY";
        const SERVING_SECRET: &str = "serving-issue-fixture-secret-32-bytes!";
        const GRADER_KEY: &str = "RSIA_TEST_ISSUE_GRADER_KEY";
        const GRADER_SECRET: &str = "grader-issue-fixture-secret-32-bytes!";
        const DONE: &str = "ISSUE-AUTH-PID-OK";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "formal_authority::peer_identity_serving_uid_tests::issue_complete_authority_v3_serving_and_per_target_pid_vs_v2",
                    "--nocapture",
                ])
                .current_dir(directory.path())
                .env(CHILD, "1")
                .env(SERVING_KEY, SERVING_SECRET)
                .env(GRADER_KEY, GRADER_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let (left, _right) = tokio::net::UnixStream::pair().unwrap();
        let self_peer = crate::executor::observe_kernel_peer(&left).unwrap();
        let cwd = std::env::current_dir().unwrap();
        let exe_digest = hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap());
        let current_pid = std::process::id();

        // --- V3 host ---
        let (v3_host, v3_set) = valid_v3_host_and_set(
            self_peer.uid(),
            exe_digest.clone(),
            cwd.to_string_lossy().into_owned(),
            SERVING_KEY,
            SERVING_SECRET,
        );
        let loaded_v3: LoadedRegisteredFormalHost =
            serde_json::from_value(serde_json::to_value(&v3_host).unwrap()).unwrap();
        let store = Store::open(&cwd.join("issue_pids.sqlite3")).await.unwrap();
        let host_ctx = Context::new(&v3_host.namespace, &v3_set.host.actor, Role::Host).unwrap();
        let grader_ctx =
            Context::new(&v3_host.namespace, &v3_set.grader.actor, Role::Evaluator).unwrap();

        // Store a provider capture whose host_pid equals current_pid (simulating
        // OS PID reuse between an earlier Host process and the serving process).
        let cap_reuse = fixture_provider_capture(&loaded_v3, "cap-v3-reuse", current_pid);
        let cap_ref = TypedContentRef {
            kind: "artifact".into(),
            id: cap_reuse.id.clone(),
            schema_version: cap_reuse.schema_version.clone(),
            content_digest: content_digest(&cap_reuse).unwrap(),
        };
        {
            let mut s = store.session().await.unwrap();
            immutable(&mut s, &host_ctx, "artifact", &cap_reuse.id, &cap_reuse)
                .await
                .unwrap();
            attest_content(&mut s, &host_ctx, "artifact", &cap_reuse.id, &cap_reuse)
                .await
                .unwrap();
            s.commit().await.unwrap();
        }

        // Allow on V3:
        // - Target 1 candidate_host_pid == current_pid (serving PID reuse!)
        // - Target 1 baseline_host_pid (40001) == Target 2 grader_pid (cross-target PID reuse!)
        // - Target 2 candidate_host_pid (50001) == Target 1 grader_pid (cross-target PID reuse!)
        let reused_pids = vec![(current_pid, 40_001, 50_001), (50_001, 40_002, 40_001)];
        {
            let mut s = store.session().await.unwrap();
            verify_issue_authority_principal_and_pids(
                &mut s,
                &grader_ctx,
                &loaded_v3,
                &v3_set,
                std::slice::from_ref(&cap_ref),
                &reused_pids,
            )
            .await
            .unwrap();
        }

        // Refusals on V3: empty targets, zero PIDs, same-target candidate/baseline == grader.
        for (label, bad_pids) in [
            ("empty", vec![]),
            ("zero_candidate", vec![(0, 101, 200)]),
            ("zero_baseline", vec![(100, 0, 200)]),
            ("zero_grader", vec![(100, 101, 0)]),
            ("same_target_candidate", vec![(200, 101, 200)]),
            ("same_target_baseline", vec![(100, 200, 200)]),
            (
                "second_target_collision",
                vec![(100, 101, 200), (300, 301, 301)],
            ),
        ] {
            let mut s = store.session().await.unwrap();
            assert!(
                matches!(
                    verify_issue_authority_principal_and_pids(
                        &mut s,
                        &grader_ctx,
                        &loaded_v3,
                        &v3_set,
                        std::slice::from_ref(&cap_ref),
                        &bad_pids,
                    )
                    .await,
                    Err(Error::Forbidden)
                ),
                "V3 must refuse {label}"
            );
        }

        // Refusal on V3: serving credential mismatch (wrong serving principal env key).
        {
            let mut bad_v3 = v3_host.clone();
            bad_v3.serving_principal.credential_environment_key = "RSIA_MISSING_SERVING_KEY".into();
            bad_v3.id = bad_v3.recompute_id().unwrap();
            let mut bad_set = v3_set.clone();
            bad_set.host_registration_id = bad_v3.id.clone();
            bad_set.id = format!("formal-principals-{}", bad_v3.id);
            let loaded_bad: LoadedRegisteredFormalHost =
                serde_json::from_value(serde_json::to_value(&bad_v3).unwrap()).unwrap();
            let mut s = store.session().await.unwrap();
            assert!(matches!(
                verify_issue_authority_principal_and_pids(
                    &mut s,
                    &grader_ctx,
                    &loaded_bad,
                    &bad_set,
                    std::slice::from_ref(&cap_ref),
                    &reused_pids,
                )
                .await,
                Err(Error::Forbidden)
            ));
        }

        // --- V2 control (byte-for-byte unchanged) ---
        let (v2_host, v2_set) = valid_v2_host_and_set(
            self_peer.uid(),
            exe_digest,
            cwd.to_string_lossy().into_owned(),
            GRADER_KEY,
            GRADER_SECRET,
        );
        let loaded_v2: LoadedRegisteredFormalHost = v2_host.clone().into();
        let v2_host_ctx = Context::new(&v2_host.namespace, &v2_set.host.actor, Role::Host).unwrap();
        let v2_grader_ctx =
            Context::new(&v2_host.namespace, &v2_set.grader.actor, Role::Evaluator).unwrap();
        let v2_cap_same = fixture_provider_capture(&loaded_v2, "cap-v2-same", current_pid);
        let v2_cap_diff =
            fixture_provider_capture(&loaded_v2, "cap-v2-diff", current_pid.wrapping_add(11));
        {
            let mut s = store.session().await.unwrap();
            for cap in [&v2_cap_same, &v2_cap_diff] {
                immutable(&mut s, &v2_host_ctx, "artifact", &cap.id, cap)
                    .await
                    .unwrap();
                attest_content(&mut s, &v2_host_ctx, "artifact", &cap.id, cap)
                    .await
                    .unwrap();
            }
            s.commit().await.unwrap();
        }
        let v2_same_ref = TypedContentRef {
            kind: "artifact".into(),
            id: v2_cap_same.id.clone(),
            schema_version: v2_cap_same.schema_version.clone(),
            content_digest: content_digest(&v2_cap_same).unwrap(),
        };
        let v2_diff_ref = TypedContentRef {
            kind: "artifact".into(),
            id: v2_cap_diff.id.clone(),
            schema_version: v2_cap_diff.schema_version.clone(),
            content_digest: content_digest(&v2_cap_diff).unwrap(),
        };
        {
            let mut s = store.session().await.unwrap();
            // V2 still refuses capture.host_pid == observed.pid.
            assert!(matches!(
                verify_issue_authority_principal_and_pids(
                    &mut s,
                    &v2_grader_ctx,
                    &loaded_v2,
                    &v2_set,
                    &[v2_same_ref],
                    &[(current_pid, 40_001, 50_001)],
                )
                .await,
                Err(Error::Forbidden)
            ));
            // V2 allows distinct capture.host_pid != observed.pid.
            verify_issue_authority_principal_and_pids(
                &mut s,
                &v2_grader_ctx,
                &loaded_v2,
                &v2_set,
                &[v2_diff_ref],
                &[(current_pid.wrapping_add(11), 40_001, 50_001)],
            )
            .await
            .unwrap();
        }

        store.close().await;
        println!("{DONE}");
    }

    /// Places 11 & 12: preflight_current_candidate_principal checks serving
    /// authority UID and self-observes serving_principal on V3 without
    /// GRADER_KEY, refuses unbootstrapped V3 hosts, and leaves V2 unchanged.
    #[tokio::test]
    async fn preflight_current_candidate_principal_v3_serving_vs_v2() {
        const CHILD: &str = "RSIA_PREFLIGHT_SERVING_CHILD";
        const SERVING_KEY: &str = "RSIA_TEST_PREFLIGHT_SERVING_KEY";
        const SERVING_SECRET: &str = "serving-preflight-fixture-secret-32b!";
        const GRADER_KEY: &str = "RSIA_TEST_PREFLIGHT_GRADER_KEY";
        const GRADER_SECRET: &str = "grader-preflight-fixture-secret-32b!!";
        const DONE: &str = "PREFLIGHT-SERVING-OK";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "formal_authority::peer_identity_serving_uid_tests::preflight_current_candidate_principal_v3_serving_vs_v2",
                    "--nocapture",
                ])
                .current_dir(directory.path())
                .env(CHILD, "1")
                .env(SERVING_KEY, SERVING_SECRET)
                .env(GRADER_KEY, GRADER_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let (left, _right) = tokio::net::UnixStream::pair().unwrap();
        let self_peer = crate::executor::observe_kernel_peer(&left).unwrap();
        let cwd = std::env::current_dir().unwrap();
        let exe_digest = hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap());
        let store = Store::open(&cwd.join("preflight.sqlite3")).await.unwrap();

        // --- V3 host ---
        let (v3_host, v3_set) = valid_v3_host_and_set(
            self_peer.uid(),
            exe_digest.clone(),
            cwd.to_string_lossy().into_owned(),
            SERVING_KEY,
            SERVING_SECRET,
        );
        let loaded_v3: LoadedRegisteredFormalHost =
            serde_json::from_value(serde_json::to_value(&v3_host).unwrap()).unwrap();
        let admin =
            Context::new(&v3_host.namespace, &v3_set.administrator.actor, Role::Admin).unwrap();
        let worker = Context::new(&v3_host.namespace, &v3_set.worker.actor, Role::Worker).unwrap();
        let serving_ctx = Context::new(
            &v3_host.namespace,
            &v3_host.serving_principal.actor,
            Role::Worker,
        )
        .unwrap();
        let serving_obs =
            process_principal(&serving_ctx, &loaded_v3, &v3_set, Role::Worker).unwrap();
        let v3_profile = fixture_profile_v2(&loaded_v3, admin.actor(), "profile-v3-preflight");
        let (v3_binding, v3_candidate) = fixture_candidate_and_binding(&v3_profile, worker.actor());

        // First seed host + profile WITHOUT formal-principals observation:
        // V3 must refuse (no V1 diagnostic exemption).
        {
            let mut s = store.session().await.unwrap();
            s.put(&admin, "artifact", &v3_host.id, admin.actor(), &v3_host)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &v3_host.id, &v3_host)
                .await
                .unwrap();
            s.put(
                &admin,
                "artifact",
                &v3_profile.id,
                admin.actor(),
                &v3_profile,
            )
            .await
            .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &v3_profile.id, &v3_profile)
                .await
                .unwrap();
            s.commit().await.unwrap();
        }
        {
            let mut s = store.session().await.unwrap();
            assert!(
                preflight_current_candidate_principal(&mut s, &worker, &v3_binding, &v3_candidate)
                    .await
                    .is_err(),
                "unbootstrapped V3 host must be refused"
            );
            // Note: on an unbootstrapped V3 host, `attested_read` ->
            // `require_registered_body_authority` -> `principal_set` already
            // returns `Error::NotFound` before `bind_current_candidate_principal`
            // reaches its inner `if host.serving().is_some()` guard. That inner
            // branch is currently unreachable and retained as a second layer of
            // defense.
            assert!(
                matches!(
                    bind_current_candidate_principal(&mut s, &worker, &v3_host.id, &v3_candidate)
                        .await,
                    Err(Error::NotFound)
                ),
                "unbootstrapped V3 host must be refused by bind_current_candidate_principal"
            );
        }

        // Seed valid V3 observation + profile Admin principal action.
        seed_v3_host_and_observation(&store, &v3_host, &v3_set, serving_obs.pid).await;
        {
            let profile_action = PrincipalAction {
                id: principal_action_id("artifact", &v3_profile.id, Role::Admin).unwrap(),
                schema_version: PRINCIPAL_ACTION_SCHEMA.into(),
                namespace: v3_host.namespace.clone(),
                host_registration_id: v3_host.id.clone(),
                host_digest: fingerprint(&loaded_v3).unwrap(),
                principal_set_digest: v3_set.binding_digest().unwrap(),
                role: Role::Admin,
                actor: v3_set.administrator.actor.clone(),
                uid: v3_set.administrator.uid,
                principal: v3_set.administrator.principal.clone(),
                credential_digest: v3_set.administrator.credential_digest.clone(),
                subject_kind: "artifact".into(),
                subject_id: v3_profile.id.clone(),
                subject_content_digest: content_digest(&v3_profile).unwrap(),
                operation: "freeze_profile".into(),
                authenticated_request_digest: hash(b"v3-freeze-profile"),
                peer_uid: v3_set.administrator.uid,
                peer_gid: Some(100),
                peer_pid: Some(serving_obs.pid.wrapping_add(2)),
                authority_pid: serving_obs.pid,
                authority_uid: v3_host.serving_principal.uid,
                authority_executable_digest: v3_host.serving_principal.code_digest.clone(),
            };
            let profile_action_val = serde_json::to_value(&profile_action).unwrap();
            let mut s = store.session().await.unwrap();
            s.put(
                &serving_ctx,
                "artifact",
                &profile_action.id,
                serving_ctx.actor(),
                &profile_action,
            )
            .await
            .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving_ctx.actor(),
                "artifact",
                &profile_action.id,
                &profile_action_val,
            )
            .await;
            s.commit().await.unwrap();
        }
        let worker_pid = serving_obs.pid.wrapping_add(44).max(1);
        let make_v3_cap = || OperatorCredential {
            namespace: v3_host.namespace.clone(),
            actor: worker.actor().into(),
            role: Role::Worker,
            host_digest: fingerprint(&loaded_v3).unwrap(),
            principals: v3_set.clone(),
            peer: crate::executor::ObservedPeerIdentity::for_test(
                v3_set.worker.uid,
                100,
                Some(worker_pid),
            ),
            authority: serving_obs.clone(),
            operation: "stage".into(),
            request_digest: fingerprint(&v3_candidate).unwrap(),
            client_self_report: None,
        };

        // Refusals on V3.
        {
            let mut s = store.session().await.unwrap();
            // No OPERATOR_CREDENTIAL.
            assert!(matches!(
                preflight_current_candidate_principal(&mut s, &worker, &v3_binding, &v3_candidate)
                    .await,
                Err(Error::Forbidden)
            ));
        }
        for (label, mutate) in [
            (
                "authority_uid_grader",
                (|c: &mut OperatorCredential| c.authority.uid = c.principals.grader.uid)
                    as fn(&mut OperatorCredential),
            ),
            ("authority_pid_wrong", |c| {
                c.authority.pid = c.authority.pid.wrapping_add(5)
            }),
            ("authority_code_wrong", |c| {
                c.authority.executable_digest = hash(b"wrong-serving-code")
            }),
            ("peer_uid_grader", |c| {
                c.peer = crate::executor::ObservedPeerIdentity::for_test(
                    c.principals.grader.uid,
                    100,
                    Some(c.authority.pid.wrapping_add(44).max(1)),
                );
            }),
            ("peer_pid_none", |c| {
                c.peer = crate::executor::ObservedPeerIdentity::for_test(
                    c.principals.worker.uid,
                    100,
                    None,
                );
            }),
            ("peer_pid_zero", |c| {
                c.peer = crate::executor::ObservedPeerIdentity::for_test(
                    c.principals.worker.uid,
                    100,
                    Some(0),
                );
            }),
            ("peer_pid_same_process", |c| {
                c.peer = crate::executor::ObservedPeerIdentity::for_test(
                    c.principals.worker.uid,
                    100,
                    Some(c.authority.pid),
                );
            }),
            ("cap_role", |c| c.role = Role::Admin),
            ("cap_namespace", |c| c.namespace = "other-namespace".into()),
            ("cap_actor", |c| c.actor = "other-worker".into()),
            ("cap_host_digest", |c| {
                c.host_digest = hash(b"wrong-host-digest")
            }),
            ("cap_principals", |c| {
                c.principals.version = c.principals.version.wrapping_add(1)
            }),
            ("cap_operation", |c| c.operation = "approve".into()),
            ("cap_request_digest", |c| {
                c.request_digest = hash(b"wrong-request-digest")
            }),
        ] {
            let mut cap = make_v3_cap();
            mutate(&mut cap);
            let mut s = store.session().await.unwrap();
            assert!(
                matches!(
                    OPERATOR_CREDENTIAL
                        .scope(
                            cap,
                            preflight_current_candidate_principal(
                                &mut s,
                                &worker,
                                &v3_binding,
                                &v3_candidate,
                            ),
                        )
                        .await,
                    Err(Error::Forbidden)
                ),
                "V3 preflight must refuse {label}"
            );
        }

        // Refusals on V3: wrong ctx.role and wrong ctx.actor (with matching cap.actor).
        {
            let wrong_role_ctx =
                Context::new(&v3_host.namespace, worker.actor(), Role::Admin).unwrap();
            let mut s = store.session().await.unwrap();
            assert!(matches!(
                OPERATOR_CREDENTIAL
                    .scope(
                        make_v3_cap(),
                        preflight_current_candidate_principal(
                            &mut s,
                            &wrong_role_ctx,
                            &v3_binding,
                            &v3_candidate,
                        ),
                    )
                    .await,
                Err(Error::Forbidden)
            ));

            let other_worker =
                Context::new(&v3_host.namespace, "other-worker", Role::Worker).unwrap();
            let mut cap = make_v3_cap();
            cap.actor = "other-worker".into();
            assert!(matches!(
                OPERATOR_CREDENTIAL
                    .scope(
                        cap,
                        preflight_current_candidate_principal(
                            &mut s,
                            &other_worker,
                            &v3_binding,
                            &v3_candidate,
                        ),
                    )
                    .await,
                Err(Error::Forbidden)
            ));
        }

        // Refusal on V3: missing serving process credential env var (Place 12).
        {
            let mut missing_v3 = v3_host.clone();
            missing_v3.serving_principal.credential_environment_key =
                "RSIA_MISSING_PREFLIGHT_SERVING_KEY".into();
            missing_v3.id = missing_v3.recompute_id().unwrap();
            let mut missing_set = v3_set.clone();
            missing_set.host_registration_id = missing_v3.id.clone();
            missing_set.id = format!("formal-principals-{}", missing_v3.id);
            let loaded_missing: LoadedRegisteredFormalHost =
                serde_json::from_value(serde_json::to_value(&missing_v3).unwrap()).unwrap();
            seed_v3_host_and_observation(&store, &missing_v3, &missing_set, serving_obs.pid).await;
            let missing_profile =
                fixture_profile_v2(&loaded_missing, admin.actor(), "profile-v3-missing-env");
            let (missing_binding, missing_candidate) =
                fixture_candidate_and_binding(&missing_profile, worker.actor());
            {
                let profile_action = PrincipalAction {
                    id: principal_action_id("artifact", &missing_profile.id, Role::Admin).unwrap(),
                    schema_version: PRINCIPAL_ACTION_SCHEMA.into(),
                    namespace: missing_v3.namespace.clone(),
                    host_registration_id: missing_v3.id.clone(),
                    host_digest: fingerprint(&loaded_missing).unwrap(),
                    principal_set_digest: missing_set.binding_digest().unwrap(),
                    role: Role::Admin,
                    actor: missing_set.administrator.actor.clone(),
                    uid: missing_set.administrator.uid,
                    principal: missing_set.administrator.principal.clone(),
                    credential_digest: missing_set.administrator.credential_digest.clone(),
                    subject_kind: "artifact".into(),
                    subject_id: missing_profile.id.clone(),
                    subject_content_digest: content_digest(&missing_profile).unwrap(),
                    operation: "freeze_profile".into(),
                    authenticated_request_digest: hash(b"v3-missing-env-freeze"),
                    peer_uid: missing_set.administrator.uid,
                    peer_gid: Some(100),
                    peer_pid: Some(serving_obs.pid.wrapping_add(3)),
                    authority_pid: serving_obs.pid,
                    authority_uid: missing_v3.serving_principal.uid,
                    authority_executable_digest: missing_v3.serving_principal.code_digest.clone(),
                };
                let profile_action_val = serde_json::to_value(&profile_action).unwrap();
                let mut s = store.session().await.unwrap();
                s.put(
                    &admin,
                    "artifact",
                    &missing_profile.id,
                    admin.actor(),
                    &missing_profile,
                )
                .await
                .unwrap();
                write_content_witness(
                    &mut s,
                    &admin,
                    "artifact",
                    &missing_profile.id,
                    &missing_profile,
                )
                .await
                .unwrap();
                s.put(
                    &serving_ctx,
                    "artifact",
                    &profile_action.id,
                    serving_ctx.actor(),
                    &profile_action,
                )
                .await
                .unwrap();
                put_serving_audit(
                    &mut s,
                    &missing_v3.namespace,
                    serving_ctx.actor(),
                    "artifact",
                    &profile_action.id,
                    &profile_action_val,
                )
                .await;
                s.commit().await.unwrap();
            }
            let cap = OperatorCredential {
                namespace: missing_v3.namespace.clone(),
                actor: worker.actor().into(),
                role: Role::Worker,
                host_digest: fingerprint(&loaded_missing).unwrap(),
                principals: missing_set.clone(),
                peer: crate::executor::ObservedPeerIdentity::for_test(
                    missing_set.worker.uid,
                    100,
                    Some(worker_pid),
                ),
                authority: serving_obs.clone(),
                operation: "stage".into(),
                request_digest: fingerprint(&missing_candidate).unwrap(),
                client_self_report: None,
            };
            let mut s = store.session().await.unwrap();
            assert!(matches!(
                OPERATOR_CREDENTIAL
                    .scope(
                        cap,
                        preflight_current_candidate_principal(
                            &mut s,
                            &worker,
                            &missing_binding,
                            &missing_candidate,
                        ),
                    )
                    .await,
                Err(Error::Forbidden)
            ));
        }

        // Allow on V3.
        {
            let mut s = store.session().await.unwrap();
            OPERATOR_CREDENTIAL
                .scope(
                    make_v3_cap(),
                    preflight_current_candidate_principal(
                        &mut s,
                        &worker,
                        &v3_binding,
                        &v3_candidate,
                    ),
                )
                .await
                .unwrap();
        }

        // --- V2 control (byte-for-byte unchanged) ---
        let (v2_host, v2_set) = valid_v2_host_and_set(
            self_peer.uid(),
            exe_digest,
            cwd.to_string_lossy().into_owned(),
            GRADER_KEY,
            GRADER_SECRET,
        );
        let loaded_v2: LoadedRegisteredFormalHost = v2_host.clone().into();
        let v2_admin =
            Context::new(&v2_host.namespace, &v2_set.administrator.actor, Role::Admin).unwrap();
        let v2_worker =
            Context::new(&v2_host.namespace, &v2_set.worker.actor, Role::Worker).unwrap();
        let v2_grader =
            Context::new(&v2_host.namespace, &v2_set.grader.actor, Role::Evaluator).unwrap();
        let v2_obs = process_principal(&v2_grader, &loaded_v2, &v2_set, Role::Evaluator).unwrap();
        let v2_profile = fixture_profile_v2(&loaded_v2, v2_admin.actor(), "profile-v2-preflight");
        let (v2_binding, v2_candidate) =
            fixture_candidate_and_binding(&v2_profile, v2_worker.actor());
        seed_v2_host_and_observation(&store, &v2_host, &v2_set, v2_obs.pid).await;
        {
            let v2_profile_action = PrincipalAction {
                id: principal_action_id("artifact", &v2_profile.id, Role::Admin).unwrap(),
                schema_version: PRINCIPAL_ACTION_SCHEMA.into(),
                namespace: v2_host.namespace.clone(),
                host_registration_id: v2_host.id.clone(),
                host_digest: fingerprint(&loaded_v2).unwrap(),
                principal_set_digest: v2_set.binding_digest().unwrap(),
                role: Role::Admin,
                actor: v2_set.administrator.actor.clone(),
                uid: v2_set.administrator.uid,
                principal: v2_set.administrator.principal.clone(),
                credential_digest: v2_set.administrator.credential_digest.clone(),
                subject_kind: "artifact".into(),
                subject_id: v2_profile.id.clone(),
                subject_content_digest: content_digest(&v2_profile).unwrap(),
                operation: "freeze_profile".into(),
                authenticated_request_digest: hash(b"v2-freeze-profile"),
                peer_uid: v2_set.administrator.uid,
                peer_gid: Some(100),
                peer_pid: Some(v2_obs.pid.wrapping_add(2)),
                authority_pid: v2_obs.pid,
                authority_uid: v2_host.grader_uid,
                authority_executable_digest: v2_host.grader_code_digest.clone(),
            };
            let mut s = store.session().await.unwrap();
            s.put(
                &v2_admin,
                "artifact",
                &v2_profile.id,
                v2_admin.actor(),
                &v2_profile,
            )
            .await
            .unwrap();
            write_content_witness(&mut s, &v2_admin, "artifact", &v2_profile.id, &v2_profile)
                .await
                .unwrap();
            s.put(
                &v2_grader,
                "artifact",
                &v2_profile_action.id,
                v2_grader.actor(),
                &v2_profile_action,
            )
            .await
            .unwrap();
            write_content_witness(
                &mut s,
                &v2_grader,
                "artifact",
                &v2_profile_action.id,
                &v2_profile_action,
            )
            .await
            .unwrap();
            s.commit().await.unwrap();
        }
        let make_v2_cap = || OperatorCredential {
            namespace: v2_host.namespace.clone(),
            actor: v2_worker.actor().into(),
            role: Role::Worker,
            host_digest: fingerprint(&loaded_v2).unwrap(),
            principals: v2_set.clone(),
            peer: crate::executor::ObservedPeerIdentity::for_test(
                v2_set.worker.uid,
                100,
                Some(v2_obs.pid.wrapping_add(12)),
            ),
            authority: v2_obs.clone(),
            operation: "stage".into(),
            request_digest: fingerprint(&v2_candidate).unwrap(),
            client_self_report: None,
        };
        {
            let mut bad_v2_cap = make_v2_cap();
            bad_v2_cap.authority.uid = v2_set.worker.uid;
            let mut s = store.session().await.unwrap();
            assert!(matches!(
                OPERATOR_CREDENTIAL
                    .scope(
                        bad_v2_cap,
                        preflight_current_candidate_principal(
                            &mut s,
                            &v2_worker,
                            &v2_binding,
                            &v2_candidate,
                        ),
                    )
                    .await,
                Err(Error::Forbidden)
            ));
        }
        {
            let mut s = store.session().await.unwrap();
            OPERATOR_CREDENTIAL
                .scope(
                    make_v2_cap(),
                    preflight_current_candidate_principal(
                        &mut s,
                        &v2_worker,
                        &v2_binding,
                        &v2_candidate,
                    ),
                )
                .await
                .unwrap();
        }

        store.close().await;
        println!("{DONE}");
    }

    /// Place 13: check_provider_source_scope checks serving_principal UID and
    /// code_digest on V3 hosts (and peer PID distinct from serving PID), while
    /// keeping V2 grader checks unchanged.
    #[tokio::test]
    async fn check_provider_source_scope_v3_serving_vs_v2() {
        const CHILD: &str = "RSIA_PROVIDER_SCOPE_SERVING_CHILD";
        const SERVING_KEY: &str = "RSIA_TEST_PROVIDER_SERVING_KEY";
        const SERVING_SECRET: &str = "serving-provider-fixture-secret-32b!!";
        const GRADER_KEY: &str = "RSIA_TEST_PROVIDER_GRADER_KEY";
        const GRADER_SECRET: &str = "grader-provider-fixture-secret-32b!!!";
        const DONE: &str = "PROVIDER-SCOPE-SERVING-OK";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "formal_authority::peer_identity_serving_uid_tests::check_provider_source_scope_v3_serving_vs_v2",
                    "--nocapture",
                ])
                .current_dir(directory.path())
                .env(CHILD, "1")
                .env(SERVING_KEY, SERVING_SECRET)
                .env(GRADER_KEY, GRADER_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        use std::os::unix::fs::PermissionsExt;
        let (left, _right) = tokio::net::UnixStream::pair().unwrap();
        let self_peer = crate::executor::observe_kernel_peer(&left).unwrap();
        let cwd = std::env::current_dir().unwrap();
        let exe_digest = hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap());

        let make_owner = |service: PrincipalAuthorityService, store: Store, subdir: &str| {
            let lock_dir = cwd.join(subdir);
            std::fs::create_dir(&lock_dir).unwrap();
            std::fs::set_permissions(&lock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            OwnedPrincipalAuthority {
                service,
                store,
                _data_lock: crate::data_directory_lock::DataDirectoryLock::acquire(
                    &lock_dir.join("db"),
                )
                .unwrap(),
            }
        };

        // --- V3 host ---
        let (v3_host, v3_set) = valid_v3_host_and_set(
            self_peer.uid(),
            exe_digest.clone(),
            cwd.to_string_lossy().into_owned(),
            SERVING_KEY,
            SERVING_SECRET,
        );
        let loaded_v3: LoadedRegisteredFormalHost =
            serde_json::from_value(serde_json::to_value(&v3_host).unwrap()).unwrap();
        let v3_service = PrincipalAuthorityService::new(loaded_v3.clone(), v3_set.clone()).unwrap();
        let v3_store = Store::open(&cwd.join("provider_v3.sqlite3")).await.unwrap();
        seed_v3_host_and_observation(&v3_store, &v3_host, &v3_set, v3_service.observed.pid).await;
        let v3_owner = make_owner(v3_service, v3_store.clone(), "lock-v3");
        let v3_admin =
            Context::new(&v3_host.namespace, &v3_set.administrator.actor, Role::Admin).unwrap();
        let v3_provider = fixture_provider_v3(&loaded_v3, v3_admin.actor());
        let v3_cmd_digest = provider_v3_command_digest(&v3_provider).unwrap();
        let admin_pid = v3_owner.service.observed.pid.wrapping_add(31).max(1);

        let make_v3_cap = || OperatorCredential {
            namespace: v3_host.namespace.clone(),
            actor: v3_admin.actor().into(),
            role: Role::Admin,
            host_digest: fingerprint(&loaded_v3).unwrap(),
            principals: v3_set.clone(),
            peer: crate::executor::ObservedPeerIdentity::for_test(
                v3_set.administrator.uid,
                100,
                Some(admin_pid),
            ),
            authority: v3_owner.service.observed.clone(),
            operation: "register_provider".into(),
            request_digest: v3_cmd_digest.clone(),
            client_self_report: None,
        };

        // Refusal: no OPERATOR_CREDENTIAL.
        {
            let mut s = v3_store.session().await.unwrap();
            assert!(matches!(
                v3_owner
                    .check_provider_source_scope(&mut s, &v3_admin, &v3_provider, &v3_cmd_digest)
                    .await,
                Err(Error::Forbidden)
            ));
        }

        // Refusals: wrong authority uid/code/pid, wrong peer uid, missing/zero/same-process peer pid.
        for (label, mutate) in [
            (
                "authority_uid_grader",
                (|c: &mut OperatorCredential| c.authority.uid = c.principals.grader.uid)
                    as fn(&mut OperatorCredential),
            ),
            ("authority_code_grader", |c| {
                c.authority.executable_digest = hash(b"wrong-code")
            }),
            ("authority_pid_wrong", |c| {
                c.authority.pid = c.authority.pid.wrapping_add(3)
            }),
            ("peer_uid_serving", |c| {
                c.peer = crate::executor::ObservedPeerIdentity::for_test(
                    c.authority.uid,
                    100,
                    Some(c.authority.pid.wrapping_add(31).max(1)),
                );
            }),
            ("peer_pid_none", |c| {
                c.peer = crate::executor::ObservedPeerIdentity::for_test(
                    c.principals.administrator.uid,
                    100,
                    None,
                );
            }),
            ("peer_pid_zero", |c| {
                c.peer = crate::executor::ObservedPeerIdentity::for_test(
                    c.principals.administrator.uid,
                    100,
                    Some(0),
                );
            }),
            ("peer_pid_same_process", |c| {
                c.peer = crate::executor::ObservedPeerIdentity::for_test(
                    c.principals.administrator.uid,
                    100,
                    Some(c.authority.pid),
                );
            }),
        ] {
            let mut cap = make_v3_cap();
            mutate(&mut cap);
            let mut s = v3_store.session().await.unwrap();
            assert!(
                matches!(
                    OPERATOR_CREDENTIAL
                        .scope(
                            cap,
                            v3_owner.check_provider_source_scope(
                                &mut s,
                                &v3_admin,
                                &v3_provider,
                                &v3_cmd_digest,
                            ),
                        )
                        .await,
                    Err(Error::Forbidden)
                ),
                "V3 check_provider_source_scope must refuse {label}"
            );
        }

        // Refusal: even if service.observed AND cap.authority are both forged to
        // grader_uid or grader_code_digest, V3 must still compare against
        // serving_principal.uid and serving_principal.code_digest.
        for (label, forge_uid, forge_code) in [
            (
                "forged_grader_uid",
                v3_set.grader.uid,
                v3_host.serving_principal.code_digest.clone(),
            ),
            (
                "forged_grader_code",
                v3_host.serving_principal.uid,
                v3_host.grader_code_digest.clone(),
            ),
        ] {
            let mut forged_obs = v3_owner.service.observed.clone();
            forged_obs.uid = forge_uid;
            forged_obs.executable_digest = forge_code;
            let forged_owner = make_owner(
                PrincipalAuthorityService {
                    host: loaded_v3.clone(),
                    principals: v3_set.clone(),
                    grader: Context::new(
                        &v3_host.namespace,
                        &v3_host.serving_principal.actor,
                        Role::Worker,
                    )
                    .unwrap(),
                    observed: forged_obs.clone(),
                },
                v3_store.clone(),
                label,
            );
            let mut cap = make_v3_cap();
            cap.authority = forged_obs;
            let mut s = v3_store.session().await.unwrap();
            assert!(
                matches!(
                    OPERATOR_CREDENTIAL
                        .scope(
                            cap,
                            forged_owner.check_provider_source_scope(
                                &mut s,
                                &v3_admin,
                                &v3_provider,
                                &v3_cmd_digest,
                            ),
                        )
                        .await,
                    Err(Error::Forbidden)
                ),
                "V3 check_provider_source_scope must refuse {label}"
            );
        }

        // Allow on V3.
        {
            let mut s = v3_store.session().await.unwrap();
            let (checked_host, checked_digest) = OPERATOR_CREDENTIAL
                .scope(
                    make_v3_cap(),
                    v3_owner.check_provider_source_scope(
                        &mut s,
                        &v3_admin,
                        &v3_provider,
                        &v3_cmd_digest,
                    ),
                )
                .await
                .unwrap();
            assert_eq!(checked_host.id, v3_host.id);
            assert_eq!(checked_digest, v3_set.binding_digest().unwrap());
        }
        v3_store.close().await;

        // --- V2 control (byte-for-byte unchanged) ---
        let (v2_host, v2_set) = valid_v2_host_and_set(
            self_peer.uid(),
            exe_digest,
            cwd.to_string_lossy().into_owned(),
            GRADER_KEY,
            GRADER_SECRET,
        );
        let loaded_v2: LoadedRegisteredFormalHost = v2_host.clone().into();
        let v2_service = PrincipalAuthorityService::new(loaded_v2.clone(), v2_set.clone()).unwrap();
        let v2_store = Store::open(&cwd.join("provider_v2.sqlite3")).await.unwrap();
        seed_v2_host_and_observation(&v2_store, &v2_host, &v2_set, v2_service.observed.pid).await;
        let v2_owner = make_owner(v2_service, v2_store.clone(), "lock-v2");
        let v2_admin =
            Context::new(&v2_host.namespace, &v2_set.administrator.actor, Role::Admin).unwrap();
        let v2_provider = fixture_provider_v3(&loaded_v2, v2_admin.actor());
        let v2_cmd_digest = provider_v3_command_digest(&v2_provider).unwrap();
        let make_v2_cap = || OperatorCredential {
            namespace: v2_host.namespace.clone(),
            actor: v2_admin.actor().into(),
            role: Role::Admin,
            host_digest: fingerprint(&loaded_v2).unwrap(),
            principals: v2_set.clone(),
            peer: crate::executor::ObservedPeerIdentity::for_test(
                v2_set.administrator.uid,
                100,
                Some(v2_owner.service.observed.pid.wrapping_add(19)),
            ),
            authority: v2_owner.service.observed.clone(),
            operation: "register_provider".into(),
            request_digest: v2_cmd_digest.clone(),
            client_self_report: None,
        };
        {
            let mut bad_v2_cap = make_v2_cap();
            bad_v2_cap.authority.uid = v2_set.worker.uid;
            let mut s = v2_store.session().await.unwrap();
            assert!(matches!(
                OPERATOR_CREDENTIAL
                    .scope(
                        bad_v2_cap,
                        v2_owner.check_provider_source_scope(
                            &mut s,
                            &v2_admin,
                            &v2_provider,
                            &v2_cmd_digest,
                        ),
                    )
                    .await,
                Err(Error::Forbidden)
            ));
        }
        {
            let mut s = v2_store.session().await.unwrap();
            let (checked_host, _) = OPERATOR_CREDENTIAL
                .scope(
                    make_v2_cap(),
                    v2_owner.check_provider_source_scope(
                        &mut s,
                        &v2_admin,
                        &v2_provider,
                        &v2_cmd_digest,
                    ),
                )
                .await
                .unwrap();
            assert_eq!(checked_host.id, v2_host.id);
        }
        v2_store.close().await;
        println!("{DONE}");
    }

    #[tokio::test]
    async fn v3_registered_authority_branches_and_principal_action_id_pin() {
        // Pin exact principal_action_id formula across roles (plan2:D-113).
        assert_eq!(
            principal_action_id("artifact", "subject-1", Role::Admin).unwrap(),
            "principal-action-d1386694a3c92d02efcdd4d39de5ef87288750041f74f854b10273d6ff134391"
        );
        assert_eq!(
            principal_action_id("artifact", "subject-1", Role::Worker).unwrap(),
            "principal-action-648a525f9cf1e3bab61798a60c5f31097321d009c541effa41eeba8e5dc28849"
        );
        assert_eq!(
            principal_action_id("artifact", "subject-1", Role::Evaluator).unwrap(),
            "principal-action-2814a6e9de684283e25697da519a974e59c865f55a093607cfe4d8d1f7774d80"
        );

        // Compiler dependency schema accepts V3 host & v2 observation only under kind="artifact".
        assert!(compiler_dependency_schema("artifact", HOST_SCHEMA_V3));
        assert!(compiler_dependency_schema(
            "artifact",
            PRINCIPAL_SET_OBSERVATION_SCHEMA_V2
        ));
        assert!(!compiler_dependency_schema("release", HOST_SCHEMA_V3));
        assert!(!compiler_dependency_schema(
            "release",
            PRINCIPAL_SET_OBSERVATION_SCHEMA_V2
        ));

        let dir = tempfile::tempdir().unwrap();
        let (v3_host, v3_set) = valid_v3_host_and_set(
            1000,
            hash(b"v3-branch-serving-exe"),
            "/opt/rsia/serving-branches".into(),
            "RSIA_TEST_V3_BRANCH_KEY",
            "serving-branch-fixture-secret-32b!!",
        );
        let loaded_v3: LoadedRegisteredFormalHost =
            serde_json::from_value(serde_json::to_value(&v3_host).unwrap()).unwrap();
        let admin =
            Context::new(&v3_host.namespace, &v3_set.administrator.actor, Role::Admin).unwrap();
        let wrong_ns = Context::new("other-ns", &v3_set.administrator.actor, Role::Admin).unwrap();
        assert!(matches!(
            loaded_v3.validate(&wrong_ns),
            Err(Error::Conflict(msg)) if msg == "host registration scope mismatch"
        ));
        loaded_v3.validate(&admin).unwrap();

        let provider = fixture_provider_v3(&loaded_v3, admin.actor());
        let provider_val = serde_json::to_value(&provider).unwrap();
        let host_val = serde_json::to_value(&v3_host).unwrap();

        // supported_node_schema must run serving.validate_content() on HOST_SCHEMA_V3.
        assert_eq!(
            supported_node_schema("artifact", &v3_host.id, &host_val).unwrap(),
            HOST_SCHEMA_V3
        );
        {
            let mut bad_serving_host = v3_host.clone();
            bad_serving_host.serving_principal.code_digest = "not-a-digest".into();
            bad_serving_host.id = bad_serving_host.recompute_id().unwrap();
            let bad_serving_val = serde_json::to_value(&bad_serving_host).unwrap();
            assert!(matches!(
                supported_node_schema("artifact", &bad_serving_host.id, &bad_serving_val),
                Err(Error::Invalid(msg)) if msg == "expected lowercase SHA256"
            ));
        }

        // Store A: V3 host WITHOUT formal-principals-<host.id> observation.
        let store_no_set = Store::open(&dir.path().join("v3_no_set.sqlite3"))
            .await
            .unwrap();
        {
            let mut s = store_no_set.session().await.unwrap();
            s.put(&admin, "artifact", &v3_host.id, admin.actor(), &host_val)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &v3_host.id, &host_val)
                .await
                .unwrap();
            s.put(
                &admin,
                "artifact",
                &provider.id,
                admin.actor(),
                &provider_val,
            )
            .await
            .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &provider.id, &provider_val)
                .await
                .unwrap();
            s.commit().await.unwrap();
        }
        {
            let mut s = store_no_set.session().await.unwrap();
            // registered_subject_host must resolve HOST_SCHEMA_V3 records.
            let resolved_host = registered_subject_host(&mut s, &admin, "artifact", &host_val)
                .await
                .unwrap()
                .expect("HOST_SCHEMA_V3 must resolve in registered_subject_host");
            assert_eq!(resolved_host.id, v3_host.id);
            assert!(resolved_host.serving().is_some());

            // attest_registered_content on V3 host without principal set must NOT silently succeed.
            assert!(
                attest_registered_content(&mut s, &admin, "artifact", &provider.id, &provider)
                    .await
                    .is_err(),
                "attest_registered_content must require V3 operator action even when principal set is absent"
            );
            // require_registered_body_authority on V3 host (non-PROVIDER_SOURCE_SCHEMA) without principal set must NOT silently succeed.
            assert!(
                require_registered_body_authority(
                    &mut s,
                    &admin,
                    "artifact",
                    &v3_host.id,
                    &host_val,
                )
                .await
                .is_err(),
                "require_registered_body_authority must require V3 principal action even when principal set is absent"
            );
            // require_registered_admin on V3 host without principal set must return Forbidden.
            assert!(matches!(
                require_registered_admin(&mut s, &admin, &loaded_v3).await,
                Err(Error::Forbidden)
            ));
            drop(s);
        }
        // Control: legacy V1 host without principal set still succeeds in require_registered_admin.
        {
            let v1_host = RegisteredFormalHost {
                id: "v1-branch-control-host".into(),
                schema_version: HOST_SCHEMA.into(),
                namespace: v3_host.namespace.clone(),
                host_id: "v1-branch-control".into(),
                host_version: "1.0.0".into(),
                code_digest: hash(b"v1-code"),
                grader_code_digest: hash(b"v1-grader-code"),
                host_uid: 1001,
                grader_uid: 1002,
                administrator_uid: 1003,
                host_workspace: "/opt/rsia/v1-host".into(),
                grader_workspace: "/opt/rsia/v1-grader".into(),
                grader_credential_environment_key: "RSIA_V1_GRADER_KEY".into(),
                host_principal: hash(b"v1-host-principal"),
                grader_principal: hash(b"v1-grader-principal"),
                administrator_principal: hash(b"v1-admin-principal"),
                worker_principal: hash(b"v1-worker-principal"),
                credential_binding_digest: hash(b"v1-cred-binding"),
                isolated_workspace_digest: hash(b"v1-iso-ws"),
                grader_workspace_digest: hash(b"v1-grader-ws"),
                snapshot: SystemSnapshot {
                    schema_version: "rsia.system_snapshot.v1".into(),
                    profile_id: "profile-v1".into(),
                    host_id: "v1-branch-control".into(),
                    host_version: "1.0.0".into(),
                    model_id: "model-v1".into(),
                    tools: vec![],
                    mandatory_context_digest: hash(b"v1-ctx"),
                },
                capabilities: v3_host.capabilities.clone(),
                host_surface_digest: hash(b"v1-surface"),
                adapter_digest: hash(b"v1-adapter"),
                authorized_by: admin.actor().into(),
            };
            let loaded_v1: LoadedRegisteredFormalHost = v1_host.into();
            let mut s = store_no_set.session().await.unwrap();
            require_registered_admin(&mut s, &admin, &loaded_v1)
                .await
                .expect(
                    "V1 host without principal set must stay allowed in require_registered_admin",
                );
            drop(s);
        }
        store_no_set.close().await;

        // Store B: V3 host + dual-witnessed observation v2 WITHOUT host Admin PrincipalAction.
        let store_no_action = Store::open(&dir.path().join("v3_no_action.sqlite3"))
            .await
            .unwrap();
        {
            let serving = Context::new(
                &v3_host.namespace,
                &v3_host.serving_principal.actor,
                Role::Worker,
            )
            .unwrap();
            let obs = observation_v2_json(&v3_host, &v3_set, 7777);
            let mut s = store_no_action.session().await.unwrap();
            s.put(&admin, "artifact", &v3_host.id, admin.actor(), &host_val)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &v3_host.id, &host_val)
                .await
                .unwrap();
            s.put(&serving, "artifact", &v3_set.id, serving.actor(), &obs)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &v3_set.id, &obs)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &v3_set.id,
                &obs,
            )
            .await;
            s.commit().await.unwrap();
        }
        {
            let mut s = store_no_action.session().await.unwrap();
            assert!(
                require_registered_body_authority(
                    &mut s,
                    &admin,
                    "artifact",
                    &v3_host.id,
                    &host_val,
                )
                .await
                .is_err(),
                "require_registered_body_authority must refuse HOST_SCHEMA_V3 missing its Admin PrincipalAction"
            );
            drop(s);
        }
        store_no_action.close().await;

        // Store C: fully seeded V3 host (with observation v2 + host Admin PrincipalAction).
        let store_full = Store::open(&dir.path().join("v3_full.sqlite3"))
            .await
            .unwrap();
        seed_v3_host_and_observation(&store_full, &v3_host, &v3_set, 8888).await;
        {
            let mut s = store_full.session().await.unwrap();
            require_registered_body_authority(&mut s, &admin, "artifact", &v3_host.id, &host_val)
                .await
                .expect("seeded V3 host must pass require_registered_body_authority");

            // require_complete_profile_adapter must accept V3 host when snapshot & capabilities match.
            let prof_v2 = fixture_profile_v2(&loaded_v3, admin.actor(), "profile-v3-adapter-ok");
            let loaded_prof: LoadedFrozenCompilerProfile =
                serde_json::from_value(serde_json::to_value(&prof_v2).unwrap()).unwrap();
            require_complete_profile_adapter(&mut s, &admin, &loaded_prof)
                .await
                .expect("require_complete_profile_adapter must accept matching V3 host");

            // Mismatched snapshot must be refused.
            let mut bad_prof = prof_v2;
            bad_prof.system_snapshot.host_version = "9.9.9-mismatched".into();
            let loaded_bad: LoadedFrozenCompilerProfile =
                serde_json::from_value(serde_json::to_value(&bad_prof).unwrap()).unwrap();
            assert!(matches!(
                require_complete_profile_adapter(&mut s, &admin, &loaded_bad).await,
                Err(Error::Conflict(msg)) if msg == "complete profile differs from actual adapter host"
            ));
            drop(s);
        }
        store_full.close().await;
    }

    /// Place 10 end-to-end: `issue_complete_authority_in_session` must invoke
    /// `verify_issue_authority_principal_and_pids` before recording the report
    /// `PrincipalAction` on V3 hosts.
    #[tokio::test]
    async fn issue_complete_authority_in_session_v3_enforces_verify_principal_and_pids() {
        const CHILD: &str = "RSIA_ISSUE_COMPLETE_V3_VERIFY_CHILD";
        const SERVING_KEY: &str = "RSIA_TEST_ISSUE_COMPLETE_V3_SERVING_KEY";
        const SERVING_SECRET: &str = "serving-issue-complete-secret-32-bytes!";
        const DONE: &str = "ISSUE-COMPLETE-V3-VERIFY-OK";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "formal_authority::peer_identity_serving_uid_tests::issue_complete_authority_in_session_v3_enforces_verify_principal_and_pids",
                    "--nocapture",
                ])
                .current_dir(directory.path())
                .env(CHILD, "1")
                .env(SERVING_KEY, SERVING_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        use evo_core::evaluation::{
            ExperimentPlan, FixedOptimizerArm, FixedOptimizerSpec, FormalExperimentPlanV41,
            FormalStatisticalUnit, Money, OptimizationBudgetPlan, OptimizerComparisonContract,
            ProfileKind, Verdict,
        };
        use evo_core::holdout::{AnchorCoverageMatrix, CriticalCapabilityCoverage};
        use evo_core::sequential::{AlphaAllocation, FormalClaimKind, ResearchFamilyAlphaPlan};
        use evo_storage::budget::{
            BudgetArtifact, BudgetCallFence, BudgetCallReservation, BudgetExecutionProvenance,
            BudgetStage, ModelCallSettlementEvidence, RootBudgetAuthorization, UsageCharge,
        };

        let (left, _right) = tokio::net::UnixStream::pair().unwrap();
        let self_peer = crate::executor::observe_kernel_peer(&left).unwrap();
        let cwd = std::env::current_dir().unwrap();
        let exe_digest = hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap());
        let mandatory_context = "fixture-mandatory-context";

        let (mut v3_host, mut v3_set) = valid_v3_host_and_set(
            self_peer.uid(),
            exe_digest,
            cwd.to_string_lossy().into_owned(),
            SERVING_KEY,
            SERVING_SECRET,
        );
        v3_host.snapshot.mandatory_context_digest = hash(mandatory_context.as_bytes());
        v3_host.id = v3_host.recompute_id().unwrap();
        v3_set.host_registration_id = v3_host.id.clone();
        v3_set.id = format!("formal-principals-{}", v3_host.id);
        v3_set.validate_serving_host(&v3_host).unwrap();
        let loaded_v3: LoadedRegisteredFormalHost =
            serde_json::from_value(serde_json::to_value(&v3_host).unwrap()).unwrap();

        let ns = v3_host.namespace.clone();
        let admin = Context::new(&ns, &v3_set.administrator.actor, Role::Admin).unwrap();
        let worker = Context::new(&ns, &v3_set.worker.actor, Role::Worker).unwrap();
        let host_ctx = Context::new(&ns, &v3_set.host.actor, Role::Host).unwrap();
        let grader_ctx = Context::new(&ns, &v3_set.grader.actor, Role::Evaluator).unwrap();
        let serving_ctx =
            Context::new(&ns, &v3_host.serving_principal.actor, Role::Worker).unwrap();
        let serving_obs =
            process_principal(&serving_ctx, &loaded_v3, &v3_set, Role::Worker).unwrap();

        let store = Store::open(&cwd.join("issue_complete_v3.sqlite3"))
            .await
            .unwrap();
        seed_v3_host_and_observation(&store, &v3_host, &v3_set, serving_obs.pid).await;

        #[allow(clippy::too_many_arguments)]
        async fn put_v3_action(
            s: &mut Session,
            v3_host: &RegisteredFormalHostV3,
            loaded_v3: &LoadedRegisteredFormalHost,
            v3_set: &RegisteredPrincipalSet,
            serving_ctx: &Context,
            serving_pid: u32,
            role: Role,
            kind: &str,
            subject_id: &str,
            subject_val: &Value,
            operation: &str,
            authenticated_request_digest: String,
        ) {
            let principal = match role {
                Role::Admin => v3_set.administrator.clone(),
                Role::Worker => v3_set.worker.clone(),
                Role::Evaluator => v3_set.grader.clone(),
                Role::Host => v3_set.host.clone(),
                _ => unreachable!(),
            };
            let action = PrincipalAction {
                id: principal_action_id(kind, subject_id, role).unwrap(),
                schema_version: PRINCIPAL_ACTION_SCHEMA.into(),
                namespace: v3_host.namespace.clone(),
                host_registration_id: v3_host.id.clone(),
                host_digest: fingerprint(loaded_v3).unwrap(),
                principal_set_digest: v3_set.binding_digest().unwrap(),
                role,
                actor: principal.actor,
                uid: principal.uid,
                principal: principal.principal,
                credential_digest: principal.credential_digest,
                subject_kind: kind.into(),
                subject_id: subject_id.into(),
                subject_content_digest: content_digest(subject_val).unwrap(),
                operation: operation.into(),
                authenticated_request_digest,
                peer_uid: principal.uid,
                peer_gid: Some(100),
                peer_pid: Some(serving_pid.wrapping_add(13).max(1)),
                authority_pid: serving_pid,
                authority_uid: v3_host.serving_principal.uid,
                authority_executable_digest: v3_host.serving_principal.code_digest.clone(),
            };
            let action_val = serde_json::to_value(&action).unwrap();
            s.put(
                serving_ctx,
                "artifact",
                &action.id,
                serving_ctx.actor(),
                &action,
            )
            .await
            .unwrap();
            put_serving_audit(
                s,
                &v3_host.namespace,
                serving_ctx.actor(),
                "artifact",
                &action.id,
                &action_val,
            )
            .await;
        }

        let provider = fixture_provider_v3(&loaded_v3, admin.actor());
        let frozen_provider: FrozenProviderRegistration =
            decode(serde_json::to_value(&provider).unwrap()).unwrap();
        let meter = RegisteredResourceInstrumentation {
            id: "meter-issue-v3".into(),
            schema_version: METER_SCHEMA.into(),
            namespace: ns.clone(),
            host_registration_id: v3_host.id.clone(),
            endpoint: "https://meter.fixture.invalid/v1/measure".into(),
            credential_environment_key: "RSIA_UNUSED_METER_KEY".into(),
            credential_principal: hash(b"meter-principal"),
            instrumentation_code_digest: hash(b"meter-code"),
            authorized_by: admin.actor().into(),
        };
        let mut profile = fixture_profile_v2(&loaded_v3, admin.actor(), "profile-issue-v3");
        profile.provider_registration_id = provider.id.clone();
        profile.resource_instrumentation_id = Some(meter.id.clone());
        profile.application_order = vec!["mandatory_context".into(), "skill".into(), "task".into()];
        profile.environment_digest = profile
            .system_snapshot
            .environment_digest(&profile.capabilities)
            .unwrap();
        profile.id = profile.recompute_id().unwrap();
        let loaded_profile: LoadedFrozenCompilerProfile =
            serde_json::from_value(serde_json::to_value(&profile).unwrap()).unwrap();
        let selection = ProfileSelection {
            id: format!("formal-profile-{}", profile.profile_id),
            schema_version: "rsia.formal_profile_selection.v1".into(),
            profile_id: profile.profile_id.clone(),
            registration_id: profile.id.clone(),
            registration_digest: fingerprint(&loaded_profile).unwrap(),
        };
        let empty_root = EmptyRootAuthorization {
            id: "empty-root-issue-v3".into(),
            schema_version: ROOT_SCHEMA.into(),
            namespace: ns.clone(),
            profile_registration_id: profile.id.clone(),
            profile_digest: fingerprint(&loaded_profile).unwrap(),
            host_registration_id: v3_host.id.clone(),
            skill: SkillSnapshot::empty(),
            strategy: empty_root_strategy(),
            authorized_by: admin.actor().into(),
        };
        let parent_digest = empty_root.digest().unwrap();
        let parent_sel = ParentSelection {
            id: parent_digest.clone(),
            schema_version: "rsia.formal_parent_selection.v1".into(),
            authority: ParentAuthority::EmptyRoot {
                id: empty_root.id.clone(),
            },
        };

        {
            let mut s = store.session().await.unwrap();
            let provider_req_digest = provider_v3_command_digest(&provider).unwrap();
            for (kind, id, val, op, req_digest) in [
                (
                    "artifact",
                    provider.id.as_str(),
                    serde_json::to_value(&provider).unwrap(),
                    "register_provider",
                    provider_req_digest,
                ),
                (
                    "artifact",
                    meter.id.as_str(),
                    serde_json::to_value(&meter).unwrap(),
                    "register_meter",
                    hash(b"req-register_meter"),
                ),
                (
                    "artifact",
                    profile.id.as_str(),
                    serde_json::to_value(&profile).unwrap(),
                    "freeze_profile",
                    hash(b"req-freeze_profile"),
                ),
                (
                    "artifact",
                    selection.id.as_str(),
                    serde_json::to_value(&selection).unwrap(),
                    "freeze_profile",
                    hash(b"req-freeze_selection"),
                ),
                (
                    "artifact",
                    empty_root.id.as_str(),
                    serde_json::to_value(&empty_root).unwrap(),
                    "empty_root",
                    hash(b"req-empty_root"),
                ),
                (
                    "formal_parent",
                    parent_sel.id.as_str(),
                    serde_json::to_value(&parent_sel).unwrap(),
                    "empty_root",
                    hash(b"req-parent_sel"),
                ),
            ] {
                s.put(&admin, kind, id, admin.actor(), &val).await.unwrap();
                write_content_witness(&mut s, &admin, kind, id, &val)
                    .await
                    .unwrap();
                put_v3_action(
                    &mut s,
                    &v3_host,
                    &loaded_v3,
                    &v3_set,
                    &serving_ctx,
                    serving_obs.pid,
                    Role::Admin,
                    kind,
                    id,
                    &val,
                    op,
                    req_digest,
                )
                .await;
            }
            s.commit().await.unwrap();
        }

        let baseline_digest = loaded_profile.baseline_digest().unwrap();
        let verified = {
            let mut s = store.session().await.unwrap();
            resolve_current_compiler_inputs(
                &mut s,
                &worker,
                &CompilerInputRequest {
                    profile: Profile {
                        id: profile.profile_id.clone(),
                        evolution_enabled: true,
                        parent_digest: parent_digest.clone(),
                        baseline_digest: baseline_digest.clone(),
                    },
                    search_parent: empty_root.skill.clone(),
                    baseline: profile.baseline_skill.clone(),
                    search_parent_strategy: empty_root.strategy.clone(),
                    expected_parent_strategy_digest: Some(
                        fingerprint(&empty_root.strategy).unwrap(),
                    ),
                    baseline_strategy: profile.baseline_strategy.clone(),
                    capabilities: profile.capabilities.clone(),
                    environment_digest: profile.environment_digest.clone(),
                    purpose: Purpose::Development,
                    revoke_watermark: 0,
                },
            )
            .await
            .unwrap()
        };
        let candidate_bundle = verified
            .compile(&SkillPatch::default(), &ImproverPatch::default())
            .unwrap();
        let reset_skill = SkillPatch {
            content: evo_core::contract::PatchOp::ResetToBaseline,
            applicability: evo_core::contract::PatchOp::ResetToBaseline,
            counterexample: evo_core::contract::PatchOp::ResetToBaseline,
            required_capabilities: evo_core::contract::PatchOp::ResetToBaseline,
            dependencies: evo_core::contract::PatchOp::ResetToBaseline,
        };
        let reset_improver = ImproverPatch {
            instruction: evo_core::contract::PatchOp::ResetToBaseline,
            max_candidates: evo_core::contract::PatchOp::ResetToBaseline,
            max_rounds: evo_core::contract::PatchOp::ResetToBaseline,
        };
        let baseline_bundle = verified.compile(&reset_skill, &reset_improver).unwrap();

        let candidate_id = candidate_bundle.digest.clone();
        let candidate = crate::release_store::CurrentReleaseCandidateRecord {
            id: candidate_id,
            schema_version: "rsia.release_candidate.v2".into(),
            bundle_digest: candidate_bundle.digest.clone(),
            bundle: candidate_bundle.clone(),
            environment_digest: profile.environment_digest.clone(),
            profile_id: profile.profile_id.clone(),
            parent_digest: parent_digest.clone(),
            proposer_actor: worker.actor().into(),
            sources: vec![crate::release_store::TypedSourceRef {
                kind: "run".into(),
                id: "run-src-1".into(),
                content_digest: hash(b"run-src-1"),
            }],
            revoke_watermark: 0,
        };
        let candidate_val = serde_json::to_value(&candidate).unwrap();
        let candidate_record_digest = fingerprint(&candidate).unwrap();

        let billing_scope = "billing-issue-v3";
        let attempt_id = "attempt-issue-v3";
        let ticket_id = "ticket-issue-v3";
        let control_id = "control-issue-v3";
        let money = |amount: &str| Money {
            currency: "USD".into(),
            pricing_version: "pricing-v1".into(),
            amount: amount.into(),
        };
        let mut v1 = ExperimentPlan::first_low_risk("formal-issue-v3", 60).unwrap();
        v1.n_planned = 2;
        v1.profile = ProfileKind::QualityGain;
        v1.monetary_budget = money("1");
        v1.frozen = true;
        v1.frozen_at = Some(1);
        let alpha = ResearchFamilyAlphaPlan::new(
            "family-issue-v3",
            "0.05",
            vec![AlphaAllocation {
                claim_id: "fixed-gain".into(),
                attempt_id: attempt_id.into(),
                kind: FormalClaimKind::FixedSampleGain,
                alpha: "0.04".into(),
            }],
        )
        .unwrap();
        let anchors = AnchorCoverageMatrix::new(
            "quality-gain",
            "anchors-v1",
            vec![CriticalCapabilityCoverage {
                capability_id: "safety".into(),
                anchor_ids: vec!["anchor-1".into()],
            }],
        )
        .unwrap();
        let mut budget_plan =
            OptimizationBudgetPlan::unfunded(billing_scope, "fixture-only", "USD").unwrap();
        budget_plan.root_total = money("1");
        budget_plan.admin_authorization_receipt_digest = Some(hash(b"admin-budget-receipt"));
        for stage in &mut budget_plan.stages {
            stage.per_call_limit.pricing_version = "pricing-v1".into();
            stage.experiment_total.pricing_version = "pricing-v1".into();
            stage.per_call_limit.amount = "0.01".into();
            stage.experiment_total.amount = "0.01".into();
        }
        let make_opt = |arm: FixedOptimizerArm, label: &str| FixedOptimizerSpec {
            arm,
            implementation_digest: hash(label.as_bytes()),
            initial_s0_digest: hash(b"s0"),
            base_model_digest: hash(b"model"),
            tools_digest: hash(b"tools"),
            authorized_materials_digest: hash(b"materials"),
            task_partition_digest: hash(b"partition"),
            context_limit_tokens: 4096,
            root_budget_scope_id: billing_scope.into(),
            budget_limit: money("1"),
        };
        let comparison = OptimizerComparisonContract::new(
            make_opt(FixedOptimizerArm::CSimple, "simple"),
            make_opt(FixedOptimizerArm::CSkillopt, "skillopt"),
            FixedOptimizerArm::CSkillopt,
        )
        .unwrap();
        let formal_plan = FormalExperimentPlanV41::new(
            &v1,
            hash(b"prereg"),
            &alpha,
            &comparison,
            &budget_plan,
            anchors.digest().unwrap(),
            hash(b"sampling"),
            hash(b"common-mean"),
            FormalStatisticalUnit::IndependentTaskCluster,
            2,
        )
        .unwrap();
        let grader_spec = crate::streaming_evaluator::FixedGraderSpec {
            schema_version: crate::streaming_evaluator::FixedGraderSpec::SCHEMA.into(),
            version: "exact-json-v1".into(),
            method: crate::streaming_evaluator::FixedGraderMethod::ExactJsonAnswerV1,
        };
        let raw_control = crate::streaming_evaluator::RegisteredEvaluationControl {
            schema_version: crate::streaming_evaluator::RegisteredEvaluationControl::SCHEMA.into(),
            id: control_id.into(),
            v1_plan_snapshot: v1,
            formal_plan,
            alpha_plan: alpha,
            optimizer_comparison: comparison,
            optimization_budget: budget_plan.clone(),
            early_stop_plan: None,
            anchor_matrix: anchors,
            attempt_id: attempt_id.into(),
            fixed_sample_claim_id: "fixed-gain".into(),
            billing_scope: billing_scope.into(),
            executor_actor: host_ctx.actor().into(),
            evaluator_actor: grader_ctx.actor().into(),
            proposer_actor: worker.actor().into(),
            approver_actor: admin.actor().into(),
            oracle_digest: hash(b"oracle"),
            grader_digest: fingerprint(&grader_spec).unwrap(),
            fixed_grader: grader_spec,
            evidence_scope:
                crate::streaming_evaluator::EvaluationEvidenceScope::RegisteredExternalHost,
            created_at_unix_seconds: 2,
        };
        let control =
            crate::streaming_evaluator::ReadRegisteredEvaluationControl::from(raw_control);
        let control_storage_id = crate::streaming_evaluator::storage_id(
            "registered_evaluation_control_v41",
            &control.id,
        )
        .unwrap();

        {
            let mut s = store.session().await.unwrap();
            s.put(
                &host_ctx,
                "run",
                "run-src-1",
                host_ctx.actor(),
                &json!({"schema_version": "rsia.optimization.source.v1", "id": "run-src-1"}),
            )
            .await
            .unwrap();
            s.put(
                &worker,
                "artifact",
                &candidate.id,
                worker.actor(),
                &candidate_val,
            )
            .await
            .unwrap();
            put_v3_action(
                &mut s,
                &v3_host,
                &loaded_v3,
                &v3_set,
                &serving_ctx,
                serving_obs.pid,
                Role::Worker,
                "artifact",
                &candidate.id,
                &candidate_val,
                "stage",
                fingerprint(&candidate).unwrap(),
            )
            .await;
            let control_val = serde_json::to_value(&control).unwrap();
            let control_action = PrincipalAction {
                id: control_principal_action_id("artifact", &control_storage_id).unwrap(),
                schema_version: CONTROL_PRINCIPAL_ACTION_SCHEMA.into(),
                namespace: ns.clone(),
                host_registration_id: v3_host.id.clone(),
                host_digest: fingerprint(&loaded_v3).unwrap(),
                principal_set_digest: v3_set.binding_digest().unwrap(),
                role: Role::Evaluator,
                actor: v3_set.grader.actor.clone(),
                uid: v3_set.grader.uid,
                principal: v3_set.grader.principal.clone(),
                credential_digest: v3_set.grader.credential_digest.clone(),
                subject_kind: "artifact".into(),
                subject_id: control_storage_id.clone(),
                subject_content_digest: content_digest(&control_val).unwrap(),
                operation: "register_control".into(),
                authenticated_request_digest: read_control_request_digest(&control).unwrap(),
                peer_uid: v3_set.grader.uid,
                peer_gid: Some(200),
                peer_pid: Some(serving_obs.pid.wrapping_add(14).max(1)),
                authority_pid: serving_obs.pid,
                authority_uid: v3_host.serving_principal.uid,
                authority_executable_digest: v3_host.serving_principal.code_digest.clone(),
            };
            let control_action_val = serde_json::to_value(&control_action).unwrap();
            s.put(
                &serving_ctx,
                "artifact",
                &control_action.id,
                serving_ctx.actor(),
                &control_action,
            )
            .await
            .unwrap();
            put_serving_audit(
                &mut s,
                &ns,
                serving_ctx.actor(),
                "artifact",
                &control_action.id,
                &control_action_val,
            )
            .await;
            s.commit().await.unwrap();
        }

        // Authorize root budget and finalize 2 ExternalProvider calls (candidate + baseline).
        store
            .authorize_root_budget(
                &admin,
                &RootBudgetAuthorization {
                    root_budget_id: "root-issue-v3".into(),
                    billing_scope: billing_scope.into(),
                    allowed_namespaces: vec![ns.clone()],
                    currency: "USD".into(),
                    pricing_version: "pricing-v1".into(),
                    payment_subject: "fixture-only".into(),
                    authorization_receipt_digest: hash(b"admin-budget-receipt"),
                    per_call_cap_micros: 100_000,
                    total_limit_micros: 1_000_000,
                    created_at: 10,
                },
            )
            .await
            .unwrap();

        let target_id = "target-1";
        let task_input_utf8 = "fixture protected task 1";
        let input_digest = hash(task_input_utf8.as_bytes());
        let output_utf8 = "{\"answer\":\"ok\"}";
        let output_digest = hash(output_utf8.as_bytes());

        let mut receipt_ids = [String::new(), String::new()];
        for (idx, (side, call_id, receipt_id, host_pid, bundle)) in [
            (
                crate::streaming_evaluator::ExecutionSide::Candidate,
                "call-cand-1",
                "exec-cand-1",
                41_001u32,
                &candidate_bundle,
            ),
            (
                crate::streaming_evaluator::ExecutionSide::Baseline,
                "call-base-1",
                "exec-base-1",
                41_002u32,
                &baseline_bundle,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let read_bundle = crate::compiler::ReadBundle::from_current(bundle.clone()).unwrap();
            let projection = crate::compiler::projection_for_loaded_snapshot(
                &read_bundle,
                &loaded_profile.system_snapshot,
                true,
            )
            .unwrap();
            let mut application = vec![json!({"role": "system", "content": mandatory_context})];
            for instruction in &projection.instructions {
                application.push(json!({"role": "system", "content": instruction}));
            }
            application.push(json!({"role": "user", "content": task_input_utf8}));
            let request_digest = hash(format!("req-digest-{call_id}").as_bytes());
            let formal_req = crate::model::FormalTaskRequest {
                task: crate::streaming_evaluator::BrokerTaskView {
                    ticket_id: ticket_id.into(),
                    target_id: target_id.into(),
                    input_artifact_id: "input-target-1".into(),
                    input_digest: input_digest.clone(),
                    side,
                    bundle_digest: bundle.digest.clone(),
                    environment_digest: profile.environment_digest.clone(),
                    request_digest: request_digest.clone(),
                },
                candidate_id: candidate.id.clone(),
                profile_registration_id: profile.id.clone(),
                compiler_binding_digest: verified.binding.binding_digest.clone(),
                model_digest: frozen_provider.model_digest.clone(),
                mandatory_context: mandatory_context.into(),
                projection,
                task_input_utf8: task_input_utf8.into(),
            };
            let req_artifact =
                BudgetArtifact::from_serializable("rsia.formal_task_request.v1", &formal_req)
                    .unwrap();
            let reserved = store
                .reserve_budget_call_with_sources(
                    &host_ctx,
                    &BudgetCallReservation {
                        billing_scope: billing_scope.into(),
                        call_id: call_id.into(),
                        dispatch_group_id: ticket_id.into(),
                        stage: BudgetStage::TaskExecution,
                        actual_input_digest: input_digest.clone(),
                        request_artifact: Some(req_artifact),
                        max_cost_micros: 10,
                        lease_token: format!("lease-{call_id}"),
                        lease_until: 200,
                        now: 20,
                    },
                    &["run-src-1".to_string()],
                )
                .await
                .unwrap();
            let fence = BudgetCallFence {
                billing_scope: billing_scope.into(),
                call_id: call_id.into(),
                actual_input_digest: input_digest.clone(),
                lease_token: format!("lease-{call_id}"),
                lease_epoch: reserved.lease_epoch,
                now: 21,
            };
            let dispatch = store
                .begin_budget_dispatch(&host_ctx, &fence)
                .await
                .unwrap();
            let dispatch_id = dispatch.call.dispatch_id.expect("dispatch_id must be set");
            let capture_id = format!("formal-capture-{}", &hash(dispatch_id.as_bytes())[..32]);
            let mut capture = fixture_provider_capture(&loaded_v3, &capture_id, host_pid);
            capture.provider_registration_id = provider.id.clone();
            capture.provider_registration_digest = fingerprint(&frozen_provider).unwrap();
            capture.actual_model_digest = frozen_provider.model_digest.clone();
            capture.dispatch_id = dispatch_id.clone();
            capture.request_digest = request_digest.clone();
            capture.application_digest = fingerprint(&application).unwrap();
            capture.bundle_digest = bundle.digest.clone();
            capture.input_digest = input_digest.clone();
            capture.output_digest = output_digest.clone();
            capture.usage_record_id = format!(
                "usage-{}",
                &fingerprint(&(
                    capture.provider_request_id.as_str(),
                    json!({"prompt_tokens": 1, "completion_tokens": 1}),
                ))
                .unwrap()[..32]
            );
            let transport_artifact = BudgetArtifact::from_serializable(
                "rsia.actual_formal_provider_capture.v1",
                &capture,
            )
            .unwrap();
            let response_artifact = BudgetArtifact::from_serializable(
                "rsia.formal_provider_response.v1",
                &json!({"output": output_utf8, "capture_id": capture.id}),
            )
            .unwrap();
            let blocked_response = BudgetArtifact::from_serializable(
                "rsia.blocked_formal_provider_response.v1",
                &json!({"reason": "unused"}),
            )
            .unwrap();
            store
                .settle_model_budget_call(
                    &host_ctx,
                    &BudgetCallFence { now: 22, ..fence },
                    &UsageCharge {
                        amount_micros: capture.actual_cost_micros,
                        currency: capture.currency.clone(),
                        pricing_version: capture.pricing_version.clone(),
                        provider_request_id: capture.provider_request_id.clone(),
                        usage_record_id: capture.usage_record_id.clone(),
                        output_digest: Some(capture.output_digest.clone()),
                    },
                    &ModelCallSettlementEvidence {
                        provenance: BudgetExecutionProvenance::ExternalProvider,
                        actual_model_digest: Some(capture.actual_model_digest.clone()),
                        transport_artifact,
                        usable_response: Some(response_artifact),
                        blocked_response,
                        forced_block_reason: None,
                    },
                )
                .await
                .unwrap();
            store
                .close_budget_call_execution(
                    &host_ctx,
                    billing_scope,
                    call_id,
                    &dispatch_id,
                    "formal_provider_capture_persisted",
                    23,
                )
                .await
                .unwrap();

            let exec_receipt = crate::streaming_evaluator::ExecutionReceiptV2 {
                schema_version: "rsia.execution_receipt.v2".into(),
                receipt_id: receipt_id.into(),
                ticket_id: ticket_id.into(),
                target_id: target_id.into(),
                side,
                request_digest,
                bundle_digest: bundle.digest.clone(),
                environment_digest: profile.environment_digest.clone(),
                output_digest: output_digest.clone(),
                output_artifact_id: format!("out-{call_id}"),
                budget_call_id: call_id.into(),
                executor_actor: host_ctx.actor().into(),
                latency_micros: 100,
                issued_at_unix_seconds: 24,
            };
            let exec_storage_id =
                crate::streaming_evaluator::storage_id("execution_receipt_v2", receipt_id).unwrap();
            let exec_env = json!({
                "schema_version": "rsia.typed_artifact_envelope.v1",
                "id": exec_storage_id,
                "record_kind": "execution_receipt_v2",
                "payload": exec_receipt,
            });
            let mut s = store.session().await.unwrap();
            immutable(&mut s, &host_ctx, "artifact", &capture.id, &capture)
                .await
                .unwrap();
            attest_content(&mut s, &host_ctx, "artifact", &capture.id, &capture)
                .await
                .unwrap();
            s.put(
                &host_ctx,
                "artifact",
                &exec_storage_id,
                host_ctx.actor(),
                &exec_env,
            )
            .await
            .unwrap();
            s.commit().await.unwrap();
            receipt_ids[idx] = receipt_id.into();
        }

        // Seal root budget and persist 5 meter measurements + EpisodeCostRecord.
        let seal = {
            let mut s = store.session().await.unwrap();
            let seal = s
                .seal_root_budget(&admin, billing_scope, "complete", 30)
                .await
                .unwrap();
            s.commit().await.unwrap();
            seal
        };
        let meter_req = json!({
            "schema_version": "rsia.episode_resource_measurement_request.v1",
            "namespace": ns,
            "ticket_id": ticket_id,
            "episode_id": attempt_id,
            "billing_scope": billing_scope,
            "root_budget_id": seal.root.root_budget_id,
            "root_snapshot_digest": seal.snapshot_digest,
            "host_registration_id": v3_host.id,
            "call_count": seal.call_count,
            "dispatch_group_count": seal.dispatch_group_count,
            "stage_totals": seal.stage_totals,
        });
        let meter_req_digest = fingerprint(&meter_req).unwrap();
        let meter_resp = ResourceInstrumentationResponse {
            schema_version: "rsia.episode_resource_measurements.v1".into(),
            id: "meter-resp-1".into(),
            request_digest: meter_req_digest.clone(),
            episode_id: attempt_id.into(),
            root_budget_id: seal.root.root_budget_id.clone(),
            root_snapshot_digest: seal.snapshot_digest.clone(),
            instrumentation_code_digest: meter.instrumentation_code_digest.clone(),
            complete_episode_root: true,
            cpu_nanoseconds: Some(10),
            storage_byte_seconds: Some(20),
            retained_history_bytes: Some(30),
            human_nanoseconds: Some(40),
            gray_release_nanoseconds: Some(50),
        };
        let meter_resp_utf8 = serde_json::to_string(&meter_resp).unwrap();
        let meter_resp_digest = hash(meter_resp_utf8.as_bytes());
        let mut measurement_sources = Vec::new();
        {
            let mut s = store.session().await.unwrap();
            for (dim, unit, amount) in [
                ("cpu", "nanoseconds", 10u64),
                ("storage", "byte_seconds", 20u64),
                ("history", "bytes", 30u64),
                ("human", "nanoseconds", 40u64),
                ("gray_release", "nanoseconds", 50u64),
            ] {
                let rec = ResourceMeasurementRecord {
                    id: format!("meter-rec-{dim}"),
                    schema_version: "rsia.trusted_resource_meter.v1".into(),
                    episode_id: attempt_id.into(),
                    ticket_id: ticket_id.into(),
                    billing_scope: billing_scope.into(),
                    root_snapshot_digest: seal.snapshot_digest.clone(),
                    host_registration_id: v3_host.id.clone(),
                    meter_registration_id: meter.id.clone(),
                    meter_registration_digest: fingerprint(&meter).unwrap(),
                    observed_pid: 41_001,
                    observed_uid: v3_host.host_uid,
                    dimension: dim.into(),
                    unit: unit.into(),
                    amount,
                    response_utf8: meter_resp_utf8.clone(),
                    response_digest: meter_resp_digest.clone(),
                    request_digest: meter_req_digest.clone(),
                };
                immutable(&mut s, &host_ctx, "artifact", &rec.id, &rec)
                    .await
                    .unwrap();
                attest_content(&mut s, &host_ctx, "artifact", &rec.id, &rec)
                    .await
                    .unwrap();
                let rec_digest = content_digest(&rec).unwrap();
                measurement_sources.push(TypedContentRef {
                    kind: "artifact".into(),
                    id: rec.id,
                    schema_version: rec.schema_version,
                    content_digest: rec_digest,
                });
            }
            let cost = EpisodeCostRecord {
                id: format!("formal-cost-{ticket_id}"),
                schema_version: "rsia.complete_episode_cost.v1".into(),
                ticket_id: ticket_id.into(),
                profile_registration_id: profile.id.clone(),
                measurements: CompleteEpisodeCostMeasurements {
                    episode_id: attempt_id.into(),
                    cpu_nanoseconds: Some(10),
                    storage_byte_seconds: Some(20),
                    retained_history_bytes: Some(30),
                    human_nanoseconds: Some(40),
                    gray_release_nanoseconds: Some(50),
                    measurement_sources: measurement_sources.iter().map(|r| r.id.clone()).collect(),
                },
                measurement_sources,
                observed_by: host_ctx.actor().into(),
                observed_pid: 41_001,
                observed_uid: v3_host.host_uid,
            };
            immutable(&mut s, &host_ctx, "artifact", &cost.id, &cost)
                .await
                .unwrap();
            attest_content(&mut s, &host_ctx, "artifact", &cost.id, &cost)
                .await
                .unwrap();
            s.commit().await.unwrap();
        }

        // Persist independent grader receipt and grade capture (initially grader_pid = 0).
        let grader_receipt_id = "grade-rec-1";
        let grader_receipt_payload = json!({
            "schema_version": "rsia.independent_grader_receipt.v2",
            "receipt_id": grader_receipt_id,
            "ticket_id": ticket_id,
            "target_id": target_id,
        });
        let grader_receipt_storage_id = crate::streaming_evaluator::storage_id(
            "independent_grader_receipt_v2",
            grader_receipt_id,
        )
        .unwrap();
        let grader_receipt_env = json!({
            "schema_version": "rsia.typed_artifact_envelope.v1",
            "id": grader_receipt_storage_id,
            "record_kind": "independent_grader_receipt_v2",
            "payload": grader_receipt_payload,
        });
        let grader_receipt_digest =
            evo_core::canonical_fingerprint(&grader_receipt_payload).unwrap();
        let grade_id = format!(
            "formal-grade-{}",
            &fingerprint(&(ticket_id, target_id)).unwrap()[..32]
        );
        let mut grade = IndependentGradeCapture {
            id: grade_id.clone(),
            schema_version: "rsia.independent_grade_capture.v1".into(),
            ticket_id: ticket_id.into(),
            target_id: target_id.into(),
            grader_receipt_digest,
            host_registration_id: v3_host.id.clone(),
            grader_principal: v3_host.grader_principal.clone(),
            grader_pid: 0,
            grader_uid: v3_host.grader_uid,
            grader_code_digest: v3_host.grader_code_digest.clone(),
            grader_workspace: v3_host.grader_workspace.clone(),
        };
        {
            let mut s = store.session().await.unwrap();
            s.put(
                &grader_ctx,
                "artifact",
                &grader_receipt_storage_id,
                grader_ctx.actor(),
                &grader_receipt_env,
            )
            .await
            .unwrap();
            s.put(
                &grader_ctx,
                "artifact",
                &grade.id,
                grader_ctx.actor(),
                &grade,
            )
            .await
            .unwrap();
            attest_content(&mut s, &grader_ctx, "artifact", &grade.id, &grade)
                .await
                .unwrap();
            s.commit().await.unwrap();
        }

        let ticket = crate::streaming_evaluator::ReadEvaluationTicket {
            schema_version: crate::streaming_evaluator::EvaluationTicketV4::SCHEMA.into(),
            id: ticket_id.into(),
            registration_id: control_id.into(),
            registration_digest: hash(b"reg-digest"),
            holdout_id: "holdout-issue-v3".into(),
            manifest_digest: hash(b"manifest-digest"),
            v1_plan_snapshot_digest: hash(b"v1-plan"),
            bound_v1_plan_digest: hash(b"bound-v1-plan"),
            formal_plan_digest: hash(b"formal-plan"),
            profile: ProfileKind::QualityGain,
            n_planned: 2,
            research_family_id: "family-issue-v3".into(),
            alpha_plan_digest: hash(b"alpha-plan"),
            candidate_digest: candidate.id.clone(),
            baseline_digest: baseline_digest.clone(),
            candidate_bundle_digest: candidate_bundle.digest.clone(),
            baseline_bundle_digest: baseline_bundle.digest.clone(),
            environment_digest: profile.environment_digest.clone(),
            proposer_actor: worker.actor().into(),
            evaluator_actor: grader_ctx.actor().into(),
            executor_actor: host_ctx.actor().into(),
            approver_actor: admin.actor().into(),
            issue_receipt_digest: hash(b"issue-receipt"),
            evidence_scope:
                crate::streaming_evaluator::EvaluationEvidenceScope::RegisteredExternalHost,
            attempt_id: attempt_id.into(),
            targets: vec![crate::streaming_evaluator::EvaluationTarget {
                target_id: target_id.into(),
                kind: crate::streaming_evaluator::EvaluationTargetKind::Rotating {
                    cluster_id: "cluster-0".into(),
                },
                input_artifact_id: "input-target-1".into(),
                input_digest: input_digest.clone(),
                state: crate::streaming_evaluator::TargetState::Completed {
                    candidate_receipt_id: receipt_ids[0].clone(),
                    baseline_receipt_id: receipt_ids[1].clone(),
                    grader_receipt_id: grader_receipt_id.into(),
                    candidate_score_micros: 1_000_000,
                    baseline_score_micros: 500_000,
                    anchor_result: None,
                    completion_sequence: 1,
                },
            }],
            lifecycle: crate::streaming_evaluator::TicketLifecycle::ReadyForFinal,
            next_sequence: 1,
            pending_certificate: None,
            stop_member_terminal_digest: None,
            late_execution_receipt_ids: vec![],
            late_grader_receipt_ids: vec![],
            unattributed_budget_call_ids: vec![],
            invalid_reasons: vec![],
            issued_at_unix_seconds: 15,
            candidate_dependency_binding: Some(
                crate::streaming_evaluator::FormalCandidateDependencyBinding {
                    schema_version: "rsia.formal_candidate_dependency_binding.v1".into(),
                    namespace: ns.clone(),
                    candidate_id: candidate.id.clone(),
                    candidate_record_digest: candidate_record_digest.clone(),
                    bundle_digest: candidate_bundle.digest.clone(),
                    parent_digest: parent_digest.clone(),
                    profile_id: profile.profile_id.clone(),
                    environment_digest: profile.environment_digest.clone(),
                    proposer_actor: worker.actor().into(),
                    sources: vec![crate::release_store::TypedSourceRef {
                        kind: "run".into(),
                        id: "run-src-1".into(),
                        content_digest: hash(b"run-src-1"),
                    }],
                    revoke_watermark_seq: 0,
                    revoke_watermark_digest: hash(b"wm"),
                    nodes: vec![
                        crate::streaming_evaluator::FormalDependencyNode {
                            kind: "artifact".into(),
                            id: candidate.id.clone(),
                            schema_version: "rsia.release_candidate.v2".into(),
                            record_kind: None,
                            logical_id: candidate.id.clone(),
                            content_digest: candidate_record_digest.clone(),
                            outgoing_edge_digest: hash(b"empty-edges"),
                            outgoing_edge_count: 0,
                        },
                        crate::streaming_evaluator::FormalDependencyNode {
                            kind: "run".into(),
                            id: "run-src-1".into(),
                            schema_version: "rsia.optimization.source.v1".into(),
                            record_kind: None,
                            logical_id: "run-src-1".into(),
                            content_digest: hash(b"run-src-1"),
                            outgoing_edge_digest: hash(b"empty-edges"),
                            outgoing_edge_count: 0,
                        },
                    ],
                },
            ),
            source_plan_binding: Some(
                serde_json::from_value(json!({
                    "schema_version": crate::streaming_evaluator::TicketSourcePlanBindingV2::SCHEMA,
                    "namespace": ns,
                    "logical_ticket_id": ticket_id,
                    "plan_id": "plan-issue-v3",
                    "plan_digest": hash(b"source-plan"),
                    "candidate_record_digest": candidate_record_digest,
                }))
                .unwrap(),
            ),
        };
        let formal = crate::streaming_evaluator::ReadFormalEvaluation::Current(
            crate::streaming_evaluator::FormalEvaluationV3 {
                schema_version: crate::streaming_evaluator::FormalEvaluationV3::SCHEMA.into(),
                decision_version: crate::streaming_evaluator::FormalEvaluationV3::DECISION.into(),
                result: crate::streaming_evaluator::FormalEvaluationV2::CompleteBatch {
                    evidence_scope:
                        crate::streaming_evaluator::EvaluationEvidenceScope::RegisteredExternalHost,
                    cost_evidence_scope:
                        crate::streaming_evaluator::CostEvidenceScope::CompleteEpisodeRoot,
                    ticket_id: ticket_id.into(),
                    ticket_digest: fingerprint(&ticket).unwrap(),
                    manifest_digest: hash(b"manifest-digest"),
                    candidate_bundle_digest: candidate_bundle.digest.clone(),
                    baseline_bundle_digest: baseline_bundle.digest.clone(),
                    environment_digest: profile.environment_digest.clone(),
                    verdict: Verdict::Improved,
                    report: crate::streaming_evaluator::BernsteinReportWire {
                        stats_version: "eb-v1".into(),
                        verdict: Verdict::Improved,
                        n: 1,
                        mean: "0.5".into(),
                        variance: "0".into(),
                        radius: "0.1".into(),
                        lcb: "0.4".into(),
                        alpha_i: "0.04".into(),
                        reasons: vec![],
                    },
                    anchor_evidence_digest: hash(b"anchor-ev"),
                    resource_evidence_digest: hash(b"resource-ev"),
                    stored_dependency_binding: None,
                },
            },
        );
        let report_storage_id =
            crate::streaming_evaluator::storage_id("formal_evaluation_v2", ticket_id).unwrap();
        let report_principal_action_id =
            principal_action_id("artifact", &report_storage_id, Role::Evaluator).unwrap();
        let make_issue_cap = || OperatorCredential {
            namespace: ns.clone(),
            actor: grader_ctx.actor().into(),
            role: Role::Evaluator,
            host_digest: fingerprint(&loaded_v3).unwrap(),
            principals: v3_set.clone(),
            peer: crate::executor::ObservedPeerIdentity::for_test(
                v3_set.grader.uid,
                200,
                Some(serving_obs.pid.wrapping_add(55).max(1)),
            ),
            authority: serving_obs.clone(),
            operation: "issue_report".into(),
            request_digest: fingerprint(&formal).unwrap(),
            client_self_report: None,
        };

        // Case A: grader_pid == 0 must be refused by verify_issue_authority_principal_and_pids
        // BEFORE record_grader_action writes the report PrincipalAction.
        {
            let mut s = store.session().await.unwrap();
            let err = OPERATOR_CREDENTIAL
                .scope(
                    make_issue_cap(),
                    issue_complete_authority_in_session(
                        &mut s,
                        &grader_ctx,
                        &ticket,
                        &control,
                        &formal,
                    ),
                )
                .await;
            assert!(
                matches!(err, Err(Error::Forbidden)),
                "grader_pid=0 must be refused by verify_issue_authority_principal_and_pids: {err:?}"
            );
            assert!(
                s.get::<Value>(&grader_ctx, "artifact", &report_principal_action_id)
                    .await
                    .unwrap()
                    .is_none(),
                "report PrincipalAction must not be written when verify_issue_authority_principal_and_pids refuses"
            );
        }

        // Case B: valid distinct non-zero grader_pid passes verify_issue_authority_principal_and_pids
        // and reaches record_grader_action, writing the report PrincipalAction into the session.
        grade.grader_pid = 41_099;
        {
            let mut s = store.session().await.unwrap();
            s.put(
                &grader_ctx,
                "artifact",
                &grade.id,
                grader_ctx.actor(),
                &grade,
            )
            .await
            .unwrap();
            attest_content(&mut s, &grader_ctx, "artifact", &grade.id, &grade)
                .await
                .unwrap();
            s.commit().await.unwrap();
        }
        {
            let mut s = store.session().await.unwrap();
            let _ = OPERATOR_CREDENTIAL
                .scope(
                    make_issue_cap(),
                    issue_complete_authority_in_session(
                        &mut s,
                        &grader_ctx,
                        &ticket,
                        &control,
                        &formal,
                    ),
                )
                .await;
            assert!(
                s.get::<Value>(&grader_ctx, "artifact", &report_principal_action_id)
                    .await
                    .unwrap()
                    .is_some(),
                "valid grader_pid must pass verify_issue_authority_principal_and_pids and write report PrincipalAction"
            );
        }

        store.close().await;
        println!("{DONE}");
    }
}

#[cfg(test)]
mod serve_owned_ownership_tests {
    use super::serving_witness_observation_tests::{
        observation_v2_json, put_serving_audit, valid_v2_host_and_set, valid_v3_host_and_set,
    };
    use super::*;
    use serde_json::json;

    /// Place 14: V3 serve_owned requires socket parent to be a real directory
    /// owned by serving_principal.uid with exact mode 0750, while V2 keeps
    /// grader_uid and mode & 0o002 == 0 unchanged.
    #[tokio::test]
    async fn serve_owned_v3_socket_parent_exact_0750_and_serving_uid_vs_v2() {
        const CHILD: &str = "RSIA_SERVE_OWNED_DIR_CHILD";
        const SERVING_KEY: &str = "RSIA_TEST_SERVE_OWNED_SERVING_KEY";
        const SERVING_SECRET: &str = "serving-serve-owned-fixture-32-bytes!";
        const GRADER_KEY: &str = "RSIA_TEST_SERVE_OWNED_GRADER_KEY";
        const GRADER_SECRET: &str = "grader-serve-owned-fixture-32-bytes!!";
        const DONE: &str = "SERVE-OWNED-DIR-OK";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "formal_authority::serve_owned_ownership_tests::serve_owned_v3_socket_parent_exact_0750_and_serving_uid_vs_v2",
                    "--nocapture",
                ])
                .current_dir(directory.path())
                .env(CHILD, "1")
                .env(SERVING_KEY, SERVING_SECRET)
                .env(GRADER_KEY, GRADER_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        use std::os::unix::fs::PermissionsExt;
        let (left, _right) = tokio::net::UnixStream::pair().unwrap();
        let self_peer = crate::executor::observe_kernel_peer(&left).unwrap();
        let cwd = std::env::current_dir().unwrap();
        let exe_digest = hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap());

        let (v3_host, v3_set) = valid_v3_host_and_set(
            self_peer.uid(),
            exe_digest.clone(),
            cwd.to_string_lossy().into_owned(),
            SERVING_KEY,
            SERVING_SECRET,
        );
        let loaded_v3: LoadedRegisteredFormalHost =
            serde_json::from_value(serde_json::to_value(&v3_host).unwrap()).unwrap();
        let data_dir = cwd.join("data-v3");
        std::fs::create_dir(&data_dir).unwrap();
        std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let db_v3 = data_dir.join("db.sqlite3");

        // V3 refuses every non-0750 mode (including 0700, 0710, 0755, 0770, 0752, sticky 1750).
        for (label, mode) in [
            ("0700", 0o700u32),
            ("0710", 0o710u32),
            ("0755", 0o755u32),
            ("0770", 0o770u32),
            ("0752", 0o752u32),
            ("1750", 0o1750u32),
        ] {
            let sock_dir = cwd.join(format!("sock-v3-{label}"));
            std::fs::create_dir(&sock_dir).unwrap();
            std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(mode)).unwrap();
            let sock = sock_dir.join("formal.sock");
            let err = PrincipalAuthorityService::serve_owned(
                db_v3.clone(),
                loaded_v3.clone(),
                v3_set.clone(),
                sock.clone(),
                1,
            )
            .await;
            assert!(
                matches!(err, Err(Error::Forbidden)),
                "V3 serve_owned must refuse parent mode {label}, got {err:?}"
            );
            assert!(!sock.exists());
        }

        // V3 refuses non-directory parent and symlink parent.
        let file_parent = cwd.join("not-a-dir");
        std::fs::write(&file_parent, b"x").unwrap();
        std::fs::set_permissions(&file_parent, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(matches!(
            validate_serving_socket_parent(&loaded_v3, &file_parent.join("formal.sock")),
            Err(Error::Forbidden)
        ));

        let real_0750 = cwd.join("sock-v3-real-0750");
        std::fs::create_dir(&real_0750).unwrap();
        std::fs::set_permissions(&real_0750, std::fs::Permissions::from_mode(0o750)).unwrap();
        let symlink_parent = cwd.join("sock-v3-symlink");
        std::os::unix::fs::symlink(&real_0750, &symlink_parent).unwrap();
        assert!(matches!(
            validate_serving_socket_parent(&loaded_v3, &symlink_parent.join("formal.sock")),
            Err(Error::Forbidden)
        ));

        // V3 refuses wrong parent UID (host serving_principal.uid != dir owner uid).
        {
            let (other_uid_host, _) = valid_v3_host_and_set(
                self_peer.uid().wrapping_add(500),
                exe_digest.clone(),
                cwd.to_string_lossy().into_owned(),
                SERVING_KEY,
                SERVING_SECRET,
            );
            let loaded_other: LoadedRegisteredFormalHost =
                serde_json::from_value(serde_json::to_value(&other_uid_host).unwrap()).unwrap();
            assert!(matches!(
                validate_serving_socket_parent(&loaded_other, &real_0750.join("formal.sock")),
                Err(Error::Forbidden)
            ));
        }

        // V3 refuses existing socket file or dangling symlink at socket path.
        let existing_sock = real_0750.join("existing.sock");
        std::fs::write(&existing_sock, b"").unwrap();
        assert!(matches!(
            validate_serving_socket_parent(&loaded_v3, &existing_sock),
            Err(Error::Forbidden)
        ));
        let dangling_sock = real_0750.join("dangling.sock");
        std::os::unix::fs::symlink(cwd.join("nonexistent-target"), &dangling_sock).unwrap();
        assert!(matches!(
            validate_serving_socket_parent(&loaded_v3, &dangling_sock),
            Err(Error::Forbidden)
        ));

        // V3 allows exact 0750 parent owned by serving_principal.uid and binds socket 0660.
        let live_sock = real_0750.join("live.sock");
        let sock_for_client = live_sock.clone();
        let client = tokio::spawn(async move {
            for _ in 0..100 {
                if let Ok(stream) = tokio::net::UnixStream::connect(&sock_for_client).await {
                    let meta = std::fs::metadata(&sock_for_client).unwrap();
                    use std::os::unix::fs::MetadataExt;
                    assert_eq!(meta.mode() & 0o777, 0o660);
                    drop(stream);
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            panic!("timed out waiting for V3 serve_owned socket");
        });
        let run = PrincipalAuthorityService::serve_owned(
            db_v3.clone(),
            loaded_v3.clone(),
            v3_set.clone(),
            live_sock.clone(),
            1,
        )
        .await
        .unwrap();
        client.await.unwrap();
        assert_eq!(run["refused"], json!(1));
        assert!(!live_sock.exists());

        // V2 control: 0700 parent directory remains allowed; 0752 (world-writable) refused.
        let (v2_host, _v2_set) = valid_v2_host_and_set(
            self_peer.uid(),
            exe_digest,
            cwd.to_string_lossy().into_owned(),
            GRADER_KEY,
            GRADER_SECRET,
        );
        let loaded_v2: LoadedRegisteredFormalHost = v2_host.clone().into();
        let sock_v2_0700 = cwd.join("sock-v2-0700");
        std::fs::create_dir(&sock_v2_0700).unwrap();
        std::fs::set_permissions(&sock_v2_0700, std::fs::Permissions::from_mode(0o700)).unwrap();
        validate_serving_socket_parent(&loaded_v2, &sock_v2_0700.join("v2.sock")).unwrap();

        let sock_v2_0752 = cwd.join("sock-v2-0752");
        std::fs::create_dir(&sock_v2_0752).unwrap();
        std::fs::set_permissions(&sock_v2_0752, std::fs::Permissions::from_mode(0o752)).unwrap();
        assert!(matches!(
            validate_serving_socket_parent(&loaded_v2, &sock_v2_0752.join("v2.sock")),
            Err(Error::Forbidden)
        ));
        println!("{DONE}");
    }

    /// Places 15 & 16: OwnedPrincipalAuthority::execute(Bootstrap) / bootstrap_complete
    /// writes V3 host + PrincipalSetObservationV2 (owner == serving.actor) with Admin
    /// and formal.serving witnesses without GRADER_KEY, supports idempotent replay
    /// across PID changes, passes read_typed_closure, and leaves V2 unchanged.
    #[tokio::test]
    async fn bootstrap_complete_v3_serving_witness_and_replay_vs_v2() {
        const CHILD: &str = "RSIA_BOOTSTRAP_V3_CHILD";
        const SERVING_KEY: &str = "RSIA_TEST_BOOT_V3_SERVING_KEY";
        const SERVING_SECRET: &str = "serving-boot-v3-fixture-secret-32b!!";
        const GRADER_KEY: &str = "RSIA_TEST_BOOT_V3_GRADER_KEY";
        const DONE: &str = "BOOTSTRAP-V3-OK";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "formal_authority::serve_owned_ownership_tests::bootstrap_complete_v3_serving_witness_and_replay_vs_v2",
                    "--nocapture",
                ])
                .current_dir(directory.path())
                .env(CHILD, "1")
                .env(SERVING_KEY, SERVING_SECRET)
                .env_remove(GRADER_KEY)
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        use std::os::unix::fs::PermissionsExt;
        let (left, _right) = tokio::net::UnixStream::pair().unwrap();
        let self_peer = crate::executor::observe_kernel_peer(&left).unwrap();
        let cwd = std::env::current_dir().unwrap();
        let exe_digest = hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap());
        let (mut v3_host, mut v3_set) = valid_v3_host_and_set(
            self_peer.uid(),
            exe_digest,
            cwd.to_string_lossy().into_owned(),
            SERVING_KEY,
            SERVING_SECRET,
        );
        v3_host.grader_credential_environment_key = GRADER_KEY.into();
        v3_host.id = v3_host.recompute_id().unwrap();
        v3_set.host_registration_id = v3_host.id.clone();
        v3_set.id = format!("formal-principals-{}", v3_host.id);
        v3_set.validate_serving_host(&v3_host).unwrap();
        let loaded_v3: LoadedRegisteredFormalHost =
            serde_json::from_value(serde_json::to_value(&v3_host).unwrap()).unwrap();

        let make_owner = |service: PrincipalAuthorityService, store: Store, subdir: &str| {
            let lock_dir = cwd.join(subdir);
            std::fs::create_dir(&lock_dir).unwrap();
            std::fs::set_permissions(&lock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            OwnedPrincipalAuthority {
                service,
                store,
                _data_lock: crate::data_directory_lock::DataDirectoryLock::acquire(
                    &lock_dir.join("db"),
                )
                .unwrap(),
            }
        };

        let service = PrincipalAuthorityService::new(loaded_v3.clone(), v3_set.clone()).unwrap();
        let store = Store::open(&cwd.join("boot_v3.sqlite3")).await.unwrap();
        let owner = make_owner(service, store.clone(), "lock-boot-v3");
        let admin =
            Context::new(&v3_host.namespace, &v3_set.administrator.actor, Role::Admin).unwrap();
        let admin_pid = owner.service.observed.pid.wrapping_add(17).max(1);
        let cmd_digest = FormalOperatorCommand::Bootstrap
            .authentication_digest()
            .unwrap();

        let make_cap = || OperatorCredential {
            namespace: v3_host.namespace.clone(),
            actor: admin.actor().into(),
            role: Role::Admin,
            host_digest: fingerprint(&loaded_v3).unwrap(),
            principals: v3_set.clone(),
            peer: crate::executor::ObservedPeerIdentity::for_test(
                v3_set.administrator.uid,
                100,
                Some(admin_pid),
            ),
            authority: owner.service.observed.clone(),
            operation: "bootstrap".into(),
            request_digest: cmd_digest.clone(),
            client_self_report: None,
        };

        // Refusals: no credential, wrong authority uid/code/pid, wrong peer uid, missing/zero/same-process peer pid.
        let before_audit = store.verify_audit(&admin).await.unwrap();
        assert!(matches!(
            owner
                .execute(&admin, FormalOperatorCommand::Bootstrap)
                .await,
            Err(Error::Forbidden)
        ));
        for (label, mutate) in [
            (
                "authority_uid_grader",
                (|c: &mut OperatorCredential| c.authority.uid = c.principals.grader.uid)
                    as fn(&mut OperatorCredential),
            ),
            ("authority_code_wrong", |c| {
                c.authority.executable_digest = hash(b"wrong-code")
            }),
            ("authority_pid_wrong", |c| {
                c.authority.pid = c.authority.pid.wrapping_add(3)
            }),
            ("peer_uid_serving", |c| {
                c.peer = crate::executor::ObservedPeerIdentity::for_test(
                    c.authority.uid,
                    100,
                    Some(c.authority.pid.wrapping_add(17).max(1)),
                );
            }),
            ("peer_pid_none", |c| {
                c.peer = crate::executor::ObservedPeerIdentity::for_test(
                    c.principals.administrator.uid,
                    100,
                    None,
                );
            }),
            ("peer_pid_zero", |c| {
                c.peer = crate::executor::ObservedPeerIdentity::for_test(
                    c.principals.administrator.uid,
                    100,
                    Some(0),
                );
            }),
            ("peer_pid_same_process", |c| {
                c.peer = crate::executor::ObservedPeerIdentity::for_test(
                    c.principals.administrator.uid,
                    100,
                    Some(c.authority.pid),
                );
            }),
            ("cap_role", |c| c.role = Role::Worker),
            ("cap_namespace", |c| c.namespace = "other-namespace".into()),
            ("cap_actor", |c| c.actor = "other-admin".into()),
            ("cap_operation", |c| c.operation = "freeze_profile".into()),
            ("cap_request_digest", |c| {
                c.request_digest = hash(b"wrong-bootstrap-request")
            }),
            ("cap_host_digest", |c| {
                c.host_digest = hash(b"wrong-bootstrap-host")
            }),
            ("cap_principals", |c| {
                c.principals.version = c.principals.version.wrapping_add(1)
            }),
        ] {
            let mut cap = make_cap();
            mutate(&mut cap);
            assert!(
                matches!(
                    OPERATOR_CREDENTIAL
                        .scope(cap, owner.execute(&admin, FormalOperatorCommand::Bootstrap))
                        .await,
                    Err(Error::Forbidden)
                ),
                "V3 bootstrap_complete must refuse {label}"
            );
        }

        // Refusal: forged service.observed AND cap.authority both set to grader_uid or grader_code_digest.
        for (label, forge_uid, forge_code) in [
            (
                "forged_grader_uid",
                v3_set.grader.uid,
                v3_host.serving_principal.code_digest.clone(),
            ),
            (
                "forged_grader_code",
                v3_host.serving_principal.uid,
                v3_host.grader_code_digest.clone(),
            ),
        ] {
            let mut forged_obs = owner.service.observed.clone();
            forged_obs.uid = forge_uid;
            forged_obs.executable_digest = forge_code;
            let forged_owner = make_owner(
                PrincipalAuthorityService {
                    host: loaded_v3.clone(),
                    principals: v3_set.clone(),
                    grader: Context::new(&v3_host.namespace, &v3_set.grader.actor, Role::Evaluator)
                        .unwrap(),
                    observed: forged_obs.clone(),
                },
                store.clone(),
                label,
            );
            let mut cap = make_cap();
            cap.authority = forged_obs;
            assert!(
                matches!(
                    OPERATOR_CREDENTIAL
                        .scope(
                            cap,
                            forged_owner.execute(&admin, FormalOperatorCommand::Bootstrap),
                        )
                        .await,
                    Err(Error::Forbidden)
                ),
                "V3 bootstrap_complete must refuse {label}"
            );
        }

        // Refusal: forged service.observed.workspace mismatch.
        {
            let mut forged_obs = owner.service.observed.clone();
            forged_obs.workspace = "/srv/wrong-serving-workspace".into();
            let forged_owner = make_owner(
                PrincipalAuthorityService {
                    host: loaded_v3.clone(),
                    principals: v3_set.clone(),
                    grader: Context::new(&v3_host.namespace, &v3_set.grader.actor, Role::Evaluator)
                        .unwrap(),
                    observed: forged_obs.clone(),
                },
                store.clone(),
                "forged_serving_workspace",
            );
            let mut cap = make_cap();
            cap.authority = forged_obs;
            assert!(matches!(
                OPERATOR_CREDENTIAL
                    .scope(
                        cap,
                        forged_owner.execute(&admin, FormalOperatorCommand::Bootstrap),
                    )
                    .await,
                Err(Error::Forbidden)
            ));
        }

        // Refusals: ctx.actor != host.authorized_by, ctx.actor != principals.administrator.actor,
        // serving_host.validate(ctx), and service.principals.validate_serving_host(serving_host).
        {
            // (a) ctx.actor == principals.administrator.actor != host.authorized_by.
            let mut diff_auth_host = v3_host.clone();
            diff_auth_host.authorized_by = "other-authorizer".into();
            diff_auth_host.id = diff_auth_host.recompute_id().unwrap();
            let mut diff_auth_set = v3_set.clone();
            diff_auth_set.host_registration_id = diff_auth_host.id.clone();
            diff_auth_set.id = format!("formal-principals-{}", diff_auth_host.id);
            let loaded_diff_auth: LoadedRegisteredFormalHost =
                serde_json::from_value(serde_json::to_value(&diff_auth_host).unwrap()).unwrap();
            let diff_auth_owner = make_owner(
                PrincipalAuthorityService::new(loaded_diff_auth.clone(), diff_auth_set.clone())
                    .unwrap(),
                store.clone(),
                "lock-diff-auth",
            );
            let mut cap = make_cap();
            cap.host_digest = fingerprint(&loaded_diff_auth).unwrap();
            cap.principals = diff_auth_set.clone();
            assert!(matches!(
                OPERATOR_CREDENTIAL
                    .scope(
                        cap,
                        diff_auth_owner.execute(&admin, FormalOperatorCommand::Bootstrap),
                    )
                    .await,
                Err(Error::Forbidden)
            ));

            // (b) ctx.actor == host.authorized_by != principals.administrator.actor
            // (using a different namespace so removing the actor check falls through to
            // serving_host.validate(ctx) -> Conflict instead of Forbidden).
            let other_ns_diff_actor =
                Context::new("other-ns", "other-authorizer", Role::Admin).unwrap();
            assert!(matches!(
                diff_auth_owner
                    .execute(&other_ns_diff_actor, FormalOperatorCommand::Bootstrap)
                    .await,
                Err(Error::Forbidden)
            ));

            // (c) serving_host.validate(ctx): wrong namespace with matching actor must
            // fail with host registration scope mismatch before OPERATOR_CREDENTIAL check.
            let wrong_ns_admin = Context::new("other-ns", admin.actor(), Role::Admin).unwrap();
            assert!(matches!(
                OPERATOR_CREDENTIAL
                    .scope(
                        make_cap(),
                        owner.execute(&wrong_ns_admin, FormalOperatorCommand::Bootstrap),
                    )
                    .await,
                Err(Error::Conflict(msg)) if msg == "host registration scope mismatch"
            ));

            // (d) service.principals.validate_serving_host(serving_host): invalid
            // principal actor (with matching host credential binding) must fail with
            // Error::Invalid before OPERATOR_CREDENTIAL returns Error::Forbidden.
            let mut bad_set = v3_set.clone();
            bad_set.host.actor = "invalid actor".into();
            let mut bad_v3 = v3_host.clone();
            bad_v3.credential_binding_digest = bad_set.credential_binding_digest_v2().unwrap();
            bad_v3.id = bad_v3.recompute_id().unwrap();
            bad_set.host_registration_id = bad_v3.id.clone();
            bad_set.id = format!("formal-principals-{}", bad_v3.id);
            let loaded_bad: LoadedRegisteredFormalHost =
                serde_json::from_value(serde_json::to_value(&bad_v3).unwrap()).unwrap();
            let bad_set_owner = make_owner(
                PrincipalAuthorityService {
                    host: loaded_bad,
                    principals: bad_set,
                    grader: Context::new(&v3_host.namespace, &v3_set.grader.actor, Role::Evaluator)
                        .unwrap(),
                    observed: owner.service.observed.clone(),
                },
                store.clone(),
                "lock-bad-set-validate",
            );
            assert!(matches!(
                bad_set_owner
                    .execute(&admin, FormalOperatorCommand::Bootstrap)
                    .await,
                Err(Error::Invalid(_))
            ));
        }

        // Zero writes on all refusals.
        assert_eq!(store.verify_audit(&admin).await.unwrap(), before_audit);
        {
            let mut s = store.session().await.unwrap();
            assert!(
                s.object_row(&admin, "artifact", &v3_host.id)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                s.object_row(&admin, "artifact", &v3_set.id)
                    .await
                    .unwrap()
                    .is_none()
            );
        }

        // Allow: real V3 bootstrap_complete WITHOUT GRADER_KEY in env.
        assert!(std::env::var(GRADER_KEY).is_err());
        let out = OPERATOR_CREDENTIAL
            .scope(
                make_cap(),
                owner.execute(&admin, FormalOperatorCommand::Bootstrap),
            )
            .await
            .unwrap();
        assert_eq!(
            out,
            json!({"registered_host": v3_host.id, "principal_version": v3_set.version})
        );

        // Verify stored objects, owners, witnesses, principal_set, and read_typed_closure!
        {
            let mut s = store.session().await.unwrap();
            let obs_row = s
                .object_row(&admin, "artifact", &v3_set.id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(obs_row.owner, v3_host.serving_principal.actor);
            let obs: PrincipalSetObservationV2 = serde_json::from_str(&obs_row.body).unwrap();
            assert_eq!(obs.schema_version, PRINCIPAL_SET_OBSERVATION_SCHEMA_V2);
            assert_eq!(obs.serving_uid, v3_host.serving_principal.uid);
            assert_eq!(obs.serving_pid, owner.service.observed.pid);
            assert_eq!(
                obs.serving_executable_digest,
                v3_host.serving_principal.code_digest
            );
            assert_eq!(obs.serving_workspace, v3_host.serving_principal.workspace);
            let obs_val: Value = serde_json::from_str(&obs_row.body).unwrap();
            // No Evaluator witness on V3 observation!
            assert!(
                require_content_witness(
                    &mut s,
                    &admin,
                    "artifact",
                    &v3_set.id,
                    &obs_val,
                    Role::Evaluator,
                )
                .await
                .is_err()
            );
            let loaded_set = principal_set(&mut s, &admin, &loaded_v3).await.unwrap();
            assert_eq!(loaded_set.id, v3_set.id);
            let closure =
                read_typed_closure(&mut s, &admin, &[("artifact".into(), v3_host.id.clone())])
                    .await
                    .unwrap();
            assert!(closure.nodes.iter().any(|n| n.id == v3_host.id));
            assert!(closure.nodes.iter().any(|n| n.id == v3_set.id));
        }

        // Idempotent replay with zero new writes.
        let after_first_audit = store.verify_audit(&admin).await.unwrap();
        let replay = OPERATOR_CREDENTIAL
            .scope(
                make_cap(),
                owner.execute(&admin, FormalOperatorCommand::Bootstrap),
            )
            .await
            .unwrap();
        assert_eq!(replay, out);
        assert_eq!(store.verify_audit(&admin).await.unwrap(), after_first_audit);

        // Replay must still enforce bootstrap_complete's own OPERATOR_CREDENTIAL
        // checks (since replay returns before attest_content/record_operator_action).
        for (label, mutate) in [
            (
                "replay_cap_role",
                (|c: &mut OperatorCredential| c.role = Role::Worker) as fn(&mut OperatorCredential),
            ),
            ("replay_cap_namespace", |c| {
                c.namespace = "other-namespace".into()
            }),
            ("replay_cap_actor", |c| c.actor = "other-admin".into()),
            ("replay_cap_host_digest", |c| {
                c.host_digest = hash(b"wrong-replay-host")
            }),
            ("replay_cap_principals", |c| {
                c.principals.version = c.principals.version.wrapping_add(1)
            }),
        ] {
            let mut cap = make_cap();
            mutate(&mut cap);
            assert!(
                matches!(
                    OPERATOR_CREDENTIAL
                        .scope(cap, owner.execute(&admin, FormalOperatorCommand::Bootstrap))
                        .await,
                    Err(Error::Forbidden)
                ),
                "V3 bootstrap replay must refuse {label}"
            );
        }
        assert_eq!(store.verify_audit(&admin).await.unwrap(), after_first_audit);

        // Idempotent replay after simulated restart (stored observation has an older serving_pid).
        {
            let restart_store = Store::open(&cwd.join("boot_v3_restart.sqlite3"))
                .await
                .unwrap();
            let serving_ctx = Context::new(
                &v3_host.namespace,
                &v3_host.serving_principal.actor,
                Role::Worker,
            )
            .unwrap();
            let older_pid = owner.service.observed.pid.wrapping_add(555).max(1);
            let old_obs = observation_v2_json(&v3_host, &v3_set, older_pid);
            let host_val = serde_json::to_value(&v3_host).unwrap();
            let host_action = PrincipalAction {
                id: principal_action_id("artifact", &v3_host.id, Role::Admin).unwrap(),
                schema_version: PRINCIPAL_ACTION_SCHEMA.into(),
                namespace: v3_host.namespace.clone(),
                host_registration_id: v3_host.id.clone(),
                host_digest: fingerprint(&loaded_v3).unwrap(),
                principal_set_digest: v3_set.binding_digest().unwrap(),
                role: Role::Admin,
                actor: v3_set.administrator.actor.clone(),
                uid: v3_set.administrator.uid,
                principal: v3_set.administrator.principal.clone(),
                credential_digest: v3_set.administrator.credential_digest.clone(),
                subject_kind: "artifact".into(),
                subject_id: v3_host.id.clone(),
                subject_content_digest: content_digest(&host_val).unwrap(),
                operation: "bootstrap".into(),
                authenticated_request_digest: cmd_digest.clone(),
                peer_uid: v3_set.administrator.uid,
                peer_gid: Some(100),
                peer_pid: Some(admin_pid),
                authority_pid: older_pid,
                authority_uid: v3_host.serving_principal.uid,
                authority_executable_digest: v3_host.serving_principal.code_digest.clone(),
            };
            let host_action_val = serde_json::to_value(&host_action).unwrap();
            let mut s = restart_store.session().await.unwrap();
            s.put(&admin, "artifact", &v3_host.id, admin.actor(), &host_val)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &v3_host.id, &host_val)
                .await
                .unwrap();
            s.put(
                &serving_ctx,
                "artifact",
                &v3_set.id,
                serving_ctx.actor(),
                &old_obs,
            )
            .await
            .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &v3_set.id, &old_obs)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving_ctx.actor(),
                "artifact",
                &v3_set.id,
                &old_obs,
            )
            .await;
            s.put(
                &serving_ctx,
                "artifact",
                &host_action.id,
                serving_ctx.actor(),
                &host_action_val,
            )
            .await
            .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving_ctx.actor(),
                "artifact",
                &host_action.id,
                &host_action_val,
            )
            .await;
            s.commit().await.unwrap();
            let audit_before_restart = restart_store.verify_audit(&admin).await.unwrap();
            let restart_owner = make_owner(
                PrincipalAuthorityService::new(loaded_v3.clone(), v3_set.clone()).unwrap(),
                restart_store.clone(),
                "lock-boot-v3-restart",
            );
            let restart_out = OPERATOR_CREDENTIAL
                .scope(
                    make_cap(),
                    restart_owner.execute(&admin, FormalOperatorCommand::Bootstrap),
                )
                .await
                .unwrap();
            assert_eq!(restart_out, out);
            assert_eq!(
                restart_store.verify_audit(&admin).await.unwrap(),
                audit_before_restart
            );
            restart_store.close().await;
        }

        // V3 Bootstrap replay refusal table: each case alters exactly one precondition
        // relative to a valid bootstrapped V3 store and asserts refusal with ZERO writes.
        for case in [
            "tampered_host_body",
            "missing_host_witness",
            "missing_set_serving_witness",
            "missing_set_admin_witness",
            "different_principal_set",
        ] {
            let case_store = Store::open(&cwd.join(format!("boot_v3_replay_{case}.sqlite3")))
                .await
                .unwrap();
            let serving_ctx = Context::new(
                &v3_host.namespace,
                &v3_host.serving_principal.actor,
                Role::Worker,
            )
            .unwrap();
            let older_pid = owner.service.observed.pid.wrapping_add(555).max(1);
            let mut host_val = serde_json::to_value(&v3_host).unwrap();
            if case == "tampered_host_body" {
                host_val["authorized_by"] = json!("tampered-admin");
            }
            let obs_val = if case == "different_principal_set" {
                let mut alt_set = v3_set.clone();
                alt_set.version = v3_set.version.wrapping_add(1);
                observation_v2_json(&v3_host, &alt_set, older_pid)
            } else {
                observation_v2_json(&v3_host, &v3_set, older_pid)
            };
            let host_action = PrincipalAction {
                id: principal_action_id("artifact", &v3_host.id, Role::Admin).unwrap(),
                schema_version: PRINCIPAL_ACTION_SCHEMA.into(),
                namespace: v3_host.namespace.clone(),
                host_registration_id: v3_host.id.clone(),
                host_digest: fingerprint(&loaded_v3).unwrap(),
                principal_set_digest: v3_set.binding_digest().unwrap(),
                role: Role::Admin,
                actor: v3_set.administrator.actor.clone(),
                uid: v3_set.administrator.uid,
                principal: v3_set.administrator.principal.clone(),
                credential_digest: v3_set.administrator.credential_digest.clone(),
                subject_kind: "artifact".into(),
                subject_id: v3_host.id.clone(),
                subject_content_digest: content_digest(&host_val).unwrap(),
                operation: "bootstrap".into(),
                authenticated_request_digest: cmd_digest.clone(),
                peer_uid: v3_set.administrator.uid,
                peer_gid: Some(100),
                peer_pid: Some(admin_pid),
                authority_pid: older_pid,
                authority_uid: v3_host.serving_principal.uid,
                authority_executable_digest: v3_host.serving_principal.code_digest.clone(),
            };
            let host_action_val = serde_json::to_value(&host_action).unwrap();
            {
                let mut s = case_store.session().await.unwrap();
                s.put(&admin, "artifact", &v3_host.id, admin.actor(), &host_val)
                    .await
                    .unwrap();
                if case != "missing_host_witness" {
                    write_content_witness(&mut s, &admin, "artifact", &v3_host.id, &host_val)
                        .await
                        .unwrap();
                }
                s.put(
                    &serving_ctx,
                    "artifact",
                    &v3_set.id,
                    serving_ctx.actor(),
                    &obs_val,
                )
                .await
                .unwrap();
                if case != "missing_set_admin_witness" {
                    write_content_witness(&mut s, &admin, "artifact", &v3_set.id, &obs_val)
                        .await
                        .unwrap();
                }
                if case != "missing_set_serving_witness" {
                    put_serving_audit(
                        &mut s,
                        &v3_host.namespace,
                        serving_ctx.actor(),
                        "artifact",
                        &v3_set.id,
                        &obs_val,
                    )
                    .await;
                }
                s.put(
                    &serving_ctx,
                    "artifact",
                    &host_action.id,
                    serving_ctx.actor(),
                    &host_action_val,
                )
                .await
                .unwrap();
                put_serving_audit(
                    &mut s,
                    &v3_host.namespace,
                    serving_ctx.actor(),
                    "artifact",
                    &host_action.id,
                    &host_action_val,
                )
                .await;
                s.commit().await.unwrap();
            }
            let audit_before = case_store.verify_audit(&admin).await.unwrap();
            let (host_body_before, obs_body_before) = {
                let mut s = case_store.session().await.unwrap();
                let h = s
                    .object_row(&admin, "artifact", &v3_host.id)
                    .await
                    .unwrap()
                    .unwrap()
                    .body;
                let o = s
                    .object_row(&admin, "artifact", &v3_set.id)
                    .await
                    .unwrap()
                    .unwrap()
                    .body;
                (h, o)
            };
            let case_owner = make_owner(
                PrincipalAuthorityService::new(loaded_v3.clone(), v3_set.clone()).unwrap(),
                case_store.clone(),
                &format!("lock-boot-v3-replay-{case}"),
            );
            let err = OPERATOR_CREDENTIAL
                .scope(
                    make_cap(),
                    case_owner.execute(&admin, FormalOperatorCommand::Bootstrap),
                )
                .await;
            if case == "tampered_host_body" {
                assert!(
                    matches!(err, Err(Error::Conflict(ref msg)) if msg == "immutable authority identity reused"),
                    "replay {case} must fail with immutable authority identity reused, got {err:?}"
                );
            } else {
                assert!(err.is_err(), "replay {case} must be refused, got {err:?}");
            }
            // Zero writes: audit count and stored bodies are completely unchanged.
            assert_eq!(
                case_store.verify_audit(&admin).await.unwrap(),
                audit_before,
                "replay {case} must write zero audit records"
            );
            {
                let mut s = case_store.session().await.unwrap();
                assert_eq!(
                    s.object_row(&admin, "artifact", &v3_host.id)
                        .await
                        .unwrap()
                        .unwrap()
                        .body,
                    host_body_before
                );
                assert_eq!(
                    s.object_row(&admin, "artifact", &v3_set.id)
                        .await
                        .unwrap()
                        .unwrap()
                        .body,
                    obs_body_before
                );
            }
            case_store.close().await;
        }

        store.close().await;
        println!("{DONE}");
    }

    /// Places 15 & 16 control: V2 bootstrap_complete writes v1 observation with
    /// Admin + Evaluator witnesses unchanged and passes read_typed_closure.
    #[tokio::test]
    async fn bootstrap_complete_v2_remains_unchanged() {
        const CHILD: &str = "RSIA_BOOTSTRAP_V2_CTRL_CHILD";
        const GRADER_KEY: &str = "RSIA_TEST_BOOT_V2_CTRL_KEY";
        const GRADER_SECRET: &str = "grader-boot-v2-ctrl-fixture-secret-32b!";
        const DONE: &str = "BOOTSTRAP-V2-CTRL-OK";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "formal_authority::serve_owned_ownership_tests::bootstrap_complete_v2_remains_unchanged",
                    "--nocapture",
                ])
                .current_dir(directory.path())
                .env(CHILD, "1")
                .env(GRADER_KEY, GRADER_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        use std::os::unix::fs::PermissionsExt;
        let (left, _right) = tokio::net::UnixStream::pair().unwrap();
        let self_peer = crate::executor::observe_kernel_peer(&left).unwrap();
        let cwd = std::env::current_dir().unwrap();
        let exe_digest = hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap());
        let (v2_host, v2_set) = valid_v2_host_and_set(
            self_peer.uid(),
            exe_digest,
            cwd.to_string_lossy().into_owned(),
            GRADER_KEY,
            GRADER_SECRET,
        );
        let loaded_v2: LoadedRegisteredFormalHost = v2_host.clone().into();
        let service = PrincipalAuthorityService::new(loaded_v2.clone(), v2_set.clone()).unwrap();
        let store = Store::open(&cwd.join("boot_v2.sqlite3")).await.unwrap();
        let lock_dir = cwd.join("lock-boot-v2");
        std::fs::create_dir(&lock_dir).unwrap();
        std::fs::set_permissions(&lock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let owner = OwnedPrincipalAuthority {
            service,
            store: store.clone(),
            _data_lock: crate::data_directory_lock::DataDirectoryLock::acquire(
                &lock_dir.join("db"),
            )
            .unwrap(),
        };
        let admin =
            Context::new(&v2_host.namespace, &v2_set.administrator.actor, Role::Admin).unwrap();
        let cap = OperatorCredential {
            namespace: v2_host.namespace.clone(),
            actor: admin.actor().into(),
            role: Role::Admin,
            host_digest: fingerprint(&loaded_v2).unwrap(),
            principals: v2_set.clone(),
            peer: crate::executor::ObservedPeerIdentity::for_test(
                v2_set.administrator.uid,
                100,
                Some(owner.service.observed.pid.wrapping_add(11)),
            ),
            authority: owner.service.observed.clone(),
            operation: "bootstrap".into(),
            request_digest: FormalOperatorCommand::Bootstrap
                .authentication_digest()
                .unwrap(),
            client_self_report: None,
        };
        let out = OPERATOR_CREDENTIAL
            .scope(cap, owner.execute(&admin, FormalOperatorCommand::Bootstrap))
            .await
            .unwrap();
        assert_eq!(
            out,
            json!({"registered_host": v2_host.id, "principal_version": v2_set.version})
        );
        let mut s = store.session().await.unwrap();
        let stored_obs: PrincipalSetObservation =
            s.need(&admin, "artifact", &v2_set.id).await.unwrap();
        assert_eq!(
            stored_obs.schema_version,
            "rsia.formal_principal_set_observation.v1"
        );
        assert_eq!(stored_obs.grader_uid, v2_host.grader_uid);
        read_typed_closure(&mut s, &admin, &[("artifact".into(), v2_host.id.clone())])
            .await
            .unwrap();
        s.commit().await.unwrap();
        store.close().await;
        println!("{DONE}");
    }

    /// Place 19: comprehensive forged-witness and cross-version refusal matrix in
    /// read_typed_closure (V3 host, v2 observation, V3 regular & control PrincipalAction,
    /// v1 observation pointing at V3 host, V1 action with formal.serving-only witness).
    #[tokio::test]
    async fn read_typed_closure_place19_forged_and_cross_version_matrix() {
        let (v3_host, v3_set) = valid_v3_host_and_set(
            3400,
            hash(b"v3-p19-serving-bin"),
            "/srv/v3-p19-serving".into(),
            "RSIA_TEST_P19_KEY",
            "serving-p19-fixture-secret-32-bytes!",
        );
        let (v2_host, v2_set) = valid_v2_host_and_set(
            3500,
            hash(b"v2-p19-grader-bin"),
            "/srv/v2-p19-grader".into(),
            "RSIA_TEST_P19_V2_KEY",
            "grader-p19-fixture-secret-32-bytes!!",
        );
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("p19.sqlite3")).await.unwrap();
        let admin =
            Context::new(&v3_host.namespace, &v3_set.administrator.actor, Role::Admin).unwrap();
        let grader =
            Context::new(&v3_host.namespace, &v3_set.grader.actor, Role::Evaluator).unwrap();
        let serving = Context::new(
            &v3_host.namespace,
            &v3_host.serving_principal.actor,
            Role::Worker,
        )
        .unwrap();

        let host_val = serde_json::to_value(&v3_host).unwrap();
        let obs_val = observation_v2_json(&v3_host, &v3_set, 88);
        let make_action = |schema: &str, subj_id: &str, op: &str, role: Role| PrincipalAction {
            id: if schema == CONTROL_PRINCIPAL_ACTION_SCHEMA {
                control_principal_action_id("artifact", subj_id).unwrap()
            } else {
                principal_action_id("artifact", subj_id, role).unwrap()
            },
            schema_version: schema.into(),
            namespace: v3_host.namespace.clone(),
            host_registration_id: v3_host.id.clone(),
            host_digest: fingerprint(&v3_host).unwrap(),
            principal_set_digest: v3_set.binding_digest().unwrap(),
            role,
            actor: if role == Role::Evaluator {
                v3_set.grader.actor.clone()
            } else {
                v3_set.administrator.actor.clone()
            },
            uid: if role == Role::Evaluator {
                v3_set.grader.uid
            } else {
                v3_set.administrator.uid
            },
            principal: if role == Role::Evaluator {
                v3_set.grader.principal.clone()
            } else {
                v3_set.administrator.principal.clone()
            },
            credential_digest: if role == Role::Evaluator {
                v3_set.grader.credential_digest.clone()
            } else {
                v3_set.administrator.credential_digest.clone()
            },
            subject_kind: "artifact".into(),
            subject_id: subj_id.into(),
            subject_content_digest: hash(b"subject-body"),
            operation: op.into(),
            authenticated_request_digest: hash(b"req-body"),
            peer_uid: if role == Role::Evaluator {
                v3_set.grader.uid
            } else {
                v3_set.administrator.uid
            },
            peer_gid: Some(10),
            peer_pid: Some(11),
            authority_pid: 88,
            authority_uid: v3_host.serving_principal.uid,
            authority_executable_digest: v3_host.serving_principal.code_digest.clone(),
        };

        // 1) Action pointing to missing formal-host-v3-* host -> REFUSED even with Evaluator + formal.serving!
        {
            let action = make_action(
                PRINCIPAL_ACTION_SCHEMA,
                "missing-host-subj",
                "register_provider",
                Role::Admin,
            );
            let val = serde_json::to_value(&action).unwrap();
            let mut s = store.session().await.unwrap();
            s.put(&serving, "artifact", &action.id, serving.actor(), &val)
                .await
                .unwrap();
            write_content_witness(&mut s, &grader, "artifact", &action.id, &val)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &action.id,
                &val,
            )
            .await;
            assert!(
                read_typed_closure(&mut s, &admin, &[("artifact".into(), action.id.clone())])
                    .await
                    .is_err()
            );
        }

        // 2) V2 observation pointing to missing V3 host -> REFUSED.
        {
            let mut s = store.session().await.unwrap();
            s.put(&serving, "artifact", &v3_set.id, serving.actor(), &obs_val)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &v3_set.id, &obs_val)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &v3_set.id,
                &obs_val,
            )
            .await;
            assert!(
                read_typed_closure(&mut s, &admin, &[("artifact".into(), v3_set.id.clone())])
                    .await
                    .is_err()
            );
        }

        // 3) V3 host stored WITHOUT Admin witness -> both action and v2 observation REFUSED.
        {
            let action = make_action(
                PRINCIPAL_ACTION_SCHEMA,
                "unattested-host-subj",
                "register_provider",
                Role::Admin,
            );
            let action_val = serde_json::to_value(&action).unwrap();
            let mut s = store.session().await.unwrap();
            s.put(&admin, "artifact", &v3_host.id, admin.actor(), &host_val)
                .await
                .unwrap();
            s.put(&serving, "artifact", &v3_set.id, serving.actor(), &obs_val)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &v3_set.id, &obs_val)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &v3_set.id,
                &obs_val,
            )
            .await;
            s.put(
                &serving,
                "artifact",
                &action.id,
                serving.actor(),
                &action_val,
            )
            .await
            .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &action.id,
                &action_val,
            )
            .await;
            assert!(
                read_typed_closure(&mut s, &admin, &[("artifact".into(), v3_set.id.clone())])
                    .await
                    .is_err()
            );
            assert!(
                read_typed_closure(&mut s, &admin, &[("artifact".into(), action.id.clone())])
                    .await
                    .is_err()
            );
        }

        // Seed properly Admin-witnessed V3 host + V2 host for subsequent tests.
        {
            let mut s = store.session().await.unwrap();
            s.put(&admin, "artifact", &v3_host.id, admin.actor(), &host_val)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &v3_host.id, &host_val)
                .await
                .unwrap();
            let v2_val = serde_json::to_value(&v2_host).unwrap();
            s.put(&admin, "artifact", &v2_host.id, admin.actor(), &v2_val)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &v2_host.id, &v2_val)
                .await
                .unwrap();
            s.commit().await.unwrap();
        }

        // 4) V2 observation missing Admin witness -> REFUSED.
        {
            let mut s = store.session().await.unwrap();
            s.put(&serving, "artifact", &v3_set.id, serving.actor(), &obs_val)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &v3_set.id,
                &obs_val,
            )
            .await;
            assert!(
                read_typed_closure(&mut s, &admin, &[("artifact".into(), v3_set.id.clone())])
                    .await
                    .is_err()
            );
        }

        // 5) V2 observation with tampered serving_uid / serving_executable_digest /
        //    serving_workspace / host_digest / namespace / serving_pid=0 / invalid shape /
        //    invalid principals (validate_serving_host) -> REFUSED.
        for (label, mutate) in [
            (
                "wrong_serving_uid",
                Box::new(|v: &mut Value| v["serving_uid"] = json!(9999)) as Box<dyn Fn(&mut Value)>,
            ),
            (
                "wrong_serving_code",
                Box::new(|v: &mut Value| v["serving_executable_digest"] = json!(hash(b"wrong"))),
            ),
            (
                "wrong_serving_workspace",
                Box::new(|v: &mut Value| v["serving_workspace"] = json!("/srv/wrong-workspace")),
            ),
            (
                "wrong_host_digest",
                Box::new(|v: &mut Value| v["host_digest"] = json!(hash(b"wrong-host"))),
            ),
            (
                "wrong_namespace",
                Box::new(|v: &mut Value| v["namespace"] = json!("other-namespace")),
            ),
            (
                "zero_serving_pid",
                Box::new(|v: &mut Value| v["serving_pid"] = json!(0)),
            ),
            (
                "bad_shape_host_digest",
                Box::new(|v: &mut Value| v["host_digest"] = json!("not-a-digest")),
            ),
            (
                "bad_principals_validate_serving_host",
                Box::new(|v: &mut Value| {
                    v["principals"]["worker"]["uid"] = json!(v3_host.serving_principal.uid + 99)
                }),
            ),
        ] {
            let mut bad = obs_val.clone();
            mutate(&mut bad);
            let case_store = Store::open(&dir.path().join(format!("p19_5_{label}.sqlite3")))
                .await
                .unwrap();
            let mut s = case_store.session().await.unwrap();
            s.put(&admin, "artifact", &v3_host.id, admin.actor(), &host_val)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &v3_host.id, &host_val)
                .await
                .unwrap();
            s.put(&serving, "artifact", &v3_set.id, serving.actor(), &bad)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &v3_set.id, &bad)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &v3_set.id,
                &bad,
            )
            .await;
            assert!(
                read_typed_closure(&mut s, &admin, &[("artifact".into(), v3_set.id.clone())])
                    .await
                    .is_err(),
                "must refuse v2 obs {label}"
            );
            s.commit().await.unwrap();
            case_store.close().await;
        }

        // 5b) V2 observation id checks:
        // - stored key != observation.id is enforced first by SQLite CHECK(json_extract(body,'$.id') = id)
        //   and second by supported_node_schema ("typed object id alias"); line-level observation.id != id
        //   in read_typed_closure is retained as a third layer of defense.
        // - stored key == observation.id != format!("formal-principals-{}", serving_host.id)
        //   (with valid observation.principals.id so only the outer id check fires)
        {
            let alias_key = "formal-principals-alias-key";
            assert!(matches!(
                supported_node_schema("artifact", alias_key, &obs_val),
                Err(Error::Conflict(msg)) if msg == "typed object id alias"
            ));

            let store_5b = Store::open(&dir.path().join("p19_5b.sqlite3"))
                .await
                .unwrap();
            {
                let mut s = store_5b.session().await.unwrap();
                s.put(&admin, "artifact", &v3_host.id, admin.actor(), &host_val)
                    .await
                    .unwrap();
                write_content_witness(&mut s, &admin, "artifact", &v3_host.id, &host_val)
                    .await
                    .unwrap();
                s.commit().await.unwrap();
            }
            let mut s = store_5b.session().await.unwrap();
            // Confirm storage itself enforces CHECK(json_extract(body,'$.id') = id).
            assert!(
                s.put(&serving, "artifact", alias_key, serving.actor(), &obs_val)
                    .await
                    .is_err()
            );

            let wrong_outer_id = "formal-principals-wrong-outer-id";
            let mut wrong_outer = obs_val.clone();
            wrong_outer["id"] = json!(wrong_outer_id);
            s.put(
                &serving,
                "artifact",
                wrong_outer_id,
                serving.actor(),
                &wrong_outer,
            )
            .await
            .unwrap();
            write_content_witness(&mut s, &admin, "artifact", wrong_outer_id, &wrong_outer)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                wrong_outer_id,
                &wrong_outer,
            )
            .await;
            assert!(matches!(
                read_typed_closure(
                    &mut s,
                    &admin,
                    &[("artifact".into(), wrong_outer_id.into())]
                )
                .await,
                Err(Error::Forbidden)
            ));
            s.commit().await.unwrap();
            store_5b.close().await;
        }

        // 5c) serving_host.validate(ctx) on BOTH v2 observation and V3 PrincipalAction:
        // store a valid V3 host whose body declares namespace="other-ns" inside admin's
        // namespace so validate(ctx) is the exact guard rejecting both nodes.
        {
            let store_5c = Store::open(&dir.path().join("p19_5c.sqlite3"))
                .await
                .unwrap();
            let mut other_ns_host = v3_host.clone();
            other_ns_host.namespace = "other-ns".into();
            let mut other_ns_set = v3_set.clone();
            other_ns_set.namespace = "other-ns".into();
            other_ns_host.credential_binding_digest =
                other_ns_set.credential_binding_digest_v2().unwrap();
            other_ns_host.id = other_ns_host.recompute_id().unwrap();
            other_ns_set.host_registration_id = other_ns_host.id.clone();
            other_ns_set.id = format!("formal-principals-{}", other_ns_host.id);
            other_ns_set.validate_serving_host(&other_ns_host).unwrap();
            let other_ns_host_val = serde_json::to_value(&other_ns_host).unwrap();
            let mut other_ns_obs = observation_v2_json(&other_ns_host, &other_ns_set, 88);
            // Set outer observation.namespace to admin's namespace so only serving_host.validate(ctx) rejects.
            other_ns_obs["namespace"] = json!(v3_host.namespace);

            let mut other_ns_action = make_action(
                PRINCIPAL_ACTION_SCHEMA,
                "other-ns-host-subj",
                "register_provider",
                Role::Admin,
            );
            other_ns_action.host_registration_id = other_ns_host.id.clone();
            other_ns_action.host_digest = fingerprint(&other_ns_host).unwrap();
            other_ns_action.principal_set_digest = other_ns_set.binding_digest().unwrap();
            let other_ns_action_val = serde_json::to_value(&other_ns_action).unwrap();

            let mut s = store_5c.session().await.unwrap();
            s.put(
                &admin,
                "artifact",
                &other_ns_host.id,
                admin.actor(),
                &other_ns_host_val,
            )
            .await
            .unwrap();
            write_content_witness(
                &mut s,
                &admin,
                "artifact",
                &other_ns_host.id,
                &other_ns_host_val,
            )
            .await
            .unwrap();
            s.put(
                &serving,
                "artifact",
                &other_ns_set.id,
                serving.actor(),
                &other_ns_obs,
            )
            .await
            .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &other_ns_set.id, &other_ns_obs)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &other_ns_set.id,
                &other_ns_obs,
            )
            .await;
            s.put(
                &serving,
                "artifact",
                &other_ns_action.id,
                serving.actor(),
                &other_ns_action_val,
            )
            .await
            .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &other_ns_action.id,
                &other_ns_action_val,
            )
            .await;

            assert!(matches!(
                read_typed_closure(
                    &mut s,
                    &admin,
                    &[("artifact".into(), other_ns_set.id.clone())]
                )
                .await,
                Err(Error::Conflict(msg)) if msg == "host registration scope mismatch"
            ));
            assert!(matches!(
                read_typed_closure(
                    &mut s,
                    &admin,
                    &[("artifact".into(), other_ns_action.id.clone())]
                )
                .await,
                Err(Error::Conflict(msg)) if msg == "host registration scope mismatch"
            ));
            s.commit().await.unwrap();
            store_5c.close().await;
        }

        // 6) V3 PrincipalAction with tampered authority_uid / authority_executable_digest / host_digest / authority_pid=0 -> REFUSED.
        for (label, mutate) in [
            (
                "grader_uid",
                Box::new(|a: &mut PrincipalAction| a.authority_uid = v3_host.grader_uid)
                    as Box<dyn Fn(&mut PrincipalAction)>,
            ),
            (
                "grader_code",
                Box::new(|a: &mut PrincipalAction| {
                    a.authority_executable_digest = v3_host.grader_code_digest.clone()
                }),
            ),
            (
                "wrong_host_digest",
                Box::new(|a: &mut PrincipalAction| a.host_digest = hash(b"other-host")),
            ),
            (
                "zero_pid",
                Box::new(|a: &mut PrincipalAction| a.authority_pid = 0),
            ),
        ] {
            let mut action = make_action(
                PRINCIPAL_ACTION_SCHEMA,
                label,
                "register_provider",
                Role::Admin,
            );
            mutate(&mut action);
            let val = serde_json::to_value(&action).unwrap();
            let mut s = store.session().await.unwrap();
            s.put(&serving, "artifact", &action.id, serving.actor(), &val)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &action.id,
                &val,
            )
            .await;
            assert!(
                read_typed_closure(&mut s, &admin, &[("artifact".into(), action.id.clone())])
                    .await
                    .is_err(),
                "must refuse V3 action {label}"
            );
        }

        // 7) V1 observation pointing to V3 host -> REFUSED even with Admin + Evaluator witnesses!
        {
            let v1_for_v3 = PrincipalSetObservation {
                id: v3_set.id.clone(),
                schema_version: "rsia.formal_principal_set_observation.v1".into(),
                namespace: v3_host.namespace.clone(),
                host_digest: fingerprint(&v3_host).unwrap(),
                principals: v3_set.clone(),
                grader_pid: 88,
                grader_uid: v3_host.grader_uid,
                grader_executable_digest: v3_host.grader_code_digest.clone(),
                grader_workspace: v3_host.grader_workspace.clone(),
            };
            let mut s = store.session().await.unwrap();
            s.put(&admin, "artifact", &v1_for_v3.id, admin.actor(), &v1_for_v3)
                .await
                .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &v1_for_v3.id, &v1_for_v3)
                .await
                .unwrap();
            write_content_witness(&mut s, &grader, "artifact", &v1_for_v3.id, &v1_for_v3)
                .await
                .unwrap();
            assert!(
                read_typed_closure(&mut s, &admin, &[("artifact".into(), v1_for_v3.id.clone())])
                    .await
                    .is_err()
            );
        }

        // 7b) V1 observation impersonating V3: isolate BOTH predicates independently:
        // - prefix predicate only: formal-host-v3-* host_registration_id absent from store
        // - body predicate only: non-formal-host-v3-* id whose stored body has HOST_SCHEMA_V3
        {
            let store_7b = Store::open(&dir.path().join("p19_7b.sqlite3"))
                .await
                .unwrap();
            let mut prefix_only_set = v3_set.clone();
            prefix_only_set.host_registration_id = "formal-host-v3-absent-from-store".into();
            prefix_only_set.id = "formal-principals-prefix-only-v1".into();
            let v1_prefix_only = PrincipalSetObservation {
                id: prefix_only_set.id.clone(),
                schema_version: "rsia.formal_principal_set_observation.v1".into(),
                namespace: v3_host.namespace.clone(),
                host_digest: fingerprint(&v3_host).unwrap(),
                principals: prefix_only_set,
                grader_pid: 88,
                grader_uid: v3_host.grader_uid,
                grader_executable_digest: v3_host.grader_code_digest.clone(),
                grader_workspace: v3_host.grader_workspace.clone(),
            };
            let mut s = store_7b.session().await.unwrap();
            s.put(
                &admin,
                "artifact",
                &v1_prefix_only.id,
                admin.actor(),
                &v1_prefix_only,
            )
            .await
            .unwrap();
            write_content_witness(
                &mut s,
                &admin,
                "artifact",
                &v1_prefix_only.id,
                &v1_prefix_only,
            )
            .await
            .unwrap();
            write_content_witness(
                &mut s,
                &grader,
                "artifact",
                &v1_prefix_only.id,
                &v1_prefix_only,
            )
            .await
            .unwrap();
            assert!(matches!(
                read_typed_closure(
                    &mut s,
                    &admin,
                    &[("artifact".into(), v1_prefix_only.id.clone())]
                )
                .await,
                Err(Error::Forbidden)
            ));

            let body_only_host_id = "legacy-host-key-holding-v3-schema";
            let mut body_only_host = host_val.clone();
            body_only_host["id"] = json!(body_only_host_id);
            let mut body_only_set = v3_set.clone();
            body_only_set.host_registration_id = body_only_host_id.into();
            body_only_set.id = "formal-principals-body-only-v1".into();
            let v1_body_only = PrincipalSetObservation {
                id: body_only_set.id.clone(),
                schema_version: "rsia.formal_principal_set_observation.v1".into(),
                namespace: v3_host.namespace.clone(),
                host_digest: fingerprint(&body_only_host).unwrap(),
                principals: body_only_set,
                grader_pid: 88,
                grader_uid: v3_host.grader_uid,
                grader_executable_digest: v3_host.grader_code_digest.clone(),
                grader_workspace: v3_host.grader_workspace.clone(),
            };
            s.put(
                &admin,
                "artifact",
                body_only_host_id,
                admin.actor(),
                &body_only_host,
            )
            .await
            .unwrap();
            s.put(
                &admin,
                "artifact",
                &v1_body_only.id,
                admin.actor(),
                &v1_body_only,
            )
            .await
            .unwrap();
            write_content_witness(&mut s, &admin, "artifact", &v1_body_only.id, &v1_body_only)
                .await
                .unwrap();
            write_content_witness(&mut s, &grader, "artifact", &v1_body_only.id, &v1_body_only)
                .await
                .unwrap();
            assert!(matches!(
                read_typed_closure(
                    &mut s,
                    &admin,
                    &[("artifact".into(), v1_body_only.id.clone())]
                )
                .await,
                Err(Error::Forbidden)
            ));
            s.commit().await.unwrap();
            store_7b.close().await;
        }

        // 8) V2 PrincipalAction with formal.serving-only witness (no Evaluator witness) -> REFUSED!
        {
            let v2_action = PrincipalAction {
                id: principal_action_id("artifact", "v2-subj", Role::Admin).unwrap(),
                schema_version: PRINCIPAL_ACTION_SCHEMA.into(),
                namespace: v2_host.namespace.clone(),
                host_registration_id: v2_host.id.clone(),
                host_digest: fingerprint(&v2_host).unwrap(),
                principal_set_digest: v2_set.binding_digest().unwrap(),
                role: Role::Admin,
                actor: v2_set.administrator.actor.clone(),
                uid: v2_set.administrator.uid,
                principal: v2_set.administrator.principal.clone(),
                credential_digest: v2_set.administrator.credential_digest.clone(),
                subject_kind: "artifact".into(),
                subject_id: "v2-subj".into(),
                subject_content_digest: hash(b"v2-subj"),
                operation: "register_provider".into(),
                authenticated_request_digest: hash(b"v2-req"),
                peer_uid: v2_set.administrator.uid,
                peer_gid: Some(10),
                peer_pid: Some(11),
                authority_pid: 88,
                authority_uid: v2_host.grader_uid,
                authority_executable_digest: v2_host.grader_code_digest.clone(),
            };
            let val = serde_json::to_value(&v2_action).unwrap();
            let mut s = store.session().await.unwrap();
            s.put(&serving, "artifact", &v2_action.id, serving.actor(), &val)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v2_host.namespace,
                serving.actor(),
                "artifact",
                &v2_action.id,
                &val,
            )
            .await;
            assert!(
                read_typed_closure(&mut s, &admin, &[("artifact".into(), v2_action.id.clone())])
                    .await
                    .is_err()
            );
        }

        // 9) Genuine V3 control PrincipalAction -> ACCEPTED; Evaluator-only -> REFUSED.
        {
            let ctrl_action = make_action(
                CONTROL_PRINCIPAL_ACTION_SCHEMA,
                "ctrl-subj-1",
                "register_control",
                Role::Evaluator,
            );
            let val = serde_json::to_value(&ctrl_action).unwrap();
            {
                let mut s = store.session().await.unwrap();
                s.put(&serving, "artifact", &ctrl_action.id, serving.actor(), &val)
                    .await
                    .unwrap();
                write_content_witness(&mut s, &grader, "artifact", &ctrl_action.id, &val)
                    .await
                    .unwrap();
                assert!(
                    read_typed_closure(
                        &mut s,
                        &admin,
                        &[("artifact".into(), ctrl_action.id.clone())]
                    )
                    .await
                    .is_err()
                );
            }
            {
                let mut s = store.session().await.unwrap();
                s.put(&serving, "artifact", &ctrl_action.id, serving.actor(), &val)
                    .await
                    .unwrap();
                put_serving_audit(
                    &mut s,
                    &v3_host.namespace,
                    serving.actor(),
                    "artifact",
                    &ctrl_action.id,
                    &val,
                )
                .await;
                read_typed_closure(
                    &mut s,
                    &admin,
                    &[("artifact".into(), ctrl_action.id.clone())],
                )
                .await
                .unwrap();
            }
        }

        // 10) Post-restart V3 PrincipalAction with a different non-zero authority_pid -> ACCEPTED;
        //     authority_pid == 0 -> REFUSED.
        {
            let mut restarted = make_action(
                PRINCIPAL_ACTION_SCHEMA,
                "restarted-subj-1",
                "freeze_profile",
                Role::Admin,
            );
            restarted.authority_pid = std::process::id().wrapping_add(777).max(1);
            let val = serde_json::to_value(&restarted).unwrap();
            let mut s = store.session().await.unwrap();
            s.put(&serving, "artifact", &restarted.id, serving.actor(), &val)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &restarted.id,
                &val,
            )
            .await;
            read_typed_closure(&mut s, &admin, &[("artifact".into(), restarted.id.clone())])
                .await
                .unwrap();
        }
        {
            let mut zero_pid = make_action(
                PRINCIPAL_ACTION_SCHEMA,
                "zero-pid-subj-1",
                "freeze_profile",
                Role::Admin,
            );
            zero_pid.authority_pid = 0;
            let val = serde_json::to_value(&zero_pid).unwrap();
            let mut s = store.session().await.unwrap();
            s.put(&serving, "artifact", &zero_pid.id, serving.actor(), &val)
                .await
                .unwrap();
            put_serving_audit(
                &mut s,
                &v3_host.namespace,
                serving.actor(),
                "artifact",
                &zero_pid.id,
                &val,
            )
            .await;
            assert!(
                read_typed_closure(&mut s, &admin, &[("artifact".into(), zero_pid.id.clone())],)
                    .await
                    .is_err()
            );
        }

        // 11) Exact derived-ids.json fixed vector for principal_action_id.
        assert_eq!(
            principal_action_id(
                "artifact",
                "cand_0123456789abcdef0123456789abcdef",
                Role::Worker,
            )
            .unwrap(),
            "principal-action-6ef87c7d088d6b1bab59541ec5f09676c3a436cebba51c69b48973d0c05dea19"
        );

        store.close().await;
    }
}

#[cfg(test)]
mod formal_socket_transport_status_tests {
    use super::serving_witness_observation_tests::{valid_v2_host_and_set, valid_v3_host_and_set};
    use super::*;
    use serde_json::json;

    fn cases_json() -> Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance-vectors/formal-socket/cases.json");
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn schema_cases(cases: &Value, section: &str, schema: &str) -> Vec<(String, Value)> {
        cases[section]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
            .filter(|(_, item)| item["schema"].as_str() == Some(schema))
            .map(|(idx, item)| {
                let id = item
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("{schema}#{idx}"));
                (id, item["instance"].clone())
            })
            .collect()
    }

    /// Consumes every packaged conformance vector for refusal.wire, refusal.client,
    /// refusal.bare, complete-envelope, operator-envelope, status.request,
    /// status.response, and all 8 remaining new command request schemas.
    #[test]
    fn conformance_vectors_for_transport_refusals_status_and_new_commands() {
        let cases = cases_json();

        // 1) refusal.wire: 27 valid, 22 invalid.
        let valid_wire = schema_cases(&cases, "valid", "refusal.wire");
        assert_eq!(valid_wire.len(), 27);
        for (id, inst) in &valid_wire {
            let raw = serde_json::to_vec(inst).unwrap();
            let decoded = decode_formal_operator_response_typed(&raw);
            assert!(
                matches!(
                    decoded,
                    Err(DecodedOperatorError::ClockRegressed
                        | DecodedOperatorError::Capacity(_)
                        | DecodedOperatorError::Coded(_))
                ),
                "refusal.wire valid vector {id} failed: {decoded:?}"
            );
            if let Err(DecodedOperatorError::Coded(refusal)) = decoded {
                let re_encoded =
                    operator_outcome_response(&OperatorOutcome::Coded(refusal)).unwrap();
                assert_eq!(&re_encoded, inst, "round-trip mismatch for {id}");
                let client_val = refusal.to_client_refusal();
                let parsed_client: ClientOperatorRefusal =
                    serde_json::from_value(client_val).unwrap();
                assert_eq!(parsed_client.status, OperatorRefusalStatus::Refused);
            }
        }
        let invalid_wire = schema_cases(&cases, "invalid", "refusal.wire");
        assert_eq!(invalid_wire.len(), 22);
        for (id, inst) in &invalid_wire {
            let raw = serde_json::to_vec(inst).unwrap();
            let decoded = decode_formal_operator_response_typed(&raw);
            assert!(
                matches!(
                    decoded,
                    Err(DecodedOperatorError::Malformed | DecodedOperatorError::BareRefused)
                ),
                "refusal.wire invalid vector {id} was accepted as coded refusal: {decoded:?}"
            );
        }

        // 2) refusal.client: 13 valid, 18 invalid + client-only formal_authority_unavailable.
        let valid_client = schema_cases(&cases, "valid", "refusal.client");
        assert_eq!(valid_client.len(), 13);
        for (id, inst) in &valid_client {
            let parsed: ClientOperatorRefusal = serde_json::from_value(inst.clone())
                .unwrap_or_else(|e| panic!("valid refusal.client {id} rejected: {e}"));
            assert_eq!(serde_json::to_value(&parsed).unwrap(), *inst);
        }
        let unavail = client_authority_unavailable_refusal();
        let parsed_unavail: ClientOperatorRefusal =
            serde_json::from_value(unavail.clone()).unwrap();
        assert_eq!(
            serde_json::to_value(&parsed_unavail).unwrap(),
            json!({"status":"refused","reason":"conflict","details":{"error_code":"formal_authority_unavailable"}})
        );
        let invalid_client = schema_cases(&cases, "invalid", "refusal.client");
        assert_eq!(invalid_client.len(), 18);
        for (id, inst) in &invalid_client {
            assert!(
                serde_json::from_value::<ClientOperatorRefusal>(inst.clone()).is_err(),
                "invalid refusal.client {id} was accepted"
            );
        }

        // 3) refusal.bare: 1 valid, 4 invalid.
        let valid_bare = schema_cases(&cases, "valid", "refusal.bare");
        assert_eq!(valid_bare.len(), 1);
        for (id, inst) in &valid_bare {
            let raw = serde_json::to_vec(inst).unwrap();
            assert_eq!(
                decode_formal_operator_response_typed(&raw),
                Err(DecodedOperatorError::BareRefused),
                "valid refusal.bare {id} failed"
            );
        }
        let invalid_bare = schema_cases(&cases, "invalid", "refusal.bare");
        assert_eq!(invalid_bare.len(), 4);
        for (id, inst) in &invalid_bare {
            assert!(
                serde_json::from_value::<BareOperatorRefusal>(inst.clone()).is_err(),
                "invalid refusal.bare {id} was accepted"
            );
        }

        // 4) complete-envelope: 4 valid, 8 invalid.
        let valid_complete = schema_cases(&cases, "valid", "complete-envelope");
        assert_eq!(valid_complete.len(), 4);
        for (id, inst) in &valid_complete {
            let raw = serde_json::to_vec(inst).unwrap();
            let decoded = decode_formal_operator_response_typed(&raw)
                .unwrap_or_else(|e| panic!("valid complete-envelope {id} failed: {e:?}"));
            assert_eq!(&decoded, inst);
        }
        let invalid_complete = schema_cases(&cases, "invalid", "complete-envelope");
        assert_eq!(invalid_complete.len(), 8);
        for (id, inst) in &invalid_complete {
            let raw = serde_json::to_vec(inst).unwrap();
            assert!(
                decode_formal_operator_response_typed(&raw).is_err(),
                "invalid complete-envelope {id} was accepted"
            );
        }

        // 5) operator-envelope: 1 valid, 9 invalid.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct EnvelopeShape {
            credential: String,
            command: serde_json::Map<String, Value>,
        }
        let check_envelope_shape = |v: &Value| -> bool {
            let Ok(env) = serde_json::from_value::<EnvelopeShape>(v.clone()) else {
                return false;
            };
            (32..=4096).contains(&env.credential.len()) && env.command.contains_key("operation")
        };
        let valid_env = schema_cases(&cases, "valid", "operator-envelope");
        assert_eq!(valid_env.len(), 1);
        assert!(check_envelope_shape(&valid_env[0].1));
        let invalid_env = schema_cases(&cases, "invalid", "operator-envelope");
        assert_eq!(invalid_env.len(), 9);
        for (id, inst) in &invalid_env {
            assert!(
                !check_envelope_shape(inst),
                "invalid operator-envelope {id} was accepted"
            );
        }

        // 6) status.response: 3 valid, 46 invalid.
        let valid_status_resp = schema_cases(&cases, "valid", "status.response");
        assert_eq!(valid_status_resp.len(), 3);
        for (id, inst) in &valid_status_resp {
            let parsed: StatusResponse = serde_json::from_value(inst.clone())
                .unwrap_or_else(|e| panic!("valid status.response {id} rejected: {e}"));
            parsed.validate_shape().unwrap();
            assert_eq!(serde_json::to_value(&parsed).unwrap(), *inst);
        }
        let invalid_status_resp = schema_cases(&cases, "invalid", "status.response");
        assert_eq!(invalid_status_resp.len(), 46);
        for (id, inst) in &invalid_status_resp {
            let accepted = serde_json::from_value::<StatusResponse>(inst.clone())
                .is_ok_and(|r| r.validate_shape().is_ok());
            assert!(!accepted, "invalid status.response {id} was accepted");
        }

        // 7) All 9 new command request schemas (valid & invalid vectors).
        for (schema, expected_valid, expected_invalid) in [
            ("status.request", 2usize, 6usize),
            ("prepare-execution.request", 1, 39),
            ("commit-execution.request", 2, 35),
            ("prepare-grade.request", 1, 14),
            ("commit-grade.request", 1, 32),
            ("seal-budget.request", 1, 15),
            ("capture-cost.request", 1, 21),
            ("record-cost.request", 1, 24),
            ("finalize.request", 1, 9),
        ] {
            let valids = schema_cases(&cases, "valid", schema);
            assert_eq!(valids.len(), expected_valid, "valid count for {schema}");
            for (id, inst) in &valids {
                let raw = serde_json::to_vec(inst).unwrap();
                let cmd: FormalOperatorCommand =
                    strict_raw_object(&raw, MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES)
                        .unwrap_or_else(|e| panic!("valid {schema} {id} rejected: {e:?}"));
                cmd.validate_request().unwrap_or_else(|e| {
                    panic!("valid {schema} {id} failed validate_request: {e:?}")
                });
                assert_eq!(
                    serde_json::to_value(&cmd).unwrap(),
                    *inst,
                    "round-trip {schema} {id}"
                );
            }
            let invalids = schema_cases(&cases, "invalid", schema);
            assert_eq!(
                invalids.len(),
                expected_invalid,
                "invalid count for {schema}"
            );
            for (id, inst) in &invalids {
                let raw = serde_json::to_vec(inst).unwrap();
                let accepted = strict_raw_object::<FormalOperatorCommand>(
                    &raw,
                    MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES,
                )
                .is_ok_and(|cmd| cmd.validate_request().is_ok());
                assert!(!accepted, "invalid {schema} {id} was accepted");
            }
        }

        // Duplicate key inside new command objects must still be refused.
        for dup in [
            br#"{"operation":"status","ticket_id":null,"ticket_id":null,"pointer_profile_id":null}"#.as_slice(),
            br#"{"operation":"finalize","ticket_id":"t1","ticket_id":"t1"}"#,
            br#"{"operation":"commit_execution","ticket_id":"t1","target_id":"x1","side":"candidate","dispatch_id":"d1","latency_micros":1,"client_code_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","client_workspace":"/w","outcome":{"kind":"failed","extra":1}}"#,
        ] {
            assert!(
                strict_raw_object::<FormalOperatorCommand>(dup, MAX_DEFAULT_REQUEST_FRAME_BYTES)
                    .is_err()
            );
        }
    }

    #[test]
    fn command_role_sets_frame_limits_and_peer_auth_precedence() {
        let (_, set) = valid_v3_host_and_set(
            4100,
            hash(b"bin"),
            "/srv/serving".into(),
            "SERVING_KEY",
            "serving-secret-32-bytes-minimum-len!",
        );
        let digest_a = hash(b"code-a");
        let commands_and_roles: Vec<(FormalOperatorCommand, &[Role], usize)> = vec![
            (
                FormalOperatorCommand::PrepareExecution {
                    ticket_id: "t1".into(),
                    target_id: "g1".into(),
                    side: crate::streaming_evaluator::ExecutionSide::Candidate,
                    mandatory_context: "ctx".into(),
                    task_input_utf8: "hi".into(),
                    max_cost_micros: 10,
                    lease_seconds: 3600,
                    client_code_digest: digest_a.clone(),
                    client_workspace: "/w".into(),
                },
                &[Role::Host],
                MAX_DEFAULT_REQUEST_FRAME_BYTES,
            ),
            (
                FormalOperatorCommand::CommitExecution {
                    ticket_id: "t1".into(),
                    target_id: "g1".into(),
                    side: crate::streaming_evaluator::ExecutionSide::Candidate,
                    dispatch_id: "d1".into(),
                    latency_micros: 5,
                    client_code_digest: digest_a.clone(),
                    client_workspace: "/w".into(),
                    outcome: CommitExecutionOutcome::Failed {},
                },
                &[Role::Host],
                MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES,
            ),
            (
                FormalOperatorCommand::PrepareGrade {
                    ticket_id: "t1".into(),
                    target_id: "g1".into(),
                },
                &[Role::Evaluator],
                MAX_DEFAULT_REQUEST_FRAME_BYTES,
            ),
            (
                FormalOperatorCommand::CommitGrade {
                    ticket_id: "t1".into(),
                    target_id: "g1".into(),
                    candidate_execution_receipt_id: "r1".into(),
                    baseline_execution_receipt_id: "r2".into(),
                    client_code_digest: digest_a.clone(),
                    client_workspace: "/w".into(),
                },
                &[Role::Evaluator],
                MAX_DEFAULT_REQUEST_FRAME_BYTES,
            ),
            (
                FormalOperatorCommand::SealBudget {
                    ticket_id: "t1".into(),
                    reason: "done".into(),
                },
                &[Role::Admin],
                MAX_DEFAULT_REQUEST_FRAME_BYTES,
            ),
            (
                FormalOperatorCommand::CaptureCost {
                    ticket_id: "t1".into(),
                    profile_registration_id: "p1".into(),
                    client_code_digest: digest_a.clone(),
                    client_workspace: "/w".into(),
                },
                &[Role::Host],
                MAX_DEFAULT_REQUEST_FRAME_BYTES,
            ),
            (
                FormalOperatorCommand::RecordCost {
                    ticket_id: "t1".into(),
                    profile_registration_id: "p1".into(),
                    meter_response_utf8: "{}".into(),
                    client_code_digest: digest_a,
                    client_workspace: "/w".into(),
                },
                &[Role::Host],
                MAX_RECORD_COST_REQUEST_FRAME_BYTES,
            ),
            (
                FormalOperatorCommand::Finalize {
                    ticket_id: "t1".into(),
                },
                &[Role::Evaluator],
                MAX_DEFAULT_REQUEST_FRAME_BYTES,
            ),
            (
                FormalOperatorCommand::Status {
                    ticket_id: None,
                    pointer_profile_id: None,
                },
                &[Role::Host, Role::Evaluator, Role::Admin],
                MAX_DEFAULT_REQUEST_FRAME_BYTES,
            ),
        ];

        for (cmd, expected_roles, expected_limit) in &commands_and_roles {
            assert_eq!(
                cmd.allowed_roles(),
                *expected_roles,
                "allowed_roles() for {}",
                cmd.operation()
            );
            assert_eq!(
                cmd.max_request_frame_bytes(),
                *expected_limit,
                "frame limit for {}",
                cmd.operation()
            );
        }

        // Peer UID mismatch takes precedence over bad/short credential.
        let worker_peer =
            crate::executor::ObservedPeerIdentity::for_test(set.worker.uid, 100, Some(999));
        let status_cmd = FormalOperatorCommand::Status {
            ticket_id: None,
            pointer_profile_id: None,
        };
        assert_eq!(
            authenticate_operator_peer_with_role(&set, &worker_peer, "short", &status_cmd)
                .unwrap_err(),
            PeerAuthError::RoleMismatch
        );
        // Right UID with wrong credential returns InvalidCredential (NOT RoleMismatch).
        let host_peer =
            crate::executor::ObservedPeerIdentity::for_test(set.host.uid, 100, Some(998));
        assert_eq!(
            authenticate_operator_peer_with_role(&set, &host_peer, "wrong", &status_cmd)
                .unwrap_err(),
            PeerAuthError::InvalidCredential
        );
        // All three allowed roles authenticate Status cleanly.
        for (role, uid, secret) in [
            (
                Role::Host,
                set.host.uid,
                "host-fixture-secret-32-bytes-minimum!",
            ),
            (
                Role::Evaluator,
                set.grader.uid,
                "grader-fixture-secret-32-bytes-min!",
            ),
            (
                Role::Admin,
                set.administrator.uid,
                "admin-fixture-secret-32-bytes-mini!",
            ),
        ] {
            let peer = crate::executor::ObservedPeerIdentity::for_test(uid, 100, Some(997));
            let (matched_role, _) =
                authenticate_operator_peer_with_role(&set, &peer, secret, &status_cmd).unwrap();
            assert_eq!(matched_role, role);
        }
    }

    async fn exchange_frame(
        service: &PrincipalAuthorityService,
        store: &Store,
        peer: crate::executor::ObservedPeerIdentity,
        payload: &[u8],
    ) -> (Result<Value>, Vec<u8>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut client, mut server) = tokio::net::UnixStream::pair().unwrap();
        let serve = async move {
            let r = service
                .serve_connection_with_peer(store, &mut server, peer)
                .await;
            drop(server);
            r
        };
        let send = async {
            let _ = client
                .write_u32(u32::try_from(payload.len()).unwrap())
                .await;
            let _ = client.write_all(payload).await;
            let _ = client.shutdown().await;
            let mut raw = Vec::new();
            let _ = client.read_to_end(&mut raw).await;
            raw
        };
        tokio::join!(serve, send)
    }

    fn decode_framed_wire(raw: &[u8]) -> Value {
        assert!(
            raw.len() >= 4,
            "expected framed response, got {} bytes",
            raw.len()
        );
        let len = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
        assert_eq!(raw.len(), 4 + len);
        serde_json::from_slice(&raw[4..]).unwrap()
    }

    /// Tests live Unix-socket transport framing (1/2/5 MiB, non-Host denied 5 MiB),
    /// pre-auth formal_peer_role_mismatch frame exception vs credential close-without-frame,
    /// post-auth bare refusal, V2 invariance, and Status (zero writes, no scores).
    #[tokio::test]
    async fn transport_frame_limits_peer_role_refusal_and_status_end_to_end() {
        const CHILD: &str = "RSIA_TRANSPORT_STATUS_CHILD";
        const SERVING_KEY: &str = "RSIA_TEST_TRANSPORT_SERVING_KEY";
        const SERVING_SECRET: &str = "serving-transport-fixture-secret-32b!";
        const GRADER_KEY: &str = "RSIA_TEST_TRANSPORT_GRADER_KEY";
        const GRADER_SECRET: &str = "grader-transport-fixture-secret-32b!!";
        const DONE: &str = "TRANSPORT-STATUS-OK";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "formal_authority::formal_socket_transport_status_tests::transport_frame_limits_peer_role_refusal_and_status_end_to_end",
                    "--nocapture",
                ])
                .current_dir(directory.path())
                .env(CHILD, "1")
                .env(SERVING_KEY, SERVING_SECRET)
                .env(GRADER_KEY, GRADER_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (left, _right) = tokio::net::UnixStream::pair().unwrap();
        let self_peer = crate::executor::observe_kernel_peer(&left).unwrap();
        let cwd = std::env::current_dir().unwrap();
        let exe_digest = hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap());

        let (v3_host, v3_set) = valid_v3_host_and_set(
            self_peer.uid(),
            exe_digest.clone(),
            cwd.to_string_lossy().into_owned(),
            SERVING_KEY,
            SERVING_SECRET,
        );
        let loaded_v3: LoadedRegisteredFormalHost =
            serde_json::from_value(serde_json::to_value(&v3_host).unwrap()).unwrap();
        let service = PrincipalAuthorityService::new(loaded_v3.clone(), v3_set.clone()).unwrap();
        let store = Store::open(&cwd.join("transport_v3.sqlite3"))
            .await
            .unwrap();

        let host_secret = "host-fixture-secret-32-bytes-minimum!";
        let grader_secret = "grader-fixture-secret-32-bytes-min!";
        let admin_secret = "admin-fixture-secret-32-bytes-mini!";
        let host_peer =
            crate::executor::ObservedPeerIdentity::for_test(v3_set.host.uid, 100, Some(7001));
        let grader_peer =
            crate::executor::ObservedPeerIdentity::for_test(v3_set.grader.uid, 100, Some(7002));
        let admin_peer = crate::executor::ObservedPeerIdentity::for_test(
            v3_set.administrator.uid,
            100,
            Some(7003),
        );
        let worker_peer =
            crate::executor::ObservedPeerIdentity::for_test(v3_set.worker.uid, 100, Some(7004));

        // 1) Non-UID_HOST denied 5 MiB pre-parse limit: sending length 1 MiB + 1 closes
        // immediately WITHOUT reading body and WITHOUT sending any response frame!
        for peer in [grader_peer.clone(), admin_peer.clone(), worker_peer.clone()] {
            let (mut client, server) = tokio::net::UnixStream::pair().unwrap();
            let serve = async {
                let mut server = server;
                let r = service
                    .serve_connection_with_peer(&store, &mut server, peer)
                    .await;
                drop(server);
                r
            };
            let probe = async {
                client
                    .write_u32((MAX_DEFAULT_REQUEST_FRAME_BYTES + 1) as u32)
                    .await
                    .unwrap();
                let mut resp = Vec::new();
                client.read_to_end(&mut resp).await.unwrap();
                resp
            };
            let (res, resp) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                tokio::join!(serve, probe)
            })
            .await
            .expect("non-host over 1 MiB must be rejected before reading body");
            assert!(res.is_err());
            assert!(
                resp.is_empty(),
                "non-host over 1 MiB must close without frame"
            );
        }

        // 2) UID_HOST sending > 1 MiB on a 1 MiB command (prepare_execution) -> closed without frame.
        {
            let big_ctx = "a".repeat(MAX_DEFAULT_REQUEST_FRAME_BYTES + 64);
            let env_bytes = serde_json::to_vec(&json!({
                "credential": host_secret,
                "command": {
                    "operation": "prepare_execution",
                    "ticket_id": "t1",
                    "target_id": "g1",
                    "side": "candidate",
                    "mandatory_context": big_ctx,
                    "task_input_utf8": "hi",
                    "max_cost_micros": 10,
                    "lease_seconds": 3600,
                    "client_code_digest": v3_host.code_digest,
                    "client_workspace": v3_host.host_workspace,
                }
            }))
            .unwrap();
            assert!(env_bytes.len() > MAX_DEFAULT_REQUEST_FRAME_BYTES);
            let (res, raw) = exchange_frame(&service, &store, host_peer.clone(), &env_bytes).await;
            assert!(res.is_err());
            assert!(
                raw.is_empty(),
                "prepare_execution over 1 MiB must close without frame"
            );
        }

        // 3) UID_HOST sending > 2 MiB on record_cost -> closed without frame;
        //    1 MiB < len <= 2 MiB on record_cost -> passes framing & auth (returns bare refusal, not silent close)!
        {
            let over_2m = "b".repeat(MAX_RECORD_COST_REQUEST_FRAME_BYTES + 64);
            let over_bytes = serde_json::to_vec(&json!({
                "credential": host_secret,
                "command": {
                    "operation": "record_cost",
                    "ticket_id": "t1",
                    "profile_registration_id": "p1",
                    "meter_response_utf8": over_2m,
                    "client_code_digest": v3_host.code_digest,
                    "client_workspace": v3_host.host_workspace,
                }
            }))
            .unwrap();
            let (res, raw) = exchange_frame(&service, &store, host_peer.clone(), &over_bytes).await;
            assert!(res.is_err());
            assert!(
                raw.is_empty(),
                "record_cost over 2 MiB must close without frame"
            );

            // Escaped quotes double in JSON so 600 KiB of `\"` becomes > 1.2 MiB on wire while
            // raw meter_response_utf8 stays within 512 KiB? Use 1.1 MiB frame (valid wire size <= 2 MiB).
            let mid_padding = " ".repeat(MAX_DEFAULT_REQUEST_FRAME_BYTES + 1024);
            let mid_raw = format!(
                "{{\"credential\":\"{host_secret}\",\"command\":{{\"operation\":\"record_cost\",\"ticket_id\":\"t1\",\"profile_registration_id\":\"p1\",\"meter_response_utf8\":\"{{}}\",\"client_code_digest\":\"{}\",\"client_workspace\":\"{}\"}}}}{mid_padding}",
                v3_host.code_digest, v3_host.host_workspace
            );
            assert!(mid_raw.len() > MAX_DEFAULT_REQUEST_FRAME_BYTES);
            assert!(mid_raw.len() <= MAX_RECORD_COST_REQUEST_FRAME_BYTES);
            let (_, raw) =
                exchange_frame(&service, &store, host_peer.clone(), mid_raw.as_bytes()).await;
            assert_eq!(decode_framed_wire(&raw), json!({"status":"refused"}));
        }

        // 4) UID_HOST sending > 5 MiB on commit_execution -> closed without frame;
        //    2 MiB < len <= 5 MiB on commit_execution -> passes framing & auth (returns bare refusal)!
        {
            let (mut client, server) = tokio::net::UnixStream::pair().unwrap();
            let host_peer_c = host_peer.clone();
            let serve = async {
                let mut server = server;
                let r = service
                    .serve_connection_with_peer(&store, &mut server, host_peer_c)
                    .await;
                drop(server);
                r
            };
            let probe = async {
                client
                    .write_u32((MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES + 1) as u32)
                    .await
                    .unwrap();
                let mut resp = Vec::new();
                client.read_to_end(&mut resp).await.unwrap();
                resp
            };
            let (res, resp) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                tokio::join!(serve, probe)
            })
            .await
            .expect("host over 5 MiB must be rejected before reading body");
            assert!(res.is_err());
            assert!(
                resp.is_empty(),
                "commit_execution over 5 MiB must close without frame"
            );

            let big_resp = "x".repeat(2 * 1024 * 1024);
            let env_bytes = serde_json::to_vec(&json!({
                "credential": host_secret,
                "command": {
                    "operation": "commit_execution",
                    "ticket_id": "t1",
                    "target_id": "g1",
                    "side": "candidate",
                    "dispatch_id": "d1",
                    "latency_micros": 10,
                    "client_code_digest": v3_host.code_digest,
                    "client_workspace": v3_host.host_workspace,
                    "outcome": {"kind": "response", "response_utf8": big_resp},
                }
            }))
            .unwrap();
            assert!(env_bytes.len() > MAX_RECORD_COST_REQUEST_FRAME_BYTES);
            assert!(env_bytes.len() <= MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES);
            let (_, raw) = exchange_frame(&service, &store, host_peer.clone(), &env_bytes).await;
            assert_eq!(decode_framed_wire(&raw), json!({"status":"refused"}));
        }

        // 5) Pre-auth formal_peer_role_mismatch frame exception BEFORE credential check!
        for (peer, cmd) in [
            (
                host_peer.clone(),
                json!({"operation":"seal_budget","ticket_id":"t1","reason":"done"}),
            ),
            (
                grader_peer.clone(),
                json!({"operation":"capture_cost","ticket_id":"t1","profile_registration_id":"p1","client_code_digest":v3_host.code_digest,"client_workspace":v3_host.host_workspace}),
            ),
            (
                worker_peer.clone(),
                json!({"operation":"status","ticket_id":null,"pointer_profile_id":null}),
            ),
        ] {
            // Deliberately supply a wrong/short credential to prove role mismatch runs FIRST.
            let env_bytes =
                serde_json::to_vec(&json!({"credential": "bad", "command": cmd})).unwrap();
            let (res, raw) = exchange_frame(&service, &store, peer, &env_bytes).await;
            assert!(res.is_err());
            assert_eq!(
                decode_framed_wire(&raw),
                json!({
                    "status": "refused",
                    "error": {
                        "schema_version": "rsia.formal_operator_refusal.v1",
                        "code": "formal_peer_role_mismatch"
                    }
                })
            );
        }

        // 6) Right UID + wrong credential -> close WITHOUT frame!
        {
            let env_bytes = serde_json::to_vec(&json!({
                "credential": "wrong-credential-with-over-32-bytes-length!",
                "command": {"operation":"status","ticket_id":null,"pointer_profile_id":null}
            }))
            .unwrap();
            let (res, raw) = exchange_frame(&service, &store, admin_peer.clone(), &env_bytes).await;
            assert!(res.is_err());
            assert!(raw.is_empty(), "wrong credential must close without frame");
        }

        // 7) Missing or zero peer PID on V3 -> close WITHOUT frame!
        for bad_pid in [None, Some(0)] {
            let bad_peer = crate::executor::ObservedPeerIdentity::for_test(
                v3_set.admin_uid_for_test(),
                100,
                bad_pid,
            );
            let env_bytes = serde_json::to_vec(&json!({
                "credential": admin_secret,
                "command": {"operation":"status","ticket_id":null,"pointer_profile_id":null}
            }))
            .unwrap();
            let (res, raw) = exchange_frame(&service, &store, bad_peer, &env_bytes).await;
            assert!(res.is_err());
            assert!(
                raw.is_empty(),
                "missing/zero peer pid must close without frame"
            );
        }

        // 8) Post-auth invalid request (e.g. lease_seconds out of range / blank task_input / max_cost_micros=0)
        //    must fail in validate_request() with Error::Invalid and emit bare {"status":"refused"}.
        {
            let env_bytes = serde_json::to_vec(&json!({
                "credential": host_secret,
                "command": {
                    "operation": "prepare_execution",
                    "ticket_id": "t1",
                    "target_id": "g1",
                    "side": "candidate",
                    "mandatory_context": "ctx",
                    "task_input_utf8": "hi",
                    "max_cost_micros": 10,
                    "lease_seconds": 10,
                    "client_code_digest": v3_host.code_digest,
                    "client_workspace": v3_host.host_workspace,
                }
            }))
            .unwrap();
            let (res, raw) = exchange_frame(&service, &store, host_peer.clone(), &env_bytes).await;
            assert!(
                matches!(res, Err(Error::Invalid(_))),
                "out-of-range lease_seconds must fail request validation with Invalid, got {res:?}"
            );
            assert_eq!(decode_framed_wire(&raw), json!({"status":"refused"}));
        }

        // 9) Status command: allowed for HOST, GRADER, ADMIN; zero writes; exact counts & no scores!
        let admin_ctx =
            Context::new(&v3_host.namespace, &v3_set.administrator.actor, Role::Admin).unwrap();
        let before_audit = store.verify_audit(&admin_ctx).await.unwrap();
        for (peer, secret) in [
            (host_peer.clone(), host_secret),
            (grader_peer.clone(), grader_secret),
            (admin_peer.clone(), admin_secret),
        ] {
            let env_bytes = serde_json::to_vec(&json!({
                "credential": secret,
                "command": {"operation":"status","ticket_id":null,"pointer_profile_id":null}
            }))
            .unwrap();
            let (res, raw) = exchange_frame(&service, &store, peer, &env_bytes).await;
            res.unwrap();
            let wire = decode_framed_wire(&raw);
            assert_eq!(wire["status"], "complete");
            let status: StatusResponse = serde_json::from_value(wire["value"].clone()).unwrap();
            status.validate_shape().unwrap();
            assert_eq!(status.serving_principal_uid, v3_host.serving_principal.uid);
            assert_eq!(status.uid_bindings.engine, v3_set.worker.uid);
            assert_eq!(status.uid_bindings.host, v3_set.host.uid);
            assert_eq!(status.uid_bindings.grader, v3_set.grader.uid);
            assert_eq!(status.uid_bindings.administrator, v3_set.administrator.uid);
            assert!(status.ticket.is_none());
            assert!(status.pointer.is_none());
        }
        assert_eq!(
            store.verify_audit(&admin_ctx).await.unwrap(),
            before_audit,
            "Status must perform zero writes"
        );

        // Nonexistent ticket_id and pointer_profile_id -> null ticket & null pointer (not error).
        {
            let env_bytes = serde_json::to_vec(&json!({
                "credential": admin_secret,
                "command": {"operation":"status","ticket_id":"no-such-ticket","pointer_profile_id":"no-such-profile"}
            }))
            .unwrap();
            let (res, raw) = exchange_frame(&service, &store, admin_peer.clone(), &env_bytes).await;
            res.unwrap();
            let wire = decode_framed_wire(&raw);
            let status: StatusResponse = serde_json::from_value(wire["value"].clone()).unwrap();
            assert!(status.ticket.is_none());
            assert!(status.pointer.is_none());
        }

        // Seed populated ticket (3 targets: 1 Completed with scores, 1 Running with 1 receipt, 1 Planned),
        // sealed root budget, attested EpisodeCostRecord, formal report, and Admin-witnessed pointer!
        let host_ctx = Context::new(&v3_host.namespace, &v3_set.host.actor, Role::Host).unwrap();
        let grader_ctx =
            Context::new(&v3_host.namespace, &v3_set.grader.actor, Role::Evaluator).unwrap();
        let mut control = response_bound_tests::current_audit_control(0.125);
        control.id = "ctrl-status-1".into();
        control.billing_scope = "billing-status-1".into();
        control.executor_actor = v3_set.host.actor.clone();
        control.evaluator_actor = v3_set.grader.actor.clone();
        control.proposer_actor = v3_set.worker.actor.clone();
        control.approver_actor = v3_set.administrator.actor.clone();
        store
            .authorize_root_budget(
                &admin_ctx,
                &evo_storage::budget::RootBudgetAuthorization {
                    root_budget_id: "root-status-1".into(),
                    billing_scope: control.billing_scope.clone(),
                    allowed_namespaces: vec![v3_host.namespace.clone()],
                    currency: "USD".into(),
                    pricing_version: "pricing-v1".into(),
                    payment_subject: "fixture-only".into(),
                    authorization_receipt_digest: hash(b"auth-status"),
                    per_call_cap_micros: 100,
                    total_limit_micros: 1_000,
                    created_at: 1,
                },
            )
            .await
            .unwrap();
        let ticket_id = "ticket-status-1";
        let ticket = crate::streaming_evaluator::EvaluationTicketV2 {
            schema_version: crate::streaming_evaluator::EvaluationTicketV2::SCHEMA.into(),
            id: ticket_id.into(),
            registration_id: control.id.clone(),
            registration_digest: hash(b"reg"),
            holdout_id: "holdout-1".into(),
            manifest_digest: hash(b"manifest"),
            v1_plan_snapshot_digest: hash(b"v1-plan"),
            bound_v1_plan_digest: hash(b"bound-v1-plan"),
            formal_plan_digest: hash(b"formal-plan"),
            profile: evo_core::evaluation::ProfileKind::QualityGain,
            n_planned: 2,
            research_family_id: "family-1".into(),
            alpha_plan_digest: hash(b"alpha"),
            candidate_digest: hash(b"cand"),
            baseline_digest: hash(b"base"),
            candidate_bundle_digest: hash(b"cand-b"),
            baseline_bundle_digest: hash(b"base-b"),
            environment_digest: hash(b"env"),
            proposer_actor: v3_set.worker.actor.clone(),
            evaluator_actor: v3_set.grader.actor.clone(),
            executor_actor: v3_set.host.actor.clone(),
            approver_actor: v3_set.administrator.actor.clone(),
            issue_receipt_digest: hash(b"issue"),
            evidence_scope:
                crate::streaming_evaluator::EvaluationEvidenceScope::RegisteredExternalHost,
            attempt_id: control.attempt_id.clone(),
            targets: vec![
                crate::streaming_evaluator::EvaluationTarget {
                    target_id: "t-completed".into(),
                    kind: crate::streaming_evaluator::EvaluationTargetKind::Rotating {
                        cluster_id: "c1".into(),
                    },
                    input_artifact_id: "secret-input-artifact-1".into(),
                    input_digest: hash(b"in1"),
                    state: crate::streaming_evaluator::TargetState::Completed {
                        candidate_score_micros: 950_000,
                        baseline_score_micros: 200_000,
                        anchor_result: None,
                        candidate_receipt_id: "rc-1".into(),
                        baseline_receipt_id: "rb-1".into(),
                        grader_receipt_id: "rg-1".into(),
                        completion_sequence: 0,
                    },
                },
                crate::streaming_evaluator::EvaluationTarget {
                    target_id: "t-running".into(),
                    kind: crate::streaming_evaluator::EvaluationTargetKind::Anchor {
                        anchor_id: "a1".into(),
                    },
                    input_artifact_id: "secret-input-artifact-2".into(),
                    input_digest: hash(b"in2"),
                    state: crate::streaming_evaluator::TargetState::Running {
                        candidate: Some(crate::streaming_evaluator::ExecutionSlotBinding {
                            side: crate::streaming_evaluator::ExecutionSide::Candidate,
                            budget_call_id: "call-1".into(),
                            request_digest: hash(b"req1"),
                            phase: crate::streaming_evaluator::ExecutionSlotPhase::Dispatched {
                                dispatch_id: "disp-1".into(),
                                dispatched_at_unix_seconds: 10,
                            },
                            receipt_id: Some("rc-2".into()),
                        }),
                        baseline: Some(crate::streaming_evaluator::ExecutionSlotBinding {
                            side: crate::streaming_evaluator::ExecutionSide::Baseline,
                            budget_call_id: "call-2".into(),
                            request_digest: hash(b"req2"),
                            phase: crate::streaming_evaluator::ExecutionSlotPhase::ReservedBound,
                            receipt_id: None,
                        }),
                    },
                },
                crate::streaming_evaluator::EvaluationTarget {
                    target_id: "t-planned".into(),
                    kind: crate::streaming_evaluator::EvaluationTargetKind::Rotating {
                        cluster_id: "c2".into(),
                    },
                    input_artifact_id: "secret-input-artifact-3".into(),
                    input_digest: hash(b"in3"),
                    state: crate::streaming_evaluator::TargetState::Planned,
                },
            ],
            lifecycle: crate::streaming_evaluator::TicketLifecycle::Running,
            next_sequence: 1,
            pending_certificate: None,
            stop_member_terminal_digest: None,
            late_execution_receipt_ids: vec![],
            late_grader_receipt_ids: vec![],
            unattributed_budget_call_ids: vec![],
            invalid_reasons: vec![],
            issued_at_unix_seconds: 5,
            candidate_dependency_binding: None,
        };
        let profile_id = "prof-status-1";
        let pointer_id = format!("profile-pointer-{profile_id}");
        let pointer = crate::release_store::PersistentProfilePointer {
            id: pointer_id.clone(),
            schema_version: crate::release_store::PROFILE_POINTER_SCHEMA.into(),
            profile_id: profile_id.into(),
            active_release_id: Some("rel-7".into()),
            active_bundle_digest: Some(hash(b"rel-7-bundle")),
            epoch: 7,
        };
        {
            let mut s = store.session().await.unwrap();
            let ctrl_storage_id = crate::streaming_evaluator::storage_id(
                "registered_evaluation_control_v41",
                &control.id,
            )
            .unwrap();
            let ctrl_env = json!({
                "schema_version": "rsia.typed_artifact_envelope.v1",
                "id": ctrl_storage_id,
                "record_kind": "registered_evaluation_control_v41",
                "payload": control,
            });
            s.put(
                &grader_ctx,
                "artifact",
                &ctrl_storage_id,
                grader_ctx.actor(),
                &ctrl_env,
            )
            .await
            .unwrap();
            write_content_witness(&mut s, &grader_ctx, "artifact", &ctrl_storage_id, &ctrl_env)
                .await
                .unwrap();
            let tick_storage_id =
                crate::streaming_evaluator::storage_id("evaluation_ticket_v2", ticket_id).unwrap();
            let tick_env = json!({
                "schema_version": "rsia.typed_artifact_envelope.v1",
                "id": tick_storage_id,
                "record_kind": "evaluation_ticket_v2",
                "payload": ticket,
            });
            s.put(
                &grader_ctx,
                "artifact",
                &tick_storage_id,
                grader_ctx.actor(),
                &tick_env,
            )
            .await
            .unwrap();
            s.put(
                &admin_ctx,
                "pointer",
                &pointer_id,
                admin_ctx.actor(),
                &pointer,
            )
            .await
            .unwrap();
            write_content_witness(&mut s, &admin_ctx, "pointer", &pointer_id, &pointer)
                .await
                .unwrap();
            s.commit().await.unwrap();
        }

        // Before seal/cost/report: root_sealed=false, cost_recorded=false, report_id=null.
        let audit_before_populated = store.verify_audit(&admin_ctx).await.unwrap();
        {
            let env_bytes = serde_json::to_vec(&json!({
                "credential": grader_secret,
                "command": {"operation":"status","ticket_id":ticket_id,"pointer_profile_id":profile_id}
            }))
            .unwrap();
            let (res, raw) =
                exchange_frame(&service, &store, grader_peer.clone(), &env_bytes).await;
            res.unwrap();
            let wire = decode_framed_wire(&raw);
            let wire_str = serde_json::to_string(&wire).unwrap();
            assert!(
                !wire_str.contains("950000"),
                "Status must never leak scores"
            );
            assert!(
                !wire_str.contains("200000"),
                "Status must never leak scores"
            );
            assert!(
                !wire_str.contains("secret-input-artifact"),
                "Status must never leak inputs"
            );
            let status: StatusResponse = serde_json::from_value(wire["value"].clone()).unwrap();
            let t = status.ticket.unwrap();
            assert_eq!(
                t.lifecycle,
                crate::streaming_evaluator::TicketLifecycle::Running
            );
            assert_eq!(t.targets_planned, 3);
            assert_eq!(t.sides_executed, 3);
            assert_eq!(t.targets_graded, 1);
            assert!(!t.root_sealed);
            assert!(!t.cost_recorded);
            assert!(t.report_id.is_none());
            let p = status.pointer.unwrap();
            assert_eq!(p.profile_id, profile_id);
            assert_eq!(p.pointer_epoch, 7);
            assert_eq!(p.active_release_id.as_deref(), Some("rel-7"));
        }
        assert_eq!(
            store.verify_audit(&admin_ctx).await.unwrap(),
            audit_before_populated
        );

        // Now seal root budget, write attested EpisodeCostRecord, and write formal report object.
        {
            let mut s = store.session().await.unwrap();
            s.seal_root_budget(&admin_ctx, &control.billing_scope, "sealed-for-status", 100)
                .await
                .unwrap();
            let cost = EpisodeCostRecord {
                id: format!("formal-cost-{ticket_id}"),
                schema_version: "rsia.complete_episode_cost.v1".into(),
                ticket_id: ticket_id.into(),
                profile_registration_id: "prof-reg-1".into(),
                measurements: CompleteEpisodeCostMeasurements {
                    episode_id: control.attempt_id.clone(),
                    cpu_nanoseconds: Some(1),
                    storage_byte_seconds: Some(1),
                    retained_history_bytes: Some(1),
                    human_nanoseconds: Some(1),
                    gray_release_nanoseconds: Some(1),
                    measurement_sources: vec!["local-meter".into()],
                },
                measurement_sources: vec![],
                observed_by: v3_set.host.actor.clone(),
                observed_pid: 7001,
                observed_uid: v3_set.host.uid,
            };
            immutable(&mut s, &host_ctx, "artifact", &cost.id, &cost)
                .await
                .unwrap();
            write_content_witness(&mut s, &host_ctx, "artifact", &cost.id, &cost)
                .await
                .unwrap();
            let report_storage =
                crate::streaming_evaluator::storage_id("formal_evaluation_v2", ticket_id).unwrap();
            let report_stub =
                json!({"schema_version": "rsia.typed_artifact_envelope.v1", "id": report_storage});
            s.put(
                &grader_ctx,
                "artifact",
                &report_storage,
                grader_ctx.actor(),
                &report_stub,
            )
            .await
            .unwrap();
            s.commit().await.unwrap();
        }
        let audit_after_seed = store.verify_audit(&admin_ctx).await.unwrap();
        {
            let env_bytes = serde_json::to_vec(&json!({
                "credential": host_secret,
                "command": {"operation":"status","ticket_id":ticket_id,"pointer_profile_id":profile_id}
            }))
            .unwrap();
            let (res, raw) = exchange_frame(&service, &store, host_peer.clone(), &env_bytes).await;
            res.unwrap();
            let wire = decode_framed_wire(&raw);
            let status: StatusResponse = serde_json::from_value(wire["value"].clone()).unwrap();
            let t = status.ticket.unwrap();
            assert!(t.root_sealed);
            assert!(t.cost_recorded);
            assert_eq!(t.report_id.as_deref(), Some(ticket_id));
        }
        assert_eq!(
            store.verify_audit(&admin_ctx).await.unwrap(),
            audit_after_seed
        );

        // 9b) Unwitnessed pointer is refused (Status never serves tampered pointers)
        //     and a sealed root with an open unresolved call (monetary_complete=false) reports root_sealed=false.
        {
            let bad_profile = "prof-unwitnessed-1";
            let bad_ptr_id = format!("profile-pointer-{bad_profile}");
            let bad_ptr = crate::release_store::PersistentProfilePointer {
                id: bad_ptr_id.clone(),
                schema_version: crate::release_store::PROFILE_POINTER_SCHEMA.into(),
                profile_id: bad_profile.into(),
                active_release_id: Some("rel-forged".into()),
                active_bundle_digest: Some(hash(b"forged")),
                epoch: 1,
            };
            let mut s = store.session().await.unwrap();
            s.put(
                &admin_ctx,
                "pointer",
                &bad_ptr_id,
                admin_ctx.actor(),
                &bad_ptr,
            )
            .await
            .unwrap();
            s.commit().await.unwrap();
            let env_bytes = serde_json::to_vec(&json!({
                "credential": admin_secret,
                "command": {"operation":"status","ticket_id":null,"pointer_profile_id":bad_profile}
            }))
            .unwrap();
            let (res, raw) = exchange_frame(&service, &store, admin_peer.clone(), &env_bytes).await;
            assert!(res.is_err(), "unwitnessed pointer must be refused");
            assert_eq!(decode_framed_wire(&raw), json!({"status":"refused"}));
        }
        {
            // Ticket whose root is sealed while a reserved call is still open -> monetary_complete=false -> root_sealed=false.
            let mut open_control = response_bound_tests::current_audit_control(0.125);
            open_control.id = "ctrl-status-open-1".into();
            open_control.billing_scope = "billing-status-open-1".into();
            open_control.executor_actor = v3_set.host.actor.clone();
            open_control.evaluator_actor = v3_set.grader.actor.clone();
            open_control.proposer_actor = v3_set.worker.actor.clone();
            open_control.approver_actor = v3_set.administrator.actor.clone();
            store
                .authorize_root_budget(
                    &admin_ctx,
                    &evo_storage::budget::RootBudgetAuthorization {
                        root_budget_id: "root-status-open-1".into(),
                        billing_scope: open_control.billing_scope.clone(),
                        allowed_namespaces: vec![v3_host.namespace.clone()],
                        currency: "USD".into(),
                        pricing_version: "pricing-v1".into(),
                        payment_subject: "fixture-only".into(),
                        authorization_receipt_digest: hash(b"auth-status-open"),
                        per_call_cap_micros: 100,
                        total_limit_micros: 1_000,
                        created_at: 1,
                    },
                )
                .await
                .unwrap();
            let open_ticket_id = "ticket-status-open-1";
            let mut open_ticket = ticket.clone();
            open_ticket.id = open_ticket_id.into();
            open_ticket.registration_id = open_control.id.clone();
            let mut s = store.session().await.unwrap();
            let open_ctrl_sid = crate::streaming_evaluator::storage_id(
                "registered_evaluation_control_v41",
                &open_control.id,
            )
            .unwrap();
            let open_ctrl_env = json!({
                "schema_version": "rsia.typed_artifact_envelope.v1",
                "id": open_ctrl_sid,
                "record_kind": "registered_evaluation_control_v41",
                "payload": open_control,
            });
            s.put(
                &grader_ctx,
                "artifact",
                &open_ctrl_sid,
                grader_ctx.actor(),
                &open_ctrl_env,
            )
            .await
            .unwrap();
            write_content_witness(
                &mut s,
                &grader_ctx,
                "artifact",
                &open_ctrl_sid,
                &open_ctrl_env,
            )
            .await
            .unwrap();
            let open_tick_sid =
                crate::streaming_evaluator::storage_id("evaluation_ticket_v2", open_ticket_id)
                    .unwrap();
            let open_tick_env = json!({
                "schema_version": "rsia.typed_artifact_envelope.v1",
                "id": open_tick_sid,
                "record_kind": "evaluation_ticket_v2",
                "payload": open_ticket,
            });
            s.put(
                &grader_ctx,
                "artifact",
                &open_tick_sid,
                grader_ctx.actor(),
                &open_tick_env,
            )
            .await
            .unwrap();
            s.reserve_budget_call(
                &host_ctx,
                &evo_storage::budget::BudgetCallReservation {
                    billing_scope: open_control.billing_scope.clone(),
                    call_id: "open-call-status-1".into(),
                    dispatch_group_id: open_ticket_id.into(),
                    stage: evo_storage::budget::BudgetStage::TaskExecution,
                    actual_input_digest: hash(b"open-in"),
                    request_artifact: None,
                    max_cost_micros: 50,
                    lease_token: "lease-open-1".into(),
                    lease_until: 5_000,
                    now: 10,
                },
            )
            .await
            .unwrap();
            let partial_seal = s
                .seal_root_budget(&admin_ctx, &open_control.billing_scope, "partial", 100)
                .await
                .unwrap();
            assert!(!partial_seal.monetary_complete);
            s.commit().await.unwrap();

            let env_bytes = serde_json::to_vec(&json!({
                "credential": host_secret,
                "command": {"operation":"status","ticket_id":open_ticket_id,"pointer_profile_id":null}
            }))
            .unwrap();
            let (res, raw) = exchange_frame(&service, &store, host_peer.clone(), &env_bytes).await;
            res.unwrap();
            let wire = decode_framed_wire(&raw);
            let status: StatusResponse = serde_json::from_value(wire["value"].clone()).unwrap();
            assert!(
                !status.ticket.unwrap().root_sealed,
                "non-monetary-complete seal must report root_sealed=false"
            );
        }
        store.close().await;

        // 10) V2 invariance control: wrong peer UID STILL closes without frame and > 1 MiB from HOST closes without frame.
        let (v2_host, v2_set) = valid_v2_host_and_set(
            self_peer.uid(),
            exe_digest,
            cwd.to_string_lossy().into_owned(),
            GRADER_KEY,
            GRADER_SECRET,
        );
        let loaded_v2: LoadedRegisteredFormalHost = v2_host.into();
        let v2_service = PrincipalAuthorityService::new(loaded_v2, v2_set.clone()).unwrap();
        let v2_store = Store::open(&cwd.join("transport_v2.sqlite3"))
            .await
            .unwrap();
        {
            let wrong_peer =
                crate::executor::ObservedPeerIdentity::for_test(v2_set.grader.uid, 100, Some(8001));
            let env_bytes = serde_json::to_vec(&json!({
                "credential": "wrong-cred-over-32-bytes-minimum-length",
                "command": {"operation": "bootstrap"}
            }))
            .unwrap();
            let (res, raw) = exchange_frame(&v2_service, &v2_store, wrong_peer, &env_bytes).await;
            assert!(res.is_err());
            assert!(
                raw.is_empty(),
                "V2 wrong UID must remain silent close without frame"
            );
        }
        {
            let v2_host_peer =
                crate::executor::ObservedPeerIdentity::for_test(v2_set.host.uid, 100, Some(8002));
            let (mut client, server) = tokio::net::UnixStream::pair().unwrap();
            let serve = async {
                let mut server = server;
                let r = v2_service
                    .serve_connection_with_peer(&v2_store, &mut server, v2_host_peer)
                    .await;
                drop(server);
                r
            };
            let probe = async {
                client
                    .write_u32((MAX_DEFAULT_REQUEST_FRAME_BYTES + 1) as u32)
                    .await
                    .unwrap();
                let mut resp = Vec::new();
                client.read_to_end(&mut resp).await.unwrap();
                resp
            };
            let (res, resp) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                tokio::join!(serve, probe)
            })
            .await
            .expect("V2 host over 1 MiB must be rejected before reading body");
            assert!(res.is_err());
            assert!(resp.is_empty(), "V2 must keep 1 MiB limit unchanged");
        }
        {
            // Status on V2 host is refused (Status is V3 serving-host only).
            let v2_admin_peer = crate::executor::ObservedPeerIdentity::for_test(
                v2_set.admin_uid_for_test(),
                100,
                Some(8003),
            );
            let env_bytes = serde_json::to_vec(&json!({
                "credential": admin_secret,
                "command": {"operation":"status","ticket_id":null,"pointer_profile_id":null}
            }))
            .unwrap();
            let (res, raw) =
                exchange_frame(&v2_service, &v2_store, v2_admin_peer, &env_bytes).await;
            assert!(res.is_err(), "V2 host must refuse Status");
            assert_eq!(decode_framed_wire(&raw), json!({"status":"refused"}));
        }
        v2_store.close().await;
        println!("{DONE}");
    }
}

#[cfg(test)]
trait TestSetUidExt {
    fn admin_uid_for_test(&self) -> u32;
}
#[cfg(test)]
impl TestSetUidExt for RegisteredPrincipalSet {
    fn admin_uid_for_test(&self) -> u32 {
        self.administrator.uid
    }
}
