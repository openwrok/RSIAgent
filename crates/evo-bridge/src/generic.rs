//! Generic host adapter contract (`--tool generic`): strict parsing for
//! `rsia.host_adapter_manifest.v1`, `rsia.hook_input.v1`, `rsia.hook_event.v1`,
//! generic stderr JSON status lines, conformance vector applicability,
//! vector stdin materialization, and recall watermark verification
//! (plan2:AM-55, plan2:D-96, plan2:D-106, plan2:D-115, plan2:D-121,
//! plan2:RV-72, plan2:RV-77, plan2:A2-28).

use crate::bridge::reject_duplicate_json_keys;
use crate::capture::CapturePhase;
pub use crate::capture::{
    GenericEventKind, GenericHookEventV1, GenericToolPayload, HOOK_EVENT_SCHEMA,
    MAX_HOOK_INPUT_BYTES, parse_generic_hook_event,
};
pub use crate::recall::{
    GenericHookInputV1, GenericRecallEvent, HOOK_INPUT_SCHEMA, MAX_RECALL_STDIN_BYTES,
    parse_generic_hook_input,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

/// Schema identifier of a generic host adapter manifest (plan2:D-115,
/// plan2:RV-72, plan2:A2-28).
pub const HOST_ADAPTER_MANIFEST_SCHEMA: &str = "rsia.host_adapter_manifest.v1";

/// Maximum accepted byte length of a manifest JSON document (64 KiB).
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;

/// Maximum UTF-8 byte length of `adapter_name` in `rsia.host_adapter_manifest.v1`.
pub const MAX_ADAPTER_NAME_BYTES: usize = 64;

/// Maximum ASCII byte length of a non-null `error_class` on a generic stderr
/// JSON status line (`^[a-z0-9_]{1,64}$`).
pub const MAX_ERROR_CLASS_BYTES: usize = 64;

/// The six conformance vectors under `conformance-vectors/host-adapter/` in
/// normative execution order (plan2:A2-28, plan2:RV-72).
pub const CONFORMANCE_VECTOR_IDS: [&str; 6] = [
    "host-adapter-01-bridge-handshake",
    "host-adapter-02-memory-recall",
    "host-adapter-03-trace-ingest",
    "host-adapter-04-serve-unreachable",
    "host-adapter-05-invalid-input",
    "host-adapter-06-never-exit-2",
];

const WATERMARK_TAG_OPEN: &str = "<rsia_memory_context";
const WATERMARK_OPEN_PREFIX: &str = "<rsia_memory_context watermark=\"rsia-derived:";
const WATERMARK_OPEN_SUFFIX: &str = "\">";
const WATERMARK_CLOSE_TAG: &str = "</rsia_memory_context>";

/// Strict validation errors for the generic adapter contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenericContractError {
    TooLarge(&'static str),
    InvalidUtf8(&'static str),
    DuplicateJsonKey(&'static str),
    InvalidSchema(&'static str),
    InvalidField(&'static str),
    MissingStatusLine,
    InvalidStatusLine,
    MissingWatermarkBlock,
    InvalidWatermarkDigestFormat,
    WatermarkDigestMismatch,
    InvalidVectorGenerator(&'static str),
}

impl std::fmt::Display for GenericContractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge(k) => write!(f, "too_large:{k}"),
            Self::InvalidUtf8(k) => write!(f, "invalid_utf8:{k}"),
            Self::DuplicateJsonKey(k) => write!(f, "duplicate_json_key:{k}"),
            Self::InvalidSchema(k) => write!(f, "invalid_schema:{k}"),
            Self::InvalidField(k) => write!(f, "invalid_field:{k}"),
            Self::MissingStatusLine => write!(f, "missing_status_line"),
            Self::InvalidStatusLine => write!(f, "invalid_status_line"),
            Self::MissingWatermarkBlock => write!(f, "missing_watermark_block"),
            Self::InvalidWatermarkDigestFormat => write!(f, "invalid_watermark_digest_format"),
            Self::WatermarkDigestMismatch => write!(f, "watermark_digest_mismatch"),
            Self::InvalidVectorGenerator(k) => write!(f, "invalid_vector_generator:{k}"),
        }
    }
}

impl std::error::Error for GenericContractError {}

/// Strictly validated `rsia.host_adapter_manifest.v1` document (plan2:D-115,
/// plan2:RV-72, plan2:A2-28).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostAdapterManifestV1 {
    pub schema: String,
    pub adapter_name: String,
    pub recall_command: Vec<String>,
    pub capture_command: Option<Vec<String>>,
    pub mcp_client: bool,
}

/// Parses and strictly validates `rsia.host_adapter_manifest.v1` JSON bytes:
/// `<= 64 KiB`, valid UTF-8, unique JSON keys, all 5 required keys explicitly
/// present (including `capture_command: null`), no unknown keys, `adapter_name`
/// 1..=64 UTF-8 bytes, non-empty `recall_command`, and non-empty
/// `capture_command` when non-null (plan2:D-115, plan2:RV-72, plan2:A2-28).
///
/// # Errors
///
/// Returns [`GenericContractError`] on any schema or bound violation.
pub fn parse_host_adapter_manifest(
    raw: &[u8],
) -> Result<HostAdapterManifestV1, GenericContractError> {
    if raw.len() > MAX_MANIFEST_BYTES {
        return Err(GenericContractError::TooLarge("manifest"));
    }
    let text =
        std::str::from_utf8(raw).map_err(|_| GenericContractError::InvalidUtf8("manifest"))?;
    reject_duplicate_json_keys(text.as_bytes())
        .map_err(|_| GenericContractError::DuplicateJsonKey("manifest"))?;

    let val: Value =
        serde_json::from_str(text).map_err(|_| GenericContractError::InvalidSchema("manifest"))?;
    let obj = val
        .as_object()
        .ok_or(GenericContractError::InvalidSchema("manifest"))?;
    for req in [
        "schema",
        "adapter_name",
        "recall_command",
        "capture_command",
        "mcp_client",
    ] {
        if !obj.contains_key(req) {
            return Err(GenericContractError::InvalidSchema("manifest_missing_key"));
        }
    }

    let manifest: HostAdapterManifestV1 =
        serde_json::from_str(text).map_err(|_| GenericContractError::InvalidSchema("manifest"))?;
    if manifest.schema != HOST_ADAPTER_MANIFEST_SCHEMA {
        return Err(GenericContractError::InvalidSchema("manifest_schema"));
    }
    if manifest.adapter_name.is_empty() || manifest.adapter_name.len() > MAX_ADAPTER_NAME_BYTES {
        return Err(GenericContractError::InvalidField("adapter_name"));
    }
    if manifest.recall_command.is_empty() || manifest.recall_command.iter().any(String::is_empty) {
        return Err(GenericContractError::InvalidField("recall_command"));
    }
    if let Some(ref cap) = manifest.capture_command
        && (cap.is_empty() || cap.iter().any(String::is_empty))
    {
        return Err(GenericContractError::InvalidField("capture_command"));
    }
    Ok(manifest)
}

/// Expected applicability of a conformance vector for a given manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VectorApplicability {
    Applicable,
    NotApplicable,
}

/// Evaluates applicability of all six conformance vectors against `manifest`
/// (plan2:A2-28, plan2:RV-72).
#[must_use]
pub fn evaluate_manifest_applicability(
    manifest: &HostAdapterManifestV1,
) -> BTreeMap<&'static str, VectorApplicability> {
    let mut out = BTreeMap::new();
    out.insert(
        CONFORMANCE_VECTOR_IDS[0],
        if manifest.mcp_client {
            VectorApplicability::Applicable
        } else {
            VectorApplicability::NotApplicable
        },
    );
    out.insert(CONFORMANCE_VECTOR_IDS[1], VectorApplicability::Applicable);
    out.insert(
        CONFORMANCE_VECTOR_IDS[2],
        if manifest.capture_command.is_some() {
            VectorApplicability::Applicable
        } else {
            VectorApplicability::NotApplicable
        },
    );
    out.insert(CONFORMANCE_VECTOR_IDS[3], VectorApplicability::Applicable);
    out.insert(CONFORMANCE_VECTOR_IDS[4], VectorApplicability::Applicable);
    out.insert(CONFORMANCE_VECTOR_IDS[5], VectorApplicability::Applicable);
    out
}

/// Maps a `rsia.hook_event.v1` `event` value to its normative `rsia capture`
/// phase (plan2:AM-55, plan2:RV-77).
#[must_use]
pub const fn expected_phase_for_event(event: GenericEventKind) -> CapturePhase {
    match event {
        GenericEventKind::SessionStart => CapturePhase::Start,
        GenericEventKind::ToolResult => CapturePhase::Event,
        GenericEventKind::AssistantTurn => CapturePhase::Flush,
        GenericEventKind::PreCompact => CapturePhase::Compact,
        GenericEventKind::SessionEnd => CapturePhase::End,
    }
}

/// Allowed `status` values on the stderr JSON status line of
/// `rsia recall --tool generic` (plan2:AM-55, plan2:RV-72).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecallStatus {
    Delivered,
    Empty,
    Counted,
    Failed,
}

impl RecallStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::Empty => "empty",
            Self::Counted => "counted",
            Self::Failed => "failed",
        }
    }
}

/// Strict stderr JSON status line emitted by `rsia recall --tool generic`
/// (`recall-status-line.schema.json`, plan2:AM-55, plan2:RV-72).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecallStatusLine {
    pub status: RecallStatus,
    pub error_class: Option<String>,
}

/// Allowed `status` values on the stderr JSON status line of
/// `rsia capture --tool generic` (plan2:AM-55, plan2:RV-72).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureStatus {
    Buffered,
    Committed,
    NoCandidates,
    Skipped,
    Failed,
}

impl CaptureStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Buffered => "buffered",
            Self::Committed => "committed",
            Self::NoCandidates => "no_candidates",
            Self::Skipped => "skipped",
            Self::Failed => "failed",
        }
    }
}

/// Strict stderr JSON status line emitted by `rsia capture --tool generic`
/// (`capture-status-line.schema.json`, plan2:AM-55, plan2:RV-72).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureStatusLine {
    pub status: CaptureStatus,
    pub error_class: Option<String>,
}

fn is_valid_error_class(value: &str) -> bool {
    (1..=MAX_ERROR_CLASS_BYTES).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Parses one JSON status line emitted by `rsia recall --tool generic`,
/// enforcing exact required keys (`status`, `error_class`), rejecting
/// duplicate or unknown keys, and requiring any non-null `error_class` to
/// match `^[a-z0-9_]{1,64}$`.
///
/// # Errors
///
/// Returns [`GenericContractError::InvalidStatusLine`] on malformed input.
pub fn parse_recall_status_line(line: &str) -> Result<RecallStatusLine, GenericContractError> {
    reject_duplicate_json_keys(line.as_bytes())
        .map_err(|_| GenericContractError::InvalidStatusLine)?;
    let val: Value =
        serde_json::from_str(line).map_err(|_| GenericContractError::InvalidStatusLine)?;
    let obj = val
        .as_object()
        .ok_or(GenericContractError::InvalidStatusLine)?;
    if !obj.contains_key("status") || !obj.contains_key("error_class") {
        return Err(GenericContractError::InvalidStatusLine);
    }
    let parsed: RecallStatusLine =
        serde_json::from_str(line).map_err(|_| GenericContractError::InvalidStatusLine)?;
    if let Some(ref ec) = parsed.error_class
        && !is_valid_error_class(ec)
    {
        return Err(GenericContractError::InvalidStatusLine);
    }
    Ok(parsed)
}

/// Parses one JSON status line emitted by `rsia capture --tool generic`,
/// enforcing exact required keys (`status`, `error_class`), rejecting
/// duplicate or unknown keys, and requiring any non-null `error_class` to
/// match `^[a-z0-9_]{1,64}$`.
///
/// # Errors
///
/// Returns [`GenericContractError::InvalidStatusLine`] on malformed input.
pub fn parse_capture_status_line(line: &str) -> Result<CaptureStatusLine, GenericContractError> {
    reject_duplicate_json_keys(line.as_bytes())
        .map_err(|_| GenericContractError::InvalidStatusLine)?;
    let val: Value =
        serde_json::from_str(line).map_err(|_| GenericContractError::InvalidStatusLine)?;
    let obj = val
        .as_object()
        .ok_or(GenericContractError::InvalidStatusLine)?;
    if !obj.contains_key("status") || !obj.contains_key("error_class") {
        return Err(GenericContractError::InvalidStatusLine);
    }
    let parsed: CaptureStatusLine =
        serde_json::from_str(line).map_err(|_| GenericContractError::InvalidStatusLine)?;
    if let Some(ref ec) = parsed.error_class
        && !is_valid_error_class(ec)
    {
        return Err(GenericContractError::InvalidStatusLine);
    }
    Ok(parsed)
}

fn last_non_empty_line(stderr: &str) -> Result<&str, GenericContractError> {
    let trimmed = stderr.strip_suffix('\n').unwrap_or(stderr);
    let last = trimmed.rsplit('\n').next().unwrap_or("");
    if last.is_empty() {
        return Err(GenericContractError::MissingStatusLine);
    }
    Ok(last)
}

/// Extracts and strictly parses the final line of `stderr` as a generic recall
/// status line (plan2:RV-72, plan2:A2-28).
///
/// # Errors
///
/// Returns [`GenericContractError::MissingStatusLine`] or
/// [`GenericContractError::InvalidStatusLine`].
pub fn parse_last_stderr_recall_status(
    stderr: &str,
) -> Result<RecallStatusLine, GenericContractError> {
    parse_recall_status_line(last_non_empty_line(stderr)?)
}

/// Extracts and strictly parses the final line of `stderr` as a generic capture
/// status line (plan2:RV-72, plan2:A2-28).
///
/// # Errors
///
/// Returns [`GenericContractError::MissingStatusLine`] or
/// [`GenericContractError::InvalidStatusLine`].
pub fn parse_last_stderr_capture_status(
    stderr: &str,
) -> Result<CaptureStatusLine, GenericContractError> {
    parse_capture_status_line(last_non_empty_line(stderr)?)
}

/// Verifies every `<rsia_memory_context watermark="rsia-derived:<sha256>">...</rsia_memory_context>`
/// block in `stdout` per vector `host-adapter-02-memory-recall`: at least one
/// block must exist, every `<rsia_memory_context` occurrence must carry a valid
/// 64-character lowercase hex digest and matching closing tag, and the SHA-256
/// digest of all bytes strictly between each open and close tag (including
/// adjacent newlines) must equal its declared digest (plan2:ER-15, plan2:A2-28).
///
/// Returns the first verified 64-character lowercase hex digest after every
/// block in `stdout` has passed verification.
///
/// # Errors
///
/// Returns [`GenericContractError`] if no block exists or any block is
/// malformed, unclosed, or has a digest mismatch.
pub fn verify_memory_recall_watermark(stdout: &str) -> Result<String, GenericContractError> {
    let mut cursor = 0usize;
    let mut first_digest: Option<String> = None;

    while let Some(rel) = stdout[cursor..].find(WATERMARK_TAG_OPEN) {
        let open_start = cursor + rel;
        let block_rest = &stdout[open_start..];
        let Some(after_prefix) = block_rest.strip_prefix(WATERMARK_OPEN_PREFIX) else {
            return Err(GenericContractError::InvalidWatermarkDigestFormat);
        };
        let Some(declared_digest) = after_prefix.get(..64) else {
            return Err(GenericContractError::InvalidWatermarkDigestFormat);
        };
        if !declared_digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(GenericContractError::InvalidWatermarkDigestFormat);
        }
        let Some(after_digest) = after_prefix.get(64..) else {
            return Err(GenericContractError::InvalidWatermarkDigestFormat);
        };
        let Some(body_and_after) = after_digest.strip_prefix(WATERMARK_OPEN_SUFFIX) else {
            return Err(GenericContractError::InvalidWatermarkDigestFormat);
        };
        let Some(close_rel) = body_and_after.find(WATERMARK_CLOSE_TAG) else {
            return Err(GenericContractError::MissingWatermarkBlock);
        };
        let inner_bytes = &body_and_after.as_bytes()[..close_rel];

        let computed = sha256_hex(inner_bytes);
        if computed != declared_digest {
            return Err(GenericContractError::WatermarkDigestMismatch);
        }
        if first_digest.is_none() {
            first_digest = Some(computed);
        }
        cursor = open_start
            + WATERMARK_OPEN_PREFIX.len()
            + 64
            + WATERMARK_OPEN_SUFFIX.len()
            + close_rel
            + WATERMARK_CLOSE_TAG.len();
    }

    first_digest.ok_or(GenericContractError::MissingWatermarkBlock)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, GenericContractError> {
    let (pairs, rem) = hex.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return Err(GenericContractError::InvalidVectorGenerator("odd_hex_len"));
    }
    let mut out = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let s = std::str::from_utf8(pair)
            .map_err(|_| GenericContractError::InvalidVectorGenerator("hex_utf8"))?;
        let val = u8::from_str_radix(s, 16)
            .map_err(|_| GenericContractError::InvalidVectorGenerator("hex_digit"))?;
        out.push(val);
    }
    Ok(out)
}

fn json_escaped_path(workspace: &Path) -> Result<String, GenericContractError> {
    let raw = workspace
        .to_str()
        .ok_or(GenericContractError::InvalidVectorGenerator(
            "workspace_utf8",
        ))?;
    let serialized = serde_json::to_string(raw)
        .map_err(|_| GenericContractError::InvalidVectorGenerator("workspace_escape"))?;
    Ok(serialized[1..serialized.len() - 1].to_owned())
}

fn substitute_value(val: &Value, workspace_str: &str) -> Value {
    match val {
        Value::String(s) => Value::String(s.replace("${WORKSPACE}", workspace_str)),
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|v| substitute_value(v, workspace_str))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), substitute_value(v, workspace_str)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Materializes the exact stdin byte payload for a conformance vector step
/// (`stdin` or `stdin_generator`) with `${WORKSPACE}` replaced by `workspace`
/// (plan2:A2-28).
///
/// # Errors
///
/// Returns [`GenericContractError::InvalidVectorGenerator`] if the step lacks
/// a supported `stdin` or `stdin_generator` definition.
pub fn materialize_vector_stdin(
    step: &Value,
    workspace: &Path,
) -> Result<Vec<u8>, GenericContractError> {
    let ws_raw = workspace
        .to_str()
        .ok_or(GenericContractError::InvalidVectorGenerator(
            "workspace_utf8",
        ))?;
    if let Some(stdin_obj) = step.get("stdin") {
        let substituted = substitute_value(stdin_obj, ws_raw);
        return serde_json::to_vec(&substituted)
            .map_err(|_| GenericContractError::InvalidVectorGenerator("stdin_serialize"));
    }
    let generator = step
        .get("stdin_generator")
        .and_then(Value::as_object)
        .ok_or(GenericContractError::InvalidVectorGenerator(
            "missing_stdin",
        ))?;
    let ws_escaped = json_escaped_path(workspace)?;
    match generator.get("kind").and_then(Value::as_str) {
        Some("padded") => {
            let prefix = generator
                .get("prefix_utf8")
                .and_then(Value::as_str)
                .ok_or(GenericContractError::InvalidVectorGenerator("prefix_utf8"))?
                .replace("${WORKSPACE}", &ws_escaped);
            let suffix = generator
                .get("suffix_utf8")
                .and_then(Value::as_str)
                .ok_or(GenericContractError::InvalidVectorGenerator("suffix_utf8"))?
                .replace("${WORKSPACE}", &ws_escaped);
            let total_bytes_u64 = generator
                .get("total_bytes")
                .and_then(Value::as_u64)
                .ok_or(GenericContractError::InvalidVectorGenerator("total_bytes"))?;
            let total_bytes = usize::try_from(total_bytes_u64)
                .ok()
                .filter(|&n| n <= 16 * 1024 * 1024)
                .ok_or(GenericContractError::InvalidVectorGenerator("total_bytes"))?;
            let fill_hex = generator
                .get("fill_byte_hex")
                .and_then(Value::as_str)
                .ok_or(GenericContractError::InvalidVectorGenerator(
                    "fill_byte_hex",
                ))?;
            let fill_bytes = decode_hex_bytes(fill_hex)?;
            if fill_bytes.len() != 1 {
                return Err(GenericContractError::InvalidVectorGenerator(
                    "fill_byte_len",
                ));
            }
            let overhead = prefix.len() + suffix.len();
            if overhead > total_bytes {
                return Err(GenericContractError::InvalidVectorGenerator(
                    "padded_overflow",
                ));
            }
            let mut out = Vec::with_capacity(total_bytes);
            out.extend_from_slice(prefix.as_bytes());
            out.resize(total_bytes - suffix.len(), fill_bytes[0]);
            out.extend_from_slice(suffix.as_bytes());
            Ok(out)
        }
        Some("hex_prefixed") => {
            let prefix_hex = generator
                .get("prefix_hex")
                .and_then(Value::as_str)
                .ok_or(GenericContractError::InvalidVectorGenerator("prefix_hex"))?;
            let then_utf8 = generator
                .get("then_utf8")
                .and_then(Value::as_str)
                .ok_or(GenericContractError::InvalidVectorGenerator("then_utf8"))?
                .replace("${WORKSPACE}", &ws_escaped);
            let mut out = decode_hex_bytes(prefix_hex)?;
            out.extend_from_slice(then_utf8.as_bytes());
            Ok(out)
        }
        _ => Err(GenericContractError::InvalidVectorGenerator("unknown_kind")),
    }
}
