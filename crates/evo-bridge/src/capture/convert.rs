//! Canonical capture event types, JCS JSONL formatting, Claude Code hook
//! conversion, and strict `rsia.hook_event.v1` parsing (plan2:AM-24,
//! plan2:AM-55, plan2:D-96, plan2:D-115, plan2:D-120, plan2:RV-77,
//! plan2:RV-80, plan2:UV-07).

use crate::capture::buffer::CapturePhase;
use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Number, Value};
use std::collections::BTreeSet;
use std::fmt;

/// Schema identifier for neutral capture hook input (plan2:AM-55, plan2:D-115).
pub const HOOK_EVENT_SCHEMA: &str = "rsia.hook_event.v1";

/// Maximum hook stdin payload accepted (1 MiB) (plan2:AM-55).
pub const MAX_HOOK_INPUT_BYTES: usize = 1024 * 1024;

/// Structured errors for `rsia capture` conversion, validation, and buffering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureError {
    InvalidArgument(&'static str),
    PayloadSchemaChanged,
    InvalidHookInput(&'static str),
    StateDirInvalid,
    LockContended,
    IoError,
    TripwireUnavailable,
    EmptyBuffer,
}

impl CaptureError {
    /// Stable machine-readable diagnostic code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidArgument(code) => code,
            Self::PayloadSchemaChanged => "payload_schema_changed",
            Self::InvalidHookInput(code) => code,
            Self::StateDirInvalid => "state_dir_invalid",
            Self::LockContended => "lock_contended",
            Self::IoError => "capture_io_error",
            Self::TripwireUnavailable => "tripwire_rules_unavailable",
            Self::EmptyBuffer => "empty_buffer",
        }
    }

    /// Exit code for `rsia capture`: `1` for invalid arguments or generic hook
    /// input contract violations, `0` for runtime/operational failures (NEVER
    /// returns `2`) (plan2:D-121, plan2:AM-55).
    #[must_use]
    pub const fn cli_exit_code(&self) -> i32 {
        match self {
            Self::InvalidArgument(_) | Self::InvalidHookInput(_) => 1,
            Self::PayloadSchemaChanged
            | Self::StateDirInvalid
            | Self::LockContended
            | Self::IoError
            | Self::TripwireUnavailable
            | Self::EmptyBuffer => 0,
        }
    }
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for CaptureError {}

/// Canonical `kind` values in capture buffer and `ingest_trace` events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Message,
    ToolCall,
    ToolResult,
    FileChange,
}

/// Canonical `tool_class` values (plan2:AM-24, plan2:UV-07).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolClass {
    Exec,
    Read,
    Search,
    Edit,
    Other,
}

impl ToolClass {
    /// Canonical snake_case string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exec => "exec",
            Self::Read => "read",
            Self::Search => "search",
            Self::Edit => "edit",
            Self::Other => "other",
        }
    }
}

/// Canonical `outcome` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Ok,
    Error,
}

impl Outcome {
    /// Canonical snake_case string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Error => "error",
        }
    }
}

/// 9-key buffer entry stored per line in `<session_id>.events.jsonl` in exact
/// alphabetical JCS field order (plan2:AM-24, plan2:RV-80).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BufferEvent {
    pub call_id: Option<String>,
    pub command: Option<String>,
    pub content: Option<String>,
    pub exit_code: Option<i64>,
    pub kind: EventKind,
    pub outcome: Option<Outcome>,
    pub path: Option<String>,
    pub role: Option<String>,
    pub tool_class: Option<ToolClass>,
}

impl BufferEvent {
    /// Serializes this buffer entry as canonical 9-key JCS followed by `\n`
    /// (plan2:RV-80).
    #[must_use]
    pub fn to_buffer_line_utf8(&self) -> String {
        let mut s = serde_json::to_string(self)
            .expect("serializing BufferEvent to canonical JSON is infallible");
        s.push('\n');
        s
    }

    /// Promotes this buffer entry into a 10-key [`TraceEvent`] with the given
    /// `event_index`.
    #[must_use]
    pub fn into_trace_event(self, event_index: u32) -> TraceEvent {
        TraceEvent {
            call_id: self.call_id,
            command: self.command,
            content: self.content,
            event_index,
            exit_code: self.exit_code,
            kind: self.kind,
            outcome: self.outcome,
            path: self.path,
            role: self.role,
            tool_class: self.tool_class,
        }
    }
}

/// 10-key trace event emitted in `ingest_trace` and trusted-trace JSONL lines
/// in exact alphabetical JCS field order (plan2:D-97, plan2:D-120).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceEvent {
    pub call_id: Option<String>,
    pub command: Option<String>,
    pub content: Option<String>,
    pub event_index: u32,
    pub exit_code: Option<i64>,
    pub kind: EventKind,
    pub outcome: Option<Outcome>,
    pub path: Option<String>,
    pub role: Option<String>,
    pub tool_class: Option<ToolClass>,
}

impl TraceEvent {
    /// Serializes this trace event as canonical 10-key JCS followed by `\n`
    /// (plan2:D-120).
    #[must_use]
    pub fn to_event_line_utf8(&self) -> String {
        let mut s = serde_json::to_string(self)
            .expect("serializing TraceEvent to canonical JSON is infallible");
        s.push('\n');
        s
    }
}

impl From<TraceEvent> for BufferEvent {
    fn from(ev: TraceEvent) -> Self {
        Self {
            call_id: ev.call_id,
            command: ev.command,
            content: ev.content,
            exit_code: ev.exit_code,
            kind: ev.kind,
            outcome: ev.outcome,
            path: ev.path,
            role: ev.role,
            tool_class: ev.tool_class,
        }
    }
}

/// Result of converting a host hook payload into canonical buffer entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConvertedHookPayload {
    pub host_session_id: String,
    pub cwd: Option<String>,
    pub events: Vec<BufferEvent>,
}

/// Maps a Claude Code tool name to its canonical [`ToolClass`]
/// (plan2:AM-24, plan2:UV-07).
#[must_use]
pub fn claude_tool_class(tool_name: &str) -> ToolClass {
    match tool_name {
        "Bash" => ToolClass::Exec,
        "Edit" | "Write" | "NotebookEdit" => ToolClass::Edit,
        "Read" => ToolClass::Read,
        "Grep" | "Glob" => ToolClass::Search,
        _ => ToolClass::Other,
    }
}

/// Extracts `Exit code <n>` ONLY from the first line of a Claude Code
/// `PostToolUseFailure` error string (plan2:UV-07).
#[must_use]
pub fn parse_claude_first_line_exit_code(error: &str) -> Option<i64> {
    let first_line = error.lines().next()?;
    let rest = first_line.strip_prefix("Exit code ")?;
    let digits = rest.split_whitespace().next()?;
    digits.parse::<i64>().ok()
}

/// Converts a Claude Code `PostToolUse` or `PostToolUseFailure` JSON hook
/// payload into `[tool_call, tool_result]` buffer events (plan2:AM-24,
/// plan2:UV-07).
///
/// Missing required fields or unexpected event names fail closed with
/// [`CaptureError::PayloadSchemaChanged`] without guessing fields.
///
/// # Errors
///
/// Returns [`CaptureError::PayloadSchemaChanged`] if the payload exceeds 1 MiB,
/// is invalid UTF-8/JSON, or does not carry the expected Claude Code hook
/// schema fields.
pub fn convert_claude_code_hook(raw: &[u8]) -> Result<ConvertedHookPayload, CaptureError> {
    if raw.len() > MAX_HOOK_INPUT_BYTES {
        return Err(CaptureError::PayloadSchemaChanged);
    }
    let text = std::str::from_utf8(raw).map_err(|_| CaptureError::PayloadSchemaChanged)?;
    reject_duplicate_json_keys(text.as_bytes()).map_err(|_| CaptureError::PayloadSchemaChanged)?;
    let value: Value =
        serde_json::from_str(text).map_err(|_| CaptureError::PayloadSchemaChanged)?;
    let obj = value
        .as_object()
        .ok_or(CaptureError::PayloadSchemaChanged)?;

    let host_session_id = obj
        .get("session_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(CaptureError::PayloadSchemaChanged)?
        .to_owned();
    let hook_event_name = obj
        .get("hook_event_name")
        .and_then(Value::as_str)
        .ok_or(CaptureError::PayloadSchemaChanged)?;
    let tool_name = obj
        .get("tool_name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(CaptureError::PayloadSchemaChanged)?;

    let cwd = obj.get("cwd").and_then(Value::as_str).map(str::to_owned);
    let call_id = obj
        .get("tool_use_id")
        .and_then(Value::as_str)
        .map(str::to_owned);

    let tool_class = claude_tool_class(tool_name);
    let tool_input = obj.get("tool_input");
    let command = tool_input
        .and_then(|v| v.get("command"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let path = tool_input
        .and_then(|v| v.get("file_path").or_else(|| v.get("path")))
        .and_then(Value::as_str)
        .map(str::to_owned);

    let (outcome, exit_code, content) = match hook_event_name {
        "PostToolUse" => {
            let content = obj.get("tool_response").map(extract_text_or_compact);
            (Outcome::Ok, Some(0), content)
        }
        "PostToolUseFailure" => {
            let err_str = obj
                .get("error")
                .and_then(Value::as_str)
                .ok_or(CaptureError::PayloadSchemaChanged)?;
            let code = parse_claude_first_line_exit_code(err_str);
            (Outcome::Error, code, Some(err_str.to_owned()))
        }
        _ => return Err(CaptureError::PayloadSchemaChanged),
    };

    let call_event = BufferEvent {
        call_id: call_id.clone(),
        command: command.clone(),
        content: None,
        exit_code: None,
        kind: EventKind::ToolCall,
        outcome: None,
        path: path.clone(),
        role: None,
        tool_class: Some(tool_class),
    };
    let result_event = BufferEvent {
        call_id,
        command,
        content,
        exit_code,
        kind: EventKind::ToolResult,
        outcome: Some(outcome),
        path,
        role: None,
        tool_class: Some(tool_class),
    };

    Ok(ConvertedHookPayload {
        host_session_id,
        cwd,
        events: vec![call_event, result_event],
    })
}

fn extract_text_or_compact(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Object(map) => {
            if let Some(stdout) = map.get("stdout").and_then(Value::as_str) {
                stdout.to_owned()
            } else {
                serde_json::to_string(v).unwrap_or_default()
            }
        }
        _ => serde_json::to_string(v).unwrap_or_default(),
    }
}

/// The five allowed `event` values in `rsia.hook_event.v1` (plan2:AM-55,
/// plan2:D-115, plan2:RV-77).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GenericEventKind {
    SessionStart,
    ToolResult,
    AssistantTurn,
    PreCompact,
    SessionEnd,
}

impl GenericEventKind {
    /// Maps the neutral event name to its corresponding [`CapturePhase`]
    /// (plan2:RV-77).
    #[must_use]
    pub const fn phase(self) -> CapturePhase {
        match self {
            Self::SessionStart => CapturePhase::Start,
            Self::ToolResult => CapturePhase::Event,
            Self::AssistantTurn => CapturePhase::Flush,
            Self::PreCompact => CapturePhase::Compact,
            Self::SessionEnd => CapturePhase::End,
        }
    }
}

/// Strictly validated `payload` object for `rsia.hook_event.v1` when
/// `event == "tool_result"` (all 7 keys required, unknown keys rejected).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenericToolPayload {
    pub tool_class: ToolClass,
    pub call_id: String,
    pub command: Option<String>,
    pub path: Option<String>,
    pub outcome: Outcome,
    pub exit_code: Option<i64>,
    pub content: String,
}

/// Strictly validated neutral `rsia.hook_event.v1` input (plan2:AM-55,
/// plan2:D-115, plan2:D-121).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenericHookEventV1 {
    pub schema: String,
    pub session_id: String,
    pub event: GenericEventKind,
    pub cwd: String,
    pub payload: Option<GenericToolPayload>,
}

impl GenericHookEventV1 {
    /// Returns the capture phase corresponding to `self.event`.
    #[must_use]
    pub const fn phase(&self) -> CapturePhase {
        self.event.phase()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGenericHookEvent {
    schema: String,
    session_id: String,
    event: GenericEventKind,
    cwd: String,
    #[serde(default)]
    payload: Option<Value>,
}

/// Parses and strictly validates `rsia.hook_event.v1` stdin bytes:
/// `<= 1 MiB`, valid UTF-8, unique JSON keys, no unknown or missing keys,
/// absolute `cwd`, valid 5-value `event`, and required 7-key `payload` when
/// `event == "tool_result"` (plan2:AM-55, plan2:D-115, plan2:D-121).
///
/// # Errors
///
/// Returns [`CaptureError::InvalidHookInput`] (exit code 1, never 2).
pub fn parse_generic_hook_event(raw: &[u8]) -> Result<GenericHookEventV1, CaptureError> {
    if raw.len() > MAX_HOOK_INPUT_BYTES {
        return Err(CaptureError::InvalidHookInput("hook_input_too_large"));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| CaptureError::InvalidHookInput("hook_input_invalid_utf8"))?;
    reject_duplicate_json_keys(text.as_bytes())
        .map_err(|_| CaptureError::InvalidHookInput("hook_input_duplicate_key"))?;

    // Check raw presence of nullable keys inside `payload` before typed parse.
    let parsed: RawGenericHookEvent = serde_json::from_str(text)
        .map_err(|_| CaptureError::InvalidHookInput("hook_input_schema_invalid"))?;

    if parsed.schema != HOOK_EVENT_SCHEMA {
        return Err(CaptureError::InvalidHookInput("hook_input_schema_invalid"));
    }
    if parsed.session_id.is_empty() || parsed.session_id.len() > 256 {
        return Err(CaptureError::InvalidHookInput(
            "hook_input_invalid_session_id",
        ));
    }
    if !parsed.cwd.starts_with('/') {
        return Err(CaptureError::InvalidHookInput("hook_input_relative_cwd"));
    }

    let payload = match parsed.event {
        GenericEventKind::ToolResult => {
            let val = parsed
                .payload
                .ok_or(CaptureError::InvalidHookInput("hook_input_missing_payload"))?;
            let obj = val
                .as_object()
                .ok_or(CaptureError::InvalidHookInput("hook_input_invalid_payload"))?;
            for required_key in [
                "tool_class",
                "call_id",
                "command",
                "path",
                "outcome",
                "exit_code",
                "content",
            ] {
                if !obj.contains_key(required_key) {
                    return Err(CaptureError::InvalidHookInput(
                        "hook_input_missing_payload_key",
                    ));
                }
            }
            let typed: GenericToolPayload = serde_json::from_value(val)
                .map_err(|_| CaptureError::InvalidHookInput("hook_input_invalid_payload"))?;
            Some(typed)
        }
        _ => None,
    };

    Ok(GenericHookEventV1 {
        schema: parsed.schema,
        session_id: parsed.session_id,
        event: parsed.event,
        cwd: parsed.cwd,
        payload,
    })
}

/// Parses a `rsia.hook_event.v1` payload and converts any `tool_result` into
/// `[tool_call, tool_result]` buffer events (plan2:AM-55, plan2:RV-77).
///
/// # Errors
///
/// Returns [`CaptureError::InvalidHookInput`] on schema or framing violations.
pub fn convert_generic_hook_event(
    raw: &[u8],
) -> Result<(CapturePhase, ConvertedHookPayload), CaptureError> {
    let parsed = parse_generic_hook_event(raw)?;
    let phase = parsed.phase();
    let events = match parsed.payload {
        Some(p) => vec![
            BufferEvent {
                call_id: Some(p.call_id.clone()),
                command: p.command.clone(),
                content: None,
                exit_code: None,
                kind: EventKind::ToolCall,
                outcome: None,
                path: p.path.clone(),
                role: None,
                tool_class: Some(p.tool_class),
            },
            BufferEvent {
                call_id: Some(p.call_id),
                command: p.command,
                content: Some(p.content),
                exit_code: p.exit_code,
                kind: EventKind::ToolResult,
                outcome: Some(p.outcome),
                path: p.path,
                role: None,
                tool_class: Some(p.tool_class),
            },
        ],
        None => Vec::new(),
    };
    Ok((
        phase,
        ConvertedHookPayload {
            host_session_id: parsed.session_id,
            cwd: Some(parsed.cwd),
            events,
        },
    ))
}

fn reject_duplicate_json_keys(bytes: &[u8]) -> Result<(), serde_json::Error> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    UniqueJson::deserialize(&mut de)?;
    de.end()
}

struct UniqueJson;

impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(UniqueJsonVisitor)
    }
}

struct UniqueJsonVisitor;

impl<'de> Visitor<'de> for UniqueJsonVisitor {
    type Value = UniqueJson;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("JSON with unique object keys")
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(UniqueJson)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(UniqueJson)
    }

    fn visit_bool<E>(self, _v: bool) -> Result<Self::Value, E> {
        Ok(UniqueJson)
    }

    fn visit_i64<E>(self, _v: i64) -> Result<Self::Value, E> {
        Ok(UniqueJson)
    }

    fn visit_u64<E>(self, _v: u64) -> Result<Self::Value, E> {
        Ok(UniqueJson)
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Number::from_f64(v)
            .map(|_| UniqueJson)
            .ok_or_else(|| E::custom("non-finite number"))
    }

    fn visit_str<E>(self, _v: &str) -> Result<Self::Value, E> {
        Ok(UniqueJson)
    }

    fn visit_string<E>(self, _v: String) -> Result<Self::Value, E> {
        Ok(UniqueJson)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while seq.next_element::<UniqueJson>()?.is_some() {}
        Ok(UniqueJson)
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut keys = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !keys.insert(key) {
                return Err(serde::de::Error::custom("duplicate JSON key"));
            }
            map.next_value::<UniqueJson>()?;
        }
        Ok(UniqueJson)
    }
}
