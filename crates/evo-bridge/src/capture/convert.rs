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

fn parse_json_object_checked(raw: &[u8]) -> Result<serde_json::Map<String, Value>, CaptureError> {
    if raw.len() > MAX_HOOK_INPUT_BYTES {
        return Err(CaptureError::PayloadSchemaChanged);
    }
    let text = std::str::from_utf8(raw).map_err(|_| CaptureError::PayloadSchemaChanged)?;
    reject_duplicate_json_keys(text.as_bytes()).map_err(|_| CaptureError::PayloadSchemaChanged)?;
    let value: Value =
        serde_json::from_str(text).map_err(|_| CaptureError::PayloadSchemaChanged)?;
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(CaptureError::PayloadSchemaChanged),
    }
}

fn parse_antigravity_error_exit_code(error: &str) -> Option<i64> {
    let first_line = error.lines().next()?;
    let rest = first_line
        .strip_prefix("exit status ")
        .or_else(|| first_line.strip_prefix("Exit code "))?;
    let digits = rest.split_whitespace().next()?;
    digits.parse::<i64>().ok()
}

fn parse_antigravity_result_exit_code(result: &str) -> Option<i64> {
    let first_line = result.lines().next()?.trim_end_matches('\r');
    let code_str = first_line
        .strip_prefix("Command exited with code ")?
        .strip_suffix('.')?;
    if code_str.is_empty() {
        return None;
    }
    code_str.parse::<i64>().ok()
}

/// Maps a Codex tool name to its canonical [`ToolClass`] (plan2:D-96,
/// plan2:UV-26).
#[must_use]
pub fn codex_tool_class(tool_name: &str) -> ToolClass {
    match tool_name {
        "Bash" | "shell" | "exec_command" | "local_shell" => ToolClass::Exec,
        "apply_patch" | "Edit" | "Write" => ToolClass::Edit,
        "Read" | "read_file" => ToolClass::Read,
        "Grep" | "Glob" | "search" => ToolClass::Search,
        _ => ToolClass::Other,
    }
}

/// Converts a Codex `PostToolUse` hook payload into `[tool_call, tool_result]`
/// buffer events, failing closed with [`CaptureError::PayloadSchemaChanged`]
/// whenever `tool_response` lacks an explicit `exit_code` integer, `is_error`
/// boolean, or `success` boolean (plan2:D-96, plan2:D-106, plan2:UV-26).
///
/// # Errors
///
/// Returns [`CaptureError::PayloadSchemaChanged`] on missing required fields,
/// unsupported events, or unstructured `tool_response` values.
pub fn convert_codex_hook(raw: &[u8]) -> Result<ConvertedHookPayload, CaptureError> {
    let obj = parse_json_object_checked(raw)?;
    let host_session_id = obj
        .get("session_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .ok_or(CaptureError::PayloadSchemaChanged)?
        .to_owned();
    if obj.get("hook_event_name").and_then(Value::as_str) != Some("PostToolUse") {
        return Err(CaptureError::PayloadSchemaChanged);
    }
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

    let tool_class = codex_tool_class(tool_name);
    let tool_input = obj.get("tool_input");
    let command = tool_input
        .and_then(|v| v.get("command").or_else(|| v.get("cmd")))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let path = tool_input
        .and_then(|v| v.get("file_path").or_else(|| v.get("path")))
        .and_then(Value::as_str)
        .map(str::to_owned);

    // Fail closed unless `tool_response` is a structured object with an explicit
    // `exit_code` (integer), `is_error` (bool), or `success` (bool).
    let resp_val = obj
        .get("tool_response")
        .ok_or(CaptureError::PayloadSchemaChanged)?;
    let resp_obj = resp_val
        .as_object()
        .ok_or(CaptureError::PayloadSchemaChanged)?;
    let explicit_exit = resp_obj.get("exit_code").and_then(Value::as_i64);
    let explicit_is_error = resp_obj.get("is_error").and_then(Value::as_bool);
    let explicit_success = resp_obj.get("success").and_then(Value::as_bool);

    let (outcome, exit_code) = if let Some(code) = explicit_exit {
        let out = if code == 0 && explicit_is_error != Some(true) && explicit_success != Some(false)
        {
            Outcome::Ok
        } else {
            Outcome::Error
        };
        (out, Some(code))
    } else if let Some(is_err) = explicit_is_error {
        (if is_err { Outcome::Error } else { Outcome::Ok }, None)
    } else if let Some(ok) = explicit_success {
        (if ok { Outcome::Ok } else { Outcome::Error }, None)
    } else {
        return Err(CaptureError::PayloadSchemaChanged);
    };

    let content = if outcome == Outcome::Error {
        resp_obj
            .get("stderr")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                resp_obj
                    .get("error")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| resp_obj.get("stdout").and_then(Value::as_str))
            .map(str::to_owned)
            .or_else(|| Some(extract_text_or_compact(resp_val)))
    } else {
        resp_obj
            .get("stdout")
            .and_then(Value::as_str)
            .or_else(|| resp_obj.get("output").and_then(Value::as_str))
            .map(str::to_owned)
            .or_else(|| Some(extract_text_or_compact(resp_val)))
    };

    Ok(ConvertedHookPayload {
        host_session_id,
        cwd,
        events: vec![
            BufferEvent {
                call_id: call_id.clone(),
                command: command.clone(),
                content: None,
                exit_code: None,
                kind: EventKind::ToolCall,
                outcome: None,
                path: path.clone(),
                role: None,
                tool_class: Some(tool_class),
            },
            BufferEvent {
                call_id,
                command,
                content,
                exit_code,
                kind: EventKind::ToolResult,
                outcome: Some(outcome),
                path,
                role: None,
                tool_class: Some(tool_class),
            },
        ],
    })
}

/// Maps an Antigravity tool name to its canonical [`ToolClass`] (plan2:D-96,
/// plan2:UV-26).
#[must_use]
pub fn antigravity_tool_class(tool_name: &str) -> ToolClass {
    match tool_name {
        "run_command" => ToolClass::Exec,
        "edit_file"
        | "write_file"
        | "replace_file_content"
        | "multi_replace_file_content"
        | "write_to_file" => ToolClass::Edit,
        "read_file" | "view_file" | "view_file_outline" | "view_code_item" => ToolClass::Read,
        "grep_search" | "find_by_name" | "list_dir" | "search_files" => ToolClass::Search,
        _ => ToolClass::Other,
    }
}

/// Converts an Antigravity camelCase protojson `PostToolUse` hook payload into
/// `[tool_call, tool_result]` buffer events (plan2:D-96, plan2:D-115).
///
/// # Errors
///
/// Returns [`CaptureError::PayloadSchemaChanged`] when required camelCase
/// fields (`conversationId`, `hookEventName == "PostToolUse"`, `toolCall.name`)
/// are missing or malformed.
pub fn convert_antigravity_hook(raw: &[u8]) -> Result<ConvertedHookPayload, CaptureError> {
    let obj = parse_json_object_checked(raw)?;
    let host_session_id = obj
        .get("conversationId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .ok_or(CaptureError::PayloadSchemaChanged)?
        .to_owned();
    if obj.get("hookEventName").and_then(Value::as_str) != Some("PostToolUse") {
        return Err(CaptureError::PayloadSchemaChanged);
    }
    let cwd = obj
        .get("cwd")
        .and_then(Value::as_str)
        .or_else(|| {
            obj.get("workspacePaths")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
        })
        .map(str::to_owned);

    let tool_call = obj
        .get("toolCall")
        .and_then(Value::as_object)
        .ok_or(CaptureError::PayloadSchemaChanged)?;
    let tool_name = tool_call
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(CaptureError::PayloadSchemaChanged)?;
    if matches!(
        tool_name,
        "command_status" | "send_command_input" | "bash" | "Bash"
    ) {
        return Err(CaptureError::PayloadSchemaChanged);
    }
    let call_id = tool_call
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let args = tool_call.get("args");
    let command = args
        .and_then(|a| a.get("CommandLine").or_else(|| a.get("command")))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let path = args
        .and_then(|a| {
            a.get("Path")
                .or_else(|| a.get("TargetFile"))
                .or_else(|| a.get("file_path"))
                .or_else(|| a.get("path"))
        })
        .and_then(Value::as_str)
        .map(str::to_owned);

    let error_field = match obj.get("error") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => return Err(CaptureError::PayloadSchemaChanged),
    };
    let result_field = match obj.get("result") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => return Err(CaptureError::PayloadSchemaChanged),
    };

    let tool_class = antigravity_tool_class(tool_name);
    let (outcome, exit_code, content) = if let Some(err_str) = error_field.filter(|s| !s.is_empty())
    {
        let code = parse_antigravity_error_exit_code(err_str).or_else(|| {
            (tool_name == "run_command")
                .then(|| result_field.and_then(parse_antigravity_result_exit_code))
                .flatten()
        });
        let content = match result_field.filter(|s| !s.is_empty()) {
            Some(res_str) => Some(format!("{res_str}\n{err_str}")),
            None => Some(err_str.to_owned()),
        };
        (Outcome::Error, code, content)
    } else {
        let res_str = result_field.ok_or(CaptureError::PayloadSchemaChanged)?;
        if tool_name == "run_command" {
            // Never guess command success when `error` is empty; only
            // `run_command` parses line 1 of `result` for an exit code
            // (plan2:D-96, plan2:AM-24).
            let code = parse_antigravity_result_exit_code(res_str)
                .ok_or(CaptureError::PayloadSchemaChanged)?;
            let outcome = if code == 0 {
                Outcome::Ok
            } else {
                Outcome::Error
            };
            (outcome, Some(code), Some(res_str.to_owned()))
        } else if tool_class == ToolClass::Exec {
            return Err(CaptureError::PayloadSchemaChanged);
        } else {
            (Outcome::Ok, None, Some(res_str.to_owned()))
        }
    };

    Ok(ConvertedHookPayload {
        host_session_id,
        cwd,
        events: vec![
            BufferEvent {
                call_id: call_id.clone(),
                command: command.clone(),
                content: None,
                exit_code: None,
                kind: EventKind::ToolCall,
                outcome: None,
                path: path.clone(),
                role: None,
                tool_class: Some(tool_class),
            },
            BufferEvent {
                call_id,
                command,
                content,
                exit_code,
                kind: EventKind::ToolResult,
                outcome: Some(outcome),
                path,
                role: None,
                tool_class: Some(tool_class),
            },
        ],
    })
}

/// Maps an OpenCode V1 tool name to its canonical [`ToolClass`] (plan2:D-96,
/// plan2:UV-22).
#[must_use]
pub fn opencode_tool_class(tool_name: &str) -> ToolClass {
    match tool_name {
        "bash" => ToolClass::Exec,
        "edit" | "write" | "patch" | "multiedit" => ToolClass::Edit,
        "read" => ToolClass::Read,
        "grep" | "glob" | "list" => ToolClass::Search,
        _ => ToolClass::Other,
    }
}

/// Converts an OpenCode V1 `tool.execute.after` (or `rsia.hook_event.v1`)
/// payload into `[tool_call, tool_result]` buffer events, failing closed when a
/// `bash` execution carries neither an explicit exit code nor an explicit error
/// indicator (plan2:D-96, plan2:D-106, plan2:UV-22).
///
/// # Errors
///
/// Returns [`CaptureError::PayloadSchemaChanged`] on missing fields or
/// ambiguous `bash` outcome metadata.
pub fn convert_opencode_hook(raw: &[u8]) -> Result<ConvertedHookPayload, CaptureError> {
    let obj = parse_json_object_checked(raw)?;
    if obj.get("schema").and_then(Value::as_str) == Some(HOOK_EVENT_SCHEMA) {
        let (phase, payload) = convert_generic_hook_event(raw)?;
        if phase != CapturePhase::Event {
            return Err(CaptureError::PayloadSchemaChanged);
        }
        return Ok(payload);
    }

    let host_session_id = obj
        .get("sessionID")
        .or_else(|| obj.get("session_id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .ok_or(CaptureError::PayloadSchemaChanged)?
        .to_owned();
    let tool_name = obj
        .get("tool")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(CaptureError::PayloadSchemaChanged)?;
    let call_id = obj
        .get("callID")
        .or_else(|| obj.get("call_id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(CaptureError::PayloadSchemaChanged)?
        .to_owned();
    let cwd = obj
        .get("cwd")
        .or_else(|| obj.get("directory"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    let args = obj.get("args");
    let command = args
        .and_then(|a| a.get("command"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let path = args
        .and_then(|a| {
            a.get("filePath")
                .or_else(|| a.get("file_path"))
                .or_else(|| a.get("path"))
        })
        .and_then(Value::as_str)
        .map(str::to_owned);

    let tool_class = opencode_tool_class(tool_name);
    let metadata = obj.get("metadata").and_then(Value::as_object);
    let explicit_exit = metadata.and_then(|m| {
        m.get("exit")
            .or_else(|| m.get("exitCode"))
            .or_else(|| m.get("exit_code"))
            .and_then(Value::as_i64)
    });
    let explicit_is_error = obj.get("isError").and_then(Value::as_bool);
    let explicit_error_str = obj
        .get("error")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            metadata
                .and_then(|m| m.get("error").and_then(Value::as_str))
                .filter(|s| !s.is_empty())
        });

    let (outcome, exit_code) = if let Some(code) = explicit_exit {
        let out = if code == 0 && explicit_is_error != Some(true) && explicit_error_str.is_none() {
            Outcome::Ok
        } else {
            Outcome::Error
        };
        (out, Some(code))
    } else if explicit_is_error == Some(true) || explicit_error_str.is_some() {
        (Outcome::Error, None)
    } else if explicit_is_error == Some(false) {
        (Outcome::Ok, None)
    } else if tool_class == ToolClass::Exec {
        // Never infer bash pass/fail from unstructured output text.
        return Err(CaptureError::PayloadSchemaChanged);
    } else {
        (Outcome::Ok, None)
    };

    let content = explicit_error_str
        .or_else(|| obj.get("output").and_then(Value::as_str))
        .map(str::to_owned);

    Ok(ConvertedHookPayload {
        host_session_id,
        cwd,
        events: vec![
            BufferEvent {
                call_id: Some(call_id.clone()),
                command: command.clone(),
                content: None,
                exit_code: None,
                kind: EventKind::ToolCall,
                outcome: None,
                path: path.clone(),
                role: None,
                tool_class: Some(tool_class),
            },
            BufferEvent {
                call_id: Some(call_id),
                command,
                content,
                exit_code,
                kind: EventKind::ToolResult,
                outcome: Some(outcome),
                path,
                role: None,
                tool_class: Some(tool_class),
            },
        ],
    })
}

/// Maps a pi 1.11.0 tool name to its canonical [`ToolClass`] (plan2:D-96,
/// plan2:UV-25).
#[must_use]
pub fn pi_tool_class(tool_name: &str) -> ToolClass {
    match tool_name {
        "bash" => ToolClass::Exec,
        "read" => ToolClass::Read,
        "edit" | "write" => ToolClass::Edit,
        "grep" | "find" | "ls" => ToolClass::Search,
        _ => ToolClass::Other,
    }
}

fn extract_pi_content(val: Option<&Value>) -> String {
    match val {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// Converts either a neutral `rsia.hook_event.v1` payload or a native pi 1.11.0
/// lifecycle event (`session_start`, `tool_result`, `session_compact`,
/// `session_shutdown`) into its [`CapturePhase`] and buffer events
/// (plan2:D-96, plan2:D-115, plan2:UV-25, plan2:A2-29).
///
/// # Errors
///
/// Returns [`CaptureError`] on invalid schema, missing required fields, or
/// unsupported event names.
pub fn convert_pi_hook_event(
    raw: &[u8],
) -> Result<(CapturePhase, ConvertedHookPayload), CaptureError> {
    let obj = parse_json_object_checked(raw)?;
    if obj.get("schema").and_then(Value::as_str) == Some(HOOK_EVENT_SCHEMA) {
        return convert_generic_hook_event(raw);
    }

    let host_session_id = obj
        .get("sessionId")
        .or_else(|| obj.get("session_id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .ok_or(CaptureError::PayloadSchemaChanged)?
        .to_owned();
    let cwd = match obj.get("cwd").and_then(Value::as_str) {
        Some(p) if p.starts_with('/') => Some(p.to_owned()),
        Some(_) => return Err(CaptureError::PayloadSchemaChanged),
        None => None,
    };
    let event_name = obj
        .get("event")
        .and_then(Value::as_str)
        .ok_or(CaptureError::PayloadSchemaChanged)?;

    match event_name {
        "session_start" => Ok((
            CapturePhase::Start,
            ConvertedHookPayload {
                host_session_id,
                cwd,
                events: Vec::new(),
            },
        )),
        "session_compact" | "pre_compact" => Ok((
            CapturePhase::Compact,
            ConvertedHookPayload {
                host_session_id,
                cwd,
                events: Vec::new(),
            },
        )),
        "session_shutdown" | "session_end" => Ok((
            CapturePhase::End,
            ConvertedHookPayload {
                host_session_id,
                cwd,
                events: Vec::new(),
            },
        )),
        "assistant_turn" | "turn_end" => Ok((
            CapturePhase::Flush,
            ConvertedHookPayload {
                host_session_id,
                cwd,
                events: Vec::new(),
            },
        )),
        "tool_result" => {
            let tool_name = obj
                .get("toolName")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or(CaptureError::PayloadSchemaChanged)?;
            let call_id = obj
                .get("toolCallId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or(CaptureError::PayloadSchemaChanged)?
                .to_owned();
            let is_error = obj
                .get("isError")
                .and_then(Value::as_bool)
                .ok_or(CaptureError::PayloadSchemaChanged)?;

            let tool_class = pi_tool_class(tool_name);
            let input = obj.get("input");
            let command = input
                .and_then(|v| v.get("command"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let path = input
                .and_then(|v| v.get("path").or_else(|| v.get("file_path")))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let exit_code = obj
                .get("details")
                .and_then(|d| d.get("exitCode").or_else(|| d.get("exit_code")))
                .and_then(Value::as_i64)
                .or_else(|| {
                    if tool_class == ToolClass::Exec && !is_error {
                        Some(0)
                    } else {
                        None
                    }
                });
            let outcome = if is_error {
                Outcome::Error
            } else {
                Outcome::Ok
            };
            let content = Some(extract_pi_content(obj.get("content")));

            Ok((
                CapturePhase::Event,
                ConvertedHookPayload {
                    host_session_id,
                    cwd,
                    events: vec![
                        BufferEvent {
                            call_id: Some(call_id.clone()),
                            command: command.clone(),
                            content: None,
                            exit_code: None,
                            kind: EventKind::ToolCall,
                            outcome: None,
                            path: path.clone(),
                            role: None,
                            tool_class: Some(tool_class),
                        },
                        BufferEvent {
                            call_id: Some(call_id),
                            command,
                            content,
                            exit_code,
                            kind: EventKind::ToolResult,
                            outcome: Some(outcome),
                            path,
                            role: None,
                            tool_class: Some(tool_class),
                        },
                    ],
                },
            ))
        }
        _ => Err(CaptureError::PayloadSchemaChanged),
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
