//! Hook-driven recall client behind `rsia recall` (plan2:AM-24, plan2:AM-54,
//! plan2:AM-55, plan2:D-95, plan2:D-106, plan2:D-115, plan2:ER-15,
//! plan2:RV-72, plan2:RV-73, plan2:RV-81, plan2:RV-86, plan2:RV-88).

use crate::bridge::read_token_file;
use crate::capture::{StatePaths, TripwireSet, ensure_state_dir, truncate_utf8_bytes};
use crate::mcp_config::{MAX_SCOPES, Tool, validate_loopback_endpoint};
use crate::recall_gate::{
    self, Gate, Outcome as GateOutcome, SKILL_TOO_LONG, Status as GateStatus, answered_status,
    request_n, skill_body_fits,
};
use crate::scope::{self, ScopeId, SessionId};
use evo_core::identifier;
use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Number, Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt::{self, Write as _};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Schema identifier for neutral recall hook input (plan2:AM-55).
pub const HOOK_INPUT_SCHEMA: &str = "rsia.hook_input.v1";

/// Schema identifier for persisted recall state files (plan2:RV-73, plan2:RV-81).
pub const HOOK_RECALL_STATE_SCHEMA: &str = "rsia.hook_recall_state.v1";

/// Schema identifier for persisted compaction count files (plan2:RV-76).
pub const HOOK_COMPACT_COUNT_SCHEMA: &str = "rsia.hook_compact_count.v1";

/// End-to-end budget for `rsia recall` including health check and prepare (2 s).
pub const RECALL_TOTAL_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum UTF-8 byte length of sanitized `goal` sent in `evo_prepare` (4,096 B).
pub const MAX_GOAL_BYTES: usize = 4_096;

/// Maximum hook stdin payload accepted (1 MiB).
pub const MAX_RECALL_STDIN_BYTES: usize = 1024 * 1024;

/// Maximum HTTP response body accepted from `rsia serve` (512 KiB).
const MAX_HTTP_RESPONSE_BYTES: usize = 512 * 1024;

/// Maximum number of deduplicated `finding_key` values kept in state file.
pub const MAX_OUTPUT_FINDING_KEYS: usize = 200;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd"
))]
const OPEN_NOFOLLOW_CLOEXEC: i32 = 0x0100 | 0x1000000;
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )
))]
const OPEN_NOFOLLOW_CLOEXEC: i32 = 0o100000 | 0o2000000;
#[cfg(all(
    target_os = "linux",
    not(any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    ))
))]
const OPEN_NOFOLLOW_CLOEXEC: i32 = 0o400000 | 0o2000000;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Segment requested via `--part` (plan2:D-115, plan2:RV-73).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecallPart {
    Memory,
    Skills,
    Notices,
    All,
}

impl RecallPart {
    /// Canonical CLI name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Skills => "skills",
            Self::Notices => "notices",
            Self::All => "all",
        }
    }
}

impl FromStr for RecallPart {
    type Err = RecallArgError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "memory" => Ok(Self::Memory),
            "skills" => Ok(Self::Skills),
            "notices" => Ok(Self::Notices),
            "all" => Ok(Self::All),
            _ => Err(RecallArgError("invalid_part")),
        }
    }
}

/// Argument or strict `rsia.hook_input.v1` validation error.
///
/// Always maps to CLI exit code `1` — NEVER `2` (plan2:D-106, plan2:RV-88).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecallArgError(pub &'static str);

impl RecallArgError {
    /// Stable diagnostic code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.0
    }

    /// Exit code for `rsia recall`: always `1`, never `2` (plan2:D-106).
    #[must_use]
    pub const fn cli_exit_code(&self) -> i32 {
        1
    }
}

impl fmt::Display for RecallArgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for RecallArgError {}

/// Validated arguments for `rsia recall`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecallRequestOptions {
    pub endpoint: String,
    pub token_file: PathBuf,
    pub tool: Tool,
    pub part: RecallPart,
    pub state_dir: PathBuf,
    pub bank_id: Option<String>,
    pub scopes: Vec<String>,
}

/// Parses `rsia recall` CLI flags (argv after `recall`), returning exit code 1
/// on ANY invalid argument or disallowed endpoint — NEVER exit code 2
/// (plan2:D-106, plan2:D-121, plan2:RV-88).
///
/// # Errors
///
/// Returns [`RecallArgError`] (exit code 1) without echoing any argv value.
pub fn parse_recall_cli_args<S: AsRef<str>>(
    args: &[S],
) -> Result<RecallRequestOptions, RecallArgError> {
    if !args.len().is_multiple_of(2) {
        return Err(RecallArgError("invalid_arguments"));
    }
    let mut endpoint: Option<String> = None;
    let mut token_file: Option<PathBuf> = None;
    let mut tool: Option<Tool> = None;
    let mut part: Option<RecallPart> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut bank_id: Option<String> = None;
    let mut scopes: Vec<String> = Vec::new();

    for pair in args.as_chunks::<2>().0 {
        let flag = pair[0].as_ref();
        let value = pair[1].as_ref();
        match flag {
            "--endpoint" => {
                if endpoint.is_some() || value.is_empty() {
                    return Err(RecallArgError("invalid_endpoint"));
                }
                endpoint = Some(value.to_owned());
            }
            "--token-file" => {
                if token_file.is_some() || value.is_empty() {
                    return Err(RecallArgError("invalid_token_file"));
                }
                token_file = Some(PathBuf::from(value));
            }
            "--tool" => {
                if tool.is_some() {
                    return Err(RecallArgError("invalid_tool"));
                }
                tool = Some(
                    value
                        .parse::<Tool>()
                        .map_err(|_| RecallArgError("invalid_tool"))?,
                );
            }
            "--part" => {
                if part.is_some() {
                    return Err(RecallArgError("invalid_part"));
                }
                part = Some(value.parse::<RecallPart>()?);
            }
            "--state-dir" => {
                if state_dir.is_some() || value.is_empty() {
                    return Err(RecallArgError("invalid_state_dir"));
                }
                state_dir = Some(PathBuf::from(value));
            }
            "--bank-id" => {
                if bank_id.is_some() || identifier(value).is_err() {
                    return Err(RecallArgError("invalid_bank_id"));
                }
                bank_id = Some(value.to_owned());
            }
            "--scope" => {
                if scopes.len() >= MAX_SCOPES {
                    return Err(RecallArgError("too_many_scopes"));
                }
                scope::validate_user_scope_id(value)
                    .map_err(|_| RecallArgError("invalid_scope"))?;
                scopes.push(value.to_owned());
            }
            _ => return Err(RecallArgError("unknown_argument")),
        }
    }

    let endpoint = endpoint.ok_or(RecallArgError("missing_endpoint"))?;
    // Validate loopback endpoint strictly BEFORE reading token file or network.
    validate_loopback_endpoint(&endpoint).map_err(|_| RecallArgError("invalid_endpoint"))?;

    Ok(RecallRequestOptions {
        endpoint,
        token_file: token_file.ok_or(RecallArgError("missing_token_file"))?,
        tool: tool.ok_or(RecallArgError("missing_tool"))?,
        part: part.ok_or(RecallArgError("missing_part"))?,
        state_dir: state_dir.ok_or(RecallArgError("missing_state_dir"))?,
        bank_id,
        scopes,
    })
}

/// Allowed `event` values in neutral `rsia.hook_input.v1` (plan2:AM-55).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GenericRecallEvent {
    SessionStart,
    UserPrompt,
    PostCompact,
}

/// Strictly validated `rsia.hook_input.v1` stdin payload (plan2:AM-55,
/// plan2:D-96, plan2:D-121).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenericHookInputV1 {
    pub schema: String,
    pub session_id: String,
    pub prompt: String,
    pub event: GenericRecallEvent,
    pub cwd: String,
    pub host_model: Option<String>,
    pub host_version: Option<String>,
}

/// Parses and strictly validates `rsia.hook_input.v1` stdin bytes
/// (plan2:AM-55, plan2:D-121).
///
/// # Errors
///
/// Returns [`RecallArgError`] (exit code 1, never 2).
pub fn parse_generic_hook_input(raw: &[u8]) -> Result<GenericHookInputV1, RecallArgError> {
    if raw.len() > MAX_RECALL_STDIN_BYTES {
        return Err(RecallArgError("hook_input_too_large"));
    }
    let text = std::str::from_utf8(raw).map_err(|_| RecallArgError("hook_input_invalid_utf8"))?;
    reject_duplicate_json_keys(text.as_bytes())
        .map_err(|_| RecallArgError("hook_input_duplicate_key"))?;

    // Ensure nullable fields (`host_model`, `host_version`) are explicitly present.
    let val: Value =
        serde_json::from_str(text).map_err(|_| RecallArgError("hook_input_schema_invalid"))?;
    let obj = val
        .as_object()
        .ok_or(RecallArgError("hook_input_schema_invalid"))?;
    for req in [
        "schema",
        "session_id",
        "prompt",
        "event",
        "cwd",
        "host_model",
        "host_version",
    ] {
        if !obj.contains_key(req) {
            return Err(RecallArgError("hook_input_schema_invalid"));
        }
    }

    let parsed: GenericHookInputV1 =
        serde_json::from_str(text).map_err(|_| RecallArgError("hook_input_schema_invalid"))?;
    if parsed.schema != HOOK_INPUT_SCHEMA {
        return Err(RecallArgError("hook_input_schema_invalid"));
    }
    if parsed.session_id.is_empty() || parsed.session_id.len() > 256 {
        return Err(RecallArgError("hook_input_invalid_session_id"));
    }
    if !parsed.cwd.starts_with('/') {
        return Err(RecallArgError("hook_input_relative_cwd"));
    }
    if let Some(ref m) = parsed.host_model
        && m.len() > 128
    {
        return Err(RecallArgError("hook_input_host_model_too_long"));
    }
    if let Some(ref v) = parsed.host_version
        && v.len() > 64
    {
        return Err(RecallArgError("hook_input_host_version_too_long"));
    }
    Ok(parsed)
}

/// Sanitized goal and derived idempotency key `rc:<sid>:<n>:<sha256[..16]>`
/// (plan2:AM-24, plan2:RV-81).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedRecallKey {
    pub n: u64,
    pub sanitized_goal: String,
    pub goal_sha256: String,
    pub key: String,
}

/// Redacts `raw_goal` via `tripwire` BEFORE truncating to 4,096 UTF-8 bytes on
/// a char boundary, then derives `rc:<session_id>:<n>:<sha256[..16]>`
/// (plan2:AM-24, plan2:RV-81).
#[must_use]
pub fn derive_recall_request_key(
    session_id: &str,
    compactions: u64,
    raw_goal: &str,
    tripwire: &TripwireSet,
) -> DerivedRecallKey {
    let n = request_n(compactions);
    let redacted = tripwire.redact(raw_goal);
    let sanitized_goal = truncate_utf8_bytes(&redacted, MAX_GOAL_BYTES);
    let goal_sha256 = sha256_hex(sanitized_goal.as_bytes());
    let key = format!("rc:{session_id}:{n}:{}", &goal_sha256[..16]);
    DerivedRecallKey {
        n,
        sanitized_goal,
        goal_sha256,
        key,
    }
}

/// Single notice item from v2 `evo_prepare` `notices` array (plan2:AM-54).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct NoticeItem {
    pub severity: String,
    pub kind: String,
    pub summary: String,
    pub finding_key: String,
}

/// Formats `<rsia_skill_context watermark="rsia-derived:<sha256>">\n<body>\n</rsia_skill_context>`
/// if `body` is non-empty and fits within `MAX_SKILL_BODY_UTF16` (4,400 UTF-16
/// code units). Returns `None` if empty or oversized (plan2:ER-15, plan2:D-115).
#[must_use]
pub fn format_skills_block(body: &str) -> Option<String> {
    if body.is_empty() || !skill_body_fits(body) {
        return None;
    }
    let inner = format!("\n{body}\n");
    let digest = sha256_hex(inner.as_bytes());
    Some(format!(
        "<rsia_skill_context watermark=\"rsia-derived:{digest}\">{inner}</rsia_skill_context>"
    ))
}

/// Formats unseen `notices` into `<rsia_notice watermark="rsia-derived:<sha256>">...</rsia_notice>`,
/// skipping any `finding_key` already present in `already_output`
/// (plan2:AM-54, plan2:D-95).
///
/// Returns `(rendered_block, newly_emitted_keys)` or `None` when nothing new
/// remains.
#[must_use]
pub fn format_notices_block(
    findings: &[NoticeItem],
    already_output: &[String],
) -> Option<(String, Vec<String>)> {
    let seen: BTreeSet<&str> = already_output.iter().map(String::as_str).collect();
    let mut lines = Vec::new();
    let mut newly = Vec::new();
    let mut emitted_now = BTreeSet::new();
    for item in findings {
        if seen.contains(item.finding_key.as_str())
            || !emitted_now.insert(item.finding_key.as_str())
        {
            continue;
        }
        // Full-width parentheses (`\u{FF08}` / `\u{FF09}`) match `recall-output.json` byte-for-byte.
        lines.push(format!(
            "[{}] {} {}\u{FF08}finding_key={}\u{FF09}",
            item.severity, item.kind, item.summary, item.finding_key
        ));
        newly.push(item.finding_key.clone());
    }
    if lines.is_empty() {
        return None;
    }
    let inner = format!("\n{}\n", lines.join("\n"));
    let digest = sha256_hex(inner.as_bytes());
    let block = format!("<rsia_notice watermark=\"rsia-derived:{digest}\">{inner}</rsia_notice>");
    Some((block, newly))
}

/// Joins `notices`, `skills`, and `memory` segments in canonical order,
/// omitting empty segments and separating non-empty ones with a single `\n`
/// (plan2:D-115, plan2:RV-81).
#[must_use]
pub fn join_recall_segments(notices: &str, skills: &str, memory: &str) -> String {
    let mut parts = Vec::with_capacity(3);
    for seg in [notices, skills, memory] {
        if !seg.is_empty() {
            parts.push(seg);
        }
    }
    parts.join("\n")
}

/// Wraps rendered recall context in the host tool's hook stdout envelope
/// (`recall-output.json` `wrapper_cases`), returning empty string when
/// `context` is empty (plan2:RV-81, plan2:AM-55).
#[must_use]
pub fn wrap_tool_stdout(tool: Tool, context: &str) -> String {
    if context.is_empty() {
        return String::new();
    }
    match tool {
        Tool::ClaudeCode | Tool::Codex => json!({
            "hookSpecificOutput": {
                "hookEventName": "UserPromptSubmit",
                "additionalContext": context,
            }
        })
        .to_string(),
        Tool::GeminiCli => json!({
            "hookSpecificOutput": {
                "hookEventName": "BeforeAgent",
                "additionalContext": context,
            }
        })
        .to_string(),
        Tool::Antigravity => json!({
            "injectSteps": [
                {
                    "systemMessage": {
                        "systemMessage": context,
                    }
                }
            ],
            "terminationBehavior": "",
        })
        .to_string(),
        Tool::Cursor => json!({
            "additional_context": context,
        })
        .to_string(),
        Tool::Generic | Tool::OpenCode | Tool::Pi => context.to_owned(),
    }
}

/// Full outcome of one `rsia recall` execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecallRunResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr_lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedRecallState {
    schema: String,
    n: u64,
    attempts: u32,
    #[serde(default)]
    consecutive_failures: u32,
    status: String,
    run_id: Option<String>,
    receipt_id: Option<String>,
    #[serde(default)]
    delivered_parts: Vec<String>,
    #[serde(default)]
    output_finding_keys: Vec<String>,
}

impl PersistedRecallState {
    fn to_gate(&self) -> Gate {
        let status = match self.status.as_str() {
            "delivered" => Some(GateStatus::Delivered),
            "empty" => Some(GateStatus::Empty),
            "failed" => Some(GateStatus::Failed),
            _ => None,
        };
        Gate {
            n: self.n.max(1),
            attempts: self.attempts,
            status,
            consecutive_failures: self.consecutive_failures,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompactState {
    n: u64,
    schema: String,
}

enum ParsedRecallInput {
    Compaction {
        host_session_id: String,
    },
    SkipTurnFollowup {
        host_session_id: String,
    },
    Prompt {
        host_session_id: String,
        goal: String,
        mode_recent: bool,
        cwd: Option<String>,
        host_model: Option<String>,
    },
}

fn format_model_field(val: Option<&Value>) -> Option<String> {
    match val {
        Some(Value::String(s)) if !s.is_empty() && s.len() <= 128 => Some(s.clone()),
        Some(Value::Object(map)) => {
            let provider = map
                .get("providerID")
                .or_else(|| map.get("provider"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let model_id = map
                .get("modelID")
                .or_else(|| map.get("id"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            match (provider, model_id) {
                (Some(p), Some(m)) => {
                    let combined = format!("{p}/{m}");
                    (combined.len() <= 128).then_some(combined)
                }
                (None, Some(m)) if m.len() <= 128 => Some(m.to_owned()),
                _ => None,
            }
        }
        _ => None,
    }
}

fn parse_tool_recall_input(
    tool: Tool,
    raw_stdin: &[u8],
) -> Result<ParsedRecallInput, RecallArgError> {
    if tool == Tool::Generic {
        let parsed = parse_generic_hook_input(raw_stdin)?;
        return Ok(match parsed.event {
            GenericRecallEvent::PostCompact => ParsedRecallInput::Compaction {
                host_session_id: parsed.session_id,
            },
            GenericRecallEvent::SessionStart if parsed.prompt.is_empty() => {
                ParsedRecallInput::Prompt {
                    host_session_id: parsed.session_id,
                    goal: "session_start".to_owned(),
                    mode_recent: true,
                    cwd: Some(parsed.cwd),
                    host_model: parsed.host_model,
                }
            }
            GenericRecallEvent::SessionStart | GenericRecallEvent::UserPrompt => {
                ParsedRecallInput::Prompt {
                    host_session_id: parsed.session_id,
                    goal: parsed.prompt,
                    mode_recent: false,
                    cwd: Some(parsed.cwd),
                    host_model: parsed.host_model,
                }
            }
        });
    }

    if raw_stdin.len() > MAX_RECALL_STDIN_BYTES {
        return Err(RecallArgError("hook_input_too_large"));
    }
    let text =
        std::str::from_utf8(raw_stdin).map_err(|_| RecallArgError("hook_input_invalid_utf8"))?;
    let val: Value =
        serde_json::from_str(text).map_err(|_| RecallArgError("hook_input_schema_invalid"))?;
    let obj = val
        .as_object()
        .ok_or(RecallArgError("hook_input_schema_invalid"))?;

    if matches!(tool, Tool::Pi | Tool::OpenCode)
        && obj.get("schema").and_then(Value::as_str) == Some(HOOK_INPUT_SCHEMA)
    {
        let parsed = parse_generic_hook_input(raw_stdin)?;
        return Ok(match parsed.event {
            GenericRecallEvent::PostCompact => ParsedRecallInput::Compaction {
                host_session_id: parsed.session_id,
            },
            GenericRecallEvent::SessionStart if parsed.prompt.is_empty() => {
                ParsedRecallInput::Prompt {
                    host_session_id: parsed.session_id,
                    goal: "session_start".to_owned(),
                    mode_recent: true,
                    cwd: Some(parsed.cwd),
                    host_model: parsed.host_model,
                }
            }
            GenericRecallEvent::SessionStart | GenericRecallEvent::UserPrompt => {
                ParsedRecallInput::Prompt {
                    host_session_id: parsed.session_id,
                    goal: parsed.prompt,
                    mode_recent: false,
                    cwd: Some(parsed.cwd),
                    host_model: parsed.host_model,
                }
            }
        });
    }

    if tool == Tool::Antigravity {
        let host_session_id = obj
            .get("conversationId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 256)
            .ok_or(RecallArgError("hook_input_missing_session_id"))?
            .to_owned();
        let hook_event = obj
            .get("hookEventName")
            .and_then(Value::as_str)
            .ok_or(RecallArgError("hook_input_schema_invalid"))?;
        if hook_event != "PreInvocation" {
            return Err(RecallArgError("hook_input_schema_invalid"));
        }
        if obj
            .get("invocationNum")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            > 0
        {
            return Ok(ParsedRecallInput::SkipTurnFollowup { host_session_id });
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
        let host_model = format_model_field(obj.get("modelName"));
        let prompt = obj
            .get("lastUserInput")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if prompt.is_empty() {
            return Ok(ParsedRecallInput::Prompt {
                host_session_id,
                goal: "session_start".to_owned(),
                mode_recent: true,
                cwd,
                host_model,
            });
        }
        return Ok(ParsedRecallInput::Prompt {
            host_session_id,
            goal: prompt,
            mode_recent: false,
            cwd,
            host_model,
        });
    }

    if tool == Tool::Pi {
        let host_session_id = obj
            .get("sessionId")
            .or_else(|| obj.get("session_id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 256)
            .ok_or(RecallArgError("hook_input_missing_session_id"))?
            .to_owned();
        let event = obj
            .get("event")
            .and_then(Value::as_str)
            .ok_or(RecallArgError("hook_input_schema_invalid"))?;
        if matches!(event, "session_compact" | "post_compact") {
            return Ok(ParsedRecallInput::Compaction { host_session_id });
        }
        if !matches!(
            event,
            "before_agent_start" | "user_prompt" | "session_start"
        ) {
            return Err(RecallArgError("hook_input_schema_invalid"));
        }
        let cwd = match obj.get("cwd").and_then(Value::as_str) {
            Some(p) if p.starts_with('/') => Some(p.to_owned()),
            Some(_) => return Err(RecallArgError("hook_input_relative_cwd")),
            None => None,
        };
        let host_model = format_model_field(obj.get("host_model").or_else(|| obj.get("model")));
        let prompt = obj
            .get("prompt")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let mode_recent = prompt.is_empty();
        let goal = if mode_recent {
            "session_start".to_owned()
        } else {
            prompt
        };
        return Ok(ParsedRecallInput::Prompt {
            host_session_id,
            goal,
            mode_recent,
            cwd,
            host_model,
        });
    }

    if tool == Tool::OpenCode {
        let host_session_id = obj
            .get("sessionID")
            .or_else(|| obj.get("session_id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 256)
            .ok_or(RecallArgError("hook_input_missing_session_id"))?
            .to_owned();
        let event = obj.get("event").and_then(Value::as_str).unwrap_or("");
        if matches!(event, "session.compacted" | "post_compact") {
            return Ok(ParsedRecallInput::Compaction { host_session_id });
        }
        let cwd = obj
            .get("cwd")
            .or_else(|| obj.get("directory"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let host_model = format_model_field(obj.get("host_model").or_else(|| obj.get("model")));
        let prompt = obj
            .get("prompt")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let mode_recent = prompt.is_empty();
        let goal = if mode_recent {
            "session_start".to_owned()
        } else {
            prompt
        };
        return Ok(ParsedRecallInput::Prompt {
            host_session_id,
            goal,
            mode_recent,
            cwd,
            host_model,
        });
    }

    let host_session_id = if tool == Tool::Cursor {
        obj.get("conversation_id")
            .or_else(|| obj.get("session_id"))
            .and_then(Value::as_str)
    } else {
        obj.get("session_id").and_then(Value::as_str)
    }
    .filter(|s| !s.is_empty() && s.len() <= 256)
    .ok_or(RecallArgError("hook_input_missing_session_id"))?
    .to_owned();

    let hook_event = obj
        .get("hook_event_name")
        .or_else(|| obj.get("event"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let source = obj.get("source").and_then(Value::as_str).unwrap_or("");

    if (hook_event == "SessionStart" && source == "compact") || hook_event == "post_compact" {
        return Ok(ParsedRecallInput::Compaction { host_session_id });
    }

    let cwd = obj
        .get("cwd")
        .and_then(Value::as_str)
        .or_else(|| {
            if tool == Tool::Cursor {
                obj.get("workspace_roots")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(Value::as_str)
            } else {
                None
            }
        })
        .map(str::to_owned);
    let host_model = format_model_field(obj.get("host_model").or_else(|| obj.get("model")));

    let prompt = obj
        .get("prompt")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();

    if (tool == Tool::Cursor && hook_event == "sessionStart")
        || (hook_event == "SessionStart" && prompt.is_empty())
    {
        return Ok(ParsedRecallInput::Prompt {
            host_session_id,
            goal: "session_start".to_owned(),
            mode_recent: true,
            cwd,
            host_model,
        });
    }

    Ok(ParsedRecallInput::Prompt {
        host_session_id,
        goal: prompt,
        mode_recent: false,
        cwd,
        host_model,
    })
}

fn finish_result(
    tool: Tool,
    exit_code: i32,
    stdout: String,
    mut stderr_lines: Vec<String>,
    generic_status: &'static str,
    generic_error_class: Option<&'static str>,
) -> RecallRunResult {
    if tool == Tool::Generic {
        stderr_lines.clear();
        stderr_lines.push(
            json!({
                "status": generic_status,
                "error_class": generic_error_class,
            })
            .to_string(),
        );
    }
    RecallRunResult {
        exit_code,
        stdout,
        stderr_lines,
    }
}

fn state_file_for_part(paths: &StatePaths, part: RecallPart) -> &Path {
    match part {
        RecallPart::All => &paths.recall_all,
        RecallPart::Memory => &paths.recall_memory,
        RecallPart::Skills => &paths.recall_skills,
        RecallPart::Notices => &paths.recall_notices,
    }
}

/// Reads `<session_id>.compact.json` (`rsia.hook_compact_count.v1`), returning
/// `0` when absent, unreadable, or schema-invalid (plan2:RV-76).
#[must_use]
pub fn read_compactions(path: &Path) -> u64 {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<CompactState>(&s).ok())
        .filter(|c| c.schema == HOOK_COMPACT_COUNT_SCHEMA)
        .map_or(0, |c| c.n)
}

fn atomic_write_0600(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::other("missing parent"))?;
    let pid = std::process::id();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".rsia-recall-tmp.{pid}.{seq}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(OPEN_NOFOLLOW_CLOEXEC);
    let mut file = opts.open(&tmp)?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    drop(file);
    #[cfg(unix)]
    if let Err(err) = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    let dir_file = fs::File::open(parent)?;
    dir_file.sync_all()?;
    Ok(())
}

#[derive(Deserialize)]
struct RecallHealthPayload {
    caller: Option<RecallHealthCaller>,
    memory_banks: Option<Vec<RecallHealthBank>>,
}

#[derive(Deserialize)]
struct RecallHealthCaller {
    role: String,
    ingress: Option<String>,
}

#[derive(Deserialize)]
struct RecallHealthBank {
    bank_id: String,
    bank_epoch_id: String,
    state: String,
}

/// Executes one `rsia recall` invocation within `total_timeout` (default 2 s)
/// using the injected `tripwire` ruleset (plan2:AM-24, plan2:RV-81,
/// plan2:RV-86, plan2:RV-88).
pub async fn run_recall(
    opts: &RecallRequestOptions,
    raw_stdin: &[u8],
    tripwire: &TripwireSet,
    total_timeout: Duration,
) -> RecallRunResult {
    let deadline = Instant::now() + total_timeout;
    let mut stderr_lines: Vec<String> = Vec::new();

    if validate_loopback_endpoint(&opts.endpoint).is_err() {
        stderr_lines.push("invalid_endpoint".into());
        return finish_result(
            opts.tool,
            1,
            String::new(),
            stderr_lines,
            "failed",
            Some("invalid_endpoint"),
        );
    }

    let parsed_input = match parse_tool_recall_input(opts.tool, raw_stdin) {
        Ok(input) => input,
        Err(err) => {
            let code = err.code();
            let exit = if opts.tool == Tool::Generic { 1 } else { 0 };
            stderr_lines.push(code.into());
            return finish_result(
                opts.tool,
                exit,
                String::new(),
                stderr_lines,
                "failed",
                Some(code),
            );
        }
    };

    let host_sid = match &parsed_input {
        ParsedRecallInput::Compaction { host_session_id }
        | ParsedRecallInput::SkipTurnFollowup { host_session_id }
        | ParsedRecallInput::Prompt {
            host_session_id, ..
        } => host_session_id.as_str(),
    };
    let Ok(sid): Result<SessionId, _> = scope::derive_session_id(opts.tool, host_sid) else {
        stderr_lines.push("invalid_session_id".into());
        return finish_result(
            opts.tool,
            0,
            String::new(),
            stderr_lines,
            "failed",
            Some("invalid_session_id"),
        );
    };

    if matches!(parsed_input, ParsedRecallInput::SkipTurnFollowup { .. }) {
        return finish_result(opts.tool, 0, String::new(), stderr_lines, "empty", None);
    }

    let paths = StatePaths::new(&opts.state_dir, opts.tool, &sid);
    if ensure_state_dir(&opts.state_dir).is_err() || ensure_state_dir(&paths.tool_dir).is_err() {
        stderr_lines.push("state_dir_invalid".into());
        return finish_result(
            opts.tool,
            0,
            String::new(),
            stderr_lines,
            "failed",
            Some("state_dir_invalid"),
        );
    }

    // Handle post_compact / SessionStart(compact) offline without touching network.
    if matches!(parsed_input, ParsedRecallInput::Compaction { .. }) {
        let next = read_compactions(&paths.compact).saturating_add(1);
        let bytes = serde_json::to_vec(&CompactState {
            n: next,
            schema: HOOK_COMPACT_COUNT_SCHEMA.to_owned(),
        })
        .unwrap_or_default();
        if atomic_write_0600(&paths.compact, &bytes).is_err() {
            stderr_lines.push("state_write_failed".into());
            return finish_result(
                opts.tool,
                0,
                String::new(),
                stderr_lines,
                "failed",
                Some("state_write_failed"),
            );
        }
        return finish_result(opts.tool, 0, String::new(), stderr_lines, "counted", None);
    }

    let ParsedRecallInput::Prompt {
        goal: raw_goal,
        mode_recent,
        cwd,
        host_model,
        ..
    } = parsed_input
    else {
        unreachable!()
    };

    let compactions = read_compactions(&paths.compact);
    let state_path = state_file_for_part(&paths, opts.part);
    let mut persisted: PersistedRecallState = fs::read_to_string(state_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| PersistedRecallState {
            schema: HOOK_RECALL_STATE_SCHEMA.into(),
            n: request_n(compactions),
            attempts: 0,
            consecutive_failures: 0,
            status: "empty".into(),
            run_id: None,
            receipt_id: None,
            delivered_parts: Vec::new(),
            output_finding_keys: Vec::new(),
        });

    let mut gate = persisted.to_gate();
    let target_n = request_n(compactions);
    if target_n > gate.n {
        gate.advance_to(target_n);
        persisted.delivered_parts.clear();
    }
    if !gate.sends_prepare() {
        return finish_result(opts.tool, 0, String::new(), stderr_lines, "empty", None);
    }

    let Ok(token) = read_token_file(&opts.token_file) else {
        stderr_lines.push("invalid_token_file".into());
        return finish_result(
            opts.tool,
            0,
            String::new(),
            stderr_lines,
            "failed",
            Some("invalid_token_file"),
        );
    };

    let derived = derive_recall_request_key(sid.as_str(), compactions, &raw_goal, tripwire);

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        record_and_save_failure(state_path, &mut persisted, &mut gate);
        stderr_lines.push("serve_unreachable".into());
        return finish_result(
            opts.tool,
            0,
            String::new(),
            stderr_lines,
            "failed",
            Some("serve_unreachable"),
        );
    }

    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(remaining)
        .build()
    else {
        stderr_lines.push("serve_unreachable".into());
        return finish_result(
            opts.tool,
            0,
            String::new(),
            stderr_lines,
            "failed",
            Some("serve_unreachable"),
        );
    };

    // 1. GET /v2/health within remaining 2s deadline.
    let health_url = format!("{}/v2/health", opts.endpoint);
    let health_resp = match client
        .get(&health_url)
        .bearer_auth(token.as_str())
        .timeout(deadline.saturating_duration_since(Instant::now()))
        .send()
        .await
    {
        Ok(resp) if resp.status() == reqwest::StatusCode::OK => resp,
        _ => {
            record_and_save_failure(state_path, &mut persisted, &mut gate);
            stderr_lines.push("serve_unreachable".into());
            return finish_result(
                opts.tool,
                0,
                String::new(),
                stderr_lines,
                "failed",
                Some("serve_unreachable"),
            );
        }
    };

    let Some(health_bytes) = read_bounded_response(health_resp, MAX_HTTP_RESPONSE_BYTES).await
    else {
        record_and_save_failure(state_path, &mut persisted, &mut gate);
        stderr_lines.push("serve_unreachable".into());
        return finish_result(
            opts.tool,
            0,
            String::new(),
            stderr_lines,
            "failed",
            Some("serve_unreachable"),
        );
    };
    let Ok(health) = serde_json::from_slice::<RecallHealthPayload>(&health_bytes) else {
        record_and_save_failure(state_path, &mut persisted, &mut gate);
        stderr_lines.push("health_invalid".into());
        return finish_result(
            opts.tool,
            0,
            String::new(),
            stderr_lines,
            "failed",
            Some("health_invalid"),
        );
    };
    let caller_ok = health
        .caller
        .as_ref()
        .is_some_and(|c| c.role == "agent" && c.ingress.as_deref() == Some("mcp_bridge"));
    if !caller_ok {
        record_and_save_failure(state_path, &mut persisted, &mut gate);
        stderr_lines.push("auth_or_caller_rejected".into());
        return finish_result(
            opts.tool,
            0,
            String::new(),
            stderr_lines,
            "failed",
            Some("auth_or_caller_rejected"),
        );
    }

    // 2. Bank selection (plan2:D-85, plan2:AM-24).
    let selected_bank: Option<(String, String)> = match opts.bank_id.as_deref() {
        Some(requested) => {
            let found = health.memory_banks.as_deref().and_then(|banks| {
                banks
                    .iter()
                    .find(|b| b.bank_id == requested && b.state == "active")
                    .map(|b| (b.bank_id.clone(), b.bank_epoch_id.clone()))
            });
            if found.is_none() {
                stderr_lines.push("bank_not_found".into());
            }
            found
        }
        None => {
            let active: Vec<&RecallHealthBank> = health
                .memory_banks
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .filter(|b| b.state == "active")
                .collect();
            match active.len() {
                0 => None,
                1 => Some((active[0].bank_id.clone(), active[0].bank_epoch_id.clone())),
                _ => {
                    stderr_lines.push("bank_not_selected".into());
                    None
                }
            }
        }
    };

    // 3. Resolve scope_chain if bank selected; fallback to v1 prepare if cwd scope unavailable.
    let scope_chain: Option<Vec<String>> = if selected_bank.is_some() {
        if !opts.scopes.is_empty() {
            Some(opts.scopes.clone())
        } else {
            let dir = cwd
                .as_deref()
                .map(PathBuf::from)
                .or_else(|| std::env::current_dir().ok());
            match dir
                .as_deref()
                .and_then(|p| scope::derive_project_scope_from_cwd(p).ok())
            {
                Some(proj) => Some(vec![proj.as_str().to_owned()]),
                None => {
                    stderr_lines.push(scope::PROJECT_SCOPE_UNAVAILABLE.into());
                    None
                }
            }
        }
    } else {
        None
    };

    let bank_selected = selected_bank.is_some() && scope_chain.is_some();
    let prepare_body =
        if let (Some((bank_id, bank_epoch_id)), Some(chain)) = (selected_bank, scope_chain) {
            let mut obj = json!({
                "protocol_version": 2,
                "request_key": derived.key,
                "goal": derived.sanitized_goal,
                "capabilities": ["fs_read"],
                "session_id": sid.as_str(),
                "memory": {
                    "bank_id": bank_id,
                    "bank_epoch_id": bank_epoch_id,
                    "scope_chain": chain,
                    "mode": if mode_recent { "recent" } else { "relevance" },
                }
            });
            if let Some(m) = host_model {
                obj["host_model"] = Value::String(m);
            }
            obj
        } else {
            json!({
                "request_key": derived.key,
                "goal": derived.sanitized_goal,
                "capabilities": ["fs_read"],
            })
        };

    let rem_prep = deadline.saturating_duration_since(Instant::now());
    if rem_prep.is_zero() {
        record_and_save_failure(state_path, &mut persisted, &mut gate);
        stderr_lines.push("serve_unreachable".into());
        return finish_result(
            opts.tool,
            0,
            String::new(),
            stderr_lines,
            "failed",
            Some("serve_unreachable"),
        );
    }

    let prep_url = format!("{}/v1/tools/prepare", opts.endpoint);
    let prep_resp = match client
        .post(&prep_url)
        .bearer_auth(token.as_str())
        .timeout(rem_prep)
        .json(&prepare_body)
        .send()
        .await
    {
        Ok(resp) => resp,
        Err(_) => {
            record_and_save_failure(state_path, &mut persisted, &mut gate);
            stderr_lines.push("serve_unreachable".into());
            return finish_result(
                opts.tool,
                0,
                String::new(),
                stderr_lines,
                "failed",
                Some("serve_unreachable"),
            );
        }
    };

    let status = prep_resp.status();
    let Some(prep_bytes) = read_bounded_response(prep_resp, MAX_HTTP_RESPONSE_BYTES).await else {
        record_and_save_failure(state_path, &mut persisted, &mut gate);
        stderr_lines.push("serve_unreachable".into());
        return finish_result(
            opts.tool,
            0,
            String::new(),
            stderr_lines,
            "failed",
            Some("serve_unreachable"),
        );
    };

    if status == reqwest::StatusCode::CONFLICT {
        let code = serde_json::from_slice::<Value>(&prep_bytes)
            .ok()
            .and_then(|v| v["error"]["code"].as_str().map(str::to_owned))
            .unwrap_or_else(|| "conflict".into());
        if code == "conflict" || code == "delivery_environment_mismatch" {
            gate.record(GateOutcome::Conflict);
            stderr_lines.push(code);
            return finish_result(opts.tool, 0, String::new(), stderr_lines, "empty", None);
        }
    }

    if status != reqwest::StatusCode::OK {
        record_and_save_failure(state_path, &mut persisted, &mut gate);
        stderr_lines.push("prepare_failed".into());
        return finish_result(
            opts.tool,
            0,
            String::new(),
            stderr_lines,
            "failed",
            Some("prepare_failed"),
        );
    }

    let Ok(prep_json) = serde_json::from_slice::<Value>(&prep_bytes) else {
        record_and_save_failure(state_path, &mut persisted, &mut gate);
        stderr_lines.push("prepare_invalid_json".into());
        return finish_result(
            opts.tool,
            0,
            String::new(),
            stderr_lines,
            "failed",
            Some("prepare_invalid_json"),
        );
    };

    // 4. Render requested segments in canonical order: notices -> skills -> memory.
    let already_notices = persisted.delivered_parts.iter().any(|p| p == "notices");
    let already_skills = persisted.delivered_parts.iter().any(|p| p == "skills");
    let already_memory = persisted.delivered_parts.iter().any(|p| p == "memory");

    let want_notices =
        matches!(opts.part, RecallPart::All | RecallPart::Notices) && !already_notices;
    let want_skills = matches!(opts.part, RecallPart::All | RecallPart::Skills) && !already_skills;
    let want_memory = matches!(opts.part, RecallPart::All | RecallPart::Memory) && !already_memory;

    let mut notice_seg = String::new();
    let mut newly_emitted_keys = Vec::new();
    if want_notices && let Some(raw_notices) = prep_json.get("notices").and_then(Value::as_array) {
        let items: Vec<NoticeItem> = raw_notices
            .iter()
            .filter_map(|v| serde_json::from_value::<NoticeItem>(v.clone()).ok())
            .collect();
        if let Some((block, keys)) = format_notices_block(&items, &persisted.output_finding_keys) {
            notice_seg = block;
            newly_emitted_keys = keys;
        }
    }

    let mut skill_seg = String::new();
    if want_skills && let Some(raw_skills) = prep_json.get("skills").and_then(Value::as_array) {
        let combined: String = raw_skills
            .iter()
            .filter_map(|s| s.get("content").and_then(Value::as_str))
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n\n");
        if !combined.is_empty() {
            match format_skills_block(&combined) {
                Some(block) => skill_seg = block,
                None => stderr_lines.push(SKILL_TOO_LONG.into()),
            }
        }
    }

    let mut memory_seg = String::new();
    if want_memory
        && let Some(mem_text) = prep_json
            .get("memory_context")
            .and_then(|m| m.get("text"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    {
        memory_seg = mem_text.to_owned();
    }

    let outcome = match opts.part {
        RecallPart::All => {
            answered_status(bank_selected, !memory_seg.is_empty(), !skill_seg.is_empty())
        }
        RecallPart::Memory => {
            if memory_seg.is_empty() {
                GateOutcome::Empty
            } else {
                GateOutcome::Delivered
            }
        }
        RecallPart::Skills => {
            if skill_seg.is_empty() {
                GateOutcome::Empty
            } else {
                GateOutcome::Delivered
            }
        }
        RecallPart::Notices => {
            if notice_seg.is_empty() {
                GateOutcome::Empty
            } else {
                GateOutcome::Delivered
            }
        }
    };
    gate.record(outcome);

    if !notice_seg.is_empty() && !already_notices {
        persisted.delivered_parts.push("notices".into());
    }
    if !skill_seg.is_empty() && !already_skills {
        persisted.delivered_parts.push("skills".into());
    }
    if !memory_seg.is_empty() && !already_memory {
        persisted.delivered_parts.push("memory".into());
    }
    for key in newly_emitted_keys {
        if !persisted.output_finding_keys.contains(&key) {
            persisted.output_finding_keys.push(key);
        }
    }
    if persisted.output_finding_keys.len() > MAX_OUTPUT_FINDING_KEYS {
        let drop_n = persisted.output_finding_keys.len() - MAX_OUTPUT_FINDING_KEYS;
        persisted.output_finding_keys.drain(0..drop_n);
    }

    persisted.schema = HOOK_RECALL_STATE_SCHEMA.into();
    persisted.n = gate.n;
    persisted.attempts = gate.attempts;
    persisted.consecutive_failures = gate.consecutive_failures;
    persisted.status = match gate.status {
        Some(GateStatus::Delivered) => "delivered".into(),
        Some(GateStatus::Failed) => "failed".into(),
        Some(GateStatus::Empty) | None => "empty".into(),
    };
    persisted.run_id = prep_json
        .get("run")
        .and_then(|r| r.get("id"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    persisted.receipt_id = prep_json
        .get("memory_context")
        .and_then(|m| m.get("receipt_id"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    if let Ok(state_bytes) = serde_json::to_vec(&persisted) {
        let _ = atomic_write_0600(state_path, &state_bytes);
    }

    let joined = join_recall_segments(&notice_seg, &skill_seg, &memory_seg);
    let stdout = wrap_tool_stdout(opts.tool, &joined);
    let generic_status = if joined.is_empty() {
        "empty"
    } else {
        "delivered"
    };
    finish_result(opts.tool, 0, stdout, stderr_lines, generic_status, None)
}

/// Top-level CLI entry point invoked directly from `apps/rsia` `main()` when
/// `argv[1] == "recall"` BEFORE `Cli::try_parse()`, guaranteeing exit code is
/// strictly `0` or `1` and NEVER `2` (plan2:D-106, plan2:RV-88).
pub async fn run_recall_cli(args: &[String]) -> i32 {
    let opts = match parse_recall_cli_args(args) {
        Ok(opts) => opts,
        Err(err) => {
            eprintln!("{}", err.code());
            return err.cli_exit_code();
        }
    };

    let mut stdin_bytes = Vec::new();
    let mut stdin = std::io::stdin().take((MAX_RECALL_STDIN_BYTES + 1) as u64);
    if stdin.read_to_end(&mut stdin_bytes).is_err() {
        if opts.tool == Tool::Generic {
            eprintln!(r#"{{"status":"failed","error_class":"stdin_read_error"}}"#);
            return 1;
        }
        eprintln!("stdin_read_error");
        return 0;
    }

    if opts.tool == Tool::Generic
        && let Err(err) = parse_generic_hook_input(&stdin_bytes)
    {
        eprintln!("{}", json!({"status": "failed", "error_class": err.code()}));
        return 1;
    }

    let tripwire = TripwireSet::compiled();

    let result = run_recall(&opts, &stdin_bytes, &tripwire, RECALL_TOTAL_TIMEOUT).await;
    if !result.stdout.is_empty() {
        print!("{}", result.stdout);
        let _ = std::io::stdout().flush();
    }
    for line in &result.stderr_lines {
        eprintln!("{line}");
    }
    result.exit_code
}

fn record_and_save_failure(
    state_path: &Path,
    persisted: &mut PersistedRecallState,
    gate: &mut Gate,
) {
    gate.record(GateOutcome::Failed);
    persisted.schema = HOOK_RECALL_STATE_SCHEMA.into();
    persisted.n = gate.n;
    persisted.attempts = gate.attempts;
    persisted.consecutive_failures = gate.consecutive_failures;
    persisted.status = "failed".into();
    if let Ok(bytes) = serde_json::to_vec(persisted) {
        let _ = atomic_write_0600(state_path, &bytes);
    }
}

async fn read_bounded_response(mut resp: reqwest::Response, max_bytes: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.ok()? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return None;
        }
        out.extend_from_slice(&chunk);
    }
    Some(out)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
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

// Keep unused imports clean across targets.
#[allow(dead_code)]
fn _assert_types(_: ScopeId, _: recall_gate::Status) {}
