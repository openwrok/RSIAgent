//! End-to-end `rsia capture` lifecycle orchestration: CLI parsing, `run_id`
//! lookup, `start` + legacy-session sweep, `rsia-checkpoint` capture & cleanup,
//! `pending` resend / `rejected-<n>` quarantine, `/v1/host/memory/ingest_trace`,
//! `/v1/host/memory/promote_scope`, and `/v1/host/trace` submission
//! (plan2:AM-11, plan2:AM-24, plan2:AM-32, plan2:AM-57, plan2:D-64, plan2:D-83,
//! plan2:D-97, plan2:D-115, plan2:D-120, plan2:D-121, plan2:ER-27, plan2:RV-58,
//! plan2:RV-67, plan2:RV-73, plan2:RV-76, plan2:RV-77, plan2:RV-80).

use crate::bridge::read_token_file;
use crate::capture::buffer::{
    CapturePhase, FLUSH_THRESHOLD_BYTES, FLUSH_THRESHOLD_EVENTS, LOCK_WAIT_TIMEOUT,
    MAX_EVENTS_PER_BATCH, MAX_INGEST_REQUEST_BYTES, MEMORY_INGEST_SCHEMA, PrintRequestOptions,
    STALE_STATE_AGE, StatePaths, acquire_session_lock, atomic_write_0600, attestation_digest,
    build_print_request, count_buffer_events_locked, derive_ingest_id, derive_intent_id,
    ensure_state_dir, ensure_state_tree, open_state_file_read_nofollow, peek_flush_threshold,
    prune_stale_state_files, read_buffer_bytes_and_events_unlocked, remove_empty_buffer_locked,
    remove_file_and_sync_dir, run_compact_phase, run_event_phase, sync_parent_dir,
    validate_capture_scopes, verify_existing_state_file, write_remaining_events_unlocked,
};
use crate::capture::convert::{
    BufferEvent, CaptureError, GenericEventKind, MAX_HOOK_INPUT_BYTES, Outcome, TraceEvent,
    convert_pi_hook_event, parse_generic_hook_event,
};
use crate::capture::normalize::truncate_utf8_bytes;
use crate::capture::tripwire::TripwireSet;
use crate::capture::trusted_trace::{
    TRACE_QUOTA_LOCK_TIMEOUT, TraceQuotaOutcome, TrustedTraceBuildError,
    build_trusted_trace_submission_with_stats, try_consume_trace_quota, utc_today_string,
};
use crate::mcp_config::{Tool, validate_loopback_endpoint};
use crate::recall::HOOK_RECALL_STATE_SCHEMA;
use crate::scope::{self, ScopeId, SessionId};
use evo_core::identifier;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

/// Wire schema version for `POST /v1/host/memory/promote_scope` (plan2:D-83).
pub const MEMORY_PROMOTE_SCHEMA: &str = "rsia.memory_promote.v1";

/// Canonical preimage schema for `promote_scope` `payload_sha256` (plan2:RV-67).
pub const MEMORY_PROMOTION_PAYLOAD_SCHEMA: &str = "rsia.memory_promotion_payload.v1";

/// Client-local session capture metadata schema (`<sid>.capture.json`).
pub const HOOK_CAPTURE_STATE_SCHEMA: &str = "rsia.hook_capture_state.v1";

/// Total wall-clock budget for `start` and `end` phases (9 seconds) (plan2:RV-77).
pub const CAPTURE_PHASE_TIMEOUT: Duration = Duration::from_secs(9);

/// Timeout per `rsia-checkpoint` invocation (8 seconds) (plan2:RV-77).
pub const CHECKPOINT_TIMEOUT: Duration = Duration::from_secs(8);

/// Maximum `rsia-checkpoint diff-verify` patch size (1 MiB) (plan2:D-115).
pub const MAX_DIFF_BYTES: usize = 1_048_576;

/// Default 503 retry backoffs (1 s, 2 s, 4 s — at most 3 retries) (plan2:D-115).
pub const RETRY_503_BACKOFFS: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
];

/// Default idle threshold for legacy session end sweep during `start` (30 min).
pub const LEGACY_SESSION_IDLE_AGE: Duration = Duration::from_secs(30 * 60);

/// Retention age for buffered events without an available `run_id` (7 days).
pub const UNLINKED_BUFFER_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Maximum retained `rejected-<seq>.json` quarantined pending files (plan2:ER-27).
pub const MAX_REJECTED_PENDING_FILES: usize = 10;

/// Maximum HTTP response size accepted from `rsia serve` (512 KiB).
const MAX_HTTP_RESPONSE_BYTES: usize = 512 * 1024;

/// Maximum promoted records per `promote_scope` call (schema `maxItems: 50`).
const MAX_PROMOTE_RECORDS: usize = 50;

/// CLI argument validation error for `rsia capture`. Always maps to exit code 1
/// (NEVER 2) (plan2:D-121).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureArgError(pub &'static str);

impl CaptureArgError {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.0
    }

    #[must_use]
    pub const fn cli_exit_code(&self) -> i32 {
        1
    }
}

/// Parsed CLI options for `rsia capture`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureCliOptions {
    pub tool: Tool,
    pub phase: Option<CapturePhase>,
    pub endpoint: Option<String>,
    pub host_token_file: Option<PathBuf>,
    pub state_dir: PathBuf,
    pub bank_id: Option<String>,
    pub scope: Option<ScopeId>,
    pub no_diff: bool,
    pub no_trace: bool,
    pub print_request: bool,
}

/// Parses `rsia capture` arguments strictly without clap so invalid arguments
/// or non-loopback endpoints ALWAYS exit 1 and NEVER exit 2 (plan2:D-121).
///
/// # Errors
///
/// Returns [`CaptureArgError`] (exit code 1).
pub fn parse_capture_cli_args(args: &[String]) -> Result<CaptureCliOptions, CaptureArgError> {
    let mut tool: Option<Tool> = None;
    let mut phase: Option<CapturePhase> = None;
    let mut endpoint: Option<String> = None;
    let mut host_token_file: Option<PathBuf> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut bank_id: Option<String> = None;
    let mut scopes: Vec<String> = Vec::new();
    let mut no_diff = false;
    let mut no_trace = false;
    let mut print_request = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--no-diff" => {
                no_diff = true;
                i += 1;
                continue;
            }
            "--no-trace" => {
                no_trace = true;
                i += 1;
                continue;
            }
            "--print-request" => {
                print_request = true;
                i += 1;
                continue;
            }
            _ => {}
        }

        let (flag, value) = if let Some((f, v)) = arg.split_once('=') {
            i += 1;
            (f, v)
        } else {
            let Some(v) = args.get(i + 1) else {
                return Err(CaptureArgError("missing_argument_value"));
            };
            i += 2;
            (arg, v.as_str())
        };

        match flag {
            "--tool" => {
                if tool.is_some() {
                    return Err(CaptureArgError("invalid_tool"));
                }
                tool = Some(
                    value
                        .parse::<Tool>()
                        .map_err(|_| CaptureArgError("invalid_tool"))?,
                );
            }
            "--phase" => {
                if phase.is_some() {
                    return Err(CaptureArgError("invalid_phase"));
                }
                phase =
                    Some(CapturePhase::parse(value).map_err(|_| CaptureArgError("invalid_phase"))?);
            }
            "--endpoint" => {
                if endpoint.is_some() {
                    return Err(CaptureArgError("invalid_endpoint"));
                }
                endpoint = Some(value.to_owned());
            }
            "--host-token-file" => {
                if host_token_file.is_some() || value.is_empty() {
                    return Err(CaptureArgError("invalid_host_token_file"));
                }
                host_token_file = Some(PathBuf::from(value));
            }
            "--state-dir" => {
                if state_dir.is_some() || value.is_empty() {
                    return Err(CaptureArgError("invalid_state_dir"));
                }
                state_dir = Some(PathBuf::from(value));
            }
            "--bank-id" => {
                if bank_id.is_some() || identifier(value).is_err() {
                    return Err(CaptureArgError("invalid_bank_id"));
                }
                bank_id = Some(value.to_owned());
            }
            "--scope" => {
                scopes.push(value.to_owned());
            }
            _ => return Err(CaptureArgError("unknown_argument")),
        }
    }

    let tool = tool.ok_or(CaptureArgError("missing_tool"))?;
    let state_dir = state_dir.ok_or(CaptureArgError("missing_state_dir"))?;
    let scope = validate_capture_scopes(&scopes).map_err(|err| match err {
        CaptureError::InvalidArgument(code) => CaptureArgError(code),
        _ => CaptureArgError("invalid_scope"),
    })?;

    if let Some(ref ep) = endpoint {
        // Strictly validate loopback literal BEFORE touching token files, buffer, or network.
        validate_loopback_endpoint(ep).map_err(|_| CaptureArgError("invalid_endpoint"))?;
    }

    if !matches!(tool, Tool::Generic | Tool::Pi) && phase.is_none() {
        return Err(CaptureArgError("missing_phase"));
    }

    if print_request && phase.is_some_and(|p| p != CapturePhase::End) {
        return Err(CaptureArgError("print_request_requires_end_phase"));
    }

    if !print_request {
        let needs_network_config = matches!(
            phase,
            Some(CapturePhase::Start | CapturePhase::Flush | CapturePhase::End)
        ) || (tool == Tool::Pi
            && matches!(phase, None | Some(CapturePhase::Event)));
        if needs_network_config {
            if endpoint.is_none() {
                return Err(CaptureArgError("missing_endpoint"));
            }
            if host_token_file.is_none() {
                return Err(CaptureArgError("missing_host_token_file"));
            }
        }
    }

    Ok(CaptureCliOptions {
        tool,
        phase,
        endpoint,
        host_token_file,
        state_dir,
        bank_id,
        scope,
        no_diff,
        no_trace,
        print_request,
    })
}

/// Recall state file from which `run_id` was resolved, ordered per
/// `state-filenames.json#run_id_source` (`recall -> memory -> skills`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunIdSource {
    Recall,
    Memory,
    Skills,
}

impl RunIdSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Recall => "recall",
            Self::Memory => "memory",
            Self::Skills => "skills",
        }
    }
}

#[derive(Deserialize)]
struct RecallRunIdView {
    schema: Option<String>,
    run_id: Option<String>,
}

/// Looks up `run_id` across `<sid>.recall.json`, `<sid>.memory.json`, and
/// `<sid>.skills.json` in normative precedence order (`notices.json` is never
/// consulted) (plan2:RV-73, plan2:RV-76, plan2:RV-80).
#[must_use]
pub fn resolve_session_run_id(paths: &StatePaths) -> Option<(RunIdSource, String)> {
    let candidates = [
        (RunIdSource::Recall, &paths.recall_all),
        (RunIdSource::Memory, &paths.recall_memory),
        (RunIdSource::Skills, &paths.recall_skills),
    ];
    for (source, path) in candidates {
        let Ok(Some(mut file)) = open_state_file_read_nofollow(path) else {
            continue;
        };
        let mut raw = String::new();
        if file.read_to_string(&mut raw).is_err() {
            continue;
        }
        let Ok(parsed) = serde_json::from_str::<RecallRunIdView>(&raw) else {
            continue;
        };
        if parsed.schema.as_deref() != Some(HOOK_RECALL_STATE_SCHEMA) {
            continue;
        }
        if let Some(run_id) = parsed.run_id
            && identifier(&run_id).is_ok()
        {
            return Some((source, run_id));
        }
    }
    None
}

/// One record entry selected for `POST /v1/host/memory/promote_scope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromoteRecordSelection {
    pub content_sha256: String,
    pub record_id: String,
}

#[derive(Serialize)]
struct PromotionPayloadPreimage<'a> {
    acceptance_attestation_digest: &'a str,
    bank_id: &'a str,
    schema: &'static str,
    selected_records: &'a [PromoteRecordSelection],
    source_run_id: &'a str,
    source_scope: &'a str,
    target_scope: &'a str,
}

/// Computes canonical `payload_sha256` for `POST /v1/host/memory/promote_scope`
/// by sorting `selected_records` by `record_id` ascending and hashing the JCS
/// `rsia.memory_promotion_payload.v1` preimage (plan2:D-64, plan2:RV-67).
#[must_use]
pub fn compute_promotion_payload_sha256(
    bank_id: &str,
    source_run_id: &str,
    source_scope: &str,
    target_scope: &str,
    selected_records: &[PromoteRecordSelection],
    acceptance_attestation_digest: &str,
) -> String {
    let mut sorted = selected_records.to_vec();
    sorted.sort_by(|a, b| a.record_id.cmp(&b.record_id));
    let preimage = PromotionPayloadPreimage {
        acceptance_attestation_digest,
        bank_id,
        schema: MEMORY_PROMOTION_PAYLOAD_SCHEMA,
        selected_records: &sorted,
        source_run_id,
        source_scope,
        target_scope,
    };
    let jcs = serde_json::to_vec(&preimage)
        .expect("serializing promotion payload preimage is infallible");
    sha256_hex(&jcs)
}

/// Client-local session lifecycle metadata persisted with mode `0600` at
/// `<state-dir>/<tool>/<session_id>.capture.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureSessionState {
    pub schema: String,
    pub next_batch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_trimmed_batch: Option<u64>,
    pub ended: bool,
    pub worktree_root: Option<String>,
    pub checkpoint_state_dir: Option<String>,
    pub pre_tree_sha: Option<String>,
    pub post_tree_sha: Option<String>,
    pub post_worktree_state_sha256: Option<String>,
    #[serde(default)]
    pub post_gap_reasons: Vec<String>,
    pub scope_id: Option<String>,
}

impl Default for CaptureSessionState {
    fn default() -> Self {
        Self {
            schema: HOOK_CAPTURE_STATE_SCHEMA.to_owned(),
            next_batch: 1,
            last_trimmed_batch: None,
            ended: false,
            worktree_root: None,
            checkpoint_state_dir: None,
            pre_tree_sha: None,
            post_tree_sha: None,
            post_worktree_state_sha256: None,
            post_gap_reasons: Vec::new(),
            scope_id: None,
        }
    }
}

/// Maximum byte size accepted for `<session_id>.capture.json` before treating
/// it as malformed state.
const MAX_CAPTURE_STATE_BYTES: u64 = 64 * 1024;

/// Diagnostic written to stderr when `<session_id>.capture.json` is malformed,
/// contains unknown fields, fails schema validation, or is not a regular file.
pub const CAPTURE_STATE_INVALID_DIAGNOSTIC: &str = "capture_state_invalid_ignored";

fn load_capture_state(path: &Path, stderr_lines: &mut Vec<String>) -> CaptureSessionState {
    let mut file = match open_state_file_read_nofollow(path) {
        Ok(Some(f)) => f,
        Ok(None) => return CaptureSessionState::default(),
        Err(_) => {
            stderr_lines.push(CAPTURE_STATE_INVALID_DIAGNOSTIC.into());
            return CaptureSessionState::default();
        }
    };
    let Ok(meta) = file.metadata() else {
        stderr_lines.push(CAPTURE_STATE_INVALID_DIAGNOSTIC.into());
        return CaptureSessionState::default();
    };
    if meta.len() > MAX_CAPTURE_STATE_BYTES {
        stderr_lines.push(CAPTURE_STATE_INVALID_DIAGNOSTIC.into());
        return CaptureSessionState::default();
    }
    let mut raw = String::new();
    if file.read_to_string(&mut raw).is_err() {
        stderr_lines.push(CAPTURE_STATE_INVALID_DIAGNOSTIC.into());
        return CaptureSessionState::default();
    }
    match serde_json::from_str::<CaptureSessionState>(&raw) {
        Ok(state) if state.schema == HOOK_CAPTURE_STATE_SCHEMA && state.next_batch >= 1 => state,
        _ => {
            stderr_lines.push(CAPTURE_STATE_INVALID_DIAGNOSTIC.into());
            CaptureSessionState::default()
        }
    }
}

fn save_capture_state(path: &Path, state: &CaptureSessionState) -> Result<(), CaptureError> {
    let bytes = serde_json::to_vec(state).map_err(|_| CaptureError::IoError)?;
    atomic_write_0600(path, &bytes)
}

/// Runtime knobs for [`run_capture`]; `Default::default()` matches all
/// normative timeouts, backoffs, and ages.
#[derive(Debug, Clone)]
pub struct CaptureRuntimeConfig {
    pub phase_budget: Duration,
    pub checkpoint_timeout: Duration,
    pub retry_backoffs: [Duration; 3],
    pub legacy_idle_age: Duration,
    pub unlinked_buffer_max_age: Duration,
    pub stale_state_age: Duration,
    pub lock_timeout: Duration,
    pub checkpoint_bin: Option<PathBuf>,
    pub today_utc_override: Option<String>,
}

impl Default for CaptureRuntimeConfig {
    fn default() -> Self {
        Self {
            phase_budget: CAPTURE_PHASE_TIMEOUT,
            checkpoint_timeout: CHECKPOINT_TIMEOUT,
            retry_backoffs: RETRY_503_BACKOFFS,
            legacy_idle_age: LEGACY_SESSION_IDLE_AGE,
            unlinked_buffer_max_age: UNLINKED_BUFFER_MAX_AGE,
            stale_state_age: STALE_STATE_AGE,
            lock_timeout: LOCK_WAIT_TIMEOUT,
            checkpoint_bin: None,
            today_utc_override: None,
        }
    }
}

/// Outcome returned by [`run_capture`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureRunResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr_lines: Vec<String>,
}

fn antigravity_capture_stdout(phase: Option<CapturePhase>, print_request: bool) -> String {
    if print_request {
        return String::new();
    }
    match phase {
        Some(CapturePhase::Flush) => "{\"decision\":\"allow\"}\n".to_owned(),
        _ => "{}\n".to_owned(),
    }
}

fn finish_capture(
    tool: Tool,
    exit_code: i32,
    stdout: String,
    mut stderr_lines: Vec<String>,
    generic_status: &'static str,
    generic_error_class: Option<&str>,
) -> CaptureRunResult {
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
    CaptureRunResult {
        exit_code,
        stdout,
        stderr_lines,
    }
}

fn finish_capture_for_phase(
    opts: &CaptureCliOptions,
    phase: Option<CapturePhase>,
    exit_code: i32,
    stdout: String,
    stderr_lines: Vec<String>,
    generic_status: &'static str,
    generic_error_class: Option<&str>,
) -> CaptureRunResult {
    let final_stdout = if opts.tool == Tool::Antigravity && stdout.is_empty() && exit_code == 0 {
        antigravity_capture_stdout(phase, opts.print_request)
    } else {
        stdout
    };
    finish_capture(
        opts.tool,
        exit_code,
        final_stdout,
        stderr_lines,
        generic_status,
        generic_error_class,
    )
}

struct ParsedPhaseMeta {
    phase: CapturePhase,
    host_session_id: String,
    cwd: Option<String>,
}

fn parse_phase_meta(
    tool: Tool,
    cli_phase: Option<CapturePhase>,
    raw_stdin: &[u8],
) -> Result<ParsedPhaseMeta, (i32, &'static str)> {
    if tool == Tool::Generic {
        let parsed = parse_generic_hook_event(raw_stdin).map_err(|err| (1, err.code()))?;
        let inferred = match parsed.event {
            GenericEventKind::SessionStart => CapturePhase::Start,
            GenericEventKind::ToolResult => CapturePhase::Event,
            GenericEventKind::AssistantTurn => CapturePhase::Flush,
            GenericEventKind::PreCompact => CapturePhase::Compact,
            GenericEventKind::SessionEnd => CapturePhase::End,
        };
        if let Some(explicit) = cli_phase
            && explicit != inferred
        {
            return Err((1, "phase_event_mismatch"));
        }
        return Ok(ParsedPhaseMeta {
            phase: cli_phase.unwrap_or(inferred),
            host_session_id: parsed.session_id,
            cwd: Some(parsed.cwd),
        });
    }

    if tool == Tool::Pi {
        let (inferred, payload) =
            convert_pi_hook_event(raw_stdin).map_err(|err| (0, err.code()))?;
        if let Some(explicit) = cli_phase
            && explicit != inferred
        {
            return Err((1, "phase_event_mismatch"));
        }
        return Ok(ParsedPhaseMeta {
            phase: cli_phase.unwrap_or(inferred),
            host_session_id: payload.host_session_id,
            cwd: payload.cwd,
        });
    }

    if matches!(tool, Tool::GeminiCli | Tool::Cursor) {
        return Err((0, "payload_schema_changed"));
    }

    let phase = cli_phase.ok_or((1, "missing_phase"))?;
    if raw_stdin.len() > MAX_HOOK_INPUT_BYTES {
        return Err((0, "payload_schema_changed"));
    }
    let text = std::str::from_utf8(raw_stdin).map_err(|_| (0, "payload_schema_changed"))?;
    let val: Value = serde_json::from_str(text).map_err(|_| (0, "payload_schema_changed"))?;
    let obj = val.as_object().ok_or((0, "payload_schema_changed"))?;

    if tool == Tool::Antigravity {
        let host_session_id = obj
            .get("conversationId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 256)
            .ok_or((0, "payload_schema_changed"))?
            .to_owned();
        let hook_event = obj
            .get("hookEventName")
            .and_then(Value::as_str)
            .ok_or((0, "payload_schema_changed"))?;
        let event_ok = match phase {
            CapturePhase::Start => hook_event == "SessionStart",
            CapturePhase::Event => hook_event == "PostToolUse",
            CapturePhase::Flush => hook_event == "Stop",
            CapturePhase::End => hook_event == "SessionEnd",
            CapturePhase::Compact => matches!(hook_event, "PreCompact" | "Compact"),
        };
        if !event_ok {
            return Err((0, "payload_schema_changed"));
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
        return Ok(ParsedPhaseMeta {
            phase,
            host_session_id,
            cwd,
        });
    }

    if tool == Tool::OpenCode {
        let host_session_id = obj
            .get("sessionID")
            .or_else(|| obj.get("session_id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 256)
            .ok_or((0, "payload_schema_changed"))?
            .to_owned();
        let cwd = obj
            .get("cwd")
            .or_else(|| obj.get("directory"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        return Ok(ParsedPhaseMeta {
            phase,
            host_session_id,
            cwd,
        });
    }

    let host_session_id = obj
        .get("session_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .ok_or((0, "payload_schema_changed"))?
        .to_owned();
    if tool == Tool::Codex
        && phase == CapturePhase::Start
        && obj.get("hook_event_name").and_then(Value::as_str) == Some("SessionStart")
        && matches!(
            obj.get("source").and_then(Value::as_str),
            Some("compact" | "resume")
        )
    {
        return Err((0, "payload_schema_changed"));
    }
    let cwd = obj.get("cwd").and_then(Value::as_str).map(str::to_owned);
    Ok(ParsedPhaseMeta {
        phase,
        host_session_id,
        cwd,
    })
}

fn clear_git_env(cmd: &mut Command) {
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(key);
        }
    }
}

fn git_command_sanitized(worktree: impl AsRef<Path>) -> Command {
    let mut cmd = Command::new("git");
    clear_git_env(&mut cmd);
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .arg("-C")
        .arg(worktree.as_ref())
        .stdin(Stdio::null());
    cmd
}

fn resolve_worktree_for_cwd(cwd: Option<&str>) -> Option<String> {
    let dir = cwd
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())?;
    let mut cmd = git_command_sanitized(&dir);
    cmd.args(["rev-parse", "--show-toplevel"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let raw = String::from_utf8(output.stdout).ok()?;
    let trimmed = raw.strip_suffix('\n').unwrap_or(&raw);
    if trimmed.is_empty() {
        return None;
    }
    fs::canonicalize(trimmed)
        .ok()
        .and_then(|p| p.to_str().map(str::to_owned))
}

fn resolve_legacy_target_scope(saved_scope: Option<&str>) -> Option<String> {
    saved_scope
        .and_then(|raw| scope::validate_user_scope_id(raw).ok())
        .map(|s| s.as_str().to_owned())
}

fn resolve_active_target_scope(
    explicit: Option<&ScopeId>,
    hook_cwd: Option<&str>,
    saved_scope: Option<&str>,
) -> Option<String> {
    if let Some(s) = explicit {
        return Some(s.as_str().to_owned());
    }
    if let Some(dir) = hook_cwd
        && let Ok(s) = scope::derive_project_scope_from_cwd(Path::new(dir))
    {
        return Some(s.as_str().to_owned());
    }
    if let Some(saved) = resolve_legacy_target_scope(saved_scope) {
        return Some(saved);
    }
    let dir = std::env::current_dir().ok()?;
    scope::derive_project_scope_from_cwd(&dir)
        .ok()
        .map(|s| s.as_str().to_owned())
}

fn resolve_checkpoint_bin(runtime: &CaptureRuntimeConfig) -> PathBuf {
    if let Some(ref custom) = runtime.checkpoint_bin {
        return custom.clone();
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("rsia-checkpoint");
        if sibling.is_file() {
            return sibling;
        }
    }
    PathBuf::from("rsia-checkpoint")
}

/// Runs `rsia-checkpoint` with isolated `RSIA_CHECKPOINT_STATE_DIR`, cleared
/// inherited `GIT_*` variables, and stderr discarded (`Stdio::null()`) so
/// checkpoint stderr is NEVER captured or uploaded (plan2:D-37, plan2:RV-77).
fn run_checkpoint_cmd(
    bin: &Path,
    ckpt_state_dir: &Path,
    args: &[&str],
    timeout: Duration,
) -> Option<(i32, Vec<u8>)> {
    if timeout.is_zero() {
        return None;
    }
    if ensure_state_dir(ckpt_state_dir).is_err() {
        return None;
    }
    let mut cmd = Command::new(bin);
    clear_git_env(&mut cmd);
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("RSIA_CHECKPOINT_STATE_DIR", ckpt_state_dir)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout
            .by_ref()
            .take((MAX_DIFF_BYTES + 256 * 1024) as u64)
            .read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                thread::sleep(Duration::from_millis(10).min(rem));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let out_bytes = reader.join().unwrap_or_default();
    let st = status?;
    Some((st.code().unwrap_or(1), out_bytes))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GitRefState {
    Absent,
    Direct(String),
    Symbolic,
    Error,
}

fn is_valid_git_oid(raw: &str) -> bool {
    (raw.len() == 40 || raw.len() == 64)
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn inspect_git_ref(worktree: &str, ref_name: &str) -> GitRefState {
    if !ref_name.starts_with("refs/rsia/checkpoints/") {
        return GitRefState::Error;
    }
    let in_repo = git_command_sanitized(worktree)
        .args(["rev-parse", "--git-dir"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if !matches!(in_repo, Ok(st) if st.success()) {
        return GitRefState::Error;
    }
    let sym = git_command_sanitized(worktree)
        .args(["symbolic-ref", "--quiet", ref_name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if matches!(sym, Ok(st) if st.success()) {
        return GitRefState::Symbolic;
    }
    let show = git_command_sanitized(worktree)
        .args(["show-ref", "--verify", "--hash", ref_name])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output();
    match show {
        Ok(out) if out.status.success() => {
            let oid = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if is_valid_git_oid(&oid) {
                GitRefState::Direct(oid)
            } else {
                GitRefState::Error
            }
        }
        Ok(_) => GitRefState::Absent,
        Err(_) => GitRefState::Error,
    }
}

fn exec_delete_checkpoint_ref(worktree: &str, ref_name: &str, expected_oid: &str) -> bool {
    let status = git_command_sanitized(worktree)
        .args(["update-ref", "--no-deref", "-d", ref_name, expected_oid])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    matches!(status, Ok(st) if st.success())
}

fn exec_restore_checkpoint_ref(worktree: &str, ref_name: &str, old_oid: &str) -> bool {
    let status = git_command_sanitized(worktree)
        .args(["update-ref", "--no-deref", ref_name, old_oid, ""])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    matches!(status, Ok(st) if st.success())
}

fn safe_delete_checkpoint_ref(
    worktree: &str,
    ref_name: &str,
    expected_oid: Option<&str>,
    stderr_lines: &mut Vec<String>,
) -> bool {
    match inspect_git_ref(worktree, ref_name) {
        GitRefState::Absent => true,
        GitRefState::Symbolic => {
            stderr_lines.push("checkpoint_ref_symbolic_refused".into());
            false
        }
        GitRefState::Error => {
            stderr_lines.push("checkpoint_ref_inspect_failed".into());
            false
        }
        GitRefState::Direct(actual_oid) => {
            if expected_oid != Some(actual_oid.as_str()) {
                stderr_lines.push("checkpoint_ref_oid_mismatch".into());
                return false;
            }
            exec_delete_checkpoint_ref(worktree, ref_name, &actual_oid)
        }
    }
}

fn safe_restore_checkpoint_ref(
    worktree: &str,
    ref_name: &str,
    old_oid: &str,
    stderr_lines: &mut Vec<String>,
) {
    if !is_valid_git_oid(old_oid) {
        stderr_lines.push("checkpoint_ref_restore_refused".into());
        return;
    }
    match inspect_git_ref(worktree, ref_name) {
        GitRefState::Absent => {
            let _ = exec_restore_checkpoint_ref(worktree, ref_name, old_oid);
        }
        GitRefState::Symbolic => {
            stderr_lines.push("checkpoint_ref_symbolic_refused".into());
        }
        GitRefState::Direct(_) | GitRefState::Error => {
            stderr_lines.push("checkpoint_ref_restore_refused".into());
        }
    }
}

fn checkpoint_ref_name(session_id: &str, phase: &str) -> String {
    format!("refs/rsia/checkpoints/{session_id}/session/0/{phase}")
}

fn capture_pre_checkpoint(
    runtime: &CaptureRuntimeConfig,
    paths: &StatePaths,
    worktree: &str,
    deadline: Instant,
    stderr_lines: &mut Vec<String>,
) -> Option<String> {
    let pre_ref = checkpoint_ref_name(paths.session_id.as_str(), "pre");
    match inspect_git_ref(worktree, &pre_ref) {
        GitRefState::Absent => {}
        GitRefState::Symbolic => {
            stderr_lines.push("checkpoint_ref_symbolic_refused".into());
            return None;
        }
        GitRefState::Direct(_) => {
            stderr_lines.push("checkpoint_ref_unexpected_exists".into());
            return None;
        }
        GitRefState::Error => {
            stderr_lines.push("checkpoint_ref_inspect_failed".into());
            return None;
        }
    }

    let rem = deadline.saturating_duration_since(Instant::now());
    let budget = runtime.checkpoint_timeout.min(rem);
    let bin = resolve_checkpoint_bin(runtime);
    let ckpt_dir = paths.checkpoint_state_dir();
    let (code, stdout) = run_checkpoint_cmd(
        &bin,
        &ckpt_dir,
        &[
            "capture-pre",
            "--worktree",
            worktree,
            "--run-id",
            paths.session_id.as_str(),
            "--step-key",
            "session",
            "--turn",
            "0",
        ],
        budget,
    )?;
    if code != 0 {
        return None;
    }
    let val: Value = serde_json::from_slice(&stdout).ok()?;
    val.get("tree_sha")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

struct PostCheckpointInfo {
    tree_sha: String,
    worktree_state_sha256: Option<String>,
    gap_reasons: Vec<String>,
}

fn capture_post_checkpoint(
    runtime: &CaptureRuntimeConfig,
    paths: &StatePaths,
    worktree: &str,
    prior_post_tree: Option<&str>,
    deadline: Instant,
    stderr_lines: &mut Vec<String>,
) -> Option<PostCheckpointInfo> {
    let rem = deadline.saturating_duration_since(Instant::now());
    let budget = runtime.checkpoint_timeout.min(rem);
    let bin = resolve_checkpoint_bin(runtime);
    let ckpt_dir = paths.checkpoint_state_dir();
    let post_ref = checkpoint_ref_name(paths.session_id.as_str(), "post");

    // Inspect write side first: refuse symbolic refs or unowned/mismatched direct refs.
    let had_deleted_prior = match inspect_git_ref(worktree, &post_ref) {
        GitRefState::Absent => false,
        GitRefState::Symbolic => {
            stderr_lines.push("checkpoint_ref_symbolic_refused".into());
            return None;
        }
        GitRefState::Error => {
            stderr_lines.push("checkpoint_ref_inspect_failed".into());
            return None;
        }
        GitRefState::Direct(_) => {
            if !safe_delete_checkpoint_ref(worktree, &post_ref, prior_post_tree, stderr_lines) {
                return None;
            }
            true
        }
    };

    let result = run_checkpoint_cmd(
        &bin,
        &ckpt_dir,
        &[
            "capture-post",
            "--worktree",
            worktree,
            "--run-id",
            paths.session_id.as_str(),
            "--step-key",
            "session",
            "--turn",
            "0",
        ],
        budget,
    );

    match result {
        Some((0, stdout)) => {
            let val: Value = serde_json::from_slice(&stdout).ok()?;
            let tree_sha = val.get("tree_sha")?.as_str()?.to_owned();
            let worktree_state_sha256 = val
                .get("worktree_state_sha256")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let gap_reasons = val
                .get("gap_reasons")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            Some(PostCheckpointInfo {
                tree_sha,
                worktree_state_sha256,
                gap_reasons,
            })
        }
        Some((12, _)) => {
            // Exit 12: pre ref/record does not exist -> treat as "no checkpoint" (plan2:RV-77).
            None
        }
        _ => {
            if had_deleted_prior && let Some(old_tree) = prior_post_tree {
                safe_restore_checkpoint_ref(worktree, &post_ref, old_tree, stderr_lines);
            }
            None
        }
    }
}

fn build_workspace_diff_attachment(
    runtime: &CaptureRuntimeConfig,
    paths: &StatePaths,
    state: &CaptureSessionState,
    deadline: Instant,
    stderr_lines: &mut Vec<String>,
) -> Option<Value> {
    let worktree = state.worktree_root.as_deref()?;
    let pre_tree = state.pre_tree_sha.as_deref()?;
    let post_tree = state.post_tree_sha.as_deref()?;
    if pre_tree == post_tree {
        return None;
    }

    let rem = deadline.saturating_duration_since(Instant::now());
    let budget = runtime.checkpoint_timeout.min(rem);
    let bin = resolve_checkpoint_bin(runtime);
    let ckpt_dir = paths.checkpoint_state_dir();
    let max_bytes_str = MAX_DIFF_BYTES.to_string();
    let (code, stdout) = run_checkpoint_cmd(
        &bin,
        &ckpt_dir,
        &[
            "diff-verify",
            "--worktree",
            worktree,
            "--pre-tree",
            pre_tree,
            "--post-tree",
            post_tree,
            "--max-bytes",
            &max_bytes_str,
        ],
        budget,
    )?;
    if code != 0 && code != 13 {
        return None;
    }
    let val: Value = serde_json::from_slice(&stdout).ok()?;
    let mut gap_reasons: Vec<String> = val
        .get("gap_reasons")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();

    if gap_reasons.iter().any(|g| g == "patch_too_large") {
        stderr_lines.push("patch_too_large".into());
        return None;
    }

    let diff = val.get("unified_patch")?.as_str()?;
    let patch_sha256 = val.get("patch_sha256")?.as_str()?;
    if diff.is_empty() || diff.len() > MAX_DIFF_BYTES {
        if diff.len() > MAX_DIFF_BYTES {
            stderr_lines.push("patch_too_large".into());
        }
        return None;
    }
    let exact_replayable = val
        .get("exact_replayable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    for g in &state.post_gap_reasons {
        if !gap_reasons.contains(g) {
            gap_reasons.push(g.clone());
        }
    }

    let (worktree_side, worktree_state_sha256) = match state.post_worktree_state_sha256.as_deref() {
        Some(sha) => ("post", Value::String(sha.to_owned())),
        None => ("none", Value::Null),
    };

    Some(json!({
        "step_key": "session",
        "turn": 0,
        "pre_tree_sha": pre_tree,
        "post_tree_sha": post_tree,
        "worktree_side": worktree_side,
        "worktree_state_sha256": worktree_state_sha256,
        "diff": diff,
        "patch_sha256": patch_sha256,
        "exact_replayable": exact_replayable,
        "gap_reasons": gap_reasons,
    }))
}

fn cleanup_session_checkpoints_checked(
    paths: &StatePaths,
    state: &CaptureSessionState,
    stderr_lines: &mut Vec<String>,
) {
    if let Some(wt) = state.worktree_root.as_deref() {
        let pre_ref = checkpoint_ref_name(paths.session_id.as_str(), "pre");
        let post_ref = checkpoint_ref_name(paths.session_id.as_str(), "post");
        let _ =
            safe_delete_checkpoint_ref(wt, &pre_ref, state.pre_tree_sha.as_deref(), stderr_lines);
        let _ =
            safe_delete_checkpoint_ref(wt, &post_ref, state.post_tree_sha.as_deref(), stderr_lines);
    }
    let ckpt_dir = paths.checkpoint_state_dir();
    if let Ok(meta) = fs::symlink_metadata(&ckpt_dir)
        && !meta.file_type().is_symlink()
        && meta.file_type().is_dir()
    {
        let _ = fs::remove_dir_all(&ckpt_dir);
    }
}

/// Deletes verified `refs/rsia/checkpoints/<sid>/session/0/{pre,post}` Git refs
/// (direct refs whose OID matches the session's recorded tree SHA, never
/// dereferencing symbolic refs) AND the per-session `RSIA_CHECKPOINT_STATE_DIR`
/// directory so no ignored-filename checkpoint record survives after session
/// end (plan2:D-37).
pub fn cleanup_session_checkpoints(paths: &StatePaths, worktree_root: Option<&str>) {
    let mut stderr_lines = Vec::new();
    let mut state = load_capture_state(&paths.capture_state(), &mut stderr_lines);
    if worktree_root.is_some() {
        state.worktree_root = worktree_root.map(str::to_owned);
    }
    cleanup_session_checkpoints_checked(paths, &state, &mut stderr_lines);
}

#[derive(Deserialize)]
struct CaptureHealthPayload {
    caller: Option<CaptureHealthCaller>,
    memory_banks: Option<Vec<CaptureHealthBank>>,
}

#[derive(Deserialize)]
struct CaptureHealthCaller {
    role: String,
}

#[derive(Deserialize)]
struct CaptureHealthBank {
    bank_id: String,
    bank_epoch_id: String,
    state: String,
}

#[derive(Debug, Clone)]
struct SelectedBank {
    bank_id: String,
    bank_epoch_id: String,
}

fn build_http_client() -> Result<reqwest::Client, &'static str> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "http_client_unavailable")
}

async fn fetch_host_bank(
    client: &reqwest::Client,
    endpoint: &str,
    token: &str,
    requested_bank_id: Option<&str>,
    deadline: Instant,
) -> Result<SelectedBank, &'static str> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err("timeout");
    }
    let url = format!("{}/v2/health", endpoint.trim_end_matches('/'));
    let resp = tokio::time::timeout(rem, client.get(url).bearer_auth(token).send())
        .await
        .map_err(|_| "timeout")?
        .map_err(|_| "serve_unreachable")?;
    let status = resp.status();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        return Err("unauthorized");
    }
    if !status.is_success() {
        return Err("serve_unreachable");
    }
    let bytes = read_bounded_body(resp, deadline).await?;
    let health: CaptureHealthPayload =
        serde_json::from_slice(&bytes).map_err(|_| "health_invalid")?;
    if health.caller.as_ref().map(|c| c.role.as_str()) != Some("host") {
        return Err("invalid_host_token");
    }
    let active: Vec<&CaptureHealthBank> = health
        .memory_banks
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter(|b| b.state == "active")
        .collect();

    if let Some(wanted) = requested_bank_id {
        let Some(found) = active.into_iter().find(|b| b.bank_id == wanted) else {
            return Err("bank_not_found");
        };
        return Ok(SelectedBank {
            bank_id: found.bank_id.clone(),
            bank_epoch_id: found.bank_epoch_id.clone(),
        });
    }

    match active.as_slice() {
        [only] => Ok(SelectedBank {
            bank_id: only.bank_id.clone(),
            bank_epoch_id: only.bank_epoch_id.clone(),
        }),
        [] => Err("no_active_bank"),
        _ => Err("bank_not_selected"),
    }
}

async fn read_bounded_body(
    mut resp: reqwest::Response,
    deadline: Instant,
) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    while let Some(chunk) = {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err("timeout");
        }
        tokio::time::timeout(rem, resp.chunk())
            .await
            .map_err(|_| "timeout")?
            .map_err(|_| "serve_unreachable")?
    } {
        if out.len().saturating_add(chunk.len()) > MAX_HTTP_RESPONSE_BYTES {
            return Err("response_too_large");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn extract_error_code(body: &[u8]) -> Option<String> {
    let val: Value = serde_json::from_slice(body).ok()?;
    val.get("error")?
        .get("code")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

#[derive(Debug, Deserialize)]
struct IngestResponseView {
    status: String,
    #[serde(default)]
    records: Vec<IngestRecordView>,
}

#[derive(Debug, Deserialize)]
struct IngestRecordView {
    record_id: String,
    state: String,
    content_sha256: String,
}

enum IngestPostResult {
    Succeeded(IngestResponseView),
    RejectedPermanent(&'static str),
    TransientFailed(&'static str),
}

fn extract_payload_bank(body_bytes: &[u8]) -> Option<SelectedBank> {
    let val: Value = serde_json::from_slice(body_bytes).ok()?;
    let bank_id = val
        .get("bank_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?
        .to_owned();
    let bank_epoch_id = val
        .get("bank_epoch_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?
        .to_owned();
    Some(SelectedBank {
        bank_id,
        bank_epoch_id,
    })
}

/// Posts a serialized `ingest_trace` body (written to `pending_path` BEFORE
/// calling this function) with:
/// - up to 3 retries on HTTP 503 with identical bytes & `ingest_id` (bounded by `deadline`),
/// - one `GET /v2/health` refresh + retry on 409 `epoch_mismatch` strictly using the
///   request body's own `bank_id` (updating only `bank_epoch_id`, never switching banks or
///   mutating any caller-shared bank state),
/// - immediate quarantine to `rejected-<seq>.json` (keep <= 10) on 400 / 413 (plan2:ER-27).
#[allow(clippy::too_many_arguments)]
async fn post_ingest_with_retries(
    client: &reqwest::Client,
    endpoint: &str,
    token: &str,
    tool_dir: &Path,
    pending_path: &Path,
    body_bytes: &mut Vec<u8>,
    runtime: &CaptureRuntimeConfig,
    deadline: Instant,
) -> IngestPostResult {
    let url = format!(
        "{}/v1/host/memory/ingest_trace",
        endpoint.trim_end_matches('/')
    );
    let mut epoch_refreshed = false;
    let mut retries_503 = 0usize;

    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return IngestPostResult::TransientFailed("timeout");
        }

        let resp = match tokio::time::timeout(
            rem,
            client
                .post(&url)
                .bearer_auth(token)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body_bytes.clone())
                .send(),
        )
        .await
        {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => return IngestPostResult::TransientFailed("serve_unreachable"),
            Err(_) => return IngestPostResult::TransientFailed("timeout"),
        };

        let status = resp.status();
        let resp_bytes = match read_bounded_body(resp, deadline).await {
            Ok(b) => b,
            Err(code) => return IngestPostResult::TransientFailed(code),
        };

        if status.is_success() {
            return match serde_json::from_slice::<IngestResponseView>(&resp_bytes) {
                Ok(parsed) => IngestPostResult::Succeeded(parsed),
                Err(_) => IngestPostResult::TransientFailed("ingest_response_invalid"),
            };
        }

        if status == reqwest::StatusCode::BAD_REQUEST
            || status == reqwest::StatusCode::PAYLOAD_TOO_LARGE
        {
            quarantine_rejected_pending(tool_dir, pending_path);
            return IngestPostResult::RejectedPermanent(
                if status == reqwest::StatusCode::BAD_REQUEST {
                    "ingest_rejected_400"
                } else {
                    "ingest_rejected_413"
                },
            );
        }

        if status == reqwest::StatusCode::CONFLICT
            && !epoch_refreshed
            && extract_error_code(&resp_bytes).as_deref() == Some("epoch_mismatch")
        {
            epoch_refreshed = true;
            if let Ok(mut val) = serde_json::from_slice::<Value>(body_bytes)
                && let Some(payload_bank_id) = val
                    .get("bank_id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                && let Ok(fresh) = fetch_host_bank(
                    client,
                    endpoint,
                    token,
                    Some(payload_bank_id.as_str()),
                    deadline,
                )
                .await
                && fresh.bank_id == payload_bank_id
                && let Some(obj) = val.as_object_mut()
            {
                // Refresh only `bank_epoch_id` for the payload's own active bank;
                // never redirect a pending file to a different bank.
                obj.insert(
                    "bank_epoch_id".into(),
                    Value::String(fresh.bank_epoch_id.clone()),
                );
                if let Ok(updated) = serde_json::to_vec(&val) {
                    *body_bytes = updated;
                    let _ = atomic_write_0600(pending_path, body_bytes);
                    continue;
                }
            }
            return IngestPostResult::TransientFailed("epoch_mismatch");
        }

        if status == reqwest::StatusCode::SERVICE_UNAVAILABLE
            && retries_503 < runtime.retry_backoffs.len()
        {
            let wait = runtime.retry_backoffs[retries_503];
            retries_503 += 1;
            let rem_after = deadline.saturating_duration_since(Instant::now());
            if rem_after <= wait {
                return IngestPostResult::TransientFailed("extraction_budget_exceeded");
            }
            tokio::time::sleep(wait).await;
            continue;
        }

        return IngestPostResult::TransientFailed(
            if status == reqwest::StatusCode::SERVICE_UNAVAILABLE {
                "extraction_budget_exceeded"
            } else {
                "ingest_failed"
            },
        );
    }
}

/// Renames a permanently rejected (400/413) pending file to `rejected-<seq>.json`
/// and prunes older quarantined files so at most 10 remain (plan2:ER-27).
pub fn quarantine_rejected_pending(tool_dir: &Path, pending_path: &Path) -> Option<PathBuf> {
    let mut existing: Vec<(u64, PathBuf)> = Vec::new();
    if let Ok(entries) = fs::read_dir(tool_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if let Some(seq) = parse_rejected_seq(name_str) {
                existing.push((seq, entry.path()));
            }
        }
    }
    existing.sort_by_key(|(seq, _)| *seq);
    let next_seq = existing.last().map_or(1, |(s, _)| s.saturating_add(1));
    let dest = tool_dir.join(format!("rejected-{next_seq}.json"));
    if fs::rename(pending_path, &dest).is_err() {
        return None;
    }
    let _ = sync_parent_dir(tool_dir);
    existing.push((next_seq, dest.clone()));
    if existing.len() > MAX_REJECTED_PENDING_FILES {
        let remove_count = existing.len() - MAX_REJECTED_PENDING_FILES;
        for (_, old_path) in existing.into_iter().take(remove_count) {
            let _ = fs::remove_file(old_path);
        }
    }
    Some(dest)
}

fn parse_rejected_seq(name: &str) -> Option<u64> {
    let rest = name.strip_prefix("rejected-")?;
    let digits = rest.strip_suffix(".json")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok()
}

/// Calls `POST /v1/host/memory/promote_scope` for active committed records
/// using the ingest payload's own `bank_id` and `bank_epoch_id`.
/// HTTP 403 `promotion_disabled` is explicitly treated as non-failure.
#[allow(clippy::too_many_arguments)]
async fn promote_committed_records(
    client: &reqwest::Client,
    endpoint: &str,
    token: &str,
    session_id: &str,
    batch: u64,
    run_id: &str,
    target_scope: &str,
    ingest_body_bytes: &[u8],
    records: &[IngestRecordView],
    deadline: Instant,
) -> Result<(), &'static str> {
    let mut promo_bank = extract_payload_bank(ingest_body_bytes).ok_or("promote_failed")?;
    let mut selected: Vec<PromoteRecordSelection> = records
        .iter()
        .filter(|r| r.state == "active")
        .take(MAX_PROMOTE_RECORDS)
        .map(|r| PromoteRecordSelection {
            record_id: r.record_id.clone(),
            content_sha256: r.content_sha256.clone(),
        })
        .collect();
    if selected.is_empty() {
        return Ok(());
    }
    selected.sort_by(|a, b| a.record_id.cmp(&b.record_id));

    let intent_id = derive_intent_id(session_id, batch);
    let att_digest = attestation_digest(ingest_body_bytes);
    let url = format!(
        "{}/v1/host/memory/promote_scope",
        endpoint.trim_end_matches('/')
    );
    let mut epoch_refreshed = false;

    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err("timeout");
        }
        let payload_sha256 = compute_promotion_payload_sha256(
            &promo_bank.bank_id,
            run_id,
            "@session",
            target_scope,
            &selected,
            &att_digest,
        );
        let req_body = json!({
            "schema_version": MEMORY_PROMOTE_SCHEMA,
            "bank_id": promo_bank.bank_id,
            "bank_epoch_id": promo_bank.bank_epoch_id,
            "intent_id": intent_id,
            "source_run_id": run_id,
            "source_scope": "@session",
            "target_scope": target_scope,
            "selected_records": selected,
            "payload_sha256": payload_sha256,
            "acceptance_attestation_digest": att_digest,
        });

        let resp = tokio::time::timeout(
            rem,
            client.post(&url).bearer_auth(token).json(&req_body).send(),
        )
        .await
        .map_err(|_| "timeout")?
        .map_err(|_| "serve_unreachable")?;
        let status = resp.status();
        let resp_bytes = read_bounded_body(resp, deadline).await?;

        if status.is_success() {
            return Ok(());
        }
        if status == reqwest::StatusCode::FORBIDDEN
            && extract_error_code(&resp_bytes).as_deref() == Some("promotion_disabled")
        {
            // Explicitly NOT a failure (plan2:D-83): memory remains in @session.
            return Ok(());
        }
        if status == reqwest::StatusCode::CONFLICT
            && !epoch_refreshed
            && extract_error_code(&resp_bytes).as_deref() == Some("epoch_mismatch")
        {
            epoch_refreshed = true;
            if let Ok(fresh) = fetch_host_bank(
                client,
                endpoint,
                token,
                Some(promo_bank.bank_id.as_str()),
                deadline,
            )
            .await
                && fresh.bank_id == promo_bank.bank_id
            {
                promo_bank.bank_epoch_id = fresh.bank_epoch_id;
                continue;
            }
        }
        return Err("promote_failed");
    }
}

/// Submits Step 5 trusted trace (`POST /v1/host/trace`) once without retry.
/// Failures emit `trace_submit_failed` or `trace_quota_skipped` and NEVER affect
/// Steps 1-4 or exit code.
#[allow(clippy::too_many_arguments)]
async fn submit_trusted_trace_step(
    client: &reqwest::Client,
    endpoint: &str,
    token: &str,
    tool: Tool,
    tool_dir: &Path,
    session_id: &str,
    batch: u64,
    project_scope: &str,
    run_id: &str,
    events: &[TraceEvent],
    tripwire: &TripwireSet,
    runtime: &CaptureRuntimeConfig,
    deadline: Instant,
    stderr_lines: &mut Vec<String>,
) {
    let (built_opt, dropped_event_lines) = match build_trusted_trace_submission_with_stats(
        session_id,
        batch,
        project_scope,
        run_id,
        tool,
        events,
        tripwire,
    ) {
        Ok(pair) => pair,
        Err(TrustedTraceBuildError::HeaderTripwireHit)
        | Err(TrustedTraceBuildError::InvalidMetadata(_)) => {
            stderr_lines.push("trace_submit_failed".into());
            return;
        }
    };
    if dropped_event_lines > 0 {
        stderr_lines.push(format!("dropped_event_lines={dropped_event_lines}"));
    }
    let Some(built) = built_opt else {
        return;
    };

    let today = runtime
        .today_utc_override
        .clone()
        .unwrap_or_else(utc_today_string);
    match try_consume_trace_quota(tool_dir, &today, TRACE_QUOTA_LOCK_TIMEOUT) {
        TraceQuotaOutcome::Allowed { .. } => {}
        TraceQuotaOutcome::QuotaSkipped => {
            stderr_lines.push("trace_quota_skipped".into());
            return;
        }
    }

    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        stderr_lines.push("trace_submit_failed".into());
        return;
    }

    let url = format!("{}/v1/host/trace", endpoint.trim_end_matches('/'));
    let res = tokio::time::timeout(
        rem,
        client
            .post(url)
            .bearer_auth(token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(built.payload_json)
            .send(),
    )
    .await;

    match res {
        Ok(Ok(resp)) if resp.status().is_success() => {}
        _ => {
            // Never retry; never fail capture (plan2:D-97).
            stderr_lines.push("trace_submit_failed".into());
        }
    }
}

fn build_ingest_payload_bytes(
    bank: &SelectedBank,
    ingest_id: &str,
    run_id: &str,
    scope_id: &str,
    mut events: Vec<BufferEvent>,
    mut diff: Option<Value>,
    stderr_lines: &mut Vec<String>,
) -> (Vec<u8>, Vec<TraceEvent>) {
    let render = |evs: &[BufferEvent], diff_val: &Option<Value>| -> (Vec<u8>, Vec<TraceEvent>) {
        let trace_events: Vec<TraceEvent> = evs
            .iter()
            .enumerate()
            .map(|(i, ev)| ev.clone().into_trace_event(i as u32))
            .collect();
        let body = serde_json::to_vec(&json!({
            "schema_version": MEMORY_INGEST_SCHEMA,
            "bank_id": bank.bank_id,
            "bank_epoch_id": bank.bank_epoch_id,
            "ingest_id": ingest_id,
            "run_id": run_id,
            "scope_id": scope_id,
            "role_tag": "main",
            "trace_events": trace_events,
            "workspace_diff_attachment": diff_val,
        }))
        .expect("serializing ingest_trace payload is infallible");
        (body, trace_events)
    };

    let (mut bytes, mut trace_events) = render(&events, &diff);

    // Step 1: Drop workspace diff attachment first if > 2 MiB.
    if bytes.len() > MAX_INGEST_REQUEST_BYTES && diff.is_some() {
        diff = None;
        let next = render(&events, &diff);
        bytes = next.0;
        trace_events = next.1;
    }

    // Step 2 (G-1): Trim long `outcome == ok` outputs before touching errors or dropping events.
    if bytes.len() > MAX_INGEST_REQUEST_BYTES {
        for cap in [8 * 1024, 2 * 1024, 512, 128] {
            let mut changed = false;
            for ev in &mut events {
                if ev.outcome == Some(Outcome::Ok)
                    && let Some(ref c) = ev.content
                    && c.len() > cap
                {
                    ev.content = Some(truncate_utf8_bytes(c, cap));
                    changed = true;
                }
            }
            if changed {
                let next = render(&events, &diff);
                bytes = next.0;
                trace_events = next.1;
                if bytes.len() <= MAX_INGEST_REQUEST_BYTES {
                    break;
                }
            }
        }
    }

    // Step 3: Head-drop oldest events until <= 2 MiB; emit `batch_trimmed`.
    let mut trimmed = false;
    while bytes.len() > MAX_INGEST_REQUEST_BYTES && events.len() > 1 {
        events.remove(0);
        trimmed = true;
        let next = render(&events, &diff);
        bytes = next.0;
        trace_events = next.1;
    }
    if trimmed {
        stderr_lines.push("batch_trimmed".into());
    }

    (bytes, trace_events)
}

fn parse_pending_filename(name: &str) -> Option<(SessionId, u64)> {
    let stripped = name.strip_suffix(".pending.json")?;
    let (sid_raw, batch_str) = stripped.split_once('.')?;
    let sid = SessionId::parse(sid_raw).ok()?;
    let batch = batch_str.parse::<u64>().ok()?;
    if batch < 1 {
        return None;
    }
    Some((sid, batch))
}

fn list_session_pending_files(paths: &StatePaths) -> Vec<(u64, PathBuf)> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(&paths.tool_dir) {
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|t| t.is_file()) {
                continue;
            }
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if let Some((sid, batch)) = parse_pending_filename(name_str)
                && sid == paths.session_id
            {
                out.push((batch, entry.path()));
            }
        }
    }
    out.sort_by_key(|(batch, _)| *batch);
    out
}

fn session_has_pending_files(paths: &StatePaths) -> bool {
    !list_session_pending_files(paths).is_empty()
}

fn next_available_batch_num(paths: &StatePaths, state_next_batch: u64) -> u64 {
    let max_existing = list_session_pending_files(paths)
        .into_iter()
        .map(|(b, _)| b)
        .max()
        .unwrap_or(0);
    state_next_batch.max(1).max(max_existing.saturating_add(1))
}

fn trace_event_matches_buffer_event(ev: &BufferEvent, trace_val: &Value) -> bool {
    let Ok(ev_val) = serde_json::to_value(ev.clone().into_trace_event(0)) else {
        return false;
    };
    let (Some(ev_obj), Some(tr_obj)) = (ev_val.as_object(), trace_val.as_object()) else {
        return false;
    };
    for key in [
        "call_id",
        "command",
        "exit_code",
        "kind",
        "outcome",
        "path",
        "role",
        "tool_class",
    ] {
        if ev_obj.get(key) != tr_obj.get(key) {
            return false;
        }
    }
    match (ev_obj.get("content"), tr_obj.get("content")) {
        (a, b) if a == b => true,
        (Some(Value::String(ev_c)), Some(Value::String(tr_c)))
            if ev.outcome == Some(Outcome::Ok) =>
        {
            ev_c.starts_with(tr_c.as_str())
        }
        _ => false,
    }
}

/// Removes buffered lines already covered by an existing `<sid>.<batch>.pending.json`
/// written before a crash prior to buffer trimming (plan2:D-115, plan2:RV-80).
fn dedup_buffer_against_session_pending(
    paths: &StatePaths,
    state: &mut CaptureSessionState,
    lock_timeout: Duration,
) -> Result<usize, CaptureError> {
    if list_session_pending_files(paths).is_empty() {
        return Ok(0);
    }

    let _guard = acquire_session_lock(&paths.lock, lock_timeout)?;
    let mut diag = Vec::new();
    let disk_state = load_capture_state(&paths.capture_state(), &mut diag);
    state.next_batch = state.next_batch.max(disk_state.next_batch);
    if let Some(lt) = disk_state.last_trimmed_batch {
        state.last_trimmed_batch = Some(state.last_trimmed_batch.map_or(lt, |cur| cur.max(lt)));
    }

    let candidates: Vec<(u64, PathBuf)> = list_session_pending_files(paths)
        .into_iter()
        .filter(|(batch, _)| state.last_trimmed_batch.is_none_or(|lt| *batch > lt))
        .collect();
    if candidates.is_empty() {
        return Ok(0);
    }

    let (_, mut events) = read_buffer_bytes_and_events_unlocked(&paths.events)?;
    let mut removed = 0usize;
    let mut max_trimmed: Option<u64> = None;
    let mut max_verified: Option<u64> = None;

    for (batch, path) in &candidates {
        let Ok(Some(mut file)) = open_state_file_read_nofollow(path) else {
            continue;
        };
        let mut raw = Vec::new();
        if file.read_to_end(&mut raw).is_err() {
            continue;
        }
        let Ok(val) = serde_json::from_slice::<Value>(&raw) else {
            continue;
        };
        let Some(trace_events) = val.get("trace_events").and_then(Value::as_array) else {
            continue;
        };
        max_verified = Some(max_verified.map_or(*batch, |m| m.max(*batch)));
        if events.is_empty() || trace_events.is_empty() {
            continue;
        }
        let k = trace_events.len();
        let window = events.len().min(MAX_EVENTS_PER_BATCH);
        if k > window {
            continue;
        }
        for drop_prefix in 0..=(window - k) {
            if (0..k).all(|j| {
                trace_event_matches_buffer_event(&events[drop_prefix + j], &trace_events[j])
            }) {
                let drop_len = drop_prefix + k;
                events.drain(0..drop_len);
                removed += drop_len;
                max_trimmed = Some(max_trimmed.map_or(*batch, |m| m.max(*batch)));
                break;
            }
        }
    }

    if removed > 0 {
        write_remaining_events_unlocked(paths, &events)?;
    }

    // Advance `last_trimmed_batch` and `next_batch` past the verified pending batches
    // so once a pending file is resent and deleted, future events never collide on
    // `ingest_id` or get re-deduplicated.
    let advance_to = max_trimmed.or(max_verified);
    if let Some(b) = advance_to {
        let new_lt = Some(state.last_trimmed_batch.map_or(b, |lt| lt.max(b)));
        let new_next = state.next_batch.max(b.saturating_add(1));
        if removed > 0 || new_lt != state.last_trimmed_batch || new_next != state.next_batch {
            state.last_trimmed_batch = new_lt;
            state.next_batch = new_next;
            let _ = save_capture_state(&paths.capture_state(), state);
        }
    }

    Ok(removed)
}

struct StagedPendingBatch {
    batch_num: u64,
    pending_path: PathBuf,
    body_bytes: Vec<u8>,
    trace_events: Vec<TraceEvent>,
}

/// Atomically stages the next batch from `<sid>.events.jsonl` under exclusive
/// session lock:
/// 1. Reads fresh `events.jsonl` (never a stale pre-upload snapshot);
/// 2. Atomically writes `<sid>.<batch>.pending.json` (tmp -> fsync -> rename -> fsync dir);
/// 3. ONLY AFTER `pending` is durable on disk, trims those exact lines from `events.jsonl`;
/// 4. Persists updated `next_batch` and `last_trimmed_batch`.
#[allow(clippy::too_many_arguments)]
fn stage_next_pending_batch_locked(
    paths: &StatePaths,
    state: &mut CaptureSessionState,
    bank: &SelectedBank,
    run_id: &str,
    diff_attachment: &mut Option<Value>,
    require_flush_threshold: bool,
    lock_timeout: Duration,
    stderr_lines: &mut Vec<String>,
) -> Result<Option<StagedPendingBatch>, &'static str> {
    let _guard = acquire_session_lock(&paths.lock, lock_timeout).map_err(|err| err.code())?;
    let (raw_bytes, events) =
        read_buffer_bytes_and_events_unlocked(&paths.events).map_err(|err| err.code())?;
    if events.is_empty() {
        return Ok(None);
    }
    if require_flush_threshold
        && events.len() < FLUSH_THRESHOLD_EVENTS
        && raw_bytes < FLUSH_THRESHOLD_BYTES
    {
        return Ok(None);
    }

    let take = events.len().min(MAX_EVENTS_PER_BATCH);
    let slice = events[..take].to_vec();
    let remaining = &events[take..];
    let batch_diff = if remaining.is_empty() {
        diff_attachment.take()
    } else {
        None
    };

    let batch_num = next_available_batch_num(paths, state.next_batch);
    let ingest_id = derive_ingest_id(paths.session_id.as_str(), batch_num);
    let (body_bytes, trace_events) = build_ingest_payload_bytes(
        bank,
        &ingest_id,
        run_id,
        "@session",
        slice,
        batch_diff,
        stderr_lines,
    );

    let pending_path = paths.pending(batch_num);
    // Step 1: Durably persist pending payload (tmp -> fsync -> rename -> fsync dir) BEFORE trimming buffer.
    atomic_write_0600(&pending_path, &body_bytes).map_err(|_| "state_write_failed")?;
    // Step 2: Trim ONLY the staged prefix from fresh `events.jsonl` while still holding the lock.
    write_remaining_events_unlocked(paths, remaining).map_err(|_| "state_write_failed")?;
    // Step 3: Record batch progress so retries never reuse batch_num or mis-dedup future events.
    state.next_batch = batch_num.saturating_add(1);
    state.last_trimmed_batch = Some(batch_num);
    let _ = save_capture_state(&paths.capture_state(), state);

    Ok(Some(StagedPendingBatch {
        batch_num,
        pending_path,
        body_bytes,
        trace_events,
    }))
}

struct PendingResendSummary {
    current_session_transient_failed: bool,
    any_committed: bool,
    current_session_rejected_code: Option<&'static str>,
}

/// Resends existing `<sid>.<batch>.pending.json` files in `tool_dir` verbatim
/// before constructing any new batch (plan2:D-115, plan2:ER-27).
///
/// Foreign sessions and legacy sweeps NEVER inherit the current invocation's
/// `current_target_scope`; transient failures of other sessions NEVER block
/// cleanup of `current_session_id`.
#[allow(clippy::too_many_arguments)]
async fn resend_existing_pending_files(
    client: &reqwest::Client,
    endpoint: &str,
    token: &str,
    state_root: &Path,
    tool: Tool,
    tool_dir: &Path,
    current_session_id: &SessionId,
    is_legacy_sweep: bool,
    current_target_scope: Option<&str>,
    runtime: &CaptureRuntimeConfig,
    deadline: Instant,
    stderr_lines: &mut Vec<String>,
) -> PendingResendSummary {
    let mut current_session_transient_failed = false;
    let mut any_committed = false;
    let mut current_session_rejected_code: Option<&'static str> = None;
    let mut pending_files: Vec<(SessionId, u64, PathBuf)> = Vec::new();
    if let Ok(entries) = fs::read_dir(tool_dir) {
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|t| t.is_file()) {
                continue;
            }
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if let Some((sid, batch)) = parse_pending_filename(name_str) {
                pending_files.push((sid, batch, entry.path()));
            }
        }
    }
    pending_files.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()).then(a.1.cmp(&b.1)));

    let mut deduped_sids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut skipped_locked_sids: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();

    for (idx, (sid, batch, path)) in pending_files.iter().enumerate() {
        let is_own = sid == current_session_id;
        if Instant::now() >= deadline {
            if pending_files[idx..]
                .iter()
                .any(|(s, _, _)| s == current_session_id)
            {
                current_session_transient_failed = true;
            }
            break;
        }
        if skipped_locked_sids.contains(sid.as_str()) {
            continue;
        }
        // Single dedup entry point: before resending & deleting ANY session's pending
        // file, acquire THAT session's own lock and deduplicate its buffer against its
        // pending files. If its lock is contended, skip sending/deleting it.
        if !deduped_sids.contains(sid.as_str()) {
            let sid_paths = StatePaths::new(state_root, tool, sid);
            let mut sid_state = load_capture_state(&sid_paths.capture_state(), stderr_lines);
            match dedup_buffer_against_session_pending(
                &sid_paths,
                &mut sid_state,
                runtime.lock_timeout,
            ) {
                Ok(_) => {
                    deduped_sids.insert(sid.as_str().to_owned());
                }
                Err(err) => {
                    skipped_locked_sids.insert(sid.as_str().to_owned());
                    if is_own {
                        stderr_lines.push(err.code().into());
                        current_session_transient_failed = true;
                    }
                    continue;
                }
            }
        }
        let Ok(Some(mut file)) = open_state_file_read_nofollow(path) else {
            if is_own {
                stderr_lines.push("state_dir_invalid".into());
                current_session_transient_failed = true;
            }
            continue;
        };
        let mut body_bytes = Vec::new();
        if file.read_to_end(&mut body_bytes).is_err() {
            if is_own {
                current_session_transient_failed = true;
            }
            continue;
        }

        let run_id_from_pending = serde_json::from_slice::<Value>(&body_bytes)
            .ok()
            .and_then(|v| v.get("run_id").and_then(Value::as_str).map(str::to_owned));

        match post_ingest_with_retries(
            client,
            endpoint,
            token,
            tool_dir,
            path,
            &mut body_bytes,
            runtime,
            deadline,
        )
        .await
        {
            IngestPostResult::Succeeded(resp) => {
                if resp.status == "committed" {
                    if is_own {
                        any_committed = true;
                    }
                    let cap_state_path = tool_dir.join(format!("{}.capture.json", sid.as_str()));
                    let cap_state = load_capture_state(&cap_state_path, stderr_lines);
                    let saved = resolve_legacy_target_scope(cap_state.scope_id.as_deref());
                    let target = if !is_legacy_sweep && is_own {
                        current_target_scope.map(str::to_owned).or(saved)
                    } else {
                        saved
                    };
                    if let (Some(run_id), Some(target_scope)) =
                        (run_id_from_pending.as_deref(), target.as_deref())
                        && let Err(code) = promote_committed_records(
                            client,
                            endpoint,
                            token,
                            sid.as_str(),
                            *batch,
                            run_id,
                            target_scope,
                            &body_bytes,
                            &resp.records,
                            deadline,
                        )
                        .await
                    {
                        stderr_lines.push(code.into());
                        if is_own {
                            current_session_transient_failed = true;
                        }
                        continue;
                    }
                }
                let _ = remove_file_and_sync_dir(path);
            }
            IngestPostResult::RejectedPermanent(code) => {
                stderr_lines.push(code.into());
                if is_own {
                    current_session_rejected_code = Some(code);
                }
            }
            IngestPostResult::TransientFailed(code) => {
                stderr_lines.push(code.into());
                if is_own {
                    current_session_transient_failed = true;
                }
            }
        }
    }
    PendingResendSummary {
        current_session_transient_failed,
        any_committed,
        current_session_rejected_code,
    }
}

/// Prunes unlinked event buffers (no `run_id` in recall state) older than
/// `max_age` (default 7 days), deletes their verified checkpoint refs and
/// `.ckpt` directory, and also cleans up checkpoint-only idle sessions (never
/// had events or sent any batch) inactive for at least `max_age` (plan2:D-115).
pub fn prune_unlinked_buffers(
    tool_dir: &Path,
    tool: Tool,
    state_root: &Path,
    max_age: Duration,
) -> usize {
    let now = SystemTime::now();
    let Ok(entries) = fs::read_dir(tool_dir) else {
        return 0;
    };
    let mut removed = 0;
    let mut capture_state_candidates: Vec<(SessionId, PathBuf, SystemTime)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(sid_str) = name_str.strip_suffix(".capture.json") {
            if let Ok(sid) = SessionId::parse(sid_str)
                && let Ok(meta) = entry.metadata()
                && meta.is_file()
                && let Ok(modified) = meta.modified()
            {
                capture_state_candidates.push((sid, entry.path(), modified));
            }
            continue;
        }
        let Some(sid_str) = name_str.strip_suffix(".events.jsonl") else {
            continue;
        };
        let Ok(sid) = SessionId::parse(sid_str) else {
            continue;
        };
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let age = now.duration_since(modified).unwrap_or(Duration::ZERO);
        if age < max_age {
            continue;
        }
        let paths = StatePaths::new(state_root, tool, &sid);
        if resolve_session_run_id(&paths).is_none() && fs::remove_file(entry.path()).is_ok() {
            let mut diag = Vec::new();
            let mut state = load_capture_state(&paths.capture_state(), &mut diag);
            cleanup_session_checkpoints_checked(&paths, &state, &mut diag);
            if verify_existing_state_file(&paths.capture_state()).unwrap_or(false) {
                state.pre_tree_sha = None;
                state.post_tree_sha = None;
                state.post_worktree_state_sha256 = None;
                state.post_gap_reasons.clear();
                let _ = save_capture_state(&paths.capture_state(), &state);
            }
            removed += 1;
        }
    }

    // 7-day cleanup for checkpoint-only idle sessions that never had events or sent any batch.
    for (sid, _state_path, state_mod) in capture_state_candidates {
        let paths = StatePaths::new(state_root, tool, &sid);
        if fs::symlink_metadata(&paths.events).is_ok_and(|m| m.is_file() && m.len() > 0)
            || session_has_pending_files(&paths)
        {
            continue;
        }
        let mut diag = Vec::new();
        let mut state = load_capture_state(&paths.capture_state(), &mut diag);
        let never_sent_batch = state.next_batch == 1 && state.last_trimmed_batch.is_none();
        let has_ckpt = paths.checkpoint_state_dir().exists()
            || state.pre_tree_sha.is_some()
            || state.post_tree_sha.is_some();
        if state.ended || !never_sent_batch || !has_ckpt {
            continue;
        }
        let mut latest_mod = state_mod;
        let ckpt_dir = paths.checkpoint_state_dir();
        if let Ok(meta) = fs::symlink_metadata(&ckpt_dir)
            && let Ok(m) = meta.modified()
            && m > latest_mod
        {
            latest_mod = m;
        }
        if let Ok(ckpt_entries) = fs::read_dir(&ckpt_dir) {
            for e in ckpt_entries.flatten() {
                if let Ok(meta) = e.metadata()
                    && let Ok(m) = meta.modified()
                    && m > latest_mod
                {
                    latest_mod = m;
                }
            }
        }
        let age = now.duration_since(latest_mod).unwrap_or(Duration::ZERO);
        if age < max_age {
            continue;
        }
        cleanup_session_checkpoints_checked(&paths, &state, &mut diag);
        state.pre_tree_sha = None;
        state.post_tree_sha = None;
        state.post_worktree_state_sha256 = None;
        state.post_gap_reasons.clear();
        let _ = save_capture_state(&paths.capture_state(), &state);
    }

    removed
}

/// Finds the oldest idle legacy session (distinct from `current_sid`, no end
/// marker — or ended with remaining pending — latest state write older than
/// `idle_age`) for `start` sweep (plan2:D-115).
fn find_oldest_legacy_session(
    state_root: &Path,
    tool: Tool,
    current_sid: &SessionId,
    idle_age: Duration,
    stderr_lines: &mut Vec<String>,
) -> Option<SessionId> {
    let tool_dir = state_root.join(tool.as_str());
    let entries = fs::read_dir(&tool_dir).ok()?;
    let now = SystemTime::now();
    let mut latest_by_sid: std::collections::BTreeMap<String, SystemTime> =
        std::collections::BTreeMap::new();
    let mut has_work: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some((prefix, suffix)) = name_str.split_once('.') else {
            continue;
        };
        if prefix == current_sid.as_str() || SessionId::parse(prefix).is_err() {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let Ok(modified) = meta.modified() else {
            continue;
        };

        if suffix == "ckpt" && meta.is_dir() {
            latest_by_sid
                .entry(prefix.to_owned())
                .and_modify(|cur| {
                    if modified > *cur {
                        *cur = modified;
                    }
                })
                .or_insert(modified);
            continue;
        }

        if !meta.is_file() {
            continue;
        }

        let relevant = matches!(suffix, "events.jsonl" | "capture.json")
            || parse_pending_filename(name_str).is_some();
        if !relevant {
            continue;
        }
        if (suffix == "events.jsonl" && meta.len() > 0)
            || parse_pending_filename(name_str).is_some()
        {
            has_work.insert(prefix.to_owned());
        }
        latest_by_sid
            .entry(prefix.to_owned())
            .and_modify(|cur| {
                if modified > *cur {
                    *cur = modified;
                }
            })
            .or_insert(modified);
    }

    let mut candidates: Vec<(SystemTime, SessionId)> = Vec::new();
    for (sid_str, last_mod) in latest_by_sid {
        let age = now.duration_since(last_mod).unwrap_or(Duration::ZERO);
        if age < idle_age {
            continue;
        }
        let Ok(sid) = SessionId::parse(&sid_str) else {
            continue;
        };
        let paths = StatePaths::new(state_root, tool, &sid);
        let state = load_capture_state(&paths.capture_state(), stderr_lines);
        let has_pending = session_has_pending_files(&paths);
        // Checkpoint-only sessions that have never buffered events or sent any batch
        // are NOT swept by the 30-minute rule (cleaned up only after 7 days of inactivity).
        let has_prior_batch = state.next_batch > 1 || state.last_trimmed_batch.is_some();
        let has_uncleaned_ckpt = !state.ended
            && has_prior_batch
            && (paths.checkpoint_state_dir().exists()
                || state.pre_tree_sha.is_some()
                || state.post_tree_sha.is_some());
        if !has_work.contains(&sid_str) && !has_uncleaned_ckpt {
            continue;
        }
        if state.ended && !has_pending {
            continue;
        }
        candidates.push((last_mod, sid));
    }

    // Oldest last-written timestamp first; at most 1 per `start`.
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.as_str().cmp(b.1.as_str())));
    candidates.into_iter().next().map(|(_, sid)| sid)
}

#[allow(clippy::too_many_arguments)]
async fn finalize_session_end(
    opts: &CaptureCliOptions,
    paths: &StatePaths,
    cwd: Option<&str>,
    is_legacy_sweep: bool,
    tripwire: &TripwireSet,
    runtime: &CaptureRuntimeConfig,
    deadline: Instant,
    stderr_lines: &mut Vec<String>,
) -> Result<&'static str, &'static str> {
    let endpoint = opts.endpoint.as_deref().ok_or("missing_endpoint")?;
    let token_path = opts
        .host_token_file
        .as_deref()
        .ok_or("missing_host_token_file")?;
    let token = read_token_file(token_path).map_err(|_| "token_file_invalid")?;
    let client = build_http_client()?;

    let mut state = load_capture_state(&paths.capture_state(), stderr_lines);
    let target_scope: Option<String> = if is_legacy_sweep {
        // Legacy sweep MUST use ONLY the orphan session's own validated scope,
        // never the current invocation's `--scope` or `cwd`.
        resolve_legacy_target_scope(state.scope_id.as_deref())
    } else {
        let resolved =
            resolve_active_target_scope(opts.scope.as_ref(), cwd, state.scope_id.as_deref())
                .ok_or("scope_unavailable")?;
        state.scope_id = Some(resolved.clone());
        Some(resolved)
    };

    // Crash-recovery dedup: strip buffered events already covered by an existing
    // `<sid>.<batch>.pending.json` written before buffer trimming.
    dedup_buffer_against_session_pending(paths, &mut state, runtime.lock_timeout)
        .map_err(|err| err.code())?;

    // Step 0: Check buffer & pending BEFORE touching network when no pending files exist.
    let has_any_pending = fs::read_dir(&paths.tool_dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| {
            e.file_type().is_ok_and(|t| t.is_file())
                && e.file_name()
                    .to_str()
                    .and_then(parse_pending_filename)
                    .is_some()
        });
    let buffered_len =
        count_buffer_events_locked(paths, runtime.lock_timeout).map_err(|err| err.code())?;

    let resolved_run_id = resolve_session_run_id(paths);
    if buffered_len > 0 && resolved_run_id.is_none() && !has_any_pending {
        // Keep buffer untouched and make ZERO network requests (plan2:A2-12).
        return Err("run_id_unavailable");
    }

    if buffered_len == 0 && !has_any_pending {
        if matches!(
            remove_empty_buffer_locked(paths, runtime.lock_timeout),
            Ok(true)
        ) {
            cleanup_session_checkpoints_checked(paths, &state, stderr_lines);
            state.ended = true;
            state.pre_tree_sha = None;
            state.post_tree_sha = None;
            state.post_worktree_state_sha256 = None;
            state.post_gap_reasons.clear();
            let _ = save_capture_state(&paths.capture_state(), &state);
            return Ok("skipped");
        }
        return Err("capture_incomplete");
    }

    let mut bank = fetch_host_bank(
        &client,
        endpoint,
        token.as_str(),
        opts.bank_id.as_deref(),
        deadline,
    )
    .await?;

    // Step 1: Resend any existing pending requests in this tool directory verbatim first.
    let resend = if has_any_pending {
        let summary = resend_existing_pending_files(
            &client,
            endpoint,
            token.as_str(),
            &opts.state_dir,
            opts.tool,
            &paths.tool_dir,
            &paths.session_id,
            is_legacy_sweep,
            target_scope.as_deref(),
            runtime,
            deadline,
            stderr_lines,
        )
        .await;
        // Reload own state in case resend updated `last_trimmed_batch`/`next_batch`.
        let reloaded = load_capture_state(&paths.capture_state(), stderr_lines);
        state.next_batch = state.next_batch.max(reloaded.next_batch);
        if let Some(lt) = reloaded.last_trimmed_batch {
            state.last_trimmed_batch = Some(state.last_trimmed_batch.map_or(lt, |cur| cur.max(lt)));
        }
        summary
    } else {
        PendingResendSummary {
            current_session_transient_failed: false,
            any_committed: false,
            current_session_rejected_code: None,
        }
    };

    let mut own_transient_failed = resend.current_session_transient_failed;
    let mut own_rejected_code = resend.current_session_rejected_code;
    let mut any_committed = resend.any_committed;

    let current_buffered_len =
        count_buffer_events_locked(paths, runtime.lock_timeout).map_err(|err| err.code())?;
    if current_buffered_len > 0 {
        let Some((_, run_id)) = resolved_run_id else {
            return Err("run_id_unavailable");
        };

        // For direct session_end (NOT legacy sweep), capture final turn-end checkpoint before diffing.
        if !is_legacy_sweep
            && !opts.no_diff
            && state.pre_tree_sha.is_some()
            && let Some(wt) = state.worktree_root.clone()
            && let Some(post_info) = capture_post_checkpoint(
                runtime,
                paths,
                &wt,
                state.post_tree_sha.as_deref(),
                deadline,
                stderr_lines,
            )
        {
            state.post_tree_sha = Some(post_info.tree_sha);
            state.post_worktree_state_sha256 = post_info.worktree_state_sha256;
            state.post_gap_reasons = post_info.gap_reasons;
            // Immediately persist the new `post` OID before diff-verify/staging so any
            // subsequent cleanup after crash matches the ref OID and never leaks the ref.
            let _ = save_capture_state(&paths.capture_state(), &state);
        }

        let mut diff_attachment = if !opts.no_diff {
            build_workspace_diff_attachment(runtime, paths, &state, deadline, stderr_lines)
        } else {
            None
        };

        // Step 2: Dynamically stage and upload batches of <= 2,000 events from fresh `events.jsonl`
        // under lock: write pending durably FIRST, then trim only the staged slice.
        while Instant::now() < deadline {
            let staged = match stage_next_pending_batch_locked(
                paths,
                &mut state,
                &bank,
                &run_id,
                &mut diff_attachment,
                false,
                runtime.lock_timeout,
                stderr_lines,
            ) {
                Ok(Some(s)) => s,
                Ok(None) => break,
                Err(code) => {
                    own_transient_failed = true;
                    stderr_lines.push(code.into());
                    break;
                }
            };

            let mut body_bytes = staged.body_bytes;
            let ingest_resp = match post_ingest_with_retries(
                &client,
                endpoint,
                token.as_str(),
                &paths.tool_dir,
                &staged.pending_path,
                &mut body_bytes,
                runtime,
                deadline,
            )
            .await
            {
                IngestPostResult::Succeeded(r) => {
                    if let Some(updated_bank) = extract_payload_bank(&body_bytes)
                        && updated_bank.bank_id == bank.bank_id
                    {
                        bank.bank_epoch_id = updated_bank.bank_epoch_id;
                    }
                    r
                }
                IngestPostResult::RejectedPermanent(code) => {
                    own_rejected_code = Some(code);
                    stderr_lines.push(code.into());
                    break;
                }
                IngestPostResult::TransientFailed(code) => {
                    own_transient_failed = true;
                    stderr_lines.push(code.into());
                    break;
                }
            };

            // Step 3: On `committed`, promote active records from `@session` to `target_scope`
            // (skipped for orphans with missing/invalid saved scope).
            if ingest_resp.status == "committed" {
                any_committed = true;
                if let Some(ref scope_str) = target_scope
                    && let Err(code) = promote_committed_records(
                        &client,
                        endpoint,
                        token.as_str(),
                        paths.session_id.as_str(),
                        staged.batch_num,
                        &run_id,
                        scope_str,
                        &body_bytes,
                        &ingest_resp.records,
                        deadline,
                    )
                    .await
                {
                    own_transient_failed = true;
                    stderr_lines.push(code.into());
                    break;
                }
            }

            // Step 4 (per batch): Remove pending file once ingest + promotion completed.
            let _ = remove_file_and_sync_dir(&staged.pending_path);

            // Step 5: Submit trusted trace on `committed` or `no_candidates` (when `!no_trace`
            // and a valid project scope is known).
            if !opts.no_trace
                && matches!(ingest_resp.status.as_str(), "committed" | "no_candidates")
                && let Some(ref scope_str) = target_scope
            {
                submit_trusted_trace_step(
                    &client,
                    endpoint,
                    token.as_str(),
                    opts.tool,
                    &paths.tool_dir,
                    paths.session_id.as_str(),
                    staged.batch_num,
                    scope_str,
                    &run_id,
                    &staged.trace_events,
                    tripwire,
                    runtime,
                    deadline,
                    stderr_lines,
                )
                .await;
            }
        }
    }

    // Step 4 (session end): Clean up ONLY when THIS session has no transient/promote failure,
    // zero own `.pending.json` files (400/413 quarantine is terminal), AND `events.jsonl` is
    // verified empty under lock (never deleting concurrently appended events!).
    let own_pending_empty = !session_has_pending_files(paths);
    let own_buffer_empty = if !own_transient_failed && own_pending_empty {
        matches!(
            remove_empty_buffer_locked(paths, runtime.lock_timeout),
            Ok(true)
        )
    } else {
        false
    };

    if !own_transient_failed && own_pending_empty && own_buffer_empty {
        cleanup_session_checkpoints_checked(paths, &state, stderr_lines);
        state.ended = true;
        state.pre_tree_sha = None;
        state.post_tree_sha = None;
        state.post_worktree_state_sha256 = None;
        state.post_gap_reasons.clear();
        let _ = save_capture_state(&paths.capture_state(), &state);
        if let Some(code) = own_rejected_code {
            Err(code)
        } else if any_committed {
            Ok("committed")
        } else {
            Ok("no_candidates")
        }
    } else {
        let _ = save_capture_state(&paths.capture_state(), &state);
        Err(own_rejected_code.unwrap_or("capture_incomplete"))
    }
}

/// Flushes one batch (up to 2,000 events) during `--phase flush` or `--tool pi`
/// threshold-triggered `event` without setting the end marker or deleting
/// session checkpoints. Performs ALL precondition and network health checks
/// BEFORE staging `<sid>.<batch>.pending.json` and trimming `events.jsonl`.
#[allow(clippy::too_many_arguments)]
async fn upload_flush_batch(
    opts: &CaptureCliOptions,
    paths: &StatePaths,
    cwd: Option<&str>,
    runtime: &CaptureRuntimeConfig,
    deadline: Instant,
    stderr_lines: &mut Vec<String>,
) -> Result<&'static str, &'static str> {
    let Some((_, run_id)) = resolve_session_run_id(paths) else {
        return Err("run_id_unavailable");
    };
    let endpoint = opts.endpoint.as_deref().ok_or("missing_endpoint")?;
    let token_path = opts
        .host_token_file
        .as_deref()
        .ok_or("missing_host_token_file")?;
    let token = read_token_file(token_path).map_err(|_| "token_file_invalid")?;
    let client = build_http_client()?;
    let bank = fetch_host_bank(
        &client,
        endpoint,
        token.as_str(),
        opts.bank_id.as_deref(),
        deadline,
    )
    .await?;

    let mut state = load_capture_state(&paths.capture_state(), stderr_lines);
    let target_scope =
        resolve_active_target_scope(opts.scope.as_ref(), cwd, state.scope_id.as_deref())
            .ok_or("scope_unavailable")?;
    state.scope_id = Some(target_scope.clone());

    dedup_buffer_against_session_pending(paths, &mut state, runtime.lock_timeout)
        .map_err(|err| err.code())?;

    let mut no_diff: Option<Value> = None;
    let Some(staged) = stage_next_pending_batch_locked(
        paths,
        &mut state,
        &bank,
        &run_id,
        &mut no_diff,
        true,
        runtime.lock_timeout,
        stderr_lines,
    )?
    else {
        return Ok("skipped");
    };
    let mut body_bytes = staged.body_bytes;

    match post_ingest_with_retries(
        &client,
        endpoint,
        token.as_str(),
        &paths.tool_dir,
        &staged.pending_path,
        &mut body_bytes,
        runtime,
        deadline,
    )
    .await
    {
        IngestPostResult::Succeeded(resp) => {
            if resp.status == "committed" {
                promote_committed_records(
                    &client,
                    endpoint,
                    token.as_str(),
                    paths.session_id.as_str(),
                    staged.batch_num,
                    &run_id,
                    &target_scope,
                    &body_bytes,
                    &resp.records,
                    deadline,
                )
                .await?;
            }
            let _ = remove_file_and_sync_dir(&staged.pending_path);
            Ok(if resp.status == "committed" {
                "committed"
            } else {
                "no_candidates"
            })
        }
        IngestPostResult::RejectedPermanent(code) | IngestPostResult::TransientFailed(code) => {
            Err(code)
        }
    }
}

/// Executes one `rsia capture` invocation across all five phases (`start`,
/// `event`, `compact`, `flush`, `end`) plus `--print-request` (plan2:AM-24,
/// plan2:D-97, plan2:D-115, plan2:D-120, plan2:D-121, plan2:RV-77,
/// plan2:RV-80).
pub async fn run_capture(
    opts: &CaptureCliOptions,
    raw_stdin: &[u8],
    tripwire: &TripwireSet,
    runtime: &CaptureRuntimeConfig,
) -> CaptureRunResult {
    let deadline = Instant::now() + runtime.phase_budget;
    let mut stderr_lines: Vec<String> = Vec::new();

    if let Some(ref ep) = opts.endpoint
        && validate_loopback_endpoint(ep).is_err()
    {
        stderr_lines.push("invalid_endpoint".into());
        return finish_capture(
            opts.tool,
            1,
            String::new(),
            stderr_lines,
            "failed",
            Some("invalid_endpoint"),
        );
    }

    let meta = match parse_phase_meta(opts.tool, opts.phase, raw_stdin) {
        Ok(m) => m,
        Err((exit, code)) => {
            stderr_lines.push(code.into());
            return finish_capture_for_phase(
                opts,
                opts.phase,
                exit,
                String::new(),
                stderr_lines,
                "failed",
                Some(code),
            );
        }
    };

    if opts.print_request && meta.phase != CapturePhase::End {
        stderr_lines.push("print_request_requires_end_phase".into());
        return finish_capture_for_phase(
            opts,
            Some(meta.phase),
            1,
            String::new(),
            stderr_lines,
            "failed",
            Some("print_request_requires_end_phase"),
        );
    }

    let Ok(sid) = scope::derive_session_id(opts.tool, &meta.host_session_id) else {
        stderr_lines.push("invalid_session_id".into());
        return finish_capture_for_phase(
            opts,
            Some(meta.phase),
            0,
            String::new(),
            stderr_lines,
            "failed",
            Some("invalid_session_id"),
        );
    };
    let paths = StatePaths::new(&opts.state_dir, opts.tool, &sid);

    if ensure_state_tree(&opts.state_dir, &paths.tool_dir).is_err() {
        stderr_lines.push("state_dir_invalid".into());
        return finish_capture_for_phase(
            opts,
            Some(meta.phase),
            0,
            String::new(),
            stderr_lines,
            "failed",
            Some("state_dir_invalid"),
        );
    }

    match meta.phase {
        CapturePhase::Compact => {
            if let Err(err) = run_compact_phase(&opts.state_dir, opts.tool) {
                let code = err.code();
                stderr_lines.push(code.into());
                return finish_capture_for_phase(
                    opts,
                    Some(meta.phase),
                    0,
                    String::new(),
                    stderr_lines,
                    "failed",
                    Some(code),
                );
            }
            finish_capture_for_phase(
                opts,
                Some(meta.phase),
                0,
                String::new(),
                stderr_lines,
                "buffered",
                None,
            )
        }

        CapturePhase::Event => {
            let worktree_root = resolve_worktree_for_cwd(meta.cwd.as_deref());
            let outcome = match run_event_phase(
                &opts.state_dir,
                opts.tool,
                raw_stdin,
                worktree_root.as_deref(),
                tripwire,
                runtime.lock_timeout,
            ) {
                Ok(o) => o,
                Err(err) => {
                    let code = err.code();
                    stderr_lines.push(code.into());
                    return finish_capture_for_phase(
                        opts,
                        Some(meta.phase),
                        0,
                        String::new(),
                        stderr_lines,
                        "failed",
                        Some(code),
                    );
                }
            };

            // Persist session's own explicit worktree/scope metadata when provided by the
            // hook or `--scope` (never inventing state from ambient cwd when omitted), and
            // if events arrive after a previous `end`, clear the end marker so the new batch
            // (next_batch already incremented by `end`, no start checkpoint) will be finalized
            // on the next end/legacy sweep.
            let mut state = load_capture_state(&paths.capture_state(), &mut stderr_lines);
            let mut state_dirty = false;
            if meta.cwd.is_some() && state.worktree_root.is_none() && worktree_root.is_some() {
                state.worktree_root = worktree_root;
                state_dirty = true;
            }
            if state.scope_id.is_none()
                && (meta.cwd.is_some()
                    || (opts.scope.is_some()
                        && verify_existing_state_file(&paths.capture_state()).unwrap_or(false)))
            {
                let explicit_or_cwd_scope = opts
                    .scope
                    .as_ref()
                    .map(|s| s.as_str().to_owned())
                    .or_else(|| {
                        meta.cwd
                            .as_deref()
                            .and_then(|d| scope::derive_project_scope_from_cwd(Path::new(d)).ok())
                            .map(|s| s.as_str().to_owned())
                    });
                if explicit_or_cwd_scope.is_some() {
                    state.scope_id = explicit_or_cwd_scope;
                    state_dirty = true;
                }
            }
            if state.ended {
                state.ended = false;
                state.pre_tree_sha = None;
                state.post_tree_sha = None;
                state_dirty = true;
            }
            if state_dirty {
                let _ = save_capture_state(&paths.capture_state(), &state);
            }

            // ONLY `--tool pi` checks flush thresholds during `tool_result`;
            // turn-end checkpoint is NOT updated for pi (plan2:D-96, plan2:D-115).
            if outcome.should_flush {
                match upload_flush_batch(
                    opts,
                    &paths,
                    meta.cwd.as_deref(),
                    runtime,
                    deadline,
                    &mut stderr_lines,
                )
                .await
                {
                    Ok(status) => {
                        return finish_capture_for_phase(
                            opts,
                            Some(meta.phase),
                            0,
                            String::new(),
                            stderr_lines,
                            status,
                            None,
                        );
                    }
                    Err(code) => {
                        stderr_lines.push(code.into());
                        return finish_capture_for_phase(
                            opts,
                            Some(meta.phase),
                            0,
                            String::new(),
                            stderr_lines,
                            "failed",
                            Some(code),
                        );
                    }
                }
            }

            finish_capture_for_phase(
                opts,
                Some(meta.phase),
                0,
                String::new(),
                stderr_lines,
                "buffered",
                None,
            )
        }

        CapturePhase::Flush => {
            let mut state = load_capture_state(&paths.capture_state(), &mut stderr_lines);
            // Update turn-end checkpoint when in a git worktree (except pi).
            if !opts.no_diff
                && opts.tool != Tool::Pi
                && state.pre_tree_sha.is_some()
                && let Some(wt) = state.worktree_root.clone()
                && let Some(post_info) = capture_post_checkpoint(
                    runtime,
                    &paths,
                    &wt,
                    state.post_tree_sha.as_deref(),
                    deadline,
                    &mut stderr_lines,
                )
            {
                state.post_tree_sha = Some(post_info.tree_sha);
                state.post_worktree_state_sha256 = post_info.worktree_state_sha256;
                state.post_gap_reasons = post_info.gap_reasons;
                let _ = save_capture_state(&paths.capture_state(), &state);
            }

            match peek_flush_threshold(&paths, runtime.lock_timeout) {
                Ok(true) => {
                    match upload_flush_batch(
                        opts,
                        &paths,
                        meta.cwd.as_deref(),
                        runtime,
                        deadline,
                        &mut stderr_lines,
                    )
                    .await
                    {
                        Ok(status) => finish_capture_for_phase(
                            opts,
                            Some(meta.phase),
                            0,
                            String::new(),
                            stderr_lines,
                            status,
                            None,
                        ),
                        Err(code) => {
                            stderr_lines.push(code.into());
                            finish_capture_for_phase(
                                opts,
                                Some(meta.phase),
                                0,
                                String::new(),
                                stderr_lines,
                                "failed",
                                Some(code),
                            )
                        }
                    }
                }
                Ok(false) => finish_capture_for_phase(
                    opts,
                    Some(meta.phase),
                    0,
                    String::new(),
                    stderr_lines,
                    "skipped",
                    None,
                ),
                Err(err) => {
                    let code = err.code();
                    stderr_lines.push(code.into());
                    finish_capture_for_phase(
                        opts,
                        Some(meta.phase),
                        0,
                        String::new(),
                        stderr_lines,
                        "failed",
                        Some(code),
                    )
                }
            }
        }

        CapturePhase::Start => {
            // Step 1: Capture session start checkpoint in isolated RSIA_CHECKPOINT_STATE_DIR.
            let mut state = load_capture_state(&paths.capture_state(), &mut stderr_lines);
            let worktree = resolve_worktree_for_cwd(meta.cwd.as_deref());
            state.worktree_root = worktree.clone();
            state.scope_id = resolve_active_target_scope(
                opts.scope.as_ref(),
                meta.cwd.as_deref(),
                state.scope_id.as_deref(),
            );
            if !opts.no_diff
                && let Some(ref wt) = worktree
                && let Some(pre_sha) =
                    capture_pre_checkpoint(runtime, &paths, wt, deadline, &mut stderr_lines)
            {
                state.pre_tree_sha = Some(pre_sha);
                state.checkpoint_state_dir =
                    Some(paths.checkpoint_state_dir().to_string_lossy().into_owned());
            }
            let _ = save_capture_state(&paths.capture_state(), &state);

            // Step 2: Prune >7d unlinked buffers & >30d stale files, then sweep at most 1 legacy session.
            let _ = prune_unlinked_buffers(
                &paths.tool_dir,
                opts.tool,
                &opts.state_dir,
                runtime.unlinked_buffer_max_age,
            );
            let _ = prune_stale_state_files(&paths.tool_dir, runtime.stale_state_age);

            if Instant::now() < deadline
                && let Some(legacy_sid) = find_oldest_legacy_session(
                    &opts.state_dir,
                    opts.tool,
                    &sid,
                    runtime.legacy_idle_age,
                    &mut stderr_lines,
                )
            {
                let legacy_paths = StatePaths::new(&opts.state_dir, opts.tool, &legacy_sid);
                if let Err(code) = finalize_session_end(
                    opts,
                    &legacy_paths,
                    None,
                    true,
                    tripwire,
                    runtime,
                    deadline,
                    &mut stderr_lines,
                )
                .await
                {
                    stderr_lines.push(code.into());
                }
            }

            finish_capture_for_phase(
                opts,
                Some(meta.phase),
                0,
                String::new(),
                stderr_lines,
                "buffered",
                None,
            )
        }

        CapturePhase::End if opts.print_request => {
            let state = load_capture_state(&paths.capture_state(), &mut stderr_lines);
            let Some((_, run_id)) = resolve_session_run_id(&paths) else {
                stderr_lines.push("run_id_unavailable".into());
                return finish_capture(
                    opts.tool,
                    0,
                    String::new(),
                    stderr_lines,
                    "failed",
                    Some("run_id_unavailable"),
                );
            };
            let Some(target_scope) = resolve_active_target_scope(
                opts.scope.as_ref(),
                meta.cwd.as_deref(),
                state.scope_id.as_deref(),
            ) else {
                stderr_lines.push("scope_unavailable".into());
                return finish_capture(
                    opts.tool,
                    0,
                    String::new(),
                    stderr_lines,
                    "failed",
                    Some("scope_unavailable"),
                );
            };
            let diff_attachment = if !opts.no_diff {
                build_workspace_diff_attachment(
                    runtime,
                    &paths,
                    &state,
                    deadline,
                    &mut stderr_lines,
                )
            } else {
                None
            };
            let print_opts = PrintRequestOptions {
                phase: CapturePhase::End,
                bank_id: opts
                    .bank_id
                    .clone()
                    .unwrap_or_else(|| "bank_default".to_owned()),
                bank_epoch_id: "epoch_default".to_owned(),
                run_id,
                target_scope,
                batch: state.next_batch.max(1),
                workspace_diff: diff_attachment,
            };
            match build_print_request(&paths, &print_opts, runtime.lock_timeout) {
                Ok(out) => {
                    if out.trimmed {
                        stderr_lines.push("batch_trimmed".into());
                    }
                    finish_capture(opts.tool, 0, out.json, stderr_lines, "buffered", None)
                }
                Err(err) => {
                    let code = err.code();
                    stderr_lines.push(code.into());
                    finish_capture(
                        opts.tool,
                        0,
                        String::new(),
                        stderr_lines,
                        "failed",
                        Some(code),
                    )
                }
            }
        }

        CapturePhase::End => {
            match finalize_session_end(
                opts,
                &paths,
                meta.cwd.as_deref(),
                false,
                tripwire,
                runtime,
                deadline,
                &mut stderr_lines,
            )
            .await
            {
                Ok(status) => finish_capture_for_phase(
                    opts,
                    Some(meta.phase),
                    0,
                    String::new(),
                    stderr_lines,
                    status,
                    None,
                ),
                Err(code) => {
                    stderr_lines.push(code.into());
                    finish_capture_for_phase(
                        opts,
                        Some(meta.phase),
                        0,
                        String::new(),
                        stderr_lines,
                        "failed",
                        Some(code),
                    )
                }
            }
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Entrypoint for `rsia capture` dispatched before clap so invalid arguments
/// always exit 1 and runtime errors always exit 0 — NEVER exit 2
/// (plan2:AM-24, plan2:D-121).
pub async fn run_capture_cli(args: &[String]) -> i32 {
    let opts = match parse_capture_cli_args(args) {
        Ok(o) => o,
        Err(err) => {
            eprintln!("{}", err.code());
            return err.cli_exit_code();
        }
    };

    let mut raw_stdin = Vec::new();
    if std::io::stdin()
        .take((MAX_HOOK_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut raw_stdin)
        .is_err()
    {
        if opts.tool == Tool::Generic {
            eprintln!(r#"{{"error_class":"stdin_read_failed","status":"failed"}}"#);
        } else {
            eprintln!("stdin_read_failed");
        }
        return 0;
    }

    if opts.tool == Tool::Generic
        && let Err(err) = parse_generic_hook_event(&raw_stdin)
    {
        eprintln!("{}", json!({"status": "failed", "error_class": err.code()}));
        return 1;
    }

    let tripwire = TripwireSet::compiled();

    let result = run_capture(
        &opts,
        &raw_stdin,
        &tripwire,
        &CaptureRuntimeConfig::default(),
    )
    .await;
    if !result.stdout.is_empty() {
        print!("{}", result.stdout);
    }
    for line in &result.stderr_lines {
        eprintln!("{line}");
    }
    result.exit_code
}

#[cfg(test)]
mod tests {
    use super::{exec_delete_checkpoint_ref, exec_restore_checkpoint_ref, git_command_sanitized};
    use std::fs;
    use tempfile::TempDir;

    fn git_ok(repo: &std::path::Path, args: &[&str]) -> String {
        let out = git_command_sanitized(repo)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    fn init_two_commit_repo() -> (TempDir, String, String) {
        let td = TempDir::new().expect("tempdir");
        git_ok(td.path(), &["init", "-b", "main"]);
        git_ok(td.path(), &["config", "user.name", "test"]);
        git_ok(td.path(), &["config", "user.email", "test@example.invalid"]);
        fs::write(td.path().join("f.txt"), "v1\n").expect("write v1");
        git_ok(td.path(), &["add", "f.txt"]);
        git_ok(td.path(), &["commit", "-m", "c1"]);
        let oid1 = git_ok(td.path(), &["rev-parse", "HEAD"]);

        fs::write(td.path().join("f.txt"), "v2\n").expect("write v2");
        git_ok(td.path(), &["add", "f.txt"]);
        git_ok(td.path(), &["commit", "-m", "c2"]);
        let oid2 = git_ok(td.path(), &["rev-parse", "HEAD"]);
        assert_ne!(oid1, oid2);
        (td, oid1, oid2)
    }

    fn git_show_ref_hash(repo: &std::path::Path, ref_name: &str) -> Option<String> {
        let out = git_command_sanitized(repo)
            .args(["show-ref", "--verify", "--hash", ref_name])
            .output()
            .expect("spawn git show-ref");
        if out.status.success() {
            Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
        } else {
            None
        }
    }

    #[test]
    fn exec_delete_and_restore_checkpoint_ref_enforce_no_deref_and_oldvalue_directly() {
        let (td, oid1, oid2) = init_two_commit_repo();
        let wt = td.path().to_str().expect("utf8 path");

        // 1. Direct exec_delete_checkpoint_ref MUST pass `--no-deref`: deleting a
        // symbolic ref pointing at `refs/heads/precious` must NEVER delete the branch.
        git_ok(td.path(), &["branch", "precious", &oid1]);
        let sym_del = "refs/rsia/checkpoints/sym-del/session/0/post";
        git_ok(td.path(), &["symbolic-ref", sym_del, "refs/heads/precious"]);
        let _ = exec_delete_checkpoint_ref(wt, sym_del, &oid1);
        assert_eq!(
            git_show_ref_hash(td.path(), "refs/heads/precious").as_deref(),
            Some(oid1.as_str()),
            "exec_delete_checkpoint_ref without --no-deref would delete target branch"
        );

        // 2. Direct exec_delete_checkpoint_ref MUST enforce `<expected_oid>` oldvalue:
        // mismatched OID refuses deletion, matching OID deletes.
        let dir_del = "refs/rsia/checkpoints/dir-del/session/0/post";
        git_ok(td.path(), &["update-ref", dir_del, &oid1]);
        assert!(
            !exec_delete_checkpoint_ref(wt, dir_del, &oid2),
            "delete with mismatched expected_oid must fail"
        );
        assert_eq!(
            git_show_ref_hash(td.path(), dir_del).as_deref(),
            Some(oid1.as_str()),
            "ref must remain intact when expected_oid mismatches"
        );
        assert!(
            exec_delete_checkpoint_ref(wt, dir_del, &oid1),
            "delete with exact expected_oid must succeed"
        );
        assert_eq!(git_show_ref_hash(td.path(), dir_del), None);

        // 3. Direct exec_restore_checkpoint_ref MUST enforce empty oldvalue `""`:
        // it must refuse overwriting an existing direct ref, and succeed only when absent.
        let dir_res = "refs/rsia/checkpoints/dir-res/session/0/post";
        git_ok(td.path(), &["update-ref", dir_res, &oid1]);
        assert!(
            !exec_restore_checkpoint_ref(wt, dir_res, &oid2),
            "restore must fail when ref already exists"
        );
        assert_eq!(
            git_show_ref_hash(td.path(), dir_res).as_deref(),
            Some(oid1.as_str()),
            "existing direct ref must not be overwritten by restore"
        );
        let absent_res = "refs/rsia/checkpoints/absent-res/session/0/post";
        assert!(
            exec_restore_checkpoint_ref(wt, absent_res, &oid2),
            "restore into absent ref must succeed"
        );
        assert_eq!(
            git_show_ref_hash(td.path(), absent_res).as_deref(),
            Some(oid2.as_str())
        );

        // 4. Direct exec_restore_checkpoint_ref MUST pass `--no-deref`: when pointed at a
        // dangling symref targeting an unborn branch, it must NEVER create that branch
        // (git versions differ on whether `--no-deref` replaces the symref or errors, so
        // assert only the version-independent invariant on `refs/heads/unborn`).
        let sym_res = "refs/rsia/checkpoints/sym-res/session/0/post";
        git_ok(td.path(), &["symbolic-ref", sym_res, "refs/heads/unborn"]);
        let _ = exec_restore_checkpoint_ref(wt, sym_res, &oid1);
        assert_eq!(
            git_show_ref_hash(td.path(), "refs/heads/unborn"),
            None,
            "exec_restore_checkpoint_ref without --no-deref would create unborn branch"
        );
    }
}
