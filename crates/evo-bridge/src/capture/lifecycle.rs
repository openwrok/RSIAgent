//! End-to-end `rsia capture` lifecycle orchestration: CLI parsing, `run_id`
//! lookup, `start` + legacy-session sweep, `rsia-checkpoint` capture & cleanup,
//! `pending` resend / `rejected-<n>` quarantine, `/v1/host/memory/ingest_trace`,
//! `/v1/host/memory/promote_scope`, and `/v1/host/trace` submission
//! (plan2:AM-11, plan2:AM-24, plan2:AM-32, plan2:AM-57, plan2:D-64, plan2:D-83,
//! plan2:D-97, plan2:D-115, plan2:D-120, plan2:D-121, plan2:ER-27, plan2:RV-58,
//! plan2:RV-67, plan2:RV-73, plan2:RV-76, plan2:RV-77, plan2:RV-80).

use crate::bridge::read_token_file;
use crate::capture::buffer::{
    CapturePhase, FlushDecision, LOCK_WAIT_TIMEOUT, MAX_INGEST_REQUEST_BYTES, MEMORY_INGEST_SCHEMA,
    PrintRequestOptions, STALE_STATE_AGE, StatePaths, acquire_session_lock, atomic_write_0600,
    attestation_digest, build_print_request, derive_ingest_id, derive_intent_id, ensure_state_dir,
    ensure_state_tree, plan_batches, prepare_flush_batch, prune_stale_state_files,
    read_buffer_events, run_compact_phase, run_event_phase, validate_capture_scopes,
};
use crate::capture::convert::{
    BufferEvent, CaptureError, GenericEventKind, MAX_HOOK_INPUT_BYTES, Outcome, TraceEvent,
    parse_generic_hook_event,
};
use crate::capture::normalize::truncate_utf8_bytes;
use crate::capture::tripwire::TripwireSet;
use crate::capture::trusted_trace::{
    TRACE_QUOTA_LOCK_TIMEOUT, TraceQuotaOutcome, TrustedTraceBuildError,
    build_trusted_trace_submission, try_consume_trace_quota, utc_today_string,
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

const GIT_CLEARED_ENV_VARS: [&str; 9] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_CONFIG_PARAMETERS",
    "GIT_EXTERNAL_DIFF",
];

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

    if tool != Tool::Generic && phase.is_none() {
        return Err(CaptureArgError("missing_phase"));
    }

    if print_request && phase.is_some_and(|p| p != CapturePhase::End) {
        return Err(CaptureArgError("print_request_requires_end_phase"));
    }

    if !print_request {
        let needs_network_config = matches!(
            phase,
            Some(CapturePhase::Start | CapturePhase::Flush | CapturePhase::End)
        ) || (tool == Tool::Pi && phase == Some(CapturePhase::Event));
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
        let Ok(raw) = fs::read_to_string(path) else {
            continue;
        };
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
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return CaptureSessionState::default();
        }
        Err(_) => {
            stderr_lines.push(CAPTURE_STATE_INVALID_DIAGNOSTIC.into());
            return CaptureSessionState::default();
        }
    };
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.len() > MAX_CAPTURE_STATE_BYTES
    {
        stderr_lines.push(CAPTURE_STATE_INVALID_DIAGNOSTIC.into());
        return CaptureSessionState::default();
    }
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return CaptureSessionState::default();
        }
        Err(_) => {
            stderr_lines.push(CAPTURE_STATE_INVALID_DIAGNOSTIC.into());
            return CaptureSessionState::default();
        }
    };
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
    if matches!(tool, Tool::Generic | Tool::Pi) {
        let parsed = parse_generic_hook_event(raw_stdin).map_err(|err| {
            let code = err.code();
            let exit = if tool == Tool::Generic { 1 } else { 0 };
            (exit, code)
        })?;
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

    let phase = cli_phase.ok_or((1, "missing_phase"))?;
    if raw_stdin.len() > MAX_HOOK_INPUT_BYTES {
        return Err((0, "payload_schema_changed"));
    }
    let text = std::str::from_utf8(raw_stdin).map_err(|_| (0, "payload_schema_changed"))?;
    let val: Value = serde_json::from_str(text).map_err(|_| (0, "payload_schema_changed"))?;
    let obj = val.as_object().ok_or((0, "payload_schema_changed"))?;
    let host_session_id = obj
        .get("session_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .ok_or((0, "payload_schema_changed"))?
        .to_owned();
    let cwd = obj.get("cwd").and_then(Value::as_str).map(str::to_owned);
    Ok(ParsedPhaseMeta {
        phase,
        host_session_id,
        cwd,
    })
}

fn resolve_worktree_for_cwd(cwd: Option<&str>) -> Option<String> {
    let dir = cwd
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())?;
    let mut cmd = Command::new("git");
    for var in GIT_CLEARED_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .arg("-C")
        .arg(&dir)
        .args(["rev-parse", "--show-toplevel"])
        .stdin(Stdio::null())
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

fn derive_target_scope(explicit: Option<&ScopeId>, cwd: Option<&str>) -> Option<String> {
    if let Some(s) = explicit {
        return Some(s.as_str().to_owned());
    }
    let dir = cwd
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())?;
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

/// Runs `rsia-checkpoint` with isolated `RSIA_CHECKPOINT_STATE_DIR` and stderr
/// discarded (`Stdio::null()`) so checkpoint stderr is NEVER captured or
/// uploaded (plan2:D-37, plan2:RV-77).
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
    cmd.env("RSIA_CHECKPOINT_STATE_DIR", ckpt_state_dir)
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

fn git_update_ref(worktree: &str, args: &[&str]) {
    let mut cmd = Command::new("git");
    for var in GIT_CLEARED_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .arg("-C")
        .arg(worktree)
        .arg("update-ref")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let _ = cmd.status();
}

fn checkpoint_ref_name(session_id: &str, phase: &str) -> String {
    format!("refs/rsia/checkpoints/{session_id}/session/0/{phase}")
}

fn capture_pre_checkpoint(
    runtime: &CaptureRuntimeConfig,
    paths: &StatePaths,
    worktree: &str,
    deadline: Instant,
) -> Option<String> {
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
) -> Option<PostCheckpointInfo> {
    let rem = deadline.saturating_duration_since(Instant::now());
    let budget = runtime.checkpoint_timeout.min(rem);
    let bin = resolve_checkpoint_bin(runtime);
    let ckpt_dir = paths.checkpoint_state_dir();
    let post_ref = checkpoint_ref_name(paths.session_id.as_str(), "post");

    // `rsia-checkpoint capture-post` refuses overwriting an existing `post` ref (exit 11).
    // Remove the prior turn-end `post` ref before capturing and restore it on failure/timeout.
    if prior_post_tree.is_some() {
        git_update_ref(worktree, &["-d", &post_ref]);
    }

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
            if let Some(old_tree) = prior_post_tree {
                git_update_ref(worktree, &[&post_ref, old_tree]);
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

/// Deletes both `refs/rsia/checkpoints/<sid>/session/0/{pre,post}` Git refs AND
/// the entire per-session `RSIA_CHECKPOINT_STATE_DIR` directory so no
/// ignored-filename checkpoint record survives after session end (plan2:D-37).
pub fn cleanup_session_checkpoints(paths: &StatePaths, worktree_root: Option<&str>) {
    if let Some(wt) = worktree_root {
        let pre_ref = checkpoint_ref_name(paths.session_id.as_str(), "pre");
        let post_ref = checkpoint_ref_name(paths.session_id.as_str(), "post");
        git_update_ref(wt, &["-d", &pre_ref]);
        git_update_ref(wt, &["-d", &post_ref]);
    }
    let ckpt_dir = paths.checkpoint_state_dir();
    if ckpt_dir.exists() {
        let _ = fs::remove_dir_all(&ckpt_dir);
    }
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
    val.get("error_code")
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

/// Posts a serialized `ingest_trace` body (written to `pending_path` BEFORE
/// calling this function) with:
/// - up to 3 retries on HTTP 503 with identical bytes & `ingest_id` (bounded by `deadline`),
/// - one `GET /v2/health` refresh + retry on 409 `epoch_mismatch`,
/// - immediate quarantine to `rejected-<seq>.json` (keep <= 10) on 400 / 413 (plan2:ER-27).
#[allow(clippy::too_many_arguments)]
async fn post_ingest_with_retries(
    client: &reqwest::Client,
    endpoint: &str,
    token: &str,
    requested_bank_id: Option<&str>,
    bank: &mut SelectedBank,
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
            if let Ok(fresh) =
                fetch_host_bank(client, endpoint, token, requested_bank_id, deadline).await
            {
                *bank = fresh;
                if let Ok(mut val) = serde_json::from_slice::<Value>(body_bytes)
                    && let Some(obj) = val.as_object_mut()
                {
                    obj.insert("bank_id".into(), Value::String(bank.bank_id.clone()));
                    obj.insert(
                        "bank_epoch_id".into(),
                        Value::String(bank.bank_epoch_id.clone()),
                    );
                    if let Ok(updated) = serde_json::to_vec(&val) {
                        *body_bytes = updated;
                        let _ = atomic_write_0600(pending_path, body_bytes);
                        continue;
                    }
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

/// Calls `POST /v1/host/memory/promote_scope` for active committed records.
/// HTTP 403 `promotion_disabled` is explicitly treated as non-failure.
#[allow(clippy::too_many_arguments)]
async fn promote_committed_records(
    client: &reqwest::Client,
    endpoint: &str,
    token: &str,
    requested_bank_id: Option<&str>,
    bank: &mut SelectedBank,
    session_id: &str,
    batch: u64,
    run_id: &str,
    target_scope: &str,
    ingest_body_bytes: &[u8],
    records: &[IngestRecordView],
    deadline: Instant,
) -> Result<(), &'static str> {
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
            &bank.bank_id,
            run_id,
            "@session",
            target_scope,
            &selected,
            &att_digest,
        );
        let req_body = json!({
            "schema_version": MEMORY_PROMOTE_SCHEMA,
            "bank_id": bank.bank_id,
            "bank_epoch_id": bank.bank_epoch_id,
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
            if let Ok(fresh) =
                fetch_host_bank(client, endpoint, token, requested_bank_id, deadline).await
            {
                *bank = fresh;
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
    let built = match build_trusted_trace_submission(
        session_id,
        batch,
        project_scope,
        run_id,
        tool,
        events,
        tripwire,
    ) {
        Ok(Some(b)) => b,
        Ok(None) => return,
        Err(TrustedTraceBuildError::HeaderTripwireHit)
        | Err(TrustedTraceBuildError::InvalidMetadata(_)) => {
            stderr_lines.push("trace_submit_failed".into());
            return;
        }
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

/// Resends existing `<sid>.<batch>.pending.json` files in `tool_dir` verbatim
/// before constructing any new batch (plan2:D-115, plan2:ER-27).
///
/// Returns `(all_settled, any_committed)`.
#[allow(clippy::too_many_arguments)]
async fn resend_existing_pending_files(
    client: &reqwest::Client,
    endpoint: &str,
    token: &str,
    requested_bank_id: Option<&str>,
    bank: &mut SelectedBank,
    tool_dir: &Path,
    default_target_scope: Option<&str>,
    runtime: &CaptureRuntimeConfig,
    deadline: Instant,
    stderr_lines: &mut Vec<String>,
) -> (bool, bool) {
    let mut all_settled = true;
    let mut any_committed = false;
    let mut pending_files: Vec<(SessionId, u64, PathBuf)> = Vec::new();
    if let Ok(entries) = fs::read_dir(tool_dir) {
        for entry in entries.flatten() {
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

    for (sid, batch, path) in pending_files {
        if Instant::now() >= deadline {
            all_settled = false;
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(&path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            continue;
        }
        let Ok(mut body_bytes) = fs::read(&path) else {
            continue;
        };

        let run_id_from_pending = serde_json::from_slice::<Value>(&body_bytes)
            .ok()
            .and_then(|v| v.get("run_id").and_then(Value::as_str).map(str::to_owned));

        match post_ingest_with_retries(
            client,
            endpoint,
            token,
            requested_bank_id,
            bank,
            tool_dir,
            &path,
            &mut body_bytes,
            runtime,
            deadline,
        )
        .await
        {
            IngestPostResult::Succeeded(resp) => {
                if resp.status == "committed" {
                    any_committed = true;
                    let cap_state_path = tool_dir.join(format!("{}.capture.json", sid.as_str()));
                    let cap_state = load_capture_state(&cap_state_path, stderr_lines);
                    let target = cap_state.scope_id.as_deref().or(default_target_scope);
                    if let (Some(run_id), Some(target_scope)) =
                        (run_id_from_pending.as_deref(), target)
                        && let Err(code) = promote_committed_records(
                            client,
                            endpoint,
                            token,
                            requested_bank_id,
                            bank,
                            sid.as_str(),
                            batch,
                            run_id,
                            target_scope,
                            &body_bytes,
                            &resp.records,
                            deadline,
                        )
                        .await
                    {
                        stderr_lines.push(code.into());
                        all_settled = false;
                        continue;
                    }
                }
                let _ = fs::remove_file(&path);
            }
            IngestPostResult::RejectedPermanent(code) => {
                stderr_lines.push(code.into());
            }
            IngestPostResult::TransientFailed(code) => {
                stderr_lines.push(code.into());
                all_settled = false;
            }
        }
    }
    (all_settled, any_committed)
}

/// Prunes unlinked event buffers (no `run_id` in recall state) older than
/// `max_age` (default 7 days) (plan2:D-115).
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
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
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
            removed += 1;
        }
    }
    removed
}

/// Finds the oldest idle legacy session (distinct from `current_sid`, no end
/// marker, latest state write older than `idle_age`) for `start` sweep
/// (plan2:D-115).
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
        if !meta.is_file() {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };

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
        if !has_work.contains(&sid_str) {
            continue;
        }
        let age = now.duration_since(last_mod).unwrap_or(Duration::ZERO);
        if age < idle_age {
            continue;
        }
        let Ok(sid) = SessionId::parse(&sid_str) else {
            continue;
        };
        let paths = StatePaths::new(state_root, tool, &sid);
        let state = load_capture_state(&paths.capture_state(), stderr_lines);
        let has_pending = fs::read_dir(&tool_dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| {
                e.file_name()
                    .to_str()
                    .and_then(parse_pending_filename)
                    .is_some_and(|(s, _)| s.as_str() == sid_str)
            });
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
    let target_scope = derive_target_scope(opts.scope.as_ref(), cwd)
        .or_else(|| state.scope_id.clone())
        .ok_or("scope_unavailable")?;
    state.scope_id = Some(target_scope.clone());

    // Step 0 (check if work exists and whether run_id exists BEFORE touching network when no pending files exist).
    let has_any_pending = fs::read_dir(&paths.tool_dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| {
            e.file_name()
                .to_str()
                .and_then(parse_pending_filename)
                .is_some()
        });
    let buffered_events =
        read_buffer_events(paths, runtime.lock_timeout).map_err(|err| err.code())?;

    let resolved_run_id = resolve_session_run_id(paths);
    if !buffered_events.is_empty() && resolved_run_id.is_none() && !has_any_pending {
        // Keep buffer untouched and make ZERO network requests (plan2:A2-12).
        return Err("run_id_unavailable");
    }

    if buffered_events.is_empty() && !has_any_pending {
        // Nothing to upload; still clean up checkpoints and mark ended.
        cleanup_session_checkpoints(paths, state.worktree_root.as_deref());
        state.ended = true;
        state.pre_tree_sha = None;
        state.post_tree_sha = None;
        state.post_worktree_state_sha256 = None;
        state.post_gap_reasons.clear();
        let _ = save_capture_state(&paths.capture_state(), &state);
        return Ok("skipped");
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
    let (pending_all_settled, mut any_committed) = if has_any_pending {
        resend_existing_pending_files(
            &client,
            endpoint,
            token.as_str(),
            opts.bank_id.as_deref(),
            &mut bank,
            &paths.tool_dir,
            Some(&target_scope),
            runtime,
            deadline,
            stderr_lines,
        )
        .await
    } else {
        (true, false)
    };

    if buffered_events.is_empty() {
        if pending_all_settled {
            cleanup_session_checkpoints(paths, state.worktree_root.as_deref());
            state.ended = true;
            state.pre_tree_sha = None;
            state.post_tree_sha = None;
            state.post_worktree_state_sha256 = None;
            state.post_gap_reasons.clear();
            let _ = save_capture_state(&paths.capture_state(), &state);
            return Ok(if any_committed {
                "committed"
            } else {
                "no_candidates"
            });
        }
        return Err("capture_incomplete");
    }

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
        )
    {
        state.post_tree_sha = Some(post_info.tree_sha);
        state.post_worktree_state_sha256 = post_info.worktree_state_sha256;
        state.post_gap_reasons = post_info.gap_reasons;
    }

    let diff_attachment = if !opts.no_diff {
        build_workspace_diff_attachment(runtime, paths, &state, deadline, stderr_lines)
    } else {
        None
    };

    // Step 2: Split buffer into batches of <= 2,000 events; attach diff only to final batch.
    let plan = plan_batches(buffered_events.len());
    let mut offset = 0usize;
    let mut all_batches_succeeded = pending_all_settled;

    for (batch_num, (idx, &size)) in
        (state.next_batch.max(1)..).zip(plan.batch_sizes.iter().enumerate())
    {
        let is_last = plan.diff_on_batch == Some(idx + 1);
        let slice = buffered_events[offset..offset + size].to_vec();
        let next_offset = offset + size;

        let ingest_id = derive_ingest_id(paths.session_id.as_str(), batch_num);
        let batch_diff = if is_last {
            diff_attachment.clone()
        } else {
            None
        };

        let (mut body_bytes, trace_events) = build_ingest_payload_bytes(
            &bank,
            &ingest_id,
            &run_id,
            "@session",
            slice,
            batch_diff,
            stderr_lines,
        );

        let pending_path = paths.pending(batch_num);
        if atomic_write_0600(&pending_path, &body_bytes).is_err() {
            all_batches_succeeded = false;
            stderr_lines.push("state_write_failed".into());
            break;
        }
        // Durable pending file now owns this batch; trim the sliced prefix from `events.jsonl`
        // and advance `next_batch` so retries resend the exact pending file verbatim and
        // permanently rejected (400/413) batches are never rebuilt or resent.
        if let Ok(_guard) = acquire_session_lock(&paths.lock, runtime.lock_timeout) {
            let remaining = &buffered_events[next_offset..];
            if remaining.is_empty() {
                let _ = fs::remove_file(&paths.events);
            } else {
                let mut rest = Vec::new();
                for ev in remaining {
                    rest.extend_from_slice(ev.to_buffer_line_utf8().as_bytes());
                }
                let _ = atomic_write_0600(&paths.events, &rest);
            }
        }
        offset = next_offset;
        state.next_batch = batch_num + 1;
        let _ = save_capture_state(&paths.capture_state(), &state);

        let ingest_resp = match post_ingest_with_retries(
            &client,
            endpoint,
            token.as_str(),
            opts.bank_id.as_deref(),
            &mut bank,
            &paths.tool_dir,
            &pending_path,
            &mut body_bytes,
            runtime,
            deadline,
        )
        .await
        {
            IngestPostResult::Succeeded(r) => r,
            IngestPostResult::RejectedPermanent(code) | IngestPostResult::TransientFailed(code) => {
                all_batches_succeeded = false;
                stderr_lines.push(code.into());
                break;
            }
        };

        // Step 3: On `committed`, promote active records from `@session` to `target_scope`.
        if ingest_resp.status == "committed" {
            any_committed = true;
            if let Err(code) = promote_committed_records(
                &client,
                endpoint,
                token.as_str(),
                opts.bank_id.as_deref(),
                &mut bank,
                paths.session_id.as_str(),
                batch_num,
                &run_id,
                &target_scope,
                &body_bytes,
                &ingest_resp.records,
                deadline,
            )
            .await
            {
                all_batches_succeeded = false;
                stderr_lines.push(code.into());
                break;
            }
        }

        // Step 4 (per batch): Remove pending file; remove buffer & checkpoints on final batch.
        let _ = fs::remove_file(&pending_path);

        // Step 5: Submit trusted trace on `committed` or `no_candidates` (when `!no_trace`).
        if !opts.no_trace && matches!(ingest_resp.status.as_str(), "committed" | "no_candidates") {
            submit_trusted_trace_step(
                &client,
                endpoint,
                token.as_str(),
                opts.tool,
                &paths.tool_dir,
                paths.session_id.as_str(),
                batch_num,
                &target_scope,
                &run_id,
                &trace_events,
                tripwire,
                runtime,
                deadline,
                stderr_lines,
            )
            .await;
        }
    }

    if all_batches_succeeded {
        // Delete buffer under exclusive session lock, delete checkpoint refs + state dir,
        // and persist end marker + incremented next_batch.
        if let Ok(_guard) = acquire_session_lock(&paths.lock, runtime.lock_timeout) {
            let _ = fs::remove_file(&paths.events);
        }
        cleanup_session_checkpoints(paths, state.worktree_root.as_deref());
        state.ended = true;
        state.pre_tree_sha = None;
        state.post_tree_sha = None;
        state.post_worktree_state_sha256 = None;
        state.post_gap_reasons.clear();
        let _ = save_capture_state(&paths.capture_state(), &state);
        Ok(if any_committed {
            "committed"
        } else {
            "no_candidates"
        })
    } else {
        let _ = save_capture_state(&paths.capture_state(), &state);
        Err("capture_incomplete")
    }
}

/// Flushes one sliced batch (up to 2,000 events) during `--phase flush` or
/// `--tool pi` threshold-triggered `event` without setting the end marker or
/// deleting session checkpoints.
#[allow(clippy::too_many_arguments)]
async fn upload_flush_batch(
    opts: &CaptureCliOptions,
    paths: &StatePaths,
    cwd: Option<&str>,
    events: Vec<BufferEvent>,
    runtime: &CaptureRuntimeConfig,
    deadline: Instant,
    stderr_lines: &mut Vec<String>,
) -> Result<&'static str, &'static str> {
    let Some((_, run_id)) = resolve_session_run_id(paths) else {
        // Put events back at the front so nothing is lost.
        let _ = prepend_events_on_rollback(paths, &events, runtime.lock_timeout);
        return Err("run_id_unavailable");
    };
    let endpoint = opts.endpoint.as_deref().ok_or("missing_endpoint")?;
    let token_path = opts
        .host_token_file
        .as_deref()
        .ok_or("missing_host_token_file")?;
    let token = read_token_file(token_path).map_err(|_| "token_file_invalid")?;
    let client = build_http_client()?;
    let mut bank = fetch_host_bank(
        &client,
        endpoint,
        token.as_str(),
        opts.bank_id.as_deref(),
        deadline,
    )
    .await?;

    let mut state = load_capture_state(&paths.capture_state(), stderr_lines);
    let target_scope = derive_target_scope(opts.scope.as_ref(), cwd)
        .or_else(|| state.scope_id.clone())
        .ok_or("scope_unavailable")?;
    let batch_num = state.next_batch.max(1);
    let ingest_id = derive_ingest_id(paths.session_id.as_str(), batch_num);

    let (mut body_bytes, _trace_events) = build_ingest_payload_bytes(
        &bank,
        &ingest_id,
        &run_id,
        "@session",
        events,
        None,
        stderr_lines,
    );
    let pending_path = paths.pending(batch_num);
    atomic_write_0600(&pending_path, &body_bytes).map_err(|_| "state_write_failed")?;
    state.next_batch = batch_num + 1;
    state.scope_id = Some(target_scope.clone());
    let _ = save_capture_state(&paths.capture_state(), &state);

    match post_ingest_with_retries(
        &client,
        endpoint,
        token.as_str(),
        opts.bank_id.as_deref(),
        &mut bank,
        &paths.tool_dir,
        &pending_path,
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
                    opts.bank_id.as_deref(),
                    &mut bank,
                    paths.session_id.as_str(),
                    batch_num,
                    &run_id,
                    &target_scope,
                    &body_bytes,
                    &resp.records,
                    deadline,
                )
                .await?;
            }
            let _ = fs::remove_file(&pending_path);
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

fn prepend_events_on_rollback(
    paths: &StatePaths,
    prefix: &[BufferEvent],
    lock_timeout: Duration,
) -> Result<(), CaptureError> {
    let _guard = acquire_session_lock(&paths.lock, lock_timeout)?;
    let existing = fs::read(&paths.events).unwrap_or_default();
    let mut combined = Vec::new();
    for ev in prefix {
        combined.extend_from_slice(ev.to_buffer_line_utf8().as_bytes());
    }
    combined.extend_from_slice(&existing);
    atomic_write_0600(&paths.events, &combined)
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
            return finish_capture(
                opts.tool,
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
        return finish_capture(
            opts.tool,
            1,
            String::new(),
            stderr_lines,
            "failed",
            Some("print_request_requires_end_phase"),
        );
    }

    let Ok(sid) = scope::derive_session_id(opts.tool, &meta.host_session_id) else {
        stderr_lines.push("invalid_session_id".into());
        return finish_capture(
            opts.tool,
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
        return finish_capture(
            opts.tool,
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
                return finish_capture(
                    opts.tool,
                    0,
                    String::new(),
                    stderr_lines,
                    "failed",
                    Some(code),
                );
            }
            finish_capture(opts.tool, 0, String::new(), stderr_lines, "buffered", None)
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
                    return finish_capture(
                        opts.tool,
                        0,
                        String::new(),
                        stderr_lines,
                        "failed",
                        Some(code),
                    );
                }
            };

            // If events arrive after a previous `end`, clear the end marker so
            // the new batch (next_batch already incremented by `end`, no start checkpoint)
            // will be finalized on the next end/legacy sweep.
            let mut state = load_capture_state(&paths.capture_state(), &mut stderr_lines);
            if state.ended {
                state.ended = false;
                state.pre_tree_sha = None;
                state.post_tree_sha = None;
                let _ = save_capture_state(&paths.capture_state(), &state);
            }

            // ONLY `--tool pi` checks flush thresholds during `tool_result`;
            // turn-end checkpoint is NOT updated for pi (plan2:D-96, plan2:D-115).
            if outcome.should_flush
                && let Ok(FlushDecision::ReadyBatch { events, .. }) =
                    prepare_flush_batch(&paths, runtime.lock_timeout)
            {
                match upload_flush_batch(
                    opts,
                    &paths,
                    meta.cwd.as_deref(),
                    events,
                    runtime,
                    deadline,
                    &mut stderr_lines,
                )
                .await
                {
                    Ok(status) => {
                        return finish_capture(
                            opts.tool,
                            0,
                            String::new(),
                            stderr_lines,
                            status,
                            None,
                        );
                    }
                    Err(code) => {
                        stderr_lines.push(code.into());
                        return finish_capture(
                            opts.tool,
                            0,
                            String::new(),
                            stderr_lines,
                            "failed",
                            Some(code),
                        );
                    }
                }
            }

            finish_capture(opts.tool, 0, String::new(), stderr_lines, "buffered", None)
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
                )
            {
                state.post_tree_sha = Some(post_info.tree_sha);
                state.post_worktree_state_sha256 = post_info.worktree_state_sha256;
                state.post_gap_reasons = post_info.gap_reasons;
                let _ = save_capture_state(&paths.capture_state(), &state);
            }

            match prepare_flush_batch(&paths, runtime.lock_timeout) {
                Ok(FlushDecision::ReadyBatch { events, .. }) => {
                    match upload_flush_batch(
                        opts,
                        &paths,
                        meta.cwd.as_deref(),
                        events,
                        runtime,
                        deadline,
                        &mut stderr_lines,
                    )
                    .await
                    {
                        Ok(status) => {
                            finish_capture(opts.tool, 0, String::new(), stderr_lines, status, None)
                        }
                        Err(code) => {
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
                Ok(FlushDecision::BelowThreshold { .. }) => {
                    finish_capture(opts.tool, 0, String::new(), stderr_lines, "skipped", None)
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

        CapturePhase::Start => {
            // Step 1: Capture session start checkpoint in isolated RSIA_CHECKPOINT_STATE_DIR.
            let mut state = load_capture_state(&paths.capture_state(), &mut stderr_lines);
            let worktree = resolve_worktree_for_cwd(meta.cwd.as_deref());
            state.worktree_root = worktree.clone();
            state.scope_id = derive_target_scope(opts.scope.as_ref(), meta.cwd.as_deref());
            if !opts.no_diff
                && let Some(ref wt) = worktree
                && let Some(pre_sha) = capture_pre_checkpoint(runtime, &paths, wt, deadline)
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
                    meta.cwd.as_deref(),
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

            finish_capture(opts.tool, 0, String::new(), stderr_lines, "buffered", None)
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
            let Some(target_scope) = derive_target_scope(opts.scope.as_ref(), meta.cwd.as_deref())
                .or_else(|| state.scope_id.clone())
            else {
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
                Ok(status) => {
                    finish_capture(opts.tool, 0, String::new(), stderr_lines, status, None)
                }
                Err(code) => {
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

    // Fail closed when `governance/memory-tripwire.toml` is absent: never send unredacted content.
    let tripwire =
        match TripwireSet::load_from_path(Path::new(crate::capture::DEFAULT_TRIPWIRE_PATH)) {
            Ok(set) => set,
            Err(_) => {
                if opts.tool == Tool::Generic {
                    eprintln!(
                        r#"{{"error_class":"tripwire_rules_unavailable","status":"failed"}}"#
                    );
                } else {
                    eprintln!("tripwire_rules_unavailable");
                }
                return 0;
            }
        };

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
