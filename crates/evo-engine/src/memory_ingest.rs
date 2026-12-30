//! Orchestration and D-38 deadline budget for `POST /v1/host/memory/ingest_trace`
//! (plan2:AM-11, plan2:AM-32, plan2:AM-42, plan2:D-38, plan2:D-64, plan2:RV-61,
//! plan2:RV-69, plan2:D-121, plan2:A1-05, plan2:A1-11).
//!
//! Runs a read-only preflight check before acquiring any SQLite write lock,
//! performs deterministic off-lock extraction under the 500 ms hard timeout,
//! checks the remaining budget before entering the write phase, and commits
//! inside `Session::ingest_memory_trace` under `min(1,000 ms, D - t_write)`.
//! Once `COMMIT` returns, a 503 timeout is never returned.

use crate::memory_extract::candidates::{Extraction, extract_if_enabled};
use crate::memory_extract::echo::echo_spans_json;
use crate::memory_extract::prepare::{DiffInput, EventKind, Outcome, ToolClass, TraceEvent};
use evo_core::{Context, Error, canonical_fingerprint, hash, identifier};
use evo_storage::Store;
use evo_storage::memory::error::{MemoryError, MemoryRefusal};
use evo_storage::memory::ingest::{
    CodeRoundInput, IngestCandidate, IngestInput, IngestPreflight, IngestPreflightRequest,
    IngestResponse,
};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

pub const INGEST_SCHEMA_VERSION: &str = "rsia.memory_ingest.v1";
pub const INGEST_HARD_DEADLINE: Duration = Duration::from_millis(1_200);
pub const INGEST_EXTRACT_TIMEOUT: Duration = Duration::from_millis(500);
pub const INGEST_WRITE_TIMEOUT: Duration = Duration::from_millis(1_000);
pub const MAX_TRACE_EVENTS: usize = 2_000;
pub const MAX_DIFF_BYTES: usize = 1_048_576;
pub const MAX_ROLE_TAG_BYTES: usize = 64;
pub const MAX_SCOPE_ID_BYTES: usize = 128;
pub const MAX_BANK_ID_BYTES: usize = 128;
pub const MAX_BANK_EPOCH_ID_BYTES: usize = 128;
const MAX_STEP_KEY_CHARS: usize = 128;

const TOP_LEVEL_KEYS: [&str; 9] = [
    "schema_version",
    "bank_id",
    "bank_epoch_id",
    "ingest_id",
    "run_id",
    "scope_id",
    "role_tag",
    "trace_events",
    "workspace_diff_attachment",
];

const EVENT_KEYS: [&str; 10] = [
    "event_index",
    "kind",
    "role",
    "tool_class",
    "call_id",
    "command",
    "path",
    "outcome",
    "exit_code",
    "content",
];

const ATTACHMENT_KEYS: [&str; 10] = [
    "step_key",
    "turn",
    "pre_tree_sha",
    "post_tree_sha",
    "worktree_side",
    "worktree_state_sha256",
    "diff",
    "patch_sha256",
    "exact_replayable",
    "gap_reasons",
];

/// Host identity attribution passed from `evo-http` into `HostService` write
/// methods while the kernel `Context` stays bound to `reference-host-gateway`
/// (plan2:AM-42).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAttribution {
    pub actor_host: String,
    pub actor_host_class: String,
}

/// Validated `workspace_diff_attachment` wire payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceDiffAttachment {
    pub step_key: String,
    pub turn: u64,
    pub pre_tree_sha: String,
    pub post_tree_sha: String,
    pub worktree_side: String,
    pub worktree_state_sha256: Option<String>,
    pub diff: String,
    pub patch_sha256: String,
    pub exact_replayable: bool,
    pub gap_reasons: Vec<String>,
}

/// Parsed and validated `rsia.memory_ingest.v1` request together with the JCS
/// SHA-256 of the entire wire payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedIngestRequest {
    pub bank_id: String,
    pub bank_epoch_id: String,
    pub ingest_id: String,
    pub run_id: String,
    pub scope_id: String,
    pub role_tag: String,
    pub trace_events: Vec<TraceEvent>,
    pub workspace_diff_attachment: Option<WorkspaceDiffAttachment>,
    pub payload_sha256: String,
}

/// Typed refusal surface for `POST /v1/host/memory/ingest_trace`.
#[derive(Debug)]
pub enum IngestError {
    /// Wire JSON structure, required keys, types, or schema version invalid.
    InvalidPayload,
    /// Caller supplied a reserved `sess:` scope prefix (`400 reserved_scope_prefix`).
    ReservedScopePrefix,
    /// Wire payload parsed structurally, but semantic validation failed (`400 invalid_input`).
    InvalidInput(&'static str),
    /// Hard deadline or off-lock extraction budget exceeded (`503 extraction_budget_exceeded`).
    BudgetExceeded,
    /// Registered domain refusal (`409 ...` or `410 run_archived`).
    Refused(MemoryRefusal),
    /// Underlying core or storage error.
    Store(Error),
}

impl From<Error> for IngestError {
    fn from(error: Error) -> Self {
        Self::Store(error)
    }
}

impl From<MemoryError> for IngestError {
    fn from(error: MemoryError) -> Self {
        match error {
            MemoryError::Refused(refusal) => Self::Refused(refusal),
            MemoryError::Store(error) => Self::Store(error),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct IngestDeadlineConfig {
    pub hard_deadline: Duration,
    pub extract_timeout: Duration,
    pub write_timeout: Duration,
}

impl IngestDeadlineConfig {
    pub const PRODUCTION: Self = Self {
        hard_deadline: INGEST_HARD_DEADLINE,
        extract_timeout: INGEST_EXTRACT_TIMEOUT,
        write_timeout: INGEST_WRITE_TIMEOUT,
    };
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct IngestDelayHooks {
    pub extract_delay: Duration,
    pub before_write_delay: Duration,
    pub before_commit_delay: Duration,
    pub before_commit_return_delay: Duration,
    pub after_commit_return_delay: Duration,
}

fn is_lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn require_exact_keys<'a>(
    value: &'a Value,
    expected: &[&str],
) -> Result<&'a Map<String, Value>, IngestError> {
    let map = value.as_object().ok_or(IngestError::InvalidPayload)?;
    if map.len() != expected.len() || expected.iter().any(|key| !map.contains_key(*key)) {
        return Err(IngestError::InvalidPayload);
    }
    Ok(map)
}

fn require_str<'a>(map: &'a Map<String, Value>, key: &str) -> Result<&'a str, IngestError> {
    map.get(key)
        .and_then(Value::as_str)
        .ok_or(IngestError::InvalidPayload)
}

fn require_opt_str(map: &Map<String, Value>, key: &str) -> Result<Option<String>, IngestError> {
    match map.get(key).ok_or(IngestError::InvalidPayload)? {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.clone())),
        _ => Err(IngestError::InvalidPayload),
    }
}

fn require_u64(map: &Map<String, Value>, key: &str) -> Result<u64, IngestError> {
    map.get(key)
        .and_then(Value::as_u64)
        .ok_or(IngestError::InvalidPayload)
}

fn require_opt_i64(map: &Map<String, Value>, key: &str) -> Result<Option<i64>, IngestError> {
    match map.get(key).ok_or(IngestError::InvalidPayload)? {
        Value::Null => Ok(None),
        Value::Number(n) => n.as_i64().map(Some).ok_or(IngestError::InvalidPayload),
        _ => Err(IngestError::InvalidPayload),
    }
}

fn require_bool(map: &Map<String, Value>, key: &str) -> Result<bool, IngestError> {
    map.get(key)
        .and_then(Value::as_bool)
        .ok_or(IngestError::InvalidPayload)
}

fn parse_event_kind(raw: &str) -> Result<EventKind, IngestError> {
    match raw {
        "message" => Ok(EventKind::Message),
        "tool_call" => Ok(EventKind::ToolCall),
        "tool_result" => Ok(EventKind::ToolResult),
        "file_change" => Ok(EventKind::FileChange),
        _ => Err(IngestError::InvalidPayload),
    }
}

fn parse_opt_tool_class(
    map: &Map<String, Value>,
    key: &str,
) -> Result<Option<ToolClass>, IngestError> {
    match map.get(key).ok_or(IngestError::InvalidPayload)? {
        Value::Null => Ok(None),
        Value::String(s) => match s.as_str() {
            "exec" => Ok(Some(ToolClass::Exec)),
            "read" => Ok(Some(ToolClass::Read)),
            "search" => Ok(Some(ToolClass::Search)),
            "edit" => Ok(Some(ToolClass::Edit)),
            "other" => Ok(Some(ToolClass::Other)),
            _ => Err(IngestError::InvalidPayload),
        },
        _ => Err(IngestError::InvalidPayload),
    }
}

fn parse_opt_outcome(map: &Map<String, Value>, key: &str) -> Result<Option<Outcome>, IngestError> {
    match map.get(key).ok_or(IngestError::InvalidPayload)? {
        Value::Null => Ok(None),
        Value::String(s) => match s.as_str() {
            "ok" => Ok(Some(Outcome::Ok)),
            "error" => Ok(Some(Outcome::Error)),
            _ => Err(IngestError::InvalidPayload),
        },
        _ => Err(IngestError::InvalidPayload),
    }
}

fn check_nonempty_bounded_bytes(
    value: &str,
    max_bytes: usize,
    field: &'static str,
) -> Result<(), IngestError> {
    if value.is_empty() || value.len() > max_bytes || value.contains('\0') {
        return Err(IngestError::InvalidInput(field));
    }
    Ok(())
}

/// Strictly parses and validates a `rsia.memory_ingest.v1` JSON object.
///
/// The caller must parse the raw HTTP bytes with duplicate-key rejection before
/// calling this function so `raw` holds unique keys at every depth.
pub fn parse_ingest_request(raw: &Value) -> Result<ParsedIngestRequest, IngestError> {
    let top = require_exact_keys(raw, &TOP_LEVEL_KEYS)?;
    if require_str(top, "schema_version")? != INGEST_SCHEMA_VERSION {
        return Err(IngestError::InvalidPayload);
    }

    let bank_id = require_str(top, "bank_id")?.to_owned();
    let bank_epoch_id = require_str(top, "bank_epoch_id")?.to_owned();
    let ingest_id = require_str(top, "ingest_id")?.to_owned();
    let run_id = require_str(top, "run_id")?.to_owned();
    let scope_id = require_str(top, "scope_id")?.to_owned();
    let role_tag = require_str(top, "role_tag")?.to_owned();

    // Check reserved `sess:` prefix before any other scope validation (plan2:D-53, plan2:A1-11).
    if scope_id.starts_with("sess:") {
        return Err(IngestError::ReservedScopePrefix);
    }

    let raw_events = top
        .get("trace_events")
        .and_then(Value::as_array)
        .ok_or(IngestError::InvalidPayload)?;

    // Parse structure of every event first so missing/extra keys and bad JSON
    // types consistently yield `invalid_memory_ingest_trace_payload`.
    let mut trace_events = Vec::with_capacity(raw_events.len());
    for item in raw_events {
        let ev = require_exact_keys(item, &EVENT_KEYS)?;
        let event_index = require_u64(ev, "event_index")?;
        let kind = parse_event_kind(require_str(ev, "kind")?)?;
        let role = require_opt_str(ev, "role")?;
        let tool_class = parse_opt_tool_class(ev, "tool_class")?;
        let call_id = require_opt_str(ev, "call_id")?;
        let command = require_opt_str(ev, "command")?;
        let path = require_opt_str(ev, "path")?;
        let outcome = parse_opt_outcome(ev, "outcome")?;
        let exit_code = require_opt_i64(ev, "exit_code")?;
        let content = require_opt_str(ev, "content")?;
        trace_events.push(TraceEvent {
            event_index,
            kind,
            role,
            tool_class,
            call_id,
            command,
            path,
            outcome,
            exit_code,
            content,
        });
    }

    let workspace_diff_attachment = match top
        .get("workspace_diff_attachment")
        .ok_or(IngestError::InvalidPayload)?
    {
        Value::Null => None,
        other => {
            let att = require_exact_keys(other, &ATTACHMENT_KEYS)?;
            let step_key = require_str(att, "step_key")?.to_owned();
            let turn = require_u64(att, "turn")?;
            let pre_tree_sha = require_str(att, "pre_tree_sha")?.to_owned();
            let post_tree_sha = require_str(att, "post_tree_sha")?.to_owned();
            let worktree_side = require_str(att, "worktree_side")?.to_owned();
            if !matches!(worktree_side.as_str(), "pre" | "post" | "none") {
                return Err(IngestError::InvalidPayload);
            }
            let worktree_state_sha256 = require_opt_str(att, "worktree_state_sha256")?;
            let diff = require_str(att, "diff")?.to_owned();
            let patch_sha256 = require_str(att, "patch_sha256")?.to_owned();
            let exact_replayable = require_bool(att, "exact_replayable")?;
            let raw_gaps = att
                .get("gap_reasons")
                .and_then(Value::as_array)
                .ok_or(IngestError::InvalidPayload)?;
            let mut gap_reasons = Vec::with_capacity(raw_gaps.len());
            for g in raw_gaps {
                gap_reasons.push(g.as_str().ok_or(IngestError::InvalidPayload)?.to_owned());
            }
            Some(WorkspaceDiffAttachment {
                step_key,
                turn,
                pre_tree_sha,
                post_tree_sha,
                worktree_side,
                worktree_state_sha256,
                diff,
                patch_sha256,
                exact_replayable,
                gap_reasons,
            })
        }
    };

    // Semantic validations -> `400 invalid_input`.
    check_nonempty_bounded_bytes(&bank_id, MAX_BANK_ID_BYTES, "bank_id")?;
    check_nonempty_bounded_bytes(&bank_epoch_id, MAX_BANK_EPOCH_ID_BYTES, "bank_epoch_id")?;
    identifier(&ingest_id).map_err(|_| IngestError::InvalidInput("ingest_id"))?;
    identifier(&run_id).map_err(|_| IngestError::InvalidInput("run_id"))?;
    check_nonempty_bounded_bytes(&scope_id, MAX_SCOPE_ID_BYTES, "scope_id")?;
    check_nonempty_bounded_bytes(&role_tag, MAX_ROLE_TAG_BYTES, "role_tag")?;

    if trace_events.is_empty() || trace_events.len() > MAX_TRACE_EVENTS {
        return Err(IngestError::InvalidInput("trace_events"));
    }
    for (idx, event) in trace_events.iter().enumerate() {
        if event.event_index != idx as u64 {
            return Err(IngestError::InvalidInput("event_index"));
        }
        match event.kind {
            EventKind::Message => {
                if event.tool_class.is_some() {
                    return Err(IngestError::InvalidInput("tool_class"));
                }
            }
            EventKind::ToolCall | EventKind::ToolResult => {
                if event.tool_class.is_none() {
                    return Err(IngestError::InvalidInput("tool_class"));
                }
            }
            EventKind::FileChange => {
                if event.tool_class != Some(ToolClass::Edit) {
                    return Err(IngestError::InvalidInput("tool_class"));
                }
            }
        }
    }

    if let Some(att) = &workspace_diff_attachment {
        if att.step_key.is_empty()
            || att.step_key.chars().count() > MAX_STEP_KEY_CHARS
            || att.step_key.contains('\0')
        {
            return Err(IngestError::InvalidInput("step_key"));
        }
        if att.pre_tree_sha.is_empty()
            || att.pre_tree_sha.contains('\0')
            || att.post_tree_sha.is_empty()
            || att.post_tree_sha.contains('\0')
        {
            return Err(IngestError::InvalidInput("tree_sha"));
        }
        if att.diff.len() > MAX_DIFF_BYTES {
            return Err(IngestError::InvalidInput("diff"));
        }
        if !is_lower_sha256(&att.patch_sha256) || att.patch_sha256 != hash(att.diff.as_bytes()) {
            return Err(IngestError::InvalidInput("patch_sha256"));
        }
        match (att.worktree_side.as_str(), &att.worktree_state_sha256) {
            ("none", None) => {}
            ("pre" | "post", Some(digest)) if is_lower_sha256(digest) => {}
            _ => return Err(IngestError::InvalidInput("worktree_state_sha256")),
        }
    }

    let payload_sha256 = canonical_fingerprint(raw)?;
    Ok(ParsedIngestRequest {
        bank_id,
        bank_epoch_id,
        ingest_id,
        run_id,
        scope_id,
        role_tag,
        trace_events,
        workspace_diff_attachment,
        payload_sha256,
    })
}

fn build_ingest_input(
    request: &ParsedIngestRequest,
    attribution: &HostAttribution,
    resolved_scope_id: String,
    extraction: Extraction,
) -> Result<IngestInput, IngestError> {
    let (echo_spans_json, echo_spans_truncated) = echo_spans_json(&extraction.prepared.echo_spans)?;
    let redactions: BTreeMap<String, u64> = extraction
        .prepared
        .tripwire_hits
        .iter()
        .map(|(rule, &count)| ((*rule).to_owned(), u64::from(count)))
        .collect();
    let candidates = extraction
        .candidates
        .into_iter()
        .map(|candidate| IngestCandidate {
            signal_sha256: candidate.signal_sha256,
            narrative_summary: candidate.narrative_summary.as_str().to_owned(),
            own_details: candidate.own_details.map(|d| d.as_str().to_owned()),
        })
        .collect();
    let code_round = match (&request.workspace_diff_attachment, extraction.prepared.diff) {
        (Some(att), Some(prepared_diff)) => Some(CodeRoundInput {
            step_key: att.step_key.clone(),
            pre_tree_sha: att.pre_tree_sha.clone(),
            post_tree_sha: att.post_tree_sha.clone(),
            worktree_side: att.worktree_side.clone(),
            worktree_state_sha256: att.worktree_state_sha256.clone(),
            patch: prepared_diff.text,
            original_patch_sha256: prepared_diff.original_patch_sha256,
            redacted_patch_sha256: prepared_diff.redacted_patch_sha256,
            exact_replayable: prepared_diff.exact_replayable,
            gap_reasons: att.gap_reasons.clone(),
        }),
        (None, None) => None,
        _ => return Err(Error::Internal.into()),
    };

    Ok(IngestInput {
        bank_id: request.bank_id.clone(),
        bank_epoch_id: request.bank_epoch_id.clone(),
        ingest_id: request.ingest_id.clone(),
        run_id: request.run_id.clone(),
        scope_id: resolved_scope_id,
        role_tag: request.role_tag.clone(),
        payload_sha256: request.payload_sha256.clone(),
        actor_host: attribution.actor_host.clone(),
        actor_host_class: attribution.actor_host_class.clone(),
        echo_spans_json,
        echo_spans_truncated,
        redactions,
        gap_reasons: extraction.gap_reasons,
        candidates,
        code_round,
    })
}

pub(crate) async fn execute_ingest_trace(
    store: &Store,
    caller: &Context,
    attribution: &HostAttribution,
    request: ParsedIngestRequest,
    t0: Instant,
    config: IngestDeadlineConfig,
    #[cfg(test)] hooks: IngestDelayHooks,
) -> Result<IngestResponse, IngestError> {
    execute_ingest_trace_with(
        store,
        caller,
        attribution,
        request,
        t0,
        config,
        #[cfg(test)]
        hooks,
        |events, diff| extract_if_enabled(true, events, diff),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn execute_ingest_trace_with<F>(
    store: &Store,
    caller: &Context,
    attribution: &HostAttribution,
    request: ParsedIngestRequest,
    t0: Instant,
    config: IngestDeadlineConfig,
    #[cfg(test)] hooks: IngestDelayHooks,
    extractor: F,
) -> Result<IngestResponse, IngestError>
where
    F: FnOnce(&[TraceEvent], Option<DiffInput<'_>>) -> evo_core::Result<Extraction>
        + Send
        + 'static,
{
    let deadline = t0 + config.hard_deadline;

    // 1. Read-only preflight (zero write lock, zero writes).
    let preflight_budget = deadline.saturating_duration_since(Instant::now());
    if preflight_budget.is_zero() {
        return Err(IngestError::BudgetExceeded);
    }
    let preflight_request = IngestPreflightRequest {
        bank_id: request.bank_id.clone(),
        bank_epoch_id: request.bank_epoch_id.clone(),
        ingest_id: request.ingest_id.clone(),
        run_id: request.run_id.clone(),
        scope_id: request.scope_id.clone(),
        payload_sha256: request.payload_sha256.clone(),
        actor_host_class: attribution.actor_host_class.clone(),
    };
    let preflight = tokio::time::timeout(
        preflight_budget,
        store.preflight_memory_ingest(caller, &preflight_request),
    )
    .await
    .map_err(|_| IngestError::BudgetExceeded)?
    .map_err(IngestError::from)?;

    let resolved_scope_id = match preflight {
        IngestPreflight::Replayed(response) => return Ok(response),
        IngestPreflight::Proceed { resolved_scope_id } => resolved_scope_id,
    };

    // 2. Off-lock deterministic extraction under hard 500 ms timeout (plan2:D-38).
    // Production callers always pass `extract_if_enabled`, which enforces
    // `EXTRACTION_RULES_FINAL` and returns `extraction_disabled` with zero work
    // and zero writes before `Session::ingest_memory_trace` can be entered.
    let extract_budget = config
        .extract_timeout
        .min(deadline.saturating_duration_since(Instant::now()));
    if extract_budget.is_zero() {
        return Err(IngestError::BudgetExceeded);
    }
    let events_for_extract = request.trace_events.clone();
    let diff_for_extract = request
        .workspace_diff_attachment
        .as_ref()
        .map(|att| (att.diff.clone(), att.exact_replayable));
    let extract_handle = tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        if !hooks.extract_delay.is_zero() {
            std::thread::sleep(hooks.extract_delay);
        }
        let diff_input = diff_for_extract
            .as_ref()
            .map(|(diff, exact_replayable)| DiffInput {
                diff: diff.as_str(),
                exact_replayable: *exact_replayable,
            });
        extractor(&events_for_extract, diff_input)
    });
    let extraction = tokio::time::timeout(extract_budget, extract_handle)
        .await
        .map_err(|_| IngestError::BudgetExceeded)?
        .map_err(|_| Error::Internal)?
        .map_err(|err| match err {
            Error::Conflict(code) if code == "extraction_disabled" => {
                IngestError::Refused(MemoryRefusal {
                    code: "extraction_disabled",
                    details: None,
                })
            }
            other => IngestError::Store(other),
        })?;

    let ingest_input = build_ingest_input(&request, attribution, resolved_scope_id, extraction)?;

    #[cfg(test)]
    if !hooks.before_write_delay.is_zero() {
        tokio::time::sleep(hooks.before_write_delay).await;
    }

    // 3. Write phase budget = min(1,000 ms, D - t_write_start).
    // If remaining time <= 0 at write entry, return 503 with zero writes.
    let now = Instant::now();
    if now >= deadline {
        return Err(IngestError::BudgetExceeded);
    }
    let write_budget = config
        .write_timeout
        .min(deadline.saturating_duration_since(now));
    if write_budget.is_zero() {
        return Err(IngestError::BudgetExceeded);
    }

    #[cfg(test)]
    let response = {
        if !hooks.before_commit_return_delay.is_zero() {
            // Simulate a commit that reaches SQLite before the timeout fires
            // while the caller is still awaiting commit completion (plan2:D-38, plan2:A1-05).
            let store_cloned = store.clone();
            let caller_cloned = caller.clone();
            let delay = hooks.before_commit_return_delay;
            let commit_task = tokio::spawn(async move {
                let mut session = store_cloned.write_session().await?;
                let resp = session
                    .ingest_memory_trace(&caller_cloned, &ingest_input)
                    .await?;
                session.commit().await?;
                tokio::time::sleep(delay).await;
                Ok::<IngestResponse, MemoryError>(resp)
            });
            tokio::time::timeout(write_budget, commit_task)
                .await
                .map_err(|_| IngestError::BudgetExceeded)?
                .map_err(|_| Error::Internal)?
                .map_err(IngestError::from)?
        } else {
            tokio::time::timeout(write_budget, async {
                let mut session = store.write_session().await?;
                let resp = session.ingest_memory_trace(caller, &ingest_input).await?;
                if !hooks.before_commit_delay.is_zero() {
                    tokio::time::sleep(hooks.before_commit_delay).await;
                }
                session.commit().await?;
                Ok::<IngestResponse, MemoryError>(resp)
            })
            .await
            .map_err(|_| IngestError::BudgetExceeded)?
            .map_err(IngestError::from)?
        }
    };

    #[cfg(not(test))]
    let response = tokio::time::timeout(write_budget, async {
        let mut session = store.write_session().await?;
        let resp = session.ingest_memory_trace(caller, &ingest_input).await?;
        session.commit().await?;
        Ok::<IngestResponse, MemoryError>(resp)
    })
    .await
    .map_err(|_| IngestError::BudgetExceeded)?
    .map_err(IngestError::from)?;

    // 4. COMMIT has returned: never return 503 after this point (plan2:D-38).
    #[cfg(test)]
    if !hooks.after_commit_return_delay.is_zero() {
        tokio::time::sleep(hooks.after_commit_return_delay).await;
    }

    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::HostService;
    use evo_core::Role;
    use evo_storage::memory::banks::{
        ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind,
    };
    use evo_storage::memory::ids::session_scope_id;
    use evo_storage::memory::ingest::IngestStatus;
    use evo_storage::sqlx::{self, Connection, SqliteConnection};
    use serde_json::json;
    use std::path::{Path, PathBuf};

    struct TestEnv {
        _dir: tempfile::TempDir,
        db_path: PathBuf,
        service: HostService,
        host: Context,
        attribution: HostAttribution,
        bank_id: String,
        bank_epoch_id: String,
    }

    async fn setup() -> TestEnv {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("ingest-engine.sqlite3");
        let store = Store::open(&db_path).await.unwrap();
        let host = Context::new("ns_vec", "reference-host-gateway", Role::Host).unwrap();
        let admin = Context::new("ns_vec", "service-admin", Role::Admin).unwrap();
        let mut session = store.session().await.unwrap();
        let created = session
            .create_memory_bank(
                &admin,
                InstanceKind::PersistentDev,
                &CreateBankRequest {
                    request_key: "bank-create".into(),
                    repo_id: "repo-1".into(),
                    bank_label: "main".into(),
                    data_use: DataUse::Development,
                },
            )
            .await
            .unwrap();
        session
            .configure_memory_bank(
                &admin,
                &ConfigureBankRequest {
                    request_key: "bank-cfg".into(),
                    bank_id: created.bank_id.clone(),
                    allow_host_scope_promotion: None,
                    extraction_enabled: Some(true),
                },
            )
            .await
            .unwrap();
        session
            .put(
                &admin,
                "artifact",
                "run-with-session",
                "agent-a",
                &json!({
                    "id": "run-with-session",
                    "owner": "agent-a",
                    "host_class": "claude-code",
                    "ingress": "http",
                    "session_id": "00000000000000000000000000000000"
                }),
            )
            .await
            .unwrap();
        session
            .put(
                &admin,
                "artifact",
                "run-without-session",
                "agent-a",
                &json!({
                    "id": "run-without-session",
                    "owner": "agent-a",
                    "host_class": "claude-code",
                    "ingress": "http"
                }),
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
        let service = HostService::new(store, host.clone()).unwrap();
        TestEnv {
            _dir: dir,
            db_path,
            service,
            host,
            attribution: HostAttribution {
                actor_host: "claude-code-host".into(),
                actor_host_class: "claude-code".into(),
            },
            bank_id: created.bank_id,
            bank_epoch_id: created.bank_epoch_id,
        }
    }

    fn sample_payload(env: &TestEnv, ingest_id: &str, run_id: &str, scope_id: &str) -> Value {
        json!({
            "schema_version": "rsia.memory_ingest.v1",
            "bank_id": env.bank_id,
            "bank_epoch_id": env.bank_epoch_id,
            "ingest_id": ingest_id,
            "run_id": run_id,
            "scope_id": scope_id,
            "role_tag": "main",
            "trace_events": [
                {
                    "event_index": 0,
                    "kind": "tool_call",
                    "role": "assistant",
                    "tool_class": "exec",
                    "call_id": "call-1",
                    "command": "cargo test -p demo",
                    "path": null,
                    "outcome": null,
                    "exit_code": null,
                    "content": null
                },
                {
                    "event_index": 1,
                    "kind": "tool_result",
                    "role": null,
                    "tool_class": "exec",
                    "call_id": "call-1",
                    "command": null,
                    "path": null,
                    "outcome": "ok",
                    "exit_code": 0,
                    "content": "test result: ok. 4 passed; 0 failed"
                }
            ],
            "workspace_diff_attachment": null
        })
    }

    async fn count_rows(db_path: &Path, table: &str) -> i64 {
        let mut conn = SqliteConnection::connect(&format!("sqlite://{}", db_path.display()))
            .await
            .unwrap();
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM {table}")))
            .fetch_one(&mut conn)
            .await
            .unwrap()
    }

    #[test]
    fn production_d38_constants_match_spec() {
        assert_eq!(INGEST_HARD_DEADLINE, Duration::from_millis(1_200));
        assert_eq!(INGEST_EXTRACT_TIMEOUT, Duration::from_millis(500));
        assert_eq!(INGEST_WRITE_TIMEOUT, Duration::from_millis(1_000));
    }

    #[test]
    fn parser_enforces_closed_keys_required_nullables_rv69_and_d121_item6() {
        let mut valid = json!({
            "schema_version": "rsia.memory_ingest.v1",
            "bank_id": "bank_1",
            "bank_epoch_id": "bep_1",
            "ingest_id": "ing-1",
            "run_id": "run-1",
            "scope_id": "@session",
            "role_tag": "main",
            "trace_events": [
                {
                    "event_index": 0,
                    "kind": "message",
                    "role": "user",
                    "tool_class": null,
                    "call_id": null,
                    "command": "ignored-but-scanned",
                    "path": "src/lib.rs",
                    "outcome": "ok",
                    "exit_code": null,
                    "content": "hello"
                }
            ],
            "workspace_diff_attachment": null
        });
        // D-121 item 6: command/path/outcome in non-standard positions are accepted.
        let parsed = parse_ingest_request(&valid).unwrap();
        assert_eq!(parsed.trace_events.len(), 1);
        assert_eq!(
            parsed.payload_sha256,
            canonical_fingerprint(&valid).unwrap()
        );

        // Missing nullable key in trace_events -> InvalidPayload.
        let mut missing_event_key = valid.clone();
        missing_event_key["trace_events"][0]
            .as_object_mut()
            .unwrap()
            .remove("content");
        assert!(matches!(
            parse_ingest_request(&missing_event_key),
            Err(IngestError::InvalidPayload)
        ));

        // Missing nullable top-level workspace_diff_attachment -> InvalidPayload.
        let mut missing_att = valid.clone();
        missing_att
            .as_object_mut()
            .unwrap()
            .remove("workspace_diff_attachment");
        assert!(matches!(
            parse_ingest_request(&missing_att),
            Err(IngestError::InvalidPayload)
        ));

        // Reserved sess: prefix -> ReservedScopePrefix.
        let mut sess = valid.clone();
        sess["scope_id"] = json!("sess:00000000000000000000000000000000");
        assert!(matches!(
            parse_ingest_request(&sess),
            Err(IngestError::ReservedScopePrefix)
        ));

        // RV-69: file_change with non-edit tool_class -> InvalidInput.
        valid["trace_events"][0]["kind"] = json!("file_change");
        valid["trace_events"][0]["tool_class"] = json!("exec");
        assert!(matches!(
            parse_ingest_request(&valid),
            Err(IngestError::InvalidInput("tool_class"))
        ));
    }

    fn prepare_only_extractor(
        events: &[TraceEvent],
        diff: Option<DiffInput<'_>>,
    ) -> evo_core::Result<Extraction> {
        let prepared = crate::memory_extract::prepare::prepare(events, diff)?;
        let gap_reasons = prepared.gap_reasons.clone();
        Ok(Extraction {
            candidates: Vec::new(),
            gap_reasons,
            prepared,
        })
    }

    #[tokio::test]
    async fn production_execute_ingest_trace_refuses_when_master_killswitch_false_even_if_bank_enabled()
     {
        let env = setup().await;
        let payload = sample_payload(&env, "ing-killswitch", "run-with-session", "@session");
        let parsed = parse_ingest_request(&payload).unwrap();
        let err = execute_ingest_trace(
            env.service.store(),
            &env.host,
            &env.attribution,
            parsed,
            Instant::now(),
            IngestDeadlineConfig::PRODUCTION,
            IngestDelayHooks::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            IngestError::Refused(ref r) if r.code == "extraction_disabled" && r.details.is_none()
        ));
        assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 0);
        assert_eq!(count_rows(&env.db_path, "memory_records").await, 0);
        assert_eq!(count_rows(&env.db_path, "code_rounds").await, 0);
        assert_eq!(count_rows(&env.db_path, "memory_diff_events").await, 0);
        assert_eq!(count_rows(&env.db_path, "root_budget_calls").await, 0);
    }

    #[tokio::test]
    async fn session_scope_resolves_from_run_and_rejects_missing_session_id() {
        let env = setup().await;
        let missing_sid = sample_payload(&env, "ing-no-sid", "run-without-session", "@session");
        let parsed = parse_ingest_request(&missing_sid).unwrap();
        let err = execute_ingest_trace_with(
            env.service.store(),
            &env.host,
            &env.attribution,
            parsed,
            Instant::now(),
            IngestDeadlineConfig::PRODUCTION,
            IngestDelayHooks::default(),
            prepare_only_extractor,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, IngestError::Refused(ref r) if r.code == "session_scope_unavailable")
        );
        assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 0);
        assert_eq!(count_rows(&env.db_path, "memory_records").await, 0);

        let with_sid = sample_payload(&env, "ing-with-sid", "run-with-session", "@session");
        let parsed = parse_ingest_request(&with_sid).unwrap();
        let resp = execute_ingest_trace_with(
            env.service.store(),
            &env.host,
            &env.attribution,
            parsed,
            Instant::now(),
            IngestDeadlineConfig::PRODUCTION,
            IngestDelayHooks::default(),
            prepare_only_extractor,
        )
        .await
        .unwrap();
        assert_eq!(resp.status, IngestStatus::NoCandidates);
        let expected_scope =
            session_scope_id("ns_vec", "agent-a", "00000000000000000000000000000000").unwrap();
        assert_eq!(expected_scope, "sess:e3889dd150b1af1be523f48386a6aff5");
        let mut conn = SqliteConnection::connect(&format!("sqlite://{}", env.db_path.display()))
            .await
            .unwrap();
        let stored_scope: String = sqlx::query_scalar(
            "SELECT scope_id FROM memory_ingests WHERE ingest_id = 'ing-with-sid'",
        )
        .fetch_one(&mut conn)
        .await
        .unwrap();
        assert_eq!(stored_scope, expected_scope);
        assert_eq!(count_rows(&env.db_path, "root_budget_calls").await, 0);
    }

    #[tokio::test]
    async fn d38_deadline_budget_covers_all_five_timeout_and_replay_boundaries() {
        let env = setup().await;
        let short = IngestDeadlineConfig {
            hard_deadline: Duration::from_millis(240),
            extract_timeout: Duration::from_millis(40),
            write_timeout: Duration::from_millis(60),
        };

        // 1. Off-lock extraction exceeds extract_timeout (40 ms) while well below
        //    hard_deadline (240 ms) -> 503 extraction_budget_exceeded, zero writes.
        let p1 = parse_ingest_request(&sample_payload(
            &env,
            "ing-d38-extract",
            "run-with-session",
            "proj:demo",
        ))
        .unwrap();
        let err1 = execute_ingest_trace_with(
            env.service.store(),
            &env.host,
            &env.attribution,
            p1,
            Instant::now(),
            short,
            IngestDelayHooks {
                extract_delay: Duration::from_millis(90),
                ..Default::default()
            },
            prepare_only_extractor,
        )
        .await
        .unwrap_err();
        assert!(matches!(err1, IngestError::BudgetExceeded));
        assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 0);
        assert_eq!(count_rows(&env.db_path, "memory_records").await, 0);

        // 2. Remaining time <= 0 at write-phase entry -> 503 extraction_budget_exceeded, zero writes.
        let p2 = parse_ingest_request(&sample_payload(
            &env,
            "ing-d38-prewrite",
            "run-with-session",
            "proj:demo",
        ))
        .unwrap();
        let err2 = execute_ingest_trace_with(
            env.service.store(),
            &env.host,
            &env.attribution,
            p2,
            Instant::now(),
            short,
            IngestDelayHooks {
                before_write_delay: Duration::from_millis(280),
                ..Default::default()
            },
            prepare_only_extractor,
        )
        .await
        .unwrap_err();
        assert!(matches!(err2, IngestError::BudgetExceeded));
        assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 0);
        assert_eq!(count_rows(&env.db_path, "memory_records").await, 0);

        // 3. Timeout after write tx starts, before COMMIT -> 503, SQLite rolls back;
        //    replaying once executes cleanly -> 200 (replayed=false), zero duplicates.
        let raw3 = sample_payload(&env, "ing-d38-uncommitted", "run-with-session", "proj:demo");
        let err3 = execute_ingest_trace_with(
            env.service.store(),
            &env.host,
            &env.attribution,
            parse_ingest_request(&raw3).unwrap(),
            Instant::now(),
            short,
            IngestDelayHooks {
                before_commit_delay: Duration::from_millis(150),
                ..Default::default()
            },
            prepare_only_extractor,
        )
        .await
        .unwrap_err();
        assert!(matches!(err3, IngestError::BudgetExceeded));
        assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 0);
        assert_eq!(count_rows(&env.db_path, "memory_records").await, 0);

        let replay3 = execute_ingest_trace_with(
            env.service.store(),
            &env.host,
            &env.attribution,
            parse_ingest_request(&raw3).unwrap(),
            Instant::now(),
            IngestDeadlineConfig::PRODUCTION,
            IngestDelayHooks::default(),
            prepare_only_extractor,
        )
        .await
        .unwrap();
        assert_eq!(replay3.status, IngestStatus::NoCandidates);
        assert!(!replay3.replayed);
        assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 1);

        // 4. Timeout after COMMIT lands in SQLite but before COMMIT returns to waiter -> 503;
        //    replaying once checks epoch_mismatch first, then returns original 200 (replayed=true) with zero duplicates.
        let raw4 = sample_payload(
            &env,
            "ing-d38-committed",
            "run-with-session",
            "proj:committed",
        );
        let err4 = execute_ingest_trace_with(
            env.service.store(),
            &env.host,
            &env.attribution,
            parse_ingest_request(&raw4).unwrap(),
            Instant::now(),
            short,
            IngestDelayHooks {
                before_commit_return_delay: Duration::from_millis(150),
                ..Default::default()
            },
            prepare_only_extractor,
        )
        .await
        .unwrap_err();
        assert!(matches!(err4, IngestError::BudgetExceeded));
        // Let the detached commit task finish its sleep before replaying.
        tokio::time::sleep(Duration::from_millis(180)).await;
        assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 2);

        // Stale epoch on replay still returns 409 epoch_mismatch before idempotency.
        let mut stale4 = raw4.clone();
        stale4["bank_epoch_id"] = json!("bep_stale");
        let stale_err = execute_ingest_trace_with(
            env.service.store(),
            &env.host,
            &env.attribution,
            parse_ingest_request(&stale4).unwrap(),
            Instant::now(),
            IngestDeadlineConfig::PRODUCTION,
            IngestDelayHooks::default(),
            prepare_only_extractor,
        )
        .await
        .unwrap_err();
        assert!(matches!(stale_err, IngestError::Refused(ref r) if r.code == "epoch_mismatch"));

        let replay4 = execute_ingest_trace_with(
            env.service.store(),
            &env.host,
            &env.attribution,
            parse_ingest_request(&raw4).unwrap(),
            Instant::now(),
            IngestDeadlineConfig::PRODUCTION,
            IngestDelayHooks::default(),
            prepare_only_extractor,
        )
        .await
        .unwrap();
        assert_eq!(replay4.status, IngestStatus::NoCandidates);
        assert!(replay4.replayed);
        assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 2);

        // 5. Delay AFTER COMMIT returns (exceeding hard_deadline) STILL returns 200, never 503.
        let raw5 = sample_payload(&env, "ing-d38-postcommit", "run-with-session", "proj:other");
        let ok5 = execute_ingest_trace_with(
            env.service.store(),
            &env.host,
            &env.attribution,
            parse_ingest_request(&raw5).unwrap(),
            Instant::now(),
            short,
            IngestDelayHooks {
                after_commit_return_delay: Duration::from_millis(280),
                ..Default::default()
            },
            prepare_only_extractor,
        )
        .await
        .unwrap();
        assert_eq!(ok5.status, IngestStatus::NoCandidates);
        assert!(!ok5.replayed);
        assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 3);
        assert_eq!(count_rows(&env.db_path, "root_budget_calls").await, 0);
    }

    #[tokio::test]
    async fn echo_truncation_diff_redaction_and_write_lock_503_hold_in_pipeline() {
        let env = setup().await;

        // 1. Echo spans over 16,384 B truncate deterministically and diff secret is redacted.
        let inner = "\nrecalled memory fact\n";
        let digest = hash(inner.as_bytes());
        let wrapper = format!(
            "<rsia_memory_context watermark=\"rsia-derived:{digest}\">{inner}</rsia_memory_context>"
        );
        let mut big_content = String::new();
        for _ in 0..160 {
            big_content.push_str(&wrapper);
        }
        big_content.push_str("test result: ok. 5 passed; 0 failed");
        let secret_token = "ghp_1234567890abcdef1234567890abcdef1234";
        let raw_diff = format!(
            "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,2 +1,3 @@\n fn ok() {{}}\n+// token={secret_token}\n+fn added() {{}}\n"
        );
        let orig_patch_sha = hash(raw_diff.as_bytes());
        let req = json!({
            "schema_version": "rsia.memory_ingest.v1",
            "bank_id": env.bank_id,
            "bank_epoch_id": env.bank_epoch_id,
            "ingest_id": "ing-echo-diff",
            "run_id": "run-with-session",
            "scope_id": "proj:echo",
            "role_tag": "main",
            "trace_events": [
                {
                    "event_index": 0,
                    "kind": "tool_call",
                    "role": "assistant",
                    "tool_class": "exec",
                    "call_id": "c1",
                    "command": "cargo test -p demo",
                    "path": null,
                    "outcome": null,
                    "exit_code": null,
                    "content": null
                },
                {
                    "event_index": 1,
                    "kind": "tool_result",
                    "role": null,
                    "tool_class": "exec",
                    "call_id": "c1",
                    "command": null,
                    "path": null,
                    "outcome": "ok",
                    "exit_code": 0,
                    "content": big_content
                }
            ],
            "workspace_diff_attachment": {
                "step_key": "step-1",
                "turn": 0,
                "pre_tree_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "post_tree_sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "worktree_side": "none",
                "worktree_state_sha256": null,
                "diff": raw_diff,
                "patch_sha256": orig_patch_sha,
                "exact_replayable": true,
                "gap_reasons": []
            }
        });
        let resp = execute_ingest_trace_with(
            env.service.store(),
            &env.host,
            &env.attribution,
            parse_ingest_request(&req).unwrap(),
            Instant::now(),
            IngestDeadlineConfig::PRODUCTION,
            IngestDelayHooks::default(),
            prepare_only_extractor,
        )
        .await
        .unwrap();
        assert!(resp.echo_spans_truncated);
        assert!(resp.thread_id.is_some());
        assert_eq!(resp.round_seq, Some(1));
        assert!(resp.redactions.values().any(|&v| v >= 1));

        let mut conn = SqliteConnection::connect(&format!("sqlite://{}", env.db_path.display()))
            .await
            .unwrap();
        let (exact_replayable, orig_sha, red_sha, patch_blob): (
            i64,
            String,
            Option<String>,
            Vec<u8>,
        ) = sqlx::query_as(
            "SELECT exact_replayable, original_patch_sha256, redacted_patch_sha256, patch_blob FROM code_rounds LIMIT 1",
        )
        .fetch_one(&mut conn)
        .await
        .unwrap();
        assert_eq!(exact_replayable, 0);
        assert_eq!(orig_sha, orig_patch_sha);
        assert_eq!(red_sha.as_deref(), Some(hash(&patch_blob).as_str()));
        let patch_text = String::from_utf8(patch_blob).unwrap();
        assert!(!patch_text.contains(secret_token));
        assert!(patch_text.contains("[REDACTED:"));

        // 2. Real SQLite BEGIN IMMEDIATE write lock triggers 503 BudgetExceeded with zero writes,
        //    and replaying once lock releases commits cleanly.
        let lock_req = sample_payload(&env, "ing-write-lock", "run-with-session", "proj:lock");
        let mut blocker = SqliteConnection::connect(&format!("sqlite://{}", env.db_path.display()))
            .await
            .unwrap();
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut blocker)
            .await
            .unwrap();
        let lock_err = execute_ingest_trace_with(
            env.service.store(),
            &env.host,
            &env.attribution,
            parse_ingest_request(&lock_req).unwrap(),
            Instant::now(),
            IngestDeadlineConfig {
                hard_deadline: Duration::from_millis(300),
                extract_timeout: Duration::from_millis(100),
                write_timeout: Duration::from_millis(200),
            },
            IngestDelayHooks::default(),
            prepare_only_extractor,
        )
        .await
        .unwrap_err();
        assert!(matches!(lock_err, IngestError::BudgetExceeded));
        sqlx::query("ROLLBACK").execute(&mut blocker).await.unwrap();
        drop(blocker);
        assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 1);

        let after_unlock = execute_ingest_trace_with(
            env.service.store(),
            &env.host,
            &env.attribution,
            parse_ingest_request(&lock_req).unwrap(),
            Instant::now(),
            IngestDeadlineConfig::PRODUCTION,
            IngestDelayHooks::default(),
            prepare_only_extractor,
        )
        .await
        .unwrap();
        assert!(!after_unlock.replayed);
        assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 2);
        assert_eq!(count_rows(&env.db_path, "root_budget_calls").await, 0);
    }
}
