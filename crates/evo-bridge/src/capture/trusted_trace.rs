//! Trusted trace assembly (`StoredTraceAuthority` for `POST /v1/host/trace`)
//! and per-tool daily UTC quota tracking (plan2:AM-32, plan2:AM-57, plan2:D-97,
//! plan2:D-115, plan2:D-120, plan2:D-121, plan2:RV-57, plan2:RV-58,
//! plan2:RV-75, plan2:RV-80).

use crate::capture::buffer::{atomic_write_0600, derive_trace_id};
use crate::capture::convert::{CaptureError, EventKind, Outcome, ToolClass, TraceEvent};
use crate::capture::echo::{contains_forbidden_echo_tag, strip_echo_field_with_ranges};
use crate::capture::tripwire::TripwireSet;
use crate::mcp_config::Tool;
use crate::scope;
use evo_core::identifier;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Optimization source envelope schema version (plan2:D-97).
pub const TRUSTED_TRACE_SCHEMA: &str = "rsia.optimization.source.v1";

/// Source header first-line schema identifier (plan2:D-120).
pub const CAPTURE_SOURCE_HEADER_SCHEMA: &str = "rsia.capture_source_header.v1";

/// Daily quota state file schema identifier (plan2:RV-58).
pub const HOOK_TRACE_QUOTA_SCHEMA: &str = "rsia.hook_trace_quota.v1";

/// Fixed `parent_family` for session capture trusted traces (plan2:D-120).
pub const CAPTURE_PARENT_FAMILY: &str = "rsia-capture-sessions";

/// Initial maximum UTF-8 byte length of `record.body` (header + event lines).
pub const TRUSTED_TRACE_BODY_MAX_BYTES: usize = 12_000;

/// Maximum serialized HTTP request body size for `POST /v1/host/trace` (60 KiB).
pub const TRUSTED_TRACE_REQUEST_MAX_BYTES: usize = 61_440;

/// Maximum trusted traces submitted per tool state directory per UTC day.
pub const TRUSTED_TRACE_DAILY_LIMIT: u64 = 2;

/// Exclusive lock timeout for `trace-quota.lock` (1 second).
pub const TRACE_QUOTA_LOCK_TIMEOUT: Duration = Duration::from_secs(1);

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

/// Weak session outcome derived from batch `exec` `tool_result` events
/// (plan2:D-120).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceOutcome {
    Success,
    TaskFailure,
    Incomplete,
}

impl TraceOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::TaskFailure => "task_failure",
            Self::Incomplete => "incomplete",
        }
    }

    /// Only `success` batches are submitted as trusted traces (plan2:D-120).
    #[must_use]
    pub const fn is_submittable(self) -> bool {
        matches!(self, Self::Success)
    }
}

/// Classifies a batch's weak `trace.outcome` by inspecting the last
/// `tool_class == exec` `tool_result` event (plan2:D-120).
#[must_use]
pub fn classify_trace_outcome(events: &[TraceEvent]) -> TraceOutcome {
    for ev in events.iter().rev() {
        if ev.kind == EventKind::ToolResult && ev.tool_class == Some(ToolClass::Exec) {
            return match ev.outcome {
                Some(Outcome::Ok) => TraceOutcome::Success,
                Some(Outcome::Error) => TraceOutcome::TaskFailure,
                None => TraceOutcome::Incomplete,
            };
        }
    }
    TraceOutcome::Incomplete
}

/// Six-key canonical JCS header line (`rsia.capture_source_header.v1`)
/// prepended to `record.body` (plan2:D-120).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct CaptureSourceHeader<'a> {
    batch: u64,
    project_scope: &'a str,
    run_id: &'a str,
    schema: &'static str,
    session_id: &'a str,
    tool: &'a str,
}

/// Formats and validates the six-key JCS `rsia.capture_source_header.v1` line
/// terminated with a single LF (`\n`) (plan2:D-120).
///
/// # Errors
///
/// Returns [`CaptureError::InvalidArgument`] if any field violates the header
/// schema constraints.
pub fn format_source_header(
    session_id: &str,
    batch: u64,
    project_scope: &str,
    run_id: &str,
    tool: Tool,
) -> Result<String, CaptureError> {
    if batch < 1 {
        return Err(CaptureError::InvalidArgument("invalid_batch"));
    }
    if session_id.len() != 32
        || !session_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(CaptureError::InvalidArgument("invalid_session_id"));
    }
    scope::validate_user_scope_id(project_scope)
        .map_err(|_| CaptureError::InvalidArgument("invalid_scope"))?;
    if run_id.contains('\n') || identifier(run_id).is_err() {
        return Err(CaptureError::InvalidArgument("invalid_run_id"));
    }

    let header = CaptureSourceHeader {
        batch,
        project_scope,
        run_id,
        schema: CAPTURE_SOURCE_HEADER_SCHEMA,
        session_id,
        tool: tool.as_str(),
    };
    let mut line =
        serde_json::to_string(&header).expect("serializing CaptureSourceHeader is infallible");
    line.push('\n');
    Ok(line)
}

/// Applies whole-event PEM private-key pre-detection across all five event
/// string fields, client-side four-step echo stripping to `content`, `command`,
/// and `path`, followed by per-field tripwire redaction (including nested
/// containers and `\uXXXX`/`\xXX`-escaped key names) on retained bytes and on
/// `call_id` and `role` (plan2:AM-11, plan2:AM-32, plan2:D-120).
///
/// Redaction is bounded per field: aside from cross-field PEM private-key
/// blocks and standalone self-identifying token prefixes, a bare secret value
/// appearing alone in another field without a key name is not recognized across
/// field boundaries.
#[must_use]
pub fn strip_and_redact_trace_event(event: &TraceEvent, tripwire: &TripwireSet) -> TraceEvent {
    let cross_pem = tripwire.cross_field_private_key_hits(&[
        event.call_id.as_deref(),
        event.command.as_deref(),
        event.path.as_deref(),
        event.role.as_deref(),
        event.content.as_deref(),
    ]);
    let clean = |opt: &Option<String>, extra: &[evo_core::tripwire::Hit]| -> Option<String> {
        opt.as_ref().map(|s| {
            let (stripped, removed) = strip_echo_field_with_ranges(s);
            tripwire.redact_stripped_with_extra(s, &stripped, &removed, extra)
        })
    };
    TraceEvent {
        call_id: event
            .call_id
            .as_ref()
            .map(|s| tripwire.redact_with_extra(s, &cross_pem[0])),
        command: clean(&event.command, &cross_pem[1]),
        content: clean(&event.content, &cross_pem[4]),
        event_index: event.event_index,
        exit_code: event.exit_code,
        kind: event.kind,
        outcome: event.outcome,
        path: clean(&event.path, &cross_pem[2]),
        role: event
            .role
            .as_ref()
            .map(|s| tripwire.redact_with_extra(s, &cross_pem[3])),
        tool_class: event.tool_class,
    }
}

fn is_valid_single_json_event_line(line: &str) -> bool {
    let Some(body) = line.strip_suffix('\n') else {
        return false;
    };
    if body.is_empty() || body.contains(['\n', '\r']) {
        return false;
    }
    serde_json::from_str::<TraceEvent>(body).is_ok_and(|ev| ev.to_event_line_utf8() == line)
}

/// Scans a flat JSON object (`TraceEvent` serialized by `serde_json::to_string`)
/// and returns the inner byte ranges (`open_quote + 1 .. close_quote`) of all
/// JSON string field values, excluding object keys and outer delimiter quotes.
fn json_object_string_value_inner_ranges(body: &str) -> Option<Vec<std::ops::Range<usize>>> {
    let bytes = body.as_bytes();
    let len = bytes.len();
    if len < 2 || bytes[0] != b'{' || bytes[len - 1] != b'}' {
        return None;
    }
    let mut i = 1usize;
    let mut ranges = Vec::new();
    while i < len - 1 {
        // Expect a JSON string key.
        if bytes[i] != b'"' {
            return None;
        }
        i += 1;
        while i < len - 1 {
            if bytes[i] == b'\\' {
                i = i.checked_add(2)?;
            } else if bytes[i] == b'"' {
                i += 1;
                break;
            } else {
                i += 1;
            }
        }
        if i >= len - 1 || bytes[i] != b':' {
            return None;
        }
        i += 1;
        if i >= len - 1 {
            return None;
        }
        if bytes[i] == b'"' {
            let inner_start = i + 1;
            i = inner_start;
            let mut closed = false;
            while i < len - 1 {
                if bytes[i] == b'\\' {
                    i = i.checked_add(2)?;
                } else if bytes[i] == b'"' {
                    ranges.push(inner_start..i);
                    i += 1;
                    closed = true;
                    break;
                } else {
                    i += 1;
                }
            }
            if !closed {
                return None;
            }
        } else {
            // Non-string flat scalar value (`null` or integer).
            while i < len - 1 && bytes[i] != b',' {
                if matches!(bytes[i], b'"' | b'{' | b'}' | b'[' | b']') {
                    return None;
                }
                i += 1;
            }
        }
        if i < len - 1 {
            if bytes[i] != b',' {
                return None;
            }
            i += 1;
        }
    }
    Some(ranges)
}

/// Applies the post-JSON-escaping tripwire safety pass strictly inside each
/// serialized JSON string field value so rules can never match across JSON
/// field boundaries (plan2:AM-11, plan2:D-97, plan2:D-120). Because this pass
/// is field-scoped, bare values in one field without a key name are never
/// matched against key text in a separate field.
fn redact_serialized_event_field_values(line: &str, tripwire: &TripwireSet) -> Option<String> {
    let body = line.strip_suffix('\n')?;
    let ranges = json_object_string_value_inner_ranges(body)?;
    let mut out = String::with_capacity(line.len());
    let mut cursor = 0usize;
    for range in ranges {
        out.push_str(&body[cursor..range.start]);
        let inner = &body[range.clone()];
        let redacted = tripwire.redact(inner);
        out.push_str(&redacted);
        cursor = range.end;
    }
    out.push_str(&body[cursor..]);
    out.push('\n');
    Some(out)
}

/// Selects whole event lines from the tail without re-adding shorter earlier
/// lines once adding a line would exceed `body_max_bytes` (plan2:D-115,
/// plan2:D-120).
///
/// Returns `(kept_lines, dropped_count)`.
#[must_use]
pub fn select_tail_event_lines(
    header_len: usize,
    event_lines: &[String],
    body_max_bytes: usize,
) -> (Vec<String>, usize) {
    if header_len >= body_max_bytes || event_lines.is_empty() {
        return (Vec::new(), event_lines.len());
    }
    let mut total = header_len;
    let mut keep_from = event_lines.len();
    for (idx, line) in event_lines.iter().enumerate().rev() {
        if total.saturating_add(line.len()) <= body_max_bytes {
            total += line.len();
            keep_from = idx;
        } else {
            // Stop immediately: do NOT skip over a large line to re-add shorter head lines.
            break;
        }
    }
    (event_lines[keep_from..].to_vec(), keep_from)
}

/// Assembled `StoredTraceAuthority` payload ready to POST to `/v1/host/trace`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedTraceBuild {
    pub record_id: String,
    pub body_bytes: Vec<u8>,
    pub source_digest: String,
    pub excerpt_start: usize,
    pub excerpt_end: usize,
    pub dropped_event_lines: usize,
    pub payload_json: String,
    pub payload_value: Value,
}

/// Error returned when a trusted trace cannot be assembled due to a header
/// tripwire hit or invalid metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustedTraceBuildError {
    HeaderTripwireHit,
    InvalidMetadata(&'static str),
}

/// Assembles a `StoredTraceAuthority` payload following the normative
/// processing order:
/// 1. `echo_strip` (per event `content`/`command`/`path`),
/// 2. `redact` (via `tripwire`; header hit rejects submission),
/// 3. `keep_tail_whole_lines` (`<= 12,000 B`),
/// 4. `drop_head_whole_lines_if_request_over` (`<= 61,440 B`),
/// 5. `skip_if_no_event_line`.
///
/// Returns `Ok(None)` when the batch outcome is not `success` or no event lines
/// survive truncation.
///
/// # Errors
///
/// Returns [`TrustedTraceBuildError::HeaderTripwireHit`] if the header line
/// matches any tripwire rule (caller must emit `trace_submit_failed` and not
/// submit).
pub fn build_trusted_trace_submission(
    session_id: &str,
    batch: u64,
    project_scope: &str,
    run_id: &str,
    tool: Tool,
    events: &[TraceEvent],
    tripwire: &TripwireSet,
) -> Result<Option<TrustedTraceBuild>, TrustedTraceBuildError> {
    build_trusted_trace_submission_with_stats(
        session_id,
        batch,
        project_scope,
        run_id,
        tool,
        events,
        tripwire,
    )
    .map(|(built, _)| built)
}

/// Same as [`build_trusted_trace_submission`], additionally returning the total
/// `dropped_event_lines` count (including when all event lines in a submittable
/// batch are dropped and `None` is returned) so callers can emit a count-only
/// diagnostic on stderr (plan2:D-97, plan2:D-120).
///
/// # Errors
///
/// Returns [`TrustedTraceBuildError::HeaderTripwireHit`] if the header line
/// matches any tripwire rule, or [`TrustedTraceBuildError::InvalidMetadata`] if
/// header fields are malformed.
pub fn build_trusted_trace_submission_with_stats(
    session_id: &str,
    batch: u64,
    project_scope: &str,
    run_id: &str,
    tool: Tool,
    events: &[TraceEvent],
    tripwire: &TripwireSet,
) -> Result<(Option<TrustedTraceBuild>, usize), TrustedTraceBuildError> {
    if !classify_trace_outcome(events).is_submittable() {
        return Ok((None, 0));
    }

    let header_line = format_source_header(session_id, batch, project_scope, run_id, tool)
        .map_err(|_| TrustedTraceBuildError::InvalidMetadata("invalid_header"))?;
    if tripwire.redact(&header_line) != header_line {
        return Err(TrustedTraceBuildError::HeaderTripwireHit);
    }

    let mut processed_lines = Vec::with_capacity(events.len());
    let mut pre_dropped_lines = 0usize;
    for ev in events {
        let cleaned = strip_and_redact_trace_event(ev, tripwire);
        let line = cleaned.to_event_line_utf8();
        // Safety pass scoped strictly to each JSON string field value so JSON
        // escaping cannot expose a secret while cross-field punctuation cannot
        // swallow neighboring JSON fields. If redaction corrupts single-line
        // JSONL framing (e.g., splitting a backslash escape), drop the line
        // fail-closed and count it.
        let Some(redacted_line) = redact_serialized_event_field_values(&line, tripwire) else {
            pre_dropped_lines += 1;
            continue;
        };
        if is_valid_single_json_event_line(&redacted_line) {
            processed_lines.push(redacted_line);
        } else {
            pre_dropped_lines += 1;
        }
    }

    if processed_lines.is_empty() {
        return Ok((None, pre_dropped_lines));
    }

    let mut built = assemble_trusted_trace_from_lines(
        session_id,
        batch,
        &header_line,
        &processed_lines,
        TRUSTED_TRACE_BODY_MAX_BYTES,
        TRUSTED_TRACE_REQUEST_MAX_BYTES,
    )?;
    if let Some(build) = &mut built {
        build.dropped_event_lines += pre_dropped_lines;
        let dropped = build.dropped_event_lines;
        Ok((built, dropped))
    } else {
        Ok((None, events.len()))
    }
}

/// Lower-level assembler taking a preformatted header line and pre-cleaned
/// event lines (used both by [`build_trusted_trace_submission`] and truncation
/// vector tests).
///
/// # Errors
///
/// Returns [`TrustedTraceBuildError::InvalidMetadata`] if `header_line` is
/// empty or lacks a trailing newline.
pub fn assemble_trusted_trace_from_lines(
    session_id: &str,
    batch: u64,
    header_line: &str,
    event_lines: &[String],
    body_max_bytes: usize,
    request_max_bytes: usize,
) -> Result<Option<TrustedTraceBuild>, TrustedTraceBuildError> {
    if header_line.is_empty() || !header_line.ends_with('\n') {
        return Err(TrustedTraceBuildError::InvalidMetadata("invalid_header"));
    }

    let (mut kept, mut dropped) =
        select_tail_event_lines(header_line.len(), event_lines, body_max_bytes);
    if kept.is_empty() {
        return Ok(None);
    }

    let record_id = derive_trace_id(session_id, batch);

    loop {
        if kept.is_empty() {
            return Ok(None);
        }
        let excerpt: String = kept.iter().map(String::as_str).collect();
        if excerpt.trim().is_empty()
            || excerpt.contains('\0')
            || contains_forbidden_echo_tag(&excerpt)
        {
            return Ok(None);
        }

        let mut body_bytes = Vec::with_capacity(header_line.len() + excerpt.len());
        body_bytes.extend_from_slice(header_line.as_bytes());
        body_bytes.extend_from_slice(excerpt.as_bytes());
        let source_digest = sha256_hex(&body_bytes);
        let excerpt_start = header_line.len();
        let excerpt_end = body_bytes.len();

        // Never include `diagnosis` (plan2:AM-57).
        let payload_value = json!({
            "schema_version": TRUSTED_TRACE_SCHEMA,
            "record": {
                "id": record_id,
                "body": body_bytes,
                "parent_family": CAPTURE_PARENT_FAMILY,
                "task_origin": "trusted_run",
                "execution_attestation": "trusted_host",
                "purpose": "development",
            },
            "trace": {
                "run_id": record_id,
                "parent_family": CAPTURE_PARENT_FAMILY,
                "source_digest": source_digest,
                "purpose": "development",
                "outcome": "success",
                "excerpt": excerpt,
                "seed": 0,
            },
            "excerpt_start": excerpt_start,
            "excerpt_end": excerpt_end,
        });
        let payload_json = serde_json::to_string(&payload_value)
            .expect("serializing StoredTraceAuthority is infallible");

        if payload_json.len() <= request_max_bytes {
            return Ok(Some(TrustedTraceBuild {
                record_id,
                body_bytes,
                source_digest,
                excerpt_start,
                excerpt_end,
                dropped_event_lines: dropped,
                payload_json,
                payload_value,
            }));
        }

        // Step 4: drop earliest event line (never drop header line) until within 61,440 B.
        kept.remove(0);
        dropped += 1;
    }
}

/// Persisted daily UTC trace submission quota file (`rsia.hook_trace_quota.v1`)
/// at `<state-dir>/<tool>/trace-quota.json` (plan2:RV-58).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceQuotaState {
    pub schema: String,
    pub utc_date: String,
    pub count: u64,
}

/// Result of attempting to consume one slot from the daily UTC trace quota.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceQuotaOutcome {
    Allowed { count: u64 },
    QuotaSkipped,
}

/// Formats the current UTC date as `YYYY-MM-DD` using Howard Hinnant's civil
/// date algorithm (no external datetime crate required).
#[must_use]
pub fn utc_today_string() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    format_utc_date_from_unix_secs(secs)
}

/// Converts Unix epoch seconds to `YYYY-MM-DD` UTC.
#[must_use]
pub fn format_utc_date_from_unix_secs(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}")
}

/// Acquires `<tool_dir>/trace-quota.lock` (bounded by `lock_timeout`), checks
/// `<tool_dir>/trace-quota.json` for `today_utc`, and atomically increments the
/// counter BEFORE sending if `count < 2` (plan2:RV-58).
///
/// If the lock cannot be acquired or `count >= 2`, returns
/// [`TraceQuotaOutcome::QuotaSkipped`] without modifying the counter.
#[must_use]
pub fn try_consume_trace_quota(
    tool_dir: &Path,
    today_utc: &str,
    lock_timeout: Duration,
) -> TraceQuotaOutcome {
    let lock_path = tool_dir.join("trace-quota.lock");
    if let Ok(meta) = fs::symlink_metadata(&lock_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return TraceQuotaOutcome::QuotaSkipped;
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(OPEN_NOFOLLOW_CLOEXEC);
    let Ok(lock_file) = opts.open(&lock_path) else {
        return TraceQuotaOutcome::QuotaSkipped;
    };

    let deadline = Instant::now() + lock_timeout;
    loop {
        match lock_file.try_lock() {
            Ok(()) => break,
            Err(fs::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return TraceQuotaOutcome::QuotaSkipped;
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                thread::sleep(Duration::from_millis(10).min(rem));
            }
            Err(fs::TryLockError::Error(_)) => return TraceQuotaOutcome::QuotaSkipped,
        }
    }

    let quota_path = tool_dir.join("trace-quota.json");
    if let Ok(meta) = fs::symlink_metadata(&quota_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return TraceQuotaOutcome::QuotaSkipped;
    }

    let current = fs::read_to_string(&quota_path)
        .ok()
        .and_then(|s| serde_json::from_str::<TraceQuotaState>(&s).ok())
        .filter(|q| q.schema == HOOK_TRACE_QUOTA_SCHEMA && q.utc_date == today_utc)
        .map_or(0, |q| q.count);

    if current >= TRUSTED_TRACE_DAILY_LIMIT {
        return TraceQuotaOutcome::QuotaSkipped;
    }

    let next = current + 1;
    let updated = TraceQuotaState {
        schema: HOOK_TRACE_QUOTA_SCHEMA.to_owned(),
        utc_date: today_utc.to_owned(),
        count: next,
    };
    let bytes = serde_json::to_vec(&updated).expect("serializing TraceQuotaState is infallible");
    if atomic_write_0600(&quota_path, &bytes).is_err() {
        return TraceQuotaOutcome::QuotaSkipped;
    }
    TraceQuotaOutcome::Allowed { count: next }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}
