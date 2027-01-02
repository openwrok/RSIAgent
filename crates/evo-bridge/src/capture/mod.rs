//! Client-side capture conversion, path normalization, G-1 redaction and
//! truncation, exclusive locked buffering, batch planning, `--print-request`,
//! echo stripping, trusted trace submission, checkpoint handling, and `start`/
//! `flush`/`end` network orchestration for `rsia capture` (plan2:AM-11,
//! plan2:AM-24, plan2:AM-32, plan2:AM-42, plan2:AM-57, plan2:D-64, plan2:D-83,
//! plan2:D-97, plan2:D-115, plan2:D-120, plan2:D-121, plan2:ER-27, plan2:RV-58,
//! plan2:RV-67, plan2:RV-73, plan2:RV-76, plan2:RV-77, plan2:RV-80).

mod buffer;
mod convert;
mod echo;
mod lifecycle;
mod normalize;
mod tripwire;
mod trusted_trace;

pub use buffer::{
    BatchPlan, CapturePhase, EventAppendOutcome, FLUSH_THRESHOLD_BYTES, FLUSH_THRESHOLD_EVENTS,
    FlushDecision, LOCK_WAIT_TIMEOUT, MAX_EVENTS_PER_BATCH, MAX_INGEST_REQUEST_BYTES,
    PrintRequestOptions, PrintRequestOutput, STALE_STATE_AGE, StatePaths, append_buffer_events,
    attestation_digest, build_print_request, derive_ingest_id, derive_intent_id, derive_trace_id,
    ensure_state_dir, plan_batches, prepare_flush_batch, prune_stale_state_files,
    read_buffer_events, run_compact_phase, run_event_phase, should_flush_on_tool_result,
    validate_capture_scopes,
};
pub use convert::{
    BufferEvent, CaptureError, ConvertedHookPayload, EventKind, GenericEventKind,
    GenericHookEventV1, GenericToolPayload, HOOK_EVENT_SCHEMA, MAX_HOOK_INPUT_BYTES, Outcome,
    ToolClass, TraceEvent, antigravity_tool_class, claude_tool_class, codex_tool_class,
    convert_antigravity_hook, convert_claude_code_hook, convert_codex_hook,
    convert_generic_hook_event, convert_opencode_hook, convert_pi_hook_event, opencode_tool_class,
    parse_claude_first_line_exit_code, parse_generic_hook_event, pi_tool_class,
};
pub use echo::{
    contains_forbidden_echo_tag, nfkc_casefold, strip_echo_field, strip_echo_field_with_ranges,
};
pub use lifecycle::{
    CAPTURE_PHASE_TIMEOUT, CHECKPOINT_TIMEOUT, CaptureArgError, CaptureCliOptions,
    CaptureRunResult, CaptureRuntimeConfig, CaptureSessionState, HOOK_CAPTURE_STATE_SCHEMA,
    LEGACY_SESSION_IDLE_AGE, MAX_DIFF_BYTES, MAX_REJECTED_PENDING_FILES, MEMORY_PROMOTE_SCHEMA,
    MEMORY_PROMOTION_PAYLOAD_SCHEMA, PromoteRecordSelection, RETRY_503_BACKOFFS, RunIdSource,
    UNLINKED_BUFFER_MAX_AGE, cleanup_session_checkpoints, compute_promotion_payload_sha256,
    parse_capture_cli_args, prune_unlinked_buffers, quarantine_rejected_pending,
    resolve_session_run_id, run_capture, run_capture_cli,
};
pub use normalize::{
    DEFAULT_EVENT_CONTENT_MAX_BYTES, normalize_worktree_paths, redact_and_truncate_event,
    truncate_error_preserving_head_tail, truncate_utf8_bytes,
};
pub use tripwire::TripwireSet;
pub use trusted_trace::{
    CAPTURE_PARENT_FAMILY, CAPTURE_SOURCE_HEADER_SCHEMA, HOOK_TRACE_QUOTA_SCHEMA,
    TRACE_QUOTA_LOCK_TIMEOUT, TRUSTED_TRACE_BODY_MAX_BYTES, TRUSTED_TRACE_DAILY_LIMIT,
    TRUSTED_TRACE_REQUEST_MAX_BYTES, TRUSTED_TRACE_SCHEMA, TraceOutcome, TraceQuotaOutcome,
    TraceQuotaState, TrustedTraceBuild, TrustedTraceBuildError, assemble_trusted_trace_from_lines,
    build_trusted_trace_submission, build_trusted_trace_submission_with_stats,
    classify_trace_outcome, format_source_header, select_tail_event_lines,
    strip_and_redact_trace_event, try_consume_trace_quota, utc_today_string,
};
