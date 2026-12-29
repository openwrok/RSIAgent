//! Client-side capture conversion, path normalization, G-1 redaction and
//! truncation, exclusive locked buffering, batch planning, and
//! `--print-request` rendering for `rsia capture` (plan2:AM-24, plan2:AM-32,
//! plan2:AM-42, plan2:D-97, plan2:D-115, plan2:D-120, plan2:RV-73,
//! plan2:RV-77, plan2:RV-80).

mod buffer;
mod convert;
mod normalize;
mod tripwire;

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
    ToolClass, TraceEvent, claude_tool_class, convert_claude_code_hook, convert_generic_hook_event,
    parse_claude_first_line_exit_code, parse_generic_hook_event,
};
pub use normalize::{
    DEFAULT_EVENT_CONTENT_MAX_BYTES, normalize_worktree_paths, redact_and_truncate_event,
    truncate_error_preserving_head_tail, truncate_utf8_bytes,
};
pub use tripwire::{DEFAULT_TRIPWIRE_PATH, TripwireError, TripwireRule, TripwireSet};
