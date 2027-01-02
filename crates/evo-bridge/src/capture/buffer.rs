//! Exclusive locked capture buffering, state-directory validation, ID
//! derivation, batch planning, stale file pruning, and `--print-request`
//! rendering (plan2:AM-24, plan2:D-97, plan2:D-115, plan2:RV-73, plan2:RV-76,
//! plan2:RV-80).

use crate::capture::convert::{
    BufferEvent, CaptureError, Outcome, TraceEvent, convert_antigravity_hook,
    convert_claude_code_hook, convert_codex_hook, convert_generic_hook_event,
    convert_opencode_hook, convert_pi_hook_event,
};
use crate::capture::normalize::{
    DEFAULT_EVENT_CONTENT_MAX_BYTES, redact_and_truncate_event, truncate_utf8_bytes,
};
use crate::capture::tripwire::TripwireSet;
use crate::mcp_config::Tool;
use crate::scope::{self, ScopeId, SessionId};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
#[cfg(all(unix, not(target_os = "linux")))]
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

/// Schema name for `ingest_trace` request payloads (plan2:AM-11, plan2:D-64).
pub const MEMORY_INGEST_SCHEMA: &str = "rsia.memory_ingest.v1";

/// Schema preimage names for deterministic capture IDs (plan2:RV-80, plan2:D-97).
const CAPTURE_INGEST_ID_SCHEMA: &str = "rsia.capture_ingest_id.v1";
const CAPTURE_INTENT_ID_SCHEMA: &str = "rsia.capture_intent_id.v1";
const CAPTURE_TRACE_ID_SCHEMA: &str = "rsia.capture_trace_id.v1";

/// Flush event-count threshold (1,500 buffered events) (plan2:RV-80, plan2:D-115).
pub const FLUSH_THRESHOLD_EVENTS: usize = 1_500;
/// Flush byte-size threshold (1 MiB buffered JSONL) (plan2:RV-80, plan2:D-115).
pub const FLUSH_THRESHOLD_BYTES: usize = 1024 * 1024;
/// Maximum events per `ingest_trace` batch (plan2:RV-80).
pub const MAX_EVENTS_PER_BATCH: usize = 2_000;
/// Maximum serialized `ingest_trace` request body size (2 MiB) (plan2:D-115, plan2:N-09).
pub const MAX_INGEST_REQUEST_BYTES: usize = 2 * 1024 * 1024;
/// Default exclusive lock wait timeout (1 second) (plan2:RV-80).
pub const LOCK_WAIT_TIMEOUT: Duration = Duration::from_secs(1);
/// Default retention age for session state files (30 days) (plan2:RV-80).
pub const STALE_STATE_AGE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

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

/// Lifecycle phase of `rsia capture` (plan2:RV-77, plan2:D-115).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapturePhase {
    Start,
    Event,
    Compact,
    Flush,
    End,
}

impl CapturePhase {
    /// Parses `--phase` string.
    ///
    /// # Errors
    ///
    /// Returns [`CaptureError::InvalidArgument`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, CaptureError> {
        match raw {
            "start" => Ok(Self::Start),
            "event" => Ok(Self::Event),
            "compact" => Ok(Self::Compact),
            "flush" => Ok(Self::Flush),
            "end" => Ok(Self::End),
            _ => Err(CaptureError::InvalidArgument("invalid_phase")),
        }
    }
}

/// Canonical per-tool, per-session file paths inside `<state-dir>/<tool>/`
/// (plan2:RV-73, plan2:RV-76, plan2:RV-80).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatePaths {
    pub tool_dir: PathBuf,
    pub session_id: SessionId,
    pub recall_all: PathBuf,
    pub recall_memory: PathBuf,
    pub recall_skills: PathBuf,
    pub recall_notices: PathBuf,
    pub compact: PathBuf,
    pub events: PathBuf,
    pub lock: PathBuf,
}

impl StatePaths {
    /// Computes canonical paths for `(state_dir, tool, session_id)` matching
    /// `state-filenames.json`.
    #[must_use]
    pub fn new(state_dir: &Path, tool: Tool, session_id: &SessionId) -> Self {
        let tool_dir = state_dir.join(tool.as_str());
        let sid = session_id.as_str();
        Self {
            recall_all: tool_dir.join(format!("{sid}.recall.json")),
            recall_memory: tool_dir.join(format!("{sid}.memory.json")),
            recall_skills: tool_dir.join(format!("{sid}.skills.json")),
            recall_notices: tool_dir.join(format!("{sid}.notices.json")),
            compact: tool_dir.join(format!("{sid}.compact.json")),
            events: tool_dir.join(format!("{sid}.events.jsonl")),
            lock: tool_dir.join(format!("{sid}.lock")),
            tool_dir,
            session_id: session_id.clone(),
        }
    }

    /// Returns `<state-dir>/<tool>/<session_id>.<batch>.pending.json`.
    #[must_use]
    pub fn pending(&self, batch: u64) -> PathBuf {
        self.tool_dir
            .join(format!("{}.{batch}.pending.json", self.session_id.as_str()))
    }

    /// Returns `<state-dir>/<tool>/<session_id>.capture.json`.
    #[must_use]
    pub fn capture_state(&self) -> PathBuf {
        self.tool_dir
            .join(format!("{}.capture.json", self.session_id.as_str()))
    }

    /// Returns isolated per-session `RSIA_CHECKPOINT_STATE_DIR`
    /// `<state-dir>/<tool>/<session_id>.ckpt`.
    #[must_use]
    pub fn checkpoint_state_dir(&self) -> PathBuf {
        self.tool_dir
            .join(format!("{}.ckpt", self.session_id.as_str()))
    }
}

#[derive(Serialize)]
struct CaptureIdPreimage<'a> {
    batch: u64,
    schema: &'static str,
    session_id: &'a str,
}

fn derive_prefixed_id(prefix: &str, schema: &'static str, session_id: &str, batch: u64) -> String {
    let preimage = CaptureIdPreimage {
        batch,
        schema,
        session_id,
    };
    let jcs = serde_json::to_vec(&preimage)
        .expect("serializing capture ID preimage to JCS is infallible");
    let digest = sha256_hex(&jcs);
    format!("{prefix}{}", &digest[..32])
}

/// Derives deterministic `ingest_id` (`ing-<32 hex>`) (plan2:RV-80).
#[must_use]
pub fn derive_ingest_id(session_id: &str, batch: u64) -> String {
    derive_prefixed_id("ing-", CAPTURE_INGEST_ID_SCHEMA, session_id, batch)
}

/// Derives deterministic `intent_id` (`prm-<32 hex>`) (plan2:RV-80).
#[must_use]
pub fn derive_intent_id(session_id: &str, batch: u64) -> String {
    derive_prefixed_id("prm-", CAPTURE_INTENT_ID_SCHEMA, session_id, batch)
}

/// Derives deterministic trusted-trace `record.id` (`strace-<32 hex>`) (plan2:D-97).
#[must_use]
pub fn derive_trace_id(session_id: &str, batch: u64) -> String {
    derive_prefixed_id("strace-", CAPTURE_TRACE_ID_SCHEMA, session_id, batch)
}

/// Computes `acceptance_attestation_digest = hex(SHA-256(body_bytes))` (plan2:RV-80).
#[must_use]
pub fn attestation_digest(body_bytes: &[u8]) -> String {
    sha256_hex(body_bytes)
}

/// Batching plan for buffered events at capture end (plan2:RV-80).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchPlan {
    pub batch_sizes: Vec<usize>,
    /// 1-indexed batch number that receives the workspace diff attachment
    /// (always the last batch when non-empty).
    pub diff_on_batch: Option<usize>,
}

/// Splits `buffered_events` into consecutive batches of at most 2,000 events,
/// attaching any workspace diff only to the final batch (plan2:RV-80).
#[must_use]
pub fn plan_batches(buffered_events: usize) -> BatchPlan {
    if buffered_events == 0 {
        return BatchPlan {
            batch_sizes: Vec::new(),
            diff_on_batch: None,
        };
    }
    let mut batch_sizes = Vec::new();
    let mut remaining = buffered_events;
    while remaining > 0 {
        let take = remaining.min(MAX_EVENTS_PER_BATCH);
        batch_sizes.push(take);
        remaining -= take;
    }
    let diff_on_batch = Some(batch_sizes.len());
    BatchPlan {
        batch_sizes,
        diff_on_batch,
    }
}

/// Returns whether a `tool_result` event should trigger an immediate flush
/// batch: ONLY `--tool pi` checks the 1,500-event / 1 MiB thresholds during
/// `tool_result` (plan2:D-96, plan2:D-115).
#[must_use]
pub const fn should_flush_on_tool_result(
    tool: Tool,
    buffered_events: usize,
    buffered_bytes: usize,
) -> bool {
    matches!(tool, Tool::Pi)
        && (buffered_events >= FLUSH_THRESHOLD_EVENTS || buffered_bytes >= FLUSH_THRESHOLD_BYTES)
}

/// Strictly validates `--scope` arguments for `rsia capture`: at most one
/// target scope (never `sess:` or `@session`) (plan2:D-53, plan2:D-106).
///
/// # Errors
///
/// Returns [`CaptureError::InvalidArgument`] if more than one `--scope` is
/// provided or the scope violates [`scope::validate_user_scope_id`].
pub fn validate_capture_scopes(scopes: &[String]) -> Result<Option<ScopeId>, CaptureError> {
    if scopes.len() > 1 {
        return Err(CaptureError::InvalidArgument(
            "multiple_capture_scopes_not_supported",
        ));
    }
    match scopes.first() {
        None => Ok(None),
        Some(raw) => scope::validate_user_scope_id(raw)
            .map(Some)
            .map_err(|_| CaptureError::InvalidArgument("invalid_scope")),
    }
}

#[cfg(unix)]
fn current_euid() -> Result<u32, CaptureError> {
    #[cfg(target_os = "linux")]
    {
        fs::metadata("/proc/self")
            .map(|m| m.uid())
            .map_err(|_| CaptureError::StateDirInvalid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let run_id = |program: &str| {
            Command::new(program)
                .arg("-u")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .output()
        };
        let output = match run_id("/usr/bin/id") {
            Ok(out) => out,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                run_id("id").map_err(|_| CaptureError::StateDirInvalid)?
            }
            Err(_) => return Err(CaptureError::StateDirInvalid),
        };
        if !output.status.success() {
            return Err(CaptureError::StateDirInvalid);
        }
        std::str::from_utf8(&output.stdout)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .ok_or(CaptureError::StateDirInvalid)
    }
}

/// Ensures `dir` exists as a non-symlink directory owned by `expected_uid`
/// with exact mode `0700`, creating it with `0700` if absent (plan2:RV-73,
/// plan2:RV-80).
///
/// # Errors
///
/// Returns [`CaptureError::StateDirInvalid`] if an existing path is a symlink,
/// non-directory, wrong owner, or not mode `0700`.
pub(crate) fn ensure_state_dir_for_uid(dir: &Path, expected_uid: u32) -> Result<(), CaptureError> {
    #[cfg(not(unix))]
    let _ = expected_uid;
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(CaptureError::StateDirInvalid);
            }
            #[cfg(unix)]
            {
                if meta.uid() != expected_uid || (meta.permissions().mode() & 0o7777) != 0o700 {
                    return Err(CaptureError::StateDirInvalid);
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(false);
            #[cfg(unix)]
            builder.mode(0o700);
            builder
                .create(dir)
                .map_err(|_| CaptureError::StateDirInvalid)?;
            // Re-verify mode in case umask modified bits.
            #[cfg(unix)]
            {
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                    .map_err(|_| CaptureError::StateDirInvalid)?;
            }
            Ok(())
        }
        Err(_) => Err(CaptureError::StateDirInvalid),
    }
}

/// Ensures `dir` exists as a non-symlink directory owned by the current euid
/// with exact mode `0700`, creating it with `0700` if absent (plan2:RV-73,
/// plan2:RV-80).
///
/// # Errors
///
/// Returns [`CaptureError::StateDirInvalid`] if an existing path is a symlink,
/// non-directory, wrong owner, or not mode `0700`.
pub fn ensure_state_dir(dir: &Path) -> Result<(), CaptureError> {
    #[cfg(unix)]
    let expected_uid = current_euid()?;
    #[cfg(not(unix))]
    let expected_uid = 0;
    ensure_state_dir_for_uid(dir, expected_uid)
}

/// Verifies that if `path` exists, it is a regular non-symlink file owned by
/// `expected_uid` (plan2:RV-73, plan2:RV-80).
///
/// Returns `Ok(false)` when `path` does not exist, `Ok(true)` when valid, and
/// `Err(CaptureError::StateDirInvalid)` on symlink, non-file, or owner mismatch.
pub(crate) fn verify_existing_state_file_for_uid(
    path: &Path,
    expected_uid: u32,
) -> Result<bool, CaptureError> {
    #[cfg(not(unix))]
    let _ = expected_uid;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(CaptureError::StateDirInvalid);
            }
            #[cfg(unix)]
            {
                if meta.uid() != expected_uid {
                    return Err(CaptureError::StateDirInvalid);
                }
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(CaptureError::StateDirInvalid),
    }
}

/// Verifies that if `path` exists, it is a regular non-symlink file owned by
/// the current effective UID (plan2:RV-73, plan2:RV-80).
pub(crate) fn verify_existing_state_file(path: &Path) -> Result<bool, CaptureError> {
    #[cfg(unix)]
    let expected_uid = current_euid()?;
    #[cfg(not(unix))]
    let expected_uid = 0;
    verify_existing_state_file_for_uid(path, expected_uid)
}

pub(crate) fn open_state_file_read_nofollow(path: &Path) -> Result<Option<File>, CaptureError> {
    if !verify_existing_state_file(path)? {
        return Ok(None);
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(OPEN_NOFOLLOW_CLOEXEC);
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(CaptureError::StateDirInvalid),
    };
    let meta = file.metadata().map_err(|_| CaptureError::StateDirInvalid)?;
    if !meta.file_type().is_file() {
        return Err(CaptureError::StateDirInvalid);
    }
    #[cfg(unix)]
    {
        if meta.uid() != current_euid()? {
            return Err(CaptureError::StateDirInvalid);
        }
    }
    Ok(Some(file))
}

pub(crate) fn ensure_state_tree(state_root: &Path, tool_dir: &Path) -> Result<(), CaptureError> {
    ensure_state_dir(state_root)?;
    ensure_state_dir(tool_dir)?;
    Ok(())
}

/// RAII exclusive file lock over `<session_id>.lock` (`flock`, bounded wait).
pub(crate) struct SessionLockGuard {
    _file: File,
}

pub(crate) fn acquire_session_lock(
    lock_path: &Path,
    timeout: Duration,
) -> Result<SessionLockGuard, CaptureError> {
    let _ = verify_existing_state_file(lock_path)?;
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(OPEN_NOFOLLOW_CLOEXEC);
    let file = opts.open(lock_path).map_err(|_| CaptureError::IoError)?;

    let deadline = Instant::now() + timeout;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(SessionLockGuard { _file: file }),
            Err(fs::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return Err(CaptureError::LockContended);
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                thread::sleep(Duration::from_millis(10).min(remaining));
            }
            Err(fs::TryLockError::Error(_)) => return Err(CaptureError::IoError),
        }
    }
}

pub(crate) fn sync_parent_dir(dir: &Path) -> Result<(), CaptureError> {
    let dir_file = File::open(dir).map_err(|_| CaptureError::IoError)?;
    dir_file.sync_all().map_err(|_| CaptureError::IoError)
}

pub(crate) fn remove_file_and_sync_dir(path: &Path) -> Result<(), CaptureError> {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(CaptureError::IoError),
    }
    if let Some(parent) = path.parent() {
        sync_parent_dir(parent)?;
    }
    Ok(())
}

fn atomic_write_0600_with<F>(path: &Path, write_fn: F) -> Result<(), CaptureError>
where
    F: FnOnce(&mut File) -> std::io::Result<()>,
{
    let parent = path.parent().ok_or(CaptureError::IoError)?;
    let pid = std::process::id();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".rsia-capture-tmp.{pid}.{seq}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(OPEN_NOFOLLOW_CLOEXEC);
    let mut file = opts.open(&tmp).map_err(|_| CaptureError::IoError)?;
    if write_fn(&mut file).is_err() || file.sync_all().is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(CaptureError::IoError);
    }
    drop(file);
    #[cfg(unix)]
    {
        if fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).is_err() {
            let _ = fs::remove_file(&tmp);
            return Err(CaptureError::IoError);
        }
    }
    if fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(CaptureError::IoError);
    }
    sync_parent_dir(parent)?;
    Ok(())
}

pub(crate) fn atomic_write_0600(path: &Path, bytes: &[u8]) -> Result<(), CaptureError> {
    atomic_write_0600_with(path, |file| file.write_all(bytes))
}

/// Outcome of appending events to the locked session buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventAppendOutcome {
    pub session_id: SessionId,
    pub appended_events: usize,
    pub total_buffered_events: usize,
    pub total_buffered_bytes: usize,
    pub should_flush: bool,
}

/// Appends canonical JCS buffer events to `<session_id>.events.jsonl` while
/// holding the exclusive `<session_id>.lock` (plan2:RV-80).
///
/// If the lock cannot be acquired within `lock_timeout`, returns
/// [`CaptureError::LockContended`] without touching `<session_id>.events.jsonl`.
///
/// # Errors
///
/// Returns [`CaptureError::LockContended`], [`CaptureError::StateDirInvalid`],
/// or [`CaptureError::IoError`].
pub fn append_buffer_events(
    paths: &StatePaths,
    events: &[BufferEvent],
    lock_timeout: Duration,
) -> Result<(usize, usize), CaptureError> {
    let _guard = acquire_session_lock(&paths.lock, lock_timeout)?;
    let mut existing = Vec::new();
    if let Some(mut f) = open_state_file_read_nofollow(&paths.events)? {
        f.read_to_end(&mut existing)
            .map_err(|_| CaptureError::IoError)?;
    }
    for ev in events {
        existing.extend_from_slice(ev.to_buffer_line_utf8().as_bytes());
    }
    atomic_write_0600(&paths.events, &existing)?;
    let total_events = existing.iter().filter(|&&b| b == b'\n').count();
    Ok((total_events, existing.len()))
}

/// Reads all buffered events from `<session_id>.events.jsonl` while holding the
/// exclusive lock.
///
/// # Errors
///
/// Returns [`CaptureError::LockContended`], [`CaptureError::StateDirInvalid`],
/// or [`CaptureError::IoError`].
pub fn read_buffer_events(
    paths: &StatePaths,
    lock_timeout: Duration,
) -> Result<Vec<BufferEvent>, CaptureError> {
    let _guard = acquire_session_lock(&paths.lock, lock_timeout)?;
    read_buffer_events_unlocked(&paths.events)
}

pub(crate) fn read_buffer_bytes_and_events_unlocked(
    events_path: &Path,
) -> Result<(usize, Vec<BufferEvent>), CaptureError> {
    let Some(mut f) = open_state_file_read_nofollow(events_path)? else {
        return Ok((0, Vec::new()));
    };
    let mut raw = String::new();
    f.read_to_string(&mut raw)
        .map_err(|_| CaptureError::IoError)?;
    let raw_bytes = raw.len();
    let mut out = Vec::new();
    for line in raw.lines() {
        if line.is_empty() {
            continue;
        }
        let ev: BufferEvent =
            serde_json::from_str(line).map_err(|_| CaptureError::PayloadSchemaChanged)?;
        out.push(ev);
    }
    Ok((raw_bytes, out))
}

fn read_buffer_events_unlocked(events_path: &Path) -> Result<Vec<BufferEvent>, CaptureError> {
    read_buffer_bytes_and_events_unlocked(events_path).map(|(_, events)| events)
}

pub(crate) fn write_remaining_events_unlocked(
    paths: &StatePaths,
    remaining: &[BufferEvent],
) -> Result<(), CaptureError> {
    if remaining.is_empty() {
        remove_file_and_sync_dir(&paths.events)
    } else {
        let mut rest_bytes = Vec::new();
        for ev in remaining {
            rest_bytes.extend_from_slice(ev.to_buffer_line_utf8().as_bytes());
        }
        atomic_write_0600(&paths.events, &rest_bytes)
    }
}

/// Checks whether `<session_id>.events.jsonl` has reached the flush threshold
/// WITHOUT truncating or modifying `events.jsonl` (plan2:RV-80, plan2:D-115).
pub(crate) fn peek_flush_threshold(
    paths: &StatePaths,
    lock_timeout: Duration,
) -> Result<bool, CaptureError> {
    let _guard = acquire_session_lock(&paths.lock, lock_timeout)?;
    let (buffered_bytes, events) = read_buffer_bytes_and_events_unlocked(&paths.events)?;
    Ok(events.len() >= FLUSH_THRESHOLD_EVENTS || buffered_bytes >= FLUSH_THRESHOLD_BYTES)
}

/// Counts buffered events under lock while enforcing symlink/owner validation.
pub(crate) fn count_buffer_events_locked(
    paths: &StatePaths,
    lock_timeout: Duration,
) -> Result<usize, CaptureError> {
    let _guard = acquire_session_lock(&paths.lock, lock_timeout)?;
    let (_, events) = read_buffer_bytes_and_events_unlocked(&paths.events)?;
    Ok(events.len())
}

/// Removes `<session_id>.events.jsonl` under lock ONLY if it is absent or empty.
/// Returns `Ok(true)` if empty/removed, or `Ok(false)` if new events are present.
pub(crate) fn remove_empty_buffer_locked(
    paths: &StatePaths,
    lock_timeout: Duration,
) -> Result<bool, CaptureError> {
    let _guard = acquire_session_lock(&paths.lock, lock_timeout)?;
    let (_, events) = read_buffer_bytes_and_events_unlocked(&paths.events)?;
    if !events.is_empty() {
        return Ok(false);
    }
    remove_file_and_sync_dir(&paths.events)?;
    Ok(true)
}

/// Runs `rsia capture --phase event` strictly offline (ZERO network I/O):
/// validates state directory, converts the host hook payload, applies worktree
/// path normalization + G-1 redaction/truncation, and appends under lock
/// (plan2:AM-24, plan2:RV-80).
///
/// # Errors
///
/// Returns [`CaptureError`] on invalid hook schema, invalid state dir, or lock
/// contention.
pub fn run_event_phase(
    state_root: &Path,
    tool: Tool,
    raw_stdin: &[u8],
    worktree_root: Option<&str>,
    tripwire: &TripwireSet,
    lock_timeout: Duration,
) -> Result<EventAppendOutcome, CaptureError> {
    let converted = match tool {
        Tool::ClaudeCode => convert_claude_code_hook(raw_stdin)?,
        Tool::Codex => convert_codex_hook(raw_stdin)?,
        Tool::Antigravity => convert_antigravity_hook(raw_stdin)?,
        Tool::OpenCode => convert_opencode_hook(raw_stdin)?,
        Tool::Pi => {
            let (phase, payload) = convert_pi_hook_event(raw_stdin)?;
            if phase != CapturePhase::Event {
                return Err(CaptureError::PayloadSchemaChanged);
            }
            payload
        }
        Tool::Generic => convert_generic_hook_event(raw_stdin)?.1,
        Tool::GeminiCli | Tool::Cursor => return Err(CaptureError::PayloadSchemaChanged),
    };
    let sid = scope::derive_session_id(tool, &converted.host_session_id)
        .map_err(|_| CaptureError::InvalidArgument("invalid_session_id"))?;
    let paths = StatePaths::new(state_root, tool, &sid);
    ensure_state_tree(state_root, &paths.tool_dir)?;

    let effective_root = worktree_root.or(converted.cwd.as_deref());
    let processed: Vec<BufferEvent> = converted
        .events
        .iter()
        .map(|ev| {
            redact_and_truncate_event(
                ev,
                effective_root,
                tripwire,
                DEFAULT_EVENT_CONTENT_MAX_BYTES,
            )
        })
        .collect();
    let appended_events = processed.len();
    let (total_buffered_events, total_buffered_bytes) =
        append_buffer_events(&paths, &processed, lock_timeout)?;
    let should_flush =
        should_flush_on_tool_result(tool, total_buffered_events, total_buffered_bytes);

    Ok(EventAppendOutcome {
        session_id: sid,
        appended_events,
        total_buffered_events,
        total_buffered_bytes,
        should_flush,
    })
}

/// Runs `rsia capture --phase compact`: strictly offline and does NOT modify
/// `.compact.json` (only `rsia recall` increments compaction counts)
/// (plan2:D-115).
///
/// # Errors
///
/// Returns [`CaptureError::StateDirInvalid`] if an existing state directory has
/// invalid permissions or ownership.
pub fn run_compact_phase(state_root: &Path, tool: Tool) -> Result<(), CaptureError> {
    let tool_dir = state_root.join(tool.as_str());
    if state_root.exists() {
        ensure_state_dir(state_root)?;
    }
    if tool_dir.exists() {
        ensure_state_dir(&tool_dir)?;
    }
    Ok(())
}

/// Decision produced by [`prepare_flush_batch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlushDecision {
    BelowThreshold {
        buffered_events: usize,
        buffered_bytes: usize,
    },
    ReadyBatch {
        events: Vec<BufferEvent>,
        remaining_events: usize,
    },
}

/// Checks whether `<session_id>.events.jsonl` has reached the 1,500-event or
/// 1 MiB flush threshold; if so, slices up to 2,000 events and atomically
/// truncates the sliced prefix from `<session_id>.events.jsonl` under lock
/// (plan2:RV-80, plan2:D-115).
///
/// # Errors
///
/// Returns [`CaptureError::LockContended`] or [`CaptureError::IoError`].
pub fn prepare_flush_batch(
    paths: &StatePaths,
    lock_timeout: Duration,
) -> Result<FlushDecision, CaptureError> {
    let _guard = acquire_session_lock(&paths.lock, lock_timeout)?;
    let (buffered_bytes, events) = read_buffer_bytes_and_events_unlocked(&paths.events)?;
    let buffered_events = events.len();
    if buffered_events < FLUSH_THRESHOLD_EVENTS && buffered_bytes < FLUSH_THRESHOLD_BYTES {
        return Ok(FlushDecision::BelowThreshold {
            buffered_events,
            buffered_bytes,
        });
    }

    let take = buffered_events.min(MAX_EVENTS_PER_BATCH);
    let batch = events[..take].to_vec();
    let remaining = &events[take..];
    let mut rest_bytes = Vec::new();
    for ev in remaining {
        rest_bytes.extend_from_slice(ev.to_buffer_line_utf8().as_bytes());
    }
    atomic_write_0600(&paths.events, &rest_bytes)?;
    Ok(FlushDecision::ReadyBatch {
        events: batch,
        remaining_events: remaining.len(),
    })
}

/// Parameters for `rsia capture --phase end --print-request` (plan2:AM-24).
#[derive(Debug, Clone)]
pub struct PrintRequestOptions {
    pub phase: CapturePhase,
    pub bank_id: String,
    pub bank_epoch_id: String,
    pub run_id: String,
    pub target_scope: String,
    pub batch: u64,
    pub workspace_diff: Option<Value>,
}

/// Rendered `--print-request` output along with G-1 compaction flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrintRequestOutput {
    pub json: String,
    pub dropped_diff: bool,
    pub trimmed: bool,
}

/// Builds a schema-valid `rsia.memory_ingest.v1` JSON payload for
/// `--print-request` strictly offline without writing any pending file or
/// requiring a host token (plan2:AM-24, plan2:D-115, plan2:RV-80).
///
/// Enforces the 2 MiB request cap in G-1 order:
/// 1. Drop `workspace_diff_attachment` first;
/// 2. Trim long `outcome == ok` event outputs next (preserving error outputs,
///    exit codes, and outcomes);
/// 3. Head-drop oldest buffered events if still above 2 MiB (`trimmed = true`).
///
/// # Errors
///
/// Returns [`CaptureError::InvalidArgument`] if `phase != CapturePhase::End` or
/// `target_scope` is invalid, [`CaptureError::EmptyBuffer`] if no buffered
/// events exist, or lock/IO errors.
pub fn build_print_request(
    paths: &StatePaths,
    opts: &PrintRequestOptions,
    lock_timeout: Duration,
) -> Result<PrintRequestOutput, CaptureError> {
    if opts.phase != CapturePhase::End {
        return Err(CaptureError::InvalidArgument(
            "print_request_requires_end_phase",
        ));
    }
    scope::validate_user_scope_id(&opts.target_scope)
        .map_err(|_| CaptureError::InvalidArgument("invalid_scope"))?;

    let mut events = read_buffer_events(paths, lock_timeout)?;
    if events.is_empty() {
        return Err(CaptureError::EmptyBuffer);
    }
    if events.len() > MAX_EVENTS_PER_BATCH {
        events.truncate(MAX_EVENTS_PER_BATCH);
    }

    let ingest_id = derive_ingest_id(paths.session_id.as_str(), opts.batch);
    let mut diff = opts.workspace_diff.clone();
    let mut dropped_diff = false;
    let mut trimmed = false;

    let render = |evs: &[BufferEvent], diff_val: &Option<Value>| -> String {
        let trace_events: Vec<TraceEvent> = evs
            .iter()
            .enumerate()
            .map(|(i, ev)| ev.clone().into_trace_event(i as u32))
            .collect();
        json!({
            "schema_version": MEMORY_INGEST_SCHEMA,
            "bank_id": opts.bank_id,
            "bank_epoch_id": opts.bank_epoch_id,
            "ingest_id": ingest_id,
            "run_id": opts.run_id,
            "scope_id": opts.target_scope,
            "role_tag": "main",
            "trace_events": trace_events,
            "workspace_diff_attachment": diff_val,
        })
        .to_string()
    };

    let mut serialized = render(&events, &diff);

    // Step 1: Drop workspace diff attachment first if > 2 MiB.
    if serialized.len() > MAX_INGEST_REQUEST_BYTES && diff.is_some() {
        diff = None;
        dropped_diff = true;
        serialized = render(&events, &diff);
    }

    // Step 2 (G-1): Trim long `outcome == ok` command outputs before touching errors or dropping events.
    if serialized.len() > MAX_INGEST_REQUEST_BYTES {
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
                serialized = render(&events, &diff);
                if serialized.len() <= MAX_INGEST_REQUEST_BYTES {
                    break;
                }
            }
        }
    }

    // Step 3: Head-drop oldest events until <= 2 MiB (plan2:D-115).
    while serialized.len() > MAX_INGEST_REQUEST_BYTES && events.len() > 1 {
        events.remove(0);
        trimmed = true;
        serialized = render(&events, &diff);
    }

    Ok(PrintRequestOutput {
        json: serialized,
        dropped_diff,
        trimmed,
    })
}

/// Removes RSIA session state files in `tool_dir` whose last modification time
/// is older than `max_age`, leaving all unrelated files untouched (plan2:RV-80).
///
/// # Errors
///
/// Returns [`CaptureError::IoError`] if `tool_dir` cannot be read.
pub fn prune_stale_state_files(tool_dir: &Path, max_age: Duration) -> Result<usize, CaptureError> {
    let now = SystemTime::now();
    let entries = match fs::read_dir(tool_dir) {
        Ok(it) => it,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(_) => return Err(CaptureError::IoError),
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !is_rsia_session_state_filename(name_str) {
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
        let age = now.duration_since(modified).unwrap_or(Duration::ZERO);
        if age >= max_age && fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}

fn is_rsia_session_state_filename(name: &str) -> bool {
    let Some((prefix, suffix)) = name.split_once('.') else {
        return false;
    };
    if prefix.len() != 32
        || !prefix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return false;
    }
    matches!(
        suffix,
        "recall.json"
            | "memory.json"
            | "skills.json"
            | "notices.json"
            | "compact.json"
            | "capture.json"
            | "events.jsonl"
            | "lock"
    ) || (suffix.ends_with(".pending.json")
        && suffix
            .strip_suffix(".pending.json")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;
    use tempfile::TempDir;

    #[cfg(unix)]
    #[test]
    fn state_dir_and_file_owner_check_rejects_mismatched_uid_on_valid_modes() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("owned-dir");
        fs::create_dir(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let state_file = state_dir.join("session.events.jsonl");
        fs::write(&state_file, b"{}\n").unwrap();
        fs::set_permissions(&state_file, fs::Permissions::from_mode(0o600)).unwrap();

        let my_uid = current_euid().unwrap();
        let foreign_uid = my_uid.wrapping_add(1);

        // Matching UID succeeds on real 0700 dir and 0600 file.
        ensure_state_dir_for_uid(&state_dir, my_uid).unwrap();
        assert!(verify_existing_state_file_for_uid(&state_file, my_uid).unwrap());

        // Mismatched UID MUST fail even when permissions are strictly 0700 / 0600.
        assert_eq!(
            ensure_state_dir_for_uid(&state_dir, foreign_uid),
            Err(CaptureError::StateDirInvalid)
        );
        assert_eq!(
            verify_existing_state_file_for_uid(&state_file, foreign_uid),
            Err(CaptureError::StateDirInvalid)
        );
    }

    #[test]
    fn atomic_write_mid_write_and_rename_failures_leave_no_partial_or_tmp_files() {
        let tmp = TempDir::new().unwrap();
        let dest = tmp.path().join("state.json");
        atomic_write_0600(&dest, b"ORIGINAL_COMPLETE").unwrap();

        // 1. Mid-write failure after writing partial bytes preserves original file and leaves 0 tmp files.
        let mid_err = atomic_write_0600_with(&dest, |f| {
            f.write_all(b"HALF_WRITTEN_")?;
            Err(std::io::Error::new(
                ErrorKind::WriteZero,
                "simulated disk full",
            ))
        });
        assert_eq!(mid_err, Err(CaptureError::IoError));
        assert_eq!(
            fs::read(&dest).unwrap(),
            b"ORIGINAL_COMPLETE",
            "mid-write failure must never corrupt or leave a half-written target file"
        );

        // 2. Rename failure (target is an existing non-empty directory) leaves 0 tmp files.
        let dir_target = tmp.path().join("occupied-dir");
        fs::create_dir(&dir_target).unwrap();
        fs::write(dir_target.join("keep"), b"x").unwrap();
        let ren_err = atomic_write_0600(&dir_target, b"NEW_DATA");
        assert_eq!(ren_err, Err(CaptureError::IoError));
        assert!(dir_target.is_dir());

        let leftovers: Vec<String> = fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.starts_with(".rsia-capture-tmp."))
            .collect();
        assert!(
            leftovers.is_empty(),
            "atomic write failures must leave zero temp files: {leftovers:?}"
        );
    }

    #[test]
    fn remove_empty_buffer_locked_preserves_non_empty_events_file() {
        let tmp = TempDir::new().unwrap();
        let st = tmp.path().join("state");
        let sid = scope::derive_session_id(Tool::ClaudeCode, "sess-rm-empty").unwrap();
        let paths = StatePaths::new(&st, Tool::ClaudeCode, &sid);
        ensure_state_tree(&st, &paths.tool_dir).unwrap();

        let ev = BufferEvent {
            call_id: Some("c1".into()),
            command: Some("echo keep".into()),
            content: Some("keep".into()),
            exit_code: Some(0),
            kind: crate::capture::convert::EventKind::ToolResult,
            outcome: Some(Outcome::Ok),
            path: None,
            role: None,
            tool_class: Some(crate::capture::convert::ToolClass::Exec),
        };
        append_buffer_events(&paths, &[ev], Duration::from_secs(1)).unwrap();

        assert!(
            !remove_empty_buffer_locked(&paths, Duration::from_secs(1)).unwrap(),
            "non-empty events.jsonl must NEVER be removed"
        );
        assert!(paths.events.exists());
        assert_eq!(
            read_buffer_events(&paths, Duration::from_secs(1))
                .unwrap()
                .len(),
            1
        );

        // Once empty, remove_empty_buffer_locked deletes it cleanly.
        atomic_write_0600(&paths.events, b"").unwrap();
        assert!(remove_empty_buffer_locked(&paths, Duration::from_secs(1)).unwrap());
        assert!(!paths.events.exists());
    }
}
