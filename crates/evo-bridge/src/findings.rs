//! Out-of-session observer client behind `rsia findings` (plan2:AM-54,
//! plan2:AM-56, plan2:D-95, plan2:D-111, plan2:H3-05).
//!
//! Reads `POST /v1/manage/view.findings.list` over loopback HTTP using an
//! observer token file opened with `O_NOFOLLOW | O_NONBLOCK`, prints `items`
//! JSON to stdout, optionally invokes a user-supplied `--on-new` command once
//! via `sh -c` (on Unix; `cmd /C` on non-Unix) with newly seen unacknowledged
//! findings JSON on stdin, child stdout discarded, and child stderr inherited,
//! and persists reported `finding_key` values in a locked mode-0600 bounded
//! state file written atomically via temporary file, file fsync, rename, and
//! parent directory fsync. Never calls `findings.ack`, never installs
//! schedules, and depends on the Rust standard library only.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd"
))]
const OPEN_NOFOLLOW_NONBLOCK: i32 = 0x0100 | 0x0004;
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )
))]
const OPEN_NOFOLLOW_NONBLOCK: i32 = 0o100000 | 0o4000;
#[cfg(all(
    target_os = "linux",
    not(any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    ))
))]
const OPEN_NOFOLLOW_NONBLOCK: i32 = 0o400000 | 0o4000;

/// Exit code when no matching unacknowledged finding is present.
pub const EXIT_OK: i32 = 0;
/// Exit code when at least one matching unacknowledged finding is present.
pub const EXIT_FINDINGS: i32 = 1;
/// Exit code for invalid arguments, token/state/HTTP/command errors.
pub const EXIT_ERROR: i32 = 2;
/// Exit code when `rsia serve` is unreachable.
pub const EXIT_UNREACHABLE: i32 = 3;

/// Maximum number of reported `finding_key` entries retained in `--state-file`.
pub const MAX_STATE_KEYS: usize = 1_000;
/// Maximum HTTP response body size accepted from `rsia serve` (512 KiB).
pub const MAX_RESPONSE_BYTES: usize = 512 * 1024;
/// Maximum HTTP response header section size (16 KiB).
const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Maximum size of `--state-file` accepted when reading (128 KiB).
const MAX_STATE_FILE_BYTES: u64 = 128 * 1024;
/// Maximum number of pages read from `view.findings.list` in one invocation.
const MAX_PAGES: usize = 10;
/// Page size requested per call (`view.findings.list` maximum is 50).
const VIEW_PAGE_SIZE: usize = 50;
/// Maximum nesting depth accepted by the JSON parser.
const MAX_JSON_DEPTH: usize = 64;
/// The only server endpoint this client calls.
const FINDINGS_VIEW_PATH: &str = "/v1/manage/view.findings.list";
/// Local state file format version stored in `--state-file`.
const STATE_VERSION: &str = "1";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeverityFilter {
    Warn,
    Critical,
}

impl SeverityFilter {
    fn matches(self, severity: Severity) -> bool {
        match self {
            Self::Warn => matches!(severity, Severity::Warn | Severity::Critical),
            Self::Critical => matches!(severity, Severity::Critical),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Critical,
    Warn,
    Info,
}

impl Severity {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "critical" => Some(Self::Critical),
            "warn" => Some(Self::Warn),
            "info" => Some(Self::Info),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingsOptions {
    pub endpoint: String,
    pub observer_token_file: PathBuf,
    pub severity: Option<SeverityFilter>,
    pub state_file: Option<PathBuf>,
    /// User-supplied command executed via `sh -c` on Unix (`cmd /C` on non-Unix)
    /// when newly seen matching unacknowledged findings appear.
    pub on_new: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingSummary {
    pub finding_key: String,
    pub severity: Severity,
    pub acked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingsError {
    code: &'static str,
    message: String,
}

impl FindingsError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn code(&self) -> &'static str {
        self.code
    }
}

impl fmt::Display for FindingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for FindingsError {}

/// Parses CLI flags after `rsia findings`:
/// `--endpoint <url> --observer-token-file <path> [--severity warn|critical]
/// [--state-file <path>] [--on-new <command>]`.
pub fn parse_args<S: AsRef<str>>(args: &[S]) -> Result<FindingsOptions, FindingsError> {
    if !args.len().is_multiple_of(2) {
        return Err(FindingsError::new(
            "invalid_arguments",
            "flags must be provided as --flag value pairs",
        ));
    }
    let mut endpoint: Option<String> = None;
    let mut observer_token_file: Option<PathBuf> = None;
    let mut severity: Option<SeverityFilter> = None;
    let mut state_file: Option<PathBuf> = None;
    let mut on_new: Option<String> = None;

    for pair in args.as_chunks::<2>().0 {
        let flag = pair[0].as_ref();
        let value = pair[1].as_ref();
        match flag {
            "--endpoint" => {
                if endpoint.is_some() || value.is_empty() {
                    return Err(FindingsError::new(
                        "invalid_arguments",
                        "duplicate or empty --endpoint",
                    ));
                }
                endpoint = Some(value.to_owned());
            }
            "--observer-token-file" => {
                if observer_token_file.is_some() || value.is_empty() {
                    return Err(FindingsError::new(
                        "invalid_arguments",
                        "duplicate or empty --observer-token-file",
                    ));
                }
                observer_token_file = Some(PathBuf::from(value));
            }
            "--severity" => {
                if severity.is_some() {
                    return Err(FindingsError::new(
                        "invalid_arguments",
                        "duplicate --severity",
                    ));
                }
                severity = Some(match value {
                    "warn" => SeverityFilter::Warn,
                    "critical" => SeverityFilter::Critical,
                    _ => {
                        return Err(FindingsError::new(
                            "invalid_arguments",
                            "--severity must be warn or critical",
                        ));
                    }
                });
            }
            "--state-file" => {
                if state_file.is_some() || value.is_empty() {
                    return Err(FindingsError::new(
                        "invalid_arguments",
                        "duplicate or empty --state-file",
                    ));
                }
                state_file = Some(PathBuf::from(value));
            }
            "--on-new" => {
                if on_new.is_some() || value.trim().is_empty() {
                    return Err(FindingsError::new(
                        "invalid_arguments",
                        "duplicate or empty --on-new",
                    ));
                }
                on_new = Some(value.to_owned());
            }
            _ => {
                return Err(FindingsError::new("invalid_arguments", "unknown argument"));
            }
        }
    }

    let endpoint = endpoint
        .ok_or_else(|| FindingsError::new("invalid_arguments", "--endpoint is required"))?;
    let observer_token_file = observer_token_file.ok_or_else(|| {
        FindingsError::new("invalid_arguments", "--observer-token-file is required")
    })?;
    parse_loopback_endpoint(&endpoint)?;
    Ok(FindingsOptions {
        endpoint,
        observer_token_file,
        severity,
        state_file,
        on_new,
    })
}

/// Parses a loopback HTTP origin (`http://127.0.0.1:<port>` or
/// `http://[::1]:<port>`) and returns its socket address and HTTP `Host` header.
pub fn parse_loopback_endpoint(endpoint: &str) -> Result<(SocketAddr, String), FindingsError> {
    let authority = endpoint.strip_prefix("http://").ok_or_else(|| {
        FindingsError::new(
            "invalid_endpoint",
            "endpoint must use http://127.0.0.1:<port> or http://[::1]:<port>",
        )
    })?;
    let (ip, port_str) = if let Some(rest) = authority.strip_prefix("127.0.0.1:") {
        (IpAddr::V4(Ipv4Addr::LOCALHOST), rest)
    } else if let Some(rest) = authority.strip_prefix("[::1]:") {
        (IpAddr::V6(Ipv6Addr::LOCALHOST), rest)
    } else {
        return Err(FindingsError::new(
            "invalid_endpoint",
            "endpoint must target loopback literal 127.0.0.1 or [::1]",
        ));
    };
    if port_str.is_empty()
        || (port_str.len() > 1 && port_str.starts_with('0'))
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(FindingsError::new(
            "invalid_endpoint",
            "endpoint port must be a decimal integer in 1..=65535",
        ));
    }
    let port: u16 = port_str
        .parse()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| FindingsError::new("invalid_endpoint", "endpoint port out of range"))?;
    Ok((SocketAddr::new(ip, port), authority.to_owned()))
}

/// Validates that a `finding_key` matches the 32-character lowercase hex
/// contract format (`^[0-9a-f]{32}$`).
pub fn is_valid_finding_key(key: &str) -> bool {
    key.len() == 32 && key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validates that a `truncated_kinds` entry is a safe ASCII snake_case
/// identifier (`^[a-z][a-z0-9_]{0,63}$`), refusing control characters,
/// newlines, and terminal escape sequences.
fn is_valid_kind_name(kind: &str) -> bool {
    !kind.is_empty()
        && kind.len() <= 64
        && kind.as_bytes()[0].is_ascii_lowercase()
        && kind
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn sanitize_stderr_token(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_ascii_graphic() {
            out.push(ch);
        } else {
            let _ = fmt::write(&mut out, format_args!("\\u{{{:x}}}", ch as u32));
        }
    }
    out
}

#[cfg(unix)]
fn current_process_uid() -> Result<u32, FindingsError> {
    #[cfg(target_os = "linux")]
    if let Ok(meta) = fs::metadata("/proc/self") {
        return Ok(meta.uid());
    }
    let base = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..32 {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let probe = base.join(format!(".rsia-findings-uid-probe.{pid}.{seq}"));
        let opened = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&probe);
        match opened {
            Ok(file) => {
                let uid = file.metadata().map(|m| m.uid());
                drop(file);
                let _ = fs::remove_file(&probe);
                return uid.map_err(|_| {
                    FindingsError::new("observer_token_invalid", "unable to determine process uid")
                });
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(_) => break,
        }
    }
    Err(FindingsError::new(
        "observer_token_invalid",
        "unable to determine process uid",
    ))
}

/// Reads and validates the observer token file: opened directly with
/// `O_NOFOLLOW | O_NONBLOCK` on Unix, then checked on the opened descriptor for
/// regular file type, current-user ownership, mode 0600, UTF-8, at most one
/// trailing LF stripped, 16..=4096 bytes, and no control characters. Never
/// quotes token contents in errors.
pub fn read_observer_token(path: &Path) -> Result<String, FindingsError> {
    #[cfg(unix)]
    {
        let expected_uid = current_process_uid()?;
        read_observer_token_for_uid(path, expected_uid)
    }
    #[cfg(not(unix))]
    {
        read_observer_token_common(path)
    }
}

#[cfg(unix)]
fn read_observer_token_for_uid(path: &Path, expected_uid: u32) -> Result<String, FindingsError> {
    let invalid = || FindingsError::new("observer_token_invalid", "observer token file is invalid");
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(OPEN_NOFOLLOW_NONBLOCK)
        .open(path)
        .map_err(|_| invalid())?;
    let opened = file.metadata().map_err(|_| invalid())?;
    if !opened.file_type().is_file()
        || opened.uid() != expected_uid
        || (opened.permissions().mode() & 0o7777) != 0o600
        || opened.len() > 4097
    {
        return Err(invalid());
    }
    read_observer_token_from_file(file, opened.len())
}

#[cfg(not(unix))]
fn read_observer_token_common(path: &Path) -> Result<String, FindingsError> {
    let invalid = || FindingsError::new("observer_token_invalid", "observer token file is invalid");
    let meta = fs::symlink_metadata(path).map_err(|_| invalid())?;
    if !meta.file_type().is_file() || meta.len() > 4097 {
        return Err(invalid());
    }
    let file = File::open(path).map_err(|_| invalid())?;
    let opened = file.metadata().map_err(|_| invalid())?;
    if !opened.file_type().is_file() || opened.len() > 4097 {
        return Err(invalid());
    }
    read_observer_token_from_file(file, opened.len())
}

fn read_observer_token_from_file(file: File, opened_len: u64) -> Result<String, FindingsError> {
    let invalid = || FindingsError::new("observer_token_invalid", "observer token file is invalid");
    let mut bytes = Vec::with_capacity(opened_len as usize);
    file.take(4098)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid())?;
    if bytes.len() > 4097 {
        return Err(invalid());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
    let token = text.strip_suffix('\n').unwrap_or(text);
    if !(16..=4096).contains(&token.len()) || token.chars().any(char::is_control) {
        return Err(invalid());
    }
    Ok(token.to_owned())
}

/// Computes the exit code from parsed findings, severity filter, and server
/// reachability (plan2:H3-05).
pub fn evaluate_exit_code(
    items: &[FindingSummary],
    severity: Option<SeverityFilter>,
    reachable: bool,
) -> i32 {
    if !reachable {
        return EXIT_UNREACHABLE;
    }
    let filter = severity.unwrap_or(SeverityFilter::Warn);
    if items
        .iter()
        .any(|item| !item.acked && filter.matches(item.severity))
    {
        EXIT_FINDINGS
    } else {
        EXIT_OK
    }
}

/// Returns the indices of matching unacknowledged findings that have not yet
/// been reported. When `reported_before` is `None` (no `--state-file`), every
/// matching unacknowledged finding is treated as unseen.
pub fn select_new_finding_indices(
    items: &[FindingSummary],
    severity: Option<SeverityFilter>,
    reported_before: Option<&[String]>,
) -> Vec<usize> {
    let filter = severity.unwrap_or(SeverityFilter::Warn);
    let known: BTreeSet<&str> = reported_before
        .map(|keys| keys.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let mut emitted = BTreeSet::new();
    let mut indices = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        if !item.acked
            && filter.matches(item.severity)
            && !known.contains(item.finding_key.as_str())
            && emitted.insert(item.finding_key.as_str())
        {
            indices.push(idx);
        }
    }
    indices
}

/// Merges newly reported keys onto existing keys in insertion order, enforcing
/// uniqueness and the `MAX_STATE_KEYS` (1,000) ceiling by dropping oldest keys.
pub fn merge_reported_keys(existing: &[String], newly_reported: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(existing.len().saturating_add(newly_reported.len()));
    for key in existing.iter().chain(newly_reported.iter()) {
        if seen.insert(key.as_str()) {
            out.push(key.clone());
        }
    }
    if out.len() > MAX_STATE_KEYS {
        let drop_count = out.len() - MAX_STATE_KEYS;
        out.drain(..drop_count);
    }
    out
}

/// Reads previously reported `finding_key` entries from `--state-file`.
/// A missing file yields an empty list; symlinks, FIFOs, wrong ownership,
/// non-0600 permissions, oversized files, and invalid schemas are refused.
pub fn read_state_file(path: &Path) -> Result<Vec<String>, FindingsError> {
    #[cfg(unix)]
    {
        let expected_uid = current_process_uid()
            .map_err(|_| FindingsError::new("state_file_invalid", "unable to check owner"))?;
        read_state_file_for_uid(path, expected_uid)
    }
    #[cfg(not(unix))]
    {
        read_state_file_common(path)
    }
}

#[cfg(unix)]
fn read_state_file_for_uid(path: &Path, expected_uid: u32) -> Result<Vec<String>, FindingsError> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(OPEN_NOFOLLOW_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => {
            return Err(FindingsError::new(
                "state_file_invalid",
                "unable to open state file",
            ));
        }
    };
    let opened = file.metadata().map_err(|_| {
        FindingsError::new("state_file_invalid", "unable to inspect opened state file")
    })?;
    if !opened.file_type().is_file() || opened.len() > MAX_STATE_FILE_BYTES {
        return Err(FindingsError::new(
            "state_file_invalid",
            "state file must be a bounded regular file",
        ));
    }
    if opened.uid() != expected_uid || (opened.permissions().mode() & 0o7777) != 0o600 {
        return Err(FindingsError::new(
            "state_file_invalid",
            "state file must be owned by current user with mode 0600",
        ));
    }
    read_state_file_from_open(file)
}

#[cfg(not(unix))]
fn read_state_file_common(path: &Path) -> Result<Vec<String>, FindingsError> {
    let file = match OpenOptions::new().read(true).open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => {
            return Err(FindingsError::new(
                "state_file_invalid",
                "unable to open state file",
            ));
        }
    };
    let opened = file.metadata().map_err(|_| {
        FindingsError::new("state_file_invalid", "unable to inspect opened state file")
    })?;
    if !opened.file_type().is_file() || opened.len() > MAX_STATE_FILE_BYTES {
        return Err(FindingsError::new(
            "state_file_invalid",
            "state file must be a bounded regular file",
        ));
    }
    read_state_file_from_open(file)
}

fn read_state_file_from_open(file: File) -> Result<Vec<String>, FindingsError> {
    let mut bytes = Vec::new();
    file.take(MAX_STATE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| FindingsError::new("state_file_invalid", "unable to read state file"))?;
    if bytes.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err(FindingsError::new(
            "state_file_invalid",
            "state file exceeds size limit",
        ));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| FindingsError::new("state_file_invalid", "state file is not UTF-8"))?;
    let parsed = parse_json(text)
        .map_err(|_| FindingsError::new("state_file_invalid", "state file is not valid JSON"))?;
    let obj = parsed.as_object().ok_or_else(|| {
        FindingsError::new("state_file_invalid", "state file root must be object")
    })?;
    if obj.len() != 2 {
        return Err(FindingsError::new(
            "state_file_invalid",
            "state file has unexpected keys",
        ));
    }
    let version = get_field(obj, "version")
        .and_then(JsonValue::as_number)
        .ok_or_else(|| FindingsError::new("state_file_invalid", "missing state file version"))?;
    if version != STATE_VERSION {
        return Err(FindingsError::new(
            "state_file_invalid",
            "unsupported state file version",
        ));
    }
    let raw_keys = get_field(obj, "reported_keys")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| FindingsError::new("state_file_invalid", "missing reported_keys array"))?;
    if raw_keys.len() > MAX_STATE_KEYS {
        return Err(FindingsError::new(
            "state_file_invalid",
            "state file exceeds maximum key count",
        ));
    }
    let mut keys = Vec::with_capacity(raw_keys.len());
    let mut seen = BTreeSet::new();
    for entry in raw_keys {
        let key = entry.as_str().ok_or_else(|| {
            FindingsError::new("state_file_invalid", "reported_keys must hold strings")
        })?;
        if !is_valid_finding_key(key) || !seen.insert(key) {
            return Err(FindingsError::new(
                "state_file_invalid",
                "reported_keys must be unique 32-hex finding keys",
            ));
        }
        keys.push(key.to_owned());
    }
    Ok(keys)
}

fn state_parent_and_name(path: &Path) -> Result<(&Path, String), FindingsError> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| FindingsError::new("state_file_invalid", "state file path has no name"))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok((parent, name.to_owned()))
}

fn temp_prefix_for(state_name: &str) -> String {
    format!(".{state_name}.rsia-findings.tmp.")
}

fn sync_file(file: &File) -> io::Result<()> {
    file.sync_all()
}

fn sync_dir(dir_path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let dir = File::open(dir_path)?;
        dir.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir_path;
    }
    Ok(())
}

/// Atomically writes `keys` (capped at `MAX_STATE_KEYS` and `MAX_STATE_FILE_BYTES`)
/// to `path` with mode `0600` by writing to a sibling temporary file, fsyncing
/// the file, renaming into place, and fsyncing the parent directory.
pub fn write_state_file(path: &Path, keys: &[String]) -> Result<(), FindingsError> {
    write_state_file_with_limit(path, keys, MAX_STATE_FILE_BYTES)
}

fn write_state_file_with_limit(
    path: &Path,
    keys: &[String],
    max_bytes: u64,
) -> Result<(), FindingsError> {
    if keys.len() > MAX_STATE_KEYS {
        return Err(FindingsError::new(
            "state_file_invalid",
            "cannot store more than 1000 keys",
        ));
    }
    let mut seen = BTreeSet::new();
    for key in keys {
        if !is_valid_finding_key(key) || !seen.insert(key.as_str()) {
            return Err(FindingsError::new(
                "state_file_invalid",
                "reported_keys must be unique 32-hex finding keys",
            ));
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_file()
    {
        return Err(FindingsError::new(
            "state_file_invalid",
            "state file target is not a regular file",
        ));
    }
    let (parent, state_name) = state_parent_and_name(path)?;
    let mut json_keys = Vec::with_capacity(keys.len());
    for key in keys {
        json_keys.push(JsonValue::String(key.clone()));
    }
    let doc = JsonValue::Object(vec![
        ("reported_keys".to_owned(), JsonValue::Array(json_keys)),
        (
            "version".to_owned(),
            JsonValue::Number(STATE_VERSION.to_owned()),
        ),
    ]);
    let mut payload = String::new();
    write_json(&doc, &mut payload);
    payload.push('\n');
    if payload.len() as u64 > max_bytes {
        return Err(FindingsError::new(
            "state_file_invalid",
            "serialized state file exceeds size limit",
        ));
    }

    let (tmp_path, mut tmp_file) = create_private_temp_file(parent, &state_name)?;
    let write_res = (|| -> io::Result<()> {
        let bytes = payload.as_bytes();
        #[cfg(test)]
        if let Ok(ready_path) = std::env::var("RSIA_TEST_CRASH_READY_FILE") {
            let half = bytes.len() / 2;
            tmp_file.write_all(&bytes[..half])?;
            tmp_file.flush()?;
            let _ = fs::write(ready_path, b"ready");
            thread::sleep(Duration::from_secs(30));
            tmp_file.write_all(&bytes[half..])?;
        } else {
            tmp_file.write_all(bytes)?;
        }
        #[cfg(not(test))]
        tmp_file.write_all(bytes)?;
        sync_file(&tmp_file)?;
        #[cfg(unix)]
        tmp_file.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(())
    })();
    drop(tmp_file);
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(FindingsError::new(
            "state_file_write_failed",
            "failed writing temporary state file",
        ));
    }
    if fs::rename(&tmp_path, path).is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(FindingsError::new(
            "state_file_write_failed",
            "failed renaming temporary state file into place",
        ));
    }
    if sync_dir(parent).is_err() {
        return Err(FindingsError::new(
            "state_file_write_failed",
            "failed syncing parent directory after renaming state file",
        ));
    }
    Ok(())
}

fn create_private_temp_file(
    parent: &Path,
    state_name: &str,
) -> Result<(PathBuf, File), FindingsError> {
    let pid = std::process::id();
    let prefix = temp_prefix_for(state_name);
    for _ in 0..32 {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!("{prefix}{pid}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600).custom_flags(OPEN_NOFOLLOW_NONBLOCK);
        match opts.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(_) => {
                return Err(FindingsError::new(
                    "state_file_write_failed",
                    "unable to create temporary state file",
                ));
            }
        }
    }
    Err(FindingsError::new(
        "state_file_write_failed",
        "unable to allocate unique temporary state file",
    ))
}

struct StateLockGuard(File);

impl Drop for StateLockGuard {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn acquire_state_lock(
    state_path: &Path,
    deadline: Instant,
) -> Result<StateLockGuard, FindingsError> {
    let (parent, state_name) = state_parent_and_name(state_path)?;
    let lock_path = parent.join(format!(".{state_name}.lock"));
    let mut create_opts = OpenOptions::new();
    create_opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    create_opts.mode(0o600).custom_flags(OPEN_NOFOLLOW_NONBLOCK);
    let lock_file = match create_opts.open(&lock_path) {
        Ok(file) => {
            // Explicitly set 0600 on newly created lock file via fchmod so strict
            // process umasks (e.g. 0277) cannot create an unreadable lock file.
            #[cfg(unix)]
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|_| {
                    FindingsError::new("state_lock_failed", "unable to set state lock mode")
                })?;
            file
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let mut open_opts = OpenOptions::new();
            open_opts.read(true).write(true);
            #[cfg(unix)]
            open_opts.custom_flags(OPEN_NOFOLLOW_NONBLOCK);
            open_opts.open(&lock_path).map_err(|_| {
                FindingsError::new("state_lock_failed", "unable to open state lock file")
            })?
        }
        Err(_) => {
            return Err(FindingsError::new(
                "state_lock_failed",
                "unable to create state lock file",
            ));
        }
    };
    let opened = lock_file.metadata().map_err(|_| {
        FindingsError::new("state_lock_failed", "unable to inspect state lock file")
    })?;
    if !opened.file_type().is_file() {
        return Err(FindingsError::new(
            "state_lock_failed",
            "state lock path is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        let expected_uid = current_process_uid()
            .map_err(|_| FindingsError::new("state_lock_failed", "unable to check lock owner"))?;
        if opened.uid() != expected_uid || (opened.permissions().mode() & 0o7777) != 0o600 {
            return Err(FindingsError::new(
                "state_lock_failed",
                "state lock file must be owned by current user with mode 0600",
            ));
        }
    }
    loop {
        match lock_file.try_lock() {
            Ok(()) => return Ok(StateLockGuard(lock_file)),
            Err(TryLockError::WouldBlock) => {
                let now = Instant::now();
                if now >= deadline {
                    return Err(FindingsError::new(
                        "state_lock_timeout",
                        "timed out waiting for state file lock",
                    ));
                }
                thread::sleep((deadline - now).min(Duration::from_millis(10)));
            }
            Err(TryLockError::Error(_)) => {
                return Err(FindingsError::new(
                    "state_lock_failed",
                    "unable to lock state file",
                ));
            }
        }
    }
}

fn cleanup_leftover_temp_files(state_path: &Path) {
    let Ok((parent, state_name)) = state_parent_and_name(state_path) else {
        return;
    };
    let prefix = temp_prefix_for(&state_name);
    #[cfg(unix)]
    let expected_uid = match current_process_uid() {
        Ok(uid) => uid,
        Err(_) => return,
    };
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(&prefix) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        #[cfg(unix)]
        if meta.uid() != expected_uid {
            continue;
        }
        let _ = fs::remove_file(&path);
    }
}

/// Default per-I/O socket timeout for HTTP operations.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(4);
/// Default total wall-clock timeout for a full `rsia findings` HTTP fetch across all pages.
pub const DEFAULT_TOTAL_TIMEOUT: Duration = Duration::from_secs(30);
/// Default timeout for a single `--on-new` child command invocation.
pub const DEFAULT_ON_NEW_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum length of a single HTTP chunk-size line (including extensions).
const MAX_CHUNK_LINE_BYTES: usize = 256;
/// Maximum cumulative wire bytes accepted while decoding a chunked response.
const MAX_CHUNKED_WIRE_BYTES: usize = MAX_RESPONSE_BYTES + 64 * 1024;

/// Usage and behavior documentation for `rsia findings` (plan2:H3-05).
pub const HELP_TEXT: &str = concat!(
    "Usage: rsia findings --endpoint <url> --observer-token-file <path> ",
    "[--severity warn|critical] [--state-file <path>] [--on-new <command>]\n\n",
    "Queries POST /v1/manage/view.findings.list on a loopback endpoint only ",
    "(http://127.0.0.1:<port> or http://[::1]:<port>) and writes items JSON to stdout.\n\n",
    "Options:\n",
    "  --endpoint <url>             Loopback HTTP origin of rsia serve.\n",
    "  --observer-token-file <path> Mode-0600 regular file owned by current user.\n",
    "  --severity <warn|critical>   Threshold for exit code 1 and --on-new.\n",
    "                               Default (and --severity warn): unacked warn or critical.\n",
    "                               --severity critical: unacked critical only.\n",
    "  --state-file <path>          Mode-0600 locked JSON state file (version 1, up to 1,000\n",
    "                               keys, oldest-first eviction, updated only when --on-new\n",
    "                               exits 0).\n",
    "  --on-new <command>           Executed once via `sh -c` (Unix) when unseen matching\n",
    "                               unacked findings exist, with their JSON on stdin, stdout\n",
    "                               discarded, stderr inherited, and a 30s timeout.\n\n",
    "Exit codes:\n",
    "  0  No matching unacknowledged findings.\n",
    "  1  At least one matching unacknowledged finding is present.\n",
    "  2  Invalid arguments, token/state/HTTP/format error, or --on-new failure/timeout.\n",
    "  3  Server unreachable or total request timeout exceeded.\n"
);

/// Returns the `--help` text for `rsia findings`.
pub fn help_text() -> &'static str {
    HELP_TEXT
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunTimeouts {
    pub io_timeout: Duration,
    pub total_timeout: Duration,
    pub on_new_timeout: Duration,
}

impl Default for RunTimeouts {
    fn default() -> Self {
        Self {
            io_timeout: DEFAULT_IO_TIMEOUT,
            total_timeout: DEFAULT_TOTAL_TIMEOUT,
            on_new_timeout: DEFAULT_ON_NEW_TIMEOUT,
        }
    }
}

/// Runs `rsia findings` end to end with the default timeouts.
pub fn run_findings(
    options: &FindingsOptions,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    run_findings_with_timeouts(options, RunTimeouts::default(), stdout, stderr)
}

/// Runs `rsia findings` end to end with a caller-specified transport timeout.
pub fn run_findings_with_timeout(
    options: &FindingsOptions,
    timeout: Duration,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    run_findings_with_timeouts(
        options,
        RunTimeouts {
            io_timeout: timeout,
            total_timeout: timeout.max(DEFAULT_TOTAL_TIMEOUT),
            on_new_timeout: DEFAULT_ON_NEW_TIMEOUT,
        },
        stdout,
        stderr,
    )
}

/// Runs `rsia findings` end to end with caller-specified I/O, total HTTP, and
/// `--on-new` timeouts.
pub fn run_findings_with_timeouts(
    options: &FindingsOptions,
    timeouts: RunTimeouts,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let (addr, host) = match parse_loopback_endpoint(&options.endpoint) {
        Ok(parsed) => parsed,
        Err(err) => {
            let _ = writeln!(stderr, "{err}");
            return EXIT_ERROR;
        }
    };
    let token = match read_observer_token(&options.observer_token_file) {
        Ok(tok) => tok,
        Err(err) => {
            let _ = writeln!(stderr, "{err}");
            return EXIT_ERROR;
        }
    };

    let state_lock = match &options.state_file {
        Some(path) => {
            let lock_deadline = Instant::now()
                + timeouts
                    .total_timeout
                    .saturating_add(timeouts.on_new_timeout);
            let lock = match acquire_state_lock(path, lock_deadline) {
                Ok(lock) => lock,
                Err(err) => {
                    let _ = writeln!(stderr, "{err}");
                    return EXIT_ERROR;
                }
            };
            cleanup_leftover_temp_files(path);
            Some(lock)
        }
        None => None,
    };

    let reported_before = match &options.state_file {
        Some(path) => match read_state_file(path) {
            Ok(keys) => Some(keys),
            Err(err) => {
                drop(state_lock);
                let _ = writeln!(stderr, "{err}");
                return EXIT_ERROR;
            }
        },
        None => None,
    };

    let fetch_deadline = Instant::now() + timeouts.total_timeout;
    let fetched = match fetch_all_findings(addr, &host, &token, timeouts.io_timeout, fetch_deadline)
    {
        Ok(result) => result,
        Err(FetchError::Unreachable) => {
            drop(state_lock);
            let _ = writeln!(stderr, "serve_unreachable: failed to reach rsia serve");
            return EXIT_UNREACHABLE;
        }
        Err(FetchError::Failed(err)) => {
            drop(state_lock);
            let _ = writeln!(stderr, "{err}");
            return EXIT_ERROR;
        }
    };

    let mut rendered_items = String::new();
    write_json(
        &JsonValue::Array(fetched.items.clone()),
        &mut rendered_items,
    );

    // Defer `--on-new` and state-file write errors until after releasing the
    // state lock and printing `items` JSON + any `truncated_kinds` warning.
    let mut deferred_error: Option<FindingsError> = None;

    if let Some(cmd) = &options.on_new {
        let new_indices = select_new_finding_indices(
            &fetched.summaries,
            options.severity,
            reported_before.as_deref(),
        );
        if !new_indices.is_empty() {
            let new_items: Vec<JsonValue> = new_indices
                .iter()
                .map(|&idx| fetched.items[idx].clone())
                .collect();
            let mut stdin_json = String::new();
            write_json(&JsonValue::Array(new_items), &mut stdin_json);
            stdin_json.push('\n');
            match run_on_new_command(cmd, stdin_json.as_bytes(), timeouts.on_new_timeout) {
                Err(err) => {
                    deferred_error = Some(err);
                }
                Ok(()) => {
                    if let Some(state_path) = &options.state_file {
                        let newly_reported: Vec<String> = new_indices
                            .iter()
                            .map(|&idx| fetched.summaries[idx].finding_key.clone())
                            .collect();
                        let merged = merge_reported_keys(
                            reported_before.as_deref().unwrap_or(&[]),
                            &newly_reported,
                        );
                        if let Err(err) = write_state_file(state_path, &merged) {
                            deferred_error = Some(err);
                        }
                    }
                }
            }
        }
    }

    // Release the state lock before writing to stdout/stderr so a blocked
    // downstream pipe cannot hold the lock indefinitely.
    drop(state_lock);

    let stdout_failed = writeln!(stdout, "{rendered_items}").is_err();
    if stdout_failed {
        let _ = writeln!(stderr, "stdout_write_failed: unable to write findings JSON");
    }

    if !fetched.truncated_kinds.is_empty() {
        let kinds: Vec<String> = fetched
            .truncated_kinds
            .iter()
            .map(|k| sanitize_stderr_token(k))
            .collect();
        let _ = writeln!(
            stderr,
            "warning: findings truncated for kinds [{}]; additional findings may not be listed",
            kinds.join(", ")
        );
    }

    if let Some(err) = deferred_error {
        let _ = writeln!(stderr, "{err}");
        return EXIT_ERROR;
    }

    if stdout_failed {
        return EXIT_ERROR;
    }

    evaluate_exit_code(&fetched.summaries, options.severity, true)
}

#[cfg(unix)]
fn kill_process_group(pgid: u32) {
    // Kill the dedicated process group before reaping the group leader so the
    // pgid cannot be reused by an unrelated process.
    let _ = Command::new("sh")
        .args([
            "-c",
            r#"kill -KILL -- "-$0" 2>/dev/null || kill -KILL "-$0" 2>/dev/null || true"#,
            &pgid.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// Runs the user-supplied `--on-new` command via `sh -c` on Unix (`cmd /C` on
/// non-Unix) in its own process group (`process_group(0)` on Unix), writing
/// `stdin_bytes` on a detached background thread so a non-reading child or
/// background stdin holder never blocks timeout enforcement or exit. Child
/// stdout is discarded and child stderr is inherited directly. On timeout or
/// wait failure, the entire process group is terminated before reaping the
/// leader; on normal exit, the process group is left untouched.
fn run_on_new_command(
    command: &str,
    stdin_bytes: &[u8],
    timeout: Duration,
) -> Result<(), FindingsError> {
    #[cfg(unix)]
    let mut cmd = {
        let mut c = Command::new("sh");
        c.args(["-c", command]);
        c.process_group(0);
        c
    };
    #[cfg(not(unix))]
    let mut cmd = {
        let mut c = Command::new("cmd");
        c.args(["/C", command]);
        c
    };
    // Keep child stdout isolated so user command output never corrupts findings JSON,
    // while letting child stderr flow directly through to the caller.
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    let mut child = cmd
        .spawn()
        .map_err(|_| FindingsError::new("on_new_failed", "unable to spawn --on-new command"))?;
    #[cfg(unix)]
    let pgid = child.id();
    if let Some(mut child_stdin) = child.stdin.take() {
        let payload = stdin_bytes.to_vec();
        // Detached thread: never join after `sh` exits so a background child
        // inheriting fd 0 cannot hang the caller or bypass timeout/lock release.
        let _ = thread::spawn(move || {
            let _ = child_stdin.write_all(&payload);
        });
    }
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return Err(FindingsError::new(
                        "on_new_failed",
                        "the --on-new command exited with a non-zero status",
                    ));
                }
                return Ok(());
            }
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    #[cfg(unix)]
                    kill_process_group(pgid);
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(FindingsError::new(
                        "on_new_timeout",
                        "the --on-new command timed out",
                    ));
                }
                thread::sleep((deadline - now).min(Duration::from_millis(5)));
            }
            Err(_) => {
                #[cfg(unix)]
                kill_process_group(pgid);
                let _ = child.kill();
                let _ = child.wait();
                return Err(FindingsError::new(
                    "on_new_failed",
                    "unable to wait for --on-new command",
                ));
            }
        }
    }
}

enum FetchError {
    Unreachable,
    Failed(FindingsError),
}

struct FetchedFindings {
    items: Vec<JsonValue>,
    summaries: Vec<FindingSummary>,
    truncated_kinds: BTreeSet<String>,
}

fn remaining_budget(deadline: Instant, io_timeout: Duration) -> Result<Duration, FetchError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(FetchError::Unreachable);
    }
    Ok((deadline - now).min(io_timeout))
}

fn json_contains_secret(value: &JsonValue, secret: &str) -> bool {
    if secret.is_empty() {
        return false;
    }
    match value {
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => false,
        JsonValue::String(s) => s.contains(secret),
        JsonValue::Array(items) => items.iter().any(|v| json_contains_secret(v, secret)),
        JsonValue::Object(entries) => entries
            .iter()
            .any(|(k, v)| k.contains(secret) || json_contains_secret(v, secret)),
    }
}

fn is_nonneg_json_int(num: &str) -> bool {
    !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) && num.parse::<u64>().is_ok()
}

fn fetch_all_findings(
    addr: SocketAddr,
    host: &str,
    token: &str,
    io_timeout: Duration,
    deadline: Instant,
) -> Result<FetchedFindings, FetchError> {
    let mut all_items = Vec::new();
    let mut all_summaries = Vec::new();
    let mut all_truncated_kinds = BTreeSet::new();
    let mut cursor: Option<String> = None;
    let mut seen_cursors = BTreeSet::new();

    for _ in 0..MAX_PAGES {
        let mut body = String::new();
        match &cursor {
            None => body.push_str(&format!(r#"{{"page_size":{VIEW_PAGE_SIZE}}}"#)),
            Some(c) => {
                let fields = vec![
                    ("cursor".to_owned(), JsonValue::String(c.clone())),
                    (
                        "page_size".to_owned(),
                        JsonValue::Number(VIEW_PAGE_SIZE.to_string()),
                    ),
                ];
                write_json(&JsonValue::Object(fields), &mut body);
            }
        }
        let raw = post_view_page(addr, host, token, body.as_bytes(), io_timeout, deadline)?;
        if contains_subslice(&raw, token.as_bytes()) {
            return Err(FetchError::Failed(FindingsError::new(
                "upstream_response_invalid",
                "server response rejected",
            )));
        }
        let text = std::str::from_utf8(&raw).map_err(|_| {
            FetchError::Failed(FindingsError::new(
                "upstream_response_invalid",
                "server response is not UTF-8",
            ))
        })?;
        let parsed = parse_json(text).map_err(|_| {
            FetchError::Failed(FindingsError::new(
                "upstream_response_invalid",
                "server response is not valid JSON",
            ))
        })?;
        if json_contains_secret(&parsed, token) {
            return Err(FetchError::Failed(FindingsError::new(
                "upstream_response_invalid",
                "server response rejected",
            )));
        }
        let obj = parsed.as_object().ok_or_else(|| {
            FetchError::Failed(FindingsError::new(
                "upstream_response_invalid",
                "server response must be a JSON object",
            ))
        })?;
        let as_of_ms = get_field(obj, "as_of_ms")
            .and_then(JsonValue::as_number)
            .ok_or_else(|| {
                FetchError::Failed(FindingsError::new(
                    "upstream_response_invalid",
                    "server response missing as_of_ms",
                ))
            })?;
        if !is_nonneg_json_int(as_of_ms) {
            return Err(FetchError::Failed(FindingsError::new(
                "upstream_response_invalid",
                "server response has invalid as_of_ms",
            )));
        }
        let truncated_kinds = get_field(obj, "truncated_kinds")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| {
                FetchError::Failed(FindingsError::new(
                    "upstream_response_invalid",
                    "server response missing truncated_kinds",
                ))
            })?;
        for kind in truncated_kinds {
            let kind_str = kind
                .as_str()
                .filter(|s| is_valid_kind_name(s))
                .ok_or_else(|| {
                    FetchError::Failed(FindingsError::new(
                        "upstream_response_invalid",
                        "server response has invalid truncated_kinds entry",
                    ))
                })?;
            all_truncated_kinds.insert(kind_str.to_owned());
        }
        let items = get_field(obj, "items")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| {
                FetchError::Failed(FindingsError::new(
                    "upstream_response_invalid",
                    "server response missing items array",
                ))
            })?;
        for item in items {
            let summary = parse_finding_summary(item).map_err(FetchError::Failed)?;
            all_summaries.push(summary);
            all_items.push(item.clone());
        }
        let next_cursor = match get_field(obj, "next_cursor") {
            Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) if !s.is_empty() => Some(s.clone()),
            _ => {
                return Err(FetchError::Failed(FindingsError::new(
                    "upstream_response_invalid",
                    "server response has invalid next_cursor",
                )));
            }
        };
        match next_cursor {
            None => {
                return Ok(FetchedFindings {
                    items: all_items,
                    summaries: all_summaries,
                    truncated_kinds: all_truncated_kinds,
                });
            }
            Some(next) => {
                if !seen_cursors.insert(next.clone()) {
                    return Err(FetchError::Failed(FindingsError::new(
                        "upstream_response_invalid",
                        "server returned a repeated pagination cursor",
                    )));
                }
                cursor = Some(next);
            }
        }
    }
    Err(FetchError::Failed(FindingsError::new(
        "upstream_response_invalid",
        "server exceeded maximum pagination depth",
    )))
}

fn parse_finding_summary(item: &JsonValue) -> Result<FindingSummary, FindingsError> {
    let invalid = || {
        FindingsError::new(
            "upstream_response_invalid",
            "finding item is missing or has invalid required fields",
        )
    };
    let obj = item.as_object().ok_or_else(invalid)?;
    let finding_key = get_field(obj, "finding_key")
        .and_then(JsonValue::as_str)
        .filter(|s| is_valid_finding_key(s))
        .ok_or_else(invalid)?;
    let severity = get_field(obj, "severity")
        .and_then(JsonValue::as_str)
        .and_then(Severity::parse)
        .ok_or_else(invalid)?;
    let acked = get_field(obj, "acked")
        .and_then(JsonValue::as_bool)
        .ok_or_else(invalid)?;
    Ok(FindingSummary {
        finding_key: finding_key.to_owned(),
        severity,
        acked,
    })
}

fn read_with_deadline(
    stream: &mut TcpStream,
    buf: &mut [u8],
    io_timeout: Duration,
    deadline: Instant,
) -> Result<usize, FetchError> {
    loop {
        let budget = remaining_budget(deadline, io_timeout)?;
        let _ = stream.set_read_timeout(Some(budget));
        match stream.read(buf) {
            Ok(n) => return Ok(n),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(FetchError::Unreachable),
        }
    }
}

fn write_all_with_deadline(
    stream: &mut TcpStream,
    mut bytes: &[u8],
    io_timeout: Duration,
    deadline: Instant,
) -> Result<(), FetchError> {
    while !bytes.is_empty() {
        let budget = remaining_budget(deadline, io_timeout)?;
        let _ = stream.set_write_timeout(Some(budget));
        match stream.write(bytes) {
            Ok(0) => return Err(FetchError::Unreachable),
            Ok(n) => bytes = &bytes[n..],
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(FetchError::Unreachable),
        }
    }
    Ok(())
}

fn post_view_page(
    addr: SocketAddr,
    host: &str,
    token: &str,
    body: &[u8],
    io_timeout: Duration,
    deadline: Instant,
) -> Result<Vec<u8>, FetchError> {
    let connect_budget = remaining_budget(deadline, io_timeout)?;
    let mut stream =
        TcpStream::connect_timeout(&addr, connect_budget).map_err(|_| FetchError::Unreachable)?;

    let request = format!(
        "POST {FINDINGS_VIEW_PATH} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    write_all_with_deadline(&mut stream, request.as_bytes(), io_timeout, deadline)?;
    write_all_with_deadline(&mut stream, body, io_timeout, deadline)?;
    let _ = stream.flush();

    // Read headers bounded strictly by MAX_HEADER_BYTES.
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_subslice(&raw, b"\r\n\r\n") {
            if pos > MAX_HEADER_BYTES {
                return Err(FetchError::Failed(FindingsError::new(
                    "upstream_response_invalid",
                    "server response headers exceed size limit",
                )));
            }
            break pos;
        }
        if raw.len() > MAX_HEADER_BYTES + 4 {
            return Err(FetchError::Failed(FindingsError::new(
                "upstream_response_invalid",
                "server response headers exceed size limit",
            )));
        }
        let n = read_with_deadline(&mut stream, &mut buf, io_timeout, deadline)?;
        if n == 0 {
            return if raw.is_empty() {
                Err(FetchError::Unreachable)
            } else {
                Err(FetchError::Failed(FindingsError::new(
                    "upstream_response_invalid",
                    "server closed connection before response headers completed",
                )))
            };
        }
        raw.extend_from_slice(&buf[..n]);
    };

    let header_text = std::str::from_utf8(&raw[..header_end]).map_err(|_| {
        FetchError::Failed(FindingsError::new(
            "upstream_response_invalid",
            "server response headers are not valid UTF-8",
        ))
    })?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().ok_or_else(|| {
        FetchError::Failed(FindingsError::new(
            "upstream_response_invalid",
            "missing HTTP status line",
        ))
    })?;
    let status = parse_status_code(status_line).ok_or_else(|| {
        FetchError::Failed(FindingsError::new(
            "upstream_response_invalid",
            "malformed HTTP status line",
        ))
    })?;
    if status != 200 {
        return Err(FetchError::Failed(FindingsError::new(
            "upstream_http_error",
            format!("server returned HTTP {status}"),
        )));
    }

    let mut content_length: Option<usize> = None;
    let mut transfer_encoding_seen = false;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(FetchError::Failed(FindingsError::new(
                "upstream_response_invalid",
                "malformed HTTP header line",
            )));
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(FetchError::Failed(FindingsError::new(
                    "upstream_response_invalid",
                    "duplicate Content-Length header",
                )));
            }
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(FetchError::Failed(FindingsError::new(
                    "upstream_response_invalid",
                    "invalid Content-Length header",
                )));
            }
            let parsed: usize = value.parse().map_err(|_| {
                FetchError::Failed(FindingsError::new(
                    "upstream_response_invalid",
                    "invalid Content-Length header",
                ))
            })?;
            if parsed > MAX_RESPONSE_BYTES {
                return Err(FetchError::Failed(FindingsError::new(
                    "upstream_too_large",
                    "server response exceeds 512 KiB",
                )));
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if transfer_encoding_seen {
                return Err(FetchError::Failed(FindingsError::new(
                    "upstream_response_invalid",
                    "duplicate Transfer-Encoding header",
                )));
            }
            transfer_encoding_seen = true;
            if !value.eq_ignore_ascii_case("chunked") {
                return Err(FetchError::Failed(FindingsError::new(
                    "upstream_response_invalid",
                    "unsupported Transfer-Encoding header",
                )));
            }
            chunked = true;
        }
    }

    if content_length.is_some() && transfer_encoding_seen {
        return Err(FetchError::Failed(FindingsError::new(
            "upstream_response_invalid",
            "conflicting Content-Length and Transfer-Encoding headers",
        )));
    }

    let remainder = raw[header_end + 4..].to_vec();
    if chunked {
        read_chunked_body(&mut stream, remainder, io_timeout, deadline)
    } else if let Some(expected) = content_length {
        read_exact_bounded_body(&mut stream, remainder, expected, io_timeout, deadline)
    } else {
        read_eof_bounded_body(&mut stream, remainder, io_timeout, deadline)
    }
}

fn parse_status_code(status_line: &str) -> Option<u16> {
    let rest = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))?;
    let code = rest.get(..3)?;
    if !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if rest.len() > 3 && rest.as_bytes()[3] != b' ' {
        return None;
    }
    code.parse().ok()
}

fn read_exact_bounded_body(
    stream: &mut TcpStream,
    mut body: Vec<u8>,
    expected: usize,
    io_timeout: Duration,
    deadline: Instant,
) -> Result<Vec<u8>, FetchError> {
    if body.len() > expected {
        return Err(FetchError::Failed(FindingsError::new(
            "upstream_response_invalid",
            "server sent more bytes than Content-Length",
        )));
    }
    let mut buf = [0u8; 4096];
    while body.len() < expected {
        let want = (expected - body.len()).min(buf.len());
        let n = read_with_deadline(stream, &mut buf[..want], io_timeout, deadline)?;
        if n == 0 {
            return Err(FetchError::Failed(FindingsError::new(
                "upstream_response_invalid",
                "server closed connection before Content-Length bytes arrived",
            )));
        }
        body.extend_from_slice(&buf[..n]);
    }
    Ok(body)
}

fn read_eof_bounded_body(
    stream: &mut TcpStream,
    mut body: Vec<u8>,
    io_timeout: Duration,
    deadline: Instant,
) -> Result<Vec<u8>, FetchError> {
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(FetchError::Failed(FindingsError::new(
            "upstream_too_large",
            "server response exceeds 512 KiB",
        )));
    }
    let mut buf = [0u8; 4096];
    loop {
        let n = read_with_deadline(stream, &mut buf, io_timeout, deadline)?;
        if n == 0 {
            return Ok(body);
        }
        body.extend_from_slice(&buf[..n]);
        if body.len() > MAX_RESPONSE_BYTES {
            return Err(FetchError::Failed(FindingsError::new(
                "upstream_too_large",
                "server response exceeds 512 KiB",
            )));
        }
    }
}

fn read_chunked_body(
    stream: &mut TcpStream,
    mut wire: Vec<u8>,
    io_timeout: Duration,
    deadline: Instant,
) -> Result<Vec<u8>, FetchError> {
    if wire.len() > MAX_CHUNKED_WIRE_BYTES {
        return Err(FetchError::Failed(FindingsError::new(
            "upstream_too_large",
            "chunked response exceeds wire size limit",
        )));
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut total_wire = wire.len();
    let mut buf = [0u8; 4096];
    let mut ensure = |stream: &mut TcpStream,
                      wire: &mut Vec<u8>,
                      total_wire: &mut usize,
                      need: usize|
     -> Result<(), FetchError> {
        while wire.len() < need {
            let n = read_with_deadline(stream, &mut buf, io_timeout, deadline)?;
            if n == 0 {
                return Err(FetchError::Failed(FindingsError::new(
                    "upstream_response_invalid",
                    "truncated chunked body",
                )));
            }
            *total_wire = total_wire.saturating_add(n);
            if *total_wire > MAX_CHUNKED_WIRE_BYTES {
                return Err(FetchError::Failed(FindingsError::new(
                    "upstream_too_large",
                    "chunked response exceeds wire size limit",
                )));
            }
            wire.extend_from_slice(&buf[..n]);
        }
        Ok(())
    };

    loop {
        let line_end = loop {
            if let Some(rel) = find_subslice(&wire[pos..], b"\r\n") {
                if rel > MAX_CHUNK_LINE_BYTES {
                    return Err(FetchError::Failed(FindingsError::new(
                        "upstream_response_invalid",
                        "chunk size line exceeds limit",
                    )));
                }
                break pos + rel;
            }
            if wire.len() - pos > MAX_CHUNK_LINE_BYTES + 2 {
                return Err(FetchError::Failed(FindingsError::new(
                    "upstream_response_invalid",
                    "chunk size line exceeds limit",
                )));
            }
            let target = wire.len() + 1;
            ensure(stream, &mut wire, &mut total_wire, target)?;
        };
        let size_line = std::str::from_utf8(&wire[pos..line_end]).map_err(|_| {
            FetchError::Failed(FindingsError::new(
                "upstream_response_invalid",
                "invalid chunk size line",
            ))
        })?;
        let hex = size_line.split(';').next().unwrap_or("").trim();
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(FetchError::Failed(FindingsError::new(
                "upstream_response_invalid",
                "malformed chunk size",
            )));
        }
        let size = usize::from_str_radix(hex, 16).map_err(|_| {
            FetchError::Failed(FindingsError::new(
                "upstream_response_invalid",
                "chunk size overflow",
            ))
        })?;
        pos = line_end + 2;
        if size == 0 {
            // Consume bounded trailers until the terminating empty CRLF line.
            let mut trailer_bytes = 0usize;
            loop {
                let trailer_end = loop {
                    if let Some(rel) = find_subslice(&wire[pos..], b"\r\n") {
                        if rel > MAX_HEADER_BYTES
                            || trailer_bytes.saturating_add(rel + 2) > MAX_HEADER_BYTES + 2
                        {
                            return Err(FetchError::Failed(FindingsError::new(
                                "upstream_response_invalid",
                                "chunked trailer exceeds limit",
                            )));
                        }
                        break pos + rel;
                    }
                    if wire.len() - pos > MAX_HEADER_BYTES + 2
                        || trailer_bytes.saturating_add(wire.len() - pos) > MAX_HEADER_BYTES + 2
                    {
                        return Err(FetchError::Failed(FindingsError::new(
                            "upstream_response_invalid",
                            "chunked trailer exceeds limit",
                        )));
                    }
                    let target = wire.len() + 1;
                    ensure(stream, &mut wire, &mut total_wire, target)?;
                };
                if trailer_end == pos {
                    return Ok(out);
                }
                trailer_bytes = trailer_bytes.saturating_add(trailer_end - pos + 2);
                pos = trailer_end + 2;
            }
        }
        if out.len().saturating_add(size) > MAX_RESPONSE_BYTES {
            return Err(FetchError::Failed(FindingsError::new(
                "upstream_too_large",
                "server response exceeds 512 KiB",
            )));
        }
        ensure(stream, &mut wire, &mut total_wire, pos + size + 2)?;
        if &wire[pos + size..pos + size + 2] != b"\r\n" {
            return Err(FetchError::Failed(FindingsError::new(
                "upstream_response_invalid",
                "missing CRLF after chunk payload",
            )));
        }
        out.extend_from_slice(&wire[pos..pos + size]);
        pos += size + 2;
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && find_subslice(haystack, needle).is_some()
}

// ---------------------------------------------------------------------------
// Minimal strict RFC 8259 JSON parser and serializer (std-only, zero unsafe)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    fn as_number(&self) -> Option<&str> {
        match self {
            Self::Number(n) => Some(n.as_str()),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            Self::Object(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }
}

fn get_field<'a>(obj: &'a [(String, JsonValue)], name: &str) -> Option<&'a JsonValue> {
    obj.iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

fn parse_json(input: &str) -> Result<JsonValue, ()> {
    let mut parser = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(());
    }
    Ok(value)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, ()> {
        if depth > MAX_JSON_DEPTH {
            return Err(());
        }
        self.skip_ws();
        match self.peek().ok_or(())? {
            b'"' => self.parse_string().map(JsonValue::String),
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b't' => self.expect_literal(b"true").map(|()| JsonValue::Bool(true)),
            b'f' => self
                .expect_literal(b"false")
                .map(|()| JsonValue::Bool(false)),
            b'n' => self.expect_literal(b"null").map(|()| JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonValue::Number),
            _ => Err(()),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), ()> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(())
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, ()> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(());
            }
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return Err(());
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(());
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            entries.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(entries));
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, ()> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        if self.peek() != Some(b'"') {
            return Err(());
        }
        self.pos += 1;
        let mut out = String::new();
        let mut chunk_start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                let slice =
                    std::str::from_utf8(&self.bytes[chunk_start..self.pos]).map_err(|_| ())?;
                out.push_str(slice);
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(());
            }
            if b == b'\\' {
                let slice =
                    std::str::from_utf8(&self.bytes[chunk_start..self.pos]).map_err(|_| ())?;
                out.push_str(slice);
                self.pos += 1;
                let esc = *self.bytes.get(self.pos).ok_or(())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err(());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(());
                            }
                            let cp = 0x10000
                                + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                            out.push(char::from_u32(cp).ok_or(())?);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(());
                        } else {
                            out.push(char::from_u32(u32::from(code)).ok_or(())?);
                        }
                    }
                    _ => return Err(()),
                }
                chunk_start = self.pos;
            } else {
                self.pos += 1;
            }
        }
        Err(())
    }

    fn parse_hex4(&mut self) -> Result<u16, ()> {
        let slice = self.bytes.get(self.pos..self.pos + 4).ok_or(())?;
        let text = std::str::from_utf8(slice).map_err(|_| ())?;
        if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(());
        }
        self.pos += 4;
        u16::from_str_radix(text, 16).map_err(|_| ())
    }

    fn parse_number(&mut self) -> Result<String, ()> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(()),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(str::to_owned)
            .map_err(|_| ())
    }
}

fn write_json(value: &JsonValue, out: &mut String) {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Number(n) => out.push_str(n),
        JsonValue::String(s) => write_json_string(s, out),
        JsonValue::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json(item, out);
            }
            out.push(']');
        }
        JsonValue::Object(entries) => {
            out.push('{');
            for (i, (key, val)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json_string(key, out);
                out.push(':');
                write_json(val, out);
            }
            out.push('}');
        }
    }
}

fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = fmt::write(out, format_args!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    const TOKEN: &str = "observer-token-9f3c1a7e55b04d2e";
    static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "rsia-findings-{prefix}-{}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn join(&self, name: &str) -> PathBuf {
            self.path.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn write_token(dir: &TempDir, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, bytes).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        let _ = mode;
        path
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    fn item_json(key: &str, severity: &str, acked: bool) -> String {
        let ack = if acked {
            r#"{"actor":"admin","created_at_ms":10}"#
        } else {
            "null"
        };
        format!(
            concat!(
                r#"{{"finding_key":"{}","kind":"budget_low","severity":"{}","#,
                r#""subject_id":"scope.dev","occurrence":"auth-1","#,
                r#""summary":"billing_scope scope.dev used 85% of limit","#,
                r#""since_ms":1000,"acked":{},"ack":{}}}"#
            ),
            key, severity, acked, ack
        )
    }

    fn start_mock_http<F>(handler: F) -> (String, Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>)
    where
        F: Fn(&str, &str, &str) -> String + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen);
        let handle = thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut header_end = None;
                let mut content_length = 0usize;
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if header_end.is_none()
                                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                            {
                                header_end = Some(pos + 4);
                                let headers = String::from_utf8_lossy(&buf[..pos]);
                                for line in headers.lines().skip(1) {
                                    if let Some((k, v)) = line.split_once(':')
                                        && k.trim().eq_ignore_ascii_case("content-length")
                                    {
                                        content_length = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                            if let Some(end) = header_end
                                && buf.len() >= end + content_length
                            {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let raw = String::from_utf8_lossy(&buf).into_owned();
                let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
                let req_line = head.lines().next().unwrap_or("");
                seen_clone.lock().unwrap().push(req_line.to_string());
                let resp = handler(req_line, head, body);
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                if resp.is_empty() {
                    break;
                }
            }
        });
        (format!("http://127.0.0.1:{port}"), seen, handle)
    }

    #[test]
    fn cli_arguments_accept_and_reject() {
        let parsed = parse_args(&[
            "--endpoint",
            "http://127.0.0.1:7788",
            "--observer-token-file",
            "/tmp/obs.tok",
            "--severity",
            "critical",
            "--state-file",
            "/tmp/state.json",
            "--on-new",
            "cat > /tmp/out",
        ])
        .unwrap();
        assert_eq!(parsed.endpoint, "http://127.0.0.1:7788");
        assert_eq!(parsed.observer_token_file, PathBuf::from("/tmp/obs.tok"));
        assert_eq!(parsed.severity, Some(SeverityFilter::Critical));
        assert_eq!(parsed.state_file, Some(PathBuf::from("/tmp/state.json")));
        assert_eq!(parsed.on_new.as_deref(), Some("cat > /tmp/out"));

        for bad in [
            &[][..],
            &["--endpoint", "http://127.0.0.1:7788"][..],
            &["--observer-token-file", "/tmp/t"][..],
            &[
                "--endpoint",
                "http://127.0.0.1:7788",
                "--observer-token-file",
                "/tmp/t",
                "--severity",
                "info",
            ][..],
            &[
                "--endpoint",
                "http://127.0.0.1:7788",
                "--observer-token-file",
                "/tmp/t",
                "--unknown",
                "x",
            ][..],
            &[
                "--endpoint",
                "http://127.0.0.1:7788",
                "--endpoint",
                "http://127.0.0.1:7789",
                "--observer-token-file",
                "/tmp/t",
            ][..],
            &[
                "--endpoint",
                "http://127.0.0.1:7788",
                "--observer-token-file",
                "/tmp/t",
                "--on-new",
                "",
            ][..],
            &[
                "--endpoint",
                "http://127.0.0.1:7788",
                "--observer-token-file",
                "/tmp/t",
                "--state-file",
            ][..],
            &[
                "--endpoint",
                "http://example.invalid:7788",
                "--observer-token-file",
                "/tmp/t",
            ][..],
        ] {
            assert!(parse_args(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn endpoint_allows_loopback_literals_only() {
        let (v4, host_v4) = parse_loopback_endpoint("http://127.0.0.1:7788").unwrap();
        assert_eq!(v4.port(), 7788);
        assert_eq!(host_v4, "127.0.0.1:7788");
        let (v6, host_v6) = parse_loopback_endpoint("http://[::1]:7788").unwrap();
        assert_eq!(v6.port(), 7788);
        assert_eq!(host_v6, "[::1]:7788");

        for bad in [
            "https://127.0.0.1:7788",
            "http://localhost:7788",
            "http://127.0.0.2:7788",
            "http://192.168.1.2:7788",
            "http://0.0.0.0:7788",
            "http://127.0.0.1:0",
            "http://127.0.0.1:07788",
            "http://127.0.0.1:65536",
            "http://127.0.0.1:7788/",
            "http://127.0.0.1:7788/v1",
            "http://user@127.0.0.1:7788",
            "http://::1:7788",
            "http://127.0.0.1",
        ] {
            assert!(parse_loopback_endpoint(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn token_file_matches_packaged_identity_vectors_and_mode_rules() {
        let dir = TempDir::new("tok");
        let raw = include_str!(
            "../../../docs/phase2/norms/n8-client-local-formats/vectors/identity.json"
        );
        let parsed = parse_json(raw).unwrap();
        let cases = get_field(parsed.as_object().unwrap(), "token_cases")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(cases.len(), 13);
        for case in cases {
            let obj = case.as_object().unwrap();
            let name = get_field(obj, "name").unwrap().as_str().unwrap();
            let hex = get_field(obj, "file_content_hex")
                .unwrap()
                .as_str()
                .unwrap();
            let expected_valid = get_field(obj, "valid").unwrap().as_bool().unwrap();
            let bytes = decode_hex(hex);
            let path = write_token(&dir, &format!("{name}.tok"), &bytes, 0o600);
            assert_eq!(read_observer_token(&path).is_ok(), expected_valid, "{name}");
        }

        #[cfg(unix)]
        {
            for bad_mode in [0o644, 0o640, 0o604, 0o400, 0o700] {
                let p = write_token(&dir, &format!("m-{bad_mode}"), TOKEN.as_bytes(), bad_mode);
                assert!(read_observer_token(&p).is_err(), "{bad_mode:o}");
            }
            let valid = write_token(&dir, "real.tok", TOKEN.as_bytes(), 0o600);
            let link = dir.join("link.tok");
            symlink(&valid, &link).unwrap();
            assert!(read_observer_token(&link).is_err());
        }
        assert!(read_observer_token(&dir.join("missing.tok")).is_err());
    }

    #[test]
    fn packaged_findings_cli_vectors_exit_codes_and_on_new() {
        let raw = include_str!(
            "../../../docs/phase2/norms/n8-client-local-formats/vectors/findings-cli.json"
        );
        let doc = parse_json(raw).unwrap();
        let root = doc.as_object().unwrap();

        let exit_cases = get_field(root, "exit_cases").unwrap().as_array().unwrap();
        assert_eq!(exit_cases.len(), 10);
        for case in exit_cases {
            let obj = case.as_object().unwrap();
            let name = get_field(obj, "name").unwrap().as_str().unwrap();
            let reachable = get_field(obj, "serve_reachable")
                .unwrap()
                .as_bool()
                .unwrap();
            let severity = match get_field(obj, "severity_arg").unwrap() {
                JsonValue::Null => None,
                JsonValue::String(s) if s == "critical" => Some(SeverityFilter::Critical),
                JsonValue::String(s) if s == "warn" => Some(SeverityFilter::Warn),
                other => panic!("unexpected severity_arg: {other:?}"),
            };
            let expected: i32 = match get_field(obj, "exit_code").unwrap() {
                JsonValue::Number(n) => n.parse().unwrap(),
                other => panic!("unexpected exit_code: {other:?}"),
            };
            let items: Vec<FindingSummary> = get_field(obj, "items")
                .and_then(JsonValue::as_array)
                .map(|arr| {
                    arr.iter()
                        .map(|v| parse_finding_summary(v).unwrap())
                        .collect()
                })
                .unwrap_or_default();
            assert_eq!(
                evaluate_exit_code(&items, severity, reachable),
                expected,
                "{name}"
            );
        }

        let on_new_cases = get_field(root, "on_new_cases").unwrap().as_array().unwrap();
        assert_eq!(on_new_cases.len(), 7);
        for case in on_new_cases {
            let obj = case.as_object().unwrap();
            let name = get_field(obj, "name").unwrap().as_str().unwrap();
            let has_state = get_field(obj, "state_file").unwrap().as_bool().unwrap();
            let reported_before: Option<Vec<String>> = if has_state {
                Some(
                    get_field(obj, "reported_before")
                        .unwrap()
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| v.as_str().unwrap().to_owned())
                        .collect(),
                )
            } else {
                None
            };
            let items: Vec<FindingSummary> = get_field(obj, "items")
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .map(|v| parse_finding_summary(v).unwrap())
                .collect();
            let want_runs: usize = match get_field(obj, "runs").unwrap() {
                JsonValue::Number(n) => n.parse().unwrap(),
                other => panic!("unexpected runs: {other:?}"),
            };
            let want_keys: BTreeSet<&str> = get_field(obj, "stdin_keys_set")
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();

            let indices = select_new_finding_indices(&items, None, reported_before.as_deref());
            let got_runs = usize::from(!indices.is_empty());
            let got_keys: BTreeSet<&str> = indices
                .iter()
                .map(|&i| items[i].finding_key.as_str())
                .collect();
            assert_eq!(got_runs, want_runs, "{name}");
            assert_eq!(got_keys, want_keys, "{name}");
        }
    }

    #[test]
    fn state_file_enforces_0600_cap_1000_and_atomic_write() {
        let dir = TempDir::new("state");
        let state = dir.join("reported.json");
        assert_eq!(read_state_file(&state).unwrap(), Vec::<String>::new());

        let initial: Vec<String> = (0..1_050).map(|i| format!("{i:032x}")).collect();
        let merged = merge_reported_keys(&[], &initial);
        assert_eq!(merged.len(), MAX_STATE_KEYS);
        assert_eq!(merged[0], format!("{:032x}", 50));
        assert_eq!(merged[999], format!("{:032x}", 1_049));

        write_state_file(&state, &merged).unwrap();
        #[cfg(unix)]
        {
            let mode = fs::symlink_metadata(&state).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode, 0o600);
        }
        assert_eq!(read_state_file(&state).unwrap(), merged);

        // Overwriting with an invalid >1,000 slice refuses and leaves existing file intact.
        assert!(write_state_file(&state, &initial).is_err());
        assert_eq!(read_state_file(&state).unwrap(), merged);

        // No leftover temporary file in directory after atomic rename.
        let names: Vec<String> = fs::read_dir(&dir.path)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["reported.json".to_string()]);

        // Symlink state path is refused for both read and write.
        #[cfg(unix)]
        {
            let link = dir.join("state.link");
            symlink(&state, &link).unwrap();
            assert!(read_state_file(&link).is_err());
            assert!(write_state_file(&link, &[]).is_err());
            // Non-0600 existing state file is refused.
            let open = dir.join("open.json");
            write_state_file(&open, &[]).unwrap();
            fs::set_permissions(&open, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(read_state_file(&open).is_err());
        }
    }

    #[test]
    fn state_file_exact_1000_and_1001_key_boundaries() {
        let dir = TempDir::new("state-exact-boundary");
        let keys_1000: Vec<String> = (0..MAX_STATE_KEYS).map(|i| format!("{i:032x}")).collect();
        let key_1000 = format!("{:032x}", MAX_STATE_KEYS);
        let mut keys_1001 = keys_1000.clone();
        keys_1001.push(key_1000.clone());
        assert_eq!(keys_1000.len(), 1_000);
        assert_eq!(keys_1001.len(), 1_001);

        // 1. merge_reported_keys exact 1,000 (keep all, zero eviction) vs 1,001 (evict oldest 1).
        let merged_999_plus_1 = merge_reported_keys(&keys_1000[..999], &keys_1000[999..]);
        assert_eq!(merged_999_plus_1, keys_1000);

        let merged_1000_plus_0 = merge_reported_keys(&keys_1000, &[]);
        assert_eq!(merged_1000_plus_0, keys_1000);

        // Re-observing an existing key at exact capacity 1,000 must not evict index 0.
        let merged_duplicate_at_1000 = merge_reported_keys(&keys_1000, &keys_1000[..1]);
        assert_eq!(merged_duplicate_at_1000, keys_1000);

        // Exact 1,001st distinct key drops only key 0 and retains keys [1..=1000] in FIFO order.
        let merged_1001 = merge_reported_keys(&keys_1000, std::slice::from_ref(&key_1000));
        assert_eq!(merged_1001.len(), MAX_STATE_KEYS);
        assert_eq!(merged_1001, keys_1001[1..]);
        assert!(!merged_1001.contains(&keys_1000[0]));
        assert_eq!(merged_1001[0], keys_1000[1]);
        assert_eq!(merged_1001[999], key_1000);

        // 2. write_state_file & read_state_file exact 1,000 (allow) vs 1,001 (refuse).
        let state = dir.join("exact-1000.json");
        write_state_file(&state, &keys_1000).unwrap();
        #[cfg(unix)]
        {
            let mode = fs::symlink_metadata(&state).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode, 0o600);
        }
        let bytes_before = fs::read(&state).unwrap();
        assert_eq!(read_state_file(&state).unwrap(), keys_1000);

        let write_1001_err = write_state_file(&state, &keys_1001).unwrap_err();
        assert_eq!(write_1001_err.code, "state_file_invalid");
        assert_eq!(fs::read(&state).unwrap(), bytes_before);
        assert_eq!(read_state_file(&state).unwrap(), keys_1000);

        // Direct on-disk 0600 JSON files: exact 1,000 accepted, exact 1,001 rejected.
        let write_raw_state = |name: &str, keys: &[String]| -> PathBuf {
            let p = dir.join(name);
            let mut body = format!(r#"{{"version":{STATE_VERSION},"reported_keys":["#);
            for (idx, k) in keys.iter().enumerate() {
                if idx > 0 {
                    body.push(',');
                }
                body.push('"');
                body.push_str(k);
                body.push('"');
            }
            body.push_str("]}\n");
            fs::write(&p, body.as_bytes()).unwrap();
            #[cfg(unix)]
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
            p
        };

        let raw_1000 = write_raw_state("raw-1000.json", &keys_1000);
        assert_eq!(read_state_file(&raw_1000).unwrap(), keys_1000);

        let raw_1001 = write_raw_state("raw-1001.json", &keys_1001);
        let read_1001_err = read_state_file(&raw_1001).unwrap_err();
        assert_eq!(read_1001_err.code, "state_file_invalid");

        // 3. End-to-end run_findings with --state-file and --on-new at 1,000 / 1,001.
        let tok_path = write_token(&dir, "obs.tok", format!("{TOKEN}\n").as_bytes(), 0o600);
        let count_path = dir.join("hook-count.txt");
        let capture_path = dir.join("hook-stdin.json");
        let on_new_cmd = format!(
            "printf '1\\n' >> '{}'; cat > '{}'",
            count_path.display(),
            capture_path.display()
        );

        let k_oldest = keys_1000[0].clone();
        let k_newest = key_1000.clone();
        let call_no = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let call_no_c = call_no.clone();
        let (endpoint, _seen, _handle) = start_mock_http(move |_, _, _| {
            let n = call_no_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let k = if n == 0 { &k_oldest } else { &k_newest };
            let json = format!(
                r#"{{"items":[{}],"next_cursor":null,"as_of_ms":10,"truncated_kinds":[]}}"#,
                item_json(k, "warn", false)
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json.len(),
                json
            )
        });

        // Run 1: pre-populated 1,000-key state file includes key 0 -> deduplicated,
        // --on-new must NOT run, exit 1 (warn active), state file keeps [0..1000].
        let cli_state = dir.join("cli-1000.json");
        write_state_file(&cli_state, &keys_1000).unwrap();
        let opts = FindingsOptions {
            endpoint: endpoint.clone(),
            observer_token_file: tok_path.clone(),
            severity: None,
            state_file: Some(cli_state.clone()),
            on_new: Some(on_new_cmd.clone()),
        };
        let mut out1 = Vec::new();
        let mut err1 = Vec::new();
        assert_eq!(run_findings(&opts, &mut out1, &mut err1), EXIT_FINDINGS);
        assert!(
            !count_path.exists(),
            "oldest of 1,000 keys must still dedup"
        );
        assert_eq!(read_state_file(&cli_state).unwrap(), keys_1000);

        // Run 2: 1,001st distinct key arrives -> --on-new fires once, state rotates to [1..=1000].
        let mut out2 = Vec::new();
        let mut err2 = Vec::new();
        assert_eq!(run_findings(&opts, &mut out2, &mut err2), EXIT_FINDINGS);
        assert_eq!(fs::read_to_string(&count_path).unwrap().lines().count(), 1);
        let hook_body = fs::read_to_string(&capture_path).unwrap();
        assert!(hook_body.contains(&key_1000), "{hook_body}");
        assert_eq!(read_state_file(&cli_state).unwrap(), keys_1001[1..]);

        // Run 3: raw 1,001-key state file on disk -> exit 2 (state_file_invalid), --on-new not run.
        let bad_opts = FindingsOptions {
            state_file: Some(raw_1001.clone()),
            ..opts
        };
        let mut out3 = Vec::new();
        let mut err3 = Vec::new();
        assert_eq!(run_findings(&bad_opts, &mut out3, &mut err3), EXIT_ERROR);
        let stderr3 = String::from_utf8_lossy(&err3);
        assert!(stderr3.contains("state_file_invalid"), "{stderr3}");
        assert_eq!(fs::read_to_string(&count_path).unwrap().lines().count(), 1);
    }

    #[test]
    fn end_to_end_http_pagination_exit_codes_and_on_new_state() {
        let dir = TempDir::new("e2e");
        let tok_path = write_token(&dir, "obs.tok", format!("{TOKEN}\n").as_bytes(), 0o600);
        let state_path = dir.join("state.json");
        let capture_path = dir.join("notified.txt");
        let count_path = dir.join("count.txt");
        let k1 = "1".repeat(32);
        let k2 = "2".repeat(32);
        let k1_c = k1.clone();
        let k2_c = k2.clone();

        let (endpoint, seen, _handle) = start_mock_http(move |req_line, head, body| {
            assert_eq!(req_line, "POST /v1/manage/view.findings.list HTTP/1.1");
            assert!(head.contains(&format!("Authorization: Bearer {TOKEN}")));
            let json = if body.contains("page-2-cur") {
                format!(
                    r#"{{"items":[{}],"next_cursor":null,"as_of_ms":2,"truncated_kinds":[]}}"#,
                    item_json(&k2_c, "warn", false)
                )
            } else {
                format!(
                    r#"{{"items":[{}],"next_cursor":"page-2-cur","as_of_ms":1,"truncated_kinds":[]}}"#,
                    item_json(&k1_c, "info", false)
                )
            };
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json.len(),
                json
            )
        });

        let on_new_cmd = format!(
            "printf 'x\\n' >> '{}'; cat > '{}'",
            count_path.display(),
            capture_path.display()
        );
        let opts = FindingsOptions {
            endpoint: endpoint.clone(),
            observer_token_file: tok_path.clone(),
            severity: None,
            state_file: Some(state_path.clone()),
            on_new: Some(on_new_cmd.clone()),
        };

        // First run: finds unacked warn across page 2 -> exit 1, runs --on-new once.
        let mut out1 = Vec::new();
        let mut err1 = Vec::new();
        assert_eq!(run_findings(&opts, &mut out1, &mut err1), EXIT_FINDINGS);
        let stdout1 = String::from_utf8(out1).unwrap();
        let parsed_out = parse_json(stdout1.trim()).unwrap();
        assert_eq!(parsed_out.as_array().unwrap().len(), 2);
        assert!(stdout1.contains(&k1) && stdout1.contains(&k2), "{stdout1}");
        assert!(!stdout1.contains(TOKEN));
        assert!(!String::from_utf8_lossy(&err1).contains(TOKEN));
        assert_eq!(fs::read_to_string(&count_path).unwrap().lines().count(), 1);
        let stdin_seen = fs::read_to_string(&capture_path).unwrap();
        let parsed_stdin = parse_json(stdin_seen.trim()).unwrap();
        assert_eq!(parsed_stdin.as_array().unwrap().len(), 1);
        assert!(stdin_seen.contains(&k2) && !stdin_seen.contains(&k1));
        assert!(!stdin_seen.contains(TOKEN));

        // Second run with same --state-file: still exit 1, --on-new does NOT run again.
        let mut out2 = Vec::new();
        let mut err2 = Vec::new();
        assert_eq!(run_findings(&opts, &mut out2, &mut err2), EXIT_FINDINGS);
        assert_eq!(fs::read_to_string(&count_path).unwrap().lines().count(), 1);

        // With --severity critical: warn-only returns exit 0 and does not run --on-new.
        let crit_opts = FindingsOptions {
            severity: Some(SeverityFilter::Critical),
            state_file: None,
            on_new: Some(on_new_cmd.clone()),
            ..opts.clone()
        };
        let mut out3 = Vec::new();
        let mut err3 = Vec::new();
        assert_eq!(run_findings(&crit_opts, &mut out3, &mut err3), EXIT_OK);
        assert_eq!(fs::read_to_string(&count_path).unwrap().lines().count(), 1);

        // Without --state-file: --on-new runs again.
        let no_state = FindingsOptions {
            state_file: None,
            ..opts.clone()
        };
        let mut out4 = Vec::new();
        let mut err4 = Vec::new();
        assert_eq!(run_findings(&no_state, &mut out4, &mut err4), EXIT_FINDINGS);
        assert_eq!(fs::read_to_string(&count_path).unwrap().lines().count(), 2);

        // Never called findings.ack.
        let requests = seen.lock().unwrap();
        assert!(!requests.is_empty());
        assert!(requests.iter().all(|r| r.contains("view.findings.list")));
        assert!(requests.iter().all(|r| !r.contains("findings.ack")));
    }

    #[test]
    fn chunked_transfer_and_oversized_or_http_error_responses() {
        let dir = TempDir::new("http-edges");
        let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
        let k = "d".repeat(32);
        let k_c = k.clone();

        // Chunked response parses cleanly.
        let (chunked_ep, _, _) = start_mock_http(move |_, _, _| {
            let body = format!(
                r#"{{"items":[{}],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}}"#,
                item_json(&k_c, "critical", false)
            );
            let half = body.len() / 2;
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                half,
                &body[..half],
                body.len() - half,
                &body[half..]
            )
        });
        let opts = FindingsOptions {
            endpoint: chunked_ep,
            observer_token_file: tok_path.clone(),
            severity: Some(SeverityFilter::Critical),
            state_file: None,
            on_new: None,
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_findings(&opts, &mut out, &mut err), EXIT_FINDINGS);
        assert!(String::from_utf8(out).unwrap().contains(&k));

        // 401 unauthorized returns EXIT_ERROR without printing token.
        let (unauth_ep, _, _) = start_mock_http(|_, _, _| {
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 36\r\nConnection: close\r\n\r\n{\"error\":{\"code\":\"invalid_bearer\"}}".to_owned()
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: unauth_ep,
                    ..opts.clone()
                },
                &mut out,
                &mut err
            ),
            EXIT_ERROR
        );
        assert!(out.is_empty());
        assert!(!String::from_utf8_lossy(&err).contains(TOKEN));

        // Oversized Content-Length > 512 KiB is rejected immediately.
        let (big_ep, _, _) = start_mock_http(|_, _, _| {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                MAX_RESPONSE_BYTES + 1
            )
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: big_ep,
                    ..opts.clone()
                },
                &mut out,
                &mut err
            ),
            EXIT_ERROR
        );
        assert!(out.is_empty());

        // Repeated cursor loop is detected and refused.
        let (loop_ep, _, _) = start_mock_http(|_, _, _| {
            let body = r#"{"items":[],"next_cursor":"same-cur","as_of_ms":1,"truncated_kinds":[]}"#;
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: loop_ep,
                    ..opts
                },
                &mut out,
                &mut err
            ),
            EXIT_ERROR
        );
        assert!(out.is_empty());
    }

    #[test]
    fn unreachable_serve_returns_exit_3_and_refuses_redirects_and_token_echo() {
        let dir = TempDir::new("err");
        let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);

        // Bind and drop immediately so the port refuses connections.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = listener.local_addr().unwrap().port();
        drop(listener);
        let dead_opts = FindingsOptions {
            endpoint: format!("http://127.0.0.1:{dead_port}"),
            observer_token_file: tok_path.clone(),
            severity: None,
            state_file: None,
            on_new: None,
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings_with_timeout(&dead_opts, Duration::from_secs(1), &mut out, &mut err),
            EXIT_UNREACHABLE
        );
        assert!(out.is_empty());
        assert!(!String::from_utf8_lossy(&err).contains(TOKEN));

        // 307 redirect is refused, never followed.
        let (redir_ep, _, _) = start_mock_http(|_, _, _| {
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
        });
        let redir_opts = FindingsOptions {
            endpoint: redir_ep,
            ..dead_opts.clone()
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_findings(&redir_opts, &mut out, &mut err), EXIT_ERROR);
        assert!(out.is_empty());

        // Response echoing observer token is refused and never printed.
        let (echo_ep, _, _) = start_mock_http(|_, _, _| {
            let body = format!(
                r#"{{"items":[{{"finding_key":"{}","severity":"info","acked":false,"summary":"{}"}}],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}}"#,
                "a".repeat(32),
                TOKEN
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
        });
        let echo_opts = FindingsOptions {
            endpoint: echo_ep,
            ..dead_opts.clone()
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_findings(&echo_opts, &mut out, &mut err), EXIT_ERROR);
        assert!(!String::from_utf8_lossy(&out).contains(TOKEN));
        assert!(!String::from_utf8_lossy(&err).contains(TOKEN));
    }

    #[test]
    fn failed_on_new_does_not_mark_keys_as_reported() {
        let dir = TempDir::new("onnew-fail");
        let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
        let state_path = dir.join("state.json");
        let k1 = "c".repeat(32);
        let k1_c = k1.clone();
        let (endpoint, _, _) = start_mock_http(move |_, _, _| {
            let body = format!(
                r#"{{"items":[{}],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}}"#,
                item_json(&k1_c, "critical", false)
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
        });
        let opts = FindingsOptions {
            endpoint,
            observer_token_file: tok_path,
            severity: None,
            state_file: Some(state_path.clone()),
            on_new: Some("exit 7".to_string()),
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_findings(&opts, &mut out, &mut err), EXIT_ERROR);
        assert_eq!(read_state_file(&state_path).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn json_parser_rejects_malformed_and_roundtrips_escapes() {
        let valid =
            r#"{"text":"line1\n\"quoted\"\\\u0041\uD83D\uDE00","n":-12.5e+2,"ok":true,"nil":null}"#;
        let parsed = parse_json(valid).unwrap();
        let obj = parsed.as_object().unwrap();
        assert_eq!(
            get_field(obj, "text").unwrap().as_str().unwrap(),
            "line1\n\"quoted\"\\A😀"
        );
        let mut out = String::new();
        write_json(&parsed, &mut out);
        assert_eq!(parse_json(&out).unwrap(), parsed);

        for bad in [
            "",
            "{",
            r#"{"a":1,"a":2}"#,
            r#"{"a":"\uD800"}"#,
            r#"{"a":"\uDC00"}"#,
            "{\"a\":\"\x01\"}",
            r#"{"a":01}"#,
            r#"{"a":1} extra"#,
            &format!("{}{}", "[".repeat(70), "]".repeat(70)),
        ] {
            assert!(parse_json(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn on_new_stdout_does_not_corrupt_findings_stdout_and_ipv6_loopback_works() {
        let dir = TempDir::new("iso");
        let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
        let k1 = "e".repeat(32);
        let k1_c = k1.clone();
        let (endpoint, _, _) = start_mock_http(move |_, _, _| {
            let body = format!(
                r#"{{"items":[{}],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}}"#,
                item_json(&k1_c, "warn", false)
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
        });
        let opts = FindingsOptions {
            endpoint,
            observer_token_file: tok_path.clone(),
            severity: None,
            state_file: None,
            on_new: Some("echo noisy-child-stdout".to_string()),
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_findings(&opts, &mut out, &mut err), EXIT_FINDINGS);
        let stdout_text = String::from_utf8(out).unwrap();
        assert!(!stdout_text.contains("noisy-child-stdout"));
        assert_eq!(
            parse_json(stdout_text.trim())
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // If the host supports IPv6 loopback, verify end-to-end over [::1].
        if let Ok(listener) = TcpListener::bind("[::1]:0") {
            let port = listener.local_addr().unwrap().port();
            let k2 = "f".repeat(32);
            let k2_c = k2.clone();
            let _v6 = thread::spawn(move || {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut sink = [0u8; 2048];
                    let _ = stream.read(&mut sink);
                    let body = format!(
                        r#"{{"items":[{}],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}}"#,
                        item_json(&k2_c, "info", false)
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            });
            let v6_opts = FindingsOptions {
                endpoint: format!("http://[::1]:{port}"),
                observer_token_file: tok_path,
                severity: None,
                state_file: None,
                on_new: None,
            };
            let mut out = Vec::new();
            let mut err = Vec::new();
            assert_eq!(run_findings(&v6_opts, &mut out, &mut err), EXIT_OK);
            assert!(String::from_utf8(out).unwrap().contains(&k2));
        }
    }

    fn start_raw_http<F>(handler: F) -> (String, thread::JoinHandle<()>)
    where
        F: Fn(TcpStream) + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                handler(stream);
            }
        });
        (format!("http://127.0.0.1:{port}"), handle)
    }

    #[test]
    fn escaped_token_echo_in_value_or_key_is_refused() {
        let dir = TempDir::new("esc-echo");
        let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
        let escaped_tok = TOKEN.replacen('o', "\\u006f", 1);
        let escaped_val = escaped_tok.clone();
        let (ep_val, _, _) = start_mock_http(move |_, _, _| {
            let body = format!(
                r#"{{"items":[{{"finding_key":"{}","severity":"warn","acked":false,"summary":"{}"}}],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}}"#,
                "a".repeat(32),
                escaped_val
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
        });
        let marker = dir.join("should-not-exist");
        let opts = FindingsOptions {
            endpoint: ep_val,
            observer_token_file: tok_path.clone(),
            severity: None,
            state_file: None,
            on_new: Some(format!("touch '{}'", marker.display())),
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_findings(&opts, &mut out, &mut err), EXIT_ERROR);
        assert!(out.is_empty());
        assert!(!marker.exists());
        assert!(!String::from_utf8_lossy(&err).contains(TOKEN));

        // Escaped token inside a nested object key must also be refused.
        let escaped_key = escaped_tok;
        let (ep_key, _, _) = start_mock_http(move |_, _, _| {
            let body = format!(
                r#"{{"items":[{{"finding_key":"{}","severity":"info","acked":false,"ack":{{"{}":"x"}}}}],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}}"#,
                "b".repeat(32),
                escaped_key
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep_key,
                    on_new: None,
                    ..opts
                },
                &mut out,
                &mut err
            ),
            EXIT_ERROR
        );
        assert!(out.is_empty());
        assert!(!String::from_utf8_lossy(&err).contains(TOKEN));
    }

    #[test]
    fn total_timeout_caps_slow_drip_server_with_exit_3() {
        let dir = TempDir::new("slow-drip");
        let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
        let (ep, _) = start_raw_http(|mut stream| {
            let mut req = [0u8; 2048];
            let _ = stream.read(&mut req);
            let body = format!(
                r#"{{"items":[{}],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}}"#,
                item_json(&"a".repeat(32), "info", false)
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            for b in resp.as_bytes() {
                if stream.write_all(&[*b]).is_err() {
                    break;
                }
                let _ = stream.flush();
                thread::sleep(Duration::from_millis(30));
            }
        });
        let opts = FindingsOptions {
            endpoint: ep,
            observer_token_file: tok_path,
            severity: None,
            state_file: None,
            on_new: None,
        };
        let timeouts = RunTimeouts {
            io_timeout: Duration::from_millis(200),
            total_timeout: Duration::from_millis(300),
            on_new_timeout: Duration::from_secs(2),
        };
        let start = std::time::Instant::now();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_findings_with_timeouts(&opts, timeouts, &mut out, &mut err);
        assert_eq!(code, EXIT_UNREACHABLE);
        assert!(
            start.elapsed() < Duration::from_millis(1500),
            "slow drip was not stopped by total timeout: {:?}",
            start.elapsed()
        );
        assert!(out.is_empty());
    }

    #[test]
    fn incomplete_or_malformed_pages_never_report_zero() {
        let dir = TempDir::new("fail-closed");
        let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
        let base_opts = FindingsOptions {
            endpoint: String::new(),
            observer_token_file: tok_path,
            severity: None,
            state_file: None,
            on_new: None,
        };

        // 1. Page 2 disconnects immediately -> EXIT_UNREACHABLE (3).
        let p2_req_count = Arc::new(AtomicUsize::new(0));
        let p2_req_count_c = Arc::clone(&p2_req_count);
        let (ep_p2_drop, _) = start_raw_http(move |mut stream| {
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            if p2_req_count_c.fetch_add(1, Ordering::Relaxed) >= 1 {
                return; // drop page 2 without sending any response
            }
            let body = r#"{"items":[],"next_cursor":"cur-p2","as_of_ms":1,"truncated_kinds":[]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep_p2_drop,
                    ..base_opts.clone()
                },
                &mut out,
                &mut err
            ),
            EXIT_UNREACHABLE
        );
        assert!(out.is_empty());

        // 2. Page 2 returns HTTP 500 -> EXIT_ERROR (2).
        let (ep_p2_500, _, _) = start_mock_http(|_, _, body| {
            if body.contains("cur-500") {
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                    .to_owned()
            } else {
                let b = r#"{"items":[],"next_cursor":"cur-500","as_of_ms":1,"truncated_kinds":[]}"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    b.len(),
                    b
                )
            }
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep_p2_500,
                    ..base_opts.clone()
                },
                &mut out,
                &mut err
            ),
            EXIT_ERROR
        );
        assert!(out.is_empty());

        // 3. Exceeding MAX_PAGES with distinct cursors -> EXIT_ERROR (2).
        let counter = Arc::new(AtomicUsize::new(0));
        let counter_c = Arc::clone(&counter);
        let (ep_many, _, _) = start_mock_http(move |_, _, _| {
            let n = counter_c.fetch_add(1, Ordering::Relaxed);
            let b = format!(
                r#"{{"items":[],"next_cursor":"cur-{n}","as_of_ms":1,"truncated_kinds":[]}}"#
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                b.len(),
                b
            )
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep_many,
                    ..base_opts.clone()
                },
                &mut out,
                &mut err
            ),
            EXIT_ERROR
        );
        assert!(out.is_empty());

        // 4. Item missing `acked` -> EXIT_ERROR (2).
        let (ep_no_acked, _, _) = start_mock_http(|_, _, _| {
            let b = format!(
                r#"{{"items":[{{"finding_key":"{}","severity":"info"}}],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}}"#,
                "a".repeat(32)
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                b.len(),
                b
            )
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep_no_acked,
                    ..base_opts.clone()
                },
                &mut out,
                &mut err
            ),
            EXIT_ERROR
        );
        assert!(out.is_empty());

        // 5. Unknown severity -> EXIT_ERROR (2).
        let (ep_bad_sev, _, _) = start_mock_http(|_, _, _| {
            let b = format!(
                r#"{{"items":[{{"finding_key":"{}","severity":"urgent","acked":false}}],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}}"#,
                "a".repeat(32)
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                b.len(),
                b
            )
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep_bad_sev,
                    ..base_opts.clone()
                },
                &mut out,
                &mut err
            ),
            EXIT_ERROR
        );
        assert!(out.is_empty());

        // 6. Content-Length truncated with COMPLETE valid JSON body -> EXIT_ERROR (2).
        // If truncation checking is removed, the 65-byte body would parse cleanly and return 0.
        let (ep_trunc_cl, _, _) = start_mock_http(|_, _, _| {
            let valid = r#"{"items":[],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}"#;
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                valid.len() + 100,
                valid
            )
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep_trunc_cl,
                    ..base_opts
                },
                &mut out,
                &mut err
            ),
            EXIT_ERROR
        );
        assert!(out.is_empty());
    }

    #[test]
    fn truncated_kinds_warns_on_stderr_and_missing_envelope_fields_exit_2() {
        let dir = TempDir::new("trunc-kinds");
        let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
        let base_opts = FindingsOptions {
            endpoint: String::new(),
            observer_token_file: tok_path,
            severity: None,
            state_file: None,
            on_new: None,
        };

        // Non-empty truncated_kinds keeps exit code 0 when only info items present,
        // and emits a warning line naming the truncated kinds on stderr.
        let (ep_trunc, _, _) = start_mock_http(|_, _, _| {
            let b = format!(
                r#"{{"items":[{}],"next_cursor":null,"as_of_ms":42,"truncated_kinds":["budget_low","job_blocked"]}}"#,
                item_json(&"a".repeat(32), "info", false)
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                b.len(),
                b
            )
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep_trunc,
                    ..base_opts.clone()
                },
                &mut out,
                &mut err
            ),
            EXIT_OK
        );
        let err_str = String::from_utf8(err).unwrap();
        assert!(err_str.contains("budget_low"), "{err_str}");
        assert!(err_str.contains("job_blocked"), "{err_str}");

        // Non-empty truncated_kinds with an unacked warn finding keeps exit code 1 and warns.
        let (ep_trunc_warn, _, _) = start_mock_http(|_, _, _| {
            let b = format!(
                r#"{{"items":[{}],"next_cursor":null,"as_of_ms":42,"truncated_kinds":["budget_low"]}}"#,
                item_json(&"b".repeat(32), "warn", false)
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                b.len(),
                b
            )
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep_trunc_warn,
                    ..base_opts.clone()
                },
                &mut out,
                &mut err
            ),
            EXIT_FINDINGS
        );
        assert!(String::from_utf8(err).unwrap().contains("budget_low"));

        // Missing truncated_kinds -> EXIT_ERROR (2).
        let (ep_no_tk, _, _) = start_mock_http(|_, _, _| {
            let b = r#"{"items":[],"next_cursor":null,"as_of_ms":42}"#;
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                b.len(),
                b
            )
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep_no_tk,
                    ..base_opts.clone()
                },
                &mut out,
                &mut err
            ),
            EXIT_ERROR
        );
        assert!(out.is_empty());

        // Missing as_of_ms -> EXIT_ERROR (2).
        let (ep_no_asof, _, _) = start_mock_http(|_, _, _| {
            let b = r#"{"items":[],"next_cursor":null,"truncated_kinds":[]}"#;
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                b.len(),
                b
            )
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep_no_asof,
                    ..base_opts.clone()
                },
                &mut out,
                &mut err
            ),
            EXIT_ERROR
        );
        assert!(out.is_empty());

        // Non-integer or negative as_of_ms -> EXIT_ERROR (2).
        for bad_as_of in [r#""42""#, "42.5", "-1", "null", "true"] {
            let bad = bad_as_of.to_owned();
            let (ep_bad_asof, _, _) = start_mock_http(move |_, _, _| {
                let b = format!(
                    r#"{{"items":[],"next_cursor":null,"as_of_ms":{bad},"truncated_kinds":[]}}"#
                );
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    b.len(),
                    b
                )
            });
            let mut out = Vec::new();
            let mut err = Vec::new();
            assert_eq!(
                run_findings(
                    &FindingsOptions {
                        endpoint: ep_bad_asof,
                        ..base_opts.clone()
                    },
                    &mut out,
                    &mut err
                ),
                EXIT_ERROR,
                "expected invalid as_of_ms {bad_as_of} to exit 2"
            );
            assert!(out.is_empty());
        }

        // Control characters / terminal escapes in truncated_kinds must be refused
        // and never written raw to stderr.
        for bad_kind in [
            r#"budget_low\nFAKE LOG LINE"#,
            r#"budget_low\u001b[31mred"#,
            r#"budget_low\rFAKE"#,
        ] {
            let bk = bad_kind.to_owned();
            let (ep_bad_kind, _, _) = start_mock_http(move |_, _, _| {
                let b = format!(
                    r#"{{"items":[],"next_cursor":null,"as_of_ms":42,"truncated_kinds":["{bk}"]}}"#
                );
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    b.len(),
                    b
                )
            });
            let mut out = Vec::new();
            let mut err = Vec::new();
            assert_eq!(
                run_findings(
                    &FindingsOptions {
                        endpoint: ep_bad_kind,
                        ..base_opts.clone()
                    },
                    &mut out,
                    &mut err
                ),
                EXIT_ERROR,
                "expected unsafe truncated_kinds {bad_kind} to exit 2"
            );
            assert!(out.is_empty());
            let err_text = String::from_utf8_lossy(&err);
            assert!(
                !err_text.contains("FAKE"),
                "log injection leaked: {err_text}"
            );
            assert!(!err_text.contains('\x1b'), "ESC leaked: {err_text}");
        }
    }

    #[test]
    fn finding_key_format_and_help_text_are_enforced() {
        let dir = TempDir::new("key-fmt");
        let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
        for bad_key in [
            "short",
            &"A".repeat(32),
            &"g".repeat(32),
            &"a".repeat(33),
            &"a".repeat(31),
        ] {
            let k = bad_key.to_owned();
            let (ep, _, _) = start_mock_http(move |_, _, _| {
                let b = format!(
                    r#"{{"items":[{}],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}}"#,
                    item_json(&k, "warn", false)
                );
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    b.len(),
                    b
                )
            });
            let mut out = Vec::new();
            let mut err = Vec::new();
            assert_eq!(
                run_findings(
                    &FindingsOptions {
                        endpoint: ep,
                        observer_token_file: tok_path.clone(),
                        severity: None,
                        state_file: None,
                        on_new: None,
                    },
                    &mut out,
                    &mut err
                ),
                EXIT_ERROR,
                "expected invalid finding_key {bad_key} to exit 2"
            );
            assert!(out.is_empty());
        }

        // Write refuses invalid finding keys before touching disk.
        let bad_state = dir.join("bad-keys.json");
        assert!(write_state_file(&bad_state, &["not-a-32-hex-key".to_owned()]).is_err());
        assert!(!bad_state.exists());

        // Help text documents decided behaviors and `sh -c`.
        assert!(HELP_TEXT.contains("sh -c"));
        assert!(HELP_TEXT.contains("--severity"));
        assert!(HELP_TEXT.contains("1,000"));
        assert!(HELP_TEXT.contains("loopback"));
    }

    #[test]
    fn on_new_timeout_and_nonblocking_large_stdin() {
        let dir = TempDir::new("onnew-to");
        let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
        let state_path = dir.join("state.json");
        // Produce >128 KiB of item JSON to overflow the 64 KiB OS pipe buffer if written synchronously.
        let big_summary = "x".repeat(4_000);
        let items: Vec<String> = (0..40)
            .map(|i| {
                format!(
                    r#"{{"finding_key":"{:032x}","kind":"budget_low","severity":"warn","subject_id":"s","occurrence":"o","summary":"{}","since_ms":1,"acked":false,"ack":null}}"#,
                    i + 1,
                    big_summary
                )
            })
            .collect();
        let body = format!(
            r#"{{"items":[{}],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}}"#,
            items.join(",")
        );
        let (ep, _, _) = start_mock_http(move |_, _, _| {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
        });
        let opts = FindingsOptions {
            endpoint: ep,
            observer_token_file: tok_path,
            severity: None,
            state_file: Some(state_path.clone()),
            on_new: Some("exec sleep 15".to_owned()),
        };
        let timeouts = RunTimeouts {
            io_timeout: Duration::from_secs(2),
            total_timeout: Duration::from_secs(5),
            on_new_timeout: Duration::from_millis(150),
        };
        let start = std::time::Instant::now();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings_with_timeouts(&opts, timeouts, &mut out, &mut err),
            EXIT_ERROR
        );
        assert!(
            start.elapsed() < Duration::from_millis(6000),
            "hung waiting on --on-new or stdin pipe: {:?}",
            start.elapsed()
        );
        assert_eq!(read_state_file(&state_path).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn http_framing_limits_reject_headers_chunked_eof_and_cl_te_conflict() {
        let dir = TempDir::new("framing");
        let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
        let base_opts = FindingsOptions {
            endpoint: String::new(),
            observer_token_file: tok_path,
            severity: None,
            state_file: None,
            on_new: None,
        };

        // 1. Both Content-Length and Transfer-Encoding: chunked -> EXIT_ERROR (2).
        let (ep_cl_te, _, _) = start_mock_http(|_, _, _| {
            let body = r#"{"items":[],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}"#;
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                body.len(),
                body.len(),
                body
            )
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep_cl_te,
                    ..base_opts.clone()
                },
                &mut out,
                &mut err
            ),
            EXIT_ERROR
        );
        assert!(out.is_empty());

        // 2. Response headers exceeding MAX_HEADER_BYTES with a 100% VALID body -> EXIT_ERROR (2).
        // Deleting the header limit would allow this request to parse cleanly and return 0.
        let (ep_big_hdr, _, _) = start_mock_http(|_, _, _| {
            let pad = "a".repeat(MAX_HEADER_BYTES + 64);
            let valid = r#"{"items":[],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}"#;
            format!(
                "HTTP/1.1 200 OK\r\nX-Pad: {pad}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                valid.len(),
                valid
            )
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep_big_hdr,
                    ..base_opts.clone()
                },
                &mut out,
                &mut err
            ),
            EXIT_ERROR
        );
        assert!(out.is_empty());

        // Helper: 100% valid view.findings.list JSON exceeding MAX_RESPONSE_BYTES (512 KiB).
        // Deleting body size limits would parse this cleanly and exit 0.
        let valid_oversized_body = format!(
            r#"{{"items":[{{"finding_key":"{}","kind":"budget_low","severity":"info","subject_id":"s","occurrence":"o","summary":"{}","since_ms":1,"acked":false,"ack":null}}],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}}"#,
            "a".repeat(32),
            "s".repeat(MAX_RESPONSE_BYTES + 1024)
        );
        assert!(valid_oversized_body.len() > MAX_RESPONSE_BYTES);

        // 3. Chunked body exceeding MAX_RESPONSE_BYTES with valid JSON -> EXIT_ERROR (2).
        let big_chunk_body = valid_oversized_body.clone();
        let (ep_big_chunk, _, _) = start_mock_http(move |_, _, _| {
            let mut resp = String::from(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            );
            for chunk in big_chunk_body.as_bytes().chunks(64 * 1024) {
                resp.push_str(&format!(
                    "{:x}\r\n{}\r\n",
                    chunk.len(),
                    std::str::from_utf8(chunk).unwrap()
                ));
            }
            resp.push_str("0\r\n\r\n");
            resp
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep_big_chunk,
                    ..base_opts.clone()
                },
                &mut out,
                &mut err
            ),
            EXIT_ERROR
        );
        assert!(out.is_empty());

        // 4. Chunked extension line exceeding MAX_CHUNK_LINE_BYTES with valid JSON -> EXIT_ERROR (2).
        let (ep_chunk_ext, _, _) = start_mock_http(|_, _, _| {
            let ext = "e".repeat(MAX_CHUNK_LINE_BYTES + 32);
            let valid = r#"{"items":[],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}"#;
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x};{ext}\r\n{valid}\r\n0\r\n\r\n",
                valid.len()
            )
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep_chunk_ext,
                    ..base_opts.clone()
                },
                &mut out,
                &mut err
            ),
            EXIT_ERROR
        );
        assert!(out.is_empty());

        // 5. Chunked cumulative wire bloat with valid whitespace-padded JSON -> EXIT_ERROR (2).
        let (ep_chunk_bloat, _, _) = start_mock_http(|_, _, _| {
            let ext = "e".repeat(120);
            let valid = r#"{"items":[],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}"#;
            let mut resp = String::from(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            );
            for _ in 0..5_000 {
                resp.push_str(&format!("1;{ext}\r\n \r\n"));
            }
            resp.push_str(&format!("{:x}\r\n{valid}\r\n0\r\n\r\n", valid.len()));
            resp
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep_chunk_bloat,
                    ..base_opts.clone()
                },
                &mut out,
                &mut err
            ),
            EXIT_ERROR
        );
        assert!(out.is_empty());

        // 6. Close-delimited (no Content-Length, no Transfer-Encoding) > MAX_RESPONSE_BYTES
        // with valid JSON -> EXIT_ERROR (2).
        let eof_body = valid_oversized_body.clone();
        let (ep_eof_big, _, _) = start_mock_http(move |_, _, _| {
            format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{eof_body}")
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep_eof_big,
                    ..base_opts.clone()
                },
                &mut out,
                &mut err
            ),
            EXIT_ERROR
        );
        assert!(out.is_empty());

        // 7. Content-Length > MAX_RESPONSE_BYTES accompanied by a COMPLETE 100% valid JSON body
        // of that exact length -> EXIT_ERROR (2). Deleting `parsed > MAX_RESPONSE_BYTES` would
        // read the full valid JSON cleanly and exit 0.
        let cl_body = valid_oversized_body;
        let (ep_cl_big, _, _) = start_mock_http(move |_, _, _| {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                cl_body.len(),
                cl_body
            )
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep_cl_big,
                    ..base_opts.clone()
                },
                &mut out,
                &mut err
            ),
            EXIT_ERROR
        );
        assert!(out.is_empty());
        assert!(
            String::from_utf8_lossy(&err).contains("upstream_too_large"),
            "stderr={}",
            String::from_utf8_lossy(&err)
        );

        // 8. Chunked trailer exceeding MAX_HEADER_BYTES (single long line AND cumulative
        // multiple short lines) with a valid JSON body and total wire << MAX_CHUNKED_WIRE_BYTES
        // -> EXIT_ERROR (2). Deleting the trailer limit would return 0.
        let (ep_trailer_long, _, _) = start_mock_http(|_, _, _| {
            let valid = r#"{"items":[],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}"#;
            let pad = "t".repeat(MAX_HEADER_BYTES + 64);
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{valid}\r\n0\r\nX-Trailer: {pad}\r\n\r\n",
                valid.len()
            )
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep_trailer_long,
                    ..base_opts.clone()
                },
                &mut out,
                &mut err
            ),
            EXIT_ERROR
        );
        assert!(out.is_empty());
        assert!(
            String::from_utf8_lossy(&err).contains("chunked trailer exceeds limit"),
            "stderr={}",
            String::from_utf8_lossy(&err)
        );

        let (ep_trailer_many, _, _) = start_mock_http(|_, _, _| {
            let valid = r#"{"items":[],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}"#;
            let line = format!("X-T: {}\r\n", "t".repeat(100));
            let trailers = line.repeat(200); // ~21.4 KiB > MAX_HEADER_BYTES (16 KiB)
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{valid}\r\n0\r\n{trailers}\r\n",
                valid.len()
            )
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep_trailer_many,
                    ..base_opts.clone()
                },
                &mut out,
                &mut err
            ),
            EXIT_ERROR
        );
        assert!(out.is_empty());
        assert!(
            String::from_utf8_lossy(&err).contains("chunked trailer exceeds limit"),
            "stderr={}",
            String::from_utf8_lossy(&err)
        );

        // Positive twin: a small valid chunked trailer is accepted cleanly -> EXIT_OK (0).
        let (ep_trailer_ok, _, _) = start_mock_http(|_, _, _| {
            let valid = r#"{"items":[],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}"#;
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{valid}\r\n0\r\nX-Trace: ok\r\n\r\n",
                valid.len()
            )
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep_trailer_ok,
                    ..base_opts
                },
                &mut out,
                &mut err
            ),
            EXIT_OK
        );
        assert_eq!(String::from_utf8(out).unwrap().trim(), "[]");
    }

    #[cfg(unix)]
    #[test]
    fn token_file_rejects_fifo_without_blocking() {
        let dir = TempDir::new("fifo");
        let fifo = dir.join("obs.fifo");
        let status = Command::new("mkfifo")
            .args(["-m", "0600"])
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(read_observer_token(&fifo).is_err());
    }

    #[test]
    fn real_subprocess_isolates_stdout_and_passes_stderr_through() {
        if let Ok(endpoint) = std::env::var("RSIA_TEST_CLI_ENDPOINT") {
            let tok = PathBuf::from(std::env::var("RSIA_TEST_CLI_TOKEN").unwrap());
            let on_new = std::env::var("RSIA_TEST_CLI_ON_NEW").unwrap();
            let opts = FindingsOptions {
                endpoint,
                observer_token_file: tok,
                severity: None,
                state_file: None,
                on_new: Some(on_new),
            };
            let code = run_findings(&opts, &mut io::stdout(), &mut io::stderr());
            std::process::exit(code);
        }

        let dir = TempDir::new("real-subproc");
        let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
        let capture_path = dir.join("stdin-captured.json");
        let k1 = "1".repeat(32);
        let k1_c = k1.clone();
        let (ep, _, _) = start_mock_http(move |_, _, _| {
            let b = format!(
                r#"{{"items":[{}],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}}"#,
                item_json(&k1_c, "warn", false)
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                b.len(),
                b
            )
        });
        let on_new_cmd = format!(
            "printf 'CHILD_STDOUT_LEAK\\n'; printf 'CHILD_STDERR_PASSTHROUGH\\n' >&2; cat > '{}'",
            capture_path.display()
        );
        let exe = std::env::current_exe().unwrap();
        let output = Command::new(exe)
            .args([
                "--exact",
                "findings::tests::real_subprocess_isolates_stdout_and_passes_stderr_through",
                "-q",
            ])
            .env("RSIA_TEST_CLI_ENDPOINT", &ep)
            .env("RSIA_TEST_CLI_TOKEN", &tok_path)
            .env("RSIA_TEST_CLI_ON_NEW", &on_new_cmd)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(EXIT_FINDINGS));
        let raw_stdout = String::from_utf8(output.stdout).unwrap();
        let stdout = raw_stdout
            .strip_prefix("\nrunning 1 test\n")
            .or_else(|| raw_stdout.strip_prefix("running 1 test\n"))
            .unwrap_or(&raw_stdout);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            !stdout.contains("CHILD_STDOUT_LEAK"),
            "stdout leaked: {stdout}"
        );
        let parsed = parse_json(stdout.trim()).expect("stdout must be pure items JSON");
        assert_eq!(parsed.as_array().unwrap().len(), 1);
        assert!(
            stderr.contains("CHILD_STDERR_PASSTHROUGH"),
            "child stderr was dropped: {stderr}"
        );
        let captured = fs::read_to_string(&capture_path).unwrap();
        assert!(captured.contains(&k1));
    }

    #[cfg(unix)]
    #[test]
    fn token_and_state_files_reject_directory_and_wrong_owner() {
        let dir = TempDir::new("tok-owner");
        assert!(read_observer_token(&dir.path).is_err());
        let valid = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
        let my_uid = current_process_uid().unwrap();
        assert_eq!(read_observer_token_for_uid(&valid, my_uid).unwrap(), TOKEN);
        assert!(read_observer_token_for_uid(&valid, my_uid.wrapping_add(1)).is_err());

        // State file must also reject mismatched owner UID.
        let state = dir.join("owned.json");
        let keys = vec!["a".repeat(32)];
        write_state_file(&state, &keys).unwrap();
        assert_eq!(read_state_file_for_uid(&state, my_uid).unwrap(), keys);
        assert!(read_state_file_for_uid(&state, my_uid.wrapping_add(1)).is_err());

        // `sync_file` propagates real OS `fsync` errors (e.g. EINVAL on /dev/null or a pipe).
        let dev_null = OpenOptions::new().write(true).open("/dev/null").unwrap();
        assert!(sync_file(&dev_null).is_err());
    }

    #[test]
    fn state_file_size_checked_before_write_and_atomic_write_survives_sigkill() {
        if let Ok(state_str) = std::env::var("RSIA_TEST_CRASH_STATE_PATH") {
            let new_keys = vec!["b".repeat(32), "c".repeat(32)];
            let _ = write_state_file(Path::new(&state_str), &new_keys);
            std::process::exit(0);
        }

        let dir = TempDir::new("crash-atomic");
        let state_path = dir.join("state.json");
        let old_keys = vec!["a".repeat(32)];
        write_state_file(&state_path, &old_keys).unwrap();

        // Oversized payload is refused before creating or touching disk.
        let too_small_limit_path = dir.join("too-big.json");
        assert!(write_state_file_with_limit(&too_small_limit_path, &old_keys, 16).is_err());
        assert!(!too_small_limit_path.exists());

        // Atomic write replaces the inode rather than truncating in place.
        #[cfg(unix)]
        let old_ino = fs::symlink_metadata(&state_path).unwrap().ino();
        let next_keys = vec!["a".repeat(32), "1".repeat(32)];
        write_state_file(&state_path, &next_keys).unwrap();
        #[cfg(unix)]
        assert_ne!(fs::symlink_metadata(&state_path).unwrap().ino(), old_ino);

        // Spawn a real child that stalls halfway through writing the temp file, then SIGKILL it.
        let ready_path = dir.join("ready");
        let exe = std::env::current_exe().unwrap();
        let mut child = Command::new(&exe)
            .args([
                "--exact",
                "findings::tests::state_file_size_checked_before_write_and_atomic_write_survives_sigkill",
                "-q",
            ])
            .env("RSIA_TEST_CRASH_STATE_PATH", &state_path)
            .env("RSIA_TEST_CRASH_READY_FILE", &ready_path)
            .spawn()
            .unwrap();
        let wait_deadline = Instant::now() + Duration::from_secs(5);
        while !ready_path.exists() {
            assert!(
                Instant::now() < wait_deadline,
                "crash helper did not reach write point"
            );
            thread::sleep(Duration::from_millis(10));
        }
        child.kill().unwrap();
        let _ = child.wait();

        // Existing state file MUST remain completely intact and parseable after SIGKILL.
        assert_eq!(read_state_file(&state_path).unwrap(), next_keys);

        // A leftover temp file exists from the killed write.
        let temp_prefix = temp_prefix_for("state.json");
        let has_leftover = || {
            fs::read_dir(&dir.path)
                .unwrap()
                .filter_map(Result::ok)
                .any(|e| e.file_name().to_string_lossy().starts_with(&temp_prefix))
        };
        assert!(
            has_leftover(),
            "expected leftover temp file after mid-write SIGKILL"
        );

        // Starting a normal `run_findings` with `--state-file` cleans up the leftover temp file.
        let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
        let (ep, _, _) = start_mock_http(|_, _, _| {
            let b = r#"{"items":[],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}"#;
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                b.len(),
                b
            )
        });
        let opts = FindingsOptions {
            endpoint: ep,
            observer_token_file: tok_path,
            severity: None,
            state_file: Some(state_path),
            on_new: None,
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_findings(&opts, &mut out, &mut err), EXIT_OK);
        assert!(
            !has_leftover(),
            "startup cleanup did not remove leftover temporary state file"
        );
    }

    #[test]
    fn concurrent_instances_lock_state_file_and_invoke_on_new_once() {
        if let Ok(endpoint) = std::env::var("RSIA_TEST_LOCK_ENDPOINT") {
            let tok = PathBuf::from(std::env::var("RSIA_TEST_LOCK_TOKEN").unwrap());
            let state = PathBuf::from(std::env::var("RSIA_TEST_LOCK_STATE").unwrap());
            let on_new = std::env::var("RSIA_TEST_LOCK_ON_NEW").unwrap();
            let opts = FindingsOptions {
                endpoint,
                observer_token_file: tok,
                severity: None,
                state_file: Some(state),
                on_new: Some(on_new),
            };
            let code = run_findings(&opts, &mut io::sink(), &mut io::sink());
            std::process::exit(code);
        }

        let dir = TempDir::new("lock");
        let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
        let state_path = dir.join("shared-state.json");
        let hits_path = dir.join("hits.txt");
        let k1 = "9".repeat(32);
        let k1_c = k1.clone();
        let (ep, _, _) = start_mock_http(move |_, _, _| {
            let b = format!(
                r#"{{"items":[{}],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}}"#,
                item_json(&k1_c, "critical", false)
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                b.len(),
                b
            )
        });
        let on_new_cmd = format!("sleep 0.25; printf 'hit\\n' >> '{}'", hits_path.display());
        let exe = std::env::current_exe().unwrap();
        let spawn = || {
            Command::new(&exe)
                .args([
                    "--exact",
                    "findings::tests::concurrent_instances_lock_state_file_and_invoke_on_new_once",
                    "-q",
                ])
                .env("RSIA_TEST_LOCK_ENDPOINT", &ep)
                .env("RSIA_TEST_LOCK_TOKEN", &tok_path)
                .env("RSIA_TEST_LOCK_STATE", &state_path)
                .env("RSIA_TEST_LOCK_ON_NEW", &on_new_cmd)
                .spawn()
                .unwrap()
        };
        let mut c1 = spawn();
        let mut c2 = spawn();
        let s1 = c1.wait().unwrap();
        let s2 = c2.wait().unwrap();
        assert_eq!(s1.code(), Some(EXIT_FINDINGS));
        assert_eq!(s2.code(), Some(EXIT_FINDINGS));
        let hits = fs::read_to_string(&hits_path).unwrap();
        assert_eq!(
            hits.lines().count(),
            1,
            "expected exactly 1 --on-new run, got: {hits}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn on_new_background_stdin_holder_does_not_hang_or_hold_lock() {
        let dir = TempDir::new("onnew-bg-stdin");
        let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
        let state_path = dir.join("state.json");
        let bg_pid_path = dir.join("bg.pid");
        // ~280 KiB payload so stdin writer blocks on the OS pipe buffer if a background
        // process inherits fd 0 and never reads it.
        let big_summary = "x".repeat(4_000);
        let items: Vec<String> = (0..70)
            .map(|i| {
                format!(
                    r#"{{"finding_key":"{:032x}","kind":"budget_low","severity":"warn","subject_id":"s","occurrence":"o","summary":"{}","since_ms":1,"acked":false,"ack":null}}"#,
                    i + 1,
                    big_summary
                )
            })
            .collect();
        let body = format!(
            r#"{{"items":[{}],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}}"#,
            items.join(",")
        );
        assert!(body.len() > 260_000);
        let (ep, _, _) = start_mock_http(move |_, _, _| {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
        });
        let cmd = format!(
            "exec 3<&0; sleep 15 <&3 >/dev/null 2>&1 & echo $! > '{}'; exit 0",
            bg_pid_path.display()
        );
        let opts = FindingsOptions {
            endpoint: ep,
            observer_token_file: tok_path,
            severity: None,
            state_file: Some(state_path.clone()),
            on_new: Some(cmd),
        };
        let timeouts = RunTimeouts {
            io_timeout: Duration::from_secs(2),
            total_timeout: Duration::from_secs(5),
            on_new_timeout: Duration::from_millis(300),
        };
        let start = Instant::now();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_findings_with_timeouts(&opts, timeouts, &mut out, &mut err);
        let elapsed = start.elapsed();

        let bg_pid = fs::read_to_string(&bg_pid_path)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        // Brief pause so any accidental SIGKILL on normal exit transitions the
        // child to Z/gone before checking liveness.
        thread::sleep(Duration::from_millis(30));
        // Normal exit must NOT kill user's background process (zombie-aware check).
        let bg_still_alive = bg_pid.is_some_and(pid_is_alive);
        if let Some(pid) = bg_pid {
            let _ = Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .stderr(Stdio::null())
                .status();
        }
        assert_eq!(code, EXIT_FINDINGS);
        assert!(
            elapsed < Duration::from_millis(6000),
            "handle.join() hung waiting for background stdin holder: {elapsed:?}"
        );
        assert!(
            bg_still_alive,
            "normal exit should not have killed the user's background process"
        );
        assert_eq!(read_state_file(&state_path).unwrap().len(), 70);
    }

    #[cfg(unix)]
    fn parse_proc_stat_is_alive(stat: &str) -> bool {
        // Linux `/proc/<pid>/stat` format: `<pid> (<comm>) <state> ...`.
        // `<comm>` may contain spaces or `)`, so locate the LAST `)` first.
        let Some(close) = stat.rfind(')') else {
            return false;
        };
        let state = stat[close + 1..].trim_start().as_bytes().first().copied();
        matches!(state, Some(b) if !matches!(b, b'Z' | b'X' | b'x'))
    }

    #[cfg(unix)]
    fn pid_is_alive(pid: u32) -> bool {
        #[cfg(target_os = "linux")]
        {
            match fs::read_to_string(format!("/proc/{pid}/stat")) {
                Ok(stat) => parse_proc_stat_is_alive(&stat),
                Err(_) => false,
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            match Command::new("ps")
                .args(["-o", "state=", "-p", &pid.to_string()])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
            {
                Ok(out) if out.status.success() => {
                    let state = String::from_utf8_lossy(&out.stdout);
                    let trimmed = state.trim();
                    !trimmed.is_empty() && !trimmed.starts_with('Z')
                }
                Ok(_) => false,
                Err(_) => Command::new("kill")
                    .args(["-0", &pid.to_string()])
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success()),
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn pid_is_alive_treats_proc_stat_zombies_and_live_zombie_as_dead() {
        assert!(parse_proc_stat_is_alive("1234 (sleep) S 1 1234 1234 0 -1"));
        assert!(parse_proc_stat_is_alive("1234 (sleep) R 1 1234 1234 0 -1"));
        assert!(parse_proc_stat_is_alive(
            "1234 (weird ) name (Z)) S 1 1234 1234"
        ));
        assert!(!parse_proc_stat_is_alive("1234 (sleep) Z 1 1234 1234 0 -1"));
        assert!(!parse_proc_stat_is_alive("1234 (sleep) X 1 1234 1234 0 -1"));
        assert!(!parse_proc_stat_is_alive("1234 (sleep) x 1 1234 1234 0 -1"));
        assert!(!parse_proc_stat_is_alive(
            "1234 (weird ) name (S)) Z 1 1234 1234"
        ));
        assert!(!parse_proc_stat_is_alive(""));
        assert!(!parse_proc_stat_is_alive("malformed"));

        // A real unreaped exited child becomes a live OS zombie (`Z`): `pid_is_alive`
        // must treat it as dead on both Linux (`/proc/<pid>/stat`) and non-Linux Unix (`ps`).
        let mut zombie = Command::new("sh")
            .args(["-c", "exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let zpid = zombie.id();
        let deadline = Instant::now() + Duration::from_secs(2);
        while pid_is_alive(zpid) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        let still_alive = pid_is_alive(zpid);
        let _ = zombie.wait();
        assert!(
            !still_alive,
            "unreaped zombie child (pid {zpid}) must be reported as not alive"
        );
    }

    #[cfg(unix)]
    #[test]
    fn on_new_timeout_kills_process_group_and_releases_stderr_pipe() {
        if let Ok(endpoint) = std::env::var("RSIA_TEST_PGID_ENDPOINT") {
            let tok = PathBuf::from(std::env::var("RSIA_TEST_PGID_TOKEN").unwrap());
            let on_new = std::env::var("RSIA_TEST_PGID_ON_NEW").unwrap();
            let opts = FindingsOptions {
                endpoint,
                observer_token_file: tok,
                severity: None,
                state_file: None,
                on_new: Some(on_new),
            };
            let timeouts = RunTimeouts {
                io_timeout: Duration::from_secs(2),
                total_timeout: Duration::from_secs(5),
                on_new_timeout: Duration::from_millis(200),
            };
            let code =
                run_findings_with_timeouts(&opts, timeouts, &mut io::stdout(), &mut io::stderr());
            std::process::exit(code);
        }

        let dir = TempDir::new("pgid-kill");
        let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
        let child_pid_path = dir.join("sleep.pid");
        let k1 = "5".repeat(32);
        let k1_c = k1.clone();
        let (ep, _, _) = start_mock_http(move |_, _, _| {
            let b = format!(
                r#"{{"items":[{}],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}}"#,
                item_json(&k1_c, "critical", false)
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                b.len(),
                b
            )
        });
        // Non-exec child `sleep 15` inherits stderr pipe from sh; killing only sh would leave
        // `sleep 15` alive holding the pipe open for 15 seconds.
        let on_new = format!("sleep 15 & echo $! > '{}'; wait", child_pid_path.display());
        let exe = std::env::current_exe().unwrap();
        let start = Instant::now();
        let output = Command::new(&exe)
            .args([
                "--exact",
                "findings::tests::on_new_timeout_kills_process_group_and_releases_stderr_pipe",
                "-q",
            ])
            .env("RSIA_TEST_PGID_ENDPOINT", &ep)
            .env("RSIA_TEST_PGID_TOKEN", &tok_path)
            .env("RSIA_TEST_PGID_ON_NEW", &on_new)
            .output()
            .unwrap();
        let elapsed = start.elapsed();

        let sleep_pid = fs::read_to_string(&child_pid_path)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        // Poll briefly for the kernel exit_files -> exit_notify transition to Z/gone,
        // using zombie-aware `pid_is_alive` (crucial in containers where PID 1 does not reap).
        let child_alive = sleep_pid.is_some_and(|pid| {
            let wait_deadline = Instant::now() + Duration::from_millis(250);
            while pid_is_alive(pid) && Instant::now() < wait_deadline {
                thread::sleep(Duration::from_millis(10));
            }
            pid_is_alive(pid)
        });
        if child_alive && let Some(pid) = sleep_pid {
            let _ = Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .stderr(Stdio::null())
                .status();
        }
        assert_eq!(output.status.code(), Some(EXIT_ERROR));
        assert!(
            !child_alive,
            "descendant sleep process survived --on-new timeout"
        );
        assert!(
            elapsed < Duration::from_millis(6000),
            "caller stderr pipe was held open after --on-new timeout: {elapsed:?}"
        );
        // Even on --on-new timeout, stdout still carries the fetched items JSON.
        let raw_stdout = String::from_utf8(output.stdout).unwrap();
        let stdout_text = raw_stdout
            .strip_prefix("\nrunning 1 test\n")
            .or_else(|| raw_stdout.strip_prefix("running 1 test\n"))
            .unwrap_or(&raw_stdout);
        let parsed_out = parse_json(stdout_text.trim()).expect("stdout must be pure items JSON");
        assert_eq!(parsed_out.as_array().unwrap().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn lock_file_refuses_symlink_and_stdout_write_does_not_hold_lock() {
        let dir = TempDir::new("lock-guards");
        let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
        let (ep, _, _) = start_mock_http(|_, _, _| {
            let b = r#"{"items":[],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}"#;
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                b.len(),
                b
            )
        });

        // 1. Symlink at lock file path pointing to a valid mode-0600 file must be refused.
        let real_target = write_token(&dir, "real-lock-target", b"", 0o600);
        let state_sym = dir.join("sym-state.json");
        let lock_sym = dir.join(".sym-state.json.lock");
        symlink(&real_target, &lock_sym).unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep.clone(),
                    observer_token_file: tok_path.clone(),
                    severity: None,
                    state_file: Some(state_sym),
                    on_new: None,
                },
                &mut out,
                &mut err
            ),
            EXIT_ERROR
        );
        assert!(out.is_empty());

        // 2. While stdout is being written, the state lock MUST already be released so a
        // blocked stdout pipe cannot hold the lock indefinitely.
        struct LockCheckingStdout {
            lock_path: PathBuf,
            lock_was_free: bool,
            buf: Vec<u8>,
        }
        impl Write for LockCheckingStdout {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                let probe = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&self.lock_path)?;
                if probe.try_lock().is_ok() {
                    self.lock_was_free = true;
                    let _ = probe.unlock();
                }
                self.buf.extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let state_clean = dir.join("clean-state.json");
        let lock_clean = dir.join(".clean-state.json.lock");
        let mut stdout_checker = LockCheckingStdout {
            lock_path: lock_clean,
            lock_was_free: false,
            buf: Vec::new(),
        };
        let mut err = Vec::new();
        assert_eq!(
            run_findings(
                &FindingsOptions {
                    endpoint: ep,
                    observer_token_file: tok_path,
                    severity: None,
                    state_file: Some(state_clean),
                    on_new: None,
                },
                &mut stdout_checker,
                &mut err
            ),
            EXIT_OK
        );
        assert!(
            stdout_checker.lock_was_free,
            "state lock was still held while writing stdout"
        );
    }

    #[cfg(unix)]
    #[test]
    fn strict_umask_0277_still_creates_mode_0600_lock_and_state_files() {
        if let Ok(endpoint) = std::env::var("RSIA_TEST_UMASK_ENDPOINT") {
            let tok = PathBuf::from(std::env::var("RSIA_TEST_UMASK_TOKEN").unwrap());
            let state = PathBuf::from(std::env::var("RSIA_TEST_UMASK_STATE").unwrap());
            let opts = FindingsOptions {
                endpoint,
                observer_token_file: tok,
                severity: None,
                state_file: Some(state),
                on_new: Some("true".to_owned()),
            };
            let c1 = run_findings(&opts, &mut io::sink(), &mut io::sink());
            if c1 != EXIT_FINDINGS {
                std::process::exit(10 + c1);
            }
            let c2 = run_findings(&opts, &mut io::sink(), &mut io::sink());
            std::process::exit(c2);
        }

        let dir = TempDir::new("umask-0277");
        let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
        let state_path = dir.join("umask-state.json");
        let k1 = "7".repeat(32);
        let k1_c = k1.clone();
        let (ep, _, _) = start_mock_http(move |_, _, _| {
            let b = format!(
                r#"{{"items":[{}],"next_cursor":null,"as_of_ms":1,"truncated_kinds":[]}}"#,
                item_json(&k1_c, "warn", false)
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                b.len(),
                b
            )
        });
        let exe = std::env::current_exe().unwrap();
        let status = Command::new("sh")
            .args([
                "-c",
                r#"umask 0277; exec "$0" --exact findings::tests::strict_umask_0277_still_creates_mode_0600_lock_and_state_files -q"#,
            ])
            .arg(&exe)
            .env("RSIA_TEST_UMASK_ENDPOINT", &ep)
            .env("RSIA_TEST_UMASK_TOKEN", &tok_path)
            .env("RSIA_TEST_UMASK_STATE", &state_path)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(EXIT_FINDINGS));
        let lock_mode = fs::symlink_metadata(dir.join(".umask-state.json.lock"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(lock_mode, 0o600);
        let state_mode = fs::symlink_metadata(&state_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(state_mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn on_new_failure_and_timeout_still_print_items_and_truncated_warning_after_unlock() {
        struct LockProbingWriter {
            lock_path: PathBuf,
            all_writes_unlocked: bool,
            writes_seen: usize,
            buf: Vec<u8>,
        }
        impl LockProbingWriter {
            fn new(lock_path: PathBuf) -> Self {
                Self {
                    lock_path,
                    all_writes_unlocked: true,
                    writes_seen: 0,
                    buf: Vec::new(),
                }
            }
        }
        impl Write for LockProbingWriter {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                let probe = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&self.lock_path)?;
                self.writes_seen += 1;
                match probe.try_lock() {
                    Ok(()) => {
                        let _ = probe.unlock();
                    }
                    Err(_) => {
                        self.all_writes_unlocked = false;
                    }
                }
                self.buf.extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let dir = TempDir::new("onnew-fail-stdout");
        let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
        let k1 = "a".repeat(32);

        // 1. --on-new non-zero exit with non-empty truncated_kinds:
        //    lock released -> stdout gets items JSON -> stderr gets truncated warning -> stderr gets error -> exit 2.
        let k1_c = k1.clone();
        let (ep_fail, _, _) = start_mock_http(move |_, _, _| {
            let body = format!(
                r#"{{"items":[{}],"next_cursor":null,"as_of_ms":10,"truncated_kinds":["budget_low"]}}"#,
                item_json(&k1_c, "critical", false)
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
        });
        let state_fail = dir.join("fail-state.json");
        let lock_fail = dir.join(".fail-state.json.lock");
        let mut out_w = LockProbingWriter::new(lock_fail.clone());
        let mut err_w = LockProbingWriter::new(lock_fail);
        let code = run_findings(
            &FindingsOptions {
                endpoint: ep_fail,
                observer_token_file: tok_path.clone(),
                severity: None,
                state_file: Some(state_fail.clone()),
                on_new: Some("exit 7".to_owned()),
            },
            &mut out_w,
            &mut err_w,
        );
        assert_eq!(code, EXIT_ERROR);
        assert!(out_w.writes_seen > 0 && out_w.all_writes_unlocked);
        assert!(err_w.writes_seen > 0 && err_w.all_writes_unlocked);
        let out_json = parse_json(String::from_utf8(out_w.buf).unwrap().trim()).unwrap();
        let out_items = out_json.as_array().unwrap();
        assert_eq!(out_items.len(), 1);
        assert_eq!(
            get_field(out_items[0].as_object().unwrap(), "finding_key")
                .unwrap()
                .as_str()
                .unwrap(),
            k1
        );
        let err_text = String::from_utf8(err_w.buf).unwrap();
        let warn_pos = err_text
            .find("warning: findings truncated for kinds [budget_low]")
            .expect("missing truncated_kinds warning on --on-new failure");
        let err_pos = err_text
            .find("on_new_failed")
            .expect("missing on_new_failed error on stderr");
        assert!(
            warn_pos < err_pos,
            "truncated warning must precede error line:\n{err_text}"
        );
        assert_eq!(read_state_file(&state_fail).unwrap(), Vec::<String>::new());

        // 2. --on-new timeout with non-empty truncated_kinds:
        //    same contract: unlock -> items JSON on stdout -> truncated warning -> timeout error -> exit 2.
        let k1_t = k1.clone();
        let (ep_to, _, _) = start_mock_http(move |_, _, _| {
            let body = format!(
                r#"{{"items":[{}],"next_cursor":null,"as_of_ms":11,"truncated_kinds":["job_blocked"]}}"#,
                item_json(&k1_t, "warn", false)
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
        });
        let state_to = dir.join("to-state.json");
        let lock_to = dir.join(".to-state.json.lock");
        let mut out_w = LockProbingWriter::new(lock_to.clone());
        let mut err_w = LockProbingWriter::new(lock_to);
        let code = run_findings_with_timeouts(
            &FindingsOptions {
                endpoint: ep_to,
                observer_token_file: tok_path.clone(),
                severity: None,
                state_file: Some(state_to.clone()),
                on_new: Some("exec sleep 10".to_owned()),
            },
            RunTimeouts {
                io_timeout: Duration::from_secs(2),
                total_timeout: Duration::from_secs(5),
                on_new_timeout: Duration::from_millis(150),
            },
            &mut out_w,
            &mut err_w,
        );
        assert_eq!(code, EXIT_ERROR);
        assert!(out_w.writes_seen > 0 && out_w.all_writes_unlocked);
        assert!(err_w.writes_seen > 0 && err_w.all_writes_unlocked);
        let out_json = parse_json(String::from_utf8(out_w.buf).unwrap().trim()).unwrap();
        let out_items = out_json.as_array().unwrap();
        assert_eq!(out_items.len(), 1);
        assert_eq!(
            get_field(out_items[0].as_object().unwrap(), "finding_key")
                .unwrap()
                .as_str()
                .unwrap(),
            k1
        );
        let err_text = String::from_utf8(err_w.buf).unwrap();
        let warn_pos = err_text
            .find("warning: findings truncated for kinds [job_blocked]")
            .expect("missing truncated_kinds warning on --on-new timeout");
        let err_pos = err_text
            .find("on_new_timeout")
            .expect("missing on_new_timeout error on stderr");
        assert!(
            warn_pos < err_pos,
            "truncated warning must precede timeout error:\n{err_text}"
        );
        assert_eq!(read_state_file(&state_to).unwrap(), Vec::<String>::new());

        // 3. Upstream HTTP error after lock acquisition also writes error line after releasing lock.
        let (ep_500, _, _) = start_mock_http(|_, _, _| {
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_owned()
        });
        let state_500 = dir.join("http500-state.json");
        let lock_500 = dir.join(".http500-state.json.lock");
        let mut out_w = LockProbingWriter::new(lock_500.clone());
        let mut err_w = LockProbingWriter::new(lock_500);
        let code = run_findings(
            &FindingsOptions {
                endpoint: ep_500,
                observer_token_file: tok_path,
                severity: None,
                state_file: Some(state_500),
                on_new: None,
            },
            &mut out_w,
            &mut err_w,
        );
        assert_eq!(code, EXIT_ERROR);
        assert_eq!(out_w.writes_seen, 0);
        assert!(
            err_w.writes_seen > 0 && err_w.all_writes_unlocked,
            "stderr error line on fetch failure must be written after releasing state lock"
        );
    }

    #[cfg(unix)]
    #[test]
    fn state_file_write_failure_still_prints_items_and_truncated_warning_after_unlock() {
        struct LockProbingWriter {
            lock_path: PathBuf,
            all_writes_unlocked: bool,
            writes_seen: usize,
            buf: Vec<u8>,
        }
        impl LockProbingWriter {
            fn new(lock_path: PathBuf) -> Self {
                Self {
                    lock_path,
                    all_writes_unlocked: true,
                    writes_seen: 0,
                    buf: Vec::new(),
                }
            }
        }
        impl Write for LockProbingWriter {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                let probe = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&self.lock_path)?;
                self.writes_seen += 1;
                match probe.try_lock() {
                    Ok(()) => {
                        let _ = probe.unlock();
                    }
                    Err(_) => {
                        self.all_writes_unlocked = false;
                    }
                }
                self.buf.extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let dir = TempDir::new("state-write-fail");
        let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
        let state_path = dir.join("state.json");
        let lock_path = dir.join(".state.json.lock");
        let k1 = "b".repeat(32);
        let k1_c = k1.clone();
        let (ep, _, _) = start_mock_http(move |_, _, _| {
            let body = format!(
                r#"{{"items":[{}],"next_cursor":null,"as_of_ms":20,"truncated_kinds":["budget_low","job_blocked"]}}"#,
                item_json(&k1_c, "warn", false)
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
        });
        // --on-new succeeds (exit 0) while creating a directory at `state_path`, so
        // `write_state_file` fails deterministically (even when running as root).
        let cmd = format!("mkdir '{}' && exit 0", state_path.display());
        let mut out_w = LockProbingWriter::new(lock_path.clone());
        let mut err_w = LockProbingWriter::new(lock_path);
        let code = run_findings(
            &FindingsOptions {
                endpoint: ep,
                observer_token_file: tok_path,
                severity: None,
                state_file: Some(state_path),
                on_new: Some(cmd),
            },
            &mut out_w,
            &mut err_w,
        );
        assert_eq!(code, EXIT_ERROR);
        assert!(out_w.writes_seen > 0 && out_w.all_writes_unlocked);
        assert!(err_w.writes_seen > 0 && err_w.all_writes_unlocked);
        let out_json = parse_json(String::from_utf8(out_w.buf).unwrap().trim()).unwrap();
        let out_items = out_json.as_array().unwrap();
        assert_eq!(out_items.len(), 1);
        assert_eq!(
            get_field(out_items[0].as_object().unwrap(), "finding_key")
                .unwrap()
                .as_str()
                .unwrap(),
            k1
        );
        let err_text = String::from_utf8(err_w.buf).unwrap();
        let warn_pos = err_text
            .find("warning: findings truncated for kinds [budget_low, job_blocked]")
            .expect("missing truncated_kinds warning on state write failure");
        let err_pos = err_text
            .find("state_file_")
            .expect("missing state_file error on stderr");
        assert!(
            warn_pos < err_pos,
            "truncated warning must precede state-write error line:\n{err_text}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn state_read_error_and_unreachable_release_lock_before_stderr_and_stdout_error_keeps_warnings()
    {
        struct LockProbingWriter {
            lock_path: PathBuf,
            all_writes_unlocked: bool,
            writes_seen: usize,
            buf: Vec<u8>,
        }
        impl LockProbingWriter {
            fn new(lock_path: PathBuf) -> Self {
                Self {
                    lock_path,
                    all_writes_unlocked: true,
                    writes_seen: 0,
                    buf: Vec::new(),
                }
            }
        }
        impl Write for LockProbingWriter {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                let probe = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&self.lock_path)?;
                self.writes_seen += 1;
                match probe.try_lock() {
                    Ok(()) => {
                        let _ = probe.unlock();
                    }
                    Err(_) => {
                        self.all_writes_unlocked = false;
                    }
                }
                self.buf.extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        struct FailingStdoutWriter;
        impl Write for FailingStdoutWriter {
            fn write(&mut self, _data: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        // Subcase 1: `read_state_file` failure releases `.state.json.lock` before stderr write.
        {
            let dir = TempDir::new("state-read-unlock");
            let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
            let state_path = dir.join("state.json");
            let lock_path = dir.join(".state.json.lock");
            write_token(&dir, "state.json", b"{not-json", 0o600);
            let mut out_w = Vec::new();
            let mut err_w = LockProbingWriter::new(lock_path);
            let code = run_findings(
                &FindingsOptions {
                    endpoint: "http://127.0.0.1:1".to_owned(),
                    observer_token_file: tok_path,
                    severity: None,
                    state_file: Some(state_path),
                    on_new: None,
                },
                &mut out_w,
                &mut err_w,
            );
            assert_eq!(code, EXIT_ERROR);
            assert!(out_w.is_empty());
            assert!(
                err_w.writes_seen > 0 && err_w.all_writes_unlocked,
                "state lock must be released before writing read_state_file error to stderr"
            );
            let err_text = String::from_utf8(err_w.buf).unwrap();
            assert!(
                err_text.contains("state_file_"),
                "expected state_file_ error on stderr: {err_text}"
            );
        }

        // Subcase 2: `FetchError::Unreachable` releases `.state.json.lock` before stderr write.
        {
            let dir = TempDir::new("unreachable-unlock");
            let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
            let state_path = dir.join("state.json");
            let lock_path = dir.join(".state.json.lock");
            let closed = TcpListener::bind("127.0.0.1:0").unwrap();
            let closed_port = closed.local_addr().unwrap().port();
            drop(closed);
            let mut out_w = Vec::new();
            let mut err_w = LockProbingWriter::new(lock_path);
            let code = run_findings(
                &FindingsOptions {
                    endpoint: format!("http://127.0.0.1:{closed_port}"),
                    observer_token_file: tok_path,
                    severity: None,
                    state_file: Some(state_path),
                    on_new: None,
                },
                &mut out_w,
                &mut err_w,
            );
            assert_eq!(code, EXIT_UNREACHABLE);
            assert!(out_w.is_empty());
            assert!(
                err_w.writes_seen > 0 && err_w.all_writes_unlocked,
                "state lock must be released before writing serve_unreachable to stderr"
            );
            let err_text = String::from_utf8(err_w.buf).unwrap();
            assert!(err_text.contains("serve_unreachable"));
        }

        // Subcase 3a: stdout write failure with `truncated_kinds` and failing `--on-new`
        // exits 2, releases lock before stderr, and still prints all three diagnostics in order.
        {
            let dir = TempDir::new("stdout-fail-with-on-new");
            let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
            let state_path = dir.join("state.json");
            let lock_path = dir.join(".state.json.lock");
            let k1 = "c".repeat(32);
            let k1_c = k1.clone();
            let (ep, _, _) = start_mock_http(move |_, _, _| {
                let body = format!(
                    r#"{{"items":[{}],"next_cursor":null,"as_of_ms":30,"truncated_kinds":["budget_low"]}}"#,
                    item_json(&k1_c, "warn", false)
                );
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
            });
            let mut out_w = FailingStdoutWriter;
            let mut err_w = LockProbingWriter::new(lock_path);
            let code = run_findings(
                &FindingsOptions {
                    endpoint: ep,
                    observer_token_file: tok_path,
                    severity: None,
                    state_file: Some(state_path),
                    on_new: Some("exit 7".to_owned()),
                },
                &mut out_w,
                &mut err_w,
            );
            assert_eq!(code, EXIT_ERROR);
            assert!(err_w.writes_seen > 0 && err_w.all_writes_unlocked);
            let err_text = String::from_utf8(err_w.buf).unwrap();
            let out_err_pos = err_text
                .find("stdout_write_failed:")
                .expect("expected stdout_write_failed on stderr");
            let warn_pos = err_text
                .find("warning: findings truncated for kinds [budget_low]")
                .expect("expected truncated_kinds warning even when stdout fails");
            let on_new_pos = err_text
                .find("on_new_failed:")
                .expect("expected --on-new failure line even when stdout fails");
            assert!(
                out_err_pos < warn_pos && warn_pos < on_new_pos,
                "expected stdout error -> truncated warning -> on_new error order:\n{err_text}"
            );
        }

        // Subcase 3b: stdout write failure with NO deferred error still returns EXIT_ERROR (2)
        // and still emits `truncated_kinds` warning.
        {
            let dir = TempDir::new("stdout-fail-clean-on-new");
            let tok_path = write_token(&dir, "obs.tok", TOKEN.as_bytes(), 0o600);
            let (ep, _, _) = start_mock_http(|_, _, _| {
                let body = r#"{"items":[],"next_cursor":null,"as_of_ms":31,"truncated_kinds":["job_blocked"]}"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
            });
            let mut out_w = FailingStdoutWriter;
            let mut err_w = Vec::new();
            let code = run_findings(
                &FindingsOptions {
                    endpoint: ep,
                    observer_token_file: tok_path,
                    severity: None,
                    state_file: None,
                    on_new: None,
                },
                &mut out_w,
                &mut err_w,
            );
            assert_eq!(code, EXIT_ERROR);
            let err_text = String::from_utf8(err_w).unwrap();
            assert!(err_text.contains("stdout_write_failed:"));
            assert!(err_text.contains("warning: findings truncated for kinds [job_blocked]"));
        }
    }
}
