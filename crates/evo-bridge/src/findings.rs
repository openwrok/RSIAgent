//! Out-of-session observer client behind `rsia findings` (plan2:AM-54,
//! plan2:AM-56, plan2:D-95, plan2:D-111, plan2:H3-05).
//!
//! Reads `POST /v1/manage/view.findings.list` over loopback HTTP using the
//! observer token file, prints `items` JSON to stdout, optionally invokes a
//! user-supplied `--on-new` command once with newly seen unacknowledged
//! findings on stdin, and persists reported `finding_key` values in a
//! mode-0600 bounded state file written atomically via temporary file + rename.
//! Never calls `findings.ack`, never installs schedules, and depends on the
//! Rust standard library only.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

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

/// Reads and validates the observer token file: regular non-symlink file, mode
/// 0600 on Unix, UTF-8, at most one trailing LF stripped, 16..=4096 bytes, no
/// control characters. Never quotes token contents in errors.
pub fn read_observer_token(path: &Path) -> Result<String, FindingsError> {
    let invalid = || FindingsError::new("observer_token_invalid", "observer token file is invalid");
    let meta = fs::symlink_metadata(path).map_err(|_| invalid())?;
    if !meta.file_type().is_file() || meta.len() > 4097 {
        return Err(invalid());
    }
    #[cfg(unix)]
    if (meta.permissions().mode() & 0o7777) != 0o600 {
        return Err(invalid());
    }
    let file = File::open(path).map_err(|_| invalid())?;
    let opened = file.metadata().map_err(|_| invalid())?;
    if !opened.is_file() || opened.len() > 4097 {
        return Err(invalid());
    }
    #[cfg(unix)]
    if (opened.permissions().mode() & 0o7777) != 0o600 {
        return Err(invalid());
    }
    let mut bytes = Vec::with_capacity(opened.len() as usize);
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
/// A missing file yields an empty list; symlinks, non-0600 permissions,
/// oversized files, and invalid schemas are refused.
pub fn read_state_file(path: &Path) -> Result<Vec<String>, FindingsError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => {
            return Err(FindingsError::new(
                "state_file_invalid",
                "unable to inspect state file",
            ));
        }
    };
    if !meta.file_type().is_file() || meta.len() > MAX_STATE_FILE_BYTES {
        return Err(FindingsError::new(
            "state_file_invalid",
            "state file must be a bounded regular file",
        ));
    }
    #[cfg(unix)]
    if (meta.permissions().mode() & 0o7777) != 0o600 {
        return Err(FindingsError::new(
            "state_file_invalid",
            "state file must have mode 0600",
        ));
    }
    let file = File::open(path)
        .map_err(|_| FindingsError::new("state_file_invalid", "unable to open state file"))?;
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
        if key.is_empty() || !seen.insert(key) {
            return Err(FindingsError::new(
                "state_file_invalid",
                "reported_keys must be nonempty unique strings",
            ));
        }
        keys.push(key.to_owned());
    }
    Ok(keys)
}

/// Atomically writes `keys` (capped at `MAX_STATE_KEYS`) to `path` with mode
/// `0600` by writing to a sibling temporary file, fsyncing, and renaming.
pub fn write_state_file(path: &Path, keys: &[String]) -> Result<(), FindingsError> {
    if keys.len() > MAX_STATE_KEYS {
        return Err(FindingsError::new(
            "state_file_invalid",
            "cannot store more than 1000 keys",
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_file()
    {
        return Err(FindingsError::new(
            "state_file_invalid",
            "state file target is not a regular file",
        ));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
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

    let (tmp_path, mut tmp_file) = create_private_temp_file(parent)?;
    let write_res = (|| -> io::Result<()> {
        tmp_file.write_all(payload.as_bytes())?;
        tmp_file.sync_all()?;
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
    Ok(())
}

fn create_private_temp_file(parent: &Path) -> Result<(PathBuf, File), FindingsError> {
    let pid = std::process::id();
    for _ in 0..32 {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".rsia-findings-state.{pid}.{seq}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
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

/// Runs `rsia findings` end to end with the default 4-second HTTP timeout.
pub fn run_findings(
    options: &FindingsOptions,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    run_findings_with_timeout(options, Duration::from_secs(4), stdout, stderr)
}

/// Runs `rsia findings` end to end with a caller-specified transport timeout.
pub fn run_findings_with_timeout(
    options: &FindingsOptions,
    timeout: Duration,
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
    let reported_before = match &options.state_file {
        Some(path) => match read_state_file(path) {
            Ok(keys) => Some(keys),
            Err(err) => {
                let _ = writeln!(stderr, "{err}");
                return EXIT_ERROR;
            }
        },
        None => None,
    };

    let (items_json, summaries) = match fetch_all_findings(addr, &host, &token, timeout) {
        Ok(result) => result,
        Err(FetchError::Unreachable) => {
            let _ = writeln!(stderr, "serve_unreachable: failed to reach rsia serve");
            return EXIT_UNREACHABLE;
        }
        Err(FetchError::Failed(err)) => {
            let _ = writeln!(stderr, "{err}");
            return EXIT_ERROR;
        }
    };

    let mut rendered_items = String::new();
    write_json(&JsonValue::Array(items_json.clone()), &mut rendered_items);
    if writeln!(stdout, "{rendered_items}").is_err() {
        let _ = writeln!(stderr, "stdout_write_failed: unable to write findings JSON");
        return EXIT_ERROR;
    }

    if let Some(cmd) = &options.on_new {
        let new_indices =
            select_new_finding_indices(&summaries, options.severity, reported_before.as_deref());
        if !new_indices.is_empty() {
            let new_items: Vec<JsonValue> = new_indices
                .iter()
                .map(|&idx| items_json[idx].clone())
                .collect();
            let mut stdin_json = String::new();
            write_json(&JsonValue::Array(new_items), &mut stdin_json);
            stdin_json.push('\n');
            if let Err(err) = run_on_new_command(cmd, stdin_json.as_bytes()) {
                let _ = writeln!(stderr, "{err}");
                return EXIT_ERROR;
            }
            if let Some(state_path) = &options.state_file {
                let newly_reported: Vec<String> = new_indices
                    .iter()
                    .map(|&idx| summaries[idx].finding_key.clone())
                    .collect();
                let merged =
                    merge_reported_keys(reported_before.as_deref().unwrap_or(&[]), &newly_reported);
                if let Err(err) = write_state_file(state_path, &merged) {
                    let _ = writeln!(stderr, "{err}");
                    return EXIT_ERROR;
                }
            }
        }
    }

    evaluate_exit_code(&summaries, options.severity, true)
}

fn run_on_new_command(command: &str, stdin_bytes: &[u8]) -> Result<(), FindingsError> {
    #[cfg(unix)]
    let mut cmd = {
        let mut c = Command::new("sh");
        c.args(["-c", command]);
        c
    };
    #[cfg(not(unix))]
    let mut cmd = {
        let mut c = Command::new("cmd");
        c.args(["/C", command]);
        c
    };
    // Keep child stdout isolated so user command output never corrupts findings JSON.
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cmd
        .spawn()
        .map_err(|_| FindingsError::new("on_new_failed", "unable to spawn --on-new command"))?;
    if let Some(mut child_stdin) = child.stdin.take() {
        let _ = child_stdin.write_all(stdin_bytes);
    }
    let status = child
        .wait()
        .map_err(|_| FindingsError::new("on_new_failed", "unable to wait for --on-new command"))?;
    if !status.success() {
        return Err(FindingsError::new(
            "on_new_failed",
            "the --on-new command exited with a non-zero status",
        ));
    }
    Ok(())
}

enum FetchError {
    Unreachable,
    Failed(FindingsError),
}

fn fetch_all_findings(
    addr: SocketAddr,
    host: &str,
    token: &str,
    timeout: Duration,
) -> Result<(Vec<JsonValue>, Vec<FindingSummary>), FetchError> {
    let mut all_items = Vec::new();
    let mut all_summaries = Vec::new();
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
        let raw = post_view_page(addr, host, token, body.as_bytes(), timeout)?;
        if contains_subslice(&raw, token.as_bytes()) {
            return Err(FetchError::Failed(FindingsError::new(
                "upstream_response_invalid",
                "server response echoed observer credential",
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
        let obj = parsed.as_object().ok_or_else(|| {
            FetchError::Failed(FindingsError::new(
                "upstream_response_invalid",
                "server response must be a JSON object",
            ))
        })?;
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
            None => return Ok((all_items, all_summaries)),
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
            "finding item is missing required fields",
        )
    };
    let obj = item.as_object().ok_or_else(invalid)?;
    let finding_key = get_field(obj, "finding_key")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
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

fn post_view_page(
    addr: SocketAddr,
    host: &str,
    token: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, FetchError> {
    let mut stream =
        TcpStream::connect_timeout(&addr, timeout).map_err(|_| FetchError::Unreachable)?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let request = format!(
        "POST {FINDINGS_VIEW_PATH} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .and_then(|_| stream.write_all(body))
        .and_then(|_| stream.flush())
        .map_err(|_| FetchError::Unreachable)?;

    // Read headers bounded by MAX_HEADER_BYTES.
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_subslice(&raw, b"\r\n\r\n") {
            break pos;
        }
        if raw.len() >= MAX_HEADER_BYTES {
            return Err(FetchError::Failed(FindingsError::new(
                "upstream_response_invalid",
                "server response headers exceed size limit",
            )));
        }
        match stream.read(&mut buf) {
            Ok(0) => {
                return if raw.is_empty() {
                    Err(FetchError::Unreachable)
                } else {
                    Err(FetchError::Failed(FindingsError::new(
                        "upstream_response_invalid",
                        "server closed connection before response headers completed",
                    )))
                };
            }
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                ) =>
            {
                return Err(FetchError::Unreachable);
            }
            Err(_) => return Err(FetchError::Unreachable),
        }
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
            let parsed: usize = value.parse().map_err(|_| {
                FetchError::Failed(FindingsError::new(
                    "upstream_response_invalid",
                    "invalid Content-Length header",
                ))
            })?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(FetchError::Failed(FindingsError::new(
                    "upstream_response_invalid",
                    "conflicting Content-Length headers",
                )));
            }
            if parsed > MAX_RESPONSE_BYTES {
                return Err(FetchError::Failed(FindingsError::new(
                    "upstream_too_large",
                    "server response exceeds 512 KiB",
                )));
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
        {
            chunked = true;
        }
    }

    let remainder = raw[header_end + 4..].to_vec();
    if chunked {
        read_chunked_body(&mut stream, remainder)
    } else if let Some(expected) = content_length {
        read_exact_bounded_body(&mut stream, remainder, expected)
    } else {
        read_eof_bounded_body(&mut stream, remainder)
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
        match stream.read(&mut buf[..want]) {
            Ok(0) => {
                return Err(FetchError::Failed(FindingsError::new(
                    "upstream_response_invalid",
                    "server closed connection before Content-Length bytes arrived",
                )));
            }
            Ok(n) => body.extend_from_slice(&buf[..n]),
            Err(_) => return Err(FetchError::Unreachable),
        }
    }
    Ok(body)
}

fn read_eof_bounded_body(stream: &mut TcpStream, mut body: Vec<u8>) -> Result<Vec<u8>, FetchError> {
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(FetchError::Failed(FindingsError::new(
            "upstream_too_large",
            "server response exceeds 512 KiB",
        )));
    }
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return Ok(body),
            Ok(n) => {
                body.extend_from_slice(&buf[..n]);
                if body.len() > MAX_RESPONSE_BYTES {
                    return Err(FetchError::Failed(FindingsError::new(
                        "upstream_too_large",
                        "server response exceeds 512 KiB",
                    )));
                }
            }
            Err(_) => return Err(FetchError::Unreachable),
        }
    }
}

fn read_chunked_body(stream: &mut TcpStream, mut wire: Vec<u8>) -> Result<Vec<u8>, FetchError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut buf = [0u8; 4096];
    let mut ensure =
        |stream: &mut TcpStream, wire: &mut Vec<u8>, need: usize| -> Result<(), FetchError> {
            while wire.len() < need {
                match stream.read(&mut buf) {
                    Ok(0) => {
                        return Err(FetchError::Failed(FindingsError::new(
                            "upstream_response_invalid",
                            "truncated chunked body",
                        )));
                    }
                    Ok(n) => wire.extend_from_slice(&buf[..n]),
                    Err(_) => return Err(FetchError::Unreachable),
                }
            }
            Ok(())
        };

    loop {
        let line_end = loop {
            if let Some(rel) = find_subslice(&wire[pos..], b"\r\n") {
                break pos + rel;
            }
            if wire.len() - pos > 1024 {
                return Err(FetchError::Failed(FindingsError::new(
                    "upstream_response_invalid",
                    "chunk size line too long",
                )));
            }
            let target = wire.len() + 1;
            ensure(stream, &mut wire, target)?;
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
            return Ok(out);
        }
        if out.len().saturating_add(size) > MAX_RESPONSE_BYTES {
            return Err(FetchError::Failed(FindingsError::new(
                "upstream_too_large",
                "server response exceeds 512 KiB",
            )));
        }
        ensure(stream, &mut wire, pos + size + 2)?;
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
}
