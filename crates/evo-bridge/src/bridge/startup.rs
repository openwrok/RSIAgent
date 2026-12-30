//! Startup validation, `/v2/health` verification, and deterministic exit codes
//! for `rsia mcp-bridge` (plan2:MT-05, plan2:MT-06, plan2:MT-08, plan2:MT-15,
//! plan2:MT-16, plan2:RV-88).

use crate::mcp_config::{MAX_SCOPES, Tool, validate_loopback_endpoint};
use crate::scope::{self, ResolvedSessionId, ScopeId};
use evo_core::identifier;
use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Number, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
#[cfg(all(unix, not(target_os = "linux")))]
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::io::AsyncReadExt;

/// Normal bridge exit code (plan2:MT-06).
pub const EXIT_OK: i32 = 0;
/// Invalid CLI arguments or invalid token file (plan2:MT-06).
pub const EXIT_INVALID_ARGUMENT_OR_TOKEN: i32 = 2;
/// Running `rsia serve` is unreachable or timed out (plan2:MT-06).
pub const EXIT_SERVE_UNREACHABLE: i32 = 3;
/// `version`, `git_sha`, or `schema_digests` mismatch or incompatible health payload (plan2:MT-06).
pub const EXIT_VERSION_OR_DIGEST_MISMATCH: i32 = 4;
/// `--endpoint` host is not literal `127.0.0.1` or `[::1]` (including `localhost`) (plan2:MT-06).
pub const EXIT_NON_LOOPBACK_ENDPOINT: i32 = 5;
/// Bearer token rejected or authenticated caller is not an `mcp_bridge` Agent (plan2:MT-06).
pub const EXIT_AUTH_OR_CALLER_REJECTED: i32 = 6;
/// `--bank-id` is absent from `/v2/health` `memory_banks` or not `active` (plan2:MT-06).
pub const EXIT_BANK_UNAVAILABLE: i32 = 7;

/// Startup `GET /v2/health` timeout (2 seconds) (plan2:RV-88).
pub const HEALTH_CHECK_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum on-disk token file size (4,096 token bytes + at most 1 trailing LF).
const MAX_TOKEN_FILE_BYTES: u64 = 4097;
/// Minimum bearer token length after stripping at most one trailing LF.
const MIN_TOKEN_BYTES: usize = 16;
/// Maximum bearer token length after stripping at most one trailing LF.
const MAX_TOKEN_BYTES: usize = 4096;
/// Maximum response body size accepted from `GET /v2/health` (256 KiB).
const MAX_HEALTH_BODY_BYTES: usize = 256 * 1024;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd"
))]
const OPEN_NOFOLLOW_NONBLOCK_CLOEXEC: i32 = 0x0100 | 0x0004 | 0x1000000;
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )
))]
const OPEN_NOFOLLOW_NONBLOCK_CLOEXEC: i32 = 0o100000 | 0o4000 | 0o2000000;
#[cfg(all(
    target_os = "linux",
    not(any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    ))
))]
const OPEN_NOFOLLOW_NONBLOCK_CLOEXEC: i32 = 0o400000 | 0o4000 | 0o2000000;

/// Redacted bearer token loaded once from `--token-file` (plan2:MT-08).
///
/// Intentionally omits `Display` and redacts `Debug` so token bytes never
/// appear in logs, error chains, or formatted diagnostics.
#[derive(Clone, PartialEq, Eq)]
pub struct BearerToken(String);

impl BearerToken {
    /// Returns the raw token string for constructing `Authorization` headers.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BearerToken(<redacted>)")
    }
}

/// Build version, commit SHA, and migration schema digests expected from
/// `GET /v2/health`, passed in by `apps/rsia` from `evo-http` so `evo-bridge`
/// never depends on `evo-storage` (plan2:RV-88, plan2:MT-16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedHealthIdentity {
    pub version: String,
    pub git_sha: String,
    pub schema_digests: BTreeMap<String, String>,
}

/// Startup arguments for `rsia mcp-bridge` (plan2:MT-06, plan2:RV-78).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeConfig {
    pub tool: Option<String>,
    pub endpoint: String,
    pub token_file: PathBuf,
    pub bank_id: Option<String>,
    pub scopes: Vec<String>,
}

/// Authenticated caller returned by `GET /v2/health`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthCaller {
    pub actor: String,
    pub role: String,
    pub host_class: Option<String>,
    pub ingress: Option<String>,
}

/// Active memory bank verified during startup when `--bank-id` is supplied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedBank {
    pub bank_id: String,
    pub bank_epoch_id: String,
}

/// Verified bridge startup state ready to serve MCP stdio requests.
#[derive(Clone)]
pub struct VerifiedStartup {
    pub tool: Tool,
    pub endpoint: String,
    pub token: BearerToken,
    pub expected_identity: ExpectedHealthIdentity,
    pub caller: HealthCaller,
    pub scopes: Vec<ScopeId>,
    pub selected_bank: Option<SelectedBank>,
    pub discovered_bank: Option<SelectedBank>,
    pub session: ResolvedSessionId,
}

impl fmt::Debug for VerifiedStartup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedStartup")
            .field("tool", &self.tool)
            .field("endpoint", &self.endpoint)
            .field("token", &self.token)
            .field("expected_identity", &self.expected_identity)
            .field("caller", &self.caller)
            .field("scopes", &self.scopes)
            .field("selected_bank", &self.selected_bank)
            .field("discovered_bank", &self.discovered_bank)
            .field("session", &self.session)
            .finish()
    }
}

/// Structured startup failure mapped to the exact `rsia mcp-bridge` exit codes
/// (plan2:MT-06).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeError {
    InvalidTool,
    InvalidEndpoint,
    NonLoopbackEndpoint,
    InvalidBankId,
    InvalidScope,
    InvalidTokenFile,
    RandomSourceUnavailable,
    ServeUnreachable,
    VersionOrDigestMismatch,
    AuthOrCallerRejected,
    BankUnavailable,
}

impl BridgeError {
    /// Machine-readable diagnostic code printed to stderr on startup failure.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidTool => "invalid_tool",
            Self::InvalidEndpoint => "invalid_endpoint",
            Self::NonLoopbackEndpoint => "non_loopback_endpoint",
            Self::InvalidBankId => "invalid_bank_id",
            Self::InvalidScope => "invalid_scope",
            Self::InvalidTokenFile => "invalid_token_file",
            Self::RandomSourceUnavailable => "random_source_unavailable",
            Self::ServeUnreachable => "serve_unreachable",
            Self::VersionOrDigestMismatch => "health_version_or_digest_mismatch",
            Self::AuthOrCallerRejected => "auth_or_caller_rejected",
            Self::BankUnavailable => "bank_unavailable",
        }
    }

    /// Process exit code required by `plan2:MT-06`.
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        match self {
            Self::InvalidTool
            | Self::InvalidEndpoint
            | Self::InvalidBankId
            | Self::InvalidScope
            | Self::InvalidTokenFile
            | Self::RandomSourceUnavailable => EXIT_INVALID_ARGUMENT_OR_TOKEN,
            Self::ServeUnreachable => EXIT_SERVE_UNREACHABLE,
            Self::VersionOrDigestMismatch => EXIT_VERSION_OR_DIGEST_MISMATCH,
            Self::NonLoopbackEndpoint => EXIT_NON_LOOPBACK_ENDPOINT,
            Self::AuthOrCallerRejected => EXIT_AUTH_OR_CALLER_REJECTED,
            Self::BankUnavailable => EXIT_BANK_UNAVAILABLE,
        }
    }
}

impl fmt::Display for BridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for BridgeError {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HealthV2Bank {
    bank_id: String,
    #[allow(dead_code)]
    repo_id: String,
    #[allow(dead_code)]
    bank_label: String,
    bank_epoch_id: String,
    state: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HealthV2Payload {
    version: String,
    git_sha: String,
    schema_digests: BTreeMap<String, String>,
    #[allow(dead_code)]
    guarantee_tier: String,
    #[allow(dead_code)]
    capability_level: Value,
    #[allow(dead_code)]
    host_claims: String,
    #[allow(dead_code)]
    bank_epoch_id: Option<String>,
    #[allow(dead_code)]
    enabled_capabilities: Vec<String>,
    caller: Option<HealthCaller>,
    #[allow(dead_code)]
    credential_isolation: String,
    #[allow(dead_code)]
    self_approval_prevented: bool,
    #[allow(dead_code)]
    credential_reachability: Value,
    #[allow(dead_code)]
    eval_arm_sha256: Option<String>,
    memory_banks: Option<Vec<HealthV2Bank>>,
    #[allow(dead_code)]
    delivery_mismatch: Option<Value>,
}

/// Validates `--endpoint` before reading `--token-file` or touching the
/// network (plan2:MT-06).
///
/// Accepts strictly `http://127.0.0.1:<port>` or `http://[::1]:<port>` with a
/// canonical port in `1..=65535`. Returns [`BridgeError::NonLoopbackEndpoint`]
/// (exit 5) when an `http://` or `https://` URL specifies any host other than
/// the literal loopback IP addresses `127.0.0.1` or `[::1]` (including
/// `localhost`), and [`BridgeError::InvalidEndpoint`] (exit 2) for all other
/// syntax, scheme, port, userinfo, path, query, or fragment errors.
///
/// # Errors
///
/// Returns [`BridgeError::NonLoopbackEndpoint`] (exit 5) or
/// [`BridgeError::InvalidEndpoint`] (exit 2).
pub fn classify_endpoint(endpoint: &str) -> Result<(), BridgeError> {
    if validate_loopback_endpoint(endpoint).is_ok() {
        return Ok(());
    }
    if endpoint.is_empty()
        || endpoint
            .chars()
            .any(|c| c.is_ascii_whitespace() || c.is_control())
    {
        return Err(BridgeError::InvalidEndpoint);
    }
    let Some((scheme, rest)) = endpoint.split_once("://") else {
        return Err(BridgeError::InvalidEndpoint);
    };
    if !matches!(scheme, "http" | "https") {
        return Err(BridgeError::InvalidEndpoint);
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(BridgeError::InvalidEndpoint);
    }
    let raw_host = if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return Err(BridgeError::InvalidEndpoint);
        };
        &authority[..=end]
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if raw_host.is_empty() {
        return Err(BridgeError::InvalidEndpoint);
    }
    if raw_host != "127.0.0.1" && raw_host != "[::1]" {
        return Err(BridgeError::NonLoopbackEndpoint);
    }
    Err(BridgeError::InvalidEndpoint)
}

#[cfg(unix)]
fn current_process_euid() -> Result<u32, BridgeError> {
    #[cfg(target_os = "linux")]
    {
        fs::metadata("/proc/self")
            .map(|meta| meta.uid())
            .map_err(|_| BridgeError::InvalidTokenFile)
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
                run_id("id").map_err(|_| BridgeError::InvalidTokenFile)?
            }
            Err(_) => return Err(BridgeError::InvalidTokenFile),
        };
        if !output.status.success() {
            return Err(BridgeError::InvalidTokenFile);
        }
        let text =
            std::str::from_utf8(&output.stdout).map_err(|_| BridgeError::InvalidTokenFile)?;
        text.trim()
            .parse::<u32>()
            .map_err(|_| BridgeError::InvalidTokenFile)
    }
}

/// Reads and validates a mode-0600 regular token file once without creating
/// temporary files or leaking token bytes in errors (plan2:MT-05, plan2:MT-08).
///
/// # Errors
///
/// Returns [`BridgeError::InvalidTokenFile`] (exit 2) if the path is missing,
/// a symlink, non-regular, not owned by the current effective UID, not mode
/// `0600`, swapped between `lstat` and `open`, non-UTF-8, outside `16..=4096`
/// bytes after stripping at most one trailing LF, or contains control
/// characters.
pub fn read_token_file(path: &Path) -> Result<BearerToken, BridgeError> {
    #[cfg(unix)]
    {
        let expected_uid = current_process_euid()?;
        read_token_file_with_hooks(path, expected_uid, || {})
    }
    #[cfg(not(unix))]
    {
        read_token_file_non_unix(path)
    }
}

/// Internal/testable token-file reader allowing explicit UID verification and
/// deterministic TOCTOU hook injection between `lstat` and `open`.
///
/// # Errors
///
/// Returns [`BridgeError::InvalidTokenFile`] on any file-mode, ownership,
/// symlink, TOCTOU, size, UTF-8, or token-syntax violation.
#[cfg(unix)]
pub fn read_token_file_with_hooks<F>(
    path: &Path,
    expected_uid: u32,
    before_open: F,
) -> Result<BearerToken, BridgeError>
where
    F: FnOnce(),
{
    let pre = fs::symlink_metadata(path).map_err(|_| BridgeError::InvalidTokenFile)?;
    if pre.file_type().is_symlink()
        || !pre.file_type().is_file()
        || pre.uid() != expected_uid
        || (pre.permissions().mode() & 0o7777) != 0o600
        || pre.len() > MAX_TOKEN_FILE_BYTES
    {
        return Err(BridgeError::InvalidTokenFile);
    }

    before_open();

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(OPEN_NOFOLLOW_NONBLOCK_CLOEXEC)
        .open(path)
        .map_err(|_| BridgeError::InvalidTokenFile)?;
    let post = file.metadata().map_err(|_| BridgeError::InvalidTokenFile)?;
    if !post.file_type().is_file()
        || post.dev() != pre.dev()
        || post.ino() != pre.ino()
        || post.uid() != expected_uid
        || (post.permissions().mode() & 0o7777) != 0o600
        || post.len() > MAX_TOKEN_FILE_BYTES
    {
        return Err(BridgeError::InvalidTokenFile);
    }

    let mut raw = Vec::with_capacity(usize::try_from(post.len()).unwrap_or(0));
    file.take(MAX_TOKEN_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|_| BridgeError::InvalidTokenFile)?;
    // Explicitly release the token file descriptor before proceeding (plan2:MT-05).
    parse_token_bytes(&raw)
}

#[cfg(not(unix))]
fn read_token_file_non_unix(path: &Path) -> Result<BearerToken, BridgeError> {
    let meta = fs::symlink_metadata(path).map_err(|_| BridgeError::InvalidTokenFile)?;
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.len() > MAX_TOKEN_FILE_BYTES
    {
        return Err(BridgeError::InvalidTokenFile);
    }
    let file = OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|_| BridgeError::InvalidTokenFile)?;
    let mut raw = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_TOKEN_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|_| BridgeError::InvalidTokenFile)?;
    parse_token_bytes(&raw)
}

fn parse_token_bytes(raw: &[u8]) -> Result<BearerToken, BridgeError> {
    if raw.len() as u64 > MAX_TOKEN_FILE_BYTES {
        return Err(BridgeError::InvalidTokenFile);
    }
    let text = std::str::from_utf8(raw).map_err(|_| BridgeError::InvalidTokenFile)?;
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    if trimmed.len() < MIN_TOKEN_BYTES
        || trimmed.len() > MAX_TOKEN_BYTES
        || trimmed.chars().any(char::is_control)
    {
        return Err(BridgeError::InvalidTokenFile);
    }
    Ok(BearerToken(trimmed.to_owned()))
}

/// Runs the complete `rsia mcp-bridge` startup sequence with the default 2s
/// `/v2/health` timeout and process environment lookup (plan2:MT-06, plan2:RV-88).
///
/// # Errors
///
/// Returns a [`BridgeError`] whose [`BridgeError::exit_code`] matches
/// `plan2:MT-06`.
pub async fn startup_check(
    config: &BridgeConfig,
    expected: &ExpectedHealthIdentity,
) -> Result<VerifiedStartup, BridgeError> {
    startup_check_inner(config, expected, HEALTH_CHECK_TIMEOUT, |key| {
        std::env::var(key).ok()
    })
    .await
}

/// Runs startup checks with an injectable environment lookup (for testing
/// deterministic vs random `session_id` derivation without mutating process
/// env) (plan2:MT-15).
///
/// # Errors
///
/// Returns a [`BridgeError`] matching `plan2:MT-06`.
pub async fn startup_check_with_env<F>(
    config: &BridgeConfig,
    expected: &ExpectedHealthIdentity,
    env_lookup: F,
) -> Result<VerifiedStartup, BridgeError>
where
    F: FnOnce(&str) -> Option<String>,
{
    startup_check_inner(config, expected, HEALTH_CHECK_TIMEOUT, env_lookup).await
}

/// Runs startup checks with an explicit `/v2/health` timeout override.
///
/// # Errors
///
/// Returns a [`BridgeError`] matching `plan2:MT-06`.
pub async fn startup_check_with_timeout(
    config: &BridgeConfig,
    expected: &ExpectedHealthIdentity,
    timeout: Duration,
) -> Result<VerifiedStartup, BridgeError> {
    startup_check_inner(config, expected, timeout, |key| std::env::var(key).ok()).await
}

async fn startup_check_inner<F>(
    config: &BridgeConfig,
    expected: &ExpectedHealthIdentity,
    timeout: Duration,
    env_lookup: F,
) -> Result<VerifiedStartup, BridgeError>
where
    F: FnOnce(&str) -> Option<String>,
{
    // 1. Validate `--tool` (required; exit 2).
    let tool =
        scope::require_tool_arg(config.tool.as_deref()).map_err(|_| BridgeError::InvalidTool)?;

    // 2. Validate `--endpoint` strictly BEFORE reading `--token-file` or touching network (exit 5 / 2).
    classify_endpoint(&config.endpoint)?;

    // 3. Validate optional `--bank-id` syntax and `--scope` values before reading token or network (exit 2).
    if let Some(ref bank_id) = config.bank_id {
        identifier(bank_id).map_err(|_| BridgeError::InvalidBankId)?;
    }
    if config.scopes.len() > MAX_SCOPES {
        return Err(BridgeError::InvalidScope);
    }
    let scopes = config
        .scopes
        .iter()
        .map(|raw| scope::validate_user_scope_id(raw).map_err(|_| BridgeError::InvalidScope))
        .collect::<Result<Vec<_>, _>>()?;

    // 4. Read `--token-file` once and immediately close the descriptor (exit 2).
    let token = read_token_file(&config.token_file)?;

    // 5. Probe `GET <endpoint>/v2/health` with strict loopback HTTP client (no proxy, no redirect, 2s timeout).
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(timeout)
        .timeout(timeout)
        .build()
        .map_err(|_| BridgeError::ServeUnreachable)?;

    let health_url = format!("{}/v2/health", config.endpoint);
    let mut response = client
        .get(&health_url)
        .bearer_auth(token.as_str())
        .send()
        .await
        .map_err(|_| BridgeError::ServeUnreachable)?;

    let status = response.status();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        return Err(BridgeError::AuthOrCallerRejected);
    }
    if status.is_server_error() {
        return Err(BridgeError::ServeUnreachable);
    }
    if status != reqwest::StatusCode::OK {
        return Err(BridgeError::VersionOrDigestMismatch);
    }

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| BridgeError::ServeUnreachable)?
    {
        if body.len().saturating_add(chunk.len()) > MAX_HEALTH_BODY_BYTES {
            return Err(BridgeError::VersionOrDigestMismatch);
        }
        body.extend_from_slice(&chunk);
    }

    reject_duplicate_json_keys(&body).map_err(|_| BridgeError::VersionOrDigestMismatch)?;
    let payload: HealthV2Payload =
        serde_json::from_slice(&body).map_err(|_| BridgeError::VersionOrDigestMismatch)?;

    // 6. Check version, git_sha, and schema_digests (exit 4).
    if payload.version != expected.version
        || payload.git_sha != expected.git_sha
        || payload.schema_digests != expected.schema_digests
    {
        return Err(BridgeError::VersionOrDigestMismatch);
    }

    // 7. Check caller role == "agent" and ingress == "mcp_bridge" (exit 6).
    let Some(caller) = payload.caller else {
        return Err(BridgeError::AuthOrCallerRejected);
    };
    if caller.role != "agent" || caller.ingress.as_deref() != Some("mcp_bridge") {
        return Err(BridgeError::AuthOrCallerRejected);
    }

    // 8. Check optional `--bank-id` exists in `memory_banks` with state == "active" (exit 7),
    //    or auto-discover when omitted and `memory_banks` has exactly one active bank.
    let (selected_bank, discovered_bank) = match config.bank_id.as_deref() {
        Some(requested_bank_id) => {
            let banks = payload
                .memory_banks
                .as_deref()
                .ok_or(BridgeError::BankUnavailable)?;
            let matched = banks
                .iter()
                .find(|bank| bank.bank_id == requested_bank_id && bank.state == "active")
                .ok_or(BridgeError::BankUnavailable)?;
            (
                Some(SelectedBank {
                    bank_id: matched.bank_id.clone(),
                    bank_epoch_id: matched.bank_epoch_id.clone(),
                }),
                None,
            )
        }
        None => {
            let discovered = payload.memory_banks.as_deref().and_then(|banks| {
                let mut active = banks.iter().filter(|bank| bank.state == "active");
                let first = active.next()?;
                if active.next().is_some() {
                    return None;
                }
                Some(SelectedBank {
                    bank_id: first.bank_id.clone(),
                    bank_epoch_id: first.bank_epoch_id.clone(),
                })
            });
            (None, discovered)
        }
    };

    // 9. Resolve session_id (never emitted to stderr; only `session_id_source=random` on fallback).
    let session = scope::resolve_session_id_with(tool, env_lookup)
        .map_err(|_| BridgeError::RandomSourceUnavailable)?;

    Ok(VerifiedStartup {
        tool,
        endpoint: config.endpoint.clone(),
        token,
        expected_identity: expected.clone(),
        caller,
        scopes,
        selected_bank,
        discovered_bank,
        session,
    })
}

/// Refreshes a cached active bank's `bank_epoch_id` by re-reading
/// `GET <endpoint>/v2/health` once after `409 epoch_mismatch`, re-verifying
/// every startup health identity and caller field before allowing a retry
/// (plan2:D-106, plan2:MT-06).
pub(crate) async fn refresh_active_bank_epoch(
    client: &reqwest::Client,
    startup: &VerifiedStartup,
    bank_id: &str,
) -> Result<SelectedBank, BridgeError> {
    let url = format!("{}/v2/health", startup.endpoint);
    let mut response = client
        .get(&url)
        .bearer_auth(startup.token.as_str())
        .timeout(HEALTH_CHECK_TIMEOUT)
        .send()
        .await
        .map_err(|_| BridgeError::ServeUnreachable)?;

    let status = response.status();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        return Err(BridgeError::AuthOrCallerRejected);
    }
    if status.is_server_error() {
        return Err(BridgeError::ServeUnreachable);
    }
    if status != reqwest::StatusCode::OK {
        return Err(BridgeError::VersionOrDigestMismatch);
    }

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| BridgeError::ServeUnreachable)?
    {
        if body.len().saturating_add(chunk.len()) > MAX_HEALTH_BODY_BYTES {
            return Err(BridgeError::VersionOrDigestMismatch);
        }
        body.extend_from_slice(&chunk);
    }
    reject_duplicate_json_keys(&body).map_err(|_| BridgeError::VersionOrDigestMismatch)?;
    let payload: HealthV2Payload =
        serde_json::from_slice(&body).map_err(|_| BridgeError::VersionOrDigestMismatch)?;

    if payload.version != startup.expected_identity.version
        || payload.git_sha != startup.expected_identity.git_sha
        || payload.schema_digests != startup.expected_identity.schema_digests
    {
        return Err(BridgeError::VersionOrDigestMismatch);
    }

    let Some(caller) = payload.caller else {
        return Err(BridgeError::AuthOrCallerRejected);
    };
    if caller.role != "agent"
        || caller.ingress.as_deref() != Some("mcp_bridge")
        || caller != startup.caller
    {
        return Err(BridgeError::AuthOrCallerRejected);
    }

    let banks = payload.memory_banks.ok_or(BridgeError::BankUnavailable)?;
    let matched = banks
        .into_iter()
        .find(|bank| bank.bank_id == bank_id && bank.state == "active")
        .ok_or(BridgeError::BankUnavailable)?;
    Ok(SelectedBank {
        bank_id: matched.bank_id,
        bank_epoch_id: matched.bank_epoch_id,
    })
}

/// Runs startup checks, emits the `session_id_source=random` diagnostic if
/// applicable, and waits cleanly for stdin EOF before returning `Ok(())`.
///
/// # Errors
///
/// Returns any startup [`BridgeError`] before reading stdin.
pub async fn run_startup_and_wait_eof(
    config: &BridgeConfig,
    expected: &ExpectedHealthIdentity,
) -> Result<(), BridgeError> {
    let started = startup_check(config, expected).await?;
    if let Some(diagnostic) = started.session.stderr_diagnostic() {
        eprintln!("{diagnostic}");
    }
    let mut stdin = tokio::io::stdin();
    let mut scratch = [0u8; 4096];
    loop {
        match stdin.read(&mut scratch).await {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(_) => return Ok(()),
        }
    }
}

pub(crate) fn reject_duplicate_json_keys(bytes: &[u8]) -> Result<(), serde_json::Error> {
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
        formatter.write_str("JSON value with unique object keys")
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
            .ok_or_else(|| E::custom("non-finite JSON number"))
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
