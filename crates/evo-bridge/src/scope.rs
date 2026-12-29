//! Session ID, session scope, and project scope derivation for RSIAgent bridge
//! clients (plan2:MT-15, plan2:D-21, plan2:D-53, plan2:D-106, plan2:D-115,
//! plan2:RV-78, plan2:RV-84).

use crate::mcp_config::{Tool, UnknownToolError};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::thread;
use std::time::{Duration, Instant};

/// Domain separation prefix for `session_id` derivation (plan2:D-53).
pub const SESSION_ID_PREFIX: &[u8] = b"rsia.session.v1\0";

/// Schema identifier in the `session_scope` JCS preimage (plan2:D-21, plan2:D-53).
pub const SESSION_SCOPE_SCHEMA: &str = "rsia.session_scope.v1";

/// Prefix for session-scoped `ScopeId` values (plan2:D-53).
pub const SESSION_SCOPE_PREFIX: &str = "sess:";

/// Domain separation prefix for `project_scope` derivation (plan2:D-106).
pub const PROJECT_SCOPE_PREFIX_BYTES: &[u8] = b"rsia.project_scope.v1\0";

/// Prefix for project-scoped `ScopeId` values (plan2:D-106).
pub const PROJECT_SCOPE_PREFIX: &str = "proj:";

/// Host environment variable read by the bridge when `--tool claude-code`
/// (plan2:MT-15, plan2:D-53).
pub const CLAUDE_CODE_SESSION_ENV: &str = "CLAUDE_CODE_SESSION_ID";

/// Standard-error diagnostic emitted whenever a random fallback session ID is
/// generated (plan2:MT-15).
pub const RANDOM_SESSION_ID_DIAGNOSTIC: &str = "session_id_source=random";

/// Error class emitted when a project root cannot be represented as UTF-8
/// (plan2:RV-84).
pub const PROJECT_SCOPE_UNAVAILABLE: &str = "project_scope_unavailable";

/// Error code for user-supplied `sess:` scope prefixes (plan2:MT-15, plan2:D-53).
pub const RESERVED_SCOPE_PREFIX_CODE: &str = "reserved_scope_prefix";

/// Timeout for `git -C <cwd> rev-parse --show-toplevel` (plan2:RV-84).
pub const GIT_TOPLEVEL_TIMEOUT: Duration = Duration::from_millis(1_000);

/// Git environment variables cleared before invoking `git` (plan2:RV-84).
pub const GIT_CLEARED_ENV_VARS: [&str; 5] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
];

/// Derived or randomly generated 32-character lowercase hexadecimal session ID.
///
/// [`fmt::Debug`] redacts the identifier so structured debug output never leaks
/// session identifiers into diagnostics or logs (plan2:MT-15).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(String);

impl SessionId {
    /// Parses a 32-character lowercase hexadecimal session identifier.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSessionId`] if `raw` does not match
    /// `^[0-9a-f]{32}$`.
    pub fn parse(raw: &str) -> Result<Self, Error> {
        if raw.len() == 32
            && raw
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            Ok(Self(raw.to_owned()))
        } else {
            Err(Error::InvalidSessionId)
        }
    }

    /// Returns the 32-character lowercase hexadecimal string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionId(<redacted>)")
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for SessionId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// How a bridge [`SessionId`] was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionIdSource {
    HostEnv,
    Random,
}

/// Resolved bridge session identifier together with its origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSessionId {
    session_id: SessionId,
    source: SessionIdSource,
}

impl ResolvedSessionId {
    /// Returns the derived or generated session identifier.
    #[must_use]
    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Returns whether the session identifier came from host env or OS
    /// randomness.
    #[must_use]
    pub const fn source(&self) -> SessionIdSource {
        self.source
    }

    /// Returns the stderr diagnostic line to emit, never containing the session
    /// identifier itself (plan2:MT-15).
    #[must_use]
    pub const fn stderr_diagnostic(&self) -> Option<&'static str> {
        match self.source {
            SessionIdSource::HostEnv => None,
            SessionIdSource::Random => Some(RANDOM_SESSION_ID_DIAGNOSTIC),
        }
    }
}

/// Validated RSIAgent scope identifier (`proj:...`, `sess:...`, or user scope).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ScopeId(String);

impl ScopeId {
    /// Validates a user- or host-supplied scope identifier, rejecting the
    /// reserved `sess:` prefix (plan2:MT-15, plan2:D-53).
    ///
    /// # Errors
    ///
    /// Returns [`Error::ReservedScopePrefix`] if `raw` begins with `sess:`, or
    /// [`Error::InvalidScopeId`] if it is empty, exceeds 128 bytes, or contains
    /// control characters.
    pub fn parse_user_provided(raw: &str) -> Result<Self, Error> {
        if raw.starts_with(SESSION_SCOPE_PREFIX) {
            return Err(Error::ReservedScopePrefix);
        }
        if raw.is_empty() || raw.len() > 128 || raw.chars().any(char::is_control) {
            return Err(Error::InvalidScopeId);
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the raw scope string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns true if this is a derived session scope (`sess:`).
    #[must_use]
    pub fn is_session(&self) -> bool {
        self.0.starts_with(SESSION_SCOPE_PREFIX)
    }

    /// Returns true if this is a derived project scope (`proj:`).
    #[must_use]
    pub fn is_project(&self) -> bool {
        self.0.starts_with(PROJECT_SCOPE_PREFIX)
    }
}

impl fmt::Display for ScopeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Errors produced during session and scope derivation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    MissingTool,
    UnknownTool,
    EmptyHostSessionId,
    InvalidSessionId,
    EmptyNamespace,
    EmptyActor,
    RandomSourceUnavailable,
    ProjectScopeUnavailable,
    ReservedScopePrefix,
    InvalidScopeId,
}

impl Error {
    /// Stable machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Error::MissingTool => "missing_tool",
            Error::UnknownTool => "unknown_tool",
            Error::EmptyHostSessionId => "empty_host_session_id",
            Error::InvalidSessionId => "invalid_session_id",
            Error::EmptyNamespace => "invalid_namespace",
            Error::EmptyActor => "invalid_actor",
            Error::RandomSourceUnavailable => "random_source_unavailable",
            Error::ProjectScopeUnavailable => PROJECT_SCOPE_UNAVAILABLE,
            Error::ReservedScopePrefix => RESERVED_SCOPE_PREFIX_CODE,
            Error::InvalidScopeId => "invalid_scope_id",
        }
    }

    /// CLI exit code associated with this failure.
    #[must_use]
    pub const fn cli_exit_code(&self) -> i32 {
        match self {
            Error::MissingTool
            | Error::UnknownTool
            | Error::EmptyHostSessionId
            | Error::InvalidSessionId
            | Error::EmptyNamespace
            | Error::EmptyActor
            | Error::ReservedScopePrefix
            | Error::InvalidScopeId => 2,
            Error::RandomSourceUnavailable | Error::ProjectScopeUnavailable => 1,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::MissingTool => f.write_str("missing required --tool argument"),
            Error::UnknownTool => f.write_str("unknown --tool value"),
            Error::EmptyHostSessionId => f.write_str("host session identifier must not be empty"),
            Error::InvalidSessionId => {
                f.write_str("session_id must be 32 lowercase hexadecimal characters")
            }
            Error::EmptyNamespace => f.write_str("namespace must not be empty"),
            Error::EmptyActor => f.write_str("actor must not be empty"),
            Error::RandomSourceUnavailable => {
                f.write_str("operating system random source unavailable")
            }
            Error::ProjectScopeUnavailable => f.write_str(PROJECT_SCOPE_UNAVAILABLE),
            Error::ReservedScopePrefix => f.write_str(RESERVED_SCOPE_PREFIX_CODE),
            Error::InvalidScopeId => f.write_str("invalid scope identifier"),
        }
    }
}

impl std::error::Error for Error {}

impl From<UnknownToolError> for Error {
    fn from(_: UnknownToolError) -> Self {
        Error::UnknownTool
    }
}

/// Parses a required `--tool` CLI argument (plan2:MT-15, plan2:RV-78).
///
/// # Errors
///
/// Returns [`Error::MissingTool`] when `tool_arg` is `None`, or
/// [`Error::UnknownTool`] when it is not one of the eight listed values.
pub fn require_tool_arg(tool_arg: Option<&str>) -> Result<Tool, Error> {
    let raw = tool_arg.ok_or(Error::MissingTool)?;
    raw.parse::<Tool>().map_err(Error::from)
}

/// Returns the host environment variable that carries the host session
/// identifier for `tool`, if any (plan2:MT-15, plan2:D-53).
#[must_use]
pub const fn host_session_env_var(tool: Tool) -> Option<&'static str> {
    match tool {
        Tool::ClaudeCode => Some(CLAUDE_CODE_SESSION_ENV),
        Tool::Codex
        | Tool::GeminiCli
        | Tool::OpenCode
        | Tool::Antigravity
        | Tool::Cursor
        | Tool::Pi
        | Tool::Generic => None,
    }
}

/// Derives `session_id = hex(SHA-256("rsia.session.v1\0" || tool || "\0" || host_session_id))[0..32]`
/// (plan2:MT-15, plan2:D-53, plan2:RV-78).
///
/// # Errors
///
/// Returns [`Error::EmptyHostSessionId`] if `host_session_id` is empty.
pub fn derive_session_id(tool: Tool, host_session_id: &str) -> Result<SessionId, Error> {
    if host_session_id.is_empty() {
        return Err(Error::EmptyHostSessionId);
    }
    let mut hasher = Sha256::new();
    hasher.update(SESSION_ID_PREFIX);
    hasher.update(tool.as_str().as_bytes());
    hasher.update([0u8]);
    hasher.update(host_session_id.as_bytes());
    Ok(SessionId(hex_prefix_32(&hasher.finalize())))
}

/// Generates a random 32-character lowercase hexadecimal [`SessionId`] from OS
/// randomness (plan2:MT-15).
///
/// # Errors
///
/// Returns [`Error::RandomSourceUnavailable`] if reading OS random bytes fails.
pub fn generate_random_session_id() -> Result<SessionId, Error> {
    #[cfg(unix)]
    {
        let mut bytes = [0u8; 16];
        fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut bytes))
            .map_err(|_| Error::RandomSourceUnavailable)?;
        Ok(SessionId(encode_hex(&bytes)))
    }
    #[cfg(not(unix))]
    {
        Err(Error::RandomSourceUnavailable)
    }
}

/// Resolves a bridge [`SessionId`] using `env_lookup`, falling back to OS
/// randomness when the tool's host session variable is absent or empty
/// (plan2:MT-15, plan2:D-53).
///
/// # Errors
///
/// Returns [`Error::RandomSourceUnavailable`] if random generation fails.
pub fn resolve_session_id_with<F>(tool: Tool, env_lookup: F) -> Result<ResolvedSessionId, Error>
where
    F: FnOnce(&str) -> Option<String>,
{
    if let Some(raw_host_sid) = host_session_env_var(tool)
        .and_then(env_lookup)
        .filter(|value| !value.is_empty())
    {
        let session_id = derive_session_id(tool, &raw_host_sid)?;
        return Ok(ResolvedSessionId {
            session_id,
            source: SessionIdSource::HostEnv,
        });
    }
    let session_id = generate_random_session_id()?;
    Ok(ResolvedSessionId {
        session_id,
        source: SessionIdSource::Random,
    })
}

/// Resolves a bridge [`SessionId`] from the current process environment
/// (plan2:MT-15, plan2:D-53).
///
/// # Errors
///
/// Returns [`Error::RandomSourceUnavailable`] if random generation fails.
pub fn resolve_session_id(tool: Tool) -> Result<ResolvedSessionId, Error> {
    resolve_session_id_with(tool, |key| std::env::var(key).ok())
}

/// Validates a required `--tool` argument and resolves the bridge [`SessionId`]
/// (plan2:MT-15, plan2:RV-78).
///
/// # Errors
///
/// Returns [`Error::MissingTool`] or [`Error::UnknownTool`] (exit code 2) when
/// `--tool` is missing or unlisted, or [`Error::RandomSourceUnavailable`] if
/// random generation fails.
pub fn resolve_session_id_for_cli<F>(
    tool_arg: Option<&str>,
    env_lookup: F,
) -> Result<ResolvedSessionId, Error>
where
    F: FnOnce(&str) -> Option<String>,
{
    let tool = require_tool_arg(tool_arg)?;
    resolve_session_id_with(tool, env_lookup)
}

#[derive(Serialize)]
struct SessionScopePreimage<'a> {
    actor: &'a str,
    namespace: &'a str,
    schema: &'static str,
    session_id: &'a str,
}

/// Derives `sess:` + `hex(SHA-256(JCS({"schema":"rsia.session_scope.v1","namespace":ns,"actor":actor,"session_id":sid})))[0..32]`
/// (plan2:MT-15, plan2:D-21, plan2:D-53).
///
/// # Errors
///
/// Returns [`Error::EmptyNamespace`] or [`Error::EmptyActor`] if `namespace` or
/// `actor` is empty.
pub fn derive_session_scope(
    namespace: &str,
    actor: &str,
    session_id: &SessionId,
) -> Result<ScopeId, Error> {
    if namespace.is_empty() {
        return Err(Error::EmptyNamespace);
    }
    if actor.is_empty() {
        return Err(Error::EmptyActor);
    }
    let preimage = SessionScopePreimage {
        actor,
        namespace,
        schema: SESSION_SCOPE_SCHEMA,
        session_id: session_id.as_str(),
    };
    let jcs = serde_json::to_vec(&preimage)
        .expect("serializing string-only session scope preimage is infallible");
    let digest = Sha256::digest(&jcs);
    Ok(ScopeId(format!(
        "{SESSION_SCOPE_PREFIX}{}",
        hex_prefix_32(&digest)
    )))
}

/// Derives `proj:` + `hex(SHA-256("rsia.project_scope.v1\0" || normalized_root))[0..32]`
/// from an already-resolved absolute root path (plan2:MT-15, plan2:D-106,
/// plan2:RV-84).
///
/// # Errors
///
/// Returns [`Error::ProjectScopeUnavailable`] if `root_path` is not valid
/// UTF-8, is empty, or is not absolute.
pub fn derive_project_scope_from_root(root_path: &Path) -> Result<ScopeId, Error> {
    let raw = root_path.to_str().ok_or(Error::ProjectScopeUnavailable)?;
    if raw.is_empty() || !root_path.is_absolute() {
        return Err(Error::ProjectScopeUnavailable);
    }
    let trimmed = raw.trim_end_matches('/');
    let normalized = if trimmed.is_empty() { "/" } else { trimmed };
    let mut hasher = Sha256::new();
    hasher.update(PROJECT_SCOPE_PREFIX_BYTES);
    hasher.update(normalized.as_bytes());
    Ok(ScopeId(format!(
        "{PROJECT_SCOPE_PREFIX}{}",
        hex_prefix_32(&hasher.finalize())
    )))
}

/// Resolves the canonical project root for `cwd` (Git worktree top-level via
/// `git -C <cwd> rev-parse --show-toplevel` with the five `GIT_*` environment
/// variables cleared and a 1-second timeout, falling back to canonicalized
/// `cwd`) and derives its `proj:` [`ScopeId`] (plan2:MT-15, plan2:D-106,
/// plan2:RV-84).
///
/// # Errors
///
/// Returns [`Error::ProjectScopeUnavailable`] if `cwd` cannot be canonicalized
/// or the resolved root path is not valid UTF-8.
pub fn derive_project_scope_from_cwd(cwd: &Path) -> Result<ScopeId, Error> {
    let root = resolve_project_root_with_git(cwd, OsStr::new("git"), GIT_TOPLEVEL_TIMEOUT)?;
    derive_project_scope_from_root(&root)
}

/// Formats the bridge stderr diagnostic line `project_scope=<scope>`
/// (plan2:RV-84).
#[must_use]
pub fn project_scope_stderr_diagnostic(scope: &ScopeId) -> String {
    format!("project_scope={scope}")
}

/// Validates a user- or host-supplied `--scope` value, rejecting reserved
/// `sess:` prefixes (plan2:MT-15, plan2:D-53).
///
/// # Errors
///
/// Returns [`Error::ReservedScopePrefix`] or [`Error::InvalidScopeId`].
pub fn validate_user_scope_id(raw: &str) -> Result<ScopeId, Error> {
    ScopeId::parse_user_provided(raw)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn hex_prefix_32(digest: &[u8]) -> String {
    encode_hex(&digest[..16])
}

fn clear_git_env_vars(cmd: &mut Command) {
    for var in GIT_CLEARED_ENV_VARS {
        cmd.env_remove(var);
    }
}

fn build_git_command(cwd: &Path, git_program: &OsStr) -> Command {
    let mut cmd = Command::new(git_program);
    clear_git_env_vars(&mut cmd);
    cmd.arg("-C")
        .arg(cwd)
        .args(["rev-parse", "--show-toplevel"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    cmd
}

fn git_stdout_to_path(mut raw: Vec<u8>) -> Option<PathBuf> {
    if raw.last() == Some(&b'\n') {
        raw.pop();
        if raw.last() == Some(&b'\r') {
            raw.pop();
        }
    }
    if raw.is_empty() {
        return None;
    }
    #[cfg(unix)]
    {
        Some(PathBuf::from(std::ffi::OsString::from_vec(raw)))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(raw).ok().map(PathBuf::from)
    }
}

fn try_git_toplevel(cwd: &Path, git_program: &OsStr, timeout: Duration) -> Option<PathBuf> {
    let mut child = build_git_command(cwd, git_program).spawn().ok()?;
    let deadline = Instant::now() + timeout;
    let poll_interval = Duration::from_millis(5);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                let mut stdout = Vec::new();
                child.stdout.take()?.read_to_end(&mut stdout).ok()?;
                let toplevel = git_stdout_to_path(stdout)?;
                return fs::canonicalize(toplevel).ok();
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                thread::sleep(poll_interval.min(remaining));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

fn resolve_project_root_with_git(
    cwd: &Path,
    git_program: &OsStr,
    timeout: Duration,
) -> Result<PathBuf, Error> {
    if let Some(toplevel) = try_git_toplevel(cwd, git_program, timeout) {
        return Ok(toplevel);
    }
    fs::canonicalize(cwd).map_err(|_| Error::ProjectScopeUnavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::ffi::OsStrExt;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::time::Instant;

    const SESSION_ID_VECTORS: &str =
        include_str!("../../../docs/phase2/norms/n8-client-local-formats/vectors/session-id.json");
    const SESSION_SCOPE_VECTORS: &str = include_str!(
        "../../../docs/phase2/norms/n8-client-local-formats/vectors/session-scope.json"
    );
    const PROJECT_SCOPE_VECTORS: &str = include_str!(
        "../../../docs/phase2/norms/n8-client-local-formats/vectors/project-scope.json"
    );

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0, "hex length must be even");
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex byte"))
            .collect()
    }

    fn run_git(dir: &Path, args: &[&str]) {
        let mut cmd = Command::new("git");
        clear_git_env_vars(&mut cmd);
        let status = cmd
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "local")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "local")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("spawn git");
        assert!(status.success(), "git {args:?} failed with {status}");
    }

    #[test]
    fn six_fixed_spec_vectors_match_exactly() {
        assert_eq!(
            derive_project_scope_from_root(Path::new("/home/u/repo"))
                .expect("fixed proj 1")
                .as_str(),
            "proj:3d6616fc5184f154f01ace6a707c2465"
        );
        assert_eq!(
            derive_project_scope_from_root(Path::new("/home/u/repo2"))
                .expect("fixed proj 2")
                .as_str(),
            "proj:a3f360b3ef869482d3102e62fba52970"
        );
        assert_eq!(
            derive_session_id(Tool::ClaudeCode, "example-host-session-0001")
                .expect("fixed sid 1")
                .as_str(),
            "80e1389982d550e59904e270c13f226e"
        );
        assert_eq!(
            derive_session_id(Tool::Codex, "s-1")
                .expect("fixed sid 2")
                .as_str(),
            "345a98aa2d771c5d5ab0a95dd6040619"
        );
        assert_eq!(
            derive_session_id(Tool::ClaudeCode, "s-1")
                .expect("fixed sid 3")
                .as_str(),
            "01c4f86ab7159a83388aae489580f5cd"
        );
        let zero_sid = SessionId::parse(&"0".repeat(32)).expect("valid zero session_id");
        assert_eq!(
            derive_session_scope("ns_vec", "agent-a", &zero_sid)
                .expect("fixed sess scope")
                .as_str(),
            "sess:e3889dd150b1af1be523f48386a6aff5"
        );
    }

    #[test]
    fn all_norm_session_id_vectors_match() {
        let doc: serde_json::Value =
            serde_json::from_str(SESSION_ID_VECTORS).expect("valid session-id.json");
        for case in doc["cases"].as_array().expect("cases") {
            let tool: Tool = case["tool"].as_str().unwrap().parse().expect("listed tool");
            let host_sid = case["host_session_id"].as_str().unwrap();
            let expected = case["session_id"].as_str().unwrap();
            let got = derive_session_id(tool, host_sid).expect("derive_session_id");
            assert_eq!(got.as_str(), expected, "tool={tool} host_sid={host_sid:?}");
        }
        // Distinct `--tool` values with identical host session IDs never collide.
        assert_ne!(
            derive_session_id(Tool::Codex, "s-1").unwrap(),
            derive_session_id(Tool::ClaudeCode, "s-1").unwrap()
        );
    }

    #[test]
    fn all_norm_session_scope_vectors_match() {
        let doc: serde_json::Value =
            serde_json::from_str(SESSION_SCOPE_VECTORS).expect("valid session-scope.json");
        for case in doc["cases"].as_array().expect("cases") {
            let input = &case["input"];
            let ns = input["namespace"].as_str().unwrap();
            let actor = input["actor"].as_str().unwrap();
            let sid = SessionId::parse(input["session_id"].as_str().unwrap()).expect("valid sid");
            let expected = case["scope_id"].as_str().unwrap();
            let got = derive_session_scope(ns, actor, &sid).expect("derive_session_scope");
            assert_eq!(got.as_str(), expected);
            assert_eq!(got.as_str().len(), 37);
            assert!(got.is_session());
            assert!(!got.is_project());
        }
    }

    #[test]
    fn all_norm_project_scope_vectors_match_and_non_utf8_returns_unavailable() {
        let doc: serde_json::Value =
            serde_json::from_str(PROJECT_SCOPE_VECTORS).expect("valid project-scope.json");
        for case in doc["cases"].as_array().expect("cases") {
            let name = case["name"].as_str().unwrap();
            let resolved_path = case["resolved_path"].as_str().unwrap();
            let expected = case["scope_id"].as_str().unwrap();
            let got =
                derive_project_scope_from_root(Path::new(resolved_path)).expect("project scope");
            assert_eq!(got.as_str(), expected, "case {name}");
            assert_eq!(got.as_str().len(), 37, "case {name}");
            assert!(got.is_project());
            assert!(!got.is_session());
            assert_eq!(
                project_scope_stderr_diagnostic(&got),
                format!("project_scope={expected}")
            );
        }

        // Case preservation check: /home/u/Repo != /home/u/repo
        assert_ne!(
            derive_project_scope_from_root(Path::new("/home/u/Repo")).unwrap(),
            derive_project_scope_from_root(Path::new("/home/u/repo")).unwrap()
        );

        #[cfg(unix)]
        for item in doc["unavailable"].as_array().expect("unavailable") {
            let bytes = decode_hex(item["root_bytes_hex"].as_str().unwrap());
            let non_utf8_path = Path::new(OsStr::from_bytes(&bytes));
            let err = derive_project_scope_from_root(non_utf8_path)
                .expect_err("non-UTF-8 root path must fail");
            assert_eq!(err, Error::ProjectScopeUnavailable);
            assert_eq!(err.code(), item["error_class"].as_str().unwrap());
        }
    }

    #[test]
    fn claude_code_env_session_id_derives_formula_without_random_diagnostic() {
        let resolved = resolve_session_id_for_cli(Some("claude-code"), |key| {
            assert_eq!(key, CLAUDE_CODE_SESSION_ENV);
            Some("example-host-session-0001".to_owned())
        })
        .expect("resolve from CLAUDE_CODE_SESSION_ID");
        assert_eq!(
            resolved.session_id().as_str(),
            "80e1389982d550e59904e270c13f226e"
        );
        assert_eq!(resolved.source(), SessionIdSource::HostEnv);
        assert_eq!(resolved.stderr_diagnostic(), None);
        assert!(!format!("{resolved:?}").contains(resolved.session_id().as_str()));
    }

    #[test]
    fn random_fallback_generates_1000_unique_hex_ids_with_diagnostic_and_no_leak() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut seen = HashSet::with_capacity(1_000);
        for _ in 0..1_000 {
            let resolved =
                resolve_session_id_with(Tool::ClaudeCode, |_| None).expect("random fallback");
            assert_eq!(resolved.source(), SessionIdSource::Random);
            let diag = resolved
                .stderr_diagnostic()
                .expect("random source must emit diagnostic");
            assert_eq!(diag, RANDOM_SESSION_ID_DIAGNOSTIC);
            let sid = resolved.session_id().as_str();
            assert_eq!(sid.len(), 32);
            assert!(
                sid.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "invalid hex session_id"
            );
            assert!(!diag.contains(sid), "diagnostic must not leak session_id");
            assert!(
                !format!("{resolved:?}").contains(sid),
                "Debug must redact session_id"
            );
            assert!(seen.insert(sid.to_owned()), "duplicate random session_id");
        }
        assert_eq!(seen.len(), 1_000);

        // Empty host env var also falls back to random.
        let empty_env =
            resolve_session_id_with(Tool::ClaudeCode, |_| Some(String::new())).expect("empty env");
        assert_eq!(empty_env.source(), SessionIdSource::Random);
        assert_eq!(
            empty_env.stderr_diagnostic(),
            Some(RANDOM_SESSION_ID_DIAGNOSTIC)
        );
        assert_eq!(fs::read_dir(dir.path()).expect("read_dir").count(), 0);
    }

    #[test]
    fn missing_or_unlisted_tool_is_rejected_with_exit_2() {
        let missing = resolve_session_id_for_cli(None, |_| Some("s-1".to_owned()))
            .expect_err("omitted --tool must fail");
        assert_eq!(missing, Error::MissingTool);
        assert_eq!(missing.cli_exit_code(), 2);

        for bad in ["", "unknown-tool", "Claude-Code"] {
            let err = resolve_session_id_for_cli(Some(bad), |_| Some("s-1".to_owned()))
                .expect_err("unlisted --tool must fail");
            assert_eq!(err, Error::UnknownTool);
            assert_eq!(err.cli_exit_code(), 2);
        }
    }

    #[test]
    fn user_supplied_sess_scope_prefix_and_invalid_scopes_are_rejected() {
        for reserved in [
            "sess:",
            "sess:e3889dd150b1af1be523f48386a6aff5",
            "sess:anything",
        ] {
            let err = validate_user_scope_id(reserved)
                .expect_err("sess: prefix must be rejected locally");
            assert_eq!(err, Error::ReservedScopePrefix);
            assert_eq!(err.code(), "reserved_scope_prefix");
            assert_eq!(err.cli_exit_code(), 2);
        }

        let too_long = "a".repeat(129);
        for invalid in ["", too_long.as_str(), "proj:bad\0id", "proj:bad\nid"] {
            let err = validate_user_scope_id(invalid).expect_err("invalid scope must fail");
            assert_eq!(err, Error::InvalidScopeId, "input {invalid:?}");
        }

        for allowed in [
            "proj:3d6616fc5184f154f01ace6a707c2465",
            "@session",
            "team-alpha",
        ] {
            let parsed = validate_user_scope_id(allowed).expect("valid user scope");
            assert_eq!(parsed.as_str(), allowed);
        }
    }

    #[test]
    fn git_worktree_symlink_and_non_git_cwd_resolution() {
        let base = tempfile::tempdir().expect("tempdir");
        let repo = base.path().join("repo");
        let sub = repo.join("a/b");
        fs::create_dir_all(&sub).expect("create subdir");
        run_git(&repo, &["init", "-b", "main"]);
        fs::write(repo.join("README.md"), b"hello\n").expect("write readme");
        run_git(&repo, &["add", "README.md"]);
        run_git(&repo, &["commit", "-m", "initial"]);

        let canonical_repo = fs::canonicalize(&repo).expect("canonicalize repo");
        let expected_repo_scope =
            derive_project_scope_from_root(&canonical_repo).expect("expected repo scope");

        assert_eq!(
            derive_project_scope_from_cwd(&repo).expect("repo root"),
            expected_repo_scope
        );
        assert_eq!(
            derive_project_scope_from_cwd(&sub).expect("nested subdir"),
            expected_repo_scope
        );

        #[cfg(unix)]
        {
            let link = base.path().join("sub-link");
            std::os::unix::fs::symlink(&sub, &link).expect("create symlink");
            assert_eq!(
                derive_project_scope_from_cwd(&link).expect("symlink to subdir"),
                expected_repo_scope
            );
        }

        let worktree = base.path().join("repo-wt");
        run_git(
            &repo,
            &["worktree", "add", "-b", "wt", worktree.to_str().unwrap()],
        );
        let canonical_wt = fs::canonicalize(&worktree).expect("canonicalize wt");
        let expected_wt_scope =
            derive_project_scope_from_root(&canonical_wt).expect("expected wt scope");
        let got_wt_scope = derive_project_scope_from_cwd(&worktree).expect("worktree scope");
        assert_eq!(got_wt_scope, expected_wt_scope);
        assert_ne!(got_wt_scope, expected_repo_scope);

        let non_git = base.path().join("plain-dir");
        fs::create_dir_all(&non_git).expect("create non-git dir");
        let canonical_non_git = fs::canonicalize(&non_git).expect("canonicalize non-git");
        assert_eq!(
            derive_project_scope_from_cwd(&non_git).expect("non-git fallback"),
            derive_project_scope_from_root(&canonical_non_git).expect("expected non-git scope")
        );

        let dot_git = repo.join(".git");
        let canonical_dot_git = fs::canonicalize(&dot_git).expect("canonicalize .git");
        assert_eq!(
            derive_project_scope_from_cwd(&dot_git).expect(".git dir fallback"),
            derive_project_scope_from_root(&canonical_dot_git).expect("expected .git fallback")
        );
    }

    #[test]
    fn git_command_clears_five_env_vars_and_handles_missing_git_and_timeout() {
        let base = tempfile::tempdir().expect("tempdir");
        let plain = base.path().join("plain");
        fs::create_dir_all(&plain).expect("create plain");
        let canonical_plain = fs::canonicalize(&plain).expect("canonicalize plain");

        let cmd = build_git_command(&plain, OsStr::new("git"));
        let removed: HashSet<&OsStr> = cmd
            .get_envs()
            .filter_map(|(k, v)| if v.is_none() { Some(k) } else { None })
            .collect();
        for var in GIT_CLEARED_ENV_VARS {
            assert!(
                removed.contains(OsStr::new(var)),
                "git command must clear {var}"
            );
        }

        // Verify clearing against a poisoned Command pointing at a real decoy git repo.
        let decoy = base.path().join("decoy");
        fs::create_dir_all(&decoy).expect("create decoy");
        run_git(&decoy, &["init", "-b", "main"]);
        let mut poisoned = Command::new("git");
        poisoned
            .env("GIT_DIR", decoy.join(".git"))
            .env("GIT_WORK_TREE", &decoy)
            .env("GIT_INDEX_FILE", decoy.join(".git/index"))
            .env("GIT_CEILING_DIRECTORIES", base.path())
            .env("GIT_DISCOVERY_ACROSS_FILESYSTEM", "1");
        clear_git_env_vars(&mut poisoned);
        let status = poisoned
            .arg("-C")
            .arg(&plain)
            .args(["rev-parse", "--show-toplevel"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("spawn sanitized git");
        assert!(
            !status.success(),
            "sanitized git must ignore poisoned GIT_DIR/GIT_WORK_TREE"
        );

        // Missing git binary falls back cleanly to canonicalized cwd.
        let missing_fallback = resolve_project_root_with_git(
            &plain,
            OsStr::new("/nonexistent/rsia-missing-git-bin"),
            GIT_TOPLEVEL_TIMEOUT,
        )
        .expect("missing git must fall back");
        assert_eq!(missing_fallback, canonical_plain);

        // Hanging git process is killed on timeout and falls back to canonicalized cwd.
        #[cfg(unix)]
        {
            let repo = base.path().join("repo-timeout");
            let sub = repo.join("sub");
            fs::create_dir_all(&sub).expect("create repo-timeout/sub");
            run_git(&repo, &["init", "-b", "main"]);

            let fake_git = base.path().join("slow-git.sh");
            fs::write(&fake_git, "#!/bin/sh\nsleep 5\n").expect("write fake git");
            fs::set_permissions(&fake_git, fs::Permissions::from_mode(0o755))
                .expect("chmod fake git");

            let start = Instant::now();
            let timed_out = resolve_project_root_with_git(
                &sub,
                fake_git.as_os_str(),
                Duration::from_millis(150),
            )
            .expect("timeout must fall back to canonicalized cwd");
            let elapsed = start.elapsed();
            assert_eq!(timed_out, fs::canonicalize(&sub).expect("canonicalize sub"));
            assert!(
                elapsed < Duration::from_secs(2),
                "timeout took too long: {elapsed:?}"
            );
        }
    }

    #[test]
    fn empty_and_malformed_inputs_are_rejected() {
        assert_eq!(
            derive_session_id(Tool::ClaudeCode, ""),
            Err(Error::EmptyHostSessionId)
        );
        for bad_sid in [
            "",
            "1234",
            &"0".repeat(31),
            &"0".repeat(33),
            &"A".repeat(32),
            &"g".repeat(32),
        ] {
            assert_eq!(
                SessionId::parse(bad_sid),
                Err(Error::InvalidSessionId),
                "bad sid {bad_sid:?}"
            );
        }
        let sid = SessionId::parse(&"0".repeat(32)).unwrap();
        assert_eq!(
            derive_session_scope("", "agent-a", &sid),
            Err(Error::EmptyNamespace)
        );
        assert_eq!(
            derive_session_scope("ns_vec", "", &sid),
            Err(Error::EmptyActor)
        );
        assert_eq!(
            derive_project_scope_from_root(Path::new("")),
            Err(Error::ProjectScopeUnavailable)
        );
        assert_eq!(
            derive_project_scope_from_root(Path::new("relative/path")),
            Err(Error::ProjectScopeUnavailable)
        );
        assert_eq!(
            derive_project_scope_from_cwd(Path::new("/nonexistent/rsia-missing-cwd-path")),
            Err(Error::ProjectScopeUnavailable)
        );
    }
}
