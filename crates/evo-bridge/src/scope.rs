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
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::sync::mpsc;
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

/// Maximum stdout bytes accepted from `git rev-parse --show-toplevel` (64 KiB)
/// (plan2:RV-84).
pub const MAX_GIT_STDOUT_BYTES: usize = 64 * 1024;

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
    /// reserved `sess:` prefix and `@session` (plan2:MT-15, plan2:D-53).
    ///
    /// # Errors
    ///
    /// Returns [`Error::ReservedScopePrefix`] if `raw` begins with `sess:` or
    /// equals `@session`, or [`Error::InvalidScopeId`] if it is empty, exceeds
    /// 128 bytes, or contains control characters.
    pub fn parse_user_provided(raw: &str) -> Result<Self, Error> {
        if raw.starts_with(SESSION_SCOPE_PREFIX) || raw == "@session" {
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

fn derive_project_scope_from_root(root_path: &Path) -> Result<ScopeId, Error> {
    let raw = root_path.to_str().ok_or(Error::ProjectScopeUnavailable)?;
    if raw.is_empty()
        || !root_path.is_absolute()
        || raw.split('/').any(|seg| seg == "." || seg == "..")
    {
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
/// Requires an absolute path to an existing directory. Callers that default a
/// missing hook `cwd` field to the current process directory must resolve it to
/// an absolute path before calling this function.
///
/// # Errors
///
/// Returns [`Error::ProjectScopeUnavailable`] if `cwd` is empty, relative, does
/// not name an existing directory, cannot be canonicalized, or the resolved
/// root path is not valid UTF-8.
pub fn derive_project_scope_from_cwd(cwd: &Path) -> Result<ScopeId, Error> {
    let root = resolve_project_root_with_git(
        cwd,
        ProgramSpec::bare(OsStr::new("git")),
        GIT_TOPLEVEL_TIMEOUT,
    )?;
    derive_project_scope_from_root(&root)
}

/// Formats the bridge stderr diagnostic line `project_scope=<scope>`
/// (plan2:RV-84).
#[must_use]
pub fn project_scope_stderr_diagnostic(scope: &ScopeId) -> String {
    format!("project_scope={scope}")
}

/// Validates a user- or host-supplied `--scope` value, rejecting the reserved
/// `sess:` prefix and `@session` (plan2:MT-15, plan2:D-53).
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

#[derive(Clone, Copy)]
struct ProgramSpec<'a> {
    program: &'a OsStr,
    prefix_args: &'a [&'a OsStr],
}

impl<'a> ProgramSpec<'a> {
    const fn bare(program: &'a OsStr) -> Self {
        Self {
            program,
            prefix_args: &[],
        }
    }

    #[cfg(all(test, unix))]
    fn sh(script: &'a [&'a OsStr; 1]) -> Self {
        Self {
            program: OsStr::new("/bin/sh"),
            prefix_args: script.as_slice(),
        }
    }

    fn command(self) -> Command {
        let mut cmd = Command::new(self.program);
        cmd.args(self.prefix_args);
        cmd
    }
}

#[derive(Clone, Copy)]
struct KillConfig<'a> {
    #[cfg(unix)]
    primary: ProgramSpec<'a>,
    #[cfg(unix)]
    fallback: ProgramSpec<'a>,
    #[cfg(not(unix))]
    _marker: std::marker::PhantomData<&'a ()>,
}

impl KillConfig<'static> {
    #[cfg(unix)]
    fn default_config() -> Self {
        Self {
            primary: ProgramSpec::bare(OsStr::new("/bin/kill")),
            fallback: ProgramSpec::bare(OsStr::new("kill")),
        }
    }

    #[cfg(not(unix))]
    fn default_config() -> Self {
        Self {
            _marker: std::marker::PhantomData,
        }
    }
}

fn build_git_command(cwd: &Path, git_program: ProgramSpec<'_>) -> Command {
    let mut cmd = git_program.command();
    clear_git_env_vars(&mut cmd);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        cmd.process_group(0);
    }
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

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcessState {
    Alive,
    Zombie,
    Gone,
    Unknown,
}

#[cfg(unix)]
fn parse_proc_stat_state(stat: &str) -> Option<ProcessState> {
    // `/proc/<pid>/stat` is `<pid> (<comm>) <state> ...`; locate the final `)`
    // so spaces or parentheses inside `<comm>` cannot confuse parsing.
    let after_comm = stat.rsplit_once(')')?.1;
    let state_char = after_comm.trim_start().chars().next()?;
    Some(match state_char {
        'Z' | 'X' | 'x' => ProcessState::Zombie,
        _ => ProcessState::Alive,
    })
}

#[cfg(unix)]
fn parse_ps_state(stdout: &str) -> ProcessState {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        ProcessState::Gone
    } else if trimmed.starts_with('Z') || trimmed.starts_with('z') {
        ProcessState::Zombie
    } else {
        ProcessState::Alive
    }
}

#[cfg(unix)]
fn inspect_process_state(pid: u32) -> ProcessState {
    if Path::new("/proc/self/stat").is_file() {
        return match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => parse_proc_stat_state(&stat).unwrap_or(ProcessState::Unknown),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => ProcessState::Gone,
            Err(_) => ProcessState::Unknown,
        };
    }
    let pid_str = pid.to_string();
    let run_ps = |program: &str| {
        Command::new(program)
            .args(["-o", "state=", "-p", pid_str.as_str()])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
    };
    let output = match run_ps("/bin/ps") {
        Ok(out) => out,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => match run_ps("ps") {
            Ok(out) => out,
            Err(_) => return ProcessState::Unknown,
        },
        Err(_) => return ProcessState::Unknown,
    };
    if !output.status.success() {
        return ProcessState::Gone;
    }
    parse_ps_state(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(unix)]
fn kill_process_group_with(pgid: u32, kill_cfg: KillConfig<'_>) {
    if pgid <= 1 {
        return;
    }
    let target = format!("-{pgid}");
    let args = ["-KILL", "--", target.as_str()];
    let invoke = |spec: ProgramSpec<'_>| {
        spec.command()
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
    };
    match invoke(kill_cfg.primary) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let _ = invoke(kill_cfg.fallback);
        }
        Err(_) => {}
    }
}

#[cfg(not(unix))]
fn kill_process_group_with(_pgid: u32, _kill_cfg: KillConfig<'_>) {}

/// Terminates the process group and reaps the leader without joining the
/// stdout reader thread, so a `setsid` descendant that escapes the process
/// group while keeping stdout open cannot delay timeout return.
fn cleanup_process_group(child: &mut Child, pgid: u32, kill_cfg: KillConfig<'_>) {
    kill_process_group_with(pgid, kill_cfg);
    let _ = child.kill();
    let _ = child.wait();
}

enum GitStdoutRead {
    Ok(Vec<u8>),
    TooLarge,
    IoError,
}

fn try_git_toplevel_with(
    cwd: &Path,
    git_program: ProgramSpec<'_>,
    timeout: Duration,
    kill_cfg: KillConfig<'_>,
) -> Option<PathBuf> {
    let deadline = Instant::now() + timeout;
    let mut child = build_git_command(cwd, git_program).spawn().ok()?;
    let pgid = child.id();
    let Some(stdout) = child.stdout.take() else {
        cleanup_process_group(&mut child, pgid, kill_cfg);
        return None;
    };

    let (tx, rx) = mpsc::sync_channel::<GitStdoutRead>(1);
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let limit = (MAX_GIT_STDOUT_BYTES + 1) as u64;
        let outcome = match stdout.take(limit).read_to_end(&mut buf) {
            Ok(_) if buf.len() > MAX_GIT_STDOUT_BYTES => GitStdoutRead::TooLarge,
            Ok(_) => GitStdoutRead::Ok(buf),
            Err(_) => GitStdoutRead::IoError,
        };
        let _ = tx.send(outcome);
    });

    let bytes = match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(GitStdoutRead::Ok(bytes)) => bytes,
        Ok(GitStdoutRead::TooLarge | GitStdoutRead::IoError) | Err(_) => {
            cleanup_process_group(&mut child, pgid, kill_cfg);
            drop(reader);
            return None;
        }
    };

    let poll_interval = Duration::from_millis(5);
    loop {
        #[cfg(unix)]
        match inspect_process_state(pgid) {
            ProcessState::Zombie | ProcessState::Gone => {
                // Signal the process group BEFORE reaping the group leader so
                // the OS cannot reuse `pgid` before the signal is delivered.
                kill_process_group_with(pgid, kill_cfg);
                let status = child.wait().ok()?;
                let _ = reader.join();
                if !status.success() {
                    return None;
                }
                let toplevel = git_stdout_to_path(bytes)?;
                return fs::canonicalize(toplevel).ok();
            }
            ProcessState::Alive => {
                if Instant::now() >= deadline {
                    cleanup_process_group(&mut child, pgid, kill_cfg);
                    drop(reader);
                    return None;
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                thread::sleep(poll_interval.min(remaining));
                continue;
            }
            ProcessState::Unknown => {}
        }

        match child.try_wait() {
            Ok(Some(status)) => {
                kill_process_group_with(pgid, kill_cfg);
                let _ = reader.join();
                if !status.success() {
                    return None;
                }
                let toplevel = git_stdout_to_path(bytes)?;
                return fs::canonicalize(toplevel).ok();
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    cleanup_process_group(&mut child, pgid, kill_cfg);
                    drop(reader);
                    return None;
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                thread::sleep(poll_interval.min(remaining));
            }
            Err(_) => {
                cleanup_process_group(&mut child, pgid, kill_cfg);
                drop(reader);
                return None;
            }
        }
    }
}

fn resolve_project_root_with_git_and_kill(
    cwd: &Path,
    git_program: ProgramSpec<'_>,
    timeout: Duration,
    kill_cfg: KillConfig<'_>,
) -> Result<PathBuf, Error> {
    if cwd.as_os_str().is_empty() || !cwd.is_absolute() {
        return Err(Error::ProjectScopeUnavailable);
    }
    let canonical_cwd = fs::canonicalize(cwd).map_err(|_| Error::ProjectScopeUnavailable)?;
    if !canonical_cwd.is_dir() {
        return Err(Error::ProjectScopeUnavailable);
    }
    if let Some(toplevel) = try_git_toplevel_with(&canonical_cwd, git_program, timeout, kill_cfg) {
        return Ok(toplevel);
    }
    Ok(canonical_cwd)
}

fn resolve_project_root_with_git(
    cwd: &Path,
    git_program: ProgramSpec<'_>,
    timeout: Duration,
) -> Result<PathBuf, Error> {
    resolve_project_root_with_git_and_kill(cwd, git_program, timeout, KillConfig::default_config())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::ffi::OsStrExt;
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
        let mut seen_upper_half = HashSet::with_capacity(1_000);
        let mut seen_lower_half = HashSet::with_capacity(1_000);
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
            seen_upper_half.insert(sid[..16].to_owned());
            seen_lower_half.insert(sid[16..].to_owned());
            assert!(seen.insert(sid.to_owned()), "duplicate random session_id");
        }
        assert_eq!(seen.len(), 1_000);
        assert!(
            seen_upper_half.len() > 900,
            "first 8 random bytes must vary across draws"
        );
        assert!(
            seen_lower_half.len() > 900,
            "second 8 random bytes must vary across draws (must read full 16 bytes)"
        );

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
    fn only_claude_code_reads_host_session_env_var() {
        for tool in Tool::ALL {
            if tool == Tool::ClaudeCode {
                assert_eq!(host_session_env_var(tool), Some(CLAUDE_CODE_SESSION_ENV));
                let resolved = resolve_session_id_with(tool, |key| {
                    assert_eq!(key, CLAUDE_CODE_SESSION_ENV);
                    Some("example-host-session-0001".to_owned())
                })
                .expect("claude-code env lookup");
                assert_eq!(resolved.source(), SessionIdSource::HostEnv);
                assert_eq!(
                    resolved.session_id().as_str(),
                    "80e1389982d550e59904e270c13f226e"
                );
            } else {
                assert_eq!(
                    host_session_env_var(tool),
                    None,
                    "tool {tool} must not read CLAUDE_CODE_SESSION_ID"
                );
                let mut queried = false;
                let resolved = resolve_session_id_with(tool, |_| {
                    queried = true;
                    Some("example-host-session-0001".to_owned())
                })
                .expect("non-claude random fallback");
                assert!(!queried, "tool {tool} must not invoke env lookup");
                assert_eq!(resolved.source(), SessionIdSource::Random);
            }
        }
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
            "@session",
        ] {
            let err = validate_user_scope_id(reserved)
                .expect_err("sess: prefix and @session must be rejected locally");
            assert_eq!(err, Error::ReservedScopePrefix, "input {reserved:?}");
            assert_eq!(err.code(), "reserved_scope_prefix");
            assert_eq!(err.cli_exit_code(), 2);
        }

        let too_long = "a".repeat(129);
        for invalid in ["", too_long.as_str(), "proj:bad\0id", "proj:bad\nid"] {
            let err = validate_user_scope_id(invalid).expect_err("invalid scope must fail");
            assert_eq!(err, Error::InvalidScopeId, "input {invalid:?}");
            assert_eq!(err.cli_exit_code(), 2);
        }

        for allowed in ["proj:3d6616fc5184f154f01ace6a707c2465", "team-alpha"] {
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

        let cmd = build_git_command(&plain, ProgramSpec::bare(OsStr::new("git")));
        let removed: HashSet<&OsStr> = cmd
            .get_envs()
            .filter_map(|(k, v)| if v.is_none() { Some(k) } else { None })
            .collect();
        for var in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_CEILING_DIRECTORIES",
            "GIT_DISCOVERY_ACROSS_FILESYSTEM",
        ] {
            assert!(
                removed.contains(OsStr::new(var)),
                "git command must clear {var}"
            );
        }
        assert_eq!(
            GIT_TOPLEVEL_TIMEOUT,
            Duration::from_millis(1_000),
            "default git toplevel timeout must be 1 second"
        );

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
            ProgramSpec::bare(OsStr::new("/nonexistent/rsia-missing-git-bin")),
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
            fs::write(&fake_git, "sleep 5\n").expect("write fake git");
            let script_arg = [fake_git.as_os_str()];

            let start = Instant::now();
            let timed_out = resolve_project_root_with_git(
                &sub,
                ProgramSpec::sh(&script_arg),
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
        assert_eq!(Error::ProjectScopeUnavailable.cli_exit_code(), 1);
        assert_eq!(Error::RandomSourceUnavailable.cli_exit_code(), 1);
    }

    #[test]
    fn empty_relative_and_file_cwd_are_rejected_without_invoking_git() {
        let base = tempfile::tempdir().expect("tempdir");
        let repo = base.path().join("repo");
        fs::create_dir_all(&repo).expect("create repo");
        run_git(&repo, &["init", "-b", "main"]);
        let file = repo.join("README.md");
        fs::write(&file, b"hello\n").expect("write readme");

        for bad_cwd in [
            Path::new(""),
            Path::new("."),
            Path::new("crates"),
            file.as_path(),
        ] {
            let err = derive_project_scope_from_cwd(bad_cwd)
                .expect_err(&format!("cwd {bad_cwd:?} must be rejected"));
            assert_eq!(err, Error::ProjectScopeUnavailable, "cwd {bad_cwd:?}");
            assert_eq!(err.cli_exit_code(), 1);
        }

        #[cfg(unix)]
        {
            let file_link = base.path().join("readme-link");
            std::os::unix::fs::symlink(&file, &file_link).expect("symlink to file");
            assert_eq!(
                derive_project_scope_from_cwd(&file_link),
                Err(Error::ProjectScopeUnavailable)
            );

            // Confirm git is never spawned for empty, relative, or file cwd.
            let marker = base.path().join("git-was-invoked");
            let fake_git = base.path().join("sentinel-git.sh");
            fs::write(
                &fake_git,
                format!("echo invoked > '{}'\n", marker.display()),
            )
            .expect("write sentinel git");
            let script_arg = [fake_git.as_os_str()];
            for bad_cwd in [Path::new(""), Path::new("."), file.as_path()] {
                assert_eq!(
                    resolve_project_root_with_git(
                        bad_cwd,
                        ProgramSpec::sh(&script_arg),
                        GIT_TOPLEVEL_TIMEOUT
                    ),
                    Err(Error::ProjectScopeUnavailable)
                );
            }
            assert!(
                !marker.exists(),
                "git must not be invoked when cwd is empty, relative, or not a directory"
            );
        }
    }

    #[test]
    fn git_stdout_strips_only_trailing_lf_and_root_rejects_dot_segments() {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let parsed = git_stdout_to_path(b"/tmp/dir\r\n".to_vec()).expect("valid path");
            assert_eq!(
                parsed.as_os_str().as_bytes(),
                b"/tmp/dir\r",
                "trailing CR must be preserved on Unix"
            );
        }
        assert_eq!(
            derive_project_scope_from_root(Path::new("/home/u/../repo")),
            Err(Error::ProjectScopeUnavailable)
        );
        assert_eq!(
            derive_project_scope_from_root(Path::new("/home/u/./repo")),
            Err(Error::ProjectScopeUnavailable)
        );
    }

    #[cfg(unix)]
    fn pid_is_alive(pid: u32) -> bool {
        // Zombies are already terminated processes waiting to be reaped and
        // must count as dead even in PID namespaces that do not reap orphans.
        matches!(inspect_process_state(pid), ProcessState::Alive)
    }

    #[cfg(unix)]
    fn wait_until_pid_dead(pid: u32) -> bool {
        let deadline = Instant::now() + Duration::from_millis(800);
        while Instant::now() < deadline {
            if !pid_is_alive(pid) {
                return true;
            }
            thread::sleep(Duration::from_millis(15));
        }
        !pid_is_alive(pid)
    }

    #[cfg(unix)]
    fn write_test_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, body).expect("write test shell script");
        path
    }

    #[cfg(unix)]
    #[test]
    fn git_process_group_timeout_stdout_cap_canonicalize_nonzero_and_stderr_null() {
        let base = tempfile::tempdir().expect("tempdir");
        let real_repo = base.path().join("real-repo");
        let sub = real_repo.join("sub");
        fs::create_dir_all(&sub).expect("create real-repo/sub");
        let other_dir = base.path().join("other-dir");
        fs::create_dir_all(&other_dir).expect("create other-dir");
        let repo_link = base.path().join("repo-link");
        std::os::unix::fs::symlink(&real_repo, &repo_link).expect("symlink repo");

        let canonical_repo = fs::canonicalize(&real_repo).expect("canonical real_repo");
        let canonical_sub = fs::canonicalize(&sub).expect("canonical sub");

        // 1. Returned toplevel symlink must be canonicalized.
        let sym_git = write_test_script(
            base.path(),
            "sym-git.sh",
            &format!("printf '%s\\n' '{}'\n", repo_link.display()),
        );
        let sym_arg = [sym_git.as_os_str()];
        let got_sym =
            resolve_project_root_with_git(&sub, ProgramSpec::sh(&sym_arg), GIT_TOPLEVEL_TIMEOUT)
                .expect("sym-git");
        assert_eq!(
            got_sym, canonical_repo,
            "git toplevel output must be canonicalized"
        );
        assert_ne!(got_sym, repo_link, "symlink must be resolved");

        // 2. Non-zero git exit must be ignored even if stdout printed a valid directory.
        let nonzero_git = write_test_script(
            base.path(),
            "nonzero-git.sh",
            &format!("printf '%s\\n' '{}'\nexit 1\n", other_dir.display()),
        );
        let nonzero_arg = [nonzero_git.as_os_str()];
        let got_nonzero = resolve_project_root_with_git(
            &sub,
            ProgramSpec::sh(&nonzero_arg),
            GIT_TOPLEVEL_TIMEOUT,
        )
        .expect("nonzero-git fallback");
        assert_eq!(
            got_nonzero, canonical_sub,
            "non-zero git exit must fall back to canonicalized cwd"
        );

        // 3. git stderr must point to /dev/null (never inherited).
        let stderr_marker = base.path().join("stderr-check.txt");
        let stderr_git = write_test_script(
            base.path(),
            "stderr-git.sh",
            &format!(
                "python3 -c 'import os,sys; s2=os.fstat(2); sn=os.stat(\"/dev/null\"); open(sys.argv[1],\"w\").write(\"DEVNULL\" if (s2.st_dev,s2.st_ino)==(sn.st_dev,sn.st_ino) else \"INHERITED\")' '{}'\nprintf '%s\\n' '{}'\n",
                stderr_marker.display(),
                real_repo.display()
            ),
        );
        let stderr_arg = [stderr_git.as_os_str()];
        let _ =
            resolve_project_root_with_git(&sub, ProgramSpec::sh(&stderr_arg), GIT_TOPLEVEL_TIMEOUT)
                .expect("stderr-git");
        assert_eq!(
            fs::read_to_string(&stderr_marker).expect("read stderr marker"),
            "DEVNULL",
            "git stderr must be redirected to /dev/null, not inherited"
        );

        // 4. Parent exits fast while grandchild holds stdout open for 6s:
        //    must honor shared deadline (< 2s), fall back to cwd, and kill grandchild.
        let gc_stdout_pid = base.path().join("gc-stdout.pid");
        let gc_stdout_git = write_test_script(
            base.path(),
            "gc-stdout-git.sh",
            &format!(
                "(sleep 6) &\nprintf '%s\\n' \"$!\" > '{}'\nprintf '%s\\n' '{}'\nexit 0\n",
                gc_stdout_pid.display(),
                real_repo.display()
            ),
        );
        let gc_stdout_arg = [gc_stdout_git.as_os_str()];
        let start = Instant::now();
        let got_gc_stdout = resolve_project_root_with_git(
            &sub,
            ProgramSpec::sh(&gc_stdout_arg),
            Duration::from_millis(400),
        )
        .expect("grandchild stdout timeout fallback");
        let elapsed = start.elapsed();
        assert_eq!(got_gc_stdout, canonical_sub);
        assert!(
            elapsed < Duration::from_secs(2),
            "grandchild holding stdout must not extend past deadline: {elapsed:?}"
        );
        let pid: u32 = fs::read_to_string(&gc_stdout_pid)
            .expect("read gc-stdout pid")
            .trim()
            .parse()
            .expect("parse pid");
        assert!(
            wait_until_pid_dead(pid),
            "grandchild holding stdout (pid {pid}) must be killed on timeout"
        );

        // 5. Parent and grandchild both hang: both must be killed on timeout.
        let hang_pids = base.path().join("hang.pids");
        let hang_git = write_test_script(
            base.path(),
            "hang-git.sh",
            &format!(
                "(sleep 8) &\nprintf '%s %s\\n' \"$$\" \"$!\" > '{}'\nexec sleep 8\n",
                hang_pids.display()
            ),
        );
        let hang_arg = [hang_git.as_os_str()];
        let start = Instant::now();
        let got_hang = resolve_project_root_with_git(
            &sub,
            ProgramSpec::sh(&hang_arg),
            Duration::from_millis(400),
        )
        .expect("hang timeout fallback");
        assert_eq!(got_hang, canonical_sub);
        assert!(start.elapsed() < Duration::from_secs(2));
        let pids: Vec<u32> = fs::read_to_string(&hang_pids)
            .expect("read hang pids")
            .split_whitespace()
            .map(|s| s.parse().expect("parse pid"))
            .collect();
        assert_eq!(pids.len(), 2);
        for p in pids {
            assert!(
                wait_until_pid_dead(p),
                "process {p} in timed-out process group must be killed"
            );
        }

        // 6. Normal fast exit with detached background grandchild closing stdout:
        //    succeeds AND still terminates the process group.
        let bg_pid_file = base.path().join("bg.pid");
        let bg_git = write_test_script(
            base.path(),
            "bg-git.sh",
            &format!(
                "(exec >/dev/null 2>&1; sleep 8) &\nprintf '%s\\n' \"$!\" > '{}'\nprintf '%s\\n' '{}'\nexit 0\n",
                bg_pid_file.display(),
                real_repo.display()
            ),
        );
        let bg_arg = [bg_git.as_os_str()];
        let got_bg =
            resolve_project_root_with_git(&sub, ProgramSpec::sh(&bg_arg), GIT_TOPLEVEL_TIMEOUT)
                .expect("normal exit with bg grandchild");
        assert_eq!(got_bg, canonical_repo);
        let bg_pid: u32 = fs::read_to_string(&bg_pid_file)
            .expect("read bg pid")
            .trim()
            .parse()
            .expect("parse bg pid");
        assert!(
            wait_until_pid_dead(bg_pid),
            "background grandchild (pid {bg_pid}) must be killed even on normal exit"
        );

        // 7. Oversized stdout (> 64 KiB) aborts immediately without waiting for timeout
        //    and kills the process group.
        assert_eq!(MAX_GIT_STDOUT_BYTES, 64 * 1024);
        let big_pid_file = base.path().join("big.pid");
        let big_git = write_test_script(
            base.path(),
            "big-git.sh",
            &format!(
                "(sleep 8) &\nprintf '%s\\n' \"$!\" > '{}'\ndd if=/dev/zero bs=1024 count=70 2>/dev/null | tr '\\0' 'a'\nsleep 8\n",
                big_pid_file.display()
            ),
        );
        let big_arg = [big_git.as_os_str()];
        let start = Instant::now();
        let got_big =
            resolve_project_root_with_git(&sub, ProgramSpec::sh(&big_arg), Duration::from_secs(4))
                .expect("oversized stdout fallback");
        let elapsed = start.elapsed();
        assert_eq!(got_big, canonical_sub);
        assert!(
            elapsed < Duration::from_secs(2),
            "oversized stdout must abort immediately on 64 KiB cap, not wait for timeout: {elapsed:?}"
        );
        let big_pid: u32 = fs::read_to_string(&big_pid_file)
            .expect("read big pid")
            .trim()
            .parse()
            .expect("parse big pid");
        assert!(
            wait_until_pid_dead(big_pid),
            "grandchild (pid {big_pid}) must be killed when stdout exceeds 64 KiB"
        );
    }

    #[cfg(unix)]
    #[test]
    fn kill_process_group_passes_posix_double_dash_once_and_signals_before_reap() {
        let base = tempfile::tempdir().expect("tempdir");
        let real_repo = base.path().join("real-repo");
        let sub = real_repo.join("sub");
        fs::create_dir_all(&sub).expect("create sub");
        let canonical_repo = fs::canonicalize(&real_repo).expect("canonical repo");
        let canonical_sub = fs::canonicalize(&sub).expect("canonical sub");

        // Helper that builds a fake kill script logging `<args>|<leader_state_at_kill_time>`
        // and returning `exit_code` (never falling back to any second invocation).
        let make_fake_kill = |name: &str, log: &Path, exit_code: u8| {
            write_test_script(
                base.path(),
                name,
                &format!(
                    "argc=\"$#\"\n\
                     a1=\"$1\"\n\
                     a2=\"$2\"\n\
                     a3=\"$3\"\n\
                     pid=\"${{a3#-}}\"\n\
                     state=\"MISSING\"\n\
                     if [ -r \"/proc/$pid/stat\" ]; then\n\
                       raw=$(cat \"/proc/$pid/stat\" 2>/dev/null || true)\n\
                       after=\"${{raw##*)}}\"\n\
                       set -- $after\n\
                       state=\"${{1:-MISSING}}\"\n\
                     elif [ -x /bin/ps ]; then\n\
                       st=$(/bin/ps -o state= -p \"$pid\" 2>/dev/null | tr -d '[:space:]')\n\
                       if [ -n \"$st\" ]; then state=\"$st\"; fi\n\
                     fi\n\
                     printf '%s|%s %s %s|%s\\n' \"$argc\" \"$a1\" \"$a2\" \"$a3\" \"$state\" >> '{}'\n\
                     exit {exit_code}\n",
                    log.display()
                ),
            )
        };

        // 1. Direct call with failing kill (exit 1): must invoke at most once with `-KILL -- -<pgid>`
        //    (covering both small pgids <= 64 and large pgids).
        let direct_log = base.path().join("direct-kill.log");
        let direct_fake = make_fake_kill("direct-kill.sh", &direct_log, 1);
        let fallback_log = base.path().join("unused-fallback.log");
        let fallback_fake = make_fake_kill("unused-fallback.sh", &fallback_log, 0);
        let direct_arg = [direct_fake.as_os_str()];
        let fallback_arg = [fallback_fake.as_os_str()];
        kill_process_group_with(
            123_456,
            KillConfig {
                primary: ProgramSpec::sh(&direct_arg),
                fallback: ProgramSpec::sh(&fallback_arg),
            },
        );
        kill_process_group_with(
            42,
            KillConfig {
                primary: ProgramSpec::sh(&direct_arg),
                fallback: ProgramSpec::sh(&fallback_arg),
            },
        );
        let direct_lines: Vec<String> = fs::read_to_string(&direct_log)
            .expect("read direct kill log")
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            direct_lines.len(),
            2,
            "kill_process_group_with must execute at most once per call even on non-zero exit: {direct_lines:?}"
        );
        assert!(
            direct_lines[0].starts_with("3|-KILL -- -123456|"),
            "unexpected kill args: {}",
            direct_lines[0]
        );
        assert!(
            direct_lines[1].starts_with("3|-KILL -- -42|"),
            "unexpected small-pgid kill args: {}",
            direct_lines[1]
        );
        assert!(
            !fallback_log.exists(),
            "fallback kill must not run when primary exists and exits non-zero"
        );

        // 2. Normal exiting git (with fake kill returning exit 0 or 1):
        //    - must invoke kill exactly once with `-KILL -- -<pgid>`;
        //    - leader must still be an unreaped zombie (not MISSING) when kill runs.
        for (idx, exit_code) in [(0usize, 0u8), (1usize, 1u8)] {
            let pid_file = base.path().join(format!("normal-git-{idx}.pid"));
            let normal_git = write_test_script(
                base.path(),
                &format!("normal-git-{idx}.sh"),
                &format!(
                    "printf '%s\\n' \"$$\" > '{}'\nprintf '%s\\n' '{}'\nexit 0\n",
                    pid_file.display(),
                    real_repo.display()
                ),
            );
            let kill_log = base.path().join(format!("normal-kill-{idx}.log"));
            let kill_fake = make_fake_kill(&format!("normal-kill-{idx}.sh"), &kill_log, exit_code);
            let git_arg = [normal_git.as_os_str()];
            let kill_arg = [kill_fake.as_os_str()];
            let got = resolve_project_root_with_git_and_kill(
                &sub,
                ProgramSpec::sh(&git_arg),
                GIT_TOPLEVEL_TIMEOUT,
                KillConfig {
                    primary: ProgramSpec::sh(&kill_arg),
                    fallback: ProgramSpec::sh(&fallback_arg),
                },
            )
            .expect("normal git must succeed");
            assert_eq!(got, canonical_repo);

            let pgid: u32 = fs::read_to_string(&pid_file)
                .expect("read normal git pid")
                .trim()
                .parse()
                .expect("parse normal git pid");
            let lines: Vec<String> = fs::read_to_string(&kill_log)
                .expect("read normal kill log")
                .lines()
                .map(str::to_owned)
                .collect();
            assert_eq!(
                lines.len(),
                1,
                "normal exiting git must invoke kill exactly once (exit_code={exit_code}): {lines:?}"
            );
            let expected_prefix = format!("3|-KILL -- -{pgid}|");
            assert!(
                lines[0].starts_with(&expected_prefix),
                "expected `{expected_prefix}...`, got `{}`",
                lines[0]
            );
            let observed_state = lines[0].rsplit_once('|').map(|(_, s)| s).unwrap_or("");
            assert!(
                observed_state.starts_with('Z') || observed_state.starts_with('z'),
                "process group must be signaled BEFORE leader is reaped (expected zombie state, got {observed_state:?})"
            );
        }

        // 3. Timed-out git with fake kill exiting 1:
        //    must invoke kill exactly once with `-KILL -- -<pgid>` while leader is still unreaped.
        let to_pid_file = base.path().join("timeout-git.pid");
        let to_git = write_test_script(
            base.path(),
            "timeout-git.sh",
            &format!(
                "printf '%s\\n' \"$$\" > '{}'\nexec sleep 8\n",
                to_pid_file.display()
            ),
        );
        let to_kill_log = base.path().join("timeout-kill.log");
        let to_kill_fake = make_fake_kill("timeout-kill.sh", &to_kill_log, 1);
        let to_git_arg = [to_git.as_os_str()];
        let to_kill_arg = [to_kill_fake.as_os_str()];
        let got_to = resolve_project_root_with_git_and_kill(
            &sub,
            ProgramSpec::sh(&to_git_arg),
            Duration::from_millis(350),
            KillConfig {
                primary: ProgramSpec::sh(&to_kill_arg),
                fallback: ProgramSpec::sh(&fallback_arg),
            },
        )
        .expect("timeout must fall back");
        assert_eq!(got_to, canonical_sub);
        let to_pgid: u32 = fs::read_to_string(&to_pid_file)
            .expect("read timeout pid")
            .trim()
            .parse()
            .expect("parse timeout pid");
        let to_lines: Vec<String> = fs::read_to_string(&to_kill_log)
            .expect("read timeout kill log")
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            to_lines.len(),
            1,
            "timed-out git must invoke kill at most once: {to_lines:?}"
        );
        assert!(
            to_lines[0].starts_with(&format!("3|-KILL -- -{to_pgid}|")),
            "unexpected timeout kill line: {}",
            to_lines[0]
        );
        let to_state = to_lines[0].rsplit_once('|').map(|(_, s)| s).unwrap_or("");
        assert_ne!(
            to_state, "MISSING",
            "timed-out group leader must not be reaped before signaling pgid"
        );
    }

    #[cfg(unix)]
    #[test]
    fn kill_process_group_falls_back_to_path_kill_when_bin_kill_missing() {
        let default_cfg = KillConfig::default_config();
        assert_eq!(default_cfg.primary.program, OsStr::new("/bin/kill"));
        assert_eq!(default_cfg.fallback.program, OsStr::new("kill"));

        let base = tempfile::tempdir().expect("tempdir");
        let fallback_log = base.path().join("fallback-kill.log");
        let fallback_kill = write_test_script(
            base.path(),
            "fallback-kill.sh",
            &format!(
                "printf '%s|%s %s %s\\n' \"$#\" \"$1\" \"$2\" \"$3\" >> '{}'\nexit 0\n",
                fallback_log.display()
            ),
        );
        let fallback_arg = [fallback_kill.as_os_str()];
        kill_process_group_with(
            654_321,
            KillConfig {
                primary: ProgramSpec::bare(OsStr::new("/nonexistent/rsia-missing-bin-kill")),
                fallback: ProgramSpec::sh(&fallback_arg),
            },
        );
        let lines: Vec<String> = fs::read_to_string(&fallback_log)
            .expect("read fallback kill log")
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            lines,
            vec!["3|-KILL -- -654321".to_owned()],
            "missing /bin/kill must invoke fallback with identical POSIX args once"
        );
    }

    #[cfg(unix)]
    #[test]
    fn git_timeout_with_setsid_descendant_holding_stdout_returns_within_1_5s() {
        let base = tempfile::tempdir().expect("tempdir");
        let sub = base.path().join("sub");
        fs::create_dir_all(&sub).expect("create sub");
        let canonical_sub = fs::canonicalize(&sub).expect("canonical sub");
        let sleeper_pid_file = base.path().join("setsid-sleeper.pid");

        // Matches `setsid sleep 8 & sleep 0.1; echo /tmp` on Linux, and uses
        // POSIX `setsid()` via perl on platforms without a `setsid` CLI (macOS),
        // while keeping stdout open in a separate session and process group.
        let setsid_git = write_test_script(
            base.path(),
            "setsid-git.sh",
            &format!(
                "if command -v setsid >/dev/null 2>&1; then\n\
                   setsid sh -c 'printf \"%s\\n\" \"$$\" > \"$1\"; exec sleep 8' _ '{}' &\n\
                 else\n\
                   perl -MPOSIX=setsid -e 'setsid() or die; open my $fh, \">\", shift or die; print $fh \"$$\\n\"; close $fh; exec \"sleep\", \"8\"' '{}' &\n\
                 fi\n\
                 sleep 0.1\n\
                 echo /tmp\n",
                sleeper_pid_file.display(),
                sleeper_pid_file.display()
            ),
        );
        let script_arg = [setsid_git.as_os_str()];

        let start = Instant::now();
        let got =
            resolve_project_root_with_git(&sub, ProgramSpec::sh(&script_arg), GIT_TOPLEVEL_TIMEOUT)
                .expect("setsid timeout must fall back to canonicalized cwd");
        let elapsed = start.elapsed();

        // Clean up the detached 8-second sleeper after timing measurement.
        if let Ok(raw) = fs::read_to_string(&sleeper_pid_file)
            && let Ok(pid) = raw.trim().parse::<u32>()
        {
            let pid_str = pid.to_string();
            let args = ["-KILL", "--", pid_str.as_str()];
            let status = Command::new("/bin/kill")
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            if let Err(err) = status
                && err.kind() == std::io::ErrorKind::NotFound
            {
                let _ = Command::new("kill")
                    .args(args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }

        assert_eq!(got, canonical_sub, "must fall back to cwd, not /tmp");
        assert!(
            elapsed < Duration::from_millis(1_500),
            "cleanup must not wait on reader thread held open by setsid descendant: {elapsed:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn git_wait_loop_enforces_deadline_after_stdout_eof() {
        let base = tempfile::tempdir().expect("tempdir");
        let real_repo = base.path().join("real-repo");
        let sub = real_repo.join("sub");
        fs::create_dir_all(&sub).expect("create sub");
        let canonical_sub = fs::canonicalize(&sub).expect("canonical sub");
        let pid_file = base.path().join("post-eof.pid");

        // Prints a valid directory, immediately closes stdout so `rx.recv_timeout`
        // succeeds, and then hangs in the wait-for-exit loop past the deadline.
        let post_eof_git = write_test_script(
            base.path(),
            "post-eof-hang.sh",
            &format!(
                "printf '%s\\n' \"$$\" > '{}'\nprintf '%s\\n' '{}'\nexec >/dev/null\nexec sleep 8\n",
                pid_file.display(),
                real_repo.display()
            ),
        );
        let script_arg = [post_eof_git.as_os_str()];

        let start = Instant::now();
        let got = resolve_project_root_with_git(
            &sub,
            ProgramSpec::sh(&script_arg),
            Duration::from_millis(250),
        )
        .expect("post-EOF wait-loop timeout must fall back to canonicalized cwd");
        let elapsed = start.elapsed();

        assert_eq!(
            got, canonical_sub,
            "wait-loop timeout must reject output and fall back to cwd"
        );
        assert!(
            elapsed >= Duration::from_millis(200) && elapsed < Duration::from_millis(1_500),
            "wait-loop deadline did not fire on schedule: {elapsed:?}"
        );
        let pid: u32 = fs::read_to_string(&pid_file)
            .expect("read post-eof pid")
            .trim()
            .parse()
            .expect("parse post-eof pid");
        assert!(
            wait_until_pid_dead(pid),
            "hung post-EOF git process (pid {pid}) must be killed at wait-loop deadline"
        );
    }

    #[cfg(unix)]
    #[test]
    fn process_state_parsers_and_live_zombie_are_treated_as_dead() {
        assert_eq!(
            parse_proc_stat_state("1234 (sleep) Z 1 1234 1234 0 -1"),
            Some(ProcessState::Zombie)
        );
        assert_eq!(
            parse_proc_stat_state("1234 (weird (comm) name) Z 1 1234"),
            Some(ProcessState::Zombie)
        );
        assert_eq!(
            parse_proc_stat_state("1234 (git) X 1 1234"),
            Some(ProcessState::Zombie)
        );
        assert_eq!(
            parse_proc_stat_state("1234 (git) S 1 1234"),
            Some(ProcessState::Alive)
        );
        assert_eq!(parse_ps_state("Z\n"), ProcessState::Zombie);
        assert_eq!(parse_ps_state("Z+\n"), ProcessState::Zombie);
        assert_eq!(parse_ps_state("ZN\n"), ProcessState::Zombie);
        assert_eq!(parse_ps_state("Ss\n"), ProcessState::Alive);
        assert_eq!(parse_ps_state("   \n"), ProcessState::Gone);

        // Live unreaped zombie child must report Zombie and `!pid_is_alive`.
        let mut child = Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn short child");
        let pid = child.id();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && inspect_process_state(pid) == ProcessState::Alive {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            inspect_process_state(pid),
            ProcessState::Zombie,
            "exited unreaped child must be detected as Zombie"
        );
        assert!(
            !pid_is_alive(pid),
            "zombie child must be treated as dead by pid_is_alive"
        );
        let status = child.wait().expect("reap zombie child");
        assert!(status.success());
        assert_eq!(inspect_process_state(pid), ProcessState::Gone);
        assert!(!pid_is_alive(pid));
    }

    #[cfg(unix)]
    #[test]
    fn kill_process_group_refuses_zero_and_one() {
        let base = tempfile::tempdir().expect("tempdir");
        let log_path = base.path().join("guarded-kill.log");
        let fallback_log = base.path().join("guarded-kill-fallback.log");
        let fake_kill = write_test_script(
            base.path(),
            "fake-kill-guard.sh",
            &format!(
                "printf '%s|%s\\n' \"$#\" \"$*\" >> '{}'\n",
                log_path.display()
            ),
        );
        let fallback_kill = write_test_script(
            base.path(),
            "fake-kill-fallback.sh",
            &format!(
                "printf '%s|%s\\n' \"$#\" \"$*\" >> '{}'\n",
                fallback_log.display()
            ),
        );
        let primary_arg = [fake_kill.as_os_str()];
        let fallback_arg = [fallback_kill.as_os_str()];
        let cfg = KillConfig {
            primary: ProgramSpec::sh(&primary_arg),
            fallback: ProgramSpec::sh(&fallback_arg),
        };

        // pgid 0 (caller's own process group) and pgid 1 (all user processes
        // as `-1`) must return immediately without invoking kill at all.
        kill_process_group_with(0, cfg);
        kill_process_group_with(1, cfg);
        assert!(
            !log_path.exists(),
            "kill must not be invoked for pgid 0 or 1: {:?}",
            fs::read_to_string(&log_path)
        );
        assert!(!fallback_log.exists(), "fallback kill must not be invoked");

        // pgid >= 2 still invokes kill with exact `-KILL -- -<pgid>`.
        kill_process_group_with(2, cfg);
        kill_process_group_with(123_456, cfg);
        let lines: Vec<String> = fs::read_to_string(&log_path)
            .expect("read guarded kill log")
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(lines, vec!["3|-KILL -- -2", "3|-KILL -- -123456"]);
        assert!(!fallback_log.exists());
    }
}
