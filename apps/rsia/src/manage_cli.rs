//! Client implementation for `rsia manage` (plan2:AM-05, plan2:D-75,
//! plan2:H2-08, plan2:RV-116, plan2:RV-128).
//!
//! Enforces strict execution order:
//! 1. Parse and validate CLI arguments (exit 2 on invalid arguments).
//! 2. Read `--request-file` (or stdin when `-`) and parse as strict JSON.
//! 3. Compute `SHA-256(JCS(body))` and compare against `--expect-digest`
//!    (exit 5 with `request_digest_mismatch` strictly before reading
//!    credentials, environment variables, or opening network connections).
//! 4. Load management credentials.
//! 5. Dispatch HTTP request, print response verbatim, and zeroize the token.

use serde_json::{Map, Number, Value};
use std::{
    ffi::OsString,
    fmt,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{Ordering, compiler_fence},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

pub(crate) const EXIT_OK: i32 = 0;
pub(crate) const EXIT_ERROR: i32 = 1;
pub(crate) const EXIT_INVALID_ARGS: i32 = 2;
pub(crate) const EXIT_REQUEST_DIGEST_MISMATCH: i32 = 5;
pub(crate) const EXIT_CREDENTIAL_ACCESS_DENIED: i32 = 6;

const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_JSON_DEPTH: usize = 128;
/// RFC 8785 / ECMAScript safe integer bound (`2^53 - 1`), matching the Hub renderer.
const MAX_SAFE_JCS_INTEGER: i64 = (1_i64 << 53) - 1;
const KEYCHAIN_COMMAND_TIMEOUT: Duration = Duration::from_secs(120);
const STARTUP_SELFCHECK_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_KEYCHAIN_OUTPUT_BYTES: usize = 1024 * 1024;

#[allow(dead_code)]
const MACOS_SECURITY_BIN: &str = "/usr/bin/security";
#[allow(dead_code)]
const LINUX_SECRET_TOOL_BIN: &str = "/usr/bin/secret-tool";

#[allow(dead_code)]
const MACOS_KEYCHAIN_ALLOWED_ENV: &[&str] = &[
    "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE",
];

#[allow(dead_code)]
const LINUX_KEYCHAIN_ALLOWED_ENV: &[&str] = &[
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_RUNTIME_DIR",
    "HOME",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "XDG_SESSION_TYPE",
];

#[allow(dead_code)]
const LINUX_NON_INTERACTIVE_ALLOWED_ENV: &[&str] =
    &["DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "HOME"];

#[derive(Debug, Clone)]
pub(crate) struct ManageArgs {
    pub operation: String,
    pub url: String,
    pub request_file: Option<PathBuf>,
    pub expect_digest: Option<String>,
    pub namespace: String,
    pub job_id: Option<String>,
}

/// Sensitive bearer token that redacts `Debug` output and overwrites its
/// backing bytes on drop without requiring `unsafe` code.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct SecretToken(Vec<u8>);

impl SecretToken {
    pub(crate) fn new(raw: String) -> Result<Self, &'static str> {
        let valid = raw.len() >= 16 && raw.len() <= 4096 && !raw.chars().any(char::is_control);
        let bytes = raw.into_bytes();
        if !valid {
            let mut scrubbed = bytes;
            scrub_bytes(&mut scrubbed);
            return Err("invalid token length or control character");
        }
        Ok(Self(bytes))
    }

    pub(crate) fn as_str(&self) -> &str {
        // `new` accepts only valid UTF-8 `String`s.
        std::str::from_utf8(&self.0).expect("SecretToken always holds valid UTF-8")
    }
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretToken([REDACTED])")
    }
}

impl Drop for SecretToken {
    fn drop(&mut self) {
        scrub_bytes(&mut self.0);
    }
}

fn scrub_bytes(bytes: &mut Vec<u8>) {
    for byte in bytes.iter_mut() {
        *byte = 0;
        std::hint::black_box(&*byte);
    }
    compiler_fence(Ordering::SeqCst);
    bytes.clear();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CredentialSource {
    OsKeychain,
    Environment,
}

#[derive(Debug)]
pub(crate) struct LoadedCredential {
    pub token: SecretToken,
    pub source: CredentialSource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CredentialError {
    Missing,
    InvalidEnvironment(&'static str),
    AccessDenied,
    InvalidKeychainValue,
    PlaintextNonLoopbackDisallowed,
}

impl fmt::Display for CredentialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("RSIA_MANAGEMENT_TOKEN is required"),
            Self::InvalidEnvironment(name) => {
                write!(f, "invalid authentication environment: {name}")
            }
            Self::AccessDenied => f.write_str("credential_access_denied"),
            Self::InvalidKeychainValue => f.write_str("invalid OS keychain credential"),
            Self::PlaintextNonLoopbackDisallowed => f.write_str(
                "refusing to read OS keychain credential for non-loopback http:// URL; use https:// or a loopback address",
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeychainOutcome {
    Found(String),
    NotFound,
    BackendUnavailable,
    AccessDenied,
    InvalidValue,
}

pub(crate) trait KeychainBackend {
    fn read_entry(&self, entry: &str) -> KeychainOutcome;
}

pub(crate) trait EnvTokenBackend {
    fn read_management_token(&self) -> Result<Option<String>, &'static str>;
}

pub(crate) fn keychain_entry_name(namespace: &str) -> String {
    format!("rsia-admin:{namespace}")
}

pub(crate) fn formal_keychain_entry_name(namespace: &str) -> String {
    format!("rsia-formal:{namespace}")
}

/// Startup OS keychain read-only probe classification carrying zero secret
/// bytes (plan2:D-49, plan2:MT-13, plan2:UV-34).
///
/// `rsia serve` does not actively drive user interaction, but OS keychain
/// helpers (`/usr/bin/security ... -w` and `/usr/bin/secret-tool lookup`) have
/// no dialog-suppression flag; entries requiring user presence may trigger a
/// system prompt and record [`Self::TimedOut`] after the 5-second per-entry
/// bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelfcheckEntryOutcome {
    /// Read-only probe failed specifically because OS user interaction or
    /// unlock confirmation is required.
    InteractionRequired,
    /// Entry was silently readable without user interaction (bytes scrubbed).
    SilentlyReadable,
    /// Entry does not exist in the OS credential store (plan2:MT-13).
    NotFound,
    /// OS credential backend binary or D-Bus session is unavailable.
    BackendUnavailable,
    /// Keychain helper did not return before the 5-second per-entry deadline.
    TimedOut,
    /// Helper failed to spawn, crashed, or exited with an unrecognized error.
    ProbeError,
}

impl SelfcheckEntryOutcome {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::InteractionRequired => "interaction_required",
            Self::SilentlyReadable => "silently_readable",
            Self::NotFound => "not_found",
            Self::BackendUnavailable => "backend_unavailable",
            Self::TimedOut => "timed_out",
            Self::ProbeError => "probe_error",
        }
    }
}

pub(crate) trait NonInteractiveKeychainProbe {
    fn probe_entry_non_interactive(&self, entry: &str) -> SelfcheckEntryOutcome;
}

/// Result of `rsia serve` startup read-only OS keychain self-test across
/// `rsia-admin:<namespace>` and `rsia-formal:<namespace>` (plan2:D-49,
/// plan2:MT-13, plan2:UV-34).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StartupKeychainSelfcheck {
    pub namespace: String,
    pub admin_entry: String,
    pub admin_outcome: SelfcheckEntryOutcome,
    pub formal_entry: String,
    pub formal_outcome: SelfcheckEntryOutcome,
    pub passed: bool,
}

impl StartupKeychainSelfcheck {
    /// Formats a structured single-line JSON startup registration record for
    /// stderr containing only fixed classification strings and zero secret bytes.
    pub(crate) fn to_stderr_json_line(&self, admin_digest_only: bool) -> String {
        serde_json::json!({
            "event": "startup_keychain_selfcheck",
            "namespace": self.namespace,
            "admin_entry": self.admin_entry,
            "admin_outcome": self.admin_outcome.as_str(),
            "formal_entry": self.formal_entry,
            "formal_outcome": self.formal_outcome.as_str(),
            "startup_selfcheck_passed": self.passed,
            "admin_digest_only": admin_digest_only,
            "presence_verified_platforms": evo_http::PRESENCE_VERIFIED_PLATFORMS,
        })
        .to_string()
    }
}

/// Runs the startup read-only OS keychain self-test for both
/// `rsia-admin:<namespace>` and `rsia-formal:<namespace>` without actively
/// driving interaction. Passes if and only if both entries return
/// [`SelfcheckEntryOutcome::InteractionRequired`] (plan2:D-49, plan2:MT-13,
/// plan2:UV-34).
pub(crate) fn run_startup_keychain_selfcheck<P: NonInteractiveKeychainProbe>(
    probe: &P,
    namespace: &str,
) -> StartupKeychainSelfcheck {
    let admin_entry = keychain_entry_name(namespace);
    let formal_entry = formal_keychain_entry_name(namespace);
    let admin_outcome = probe.probe_entry_non_interactive(&admin_entry);
    let formal_outcome = probe.probe_entry_non_interactive(&formal_entry);
    let passed = admin_outcome == SelfcheckEntryOutcome::InteractionRequired
        && formal_outcome == SelfcheckEntryOutcome::InteractionRequired;
    StartupKeychainSelfcheck {
        namespace: namespace.to_owned(),
        admin_entry,
        admin_outcome,
        formal_entry,
        formal_outcome,
        passed,
    }
}

/// Runs the startup OS keychain self-test and wires `(admin_digest_only,
/// selfcheck.passed)` into [`evo_http::ReachabilityState`] for `rsia serve`
/// alongside the formatted stderr registration JSON line (plan2:D-49,
/// plan2:MT-13).
pub(crate) fn load_serve_reachability_with_startup_selfcheck<P: NonInteractiveKeychainProbe>(
    probe: &P,
    namespace: &str,
    admin_digest_only: bool,
) -> (evo_http::ReachabilityState, String) {
    let selfcheck = run_startup_keychain_selfcheck(probe, namespace);
    let stderr_line = selfcheck.to_stderr_json_line(admin_digest_only);
    let reachability = evo_http::ReachabilityState::load_from_env(namespace)
        .with_presence_posture(admin_digest_only, selfcheck.passed);
    (reachability, stderr_line)
}

pub(crate) struct KeychainWithEnvProvider<K, E> {
    pub(crate) keychain: K,
    pub(crate) env: E,
}

impl<K, E> KeychainWithEnvProvider<K, E> {
    pub(crate) fn new(keychain: K, env: E) -> Self {
        Self { keychain, env }
    }
}

impl<K: KeychainBackend, E: EnvTokenBackend> CredentialProvider for KeychainWithEnvProvider<K, E> {
    fn load(
        &self,
        namespace: &str,
        allow_keychain: bool,
    ) -> Result<LoadedCredential, CredentialError> {
        const KEY: &str = "RSIA_MANAGEMENT_TOKEN";
        if !allow_keychain {
            // Non-loopback plaintext http:// URL: never read or prompt the OS keychain.
            // Preserve legacy RSIA_MANAGEMENT_TOKEN environment usage; refuse with exit 2
            // when no environment token is provided.
            let Some(raw) = self
                .env
                .read_management_token()
                .map_err(CredentialError::InvalidEnvironment)?
            else {
                return Err(CredentialError::PlaintextNonLoopbackDisallowed);
            };
            let token =
                SecretToken::new(raw).map_err(|_| CredentialError::InvalidEnvironment(KEY))?;
            return Ok(LoadedCredential {
                token,
                source: CredentialSource::Environment,
            });
        }
        let entry = keychain_entry_name(namespace);
        match self.keychain.read_entry(&entry) {
            KeychainOutcome::Found(raw) => {
                let token =
                    SecretToken::new(raw).map_err(|_| CredentialError::InvalidKeychainValue)?;
                Ok(LoadedCredential {
                    token,
                    source: CredentialSource::OsKeychain,
                })
            }
            KeychainOutcome::AccessDenied => Err(CredentialError::AccessDenied),
            KeychainOutcome::InvalidValue => Err(CredentialError::InvalidKeychainValue),
            KeychainOutcome::NotFound | KeychainOutcome::BackendUnavailable => {
                let Some(raw) = self
                    .env
                    .read_management_token()
                    .map_err(CredentialError::InvalidEnvironment)?
                else {
                    return Err(CredentialError::Missing);
                };
                let token =
                    SecretToken::new(raw).map_err(|_| CredentialError::InvalidEnvironment(KEY))?;
                Ok(LoadedCredential {
                    token,
                    source: CredentialSource::Environment,
                })
            }
        }
    }
}

pub(crate) struct ProcessEnvBackend;

impl EnvTokenBackend for ProcessEnvBackend {
    fn read_management_token(&self) -> Result<Option<String>, &'static str> {
        const KEY: &str = "RSIA_MANAGEMENT_TOKEN";
        match std::env::var(KEY) {
            Ok(value) => Ok(Some(value)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err(KEY),
        }
    }
}

#[allow(dead_code)]
pub(crate) fn has_linux_dbus_session(
    dbus_addr: Option<&std::ffi::OsStr>,
    xdg_runtime_dir: Option<&std::ffi::OsStr>,
) -> bool {
    if dbus_addr.is_some_and(|value| !value.is_empty()) {
        return true;
    }
    xdg_runtime_dir
        .filter(|value| !value.is_empty())
        .is_some_and(|dir| Path::new(dir).join("bus").exists())
}

pub(crate) struct OsKeychainBackend {
    #[allow(dead_code)]
    pub(crate) macos_program: PathBuf,
    #[allow(dead_code)]
    pub(crate) linux_program: PathBuf,
    #[allow(dead_code)]
    pub(crate) timeout: Duration,
}

impl OsKeychainBackend {
    pub(crate) fn new() -> Self {
        Self {
            macos_program: PathBuf::from(MACOS_SECURITY_BIN),
            linux_program: PathBuf::from(LINUX_SECRET_TOOL_BIN),
            timeout: KEYCHAIN_COMMAND_TIMEOUT,
        }
    }

    pub(crate) fn new_for_startup_selfcheck() -> Self {
        Self {
            macos_program: PathBuf::from(MACOS_SECURITY_BIN),
            linux_program: PathBuf::from(LINUX_SECRET_TOOL_BIN),
            timeout: STARTUP_SELFCHECK_TIMEOUT,
        }
    }

    #[allow(dead_code)]
    pub(crate) fn with_programs(
        macos_program: PathBuf,
        linux_program: PathBuf,
        timeout: Duration,
    ) -> Self {
        Self {
            macos_program,
            linux_program,
            timeout,
        }
    }

    #[allow(dead_code)]
    pub(crate) fn read_macos_with_process_env(&self, entry: &str) -> KeychainOutcome {
        read_macos_keychain_entry(&self.macos_program, entry, self.timeout, None)
    }

    #[allow(dead_code)]
    pub(crate) fn read_linux_with_process_env(&self, entry: &str) -> KeychainOutcome {
        let dbus_addr = std::env::var_os("DBUS_SESSION_BUS_ADDRESS");
        let xdg_runtime = std::env::var_os("XDG_RUNTIME_DIR");
        let has_bus = has_linux_dbus_session(dbus_addr.as_deref(), xdg_runtime.as_deref());
        read_linux_keychain_entry(&self.linux_program, entry, has_bus, self.timeout, None)
    }

    #[allow(dead_code)]
    pub(crate) fn probe_macos_non_interactive_with_process_env(
        &self,
        entry: &str,
    ) -> SelfcheckEntryOutcome {
        probe_macos_keychain_entry_non_interactive(&self.macos_program, entry, self.timeout, None)
    }

    #[allow(dead_code)]
    pub(crate) fn probe_linux_non_interactive_with_process_env(
        &self,
        entry: &str,
    ) -> SelfcheckEntryOutcome {
        let dbus_addr = std::env::var_os("DBUS_SESSION_BUS_ADDRESS");
        let xdg_runtime = std::env::var_os("XDG_RUNTIME_DIR");
        let has_bus = has_linux_dbus_session(dbus_addr.as_deref(), xdg_runtime.as_deref());
        probe_linux_keychain_entry_non_interactive(
            &self.linux_program,
            entry,
            has_bus,
            self.timeout,
            None,
        )
    }
}

impl NonInteractiveKeychainProbe for OsKeychainBackend {
    fn probe_entry_non_interactive(&self, entry: &str) -> SelfcheckEntryOutcome {
        #[cfg(target_os = "macos")]
        {
            self.probe_macos_non_interactive_with_process_env(entry)
        }
        #[cfg(target_os = "linux")]
        {
            self.probe_linux_non_interactive_with_process_env(entry)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = entry;
            SelfcheckEntryOutcome::BackendUnavailable
        }
    }
}

impl KeychainBackend for OsKeychainBackend {
    fn read_entry(&self, entry: &str) -> KeychainOutcome {
        #[cfg(target_os = "macos")]
        {
            self.read_macos_with_process_env(entry)
        }
        #[cfg(target_os = "linux")]
        {
            self.read_linux_with_process_env(entry)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = entry;
            KeychainOutcome::BackendUnavailable
        }
    }
}

#[derive(Debug)]
enum KeychainCommandResult {
    Exited {
        code: Option<i32>,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    },
    NotFound,
    SpawnFailed,
    TimedOut,
}

fn collect_sanitized_env(
    allowed_keys: &[&str],
    parent_env: Option<&[(OsString, OsString)]>,
) -> Vec<(OsString, OsString)> {
    let mut sanitized = Vec::new();
    for &key in allowed_keys {
        // Defense-in-depth: never forward any RSIA_* variable to a keychain helper.
        if key.starts_with("RSIA_") {
            continue;
        }
        let value = match parent_env {
            Some(entries) => entries
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone()),
            None => std::env::var_os(key),
        };
        if let Some(value) = value {
            sanitized.push((OsString::from(key), value));
        }
    }
    sanitized
}

struct ZeroizingBuf(Vec<u8>);

impl Drop for ZeroizingBuf {
    fn drop(&mut self) {
        scrub_bytes(&mut self.0);
    }
}

fn spawn_bounded_pipe_reader<R: Read + Send + 'static>(
    mut reader: R,
) -> mpsc::Receiver<ZeroizingBuf> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut out = ZeroizingBuf(Vec::new());
        let mut chunk = [0u8; 4096];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if out.0.len() < MAX_KEYCHAIN_OUTPUT_BYTES {
                        let take = n.min(MAX_KEYCHAIN_OUTPUT_BYTES - out.0.len());
                        out.0.extend_from_slice(&chunk[..take]);
                    }
                    // Continue draining remaining bytes so child cannot deadlock on full pipe.
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        for byte in &mut chunk {
            *byte = 0;
            std::hint::black_box(&*byte);
        }
        compiler_fence(Ordering::SeqCst);
        let _ = tx.send(out);
    });
    rx
}

fn run_keychain_command(
    program: &Path,
    args: &[&str],
    allowed_env: &[&str],
    deadline: Instant,
    parent_env: Option<&[(OsString, OsString)]>,
) -> KeychainCommandResult {
    if !program.is_absolute() {
        return KeychainCommandResult::SpawnFailed;
    }
    if Instant::now() >= deadline {
        return KeychainCommandResult::TimedOut;
    }

    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in collect_sanitized_env(allowed_env, parent_env) {
        command.env(key, value);
    }

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return KeychainCommandResult::NotFound;
        }
        Err(_) => return KeychainCommandResult::SpawnFailed,
    };

    let stdout_rx = child.stdout.take().map(spawn_bounded_pipe_reader);
    let stderr_rx = child.stderr.take().map(spawn_bounded_pipe_reader);

    let drain_and_scrub = |out_rx: Option<mpsc::Receiver<ZeroizingBuf>>,
                           err_rx: Option<mpsc::Receiver<ZeroizingBuf>>| {
        let grace = Duration::from_millis(200);
        if let Some(rx) = out_rx {
            let _ = rx.recv_timeout(grace);
        }
        if let Some(rx) = err_rx {
            let _ = rx.recv_timeout(grace);
        }
    };

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let take_buf = |rx: Option<mpsc::Receiver<ZeroizingBuf>>| -> Vec<u8> {
                    rx.and_then(|r| r.recv_timeout(Duration::from_secs(2)).ok())
                        .map(|mut zb| std::mem::take(&mut zb.0))
                        .unwrap_or_default()
                };
                return KeychainCommandResult::Exited {
                    code: status.code(),
                    stdout: take_buf(stdout_rx),
                    stderr: take_buf(stderr_rx),
                };
            }
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    drain_and_scrub(stdout_rx, stderr_rx);
                    return KeychainCommandResult::TimedOut;
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(remaining.min(Duration::from_millis(10)));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                drain_and_scrub(stdout_rx, stderr_rx);
                return KeychainCommandResult::SpawnFailed;
            }
        }
    }
}

#[allow(dead_code)]
pub(crate) fn read_macos_keychain_entry(
    program: &Path,
    entry: &str,
    timeout: Duration,
    parent_env: Option<&[(OsString, OsString)]>,
) -> KeychainOutcome {
    let deadline = Instant::now() + timeout;
    match run_keychain_command(
        program,
        &["find-generic-password", "-s", entry, "-w"],
        MACOS_KEYCHAIN_ALLOWED_ENV,
        deadline,
        parent_env,
    ) {
        KeychainCommandResult::Exited {
            code,
            stdout,
            mut stderr,
        } => {
            let outcome = classify_macos_security_output(code, stdout, &stderr);
            scrub_bytes(&mut stderr);
            outcome
        }
        KeychainCommandResult::NotFound => KeychainOutcome::BackendUnavailable,
        KeychainCommandResult::SpawnFailed | KeychainCommandResult::TimedOut => {
            KeychainOutcome::AccessDenied
        }
    }
}

#[allow(dead_code)]
pub(crate) fn read_linux_keychain_entry(
    program: &Path,
    entry: &str,
    has_dbus_session: bool,
    timeout: Duration,
    parent_env: Option<&[(OsString, OsString)]>,
) -> KeychainOutcome {
    if !has_dbus_session {
        return KeychainOutcome::BackendUnavailable;
    }
    let deadline = Instant::now() + timeout;
    match run_keychain_command(
        program,
        &["lookup", "service", entry],
        LINUX_KEYCHAIN_ALLOWED_ENV,
        deadline,
        parent_env,
    ) {
        KeychainCommandResult::Exited {
            code,
            stdout,
            mut stderr,
        } => {
            let lookup = classify_linux_secret_tool_lookup(code, stdout, &stderr);
            scrub_bytes(&mut stderr);
            match lookup {
                LinuxLookupClassification::Resolved(outcome) => outcome,
                LinuxLookupClassification::NeedsSearchDisambiguation => {
                    // `secret-tool lookup` exited 1 with empty output: disambiguate
                    // missing item vs. user-canceled unlock via `search` without `--unlock`.
                    match run_keychain_command(
                        program,
                        &["search", "service", entry],
                        LINUX_KEYCHAIN_ALLOWED_ENV,
                        deadline,
                        parent_env,
                    ) {
                        KeychainCommandResult::Exited {
                            code: search_code,
                            stdout: mut search_stdout,
                            stderr: mut search_stderr,
                        } => {
                            let outcome = classify_linux_secret_tool_search_output(
                                search_code,
                                &search_stdout,
                                &search_stderr,
                            );
                            // `search` output may include secret material; scrub immediately.
                            scrub_bytes(&mut search_stdout);
                            scrub_bytes(&mut search_stderr);
                            outcome
                        }
                        KeychainCommandResult::NotFound => KeychainOutcome::BackendUnavailable,
                        KeychainCommandResult::SpawnFailed | KeychainCommandResult::TimedOut => {
                            KeychainOutcome::AccessDenied
                        }
                    }
                }
            }
        }
        KeychainCommandResult::NotFound => KeychainOutcome::BackendUnavailable,
        KeychainCommandResult::SpawnFailed | KeychainCommandResult::TimedOut => {
            KeychainOutcome::AccessDenied
        }
    }
}

fn decode_keychain_stdout(mut stdout: Vec<u8>) -> KeychainOutcome {
    match String::from_utf8(stdout) {
        Ok(mut text) => {
            if text.ends_with('\n') {
                text.pop();
                if text.ends_with('\r') {
                    text.pop();
                }
            }
            KeychainOutcome::Found(text)
        }
        Err(error) => {
            stdout = error.into_bytes();
            scrub_bytes(&mut stdout);
            KeychainOutcome::InvalidValue
        }
    }
}

#[allow(dead_code)]
pub(crate) fn classify_macos_security_output(
    code: Option<i32>,
    mut stdout: Vec<u8>,
    stderr: &[u8],
) -> KeychainOutcome {
    if code == Some(0) {
        return decode_keychain_stdout(stdout);
    }
    scrub_bytes(&mut stdout);
    let err_lower = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    match code {
        Some(44) => KeychainOutcome::NotFound,
        Some(50) => KeychainOutcome::BackendUnavailable,
        Some(128) | Some(36) | Some(51) => KeychainOutcome::AccessDenied,
        _ if err_lower.contains("could not be found") => KeychainOutcome::NotFound,
        _ if err_lower.contains("no such keychain") => KeychainOutcome::BackendUnavailable,
        _ => KeychainOutcome::AccessDenied,
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LinuxLookupClassification {
    Resolved(KeychainOutcome),
    NeedsSearchDisambiguation,
}

fn is_linux_access_denied_stderr(err_lower: &str) -> bool {
    err_lower.contains("dismissed")
        || err_lower.contains("denied")
        || err_lower.contains("cancel")
        || err_lower.contains("not authorized")
        || err_lower.contains("notauthorized")
        || err_lower.contains("permission")
        || err_lower.contains("locked")
        || err_lower.contains("unlock")
}

fn is_linux_backend_unavailable_stderr(err_lower: &str) -> bool {
    err_lower.contains("cannot autolaunch")
        || err_lower.contains("could not connect")
        || err_lower.contains("failed to connect")
        || err_lower.contains("no such interface")
        || err_lower.contains("not provided by any .service")
        || err_lower.contains("d-bus")
        || err_lower.contains("dbus")
        || err_lower.contains("connection refused")
        || err_lower.contains("no display")
}

#[allow(dead_code)]
pub(crate) fn classify_linux_secret_tool_lookup(
    code: Option<i32>,
    mut stdout: Vec<u8>,
    stderr: &[u8],
) -> LinuxLookupClassification {
    if code == Some(0) {
        if stdout.is_empty() {
            return LinuxLookupClassification::Resolved(KeychainOutcome::NotFound);
        }
        return LinuxLookupClassification::Resolved(decode_keychain_stdout(stdout));
    }
    let stdout_empty = stdout.is_empty();
    scrub_bytes(&mut stdout);
    let err_lower = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    if is_linux_access_denied_stderr(&err_lower) {
        return LinuxLookupClassification::Resolved(KeychainOutcome::AccessDenied);
    }
    if is_linux_backend_unavailable_stderr(&err_lower) {
        return LinuxLookupClassification::Resolved(KeychainOutcome::BackendUnavailable);
    }
    if code == Some(1) && stdout_empty && err_lower.trim().is_empty() {
        return LinuxLookupClassification::NeedsSearchDisambiguation;
    }
    LinuxLookupClassification::Resolved(KeychainOutcome::AccessDenied)
}

#[allow(dead_code)]
pub(crate) fn classify_linux_secret_tool_search_output(
    code: Option<i32>,
    stdout: &[u8],
    stderr: &[u8],
) -> KeychainOutcome {
    if stdout.iter().any(|b| !b.is_ascii_whitespace()) {
        // Entry exists in the collection but lookup could not read it -> denied.
        return KeychainOutcome::AccessDenied;
    }
    let err_lower = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    if code == Some(0) && err_lower.contains("attribute.") {
        // Some libsecret builds print matched item attributes on stderr.
        return KeychainOutcome::AccessDenied;
    }
    if is_linux_access_denied_stderr(&err_lower) {
        return KeychainOutcome::AccessDenied;
    }
    if is_linux_backend_unavailable_stderr(&err_lower) {
        return KeychainOutcome::BackendUnavailable;
    }
    if matches!(code, Some(0) | Some(1)) && err_lower.trim().is_empty() {
        return KeychainOutcome::NotFound;
    }
    KeychainOutcome::AccessDenied
}

#[allow(dead_code)]
fn classify_macos_selfcheck_output(code: Option<i32>, stderr: &[u8]) -> SelfcheckEntryOutcome {
    if code == Some(0) {
        return SelfcheckEntryOutcome::SilentlyReadable;
    }
    let err_lower = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    match code {
        Some(44) => SelfcheckEntryOutcome::NotFound,
        Some(50) => SelfcheckEntryOutcome::BackendUnavailable,
        Some(36) | Some(128) | Some(51) => SelfcheckEntryOutcome::InteractionRequired,
        _ if err_lower.contains("could not be found") => SelfcheckEntryOutcome::NotFound,
        _ if err_lower.contains("no such keychain") => SelfcheckEntryOutcome::BackendUnavailable,
        _ if err_lower.contains("interaction is not allowed")
            || err_lower.contains("user interaction")
            || err_lower.contains("user canceled")
            || err_lower.contains("auth failed") =>
        {
            SelfcheckEntryOutcome::InteractionRequired
        }
        _ => SelfcheckEntryOutcome::ProbeError,
    }
}

#[allow(dead_code)]
pub(crate) fn probe_macos_keychain_entry_non_interactive(
    program: &Path,
    entry: &str,
    timeout: Duration,
    parent_env: Option<&[(OsString, OsString)]>,
) -> SelfcheckEntryOutcome {
    let deadline = Instant::now() + timeout;
    match run_keychain_command(
        program,
        &["find-generic-password", "-s", entry, "-w"],
        MACOS_KEYCHAIN_ALLOWED_ENV,
        deadline,
        parent_env,
    ) {
        KeychainCommandResult::Exited {
            code,
            mut stdout,
            mut stderr,
        } => {
            // Immediately scrub any bytes returned on stdout or stderr (plan2:D-49).
            scrub_bytes(&mut stdout);
            let outcome = classify_macos_selfcheck_output(code, &stderr);
            scrub_bytes(&mut stderr);
            outcome
        }
        KeychainCommandResult::NotFound => SelfcheckEntryOutcome::BackendUnavailable,
        KeychainCommandResult::TimedOut => SelfcheckEntryOutcome::TimedOut,
        KeychainCommandResult::SpawnFailed => SelfcheckEntryOutcome::ProbeError,
    }
}

#[allow(dead_code)]
fn classify_linux_selfcheck_search_output(
    code: Option<i32>,
    stdout: &[u8],
    stderr: &[u8],
) -> SelfcheckEntryOutcome {
    if stdout.iter().any(|b| !b.is_ascii_whitespace()) {
        return SelfcheckEntryOutcome::InteractionRequired;
    }
    let err_lower = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    if code == Some(0) && err_lower.contains("attribute.") {
        return SelfcheckEntryOutcome::InteractionRequired;
    }
    if is_linux_access_denied_stderr(&err_lower) {
        return SelfcheckEntryOutcome::InteractionRequired;
    }
    if is_linux_backend_unavailable_stderr(&err_lower) {
        return SelfcheckEntryOutcome::BackendUnavailable;
    }
    if matches!(code, Some(0) | Some(1)) && err_lower.trim().is_empty() {
        return SelfcheckEntryOutcome::NotFound;
    }
    SelfcheckEntryOutcome::ProbeError
}

#[allow(dead_code)]
pub(crate) fn probe_linux_keychain_entry_non_interactive(
    program: &Path,
    entry: &str,
    has_dbus_session: bool,
    timeout: Duration,
    parent_env: Option<&[(OsString, OsString)]>,
) -> SelfcheckEntryOutcome {
    if !has_dbus_session {
        return SelfcheckEntryOutcome::BackendUnavailable;
    }
    let deadline = Instant::now() + timeout;
    match run_keychain_command(
        program,
        &["lookup", "service", entry],
        LINUX_NON_INTERACTIVE_ALLOWED_ENV,
        deadline,
        parent_env,
    ) {
        KeychainCommandResult::Exited {
            code,
            mut stdout,
            mut stderr,
        } => {
            let stdout_empty = stdout.is_empty();
            // Immediately scrub any secret material before classifying (plan2:D-49).
            scrub_bytes(&mut stdout);
            if code == Some(0) {
                scrub_bytes(&mut stderr);
                return if stdout_empty {
                    SelfcheckEntryOutcome::NotFound
                } else {
                    SelfcheckEntryOutcome::SilentlyReadable
                };
            }
            let err_lower = String::from_utf8_lossy(&stderr).to_ascii_lowercase();
            scrub_bytes(&mut stderr);
            if is_linux_access_denied_stderr(&err_lower) {
                return SelfcheckEntryOutcome::InteractionRequired;
            }
            if is_linux_backend_unavailable_stderr(&err_lower) {
                return SelfcheckEntryOutcome::BackendUnavailable;
            }
            if code == Some(1) && stdout_empty && err_lower.trim().is_empty() {
                return match run_keychain_command(
                    program,
                    &["search", "service", entry],
                    LINUX_NON_INTERACTIVE_ALLOWED_ENV,
                    deadline,
                    parent_env,
                ) {
                    KeychainCommandResult::Exited {
                        code: search_code,
                        stdout: mut search_stdout,
                        stderr: mut search_stderr,
                    } => {
                        let outcome = classify_linux_selfcheck_search_output(
                            search_code,
                            &search_stdout,
                            &search_stderr,
                        );
                        scrub_bytes(&mut search_stdout);
                        scrub_bytes(&mut search_stderr);
                        outcome
                    }
                    KeychainCommandResult::NotFound => SelfcheckEntryOutcome::BackendUnavailable,
                    KeychainCommandResult::TimedOut => SelfcheckEntryOutcome::TimedOut,
                    KeychainCommandResult::SpawnFailed => SelfcheckEntryOutcome::ProbeError,
                };
            }
            SelfcheckEntryOutcome::ProbeError
        }
        KeychainCommandResult::NotFound => SelfcheckEntryOutcome::BackendUnavailable,
        KeychainCommandResult::TimedOut => SelfcheckEntryOutcome::TimedOut,
        KeychainCommandResult::SpawnFailed => SelfcheckEntryOutcome::ProbeError,
    }
}

pub(crate) trait CredentialProvider {
    fn load(
        &self,
        namespace: &str,
        allow_keychain: bool,
    ) -> Result<LoadedCredential, CredentialError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HttpMethod {
    Get,
    Post,
}

#[derive(Debug, Clone)]
pub(crate) struct HttpRequest {
    pub method: HttpMethod,
    pub url: String,
    pub body: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub(crate) struct HttpResponse {
    pub status: u16,
    pub body: String,
}

pub(crate) trait ManageTransport {
    async fn send(&self, request: HttpRequest, token: &SecretToken)
    -> Result<HttpResponse, String>;
}

pub(crate) struct ReqwestTransport;

impl ManageTransport for ReqwestTransport {
    async fn send(
        &self,
        request: HttpRequest,
        token: &SecretToken,
    ) -> Result<HttpResponse, String> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| format!("management HTTP client unavailable: {error}"))?;
        let builder = match request.method {
            HttpMethod::Get => client.get(&request.url),
            HttpMethod::Post => {
                let mut req = client
                    .post(&request.url)
                    .header("content-type", "application/json");
                if let Some(body) = request.body {
                    req = req.body(body);
                }
                req
            }
        };
        let response = builder
            .bearer_auth(token.as_str())
            .send()
            .await
            .map_err(|error| format!("management HTTP request failed: {error}"))?;
        let status = response.status().as_u16();
        let body = response
            .text()
            .await
            .map_err(|error| format!("invalid management HTTP response: {error}"))?;
        Ok(HttpResponse { status, body })
    }
}

pub(crate) fn production_credential_provider()
-> KeychainWithEnvProvider<OsKeychainBackend, ProcessEnvBackend> {
    KeychainWithEnvProvider::new(OsKeychainBackend::new(), ProcessEnvBackend)
}

pub(crate) async fn run_manage(args: ManageArgs) -> i32 {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let provider = production_credential_provider();
    let transport = ReqwestTransport;
    let code = run_with_deps(
        args,
        &provider,
        &transport,
        &mut stdin,
        &mut stdout,
        &mut stderr,
    )
    .await;
    let _ = stdout.flush();
    let _ = stderr.flush();
    code
}

pub(crate) async fn run_with_deps<P: CredentialProvider, T: ManageTransport>(
    args: ManageArgs,
    provider: &P,
    transport: &T,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    // Step 1: validate CLI arguments before reading files, stdin, credentials, or network.
    let (base_url, allow_keychain) = match validate_args(&args) {
        Ok(validated) => validated,
        Err(message) => {
            let _ = writeln!(stderr, "invalid_arguments: {message}");
            return EXIT_INVALID_ARGS;
        }
    };

    match args.operation.as_str() {
        "job.status" => {
            let job_id = args
                .job_id
                .as_deref()
                .expect("validated above that job.status requires --job-id");
            let cred = match load_credentials(provider, &args.namespace, allow_keychain, stderr) {
                Ok(cred) => cred,
                Err(code) => return code,
            };
            let req = HttpRequest {
                method: HttpMethod::Get,
                url: format!("{base_url}/v1/manage/jobs/{job_id}"),
                body: None,
            };
            dispatch_http(transport, req, cred, stdout, stderr).await
        }
        "job.cancel" => {
            let job_id = args
                .job_id
                .as_deref()
                .expect("validated above that job.cancel requires --job-id");
            let cred = match load_credentials(provider, &args.namespace, allow_keychain, stderr) {
                Ok(cred) => cred,
                Err(code) => return code,
            };
            let req = HttpRequest {
                method: HttpMethod::Post,
                url: format!("{base_url}/v1/manage/jobs/{job_id}/cancel"),
                body: Some(b"{}".to_vec()),
            };
            dispatch_http(transport, req, cred, stdout, stderr).await
        }
        _ => {
            let entry = evo_core::management_registry::lookup(&args.operation);
            let is_dispatch = entry
                .is_some_and(|item| item.plane == evo_core::management_registry::Plane::Dispatch);

            if !is_dispatch {
                let reason = if entry.is_none() {
                    "unknown_management_operation"
                } else {
                    "management_operation_plane_mismatch"
                };
                if let Some(expected_digest) = &args.expect_digest {
                    // When `--expect-digest` is supplied, verify the request digest before
                    // touching credentials or reporting refusal.
                    let path = args
                        .request_file
                        .as_deref()
                        .expect("validated above that --expect-digest requires --request-file");
                    if let Err(code) =
                        read_and_verify_body(path, Some(expected_digest), stdin, stderr)
                    {
                        return code;
                    }
                    emit_static_refusal(&args.operation, reason, stderr);
                    return EXIT_ERROR;
                }
                // Preserve missing-credential precedence when `--expect-digest` is absent.
                let cred = match load_credentials(provider, &args.namespace, allow_keychain, stderr)
                {
                    Ok(cred) => cred,
                    Err(code) => return code,
                };
                let source = cred.source;
                drop(cred);
                emit_static_refusal(&args.operation, reason, stderr);
                if source == CredentialSource::Environment {
                    let _ = writeln!(stderr, "credential_source=env");
                }
                return EXIT_ERROR;
            }

            // Step 2 & 3: read `--request-file` (or stdin `-`), strict-parse JSON,
            // and compare `SHA-256(JCS(body))` strictly before touching credentials or network.
            let Some(path) = args.request_file.as_deref() else {
                let _ = writeln!(stderr, "invalid_arguments: --request-file is required");
                return EXIT_INVALID_ARGS;
            };
            let raw_body =
                match read_and_verify_body(path, args.expect_digest.as_deref(), stdin, stderr) {
                    Ok(body) => body,
                    Err(code) => return code,
                };

            // Step 4: load credentials only after Step 2 & 3 succeed.
            let cred = match load_credentials(provider, &args.namespace, allow_keychain, stderr) {
                Ok(cred) => cred,
                Err(code) => return code,
            };

            // Step 5: send request, print response verbatim, zeroize token on drop.
            let req = HttpRequest {
                method: HttpMethod::Post,
                url: format!("{base_url}/v1/manage/{}", args.operation),
                body: Some(raw_body),
            };
            dispatch_http(transport, req, cred, stdout, stderr).await
        }
    }
}

fn allows_keychain_for_url(url: &reqwest::Url) -> bool {
    if url.scheme() == "https" {
        return true;
    }
    if url.scheme() != "http" {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn validate_args(args: &ManageArgs) -> Result<(String, bool), &'static str> {
    if args.operation.is_empty() {
        return Err("invalid management operation");
    }
    if evo_core::identifier(&args.namespace).is_err() {
        return Err("invalid --namespace");
    }
    let parsed_url = reqwest::Url::parse(&args.url).map_err(|_| "invalid --url")?;
    if !matches!(parsed_url.scheme(), "http" | "https")
        || parsed_url.host_str().is_none_or(str::is_empty)
        || !parsed_url.username().is_empty()
        || parsed_url.password().is_some()
        || parsed_url.query().is_some()
        || parsed_url.fragment().is_some()
    {
        return Err("invalid --url");
    }
    if args
        .request_file
        .as_ref()
        .is_some_and(|path| path.as_os_str().is_empty())
    {
        return Err("empty --request-file");
    }
    if matches!(args.operation.as_str(), "job.status" | "job.cancel")
        && args.job_id.as_deref().is_none_or(str::is_empty)
    {
        return Err("--job-id is required for job.status and job.cancel");
    }
    if let Some(digest) = &args.expect_digest {
        if !is_lower_hex_64(digest) {
            return Err("--expect-digest must be 64 lowercase hex characters");
        }
        if args.request_file.is_none()
            || matches!(args.operation.as_str(), "job.status" | "job.cancel")
        {
            return Err("--expect-digest requires --request-file for a dispatch operation");
        }
    }
    let allow_keychain = allows_keychain_for_url(&parsed_url);
    Ok((args.url.trim_end_matches('/').to_owned(), allow_keychain))
}

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn read_and_verify_body(
    path: &Path,
    expect_digest: Option<&str>,
    stdin: &mut dyn Read,
    stderr: &mut dyn Write,
) -> Result<Vec<u8>, i32> {
    let raw_body = read_request_bytes(path, stdin).map_err(|message| {
        let _ = writeln!(stderr, "{message}");
        EXIT_ERROR
    })?;
    let parsed = parse_strict_json(&raw_body).map_err(|message| {
        let _ = writeln!(stderr, "invalid_request_json: {message}");
        EXIT_ERROR
    })?;
    if let Some(expected) = expect_digest {
        let actual = jcs_sha256_hex(&parsed).map_err(|message| {
            let _ = writeln!(stderr, "invalid_request_json: {message}");
            EXIT_ERROR
        })?;
        if actual != expected {
            let _ = writeln!(
                stderr,
                "request_digest_mismatch: expected {expected}, actual {actual}"
            );
            return Err(EXIT_REQUEST_DIGEST_MISMATCH);
        }
    }
    Ok(raw_body)
}

fn read_request_bytes(path: &Path, stdin: &mut dyn Read) -> Result<Vec<u8>, String> {
    if path == Path::new("-") {
        let mut buf = Vec::new();
        stdin
            .take((MAX_REQUEST_BYTES as u64) + 1)
            .read_to_end(&mut buf)
            .map_err(|error| format!("failed to read stdin request body: {error}"))?;
        if buf.len() > MAX_REQUEST_BYTES {
            return Err(format!(
                "request body exceeds maximum size of {MAX_REQUEST_BYTES} bytes"
            ));
        }
        Ok(buf)
    } else {
        let file = std::fs::File::open(path)
            .map_err(|error| format!("failed to read request file: {error}"))?;
        let mut buf = Vec::new();
        file.take((MAX_REQUEST_BYTES as u64) + 1)
            .read_to_end(&mut buf)
            .map_err(|error| format!("failed to read request file: {error}"))?;
        if buf.len() > MAX_REQUEST_BYTES {
            return Err(format!(
                "request body exceeds maximum size of {MAX_REQUEST_BYTES} bytes"
            ));
        }
        Ok(buf)
    }
}

fn load_credentials<P: CredentialProvider>(
    provider: &P,
    namespace: &str,
    allow_keychain: bool,
    stderr: &mut dyn Write,
) -> Result<LoadedCredential, i32> {
    provider
        .load(namespace, allow_keychain)
        .map_err(|error| match error {
            CredentialError::AccessDenied => {
                let _ = writeln!(stderr, "credential_access_denied");
                EXIT_CREDENTIAL_ACCESS_DENIED
            }
            CredentialError::PlaintextNonLoopbackDisallowed => {
                let _ = writeln!(stderr, "Error: {error}");
                EXIT_INVALID_ARGS
            }
            other => {
                let _ = writeln!(stderr, "Error: {other}");
                EXIT_ERROR
            }
        })
}

fn emit_static_refusal(operation: &str, reason: &str, stderr: &mut dyn Write) {
    let _ = writeln!(
        stderr,
        "{}",
        serde_json::json!({
            "operation": operation,
            "status": "unsupported",
            "reason": reason
        })
    );
    let _ = writeln!(stderr, "Error: management operation refused: {reason}");
}

async fn dispatch_http<T: ManageTransport>(
    transport: &T,
    request: HttpRequest,
    cred: LoadedCredential,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let LoadedCredential { token, source } = cred;
    if source == CredentialSource::Environment {
        let _ = writeln!(stderr, "credential_source=env");
    }
    let response = transport.send(request, &token).await;
    // Zeroize token immediately after transport completes.
    drop(token);
    match response {
        Ok(response) => {
            if let Err(error) = writeln!(stdout, "{}", response.body).and_then(|()| stdout.flush())
            {
                let _ = writeln!(
                    stderr,
                    "Error: management request received HTTP {} response, but failed to write response to stdout: {}",
                    response.status,
                    error.kind()
                );
                return EXIT_ERROR;
            }
            if (200..300).contains(&response.status) {
                EXIT_OK
            } else {
                let _ = writeln!(
                    stderr,
                    "Error: management request failed with HTTP {}",
                    response.status
                );
                EXIT_ERROR
            }
        }
        Err(message) => {
            let _ = writeln!(stderr, "Error: {message}");
            EXIT_ERROR
        }
    }
}

/// Strict RFC 8259 JSON parser rejecting UTF-8 BOM, invalid UTF-8, duplicate
/// object keys at any depth, non-finite numbers, deep nesting (> 128), and
/// trailing data.
pub(crate) fn parse_strict_json(raw: &[u8]) -> Result<Value, &'static str> {
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err("UTF-8 BOM is not allowed");
    }
    let src = std::str::from_utf8(raw).map_err(|_| "request body is not valid UTF-8")?;
    let mut parser = StrictJsonParser {
        src,
        bytes: src.as_bytes(),
        pos: 0,
    };
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing characters after JSON value");
    }
    Ok(value)
}

struct StrictJsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonParser<'a> {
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

    fn parse_value(&mut self, depth: usize) -> Result<Value, &'static str> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err("unexpected end of JSON input");
        };
        match b {
            b'"' => self.parse_string().map(Value::String),
            b'{' => self.parse_object(depth),
            b'[' => self.parse_array(depth),
            b't' => self.parse_literal(b"true", Value::Bool(true)),
            b'f' => self.parse_literal(b"false", Value::Bool(false)),
            b'n' => self.parse_literal(b"null", Value::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(Value::Number),
            _ => Err("unexpected token in JSON"),
        }
    }

    fn parse_literal(&mut self, literal: &[u8], value: Value) -> Result<Value, &'static str> {
        if self.bytes[self.pos..].starts_with(literal) {
            self.pos += literal.len();
            Ok(value)
        } else {
            Err("invalid JSON literal")
        }
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        let start = self.pos;
        if self.peek() != Some(b'"') {
            return Err("expected JSON string");
        }
        self.pos += 1;
        while let Some(&b) = self.bytes.get(self.pos) {
            match b {
                b'"' => {
                    self.pos += 1;
                    let slice = &self.src[start..self.pos];
                    return serde_json::from_str::<String>(slice)
                        .map_err(|_| "invalid JSON string escape or surrogate");
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err("unterminated JSON string escape");
                    };
                    if esc == b'u' {
                        if self.pos + 5 > self.bytes.len() {
                            return Err("truncated unicode escape");
                        }
                        self.pos += 5;
                    } else {
                        self.pos += 1;
                    }
                }
                0x00..=0x1F => return Err("unescaped control character in JSON string"),
                _ => self.pos += 1,
            }
        }
        Err("unterminated JSON string")
    }

    fn parse_number(&mut self) -> Result<Number, &'static str> {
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
            _ => return Err("invalid JSON number"),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("invalid JSON fractional number");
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
                return Err("invalid JSON exponent");
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let slice = &self.src[start..self.pos];
        let is_float_syntax = slice.contains(['.', 'e', 'E']);
        if is_float_syntax {
            // Use Rust std's exact round-to-nearest-even IEEE-754 parser so
            // RFC 8785 / ECMAScript float canonicalization matches bit-for-bit.
            let parsed: f64 = slice.parse().map_err(|_| "invalid JSON number")?;
            if !parsed.is_finite() {
                return Err("non-finite JSON number");
            }
            return Number::from_f64(parsed).ok_or("non-finite JSON number");
        }
        // Reject integer literals outside RFC 8785's IEEE-754 safe integer range
        // (`-(2^53 - 1)..=2^53 - 1`), matching the Hub command renderer.
        let int_val = slice
            .parse::<i64>()
            .map_err(|_| "integer exceeds RFC 8785 safe integer range")?;
        if int_val.unsigned_abs() > (MAX_SAFE_JCS_INTEGER as u64) {
            return Err("integer exceeds RFC 8785 safe integer range");
        }
        Ok(Number::from(int_val))
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, &'static str> {
        if depth >= MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded");
        }
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err("expected ',' or ']' in JSON array"),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, &'static str> {
        if depth >= MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded");
        }
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = Map::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if map.contains_key(&key) {
                return Err("duplicate JSON object key");
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':' after JSON object key");
            }
            self.pos += 1;
            let value = self.parse_value(depth + 1)?;
            map.insert(key, value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                _ => return Err("expected ',' or '}' in JSON object"),
            }
        }
    }
}

/// RFC 8785 (JCS) canonical JSON serialization.
pub(crate) fn jcs_canonical(value: &Value) -> Result<String, &'static str> {
    let mut out = String::new();
    write_jcs(value, &mut out)?;
    Ok(out)
}

pub(crate) fn jcs_sha256_hex(value: &Value) -> Result<String, &'static str> {
    Ok(evo_core::hash(jcs_canonical(value)?.as_bytes()))
}

fn write_jcs(value: &Value, out: &mut String) -> Result<(), &'static str> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => write_jcs_number(n, out)?,
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            // RFC 8785 sorts object keys by UTF-16 code unit sequence.
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_string(k, out);
                out.push(':');
                write_jcs(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_jcs_number(n: &Number, out: &mut String) -> Result<(), &'static str> {
    if let Some(i) = n.as_i64() {
        use std::fmt::Write as _;
        let _ = write!(out, "{i}");
        return Ok(());
    }
    if let Some(u) = n.as_u64() {
        use std::fmt::Write as _;
        let _ = write!(out, "{u}");
        return Ok(());
    }
    let f = n.as_f64().ok_or("non-finite JSON number")?;
    write_jcs_f64(f, out)
}

/// ECMAScript 7.1.12.1 / RFC 8785 Section 3.2.2.3 shortest round-trip IEEE-754 formatting.
fn write_jcs_f64(f: f64, out: &mut String) -> Result<(), &'static str> {
    if !f.is_finite() {
        return Err("non-finite JSON number");
    }
    if f == 0.0 {
        out.push('0');
        return Ok(());
    }
    let abs = if f < 0.0 {
        out.push('-');
        -f
    } else {
        f
    };
    let sci = format!("{abs:e}");
    let (mantissa, exp_str) = sci
        .split_once('e')
        .ok_or("unexpected float scientific format")?;
    let exp: i32 = exp_str.parse().map_err(|_| "unexpected float exponent")?;
    let digits: String = mantissa.chars().filter(|&c| c != '.').collect();
    let k = digits.len() as i32;
    let n = exp + 1;
    if k <= n && n <= 21 {
        out.push_str(&digits);
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        let split = n as usize;
        out.push_str(&digits[..split]);
        out.push('.');
        out.push_str(&digits[split..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        out.push_str(&digits[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        let e = n - 1;
        if e >= 0 {
            out.push('+');
            use std::fmt::Write as _;
            let _ = write!(out, "{e}");
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "{e}");
        }
    }
    Ok(())
}

fn write_jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct CountingProvider {
        calls: Mutex<Vec<String>>,
        response: Result<String, CredentialError>,
    }

    impl CountingProvider {
        fn ok(token: &str) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                response: Ok(token.to_owned()),
            }
        }

        fn err(err: CredentialError) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                response: Err(err),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl CredentialProvider for CountingProvider {
        fn load(
            &self,
            namespace: &str,
            _allow_keychain: bool,
        ) -> Result<LoadedCredential, CredentialError> {
            self.calls.lock().unwrap().push(namespace.to_owned());
            match &self.response {
                Ok(token) => Ok(LoadedCredential {
                    token: SecretToken::new(token.clone()).unwrap(),
                    source: CredentialSource::Environment,
                }),
                Err(err) => Err(err.clone()),
            }
        }
    }

    #[allow(dead_code)]
    struct RecordedHttpCall {
        method: HttpMethod,
        url: String,
        body: Option<Vec<u8>>,
        token: String,
    }

    struct CountingTransport {
        requests: Mutex<Vec<RecordedHttpCall>>,
        status: u16,
        body: String,
    }

    impl CountingTransport {
        fn ok(body: &str) -> Self {
            Self {
                requests: Mutex::new(Vec::new()),
                status: 200,
                body: body.to_owned(),
            }
        }

        fn count(&self) -> usize {
            self.requests.lock().unwrap().len()
        }
    }

    impl ManageTransport for CountingTransport {
        async fn send(
            &self,
            request: HttpRequest,
            token: &SecretToken,
        ) -> Result<HttpResponse, String> {
            self.requests.lock().unwrap().push(RecordedHttpCall {
                method: request.method,
                url: request.url,
                body: request.body,
                token: token.as_str().to_owned(),
            });
            Ok(HttpResponse {
                status: self.status,
                body: self.body.clone(),
            })
        }
    }

    fn base_args(expect_digest: Option<&str>) -> ManageArgs {
        ManageArgs {
            operation: "findings.ack".to_owned(),
            url: "http://127.0.0.1:7788".to_owned(),
            request_file: Some(PathBuf::from("-")),
            expect_digest: expect_digest.map(str::to_owned),
            namespace: "default".to_owned(),
            job_id: None,
        }
    }

    #[tokio::test]
    async fn digest_mismatch_calls_zero_credentials_and_zero_transport() {
        let provider = CountingProvider::ok("stub-management-secret-0123456789");
        let transport = CountingTransport::ok(r#"{"ok":true}"#);
        let body = br#"{"finding_key":"00000000000000000000000000000000","note":"seen","request_key":"ack-1"}"#;
        let mut stdin = io::Cursor::new(body);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let code = run_with_deps(
            base_args(Some(&"0".repeat(64))),
            &provider,
            &transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;

        assert_eq!(code, EXIT_REQUEST_DIGEST_MISMATCH);
        assert!(stdout.is_empty());
        assert!(String::from_utf8_lossy(&stderr).contains("request_digest_mismatch"));
        assert!(
            provider.calls().is_empty(),
            "credential provider must not be called on digest mismatch"
        );
        assert_eq!(transport.count(), 0, "transport must not be called");
    }

    #[tokio::test]
    async fn digest_match_passes_namespace_to_credential_provider_and_dispatches() {
        let expected = "508372fbc288444309ad560b775beb0e255207d477633163d73c72cc6d26bfed";
        let provider = CountingProvider::ok("stub-management-secret-0123456789");
        let transport = CountingTransport::ok(r#"{"acked":true}"#);
        let body = br#"{"request_key":"ack-1","finding_key":"00000000000000000000000000000000","note":"seen"}"#;
        let mut args = base_args(Some(expected));
        args.namespace = "ns_a".to_owned();
        let mut stdin = io::Cursor::new(body);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let code = run_with_deps(
            args,
            &provider,
            &transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;

        assert_eq!(code, EXIT_OK, "{}", String::from_utf8_lossy(&stderr));
        assert_eq!(provider.calls(), vec!["ns_a"]);
        assert_eq!(transport.count(), 1);
        assert_eq!(String::from_utf8_lossy(&stdout).trim(), r#"{"acked":true}"#);
    }

    #[tokio::test]
    async fn invalid_json_and_invalid_args_never_touch_credentials_or_transport() {
        let provider = CountingProvider::err(CredentialError::Missing);
        let transport = CountingTransport::ok("{}");
        let mut stdin = io::Cursor::new(br#"{"a":1,"a":2}"#);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let code = run_with_deps(
            base_args(Some(&"a".repeat(64))),
            &provider,
            &transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;
        assert_eq!(code, EXIT_ERROR);
        assert!(String::from_utf8_lossy(&stderr).contains("duplicate JSON object key"));
        assert!(provider.calls().is_empty());
        assert_eq!(transport.count(), 0);

        let mut bad_args = base_args(Some("not-hex"));
        bad_args.namespace = "default".to_owned();
        let mut stdin2 = io::Cursor::new(b"{}");
        let mut stderr2 = Vec::new();
        let code2 = run_with_deps(
            bad_args,
            &provider,
            &transport,
            &mut stdin2,
            &mut stdout,
            &mut stderr2,
        )
        .await;
        assert_eq!(code2, EXIT_INVALID_ARGS);
        assert!(provider.calls().is_empty());
        assert_eq!(transport.count(), 0);
    }

    #[test]
    fn jcs_matches_rfc8785_utf16_key_order_and_es6_numbers() {
        // U+1F600 (UTF-16: D83D DE00) sorts BEFORE U+E000 (UTF-16: E000),
        // opposite of UTF-8 byte order.
        let value = parse_strict_json("{\"\\uE000\":1,\"\\uD83D\\uDE00\":2}".as_bytes()).unwrap();
        assert_eq!(
            jcs_canonical(&value).unwrap(),
            "{\"\u{1f600}\":2,\"\u{e000}\":1}"
        );

        // RFC 8785 number normalization vectors.
        for (input, expected) in [
            ("-0.0", "0"),
            ("0.0", "0"),
            ("1.0", "1"),
            ("1e3", "1000"),
            ("1e-6", "0.000001"),
            ("1e-7", "1e-7"),
            ("1e20", "100000000000000000000"),
            ("1e21", "1e+21"),
            ("333333333.33333329", "333333333.3333333"),
            ("9007199254740991", "9007199254740991"),
        ] {
            let v = parse_strict_json(input.as_bytes()).unwrap();
            assert_eq!(jcs_canonical(&v).unwrap(), expected, "input={input}");
        }
    }

    #[test]
    fn secret_token_redacts_debug_and_scrubs_bytes() {
        let token = SecretToken::new("very-secret-management-token-012345".to_owned()).unwrap();
        assert_eq!(format!("{token:?}"), "SecretToken([REDACTED])");
        let mut buf = b"very-secret-management-token-012345".to_vec();
        scrub_bytes(&mut buf);
        assert!(buf.is_empty());
    }

    struct StubKeychain {
        reads: Mutex<Vec<String>>,
        outcome: KeychainOutcome,
    }

    impl StubKeychain {
        fn new(outcome: KeychainOutcome) -> Self {
            Self {
                reads: Mutex::new(Vec::new()),
                outcome,
            }
        }

        fn reads(&self) -> Vec<String> {
            self.reads.lock().unwrap().clone()
        }
    }

    impl KeychainBackend for StubKeychain {
        fn read_entry(&self, entry: &str) -> KeychainOutcome {
            self.reads.lock().unwrap().push(entry.to_owned());
            self.outcome.clone()
        }
    }

    struct StubEnv {
        reads: Mutex<usize>,
        value: Result<Option<String>, &'static str>,
    }

    impl StubEnv {
        fn some(token: &str) -> Self {
            Self {
                reads: Mutex::new(0),
                value: Ok(Some(token.to_owned())),
            }
        }

        fn none() -> Self {
            Self {
                reads: Mutex::new(0),
                value: Ok(None),
            }
        }

        fn reads(&self) -> usize {
            *self.reads.lock().unwrap()
        }
    }

    impl EnvTokenBackend for StubEnv {
        fn read_management_token(&self) -> Result<Option<String>, &'static str> {
            *self.reads.lock().unwrap() += 1;
            self.value.clone()
        }
    }

    const ACK_BODY: &[u8] = br#"{"finding_key":"00000000000000000000000000000000","note":"seen","request_key":"ack-1"}"#;
    const ACK_DIGEST: &str = "508372fbc288444309ad560b775beb0e255207d477633163d73c72cc6d26bfed";
    const KEYCHAIN_TOKEN: &str = "keychain-admin-secret-token-0123456789";
    const ENV_TOKEN: &str = "env-fallback-admin-secret-token-012345";

    #[tokio::test]
    async fn keychain_stub_not_called_on_digest_mismatch() {
        let provider = KeychainWithEnvProvider::new(
            StubKeychain::new(KeychainOutcome::Found(KEYCHAIN_TOKEN.to_owned())),
            StubEnv::some(ENV_TOKEN),
        );
        let transport = CountingTransport::ok(r#"{"ok":true}"#);
        let mut stdin = io::Cursor::new(ACK_BODY);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let code = run_with_deps(
            base_args(Some(&"f".repeat(64))),
            &provider,
            &transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;

        assert_eq!(code, EXIT_REQUEST_DIGEST_MISMATCH);
        assert!(String::from_utf8_lossy(&stderr).contains("request_digest_mismatch"));
        assert!(provider.keychain.reads().is_empty());
        assert_eq!(provider.env.reads(), 0);
        assert_eq!(transport.count(), 0);
    }

    #[tokio::test]
    async fn keychain_entry_found_uses_namespaced_entry_without_reading_env() {
        for (ns, expected_entry) in [
            ("default", "rsia-admin:default"),
            ("ns_a", "rsia-admin:ns_a"),
        ] {
            let provider = KeychainWithEnvProvider::new(
                StubKeychain::new(KeychainOutcome::Found(KEYCHAIN_TOKEN.to_owned())),
                StubEnv::some(ENV_TOKEN),
            );
            let transport = CountingTransport::ok(r#"{"acked":true}"#);
            let mut args = base_args(Some(ACK_DIGEST));
            args.namespace = ns.to_owned();
            let mut stdin = io::Cursor::new(ACK_BODY);
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();

            let code = run_with_deps(
                args,
                &provider,
                &transport,
                &mut stdin,
                &mut stdout,
                &mut stderr,
            )
            .await;

            let err_text = String::from_utf8_lossy(&stderr);
            let out_text = String::from_utf8_lossy(&stdout);
            assert_eq!(code, EXIT_OK, "ns={ns} stderr={err_text}");
            assert_eq!(provider.keychain.reads(), vec![expected_entry]);
            assert_eq!(
                provider.env.reads(),
                0,
                "must not read env when keychain hit"
            );
            assert!(!err_text.contains("credential_source=env"));
            assert!(!err_text.contains(KEYCHAIN_TOKEN));
            assert!(!out_text.contains(KEYCHAIN_TOKEN));
            let sent = transport.requests.lock().unwrap();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].token, KEYCHAIN_TOKEN);
        }
    }

    #[tokio::test]
    async fn keychain_not_found_and_backend_unavailable_fallback_to_env_with_marker() {
        for outcome in [
            KeychainOutcome::NotFound,
            KeychainOutcome::BackendUnavailable,
        ] {
            let provider = KeychainWithEnvProvider::new(
                StubKeychain::new(outcome.clone()),
                StubEnv::some(ENV_TOKEN),
            );
            let transport = CountingTransport::ok(r#"{"acked":true}"#);
            let mut args = base_args(Some(ACK_DIGEST));
            args.namespace = "ns_a".to_owned();
            let mut stdin = io::Cursor::new(ACK_BODY);
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();

            let code = run_with_deps(
                args,
                &provider,
                &transport,
                &mut stdin,
                &mut stdout,
                &mut stderr,
            )
            .await;

            let err_text = String::from_utf8_lossy(&stderr);
            assert_eq!(code, EXIT_OK, "outcome={outcome:?} stderr={err_text}");
            assert_eq!(provider.keychain.reads(), vec!["rsia-admin:ns_a"]);
            assert_eq!(provider.env.reads(), 1);
            assert!(
                err_text.contains("credential_source=env"),
                "missing credential_source=env: {err_text}"
            );
            assert!(!err_text.contains(ENV_TOKEN));
            let sent = transport.requests.lock().unwrap();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].token, ENV_TOKEN);
        }
    }

    #[tokio::test]
    async fn keychain_access_denied_exits_6_without_reading_env_or_transport() {
        let provider = KeychainWithEnvProvider::new(
            StubKeychain::new(KeychainOutcome::AccessDenied),
            StubEnv::some(ENV_TOKEN),
        );
        let transport = CountingTransport::ok(r#"{"acked":true}"#);
        let mut args = base_args(Some(ACK_DIGEST));
        args.namespace = "ns_a".to_owned();
        let mut stdin = io::Cursor::new(ACK_BODY);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let code = run_with_deps(
            args,
            &provider,
            &transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;

        let err_text = String::from_utf8_lossy(&stderr);
        assert_eq!(code, EXIT_CREDENTIAL_ACCESS_DENIED, "stderr={err_text}");
        assert!(stdout.is_empty());
        assert!(
            err_text.contains("credential_access_denied"),
            "missing credential_access_denied: {err_text}"
        );
        assert!(!err_text.contains("credential_source=env"));
        assert!(!err_text.contains(ENV_TOKEN));
        assert_eq!(provider.keychain.reads(), vec!["rsia-admin:ns_a"]);
        assert_eq!(
            provider.env.reads(),
            0,
            "must not fall back to env when user denied keychain access"
        );
        assert_eq!(transport.count(), 0);
    }

    #[tokio::test]
    async fn keychain_invalid_value_refuses_without_env_fallback_or_leak() {
        let bad_secret = "short";
        let provider = KeychainWithEnvProvider::new(
            StubKeychain::new(KeychainOutcome::Found(bad_secret.to_owned())),
            StubEnv::some(ENV_TOKEN),
        );
        let transport = CountingTransport::ok(r#"{"acked":true}"#);
        let mut stdin = io::Cursor::new(ACK_BODY);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let code = run_with_deps(
            base_args(Some(ACK_DIGEST)),
            &provider,
            &transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;

        let err_text = String::from_utf8_lossy(&stderr);
        assert_eq!(code, EXIT_ERROR);
        assert!(!err_text.contains(bad_secret));
        assert!(!err_text.contains("credential_source=env"));
        assert_eq!(provider.env.reads(), 0);
        assert_eq!(transport.count(), 0);
    }

    #[tokio::test]
    async fn keychain_missing_and_env_missing_refuses_without_env_source_marker() {
        let provider = KeychainWithEnvProvider::new(
            StubKeychain::new(KeychainOutcome::NotFound),
            StubEnv::none(),
        );
        let transport = CountingTransport::ok(r#"{"acked":true}"#);
        let mut stdin = io::Cursor::new(ACK_BODY);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let code = run_with_deps(
            base_args(Some(ACK_DIGEST)),
            &provider,
            &transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;

        let err_text = String::from_utf8_lossy(&stderr);
        assert_eq!(code, EXIT_ERROR);
        assert!(err_text.contains("RSIA_MANAGEMENT_TOKEN is required"));
        assert!(!err_text.contains("credential_source=env"));
        assert_eq!(provider.keychain.reads(), vec!["rsia-admin:default"]);
        assert_eq!(provider.env.reads(), 1);
        assert_eq!(transport.count(), 0);
    }

    #[tokio::test]
    async fn job_status_and_cancel_follow_keychain_order_and_exit_6_on_denial() {
        for op in ["job.status", "job.cancel"] {
            let mut args = ManageArgs {
                operation: op.to_owned(),
                url: "http://127.0.0.1:7788".to_owned(),
                request_file: None,
                expect_digest: None,
                namespace: "ns_a".to_owned(),
                job_id: Some("job-1".to_owned()),
            };
            let provider = KeychainWithEnvProvider::new(
                StubKeychain::new(KeychainOutcome::AccessDenied),
                StubEnv::some(ENV_TOKEN),
            );
            let transport = CountingTransport::ok(r#"{"state":"queued"}"#);
            let mut stdin = io::Cursor::new(b"");
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let code = run_with_deps(
                args.clone(),
                &provider,
                &transport,
                &mut stdin,
                &mut stdout,
                &mut stderr,
            )
            .await;
            assert_eq!(code, EXIT_CREDENTIAL_ACCESS_DENIED, "op={op}");
            assert_eq!(provider.keychain.reads(), vec!["rsia-admin:ns_a"]);
            assert_eq!(provider.env.reads(), 0);
            assert_eq!(transport.count(), 0);

            args.namespace = "default".to_owned();
            let fallback_provider = KeychainWithEnvProvider::new(
                StubKeychain::new(KeychainOutcome::NotFound),
                StubEnv::some(ENV_TOKEN),
            );
            let transport2 = CountingTransport::ok(r#"{"state":"queued"}"#);
            let mut stdout2 = Vec::new();
            let mut stderr2 = Vec::new();
            let code2 = run_with_deps(
                args,
                &fallback_provider,
                &transport2,
                &mut stdin,
                &mut stdout2,
                &mut stderr2,
            )
            .await;
            assert_eq!(code2, EXIT_OK, "op={op}");
            assert_eq!(
                fallback_provider.keychain.reads(),
                vec!["rsia-admin:default"]
            );
            assert!(String::from_utf8_lossy(&stderr2).contains("credential_source=env"));
            assert_eq!(transport2.count(), 1);
        }
    }

    #[tokio::test]
    async fn unknown_operation_env_fallback_preserves_first_line_refusal_json() {
        let provider = KeychainWithEnvProvider::new(
            StubKeychain::new(KeychainOutcome::BackendUnavailable),
            StubEnv::some(ENV_TOKEN),
        );
        let transport = CountingTransport::ok("{}");
        let args = ManageArgs {
            operation: "unknown.management".to_owned(),
            url: "http://127.0.0.1:7788".to_owned(),
            request_file: None,
            expect_digest: None,
            namespace: "default".to_owned(),
            job_id: None,
        };
        let mut stdin = io::Cursor::new(b"");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_with_deps(
            args.clone(),
            &provider,
            &transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;
        assert_eq!(code, EXIT_ERROR);
        let err_text = String::from_utf8_lossy(&stderr);
        let first_line: Value = serde_json::from_str(err_text.lines().next().unwrap()).unwrap();
        assert_eq!(first_line["reason"], "unknown_management_operation");
        assert!(
            err_text.contains("credential_source=env"),
            "env fallback refusal must also emit credential_source=env: {err_text}"
        );
        assert!(!err_text.contains(ENV_TOKEN));
        assert_eq!(transport.count(), 0);

        // When token came from OS keychain, unknown-op refusal does NOT emit credential_source=env.
        let kc_provider = KeychainWithEnvProvider::new(
            StubKeychain::new(KeychainOutcome::Found(KEYCHAIN_TOKEN.to_owned())),
            StubEnv::some(ENV_TOKEN),
        );
        let mut stderr_kc = Vec::new();
        let code_kc = run_with_deps(
            args,
            &kc_provider,
            &transport,
            &mut stdin,
            &mut stdout,
            &mut stderr_kc,
        )
        .await;
        assert_eq!(code_kc, EXIT_ERROR);
        let err_kc = String::from_utf8_lossy(&stderr_kc);
        let first_kc: Value = serde_json::from_str(err_kc.lines().next().unwrap()).unwrap();
        assert_eq!(first_kc["reason"], "unknown_management_operation");
        assert!(!err_kc.contains("credential_source=env"));
        assert!(!err_kc.contains(KEYCHAIN_TOKEN));
    }

    #[test]
    fn macos_security_output_classifier_covers_all_outcomes() {
        assert_eq!(
            classify_macos_security_output(
                Some(0),
                format!("{KEYCHAIN_TOKEN}\n").into_bytes(),
                b""
            ),
            KeychainOutcome::Found(KEYCHAIN_TOKEN.to_owned())
        );
        assert_eq!(
            classify_macos_security_output(
                Some(0),
                format!("{KEYCHAIN_TOKEN}\r\n").into_bytes(),
                b""
            ),
            KeychainOutcome::Found(KEYCHAIN_TOKEN.to_owned())
        );
        assert_eq!(
            classify_macos_security_output(Some(0), vec![0xFF, 0xFE], b""),
            KeychainOutcome::InvalidValue
        );
        assert_eq!(
            classify_macos_security_output(
                Some(44),
                Vec::new(),
                b"security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\n"
            ),
            KeychainOutcome::NotFound
        );
        assert_eq!(
            classify_macos_security_output(Some(50), Vec::new(), b"No such keychain"),
            KeychainOutcome::BackendUnavailable
        );
        for code in [128, 36, 51] {
            assert_eq!(
                classify_macos_security_output(Some(code), Vec::new(), b"User canceled"),
                KeychainOutcome::AccessDenied,
                "code={code}"
            );
        }
        assert_eq!(
            classify_macos_security_output(
                Some(1),
                Vec::new(),
                b"User interaction is not allowed."
            ),
            KeychainOutcome::AccessDenied
        );
    }

    #[test]
    fn linux_secret_tool_output_classifier_covers_all_outcomes() {
        assert_eq!(
            classify_linux_secret_tool_lookup(
                Some(0),
                format!("{KEYCHAIN_TOKEN}\n").into_bytes(),
                b""
            ),
            LinuxLookupClassification::Resolved(KeychainOutcome::Found(KEYCHAIN_TOKEN.to_owned()))
        );
        assert_eq!(
            classify_linux_secret_tool_lookup(Some(0), Vec::new(), b""),
            LinuxLookupClassification::Resolved(KeychainOutcome::NotFound)
        );
        assert_eq!(
            classify_linux_secret_tool_lookup(Some(1), Vec::new(), b""),
            LinuxLookupClassification::NeedsSearchDisambiguation
        );
        assert_eq!(
            classify_linux_secret_tool_lookup(
                Some(1),
                Vec::new(),
                b"secret-tool: Cannot autolaunch D-Bus without X11 $DISPLAY\n"
            ),
            LinuxLookupClassification::Resolved(KeychainOutcome::BackendUnavailable)
        );
        assert_eq!(
            classify_linux_secret_tool_lookup(
                Some(1),
                Vec::new(),
                b"secret-tool: Could not connect: No such file or directory\n"
            ),
            LinuxLookupClassification::Resolved(KeychainOutcome::BackendUnavailable)
        );
        assert_eq!(
            classify_linux_secret_tool_search_output(
                Some(0),
                b"",
                b"attribute.service = rsia-admin:dbus\n"
            ),
            KeychainOutcome::AccessDenied
        );
        assert_eq!(
            classify_linux_secret_tool_lookup(
                Some(1),
                Vec::new(),
                b"secret-tool: Prompt was dismissed by user\n"
            ),
            LinuxLookupClassification::Resolved(KeychainOutcome::AccessDenied)
        );
        assert_eq!(
            classify_linux_secret_tool_lookup(
                Some(1),
                Vec::new(),
                b"secret-tool: Collection is locked / permission denied\n"
            ),
            LinuxLookupClassification::Resolved(KeychainOutcome::AccessDenied)
        );
        assert_eq!(
            classify_linux_secret_tool_search_output(
                Some(0),
                b"[/org/freedesktop/secrets/collection/login/1]\nsecret = hidden\n",
                b""
            ),
            KeychainOutcome::AccessDenied
        );
        assert_eq!(
            classify_linux_secret_tool_search_output(Some(0), b"", b""),
            KeychainOutcome::NotFound
        );
        assert_eq!(
            classify_linux_secret_tool_search_output(Some(1), b"", b""),
            KeychainOutcome::NotFound
        );
        assert_eq!(
            classify_linux_secret_tool_search_output(
                Some(1),
                b"",
                b"secret-tool: Failed to connect to D-Bus\n"
            ),
            KeychainOutcome::BackendUnavailable
        );
        assert_eq!(
            classify_linux_secret_tool_search_output(Some(2), b"", b"unexpected error\n"),
            KeychainOutcome::AccessDenied
        );
    }

    #[tokio::test]
    async fn request_file_is_read_once_and_never_reread_before_send() {
        struct MutatingProvider {
            path: PathBuf,
            delete_instead: bool,
        }

        impl CredentialProvider for MutatingProvider {
            fn load(
                &self,
                _namespace: &str,
                _allow_keychain: bool,
            ) -> Result<LoadedCredential, CredentialError> {
                if self.delete_instead {
                    std::fs::remove_file(&self.path).unwrap();
                } else {
                    std::fs::write(&self.path, br#"{"tampered":true}"#).unwrap();
                }
                Ok(LoadedCredential {
                    token: SecretToken::new(ENV_TOKEN.to_owned()).unwrap(),
                    source: CredentialSource::Environment,
                })
            }
        }

        for delete_instead in [false, true] {
            let dir = std::env::temp_dir().join(format!(
                "rsia-manage-toctou-{}-{}-{delete_instead}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir(&dir).unwrap();
            let req_path = dir.join("ack.json");
            std::fs::write(&req_path, ACK_BODY).unwrap();

            let provider = MutatingProvider {
                path: req_path.clone(),
                delete_instead,
            };
            let transport = CountingTransport::ok(r#"{"acked":true}"#);
            let mut args = base_args(Some(ACK_DIGEST));
            args.request_file = Some(req_path.clone());
            let mut stdin = io::Cursor::new(b"");
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();

            let code = run_with_deps(
                args,
                &provider,
                &transport,
                &mut stdin,
                &mut stdout,
                &mut stderr,
            )
            .await;

            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(
                code,
                EXIT_OK,
                "delete={delete_instead} stderr={}",
                String::from_utf8_lossy(&stderr)
            );
            let sent = transport.requests.lock().unwrap();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].body.as_deref(), Some(ACK_BODY));
        }
    }

    #[tokio::test]
    async fn job_status_and_cancel_missing_job_id_exit_2_before_credentials() {
        for op in ["job.status", "job.cancel"] {
            for job_id in [None, Some(String::new())] {
                let provider = KeychainWithEnvProvider::new(
                    StubKeychain::new(KeychainOutcome::AccessDenied),
                    StubEnv::none(),
                );
                let transport = CountingTransport::ok("{}");
                let args = ManageArgs {
                    operation: op.to_owned(),
                    url: "http://127.0.0.1:7788".to_owned(),
                    request_file: None,
                    expect_digest: None,
                    namespace: "ns_a".to_owned(),
                    job_id: job_id.clone(),
                };
                let mut stdin = io::Cursor::new(b"");
                let mut stdout = Vec::new();
                let mut stderr = Vec::new();

                let code = run_with_deps(
                    args,
                    &provider,
                    &transport,
                    &mut stdin,
                    &mut stdout,
                    &mut stderr,
                )
                .await;

                assert_eq!(code, EXIT_INVALID_ARGS, "op={op} job_id={job_id:?}");
                assert!(provider.keychain.reads().is_empty());
                assert_eq!(provider.env.reads(), 0);
                assert_eq!(transport.count(), 0);
            }
        }
    }

    #[test]
    fn keychain_constants_use_absolute_paths_and_120s_timeout() {
        assert!(Path::new(MACOS_SECURITY_BIN).is_absolute());
        assert_eq!(MACOS_SECURITY_BIN, "/usr/bin/security");
        assert!(Path::new(LINUX_SECRET_TOOL_BIN).is_absolute());
        assert_eq!(LINUX_SECRET_TOOL_BIN, "/usr/bin/secret-tool");
        assert_eq!(KEYCHAIN_COMMAND_TIMEOUT, Duration::from_secs(120));
        for list in [MACOS_KEYCHAIN_ALLOWED_ENV, LINUX_KEYCHAIN_ALLOWED_ENV] {
            for &key in list {
                assert!(
                    !key.starts_with("RSIA_"),
                    "allowlist must never contain RSIA_* variable: {key}"
                );
                assert_ne!(key, "PATH", "allowlist must never forward PATH");
            }
        }
    }

    #[tokio::test]
    async fn stdout_write_and_flush_failures_exit_nonzero_with_http_status_and_no_token() {
        struct FailingWriter {
            fail_on_write: bool,
            fail_on_flush: bool,
        }

        impl Write for FailingWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.fail_on_write {
                    Err(io::Error::new(
                        io::ErrorKind::StorageFull,
                        "simulated /dev/full write error",
                    ))
                } else {
                    Ok(buf.len())
                }
            }

            fn flush(&mut self) -> io::Result<()> {
                if self.fail_on_flush {
                    Err(io::Error::new(
                        io::ErrorKind::StorageFull,
                        "simulated /dev/full flush error",
                    ))
                } else {
                    Ok(())
                }
            }
        }

        for (fail_on_write, fail_on_flush, status) in [
            (true, false, 200u16),
            (false, true, 200u16),
            (true, false, 500u16),
        ] {
            let provider = KeychainWithEnvProvider::new(
                StubKeychain::new(KeychainOutcome::Found(KEYCHAIN_TOKEN.to_owned())),
                StubEnv::none(),
            );
            let transport = CountingTransport {
                requests: Mutex::new(Vec::new()),
                status,
                body: r#"{"status":"accepted"}"#.to_owned(),
            };
            let mut stdin = io::Cursor::new(ACK_BODY);
            let mut stdout = FailingWriter {
                fail_on_write,
                fail_on_flush,
            };
            let mut stderr = Vec::new();

            let code = run_with_deps(
                base_args(Some(ACK_DIGEST)),
                &provider,
                &transport,
                &mut stdin,
                &mut stdout,
                &mut stderr,
            )
            .await;

            let err_text = String::from_utf8_lossy(&stderr);
            assert_eq!(
                code, EXIT_ERROR,
                "write={fail_on_write} flush={fail_on_flush} status={status} stderr={err_text}"
            );
            assert!(
                err_text.contains(&format!("received HTTP {status} response"))
                    && err_text.contains("failed to write response to stdout"),
                "missing stdout-write failure notice: {err_text}"
            );
            assert!(!err_text.contains(KEYCHAIN_TOKEN));
            assert_eq!(transport.count(), 1);
        }
    }

    #[tokio::test]
    async fn keychain_refuses_non_loopback_http_before_reading_keychain_while_env_remains() {
        // 1. Non-loopback http:// without RSIA_MANAGEMENT_TOKEN: exit 2 BEFORE reading keychain.
        for bad_url in [
            "http://example.com:7788",
            "http://192.0.2.10:7788",
            "http://0.0.0.0:7788",
            "http://localhost.example.com:7788",
            "http://[2001:db8::1]:7788",
        ] {
            let provider = KeychainWithEnvProvider::new(
                StubKeychain::new(KeychainOutcome::Found(KEYCHAIN_TOKEN.to_owned())),
                StubEnv::none(),
            );
            let transport = CountingTransport::ok(r#"{"acked":true}"#);
            let mut args = base_args(Some(ACK_DIGEST));
            args.url = bad_url.to_owned();
            let mut stdin = io::Cursor::new(ACK_BODY);
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();

            let code = run_with_deps(
                args,
                &provider,
                &transport,
                &mut stdin,
                &mut stdout,
                &mut stderr,
            )
            .await;

            let err_text = String::from_utf8_lossy(&stderr);
            assert_eq!(code, EXIT_INVALID_ARGS, "url={bad_url} stderr={err_text}");
            assert!(
                provider.keychain.reads().is_empty(),
                "must refuse before reading keychain for {bad_url}"
            );
            assert!(
                err_text.contains("https://") && err_text.contains("loopback"),
                "url={bad_url} stderr={err_text}"
            );
            assert!(!err_text.contains(KEYCHAIN_TOKEN));
            assert_eq!(transport.count(), 0);
        }

        // 2. Non-loopback http:// WITH RSIA_MANAGEMENT_TOKEN: legacy env usage still works
        //    and STILL never reads the OS keychain.
        let env_provider = KeychainWithEnvProvider::new(
            StubKeychain::new(KeychainOutcome::Found(KEYCHAIN_TOKEN.to_owned())),
            StubEnv::some(ENV_TOKEN),
        );
        let env_transport = CountingTransport::ok(r#"{"acked":true}"#);
        let mut env_args = base_args(Some(ACK_DIGEST));
        env_args.url = "http://192.0.2.10:7788".to_owned();
        let mut stdin = io::Cursor::new(ACK_BODY);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_with_deps(
            env_args,
            &env_provider,
            &env_transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;
        assert_eq!(code, EXIT_OK, "stderr={}", String::from_utf8_lossy(&stderr));
        assert!(
            env_provider.keychain.reads().is_empty(),
            "keychain must never be read for non-loopback http://"
        );
        assert_eq!(env_provider.env.reads(), 1);
        assert!(String::from_utf8_lossy(&stderr).contains("credential_source=env"));
        assert_eq!(env_transport.requests.lock().unwrap()[0].token, ENV_TOKEN);

        // 3. https:// and loopback http:// (127.0.0.1, localhost, [::1]) read OS keychain normally.
        for ok_url in [
            "https://example.com:7788",
            "http://127.0.0.1:7788",
            "http://127.0.0.2:7788",
            "http://localhost:7788",
            "http://[::1]:7788",
        ] {
            let provider = KeychainWithEnvProvider::new(
                StubKeychain::new(KeychainOutcome::Found(KEYCHAIN_TOKEN.to_owned())),
                StubEnv::none(),
            );
            let transport = CountingTransport::ok(r#"{"acked":true}"#);
            let mut args = base_args(Some(ACK_DIGEST));
            args.url = ok_url.to_owned();
            let mut stdin = io::Cursor::new(ACK_BODY);
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let code = run_with_deps(
                args,
                &provider,
                &transport,
                &mut stdin,
                &mut stdout,
                &mut stderr,
            )
            .await;
            assert_eq!(
                code,
                EXIT_OK,
                "url={ok_url} stderr={}",
                String::from_utf8_lossy(&stderr)
            );
            assert_eq!(provider.keychain.reads(), vec!["rsia-admin:default"]);
            assert_eq!(transport.requests.lock().unwrap()[0].token, KEYCHAIN_TOKEN);
        }
    }

    #[tokio::test]
    async fn stdin_exceeding_max_request_bytes_is_rejected_before_credentials() {
        const EXPECTED_MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
        let exact = vec![b' '; EXPECTED_MAX_REQUEST_BYTES];
        let mut cursor_ok = io::Cursor::new(exact);
        assert_eq!(
            read_request_bytes(Path::new("-"), &mut cursor_ok)
                .unwrap()
                .len(),
            EXPECTED_MAX_REQUEST_BYTES
        );

        let oversized = vec![b'a'; EXPECTED_MAX_REQUEST_BYTES + 1];
        let provider = KeychainWithEnvProvider::new(
            StubKeychain::new(KeychainOutcome::Found(KEYCHAIN_TOKEN.to_owned())),
            StubEnv::some(ENV_TOKEN),
        );
        let transport = CountingTransport::ok("{}");
        let mut stdin = io::Cursor::new(oversized);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_with_deps(
            base_args(Some(ACK_DIGEST)),
            &provider,
            &transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;
        assert_eq!(code, EXIT_ERROR);
        assert!(String::from_utf8_lossy(&stderr).contains("exceeds maximum size"));
        assert!(provider.keychain.reads().is_empty());
        assert_eq!(provider.env.reads(), 0);
        assert_eq!(transport.count(), 0);
    }

    #[test]
    fn json_array_and_object_depth_limit_accepts_max_and_rejects_excess() {
        const EXPECTED_MAX_JSON_DEPTH: usize = 128;
        let max_arr = format!(
            "{}{}",
            "[".repeat(EXPECTED_MAX_JSON_DEPTH),
            "]".repeat(EXPECTED_MAX_JSON_DEPTH)
        );
        assert!(parse_strict_json(max_arr.as_bytes()).is_ok());

        let deep_arr = format!(
            "{}{}",
            "[".repeat(EXPECTED_MAX_JSON_DEPTH + 1),
            "]".repeat(EXPECTED_MAX_JSON_DEPTH + 1)
        );
        assert_eq!(
            parse_strict_json(deep_arr.as_bytes()),
            Err("JSON nesting depth exceeded")
        );

        let mut max_obj = String::new();
        for _ in 0..EXPECTED_MAX_JSON_DEPTH - 1 {
            max_obj.push_str("{\"a\":");
        }
        max_obj.push_str("{}");
        max_obj.push_str(&"}".repeat(EXPECTED_MAX_JSON_DEPTH - 1));
        assert!(parse_strict_json(max_obj.as_bytes()).is_ok());

        let deep_obj = format!("{{\"outer\":{max_obj}}}");
        assert_eq!(
            parse_strict_json(deep_obj.as_bytes()),
            Err("JSON nesting depth exceeded")
        );
    }

    #[test]
    fn parse_strict_json_rejects_utf8_bom_and_control_characters_explicitly() {
        assert_eq!(
            parse_strict_json(b"\xEF\xBB\xBF{\"a\":1}"),
            Err("UTF-8 BOM is not allowed")
        );
        assert_eq!(
            parse_strict_json(b"{\"a\":\"bad\x01\"}"),
            Err("unescaped control character in JSON string")
        );
        assert_eq!(
            parse_strict_json(b"{\"a\":\"line1\nline2\"}"),
            Err("unescaped control character in JSON string")
        );
        for bad_tok in [
            "valid-length-tok\x001234",
            "valid-length-tok\n1234",
            "valid-length-tok\r1234",
            "valid-length-tok\x1f1234",
            "valid-length-tok\x7f1234",
        ] {
            assert!(
                SecretToken::new(bad_tok.to_owned()).is_err(),
                "must reject control char in SecretToken"
            );
        }
    }

    #[test]
    fn jcs_rejects_integers_outside_rfc8785_safe_range() {
        for safe in ["9007199254740991", "-9007199254740991", "0", "42"] {
            let v = parse_strict_json(safe.as_bytes()).unwrap();
            assert_eq!(jcs_canonical(&v).unwrap(), safe);
        }
        for unsafe_int in [
            "9007199254740992",
            "-9007199254740992",
            "9007199254740993",
            "9223372036854775807",
            "-9223372036854775808",
            "18446744073709551615",
            "999999999999999999999999999999",
        ] {
            assert_eq!(
                parse_strict_json(unsafe_int.as_bytes()),
                Err("integer exceeds RFC 8785 safe integer range"),
                "unsafe_int={unsafe_int}"
            );
        }
    }

    #[test]
    fn validate_args_rejects_url_credentials() {
        for url in [
            "http://user:pass@127.0.0.1:7788",
            "http://user@127.0.0.1:7788",
            "http://:pass@127.0.0.1:7788",
            "https://user:pass@example.com:7788",
        ] {
            let mut args = base_args(None);
            args.url = url.to_owned();
            assert_eq!(validate_args(&args), Err("invalid --url"), "url={url}");
        }
    }

    #[test]
    fn bounded_pipe_reader_caps_output_at_limit_and_drains_without_deadlock() {
        const EXPECTED_MAX_KEYCHAIN_OUTPUT_BYTES: usize = 1024 * 1024;
        let oversized = vec![b'x'; EXPECTED_MAX_KEYCHAIN_OUTPUT_BYTES + 128 * 1024];
        let rx = spawn_bounded_pipe_reader(io::Cursor::new(oversized));
        let received = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("reader thread must finish cleanly");
        assert_eq!(received.0.len(), EXPECTED_MAX_KEYCHAIN_OUTPUT_BYTES);
    }

    #[test]
    fn has_linux_dbus_session_checks_env_and_xdg_runtime_bus() {
        let dir = std::env::temp_dir().join(format!(
            "rsia-xdg-bus-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let dir_os = dir.as_os_str();

        // Neither DBUS_SESSION_BUS_ADDRESS nor $XDG_RUNTIME_DIR/bus -> false.
        assert!(!has_linux_dbus_session(None, None));
        assert!(!has_linux_dbus_session(
            Some(std::ffi::OsStr::new("")),
            Some(dir_os)
        ));

        // Non-empty DBUS_SESSION_BUS_ADDRESS -> true.
        assert!(has_linux_dbus_session(
            Some(std::ffi::OsStr::new("unix:path=/tmp/fake")),
            None
        ));

        // DBUS_SESSION_BUS_ADDRESS unset, but $XDG_RUNTIME_DIR/bus exists -> true.
        std::fs::write(dir.join("bus"), b"").unwrap();
        assert!(has_linux_dbus_session(None, Some(dir_os)));
        assert!(has_linux_dbus_session(
            Some(std::ffi::OsStr::new("")),
            Some(dir_os)
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn request_file_exceeding_max_request_bytes_is_rejected_before_credentials() {
        const EXPECTED_MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
        let dir = std::env::temp_dir().join(format!(
            "rsia-manage-reqfile-size-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();

        // Build valid JSON matching ACK_DIGEST padded with ASCII spaces so removing
        // the file size limit would parse and succeed instead of failing JSON parse.
        let mut exact_bytes = ACK_BODY.to_vec();
        exact_bytes.resize(EXPECTED_MAX_REQUEST_BYTES, b' ');
        let exact_path = dir.join("exact.json");
        std::fs::write(&exact_path, &exact_bytes).unwrap();

        let mut oversized_bytes = ACK_BODY.to_vec();
        oversized_bytes.resize(EXPECTED_MAX_REQUEST_BYTES + 1, b' ');
        let oversized_path = dir.join("oversized.json");
        std::fs::write(&oversized_path, &oversized_bytes).unwrap();

        // 1. Exact 4 MiB request file is accepted end-to-end.
        let provider_ok = KeychainWithEnvProvider::new(
            StubKeychain::new(KeychainOutcome::Found(KEYCHAIN_TOKEN.to_owned())),
            StubEnv::none(),
        );
        let transport_ok = CountingTransport::ok(r#"{"acked":true}"#);
        let mut args_ok = base_args(Some(ACK_DIGEST));
        args_ok.request_file = Some(exact_path);
        let mut empty_stdin = io::Cursor::new(b"");
        let mut stdout_ok = Vec::new();
        let mut stderr_ok = Vec::new();
        let code_ok = run_with_deps(
            args_ok,
            &provider_ok,
            &transport_ok,
            &mut empty_stdin,
            &mut stdout_ok,
            &mut stderr_ok,
        )
        .await;
        assert_eq!(
            code_ok,
            EXIT_OK,
            "exact 4 MiB file must succeed: stderr={}",
            String::from_utf8_lossy(&stderr_ok)
        );
        assert_eq!(transport_ok.count(), 1);

        // 2. 4 MiB + 1 byte valid-JSON request file is rejected before credentials/transport.
        let provider_bad = KeychainWithEnvProvider::new(
            StubKeychain::new(KeychainOutcome::Found(KEYCHAIN_TOKEN.to_owned())),
            StubEnv::some(ENV_TOKEN),
        );
        let transport_bad = CountingTransport::ok(r#"{"acked":true}"#);
        let mut args_bad = base_args(Some(ACK_DIGEST));
        args_bad.request_file = Some(oversized_path);
        let mut empty_stdin2 = io::Cursor::new(b"");
        let mut stdout_bad = Vec::new();
        let mut stderr_bad = Vec::new();
        let code_bad = run_with_deps(
            args_bad,
            &provider_bad,
            &transport_bad,
            &mut empty_stdin2,
            &mut stdout_bad,
            &mut stderr_bad,
        )
        .await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(code_bad, EXIT_ERROR);
        assert!(String::from_utf8_lossy(&stderr_bad).contains("exceeds maximum size"));
        assert!(provider_bad.keychain.reads().is_empty());
        assert_eq!(provider_bad.env.reads(), 0);
        assert_eq!(transport_bad.count(), 0);
    }

    #[test]
    fn production_path_wires_os_keychain_backend() {
        // Concrete return type and fixed OS helper paths enforce that
        // production_credential_provider wires OsKeychainBackend without
        // ever invoking the live host macOS/Linux keychain during `cargo test`.
        let provider: KeychainWithEnvProvider<OsKeychainBackend, ProcessEnvBackend> =
            production_credential_provider();
        assert_eq!(
            provider.keychain.macos_program,
            Path::new("/usr/bin/security")
        );
        assert_eq!(
            provider.keychain.linux_program,
            Path::new("/usr/bin/secret-tool")
        );
        assert_eq!(provider.keychain.timeout, Duration::from_secs(120));

        // Ensure run_manage itself invokes production_credential_provider rather than a stub.
        let src = include_str!("manage_cli.rs");
        let run_manage_start = src
            .find("pub(crate) async fn run_manage(")
            .expect("run_manage defined");
        let run_manage_end = src[run_manage_start..]
            .find("pub(crate) async fn run_with_deps")
            .expect("run_with_deps follows run_manage");
        let run_manage_body = &src[run_manage_start..run_manage_start + run_manage_end];
        assert!(
            run_manage_body.contains("production_credential_provider()"),
            "run_manage must wire production_credential_provider()"
        );
    }
}
