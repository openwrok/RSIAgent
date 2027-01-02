//! FD-validated `rsia.credential_reachability.v1` loader, live freshness
//! evaluator, `presence_item2` checker, and `PRESENCE_VERIFIED_PLATFORMS` gate
//! for `GET /v2/health` (plan2:AM-34, plan2:D-49, plan2:MT-11, plan2:RV-115,
//! plan2:RV-118, plan2:RV-119).

use crate::{current_effective_uid, is_valid_host_class, parse_unique_value};
use evo_core::{hash, identifier};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fmt,
    path::Path,
    sync::{Arc, Mutex},
};

/// Schema identifier of the local reachability measurement file (plan2:RV-115).
pub const CREDENTIAL_REACHABILITY_SCHEMA_V1: &str = "rsia.credential_reachability.v1";

/// Environment variable pointing to the reachability measurement file (plan2:MT-11).
pub const CREDENTIAL_REACHABILITY_ENV: &str = "RSIA_CREDENTIAL_REACHABILITY_FILE";

/// Maximum accepted byte length of `rsia.credential_reachability.v1` (64 KiB).
pub const MAX_REACHABILITY_FILE_BYTES: usize = 64 * 1024;

/// Maximum result rows permitted in `rsia.credential_reachability.v1`.
pub const MAX_REACHABILITY_RESULTS: usize = 600;

/// Maximum age of a reachability measurement before it becomes stale (30 days).
pub const REACHABILITY_MAX_AGE_SECONDS: i64 = 30 * 86_400;

/// Maximum allowed clock skew into the future for `measured_at_utc` (5 minutes).
pub const REACHABILITY_MAX_FUTURE_SECONDS: i64 = 5 * 60;

/// Compile-time list of platforms that have closed strong user-presence
/// verification (plan2:D-49, plan2:MT-13). Starts empty; `self_approval_prevented`
/// is always `false` while this slice is empty.
pub const PRESENCE_VERIFIED_PLATFORMS: &[&str] = &[];

/// Machine-readable stderr reason class emitted when credential reachability is
/// unavailable (plan2:RV-118, registered in `governance/error-code-exceptions.toml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReachabilityReasonClass {
    ReachabilityFileUnset,
    ReachabilityFileMissing,
    ReachabilityFileInvalidPermissions,
    ReachabilityFileOwnerMismatch,
    ReachabilityFileSymlink,
    ReachabilityFileSchemaInvalid,
    ReachabilityFileStale,
    ReachabilityFileTimeInFuture,
}

impl ReachabilityReasonClass {
    /// Exact stderr reason class name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReachabilityFileUnset => "reachability_file_unset",
            Self::ReachabilityFileMissing => "reachability_file_missing",
            Self::ReachabilityFileInvalidPermissions => "reachability_file_invalid_permissions",
            Self::ReachabilityFileOwnerMismatch => "reachability_file_owner_mismatch",
            Self::ReachabilityFileSymlink => "reachability_file_symlink",
            Self::ReachabilityFileSchemaInvalid => "reachability_file_schema_invalid",
            Self::ReachabilityFileStale => "reachability_file_stale",
            Self::ReachabilityFileTimeInFuture => "reachability_file_time_in_future",
        }
    }
}

impl fmt::Display for ReachabilityReasonClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Supported host platform reported in `rsia.credential_reachability.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ReachabilityPlatform {
    #[serde(rename = "linux-x86_64")]
    LinuxX86_64,
    #[serde(rename = "macos-aarch64")]
    MacosAarch64,
}

impl ReachabilityPlatform {
    /// Canonical wire string for this platform.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxX86_64 => "linux-x86_64",
            Self::MacosAarch64 => "macos-aarch64",
        }
    }
}

/// Approval credential kind measured by the reachability probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReachabilityCredential {
    Admin,
    Formal,
}

impl ReachabilityCredential {
    /// Canonical wire string (`admin` < `formal`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Formal => "formal",
        }
    }
}

/// Credential delivery channel measured by the reachability probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReachabilityChannel {
    Env,
    File,
    OsEntry,
}

impl ReachabilityChannel {
    /// Canonical wire string (`env` < `file` < `os_entry`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::File => "file",
            Self::OsEntry => "os_entry",
        }
    }
}

/// Single `(host_class, credential, channel)` reachability measurement row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReachabilityResultItem {
    pub host_class: String,
    pub credential: ReachabilityCredential,
    pub channel: ReachabilityChannel,
    pub reachable: bool,
}

/// Strict `rsia.credential_reachability.v1` file payload (plan2:RV-115).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialReachabilityDocument {
    pub schema: String,
    pub namespace: String,
    pub platform: ReachabilityPlatform,
    pub measured_at_utc: String,
    pub results: Vec<ReachabilityResultItem>,
}

/// Validated reachability document loaded once at startup with raw-byte SHA-256
/// and parsed UTC timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedReachability {
    pub document: CredentialReachabilityDocument,
    pub file_sha256: String,
    pub measured_at_unix: i64,
}

/// `credential_reachability` object serialized inside `GET /v2/health`
/// (plan2:AM-34, plan2:MT-11). Rejects unknown fields on both variants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CredentialReachability {
    Unmeasured,
    Measured {
        measured_at_utc: String,
        file_sha256: String,
        platform: ReachabilityPlatform,
        results: Vec<ReachabilityResultItem>,
    },
}

impl<'de> Deserialize<'de> for CredentialReachability {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct UnmeasuredWire {
            status: String,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct MeasuredWire {
            status: String,
            measured_at_utc: String,
            file_sha256: String,
            platform: ReachabilityPlatform,
            results: Vec<ReachabilityResultItem>,
        }

        let value = serde_json::Value::deserialize(deserializer)?;
        let Some(status) = value.get("status").and_then(serde_json::Value::as_str) else {
            return Err(serde::de::Error::custom(
                "credential_reachability requires string status",
            ));
        };
        match status {
            "unmeasured" => {
                let wire: UnmeasuredWire =
                    serde_json::from_value(value).map_err(serde::de::Error::custom)?;
                debug_assert_eq!(wire.status, "unmeasured");
                Ok(Self::Unmeasured)
            }
            "measured" => {
                let wire: MeasuredWire =
                    serde_json::from_value(value).map_err(serde::de::Error::custom)?;
                debug_assert_eq!(wire.status, "measured");
                Ok(Self::Measured {
                    measured_at_utc: wire.measured_at_utc,
                    file_sha256: wire.file_sha256,
                    platform: wire.platform,
                    results: wire.results,
                })
            }
            _ => Err(serde::de::Error::custom(
                "unsupported credential_reachability status",
            )),
        }
    }
}

/// Parses an exact second-precision RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`)
/// into Unix epoch seconds without external date crates.
#[must_use]
pub fn parse_rfc3339_utc_seconds(raw: &str) -> Option<i64> {
    let bytes = raw.as_bytes();
    if bytes.len() != 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
    {
        return None;
    }
    let parse_u32 = |slice: &[u8]| -> Option<u32> {
        let mut val = 0u32;
        for &b in slice {
            if !b.is_ascii_digit() {
                return None;
            }
            val = val * 10 + u32::from(b - b'0');
        }
        Some(val)
    };
    let year = parse_u32(&bytes[0..4])? as i64;
    let month = parse_u32(&bytes[5..7])?;
    let day = parse_u32(&bytes[8..10])?;
    let hour = parse_u32(&bytes[11..13])?;
    let minute = parse_u32(&bytes[14..16])?;
    let second = parse_u32(&bytes[17..19])?;

    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if day < 1 || day > max_day {
        return None;
    }
    let days = days_from_civil(year, month as i64, day as i64);
    days.checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parses and validates raw UTF-8 JSON bytes of `rsia.credential_reachability.v1`,
/// rejecting unknown keys, duplicate keys, unsorted or duplicate triples, and
/// out-of-range item counts (plan2:RV-115, plan2:MT-11).
pub fn parse_reachability_bytes(
    bytes: &[u8],
    expected_namespace: Option<&str>,
) -> Result<LoadedReachability, ReachabilityReasonClass> {
    if bytes.len() > MAX_REACHABILITY_FILE_BYTES {
        return Err(ReachabilityReasonClass::ReachabilityFileSchemaInvalid);
    }
    let value = parse_unique_value(bytes, "reachability_file_schema_invalid")
        .map_err(|_| ReachabilityReasonClass::ReachabilityFileSchemaInvalid)?;
    let document: CredentialReachabilityDocument = serde_json::from_value(value)
        .map_err(|_| ReachabilityReasonClass::ReachabilityFileSchemaInvalid)?;

    if document.schema != CREDENTIAL_REACHABILITY_SCHEMA_V1 {
        return Err(ReachabilityReasonClass::ReachabilityFileSchemaInvalid);
    }
    if identifier(&document.namespace).is_err() {
        return Err(ReachabilityReasonClass::ReachabilityFileSchemaInvalid);
    }
    if let Some(expected_ns) = expected_namespace
        && document.namespace != expected_ns
    {
        return Err(ReachabilityReasonClass::ReachabilityFileSchemaInvalid);
    }
    let measured_at_unix = parse_rfc3339_utc_seconds(&document.measured_at_utc)
        .ok_or(ReachabilityReasonClass::ReachabilityFileSchemaInvalid)?;

    if document.results.is_empty() || document.results.len() > MAX_REACHABILITY_RESULTS {
        return Err(ReachabilityReasonClass::ReachabilityFileSchemaInvalid);
    }
    let mut prev: Option<(&str, &str, &str)> = None;
    for item in &document.results {
        if !is_valid_host_class(&item.host_class) {
            return Err(ReachabilityReasonClass::ReachabilityFileSchemaInvalid);
        }
        let key = (
            item.host_class.as_str(),
            item.credential.as_str(),
            item.channel.as_str(),
        );
        if let Some(last) = prev
            && key <= last
        {
            return Err(ReachabilityReasonClass::ReachabilityFileSchemaInvalid);
        }
        prev = Some(key);
    }

    Ok(LoadedReachability {
        document,
        file_sha256: hash(bytes),
        measured_at_unix,
    })
}

/// Evaluates freshness live against `now_unix_seconds` (plan2:RV-118, plan2:MT-11).
pub fn evaluate_freshness(
    measured_at_unix: i64,
    now_unix_seconds: i64,
) -> Result<(), ReachabilityReasonClass> {
    if now_unix_seconds.saturating_sub(measured_at_unix) > REACHABILITY_MAX_AGE_SECONDS {
        return Err(ReachabilityReasonClass::ReachabilityFileStale);
    }
    if measured_at_unix.saturating_sub(now_unix_seconds) > REACHABILITY_MAX_FUTURE_SECONDS {
        return Err(ReachabilityReasonClass::ReachabilityFileTimeInFuture);
    }
    Ok(())
}

/// Checks plan2:D-49 condition 2: every registered `host_class` in `identity_host_classes`
/// has all 6 `(admin|formal, env|file|os_entry)` entries with `reachable == false`
/// (plan2:D-49, plan2:MT-11).
#[must_use]
pub fn presence_item2_satisfied(
    identity_host_classes: &BTreeSet<String>,
    results: &[ReachabilityResultItem],
) -> bool {
    if identity_host_classes.is_empty() {
        return false;
    }
    let mut false_triples: BTreeSet<(&str, ReachabilityCredential, ReachabilityChannel)> =
        BTreeSet::new();
    for item in results {
        if !item.reachable {
            false_triples.insert((item.host_class.as_str(), item.credential, item.channel));
        }
    }
    for host_class in identity_host_classes {
        for credential in [
            ReachabilityCredential::Admin,
            ReachabilityCredential::Formal,
        ] {
            for channel in [
                ReachabilityChannel::Env,
                ReachabilityChannel::File,
                ReachabilityChannel::OsEntry,
            ] {
                if !false_triples.contains(&(host_class.as_str(), credential, channel)) {
                    return false;
                }
            }
        }
    }
    true
}

/// Returns the compile-time supported platform label, if any.
#[must_use]
pub const fn current_supported_platform() -> Option<&'static str> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        Some("linux-x86_64")
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        Some("macos-aarch64")
    }
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    )))]
    {
        None
    }
}

/// Evaluates all four plan2:D-49 conditions for `self_approval_prevented`
/// against an explicit verified-platform slice (plan2:D-49, plan2:MT-13).
#[must_use]
pub fn evaluate_self_approval_prevented_with_verified_platforms(
    admin_digest_only: bool,
    reachability_item2_clean: bool,
    startup_selfcheck_passed: bool,
    platform: Option<&str>,
    verified_platforms: &[&str],
) -> bool {
    admin_digest_only
        && reachability_item2_clean
        && startup_selfcheck_passed
        && platform.is_some_and(|p| verified_platforms.contains(&p))
}

/// Evaluates all four plan2:D-49 conditions for `self_approval_prevented`.
/// Always returns `false` while [`PRESENCE_VERIFIED_PLATFORMS`] is empty.
#[must_use]
pub fn evaluate_self_approval_prevented(
    admin_digest_only: bool,
    reachability_item2_clean: bool,
    startup_selfcheck_passed: bool,
    platform: Option<&str>,
) -> bool {
    evaluate_self_approval_prevented_with_verified_platforms(
        admin_digest_only,
        reachability_item2_clean,
        startup_selfcheck_passed,
        platform,
        PRESENCE_VERIFIED_PLATFORMS,
    )
}

#[cfg(unix)]
pub fn load_reachability_file_with_hooks<F>(
    path_opt: Option<&OsStr>,
    expected_namespace: Option<&str>,
    expected_euid: u32,
    between_lstat_and_open: F,
) -> Result<LoadedReachability, ReachabilityReasonClass>
where
    F: FnOnce(&Path),
{
    use std::fs::OpenOptions;
    use std::io::{ErrorKind, Read};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    #[cfg(target_os = "macos")]
    const OPEN_FLAGS: i32 = 0x0000_0100 | 0x0000_0004 | 0x0100_0000;
    #[cfg(target_os = "macos")]
    const ELOOP: i32 = 62;

    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    const OPEN_FLAGS: i32 = 0o0100000 | 0o0004000 | 0o2000000;

    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))
    ))]
    const OPEN_FLAGS: i32 = 0o0400000 | 0o0004000 | 0o2000000;

    #[cfg(target_os = "linux")]
    const ELOOP: i32 = 40;

    let Some(raw_path) = path_opt.filter(|p| !p.is_empty()) else {
        return Err(ReachabilityReasonClass::ReachabilityFileUnset);
    };
    let path = Path::new(raw_path);

    let lstat_meta = std::fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            ReachabilityReasonClass::ReachabilityFileMissing
        } else if err.raw_os_error() == Some(ELOOP) {
            ReachabilityReasonClass::ReachabilityFileSymlink
        } else {
            ReachabilityReasonClass::ReachabilityFileInvalidPermissions
        }
    })?;
    if lstat_meta.file_type().is_symlink() {
        return Err(ReachabilityReasonClass::ReachabilityFileSymlink);
    }
    if !lstat_meta.file_type().is_file() {
        return Err(ReachabilityReasonClass::ReachabilityFileInvalidPermissions);
    }
    if lstat_meta.uid() != expected_euid {
        return Err(ReachabilityReasonClass::ReachabilityFileOwnerMismatch);
    }
    if (lstat_meta.mode() & 0o7777) != 0o0600 {
        return Err(ReachabilityReasonClass::ReachabilityFileInvalidPermissions);
    }

    between_lstat_and_open(path);

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(OPEN_FLAGS)
        .open(path)
        .map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                ReachabilityReasonClass::ReachabilityFileMissing
            } else if err.raw_os_error() == Some(ELOOP) {
                ReachabilityReasonClass::ReachabilityFileSymlink
            } else {
                ReachabilityReasonClass::ReachabilityFileInvalidPermissions
            }
        })?;

    let meta = file
        .metadata()
        .map_err(|_| ReachabilityReasonClass::ReachabilityFileInvalidPermissions)?;
    if meta.dev() != lstat_meta.dev() || meta.ino() != lstat_meta.ino() {
        return Err(ReachabilityReasonClass::ReachabilityFileInvalidPermissions);
    }
    if !meta.file_type().is_file() {
        return Err(ReachabilityReasonClass::ReachabilityFileInvalidPermissions);
    }
    if meta.uid() != expected_euid {
        return Err(ReachabilityReasonClass::ReachabilityFileOwnerMismatch);
    }
    if (meta.mode() & 0o7777) != 0o0600 {
        return Err(ReachabilityReasonClass::ReachabilityFileInvalidPermissions);
    }
    // Redundant pre-read size guard alongside `file.take(MAX + 1)` and post-read check.
    if meta.len() > MAX_REACHABILITY_FILE_BYTES as u64 {
        return Err(ReachabilityReasonClass::ReachabilityFileSchemaInvalid);
    }

    let mut buffer = Vec::new();
    file.take((MAX_REACHABILITY_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buffer)
        .map_err(|_| ReachabilityReasonClass::ReachabilityFileInvalidPermissions)?;
    if buffer.len() > MAX_REACHABILITY_FILE_BYTES {
        return Err(ReachabilityReasonClass::ReachabilityFileSchemaInvalid);
    }
    parse_reachability_bytes(&buffer, expected_namespace)
}

#[cfg(not(unix))]
pub fn load_reachability_file_with_hooks<F>(
    path_opt: Option<&OsStr>,
    _expected_namespace: Option<&str>,
    _expected_euid: u32,
    _between_lstat_and_open: F,
) -> Result<LoadedReachability, ReachabilityReasonClass>
where
    F: FnOnce(&Path),
{
    if path_opt.is_none_or(OsStr::is_empty) {
        return Err(ReachabilityReasonClass::ReachabilityFileUnset);
    }
    Err(ReachabilityReasonClass::ReachabilityFileInvalidPermissions)
}

/// Process-lifetime credential reachability state loaded once at startup,
/// evaluating freshness dynamically on each `/v2/health` request and emitting
/// each stderr reason class at most once per process (plan2:RV-118, plan2:MT-11).
#[derive(Clone)]
pub struct ReachabilityState {
    loaded: Arc<Result<LoadedReachability, ReachabilityReasonClass>>,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    emitted: Arc<Mutex<BTreeSet<ReachabilityReasonClass>>>,
    sink: Arc<dyn Fn(ReachabilityReasonClass) + Send + Sync>,
    admin_digest_only: bool,
    startup_selfcheck_passed: bool,
}

impl fmt::Debug for ReachabilityState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReachabilityState")
            .field("loaded_ok", &self.loaded.is_ok())
            .field("admin_digest_only", &self.admin_digest_only)
            .field("startup_selfcheck_passed", &self.startup_selfcheck_passed)
            .finish()
    }
}

impl ReachabilityState {
    /// Loads `RSIA_CREDENTIAL_REACHABILITY_FILE` once for `rsia serve`,
    /// emitting any startup unavailability class once on stderr and never
    /// blocking startup (plan2:RV-118).
    #[must_use]
    pub fn load_from_env(namespace: &str) -> Self {
        let env_path = std::env::var_os(CREDENTIAL_REACHABILITY_ENV);
        let clock: Arc<dyn Fn() -> i64 + Send + Sync> = Arc::new(|| evo_core::now().unwrap_or(0));
        let sink: Arc<dyn Fn(ReachabilityReasonClass) + Send + Sync> =
            Arc::new(|class| eprintln!("{}", class.as_str()));
        let Ok(euid) = current_effective_uid() else {
            let state = Self {
                loaded: Arc::new(Err(
                    ReachabilityReasonClass::ReachabilityFileInvalidPermissions,
                )),
                clock,
                emitted: Arc::new(Mutex::new(BTreeSet::new())),
                sink,
                admin_digest_only: false,
                startup_selfcheck_passed: false,
            };
            state.emit_once(ReachabilityReasonClass::ReachabilityFileInvalidPermissions);
            return state;
        };
        Self::load_from_path_with_clock_and_sink(
            env_path.as_deref(),
            Some(namespace),
            euid,
            clock,
            sink,
        )
    }

    /// Loads once from an explicit path using an injectable UTC clock and stderr
    /// sink for deterministic freshness-rollover and reason-class testing.
    #[must_use]
    pub fn load_from_path_with_clock_and_sink(
        path_opt: Option<&OsStr>,
        expected_namespace: Option<&str>,
        expected_euid: u32,
        clock: Arc<dyn Fn() -> i64 + Send + Sync>,
        sink: Arc<dyn Fn(ReachabilityReasonClass) + Send + Sync>,
    ) -> Self {
        let loaded =
            load_reachability_file_with_hooks(path_opt, expected_namespace, expected_euid, |_| {});
        let state = Self {
            loaded: Arc::new(loaded),
            clock,
            emitted: Arc::new(Mutex::new(BTreeSet::new())),
            sink,
            admin_digest_only: false,
            startup_selfcheck_passed: false,
        };
        if let Err(reason) = *state.loaded {
            state.emit_once(reason);
        }
        state
    }

    /// Attaches startup credential-storage and OS keychain self-test results
    /// for live `self_approval_prevented` and `ApprovalPresence` evaluation
    /// (plan2:D-49, plan2:MT-13).
    #[must_use]
    pub const fn with_presence_posture(
        mut self,
        admin_digest_only: bool,
        startup_selfcheck_passed: bool,
    ) -> Self {
        self.admin_digest_only = admin_digest_only;
        self.startup_selfcheck_passed = startup_selfcheck_passed;
        self
    }

    /// Whether `rsia serve` loaded Admin credentials exclusively by SHA-256
    /// digest (`RSIA_ADMIN_TOKEN_SHA256`, plan2:D-49).
    #[must_use]
    pub const fn admin_digest_only(&self) -> bool {
        self.admin_digest_only
    }

    /// Whether the non-interactive startup OS keychain self-test passed for
    /// both `rsia-admin:<namespace>` and `rsia-formal:<namespace>`
    /// (plan2:D-49, plan2:MT-13).
    #[must_use]
    pub const fn startup_selfcheck_passed(&self) -> bool {
        self.startup_selfcheck_passed
    }

    fn emit_once(&self, class: ReachabilityReasonClass) {
        let mut guard = self.emitted.lock().expect("reachability lock poisoned");
        if guard.insert(class) {
            (self.sink)(class);
        }
    }

    /// Evaluates the live `/v2/health` `credential_reachability` payload and
    /// plan2:D-49 condition-2 result against the current clock without re-reading disk.
    #[must_use]
    pub fn evaluate(
        &self,
        identity_host_classes: &BTreeSet<String>,
    ) -> (CredentialReachability, bool) {
        let Ok(loaded) = self.loaded.as_ref() else {
            return (CredentialReachability::Unmeasured, false);
        };
        let now = (self.clock)();
        if let Err(reason) = evaluate_freshness(loaded.measured_at_unix, now) {
            self.emit_once(reason);
            return (CredentialReachability::Unmeasured, false);
        }
        let item2_ok = presence_item2_satisfied(identity_host_classes, &loaded.document.results);
        (
            CredentialReachability::Measured {
                measured_at_utc: loaded.document.measured_at_utc.clone(),
                file_sha256: loaded.file_sha256.clone(),
                platform: loaded.document.platform,
                results: loaded.document.results.clone(),
            },
            item2_ok,
        )
    }

    /// Evaluates live `ApprovalPresence` against the current clock using
    /// `PRESENCE_VERIFIED_PLATFORMS`, the startup presence posture, and live
    /// condition-2 reachability from this state so `GET /v2/health` and
    /// `host_surface.register` share one authoritative source (plan2:AM-34,
    /// plan2:D-49, plan2:H2-10, plan2:MT-11, plan2:MT-13).
    #[must_use]
    pub fn evaluate_approval_presence(
        &self,
        identity_host_classes: &BTreeSet<String>,
    ) -> evo_engine::host_certification::ApprovalPresence {
        self.evaluate_approval_presence_for_verified_platforms(
            identity_host_classes,
            PRESENCE_VERIFIED_PLATFORMS,
        )
    }

    /// Evaluates live `ApprovalPresence` using this state's stored startup
    /// presence posture and live condition-2 reachability against an explicit
    /// verified-platform slice (plan2:D-49, plan2:MT-13).
    #[must_use]
    pub fn evaluate_approval_presence_for_verified_platforms(
        &self,
        identity_host_classes: &BTreeSet<String>,
        verified_platforms: &[&str],
    ) -> evo_engine::host_certification::ApprovalPresence {
        let (_, item2_ok) = self.evaluate(identity_host_classes);
        let prevented = evaluate_self_approval_prevented_with_verified_platforms(
            self.admin_digest_only,
            item2_ok,
            self.startup_selfcheck_passed,
            current_supported_platform(),
            verified_platforms,
        );
        evo_engine::host_certification::approval_presence_from_health(prevented)
    }

    /// Evaluates live `ApprovalPresence` combining caller-supplied
    /// non-reachability controls with live condition-2 reachability freshness
    /// from this `ReachabilityState` (plan2:AM-34, plan2:D-49, plan2:H2-10,
    /// plan2:MT-11).
    #[must_use]
    pub fn evaluate_approval_presence_with_controls(
        &self,
        identity_host_classes: &BTreeSet<String>,
        admin_digest_only: bool,
        startup_selfcheck_passed: bool,
        platform_verified: bool,
    ) -> evo_engine::host_certification::ApprovalPresence {
        let (_, item2_ok) = self.evaluate(identity_host_classes);
        let prevented =
            admin_digest_only && item2_ok && startup_selfcheck_passed && platform_verified;
        evo_engine::host_certification::approval_presence_from_health(prevented)
    }
}
