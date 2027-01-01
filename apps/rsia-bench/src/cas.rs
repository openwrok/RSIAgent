//! CAS write-contention and concurrent mixed-workload benchmark runner
//! (`plan2:P1-5`, `plan2:D-45`, `plan2:A1-06`, `plan2:A1-12`, `plan2:A1-20`).
//!
//! Emits a strict `rsia.bench_report.v1` JSON report.
//! - In `--mode http`, communicates strictly over loopback HTTP (`127.0.0.1`
//!   or `[::1]`) using bearer tokens loaded from files (`plan2:MT-08`) and
//!   never opens any SQLite database (`plan2:AM-43`). Missing required fields
//!   (including `capacity.{runs,events,skills}` on `/v1/health`) fail closed
//!   with zero fallback defaults. Unobservable internal SQLite metrics
//!   (`deadlocks`, `lock_held_*`, `stage3_*`, and full DB counter parity for
//!   `lost_writes`) are reported as `"not_measured"` and never produce a
//!   passing contract verdict.
//! - In `--mode storage-cas`, uses the ephemeral temporary database opened by
//!   `crate::capacity::fresh_store` (`plan2:D-45`) and routes every `prepare`,
//!   `feedback`, `propose`, and `inspect` operation through real
//!   `evo_engine::service::HostService` entry points while measuring real
//!   `BEGIN IMMEDIATE -> COMMIT` lock-held and stage-3 latencies under
//!   16-worker CAS contention.
//! - Any deviation from the exact `plan2:D-45` defaults marks `valid = false`,
//!   `passed = false`, and `contract_verdict = "invalid"`. On macOS, latency
//!   thresholds emit warnings only and `contract_verdict` is always
//!   `"not_evaluated"` (`passed = false`).

use evo_core::capacity::CapacityItem;
use evo_core::contract::{
    CapabilityLevel, HostCapabilities, HostSurfaceClassificationV2, HostSurfaceRegistrationV2,
    MODEL_TOOLS, ReviewedHostSourceEnvelopeV1, SurfaceCoverage, SystemSnapshot, TOOL_SOURCE_SCHEMA,
    ToolSourceV1,
};
use evo_core::extraction_permit::ExtractionPermit;
use evo_core::{
    ArtifactKind, Context, EntityKind, Error, FailureClass, Feedback, Inspect, Outcome, Prepare,
    Proposal, Role, ServiceRunIngress, hash,
};
use evo_engine::memory_ingest::INGEST_SCHEMA_VERSION;
use evo_engine::release_store::ReleaseStore;
use evo_engine::service::{
    CompleteHostPrepareConfig, HostPrepareConfig, HostService, ServiceRunMeta,
};
use evo_storage::memory::banks::{ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind};
use evo_storage::memory::bench::FullCapacityFixtureSpec;
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::ingest::{IngestCandidate, IngestInput, IngestResponse};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub const BENCH_REPORT_SCHEMA: &str = "rsia.bench_report.v1";

pub const DEFAULT_WORKERS: usize = 16;
pub const DEFAULT_ATTEMPTS: usize = 5_000;
pub const DEFAULT_READ_REQUESTS: usize = 20_000;
pub const DEFAULT_READ_KEYS: usize = 600;
pub const DEFAULT_MIXED_REQUESTS: usize = 2_000;
pub const DEFAULT_MIXED_PREPARE_KEYS: usize = 300;
pub const DEFAULT_PRELOAD_RUNS: usize = 40;
pub const DEFAULT_PRELOAD_INGESTS_PER_RUN: usize = 4;
pub const PRELOAD_CANDIDATE_BATCHES: [usize; 4] = [16, 16, 16, 2];
pub const DEFAULT_ACTORS: usize = 3;
pub const HOT_LINEAGE_COUNT: usize = 10;
pub const HOT_LINEAGES_PER_BANK: usize = 5;
pub const MAX_NEW_RUNS_BUDGET: u64 = 940;

pub const FULL_CAPACITY_RUNS: usize = 8_500;
pub const FULL_CAPACITY_SHARED_ACTIVE_PER_BANK: usize = 1_500;
pub const FULL_CAPACITY_SESSION_ACTIVE_PER_BANK: usize = 1_000;
pub const FULL_CAPACITY_INACTIVE_POSTINGS_PER_BANK: usize = 10_240;
pub const FULL_CAPACITY_TOTAL_RECORDS_PER_BANK: usize = 475_000;

pub const WRITE_DEADLINE_MS: u64 = 1_000;
pub const INGEST_DEADLINE_MS: u64 = 1_200;
pub const LINUX_LOCK_HELD_P99_LIMIT_MS: f64 = 10.0;
pub const LINUX_STAGE3_P99_LIMIT_MS: f64 = 60.0;
pub const LINUX_INGEST_E2E_P99_LIMIT_MS: f64 = 120.0;
pub const LINUX_PREPARE_P95_LIMIT_MS: f64 = 500.0;
pub const MACOS_LOCK_HELD_P99_WARN_MS: f64 = 15.0;
pub const MACOS_STAGE3_P99_WARN_MS: f64 = 150.0;
pub const MACOS_SINGLE_WRITE_P99_WARN_MS: f64 = 25.0;
pub const FAILURE_CP95_UPPER_LIMIT: f64 = 0.005;
pub const MAX_FAILURES_AT_5000: usize = 16;
pub const HEADROOM_RATIO_LIMIT: f64 = 0.95;
pub const MIN_LINUX_VCPUS: usize = 4;
pub const MIN_LINUX_RAM_GIB: f64 = 8.0;

const SUMMARY_BYTES: usize = 200;
const OWN_DETAILS_BYTES: usize = 1_000;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_RESPONSE_MAX_BYTES: usize = 448 * 1024;
const HTTP_BODY_CAP: usize = 512 * 1024;
const BENCH_HOST_CLASS: &str = "claude-code";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BenchMode {
    StorageCas,
    Http,
}

impl BenchMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StorageCas => "storage_cas",
            Self::Http => "http",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadProfile {
    A1V1Substitute,
    A1FullCapacity,
    D45Full,
}

impl LoadProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::A1V1Substitute => "a1_v1_substitute",
            Self::A1FullCapacity => "a1_full_capacity",
            Self::D45Full => "d45_full",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "a1_v1_substitute" => Ok(Self::A1V1Substitute),
            "a1_full_capacity" => Ok(Self::A1FullCapacity),
            "d45_full" => Ok(Self::D45Full),
            other => Err(format!(
                "unsupported --load-profile {other} (expected a1_v1_substitute, a1_full_capacity, or d45_full)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackEndpoint {
    pub addr: SocketAddr,
    pub host_header: String,
}

/// Strictly allows only loopback IP literals (`127.0.0.1:<port>` or
/// `[::1]:<port>`) over `http://` with no path, query, or fragment.
pub fn parse_loopback_endpoint(raw: &str) -> Result<LoopbackEndpoint, String> {
    let rest = raw
        .strip_prefix("http://")
        .ok_or_else(|| "endpoint must start with http://".to_owned())?;
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.contains('/') || authority.contains('?') || authority.contains('#') {
        return Err("endpoint must not include path, query, or fragment".to_owned());
    }
    let addr: SocketAddr = authority.parse().map_err(|_| {
        "endpoint must be loopback IP literal 127.0.0.1:<port> or [::1]:<port>".to_owned()
    })?;
    let is_loopback = match addr.ip() {
        IpAddr::V4(ip) => ip == Ipv4Addr::LOCALHOST,
        IpAddr::V6(ip) => ip == Ipv6Addr::LOCALHOST,
    };
    if !is_loopback || addr.port() == 0 {
        return Err("endpoint must target 127.0.0.1:<port> or [::1]:<port>".to_owned());
    }
    let host_header = match addr.ip() {
        IpAddr::V4(ip) => format!("{ip}:{}", addr.port()),
        IpAddr::V6(ip) => format!("[{ip}]:{}", addr.port()),
    };
    Ok(LoopbackEndpoint { addr, host_header })
}

pub fn read_token_file(path: &Path) -> Result<String, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read token file {}: {e}", path.display()))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(format!("invalid bearer token in {}", path.display()));
    }
    Ok(trimmed.to_owned())
}

#[derive(Debug, Clone)]
pub struct CasConfig {
    pub mode: BenchMode,
    pub load_profile: LoadProfile,
    pub concurrent_mixed: bool,
    pub endpoint: Option<LoopbackEndpoint>,
    pub admin_token: Option<String>,
    pub host_token: Option<String>,
    pub agent_tokens: Vec<String>,
    pub workers: usize,
    pub attempts: usize,
    pub read_requests: usize,
    pub read_keys: usize,
    pub mixed_requests: usize,
    pub mixed_prepare_keys: usize,
    pub preload_runs: usize,
    pub actors: usize,
    pub full_capacity_runs: usize,
    pub full_capacity_shared_active: usize,
    pub full_capacity_session_active: usize,
    pub full_capacity_inactive_postings: usize,
    pub full_capacity_total_records: usize,
    pub allow_below_contract: bool,
    pub write_deadline_ms: u64,
    pub ingest_deadline_ms: u64,
}

impl Default for CasConfig {
    fn default() -> Self {
        Self {
            mode: BenchMode::StorageCas,
            load_profile: LoadProfile::A1V1Substitute,
            concurrent_mixed: false,
            endpoint: None,
            admin_token: None,
            host_token: None,
            agent_tokens: Vec::new(),
            workers: DEFAULT_WORKERS,
            attempts: DEFAULT_ATTEMPTS,
            read_requests: DEFAULT_READ_REQUESTS,
            read_keys: DEFAULT_READ_KEYS,
            mixed_requests: DEFAULT_MIXED_REQUESTS,
            mixed_prepare_keys: DEFAULT_MIXED_PREPARE_KEYS,
            preload_runs: DEFAULT_PRELOAD_RUNS,
            actors: DEFAULT_ACTORS,
            full_capacity_runs: FULL_CAPACITY_RUNS,
            full_capacity_shared_active: FULL_CAPACITY_SHARED_ACTIVE_PER_BANK,
            full_capacity_session_active: FULL_CAPACITY_SESSION_ACTIVE_PER_BANK,
            full_capacity_inactive_postings: FULL_CAPACITY_INACTIVE_POSTINGS_PER_BANK,
            full_capacity_total_records: FULL_CAPACITY_TOTAL_RECORDS_PER_BANK,
            allow_below_contract: false,
            write_deadline_ms: WRITE_DEADLINE_MS,
            ingest_deadline_ms: INGEST_DEADLINE_MS,
        }
    }
}

impl CasConfig {
    /// Returns every deviation from the exact `plan2:D-45` default parameters.
    /// Any non-empty list invalidates the report (`valid = false`, `passed = false`).
    pub fn non_default_parameter_reasons(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.workers != DEFAULT_WORKERS {
            out.push(format!(
                "non_default:workers={}!={DEFAULT_WORKERS}",
                self.workers
            ));
        }
        if self.attempts != DEFAULT_ATTEMPTS {
            out.push(format!(
                "non_default:attempts={}!={DEFAULT_ATTEMPTS}",
                self.attempts
            ));
        }
        if self.read_requests != DEFAULT_READ_REQUESTS {
            out.push(format!(
                "non_default:reads={}!={DEFAULT_READ_REQUESTS}",
                self.read_requests
            ));
        }
        if self.read_keys != DEFAULT_READ_KEYS {
            out.push(format!(
                "non_default:read_keys={}!={DEFAULT_READ_KEYS}",
                self.read_keys
            ));
        }
        if self.preload_runs != DEFAULT_PRELOAD_RUNS {
            out.push(format!(
                "non_default:preload_runs={}!={DEFAULT_PRELOAD_RUNS}",
                self.preload_runs
            ));
        }
        if self.actors != DEFAULT_ACTORS {
            out.push(format!(
                "non_default:actors={}!={DEFAULT_ACTORS}",
                self.actors
            ));
        }
        if self.mixed_requests != DEFAULT_MIXED_REQUESTS {
            out.push(format!(
                "non_default:mixed_requests={}!={DEFAULT_MIXED_REQUESTS}",
                self.mixed_requests
            ));
        }
        if self.mixed_prepare_keys != DEFAULT_MIXED_PREPARE_KEYS {
            out.push(format!(
                "non_default:mixed_keys={}!={DEFAULT_MIXED_PREPARE_KEYS}",
                self.mixed_prepare_keys
            ));
        }
        if self.full_capacity_runs != FULL_CAPACITY_RUNS {
            out.push(format!(
                "non_default:full_capacity_runs={}!={FULL_CAPACITY_RUNS}",
                self.full_capacity_runs
            ));
        }
        if self.full_capacity_shared_active != FULL_CAPACITY_SHARED_ACTIVE_PER_BANK {
            out.push(format!(
                "non_default:full_capacity_shared_active={}!={FULL_CAPACITY_SHARED_ACTIVE_PER_BANK}",
                self.full_capacity_shared_active
            ));
        }
        if self.full_capacity_session_active != FULL_CAPACITY_SESSION_ACTIVE_PER_BANK {
            out.push(format!(
                "non_default:full_capacity_session_active={}!={FULL_CAPACITY_SESSION_ACTIVE_PER_BANK}",
                self.full_capacity_session_active
            ));
        }
        if self.full_capacity_inactive_postings != FULL_CAPACITY_INACTIVE_POSTINGS_PER_BANK {
            out.push(format!(
                "non_default:full_capacity_inactive_postings={}!={FULL_CAPACITY_INACTIVE_POSTINGS_PER_BANK}",
                self.full_capacity_inactive_postings
            ));
        }
        if self.full_capacity_total_records != FULL_CAPACITY_TOTAL_RECORDS_PER_BANK {
            out.push(format!(
                "non_default:full_capacity_total_records={}!={FULL_CAPACITY_TOTAL_RECORDS_PER_BANK}",
                self.full_capacity_total_records
            ));
        }
        if self.write_deadline_ms != WRITE_DEADLINE_MS {
            out.push(format!(
                "non_default:write_deadline_ms={}!={WRITE_DEADLINE_MS}",
                self.write_deadline_ms
            ));
        }
        if self.ingest_deadline_ms != INGEST_DEADLINE_MS {
            out.push(format!(
                "non_default:ingest_deadline_ms={}!={INGEST_DEADLINE_MS}",
                self.ingest_deadline_ms
            ));
        }
        if self.allow_below_contract {
            out.push("non_default:allow_below_contract=true".to_owned());
        }
        out
    }
}

/// Nearest-rank percentile in milliseconds; failures count as `+inf` (`plan2:D-45`).
/// Returns `NaN` when the total sample set is empty (never `0.0`).
pub fn nearest_rank_ms(samples: &[f64], failures: usize, pct: usize) -> f64 {
    let total = samples.len().saturating_add(failures);
    if total == 0 {
        return f64::NAN;
    }
    let rank = total.saturating_mul(pct).div_ceil(100);
    let idx = rank.saturating_sub(1);
    if idx >= samples.len() {
        return f64::INFINITY;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    sorted[idx]
}

fn log_factorial(n: usize) -> f64 {
    if n <= 20 {
        let mut acc = 0.0_f64;
        for i in 2..=n {
            acc += (i as f64).ln();
        }
        return acc;
    }
    let x = n as f64;
    x * x.ln() - x + 0.5 * (2.0 * std::f64::consts::PI * x).ln() + 1.0 / (12.0 * x)
        - 1.0 / (360.0 * x.powi(3))
        + 1.0 / (1260.0 * x.powi(5))
}

fn binomial_cdf(k: usize, n: usize, p: f64) -> f64 {
    if k >= n || p <= 0.0 {
        return 1.0;
    }
    if p >= 1.0 {
        return 0.0;
    }
    let ln_p = p.ln();
    let ln_q = (1.0 - p).ln();
    let ln_n = log_factorial(n);
    let mut max_term = f64::NEG_INFINITY;
    let mut terms = Vec::with_capacity(k + 1);
    for i in 0..=k {
        let ln_choose = ln_n - log_factorial(i) - log_factorial(n - i);
        let term = ln_choose + (i as f64) * ln_p + ((n - i) as f64) * ln_q;
        if term > max_term {
            max_term = term;
        }
        terms.push(term);
    }
    let sum: f64 = terms.into_iter().map(|t| (t - max_term).exp()).sum();
    (max_term + sum.ln()).exp().clamp(0.0, 1.0)
}

/// Exact one-sided 95% Clopper-Pearson upper confidence bound for `k` failures
/// out of `n` trials (`plan2:D-45`, `plan2:A1-06`). Returns `1.0` when `n == 0`.
pub fn clopper_pearson_upper_95(failures: usize, attempts: usize) -> f64 {
    if attempts == 0 || failures >= attempts {
        return 1.0;
    }
    if failures == 0 {
        return 1.0 - 0.05_f64.powf(1.0 / (attempts as f64));
    }
    let mut lo = (failures as f64) / (attempts as f64);
    let mut hi = 1.0_f64;
    for _ in 0..80 {
        let mid = 0.5 * (lo + hi);
        if binomial_cdf(failures, attempts, mid) > 0.05 {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    hi
}

#[derive(Debug, Clone, PartialEq)]
pub struct EnvironmentInfo {
    pub os: String,
    pub arch: String,
    pub platform: String,
    pub vcpu_count: usize,
    pub ram_gib: f64,
    pub authoritative_linux: bool,
    pub environment_below_contract: bool,
    pub macos_warning_only: bool,
}

fn detect_ram_gib() -> f64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = std::fs::read_to_string("/proc/meminfo") {
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:")
                    && let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                {
                    return (kb as f64) / (1024.0 * 1024.0);
                }
            }
        }
        0.0
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("sysctl")
            .args(["-n", "hw.memsize"])
            .output()
            && out.status.success()
            && let Ok(bytes) = String::from_utf8_lossy(&out.stdout).trim().parse::<u64>()
        {
            return (bytes as f64) / (1024.0 * 1024.0 * 1024.0);
        }
        0.0
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        0.0
    }
}

pub fn evaluate_environment(
    os: &str,
    arch: &str,
    vcpu_count: usize,
    ram_gib: f64,
) -> EnvironmentInfo {
    let platform = format!("{os}-{arch}");
    let macos_warning_only = os == "macos";
    let authoritative_linux = os == "linux"
        && arch == "x86_64"
        && vcpu_count >= MIN_LINUX_VCPUS
        && ram_gib >= MIN_LINUX_RAM_GIB;
    let environment_below_contract = if os == "linux" {
        !authoritative_linux
    } else {
        !macos_warning_only
    };
    EnvironmentInfo {
        os: os.to_owned(),
        arch: arch.to_owned(),
        platform,
        vcpu_count,
        ram_gib,
        authoritative_linux,
        environment_below_contract,
        macos_warning_only,
    }
}

pub fn detect_environment() -> EnvironmentInfo {
    let vcpus = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    let ram = detect_ram_gib();
    evaluate_environment(std::env::consts::OS, std::env::consts::ARCH, vcpus, ram)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapacityCounts {
    pub runs: u64,
    pub events: u64,
    pub skills: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapacityLimits {
    pub runs: u64,
    pub events: u64,
    pub skills: u64,
}

impl Default for CapacityLimits {
    fn default() -> Self {
        Self {
            runs: CapacityItem::Run.limit(),
            events: CapacityItem::Event.limit(),
            skills: CapacityItem::Skill.limit(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct HeadroomEvaluation {
    pub capacity_headroom_exhausted: bool,
    pub new_runs: u64,
    pub max_ratio: f64,
    pub exhausted_items: Vec<String>,
}

pub fn evaluate_capacity_headroom(
    start: CapacityCounts,
    end: CapacityCounts,
    limits: CapacityLimits,
) -> HeadroomEvaluation {
    let mut exhausted_items = Vec::new();
    let mut max_ratio = 0.0_f64;
    for (name, s, e, lim) in [
        ("runs", start.runs, end.runs, limits.runs),
        ("events", start.events, end.events, limits.events),
        ("skills", start.skills, end.skills, limits.skills),
    ] {
        let peak = s.max(e);
        let ratio = if lim == 0 {
            1.0
        } else {
            (peak as f64) / (lim as f64)
        };
        if ratio > max_ratio {
            max_ratio = ratio;
        }
        // Strict `< 95%` (`plan2:A1-06`, `plan2:D-45`): hitting >= 95% invalidates the run.
        if peak.saturating_mul(100) >= lim.saturating_mul(95) {
            exhausted_items.push(format!("{name}:{peak}/{lim}"));
        }
    }
    HeadroomEvaluation {
        capacity_headroom_exhausted: !exhausted_items.is_empty(),
        new_runs: end.runs.saturating_sub(start.runs),
        max_ratio,
        exhausted_items,
    }
}

/// `plan2:D-45` read prepare key: 3 actors => `bench-r-<a>-<i mod 200>`, 1 actor => `bench-r-0-<i mod 600>`.
pub fn read_prepare_key(actors: usize, read_keys: usize, index: usize) -> (usize, String) {
    let actors = actors.max(1);
    let actor = index % actors;
    let per_actor = (read_keys / actors).max(1);
    let slot = (index / actors) % per_actor;
    (actor, format!("bench-r-{actor}-{slot}"))
}

/// `plan2:D-45` mixed prepare key: 3 actors => `bench-m-<a>-<i mod 100>`, 1 actor => `bench-m-0-<i mod 300>`.
pub fn mixed_prepare_key(actors: usize, mixed_keys: usize, index: usize) -> (usize, String) {
    let actors = actors.max(1);
    let actor = index % actors;
    let per_actor = (mixed_keys / actors).max(1);
    let slot = (index / actors) % per_actor;
    (actor, format!("bench-m-{actor}-{slot}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WritePlanKind {
    HotUpdate { hot_slot: usize },
    WarmUpdate { existing_slot: usize },
    NewLineage { new_slot: usize },
}

/// Per-bank deterministic `plan2:D-45` write distribution given `per_bank_attempt = attempt / 2`:
/// - `per_bank_attempt % 5 == 0` (20%): updates the bank's 5 hot lineages (2 banks * 5 = 10 total hot lineages),
/// - `per_bank_attempt % 5 in 1..=3` (60%): updates warm existing lineages,
/// - `per_bank_attempt % 5 == 4` (20%): creates a distinct new lineage (`new_slot = per_bank_attempt / 5`,
///   yielding 500 distinct new lineages per bank = 1,000 / 5,000 = exact 20% at default N = 5,000).
pub fn classify_per_bank_write_attempt(
    per_bank_attempt: usize,
    existing_count: usize,
) -> WritePlanKind {
    let bucket = per_bank_attempt % 5;
    let group = per_bank_attempt / 5;
    match bucket {
        0 => WritePlanKind::HotUpdate {
            hot_slot: group % HOT_LINEAGES_PER_BANK.min(existing_count.max(1)),
        },
        4 => WritePlanKind::NewLineage { new_slot: group },
        _ => {
            let warm_span = existing_count.saturating_sub(HOT_LINEAGES_PER_BANK).max(1);
            let offset = HOT_LINEAGES_PER_BANK.min(existing_count.saturating_sub(1));
            WritePlanKind::WarmUpdate {
                existing_slot: offset + ((group * 3 + (bucket - 1)) % warm_span),
            }
        }
    }
}

/// Maps global attempt index `attempt` (`0..attempts`) to `(bank_idx, WritePlanKind)`
/// without parity collision between `bank_idx = attempt % 2` and the 5-way bucket.
pub fn plan_write_attempt(attempt: usize, existing_count: usize) -> (usize, WritePlanKind) {
    let bank_idx = attempt % 2;
    let per_bank_attempt = attempt / 2;
    (
        bank_idx,
        classify_per_bank_write_attempt(per_bank_attempt, existing_count),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeasurableUsize {
    Measured(usize),
    NotMeasured,
}

impl MeasurableUsize {
    fn to_json(self) -> Value {
        match self {
            Self::Measured(v) => json!(v),
            Self::NotMeasured => json!("not_measured"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum MeasurableMs {
    Measured(f64),
    NotMeasured,
}

impl MeasurableMs {
    fn to_json(self) -> Value {
        match self {
            Self::Measured(v) => json_ms(v),
            Self::NotMeasured => json!("not_measured"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CasWriteStats {
    pub workers: usize,
    pub attempts: usize,
    pub succeeded: usize,
    pub final_failures: usize,
    pub cp95_failure_upper: f64,
    pub lost_writes: MeasurableUsize,
    pub deadlocks: MeasurableUsize,
    pub lock_held_p50_ms: MeasurableMs,
    pub lock_held_p99_ms: MeasurableMs,
    pub lock_held_max_ms: MeasurableMs,
    pub stage3_p50_ms: MeasurableMs,
    pub stage3_p99_ms: MeasurableMs,
    pub stage3_max_ms: MeasurableMs,
    pub ingest_e2e_p50_ms: f64,
    pub ingest_e2e_p99_ms: f64,
    pub ingest_e2e_max_ms: f64,
    pub planned_hot_updates: usize,
    pub planned_warm_updates: usize,
    pub planned_new_lineages: usize,
    pub http_replay_verified_ingests: Option<usize>,
    pub http_replay_lost_ingests: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct PrepareStats {
    pub requests: usize,
    pub keys: usize,
    pub actors: usize,
    pub failures: usize,
    pub prepare_p50_ms: f64,
    pub prepare_p95_ms: f64,
    pub prepare_p99_ms: f64,
    pub feedback_succeeded: Option<usize>,
    pub propose_succeeded: Option<usize>,
    pub inspect_succeeded: Option<usize>,
    pub persisted_feedback_rows: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BenchVerdict {
    /// One of `"passed"`, `"failed"`, `"invalid"`, or `"not_evaluated"`.
    pub status: &'static str,
    pub valid: bool,
    pub passed: bool,
    pub reasons: Vec<String>,
    pub warnings: Vec<String>,
}

pub fn evaluate_verdict(
    cfg: &CasConfig,
    env: &EnvironmentInfo,
    headroom: Option<&HeadroomEvaluation>,
    writes: &CasWriteStats,
    reads: &PrepareStats,
    mixed: Option<&PrepareStats>,
) -> BenchVerdict {
    let mut valid = true;
    let mut hard_failed = false;
    let mut unmeasured = false;
    let mut reasons = Vec::new();
    let mut warnings = Vec::new();

    let non_default = cfg.non_default_parameter_reasons();
    if !non_default.is_empty()
        || writes.attempts == 0
        || reads.requests == 0
        || (cfg.concurrent_mixed && mixed.is_none_or(|m| m.requests == 0))
    {
        valid = false;
        reasons.push("non_default_parameters".to_owned());
        reasons.extend(non_default);
        if writes.attempts == 0 {
            reasons.push("zero_write_attempts".to_owned());
        }
        if reads.requests == 0 {
            reasons.push("zero_read_requests".to_owned());
        }
        if cfg.concurrent_mixed && mixed.is_none_or(|m| m.requests == 0) {
            reasons.push("zero_mixed_requests".to_owned());
        }
    }

    if env.environment_below_contract {
        valid = false;
        reasons.push("environment_below_contract".to_owned());
    }

    match headroom {
        Some(h) => {
            if h.capacity_headroom_exhausted {
                valid = false;
                reasons.push("capacity_headroom_exhausted".to_owned());
            }
            if h.new_runs > MAX_NEW_RUNS_BUDGET {
                valid = false;
                reasons.push(format!(
                    "new_runs_exceeded_budget:{}>{MAX_NEW_RUNS_BUDGET}",
                    h.new_runs
                ));
            }
        }
        None => {
            unmeasured = true;
            reasons.push("unmeasured_metrics:capacity_counts".to_owned());
        }
    }

    match writes.lost_writes {
        MeasurableUsize::Measured(0) => {}
        MeasurableUsize::Measured(n) => {
            hard_failed = true;
            reasons.push(format!("lost_writes:{n}"));
        }
        MeasurableUsize::NotMeasured => {
            unmeasured = true;
            reasons.push("unmeasured_metrics:lost_writes".to_owned());
        }
    }
    match writes.deadlocks {
        MeasurableUsize::Measured(0) => {}
        MeasurableUsize::Measured(n) => {
            hard_failed = true;
            reasons.push(format!("deadlocks:{n}"));
        }
        MeasurableUsize::NotMeasured => {
            unmeasured = true;
            reasons.push("unmeasured_metrics:deadlocks".to_owned());
        }
    }

    if writes.attempts > 0 && writes.cp95_failure_upper > FAILURE_CP95_UPPER_LIMIT {
        hard_failed = true;
        reasons.push(format!(
            "failure_rate_cp95_exceeded:{:.6}>{FAILURE_CP95_UPPER_LIMIT}",
            writes.cp95_failure_upper
        ));
    }
    if writes.attempts == DEFAULT_ATTEMPTS && writes.final_failures > MAX_FAILURES_AT_5000 {
        hard_failed = true;
        reasons.push(format!(
            "final_failures_exceeded:{}>{MAX_FAILURES_AT_5000}",
            writes.final_failures
        ));
    }

    if reads.failures > 0 {
        hard_failed = true;
        reasons.push(format!("read_prepare_failures:{}", reads.failures));
    }
    if let Some(m) = mixed
        && m.failures > 0
    {
        hard_failed = true;
        reasons.push(format!("mixed_failures:{}", m.failures));
    }

    match writes.lock_held_p99_ms {
        MeasurableMs::NotMeasured => {
            unmeasured = true;
            reasons.push("unmeasured_metrics:lock_held_p99_ms".to_owned());
        }
        MeasurableMs::Measured(v) => {
            if env.macos_warning_only {
                if !v.is_finite() || v > MACOS_LOCK_HELD_P99_WARN_MS {
                    warnings.push(format!(
                        "macos_lock_held_p99_warn:{v:.3}>{MACOS_LOCK_HELD_P99_WARN_MS}"
                    ));
                }
            } else if !v.is_finite() || v > LINUX_LOCK_HELD_P99_LIMIT_MS {
                hard_failed = true;
                reasons.push(format!(
                    "lock_held_p99_exceeded:{v:.3}>{LINUX_LOCK_HELD_P99_LIMIT_MS}"
                ));
            }
        }
    }

    match writes.stage3_p99_ms {
        MeasurableMs::NotMeasured => {
            unmeasured = true;
            reasons.push("unmeasured_metrics:stage3_p99_ms".to_owned());
        }
        MeasurableMs::Measured(v) => {
            if env.macos_warning_only {
                if !v.is_finite() || v > MACOS_STAGE3_P99_WARN_MS {
                    warnings.push(format!(
                        "macos_stage3_p99_warn:{v:.3}>{MACOS_STAGE3_P99_WARN_MS}"
                    ));
                }
            } else if !v.is_finite() || v > LINUX_STAGE3_P99_LIMIT_MS {
                hard_failed = true;
                reasons.push(format!(
                    "stage3_p99_exceeded:{v:.3}>{LINUX_STAGE3_P99_LIMIT_MS}"
                ));
            }
        }
    }

    if env.macos_warning_only {
        if !writes.ingest_e2e_p99_ms.is_finite()
            || writes.ingest_e2e_p99_ms > LINUX_INGEST_E2E_P99_LIMIT_MS
        {
            warnings.push(format!(
                "macos_ingest_e2e_p99_warn:{:.3}>{LINUX_INGEST_E2E_P99_LIMIT_MS}",
                writes.ingest_e2e_p99_ms
            ));
        }
        reasons.push("macos_not_evaluated".to_owned());
    } else {
        if !writes.ingest_e2e_p99_ms.is_finite()
            || writes.ingest_e2e_p99_ms > LINUX_INGEST_E2E_P99_LIMIT_MS
        {
            hard_failed = true;
            reasons.push(format!(
                "ingest_e2e_p99_exceeded:{:.3}>{LINUX_INGEST_E2E_P99_LIMIT_MS}",
                writes.ingest_e2e_p99_ms
            ));
        }
        if reads.requests > 0
            && (!reads.prepare_p95_ms.is_finite()
                || reads.prepare_p95_ms > LINUX_PREPARE_P95_LIMIT_MS)
        {
            hard_failed = true;
            reasons.push(format!(
                "read_prepare_p95_exceeded:{:.3}>{LINUX_PREPARE_P95_LIMIT_MS}",
                reads.prepare_p95_ms
            ));
        }
        if let Some(m) = mixed
            && m.requests > 0
            && (!m.prepare_p95_ms.is_finite() || m.prepare_p95_ms > LINUX_PREPARE_P95_LIMIT_MS)
        {
            hard_failed = true;
            reasons.push(format!(
                "mixed_prepare_p95_exceeded:{:.3}>{LINUX_PREPARE_P95_LIMIT_MS}",
                m.prepare_p95_ms
            ));
        }
    }

    let (status, passed) = if !valid {
        ("invalid", false)
    } else if hard_failed {
        ("failed", false)
    } else if env.macos_warning_only || unmeasured || !env.authoritative_linux {
        ("not_evaluated", false)
    } else {
        ("passed", true)
    };

    BenchVerdict {
        status,
        valid,
        passed,
        reasons,
        warnings,
    }
}

fn json_ms(val: f64) -> Value {
    if val.is_finite() {
        json!((val * 1000.0).round() / 1000.0)
    } else {
        Value::Null
    }
}

struct ReportInputs<'a> {
    cfg: &'a CasConfig,
    env: &'a EnvironmentInfo,
    start: Option<CapacityCounts>,
    end: Option<CapacityCounts>,
    limits: CapacityLimits,
    headroom: Option<&'a HeadroomEvaluation>,
    writes: &'a CasWriteStats,
    reads: &'a PrepareStats,
    mixed: Option<&'a PrepareStats>,
    verdict: &'a BenchVerdict,
}

fn build_report(r: &ReportInputs<'_>) -> Value {
    let (cfg, env, limits, writes, reads, mixed, verdict) = (
        r.cfg, r.env, r.limits, r.writes, r.reads, r.mixed, r.verdict,
    );
    let capacity_counts = match (r.start, r.end, r.headroom) {
        (Some(start), Some(end), Some(headroom)) => json!({
            "start": { "runs": start.runs, "events": start.events, "skills": start.skills },
            "end": { "runs": end.runs, "events": end.events, "skills": end.skills },
            "limits": { "runs": limits.runs, "events": limits.events, "skills": limits.skills },
            "new_runs": headroom.new_runs,
            "headroom_limit_ratio": HEADROOM_RATIO_LIMIT,
            "max_ratio": (headroom.max_ratio * 10000.0).round() / 10000.0,
            "capacity_headroom_exhausted": headroom.capacity_headroom_exhausted,
            "exhausted_items": headroom.exhausted_items,
        }),
        _ => json!({
            "start": "not_measured",
            "end": "not_measured",
            "limits": { "runs": limits.runs, "events": limits.events, "skills": limits.skills },
            "new_runs": "not_measured",
            "headroom_limit_ratio": HEADROOM_RATIO_LIMIT,
            "max_ratio": "not_measured",
            "capacity_headroom_exhausted": "not_measured",
            "exhausted_items": [],
        }),
    };
    let new_lineage_ratio = if writes.attempts > 0 {
        ((writes.planned_new_lineages as f64 / writes.attempts as f64) * 10_000.0).round()
            / 10_000.0
    } else {
        0.0
    };
    json!({
        "schema_version": BENCH_REPORT_SCHEMA,
        "contract_verdict": verdict.status,
        "load_profile": cfg.load_profile.as_str(),
        "mode": cfg.mode.as_str(),
        "concurrent_mixed": cfg.concurrent_mixed,
        "environment": {
            "os": env.os,
            "arch": env.arch,
            "platform": env.platform,
            "vcpu_count": env.vcpu_count,
            "ram_gib": (env.ram_gib * 100.0).round() / 100.0,
            "authoritative_linux": env.authoritative_linux,
            "environment_below_contract": env.environment_below_contract,
            "macos_warning_only": env.macos_warning_only,
        },
        "capacity_counts": capacity_counts,
        "key_plan": {
            "preload_runs": cfg.preload_runs,
            "preload_ingests_per_run": DEFAULT_PRELOAD_INGESTS_PER_RUN,
            "preload_candidates_per_run": PRELOAD_CANDIDATE_BATCHES,
            "read_prepare_requests": cfg.read_requests,
            "read_prepare_keys": cfg.read_keys,
            "mixed_requests": if cfg.concurrent_mixed { cfg.mixed_requests } else { 0 },
            "mixed_prepare_keys": if cfg.concurrent_mixed { cfg.mixed_prepare_keys } else { 0 },
            "max_new_runs_budget": MAX_NEW_RUNS_BUDGET,
            "actors": cfg.actors,
        },
        "cas_writes": {
            "workers": writes.workers,
            "attempts": writes.attempts,
            "succeeded": writes.succeeded,
            "final_failures": writes.final_failures,
            "cp95_failure_upper_bound": (writes.cp95_failure_upper * 1_000_000.0).round() / 1_000_000.0,
            "max_allowed_failures_at_5000": MAX_FAILURES_AT_5000,
            "lost_writes": writes.lost_writes.to_json(),
            "deadlocks": writes.deadlocks.to_json(),
            "http_replay_verified_ingests": writes.http_replay_verified_ingests,
            "http_replay_lost_ingests": writes.http_replay_lost_ingests,
            "planned_hot_updates": writes.planned_hot_updates,
            "planned_warm_updates": writes.planned_warm_updates,
            "planned_new_lineages": writes.planned_new_lineages,
            "new_lineage_ratio": new_lineage_ratio,
            "lock_held_p50_ms": writes.lock_held_p50_ms.to_json(),
            "lock_held_p99_ms": writes.lock_held_p99_ms.to_json(),
            "lock_held_max_ms": writes.lock_held_max_ms.to_json(),
            "stage3_p50_ms": writes.stage3_p50_ms.to_json(),
            "stage3_p99_ms": writes.stage3_p99_ms.to_json(),
            "stage3_max_ms": writes.stage3_max_ms.to_json(),
            "ingest_e2e_p50_ms": json_ms(writes.ingest_e2e_p50_ms),
            "ingest_e2e_p99_ms": json_ms(writes.ingest_e2e_p99_ms),
            "ingest_e2e_max_ms": json_ms(writes.ingest_e2e_max_ms),
            "write_deadline_ms": cfg.write_deadline_ms,
            "ingest_deadline_ms": cfg.ingest_deadline_ms,
        },
        "reads": {
            "requests": reads.requests,
            "keys": reads.keys,
            "actors": reads.actors,
            "failures": reads.failures,
            "prepare_p50_ms": json_ms(reads.prepare_p50_ms),
            "prepare_p95_ms": json_ms(reads.prepare_p95_ms),
            "prepare_p99_ms": json_ms(reads.prepare_p99_ms),
        },
        "mixed": mixed.map(|m| json!({
            "requests": m.requests,
            "prepare_keys": m.keys,
            "actors": m.actors,
            "failures": m.failures,
            "prepare_p50_ms": json_ms(m.prepare_p50_ms),
            "prepare_p95_ms": json_ms(m.prepare_p95_ms),
            "prepare_p99_ms": json_ms(m.prepare_p99_ms),
            "feedback_succeeded": m.feedback_succeeded,
            "propose_succeeded": m.propose_succeeded,
            "inspect_succeeded": m.inspect_succeeded,
            "persisted_feedback_rows": m.persisted_feedback_rows,
        })),
        "thresholds": {
            "linux_lock_held_p99_ms": LINUX_LOCK_HELD_P99_LIMIT_MS,
            "linux_stage3_p99_ms": LINUX_STAGE3_P99_LIMIT_MS,
            "linux_ingest_e2e_p99_ms": LINUX_INGEST_E2E_P99_LIMIT_MS,
            "linux_prepare_p95_ms": LINUX_PREPARE_P95_LIMIT_MS,
            "macos_lock_held_p99_warn_ms": MACOS_LOCK_HELD_P99_WARN_MS,
            "macos_stage3_p99_warn_ms": MACOS_STAGE3_P99_WARN_MS,
            "macos_single_write_p99_warn_ms": MACOS_SINGLE_WRITE_P99_WARN_MS,
            "failure_cp95_upper_limit": FAILURE_CP95_UPPER_LIMIT,
            "lost_writes": 0,
            "deadlocks": 0,
        },
        "verdict": {
            "status": verdict.status,
            "valid": verdict.valid,
            "passed": verdict.passed,
            "reasons": verdict.reasons,
            "warnings": verdict.warnings,
        }
    })
}

fn padded_text(prefix: &str, bytes: usize) -> String {
    let mut s = String::with_capacity(bytes);
    s.push_str(prefix);
    while s.len() < bytes {
        s.push(' ');
        s.push_str("fact");
    }
    s.truncate(bytes);
    s
}

async fn read_storage_counts(store: &evo_storage::Store) -> Result<CapacityCounts, String> {
    let mut session = store.session().await.map_err(|e| format!("{e}"))?;
    let runs = session
        .capacity_used(CapacityItem::Run)
        .await
        .map_err(|e| format!("{e}"))?;
    let events = session
        .capacity_used(CapacityItem::Event)
        .await
        .map_err(|e| format!("{e}"))?;
    let skills = session
        .capacity_used(CapacityItem::Skill)
        .await
        .map_err(|e| format!("{e}"))?;
    Ok(CapacityCounts {
        runs,
        events,
        skills,
    })
}

fn bench_http_tool_source() -> ToolSourceV1 {
    let paths = [
        "/v1/tools/prepare",
        "/v1/tools/feedback",
        "/v1/tools/propose",
        "/v1/tools/inspect",
    ];
    ToolSourceV1 {
        schema_version: TOOL_SOURCE_SCHEMA.into(),
        domain: "http_protocol".into(),
        producer_id: "evo-http.typed_routes".into(),
        producer_version: "rsia.http_typed_routes.v1".into(),
        definitions: MODEL_TOOLS
            .into_iter()
            .zip(paths)
            .map(|(name, path)| {
                json!({
                    "name": name,
                    "path": path,
                    "method": "POST",
                    "input_schema": {"type": "object"}
                })
            })
            .collect(),
    }
}

async fn setup_bench_host_service(
    admin: &Context,
    host: &Context,
    store: &evo_storage::Store,
) -> Result<(HostService, CompleteHostPrepareConfig, ServiceRunMeta), String> {
    let original = json!({
        "schema_version": "rsia.host_reviewed_declarations.v1",
        "host": "reference-host",
        "host_version": "1.0.0",
        "declarations": [{
            "name": "model",
            "value_type": "string",
            "enum_values": [],
            "default": {"kind": "none"}
        }]
    });
    let source = ReviewedHostSourceEnvelopeV1 {
        schema_version: "rsia.host_source_envelope.v1".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        original_utf8: serde_json::to_string(&original).map_err(|e| format!("{e}"))?,
    };
    let registration = HostSurfaceRegistrationV2 {
        adapter_version: "1.0.0".into(),
        classifications: vec![HostSurfaceClassificationV2 {
            name: "model".into(),
            coverage: SurfaceCoverage::RuntimeOwned,
            mapped_field: None,
            consumer: None,
            reason: "runtime owned in benchmark fixture".into(),
            renamed_from: None,
            test_ref: None,
            capability: None,
        }],
        retired: vec![],
    };
    let surface = ReleaseStore::register_host_surface_from_source(
        admin,
        store,
        "bench-claude-surface",
        source,
        registration,
        None,
    )
    .await
    .map_err(|e| format!("register bench host surface: {e}"))?;

    let fs_read = BTreeSet::from(["fs_read".to_owned()]);
    let legacy = HostPrepareConfig {
        profile_id: "default".into(),
        system_snapshot: SystemSnapshot {
            schema_version: "rsia.system_snapshot.v2".into(),
            profile_id: "default".into(),
            host_id: surface.manifest.host,
            host_version: surface.manifest.host_version,
            model_id: "disabled".into(),
            tools: vec![],
            mandatory_context_digest: hash(b"bench-mandatory-context"),
        },
        host_surface_id: surface.id,
        host_capabilities: HostCapabilities {
            available: fs_read.clone(),
            granted: fs_read,
        },
        evolution_enabled: true,
        capability_level: CapabilityLevel::ToolOnly,
    };
    let prepare_cfg = CompleteHostPrepareConfig::from_producer(&legacy, bench_http_tool_source())
        .map_err(|e| format!("build prepare config: {e}"))?;
    let service = HostService::new(store.clone(), host.clone())
        .map_err(|e| format!("init HostService: {e}"))?;
    let meta = ServiceRunMeta {
        host_class: Some(BENCH_HOST_CLASS.to_owned()),
        ingress: Some(ServiceRunIngress::Http),
        ..ServiceRunMeta::default()
    };
    Ok((service, prepare_cfg, meta))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MixedOp {
    Prepare,
    Feedback,
    Propose,
    Inspect,
}

const MIXED_CYCLE: [MixedOp; 8] = [
    MixedOp::Prepare,
    MixedOp::Prepare,
    MixedOp::Prepare,
    MixedOp::Feedback,
    MixedOp::Prepare,
    MixedOp::Feedback,
    MixedOp::Propose,
    MixedOp::Inspect,
];

fn build_mixed_actor_schedules(requests: usize, num_actors: usize) -> Vec<Vec<MixedOp>> {
    let mut global = [0usize; 4];
    for g in 0..requests {
        match MIXED_CYCLE[g % MIXED_CYCLE.len()] {
            MixedOp::Prepare => global[0] += 1,
            MixedOp::Feedback => global[1] += 1,
            MixedOp::Propose => global[2] += 1,
            MixedOp::Inspect => global[3] += 1,
        }
    }
    let mut per_actor = vec![[0usize; 4]; num_actors];
    let mut cursor = 0usize;
    for (op_idx, &total) in global.iter().enumerate() {
        for _ in 0..total {
            per_actor[cursor][op_idx] += 1;
            cursor = (cursor + 1) % num_actors;
        }
    }
    per_actor
        .into_iter()
        .map(|mut rem| {
            let total: usize = rem.iter().sum();
            let mut ops = Vec::with_capacity(total);
            while ops.len() < total {
                for &op in &MIXED_CYCLE {
                    let slot = match op {
                        MixedOp::Prepare => 0,
                        MixedOp::Feedback => 1,
                        MixedOp::Propose => 2,
                        MixedOp::Inspect => 3,
                    };
                    if rem[slot] > 0 {
                        rem[slot] -= 1;
                        ops.push(op);
                    }
                }
            }
            ops
        })
        .collect()
}

/// Runs the ephemeral storage-backed CAS benchmark using the production
/// [`ExtractionPermit::acquire`] kill-switch and real `evo_engine::HostService`
/// entry points for all `prepare` and mixed four-tool operations.
pub async fn run_storage_cas(cfg: &CasConfig) -> Result<(Value, bool), String> {
    run_storage_cas_with_permit(cfg, ExtractionPermit::acquire).await
}

/// Integration-test entry point accepting an explicit permit provider while
/// keeping production `src/` free of any kill-switch bypass.
#[doc(hidden)]
pub async fn run_storage_cas_with_permit(
    cfg: &CasConfig,
    permit_fn: fn() -> Option<ExtractionPermit>,
) -> Result<(Value, bool), String> {
    let env = detect_environment();
    let limits = CapacityLimits::default();
    let (_dir, store) = crate::capacity::fresh_store()
        .await
        .map_err(|e| format!("fresh_store failed: {e}"))?;

    // Fail closed immediately when extraction kill-switch is closed.
    if permit_fn().is_none() {
        store.close().await;
        return Err("extraction_disabled: EXTRACTION_RULES_FINAL is false".to_owned());
    }

    let admin = Context::new("bench", "bench-admin", Role::Admin).map_err(|e| format!("{e}"))?;
    let host = Context::new("bench", "bench-host", Role::Host).map_err(|e| format!("{e}"))?;
    let agents: Vec<Context> = (0..cfg.actors)
        .map(|a| {
            Context::new("bench", format!("bench-agent-{a}"), Role::Agent)
                .map_err(|e| format!("{e}"))
        })
        .collect::<Result<Vec<_>, _>>()?;

    // 1) Set up real HostService + reviewed host surface and create/enable 2 memory banks.
    let (service, prepare_cfg, run_meta) = setup_bench_host_service(&admin, &host, &store).await?;

    let mut banks: Vec<(String, String)> = Vec::with_capacity(2);
    {
        let mut session = store
            .registered_blob_write_session()
            .await
            .map_err(|e| format!("{e}"))?;
        for b in 0..2 {
            let bank = session
                .create_memory_bank(
                    &admin,
                    InstanceKind::PersistentDev,
                    &CreateBankRequest {
                        request_key: format!("bench-bank-create-{b}"),
                        repo_id: format!("bench-repo-{b}"),
                        bank_label: "main".into(),
                        data_use: DataUse::Development,
                    },
                )
                .await
                .map_err(|e| format!("create bank {b}: {e}"))?;
            session
                .configure_memory_bank(
                    &admin,
                    &ConfigureBankRequest {
                        request_key: format!("bench-bank-cfg-{b}"),
                        bank_id: bank.bank_id.clone(),
                        allow_host_scope_promotion: None,
                        extraction_enabled: Some(true),
                    },
                )
                .await
                .map_err(|e| format!("configure bank {b}: {e}"))?;
            banks.push((bank.bank_id, bank.bank_epoch_id));
        }
        session.commit().await.map_err(|e| format!("{e}"))?;
    }

    // 2) Full-capacity fixture if selected (before start counts), seeded through Store's single-connection Session.
    let mut bank_signals: Vec<Vec<String>> = if cfg.load_profile == LoadProfile::A1FullCapacity {
        let mut session = store
            .registered_blob_write_session()
            .await
            .map_err(|e| format!("fixture write session: {e}"))?;
        let signals = session
            .seed_d45_full_capacity_fixture(
                &admin,
                BENCH_HOST_CLASS,
                &banks,
                FullCapacityFixtureSpec {
                    unarchived_runs: cfg.full_capacity_runs,
                    shared_active_per_bank: cfg.full_capacity_shared_active,
                    session_active_per_bank: cfg.full_capacity_session_active,
                    inactive_postings_per_bank: cfg.full_capacity_inactive_postings,
                    total_records_per_bank: cfg.full_capacity_total_records,
                },
            )
            .await
            .map_err(|e| format!("seed full-capacity fixture: {e}"))?;
        session
            .commit()
            .await
            .map_err(|e| format!("fixture commit: {e}"))?;
        signals
    } else {
        vec![Vec::new(), Vec::new()]
    };

    let start_counts = read_storage_counts(&store).await?;

    // 3) Preload runs through real HostService::prepare_complete_with_meta;
    //    in non-full-capacity mode also ingest 4 batches of [16, 16, 16, 2] = 50 active records/run.
    let mut preload_run_ids: Vec<Vec<String>> = vec![Vec::new(), Vec::new()];
    let summary_200 = padded_text("preload active fact summary", SUMMARY_BYTES);
    let details_1000 = padded_text("preload active fact details", OWN_DETAILS_BYTES);
    for r in 0..cfg.preload_runs {
        let actor_ctx = &agents[r % agents.len()];
        let prepared = service
            .prepare_complete_with_meta(
                actor_ctx,
                Prepare {
                    request_key: format!("bench-preload-{r:04}"),
                    goal: "d45 preload run".into(),
                    capabilities: vec![],
                },
                &prepare_cfg,
                run_meta.clone(),
            )
            .await
            .map_err(|e| format!("preload prepare {r}: {e}"))?;
        preload_run_ids[r % 2].push(prepared.run.id);
    }

    if cfg.load_profile != LoadProfile::A1FullCapacity {
        for (b, runs) in preload_run_ids.iter().enumerate() {
            let (bank_id, epoch_id) = &banks[b];
            for (r_idx, run_id) in runs.iter().enumerate() {
                for (batch_idx, &count) in PRELOAD_CANDIDATE_BATCHES.iter().enumerate() {
                    let permit = permit_fn().ok_or_else(|| {
                        "extraction_disabled: EXTRACTION_RULES_FINAL is false".to_owned()
                    })?;
                    let mut candidates = Vec::with_capacity(count);
                    for c in 0..count {
                        let sig =
                            hash(format!("preload-sig-{b}-{r_idx}-{batch_idx}-{c}").as_bytes());
                        bank_signals[b].push(sig.clone());
                        candidates.push(IngestCandidate {
                            signal_sha256: sig,
                            narrative_summary: summary_200.clone(),
                            own_details: Some(details_1000.clone()),
                        });
                    }
                    let mut session = store
                        .registered_blob_write_session()
                        .await
                        .map_err(|e| format!("{e}"))?;
                    session
                        .ingest_memory_trace(
                            permit,
                            &host,
                            &IngestInput {
                                bank_id: bank_id.clone(),
                                bank_epoch_id: epoch_id.clone(),
                                ingest_id: format!("preload-ing-{b}-{r_idx}-{batch_idx}"),
                                run_id: run_id.clone(),
                                scope_id: "project".into(),
                                role_tag: "coder".into(),
                                payload_sha256: hash(
                                    format!("preload-pay-{b}-{r_idx}-{batch_idx}").as_bytes(),
                                ),
                                actor_host: "bench-host".into(),
                                actor_host_class: BENCH_HOST_CLASS.into(),
                                echo_spans_json: "[]".into(),
                                echo_spans_truncated: false,
                                redactions: Default::default(),
                                gap_reasons: Vec::new(),
                                candidates,
                                code_round: None,
                            },
                        )
                        .await
                        .map_err(|e| format!("preload ingest: {e}"))?;
                    session.commit().await.map_err(|e| format!("{e}"))?;
                }
            }
        }
    }

    // 4) Run 16-worker CAS writes + concurrent real-HostService reads (+ optional concurrent mixed).
    let banks_arc = Arc::new(banks.clone());
    let signals_arc = Arc::new(bank_signals);
    let runs_arc = Arc::new(preload_run_ids);
    let next_attempt = Arc::new(AtomicUsize::new(0));
    let total_attempts = cfg.attempts;
    let write_deadline = Duration::from_millis(cfg.write_deadline_ms);
    let ingest_deadline = Duration::from_millis(cfg.ingest_deadline_ms);
    let write_deadline_ms_f = cfg.write_deadline_ms as f64;
    let ingest_deadline_ms_f = cfg.ingest_deadline_ms as f64;

    let mut write_handles = Vec::with_capacity(cfg.workers);
    for worker_id in 0..cfg.workers {
        let store = store.clone();
        let host = host.clone();
        let banks = banks_arc.clone();
        let signals = signals_arc.clone();
        let runs = runs_arc.clone();
        let counter = next_attempt.clone();
        let handle = tokio::spawn(async move {
            let mut lock_ms = Vec::new();
            let mut stage3_ms = Vec::new();
            let mut e2e_ms = Vec::new();
            let mut committed_ingests: Vec<(String, String, String)> = Vec::new();
            let mut failures = 0usize;
            let mut deadlocks = 0usize;
            let mut hot_count = 0usize;
            let mut warm_count = 0usize;
            let mut new_count = 0usize;

            loop {
                let idx = counter.fetch_add(1, Ordering::Relaxed);
                if idx >= total_attempts {
                    break;
                }
                let bank_idx = idx % 2;
                let (bank_id, epoch_id) = &banks[bank_idx];
                let existing = &signals[bank_idx];
                let run_pool = if !runs[bank_idx].is_empty() {
                    &runs[bank_idx]
                } else {
                    &runs[0]
                };
                let run_id = run_pool[idx % run_pool.len()].clone();

                let (_, plan_kind) = plan_write_attempt(idx, existing.len());
                let sig = match plan_kind {
                    WritePlanKind::HotUpdate { hot_slot } if !existing.is_empty() => {
                        hot_count += 1;
                        existing[hot_slot % existing.len()].clone()
                    }
                    WritePlanKind::WarmUpdate { existing_slot } if !existing.is_empty() => {
                        warm_count += 1;
                        existing[existing_slot % existing.len()].clone()
                    }
                    WritePlanKind::NewLineage { new_slot } => {
                        new_count += 1;
                        hash(format!("cas-new-{bank_idx}-{new_slot}").as_bytes())
                    }
                    _ => {
                        new_count += 1;
                        hash(format!("cas-fallback-{bank_idx}-{idx}").as_bytes())
                    }
                };

                let ingest_id = format!("cas-w{worker_id}-a{idx}");
                let summary = padded_text(&format!("cas update {idx}"), SUMMARY_BYTES);
                let details = padded_text(&format!("cas detail {idx}"), OWN_DETAILS_BYTES);
                let input = IngestInput {
                    bank_id: bank_id.clone(),
                    bank_epoch_id: epoch_id.clone(),
                    ingest_id: ingest_id.clone(),
                    run_id,
                    scope_id: "project".into(),
                    role_tag: "coder".into(),
                    payload_sha256: hash(format!("cas-pay-{idx}").as_bytes()),
                    actor_host: "bench-host".into(),
                    actor_host_class: BENCH_HOST_CLASS.into(),
                    echo_spans_json: "[]".into(),
                    echo_spans_truncated: false,
                    redactions: Default::default(),
                    gap_reasons: Vec::new(),
                    candidates: vec![IngestCandidate {
                        signal_sha256: sig,
                        narrative_summary: summary,
                        own_details: Some(details),
                    }],
                    code_round: None,
                };

                let e2e_start = Instant::now();
                let stage3_start = Instant::now();
                let mut ok = false;
                loop {
                    if stage3_start.elapsed() > write_deadline
                        || e2e_start.elapsed() > ingest_deadline
                    {
                        break;
                    }
                    let Some(permit) = permit_fn() else {
                        break;
                    };
                    let remaining = write_deadline.saturating_sub(stage3_start.elapsed());
                    let sess_res =
                        tokio::time::timeout(remaining, store.registered_blob_write_session())
                            .await;
                    let Ok(Ok(mut session)) = sess_res else {
                        break;
                    };
                    let lock_start = Instant::now();
                    let res = session.ingest_memory_trace(permit, &host, &input).await;
                    match res {
                        Ok(_) => match session.commit().await {
                            Ok(()) => {
                                let l_ms = lock_start.elapsed().as_secs_f64() * 1_000.0;
                                let s3_ms = stage3_start.elapsed().as_secs_f64() * 1_000.0;
                                let total_ms = e2e_start.elapsed().as_secs_f64() * 1_000.0;
                                committed_ingests.push((
                                    bank_id.clone(),
                                    epoch_id.clone(),
                                    ingest_id.clone(),
                                ));
                                if s3_ms <= write_deadline_ms_f && total_ms <= ingest_deadline_ms_f
                                {
                                    lock_ms.push(l_ms);
                                    stage3_ms.push(s3_ms);
                                    e2e_ms.push(total_ms);
                                    ok = true;
                                }
                                break;
                            }
                            Err(Error::Internal) => {
                                tokio::task::yield_now().await;
                                continue;
                            }
                            Err(_) => {
                                deadlocks += 1;
                                break;
                            }
                        },
                        Err(MemoryError::Refused(refusal))
                            if refusal.code == "memory_lineage_conflict" =>
                        {
                            tokio::task::yield_now().await;
                            continue;
                        }
                        Err(_) => {
                            break;
                        }
                    }
                }
                if !ok {
                    failures += 1;
                }
            }
            (
                lock_ms,
                stage3_ms,
                e2e_ms,
                committed_ingests,
                failures,
                deadlocks,
                hot_count,
                warm_count,
                new_count,
            )
        });
        write_handles.push(handle);
    }

    // Concurrent read-prepare key-plan worker calling REAL HostService::prepare_complete_with_meta.
    let read_service = service.clone();
    let read_agents = agents.clone();
    let read_prepare_cfg = prepare_cfg.clone();
    let read_run_meta = run_meta.clone();
    let read_requests = cfg.read_requests;
    let read_keys = cfg.read_keys;
    let actors = cfg.actors;
    let read_handle = tokio::spawn(async move {
        let mut key_to_run: BTreeMap<(usize, String), String> = BTreeMap::new();
        let mut latencies = Vec::with_capacity(read_requests);
        let mut failures = 0usize;
        for i in 0..read_requests {
            let (actor, key) = read_prepare_key(actors, read_keys, i);
            let agent = &read_agents[actor];
            let start = Instant::now();
            match read_service
                .prepare_complete_with_meta(
                    agent,
                    Prepare {
                        request_key: key.clone(),
                        goal: "d45 read prepare".into(),
                        capabilities: vec![],
                    },
                    &read_prepare_cfg,
                    read_run_meta.clone(),
                )
                .await
            {
                Ok(prepared) => {
                    let elapsed = start.elapsed().as_secs_f64() * 1_000.0;
                    if prepared.run.owner != agent.actor() {
                        failures += 1;
                        continue;
                    }
                    if let Some(prev) = key_to_run.get(&(actor, key.clone())) {
                        if prev != &prepared.run.id {
                            failures += 1;
                            continue;
                        }
                    } else {
                        key_to_run.insert((actor, key), prepared.run.id);
                    }
                    latencies.push(elapsed);
                }
                Err(_) => failures += 1,
            }
        }
        PrepareStats {
            requests: read_requests,
            keys: read_keys,
            actors,
            failures,
            prepare_p50_ms: nearest_rank_ms(&latencies, failures, 50),
            prepare_p95_ms: nearest_rank_ms(&latencies, failures, 95),
            prepare_p99_ms: nearest_rank_ms(&latencies, failures, 99),
            feedback_succeeded: None,
            propose_succeeded: None,
            inspect_succeeded: None,
            persisted_feedback_rows: None,
        }
    });

    // Optional concurrent Phase-1 mixed workload calling REAL HostService entry points
    // (`prepare_complete_with_meta`, `feedback`, `propose`, `inspect`).
    let mixed_handle = if cfg.concurrent_mixed {
        let mixed_service = service.clone();
        let mixed_agents = agents.clone();
        let mixed_prepare_cfg = prepare_cfg.clone();
        let mixed_run_meta = run_meta.clone();
        let mixed_requests = cfg.mixed_requests;
        let mixed_keys = cfg.mixed_prepare_keys;
        Some(tokio::spawn(async move {
            let schedules = build_mixed_actor_schedules(mixed_requests, actors);
            let mut actor_handles = Vec::with_capacity(actors);
            for (actor_idx, ops) in schedules.into_iter().enumerate() {
                let svc = mixed_service.clone();
                let agent = mixed_agents[actor_idx].clone();
                let pcfg = mixed_prepare_cfg.clone();
                let rmeta = mixed_run_meta.clone();
                let per_actor_keys = (mixed_keys / actors).max(1);
                actor_handles.push(tokio::spawn(async move {
                    let mut prep_latencies = Vec::new();
                    let mut prep_failures = 0usize;
                    let mut total_failures = 0usize;
                    let mut fb_ok = 0usize;
                    let mut prop_ok = 0usize;
                    let mut insp_ok = 0usize;
                    let mut prep_seq = 0usize;
                    let mut op_seq = 0usize;
                    let mut key_runs: BTreeMap<String, (String, String)> = BTreeMap::new();
                    let mut last_prepared: Option<(String, String)> = None;
                    for op in ops {
                        op_seq += 1;
                        match op {
                            MixedOp::Prepare => {
                                let slot = prep_seq % per_actor_keys;
                                prep_seq += 1;
                                let key = format!("bench-m-{actor_idx}-{slot}");
                                let start = Instant::now();
                                match svc
                                    .prepare_complete_with_meta(
                                        &agent,
                                        Prepare {
                                            request_key: key.clone(),
                                            goal: "d45 mixed prepare".into(),
                                            capabilities: vec![],
                                        },
                                        &pcfg,
                                        rmeta.clone(),
                                    )
                                    .await
                                {
                                    Ok(prepared) => {
                                        let elapsed = start.elapsed().as_secs_f64() * 1_000.0;
                                        if prepared.run.owner != agent.actor() {
                                            prep_failures += 1;
                                            total_failures += 1;
                                            continue;
                                        }
                                        if let Some((prev_run, _)) = key_runs.get(&key) {
                                            if prev_run != &prepared.run.id {
                                                prep_failures += 1;
                                                total_failures += 1;
                                                continue;
                                            }
                                        } else {
                                            key_runs.insert(
                                                key,
                                                (
                                                    prepared.run.id.clone(),
                                                    prepared.run.snapshot_id.clone(),
                                                ),
                                            );
                                        }
                                        last_prepared =
                                            Some((prepared.run.id, prepared.run.snapshot_id));
                                        prep_latencies.push(elapsed);
                                    }
                                    Err(_) => {
                                        prep_failures += 1;
                                        total_failures += 1;
                                    }
                                }
                            }
                            MixedOp::Feedback => {
                                let Some((ref run_id, _)) = last_prepared else {
                                    total_failures += 1;
                                    continue;
                                };
                                match svc
                                    .feedback(
                                        &agent,
                                        Feedback {
                                            request_key: format!("bench-fb-{actor_idx}-{op_seq}"),
                                            run_id: run_id.clone(),
                                            outcome: Outcome::Success,
                                            details: "d45 mixed feedback".into(),
                                            failure_class: FailureClass::default(),
                                        },
                                    )
                                    .await
                                {
                                    Ok(rec)
                                        if rec.owner == agent.actor()
                                            && rec.request.run_id == *run_id =>
                                    {
                                        fb_ok += 1;
                                    }
                                    _ => total_failures += 1,
                                }
                            }
                            MixedOp::Propose => {
                                let Some((ref run_id, ref snapshot_id)) = last_prepared else {
                                    total_failures += 1;
                                    continue;
                                };
                                match svc
                                    .propose(
                                        &agent,
                                        Proposal {
                                            request_key: format!("bench-pr-{actor_idx}-{op_seq}"),
                                            run_id: run_id.clone(),
                                            kind: ArtifactKind::Skill,
                                            parent_snapshot: snapshot_id.clone(),
                                            hypothesis: "d45 mixed skill hypothesis".into(),
                                            applicability: "d45 mixed benchmark".into(),
                                            counterexample: "non-benchmark execution".into(),
                                            content: format!("skill body {actor_idx}-{op_seq}"),
                                            evidence_refs: vec![],
                                            required_capabilities: vec![],
                                            dependencies: vec![],
                                        },
                                    )
                                    .await
                                {
                                    Ok(cand) if cand.owner == agent.actor() => {
                                        prop_ok += 1;
                                    }
                                    _ => total_failures += 1,
                                }
                            }
                            MixedOp::Inspect => {
                                let Some((ref run_id, _)) = last_prepared else {
                                    total_failures += 1;
                                    continue;
                                };
                                match svc
                                    .inspect(
                                        &agent,
                                        Inspect {
                                            kind: EntityKind::Run,
                                            id: run_id.clone(),
                                        },
                                    )
                                    .await
                                {
                                    Ok(val)
                                        if val.get("id").and_then(Value::as_str)
                                            == Some(run_id.as_str())
                                            && val.get("owner").and_then(Value::as_str)
                                                == Some(agent.actor()) =>
                                    {
                                        insp_ok += 1;
                                    }
                                    _ => total_failures += 1,
                                }
                            }
                        }
                    }
                    (
                        prep_latencies,
                        prep_failures,
                        total_failures,
                        fb_ok,
                        prop_ok,
                        insp_ok,
                    )
                }));
            }
            let mut all_prep_latencies = Vec::new();
            let mut all_prep_failures = 0usize;
            let mut all_failures = 0usize;
            let mut all_fb_ok = 0usize;
            let mut all_prop_ok = 0usize;
            let mut all_insp_ok = 0usize;
            for h in actor_handles {
                match h.await {
                    Ok((lats, pfail, tfail, fb, prop, insp)) => {
                        all_prep_latencies.extend(lats);
                        all_prep_failures += pfail;
                        all_failures += tfail;
                        all_fb_ok += fb;
                        all_prop_ok += prop;
                        all_insp_ok += insp;
                    }
                    Err(_) => {
                        all_prep_failures += 1;
                        all_failures += 1;
                    }
                }
            }
            PrepareStats {
                requests: mixed_requests,
                keys: mixed_keys,
                actors,
                failures: all_failures,
                prepare_p50_ms: nearest_rank_ms(&all_prep_latencies, all_prep_failures, 50),
                prepare_p95_ms: nearest_rank_ms(&all_prep_latencies, all_prep_failures, 95),
                prepare_p99_ms: nearest_rank_ms(&all_prep_latencies, all_prep_failures, 99),
                feedback_succeeded: Some(all_fb_ok),
                propose_succeeded: Some(all_prop_ok),
                inspect_succeeded: Some(all_insp_ok),
                persisted_feedback_rows: None,
            }
        }))
    } else {
        None
    };

    let mut all_lock_ms = Vec::with_capacity(total_attempts);
    let mut all_stage3_ms = Vec::with_capacity(total_attempts);
    let mut all_e2e_ms = Vec::with_capacity(total_attempts);
    let mut all_committed: Vec<(String, String, String)> = Vec::with_capacity(total_attempts);
    let mut final_failures = 0usize;
    let mut deadlocks = 0usize;
    let mut planned_hot_updates = 0usize;
    let mut planned_warm_updates = 0usize;
    let mut planned_new_lineages = 0usize;

    for h in write_handles {
        let (l, s3, e2e, committed, fail, dl, hot, warm, new_l) =
            h.await.map_err(|e| format!("worker join: {e}"))?;
        all_lock_ms.extend(l);
        all_stage3_ms.extend(s3);
        all_e2e_ms.extend(e2e);
        all_committed.extend(committed);
        final_failures += fail;
        deadlocks += dl;
        planned_hot_updates += hot;
        planned_warm_updates += warm;
        planned_new_lineages += new_l;
    }

    let reads = read_handle.await.map_err(|e| format!("read join: {e}"))?;
    let mut mixed = match mixed_handle {
        Some(h) => Some(h.await.map_err(|e| format!("mixed join: {e}"))?),
        None => None,
    };

    // 5) Verify zero lost writes by checking every acknowledged ingest exists durably,
    //    verifying `memory_banks` counters equal exact SQL counts (`plan2:A1-13`),
    //    and recording real persisted feedback rows through Store's single-connection Session.
    let verif = {
        let mut session = store
            .session()
            .await
            .map_err(|e| format!("verify session: {e}"))?;
        let v = session
            .verify_d45_cas_integrity(&admin, &banks, &all_committed)
            .await
            .map_err(|e| format!("verify cas integrity: {e}"))?;
        session
            .commit()
            .await
            .map_err(|e| format!("verify session commit: {e}"))?;
        v
    };
    if let Some(ref mut m) = mixed {
        m.persisted_feedback_rows = Some(verif.persisted_feedback_rows);
    }
    let lost_writes = verif.missing_ingests.saturating_add(verif.mismatched_banks);

    let end_counts = read_storage_counts(&store).await?;
    store.close().await;

    let write_stats = CasWriteStats {
        workers: cfg.workers,
        attempts: total_attempts,
        succeeded: total_attempts.saturating_sub(final_failures),
        final_failures,
        cp95_failure_upper: clopper_pearson_upper_95(final_failures, total_attempts),
        lost_writes: MeasurableUsize::Measured(lost_writes),
        deadlocks: MeasurableUsize::Measured(deadlocks),
        lock_held_p50_ms: MeasurableMs::Measured(nearest_rank_ms(&all_lock_ms, final_failures, 50)),
        lock_held_p99_ms: MeasurableMs::Measured(nearest_rank_ms(&all_lock_ms, final_failures, 99)),
        lock_held_max_ms: MeasurableMs::Measured(nearest_rank_ms(
            &all_lock_ms,
            final_failures,
            100,
        )),
        stage3_p50_ms: MeasurableMs::Measured(nearest_rank_ms(&all_stage3_ms, final_failures, 50)),
        stage3_p99_ms: MeasurableMs::Measured(nearest_rank_ms(&all_stage3_ms, final_failures, 99)),
        stage3_max_ms: MeasurableMs::Measured(nearest_rank_ms(&all_stage3_ms, final_failures, 100)),
        ingest_e2e_p50_ms: nearest_rank_ms(&all_e2e_ms, final_failures, 50),
        ingest_e2e_p99_ms: nearest_rank_ms(&all_e2e_ms, final_failures, 99),
        ingest_e2e_max_ms: nearest_rank_ms(&all_e2e_ms, final_failures, 100),
        planned_hot_updates,
        planned_warm_updates,
        planned_new_lineages,
        http_replay_verified_ingests: None,
        http_replay_lost_ingests: None,
    };

    let headroom = evaluate_capacity_headroom(start_counts, end_counts, limits);
    let verdict = evaluate_verdict(
        cfg,
        &env,
        Some(&headroom),
        &write_stats,
        &reads,
        mixed.as_ref(),
    );
    let report = build_report(&ReportInputs {
        cfg,
        env: &env,
        start: Some(start_counts),
        end: Some(end_counts),
        limits,
        headroom: Some(&headroom),
        writes: &write_stats,
        reads: &reads,
        mixed: mixed.as_ref(),
        verdict: &verdict,
    });
    Ok((report, verdict.passed))
}

struct LoopbackHttpClient {
    endpoint: LoopbackEndpoint,
    bearer_token: String,
    stream: Option<TcpStream>,
}

struct LoopbackHttpResponse {
    status: u16,
    body_bytes: usize,
    exceeded_read_cap: bool,
    body: Vec<u8>,
}

impl LoopbackHttpClient {
    fn new(endpoint: LoopbackEndpoint, bearer_token: String) -> Self {
        Self {
            endpoint,
            bearer_token,
            stream: None,
        }
    }

    fn connect(&mut self) -> Result<(), String> {
        let stream = TcpStream::connect_timeout(&self.endpoint.addr, HTTP_IO_TIMEOUT)
            .map_err(|e| format!("connect failed: {e}"))?;
        let _ = stream.set_read_timeout(Some(HTTP_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(HTTP_IO_TIMEOUT));
        let _ = stream.set_nodelay(true);
        self.stream = Some(stream);
        Ok(())
    }

    fn request(
        &mut self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<LoopbackHttpResponse, String> {
        for attempt in 0..2 {
            let reused = self.stream.is_some();
            if !reused {
                self.connect()?;
            }
            match self.request_once(method, path, body) {
                Ok(resp) => return Ok(resp),
                Err(_) if attempt == 0 && reused => self.stream = None,
                Err(e) => {
                    self.stream = None;
                    return Err(e);
                }
            }
        }
        Err("unreachable".to_owned())
    }

    fn request_once(
        &mut self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<LoopbackHttpResponse, String> {
        let stream = self.stream.as_mut().ok_or_else(|| "no stream".to_owned())?;
        let req = match body {
            Some(payload) => format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{payload}",
                self.endpoint.host_header,
                self.bearer_token,
                payload.len()
            ),
            None => format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nConnection: keep-alive\r\n\r\n",
                self.endpoint.host_header, self.bearer_token
            ),
        };
        stream
            .write_all(req.as_bytes())
            .and_then(|_| stream.flush())
            .map_err(|e| format!("write failed: {e}"))?;

        let cloned = stream
            .try_clone()
            .map_err(|e| format!("clone failed: {e}"))?;
        let mut reader = BufReader::new(cloned);
        let mut status_line = String::new();
        if reader
            .read_line(&mut status_line)
            .map_err(|e| format!("status read: {e}"))?
            == 0
        {
            return Err("unexpected EOF".to_owned());
        }
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("malformed status: {}", status_line.trim()))?;

        let mut content_length: Option<usize> = None;
        let mut close_after = false;
        loop {
            let mut line = String::new();
            if reader
                .read_line(&mut line)
                .map_err(|e| format!("header read: {e}"))?
                == 0
            {
                return Err("unexpected EOF in headers".to_owned());
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vl = v.trim();
                if kl == "content-length" {
                    content_length = vl.parse().ok();
                } else if kl == "connection" && vl.eq_ignore_ascii_case("close") {
                    close_after = true;
                }
            }
        }

        let (body_bytes, exceeded_read_cap, body) = if let Some(len) = content_length {
            if len > HTTP_BODY_CAP {
                self.stream = None;
                return Ok(LoopbackHttpResponse {
                    status,
                    body_bytes: len,
                    exceeded_read_cap: true,
                    body: Vec::new(),
                });
            }
            let mut buf = vec![0u8; len];
            reader
                .read_exact(&mut buf)
                .map_err(|e| format!("body read: {e}"))?;
            (len, false, buf)
        } else {
            close_after = true;
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let mut total = 0usize;
            let mut exceeded = false;
            loop {
                let n = reader
                    .read(&mut chunk)
                    .map_err(|e| format!("eof body read: {e}"))?;
                if n == 0 {
                    break;
                }
                total = total.saturating_add(n);
                if total > HTTP_BODY_CAP {
                    exceeded = true;
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            (total, exceeded, buf)
        };

        if close_after || exceeded_read_cap {
            self.stream = None;
        }
        Ok(LoopbackHttpResponse {
            status,
            body_bytes,
            exceeded_read_cap,
            body,
        })
    }
}

/// Strictly parses `capacity.{runs,events,skills}` from a `GET /v1/health` JSON
/// body. Never falls back to `0` when the field is absent.
pub fn parse_http_health_capacity_counts(body: &[u8]) -> Result<CapacityCounts, String> {
    let val: Value =
        serde_json::from_slice(body).map_err(|e| format!("GET /v1/health invalid JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "GET /v1/health response must be a JSON object".to_owned())?;
    let cap = obj
        .get("capacity")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            "GET /v1/health response missing required object field `capacity` (runs, events, skills)"
                .to_owned()
        })?;
    let runs = cap
        .get("runs")
        .and_then(Value::as_u64)
        .ok_or_else(|| "GET /v1/health response missing integer `capacity.runs`".to_owned())?;
    let events = cap
        .get("events")
        .and_then(Value::as_u64)
        .ok_or_else(|| "GET /v1/health response missing integer `capacity.events`".to_owned())?;
    let skills = cap
        .get("skills")
        .and_then(Value::as_u64)
        .ok_or_else(|| "GET /v1/health response missing integer `capacity.skills`".to_owned())?;
    Ok(CapacityCounts {
        runs,
        events,
        skills,
    })
}

fn fetch_http_capacity_counts(client: &mut LoopbackHttpClient) -> Result<CapacityCounts, String> {
    let resp = client.request("GET", "/v1/health", None)?;
    if resp.status != 200 {
        return Err(format!("GET /v1/health returned HTTP {}", resp.status));
    }
    if resp.exceeded_read_cap {
        return Err("GET /v1/health response exceeded read cap".to_owned());
    }
    parse_http_health_capacity_counts(&resp.body)
}

fn verify_v2_health_caller(
    client: &mut LoopbackHttpClient,
    expected_role: &str,
) -> Result<String, String> {
    let resp = client.request("GET", "/v2/health", None)?;
    if resp.status != 200 {
        return Err(format!(
            "GET /v2/health for role `{expected_role}` returned HTTP {}",
            resp.status
        ));
    }
    let val: Value =
        serde_json::from_slice(&resp.body).map_err(|e| format!("GET /v2/health JSON: {e}"))?;
    let caller = val
        .as_object()
        .and_then(|o| o.get("caller"))
        .and_then(Value::as_object)
        .ok_or_else(|| "GET /v2/health missing authenticated `caller` object".to_owned())?;
    let role = caller
        .get("role")
        .and_then(Value::as_str)
        .ok_or_else(|| "GET /v2/health missing `caller.role`".to_owned())?;
    if role != expected_role {
        return Err(format!(
            "GET /v2/health caller role mismatch: expected `{expected_role}`, got `{role}`"
        ));
    }
    let actor = caller
        .get("actor")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "GET /v2/health missing non-empty `caller.actor`".to_owned())?;
    Ok(actor.to_owned())
}

pub fn parse_create_bank_response(body: &[u8]) -> Result<(String, String), String> {
    let val: Value = serde_json::from_slice(body)
        .map_err(|e| format!("memory.bank.create invalid JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "memory.bank.create response must be a JSON object".to_owned())?;
    let bank_id = obj
        .get("bank_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "memory.bank.create response missing non-empty `bank_id`".to_owned())?;
    let epoch_id = obj
        .get("bank_epoch_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "memory.bank.create response missing non-empty `bank_epoch_id`".to_owned()
        })?;
    if !obj.get("replayed").is_some_and(Value::is_boolean) {
        return Err("memory.bank.create response missing boolean `replayed`".to_owned());
    }
    Ok((bank_id.to_owned(), epoch_id.to_owned()))
}

pub fn parse_configure_bank_response(body: &[u8], expected_bank_id: &str) -> Result<(), String> {
    let val: Value = serde_json::from_slice(body)
        .map_err(|e| format!("memory.bank.configure invalid JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "memory.bank.configure response must be a JSON object".to_owned())?;
    let bank_id = obj
        .get("bank_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "memory.bank.configure response missing `bank_id`".to_owned())?;
    if bank_id != expected_bank_id {
        return Err(format!(
            "memory.bank.configure bank_id mismatch: expected `{expected_bank_id}`, got `{bank_id}`"
        ));
    }
    if !obj
        .get("allow_host_scope_promotion")
        .is_some_and(Value::is_boolean)
    {
        return Err(
            "memory.bank.configure response missing boolean `allow_host_scope_promotion`"
                .to_owned(),
        );
    }
    if !obj.get("replayed").is_some_and(Value::is_boolean) {
        return Err("memory.bank.configure response missing boolean `replayed`".to_owned());
    }
    match obj.get("extraction_enabled").and_then(Value::as_bool) {
        Some(true) => Ok(()),
        Some(false) => Err(format!(
            "memory.bank.configure left extraction_enabled=false for `{expected_bank_id}`"
        )),
        None => {
            Err("memory.bank.configure response missing boolean `extraction_enabled`".to_owned())
        }
    }
}

pub fn parse_prepare_response(body: &[u8]) -> Result<(String, String, String), String> {
    let val: Value =
        serde_json::from_slice(body).map_err(|e| format!("prepare invalid JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "prepare response must be a JSON object".to_owned())?;
    let run = obj
        .get("run")
        .and_then(Value::as_object)
        .ok_or_else(|| "prepare response missing `run` object".to_owned())?;
    if !obj.get("skills").is_some_and(Value::is_array) {
        return Err("prepare response missing `skills` array".to_owned());
    }
    let id = run
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "prepare response missing non-empty `run.id`".to_owned())?;
    let snapshot_id = run
        .get("snapshot_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "prepare response missing non-empty `run.snapshot_id`".to_owned())?;
    let owner = run
        .get("owner")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "prepare response missing non-empty `run.owner`".to_owned())?;
    Ok((id.to_owned(), snapshot_id.to_owned(), owner.to_owned()))
}

pub fn parse_ingest_response(
    body: &[u8],
    expected_ingest_id: &str,
    expected_epoch_id: &str,
) -> Result<IngestResponse, String> {
    let parsed: IngestResponse = serde_json::from_slice(body)
        .map_err(|e| format!("ingest_trace invalid IngestResponse JSON: {e}"))?;
    if parsed.ingest_id != expected_ingest_id {
        return Err(format!(
            "ingest_trace ingest_id mismatch: expected `{expected_ingest_id}`, got `{}`",
            parsed.ingest_id
        ));
    }
    if parsed.bank_epoch_id != expected_epoch_id {
        return Err(format!(
            "ingest_trace bank_epoch_id mismatch: expected `{expected_epoch_id}`, got `{}`",
            parsed.bank_epoch_id
        ));
    }
    Ok(parsed)
}

pub fn parse_feedback_response(body: &[u8], expected_run_id: &str) -> Result<String, String> {
    let val: Value =
        serde_json::from_slice(body).map_err(|e| format!("feedback invalid JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "feedback response must be a JSON object".to_owned())?;
    let _id = obj
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "feedback response missing non-empty `id`".to_owned())?;
    let owner = obj
        .get("owner")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "feedback response missing non-empty `owner`".to_owned())?;
    let run_id = obj
        .get("request")
        .and_then(Value::as_object)
        .and_then(|req| req.get("run_id"))
        .and_then(Value::as_str)
        .ok_or_else(|| "feedback response missing `request.run_id`".to_owned())?;
    if run_id != expected_run_id {
        return Err(format!(
            "feedback response run_id mismatch: expected `{expected_run_id}`, got `{run_id}`"
        ));
    }
    Ok(owner.to_owned())
}

pub fn parse_propose_response(body: &[u8]) -> Result<String, String> {
    let val: Value =
        serde_json::from_slice(body).map_err(|e| format!("propose invalid JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "propose response must be a JSON object".to_owned())?;
    let _id = obj
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "propose response missing non-empty `id`".to_owned())?;
    let owner = obj
        .get("owner")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "propose response missing non-empty `owner`".to_owned())?;
    if !obj.get("proposal").is_some_and(Value::is_object) {
        return Err("propose response missing `proposal` object".to_owned());
    }
    Ok(owner.to_owned())
}

pub fn parse_inspect_run_response(body: &[u8], expected_run_id: &str) -> Result<String, String> {
    let val: Value =
        serde_json::from_slice(body).map_err(|e| format!("inspect invalid JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "inspect response must be a JSON object".to_owned())?;
    let id = obj
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| "inspect response missing `id`".to_owned())?;
    if id != expected_run_id {
        return Err(format!(
            "inspect response id mismatch: expected `{expected_run_id}`, got `{id}`"
        ));
    }
    let owner = obj
        .get("owner")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "inspect response missing non-empty `owner`".to_owned())?;
    Ok(owner.to_owned())
}

fn build_http_ingest_payload(
    bank_id: &str,
    bank_epoch_id: &str,
    ingest_id: &str,
    run_id: &str,
    commands: &[(String, String)],
) -> String {
    let trace_events: Vec<Value> = commands
        .iter()
        .enumerate()
        .map(|(idx, (command, content))| {
            json!({
                "event_index": idx as u64,
                "kind": "tool_result",
                "role": Value::Null,
                "tool_class": "exec",
                "call_id": format!("{ingest_id}-c{idx}"),
                "command": command,
                "path": Value::Null,
                "outcome": "ok",
                "exit_code": 0,
                "content": content,
            })
        })
        .collect();
    json!({
        "schema_version": INGEST_SCHEMA_VERSION,
        "bank_id": bank_id,
        "bank_epoch_id": bank_epoch_id,
        "ingest_id": ingest_id,
        "run_id": run_id,
        "scope_id": "project",
        "role_tag": "coder",
        "trace_events": trace_events,
        "workspace_diff_attachment": Value::Null,
    })
    .to_string()
}

/// Pure loopback HTTP runner for authoritative `rsia serve` benchmarks
/// (`plan2:A1-06`, `plan2:A1-12`, `plan2:D-45`). Never opens any SQLite file.
/// Fails closed if `GET /v1/health` does not expose `capacity.{runs,events,skills}`.
pub fn run_http_cas(cfg: &CasConfig) -> Result<(Value, bool), String> {
    let endpoint = cfg
        .endpoint
        .clone()
        .ok_or_else(|| "missing --endpoint for --mode http".to_owned())?;
    let admin_token = cfg
        .admin_token
        .clone()
        .ok_or_else(|| "missing --admin-token-file for --mode http".to_owned())?;
    let mut admin_client = LoopbackHttpClient::new(endpoint, admin_token);
    let start_counts = fetch_http_capacity_counts(&mut admin_client)?;
    let (mut report, _) = execute_http_cas_workload(cfg, Some((start_counts, start_counts)))?;
    let end_counts = fetch_http_capacity_counts(&mut admin_client)?;
    let limits = CapacityLimits::default();
    let headroom = evaluate_capacity_headroom(start_counts, end_counts, limits);
    // Re-evaluate final capacity counts into the report.
    if let Some(obj) = report.as_object_mut() {
        obj.insert(
            "capacity_counts".to_owned(),
            json!({
                "start": { "runs": start_counts.runs, "events": start_counts.events, "skills": start_counts.skills },
                "end": { "runs": end_counts.runs, "events": end_counts.events, "skills": end_counts.skills },
                "limits": { "runs": limits.runs, "events": limits.events, "skills": limits.skills },
                "new_runs": headroom.new_runs,
                "headroom_limit_ratio": HEADROOM_RATIO_LIMIT,
                "max_ratio": (headroom.max_ratio * 10000.0).round() / 10000.0,
                "capacity_headroom_exhausted": headroom.capacity_headroom_exhausted,
                "exhausted_items": headroom.exhausted_items,
            }),
        );
        if headroom.capacity_headroom_exhausted || headroom.new_runs > MAX_NEW_RUNS_BUDGET {
            obj.insert("contract_verdict".to_owned(), json!("invalid"));
            if let Some(verdict) = obj.get_mut("verdict").and_then(Value::as_object_mut) {
                verdict.insert("status".to_owned(), json!("invalid"));
                verdict.insert("valid".to_owned(), json!(false));
                verdict.insert("passed".to_owned(), json!(false));
                if let Some(reasons) = verdict.get_mut("reasons").and_then(Value::as_array_mut) {
                    if headroom.capacity_headroom_exhausted {
                        reasons.push(json!("capacity_headroom_exhausted"));
                    }
                    if headroom.new_runs > MAX_NEW_RUNS_BUDGET {
                        reasons.push(json!(format!(
                            "new_runs_exceeded_budget:{}>{MAX_NEW_RUNS_BUDGET}",
                            headroom.new_runs
                        )));
                    }
                }
            }
        }
    }
    let passed = report["verdict"]["passed"].as_bool().unwrap_or(false);
    Ok((report, passed))
}

/// Executes the full loopback HTTP CAS/read/mixed protocol without synthesizing
/// fake capacity counts, enabling integration tests to exercise the protocol
/// against real wire response shapes where `GET /v1/health` omits `capacity`.
#[doc(hidden)]
pub fn execute_http_cas_workload(
    cfg: &CasConfig,
    capacity_observation: Option<(CapacityCounts, CapacityCounts)>,
) -> Result<(Value, bool), String> {
    let env = detect_environment();
    let limits = CapacityLimits::default();
    let endpoint = cfg
        .endpoint
        .clone()
        .ok_or_else(|| "missing --endpoint for --mode http".to_owned())?;
    let admin_token = cfg
        .admin_token
        .clone()
        .ok_or_else(|| "missing --admin-token-file for --mode http".to_owned())?;
    let host_token = cfg
        .host_token
        .clone()
        .ok_or_else(|| "missing --host-token-file for --mode http".to_owned())?;
    if cfg.agent_tokens.len() < cfg.actors {
        return Err(format!(
            "need at least {} --agent-token-file flags for --actors {}",
            cfg.actors, cfg.actors
        ));
    }

    // 1) Authenticate admin, host, and distinct agent actors via GET /v2/health.
    let mut admin_client = LoopbackHttpClient::new(endpoint.clone(), admin_token);
    verify_v2_health_caller(&mut admin_client, "admin")?;

    let mut host_client = LoopbackHttpClient::new(endpoint.clone(), host_token.clone());
    verify_v2_health_caller(&mut host_client, "host")?;

    let mut resolved_actors = Vec::with_capacity(cfg.actors);
    let mut seen_actors = BTreeSet::new();
    for token in cfg.agent_tokens.iter().take(cfg.actors) {
        let mut agent_client = LoopbackHttpClient::new(endpoint.clone(), token.clone());
        let actor = verify_v2_health_caller(&mut agent_client, "agent")?;
        if !seen_actors.insert(actor.clone()) {
            return Err(format!("duplicate authenticated agent actor `{actor}`"));
        }
        resolved_actors.push(actor);
    }

    // 2) Create 2 banks and enable extraction on each via memory.bank.configure.
    let mut banks: Vec<(String, String)> = Vec::with_capacity(2);
    for b in 0..2 {
        let create_body = json!({
            "request_key": format!("bench-bank-create-{b}"),
            "repo_id": format!("bench-repo-{b}"),
            "bank_label": "main",
            "data_use": "development"
        })
        .to_string();
        let resp =
            admin_client.request("POST", "/v1/manage/memory.bank.create", Some(&create_body))?;
        if resp.status != 200 {
            return Err(format!(
                "memory.bank.create {b} returned HTTP {}",
                resp.status
            ));
        }
        let (bank_id, epoch_id) = parse_create_bank_response(&resp.body)?;

        let cfg_body = json!({
            "request_key": format!("bench-bank-cfg-{b}"),
            "bank_id": bank_id,
            "extraction_enabled": true
        })
        .to_string();
        let cfg_resp =
            admin_client.request("POST", "/v1/manage/memory.bank.configure", Some(&cfg_body))?;
        if cfg_resp.status != 200 {
            return Err(format!(
                "memory.bank.configure {b} returned HTTP {}",
                cfg_resp.status
            ));
        }
        parse_configure_bank_response(&cfg_resp.body, &bank_id)?;
        banks.push((bank_id, epoch_id));
    }

    // 3) Preload runs via POST /v1/tools/prepare and preload 4 ingest_trace batches per run.
    let mut agent0 = LoopbackHttpClient::new(endpoint.clone(), cfg.agent_tokens[0].clone());
    let mut preload_runs: Vec<Vec<String>> = vec![Vec::new(), Vec::new()];
    let mut bank_existing_commands: Vec<Vec<String>> =
        if cfg.load_profile == LoadProfile::A1FullCapacity {
            (0..2)
                .map(|b| {
                    (0..cfg.full_capacity_shared_active)
                        .map(|i| format!("pytest tests/test_fc_shared_{b}_{i}.py -q"))
                        .collect()
                })
                .collect()
        } else {
            vec![Vec::new(), Vec::new()]
        };
    let preload_content = padded_text("d45 preload fact output", SUMMARY_BYTES + OWN_DETAILS_BYTES);
    for r in 0..cfg.preload_runs {
        let body = json!({
            "request_key": format!("bench-preload-{r:04}"),
            "goal": "d45 preload run",
            "capabilities": []
        })
        .to_string();
        let resp = agent0.request("POST", "/v1/tools/prepare", Some(&body))?;
        if resp.status != 200 {
            return Err(format!("preload prepare {r} returned HTTP {}", resp.status));
        }
        let (run_id, _snapshot_id, owner) = parse_prepare_response(&resp.body)?;
        if owner != resolved_actors[0] {
            return Err(format!(
                "preload prepare {r} owner mismatch: expected `{}`, got `{owner}`",
                resolved_actors[0]
            ));
        }
        let b = r % 2;
        if cfg.load_profile != LoadProfile::A1FullCapacity {
            let (bank_id, epoch_id) = &banks[b];
            for (batch_idx, &count) in PRELOAD_CANDIDATE_BATCHES.iter().enumerate() {
                let mut cmds = Vec::with_capacity(count);
                for c in 0..count {
                    let cmd = format!("pytest tests/test_preload_{b}_{r}_{batch_idx}_{c}.py -q");
                    bank_existing_commands[b].push(cmd.clone());
                    cmds.push((cmd, preload_content.clone()));
                }
                let ingest_id = format!("preload-ing-{b}-{r}-{batch_idx}");
                let payload =
                    build_http_ingest_payload(bank_id, epoch_id, &ingest_id, &run_id, &cmds);
                let ing_resp =
                    host_client.request("POST", "/v1/host/memory/ingest_trace", Some(&payload))?;
                if ing_resp.status != 200 {
                    return Err(format!(
                        "preload ingest {ingest_id} returned HTTP {}",
                        ing_resp.status
                    ));
                }
                parse_ingest_response(&ing_resp.body, &ingest_id, epoch_id)?;
            }
        }
        preload_runs[b].push(run_id);
    }

    // 4) 16-worker concurrent HTTP ingest_trace + read-prepare + optional mixed workload.
    let counter = Arc::new(AtomicUsize::new(0));
    let total_attempts = cfg.attempts;
    let banks_arc = Arc::new(banks);
    let runs_arc = Arc::new(preload_runs);
    let existing_cmds_arc = Arc::new(bank_existing_commands);
    let mut handles = Vec::with_capacity(cfg.workers);

    for worker_id in 0..cfg.workers {
        let ep = endpoint.clone();
        let token = host_token.clone();
        let counter = counter.clone();
        let banks = banks_arc.clone();
        let runs = runs_arc.clone();
        let existing_cmds = existing_cmds_arc.clone();
        let ingest_deadline_ms = cfg.ingest_deadline_ms as f64;
        handles.push(std::thread::spawn(move || {
            let mut client = LoopbackHttpClient::new(ep, token);
            let mut e2e_ms = Vec::new();
            let mut committed: Vec<(String, String, String, Vec<String>)> = Vec::new();
            let mut failures = 0usize;
            let mut hot_count = 0usize;
            let mut warm_count = 0usize;
            let mut new_count = 0usize;
            loop {
                let idx = counter.fetch_add(1, Ordering::Relaxed);
                if idx >= total_attempts {
                    break;
                }
                let bank_idx = idx % 2;
                let (bank_id, epoch_id) = &banks[bank_idx];
                let run_pool = if !runs[bank_idx].is_empty() {
                    &runs[bank_idx]
                } else {
                    &runs[0]
                };
                let run_id = &run_pool[idx % run_pool.len()];
                let existing = &existing_cmds[bank_idx];
                let (_, plan_kind) = plan_write_attempt(idx, existing.len());
                let cmd = match plan_kind {
                    WritePlanKind::HotUpdate { hot_slot } if !existing.is_empty() => {
                        hot_count += 1;
                        existing[hot_slot % existing.len()].clone()
                    }
                    WritePlanKind::WarmUpdate { existing_slot } if !existing.is_empty() => {
                        warm_count += 1;
                        existing[existing_slot % existing.len()].clone()
                    }
                    WritePlanKind::NewLineage { new_slot } => {
                        new_count += 1;
                        format!("pytest tests/test_cas_new_{bank_idx}_{new_slot}.py -q")
                    }
                    _ => {
                        new_count += 1;
                        format!("pytest tests/test_cas_fallback_{bank_idx}_{idx}.py -q")
                    }
                };
                let ingest_id = format!("http-cas-w{worker_id}-a{idx}");
                let content = padded_text(
                    &format!("cas update {idx} passed"),
                    SUMMARY_BYTES + OWN_DETAILS_BYTES,
                );
                let body = build_http_ingest_payload(
                    bank_id,
                    epoch_id,
                    &ingest_id,
                    run_id,
                    &[(cmd, content)],
                );
                let start = Instant::now();
                match client.request("POST", "/v1/host/memory/ingest_trace", Some(&body)) {
                    Ok(resp)
                        if resp.status == 200
                            && !resp.exceeded_read_cap
                            && resp.body_bytes <= HTTP_RESPONSE_MAX_BYTES =>
                    {
                        let ms = start.elapsed().as_secs_f64() * 1_000.0;
                        match parse_ingest_response(&resp.body, &ingest_id, epoch_id) {
                            Ok(parsed) if !parsed.replayed => {
                                let rec_ids: Vec<String> =
                                    parsed.records.iter().map(|r| r.record_id.clone()).collect();
                                committed.push((ingest_id, epoch_id.clone(), body, rec_ids));
                                if ms <= ingest_deadline_ms {
                                    e2e_ms.push(ms);
                                } else {
                                    failures += 1;
                                }
                            }
                            _ => failures += 1,
                        }
                    }
                    _ => failures += 1,
                }
            }
            (
                e2e_ms, committed, failures, hot_count, warm_count, new_count,
            )
        }));
    }

    // Concurrent read-prepare workload over HTTP.
    let read_ep = endpoint.clone();
    let read_tokens = cfg.agent_tokens[..cfg.actors].to_vec();
    let read_actors = resolved_actors.clone();
    let read_requests = cfg.read_requests;
    let read_keys = cfg.read_keys;
    let actors = cfg.actors;
    let read_handle = std::thread::spawn(move || {
        let mut clients: Vec<LoopbackHttpClient> = read_tokens
            .into_iter()
            .map(|t| LoopbackHttpClient::new(read_ep.clone(), t))
            .collect();
        let mut key_to_run: BTreeMap<(usize, String), String> = BTreeMap::new();
        let mut latencies = Vec::with_capacity(read_requests);
        let mut failures = 0usize;
        for i in 0..read_requests {
            let (actor, key) = read_prepare_key(actors, read_keys, i);
            let body = json!({
                "request_key": key,
                "goal": "d45 read prepare",
                "capabilities": []
            })
            .to_string();
            let start = Instant::now();
            match clients[actor].request("POST", "/v1/tools/prepare", Some(&body)) {
                Ok(resp)
                    if resp.status == 200
                        && !resp.exceeded_read_cap
                        && resp.body_bytes <= HTTP_RESPONSE_MAX_BYTES =>
                {
                    let elapsed = start.elapsed().as_secs_f64() * 1_000.0;
                    match parse_prepare_response(&resp.body) {
                        Ok((run_id, _snap_id, owner)) if owner == read_actors[actor] => {
                            if let Some(prev) = key_to_run.get(&(actor, key.clone())) {
                                if prev != &run_id {
                                    failures += 1;
                                    continue;
                                }
                            } else {
                                key_to_run.insert((actor, key), run_id);
                            }
                            latencies.push(elapsed);
                        }
                        _ => failures += 1,
                    }
                }
                _ => failures += 1,
            }
        }
        PrepareStats {
            requests: read_requests,
            keys: read_keys,
            actors,
            failures,
            prepare_p50_ms: nearest_rank_ms(&latencies, failures, 50),
            prepare_p95_ms: nearest_rank_ms(&latencies, failures, 95),
            prepare_p99_ms: nearest_rank_ms(&latencies, failures, 99),
            feedback_succeeded: None,
            propose_succeeded: None,
            inspect_succeeded: None,
            persisted_feedback_rows: None,
        }
    });

    // Optional concurrent Phase-1 mixed workload (4:2:1:1 across actors, zero fallback IDs).
    let mixed_handle = if cfg.concurrent_mixed {
        let ep = endpoint.clone();
        let tokens = cfg.agent_tokens[..cfg.actors].to_vec();
        let mixed_actors = resolved_actors.clone();
        let mixed_requests = cfg.mixed_requests;
        let mixed_keys = cfg.mixed_prepare_keys;
        Some(std::thread::spawn(move || {
            let schedules = build_mixed_actor_schedules(mixed_requests, actors);
            let mut actor_handles = Vec::with_capacity(actors);
            for (actor_idx, ops) in schedules.into_iter().enumerate() {
                let ep = ep.clone();
                let tok = tokens[actor_idx].clone();
                let expected_actor = mixed_actors[actor_idx].clone();
                let per_actor_keys = (mixed_keys / actors).max(1);
                actor_handles.push(std::thread::spawn(move || {
                    let mut client = LoopbackHttpClient::new(ep, tok);
                    let mut prep_latencies = Vec::new();
                    let mut prep_failures = 0usize;
                    let mut total_failures = 0usize;
                    let mut prep_seq = 0usize;
                    let mut op_seq = 0usize;
                    let mut key_runs: BTreeMap<String, String> = BTreeMap::new();
                    let mut last_prepared: Option<(String, String)> = None;
                    for op in ops {
                        op_seq += 1;
                        match op {
                            MixedOp::Prepare => {
                                let slot = prep_seq % per_actor_keys;
                                prep_seq += 1;
                                let key = format!("bench-m-{actor_idx}-{slot}");
                                let body = json!({
                                    "request_key": key,
                                    "goal": "d45 mixed prepare",
                                    "capabilities": []
                                })
                                .to_string();
                                let start = Instant::now();
                                match client.request("POST", "/v1/tools/prepare", Some(&body)) {
                                    Ok(resp)
                                        if resp.status == 200
                                            && !resp.exceeded_read_cap
                                            && resp.body_bytes <= HTTP_RESPONSE_MAX_BYTES =>
                                    {
                                        let elapsed = start.elapsed().as_secs_f64() * 1_000.0;
                                        match parse_prepare_response(&resp.body) {
                                            Ok((run_id, snap_id, owner))
                                                if owner == expected_actor =>
                                            {
                                                if let Some(prev) = key_runs.get(&key) {
                                                    if prev != &run_id {
                                                        prep_failures += 1;
                                                        total_failures += 1;
                                                        continue;
                                                    }
                                                } else {
                                                    key_runs.insert(key, run_id.clone());
                                                }
                                                last_prepared = Some((run_id, snap_id));
                                                prep_latencies.push(elapsed);
                                            }
                                            _ => {
                                                prep_failures += 1;
                                                total_failures += 1;
                                            }
                                        }
                                    }
                                    _ => {
                                        prep_failures += 1;
                                        total_failures += 1;
                                    }
                                }
                            }
                            MixedOp::Feedback => {
                                let Some((ref run_id, _)) = last_prepared else {
                                    total_failures += 1;
                                    continue;
                                };
                                let body = json!({
                                    "request_key": format!("bench-fb-{actor_idx}-{op_seq}"),
                                    "run_id": run_id,
                                    "outcome": "success",
                                    "details": "d45 mixed"
                                })
                                .to_string();
                                match client.request("POST", "/v1/tools/feedback", Some(&body)) {
                                    Ok(resp)
                                        if resp.status == 200
                                            && !resp.exceeded_read_cap
                                            && resp.body_bytes <= HTTP_RESPONSE_MAX_BYTES =>
                                    {
                                        match parse_feedback_response(&resp.body, run_id) {
                                            Ok(owner) if owner == expected_actor => {}
                                            _ => total_failures += 1,
                                        }
                                    }
                                    _ => total_failures += 1,
                                }
                            }
                            MixedOp::Propose => {
                                let Some((ref run_id, ref snap_id)) = last_prepared else {
                                    total_failures += 1;
                                    continue;
                                };
                                let body = json!({
                                    "request_key": format!("bench-pr-{actor_idx}-{op_seq}"),
                                    "run_id": run_id,
                                    "kind": "skill",
                                    "parent_snapshot": snap_id,
                                    "hypothesis": "h",
                                    "applicability": "a",
                                    "counterexample": "c",
                                    "content": "c"
                                })
                                .to_string();
                                match client.request("POST", "/v1/tools/propose", Some(&body)) {
                                    Ok(resp)
                                        if resp.status == 200
                                            && !resp.exceeded_read_cap
                                            && resp.body_bytes <= HTTP_RESPONSE_MAX_BYTES =>
                                    {
                                        match parse_propose_response(&resp.body) {
                                            Ok(owner) if owner == expected_actor => {}
                                            _ => total_failures += 1,
                                        }
                                    }
                                    _ => total_failures += 1,
                                }
                            }
                            MixedOp::Inspect => {
                                let Some((ref run_id, _)) = last_prepared else {
                                    total_failures += 1;
                                    continue;
                                };
                                let body = json!({"kind": "run", "id": run_id}).to_string();
                                match client.request("POST", "/v1/tools/inspect", Some(&body)) {
                                    Ok(resp)
                                        if resp.status == 200
                                            && !resp.exceeded_read_cap
                                            && resp.body_bytes <= HTTP_RESPONSE_MAX_BYTES =>
                                    {
                                        match parse_inspect_run_response(&resp.body, run_id) {
                                            Ok(owner) if owner == expected_actor => {}
                                            _ => total_failures += 1,
                                        }
                                    }
                                    _ => total_failures += 1,
                                }
                            }
                        }
                    }
                    (prep_latencies, prep_failures, total_failures)
                }));
            }
            let mut all_prep_latencies = Vec::new();
            let mut all_prep_failures = 0usize;
            let mut all_failures = 0usize;
            for h in actor_handles {
                match h.join() {
                    Ok((lats, pfail, tfail)) => {
                        all_prep_latencies.extend(lats);
                        all_prep_failures += pfail;
                        all_failures += tfail;
                    }
                    Err(_) => {
                        all_prep_failures += 1;
                        all_failures += 1;
                    }
                }
            }
            PrepareStats {
                requests: mixed_requests,
                keys: mixed_keys,
                actors,
                failures: all_failures,
                prepare_p50_ms: nearest_rank_ms(&all_prep_latencies, all_prep_failures, 50),
                prepare_p95_ms: nearest_rank_ms(&all_prep_latencies, all_prep_failures, 95),
                prepare_p99_ms: nearest_rank_ms(&all_prep_latencies, all_prep_failures, 99),
                feedback_succeeded: None,
                propose_succeeded: None,
                inspect_succeeded: None,
                persisted_feedback_rows: None,
            }
        }))
    } else {
        None
    };

    let mut all_e2e_ms = Vec::with_capacity(total_attempts);
    let mut all_committed = Vec::with_capacity(total_attempts);
    let mut final_failures = 0usize;
    let mut planned_hot_updates = 0usize;
    let mut planned_warm_updates = 0usize;
    let mut planned_new_lineages = 0usize;

    for h in handles {
        let (e2e, committed, fail, hot, warm, new_l) =
            h.join().map_err(|_| "http worker panicked".to_owned())?;
        all_e2e_ms.extend(e2e);
        all_committed.extend(committed);
        final_failures += fail;
        planned_hot_updates += hot;
        planned_warm_updates += warm;
        planned_new_lineages += new_l;
    }
    let reads = read_handle
        .join()
        .map_err(|_| "http read worker panicked".to_owned())?;
    let mixed = match mixed_handle {
        Some(h) => Some(
            h.join()
                .map_err(|_| "http mixed worker panicked".to_owned())?,
        ),
        None => None,
    };

    // 5) Post-run idempotent replay verification of every committed ingest over HTTP.
    //    If any committed write replays with `replayed == false` or mismatched records,
    //    record concrete `lost_writes > 0`. Otherwise mark `lost_writes`, `deadlocks`,
    //    `lock_held_*`, and `stage3_*` as `"not_measured"` because pure HTTP cannot
    //    verify internal SQLite bank counters or lock-internal timings.
    let mut replay_lost = 0usize;
    for (ingest_id, epoch_id, body, expected_record_ids) in &all_committed {
        match host_client.request("POST", "/v1/host/memory/ingest_trace", Some(body)) {
            Ok(resp) if resp.status == 200 => {
                match parse_ingest_response(&resp.body, ingest_id, epoch_id) {
                    Ok(parsed) => {
                        let got_ids: Vec<String> =
                            parsed.records.iter().map(|r| r.record_id.clone()).collect();
                        if !parsed.replayed || got_ids != *expected_record_ids {
                            replay_lost += 1;
                        }
                    }
                    Err(_) => replay_lost += 1,
                }
            }
            _ => replay_lost += 1,
        }
    }

    let lost_writes = if replay_lost > 0 {
        MeasurableUsize::Measured(replay_lost)
    } else {
        MeasurableUsize::NotMeasured
    };

    let p50 = nearest_rank_ms(&all_e2e_ms, final_failures, 50);
    let p99 = nearest_rank_ms(&all_e2e_ms, final_failures, 99);
    let max = nearest_rank_ms(&all_e2e_ms, final_failures, 100);
    let write_stats = CasWriteStats {
        workers: cfg.workers,
        attempts: total_attempts,
        succeeded: total_attempts.saturating_sub(final_failures),
        final_failures,
        cp95_failure_upper: clopper_pearson_upper_95(final_failures, total_attempts),
        lost_writes,
        deadlocks: MeasurableUsize::NotMeasured,
        lock_held_p50_ms: MeasurableMs::NotMeasured,
        lock_held_p99_ms: MeasurableMs::NotMeasured,
        lock_held_max_ms: MeasurableMs::NotMeasured,
        stage3_p50_ms: MeasurableMs::NotMeasured,
        stage3_p99_ms: MeasurableMs::NotMeasured,
        stage3_max_ms: MeasurableMs::NotMeasured,
        ingest_e2e_p50_ms: p50,
        ingest_e2e_p99_ms: p99,
        ingest_e2e_max_ms: max,
        planned_hot_updates,
        planned_warm_updates,
        planned_new_lineages,
        http_replay_verified_ingests: Some(all_committed.len()),
        http_replay_lost_ingests: Some(replay_lost),
    };

    let headroom = capacity_observation.map(|(s, e)| evaluate_capacity_headroom(s, e, limits));
    let verdict = evaluate_verdict(
        cfg,
        &env,
        headroom.as_ref(),
        &write_stats,
        &reads,
        mixed.as_ref(),
    );
    let report = build_report(&ReportInputs {
        cfg,
        env: &env,
        start: capacity_observation.map(|(s, _)| s),
        end: capacity_observation.map(|(_, e)| e),
        limits,
        headroom: headroom.as_ref(),
        writes: &write_stats,
        reads: &reads,
        mixed: mixed.as_ref(),
        verdict: &verdict,
    });
    Ok((report, verdict.passed))
}

fn next_flag(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_positive_usize(args: &[String], idx: &mut usize, flag: &str) -> Result<usize, String> {
    let raw = next_flag(args, idx, flag)?;
    let val = raw
        .parse::<usize>()
        .map_err(|_| format!("invalid {flag}: {raw}"))?;
    if val == 0 {
        return Err(format!("{flag} must be >= 1"));
    }
    Ok(val)
}

fn parse_positive_u64(args: &[String], idx: &mut usize, flag: &str) -> Result<u64, String> {
    let raw = next_flag(args, idx, flag)?;
    let val = raw
        .parse::<u64>()
        .map_err(|_| format!("invalid {flag}: {raw}"))?;
    if val == 0 {
        return Err(format!("{flag} must be >= 1"));
    }
    Ok(val)
}

pub fn parse_args(args: &[String]) -> Result<CasConfig, String> {
    let mut cfg = CasConfig::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => match next_flag(args, &mut i, "--mode")?.as_str() {
                "storage-cas" => cfg.mode = BenchMode::StorageCas,
                "http" => cfg.mode = BenchMode::Http,
                other => {
                    return Err(format!(
                        "unsupported --mode {other} (expected storage-cas or http)"
                    ));
                }
            },
            "--load-profile" => {
                cfg.load_profile = LoadProfile::parse(&next_flag(args, &mut i, "--load-profile")?)?;
            }
            "--concurrent-mixed" => cfg.concurrent_mixed = true,
            "--allow-below-contract" => cfg.allow_below_contract = true,
            "--endpoint" => {
                cfg.endpoint = Some(parse_loopback_endpoint(&next_flag(
                    args,
                    &mut i,
                    "--endpoint",
                )?)?);
            }
            "--admin-token-file" => {
                let p = PathBuf::from(next_flag(args, &mut i, "--admin-token-file")?);
                cfg.admin_token = Some(read_token_file(&p)?);
            }
            "--host-token-file" => {
                let p = PathBuf::from(next_flag(args, &mut i, "--host-token-file")?);
                cfg.host_token = Some(read_token_file(&p)?);
            }
            "--agent-token-file" => {
                let p = PathBuf::from(next_flag(args, &mut i, "--agent-token-file")?);
                cfg.agent_tokens.push(read_token_file(&p)?);
            }
            "--workers" => cfg.workers = parse_positive_usize(args, &mut i, "--workers")?,
            "--attempts" => cfg.attempts = parse_positive_usize(args, &mut i, "--attempts")?,
            "--reads" => cfg.read_requests = parse_positive_usize(args, &mut i, "--reads")?,
            "--read-keys" => cfg.read_keys = parse_positive_usize(args, &mut i, "--read-keys")?,
            "--mixed-requests" => {
                cfg.mixed_requests = parse_positive_usize(args, &mut i, "--mixed-requests")?;
            }
            "--mixed-keys" => {
                cfg.mixed_prepare_keys = parse_positive_usize(args, &mut i, "--mixed-keys")?;
            }
            "--preload-runs" => {
                cfg.preload_runs = parse_positive_usize(args, &mut i, "--preload-runs")?;
            }
            "--actors" => {
                let v = parse_positive_usize(args, &mut i, "--actors")?;
                if v != 1 && v != 3 {
                    return Err("--actors must be 1 or 3".to_owned());
                }
                cfg.actors = v;
            }
            "--full-capacity-runs" => {
                cfg.full_capacity_runs =
                    parse_positive_usize(args, &mut i, "--full-capacity-runs")?;
            }
            "--full-capacity-shared-active" => {
                cfg.full_capacity_shared_active =
                    parse_positive_usize(args, &mut i, "--full-capacity-shared-active")?;
            }
            "--full-capacity-session-active" => {
                cfg.full_capacity_session_active =
                    parse_positive_usize(args, &mut i, "--full-capacity-session-active")?;
            }
            "--full-capacity-inactive-postings" => {
                cfg.full_capacity_inactive_postings =
                    parse_positive_usize(args, &mut i, "--full-capacity-inactive-postings")?;
            }
            "--full-capacity-total-records" => {
                cfg.full_capacity_total_records =
                    parse_positive_usize(args, &mut i, "--full-capacity-total-records")?;
            }
            "--write-deadline-ms" => {
                cfg.write_deadline_ms = parse_positive_u64(args, &mut i, "--write-deadline-ms")?;
            }
            "--ingest-deadline-ms" => {
                cfg.ingest_deadline_ms = parse_positive_u64(args, &mut i, "--ingest-deadline-ms")?;
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }

    let mut distinct_agent_tokens = BTreeSet::new();
    for tok in &cfg.agent_tokens {
        if !distinct_agent_tokens.insert(tok.as_str()) {
            return Err("duplicate bearer token across --agent-token-file flags".to_owned());
        }
    }
    Ok(cfg)
}

pub async fn run(args: &[String]) -> ExitCode {
    let cfg = match parse_args(args) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("rsia-bench cas: {msg}");
            return ExitCode::from(2);
        }
    };
    let result = match cfg.mode {
        BenchMode::StorageCas => run_storage_cas(&cfg).await,
        BenchMode::Http => run_http_cas(&cfg),
    };
    match result {
        Ok((report, passed)) => {
            println!("{report}");
            if passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(msg) => {
            eprintln!("rsia-bench cas: {msg}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passing_write_stats() -> CasWriteStats {
        CasWriteStats {
            workers: DEFAULT_WORKERS,
            attempts: DEFAULT_ATTEMPTS,
            succeeded: DEFAULT_ATTEMPTS,
            final_failures: 0,
            cp95_failure_upper: clopper_pearson_upper_95(0, DEFAULT_ATTEMPTS),
            lost_writes: MeasurableUsize::Measured(0),
            deadlocks: MeasurableUsize::Measured(0),
            lock_held_p50_ms: MeasurableMs::Measured(1.2),
            lock_held_p99_ms: MeasurableMs::Measured(4.5),
            lock_held_max_ms: MeasurableMs::Measured(8.0),
            stage3_p50_ms: MeasurableMs::Measured(3.0),
            stage3_p99_ms: MeasurableMs::Measured(15.0),
            stage3_max_ms: MeasurableMs::Measured(40.0),
            ingest_e2e_p50_ms: 5.0,
            ingest_e2e_p99_ms: 25.0,
            ingest_e2e_max_ms: 60.0,
            planned_hot_updates: 1_000,
            planned_warm_updates: 3_000,
            planned_new_lineages: 1_000,
            http_replay_verified_ingests: None,
            http_replay_lost_ingests: None,
        }
    }

    fn passing_read_stats() -> PrepareStats {
        PrepareStats {
            requests: DEFAULT_READ_REQUESTS,
            keys: DEFAULT_READ_KEYS,
            actors: DEFAULT_ACTORS,
            failures: 0,
            prepare_p50_ms: 4.0,
            prepare_p95_ms: 20.0,
            prepare_p99_ms: 35.0,
            feedback_succeeded: None,
            propose_succeeded: None,
            inspect_succeeded: None,
            persisted_feedback_rows: None,
        }
    }

    fn passing_headroom() -> HeadroomEvaluation {
        evaluate_capacity_headroom(
            CapacityCounts {
                runs: 0,
                events: 0,
                skills: 0,
            },
            CapacityCounts {
                runs: 640,
                events: 500,
                skills: 250,
            },
            CapacityLimits::default(),
        )
    }

    #[test]
    fn clopper_pearson_upper_95_matches_d45_n5000_boundary() {
        let zero = clopper_pearson_upper_95(0, 5_000);
        let exact_zero = 1.0 - 0.05_f64.powf(1.0 / 5_000.0);
        assert!((zero - exact_zero).abs() < 1e-10, "{zero} vs {exact_zero}");
        assert_eq!(clopper_pearson_upper_95(0, 0), 1.0);

        let at_16 = clopper_pearson_upper_95(16, 5_000);
        let at_17 = clopper_pearson_upper_95(17, 5_000);
        assert!(at_16 <= FAILURE_CP95_UPPER_LIMIT, "k=16: {at_16}");
        assert!(at_17 > FAILURE_CP95_UPPER_LIMIT, "k=17: {at_17}");
    }

    #[test]
    fn nearest_rank_percentile_counts_failures_as_infinity_and_empty_as_nan() {
        let samples: Vec<f64> = (1..=100).map(|v| v as f64).collect();
        assert_eq!(nearest_rank_ms(&samples, 0, 50), 50.0);
        assert_eq!(nearest_rank_ms(&samples, 0, 95), 95.0);
        assert_eq!(nearest_rank_ms(&samples, 0, 99), 99.0);
        assert!(nearest_rank_ms(&samples[..98], 2, 99).is_infinite());
        assert_eq!(nearest_rank_ms(&samples[..99], 1, 99), 99.0);
        assert!(nearest_rank_ms(&[], 0, 99).is_nan());
    }

    #[test]
    fn full_capacity_write_plan_yields_exact_20pct_distinct_new_lineages_and_10_hot_lineages() {
        let mut new_per_bank: [BTreeSet<usize>; 2] = [BTreeSet::new(), BTreeSet::new()];
        let mut hot_per_bank: [BTreeSet<usize>; 2] = [BTreeSet::new(), BTreeSet::new()];
        let mut hot_total = 0usize;
        let mut warm_total = 0usize;
        let mut new_total = 0usize;

        for attempt in 0..DEFAULT_ATTEMPTS {
            let (bank_idx, kind) =
                plan_write_attempt(attempt, FULL_CAPACITY_SHARED_ACTIVE_PER_BANK);
            match kind {
                WritePlanKind::HotUpdate { hot_slot } => {
                    hot_total += 1;
                    hot_per_bank[bank_idx].insert(hot_slot);
                }
                WritePlanKind::WarmUpdate { existing_slot } => {
                    warm_total += 1;
                    assert!(existing_slot >= HOT_LINEAGES_PER_BANK);
                    assert!(existing_slot < FULL_CAPACITY_SHARED_ACTIVE_PER_BANK);
                }
                WritePlanKind::NewLineage { new_slot } => {
                    new_total += 1;
                    new_per_bank[bank_idx].insert(new_slot);
                }
            }
        }

        // Exact 20% hot / 60% warm / 20% distinct new lineages across 5,000 attempts.
        assert_eq!(hot_total, 1_000);
        assert_eq!(warm_total, 3_000);
        assert_eq!(new_total, 1_000);
        assert_eq!(new_per_bank[0].len(), 500);
        assert_eq!(new_per_bank[1].len(), 500);
        assert_eq!(
            new_per_bank[0].len() + new_per_bank[1].len(),
            1_000,
            "new lineages must be 20% (1,000/5,000), never 10% (500/5,000)"
        );
        assert_eq!(hot_per_bank[0].len(), 5);
        assert_eq!(hot_per_bank[1].len(), 5);
        assert_eq!(
            hot_per_bank[0].len() + hot_per_bank[1].len(),
            HOT_LINEAGE_COUNT
        );
    }

    #[test]
    fn non_default_parameters_always_invalidate_verdict() {
        let linux_env = evaluate_environment("linux", "x86_64", 8, 16.0);
        let baseline_cfg = CasConfig::default();
        let baseline_verdict = evaluate_verdict(
            &baseline_cfg,
            &linux_env,
            Some(&passing_headroom()),
            &passing_write_stats(),
            &passing_read_stats(),
            None,
        );
        assert_eq!(baseline_verdict.status, "passed");
        assert!(baseline_verdict.valid);
        assert!(baseline_verdict.passed);

        let overrides: Vec<(&str, CasConfig)> = vec![
            (
                "attempts=100",
                CasConfig {
                    attempts: 100,
                    ..CasConfig::default()
                },
            ),
            (
                "attempts=0",
                CasConfig {
                    attempts: 0,
                    ..CasConfig::default()
                },
            ),
            (
                "reads=100",
                CasConfig {
                    read_requests: 100,
                    ..CasConfig::default()
                },
            ),
            (
                "workers=4",
                CasConfig {
                    workers: 4,
                    ..CasConfig::default()
                },
            ),
            (
                "preload_runs=4",
                CasConfig {
                    preload_runs: 4,
                    ..CasConfig::default()
                },
            ),
            (
                "read_keys=10",
                CasConfig {
                    read_keys: 10,
                    ..CasConfig::default()
                },
            ),
            (
                "mixed_requests=16",
                CasConfig {
                    mixed_requests: 16,
                    ..CasConfig::default()
                },
            ),
            (
                "mixed_prepare_keys=6",
                CasConfig {
                    mixed_prepare_keys: 6,
                    ..CasConfig::default()
                },
            ),
            (
                "actors=1",
                CasConfig {
                    actors: 1,
                    ..CasConfig::default()
                },
            ),
            (
                "full_capacity_runs=10",
                CasConfig {
                    full_capacity_runs: 10,
                    ..CasConfig::default()
                },
            ),
            (
                "full_capacity_shared_active=10",
                CasConfig {
                    full_capacity_shared_active: 10,
                    ..CasConfig::default()
                },
            ),
            (
                "full_capacity_session_active=10",
                CasConfig {
                    full_capacity_session_active: 10,
                    ..CasConfig::default()
                },
            ),
            (
                "full_capacity_inactive_postings=10",
                CasConfig {
                    full_capacity_inactive_postings: 10,
                    ..CasConfig::default()
                },
            ),
            (
                "full_capacity_total_records=100",
                CasConfig {
                    full_capacity_total_records: 100,
                    ..CasConfig::default()
                },
            ),
            (
                "allow_below_contract=true",
                CasConfig {
                    allow_below_contract: true,
                    ..CasConfig::default()
                },
            ),
        ];

        for (label, cfg) in overrides {
            let mut w = passing_write_stats();
            w.attempts = cfg.attempts;
            w.succeeded = cfg.attempts;
            let mut r = passing_read_stats();
            r.requests = cfg.read_requests;
            let v = evaluate_verdict(&cfg, &linux_env, Some(&passing_headroom()), &w, &r, None);
            assert!(!v.valid, "{label} must set valid=false: {v:?}");
            assert!(!v.passed, "{label} must set passed=false: {v:?}");
            assert_eq!(v.status, "invalid", "{label}: {v:?}");
            assert!(
                v.reasons.iter().any(|s| s == "non_default_parameters"),
                "{label}: {v:?}"
            );
        }
    }

    #[test]
    fn macos_verdict_is_not_evaluated_never_passed() {
        let mac_env = evaluate_environment("macos", "aarch64", 10, 16.0);
        let v = evaluate_verdict(
            &CasConfig::default(),
            &mac_env,
            Some(&passing_headroom()),
            &passing_write_stats(),
            &passing_read_stats(),
            None,
        );
        assert!(v.valid);
        assert!(!v.passed, "macOS must never claim passed=true: {v:?}");
        assert_eq!(v.status, "not_evaluated", "{v:?}");
        assert!(v.reasons.iter().any(|s| s == "macos_not_evaluated"));
    }

    #[test]
    fn unmeasured_metrics_prevent_passing_verdict() {
        let linux_env = evaluate_environment("linux", "x86_64", 8, 16.0);
        let mut w = passing_write_stats();
        w.lost_writes = MeasurableUsize::NotMeasured;
        w.deadlocks = MeasurableUsize::NotMeasured;
        let v = evaluate_verdict(
            &CasConfig::default(),
            &linux_env,
            Some(&passing_headroom()),
            &w,
            &passing_read_stats(),
            None,
        );
        assert!(v.valid);
        assert!(!v.passed);
        assert_eq!(v.status, "not_evaluated");
        assert!(
            v.reasons
                .iter()
                .any(|s| s == "unmeasured_metrics:lost_writes")
        );
        assert!(
            v.reasons
                .iter()
                .any(|s| s == "unmeasured_metrics:deadlocks")
        );
    }

    #[test]
    fn parse_args_rejects_zero_counts_and_inline_tokens() {
        for flag in [
            "--workers",
            "--attempts",
            "--reads",
            "--read-keys",
            "--mixed-requests",
            "--mixed-keys",
            "--preload-runs",
            "--full-capacity-runs",
            "--full-capacity-shared-active",
            "--full-capacity-session-active",
            "--full-capacity-inactive-postings",
            "--full-capacity-total-records",
            "--write-deadline-ms",
            "--ingest-deadline-ms",
        ] {
            let err = parse_args(&[flag.to_owned(), "0".to_owned()]).unwrap_err();
            assert!(err.contains(">= 1"), "{flag}: {err}");
        }
        assert!(parse_args(&["--admin-token".to_owned(), "secret".to_owned()]).is_err());
        assert!(parse_args(&["--host-token".to_owned(), "secret".to_owned()]).is_err());
        assert!(parse_args(&["--agent-token".to_owned(), "secret".to_owned()]).is_err());
    }

    #[test]
    fn health_capacity_parser_rejects_missing_capacity_and_missing_fields() {
        let real_v1 = br#"{"version":"0.2.0","git_sha":"abc","schema_digests":{},"guarantee_tier":"default_local_single_tenant","capability_level":"tool_only","host_claims":"none","bank_epoch_id":null,"enabled_capabilities":[]}"#;
        assert!(parse_http_health_capacity_counts(real_v1).is_err());
        assert!(parse_http_health_capacity_counts(br#"{"runs":0,"events":0,"skills":0}"#).is_err());
        assert!(
            parse_http_health_capacity_counts(br#"{"capacity":{"runs":1,"events":2}}"#).is_err()
        );
        assert!(
            parse_http_health_capacity_counts(
                br#"{"capacity":{"runs":"1","events":2,"skills":3}}"#
            )
            .is_err()
        );
        let ok = parse_http_health_capacity_counts(
            br#"{"capacity":{"runs":10,"events":20,"skills":30}}"#,
        )
        .unwrap();
        assert_eq!(
            ok,
            CapacityCounts {
                runs: 10,
                events: 20,
                skills: 30
            }
        );
    }

    #[test]
    fn headroom_invalidates_at_95_percent_and_above() {
        let lim = CapacityLimits::default();
        let below = evaluate_capacity_headroom(
            CapacityCounts {
                runs: 8_500,
                events: 0,
                skills: 0,
            },
            CapacityCounts {
                runs: 9_440,
                events: 500,
                skills: 250,
            },
            lim,
        );
        assert!(!below.capacity_headroom_exhausted);
        assert_eq!(below.new_runs, 940);

        let at_95 = evaluate_capacity_headroom(
            CapacityCounts {
                runs: 8_500,
                events: 0,
                skills: 0,
            },
            CapacityCounts {
                runs: 9_500,
                events: 0,
                skills: 0,
            },
            lim,
        );
        assert!(at_95.capacity_headroom_exhausted);
    }
}
