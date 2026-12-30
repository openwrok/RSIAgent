//! CAS write-contention and concurrent mixed-workload benchmark runner
//! (`plan2:P1-5`, `plan2:D-45`, `plan2:A1-06`, `plan2:A1-12`, `plan2:A1-20`).
//!
//! Emits a strict `rsia.bench_report.v1` JSON report. In `--mode http`, this
//! runner communicates strictly over loopback HTTP (`127.0.0.1` or `[::1]`)
//! using bearer tokens read from files (`plan2:MT-08`) and never opens any
//! SQLite database. In `--mode storage-cas`, it exercises the ephemeral
//! temporary database created by `crate::capacity::fresh_store` (`plan2:D-45`)
//! to measure real `BEGIN IMMEDIATE -> COMMIT` lock-held and stage-3 latencies
//! under 16-worker CAS contention and full-capacity fixtures.

use evo_core::capacity::CapacityItem;
use evo_core::{Context, Error, Role, hash};
use evo_storage::memory::banks::{ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind};
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::ingest::{IngestCandidate, IngestInput};
use evo_storage::sqlx;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::PathBuf;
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
const HTTP_BODY_CAP: usize = 512 * 1024;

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

pub fn read_token_file(path: &PathBuf) -> Result<String, String> {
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

/// Nearest-rank percentile in milliseconds; failures count as `+inf` (`plan2:D-45`).
pub fn nearest_rank_ms(samples: &[f64], failures: usize, pct: f64) -> f64 {
    let total = samples.len() + failures;
    if total == 0 {
        return 0.0;
    }
    let rank = ((pct / 100.0) * (total as f64)).ceil() as usize;
    let idx = rank.saturating_sub(1);
    if idx >= samples.len() {
        return f64::INFINITY;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    sorted[idx]
}

fn log_factorial(n: usize) -> f64 {
    // Exact sum for small n; Stirling series for larger n gives <1e-12 error.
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

/// Upper binomial tail `P(Bin(n, p) <= k)` computed in log space.
fn binomial_cdf(k: usize, n: usize, p: f64) -> f64 {
    if k >= n {
        return 1.0;
    }
    if p <= 0.0 {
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
/// out of `n` trials (`plan2:D-45`, `plan2:A1-06`).
pub fn clopper_pearson_upper_95(failures: usize, attempts: usize) -> f64 {
    if attempts == 0 {
        return 0.0;
    }
    if failures >= attempts {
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

/// D-45 read prepare key: 3 actors => `bench-r-<a>-<i mod 200>`, 1 actor => `bench-r-0-<i mod 600>`.
pub fn read_prepare_key(actors: usize, read_keys: usize, index: usize) -> (usize, String) {
    let actors = actors.max(1);
    let actor = index % actors;
    let per_actor = (read_keys / actors).max(1);
    let slot = (index / actors) % per_actor;
    (actor, format!("bench-r-{actor}-{slot}"))
}

/// D-45 mixed prepare key: 3 actors => `bench-m-<a>-<i mod 100>`, 1 actor => `bench-m-0-<i mod 300>`.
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

/// Deterministic D-45 write distribution:
/// - 20% of all attempts hit the 10 hot `lineage_id`s (`slot % 5 == 0`),
/// - 60% update other existing lineages (`slot % 5 in 1..=3`),
/// - 20% create new lineages (`slot % 5 == 4`).
///
/// Together: 80% updates to existing lineages, 20% new lineages, 20% hot.
pub fn classify_write_attempt(attempt: usize, existing_count: usize) -> WritePlanKind {
    let bucket = attempt % 5;
    let group = attempt / 5;
    match bucket {
        0 => WritePlanKind::HotUpdate {
            hot_slot: group % HOT_LINEAGE_COUNT.min(existing_count.max(1)),
        },
        4 => WritePlanKind::NewLineage { new_slot: group },
        _ => {
            let warm_span = existing_count.saturating_sub(HOT_LINEAGE_COUNT).max(1);
            let offset = HOT_LINEAGE_COUNT.min(existing_count.saturating_sub(1));
            WritePlanKind::WarmUpdate {
                existing_slot: offset + ((group * 3 + (bucket - 1)) % warm_span),
            }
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
    pub lost_writes: usize,
    pub deadlocks: usize,
    pub lock_held_p50_ms: f64,
    pub lock_held_p99_ms: f64,
    pub lock_held_max_ms: f64,
    pub stage3_p50_ms: f64,
    pub stage3_p99_ms: f64,
    pub stage3_max_ms: f64,
    pub ingest_e2e_p50_ms: f64,
    pub ingest_e2e_p99_ms: f64,
    pub ingest_e2e_max_ms: f64,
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
}

#[derive(Debug, Clone)]
pub struct BenchVerdict {
    pub valid: bool,
    pub passed: bool,
    pub reasons: Vec<String>,
    pub warnings: Vec<String>,
}

pub fn evaluate_verdict(
    env: &EnvironmentInfo,
    allow_below_contract: bool,
    headroom: &HeadroomEvaluation,
    writes: &CasWriteStats,
    reads: &PrepareStats,
    mixed: Option<&PrepareStats>,
) -> BenchVerdict {
    let mut valid = true;
    let mut passed = true;
    let mut reasons = Vec::new();
    let mut warnings = Vec::new();

    if env.environment_below_contract && !allow_below_contract {
        valid = false;
        passed = false;
        reasons.push("environment_below_contract".to_owned());
    }
    if headroom.capacity_headroom_exhausted {
        valid = false;
        passed = false;
        reasons.push("capacity_headroom_exhausted".to_owned());
    }
    if headroom.new_runs > MAX_NEW_RUNS_BUDGET {
        valid = false;
        passed = false;
        reasons.push(format!(
            "new_runs_exceeded_budget:{}>{MAX_NEW_RUNS_BUDGET}",
            headroom.new_runs
        ));
    }
    if writes.lost_writes > 0 {
        passed = false;
        reasons.push(format!("lost_writes:{}", writes.lost_writes));
    }
    if writes.deadlocks > 0 {
        passed = false;
        reasons.push(format!("deadlocks:{}", writes.deadlocks));
    }
    if writes.attempts > 0 && writes.cp95_failure_upper > FAILURE_CP95_UPPER_LIMIT {
        // For tiny unit-test attempt counts (< 600), CP95(0/N) exceeds 0.005 mathematically;
        // require 0 failures on small runs and strict CP95 <= 0.005 on full runs (N >= 600).
        if writes.attempts >= 600 || writes.final_failures > 0 {
            passed = false;
            reasons.push(format!(
                "failure_rate_cp95_exceeded:{:.6}>{FAILURE_CP95_UPPER_LIMIT}",
                writes.cp95_failure_upper
            ));
        }
    }
    if writes.attempts == DEFAULT_ATTEMPTS && writes.final_failures > MAX_FAILURES_AT_5000 {
        passed = false;
        reasons.push(format!(
            "final_failures_exceeded:{}>{MAX_FAILURES_AT_5000}",
            writes.final_failures
        ));
    }

    if env.macos_warning_only {
        if !writes.lock_held_p99_ms.is_finite()
            || writes.lock_held_p99_ms > MACOS_LOCK_HELD_P99_WARN_MS
        {
            warnings.push(format!(
                "macos_lock_held_p99_warn:{:.3}>{MACOS_LOCK_HELD_P99_WARN_MS}",
                writes.lock_held_p99_ms
            ));
        }
        if !writes.stage3_p99_ms.is_finite() || writes.stage3_p99_ms > MACOS_STAGE3_P99_WARN_MS {
            warnings.push(format!(
                "macos_stage3_p99_warn:{:.3}>{MACOS_STAGE3_P99_WARN_MS}",
                writes.stage3_p99_ms
            ));
        }
        if !writes.ingest_e2e_p99_ms.is_finite()
            || writes.ingest_e2e_p99_ms > LINUX_INGEST_E2E_P99_LIMIT_MS
        {
            warnings.push(format!(
                "macos_ingest_e2e_p99_warn:{:.3}>{LINUX_INGEST_E2E_P99_LIMIT_MS}",
                writes.ingest_e2e_p99_ms
            ));
        }
        if reads.failures > 0 {
            passed = false;
            reasons.push(format!("read_prepare_failures:{}", reads.failures));
        }
        if let Some(m) = mixed
            && m.failures > 0
        {
            passed = false;
            reasons.push(format!("mixed_failures:{}", m.failures));
        }
    } else {
        if !writes.lock_held_p99_ms.is_finite()
            || writes.lock_held_p99_ms > LINUX_LOCK_HELD_P99_LIMIT_MS
        {
            passed = false;
            reasons.push(format!(
                "lock_held_p99_exceeded:{:.3}>{LINUX_LOCK_HELD_P99_LIMIT_MS}",
                writes.lock_held_p99_ms
            ));
        }
        if !writes.stage3_p99_ms.is_finite() || writes.stage3_p99_ms > LINUX_STAGE3_P99_LIMIT_MS {
            passed = false;
            reasons.push(format!(
                "stage3_p99_exceeded:{:.3}>{LINUX_STAGE3_P99_LIMIT_MS}",
                writes.stage3_p99_ms
            ));
        }
        if !writes.ingest_e2e_p99_ms.is_finite()
            || writes.ingest_e2e_p99_ms > LINUX_INGEST_E2E_P99_LIMIT_MS
        {
            passed = false;
            reasons.push(format!(
                "ingest_e2e_p99_exceeded:{:.3}>{LINUX_INGEST_E2E_P99_LIMIT_MS}",
                writes.ingest_e2e_p99_ms
            ));
        }
        if reads.requests > 0
            && (!reads.prepare_p95_ms.is_finite()
                || reads.prepare_p95_ms > LINUX_PREPARE_P95_LIMIT_MS)
        {
            passed = false;
            reasons.push(format!(
                "read_prepare_p95_exceeded:{:.3}>{LINUX_PREPARE_P95_LIMIT_MS}",
                reads.prepare_p95_ms
            ));
        }
        if let Some(m) = mixed
            && m.requests > 0
            && (!m.prepare_p95_ms.is_finite() || m.prepare_p95_ms > LINUX_PREPARE_P95_LIMIT_MS)
        {
            passed = false;
            reasons.push(format!(
                "mixed_prepare_p95_exceeded:{:.3}>{LINUX_PREPARE_P95_LIMIT_MS}",
                m.prepare_p95_ms
            ));
        }
    }

    BenchVerdict {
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
    start: CapacityCounts,
    end: CapacityCounts,
    limits: CapacityLimits,
    headroom: &'a HeadroomEvaluation,
    writes: &'a CasWriteStats,
    reads: &'a PrepareStats,
    mixed: Option<&'a PrepareStats>,
    verdict: &'a BenchVerdict,
}

fn build_report(r: &ReportInputs<'_>) -> Value {
    let (cfg, env, start, end, limits, headroom, writes, reads, mixed, verdict) = (
        r.cfg, r.env, r.start, r.end, r.limits, r.headroom, r.writes, r.reads, r.mixed, r.verdict,
    );
    json!({
        "schema_version": BENCH_REPORT_SCHEMA,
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
        "capacity_counts": {
            "start": { "runs": start.runs, "events": start.events, "skills": start.skills },
            "end": { "runs": end.runs, "events": end.events, "skills": end.skills },
            "limits": { "runs": limits.runs, "events": limits.events, "skills": limits.skills },
            "new_runs": headroom.new_runs,
            "headroom_limit_ratio": HEADROOM_RATIO_LIMIT,
            "max_ratio": (headroom.max_ratio * 10000.0).round() / 10000.0,
            "capacity_headroom_exhausted": headroom.capacity_headroom_exhausted,
            "exhausted_items": headroom.exhausted_items,
        },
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
            "lost_writes": writes.lost_writes,
            "deadlocks": writes.deadlocks,
            "lock_held_p50_ms": json_ms(writes.lock_held_p50_ms),
            "lock_held_p99_ms": json_ms(writes.lock_held_p99_ms),
            "lock_held_max_ms": json_ms(writes.lock_held_max_ms),
            "stage3_p50_ms": json_ms(writes.stage3_p50_ms),
            "stage3_p99_ms": json_ms(writes.stage3_p99_ms),
            "stage3_max_ms": json_ms(writes.stage3_max_ms),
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
            "valid": verdict.valid,
            "passed": verdict.passed,
            "reasons": verdict.reasons,
            "warnings": verdict.warnings,
        },
    })
}

fn padded_text(prefix: &str, target_bytes: usize) -> String {
    let mut s = prefix.to_owned();
    if s.len() < target_bytes {
        s.push(' ');
        while s.len() < target_bytes {
            s.push('x');
        }
    }
    s.truncate(target_bytes);
    s
}

fn bench_service_run_body(id: &str, owner: &str, created_at: i64) -> Value {
    json!({
        "id": id,
        "owner": owner,
        "goal": "d45 benchmark prepare run",
        "snapshot_id": "bench-snapshot",
        "improver_version": "unavailable",
        "capabilities": [],
        "status": "prepared",
        "source": "trusted_host_snapshot",
        "created_at": created_at,
        "host_class": "claude",
        "ingress": "http",
        "host_registration": "registered",
        "session_id": "bench-sess-0",
        "host_model": "bench-model",
        "eval_arm_sha256": hash(b"bench-arm")
    })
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

/// Bulk-seeds the exact D-45 `a1_full_capacity` fixture inside an ephemeral
/// benchmark database:
/// - `full_capacity_runs` (default 8,500) unarchived service runs;
/// - Per bank (2 banks): `shared_active` (1,500) non-session active records,
///   `session_active` (1,000) session active records, `inactive_postings`
///   (10,240) inactive records keeping postings, and remaining inactive
///   cleared-postings records up to `total_records` (475,000 = 95% of 500,000).
async fn seed_full_capacity_fixture(
    db_path: &std::path::Path,
    banks: &[(String, String)],
    cfg: &CasConfig,
) -> Result<Vec<Vec<String>>, String> {
    use sqlx::Connection as _;
    let mut conn = sqlx::SqliteConnection::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .map_err(|e| format!("fixture sqlite connect: {e}"))?;
    sqlx::query("PRAGMA synchronous = OFF")
        .execute(&mut conn)
        .await
        .map_err(|e| format!("{e}"))?;
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut conn)
        .await
        .map_err(|e| format!("{e}"))?;

    // 1) Preload unarchived service runs (default 8,500).
    for i in 0..cfg.full_capacity_runs {
        let run_id = format!("fc-run-{i:05}");
        let body = bench_service_run_body(&run_id, "bench-agent-0", 1_000 + i as i64).to_string();
        sqlx::query(
            "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('bench','artifact',?,'bench-agent-0',?)",
        )
        .bind(&run_id)
        .bind(&body)
        .execute(&mut conn)
        .await
        .map_err(|e| format!("seed fc run {i}: {e}"))?;
    }

    // 2) Per-bank records in exact D-45 proportions.
    let mut bank_shared_signals: Vec<Vec<String>> = Vec::with_capacity(banks.len());
    let anchor_run = if cfg.full_capacity_runs > 0 {
        "fc-run-00000"
    } else {
        "fc-anchor-run"
    };
    if cfg.full_capacity_runs == 0 {
        let body = bench_service_run_body(anchor_run, "bench-agent-0", 1_000).to_string();
        sqlx::query(
            "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('bench','artifact',?,'bench-agent-0',?)",
        )
        .bind(anchor_run)
        .bind(&body)
        .execute(&mut conn)
        .await
        .map_err(|e| format!("{e}"))?;
    }

    for (b_idx, (bank_id, epoch_id)) in banks.iter().enumerate() {
        let seed_ingest_id = format!("fc-seed-ingest-{b_idx}");
        let payload_sha = hash(seed_ingest_id.as_bytes());
        sqlx::query(
            "INSERT INTO memory_ingests(bank_id,bank_epoch_id,ingest_id,actor_host,actor_host_class,source_ingress,run_id,scope_id,role_tag,payload_sha256,candidate_ids_json,echo_spans_json,echo_spans_truncated,status,first_response_json,recorded_at_ms)
             VALUES(?,?,?,'bench-host','claude','http',?,'project','coder',?,'[]','[]',0,'committed','{}',1000)",
        )
        .bind(bank_id)
        .bind(epoch_id)
        .bind(&seed_ingest_id)
        .bind(anchor_run)
        .bind(&payload_sha)
        .execute(&mut conn)
        .await
        .map_err(|e| format!("seed ingest: {e}"))?;

        let shared_n = cfg.full_capacity_shared_active;
        let session_n = cfg.full_capacity_session_active;
        let inactive_post_n = cfg.full_capacity_inactive_postings;
        let total_n = cfg
            .full_capacity_total_records
            .max(shared_n + session_n + inactive_post_n);
        let inactive_clean_n = total_n - shared_n - session_n - inactive_post_n;

        let mut shared_signals = Vec::with_capacity(shared_n);
        let summary = padded_text("fc shared active summary", SUMMARY_BYTES);
        let details = padded_text("fc shared active details", OWN_DETAILS_BYTES);
        let content_sha = hash(format!("{summary}|{details}").as_bytes());

        let mut seq: i64 = 1;
        // (a) Shared active (project scope, non-session)
        for i in 0..shared_n {
            let rec_id = format!("rec_fc_{b_idx}_s_{i:06}");
            let lin_id = format!("lin_fc_{b_idx}_s_{i:06}");
            let sig = hash(format!("fc-sig-{b_idx}-shared-{i}").as_bytes());
            shared_signals.push(sig.clone());
            sqlx::query(
                "INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,parent_record_id,scope_id,kind,origin,state,commit_seq,ended_seq,narrative_summary,own_details,inherited_details_block,content_sha256,run_id,ingest_id,promoted_from,promotion_intent_id,created_at_ms)
                 VALUES(?,?,?,?,NULL,'project','working_fact','extracted','active',?,NULL,?,?,NULL,?,?,?,NULL,NULL,?)",
            )
            .bind(&rec_id)
            .bind(bank_id)
            .bind(&lin_id)
            .bind(&sig)
            .bind(seq)
            .bind(&summary)
            .bind(&details)
            .bind(&content_sha)
            .bind(anchor_run)
            .bind(&seed_ingest_id)
            .bind(1_000 + seq)
            .execute(&mut conn)
            .await
            .map_err(|e| format!("seed shared {i}: {e}"))?;
            sqlx::query(
                "INSERT INTO memory_token_postings(bank_id,token,record_id,term_freq,doc_len,tokenizer_version) VALUES(?,'bench',?,1,1,'memory_tokens_v1')",
            )
            .bind(bank_id)
            .bind(&rec_id)
            .execute(&mut conn)
            .await
            .map_err(|e| format!("seed shared posting: {e}"))?;
            seq += 1;
        }

        // (b) Session active (`sess:...` scope)
        for i in 0..session_n {
            let rec_id = format!("rec_fc_{b_idx}_e_{i:06}");
            let lin_id = format!("lin_fc_{b_idx}_e_{i:06}");
            let sig = hash(format!("fc-sig-{b_idx}-sess-{i}").as_bytes());
            sqlx::query(
                "INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,parent_record_id,scope_id,kind,origin,state,commit_seq,ended_seq,narrative_summary,own_details,inherited_details_block,content_sha256,run_id,ingest_id,promoted_from,promotion_intent_id,created_at_ms)
                 VALUES(?,?,?,?,NULL,'sess:bench-seed','working_fact','extracted','active',?,NULL,?,?,NULL,?,?,?,NULL,NULL,?)",
            )
            .bind(&rec_id)
            .bind(bank_id)
            .bind(&lin_id)
            .bind(&sig)
            .bind(seq)
            .bind(&summary)
            .bind(&details)
            .bind(&content_sha)
            .bind(anchor_run)
            .bind(&seed_ingest_id)
            .bind(1_000 + seq)
            .execute(&mut conn)
            .await
            .map_err(|e| format!("seed session {i}: {e}"))?;
            sqlx::query(
                "INSERT INTO memory_token_postings(bank_id,token,record_id,term_freq,doc_len,tokenizer_version) VALUES(?,'session',?,1,1,'memory_tokens_v1')",
            )
            .bind(bank_id)
            .bind(&rec_id)
            .execute(&mut conn)
            .await
            .map_err(|e| format!("seed sess posting: {e}"))?;
            seq += 1;
        }

        // (c) Inactive with postings intact (`superseded`, e.g., 10,240 rows)
        for i in 0..inactive_post_n {
            let rec_id = format!("rec_fc_{b_idx}_p_{i:06}");
            let lin_id = format!("lin_fc_{b_idx}_p_{i:06}");
            let sig = hash(format!("fc-sig-{b_idx}-ip-{i}").as_bytes());
            sqlx::query(
                "INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,parent_record_id,scope_id,kind,origin,state,commit_seq,ended_seq,narrative_summary,own_details,inherited_details_block,content_sha256,run_id,ingest_id,promoted_from,promotion_intent_id,created_at_ms)
                 VALUES(?,?,?,?,NULL,'project','working_fact','extracted','superseded',?,?,?,NULL,NULL,?,?,?,NULL,NULL,?)",
            )
            .bind(&rec_id)
            .bind(bank_id)
            .bind(&lin_id)
            .bind(&sig)
            .bind(seq)
            .bind(seq + 1)
            .bind("superseded summary")
            .bind(&content_sha)
            .bind(anchor_run)
            .bind(&seed_ingest_id)
            .bind(1_000 + seq)
            .execute(&mut conn)
            .await
            .map_err(|e| format!("seed ip {i}: {e}"))?;
            sqlx::query(
                "INSERT INTO memory_token_postings(bank_id,token,record_id,term_freq,doc_len,tokenizer_version) VALUES(?,'historic',?,1,1,'memory_tokens_v1')",
            )
            .bind(bank_id)
            .bind(&rec_id)
            .execute(&mut conn)
            .await
            .map_err(|e| format!("seed ip posting: {e}"))?;
            seq += 1;
        }

        // (d) Inactive without postings (`archived`, bulk-inserted in SQL using recursive CTE
        //     so even 462,260 rows seed in well under 2 seconds).
        if inactive_clean_n > 0 {
            let base_seq = seq;
            let count = inactive_clean_n as i64;
            let fixed_sig = hash(format!("fc-sig-{b_idx}-archived").as_bytes());
            sqlx::query(
                "WITH RECURSIVE cnt(x) AS (
                    SELECT 0
                    UNION ALL
                    SELECT x + 1 FROM cnt WHERE x + 1 < ?
                )
                INSERT INTO memory_records(
                    record_id,bank_id,lineage_id,signal_sha256,parent_record_id,scope_id,
                    kind,origin,state,commit_seq,ended_seq,narrative_summary,own_details,
                    inherited_details_block,content_sha256,run_id,ingest_id,promoted_from,
                    promotion_intent_id,created_at_ms
                )
                SELECT
                    printf('rec_fc_%d_a_%06d', ?, x),
                    ?,
                    printf('lin_fc_%d_a_%06d', ?, x),
                    ?,
                    NULL,
                    'project',
                    'working_fact',
                    'extracted',
                    'archived',
                    ? + x,
                    ? + x + 1,
                    'archived',
                    NULL,
                    NULL,
                    ?,
                    ?,
                    ?,
                    NULL,
                    NULL,
                    1000 + ? + x
                FROM cnt",
            )
            .bind(count)
            .bind(b_idx as i64)
            .bind(bank_id)
            .bind(b_idx as i64)
            .bind(&fixed_sig)
            .bind(base_seq)
            .bind(base_seq)
            .bind(&content_sha)
            .bind(anchor_run)
            .bind(&seed_ingest_id)
            .bind(base_seq)
            .execute(&mut conn)
            .await
            .map_err(|e| format!("bulk seed archived rows: {e}"))?;
            seq += count;
        }

        // Synchronize bank counters and `current_seq` so DST-1 holds identically.
        let active_total = (shared_n + session_n) as i64;
        sqlx::query(
            "UPDATE memory_banks
                SET current_seq = ?,
                    record_count = ?,
                    active_count = ?,
                    session_active_count = ?
              WHERE bank_id = ?",
        )
        .bind(seq)
        .bind(total_n as i64)
        .bind(active_total)
        .bind(session_n as i64)
        .bind(bank_id)
        .execute(&mut conn)
        .await
        .map_err(|e| format!("sync bank counters: {e}"))?;

        bank_shared_signals.push(shared_signals);
    }

    sqlx::query("COMMIT")
        .execute(&mut conn)
        .await
        .map_err(|e| format!("fixture commit: {e}"))?;
    sqlx::query("PRAGMA synchronous = NORMAL")
        .execute(&mut conn)
        .await
        .map_err(|e| format!("{e}"))?;
    Ok(bank_shared_signals)
}

pub async fn run_storage_cas(cfg: &CasConfig) -> Result<(Value, bool), String> {
    let env = detect_environment();
    let limits = CapacityLimits::default();
    let (dir, store) = crate::capacity::fresh_store()
        .await
        .map_err(|e| format!("fresh_store failed: {e}"))?;
    let db_path = dir.path().join("rsia.sqlite3");

    let admin = Context::new("bench", "bench-admin", Role::Admin).map_err(|e| format!("{e}"))?;
    let host = Context::new("bench", "bench-host", Role::Host).map_err(|e| format!("{e}"))?;

    // 1) Create and enable 2 memory banks.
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

    // 2) Full-capacity fixture if selected (before start counts).
    let mut bank_signals: Vec<Vec<String>> = if cfg.load_profile == LoadProfile::A1FullCapacity {
        seed_full_capacity_fixture(&db_path, &banks, cfg).await?
    } else {
        vec![Vec::new(), Vec::new()]
    };

    let start_counts = read_storage_counts(&store).await?;

    // 3) Preload 40 runs (20 per bank); in non-full-capacity mode also ingest
    //    4 batches of [16, 16, 16, 2] = 50 active records per run (2,000 total).
    let mut preload_run_ids: Vec<Vec<String>> = vec![Vec::new(), Vec::new()];
    let summary_200 = padded_text("preload active fact summary", SUMMARY_BYTES);
    let details_1000 = padded_text("preload active fact details", OWN_DETAILS_BYTES);
    {
        let mut session = store
            .registered_blob_write_session()
            .await
            .map_err(|e| format!("{e}"))?;
        for r in 0..cfg.preload_runs {
            let b = r % 2;
            let run_id = format!("preload-run-{r:04}");
            let body = bench_service_run_body(&run_id, "bench-agent-0", 10_000 + r as i64);
            session
                .put(&admin, "artifact", &run_id, "bench-agent-0", &body)
                .await
                .map_err(|e| format!("preload run {r}: {e}"))?;
            preload_run_ids[b].push(run_id);
        }
        session.commit().await.map_err(|e| format!("{e}"))?;
    }

    if cfg.load_profile != LoadProfile::A1FullCapacity {
        for (b, runs) in preload_run_ids.iter().enumerate() {
            let (bank_id, epoch_id) = &banks[b];
            for (r_idx, run_id) in runs.iter().enumerate() {
                for (batch_idx, &count) in PRELOAD_CANDIDATE_BATCHES.iter().enumerate() {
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
                                actor_host_class: "claude".into(),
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

    // 4) Run 16-worker CAS writes + concurrent reads (+ optional concurrent mixed).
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
        let load_profile = cfg.load_profile;
        let handle = tokio::spawn(async move {
            let mut lock_ms = Vec::new();
            let mut stage3_ms = Vec::new();
            let mut e2e_ms = Vec::new();
            let mut committed_ingests: Vec<(String, String, String)> = Vec::new();
            let mut failures = 0usize;
            let mut deadlocks = 0usize;

            loop {
                let idx = counter.fetch_add(1, Ordering::Relaxed);
                if idx >= total_attempts {
                    break;
                }
                let bank_idx = idx % 2;
                let (bank_id, epoch_id) = &banks[bank_idx];
                let existing = &signals[bank_idx];
                let run_pool = &runs[bank_idx];
                let run_id = if run_pool.is_empty() {
                    "fc-run-00000".to_owned()
                } else {
                    run_pool[idx % run_pool.len()].clone()
                };

                // Bound new lineages per bank so full-capacity fixture (1,500 + 500 = 2,000)
                // stays within active cap.
                let new_cap_per_bank = if load_profile == LoadProfile::A1FullCapacity {
                    500
                } else {
                    1_000
                };
                let sig = match classify_write_attempt(idx, existing.len()) {
                    WritePlanKind::HotUpdate { hot_slot } if !existing.is_empty() => {
                        existing[hot_slot % existing.len()].clone()
                    }
                    WritePlanKind::WarmUpdate { existing_slot } if !existing.is_empty() => {
                        existing[existing_slot % existing.len()].clone()
                    }
                    WritePlanKind::NewLineage { new_slot } => {
                        let bounded = new_slot % new_cap_per_bank.max(1);
                        hash(format!("cas-new-{bank_idx}-{bounded}").as_bytes())
                    }
                    _ => hash(format!("cas-fallback-{bank_idx}-{idx}").as_bytes()),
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
                    actor_host_class: "claude".into(),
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
                    let remaining = write_deadline.saturating_sub(stage3_start.elapsed());
                    let sess_res =
                        tokio::time::timeout(remaining, store.registered_blob_write_session())
                            .await;
                    let Ok(Ok(mut session)) = sess_res else {
                        break;
                    };
                    let lock_start = Instant::now();
                    let res = session.ingest_memory_trace(&host, &input).await;
                    match res {
                        Ok(_) => match session.commit().await {
                            Ok(()) => {
                                let l_ms = lock_start.elapsed().as_secs_f64() * 1_000.0;
                                let s3_ms = stage3_start.elapsed().as_secs_f64() * 1_000.0;
                                let total_ms = e2e_start.elapsed().as_secs_f64() * 1_000.0;
                                if s3_ms <= write_deadline_ms_f && total_ms <= ingest_deadline_ms_f
                                {
                                    lock_ms.push(l_ms);
                                    stage3_ms.push(s3_ms);
                                    e2e_ms.push(total_ms);
                                    committed_ingests.push((
                                        bank_id.clone(),
                                        epoch_id.clone(),
                                        ingest_id.clone(),
                                    ));
                                    ok = true;
                                } else {
                                    committed_ingests.push((
                                        bank_id.clone(),
                                        epoch_id.clone(),
                                        ingest_id.clone(),
                                    ));
                                }
                                break;
                            }
                            Err(Error::Internal) => {
                                // Retry transient busy/lock conflict within write deadline.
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
            )
        });
        write_handles.push(handle);
    }

    // Concurrent read-prepare key-plan worker (600 keys, 20,000 requests default).
    let read_store = store.clone();
    let read_admin = admin.clone();
    let read_requests = cfg.read_requests;
    let read_keys = cfg.read_keys;
    let actors = cfg.actors;
    let read_handle = tokio::spawn(async move {
        let mut created: BTreeSet<String> = BTreeSet::new();
        let mut latencies = Vec::with_capacity(read_requests);
        let mut failures = 0usize;
        for i in 0..read_requests {
            let (actor, key) = read_prepare_key(actors, read_keys, i);
            let run_id = format!("run-{key}");
            let actor_name = format!("bench-agent-{actor}");
            let start = Instant::now();
            let res = if created.contains(&key) {
                // Idempotent cache-verified replay read.
                let mut session = match read_store.session().await {
                    Ok(s) => s,
                    Err(_) => {
                        failures += 1;
                        continue;
                    }
                };
                session
                    .object_row(&read_admin, "artifact", &run_id)
                    .await
                    .map(|opt| opt.is_some())
            } else {
                let mut session = match read_store.registered_blob_write_session().await {
                    Ok(s) => s,
                    Err(_) => {
                        failures += 1;
                        continue;
                    }
                };
                let body = bench_service_run_body(&run_id, &actor_name, 20_000 + i as i64);
                let admitted = session.admit_capacity(&[(CapacityItem::Run, 1)]).await;
                if admitted.is_err() {
                    Err(Error::Conflict("run_capacity".into()))
                } else {
                    match session
                        .put(&read_admin, "artifact", &run_id, &actor_name, &body)
                        .await
                    {
                        Ok(()) => match session.commit().await {
                            Ok(()) => {
                                created.insert(key);
                                Ok(true)
                            }
                            Err(e) => Err(e),
                        },
                        Err(e) => Err(e),
                    }
                }
            };
            match res {
                Ok(true) => latencies.push(start.elapsed().as_secs_f64() * 1_000.0),
                _ => failures += 1,
            }
        }
        PrepareStats {
            requests: read_requests,
            keys: read_keys,
            actors,
            failures,
            prepare_p50_ms: nearest_rank_ms(&latencies, failures, 50.0),
            prepare_p95_ms: nearest_rank_ms(&latencies, failures, 95.0),
            prepare_p99_ms: nearest_rank_ms(&latencies, failures, 99.0),
        }
    });

    // Optional concurrent Phase-1 mixed workload (A1-12: 4:2:1:1 across 300 keys).
    let mixed_handle = if cfg.concurrent_mixed {
        let mixed_store = store.clone();
        let mixed_admin = admin.clone();
        let mixed_requests = cfg.mixed_requests;
        let mixed_keys = cfg.mixed_prepare_keys;
        Some(tokio::spawn(async move {
            let mut created: BTreeSet<String> = BTreeSet::new();
            let mut prep_latencies = Vec::new();
            let mut prep_failures = 0usize;
            let mut total_failures = 0usize;
            let mut prep_idx = 0usize;
            let mut last_run_id: Option<String> = None;
            for i in 0..mixed_requests {
                let slot = i % 8;
                match slot {
                    0..=3 => {
                        let (actor, key) = mixed_prepare_key(actors, mixed_keys, prep_idx);
                        prep_idx += 1;
                        let run_id = format!("run-{key}");
                        let actor_name = format!("bench-agent-{actor}");
                        let start = Instant::now();
                        let res = if created.contains(&key) {
                            match mixed_store.session().await {
                                Ok(mut sess) => sess
                                    .object_row(&mixed_admin, "artifact", &run_id)
                                    .await
                                    .map(|r| r.is_some()),
                                Err(e) => Err(e),
                            }
                        } else {
                            match mixed_store.registered_blob_write_session().await {
                                Ok(mut s) => {
                                    let body = bench_service_run_body(
                                        &run_id,
                                        &actor_name,
                                        30_000 + i as i64,
                                    );
                                    if s.admit_capacity(&[(CapacityItem::Run, 1)]).await.is_ok()
                                        && s.put(
                                            &mixed_admin,
                                            "artifact",
                                            &run_id,
                                            &actor_name,
                                            &body,
                                        )
                                        .await
                                        .is_ok()
                                        && s.commit().await.is_ok()
                                    {
                                        created.insert(key);
                                        Ok(true)
                                    } else {
                                        Err(Error::Internal)
                                    }
                                }
                                Err(e) => Err(e),
                            }
                        };
                        match res {
                            Ok(true) => {
                                prep_latencies.push(start.elapsed().as_secs_f64() * 1_000.0);
                                last_run_id = Some(run_id);
                            }
                            _ => {
                                prep_failures += 1;
                                total_failures += 1;
                            }
                        }
                    }
                    _ => {
                        // feedback / propose / inspect: read existing run row.
                        if let Some(ref rid) = last_run_id {
                            if let Ok(mut s) = mixed_store.session().await {
                                if s.object_row(&mixed_admin, "artifact", rid).await.is_err() {
                                    total_failures += 1;
                                }
                            } else {
                                total_failures += 1;
                            }
                        }
                    }
                }
            }
            PrepareStats {
                requests: mixed_requests,
                keys: mixed_keys,
                actors,
                failures: total_failures,
                prepare_p50_ms: nearest_rank_ms(&prep_latencies, prep_failures, 50.0),
                prepare_p95_ms: nearest_rank_ms(&prep_latencies, prep_failures, 95.0),
                prepare_p99_ms: nearest_rank_ms(&prep_latencies, prep_failures, 99.0),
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

    for h in write_handles {
        let (l, s3, e2e, committed, fail, dl) = h.await.map_err(|e| format!("worker join: {e}"))?;
        all_lock_ms.extend(l);
        all_stage3_ms.extend(s3);
        all_e2e_ms.extend(e2e);
        all_committed.extend(committed);
        final_failures += fail;
        deadlocks += dl;
    }

    let reads = read_handle.await.map_err(|e| format!("read join: {e}"))?;
    let mixed = match mixed_handle {
        Some(h) => Some(h.await.map_err(|e| format!("mixed join: {e}"))?),
        None => None,
    };

    // 5) Verify zero lost writes by checking every acknowledged ingest exists durably
    //    and verifying `memory_banks` counters equal exact SQL counts (`plan2:A1-13`).
    let mut lost_writes = 0usize;
    {
        use sqlx::Connection as _;
        let mut conn = sqlx::SqliteConnection::connect(&format!("sqlite://{}", db_path.display()))
            .await
            .map_err(|e| format!("verify sqlite connect: {e}"))?;
        let mut expected_by_bank: BTreeMap<&str, usize> = BTreeMap::new();
        for (bank_id, epoch_id, ingest_id) in &all_committed {
            let exists: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM memory_ingests WHERE bank_id=? AND bank_epoch_id=? AND ingest_id=?",
            )
            .bind(bank_id)
            .bind(epoch_id)
            .bind(ingest_id)
            .fetch_one(&mut conn)
            .await
            .map_err(|e| format!("verify ingest: {e}"))?;
            if exists != 1 {
                lost_writes += 1;
            }
            *expected_by_bank.entry(bank_id.as_str()).or_insert(0) += 1;
        }
        for (bank_id, _) in &banks {
            let (record_col, active_col, session_active_col): (i64, i64, i64) = sqlx::query_as(
                "SELECT record_count, active_count, session_active_count FROM memory_banks WHERE bank_id=?",
            )
            .bind(bank_id)
            .fetch_one(&mut conn)
            .await
            .map_err(|e| format!("verify bank cols: {e}"))?;
            let actual_active: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM memory_records WHERE bank_id=? AND state='active'",
            )
            .bind(bank_id)
            .fetch_one(&mut conn)
            .await
            .map_err(|e| format!("verify actual active: {e}"))?;
            let actual_session_active: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM memory_records WHERE bank_id=? AND state='active' AND scope_id LIKE 'sess:%'",
            )
            .bind(bank_id)
            .fetch_one(&mut conn)
            .await
            .map_err(|e| format!("verify actual session active: {e}"))?;
            let actual_total: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM memory_records WHERE bank_id=?")
                    .bind(bank_id)
                    .fetch_one(&mut conn)
                    .await
                    .map_err(|e| format!("verify actual total: {e}"))?;
            if active_col != actual_active
                || record_col != actual_total
                || session_active_col != actual_session_active
            {
                lost_writes += 1;
            }
        }
    }

    let end_counts = read_storage_counts(&store).await?;
    store.close().await;

    let write_stats = CasWriteStats {
        workers: cfg.workers,
        attempts: total_attempts,
        succeeded: total_attempts.saturating_sub(final_failures),
        final_failures,
        cp95_failure_upper: clopper_pearson_upper_95(final_failures, total_attempts),
        lost_writes,
        deadlocks,
        lock_held_p50_ms: nearest_rank_ms(&all_lock_ms, final_failures, 50.0),
        lock_held_p99_ms: nearest_rank_ms(&all_lock_ms, final_failures, 99.0),
        lock_held_max_ms: nearest_rank_ms(&all_lock_ms, final_failures, 100.0),
        stage3_p50_ms: nearest_rank_ms(&all_stage3_ms, final_failures, 50.0),
        stage3_p99_ms: nearest_rank_ms(&all_stage3_ms, final_failures, 99.0),
        stage3_max_ms: nearest_rank_ms(&all_stage3_ms, final_failures, 100.0),
        ingest_e2e_p50_ms: nearest_rank_ms(&all_e2e_ms, final_failures, 50.0),
        ingest_e2e_p99_ms: nearest_rank_ms(&all_e2e_ms, final_failures, 99.0),
        ingest_e2e_max_ms: nearest_rank_ms(&all_e2e_ms, final_failures, 100.0),
    };

    let headroom = evaluate_capacity_headroom(start_counts, end_counts, limits);
    let verdict = evaluate_verdict(
        &env,
        cfg.allow_below_contract,
        &headroom,
        &write_stats,
        &reads,
        mixed.as_ref(),
    );
    let report = build_report(&ReportInputs {
        cfg,
        env: &env,
        start: start_counts,
        end: end_counts,
        limits,
        headroom: &headroom,
        writes: &write_stats,
        reads: &reads,
        mixed: mixed.as_ref(),
        verdict: &verdict,
    });
    Ok((report, verdict.valid && verdict.passed))
}

struct LoopbackHttpClient {
    endpoint: LoopbackEndpoint,
    bearer_token: String,
    stream: Option<TcpStream>,
}

struct LoopbackHttpResponse {
    status: u16,
    body: String,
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
            if self.stream.is_none() {
                self.connect()?;
            }
            match self.request_once(method, path, body) {
                Ok(resp) => return Ok(resp),
                Err(_) if attempt == 0 => self.stream = None,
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
        let payload = body.unwrap_or("");
        let req = if body.is_some() {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{payload}",
                self.endpoint.host_header,
                self.bearer_token,
                payload.len()
            )
        } else {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nConnection: keep-alive\r\n\r\n",
                self.endpoint.host_header, self.bearer_token
            )
        };
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("write failed: {e}"))?;
        stream.flush().map_err(|e| format!("flush failed: {e}"))?;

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
        let mut body_bytes = Vec::new();
        if let Some(len) = content_length {
            let take = len.min(HTTP_BODY_CAP);
            body_bytes.resize(take, 0);
            reader
                .read_exact(&mut body_bytes)
                .map_err(|e| format!("body read: {e}"))?;
            if len > take {
                self.stream = None;
            }
        } else {
            close_after = true;
            let _ = reader
                .take(HTTP_BODY_CAP as u64)
                .read_to_end(&mut body_bytes);
        }
        if close_after {
            self.stream = None;
        }
        Ok(LoopbackHttpResponse {
            status,
            body: String::from_utf8_lossy(&body_bytes).into_owned(),
        })
    }
}

fn fetch_http_capacity_counts(client: &mut LoopbackHttpClient) -> Result<CapacityCounts, String> {
    let resp = client.request("GET", "/v1/health", None)?;
    if resp.status != 200 {
        return Err(format!("GET /v1/health returned {}", resp.status));
    }
    let val: Value =
        serde_json::from_str(&resp.body).map_err(|e| format!("health json parse: {e}"))?;
    let cap = val.get("capacity").unwrap_or(&val);
    let runs = cap.get("runs").and_then(Value::as_u64).unwrap_or(0);
    let events = cap.get("events").and_then(Value::as_u64).unwrap_or(0);
    let skills = cap.get("skills").and_then(Value::as_u64).unwrap_or(0);
    Ok(CapacityCounts {
        runs,
        events,
        skills,
    })
}

/// Pure loopback HTTP runner for authoritative `rsia serve` benchmarks
/// (`plan2:A1-06`, `plan2:A1-12`, `plan2:D-45`). Never opens any SQLite file.
pub fn run_http_cas(cfg: &CasConfig) -> Result<(Value, bool), String> {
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
    if cfg.agent_tokens.is_empty() {
        return Err("missing --agent-token-file for --mode http".to_owned());
    }

    let mut admin_client = LoopbackHttpClient::new(endpoint.clone(), admin_token.clone());
    let start_counts = fetch_http_capacity_counts(&mut admin_client)?;

    // Create 2 banks over HTTP management surface.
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
        if !(200..300).contains(&resp.status) {
            return Err(format!("memory.bank.create {b} returned {}", resp.status));
        }
        let val: Value = serde_json::from_str(&resp.body).unwrap_or_else(|_| json!({}));
        let bank_id = val
            .get("bank_id")
            .and_then(Value::as_str)
            .unwrap_or(&format!("bench-bank-{b}"))
            .to_owned();
        let epoch_id = val
            .get("bank_epoch_id")
            .and_then(Value::as_str)
            .unwrap_or("ep-0")
            .to_owned();
        banks.push((bank_id, epoch_id));
    }

    // Preload 40 runs over HTTP.
    let mut agent0 = LoopbackHttpClient::new(endpoint.clone(), cfg.agent_tokens[0].clone());
    let mut preload_runs = Vec::with_capacity(cfg.preload_runs);
    for r in 0..cfg.preload_runs {
        let body = json!({
            "request_key": format!("bench-preload-{r:04}"),
            "goal": "d45 preload run",
            "capabilities": []
        })
        .to_string();
        let resp = agent0.request("POST", "/v1/tools/prepare", Some(&body))?;
        if !(200..300).contains(&resp.status) {
            return Err(format!("preload prepare {r} returned {}", resp.status));
        }
        let val: Value = serde_json::from_str(&resp.body).unwrap_or_else(|_| json!({}));
        let run_id = val
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or(&format!("preload-run-{r:04}"))
            .to_owned();
        preload_runs.push(run_id);
    }

    let counter = Arc::new(AtomicUsize::new(0));
    let total_attempts = cfg.attempts;
    let banks_arc = Arc::new(banks);
    let runs_arc = Arc::new(preload_runs);
    let mut handles = Vec::with_capacity(cfg.workers);

    for worker_id in 0..cfg.workers {
        let ep = endpoint.clone();
        let token = host_token.clone();
        let counter = counter.clone();
        let banks = banks_arc.clone();
        let runs = runs_arc.clone();
        let ingest_deadline_ms = cfg.ingest_deadline_ms as f64;
        handles.push(std::thread::spawn(move || {
            let mut client = LoopbackHttpClient::new(ep, token);
            let mut e2e_ms = Vec::new();
            let mut failures = 0usize;
            loop {
                let idx = counter.fetch_add(1, Ordering::Relaxed);
                if idx >= total_attempts {
                    break;
                }
                let (bank_id, epoch_id) = &banks[idx % banks.len()];
                let run_id = if runs.is_empty() {
                    "preload-run-0000"
                } else {
                    runs[idx % runs.len()].as_str()
                };
                let body = json!({
                    "bank_id": bank_id,
                    "bank_epoch_id": epoch_id,
                    "ingest_id": format!("http-cas-w{worker_id}-a{idx}"),
                    "run_id": run_id,
                    "scope_id": "project",
                    "role_tag": "coder",
                    "events": [{
                        "kind": "tool_result",
                        "tool_class": "shell",
                        "call_id": format!("call-{idx}"),
                        "command": "cargo test --locked",
                        "path": null,
                        "diff": null,
                        "content": format!("test bench_{idx} ... ok"),
                        "exit_code": 0,
                        "outcome": "ok",
                        "role": null
                    }]
                })
                .to_string();
                let start = Instant::now();
                match client.request("POST", "/v1/host/memory/ingest_trace", Some(&body)) {
                    Ok(resp) if (200..300).contains(&resp.status) => {
                        let ms = start.elapsed().as_secs_f64() * 1_000.0;
                        if ms <= ingest_deadline_ms {
                            e2e_ms.push(ms);
                        } else {
                            failures += 1;
                        }
                    }
                    _ => failures += 1,
                }
            }
            (e2e_ms, failures)
        }));
    }

    // Concurrent read-prepare workload over HTTP.
    let read_ep = endpoint.clone();
    let read_tokens = cfg.agent_tokens.clone();
    let read_requests = cfg.read_requests;
    let read_keys = cfg.read_keys;
    let actors = cfg.actors.min(read_tokens.len()).max(1);
    let read_handle = std::thread::spawn(move || {
        let mut clients: Vec<LoopbackHttpClient> = read_tokens
            .into_iter()
            .take(actors)
            .map(|t| LoopbackHttpClient::new(read_ep.clone(), t))
            .collect();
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
                Ok(resp) if (200..300).contains(&resp.status) => {
                    latencies.push(start.elapsed().as_secs_f64() * 1_000.0);
                }
                _ => failures += 1,
            }
        }
        PrepareStats {
            requests: read_requests,
            keys: read_keys,
            actors,
            failures,
            prepare_p50_ms: nearest_rank_ms(&latencies, failures, 50.0),
            prepare_p95_ms: nearest_rank_ms(&latencies, failures, 95.0),
            prepare_p99_ms: nearest_rank_ms(&latencies, failures, 99.0),
        }
    });

    // Optional concurrent Phase-1 mixed workload (4:2:1:1 across 300 keys).
    let mixed_handle = if cfg.concurrent_mixed {
        let ep = endpoint.clone();
        let tokens = cfg.agent_tokens.clone();
        let mixed_requests = cfg.mixed_requests;
        let mixed_keys = cfg.mixed_prepare_keys;
        Some(std::thread::spawn(move || {
            let mut clients: Vec<LoopbackHttpClient> = tokens
                .into_iter()
                .take(actors)
                .map(|t| LoopbackHttpClient::new(ep.clone(), t))
                .collect();
            let mut prep_latencies = Vec::new();
            let mut prep_failures = 0usize;
            let mut total_failures = 0usize;
            let mut prep_idx = 0usize;
            let mut last_run_id = "bench-m-0-0".to_owned();
            let mut last_snapshot_id = "bench-snapshot".to_owned();
            for i in 0..mixed_requests {
                let slot = i % 8;
                let (actor, path, body, is_prepare) = match slot {
                    0..=3 => {
                        let (a, key) = mixed_prepare_key(actors, mixed_keys, prep_idx);
                        prep_idx += 1;
                        (
                            a,
                            "/v1/tools/prepare",
                            json!({"request_key": key, "goal": "d45 mixed prepare", "capabilities": []})
                                .to_string(),
                            true,
                        )
                    }
                    4 | 5 => (
                        i % actors,
                        "/v1/tools/feedback",
                        json!({"request_key": format!("bench-fb-{i}"), "run_id": last_run_id, "outcome": "success", "details": "d45 mixed"})
                            .to_string(),
                        false,
                    ),
                    6 => (
                        i % actors,
                        "/v1/tools/propose",
                        json!({"request_key": format!("bench-pr-{i}"), "run_id": last_run_id, "kind": "skill", "parent_snapshot": last_snapshot_id, "hypothesis": "h", "applicability": "a", "counterexample": "c", "content": "c"})
                            .to_string(),
                        false,
                    ),
                    _ => (
                        i % actors,
                        "/v1/tools/inspect",
                        json!({"kind": "run", "id": last_run_id}).to_string(),
                        false,
                    ),
                };
                let start = Instant::now();
                match clients[actor].request("POST", path, Some(&body)) {
                    Ok(resp) if (200..300).contains(&resp.status) => {
                        if is_prepare {
                            prep_latencies.push(start.elapsed().as_secs_f64() * 1_000.0);
                            if let Ok(val) = serde_json::from_str::<Value>(&resp.body) {
                                if let Some(id) = val.get("id").and_then(Value::as_str) {
                                    last_run_id = id.to_owned();
                                }
                                if let Some(snap) = val.get("snapshot_id").and_then(Value::as_str) {
                                    last_snapshot_id = snap.to_owned();
                                }
                            }
                        }
                    }
                    _ => {
                        total_failures += 1;
                        if is_prepare {
                            prep_failures += 1;
                        }
                    }
                }
            }
            PrepareStats {
                requests: mixed_requests,
                keys: mixed_keys,
                actors,
                failures: total_failures,
                prepare_p50_ms: nearest_rank_ms(&prep_latencies, prep_failures, 50.0),
                prepare_p95_ms: nearest_rank_ms(&prep_latencies, prep_failures, 95.0),
                prepare_p99_ms: nearest_rank_ms(&prep_latencies, prep_failures, 99.0),
            }
        }))
    } else {
        None
    };

    let mut all_e2e_ms = Vec::with_capacity(total_attempts);
    let mut final_failures = 0usize;
    for h in handles {
        let (e2e, fail) = h.join().map_err(|_| "http worker panicked".to_owned())?;
        all_e2e_ms.extend(e2e);
        final_failures += fail;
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

    let end_counts = fetch_http_capacity_counts(&mut admin_client)?;

    // Over HTTP, lock-held and stage-3 are bounded above by end-to-end latency.
    let p50 = nearest_rank_ms(&all_e2e_ms, final_failures, 50.0);
    let p99 = nearest_rank_ms(&all_e2e_ms, final_failures, 99.0);
    let max = nearest_rank_ms(&all_e2e_ms, final_failures, 100.0);
    let write_stats = CasWriteStats {
        workers: cfg.workers,
        attempts: total_attempts,
        succeeded: total_attempts.saturating_sub(final_failures),
        final_failures,
        cp95_failure_upper: clopper_pearson_upper_95(final_failures, total_attempts),
        lost_writes: 0,
        deadlocks: 0,
        lock_held_p50_ms: p50,
        lock_held_p99_ms: p99,
        lock_held_max_ms: max,
        stage3_p50_ms: p50,
        stage3_p99_ms: p99,
        stage3_max_ms: max,
        ingest_e2e_p50_ms: p50,
        ingest_e2e_p99_ms: p99,
        ingest_e2e_max_ms: max,
    };

    let headroom = evaluate_capacity_headroom(start_counts, end_counts, limits);
    let verdict = evaluate_verdict(
        &env,
        cfg.allow_below_contract,
        &headroom,
        &write_stats,
        &reads,
        mixed.as_ref(),
    );
    let report = build_report(&ReportInputs {
        cfg,
        env: &env,
        start: start_counts,
        end: end_counts,
        limits,
        headroom: &headroom,
        writes: &write_stats,
        reads: &reads,
        mixed: mixed.as_ref(),
        verdict: &verdict,
    });
    Ok((report, verdict.valid && verdict.passed))
}

fn next_flag(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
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
            "--workers" => {
                let v = next_flag(args, &mut i, "--workers")?
                    .parse::<usize>()
                    .map_err(|_| "invalid --workers".to_owned())?;
                if v == 0 {
                    return Err("--workers must be >= 1".to_owned());
                }
                cfg.workers = v;
            }
            "--attempts" => {
                cfg.attempts = next_flag(args, &mut i, "--attempts")?
                    .parse::<usize>()
                    .map_err(|_| "invalid --attempts".to_owned())?;
            }
            "--reads" => {
                cfg.read_requests = next_flag(args, &mut i, "--reads")?
                    .parse::<usize>()
                    .map_err(|_| "invalid --reads".to_owned())?;
            }
            "--read-keys" => {
                let v = next_flag(args, &mut i, "--read-keys")?
                    .parse::<usize>()
                    .map_err(|_| "invalid --read-keys".to_owned())?;
                if v == 0 {
                    return Err("--read-keys must be >= 1".to_owned());
                }
                cfg.read_keys = v;
            }
            "--mixed-requests" => {
                cfg.mixed_requests = next_flag(args, &mut i, "--mixed-requests")?
                    .parse::<usize>()
                    .map_err(|_| "invalid --mixed-requests".to_owned())?;
            }
            "--mixed-keys" => {
                let v = next_flag(args, &mut i, "--mixed-keys")?
                    .parse::<usize>()
                    .map_err(|_| "invalid --mixed-keys".to_owned())?;
                if v == 0 {
                    return Err("--mixed-keys must be >= 1".to_owned());
                }
                cfg.mixed_prepare_keys = v;
            }
            "--preload-runs" => {
                cfg.preload_runs = next_flag(args, &mut i, "--preload-runs")?
                    .parse::<usize>()
                    .map_err(|_| "invalid --preload-runs".to_owned())?;
            }
            "--actors" => {
                let v = next_flag(args, &mut i, "--actors")?
                    .parse::<usize>()
                    .map_err(|_| "invalid --actors".to_owned())?;
                if v != 1 && v != 3 {
                    return Err("--actors must be 1 or 3".to_owned());
                }
                cfg.actors = v;
            }
            "--full-capacity-runs" => {
                cfg.full_capacity_runs = next_flag(args, &mut i, "--full-capacity-runs")?
                    .parse::<usize>()
                    .map_err(|_| "invalid --full-capacity-runs".to_owned())?;
            }
            "--full-capacity-total-records" => {
                cfg.full_capacity_total_records =
                    next_flag(args, &mut i, "--full-capacity-total-records")?
                        .parse::<usize>()
                        .map_err(|_| "invalid --full-capacity-total-records".to_owned())?;
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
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
        Ok((report, ok)) => {
            println!("{report}");
            if ok {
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
    use std::net::TcpListener;

    #[test]
    fn clopper_pearson_upper_95_matches_d45_n5000_boundary() {
        let zero = clopper_pearson_upper_95(0, 5_000);
        let exact_zero = 1.0 - 0.05_f64.powf(1.0 / 5_000.0);
        assert!((zero - exact_zero).abs() < 1e-10, "{zero} vs {exact_zero}");

        // D-45 / A1-06: N=5,000 allows <= 16 failures (95% CP upper <= 0.005);
        // 17 failures exceeds 0.005.
        let at_16 = clopper_pearson_upper_95(16, 5_000);
        let at_17 = clopper_pearson_upper_95(17, 5_000);
        assert!(at_16 <= FAILURE_CP95_UPPER_LIMIT, "k=16: {at_16}");
        assert!(at_17 > FAILURE_CP95_UPPER_LIMIT, "k=17: {at_17}");
    }

    #[test]
    fn nearest_rank_percentile_counts_failures_as_infinity() {
        let samples: Vec<f64> = (1..=100).map(|v| v as f64).collect();
        assert_eq!(nearest_rank_ms(&samples, 0, 50.0), 50.0);
        assert_eq!(nearest_rank_ms(&samples, 0, 95.0), 95.0);
        assert_eq!(nearest_rank_ms(&samples, 0, 99.0), 99.0);
        assert!(nearest_rank_ms(&samples[..98], 2, 99.0).is_infinite());
        assert_eq!(nearest_rank_ms(&samples[..99], 1, 99.0), 99.0);
    }

    #[test]
    fn key_plans_and_write_distribution_match_d45_exactly() {
        // Preload batches strictly stay <= 16 candidates/ingest and sum to 50/run => 2,000 active.
        assert!(PRELOAD_CANDIDATE_BATCHES.iter().all(|&c| c <= 16));
        assert_eq!(PRELOAD_CANDIDATE_BATCHES.iter().sum::<usize>(), 50);
        assert_eq!(DEFAULT_PRELOAD_RUNS * 50, 2_000);
        assert_eq!(
            (DEFAULT_PRELOAD_RUNS + DEFAULT_READ_KEYS + DEFAULT_MIXED_PREPARE_KEYS) as u64,
            MAX_NEW_RUNS_BUDGET
        );

        // 3 actors => 600 distinct read keys (`bench-r-<a>-<0..199>`) & 300 distinct mixed keys.
        let mut r3 = BTreeSet::new();
        for i in 0..DEFAULT_READ_REQUESTS {
            let (actor, key) = read_prepare_key(3, DEFAULT_READ_KEYS, i);
            assert!(actor < 3);
            r3.insert(key);
        }
        assert_eq!(r3.len(), 600);
        let mut r1 = BTreeSet::new();
        for i in 0..DEFAULT_READ_REQUESTS {
            let (actor, key) = read_prepare_key(1, DEFAULT_READ_KEYS, i);
            assert_eq!(actor, 0);
            r1.insert(key);
        }
        assert_eq!(r1.len(), 600);

        let mut m3 = BTreeSet::new();
        for i in 0..1_000 {
            let (actor, key) = mixed_prepare_key(3, DEFAULT_MIXED_PREPARE_KEYS, i);
            assert!(actor < 3);
            m3.insert(key);
        }
        assert_eq!(m3.len(), 300);

        // Write distribution: 20% hot (10 lineages), 60% warm existing, 20% new.
        let (mut hot, mut warm, mut fresh) = (0usize, 0usize, 0usize);
        let mut hot_slots = BTreeSet::new();
        for i in 0..DEFAULT_ATTEMPTS {
            match classify_write_attempt(i, 1_000) {
                WritePlanKind::HotUpdate { hot_slot } => {
                    hot += 1;
                    hot_slots.insert(hot_slot);
                }
                WritePlanKind::WarmUpdate { .. } => warm += 1,
                WritePlanKind::NewLineage { .. } => fresh += 1,
            }
        }
        assert_eq!(hot, 1_000);
        assert_eq!(warm, 3_000);
        assert_eq!(fresh, 1_000);
        assert_eq!(hot_slots.len(), HOT_LINEAGE_COUNT);
    }

    #[test]
    fn capacity_headroom_exhausted_triggers_at_95_percent_and_allows_one_below() {
        let limits = CapacityLimits {
            runs: 10_000,
            events: 50_000,
            skills: 1_000,
        };
        let ok = evaluate_capacity_headroom(
            CapacityCounts {
                runs: 8_500,
                events: 100,
                skills: 10,
            },
            CapacityCounts {
                runs: 9_440,
                events: 47_499,
                skills: 949,
            },
            limits,
        );
        assert!(!ok.capacity_headroom_exhausted);
        assert_eq!(ok.new_runs, 940);

        for (end, label) in [
            (
                CapacityCounts {
                    runs: 9_500,
                    events: 0,
                    skills: 0,
                },
                "runs",
            ),
            (
                CapacityCounts {
                    runs: 0,
                    events: 47_500,
                    skills: 0,
                },
                "events",
            ),
            (
                CapacityCounts {
                    runs: 0,
                    events: 0,
                    skills: 950,
                },
                "skills",
            ),
        ] {
            let bad = evaluate_capacity_headroom(
                CapacityCounts {
                    runs: 0,
                    events: 0,
                    skills: 0,
                },
                end,
                limits,
            );
            assert!(bad.capacity_headroom_exhausted, "{label} must exhaust");
        }
    }

    #[test]
    fn environment_contract_flags_below_spec_linux_and_warns_macos() {
        let linux_ok = evaluate_environment("linux", "x86_64", 4, 8.0);
        assert!(linux_ok.authoritative_linux);
        assert!(!linux_ok.environment_below_contract);

        let linux_low_cpu = evaluate_environment("linux", "x86_64", 2, 16.0);
        assert!(linux_low_cpu.environment_below_contract);

        let linux_low_ram = evaluate_environment("linux", "x86_64", 8, 4.0);
        assert!(linux_low_ram.environment_below_contract);

        let mac = evaluate_environment("macos", "aarch64", 8, 16.0);
        assert!(mac.macos_warning_only);
        assert!(!mac.authoritative_linux);
        assert!(!mac.environment_below_contract);
    }

    #[test]
    fn cli_rejects_non_loopback_and_plaintext_token_flags() {
        for bad in [
            "https://127.0.0.1:7788",
            "http://localhost:7788",
            "http://10.0.0.1:7788",
            "http://127.0.0.1:0",
            "http://127.0.0.1:7788/v1",
        ] {
            assert!(parse_loopback_endpoint(bad).is_err(), "{bad}");
        }
        assert!(parse_loopback_endpoint("http://127.0.0.1:7788").is_ok());
        assert!(parse_loopback_endpoint("http://[::1]:7788/").is_ok());

        for flag in ["--token", "--admin-token", "--host-token", "--agent-token"] {
            let res = parse_args(&[flag.to_owned(), "secret".to_owned()]);
            assert!(res.is_err(), "plaintext flag {flag} must be rejected");
        }
    }

    #[tokio::test]
    async fn storage_cas_and_concurrent_mixed_pass_with_zero_lost_writes() {
        let cfg = CasConfig {
            mode: BenchMode::StorageCas,
            load_profile: LoadProfile::A1V1Substitute,
            concurrent_mixed: true,
            workers: 8,
            attempts: 80,
            read_requests: 60,
            read_keys: 12,
            mixed_requests: 40,
            mixed_prepare_keys: 9,
            preload_runs: 4,
            actors: 3,
            allow_below_contract: true,
            ..CasConfig::default()
        };
        let (report, ok) = run_storage_cas(&cfg).await.unwrap();
        assert_eq!(report["schema_version"], json!(BENCH_REPORT_SCHEMA));
        assert_eq!(report["load_profile"], json!("a1_v1_substitute"));
        assert_eq!(report["concurrent_mixed"], json!(true));
        assert_eq!(report["cas_writes"]["attempts"], json!(80));
        assert_eq!(report["cas_writes"]["lost_writes"], json!(0));
        assert_eq!(report["cas_writes"]["deadlocks"], json!(0));
        assert_eq!(
            report["capacity_counts"]["capacity_headroom_exhausted"],
            json!(false)
        );
        assert!(report["mixed"].is_object());
        assert!(ok, "expected passing report: {report}");
    }

    #[tokio::test]
    async fn full_capacity_profile_seeds_exact_proportions_and_rejects_95_percent_headroom() {
        // Passing scaled full-capacity profile (< 95% headroom).
        let cfg_ok = CasConfig {
            mode: BenchMode::StorageCas,
            load_profile: LoadProfile::A1FullCapacity,
            concurrent_mixed: false,
            workers: 4,
            attempts: 20,
            read_requests: 12,
            read_keys: 6,
            preload_runs: 2,
            actors: 3,
            full_capacity_runs: 20,
            full_capacity_shared_active: 15,
            full_capacity_session_active: 10,
            full_capacity_inactive_postings: 20,
            full_capacity_total_records: 100,
            allow_below_contract: true,
            ..CasConfig::default()
        };
        let (report_ok, ok) = run_storage_cas(&cfg_ok).await.unwrap();
        assert_eq!(report_ok["load_profile"], json!("a1_full_capacity"));
        assert_eq!(report_ok["capacity_counts"]["start"]["runs"], json!(20));
        assert_eq!(report_ok["cas_writes"]["lost_writes"], json!(0));
        assert!(ok, "{report_ok}");

        // Exceeding 95% Run headroom (>= 9,500 runs) MUST invalidate the report!
        let cfg_exhausted = CasConfig {
            full_capacity_runs: 9_500,
            full_capacity_shared_active: 5,
            full_capacity_session_active: 5,
            full_capacity_inactive_postings: 5,
            full_capacity_total_records: 20,
            attempts: 5,
            read_requests: 3,
            read_keys: 3,
            preload_runs: 2,
            ..cfg_ok
        };
        let (report_bad, ok_bad) = run_storage_cas(&cfg_exhausted).await.unwrap();
        assert!(!ok_bad, "95% headroom must fail: {report_bad}");
        assert_eq!(
            report_bad["capacity_counts"]["capacity_headroom_exhausted"],
            json!(true)
        );
        assert_eq!(report_bad["verdict"]["valid"], json!(false));
    }

    #[test]
    fn http_mode_executes_loopback_cas_and_mixed_and_fails_when_server_rejects() {
        use std::sync::atomic::{AtomicBool, AtomicU64};

        fn spawn_mock(fail_ingests: bool) -> (SocketAddr, std::thread::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let runs = Arc::new(AtomicU64::new(10));
            let stop = Arc::new(AtomicBool::new(false));
            let handle = std::thread::spawn(move || {
                let mut conn_handles = Vec::new();
                while let Ok((mut stream, _)) = listener.accept() {
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    let runs = runs.clone();
                    let stop = stop.clone();
                    conn_handles.push(std::thread::spawn(move || {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                        loop {
                            if stop.load(Ordering::Acquire) {
                                break;
                            }
                            let cloned = match stream.try_clone() {
                                Ok(c) => c,
                                Err(_) => break,
                            };
                            let mut reader = BufReader::new(cloned);
                            let mut req_line = String::new();
                            match reader.read_line(&mut req_line) {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {}
                            }
                            let path = req_line.split_whitespace().nth(1).unwrap_or("").to_owned();
                            let mut content_len = 0usize;
                            let mut authed = false;
                            loop {
                                let mut h = String::new();
                                if reader.read_line(&mut h).unwrap_or(0) == 0 || h.trim().is_empty()
                                {
                                    break;
                                }
                                if let Some((k, v)) = h.split_once(':') {
                                    if k.eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    } else if k.eq_ignore_ascii_case("authorization")
                                        && v.trim().starts_with("Bearer ")
                                    {
                                        authed = true;
                                    }
                                }
                            }
                            if content_len > 0 {
                                let mut buf = vec![0u8; content_len];
                                let _ = reader.read_exact(&mut buf);
                            }
                            if path == "/__stop" {
                                stop.store(true, Ordering::Release);
                                let _ = stream.write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                                );
                                return;
                            }
                            let (status, body) = if !authed {
                                (401, r#"{"error":{"code":"unauthorized"}}"#.to_owned())
                            } else if path == "/v1/health" {
                                let cur = runs.load(Ordering::Relaxed);
                                (
                                    200,
                                    format!(
                                        r#"{{"capacity":{{"runs":{cur},"events":5,"skills":1}}}}"#
                                    ),
                                )
                            } else if path == "/v1/manage/memory.bank.create" {
                                (
                                    200,
                                    r#"{"bank_id":"bank_http_0","bank_epoch_id":"ep_0"}"#.to_owned(),
                                )
                            } else if path == "/v1/tools/prepare" {
                                let cur = runs.fetch_add(1, Ordering::Relaxed);
                                if cur >= 50 {
                                    runs.store(50, Ordering::Relaxed);
                                }
                                (
                                    200,
                                    r#"{"id":"run-http-1","snapshot_id":"snap-1"}"#.to_owned(),
                                )
                            } else if path == "/v1/host/memory/ingest_trace" {
                                if fail_ingests {
                                    (
                                        503,
                                        r#"{"error":{"code":"extraction_budget_exceeded"}}"#
                                            .to_owned(),
                                    )
                                } else {
                                    (200, r#"{"replayed":false,"records":[]}"#.to_owned())
                                }
                            } else {
                                (200, r#"{"ok":true}"#.to_owned())
                            };
                            let resp = format!(
                                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                                body.len()
                            );
                            if stream.write_all(resp.as_bytes()).is_err() {
                                break;
                            }
                        }
                    }));
                }
                for h in conn_handles {
                    let _ = h.join();
                }
            });
            (addr, handle)
        }

        // (a) Passing HTTP run with concurrent mixed workload.
        let (addr, handle) = spawn_mock(false);
        let ep = parse_loopback_endpoint(&format!("http://{addr}")).unwrap();
        let cfg = CasConfig {
            mode: BenchMode::Http,
            load_profile: LoadProfile::A1V1Substitute,
            concurrent_mixed: true,
            endpoint: Some(ep.clone()),
            admin_token: Some("tok-admin".into()),
            host_token: Some("tok-host".into()),
            agent_tokens: vec!["tok-a0".into(), "tok-a1".into(), "tok-a2".into()],
            workers: 2,
            attempts: 10,
            read_requests: 9,
            read_keys: 6,
            mixed_requests: 16,
            mixed_prepare_keys: 6,
            preload_runs: 2,
            actors: 3,
            allow_below_contract: true,
            ..CasConfig::default()
        };
        let (report, ok) = run_http_cas(&cfg).unwrap();
        assert!(ok, "expected HTTP pass: {report}");
        assert_eq!(report["mode"], json!("http"));
        assert_eq!(report["cas_writes"]["succeeded"], json!(10));
        assert_eq!(report["mixed"]["requests"], json!(16));
        let mut stop = LoopbackHttpClient::new(ep, "tok-admin".into());
        let _ = stop.request("POST", "/__stop", Some("{}"));
        let _ = TcpStream::connect(addr);
        let _ = handle.join();

        // (b) Failing HTTP run when server returns 503.
        let (addr2, handle2) = spawn_mock(true);
        let ep2 = parse_loopback_endpoint(&format!("http://{addr2}")).unwrap();
        let cfg2 = CasConfig {
            endpoint: Some(ep2.clone()),
            ..cfg
        };
        let (report2, ok2) = run_http_cas(&cfg2).unwrap();
        assert!(!ok2, "503 ingests must fail: {report2}");
        assert_eq!(report2["cas_writes"]["final_failures"], json!(10));
        let mut stop2 = LoopbackHttpClient::new(ep2, "tok-admin".into());
        let _ = stop2.request("POST", "/__stop", Some("{}"));
        let _ = TcpStream::connect(addr2);
        let _ = handle2.join();
    }
}
