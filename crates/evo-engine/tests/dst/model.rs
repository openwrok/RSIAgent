//! Deterministic Simulation Testing (DST) specification model, backend-state
//! invariant checker, and generic lockstep driver for the `a1` memory profile
//! (plan2:A2-01, plan2:AM-07, plan2:AM-16, plan2:AM-50, plan2:D-36, plan2:D-64,
//! plan2:D-84, plan2:D-104, plan2:D-116, plan2:A1-05, plan2:A1-10, plan2:A1-13,
//! plan2:A1-17, plan2:A1-19, plan2:P1-3).
//!
//! Explicit scope boundaries:
//! - `DstProfile::A1Trunk` executes `SpecModel` in lockstep against real SQLite
//!   storage (`RealSqliteBackend` via `Store::open_with_seams`, `Clock::injected`,
//!   `CapacityLimits`, `HostService::prepare_complete_with_meta`,
//!   `Session::{create,configure,archive}_memory_bank`,
//!   `Session::ingest_memory_trace`, and `LifecycleStore::begin_revoke`) for all
//!   nine operations currently wired on trunk.
//! - Three `a1` operations are not yet wired on trunk (`memory.records.archive`,
//!   `memory.cleanup.run`, and `memory_record` revocation cleanup), so full
//!   `plan2:A2-01` `a1` sign-off against real SQLite awaits those operations;
//!   `DstProfile::A1` continues to test full `a1` invariants and permanent
//!   bad-backend faults against `ReferenceStoreAdapter`.
//! - Human-origin records are test-seeded (`A1Operation::SeedHumanRecord`)
//!   because the `a1` profile does not include `memory.records.correct`.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

/// Read-path upstream closure hard ceiling that must never be reached (plan2:A2-01).
pub const MAX_UPSTREAM_CLOSURE_NODES: usize = 10_000;

/// Minimum allowed `run_archive_after_days` value per plan2:D-84 and plan2:A1-17.
pub const MIN_RUN_ARCHIVE_AFTER_DAYS: u32 = 30;

/// Expected `a1` profile error codes that must each appear >= 1 time in the PR gate.
pub const A1_EXPECTED_ERROR_CODES: &[&str] = &[
    "bank_exists",
    "extraction_disabled",
    "epoch_mismatch",
    "ingest_payload_mismatch",
    "bank_archived",
    "run_archived",
    "source_revoked",
    "memory_capacity_exceeded",
    "invalid_input",
    "conflict",
    "not_found",
];

/// Expected `a1` profile skip/warning codes that must each appear >= 1 time in the PR gate.
pub const A1_EXPECTED_SKIP_CODES: &[&str] = &[
    "human_record_protected",
    "lineage_restarted",
    "active_capacity_skipped",
    "code_round_skipped",
];

/// Expected `a1_trunk` profile error codes exercised against real SQLite storage.
pub const A1_TRUNK_EXPECTED_ERROR_CODES: &[&str] = &[
    "bank_exists",
    "extraction_disabled",
    "epoch_mismatch",
    "ingest_payload_mismatch",
    "bank_archived",
    "source_revoked",
    "memory_capacity_exceeded",
    "conflict",
    "not_found",
];

/// Expected `a1_trunk` profile skip/warning codes exercised against real SQLite storage.
pub const A1_TRUNK_EXPECTED_SKIP_CODES: &[&str] = &[
    "human_record_protected",
    "lineage_restarted",
    "active_capacity_skipped",
    "code_round_skipped",
];

pub const MS_PER_DAY: i64 = 86_400_000;
pub const BASE_CLOCK_MS: i64 = 1_736_899_200_000; // 2025-01-15T00:00:00Z
const INITIAL_MODEL_EPOCH_ID: &str = "epoch_1";
const WRONG_MODEL_EPOCH_ID: &str = "epoch_wrong";

/// DST execution profile selecting the subset of memory operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DstProfile {
    A1,
    A1Trunk,
    Full,
}

impl DstProfile {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A1 => "a1",
            Self::A1Trunk => "a1_trunk",
            Self::Full => "full",
        }
    }
}

/// Deterministic 64-bit SplitMix64 PRNG.
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform integer in `low..=high` (inclusive).
    pub fn range_u64(&mut self, low: u64, high: u64) -> u64 {
        assert!(
            low <= high,
            "range_u64 requires low <= high, got {low}..={high}"
        );
        let span = high - low;
        if span == u64::MAX {
            return self.next_u64();
        }
        let width = span + 1;
        let threshold = (u64::MAX - span) % width;
        loop {
            let v = self.next_u64();
            if v >= threshold {
                return low + (v % width);
            }
        }
    }

    pub fn range_usize(&mut self, low: usize, high: usize) -> usize {
        self.range_u64(low as u64, high as u64) as usize
    }

    pub fn chance(&mut self, numerator: u64, denominator: u64) -> bool {
        assert!(denominator > 0, "chance denominator must be > 0");
        self.range_u64(0, denominator - 1) < numerator
    }
}

/// Capacity profile selector matching `dst-capacity.json` and `dst-selection.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapacityKind {
    Standard,
    Reduced,
}

/// Effective memory capacity limits for one seed (plan2:AM-07, plan2:D-104, plan2:D-116).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapacityProfile {
    pub kind: CapacityKind,
    pub banks: usize,
    pub active_records_shared: usize,
    pub active_records_session: usize,
    pub records_total: usize,
    pub upstream_closure_nodes_per_record: usize,
    pub code_threads: usize,
    pub code_rounds: usize,
    pub diff_events: usize,
    pub runs: usize,
    pub ingests: usize,
    pub archived_service_runs: usize,
}

impl CapacityProfile {
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            kind: CapacityKind::Standard,
            banks: 100,
            active_records_shared: 2_000,
            active_records_session: 1_000,
            records_total: 500_000,
            upstream_closure_nodes_per_record: 9_000,
            code_threads: 20_000,
            code_rounds: 20_000,
            diff_events: 1_000_000,
            runs: 10_000,
            ingests: 50_000,
            archived_service_runs: 200_000,
        }
    }

    /// Reduced capacity profile from `docs/phase2/norms/n9-evidence-interfaces/dst-capacity.json`.
    /// Note: `code_rounds` remains at the standard 20,000 cap so `code_threads = 10` is
    /// genuinely exercised rather than masked by a synthetic `code_rounds` cap.
    #[must_use]
    pub const fn reduced() -> Self {
        Self {
            kind: CapacityKind::Reduced,
            banks: 100,
            active_records_shared: 40,
            active_records_session: 20,
            records_total: 500_000,
            upstream_closure_nodes_per_record: 30,
            code_threads: 10,
            code_rounds: 20_000,
            diff_events: 400,
            runs: 60,
            ingests: 50_000,
            archived_service_runs: 200_000,
        }
    }

    #[must_use]
    pub const fn for_seed(seed: u64) -> Self {
        if seed % 4 == 3 {
            Self::reduced()
        } else {
            Self::standard()
        }
    }
}

/// Whether a seed uses the initial `rsia.memory_policy.v1` or uniformly sampled fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySelection {
    Initial,
    Random,
}

/// Effective `rsia.memory_policy.v1` parameters sampled per seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryPolicy {
    pub k1_milli: u32,
    pub b_milli: u32,
    pub delta_milli: u32,
    pub max_delivered: u32,
    pub max_context_bytes: u32,
}

impl MemoryPolicy {
    #[must_use]
    pub const fn initial() -> Self {
        Self {
            k1_milli: 1_200,
            b_milli: 750,
            delta_milli: 1_000,
            max_delivered: 5,
            max_context_bytes: 4_096,
        }
    }

    #[must_use]
    pub fn for_seed(seed: u64, rng: &mut SplitMix64) -> (Self, PolicySelection) {
        if seed.is_multiple_of(2) {
            (Self::initial(), PolicySelection::Initial)
        } else {
            let policy = Self {
                k1_milli: rng.range_u64(500, 2_000) as u32,
                b_milli: rng.range_u64(0, 1_000) as u32,
                delta_milli: rng.range_u64(0, 2_000) as u32,
                max_delivered: rng.range_u64(1, 5) as u32,
                max_context_bytes: rng.range_u64(512, 4_096) as u32,
            };
            (policy, PolicySelection::Random)
        }
    }

    #[must_use]
    pub const fn is_within_spec_bounds(self) -> bool {
        self.k1_milli >= 500
            && self.k1_milli <= 2_000
            && self.b_milli <= 1_000
            && self.delta_milli <= 2_000
            && self.max_delivered >= 1
            && self.max_delivered <= 5
            && self.max_context_bytes >= 512
            && self.max_context_bytes <= 4_096
    }
}

/// Clock admission error matching monotonic clock floor refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClockError {
    ClockRegressed,
}

/// Isolated per-seed monotonic millisecond clock with a local `admit_floor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimClock {
    now_ms: i64,
    admit_floor_ms: i64,
}

impl SimClock {
    #[must_use]
    pub const fn new(initial_ms: i64) -> Self {
        Self {
            now_ms: initial_ms,
            admit_floor_ms: initial_ms,
        }
    }

    #[must_use]
    pub const fn now_ms(&self) -> i64 {
        self.now_ms
    }

    pub fn admit_sample(&mut self, sample_ms: i64) -> Result<i64, ClockError> {
        if sample_ms < self.admit_floor_ms {
            return Err(ClockError::ClockRegressed);
        }
        self.now_ms = sample_ms;
        self.admit_floor_ms = sample_ms;
        Ok(sample_ms)
    }

    pub fn advance(&mut self, delta_ms: i64) -> Result<i64, ClockError> {
        if delta_ms < 0 {
            return Err(ClockError::ClockRegressed);
        }
        let next = self
            .now_ms
            .checked_add(delta_ms)
            .ok_or(ClockError::ClockRegressed)?;
        self.admit_sample(next)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BankState {
    Active,
    Archived,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordOrigin {
    Extracted,
    Human,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordState {
    Active,
    Superseded,
    Archived,
    Redacted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Add,
    Update,
    Archive,
    Cleanup,
    Revoke,
    Correct,
}

impl EventKind {
    /// Events exempt from the `diff_events` capacity limit (plan2:AM-07, plan2:A1-13).
    #[must_use]
    pub const fn is_diff_events_exempt(self) -> bool {
        matches!(self, Self::Archive | Self::Cleanup | Self::Revoke)
    }

    /// Events permitted on an already-archived bank (plan2:AM-16, plan2:D-64).
    #[must_use]
    pub const fn is_allowed_on_archived_bank(self) -> bool {
        matches!(self, Self::Cleanup | Self::Revoke)
    }

    /// Events that may legally transition a `Human`-origin record out of `Active` (DST-3).
    #[must_use]
    pub const fn may_deactivate_human_record(self) -> bool {
        matches!(self, Self::Archive | Self::Revoke | Self::Correct)
    }

    /// Events that can create a record at its `commit_seq`.
    #[must_use]
    pub const fn is_creation(self) -> bool {
        matches!(self, Self::Add | Self::Update | Self::Correct)
    }

    /// Events that directly target the record being deactivated (`record_id == old_id`).
    #[must_use]
    pub const fn is_direct_deactivation(self) -> bool {
        matches!(self, Self::Archive | Self::Cleanup | Self::Revoke)
    }

    /// Events that supersede the previous active record of the same lineage in a single
    /// commit sequence (`record_id == new_id`, `old.ended_seq == new.commit_seq`).
    #[must_use]
    pub const fn is_lineage_supersede(self) -> bool {
        matches!(self, Self::Update | Self::Correct)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunEntry {
    pub run_id: String,
    pub created_at_ms: i64,
    pub archived: bool,
    pub revoked: bool,
    pub has_unfinished_revocation_cleanup: bool,
    pub cleanup_complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdempotencyRow {
    pub key: String,
    pub subject_id: String,
    pub cached_response_body: Option<String>,
    pub redacted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryBank {
    pub bank_id: String,
    pub repo_id: String,
    pub bank_label: String,
    pub bank_epoch_id: String,
    pub state: BankState,
    pub allow_host_scope_promotion: bool,
    pub extraction_enabled: bool,
    pub current_seq: u64,
    pub record_count: usize,
    pub active_count: usize,
    pub session_active_count: usize,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryRecord {
    pub record_id: String,
    pub bank_id: String,
    pub lineage_id: String,
    pub scope_id: String,
    pub run_id: Option<String>,
    pub origin: RecordOrigin,
    pub state: RecordState,
    pub parent_record_id: Option<String>,
    pub narrative_summary: String,
    pub own_details: String,
    pub inherited_details_block: Option<String>,
    pub thread_id: Option<String>,
    pub round_seq: Option<u64>,
    pub commit_seq: u64,
    pub ended_seq: Option<u64>,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffEvent {
    pub bank_id: String,
    pub commit_seq: u64,
    pub record_id: Option<String>,
    pub kind: EventKind,
    pub occurred_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestCandidate {
    pub lineage_id: String,
    pub narrative_summary: String,
    pub own_details: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredIngest {
    pub bank_id: String,
    pub bank_epoch_id: String,
    pub ingest_id: String,
    pub payload_fingerprint: String,
    pub run_id: String,
    pub status: String,
    pub created_ids: Vec<String>,
    pub skip_codes: Vec<String>,
    pub redacted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum A1Operation {
    CreateRun {
        run_id: String,
    },
    BankCreate {
        repo_id: String,
        bank_label: String,
    },
    BankConfigure {
        bank_id: String,
        allow_host_scope_promotion: bool,
        extraction_enabled: bool,
    },
    BankArchive {
        bank_id: String,
    },
    /// Test-only human record seeder used because the `a1` profile omits `memory.records.correct`.
    SeedHumanRecord {
        bank_id: String,
        scope_id: String,
        lineage_id: String,
        summary: String,
        details: String,
    },
    IngestTrace {
        bank_id: String,
        bank_epoch_id: String,
        ingest_id: String,
        run_id: String,
        scope_id: String,
        candidates: Vec<IngestCandidate>,
        has_code_patch: bool,
        step_key: String,
    },
    SourceRevokeMark {
        run_id: String,
    },
    SourceRevokeCleanupPage {
        run_id: String,
        page_size: usize,
    },
    RecordsArchive {
        bank_id: String,
        record_id: String,
    },
    CleanupRun {
        bank_id: String,
        idle_archive_after_days: Option<u32>,
        session_archive_after_days: Option<u32>,
        run_archive_after_days: Option<u32>,
    },
    AdvanceClock {
        delta_ms: i64,
    },
    RestartProcess,
}

/// Normalized operation outcome compared in lockstep between model and backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpResponse {
    pub status_code: u16,
    pub error_code: Option<String>,
    pub limit_name: Option<String>,
    pub status_label: Option<String>,
    pub bank_epoch_id: Option<String>,
    pub returned_ids: Vec<String>,
    pub skip_codes: Vec<String>,
    pub replayed: bool,
}

impl OpResponse {
    #[must_use]
    pub fn ok(returned_ids: Vec<String>, skip_codes: Vec<String>) -> Self {
        Self {
            status_code: 200,
            error_code: None,
            limit_name: None,
            status_label: None,
            bank_epoch_id: None,
            returned_ids,
            skip_codes,
            replayed: false,
        }
    }

    #[must_use]
    pub fn ok_with_status(
        status_label: &str,
        bank_epoch_id: Option<String>,
        returned_ids: Vec<String>,
        skip_codes: Vec<String>,
    ) -> Self {
        Self {
            status_code: 200,
            error_code: None,
            limit_name: None,
            status_label: Some(status_label.to_string()),
            bank_epoch_id,
            returned_ids,
            skip_codes,
            replayed: false,
        }
    }

    #[must_use]
    pub fn err(status_code: u16, code: &str) -> Self {
        Self {
            status_code,
            error_code: Some(code.to_string()),
            limit_name: None,
            status_label: None,
            bank_epoch_id: None,
            returned_ids: Vec::new(),
            skip_codes: Vec::new(),
            replayed: false,
        }
    }

    #[must_use]
    pub fn capacity_err(limit_name: &str) -> Self {
        Self {
            status_code: 409,
            error_code: Some("memory_capacity_exceeded".to_string()),
            limit_name: Some(limit_name.to_string()),
            status_label: None,
            bank_epoch_id: None,
            returned_ids: Vec::new(),
            skip_codes: Vec::new(),
            replayed: false,
        }
    }

    /// Compare full status code and response payload excluding `replayed` (DST-5).
    #[must_use]
    pub fn eq_modulo_replayed(&self, other: &Self) -> bool {
        self.status_code == other.status_code
            && self.error_code == other.error_code
            && self.limit_name == other.limit_name
            && self.status_label == other.status_label
            && self.bank_epoch_id == other.bank_epoch_id
            && self.returned_ids == other.returned_ids
            && self.skip_codes == other.skip_codes
    }
}

/// Fallible backend error returned by a `DstBackend` implementation (storage I/O,
/// SQL failure, lock contention, or adapter error) when wiring real SQLite storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendError {
    pub message: String,
}

impl BackendError {
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for BackendError {}

/// Canonical backend state snapshot exported by any `DstBackend` so invariant checks
/// (DST-1, DST-3, DST-5, DST-6) inspect real backend state rather than only `SpecModel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalStateSnapshot {
    pub now_ms: i64,
    pub revoke_watermark_seq: u64,
    pub runs: BTreeMap<String, RunEntry>,
    pub banks: BTreeMap<String, MemoryBank>,
    pub records: BTreeMap<String, MemoryRecord>,
    pub diff_events: BTreeMap<String, Vec<DiffEvent>>,
    pub ingests: BTreeMap<String, StoredIngest>,
    pub idempotency_rows: BTreeMap<String, IdempotencyRow>,
    pub code_threads: BTreeMap<String, BTreeSet<String>>,
    pub code_rounds: BTreeMap<String, usize>,
}

impl CanonicalStateSnapshot {
    #[must_use]
    pub fn live_run_count(&self) -> usize {
        self.runs
            .values()
            .filter(|r| !r.archived && !(r.revoked && r.cleanup_complete))
            .count()
    }

    #[must_use]
    pub fn archived_run_count(&self) -> usize {
        self.runs.values().filter(|r| r.archived).count()
    }

    #[must_use]
    pub fn bank_ingest_count(&self, bank_id: &str) -> usize {
        self.ingests
            .values()
            .filter(|ing| ing.bank_id == bank_id)
            .count()
    }

    /// Count upstream closure nodes reachable from `record_id` without heap clones.
    /// Matches real SQLite `dependencies` topology for prepared service runs:
    /// each record reaches its ancestor records plus each distinct service run,
    /// that run's frozen `RunApplicationSnapshot`, and the shared host surface.
    #[must_use]
    pub fn upstream_closure_size(&self, record_id: &str) -> usize {
        let mut rec_visited: BTreeSet<&str> = BTreeSet::new();
        let mut run_visited: BTreeSet<&str> = BTreeSet::new();
        let mut cur_opt: Option<&str> = Some(record_id);
        while let Some(cur) = cur_opt {
            if !rec_visited.insert(cur) {
                break;
            }
            if let Some(rec) = self.records.get(cur) {
                if let Some(run_id) = rec.run_id.as_deref() {
                    run_visited.insert(run_id);
                }
                cur_opt = rec.parent_record_id.as_deref();
            } else {
                break;
            }
        }
        rec_visited.len() + 2 * run_visited.len() + usize::from(!run_visited.is_empty())
    }

    /// Deterministic canonical digest of all durable tables in this snapshot.
    #[must_use]
    pub fn canonical_digest(&self) -> String {
        let mut h = StateHasher::new();
        h.u64_val(self.revoke_watermark_seq);

        h.usize_val(self.runs.len());
        for r in self.runs.values() {
            h.str_val(&r.run_id);
            h.i64_val(r.created_at_ms);
            h.bool_val(r.archived);
            h.bool_val(r.revoked);
            h.bool_val(r.has_unfinished_revocation_cleanup);
            h.bool_val(r.cleanup_complete);
        }

        h.usize_val(self.banks.len());
        for b in self.banks.values() {
            h.str_val(&b.bank_id);
            h.str_val(&b.repo_id);
            h.str_val(&b.bank_label);
            h.str_val(&b.bank_epoch_id);
            h.bool_val(b.state == BankState::Archived);
            h.bool_val(b.allow_host_scope_promotion);
            h.bool_val(b.extraction_enabled);
            h.u64_val(b.current_seq);
            h.usize_val(b.record_count);
            h.usize_val(b.active_count);
            h.usize_val(b.session_active_count);
            h.i64_val(b.created_at_ms);
            h.i64_val(b.updated_at_ms);
        }

        h.usize_val(self.records.len());
        for rec in self.records.values() {
            h.str_val(&rec.record_id);
            h.str_val(&rec.bank_id);
            h.str_val(&rec.lineage_id);
            h.str_val(&rec.scope_id);
            h.opt_str(rec.run_id.as_deref());
            h.bool_val(rec.origin == RecordOrigin::Human);
            h.u64_val(match rec.state {
                RecordState::Active => 0,
                RecordState::Superseded => 1,
                RecordState::Archived => 2,
                RecordState::Redacted => 3,
            });
            h.opt_str(rec.parent_record_id.as_deref());
            h.str_val(&rec.narrative_summary);
            h.str_val(&rec.own_details);
            h.opt_str(rec.inherited_details_block.as_deref());
            h.opt_str(rec.thread_id.as_deref());
            h.u64_val(rec.round_seq.unwrap_or(0));
            h.u64_val(rec.commit_seq);
            h.u64_val(rec.ended_seq.unwrap_or(0));
            h.i64_val(rec.created_at_ms);
        }

        h.usize_val(self.diff_events.len());
        for (bid, evs) in &self.diff_events {
            h.str_val(bid);
            h.usize_val(evs.len());
            for ev in evs {
                h.u64_val(ev.commit_seq);
                h.opt_str(ev.record_id.as_deref());
                h.u64_val(match ev.kind {
                    EventKind::Add => 0,
                    EventKind::Update => 1,
                    EventKind::Archive => 2,
                    EventKind::Cleanup => 3,
                    EventKind::Revoke => 4,
                    EventKind::Correct => 5,
                });
                h.i64_val(ev.occurred_at_ms);
            }
        }

        h.usize_val(self.ingests.len());
        for (k, ing) in &self.ingests {
            h.str_val(k);
            h.str_val(&ing.bank_id);
            h.str_val(&ing.bank_epoch_id);
            h.str_val(&ing.ingest_id);
            h.str_val(&ing.payload_fingerprint);
            h.str_val(&ing.run_id);
            h.str_val(&ing.status);
            h.usize_val(ing.created_ids.len());
            for id in &ing.created_ids {
                h.str_val(id);
            }
            h.usize_val(ing.skip_codes.len());
            for s in &ing.skip_codes {
                h.str_val(s);
            }
            h.bool_val(ing.redacted);
        }

        h.usize_val(self.idempotency_rows.len());
        for (k, row) in &self.idempotency_rows {
            h.str_val(k);
            h.str_val(&row.subject_id);
            h.opt_str(row.cached_response_body.as_deref());
            h.bool_val(row.redacted);
        }

        h.usize_val(self.code_threads.len());
        for (bid, ths) in &self.code_threads {
            h.str_val(bid);
            h.usize_val(ths.len());
            for t in ths {
                h.str_val(t);
            }
        }

        h.usize_val(self.code_rounds.len());
        for (bid, &cnt) in &self.code_rounds {
            h.str_val(bid);
            h.usize_val(cnt);
        }

        h.finish_hex()
    }
}

/// Common fallible seam implemented by `SpecModel`, `ReferenceStoreAdapter`, bad
/// test backends, and future real SQLite storage adapters (`plan2:A2-01`).
pub trait DstBackend {
    fn apply(&mut self, op: &A1Operation) -> Result<OpResponse, BackendError>;
    fn export_state(&self) -> Result<CanonicalStateSnapshot, BackendError>;
    fn clock_regressed_errors(&self) -> usize;
}

/// Bidirectional creation-order ID mapping between deterministic `SpecModel` IDs
/// and backend-generated IDs (e.g., SQLite UUID `bank_id`, `bank_epoch_id`,
/// `run_id`, `record_id`, `lineage_id`, `thread_id`, and ingest payload digest).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdMap {
    model_to_backend_bank: BTreeMap<String, String>,
    backend_to_model_bank: BTreeMap<String, String>,
    model_to_backend_epoch: BTreeMap<String, String>,
    backend_to_model_epoch: BTreeMap<String, String>,
    model_to_backend_record: BTreeMap<String, String>,
    backend_to_model_record: BTreeMap<String, String>,
    model_to_backend_run: BTreeMap<String, String>,
    backend_to_model_run: BTreeMap<String, String>,
    model_to_backend_lineage: BTreeMap<(String, String), String>,
    backend_to_model_lineage: BTreeMap<String, String>,
    model_to_backend_thread: BTreeMap<(String, String), String>,
    backend_to_model_thread: BTreeMap<String, String>,
    backend_to_model_payload_fp: BTreeMap<String, String>,
}

impl IdMap {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bind_bank(&mut self, model_id: &str, backend_id: &str) {
        self.model_to_backend_bank
            .insert(model_id.to_string(), backend_id.to_string());
        self.backend_to_model_bank
            .insert(backend_id.to_string(), model_id.to_string());
    }

    pub fn bind_epoch(&mut self, model_id: &str, backend_id: &str) {
        self.model_to_backend_epoch
            .insert(model_id.to_string(), backend_id.to_string());
        self.backend_to_model_epoch
            .insert(backend_id.to_string(), model_id.to_string());
    }

    pub fn bind_record(&mut self, model_id: &str, backend_id: &str) {
        self.model_to_backend_record
            .insert(model_id.to_string(), backend_id.to_string());
        self.backend_to_model_record
            .insert(backend_id.to_string(), model_id.to_string());
    }

    pub fn bind_run(&mut self, model_id: &str, backend_id: &str) {
        self.model_to_backend_run
            .insert(model_id.to_string(), backend_id.to_string());
        self.backend_to_model_run
            .insert(backend_id.to_string(), model_id.to_string());
    }

    pub fn bind_lineage_if_absent(
        &mut self,
        model_bank_id: &str,
        model_id: &str,
        backend_id: &str,
    ) {
        let key = (model_bank_id.to_string(), model_id.to_string());
        if !self.model_to_backend_lineage.contains_key(&key)
            && !self.backend_to_model_lineage.contains_key(backend_id)
        {
            self.model_to_backend_lineage
                .insert(key, backend_id.to_string());
            self.backend_to_model_lineage
                .insert(backend_id.to_string(), model_id.to_string());
        }
    }

    pub fn bind_thread_if_absent(&mut self, model_bank_id: &str, model_id: &str, backend_id: &str) {
        let key = (model_bank_id.to_string(), model_id.to_string());
        if !self.model_to_backend_thread.contains_key(&key)
            && !self.backend_to_model_thread.contains_key(backend_id)
        {
            self.model_to_backend_thread
                .insert(key, backend_id.to_string());
            self.backend_to_model_thread
                .insert(backend_id.to_string(), model_id.to_string());
        }
    }

    pub fn bind_payload_fp_if_absent(&mut self, model_fp: &str, backend_fp: &str) {
        self.backend_to_model_payload_fp
            .entry(backend_fp.to_string())
            .or_insert_with(|| model_fp.to_string());
    }

    #[must_use]
    pub fn to_backend_bank(&self, id: &str) -> String {
        self.model_to_backend_bank
            .get(id)
            .cloned()
            .unwrap_or_else(|| id.to_string())
    }

    #[must_use]
    pub fn to_backend_epoch(&self, id: &str) -> String {
        self.model_to_backend_epoch
            .get(id)
            .cloned()
            .unwrap_or_else(|| id.to_string())
    }

    #[must_use]
    pub fn to_backend_record(&self, id: &str) -> String {
        self.model_to_backend_record
            .get(id)
            .cloned()
            .unwrap_or_else(|| id.to_string())
    }

    #[must_use]
    pub fn to_backend_run(&self, id: &str) -> String {
        self.model_to_backend_run
            .get(id)
            .cloned()
            .unwrap_or_else(|| id.to_string())
    }

    #[must_use]
    pub fn to_model_bank(&self, id: &str) -> String {
        self.backend_to_model_bank
            .get(id)
            .cloned()
            .unwrap_or_else(|| id.to_string())
    }

    #[must_use]
    pub fn to_model_epoch(&self, id: &str) -> String {
        self.backend_to_model_epoch
            .get(id)
            .cloned()
            .unwrap_or_else(|| id.to_string())
    }

    #[must_use]
    pub fn to_model_record(&self, id: &str) -> String {
        self.backend_to_model_record
            .get(id)
            .cloned()
            .unwrap_or_else(|| id.to_string())
    }

    #[must_use]
    pub fn to_model_run(&self, id: &str) -> String {
        self.backend_to_model_run
            .get(id)
            .cloned()
            .unwrap_or_else(|| id.to_string())
    }

    #[must_use]
    pub fn to_model_lineage(&self, id: &str) -> String {
        self.backend_to_model_lineage
            .get(id)
            .cloned()
            .unwrap_or_else(|| id.to_string())
    }

    #[must_use]
    pub fn to_model_payload_fp(&self, fp: &str) -> String {
        self.backend_to_model_payload_fp
            .get(fp)
            .cloned()
            .unwrap_or_else(|| fp.to_string())
    }

    #[must_use]
    pub fn to_model_any_id(&self, id: &str) -> String {
        if let Some(m) = self.backend_to_model_record.get(id) {
            return m.clone();
        }
        if let Some(m) = self.backend_to_model_bank.get(id) {
            return m.clone();
        }
        if let Some(m) = self.backend_to_model_run.get(id) {
            return m.clone();
        }
        id.to_string()
    }

    #[must_use]
    pub fn to_model_thread(&self, id: &str) -> String {
        if let Some(m) = self.backend_to_model_thread.get(id) {
            return m.clone();
        }
        if let Some(rest) = id.strip_prefix("thr_") {
            for (b_run, m_run) in &self.backend_to_model_run {
                if let Some(suffix) = rest.strip_prefix(b_run)
                    && suffix.starts_with('_')
                {
                    return format!("thr_{m_run}{suffix}");
                }
            }
        }
        id.to_string()
    }

    /// Translate model-space identifiers in `op` into backend-space identifiers.
    #[must_use]
    pub fn translate_op_to_backend(&self, op: &A1Operation) -> A1Operation {
        match op {
            A1Operation::CreateRun { run_id } => A1Operation::CreateRun {
                run_id: self.to_backend_run(run_id),
            },
            A1Operation::BankCreate {
                repo_id,
                bank_label,
            } => A1Operation::BankCreate {
                repo_id: repo_id.clone(),
                bank_label: bank_label.clone(),
            },
            A1Operation::BankConfigure {
                bank_id,
                allow_host_scope_promotion,
                extraction_enabled,
            } => A1Operation::BankConfigure {
                bank_id: self.to_backend_bank(bank_id),
                allow_host_scope_promotion: *allow_host_scope_promotion,
                extraction_enabled: *extraction_enabled,
            },
            A1Operation::BankArchive { bank_id } => A1Operation::BankArchive {
                bank_id: self.to_backend_bank(bank_id),
            },
            A1Operation::SeedHumanRecord {
                bank_id,
                scope_id,
                lineage_id,
                summary,
                details,
            } => A1Operation::SeedHumanRecord {
                bank_id: self.to_backend_bank(bank_id),
                scope_id: scope_id.clone(),
                lineage_id: lineage_id.clone(),
                summary: summary.clone(),
                details: details.clone(),
            },
            A1Operation::IngestTrace {
                bank_id,
                bank_epoch_id,
                ingest_id,
                run_id,
                scope_id,
                candidates,
                has_code_patch,
                step_key,
            } => A1Operation::IngestTrace {
                bank_id: self.to_backend_bank(bank_id),
                bank_epoch_id: self.to_backend_epoch(bank_epoch_id),
                ingest_id: ingest_id.clone(),
                run_id: self.to_backend_run(run_id),
                scope_id: scope_id.clone(),
                candidates: candidates.clone(),
                has_code_patch: *has_code_patch,
                step_key: step_key.clone(),
            },
            A1Operation::SourceRevokeMark { run_id } => A1Operation::SourceRevokeMark {
                run_id: self.to_backend_run(run_id),
            },
            A1Operation::SourceRevokeCleanupPage { run_id, page_size } => {
                A1Operation::SourceRevokeCleanupPage {
                    run_id: self.to_backend_run(run_id),
                    page_size: *page_size,
                }
            }
            A1Operation::RecordsArchive { bank_id, record_id } => A1Operation::RecordsArchive {
                bank_id: self.to_backend_bank(bank_id),
                record_id: self.to_backend_record(record_id),
            },
            A1Operation::CleanupRun {
                bank_id,
                idle_archive_after_days,
                session_archive_after_days,
                run_archive_after_days,
            } => A1Operation::CleanupRun {
                bank_id: self.to_backend_bank(bank_id),
                idle_archive_after_days: *idle_archive_after_days,
                session_archive_after_days: *session_archive_after_days,
                run_archive_after_days: *run_archive_after_days,
            },
            A1Operation::AdvanceClock { delta_ms } => A1Operation::AdvanceClock {
                delta_ms: *delta_ms,
            },
            A1Operation::RestartProcess => A1Operation::RestartProcess,
        }
    }

    /// Record creation-order mappings for newly minted backend IDs on successful writes.
    pub fn record_created_ids(
        &mut self,
        op: &A1Operation,
        model_resp: &OpResponse,
        backend_resp: &OpResponse,
    ) {
        if model_resp.status_code != 200 || backend_resp.status_code != 200 {
            return;
        }
        match op {
            A1Operation::BankCreate { .. } => {
                if let (Some(m_id), Some(b_id)) = (
                    model_resp.returned_ids.first(),
                    backend_resp.returned_ids.first(),
                ) {
                    self.bind_bank(m_id, b_id);
                }
                if let (Some(m_ep), Some(b_ep)) = (
                    model_resp.bank_epoch_id.as_deref(),
                    backend_resp.bank_epoch_id.as_deref(),
                ) {
                    self.bind_epoch(m_ep, b_ep);
                }
            }
            A1Operation::CreateRun { .. } => {
                if let (Some(m_id), Some(b_id)) = (
                    model_resp.returned_ids.first(),
                    backend_resp.returned_ids.first(),
                ) {
                    self.bind_run(m_id, b_id);
                }
            }
            A1Operation::SeedHumanRecord { .. } | A1Operation::IngestTrace { .. }
                if !model_resp.replayed
                    && !backend_resp.replayed
                    && model_resp.returned_ids.len() == backend_resp.returned_ids.len() =>
            {
                for (m_id, b_id) in model_resp
                    .returned_ids
                    .iter()
                    .zip(&backend_resp.returned_ids)
                {
                    self.bind_record(m_id, b_id);
                }
            }
            _ => {}
        }
    }

    /// Record creation-order mappings for newly minted backend IDs on successful writes,
    /// including derived `lineage_id`, `thread_id`, and ingest `payload_fingerprint`
    /// observed strictly on first creation.
    #[allow(clippy::too_many_arguments)]
    pub fn record_step_bindings(
        &mut self,
        op: &A1Operation,
        backend_op: &A1Operation,
        model_before_threads: &BTreeMap<String, BTreeSet<String>>,
        model_after: &SpecModel,
        backend_before_threads: &BTreeMap<String, BTreeSet<String>>,
        backend_after: &CanonicalStateSnapshot,
        model_resp: &OpResponse,
        backend_resp: &OpResponse,
    ) {
        self.record_created_ids(op, model_resp, backend_resp);
        if model_resp.status_code != 200 || backend_resp.status_code != 200 {
            return;
        }
        match (op, backend_op) {
            (A1Operation::SeedHumanRecord { .. }, A1Operation::SeedHumanRecord { .. })
            | (A1Operation::IngestTrace { .. }, A1Operation::IngestTrace { .. })
                if !model_resp.replayed && !backend_resp.replayed =>
            {
                if model_resp.returned_ids.len() == backend_resp.returned_ids.len() {
                    for (m_id, b_id) in model_resp
                        .returned_ids
                        .iter()
                        .zip(&backend_resp.returned_ids)
                    {
                        if let (Some(m_rec), Some(b_rec)) = (
                            model_after.records.get(m_id),
                            backend_after.records.get(b_id),
                        ) {
                            self.bind_lineage_if_absent(
                                &m_rec.bank_id,
                                &m_rec.lineage_id,
                                &b_rec.lineage_id,
                            );
                        }
                    }
                }
                if let (
                    A1Operation::IngestTrace {
                        bank_id: m_bid,
                        bank_epoch_id: m_ep,
                        ingest_id,
                        ..
                    },
                    A1Operation::IngestTrace {
                        bank_id: b_bid,
                        bank_epoch_id: b_ep,
                        ..
                    },
                ) = (op, backend_op)
                {
                    let m_key = ingest_storage_key(m_bid, m_ep, ingest_id);
                    let b_key = ingest_storage_key(b_bid, b_ep, ingest_id);
                    if let (Some(m_ing), Some(b_ing)) = (
                        model_after.ingests.get(&m_key),
                        backend_after.ingests.get(&b_key),
                    ) {
                        self.bind_payload_fp_if_absent(
                            &m_ing.payload_fingerprint,
                            &b_ing.payload_fingerprint,
                        );
                    }
                    let m_empty = BTreeSet::new();
                    let b_empty = BTreeSet::new();
                    let m_prev = model_before_threads.get(m_bid).unwrap_or(&m_empty);
                    let m_now = model_after.code_threads.get(m_bid).unwrap_or(&m_empty);
                    let b_prev = backend_before_threads.get(b_bid).unwrap_or(&b_empty);
                    let b_now = backend_after.code_threads.get(b_bid).unwrap_or(&b_empty);
                    let m_added: Vec<&String> = m_now.difference(m_prev).collect();
                    let b_added: Vec<&String> = b_now.difference(b_prev).collect();
                    if m_added.len() == 1 && b_added.len() == 1 {
                        self.bind_thread_if_absent(m_bid, m_added[0], b_added[0]);
                    }
                }
            }
            _ => {}
        }
    }

    fn normalize_skip_code(&self, skip: &str) -> String {
        if let Some(rec_id) = skip.strip_prefix("human_record_protected:") {
            return format!("human_record_protected:{}", self.to_model_record(rec_id));
        }
        if let Some(lin_id) = skip.strip_prefix("lineage_restarted:") {
            return format!("lineage_restarted:{}", self.to_model_lineage(lin_id));
        }
        skip.to_string()
    }

    /// Translate backend IDs in `resp` back into model IDs for lockstep comparison.
    #[must_use]
    pub fn normalize_response(&self, resp: &OpResponse) -> OpResponse {
        OpResponse {
            status_code: resp.status_code,
            error_code: resp.error_code.clone(),
            limit_name: resp.limit_name.clone(),
            status_label: resp.status_label.clone(),
            bank_epoch_id: resp
                .bank_epoch_id
                .as_deref()
                .map(|ep| self.to_model_epoch(ep)),
            returned_ids: resp
                .returned_ids
                .iter()
                .map(|id| self.to_model_any_id(id))
                .collect(),
            skip_codes: resp
                .skip_codes
                .iter()
                .map(|s| self.normalize_skip_code(s))
                .collect(),
            replayed: resp.replayed,
        }
    }

    /// Translate backend IDs in a `CanonicalStateSnapshot` back into model IDs.
    #[must_use]
    pub fn normalize_snapshot(&self, snap: &CanonicalStateSnapshot) -> CanonicalStateSnapshot {
        let mut runs = BTreeMap::new();
        for r in snap.runs.values() {
            let mut nr = r.clone();
            nr.run_id = self.to_model_run(&r.run_id);
            runs.insert(nr.run_id.clone(), nr);
        }

        let mut banks = BTreeMap::new();
        for b in snap.banks.values() {
            let mut nb = b.clone();
            nb.bank_id = self.to_model_bank(&b.bank_id);
            nb.bank_epoch_id = self.to_model_epoch(&b.bank_epoch_id);
            banks.insert(nb.bank_id.clone(), nb);
        }

        let mut records = BTreeMap::new();
        for rec in snap.records.values() {
            let mut nrec = rec.clone();
            nrec.record_id = self.to_model_record(&rec.record_id);
            nrec.bank_id = self.to_model_bank(&rec.bank_id);
            nrec.lineage_id = self.to_model_lineage(&rec.lineage_id);
            nrec.run_id = rec.run_id.as_deref().map(|r| self.to_model_run(r));
            nrec.parent_record_id = rec
                .parent_record_id
                .as_deref()
                .map(|p| self.to_model_record(p));
            nrec.thread_id = rec.thread_id.as_deref().map(|t| self.to_model_thread(t));
            records.insert(nrec.record_id.clone(), nrec);
        }

        let mut diff_events = BTreeMap::new();
        for (bid, evs) in &snap.diff_events {
            let mbid = self.to_model_bank(bid);
            let nevs: Vec<DiffEvent> = evs
                .iter()
                .map(|ev| DiffEvent {
                    bank_id: mbid.clone(),
                    commit_seq: ev.commit_seq,
                    record_id: ev.record_id.as_deref().map(|r| self.to_model_record(r)),
                    kind: ev.kind,
                    occurred_at_ms: ev.occurred_at_ms,
                })
                .collect();
            diff_events.insert(mbid, nevs);
        }

        let mut ingests = BTreeMap::new();
        for ing in snap.ingests.values() {
            let mbid = self.to_model_bank(&ing.bank_id);
            let mep = self.to_model_epoch(&ing.bank_epoch_id);
            let mrun = self.to_model_run(&ing.run_id);
            let key = ingest_storage_key(&mbid, &mep, &ing.ingest_id);
            let ning = StoredIngest {
                bank_id: mbid,
                bank_epoch_id: mep,
                ingest_id: ing.ingest_id.clone(),
                payload_fingerprint: self.to_model_payload_fp(&ing.payload_fingerprint),
                run_id: mrun,
                status: ing.status.clone(),
                created_ids: ing
                    .created_ids
                    .iter()
                    .map(|id| self.to_model_record(id))
                    .collect(),
                skip_codes: ing
                    .skip_codes
                    .iter()
                    .map(|s| self.normalize_skip_code(s))
                    .collect(),
                redacted: ing.redacted,
            };
            ingests.insert(key, ning);
        }

        let mut idempotency_rows = BTreeMap::new();
        for row in snap.idempotency_rows.values() {
            let msubj = self.to_model_run(&row.subject_id);
            let mkey = format!("prepare:{msubj}");
            let cached = match (&row.cached_response_body, row.redacted) {
                (Some(_), false) => Some(format!("{{\"run_id\":\"{msubj}\"}}")),
                (Some(leaked), true) => Some(leaked.clone()),
                (None, _) => None,
            };
            idempotency_rows.insert(
                mkey.clone(),
                IdempotencyRow {
                    key: mkey,
                    subject_id: msubj,
                    cached_response_body: cached,
                    redacted: row.redacted,
                },
            );
        }

        let mut code_threads = BTreeMap::new();
        for (bid, ths) in &snap.code_threads {
            let mbid = self.to_model_bank(bid);
            let nths: BTreeSet<String> = ths.iter().map(|t| self.to_model_thread(t)).collect();
            code_threads.insert(mbid, nths);
        }

        let mut code_rounds = BTreeMap::new();
        for (bid, &cnt) in &snap.code_rounds {
            code_rounds.insert(self.to_model_bank(bid), cnt);
        }

        CanonicalStateSnapshot {
            now_ms: snap.now_ms,
            revoke_watermark_seq: snap.revoke_watermark_seq,
            runs,
            banks,
            records,
            diff_events,
            ingests,
            idempotency_rows,
            code_threads,
            code_rounds,
        }
    }
}

/// Pure in-memory specification state for the `a1` DST model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecModel {
    pub seed: u64,
    pub capacity: CapacityProfile,
    pub policy: MemoryPolicy,
    pub clock: SimClock,
    pub revoke_watermark_seq: u64,
    pub clock_regressed_count: usize,
    next_bank_num: u64,
    next_record_num: u64,
    pub runs: BTreeMap<String, RunEntry>,
    pub banks: BTreeMap<String, MemoryBank>,
    pub records: BTreeMap<String, MemoryRecord>,
    pub diff_events: BTreeMap<String, Vec<DiffEvent>>,
    pub ingests: BTreeMap<String, StoredIngest>,
    pub idempotency_rows: BTreeMap<String, IdempotencyRow>,
    pub code_threads: BTreeMap<String, BTreeSet<String>>,
    pub code_rounds: BTreeMap<String, usize>,
    pub code_rounds_per_thread: BTreeMap<String, u64>,
}

struct StateHasher(u64);

impl StateHasher {
    const fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }

    fn bytes(&mut self, data: &[u8]) {
        for &b in data {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
        }
        // Domain delimiter byte between fields.
        self.0 ^= 0xff;
        self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
    }

    fn u64_val(&mut self, v: u64) {
        self.bytes(&v.to_le_bytes());
    }

    fn i64_val(&mut self, v: i64) {
        self.bytes(&v.to_le_bytes());
    }

    fn usize_val(&mut self, v: usize) {
        self.u64_val(v as u64);
    }

    fn bool_val(&mut self, v: bool) {
        self.bytes(&[u8::from(v)]);
    }

    fn str_val(&mut self, s: &str) {
        self.usize_val(s.len());
        self.bytes(s.as_bytes());
    }

    fn opt_str(&mut self, s: Option<&str>) {
        match s {
            Some(val) => {
                self.bool_val(true);
                self.str_val(val);
            }
            None => self.bool_val(false),
        }
    }

    fn finish_hex(self) -> String {
        format!("{:016x}", self.0)
    }
}

#[must_use]
pub fn is_session_scope(scope_id: &str) -> bool {
    scope_id.starts_with("sess:")
}

fn model_epoch_for_bank_num(bank_num: u64) -> String {
    format!("epoch_{bank_num}")
}

fn model_epoch_for_bank_id(bank_id: &str) -> String {
    bank_id
        .strip_prefix("bnk_")
        .and_then(|rest| rest.parse::<u64>().ok())
        .map(model_epoch_for_bank_num)
        .unwrap_or_else(|| INITIAL_MODEL_EPOCH_ID.to_string())
}

fn ingest_storage_key(bank_id: &str, bank_epoch_id: &str, ingest_id: &str) -> String {
    format!("{bank_id}\u{001f}{bank_epoch_id}\u{001f}{ingest_id}")
}

/// Canonical fingerprint of an `ingest_trace` request payload (excluding backend-specific
/// `run_id` formatting only if identical; uses the passed `run_id` directly per backend space).
#[must_use]
pub fn ingest_payload_fingerprint(
    run_id: &str,
    scope_id: &str,
    candidates: &[IngestCandidate],
    has_code_patch: bool,
    step_key: &str,
) -> String {
    let mut h = StateHasher::new();
    h.str_val(run_id);
    h.str_val(scope_id);
    h.usize_val(candidates.len());
    for cand in candidates {
        h.str_val(&cand.lineage_id);
        h.str_val(&cand.narrative_summary);
        h.str_val(&cand.own_details);
    }
    h.bool_val(has_code_patch);
    h.str_val(step_key);
    h.finish_hex()
}

struct IngestRequest<'a> {
    bank_id: &'a str,
    bank_epoch_id: &'a str,
    ingest_id: &'a str,
    run_id: &'a str,
    scope_id: &'a str,
    candidates: &'a [IngestCandidate],
    has_code_patch: bool,
    step_key: &'a str,
}

impl SpecModel {
    #[must_use]
    pub fn new(seed: u64, capacity: CapacityProfile, policy: MemoryPolicy) -> Self {
        Self::new_with_base_clock(seed, capacity, policy, BASE_CLOCK_MS)
    }

    #[must_use]
    pub fn new_with_base_clock(
        seed: u64,
        capacity: CapacityProfile,
        policy: MemoryPolicy,
        base_clock_ms: i64,
    ) -> Self {
        Self {
            seed,
            capacity,
            policy,
            clock: SimClock::new(base_clock_ms),
            revoke_watermark_seq: 0,
            clock_regressed_count: 0,
            next_bank_num: 1,
            next_record_num: 1,
            runs: BTreeMap::new(),
            banks: BTreeMap::new(),
            records: BTreeMap::new(),
            diff_events: BTreeMap::new(),
            ingests: BTreeMap::new(),
            idempotency_rows: BTreeMap::new(),
            code_threads: BTreeMap::new(),
            code_rounds: BTreeMap::new(),
            code_rounds_per_thread: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> CanonicalStateSnapshot {
        CanonicalStateSnapshot {
            now_ms: self.clock.now_ms(),
            revoke_watermark_seq: self.revoke_watermark_seq,
            runs: self.runs.clone(),
            banks: self.banks.clone(),
            records: self.records.clone(),
            diff_events: self.diff_events.clone(),
            ingests: self.ingests.clone(),
            idempotency_rows: self.idempotency_rows.clone(),
            code_threads: self.code_threads.clone(),
            code_rounds: self.code_rounds.clone(),
        }
    }

    #[must_use]
    pub fn canonical_state_digest(&self) -> String {
        self.snapshot().canonical_digest()
    }

    fn live_run_count(&self) -> usize {
        self.runs
            .values()
            .filter(|r| !r.archived && !(r.revoked && r.cleanup_complete))
            .count()
    }

    fn archived_run_count(&self) -> usize {
        self.runs.values().filter(|r| r.archived).count()
    }

    fn bank_ingest_count(&self, bank_id: &str) -> usize {
        self.ingests
            .values()
            .filter(|ing| ing.bank_id == bank_id)
            .count()
    }

    fn find_active_in_lineage(&self, bank_id: &str, lineage_id: &str) -> Option<String> {
        self.records
            .values()
            .find(|r| {
                r.bank_id == bank_id && r.lineage_id == lineage_id && r.state == RecordState::Active
            })
            .map(|r| r.record_id.clone())
    }

    fn prospective_closure_size(&self, parent_id: Option<&str>, new_run_id: &str) -> usize {
        let mut rec_visited: BTreeSet<&str> = BTreeSet::new();
        let mut run_visited: BTreeSet<&str> = BTreeSet::new();
        run_visited.insert(new_run_id);
        let mut cur_opt = parent_id;
        while let Some(cur) = cur_opt {
            if !rec_visited.insert(cur) {
                break;
            }
            if let Some(rec) = self.records.get(cur) {
                if let Some(run_id) = rec.run_id.as_deref() {
                    run_visited.insert(run_id);
                }
                cur_opt = rec.parent_record_id.as_deref();
            } else {
                break;
            }
        }
        1 + rec_visited.len() + 2 * run_visited.len() + usize::from(!run_visited.is_empty())
    }

    fn is_record_upstream_revoked(&self, record_id: &str) -> bool {
        let mut rec_visited: BTreeSet<&str> = BTreeSet::new();
        let mut cur_opt = Some(record_id);
        while let Some(cur) = cur_opt {
            if !rec_visited.insert(cur) {
                break;
            }
            let Some(rec) = self.records.get(cur) else {
                break;
            };
            if rec.state == RecordState::Redacted {
                return true;
            }
            if let Some(run_id) = rec.run_id.as_deref()
                && self.runs.get(run_id).is_some_and(|r| r.revoked)
            {
                return true;
            }
            cur_opt = rec.parent_record_id.as_deref();
        }
        false
    }

    fn allocate_seq(&mut self, bank_id: &str) -> u64 {
        let bank = self.banks.get_mut(bank_id).expect("bank exists");
        bank.current_seq += 1;
        bank.updated_at_ms = bank.updated_at_ms.max(self.clock.now_ms());
        bank.current_seq
    }

    fn push_event(&mut self, bank_id: &str, record_id: Option<String>, kind: EventKind) -> u64 {
        let seq = self.allocate_seq(bank_id);
        let occurred_at_ms = self.clock.now_ms();
        self.diff_events
            .entry(bank_id.to_string())
            .or_default()
            .push(DiffEvent {
                bank_id: bank_id.to_string(),
                commit_seq: seq,
                record_id,
                kind,
                occurred_at_ms,
            });
        seq
    }

    fn redact_idempotency_for_run(&mut self, run_id: &str) {
        for row in self.idempotency_rows.values_mut() {
            if row.subject_id == run_id {
                row.cached_response_body = None;
                row.redacted = true;
            }
        }
    }

    fn apply_create_run(&mut self, run_id: &str) -> OpResponse {
        let idem_key = format!("prepare:{run_id}");
        if let Some(row) = self.idempotency_rows.get(&idem_key) {
            if row.redacted
                && let Some(existing) = self.runs.get(run_id)
            {
                if existing.archived {
                    return OpResponse::err(410, "run_archived");
                }
                if existing.revoked {
                    return OpResponse::err(409, "source_revoked");
                }
            }
            return OpResponse::err(409, "conflict");
        }
        if self.runs.contains_key(run_id) {
            return OpResponse::err(409, "conflict");
        }
        if self.live_run_count() >= self.capacity.runs {
            return OpResponse::err(409, "conflict");
        }
        self.runs.insert(
            run_id.to_string(),
            RunEntry {
                run_id: run_id.to_string(),
                // Service runs persist Unix-second `created_at` (evo_core::Run).
                created_at_ms: (self.clock.now_ms() / 1_000) * 1_000,
                archived: false,
                revoked: false,
                has_unfinished_revocation_cleanup: false,
                cleanup_complete: false,
            },
        );
        self.idempotency_rows.insert(
            idem_key.clone(),
            IdempotencyRow {
                key: idem_key,
                subject_id: run_id.to_string(),
                cached_response_body: Some(format!("{{\"run_id\":\"{run_id}\"}}")),
                redacted: false,
            },
        );
        OpResponse::ok(vec![run_id.to_string()], Vec::new())
    }

    fn apply_bank_create(&mut self, repo_id: &str, bank_label: &str) -> OpResponse {
        // plan2:A1-10: duplicate (namespace, repo_id, bank_label) returns 409 bank_exists.
        if self
            .banks
            .values()
            .any(|b| b.repo_id == repo_id && b.bank_label == bank_label)
        {
            return OpResponse::err(409, "bank_exists");
        }
        if self.banks.len() >= self.capacity.banks {
            return OpResponse::capacity_err("bank_count");
        }
        let bank_num = self.next_bank_num;
        let bank_id = format!("bnk_{bank_num:04}");
        self.next_bank_num += 1;
        let bank_epoch_id = model_epoch_for_bank_num(bank_num);
        let now = self.clock.now_ms();
        self.banks.insert(
            bank_id.clone(),
            MemoryBank {
                bank_id: bank_id.clone(),
                repo_id: repo_id.to_string(),
                bank_label: bank_label.to_string(),
                bank_epoch_id: bank_epoch_id.clone(),
                state: BankState::Active,
                allow_host_scope_promotion: false,
                // Matches memory_banks schema default (0) and Session::create_memory_bank.
                extraction_enabled: false,
                current_seq: 0,
                record_count: 0,
                active_count: 0,
                session_active_count: 0,
                created_at_ms: now,
                updated_at_ms: now,
            },
        );
        self.diff_events.insert(bank_id.clone(), Vec::new());
        OpResponse::ok_with_status("active", Some(bank_epoch_id), vec![bank_id], Vec::new())
    }

    fn apply_bank_configure(
        &mut self,
        bank_id: &str,
        allow_host_scope_promotion: bool,
        extraction_enabled: bool,
    ) -> OpResponse {
        let Some(bank) = self.banks.get_mut(bank_id) else {
            return OpResponse::err(404, "not_found");
        };
        if bank.state == BankState::Archived {
            return OpResponse::err(409, "bank_archived");
        }
        bank.allow_host_scope_promotion = allow_host_scope_promotion;
        bank.extraction_enabled = extraction_enabled;
        bank.updated_at_ms = bank.updated_at_ms.max(self.clock.now_ms());
        OpResponse::ok(vec![bank_id.to_string()], Vec::new())
    }

    fn apply_bank_archive(&mut self, bank_id: &str) -> OpResponse {
        let Some(bank) = self.banks.get_mut(bank_id) else {
            return OpResponse::err(404, "not_found");
        };
        // Aligned with trunk `crates/evo-storage/src/memory/banks.rs`: archiving an
        // already-archived bank is idempotent success without mutating `updated_at_ms`.
        if bank.state != BankState::Archived {
            bank.state = BankState::Archived;
            bank.updated_at_ms = bank.updated_at_ms.max(self.clock.now_ms());
        }
        OpResponse::ok_with_status("archived", None, vec![bank_id.to_string()], Vec::new())
    }

    fn apply_seed_human_record(
        &mut self,
        bank_id: &str,
        scope_id: &str,
        lineage_id: &str,
        summary: &str,
        details: &str,
    ) -> OpResponse {
        let Some(bank) = self.banks.get(bank_id) else {
            return OpResponse::err(404, "not_found");
        };
        if bank.state == BankState::Archived {
            return OpResponse::err(409, "bank_archived");
        }
        let existing_active = self.find_active_in_lineage(bank_id, lineage_id);
        if let Some(old_id) = &existing_active
            && self.records[old_id].scope_id != scope_id
        {
            return OpResponse::err(409, "conflict");
        }
        let session = is_session_scope(scope_id);
        let active_limit = if session {
            self.capacity.active_records_session
        } else {
            self.capacity.active_records_shared
        };
        let current_bucket = if session {
            bank.session_active_count
        } else {
            bank.active_count.saturating_sub(bank.session_active_count)
        };
        if existing_active.is_none() && current_bucket >= active_limit {
            return OpResponse::capacity_err(if session {
                "active_records_session"
            } else {
                "active_records_shared"
            });
        }
        let events_needed = 1usize;
        if (bank.current_seq as usize) + events_needed > self.capacity.diff_events {
            return OpResponse::capacity_err("diff_events");
        }
        if bank.record_count + 1 > self.capacity.records_total {
            return OpResponse::capacity_err("records_total");
        }

        let rec_id = format!("mem_{:06}", self.next_record_num);
        self.next_record_num += 1;
        let seq = self.push_event(bank_id, Some(rec_id.clone()), EventKind::Correct);

        if let Some(old_id) = existing_active {
            let old_session = is_session_scope(&self.records[&old_id].scope_id);
            let old = self.records.get_mut(&old_id).expect("old active exists");
            old.state = RecordState::Superseded;
            old.ended_seq = Some(seq);
            let b = self.banks.get_mut(bank_id).expect("bank exists");
            b.active_count -= 1;
            if old_session {
                b.session_active_count -= 1;
            }
        }

        self.records.insert(
            rec_id.clone(),
            MemoryRecord {
                record_id: rec_id.clone(),
                bank_id: bank_id.to_string(),
                lineage_id: lineage_id.to_string(),
                scope_id: scope_id.to_string(),
                run_id: None,
                origin: RecordOrigin::Human,
                state: RecordState::Active,
                parent_record_id: None,
                narrative_summary: summary.to_string(),
                own_details: details.to_string(),
                inherited_details_block: None,
                thread_id: None,
                round_seq: None,
                commit_seq: seq,
                ended_seq: None,
                created_at_ms: self.clock.now_ms(),
            },
        );
        let b = self.banks.get_mut(bank_id).expect("bank exists");
        b.record_count += 1;
        b.active_count += 1;
        if session {
            b.session_active_count += 1;
        }
        OpResponse::ok(vec![rec_id], Vec::new())
    }

    fn apply_ingest_trace(&mut self, req: &IngestRequest<'_>) -> OpResponse {
        // Step 1: look up bank and run existence (archived runs retain identity and pass).
        let Some(bank_snapshot) = self.banks.get(req.bank_id).cloned() else {
            return OpResponse::err(404, "not_found");
        };
        let Some(run_snapshot) = self.runs.get(req.run_id).cloned() else {
            return OpResponse::err(404, "not_found");
        };

        // Step 2 (plan2:D-64, plan2:A1-05): check bank_epoch_id BEFORE idempotency and mutable state.
        if req.bank_epoch_id != bank_snapshot.bank_epoch_id {
            return OpResponse::err(409, "epoch_mismatch");
        }

        // Step 3 (plan2:D-64, DST-5): idempotency by (bank_id, bank_epoch_id, ingest_id)
        // BEFORE run_archived, bank_archived, extraction_enabled, and source_revoked.
        let fingerprint = ingest_payload_fingerprint(
            req.run_id,
            req.scope_id,
            req.candidates,
            req.has_code_patch,
            req.step_key,
        );
        let key = ingest_storage_key(req.bank_id, req.bank_epoch_id, req.ingest_id);
        if let Some(prev) = self.ingests.get(&key) {
            if prev.payload_fingerprint == fingerprint {
                let mut resp = OpResponse::ok_with_status(
                    &prev.status,
                    Some(prev.bank_epoch_id.clone()),
                    prev.created_ids.clone(),
                    prev.skip_codes.clone(),
                );
                resp.replayed = true;
                return resp;
            }
            return OpResponse::err(409, "ingest_payload_mismatch");
        }

        // Step 4 (plan2:D-64, plan2:A1-17): archived run returns 410 run_archived BEFORE
        // mutable bank state checks (`bank_archived`, `extraction_enabled`).
        if run_snapshot.archived {
            return OpResponse::err(410, "run_archived");
        }

        // Step 5 (plan2:D-64): mutable bank state checks (`bank_archived`, `extraction_enabled`).
        if bank_snapshot.state == BankState::Archived {
            return OpResponse::err(409, "bank_archived");
        }
        if !bank_snapshot.extraction_enabled {
            return OpResponse::err(409, "extraction_disabled");
        }

        // Step 6: revoked source run refused with zero writes.
        if run_snapshot.revoked {
            return OpResponse::err(409, "source_revoked");
        }
        if self.bank_ingest_count(req.bank_id) >= self.capacity.ingests {
            return OpResponse::capacity_err("ingests");
        }

        // Step 7: plan all candidate writes atomically so whole-request capacity rejections
        // leave zero mutations (DST-6).
        let session = is_session_scope(req.scope_id);
        let active_limit = if session {
            self.capacity.active_records_session
        } else {
            self.capacity.active_records_shared
        };
        let mut bucket_active = if session {
            bank_snapshot.session_active_count
        } else {
            bank_snapshot
                .active_count
                .saturating_sub(bank_snapshot.session_active_count)
        };
        let mut planned_new_records = 0usize;
        let mut planned_events = 0usize;
        let mut active_cap_skipped = 0usize;
        let mut skip_codes: Vec<String> = Vec::new();

        // Deduplicate duplicate lineage_ids within the same batch (keep last).
        let mut deduped: Vec<&IngestCandidate> = Vec::new();
        let mut seen_lineage_pos: BTreeMap<&str, usize> = BTreeMap::new();
        for cand in req.candidates {
            if let Some(&pos) = seen_lineage_pos.get(cand.lineage_id.as_str()) {
                deduped[pos] = cand;
            } else {
                seen_lineage_pos.insert(cand.lineage_id.as_str(), deduped.len());
                deduped.push(cand);
            }
        }

        struct PlannedWrite<'a> {
            cand: &'a IngestCandidate,
            old_active_id: Option<String>,
            inherit_parent: bool,
            inherited_summary: Option<String>,
        }

        let mut writes: Vec<PlannedWrite<'_>> = Vec::new();
        for cand in deduped {
            let old_active_id = self.find_active_in_lineage(req.bank_id, &cand.lineage_id);
            if let Some(old_id) = &old_active_id {
                let old = &self.records[old_id];
                if old.scope_id != req.scope_id {
                    return OpResponse::err(409, "conflict");
                }
                if old.origin == RecordOrigin::Human {
                    skip_codes.push(format!("human_record_protected:{old_id}"));
                    continue;
                }
                if old.narrative_summary == cand.narrative_summary
                    && old.own_details == cand.own_details
                {
                    continue;
                }
                let prospective = self.prospective_closure_size(Some(old_id), req.run_id);
                let inherit_parent = if prospective
                    > self.capacity.upstream_closure_nodes_per_record
                    || self.is_record_upstream_revoked(old_id)
                {
                    skip_codes.push(format!("lineage_restarted:{}", cand.lineage_id));
                    false
                } else {
                    true
                };
                planned_new_records += 1;
                planned_events += 1; // single update event atomically supersedes old & creates new
                writes.push(PlannedWrite {
                    cand,
                    old_active_id: Some(old_id.clone()),
                    inherit_parent,
                    inherited_summary: if inherit_parent {
                        Some(format!("previous: {}", old.narrative_summary))
                    } else {
                        None
                    },
                });
            } else {
                if bucket_active >= active_limit {
                    active_cap_skipped += 1;
                    continue;
                }
                bucket_active += 1;
                planned_new_records += 1;
                planned_events += 1;
                writes.push(PlannedWrite {
                    cand,
                    old_active_id: None,
                    inherit_parent: false,
                    inherited_summary: None,
                });
            }
        }

        if active_cap_skipped > 0 {
            skip_codes.push(format!("active_capacity_skipped:{active_cap_skipped}"));
            if writes.is_empty() {
                return OpResponse::capacity_err(if session {
                    "active_records_session"
                } else {
                    "active_records_shared"
                });
            }
        }

        if bank_snapshot.record_count + planned_new_records > self.capacity.records_total {
            return OpResponse::capacity_err("records_total");
        }
        if (bank_snapshot.current_seq as usize) + planned_events > self.capacity.diff_events {
            return OpResponse::capacity_err("diff_events");
        }

        // Check code_threads / code_rounds capacity: if reached, omit patch and emit
        // code_round_skipped. Matches trunk ingest.rs: attaches even when writes is empty,
        // and round_seq increments per thread_id.
        let mut attach_thread: Option<(String, u64)> = None;
        if req.has_code_patch {
            let thread_id = format!("thr_{}_{}", req.run_id, req.step_key);
            let threads = self
                .code_threads
                .entry(req.bank_id.to_string())
                .or_default();
            let bank_rounds = *self.code_rounds.get(req.bank_id).unwrap_or(&0);
            let needs_new_thread = !threads.contains(&thread_id);
            if (needs_new_thread && threads.len() >= self.capacity.code_threads)
                || bank_rounds >= self.capacity.code_rounds
            {
                skip_codes.push("code_round_skipped".to_string());
            } else {
                threads.insert(thread_id.clone());
                self.code_rounds
                    .insert(req.bank_id.to_string(), bank_rounds + 1);
                let next_thread_round = self
                    .code_rounds_per_thread
                    .entry(format!("{}\u{001f}{thread_id}", req.bank_id))
                    .and_modify(|n| *n += 1)
                    .or_insert(1);
                attach_thread = Some((thread_id, *next_thread_round));
            }
        }

        // Step 8: commit writes atomically (one diff event per written record, matching
        // memory_diff_events schema and trunk ingest.rs).
        let mut created_ids: Vec<String> = Vec::with_capacity(writes.len());
        for (idx, w) in writes.into_iter().enumerate() {
            let rec_id = format!("mem_{:06}", self.next_record_num);
            self.next_record_num += 1;
            let event_kind = if w.old_active_id.is_some() {
                EventKind::Update
            } else {
                EventKind::Add
            };
            let seq = self.push_event(req.bank_id, Some(rec_id.clone()), event_kind);

            if let Some(old_id) = &w.old_active_id {
                let old_session = is_session_scope(&self.records[old_id].scope_id);
                let old = self.records.get_mut(old_id).expect("old active exists");
                old.state = RecordState::Superseded;
                old.ended_seq = Some(seq);
                let b = self.banks.get_mut(req.bank_id).expect("bank exists");
                b.active_count -= 1;
                if old_session {
                    b.session_active_count -= 1;
                }
            }

            let record_attach = if idx == 0 {
                attach_thread.as_ref()
            } else {
                None
            };
            self.records.insert(
                rec_id.clone(),
                MemoryRecord {
                    record_id: rec_id.clone(),
                    bank_id: req.bank_id.to_string(),
                    lineage_id: w.cand.lineage_id.clone(),
                    scope_id: req.scope_id.to_string(),
                    run_id: Some(req.run_id.to_string()),
                    origin: RecordOrigin::Extracted,
                    state: RecordState::Active,
                    parent_record_id: if w.inherit_parent {
                        w.old_active_id
                    } else {
                        None
                    },
                    narrative_summary: w.cand.narrative_summary.clone(),
                    own_details: w.cand.own_details.clone(),
                    inherited_details_block: w.inherited_summary,
                    thread_id: record_attach.map(|(t, _)| t.clone()),
                    round_seq: record_attach.map(|(_, r)| *r),
                    commit_seq: seq,
                    ended_seq: None,
                    created_at_ms: self.clock.now_ms(),
                },
            );
            let b = self.banks.get_mut(req.bank_id).expect("bank exists");
            b.record_count += 1;
            b.active_count += 1;
            if session {
                b.session_active_count += 1;
            }
            created_ids.push(rec_id);
        }

        let status = if created_ids.is_empty() {
            "no_candidates"
        } else {
            "committed"
        };
        self.ingests.insert(
            key,
            StoredIngest {
                bank_id: req.bank_id.to_string(),
                bank_epoch_id: req.bank_epoch_id.to_string(),
                ingest_id: req.ingest_id.to_string(),
                payload_fingerprint: fingerprint,
                run_id: req.run_id.to_string(),
                status: status.to_string(),
                created_ids: created_ids.clone(),
                skip_codes: skip_codes.clone(),
                redacted: false,
            },
        );
        OpResponse::ok_with_status(
            status,
            Some(req.bank_epoch_id.to_string()),
            created_ids,
            skip_codes,
        )
    }

    fn apply_source_revoke_mark(&mut self, run_id: &str) -> OpResponse {
        let Some(run) = self.runs.get_mut(run_id) else {
            return OpResponse::err(404, "not_found");
        };
        if !run.revoked {
            run.revoked = true;
            run.has_unfinished_revocation_cleanup = true;
            run.cleanup_complete = false;
            self.revoke_watermark_seq += 1;
        }
        OpResponse::ok(vec![run_id.to_string()], Vec::new())
    }

    fn compute_tainted_closure(&self, run_id: &str) -> BTreeSet<String> {
        let mut tainted: BTreeSet<String> = self
            .records
            .values()
            .filter(|r| r.run_id.as_deref() == Some(run_id))
            .map(|r| r.record_id.clone())
            .collect();
        loop {
            let mut added = false;
            for rec in self.records.values() {
                if !tainted.contains(&rec.record_id)
                    && rec
                        .parent_record_id
                        .as_ref()
                        .is_some_and(|p| tainted.contains(p))
                {
                    tainted.insert(rec.record_id.clone());
                    added = true;
                }
            }
            if !added {
                break;
            }
        }
        tainted
    }

    fn apply_source_revoke_cleanup_page(&mut self, run_id: &str, page_size: usize) -> OpResponse {
        let Some(run) = self.runs.get(run_id) else {
            return OpResponse::err(404, "not_found");
        };
        if !run.revoked {
            return OpResponse::err(409, "conflict");
        }
        let limit = page_size.max(1);

        let tainted = self.compute_tainted_closure(run_id);
        let mut pending_records: Vec<String> = tainted
            .iter()
            .filter(|rid| self.records[*rid].state != RecordState::Redacted)
            .cloned()
            .collect();
        pending_records.sort();
        let total_pending = pending_records.len();

        let mut cleaned: Vec<String> = Vec::new();
        for rid in pending_records.into_iter().take(limit) {
            let bank_id = self.records[&rid].bank_id.clone();
            let was_active = self.records[&rid].state == RecordState::Active;
            let was_session = is_session_scope(&self.records[&rid].scope_id);
            // Revocation cleanup events are exempt from diff_events cap and archived bank state.
            let seq = self.push_event(&bank_id, Some(rid.clone()), EventKind::Revoke);
            let rec = self.records.get_mut(&rid).expect("record exists");
            rec.state = RecordState::Redacted;
            rec.narrative_summary.clear();
            rec.own_details.clear();
            rec.inherited_details_block = None;
            // Never overwrite an already-set ended_seq (COALESCE semantics, DST-1).
            if rec.ended_seq.is_none() {
                rec.ended_seq = Some(seq);
            }
            if was_active {
                let bank = self.banks.get_mut(&bank_id).expect("bank exists");
                bank.active_count -= 1;
                if was_session {
                    bank.session_active_count -= 1;
                }
            }
            cleaned.push(rid);
        }

        if cleaned.len() == total_pending {
            self.redact_idempotency_for_run(run_id);
            if let Some(run_mut) = self.runs.get_mut(run_id) {
                run_mut.has_unfinished_revocation_cleanup = false;
                run_mut.cleanup_complete = true;
            }
        }
        OpResponse::ok(cleaned, Vec::new())
    }

    fn apply_records_archive(&mut self, bank_id: &str, record_id: &str) -> OpResponse {
        let Some(bank) = self.banks.get(bank_id) else {
            return OpResponse::err(404, "not_found");
        };
        if bank.state == BankState::Archived {
            return OpResponse::err(409, "bank_archived");
        }
        let Some(rec_snap) = self.records.get(record_id).cloned() else {
            return OpResponse::err(404, "not_found");
        };
        if rec_snap.bank_id != bank_id {
            return OpResponse::err(404, "not_found");
        }
        if rec_snap.state != RecordState::Active {
            return OpResponse::ok(Vec::new(), Vec::new());
        }
        // Archive events are permitted even when diff_events is at cap (plan2:A1-13).
        let seq = self.push_event(bank_id, Some(record_id.to_string()), EventKind::Archive);
        let rec = self.records.get_mut(record_id).expect("record exists");
        rec.state = RecordState::Archived;
        rec.ended_seq = Some(seq);
        let bank = self.banks.get_mut(bank_id).expect("bank exists");
        bank.active_count -= 1;
        if is_session_scope(&rec_snap.scope_id) {
            bank.session_active_count -= 1;
        }
        OpResponse::ok(vec![record_id.to_string()], Vec::new())
    }

    fn apply_cleanup_run(
        &mut self,
        bank_id: &str,
        idle_archive_after_days: Option<u32>,
        session_archive_after_days: Option<u32>,
        run_archive_after_days: Option<u32>,
    ) -> OpResponse {
        // Validate parameter domains first with zero writes (plan2:D-84, plan2:A1-17).
        if run_archive_after_days.is_some_and(|d| d < MIN_RUN_ARCHIVE_AFTER_DAYS)
            || idle_archive_after_days == Some(0)
            || session_archive_after_days == Some(0)
        {
            return OpResponse::err(400, "invalid_input");
        }
        if !self.banks.contains_key(bank_id) {
            return OpResponse::err(404, "not_found");
        }
        if run_archive_after_days.is_some()
            && self.archived_run_count() >= self.capacity.archived_service_runs
        {
            return OpResponse::err(409, "service_run_archive_capacity_exceeded");
        }

        let now = self.clock.now_ms();
        let mut archived_ids: Vec<String> = Vec::new();

        // Collect eligible non-human active records in deterministic order.
        let candidate_ids: Vec<String> = self
            .records
            .values()
            .filter(|r| {
                if r.bank_id != bank_id
                    || r.state != RecordState::Active
                    || r.origin == RecordOrigin::Human
                {
                    return false;
                }
                let age_ms = now.saturating_sub(r.created_at_ms);
                if is_session_scope(&r.scope_id) {
                    session_archive_after_days.is_some_and(|d| age_ms >= i64::from(d) * MS_PER_DAY)
                } else {
                    idle_archive_after_days.is_some_and(|d| age_ms >= i64::from(d) * MS_PER_DAY)
                }
            })
            .map(|r| r.record_id.clone())
            .collect();

        for rid in candidate_ids {
            let session = is_session_scope(&self.records[&rid].scope_id);
            // Maintenance cleanup events are exempt from diff_events cap and archived bank state.
            let seq = self.push_event(bank_id, Some(rid.clone()), EventKind::Cleanup);
            let rec = self.records.get_mut(&rid).expect("record exists");
            rec.state = RecordState::Archived;
            rec.ended_seq = Some(seq);
            let bank = self.banks.get_mut(bank_id).expect("bank exists");
            bank.active_count -= 1;
            if session {
                bank.session_active_count -= 1;
            }
            archived_ids.push(rid);
        }

        // Service run archival (plan2:AM-50, plan2:D-84, plan2:D-104, plan2:A1-17,
        // plan2:A1-19): admission requires `valid_service_run_source` to recognize the
        // run in present form (`trusted_host_snapshot`), age >= run_archive_after_days,
        // no unexpired anchor snapshot, and no unfinished revocation cleanup job.
        // Once revocation cleanup finishes (`revoked && cleanup_complete`), trunk
        // `LifecycleStore::cleanup_step` has replaced the run body with
        // `rsia.redacted.v1`, which `valid_service_run_source` rejects as no longer in
        // present form, so it is never rewritten into `rsia.service_run_archive.v1`.
        if let Some(days) = run_archive_after_days {
            let threshold = i64::from(days) * MS_PER_DAY;
            let mut eligible_runs: Vec<(i64, String)> = self
                .runs
                .values()
                .filter(|r| {
                    !r.archived
                        && !r.has_unfinished_revocation_cleanup
                        && !(r.revoked && r.cleanup_complete)
                        && now.saturating_sub(r.created_at_ms) >= threshold
                })
                .map(|r| (r.created_at_ms, r.run_id.clone()))
                .collect();
            eligible_runs.sort();

            let remaining_slots = self
                .capacity
                .archived_service_runs
                .saturating_sub(self.archived_run_count());
            for (_, run_id) in eligible_runs.into_iter().take(remaining_slots) {
                if let Some(run_mut) = self.runs.get_mut(&run_id) {
                    run_mut.archived = true;
                }
                self.redact_idempotency_for_run(&run_id);
                archived_ids.push(run_id);
            }
        }

        OpResponse::ok(archived_ids, Vec::new())
    }

    fn apply_advance_clock(&mut self, delta_ms: i64) -> OpResponse {
        match self.clock.advance(delta_ms) {
            Ok(_) => OpResponse::ok(Vec::new(), Vec::new()),
            Err(ClockError::ClockRegressed) => {
                self.clock_regressed_count += 1;
                OpResponse::err(500, "clock_regressed")
            }
        }
    }

    fn apply_restart(&mut self) -> OpResponse {
        // Round-trip full durable state through JSON serialization to emulate reopen.
        let encoded = serde_json::to_vec(self).expect("serialize model on restart");
        let reloaded: Self =
            serde_json::from_slice(&encoded).expect("deserialize model on restart");
        *self = reloaded;
        OpResponse::ok(Vec::new(), Vec::new())
    }

    // --- Test-only helpers for direct invariant-checker unit tests ---

    pub fn seed_active_bank_for_test(&mut self, repo_id: &str, bank_label: &str) -> String {
        let resp = self.apply_bank_create(repo_id, bank_label);
        let bank_id = resp
            .returned_ids
            .into_iter()
            .next()
            .expect("bank create returned id");
        let cfg = self.apply_bank_configure(&bank_id, false, true);
        assert_eq!(cfg.status_code, 200);
        bank_id
    }

    pub fn corrupt_inject_event_seq_gap_for_test(&mut self, bank_id: &str) {
        let _ = self.apply_seed_human_record(bank_id, "proj:a", "lin-gap", "s", "d");
        if let Some(events) = self.diff_events.get_mut(bank_id)
            && let Some(ev) = events.last_mut()
        {
            ev.commit_seq += 1;
        }
        if let Some(bank) = self.banks.get_mut(bank_id) {
            bank.current_seq += 1;
        }
    }

    pub fn corrupt_inject_duplicate_active_lineage_for_test(&mut self, bank_id: &str) {
        let _ = self.apply_seed_human_record(bank_id, "proj:a", "lin-dup", "s1", "d1");
        let rec_id = format!("mem_{:06}", self.next_record_num);
        self.next_record_num += 1;
        let seq = self.push_event(bank_id, Some(rec_id.clone()), EventKind::Add);
        self.records.insert(
            rec_id.clone(),
            MemoryRecord {
                record_id: rec_id,
                bank_id: bank_id.to_string(),
                lineage_id: "lin-dup".to_string(),
                scope_id: "proj:a".to_string(),
                run_id: None,
                origin: RecordOrigin::Extracted,
                state: RecordState::Active,
                parent_record_id: None,
                narrative_summary: "s2".to_string(),
                own_details: "d2".to_string(),
                inherited_details_block: None,
                thread_id: None,
                round_seq: None,
                commit_seq: seq,
                ended_seq: None,
                created_at_ms: self.clock.now_ms(),
            },
        );
        if let Some(bank) = self.banks.get_mut(bank_id) {
            bank.record_count += 1;
            bank.active_count += 1;
        }
    }

    pub fn corrupt_deactivate_human_by_ingest_for_test(&mut self, bank_id: &str) {
        let resp = self.apply_seed_human_record(bank_id, "proj:a", "lin-hum", "s1", "d1");
        let rid = resp.returned_ids[0].clone();
        let new_id = format!("mem_{:06}", self.next_record_num);
        self.next_record_num += 1;
        let seq = self.push_event(bank_id, Some(new_id.clone()), EventKind::Update);
        let rec = self.records.get_mut(&rid).expect("human record exists");
        rec.state = RecordState::Superseded;
        rec.ended_seq = Some(seq);
        self.records.insert(
            new_id.clone(),
            MemoryRecord {
                record_id: new_id,
                bank_id: bank_id.to_string(),
                lineage_id: "lin-hum".to_string(),
                scope_id: "proj:a".to_string(),
                run_id: None,
                origin: RecordOrigin::Extracted,
                state: RecordState::Active,
                parent_record_id: None,
                narrative_summary: "s2".to_string(),
                own_details: "d2".to_string(),
                inherited_details_block: None,
                thread_id: None,
                round_seq: None,
                commit_seq: seq,
                ended_seq: None,
                created_at_ms: self.clock.now_ms(),
            },
        );
        let bank = self.banks.get_mut(bank_id).expect("bank exists");
        bank.record_count += 1;
    }

    pub fn corrupt_skew_bank_active_count_for_test(&mut self, bank_id: &str) {
        let _ = self.apply_seed_human_record(bank_id, "proj:a", "lin-skew", "s1", "d1");
        if let Some(bank) = self.banks.get_mut(bank_id) {
            bank.active_count += 5;
        }
    }
}

impl DstBackend for SpecModel {
    fn apply(&mut self, op: &A1Operation) -> Result<OpResponse, BackendError> {
        let resp = match op {
            A1Operation::CreateRun { run_id } => self.apply_create_run(run_id),
            A1Operation::BankCreate {
                repo_id,
                bank_label,
            } => self.apply_bank_create(repo_id, bank_label),
            A1Operation::BankConfigure {
                bank_id,
                allow_host_scope_promotion,
                extraction_enabled,
            } => {
                self.apply_bank_configure(bank_id, *allow_host_scope_promotion, *extraction_enabled)
            }
            A1Operation::BankArchive { bank_id } => self.apply_bank_archive(bank_id),
            A1Operation::SeedHumanRecord {
                bank_id,
                scope_id,
                lineage_id,
                summary,
                details,
            } => self.apply_seed_human_record(bank_id, scope_id, lineage_id, summary, details),
            A1Operation::IngestTrace {
                bank_id,
                bank_epoch_id,
                ingest_id,
                run_id,
                scope_id,
                candidates,
                has_code_patch,
                step_key,
            } => self.apply_ingest_trace(&IngestRequest {
                bank_id,
                bank_epoch_id,
                ingest_id,
                run_id,
                scope_id,
                candidates,
                has_code_patch: *has_code_patch,
                step_key,
            }),
            A1Operation::SourceRevokeMark { run_id } => self.apply_source_revoke_mark(run_id),
            A1Operation::SourceRevokeCleanupPage { run_id, page_size } => {
                self.apply_source_revoke_cleanup_page(run_id, *page_size)
            }
            A1Operation::RecordsArchive { bank_id, record_id } => {
                self.apply_records_archive(bank_id, record_id)
            }
            A1Operation::CleanupRun {
                bank_id,
                idle_archive_after_days,
                session_archive_after_days,
                run_archive_after_days,
            } => self.apply_cleanup_run(
                bank_id,
                *idle_archive_after_days,
                *session_archive_after_days,
                *run_archive_after_days,
            ),
            A1Operation::AdvanceClock { delta_ms } => self.apply_advance_clock(*delta_ms),
            A1Operation::RestartProcess => self.apply_restart(),
        };
        Ok(resp)
    }

    fn export_state(&self) -> Result<CanonicalStateSnapshot, BackendError> {
        Ok(self.snapshot())
    }

    fn clock_regressed_errors(&self) -> usize {
        self.clock_regressed_count
    }
}

/// Stand-in reference adapter wrapping `SpecModel` for self-check of the generic
/// driver seam until real SQLite storage is wired. Does not verify real storage.
#[derive(Debug, Clone)]
pub struct ReferenceStoreAdapter {
    inner: SpecModel,
}

impl ReferenceStoreAdapter {
    #[must_use]
    pub fn new(seed: u64, capacity: CapacityProfile, policy: MemoryPolicy) -> Self {
        Self {
            inner: SpecModel::new(seed, capacity, policy),
        }
    }
}

impl DstBackend for ReferenceStoreAdapter {
    fn apply(&mut self, op: &A1Operation) -> Result<OpResponse, BackendError> {
        self.inner.apply(op)
    }

    fn export_state(&self) -> Result<CanonicalStateSnapshot, BackendError> {
        self.inner.export_state()
    }

    fn clock_regressed_errors(&self) -> usize {
        self.inner.clock_regressed_count
    }
}

/// Fault modes for permanent negative "bad backend" tests ensuring the invariant
/// checker and generic lockstep driver genuinely catch storage bugs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadBackendFault {
    /// 1) Replay returns an empty `returned_ids` list while leaving state unchanged (DST-5).
    ReplayReturnsEmptyIds,
    /// 2) Revocation cleanup ignores downstream records reached via `parent_record_id`.
    RevokeSkipsParentChain,
    /// 3) Removes the `code_threads` capacity limit (DST-6).
    IgnoreCodeThreadsCap,
    /// 4) Records an incorrect `ended_seq` when a record leaves `active` (DST-1).
    WrongEndedSeq,
    /// 5) Removes the `diff_events` capacity limit (DST-6).
    IgnoreDiffEventsCap,
    /// 6) Permits `ingest_trace` writes onto an archived bank (DST-1 / archive immutability).
    ArchivedBankAllowsWrites,
    /// 7) Cleanup ignores the `session_archive_after_days` day threshold (archives young session records).
    CleanupIgnoresSessionDaysThreshold,
    /// 7b) Cleanup skips `session_archive_after_days` entirely (leaves expired session records active).
    CleanupSkipsSessionArchive,
    /// 8) Restart drops `revoke_watermark_seq` back to 0.
    RestartDropsRevokeWatermark,
    /// 9) Revocation cleanup transitions records to `Redacted` without clearing plaintext fields.
    RevokeLeavesPlaintextFields,
    /// 10a) Cleanup ignores the `idle_archive_after_days` day threshold (archives young non-session records).
    CleanupIgnoresIdleDaysThreshold,
    /// 10b) Cleanup skips `idle_archive_after_days` entirely (leaves expired non-session records active).
    CleanupSkipsIdleArchive,
}

/// Deliberately defective `DstBackend` wrapper for permanent negative tests.
#[derive(Debug, Clone)]
pub struct FaultyBackend {
    inner: SpecModel,
    fault: BadBackendFault,
}

impl FaultyBackend {
    #[must_use]
    pub fn new(
        seed: u64,
        capacity: CapacityProfile,
        policy: MemoryPolicy,
        fault: BadBackendFault,
    ) -> Self {
        let mut cap = capacity;
        match fault {
            BadBackendFault::IgnoreCodeThreadsCap => {
                cap.code_threads = usize::MAX / 2;
            }
            BadBackendFault::IgnoreDiffEventsCap => {
                cap.diff_events = usize::MAX / 2;
            }
            _ => {}
        }
        Self {
            inner: SpecModel::new(seed, cap, policy),
            fault,
        }
    }
}

impl DstBackend for FaultyBackend {
    fn apply(&mut self, op: &A1Operation) -> Result<OpResponse, BackendError> {
        match (self.fault, op) {
            (BadBackendFault::ReplayReturnsEmptyIds, A1Operation::IngestTrace { .. }) => {
                let mut resp = self.inner.apply(op)?;
                if resp.replayed {
                    resp.returned_ids.clear();
                }
                Ok(resp)
            }
            (
                BadBackendFault::RevokeSkipsParentChain,
                A1Operation::SourceRevokeCleanupPage { run_id, page_size },
            ) => {
                let Some(run) = self.inner.runs.get(run_id) else {
                    return Ok(OpResponse::err(404, "not_found"));
                };
                if !run.revoked {
                    return Ok(OpResponse::err(409, "conflict"));
                }
                let limit = (*page_size).max(1);
                // Bug: only cleans direct run_id matches, never following parent_record_id.
                let mut pending: Vec<String> = self
                    .inner
                    .records
                    .values()
                    .filter(|r| {
                        r.run_id.as_deref() == Some(run_id.as_str())
                            && r.state != RecordState::Redacted
                    })
                    .map(|r| r.record_id.clone())
                    .collect();
                pending.sort();
                let total = pending.len();
                let mut cleaned = Vec::new();
                for rid in pending.into_iter().take(limit) {
                    let bank_id = self.inner.records[&rid].bank_id.clone();
                    let was_active = self.inner.records[&rid].state == RecordState::Active;
                    let was_session = is_session_scope(&self.inner.records[&rid].scope_id);
                    let seq = self
                        .inner
                        .push_event(&bank_id, Some(rid.clone()), EventKind::Revoke);
                    let rec = self.inner.records.get_mut(&rid).expect("record exists");
                    rec.state = RecordState::Redacted;
                    rec.narrative_summary.clear();
                    rec.own_details.clear();
                    rec.inherited_details_block = None;
                    if rec.ended_seq.is_none() {
                        rec.ended_seq = Some(seq);
                    }
                    if was_active {
                        let bank = self.inner.banks.get_mut(&bank_id).expect("bank exists");
                        bank.active_count -= 1;
                        if was_session {
                            bank.session_active_count -= 1;
                        }
                    }
                    cleaned.push(rid);
                }
                if cleaned.len() == total {
                    self.inner.redact_idempotency_for_run(run_id);
                    if let Some(rm) = self.inner.runs.get_mut(run_id) {
                        rm.has_unfinished_revocation_cleanup = false;
                        rm.cleanup_complete = true;
                    }
                }
                Ok(OpResponse::ok(cleaned, Vec::new()))
            }
            (BadBackendFault::WrongEndedSeq, _) => {
                let before_active: BTreeSet<String> = self
                    .inner
                    .records
                    .values()
                    .filter(|r| r.state == RecordState::Active)
                    .map(|r| r.record_id.clone())
                    .collect();
                let resp = self.inner.apply(op)?;
                // Bug: any record that just left Active gets ended_seq corrupted to commit_seq.
                for rid in before_active {
                    if let Some(rec) = self.inner.records.get_mut(&rid)
                        && rec.state != RecordState::Active
                    {
                        rec.ended_seq = Some(rec.commit_seq);
                    }
                }
                Ok(resp)
            }
            (
                BadBackendFault::ArchivedBankAllowsWrites,
                A1Operation::IngestTrace { bank_id, .. },
            ) => {
                let was_archived = self
                    .inner
                    .banks
                    .get(bank_id)
                    .is_some_and(|b| b.state == BankState::Archived);
                if was_archived && let Some(b) = self.inner.banks.get_mut(bank_id) {
                    b.state = BankState::Active;
                }
                let resp = self.inner.apply(op)?;
                if was_archived && let Some(b) = self.inner.banks.get_mut(bank_id) {
                    b.state = BankState::Archived;
                }
                Ok(resp)
            }
            (
                BadBackendFault::CleanupIgnoresSessionDaysThreshold,
                A1Operation::CleanupRun {
                    bank_id,
                    idle_archive_after_days,
                    session_archive_after_days: Some(_),
                    run_archive_after_days,
                },
            ) => {
                // Bug: runs regular cleanup first, then archives ALL active non-human session
                // records in bank_id regardless of session_archive_after_days threshold.
                let mut resp = self.inner.apply(&A1Operation::CleanupRun {
                    bank_id: bank_id.clone(),
                    idle_archive_after_days: *idle_archive_after_days,
                    session_archive_after_days: None,
                    run_archive_after_days: *run_archive_after_days,
                })?;
                if resp.status_code == 200 {
                    let young_sessions: Vec<String> = self
                        .inner
                        .records
                        .values()
                        .filter(|r| {
                            r.bank_id == *bank_id
                                && r.state == RecordState::Active
                                && r.origin != RecordOrigin::Human
                                && is_session_scope(&r.scope_id)
                        })
                        .map(|r| r.record_id.clone())
                        .collect();
                    for rid in young_sessions {
                        let seq =
                            self.inner
                                .push_event(bank_id, Some(rid.clone()), EventKind::Cleanup);
                        let rec = self.inner.records.get_mut(&rid).expect("record exists");
                        rec.state = RecordState::Archived;
                        rec.ended_seq = Some(seq);
                        let bank = self.inner.banks.get_mut(bank_id).expect("bank exists");
                        bank.active_count -= 1;
                        bank.session_active_count -= 1;
                        resp.returned_ids.push(rid);
                    }
                }
                Ok(resp)
            }
            (
                BadBackendFault::CleanupSkipsSessionArchive,
                A1Operation::CleanupRun {
                    bank_id,
                    idle_archive_after_days,
                    session_archive_after_days: Some(_),
                    run_archive_after_days,
                },
            ) => self.inner.apply(&A1Operation::CleanupRun {
                bank_id: bank_id.clone(),
                idle_archive_after_days: *idle_archive_after_days,
                session_archive_after_days: None,
                run_archive_after_days: *run_archive_after_days,
            }),
            (BadBackendFault::RestartDropsRevokeWatermark, A1Operation::RestartProcess) => {
                let resp = self.inner.apply(op)?;
                self.inner.revoke_watermark_seq = 0;
                Ok(resp)
            }
            (
                BadBackendFault::RevokeLeavesPlaintextFields,
                A1Operation::SourceRevokeCleanupPage { .. },
            ) => {
                let resp = self.inner.apply(op)?;
                if resp.status_code == 200 {
                    for rid in &resp.returned_ids {
                        if let Some(rec) = self.inner.records.get_mut(rid)
                            && rec.state == RecordState::Redacted
                        {
                            rec.narrative_summary = "leaked-summary".to_string();
                            rec.own_details = "leaked-details".to_string();
                            rec.inherited_details_block = Some("previous: leaked".to_string());
                        }
                    }
                }
                Ok(resp)
            }
            (
                BadBackendFault::CleanupIgnoresIdleDaysThreshold,
                A1Operation::CleanupRun {
                    bank_id,
                    idle_archive_after_days: Some(_),
                    session_archive_after_days,
                    run_archive_after_days,
                },
            ) => {
                let mut resp = self.inner.apply(&A1Operation::CleanupRun {
                    bank_id: bank_id.clone(),
                    idle_archive_after_days: None,
                    session_archive_after_days: *session_archive_after_days,
                    run_archive_after_days: *run_archive_after_days,
                })?;
                if resp.status_code == 200 {
                    let young_idle: Vec<String> = self
                        .inner
                        .records
                        .values()
                        .filter(|r| {
                            r.bank_id == *bank_id
                                && r.state == RecordState::Active
                                && r.origin != RecordOrigin::Human
                                && !is_session_scope(&r.scope_id)
                        })
                        .map(|r| r.record_id.clone())
                        .collect();
                    for rid in young_idle {
                        let seq =
                            self.inner
                                .push_event(bank_id, Some(rid.clone()), EventKind::Cleanup);
                        let rec = self.inner.records.get_mut(&rid).expect("record exists");
                        rec.state = RecordState::Archived;
                        rec.ended_seq = Some(seq);
                        let bank = self.inner.banks.get_mut(bank_id).expect("bank exists");
                        bank.active_count -= 1;
                        resp.returned_ids.push(rid);
                    }
                }
                Ok(resp)
            }
            (
                BadBackendFault::CleanupSkipsIdleArchive,
                A1Operation::CleanupRun {
                    bank_id,
                    idle_archive_after_days: Some(_),
                    session_archive_after_days,
                    run_archive_after_days,
                },
            ) => self.inner.apply(&A1Operation::CleanupRun {
                bank_id: bank_id.clone(),
                idle_archive_after_days: None,
                session_archive_after_days: *session_archive_after_days,
                run_archive_after_days: *run_archive_after_days,
            }),
            _ => self.inner.apply(op),
        }
    }

    fn export_state(&self) -> Result<CanonicalStateSnapshot, BackendError> {
        self.inner.export_state()
    }

    fn clock_regressed_errors(&self) -> usize {
        self.inner.clock_regressed_count
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InvariantCode {
    Dst1,
    Dst3,
    Dst5,
    Dst6,
    RevocationClosure,
    SessionRetention,
    IdleRetention,
    WatermarkDurability,
}

impl InvariantCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dst1 => "DST-1",
            Self::Dst3 => "DST-3",
            Self::Dst5 => "DST-5",
            Self::Dst6 => "DST-6",
            Self::RevocationClosure => "REVOCATION-CLOSURE",
            Self::SessionRetention => "SESSION-RETENTION",
            Self::IdleRetention => "IDLE-RETENTION",
            Self::WatermarkDurability => "WATERMARK-DURABILITY",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvariantViolation {
    pub seed: u64,
    pub step: usize,
    pub code: InvariantCode,
    pub detail: String,
}

/// Violation artifact persisted to `tests/dst/seeds/<seed>.json` (plan2:A2-01).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViolationSeedRecord {
    pub seed: u64,
    pub steps: usize,
    pub invariant: String,
    pub step_index: usize,
    pub detail: String,
}

/// Persist a failing seed record to `<dir>/<seed>.json`.
pub fn write_violation_seed_file(
    dir: &Path,
    record: &ViolationSeedRecord,
) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!("{}.json", record.seed));
    let encoded = serde_json::to_string_pretty(record)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    std::fs::write(&path, format!("{encoded}\n"))?;
    Ok(path)
}

/// Load all recorded `<seed>.json` violation files in deterministic sorted path order.
pub fn load_violation_seed_files(
    dir: &Path,
) -> std::io::Result<Vec<(PathBuf, ViolationSeedRecord)>> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    paths.sort();
    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        let raw = std::fs::read_to_string(&path)?;
        let record: ViolationSeedRecord = serde_json::from_str(&raw)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
        out.push((path, record));
    }
    Ok(out)
}

/// Check DST-1, DST-3, DST-6, and revocation-closure invariants directly against an
/// exported `CanonicalStateSnapshot` (from any `DstBackend`).
#[must_use]
pub fn check_a1_invariants_on_snapshot(
    seed: u64,
    step: usize,
    capacity: &CapacityProfile,
    snapshot: &CanonicalStateSnapshot,
) -> Vec<InvariantViolation> {
    let mut violations = Vec::new();
    let mut push = |code: InvariantCode, detail: String| {
        violations.push(InvariantViolation {
            seed,
            step,
            code,
            detail,
        });
    };

    // DST-6: instance-wide bank, live run, and archived service run caps.
    if snapshot.banks.len() > capacity.banks {
        push(
            InvariantCode::Dst6,
            format!(
                "bank count {} exceeds cap {}",
                snapshot.banks.len(),
                capacity.banks
            ),
        );
    }
    if snapshot.live_run_count() > capacity.runs {
        push(
            InvariantCode::Dst6,
            format!(
                "live run count {} exceeds cap {}",
                snapshot.live_run_count(),
                capacity.runs
            ),
        );
    }
    if snapshot.archived_run_count() > capacity.archived_service_runs {
        push(
            InvariantCode::Dst6,
            format!(
                "archived service run count {} exceeds cap {}",
                snapshot.archived_run_count(),
                capacity.archived_service_runs
            ),
        );
    }

    // Revocation closure completeness: once a revoked run reports cleanup_complete,
    // no direct or parent-chained descendant record may remain un-redacted.
    for run in snapshot.runs.values() {
        if run.revoked && run.cleanup_complete {
            let mut tainted: BTreeSet<&str> = snapshot
                .records
                .values()
                .filter(|r| r.run_id.as_deref() == Some(run.run_id.as_str()))
                .map(|r| r.record_id.as_str())
                .collect();
            loop {
                let mut added = false;
                for rec in snapshot.records.values() {
                    if !tainted.contains(rec.record_id.as_str())
                        && rec
                            .parent_record_id
                            .as_deref()
                            .is_some_and(|p| tainted.contains(p))
                    {
                        tainted.insert(rec.record_id.as_str());
                        added = true;
                    }
                }
                if !added {
                    break;
                }
            }
            for rid in tainted {
                if snapshot.records[rid].state != RecordState::Redacted {
                    push(
                        InvariantCode::RevocationClosure,
                        format!(
                            "revoked run {} marked cleanup_complete while tainted descendant {} remains {:?}",
                            run.run_id, rid, snapshot.records[rid].state
                        ),
                    );
                }
            }
        }
    }

    // DST-1, DST-3, and DST-6 per bank.
    for bank in snapshot.banks.values() {
        let events = snapshot
            .diff_events
            .get(&bank.bank_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if events.len() as u64 != bank.current_seq {
            push(
                InvariantCode::Dst1,
                format!(
                    "bank {}: event count {} != current_seq {}",
                    bank.bank_id,
                    events.len(),
                    bank.current_seq
                ),
            );
        }
        let mut event_by_seq: BTreeMap<u64, &DiffEvent> = BTreeMap::new();
        let mut events_by_record: BTreeMap<&str, Vec<&DiffEvent>> = BTreeMap::new();
        let mut supersede_events_by_lineage: BTreeMap<&str, Vec<&DiffEvent>> = BTreeMap::new();
        for (idx, ev) in events.iter().enumerate() {
            let expected_seq = (idx as u64) + 1;
            if ev.commit_seq != expected_seq {
                push(
                    InvariantCode::Dst1,
                    format!(
                        "bank {}: event at index {idx} has commit_seq {} != {expected_seq}",
                        bank.bank_id, ev.commit_seq
                    ),
                );
            }
            if event_by_seq.insert(ev.commit_seq, ev).is_some() {
                push(
                    InvariantCode::Dst1,
                    format!(
                        "bank {}: duplicate commit_seq {}",
                        bank.bank_id, ev.commit_seq
                    ),
                );
            }
            if let Some(rid) = ev.record_id.as_deref() {
                events_by_record.entry(rid).or_default().push(ev);
                if ev.kind.is_lineage_supersede()
                    && let Some(target_rec) = snapshot.records.get(rid)
                    && target_rec.bank_id == bank.bank_id
                {
                    supersede_events_by_lineage
                        .entry(target_rec.lineage_id.as_str())
                        .or_default()
                        .push(ev);
                }
            }
            // DST-6: non-exempt events may never exceed the effective diff_events cap.
            if !ev.kind.is_diff_events_exempt() && ev.commit_seq > capacity.diff_events as u64 {
                push(
                    InvariantCode::Dst6,
                    format!(
                        "bank {}: non-exempt {:?} event at commit_seq {} exceeds diff_events cap {}",
                        bank.bank_id, ev.kind, ev.commit_seq, capacity.diff_events
                    ),
                );
            }
        }

        let mut actual_records = 0usize;
        let mut actual_active = 0usize;
        let mut actual_session_active = 0usize;
        let mut active_lineages: BTreeSet<&str> = BTreeSet::new();

        for rec in snapshot
            .records
            .values()
            .filter(|r| r.bank_id == bank.bank_id)
        {
            actual_records += 1;
            if rec.commit_seq == 0 || rec.commit_seq > bank.current_seq {
                push(
                    InvariantCode::Dst1,
                    format!(
                        "record {} commit_seq {} outside 1..={}",
                        rec.record_id, rec.commit_seq, bank.current_seq
                    ),
                );
            }
            match event_by_seq.get(&rec.commit_seq) {
                Some(ev)
                    if ev.record_id.as_deref() == Some(rec.record_id.as_str())
                        && ev.kind.is_creation() => {}
                _ => push(
                    InvariantCode::Dst1,
                    format!(
                        "record {} missing matching creation event at commit_seq {}",
                        rec.record_id, rec.commit_seq
                    ),
                ),
            }

            if rec.state == RecordState::Active {
                actual_active += 1;
                if is_session_scope(&rec.scope_id) {
                    actual_session_active += 1;
                }
                if rec.ended_seq.is_some() {
                    push(
                        InvariantCode::Dst1,
                        format!(
                            "active record {} has ended_seq {:?}",
                            rec.record_id, rec.ended_seq
                        ),
                    );
                }
                if !active_lineages.insert(rec.lineage_id.as_str()) {
                    push(
                        InvariantCode::Dst3,
                        format!(
                            "bank {} has multiple active records for lineage {}",
                            bank.bank_id, rec.lineage_id
                        ),
                    );
                }
            } else {
                // Revocation redaction completeness: redacted records must clear all
                // plaintext body fields (`narrative_summary`, `own_details`,
                // `inherited_details_block`).
                if rec.state == RecordState::Redacted
                    && (!rec.narrative_summary.is_empty()
                        || !rec.own_details.is_empty()
                        || rec.inherited_details_block.is_some())
                {
                    push(
                        InvariantCode::RevocationClosure,
                        format!(
                            "redacted record {} retains non-empty plaintext fields (summary_len={}, details_len={}, inherited={})",
                            rec.record_id,
                            rec.narrative_summary.len(),
                            rec.own_details.len(),
                            rec.inherited_details_block.is_some()
                        ),
                    );
                }

                // DST-1: ended_seq must equal the commit_seq of the FIRST deactivation
                // event for this record after its creation commit_seq -- either a direct
                // Archive/Cleanup/Revoke targeting this record_id, or a lineage-superseding
                // Update/Correct creating a newer version in the same (bank_id, lineage_id).
                let direct_ev = events_by_record
                    .get(rec.record_id.as_str())
                    .into_iter()
                    .flatten()
                    .copied()
                    .filter(|ev| {
                        ev.commit_seq > rec.commit_seq && ev.kind.is_direct_deactivation()
                    });
                let supersede_ev = supersede_events_by_lineage
                    .get(rec.lineage_id.as_str())
                    .into_iter()
                    .flatten()
                    .copied()
                    .filter(|ev| {
                        ev.commit_seq > rec.commit_seq
                            && ev.record_id.as_deref() != Some(rec.record_id.as_str())
                    });
                let first_deact_ev = direct_ev.chain(supersede_ev).min_by_key(|ev| ev.commit_seq);
                match (rec.ended_seq, first_deact_ev) {
                    (Some(end_seq), Some(ev)) if end_seq == ev.commit_seq => {
                        // DST-3: human-origin active records may only leave active via
                        // Archive, Revoke, or Correct -- never ingest_trace (Update)
                        // or memory.cleanup.run (Cleanup).
                        if rec.origin == RecordOrigin::Human
                            && !ev.kind.may_deactivate_human_record()
                        {
                            push(
                                InvariantCode::Dst3,
                                format!(
                                    "human record {} deactivated illegally by {:?} at seq {}",
                                    rec.record_id, ev.kind, end_seq
                                ),
                            );
                        }
                    }
                    (Some(end_seq), Some(ev)) => {
                        push(
                            InvariantCode::Dst1,
                            format!(
                                "record {} ended_seq {} != first deactivation event seq {} ({:?})",
                                rec.record_id, end_seq, ev.commit_seq, ev.kind
                            ),
                        );
                    }
                    (Some(end_seq), None) => {
                        push(
                            InvariantCode::Dst1,
                            format!(
                                "record {} ended_seq {} has no matching deactivation event > commit_seq {}",
                                rec.record_id, end_seq, rec.commit_seq
                            ),
                        );
                    }
                    (None, _) => {
                        push(
                            InvariantCode::Dst1,
                            format!("non-active record {} missing ended_seq", rec.record_id),
                        );
                    }
                }
            }

            let closure = snapshot.upstream_closure_size(&rec.record_id);
            if closure > capacity.upstream_closure_nodes_per_record
                || closure >= MAX_UPSTREAM_CLOSURE_NODES
            {
                push(
                    InvariantCode::Dst6,
                    format!(
                        "record {} upstream closure {closure} exceeds cap {}",
                        rec.record_id, capacity.upstream_closure_nodes_per_record
                    ),
                );
            }
        }

        // DST-6: bank counter parity + all per-bank capacity limits.
        if bank.record_count != actual_records
            || bank.active_count != actual_active
            || bank.session_active_count != actual_session_active
        {
            push(
                InvariantCode::Dst6,
                format!(
                    "bank {} counters ({}/{}/{}) != actual ({actual_records}/{actual_active}/{actual_session_active})",
                    bank.bank_id, bank.record_count, bank.active_count, bank.session_active_count
                ),
            );
        }
        if actual_records > capacity.records_total {
            push(
                InvariantCode::Dst6,
                format!(
                    "bank {} records_total {actual_records} > cap {}",
                    bank.bank_id, capacity.records_total
                ),
            );
        }
        let shared_active = actual_active.saturating_sub(actual_session_active);
        if shared_active > capacity.active_records_shared {
            push(
                InvariantCode::Dst6,
                format!(
                    "bank {} shared active {shared_active} > cap {}",
                    bank.bank_id, capacity.active_records_shared
                ),
            );
        }
        if actual_session_active > capacity.active_records_session {
            push(
                InvariantCode::Dst6,
                format!(
                    "bank {} session active {actual_session_active} > cap {}",
                    bank.bank_id, capacity.active_records_session
                ),
            );
        }
        let threads_len = snapshot
            .code_threads
            .get(&bank.bank_id)
            .map_or(0, BTreeSet::len);
        if threads_len > capacity.code_threads {
            push(
                InvariantCode::Dst6,
                format!(
                    "bank {} code_threads {threads_len} > cap {}",
                    bank.bank_id, capacity.code_threads
                ),
            );
        }
        let rounds_len = snapshot
            .code_rounds
            .get(&bank.bank_id)
            .copied()
            .unwrap_or(0);
        if rounds_len > capacity.code_rounds {
            push(
                InvariantCode::Dst6,
                format!(
                    "bank {} code_rounds {rounds_len} > cap {}",
                    bank.bank_id, capacity.code_rounds
                ),
            );
        }
        let bank_ingests = snapshot.bank_ingest_count(&bank.bank_id);
        if bank_ingests > capacity.ingests {
            push(
                InvariantCode::Dst6,
                format!(
                    "bank {} ingests {bank_ingests} > cap {}",
                    bank.bank_id, capacity.ingests
                ),
            );
        }
    }

    violations
}

/// Convenience wrapper checking invariants against a `SpecModel`'s exported snapshot.
#[must_use]
pub fn check_a1_invariants(model: &SpecModel) -> Vec<InvariantViolation> {
    check_a1_invariants_on_snapshot(model.seed, 0, &model.capacity, &model.snapshot())
}

/// Stateful per-seed monitor that verifies transition-level invariants directly on the
/// backend's exported snapshots and responses (DST-1 ended_seq immutability & archived-bank
/// write blocking, DST-3 human-record protection across ops, DST-5 replay body & status
/// parity, DST-6 non-mutating rejections, session retention, and restart watermark durability).
struct StepInvariantMonitor {
    seed: u64,
    capacity: CapacityProfile,
    /// First observed `ended_seq` per backend record_id (must never change once set).
    first_ended_seq: BTreeMap<String, u64>,
    /// First successful non-replayed `ingest_trace` response keyed by
    /// `(backend_bank_id, backend_epoch_id, ingest_id)`.
    first_ingest_responses: BTreeMap<(String, String, String), (String, OpResponse)>,
}

struct StepCheckInput<'a> {
    step_idx: usize,
    backend_op: &'a A1Operation,
    before: &'a CanonicalStateSnapshot,
    before_digest: &'a str,
    backend_resp: &'a OpResponse,
    after: &'a CanonicalStateSnapshot,
    after_digest: &'a str,
}

impl StepInvariantMonitor {
    fn new(seed: u64, capacity: CapacityProfile) -> Self {
        Self {
            seed,
            capacity,
            first_ended_seq: BTreeMap::new(),
            first_ingest_responses: BTreeMap::new(),
        }
    }

    fn check_step(&mut self, input: &StepCheckInput<'_>) -> Vec<InvariantViolation> {
        let StepCheckInput {
            step_idx,
            backend_op,
            before,
            before_digest,
            backend_resp,
            after,
            after_digest,
        } = *input;
        let mut violations =
            check_a1_invariants_on_snapshot(self.seed, step_idx, &self.capacity, after);
        let mut push = |code: InvariantCode, detail: String| {
            violations.push(InvariantViolation {
                seed: self.seed,
                step: step_idx,
                code,
                detail,
            });
        };

        // 1) Monotonic revocation watermark durability (including across RestartProcess).
        if after.revoke_watermark_seq < before.revoke_watermark_seq {
            push(
                InvariantCode::WatermarkDurability,
                format!(
                    "revoke_watermark_seq regressed from {} to {} on {:?}",
                    before.revoke_watermark_seq, after.revoke_watermark_seq, backend_op
                ),
            );
        }
        if matches!(backend_op, A1Operation::RestartProcess) && before_digest != after_digest {
            push(
                InvariantCode::WatermarkDurability,
                format!(
                    "RestartProcess mutated durable backend state ({before_digest} -> {after_digest})"
                ),
            );
        }

        // 2) DST-1: ended_seq immutability once set + exact first-deactivation event sequence.
        for rec in after.records.values() {
            if rec.state != RecordState::Active
                && let Some(end_seq) = rec.ended_seq
            {
                if let Some(&prev_end_seq) = self.first_ended_seq.get(&rec.record_id) {
                    if end_seq != prev_end_seq {
                        push(
                            InvariantCode::Dst1,
                            format!(
                                "record {} ended_seq mutated from {prev_end_seq} to {end_seq}",
                                rec.record_id
                            ),
                        );
                    }
                } else {
                    let prev_bank_seq = before.banks.get(&rec.bank_id).map_or(0, |b| b.current_seq);
                    let after_bank_seq = after.banks.get(&rec.bank_id).map_or(0, |b| b.current_seq);
                    if end_seq <= prev_bank_seq || end_seq > after_bank_seq {
                        push(
                            InvariantCode::Dst1,
                            format!(
                                "record {} first ended_seq {end_seq} outside step sequence range ({prev_bank_seq}..={after_bank_seq})",
                                rec.record_id
                            ),
                        );
                    }
                    self.first_ended_seq.insert(rec.record_id.clone(), end_seq);
                }
            }
        }

        // 3) DST-1 / archived-bank immutability: once archived, a bank may only append
        //    Cleanup or Revoke events and may never gain new records.
        for (bid, before_bank) in &before.banks {
            if before_bank.state == BankState::Archived
                && let Some(after_bank) = after.banks.get(bid)
            {
                if after_bank.record_count > before_bank.record_count {
                    push(
                        InvariantCode::Dst1,
                        format!(
                            "archived bank {bid} accepted writes: record_count {} -> {}",
                            before_bank.record_count, after_bank.record_count
                        ),
                    );
                }
                if let Some(after_events) = after.diff_events.get(bid) {
                    for ev in after_events
                        .iter()
                        .filter(|ev| ev.commit_seq > before_bank.current_seq)
                    {
                        if !ev.kind.is_allowed_on_archived_bank() {
                            push(
                                InvariantCode::Dst1,
                                format!(
                                    "archived bank {bid} appended disallowed {:?} event at seq {}",
                                    ev.kind, ev.commit_seq
                                ),
                            );
                        }
                    }
                }
            }
        }

        // 4) DST-3 transition check: Human records active before IngestTrace or CleanupRun
        //    must remain Active after that step.
        if matches!(
            backend_op,
            A1Operation::IngestTrace { .. } | A1Operation::CleanupRun { .. }
        ) {
            for rec in before.records.values() {
                if rec.origin == RecordOrigin::Human && rec.state == RecordState::Active {
                    let still_active = after
                        .records
                        .get(&rec.record_id)
                        .is_some_and(|r| r.state == RecordState::Active);
                    if !still_active {
                        push(
                            InvariantCode::Dst3,
                            format!(
                                "human record {} left Active during {:?}",
                                rec.record_id, backend_op
                            ),
                        );
                    }
                }
            }
        }

        // 5) DST-5 full replay contract on IngestTrace: status code + full body modulo
        //    `replayed` must match first execution, and replay / mismatch must not mutate state.
        if let A1Operation::IngestTrace {
            bank_id,
            bank_epoch_id,
            ingest_id,
            run_id,
            scope_id,
            candidates,
            has_code_patch,
            step_key,
        } = backend_op
        {
            let fp =
                ingest_payload_fingerprint(run_id, scope_id, candidates, *has_code_patch, step_key);
            let epoch_matches = before
                .banks
                .get(bank_id)
                .is_some_and(|b| b.bank_epoch_id == *bank_epoch_id);
            let key = (bank_id.clone(), bank_epoch_id.clone(), ingest_id.clone());

            if epoch_matches {
                if let Some((first_fp, first_resp)) = self.first_ingest_responses.get(&key) {
                    if *first_fp == fp {
                        if !backend_resp.replayed {
                            push(
                                InvariantCode::Dst5,
                                format!(
                                    "same-key same-payload ingest replay {ingest_id} did not set replayed=true: {backend_resp:?}"
                                ),
                            );
                        }
                        if !backend_resp.eq_modulo_replayed(first_resp) {
                            push(
                                InvariantCode::Dst5,
                                format!(
                                    "ingest replay {ingest_id} body/status diverged from first execution: first={first_resp:?}, replay={backend_resp:?}"
                                ),
                            );
                        }
                        if before_digest != after_digest {
                            push(
                                InvariantCode::Dst5,
                                format!(
                                    "ingest replay {ingest_id} mutated backend state ({before_digest} -> {after_digest})"
                                ),
                            );
                        }
                    } else {
                        if backend_resp.status_code != 409
                            || backend_resp.error_code.as_deref() != Some("ingest_payload_mismatch")
                            || backend_resp.replayed
                        {
                            push(
                                InvariantCode::Dst5,
                                format!(
                                    "same-key diff-payload ingest {ingest_id} must return 409 ingest_payload_mismatch, got {backend_resp:?}"
                                ),
                            );
                        }
                        if before_digest != after_digest {
                            push(
                                InvariantCode::Dst5,
                                format!(
                                    "ingest_payload_mismatch {ingest_id} mutated backend state"
                                ),
                            );
                        }
                    }
                } else if backend_resp.status_code == 200 && !backend_resp.replayed {
                    self.first_ingest_responses
                        .insert(key, (fp, backend_resp.clone()));
                }
            }
        }

        // 6) DST-5 & DST-6 state immutability on non-mutating errors and replayed responses.
        let must_be_unchanged = backend_resp.replayed
            || matches!(
                backend_resp.error_code.as_deref(),
                Some(
                    "epoch_mismatch"
                        | "ingest_payload_mismatch"
                        | "memory_capacity_exceeded"
                        | "bank_archived"
                        | "bank_exists"
                        | "extraction_disabled"
                        | "run_archived"
                        | "source_revoked"
                        | "invalid_input"
                        | "service_run_archive_capacity_exceeded"
                        | "conflict"
                        | "not_found"
                )
            );
        if must_be_unchanged && before_digest != after_digest {
            let code = if backend_resp.error_code.as_deref() == Some("memory_capacity_exceeded") {
                InvariantCode::Dst6
            } else {
                InvariantCode::Dst5
            };
            push(
                code,
                format!(
                    "backend state mutated on non-mutating response: {backend_resp:?} ({before_digest} -> {after_digest})"
                ),
            );
        }

        // 7) Cleanup retention enforcement on backend state for BOTH session records
        //    (`session_archive_after_days`) and non-session idle records
        //    (`idle_archive_after_days`, plan2:AM-07, plan2:D-84).
        if let A1Operation::CleanupRun {
            bank_id,
            idle_archive_after_days,
            session_archive_after_days,
            ..
        } = backend_op
            && backend_resp.status_code == 200
        {
            let now = before.now_ms;
            for rec in before.records.values() {
                if rec.bank_id != *bank_id
                    || rec.state != RecordState::Active
                    || rec.origin == RecordOrigin::Human
                {
                    continue;
                }
                let age_ms = now.saturating_sub(rec.created_at_ms);
                let after_state = after.records.get(&rec.record_id).map(|r| r.state);
                if is_session_scope(&rec.scope_id) {
                    let should_archive = session_archive_after_days
                        .is_some_and(|d| age_ms >= i64::from(d) * MS_PER_DAY);
                    if should_archive && after_state != Some(RecordState::Archived) {
                        push(
                            InvariantCode::SessionRetention,
                            format!(
                                "CleanupRun left aged session record {} (age_ms={age_ms}) in state {after_state:?} despite session_archive_after_days={session_archive_after_days:?}",
                                rec.record_id
                            ),
                        );
                    }
                    if !should_archive && after_state == Some(RecordState::Archived) {
                        push(
                            InvariantCode::SessionRetention,
                            format!(
                                "CleanupRun prematurely archived young session record {} (age_ms={age_ms}) with session_archive_after_days={session_archive_after_days:?}",
                                rec.record_id
                            ),
                        );
                    }
                } else {
                    let should_archive = idle_archive_after_days
                        .is_some_and(|d| age_ms >= i64::from(d) * MS_PER_DAY);
                    if should_archive && after_state != Some(RecordState::Archived) {
                        push(
                            InvariantCode::IdleRetention,
                            format!(
                                "CleanupRun left aged idle record {} (age_ms={age_ms}) in state {after_state:?} despite idle_archive_after_days={idle_archive_after_days:?}",
                                rec.record_id
                            ),
                        );
                    }
                    if !should_archive && after_state == Some(RecordState::Archived) {
                        push(
                            InvariantCode::IdleRetention,
                            format!(
                                "CleanupRun prematurely archived young idle record {} (age_ms={age_ms}) with idle_archive_after_days={idle_archive_after_days:?}",
                                rec.record_id
                            ),
                        );
                    }
                }
            }
        }

        violations
    }
}

/// Counts observed `a1` error codes, skip codes, and capacity limit hits across a seed range.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageCounter {
    pub error_counts: BTreeMap<String, usize>,
    pub skip_counts: BTreeMap<String, usize>,
    pub limit_name_counts: BTreeMap<String, usize>,
}

impl CoverageCounter {
    pub fn record(&mut self, resp: &OpResponse) {
        if let Some(err) = &resp.error_code {
            *self.error_counts.entry(err.clone()).or_insert(0) += 1;
        }
        if let Some(lim) = &resp.limit_name {
            *self.limit_name_counts.entry(lim.clone()).or_insert(0) += 1;
        }
        for skip in &resp.skip_codes {
            let prefix = skip.split(':').next().unwrap_or(skip.as_str());
            *self.skip_counts.entry(prefix.to_string()).or_insert(0) += 1;
        }
    }

    pub fn merge(&mut self, other: &Self) {
        for (k, v) in &other.error_counts {
            *self.error_counts.entry(k.clone()).or_insert(0) += *v;
        }
        for (k, v) in &other.skip_counts {
            *self.skip_counts.entry(k.clone()).or_insert(0) += *v;
        }
        for (k, v) in &other.limit_name_counts {
            *self.limit_name_counts.entry(k.clone()).or_insert(0) += *v;
        }
    }

    #[must_use]
    pub fn error_count(&self, code: &str) -> usize {
        self.error_counts.get(code).copied().unwrap_or(0)
    }

    #[must_use]
    pub fn skip_count(&self, code: &str) -> usize {
        self.skip_counts.get(code).copied().unwrap_or(0)
    }

    #[must_use]
    pub fn limit_name_count(&self, name: &str) -> usize {
        self.limit_name_counts.get(name).copied().unwrap_or(0)
    }

    #[must_use]
    pub fn uncovered_a1_codes(&self) -> Vec<String> {
        let mut missing = Vec::new();
        for &code in A1_EXPECTED_ERROR_CODES {
            if self.error_count(code) == 0 {
                missing.push(format!("error:{code}"));
            }
        }
        for &code in A1_EXPECTED_SKIP_CODES {
            if self.skip_count(code) == 0 {
                missing.push(format!("skip:{code}"));
            }
        }
        missing
    }

    #[must_use]
    pub fn uncovered_a1_trunk_codes(&self) -> Vec<String> {
        let mut missing = Vec::new();
        for &code in A1_TRUNK_EXPECTED_ERROR_CODES {
            if self.error_count(code) == 0 {
                missing.push(format!("error:{code}"));
            }
        }
        for &code in A1_TRUNK_EXPECTED_SKIP_CODES {
            if self.skip_count(code) == 0 {
                missing.push(format!("skip:{code}"));
            }
        }
        missing
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayMismatch {
    pub seed: u64,
    pub step: usize,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct SeedRunResult {
    pub seed: u64,
    pub violations: Vec<InvariantViolation>,
    pub replay_mismatches: Vec<ReplayMismatch>,
    pub backend_errors: Vec<String>,
    pub clock_regressed_errors: usize,
    pub coverage: CoverageCounter,
    pub step_trace: Vec<OpResponse>,
    pub final_state_digest: String,
    pub max_code_threads_observed: usize,
    pub invalid_run_archive_days_rejected: usize,
}

#[derive(Debug, Clone)]
pub struct RangeRunSummary {
    pub seeds_executed: usize,
    pub violations: Vec<InvariantViolation>,
    pub replay_mismatches: Vec<ReplayMismatch>,
    pub backend_errors: Vec<String>,
    pub clock_regressed_errors: usize,
    pub coverage: CoverageCounter,
    pub max_code_threads_observed: usize,
    pub invalid_run_archive_days_rejected: usize,
}

/// DST receipt matching `{gate, profile, seed_range, steps, violations, replay_mismatches, uncovered_codes, commit_sha}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DstReceipt {
    pub gate: String,
    pub profile: String,
    pub seed_range: [u64; 2],
    pub steps: usize,
    pub violations: Vec<InvariantViolation>,
    pub replay_mismatches: Vec<ReplayMismatch>,
    pub uncovered_codes: Vec<String>,
    pub commit_sha: String,
}

impl DstReceipt {
    #[must_use]
    pub fn from_summary(
        gate: &str,
        profile: DstProfile,
        seed_start: u64,
        seed_end_inclusive: u64,
        steps: usize,
        summary: &RangeRunSummary,
        commit_sha: &str,
    ) -> Self {
        let uncovered_codes = match profile {
            DstProfile::A1Trunk => summary.coverage.uncovered_a1_trunk_codes(),
            DstProfile::A1 | DstProfile::Full => summary.coverage.uncovered_a1_codes(),
        };
        Self {
            gate: gate.to_string(),
            profile: profile.as_str().to_string(),
            seed_range: [seed_start, seed_end_inclusive],
            steps,
            violations: summary.violations.clone(),
            replay_mismatches: summary.replay_mismatches.clone(),
            uncovered_codes,
            commit_sha: commit_sha.to_string(),
        }
    }
}

struct RecordedIngest {
    bank_id: String,
    bank_epoch_id: String,
    ingest_id: String,
    run_id: String,
    scope_id: String,
    candidates: Vec<IngestCandidate>,
    has_code_patch: bool,
    step_key: String,
}

/// Generate a deterministic sequence of `a1` operations covering normal paths,
/// edge cases, capacity boundaries (especially when `seed % 4 == 3`), epoch/payload
/// mismatches, disabled extraction, human-record protection, closure restarts,
/// `code_threads` saturation, `diff_events` saturation, cross-run revocation parent
/// chains, maintenance cleanup (including valid `30..=45` and invalid `< 30`
/// `run_archive_after_days`), clock jumps, and process restarts.
#[must_use]
pub fn generate_a1_workload(seed: u64, steps: usize) -> Vec<A1Operation> {
    let mut rng = SplitMix64::new(seed ^ 0xA1A1_5EED_CAFE_BABEu64);
    let mut ops = Vec::with_capacity(steps);

    let mut bank_ids: Vec<String> = Vec::new();
    let mut run_ids: Vec<String> = Vec::new();
    let mut prior_ingests: Vec<RecordedIngest> = Vec::new();
    let mut known_revoked_runs: Vec<String> = Vec::new();
    let mut next_run_seq = 1u64;
    let mut next_ingest_seq = 1u64;
    let mut next_bank_hint = 1u64;
    let mut next_rec_hint = 1u64;

    // Seed initial bank, enable extraction (schema default is false), and create
    // two runs so cross-run parent chains can form immediately.
    if steps >= 1 {
        ops.push(A1Operation::BankCreate {
            repo_id: "repo-0".to_string(),
            bank_label: "lbl-0".to_string(),
        });
        bank_ids.push(format!("bnk_{next_bank_hint:04}"));
        next_bank_hint += 1;
    }
    if steps >= 2 {
        ops.push(A1Operation::BankConfigure {
            bank_id: bank_ids[0].clone(),
            allow_host_scope_promotion: false,
            extraction_enabled: true,
        });
    }
    if steps >= 3 {
        let rid = format!("run_{next_run_seq:04}");
        next_run_seq += 1;
        run_ids.push(rid.clone());
        ops.push(A1Operation::CreateRun { run_id: rid });
    }
    if steps >= 4 {
        let rid = format!("run_{next_run_seq:04}");
        next_run_seq += 1;
        run_ids.push(rid.clone());
        ops.push(A1Operation::CreateRun { run_id: rid });
    }

    let reduced_seed = seed % 4 == 3;
    // Four deterministic stress profiles across reduced seeds (seed % 4 == 3):
    //  3: code_threads (10) + active_records_session (20) saturation
    //  7: upstream_closure_nodes_per_record (30) -> lineage_restarted
    // 11: diff_events (400) saturation + exempt maintenance ops at cap
    // 15: runs (60) saturation + 35-day jump + run archival + run_archived replay
    let reduced_stress_mode = seed % 16;

    while ops.len() < steps {
        if reduced_stress_mode == 3 && ops.len() < steps.min(17) {
            // 14 steps writing 1 candidate each in proj:main with distinct step_key:
            // creates 10 distinct code_threads and genuinely hits the code_threads=10 cap.
            let scope_id = "proj:main".to_string();
            let ingest_id = format!("ing_{next_ingest_seq:05}");
            let step_key = format!("ct_{next_ingest_seq}");
            let cand = IngestCandidate {
                lineage_id: format!("{scope_id}:lin-ct-{next_ingest_seq}"),
                narrative_summary: format!("ct-sum-{next_ingest_seq}"),
                own_details: format!("ct-det-{next_ingest_seq}"),
            };
            next_ingest_seq += 1;
            next_rec_hint += 1;
            ops.push(A1Operation::IngestTrace {
                bank_id: bank_ids[0].clone(),
                bank_epoch_id: INITIAL_MODEL_EPOCH_ID.to_string(),
                ingest_id,
                run_id: run_ids[0].clone(),
                scope_id,
                candidates: vec![cand],
                has_code_patch: true,
                step_key,
            });
            continue;
        }
        if reduced_stress_mode == 3 && ops.len() < steps.min(27) {
            // 10 steps writing 3 fresh session candidates each: hits active_records_session=20
            // (both partial active_capacity_skipped and whole-request memory_capacity_exceeded).
            let scope_id = "sess:burst".to_string();
            let mut cands = Vec::with_capacity(3);
            for j in 0..3 {
                cands.push(IngestCandidate {
                    lineage_id: format!("{scope_id}:lin-cap-{next_ingest_seq}-{j}"),
                    narrative_summary: format!("cap-sum-{next_ingest_seq}-{j}"),
                    own_details: format!("cap-det-{next_ingest_seq}-{j}"),
                });
                next_rec_hint += 1;
            }
            let ingest_id = format!("ing_{next_ingest_seq:05}");
            let step_key = format!("cap_{next_ingest_seq}");
            next_ingest_seq += 1;
            ops.push(A1Operation::IngestTrace {
                bank_id: bank_ids[0].clone(),
                bank_epoch_id: INITIAL_MODEL_EPOCH_ID.to_string(),
                ingest_id,
                run_id: run_ids[0].clone(),
                scope_id,
                candidates: cands,
                has_code_patch: false,
                step_key,
            });
            continue;
        }
        if reduced_stress_mode == 7 && ops.len() < steps.min(42) {
            let scope_id = "proj:main".to_string();
            let ingest_id = format!("ing_{next_ingest_seq:05}");
            let step_key = format!("hot_{next_ingest_seq}");
            let cand = IngestCandidate {
                lineage_id: format!("{scope_id}:lin-hot-0"),
                narrative_summary: format!("hot-sum-{next_ingest_seq}"),
                own_details: format!("hot-det-{next_ingest_seq}"),
            };
            // Alternate runs so parent chains span multiple runs.
            let run_idx = (ops.len() % run_ids.len()).min(run_ids.len() - 1);
            next_ingest_seq += 1;
            next_rec_hint += 1;
            ops.push(A1Operation::IngestTrace {
                bank_id: bank_ids[0].clone(),
                bank_epoch_id: INITIAL_MODEL_EPOCH_ID.to_string(),
                ingest_id,
                run_id: run_ids[run_idx].clone(),
                scope_id,
                candidates: vec![cand],
                has_code_patch: false,
                step_key,
            });
            continue;
        }
        if reduced_stress_mode == 11 && ops.len() < steps.min(60) {
            // Update 8 shared lineages per step (8 single-seq update events/step) to
            // saturate reduced diff_events=400 around step 54 and trigger diff_events refusal.
            let scope_id = "proj:main".to_string();
            let mut cands = Vec::with_capacity(8);
            for j in 0..8 {
                cands.push(IngestCandidate {
                    lineage_id: format!("{scope_id}:lin-de-{j}"),
                    narrative_summary: format!("de-sum-{next_ingest_seq}-{j}"),
                    own_details: format!("de-det-{next_ingest_seq}-{j}"),
                });
                next_rec_hint += 1;
            }
            let ingest_id = format!("ing_{next_ingest_seq:05}");
            let step_key = format!("de_{next_ingest_seq}");
            next_ingest_seq += 1;
            ops.push(A1Operation::IngestTrace {
                bank_id: bank_ids[0].clone(),
                bank_epoch_id: INITIAL_MODEL_EPOCH_ID.to_string(),
                ingest_id,
                run_id: run_ids[0].clone(),
                scope_id,
                candidates: cands,
                has_code_patch: false,
                step_key,
            });
            continue;
        }
        if reduced_stress_mode == 15 && ops.len() < steps.min(67) {
            // Saturate reduced runs=60, then advance 35 days and archive runs.
            let step = ops.len();
            if step < 65 {
                let rid = format!("run_{next_run_seq:04}");
                next_run_seq += 1;
                run_ids.push(rid.clone());
                ops.push(A1Operation::CreateRun { run_id: rid });
            } else if step == 65 {
                ops.push(A1Operation::AdvanceClock {
                    delta_ms: 35 * MS_PER_DAY,
                });
            } else {
                ops.push(A1Operation::CleanupRun {
                    bank_id: bank_ids[0].clone(),
                    idle_archive_after_days: None,
                    session_archive_after_days: Some(1),
                    run_archive_after_days: Some(30),
                });
            }
            continue;
        }

        let roll = rng.range_u64(0, 99);
        let op = match roll {
            // Create new run (or collide / replay redacted idempotency row).
            0..=10 => {
                let rid = if !run_ids.is_empty() && rng.chance(1, 5) {
                    run_ids[rng.range_usize(0, run_ids.len() - 1)].clone()
                } else {
                    let id = format!("run_{next_run_seq:04}");
                    next_run_seq += 1;
                    run_ids.push(id.clone());
                    id
                };
                A1Operation::CreateRun { run_id: rid }
            }
            // Bank create (small pool of banks, triggering 409 bank_exists on repeats).
            11..=14 => {
                let label_idx = if bank_ids.len() < 3 {
                    bank_ids.len()
                } else {
                    rng.range_usize(0, 2)
                };
                let bank_label = format!("lbl-{label_idx}");
                if label_idx >= bank_ids.len() {
                    bank_ids.push(format!("bnk_{next_bank_hint:04}"));
                    next_bank_hint += 1;
                }
                A1Operation::BankCreate {
                    repo_id: "repo-0".to_string(),
                    bank_label,
                }
            }
            // Bank configure (toggle extraction_enabled and occasionally hit 404 not_found).
            15..=18 => {
                let bid = if rng.chance(1, 5) {
                    "bnk_9999".to_string()
                } else {
                    bank_ids[rng.range_usize(0, bank_ids.len() - 1)].clone()
                };
                A1Operation::BankConfigure {
                    bank_id: bid,
                    allow_host_scope_promotion: rng.chance(1, 2),
                    extraction_enabled: rng.chance(3, 5),
                }
            }
            // Bank archive (prefer secondary banks; repeated archives test idempotent success).
            19..=20 => {
                let bid = if bank_ids.len() > 1 && rng.chance(9, 10) {
                    bank_ids[rng.range_usize(1, bank_ids.len() - 1)].clone()
                } else {
                    bank_ids[0].clone()
                };
                A1Operation::BankArchive { bank_id: bid }
            }
            // Seed a human record so ingest hits `human_record_protected` and DST-3 checks human origin.
            21..=23 => {
                let bid = bank_ids[rng.range_usize(0, bank_ids.len() - 1)].clone();
                let scope_id = "proj:main".to_string();
                let lin = format!("{scope_id}:lin-h-{}", rng.range_u64(0, 3));
                next_rec_hint += 1;
                A1Operation::SeedHumanRecord {
                    bank_id: bid,
                    scope_id,
                    lineage_id: lin,
                    summary: format!("human note {next_rec_hint}"),
                    details: "human-authored detail".to_string(),
                }
            }
            // IngestTrace: normal, cross-run lineage updates, session vs shared scopes,
            // code patches, epoch mismatch, and same-key/diff-payload replays.
            24..=66 => {
                if !prior_ingests.is_empty() && rng.chance(1, 5) {
                    let prev = &prior_ingests[rng.range_usize(0, prior_ingests.len() - 1)];
                    if rng.chance(2, 3) {
                        A1Operation::IngestTrace {
                            bank_id: prev.bank_id.clone(),
                            bank_epoch_id: prev.bank_epoch_id.clone(),
                            ingest_id: prev.ingest_id.clone(),
                            run_id: prev.run_id.clone(),
                            scope_id: prev.scope_id.clone(),
                            candidates: prev.candidates.clone(),
                            has_code_patch: prev.has_code_patch,
                            step_key: prev.step_key.clone(),
                        }
                    } else {
                        let mut mutated = prev.candidates.clone();
                        if let Some(first) = mutated.first_mut() {
                            first.own_details.push_str(":mut");
                        }
                        A1Operation::IngestTrace {
                            bank_id: prev.bank_id.clone(),
                            bank_epoch_id: prev.bank_epoch_id.clone(),
                            ingest_id: prev.ingest_id.clone(),
                            run_id: prev.run_id.clone(),
                            scope_id: prev.scope_id.clone(),
                            candidates: mutated,
                            has_code_patch: prev.has_code_patch,
                            step_key: prev.step_key.clone(),
                        }
                    }
                } else {
                    let bid = bank_ids[rng.range_usize(0, bank_ids.len() - 1)].clone();
                    let rid = run_ids[rng.range_usize(0, run_ids.len() - 1)].clone();
                    let expected_epoch = model_epoch_for_bank_id(&bid);
                    let epoch = if rng.chance(1, 14) {
                        WRONG_MODEL_EPOCH_ID.to_string()
                    } else {
                        expected_epoch.clone()
                    };
                    let session = rng.chance(2, 5);
                    let scope_id = if session {
                        format!("sess:s{}", rng.range_u64(0, 2))
                    } else {
                        "proj:main".to_string()
                    };
                    let cand_count = rng.range_usize(1, 3);
                    let mut cands = Vec::with_capacity(cand_count);
                    let mut used_lin: BTreeSet<String> = BTreeSet::new();
                    for j in 0..cand_count {
                        let mut lin = if !session && rng.chance(1, 5) {
                            format!("{scope_id}:lin-h-{}", rng.range_u64(0, 3))
                        } else if !session && rng.chance(1, 3) {
                            // Small shared lineage pool so different runs chain via parent_record_id.
                            format!("{scope_id}:lin-shared-{}", rng.range_u64(0, 2))
                        } else if reduced_seed && rng.chance(1, 2) {
                            if rng.chance(1, 2) {
                                format!("{scope_id}:lin-hot-0")
                            } else {
                                format!("{scope_id}:lin-new-{next_ingest_seq}-{j}")
                            }
                        } else {
                            format!("{scope_id}:lin-{}", rng.range_u64(0, 12))
                        };
                        if !used_lin.insert(lin.clone()) {
                            lin = format!("{scope_id}:lin-uniq-{next_ingest_seq}-{j}");
                            used_lin.insert(lin.clone());
                        }
                        cands.push(IngestCandidate {
                            lineage_id: lin,
                            narrative_summary: format!("sum-{next_ingest_seq}-{j}"),
                            own_details: format!("det-{next_ingest_seq}-{j}"),
                        });
                        next_rec_hint += 1;
                    }
                    let ingest_id = format!("ing_{next_ingest_seq:05}");
                    let step_key = format!("step_{}", rng.range_u64(0, 16));
                    let has_code_patch = rng.chance(1, 2);
                    next_ingest_seq += 1;
                    if epoch == expected_epoch && prior_ingests.len() < 32 {
                        prior_ingests.push(RecordedIngest {
                            bank_id: bid.clone(),
                            bank_epoch_id: epoch.clone(),
                            ingest_id: ingest_id.clone(),
                            run_id: rid.clone(),
                            scope_id: scope_id.clone(),
                            candidates: cands.clone(),
                            has_code_patch,
                            step_key: step_key.clone(),
                        });
                    }
                    A1Operation::IngestTrace {
                        bank_id: bid,
                        bank_epoch_id: epoch,
                        ingest_id,
                        run_id: rid,
                        scope_id,
                        candidates: cands,
                        has_code_patch,
                        step_key,
                    }
                }
            }
            // Source revoke step 1 (mark tombstone + watermark + unfinished cleanup job).
            67..=71 => {
                let rid = run_ids[rng.range_usize(0, run_ids.len() - 1)].clone();
                if !known_revoked_runs.contains(&rid) {
                    known_revoked_runs.push(rid.clone());
                }
                A1Operation::SourceRevokeMark { run_id: rid }
            }
            // Source revoke step 2 (paginated cleanup interleaved with other ops).
            72..=77 => {
                let rid = if !known_revoked_runs.is_empty() && rng.chance(4, 5) {
                    known_revoked_runs[rng.range_usize(0, known_revoked_runs.len() - 1)].clone()
                } else {
                    run_ids[rng.range_usize(0, run_ids.len() - 1)].clone()
                };
                let page_size = if rng.chance(1, 2) { 1 } else { 4 };
                A1Operation::SourceRevokeCleanupPage {
                    run_id: rid,
                    page_size,
                }
            }
            // Archive a record explicitly.
            78..=82 => {
                let bid = bank_ids[rng.range_usize(0, bank_ids.len() - 1)].clone();
                let rid = format!("mem_{:06}", rng.range_u64(1, next_rec_hint.max(1)));
                A1Operation::RecordsArchive {
                    bank_id: bid,
                    record_id: rid,
                }
            }
            // Maintenance cleanup: valid run_archive_after_days in 30..=45, plus a small
            // fraction in 1..=29 asserted rejected with 400 invalid_input (plan2:D-84).
            83..=88 => {
                let bid = bank_ids[rng.range_usize(0, bank_ids.len() - 1)].clone();
                let run_archive_after_days = if rng.chance(1, 2) {
                    if rng.chance(1, 8) {
                        Some(rng.range_u64(1, 29) as u32)
                    } else {
                        Some(rng.range_u64(30, 45) as u32)
                    }
                } else {
                    None
                };
                A1Operation::CleanupRun {
                    bank_id: bid,
                    idle_archive_after_days: rng.chance(1, 2).then(|| rng.range_u64(1, 14) as u32),
                    session_archive_after_days: rng
                        .chance(1, 2)
                        .then(|| rng.range_u64(1, 7) as u32),
                    run_archive_after_days,
                }
            }
            // Advance clock: 0..=600_000 ms, or 1/50 probability of 1..=45 days (plan2:A2-01).
            89..=95 => {
                let delta_ms = if rng.chance(1, 50) {
                    (rng.range_u64(1, 45) as i64) * MS_PER_DAY
                } else {
                    rng.range_u64(0, 600_000) as i64
                };
                A1Operation::AdvanceClock { delta_ms }
            }
            // Simulated process restart (durable state round-trip).
            _ => A1Operation::RestartProcess,
        };
        ops.push(op);
    }

    ops
}

/// Generate a deterministic sequence restricted strictly to the nine operations
/// wired against real SQLite storage on trunk (`DstProfile::A1Trunk`):
/// `BankCreate`, `BankConfigure`, `BankArchive`, `CreateRun`, `SeedHumanRecord`,
/// `IngestTrace`, `SourceRevokeMark`, `AdvanceClock`, and `RestartProcess`.
#[must_use]
pub fn generate_trunk_sqlite_workload(seed: u64, steps: usize) -> Vec<A1Operation> {
    let mut rng = SplitMix64::new(seed ^ 0xA17B_5EED_CAFE_BABEu64);
    let mut ops = Vec::with_capacity(steps);

    let mut bank_ids: Vec<String> = Vec::new();
    let mut run_ids: Vec<String> = Vec::new();
    let mut prior_ingests: Vec<RecordedIngest> = Vec::new();
    let mut next_run_seq = 1u64;
    let mut next_ingest_seq = 1u64;
    let mut next_bank_hint = 1u64;
    let mut next_rec_hint = 1u64;

    if steps >= 1 {
        ops.push(A1Operation::BankCreate {
            repo_id: "repo-0".to_string(),
            bank_label: "lbl-0".to_string(),
        });
        bank_ids.push(format!("bnk_{next_bank_hint:04}"));
        next_bank_hint += 1;
    }
    if steps >= 2 {
        ops.push(A1Operation::BankConfigure {
            bank_id: bank_ids[0].clone(),
            allow_host_scope_promotion: false,
            extraction_enabled: true,
        });
    }
    if steps >= 3 {
        let rid = format!("run_{next_run_seq:04}");
        next_run_seq += 1;
        run_ids.push(rid.clone());
        ops.push(A1Operation::CreateRun { run_id: rid });
    }
    if steps >= 4 {
        let rid = format!("run_{next_run_seq:04}");
        next_run_seq += 1;
        run_ids.push(rid.clone());
        ops.push(A1Operation::CreateRun { run_id: rid });
    }

    let reduced_seed = seed % 4 == 3;
    // Four deterministic stress profiles across reduced seeds (seed % 4 == 3):
    //  3: code_threads (10) + active_records_session (20) + active_records_shared (40)
    //  7: record_upstream_nodes (30) -> real SQL recursive CTE lineage_restarted
    // 11: diff_events (400) saturation -> real advance_bank memory_capacity_exceeded
    // 15: runs (60) saturation -> real HostService admit_new_run cap + clock + restart
    let reduced_stress_mode = seed % 16;

    while ops.len() < steps {
        if reduced_stress_mode == 3 && ops.len() < steps.min(18) {
            let scope_id = "proj:main".to_string();
            let ingest_id = format!("ing_{next_ingest_seq:05}");
            let step_key = format!("ct_{next_ingest_seq}");
            let cand = IngestCandidate {
                lineage_id: format!("{scope_id}:lin-ct-{next_ingest_seq}"),
                narrative_summary: format!("ct-sum-{next_ingest_seq}"),
                own_details: format!("ct-det-{next_ingest_seq}"),
            };
            next_ingest_seq += 1;
            next_rec_hint += 1;
            ops.push(A1Operation::IngestTrace {
                bank_id: bank_ids[0].clone(),
                bank_epoch_id: INITIAL_MODEL_EPOCH_ID.to_string(),
                ingest_id,
                run_id: run_ids[0].clone(),
                scope_id,
                candidates: vec![cand],
                has_code_patch: true,
                step_key,
            });
            continue;
        }
        if reduced_stress_mode == 3 && ops.len() < steps.min(28) {
            let scope_id = "sess:burst".to_string();
            let mut cands = Vec::with_capacity(3);
            for j in 0..3 {
                cands.push(IngestCandidate {
                    lineage_id: format!("{scope_id}:lin-cap-{next_ingest_seq}-{j}"),
                    narrative_summary: format!("cap-sum-{next_ingest_seq}-{j}"),
                    own_details: format!("cap-det-{next_ingest_seq}-{j}"),
                });
                next_rec_hint += 1;
            }
            let ingest_id = format!("ing_{next_ingest_seq:05}");
            let step_key = format!("cap_{next_ingest_seq}");
            next_ingest_seq += 1;
            ops.push(A1Operation::IngestTrace {
                bank_id: bank_ids[0].clone(),
                bank_epoch_id: INITIAL_MODEL_EPOCH_ID.to_string(),
                ingest_id,
                run_id: run_ids[0].clone(),
                scope_id,
                candidates: cands,
                has_code_patch: false,
                step_key,
            });
            continue;
        }
        if reduced_stress_mode == 3 && ops.len() < steps.min(39) {
            // Also saturate active_records_shared=40 (14 existing + 11 * 3 = 47 > 40).
            let scope_id = "proj:main".to_string();
            let mut cands = Vec::with_capacity(3);
            for j in 0..3 {
                cands.push(IngestCandidate {
                    lineage_id: format!("{scope_id}:lin-shcap-{next_ingest_seq}-{j}"),
                    narrative_summary: format!("shcap-sum-{next_ingest_seq}-{j}"),
                    own_details: format!("shcap-det-{next_ingest_seq}-{j}"),
                });
                next_rec_hint += 1;
            }
            let ingest_id = format!("ing_{next_ingest_seq:05}");
            let step_key = format!("shcap_{next_ingest_seq}");
            next_ingest_seq += 1;
            ops.push(A1Operation::IngestTrace {
                bank_id: bank_ids[0].clone(),
                bank_epoch_id: INITIAL_MODEL_EPOCH_ID.to_string(),
                ingest_id,
                run_id: run_ids[0].clone(),
                scope_id,
                candidates: cands,
                has_code_patch: false,
                step_key,
            });
            continue;
        }
        if reduced_stress_mode == 7 && ops.len() < steps.min(40) {
            let scope_id = "proj:main".to_string();
            let ingest_id = format!("ing_{next_ingest_seq:05}");
            let step_key = format!("hot_{next_ingest_seq}");
            let cand = IngestCandidate {
                lineage_id: format!("{scope_id}:lin-hot-0"),
                narrative_summary: format!("hot-sum-{next_ingest_seq}"),
                own_details: format!("hot-det-{next_ingest_seq}"),
            };
            let run_idx = (ops.len() % run_ids.len()).min(run_ids.len() - 1);
            next_ingest_seq += 1;
            next_rec_hint += 1;
            ops.push(A1Operation::IngestTrace {
                bank_id: bank_ids[0].clone(),
                bank_epoch_id: INITIAL_MODEL_EPOCH_ID.to_string(),
                ingest_id,
                run_id: run_ids[run_idx].clone(),
                scope_id,
                candidates: vec![cand],
                has_code_patch: false,
                step_key,
            });
            continue;
        }
        if reduced_stress_mode == 11 && ops.len() < steps.min(60) {
            let scope_id = "proj:main".to_string();
            let mut cands = Vec::with_capacity(8);
            for j in 0..8 {
                cands.push(IngestCandidate {
                    lineage_id: format!("{scope_id}:lin-de-{j}"),
                    narrative_summary: format!("de-sum-{next_ingest_seq}-{j}"),
                    own_details: format!("de-det-{next_ingest_seq}-{j}"),
                });
                next_rec_hint += 1;
            }
            let ingest_id = format!("ing_{next_ingest_seq:05}");
            let step_key = format!("de_{next_ingest_seq}");
            next_ingest_seq += 1;
            ops.push(A1Operation::IngestTrace {
                bank_id: bank_ids[0].clone(),
                bank_epoch_id: INITIAL_MODEL_EPOCH_ID.to_string(),
                ingest_id,
                run_id: run_ids[0].clone(),
                scope_id,
                candidates: cands,
                has_code_patch: false,
                step_key,
            });
            continue;
        }
        if reduced_stress_mode == 15 && ops.len() < steps.min(67) {
            let step = ops.len();
            if step < 65 {
                let rid = format!("run_{next_run_seq:04}");
                next_run_seq += 1;
                run_ids.push(rid.clone());
                ops.push(A1Operation::CreateRun { run_id: rid });
            } else if step == 65 {
                ops.push(A1Operation::AdvanceClock {
                    delta_ms: 35 * MS_PER_DAY,
                });
            } else {
                ops.push(A1Operation::RestartProcess);
            }
            continue;
        }

        let roll = rng.range_u64(0, 99);
        let op = match roll {
            0..=11 => {
                let rid = if !run_ids.is_empty() && rng.chance(1, 4) {
                    run_ids[rng.range_usize(0, run_ids.len() - 1)].clone()
                } else {
                    let id = format!("run_{next_run_seq:04}");
                    next_run_seq += 1;
                    run_ids.push(id.clone());
                    id
                };
                A1Operation::CreateRun { run_id: rid }
            }
            12..=16 => {
                let label_idx = if bank_ids.len() < 3 {
                    bank_ids.len()
                } else {
                    rng.range_usize(0, 2)
                };
                let bank_label = format!("lbl-{label_idx}");
                if label_idx >= bank_ids.len() {
                    bank_ids.push(format!("bnk_{next_bank_hint:04}"));
                    next_bank_hint += 1;
                }
                A1Operation::BankCreate {
                    repo_id: "repo-0".to_string(),
                    bank_label,
                }
            }
            17..=22 => {
                let bid = if rng.chance(1, 5) {
                    "bnk_9999".to_string()
                } else {
                    bank_ids[rng.range_usize(0, bank_ids.len() - 1)].clone()
                };
                A1Operation::BankConfigure {
                    bank_id: bid,
                    allow_host_scope_promotion: rng.chance(1, 2),
                    extraction_enabled: rng.chance(3, 5),
                }
            }
            23..=25 => {
                let bid = if bank_ids.len() > 1 && rng.chance(9, 10) {
                    bank_ids[rng.range_usize(1, bank_ids.len() - 1)].clone()
                } else {
                    bank_ids[0].clone()
                };
                A1Operation::BankArchive { bank_id: bid }
            }
            26..=30 => {
                let bid = bank_ids[rng.range_usize(0, bank_ids.len() - 1)].clone();
                let scope_id = "proj:main".to_string();
                let lin = format!("{scope_id}:lin-h-{}", rng.range_u64(0, 3));
                next_rec_hint += 1;
                A1Operation::SeedHumanRecord {
                    bank_id: bid,
                    scope_id,
                    lineage_id: lin,
                    summary: format!("human note {next_rec_hint}"),
                    details: "human-authored detail".to_string(),
                }
            }
            31..=79 => {
                if !prior_ingests.is_empty() && rng.chance(1, 5) {
                    let prev = &prior_ingests[rng.range_usize(0, prior_ingests.len() - 1)];
                    if rng.chance(2, 3) {
                        A1Operation::IngestTrace {
                            bank_id: prev.bank_id.clone(),
                            bank_epoch_id: prev.bank_epoch_id.clone(),
                            ingest_id: prev.ingest_id.clone(),
                            run_id: prev.run_id.clone(),
                            scope_id: prev.scope_id.clone(),
                            candidates: prev.candidates.clone(),
                            has_code_patch: prev.has_code_patch,
                            step_key: prev.step_key.clone(),
                        }
                    } else {
                        let mut mutated = prev.candidates.clone();
                        if let Some(first) = mutated.first_mut() {
                            first.own_details.push_str(":mut");
                        }
                        A1Operation::IngestTrace {
                            bank_id: prev.bank_id.clone(),
                            bank_epoch_id: prev.bank_epoch_id.clone(),
                            ingest_id: prev.ingest_id.clone(),
                            run_id: prev.run_id.clone(),
                            scope_id: prev.scope_id.clone(),
                            candidates: mutated,
                            has_code_patch: prev.has_code_patch,
                            step_key: prev.step_key.clone(),
                        }
                    }
                } else {
                    let bid = bank_ids[rng.range_usize(0, bank_ids.len() - 1)].clone();
                    let rid = run_ids[rng.range_usize(0, run_ids.len() - 1)].clone();
                    let expected_epoch = model_epoch_for_bank_id(&bid);
                    let epoch = if rng.chance(1, 12) {
                        WRONG_MODEL_EPOCH_ID.to_string()
                    } else {
                        expected_epoch.clone()
                    };
                    let session = rng.chance(2, 5);
                    let scope_id = if session {
                        format!("sess:s{}", rng.range_u64(0, 2))
                    } else {
                        "proj:main".to_string()
                    };
                    let cand_count = rng.range_usize(1, 3);
                    let mut cands = Vec::with_capacity(cand_count);
                    let mut used_lin: BTreeSet<String> = BTreeSet::new();
                    for j in 0..cand_count {
                        let mut lin = if !session && rng.chance(1, 5) {
                            format!("{scope_id}:lin-h-{}", rng.range_u64(0, 3))
                        } else if !session && rng.chance(1, 3) {
                            format!("{scope_id}:lin-shared-{}", rng.range_u64(0, 2))
                        } else if reduced_seed && rng.chance(1, 2) {
                            if rng.chance(1, 2) {
                                format!("{scope_id}:lin-hot-0")
                            } else {
                                format!("{scope_id}:lin-new-{next_ingest_seq}-{j}")
                            }
                        } else {
                            format!("{scope_id}:lin-{}", rng.range_u64(0, 12))
                        };
                        if !used_lin.insert(lin.clone()) {
                            lin = format!("{scope_id}:lin-uniq-{next_ingest_seq}-{j}");
                            used_lin.insert(lin.clone());
                        }
                        cands.push(IngestCandidate {
                            lineage_id: lin,
                            narrative_summary: format!("sum-{next_ingest_seq}-{j}"),
                            own_details: format!("det-{next_ingest_seq}-{j}"),
                        });
                        next_rec_hint += 1;
                    }
                    let ingest_id = format!("ing_{next_ingest_seq:05}");
                    let step_key = format!("step_{}", rng.range_u64(0, 16));
                    let has_code_patch = rng.chance(1, 2);
                    next_ingest_seq += 1;
                    if epoch == expected_epoch && prior_ingests.len() < 32 {
                        prior_ingests.push(RecordedIngest {
                            bank_id: bid.clone(),
                            bank_epoch_id: epoch.clone(),
                            ingest_id: ingest_id.clone(),
                            run_id: rid.clone(),
                            scope_id: scope_id.clone(),
                            candidates: cands.clone(),
                            has_code_patch,
                            step_key: step_key.clone(),
                        });
                    }
                    A1Operation::IngestTrace {
                        bank_id: bid,
                        bank_epoch_id: epoch,
                        ingest_id,
                        run_id: rid,
                        scope_id,
                        candidates: cands,
                        has_code_patch,
                        step_key,
                    }
                }
            }
            80..=85 => {
                // Keep run_0001 unrevoked most of the time so ingest continues smoothly;
                // revoking secondary runs exercises source_revoked + lineage_restarted.
                let rid = if run_ids.len() > 1 && rng.chance(4, 5) {
                    run_ids[rng.range_usize(1, run_ids.len() - 1)].clone()
                } else {
                    run_ids[0].clone()
                };
                A1Operation::SourceRevokeMark { run_id: rid }
            }
            86..=93 => {
                let delta_ms = if rng.chance(1, 50) {
                    (rng.range_u64(1, 45) as i64) * MS_PER_DAY
                } else {
                    rng.range_u64(0, 600_000) as i64
                };
                A1Operation::AdvanceClock { delta_ms }
            }
            _ => A1Operation::RestartProcess,
        };
        ops.push(op);
    }

    ops
}

fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

/// Generic lockstep DST driver over any `B: DstBackend` with an explicit initial
/// simulated clock timestamp (plan2:A2-01, plan2:P1-3).
#[must_use]
pub fn run_lockstep_seed_with_clock_and_backend<B, F>(
    seed: u64,
    steps: usize,
    profile: DstProfile,
    base_clock_ms: i64,
    make_backend: F,
    violation_seeds_dir: Option<&Path>,
) -> SeedRunResult
where
    B: DstBackend,
    F: FnOnce(u64, CapacityProfile, MemoryPolicy) -> Result<B, BackendError>,
{
    assert!(
        matches!(profile, DstProfile::A1 | DstProfile::A1Trunk),
        "only the a1 and a1_trunk profiles are implemented in this crate test slice"
    );
    let cap = CapacityProfile::for_seed(seed);
    let mut policy_rng = SplitMix64::new(seed);
    let (policy, _) = MemoryPolicy::for_seed(seed, &mut policy_rng);

    let mut model = SpecModel::new_with_base_clock(seed, cap, policy, base_clock_ms);
    let mut backend = match make_backend(seed, cap, policy) {
        Ok(b) => b,
        Err(err) => {
            if let Some(dir) = violation_seeds_dir {
                let _ = write_violation_seed_file(
                    dir,
                    &ViolationSeedRecord {
                        seed,
                        steps,
                        invariant: "BACKEND_INIT_ERROR".to_string(),
                        step_index: 0,
                        detail: err.to_string(),
                    },
                );
            }
            return SeedRunResult {
                seed,
                violations: Vec::new(),
                replay_mismatches: Vec::new(),
                backend_errors: vec![err.to_string()],
                clock_regressed_errors: 0,
                coverage: CoverageCounter::default(),
                step_trace: Vec::new(),
                final_state_digest: String::new(),
                max_code_threads_observed: 0,
                invalid_run_archive_days_rejected: 0,
            };
        }
    };

    let ops = match profile {
        DstProfile::A1 => generate_a1_workload(seed, steps),
        DstProfile::A1Trunk => generate_trunk_sqlite_workload(seed, steps),
        DstProfile::Full => unreachable!("guarded by assert above"),
    };
    let mut id_map = IdMap::new();
    let mut monitor = StepInvariantMonitor::new(seed, cap);
    let mut violations: Vec<InvariantViolation> = Vec::new();
    let mut replay_mismatches: Vec<ReplayMismatch> = Vec::new();
    let mut backend_errors: Vec<String> = Vec::new();
    let mut coverage = CoverageCounter::default();
    let mut step_trace = Vec::with_capacity(steps);
    let mut persisted_violation = false;
    let mut max_code_threads_observed = 0usize;
    let mut invalid_run_archive_days_rejected = 0usize;

    let (mut prev_backend_snap, mut prev_backend_digest) = match backend.export_state() {
        Ok(snap) => {
            let digest = snap.canonical_digest();
            (snap, digest)
        }
        Err(err) => {
            if let Some(dir) = violation_seeds_dir {
                let _ = write_violation_seed_file(
                    dir,
                    &ViolationSeedRecord {
                        seed,
                        steps,
                        invariant: "BACKEND_ERROR".to_string(),
                        step_index: 0,
                        detail: err.to_string(),
                    },
                );
            }
            return SeedRunResult {
                seed,
                violations,
                replay_mismatches,
                backend_errors: vec![format!("init export_state: {err}")],
                clock_regressed_errors: 0,
                coverage,
                step_trace,
                final_state_digest: String::new(),
                max_code_threads_observed,
                invalid_run_archive_days_rejected,
            };
        }
    };

    struct StepOutcome {
        model_resp: OpResponse,
        backend_resp_raw: OpResponse,
        after_backend_snap: CanonicalStateSnapshot,
        after_backend_digest: String,
        backend_op: A1Operation,
        model_before_threads: BTreeMap<String, BTreeSet<String>>,
    }

    for (step_idx, op) in ops.iter().enumerate() {
        let step_outcome =
            catch_unwind(AssertUnwindSafe(|| -> Result<StepOutcome, BackendError> {
                let backend_op = id_map.translate_op_to_backend(op);
                let model_before_threads = model.code_threads.clone();
                let model_resp = model.apply(op)?;
                let backend_resp_raw = backend.apply(&backend_op)?;
                let after_backend_snap = backend.export_state()?;
                let after_backend_digest = after_backend_snap.canonical_digest();

                Ok(StepOutcome {
                    model_resp,
                    backend_resp_raw,
                    after_backend_snap,
                    after_backend_digest,
                    backend_op,
                    model_before_threads,
                })
            }));

        let StepOutcome {
            model_resp,
            backend_resp_raw,
            after_backend_snap,
            after_backend_digest,
            backend_op,
            model_before_threads,
        } = match step_outcome {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(err)) => {
                backend_errors.push(format!("step {step_idx}: {err}"));
                if !persisted_violation && let Some(dir) = violation_seeds_dir {
                    let _ = write_violation_seed_file(
                        dir,
                        &ViolationSeedRecord {
                            seed,
                            steps,
                            invariant: "BACKEND_ERROR".to_string(),
                            step_index: step_idx,
                            detail: err.to_string(),
                        },
                    );
                }
                break;
            }
            Err(payload) => {
                let msg = panic_payload_message(payload.as_ref());
                eprintln!("DST PANIC on seed={seed} step={step_idx} op={op:?}: {msg}");
                if let Some(dir) = violation_seeds_dir {
                    let _ = write_violation_seed_file(
                        dir,
                        &ViolationSeedRecord {
                            seed,
                            steps,
                            invariant: "PANIC".to_string(),
                            step_index: step_idx,
                            detail: msg.clone(),
                        },
                    );
                }
                panic!("DST panicked on seed={seed} step={step_idx}: {msg}");
            }
        };

        // Bind newly minted IDs (bank, epoch, run, record, lineage, thread, payload digest)
        // strictly on first creation before normalizing responses & snapshots.
        id_map.record_step_bindings(
            op,
            &backend_op,
            &model_before_threads,
            &model,
            &prev_backend_snap.code_threads,
            &after_backend_snap,
            &model_resp,
            &backend_resp_raw,
        );

        coverage.record(&model_resp);
        if matches!(
            op,
            A1Operation::CleanupRun {
                run_archive_after_days: Some(d),
                ..
            } if *d < MIN_RUN_ARCHIVE_AFTER_DAYS
        ) && model_resp.status_code == 400
            && model_resp.error_code.as_deref() == Some("invalid_input")
        {
            invalid_run_archive_days_rejected += 1;
        }

        for ths in after_backend_snap.code_threads.values() {
            max_code_threads_observed = max_code_threads_observed.max(ths.len());
        }

        // Check invariants directly on the BACKEND's exported canonical state snapshot.
        let step_violations = monitor.check_step(&StepCheckInput {
            step_idx,
            backend_op: &backend_op,
            before: &prev_backend_snap,
            before_digest: &prev_backend_digest,
            backend_resp: &backend_resp_raw,
            after: &after_backend_snap,
            after_digest: &after_backend_digest,
        });
        if !step_violations.is_empty() {
            if !persisted_violation && let Some(dir) = violation_seeds_dir {
                let first = &step_violations[0];
                let _ = write_violation_seed_file(
                    dir,
                    &ViolationSeedRecord {
                        seed,
                        steps,
                        invariant: first.code.as_str().to_string(),
                        step_index: step_idx,
                        detail: first.detail.clone(),
                    },
                );
                persisted_violation = true;
            }
            violations.extend(step_violations);
        }

        // Normalize backend response and backend snapshot into model IDs for lockstep parity.
        let normalized_backend_resp = id_map.normalize_response(&backend_resp_raw);
        let model_digest = model.canonical_state_digest();
        let normalized_backend_digest = id_map
            .normalize_snapshot(&after_backend_snap)
            .canonical_digest();

        if model_resp != normalized_backend_resp || model_digest != normalized_backend_digest {
            let detail = format!(
                "model={model_resp:?} ({model_digest}) != backend={normalized_backend_resp:?} ({normalized_backend_digest})"
            );
            if !persisted_violation && let Some(dir) = violation_seeds_dir {
                let _ = write_violation_seed_file(
                    dir,
                    &ViolationSeedRecord {
                        seed,
                        steps,
                        invariant: "REPLAY".to_string(),
                        step_index: step_idx,
                        detail: detail.clone(),
                    },
                );
                persisted_violation = true;
            }
            replay_mismatches.push(ReplayMismatch {
                seed,
                step: step_idx,
                detail,
            });
        }

        prev_backend_snap = after_backend_snap;
        prev_backend_digest = after_backend_digest;
        step_trace.push(model_resp);
    }

    let clock_regressed_errors = model.clock_regressed_errors() + backend.clock_regressed_errors();
    let final_state_digest = model.canonical_state_digest();

    SeedRunResult {
        seed,
        violations,
        replay_mismatches,
        backend_errors,
        clock_regressed_errors,
        coverage,
        step_trace,
        final_state_digest,
        max_code_threads_observed,
        invalid_run_archive_days_rejected,
    }
}

/// Generic lockstep DST driver over any `B: DstBackend` using default `BASE_CLOCK_MS`.
#[must_use]
pub fn run_lockstep_seed_with_backend<B, F>(
    seed: u64,
    steps: usize,
    profile: DstProfile,
    make_backend: F,
    violation_seeds_dir: Option<&Path>,
) -> SeedRunResult
where
    B: DstBackend,
    F: FnOnce(u64, CapacityProfile, MemoryPolicy) -> Result<B, BackendError>,
{
    run_lockstep_seed_with_clock_and_backend(
        seed,
        steps,
        profile,
        BASE_CLOCK_MS,
        make_backend,
        violation_seeds_dir,
    )
}

/// Convenience wrapper running one seed against `ReferenceStoreAdapter`.
#[must_use]
pub fn run_lockstep_seed(
    seed: u64,
    steps: usize,
    profile: DstProfile,
    violation_seeds_dir: Option<&Path>,
) -> SeedRunResult {
    run_lockstep_seed_with_backend(
        seed,
        steps,
        profile,
        |s, cap, pol| Ok(ReferenceStoreAdapter::new(s, cap, pol)),
        violation_seeds_dir,
    )
}

/// Run the generic lockstep driver across `seed_start..seed_end` with an explicit base clock.
#[must_use]
pub fn run_seed_range_with_clock_and_backend<B, F>(
    seed_start: u64,
    seed_end: u64,
    steps: usize,
    profile: DstProfile,
    base_clock_ms: i64,
    mut make_backend: F,
    violation_seeds_dir: Option<&Path>,
) -> RangeRunSummary
where
    B: DstBackend,
    F: FnMut(u64, CapacityProfile, MemoryPolicy) -> Result<B, BackendError>,
{
    let mut violations = Vec::new();
    let mut replay_mismatches = Vec::new();
    let mut backend_errors = Vec::new();
    let mut clock_regressed_errors = 0usize;
    let mut coverage = CoverageCounter::default();
    let mut seeds_executed = 0usize;
    let mut max_code_threads_observed = 0usize;
    let mut invalid_run_archive_days_rejected = 0usize;

    for seed in seed_start..seed_end {
        let res = run_lockstep_seed_with_clock_and_backend(
            seed,
            steps,
            profile,
            base_clock_ms,
            &mut make_backend,
            violation_seeds_dir,
        );
        seeds_executed += 1;
        violations.extend(res.violations);
        replay_mismatches.extend(res.replay_mismatches);
        backend_errors.extend(res.backend_errors);
        clock_regressed_errors += res.clock_regressed_errors;
        coverage.merge(&res.coverage);
        max_code_threads_observed = max_code_threads_observed.max(res.max_code_threads_observed);
        invalid_run_archive_days_rejected += res.invalid_run_archive_days_rejected;
    }

    RangeRunSummary {
        seeds_executed,
        violations,
        replay_mismatches,
        backend_errors,
        clock_regressed_errors,
        coverage,
        max_code_threads_observed,
        invalid_run_archive_days_rejected,
    }
}

/// Run the generic lockstep driver across `seed_start..seed_end`.
#[must_use]
pub fn run_seed_range_with_backend<B, F>(
    seed_start: u64,
    seed_end: u64,
    steps: usize,
    profile: DstProfile,
    make_backend: F,
    violation_seeds_dir: Option<&Path>,
) -> RangeRunSummary
where
    B: DstBackend,
    F: FnMut(u64, CapacityProfile, MemoryPolicy) -> Result<B, BackendError>,
{
    run_seed_range_with_clock_and_backend(
        seed_start,
        seed_end,
        steps,
        profile,
        BASE_CLOCK_MS,
        make_backend,
        violation_seeds_dir,
    )
}

/// Convenience wrapper running `seed_start..seed_end` against `ReferenceStoreAdapter`.
#[must_use]
pub fn run_seed_range(
    seed_start: u64,
    seed_end: u64,
    steps: usize,
    profile: DstProfile,
    violation_seeds_dir: Option<&Path>,
) -> RangeRunSummary {
    run_seed_range_with_backend(
        seed_start,
        seed_end,
        steps,
        profile,
        |s, cap, pol| Ok(ReferenceStoreAdapter::new(s, cap, pol)),
        violation_seeds_dir,
    )
}
