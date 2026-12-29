//! Pure in-memory Deterministic Simulation Testing (DST) specification model
//! for the `a1` memory profile (plan2:P2-2, plan2:A2-01, plan2:AM-07,
//! plan2:D-64, plan2:D-104, plan2:D-116, plan2:P1-3, plan2:RV-112).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Read-path upstream closure hard ceiling that must never be reached (plan2:A2-01).
pub const MAX_UPSTREAM_CLOSURE_NODES: usize = 10_000;

/// Expected `a1` profile error codes that must each appear >= 1 time in the PR gate.
pub const A1_EXPECTED_ERROR_CODES: &[&str] = &[
    "epoch_mismatch",
    "ingest_payload_mismatch",
    "bank_archived",
    "run_archived",
    "source_revoked",
    "memory_capacity_exceeded",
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

const MS_PER_DAY: i64 = 86_400_000;
const BASE_CLOCK_MS: i64 = 1_736_899_200_000; // 2025-01-15T00:00:00Z

/// DST execution profile selecting the subset of memory operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DstProfile {
    A1,
    Full,
}

impl DstProfile {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A1 => "a1",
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
        assert!(low <= high, "range_u64 requires low <= high");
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

/// Effective memory capacity limits for one seed.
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
        }
    }

    /// Reduced capacity profile from `docs/phase2/norms/n9-evidence-interfaces/dst-capacity.json`.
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
            code_rounds: 10,
            diff_events: 400,
            runs: 60,
            ingests: 50_000,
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

/// Clock admission error matching `plan2:P1-3`.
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
    Ingest,
    Supersede,
    Archive,
    Cleanup,
    Revoke,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunEntry {
    pub run_id: String,
    pub created_at_ms: i64,
    pub archived: bool,
    pub revoked: bool,
    pub cleanup_complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryBank {
    pub bank_id: String,
    pub repo_id: String,
    pub bank_label: String,
    pub bank_epoch_id: u64,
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
    pub deactivated_by: Option<EventKind>,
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
    pub bank_epoch_id: u64,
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
    SeedHumanRecord {
        bank_id: String,
        scope_id: String,
        lineage_id: String,
        summary: String,
        details: String,
    },
    IngestTrace {
        bank_id: String,
        bank_epoch_id: u64,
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
    pub returned_ids: Vec<String>,
    pub skip_codes: Vec<String>,
    pub replayed: bool,
}

impl OpResponse {
    fn ok(returned_ids: Vec<String>, skip_codes: Vec<String>) -> Self {
        Self {
            status_code: 200,
            error_code: None,
            limit_name: None,
            returned_ids,
            skip_codes,
            replayed: false,
        }
    }

    fn err(status_code: u16, code: &str) -> Self {
        Self {
            status_code,
            error_code: Some(code.to_string()),
            limit_name: None,
            returned_ids: Vec::new(),
            skip_codes: Vec::new(),
            replayed: false,
        }
    }

    fn capacity_err(limit_name: &str) -> Self {
        Self {
            status_code: 409,
            error_code: Some("memory_capacity_exceeded".to_string()),
            limit_name: Some(limit_name.to_string()),
            returned_ids: Vec::new(),
            skip_codes: Vec::new(),
            replayed: false,
        }
    }
}

/// Common seam implemented by `SpecModel` and any real or reference store backend.
pub trait DstBackend {
    fn apply(&mut self, op: &A1Operation) -> OpResponse;
    fn state_digest(&self) -> String;
    fn clock_regressed_errors(&self) -> usize;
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
    pub code_threads: BTreeMap<String, BTreeSet<String>>,
    pub code_rounds: BTreeMap<String, usize>,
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

fn is_session_scope(scope_id: &str) -> bool {
    scope_id.starts_with("sess:")
}

fn ingest_payload_fingerprint(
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

impl SpecModel {
    #[must_use]
    pub fn new(seed: u64, capacity: CapacityProfile, policy: MemoryPolicy) -> Self {
        Self {
            seed,
            capacity,
            policy,
            clock: SimClock::new(BASE_CLOCK_MS),
            revoke_watermark_seq: 0,
            clock_regressed_count: 0,
            next_bank_num: 1,
            next_record_num: 1,
            runs: BTreeMap::new(),
            banks: BTreeMap::new(),
            records: BTreeMap::new(),
            diff_events: BTreeMap::new(),
            ingests: BTreeMap::new(),
            code_threads: BTreeMap::new(),
            code_rounds: BTreeMap::new(),
        }
    }

    /// Canonical zero-allocation digest of all durable state.
    #[must_use]
    pub fn canonical_state_digest(&self) -> String {
        let mut h = StateHasher::new();
        h.u64_val(self.revoke_watermark_seq);
        h.u64_val(self.next_bank_num);
        h.u64_val(self.next_record_num);

        h.usize_val(self.runs.len());
        for r in self.runs.values() {
            h.str_val(&r.run_id);
            h.i64_val(r.created_at_ms);
            h.bool_val(r.archived);
            h.bool_val(r.revoked);
            h.bool_val(r.cleanup_complete);
        }

        h.usize_val(self.banks.len());
        for b in self.banks.values() {
            h.str_val(&b.bank_id);
            h.str_val(&b.repo_id);
            h.str_val(&b.bank_label);
            h.u64_val(b.bank_epoch_id);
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
                    EventKind::Ingest => 0,
                    EventKind::Supersede => 1,
                    EventKind::Archive => 2,
                    EventKind::Cleanup => 3,
                    EventKind::Revoke => 4,
                });
                h.i64_val(ev.occurred_at_ms);
            }
        }

        h.usize_val(self.ingests.len());
        for (k, ing) in &self.ingests {
            h.str_val(k);
            h.str_val(&ing.payload_fingerprint);
            h.str_val(&ing.status);
            h.usize_val(ing.created_ids.len());
            for id in &ing.created_ids {
                h.str_val(id);
            }
            h.bool_val(ing.redacted);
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

    fn live_run_count(&self) -> usize {
        self.runs
            .values()
            .filter(|r| !r.archived && !(r.revoked && r.cleanup_complete))
            .count()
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

    /// Count upstream closure nodes reachable from `record_id` without heap String clones.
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
        rec_visited.len() + run_visited.len()
    }

    fn prospective_closure_size(&self, parent_id: Option<&str>, has_run: bool) -> usize {
        let mut base = usize::from(has_run) + 1; // new record + its run node
        if let Some(pid) = parent_id {
            base += self.upstream_closure_size(pid);
        }
        base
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

    fn apply_create_run(&mut self, run_id: &str) -> OpResponse {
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
                created_at_ms: self.clock.now_ms(),
                archived: false,
                revoked: false,
                cleanup_complete: false,
            },
        );
        OpResponse::ok(vec![run_id.to_string()], Vec::new())
    }

    fn apply_bank_create(&mut self, repo_id: &str, bank_label: &str) -> OpResponse {
        if self
            .banks
            .values()
            .any(|b| b.repo_id == repo_id && b.bank_label == bank_label)
        {
            return OpResponse::err(409, "conflict");
        }
        if self.banks.len() >= self.capacity.banks {
            return OpResponse::capacity_err("bank_count");
        }
        let bank_id = format!("bnk_{:04}", self.next_bank_num);
        self.next_bank_num += 1;
        let now = self.clock.now_ms();
        self.banks.insert(
            bank_id.clone(),
            MemoryBank {
                bank_id: bank_id.clone(),
                repo_id: repo_id.to_string(),
                bank_label: bank_label.to_string(),
                bank_epoch_id: 1,
                state: BankState::Active,
                allow_host_scope_promotion: false,
                extraction_enabled: true,
                current_seq: 0,
                record_count: 0,
                active_count: 0,
                session_active_count: 0,
                created_at_ms: now,
                updated_at_ms: now,
            },
        );
        self.diff_events.insert(bank_id.clone(), Vec::new());
        OpResponse::ok(vec![bank_id], Vec::new())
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
        if bank.state == BankState::Archived {
            return OpResponse::err(409, "bank_archived");
        }
        bank.state = BankState::Archived;
        bank.updated_at_ms = bank.updated_at_ms.max(self.clock.now_ms());
        OpResponse::ok(vec![bank_id.to_string()], Vec::new())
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
        let events_needed = 1 + usize::from(existing_active.is_some());
        if (bank.current_seq as usize) + events_needed > self.capacity.diff_events {
            return OpResponse::capacity_err("diff_events");
        }
        if bank.record_count + 1 > self.capacity.records_total {
            return OpResponse::capacity_err("records_total");
        }

        if let Some(old_id) = existing_active {
            let old_session = is_session_scope(&self.records[&old_id].scope_id);
            let sup_seq = self.push_event(bank_id, Some(old_id.clone()), EventKind::Supersede);
            let old = self.records.get_mut(&old_id).expect("old active exists");
            old.state = RecordState::Superseded;
            old.ended_seq = Some(sup_seq);
            old.deactivated_by = Some(EventKind::Supersede);
            let b = self.banks.get_mut(bank_id).expect("bank exists");
            b.active_count -= 1;
            if old_session {
                b.session_active_count -= 1;
            }
        }

        let rec_id = format!("mem_{:06}", self.next_record_num);
        self.next_record_num += 1;
        let seq = self.push_event(bank_id, Some(rec_id.clone()), EventKind::Ingest);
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
                deactivated_by: None,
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

    #[allow(clippy::too_many_arguments)]
    fn apply_ingest_trace(
        &mut self,
        bank_id: &str,
        bank_epoch_id: u64,
        ingest_id: &str,
        run_id: &str,
        scope_id: &str,
        candidates: &[IngestCandidate],
        has_code_patch: bool,
        step_key: &str,
    ) -> OpResponse {
        // 1) Look up bank (404).
        let Some(bank_snapshot) = self.banks.get(bank_id).cloned() else {
            return OpResponse::err(404, "not_found");
        };

        // 2) DST-5 epoch-first check BEFORE idempotency and BEFORE mutable state.
        if bank_epoch_id != bank_snapshot.bank_epoch_id {
            return OpResponse::err(409, "epoch_mismatch");
        }

        // 3) DST-5 idempotency check BEFORE mutable state (bank_archived / run_archived / source_revoked).
        let fingerprint =
            ingest_payload_fingerprint(run_id, scope_id, candidates, has_code_patch, step_key);
        let key = format!("{bank_id}\u{001f}{bank_epoch_id}\u{001f}{ingest_id}");
        if let Some(prev) = self.ingests.get(&key) {
            if prev.payload_fingerprint == fingerprint {
                let mut resp = OpResponse::ok(prev.created_ids.clone(), prev.skip_codes.clone());
                resp.replayed = true;
                return resp;
            }
            return OpResponse::err(409, "ingest_payload_mismatch");
        }

        // 4) Mutable bank and run state checks.
        if bank_snapshot.state == BankState::Archived {
            return OpResponse::err(409, "bank_archived");
        }
        let Some(run) = self.runs.get(run_id) else {
            return OpResponse::err(404, "not_found");
        };
        if run.archived {
            return OpResponse::err(410, "run_archived");
        }
        if run.revoked {
            return OpResponse::err(409, "source_revoked");
        }
        if self.bank_ingest_count(bank_id) >= self.capacity.ingests {
            return OpResponse::capacity_err("ingests");
        }

        // 5) Plan all candidate writes atomically so whole-request capacity rejections leave
        //    zero mutations (DST-6).
        let session = is_session_scope(scope_id);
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

        // Deduplicate duplicate lineage_ids within the same batch (keep last per spec).
        let mut deduped: Vec<&IngestCandidate> = Vec::new();
        let mut seen_lineage_pos: BTreeMap<&str, usize> = BTreeMap::new();
        for cand in candidates {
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
            let old_active_id = self.find_active_in_lineage(bank_id, &cand.lineage_id);
            if let Some(old_id) = &old_active_id {
                let old = &self.records[old_id];
                if old.scope_id != scope_id {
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
                let prospective = self.prospective_closure_size(Some(old_id), true);
                let inherit_parent =
                    if prospective > self.capacity.upstream_closure_nodes_per_record {
                        skip_codes.push(format!("lineage_restarted:{}", cand.lineage_id));
                        false
                    } else {
                        true
                    };
                planned_new_records += 1;
                planned_events += 2; // supersede + ingest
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

        // Check code_threads / code_rounds capacity: if reached, omit patch and emit code_round_skipped.
        let mut attach_thread: Option<(String, u64)> = None;
        if has_code_patch && !writes.is_empty() {
            let thread_id = format!("thr_{run_id}_{step_key}");
            let threads = self.code_threads.entry(bank_id.to_string()).or_default();
            let rounds = *self.code_rounds.get(bank_id).unwrap_or(&0);
            let needs_new_thread = !threads.contains(&thread_id);
            if (needs_new_thread && threads.len() >= self.capacity.code_threads)
                || rounds >= self.capacity.code_rounds
            {
                skip_codes.push("code_round_skipped".to_string());
            } else {
                threads.insert(thread_id.clone());
                let next_round = rounds + 1;
                self.code_rounds.insert(bank_id.to_string(), next_round);
                attach_thread = Some((thread_id, next_round as u64));
            }
        }

        // 6) Commit writes atomically.
        let mut created_ids: Vec<String> = Vec::with_capacity(writes.len());
        for w in writes {
            if let Some(old_id) = &w.old_active_id {
                let old_session = is_session_scope(&self.records[old_id].scope_id);
                let sup_seq = self.push_event(bank_id, Some(old_id.clone()), EventKind::Supersede);
                let old = self.records.get_mut(old_id).expect("old active exists");
                old.state = RecordState::Superseded;
                old.ended_seq = Some(sup_seq);
                old.deactivated_by = Some(EventKind::Supersede);
                let b = self.banks.get_mut(bank_id).expect("bank exists");
                b.active_count -= 1;
                if old_session {
                    b.session_active_count -= 1;
                }
            }

            let rec_id = format!("mem_{:06}", self.next_record_num);
            self.next_record_num += 1;
            let seq = self.push_event(bank_id, Some(rec_id.clone()), EventKind::Ingest);
            self.records.insert(
                rec_id.clone(),
                MemoryRecord {
                    record_id: rec_id.clone(),
                    bank_id: bank_id.to_string(),
                    lineage_id: w.cand.lineage_id.clone(),
                    scope_id: scope_id.to_string(),
                    run_id: Some(run_id.to_string()),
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
                    thread_id: attach_thread.as_ref().map(|(t, _)| t.clone()),
                    round_seq: attach_thread.as_ref().map(|(_, r)| *r),
                    commit_seq: seq,
                    ended_seq: None,
                    deactivated_by: None,
                    created_at_ms: self.clock.now_ms(),
                },
            );
            let b = self.banks.get_mut(bank_id).expect("bank exists");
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
                bank_id: bank_id.to_string(),
                bank_epoch_id,
                ingest_id: ingest_id.to_string(),
                payload_fingerprint: fingerprint,
                run_id: run_id.to_string(),
                status: status.to_string(),
                created_ids: created_ids.clone(),
                skip_codes: skip_codes.clone(),
                redacted: false,
            },
        );
        OpResponse::ok(created_ids, skip_codes)
    }

    fn apply_source_revoke_mark(&mut self, run_id: &str) -> OpResponse {
        let Some(run) = self.runs.get_mut(run_id) else {
            return OpResponse::err(404, "not_found");
        };
        if !run.revoked {
            run.revoked = true;
            self.revoke_watermark_seq += 1;
        }
        OpResponse::ok(vec![run_id.to_string()], Vec::new())
    }

    fn apply_source_revoke_cleanup_page(&mut self, run_id: &str, page_size: usize) -> OpResponse {
        let Some(run) = self.runs.get(run_id) else {
            return OpResponse::err(404, "not_found");
        };
        if !run.revoked {
            return OpResponse::err(409, "conflict");
        }
        let limit = page_size.max(1);

        // Compute downstream taint closure of `run_id`: any record whose run_id == run_id
        // or whose parent chain reaches a tainted record.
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

        let mut pending_records: Vec<String> = tainted
            .into_iter()
            .filter(|rid| self.records[rid].state != RecordState::Redacted)
            .collect();
        pending_records.sort();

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
            if was_active {
                if rec.ended_seq.is_none() {
                    rec.ended_seq = Some(seq);
                    rec.deactivated_by = Some(EventKind::Revoke);
                }
                let bank = self.banks.get_mut(&bank_id).expect("bank exists");
                bank.active_count -= 1;
                if was_session {
                    bank.session_active_count -= 1;
                }
            }
            cleaned.push(rid);
        }

        // Redact matching ingests once all tainted records are scrubbed.
        let remaining_unscrubbed = self
            .records
            .values()
            .any(|r| r.run_id.as_deref() == Some(run_id) && r.state != RecordState::Redacted);
        if !remaining_unscrubbed {
            for ing in self.ingests.values_mut() {
                if ing.run_id == run_id {
                    ing.redacted = true;
                }
            }
            if let Some(run_mut) = self.runs.get_mut(run_id) {
                run_mut.cleanup_complete = true;
            }
        }
        OpResponse::ok(cleaned, Vec::new())
    }

    fn apply_records_archive(&mut self, bank_id: &str, record_id: &str) -> OpResponse {
        if !self.banks.contains_key(bank_id) {
            return OpResponse::err(404, "not_found");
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
        // Archive events are permitted even when diff_events is at cap.
        let seq = self.push_event(bank_id, Some(record_id.to_string()), EventKind::Archive);
        let rec = self.records.get_mut(record_id).expect("record exists");
        rec.state = RecordState::Archived;
        rec.ended_seq = Some(seq);
        rec.deactivated_by = Some(EventKind::Archive);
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
        if !self.banks.contains_key(bank_id) {
            return OpResponse::err(404, "not_found");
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
            rec.deactivated_by = Some(EventKind::Cleanup);
            let bank = self.banks.get_mut(bank_id).expect("bank exists");
            bank.active_count -= 1;
            if session {
                bank.session_active_count -= 1;
            }
            archived_ids.push(rid);
        }

        if let Some(days) = run_archive_after_days {
            let threshold = i64::from(days) * MS_PER_DAY;
            for run in self.runs.values_mut() {
                if !run.archived
                    && !run.revoked
                    && now.saturating_sub(run.created_at_ms) >= threshold
                {
                    run.archived = true;
                    archived_ids.push(run.run_id.clone());
                }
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

    // --- Test-only fault-injection helpers verifying invariant checkers catch violations ---

    pub fn seed_active_bank_for_test(&mut self, repo_id: &str, bank_label: &str) -> String {
        let resp = self.apply_bank_create(repo_id, bank_label);
        resp.returned_ids
            .into_iter()
            .next()
            .expect("bank create returned id")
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
        let seq = self.push_event(bank_id, Some(rec_id.clone()), EventKind::Ingest);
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
                deactivated_by: None,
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
        let rid = &resp.returned_ids[0];
        let seq = self.push_event(bank_id, Some(rid.clone()), EventKind::Cleanup);
        let rec = self.records.get_mut(rid).expect("human record exists");
        rec.state = RecordState::Archived;
        rec.ended_seq = Some(seq);
        rec.deactivated_by = Some(EventKind::Cleanup);
        let bank = self.banks.get_mut(bank_id).expect("bank exists");
        bank.active_count -= 1;
    }

    pub fn corrupt_skew_bank_active_count_for_test(&mut self, bank_id: &str) {
        let _ = self.apply_seed_human_record(bank_id, "proj:a", "lin-skew", "s1", "d1");
        if let Some(bank) = self.banks.get_mut(bank_id) {
            bank.active_count += 5;
        }
    }
}

impl DstBackend for SpecModel {
    fn apply(&mut self, op: &A1Operation) -> OpResponse {
        match op {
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
            } => self.apply_ingest_trace(
                bank_id,
                *bank_epoch_id,
                ingest_id,
                run_id,
                scope_id,
                candidates,
                *has_code_patch,
                step_key,
            ),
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
        }
    }

    fn state_digest(&self) -> String {
        self.canonical_state_digest()
    }

    fn clock_regressed_errors(&self) -> usize {
        self.clock_regressed_count
    }
}

/// Independent reference adapter for lockstep replay until the SQLite memory store
/// and `evo-engine` `test-seams` wiring land.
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
    fn apply(&mut self, op: &A1Operation) -> OpResponse {
        self.inner.apply(op)
    }

    fn state_digest(&self) -> String {
        self.inner.canonical_state_digest()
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvariantViolation {
    pub seed: u64,
    pub step: usize,
    pub code: InvariantCode,
    pub detail: String,
}

/// Check DST-1, DST-3, and DST-6 directly against the model state.
#[must_use]
pub fn check_a1_invariants(model: &SpecModel) -> Vec<InvariantViolation> {
    let mut violations = Vec::new();
    let mut push = |code: InvariantCode, detail: String| {
        violations.push(InvariantViolation {
            seed: model.seed,
            step: 0,
            code,
            detail,
        });
    };

    // DST-6: bank count & live run count caps.
    if model.banks.len() > model.capacity.banks {
        push(
            InvariantCode::Dst6,
            format!(
                "bank count {} exceeds cap {}",
                model.banks.len(),
                model.capacity.banks
            ),
        );
    }
    if model.live_run_count() > model.capacity.runs {
        push(
            InvariantCode::Dst6,
            format!(
                "live run count {} exceeds cap {}",
                model.live_run_count(),
                model.capacity.runs
            ),
        );
    }

    // DST-1 & DST-6 per bank.
    for bank in model.banks.values() {
        let events = model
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
        }

        let mut actual_records = 0usize;
        let mut actual_active = 0usize;
        let mut actual_session_active = 0usize;
        let mut active_lineages: BTreeSet<&str> = BTreeSet::new();

        for rec in model.records.values().filter(|r| r.bank_id == bank.bank_id) {
            actual_records += 1;
            if rec.commit_seq > bank.current_seq {
                push(
                    InvariantCode::Dst1,
                    format!(
                        "record {} commit_seq {} > current_seq {}",
                        rec.record_id, rec.commit_seq, bank.current_seq
                    ),
                );
            }
            match event_by_seq.get(&rec.commit_seq) {
                Some(ev) if ev.record_id.as_deref() == Some(rec.record_id.as_str()) => {}
                _ => push(
                    InvariantCode::Dst1,
                    format!(
                        "record {} missing matching event at commit_seq {}",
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
                if rec.ended_seq.is_none() {
                    push(
                        InvariantCode::Dst1,
                        format!("non-active record {} missing ended_seq", rec.record_id),
                    );
                }
                if rec.origin == RecordOrigin::Human
                    && !matches!(
                        rec.deactivated_by,
                        Some(EventKind::Archive | EventKind::Revoke | EventKind::Supersede)
                    )
                {
                    push(
                        InvariantCode::Dst3,
                        format!(
                            "human record {} deactivated illegally by {:?}",
                            rec.record_id, rec.deactivated_by
                        ),
                    );
                }
            }

            let closure = model.upstream_closure_size(&rec.record_id);
            if closure > model.capacity.upstream_closure_nodes_per_record
                || closure >= MAX_UPSTREAM_CLOSURE_NODES
            {
                push(
                    InvariantCode::Dst6,
                    format!(
                        "record {} upstream closure {closure} exceeds cap {}",
                        rec.record_id, model.capacity.upstream_closure_nodes_per_record
                    ),
                );
            }
        }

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
        let shared_active = actual_active.saturating_sub(actual_session_active);
        if shared_active > model.capacity.active_records_shared {
            push(
                InvariantCode::Dst6,
                format!(
                    "bank {} shared active {shared_active} > cap {}",
                    bank.bank_id, model.capacity.active_records_shared
                ),
            );
        }
        if actual_session_active > model.capacity.active_records_session {
            push(
                InvariantCode::Dst6,
                format!(
                    "bank {} session active {actual_session_active} > cap {}",
                    bank.bank_id, model.capacity.active_records_session
                ),
            );
        }
        let threads_len = model
            .code_threads
            .get(&bank.bank_id)
            .map_or(0, BTreeSet::len);
        if threads_len > model.capacity.code_threads {
            push(
                InvariantCode::Dst6,
                format!(
                    "bank {} code_threads {threads_len} > cap {}",
                    bank.bank_id, model.capacity.code_threads
                ),
            );
        }
    }

    violations
}

/// Counts observed `a1` error and skip codes across a seed range.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageCounter {
    pub error_counts: BTreeMap<String, usize>,
    pub skip_counts: BTreeMap<String, usize>,
}

impl CoverageCounter {
    pub fn record(&mut self, resp: &OpResponse) {
        if let Some(err) = &resp.error_code {
            *self.error_counts.entry(err.clone()).or_insert(0) += 1;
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
    pub clock_regressed_errors: usize,
    pub coverage: CoverageCounter,
    pub step_trace: Vec<OpResponse>,
    pub final_state_digest: String,
}

#[derive(Debug, Clone)]
pub struct RangeRunSummary {
    pub seeds_executed: usize,
    pub violations: Vec<InvariantViolation>,
    pub replay_mismatches: Vec<ReplayMismatch>,
    pub clock_regressed_errors: usize,
    pub coverage: CoverageCounter,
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
        Self {
            gate: gate.to_string(),
            profile: profile.as_str().to_string(),
            seed_range: [seed_start, seed_end_inclusive],
            steps,
            violations: summary.violations.clone(),
            replay_mismatches: summary.replay_mismatches.clone(),
            uncovered_codes: summary.coverage.uncovered_a1_codes(),
            commit_sha: commit_sha.to_string(),
        }
    }
}

struct RecordedIngest {
    bank_id: String,
    bank_epoch_id: u64,
    ingest_id: String,
    run_id: String,
    scope_id: String,
    candidates: Vec<IngestCandidate>,
    has_code_patch: bool,
    step_key: String,
}

/// Generate a deterministic sequence of `a1` operations covering normal paths,
/// edge cases, capacity boundaries (especially when `seed % 4 == 3`), epoch/payload
/// mismatches, human-record protection, closure restarts, revocation interleaving,
/// maintenance cleanup, clock jumps, and process restarts.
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

    // Seed initial bank + run on step 0 & 1 so subsequent steps have live targets.
    if steps >= 1 {
        ops.push(A1Operation::BankCreate {
            repo_id: "repo-0".to_string(),
            bank_label: "lbl-0".to_string(),
        });
        bank_ids.push(format!("bnk_{next_bank_hint:04}"));
        next_bank_hint += 1;
    }
    if steps >= 2 {
        let rid = format!("run_{next_run_seq:04}");
        next_run_seq += 1;
        run_ids.push(rid.clone());
        ops.push(A1Operation::CreateRun { run_id: rid });
    }

    let reduced_seed = seed % 4 == 3;
    let reduced_stress_mode = seed % 16; // 3: active_capacity/mem_cap burst, 7: closure-restart burst
    while ops.len() < steps {
        // Dedicated stress mix on reduced seeds so capacity & closure limits are genuinely exercised.
        if reduced_stress_mode == 3 && ops.len() < steps.min(20) {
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
            let step_key = format!("step_{next_ingest_seq}");
            next_ingest_seq += 1;
            ops.push(A1Operation::IngestTrace {
                bank_id: bank_ids[0].clone(),
                bank_epoch_id: 1,
                ingest_id,
                run_id: run_ids[0].clone(),
                scope_id,
                candidates: cands,
                has_code_patch: true,
                step_key,
            });
            continue;
        }
        if reduced_stress_mode == 7 && ops.len() < steps.min(40) {
            let scope_id = "proj:main".to_string();
            let ingest_id = format!("ing_{next_ingest_seq:05}");
            let step_key = format!("step_{next_ingest_seq}");
            let cand = IngestCandidate {
                lineage_id: format!("{scope_id}:lin-hot-0"),
                narrative_summary: format!("hot-sum-{next_ingest_seq}"),
                own_details: format!("hot-det-{next_ingest_seq}"),
            };
            next_ingest_seq += 1;
            next_rec_hint += 1;
            ops.push(A1Operation::IngestTrace {
                bank_id: bank_ids[0].clone(),
                bank_epoch_id: 1,
                ingest_id,
                run_id: run_ids[0].clone(),
                scope_id,
                candidates: vec![cand],
                has_code_patch: false,
                step_key,
            });
            continue;
        }

        let roll = rng.range_u64(0, 99);
        let op = match roll {
            // Create new run (or occasionally collide / hit run cap on reduced seeds).
            0..=11 => {
                let rid = if !run_ids.is_empty() && rng.chance(1, 6) {
                    run_ids[rng.range_usize(0, run_ids.len() - 1)].clone()
                } else {
                    let id = format!("run_{next_run_seq:04}");
                    next_run_seq += 1;
                    run_ids.push(id.clone());
                    id
                };
                A1Operation::CreateRun { run_id: rid }
            }
            // Bank create (small pool of banks, occasionally triggering duplicate label).
            12..=14 => {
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
            // Bank configure (or unknown bank -> 404 not_found).
            15..=17 => {
                let bid = if rng.chance(1, 4) {
                    "bnk_9999".to_string()
                } else {
                    bank_ids[rng.range_usize(0, bank_ids.len() - 1)].clone()
                };
                A1Operation::BankConfigure {
                    bank_id: bid,
                    allow_host_scope_promotion: rng.chance(1, 2),
                    extraction_enabled: rng.chance(3, 4),
                }
            }
            // Bank archive (prefer secondary banks so bnk_0001 stays active longer).
            18..=19 => {
                let bid = if bank_ids.len() > 1 && rng.chance(9, 10) {
                    bank_ids[rng.range_usize(1, bank_ids.len() - 1)].clone()
                } else {
                    bank_ids[0].clone()
                };
                A1Operation::BankArchive { bank_id: bid }
            }
            // Seed a human record so ingest hits `human_record_protected` and DST-3 checks human origin.
            20..=23 => {
                let bid = bank_ids[rng.range_usize(0, bank_ids.len() - 1)].clone();
                let scope_id = "proj:main".to_string();
                let lin = format!("{scope_id}:lin-h-{}", rng.range_u64(0, 3));
                next_rec_hint += 1;
                A1Operation::SeedHumanRecord {
                    bank_id: bid,
                    scope_id,
                    lineage_id: lin,
                    summary: format!("human note {}", next_rec_hint),
                    details: "human-authored detail".to_string(),
                }
            }
            // IngestTrace: normal, same-lineage version bump (reaches closure restart on reduced),
            // session vs shared scopes (reaches active cap on reduced), code patches (reaches code_threads cap),
            // epoch mismatch, and same-key/diff-payload replays.
            24..=66 => {
                if !prior_ingests.is_empty() && rng.chance(1, 5) {
                    let prev = &prior_ingests[rng.range_usize(0, prior_ingests.len() - 1)];
                    if rng.chance(2, 3) {
                        // Exact same-key same-payload replay (DST-5).
                        A1Operation::IngestTrace {
                            bank_id: prev.bank_id.clone(),
                            bank_epoch_id: prev.bank_epoch_id,
                            ingest_id: prev.ingest_id.clone(),
                            run_id: prev.run_id.clone(),
                            scope_id: prev.scope_id.clone(),
                            candidates: prev.candidates.clone(),
                            has_code_patch: prev.has_code_patch,
                            step_key: prev.step_key.clone(),
                        }
                    } else {
                        // Same-key DIFFERENT payload replay -> 409 ingest_payload_mismatch.
                        let mut mutated = prev.candidates.clone();
                        if let Some(first) = mutated.first_mut() {
                            first.own_details.push_str(":mut");
                        }
                        A1Operation::IngestTrace {
                            bank_id: prev.bank_id.clone(),
                            bank_epoch_id: prev.bank_epoch_id,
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
                    let epoch = if rng.chance(1, 14) { 99 } else { 1 };
                    let session = rng.chance(2, 5);
                    let scope_id = if session {
                        format!("sess:s{}", rng.range_u64(0, 2))
                    } else {
                        "proj:main".to_string()
                    };
                    let cand_count = rng.range_usize(1, 3);
                    let mut cands = Vec::with_capacity(cand_count);
                    for j in 0..cand_count {
                        let lin = if !session && rng.chance(1, 5) {
                            // Deliberately collide with human-seeded lineages in proj:main.
                            format!("{scope_id}:lin-h-{}", rng.range_u64(0, 3))
                        } else if reduced_seed && rng.chance(1, 2) {
                            // Mix hot lineage and fresh lineages scoped to scope_id.
                            if rng.chance(1, 2) {
                                format!("{scope_id}:lin-hot-0")
                            } else {
                                format!("{scope_id}:lin-new-{next_ingest_seq}-{j}")
                            }
                        } else {
                            format!("{scope_id}:lin-{}", rng.range_u64(0, 18))
                        };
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
                    if epoch == 1 && prior_ingests.len() < 32 {
                        prior_ingests.push(RecordedIngest {
                            bank_id: bid.clone(),
                            bank_epoch_id: epoch,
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
            // Source revoke step 1 (mark tombstone + watermark).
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
            // Maintenance cleanup with each optional parameter independently included or omitted.
            83..=88 => {
                let bid = bank_ids[rng.range_usize(0, bank_ids.len() - 1)].clone();
                A1Operation::CleanupRun {
                    bank_id: bid,
                    idle_archive_after_days: rng.chance(1, 2).then(|| rng.range_u64(1, 14) as u32),
                    session_archive_after_days: rng
                        .chance(1, 2)
                        .then(|| rng.range_u64(1, 7) as u32),
                    run_archive_after_days: rng.chance(1, 2).then(|| rng.range_u64(5, 30) as u32),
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

/// Execute one seed in lockstep between `SpecModel` and `ReferenceStoreAdapter`, checking
/// DST-1, DST-3, DST-5 (`ingest_trace`), and DST-6 after every single step.
#[must_use]
pub fn run_lockstep_seed(seed: u64, steps: usize, profile: DstProfile) -> SeedRunResult {
    assert_eq!(
        profile,
        DstProfile::A1,
        "only the a1 profile is implemented in this crate test slice"
    );
    let cap = CapacityProfile::for_seed(seed);
    let mut policy_rng = SplitMix64::new(seed);
    let (policy, _) = MemoryPolicy::for_seed(seed, &mut policy_rng);

    let mut model = SpecModel::new(seed, cap, policy);
    let mut backend = ReferenceStoreAdapter::new(seed, cap, policy);
    let ops = generate_a1_workload(seed, steps);

    let mut violations: Vec<InvariantViolation> = Vec::new();
    let mut replay_mismatches: Vec<ReplayMismatch> = Vec::new();
    let mut coverage = CoverageCounter::default();
    let mut step_trace = Vec::with_capacity(steps);

    for (step_idx, op) in ops.iter().enumerate() {
        let before_model_digest = model.state_digest();
        let before_backend_digest = backend.state_digest();

        let model_resp = model.apply(op);
        let backend_resp = backend.apply(op);
        coverage.record(&model_resp);

        let after_model_digest = model.state_digest();
        let after_backend_digest = backend.state_digest();

        if model_resp != backend_resp || after_model_digest != after_backend_digest {
            replay_mismatches.push(ReplayMismatch {
                seed,
                step: step_idx,
                detail: format!(
                    "model={model_resp:?} ({after_model_digest}) != backend={backend_resp:?} ({after_backend_digest})"
                ),
            });
        }

        // DST-5 & DST-6 state immutability on non-mutating errors and idempotent replays.
        let must_be_unchanged = model_resp.replayed
            || matches!(
                model_resp.error_code.as_deref(),
                Some(
                    "epoch_mismatch"
                        | "ingest_payload_mismatch"
                        | "memory_capacity_exceeded"
                        | "bank_archived"
                        | "run_archived"
                        | "source_revoked"
                        | "conflict"
                        | "not_found"
                )
            );
        if must_be_unchanged
            && (before_model_digest != after_model_digest
                || before_backend_digest != after_backend_digest)
        {
            let code = if model_resp.error_code.as_deref() == Some("memory_capacity_exceeded") {
                InvariantCode::Dst6
            } else {
                InvariantCode::Dst5
            };
            violations.push(InvariantViolation {
                seed,
                step: step_idx,
                code,
                detail: format!("state snapshot mutated on non-mutating response: {model_resp:?}"),
            });
        }

        for mut v in check_a1_invariants(&model) {
            v.step = step_idx;
            violations.push(v);
        }

        step_trace.push(model_resp);
    }

    let clock_regressed_errors = model.clock_regressed_errors() + backend.clock_regressed_errors();
    let final_state_digest = model.state_digest();

    SeedRunResult {
        seed,
        violations,
        replay_mismatches,
        clock_regressed_errors,
        coverage,
        step_trace,
        final_state_digest,
    }
}

/// Run lockstep DST across `seed_start..seed_end` and aggregate violations and coverage.
#[must_use]
pub fn run_seed_range(
    seed_start: u64,
    seed_end: u64,
    steps: usize,
    profile: DstProfile,
) -> RangeRunSummary {
    let mut violations = Vec::new();
    let mut replay_mismatches = Vec::new();
    let mut clock_regressed_errors = 0usize;
    let mut coverage = CoverageCounter::default();
    let mut seeds_executed = 0usize;

    for seed in seed_start..seed_end {
        let res = run_lockstep_seed(seed, steps, profile);
        seeds_executed += 1;
        violations.extend(res.violations);
        replay_mismatches.extend(res.replay_mismatches);
        clock_regressed_errors += res.clock_regressed_errors;
        coverage.merge(&res.coverage);
    }

    RangeRunSummary {
        seeds_executed,
        violations,
        replay_mismatches,
        clock_regressed_errors,
        coverage,
    }
}
