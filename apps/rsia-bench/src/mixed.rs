//! Multi-actor mixed four-tool HTTP benchmark (`plan2:MT-02`, `plan2:D-45`,
//! `plan2:AM-43`, `plan2:MT-08`).
//!
//! Communicates strictly over loopback HTTP (`127.0.0.1` or `[::1]`) against a
//! running `rsia serve` instance and never opens a SQLite data directory.
//! Reports machine metadata, CPU core count, sample counts, per-tool and
//! overall latency percentiles (`p50`/`p95`/`p99`/`max`), attribution checks,
//! and replay consistency. By default, exit status enforces completion and
//! functional/report self-consistency without gating CI on wall-clock 500 ms;
//! pass `--enforce-thresholds` for local threshold gating.

use crate::{
    HttpClient, LoopbackEndpoint, RESPONSE_MAX_BYTES, finite_json_ms, json_escape, nearest_rank_ms,
    next_flag_value, parse_loopback_endpoint, parse_positive_finite_f64, read_token_file,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Mutex;
use std::thread;
use std::time::Instant;

const MIN_MIXED_REQUESTS: usize = 2_000;
const DEFAULT_MIXED_REQUESTS: usize = MIN_MIXED_REQUESTS;
const DEFAULT_PREPARE_KEYS: usize = 300;
const MAX_PREPARE_KEYS: usize = 9_000;
const DEFAULT_PREPARE_P95_LIMIT_MS: f64 = 500.0;
const DEFAULT_KEY_PREFIX: &str = "bench-m";
const MAX_AGENTS: usize = 8;
const MAX_CONCURRENCY: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MixedOp {
    Prepare,
    Feedback,
    Propose,
    Inspect,
}

/// 8-slot cycle achieving exact 4:2:1:1 ratio (`prepare:feedback:propose:inspect`)
/// while placing `Prepare` in slots 0..3 so up to 3 actors all prepare before
/// their first dependent call.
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

#[derive(Debug, Clone)]
struct MixedArgs {
    endpoint: LoopbackEndpoint,
    agent_tokens: Vec<String>,
    requests: usize,
    prepare_keys: usize,
    key_prefix: String,
    concurrency: usize,
    prepare_p95_limit_ms: f64,
    enforce_thresholds: bool,
}

#[derive(Debug, Clone)]
struct ActorPlan {
    actor_index: usize,
    token: String,
    authenticated_actor: Option<String>,
    key_cap: usize,
    ops: Vec<MixedOp>,
}

#[derive(Debug, Default)]
struct ToolSamples {
    requests: usize,
    successes: usize,
    failures: usize,
    new_runs: usize,
    replays: usize,
    latencies_ms: Vec<f64>,
}

impl ToolSamples {
    fn extend_from(&mut self, other: ToolSamples) {
        self.requests += other.requests;
        self.successes += other.successes;
        self.failures += other.failures;
        self.new_runs += other.new_runs;
        self.replays += other.replays;
        self.latencies_ms.extend(other.latencies_ms);
    }

    fn summary_json(&self, include_prepare_breakdown: bool) -> Value {
        let p50 = nearest_rank_ms(&self.latencies_ms, self.failures, 50);
        let p95 = nearest_rank_ms(&self.latencies_ms, self.failures, 95);
        let p99 = nearest_rank_ms(&self.latencies_ms, self.failures, 99);
        let max = compute_max_ms(&self.latencies_ms, self.failures);
        if include_prepare_breakdown {
            json!({
                "requests": self.requests,
                "successes": self.successes,
                "failures": self.failures,
                "new_runs": self.new_runs,
                "replays": self.replays,
                "p50_ms": finite_json_ms(p50),
                "p95_ms": finite_json_ms(p95),
                "p99_ms": finite_json_ms(p99),
                "max_ms": finite_json_ms(max),
            })
        } else {
            json!({
                "requests": self.requests,
                "successes": self.successes,
                "failures": self.failures,
                "p50_ms": finite_json_ms(p50),
                "p95_ms": finite_json_ms(p95),
                "p99_ms": finite_json_ms(p99),
                "max_ms": finite_json_ms(max),
            })
        }
    }
}

#[derive(Debug)]
struct ActorOutcome {
    actor_index: usize,
    authenticated_actor: Option<String>,
    requests: usize,
    prepare_requests: usize,
    feedback_requests: usize,
    propose_requests: usize,
    inspect_requests: usize,
    distinct_runs: usize,
    seen_run_ids: BTreeSet<String>,
    failures: usize,
    shape_violations: usize,
    response_size_violations: usize,
    attribution_mismatches: usize,
    replay_mismatches: usize,
    duplicate_run_ids: usize,
    retries: usize,
    max_response_bytes: usize,
    prepare: ToolSamples,
    feedback: ToolSamples,
    propose: ToolSamples,
    inspect: ToolSamples,
}

#[derive(Debug)]
struct MixedStats {
    actors: usize,
    concurrency: usize,
    requests: usize,
    prepare_key_pool: usize,
    distinct_runs_created: usize,
    prepare_replays: usize,
    successes: usize,
    failures: usize,
    shape_violations: usize,
    response_size_violations: usize,
    attribution_mismatches: usize,
    replay_mismatches: usize,
    duplicate_run_ids: usize,
    retries: usize,
    max_response_bytes: usize,
    elapsed_ms: f64,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    max_ms: f64,
    prepare_p95_ms: f64,
    prepare: ToolSamples,
    feedback: ToolSamples,
    propose: ToolSamples,
    inspect: ToolSamples,
    by_actor: Vec<ActorOutcome>,
    ratio_exact: bool,
}

#[derive(Debug, PartialEq)]
struct MixedEvaluation {
    insufficient_samples: bool,
    prepare_p95_within_limit: bool,
    functional_ok: bool,
    thresholds_met: bool,
    failure_reasons: Vec<String>,
}

fn compute_max_ms(latencies_ms: &[f64], failures: usize) -> f64 {
    if latencies_ms.is_empty() && failures == 0 {
        f64::NAN
    } else if failures > 0 {
        f64::INFINITY
    } else {
        latencies_ms.iter().copied().fold(0.0_f64, f64::max)
    }
}

fn validate_key_prefix(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > 32 {
        return Err("--key-prefix must be 1..=32 ASCII characters".to_owned());
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("--key-prefix must contain only ASCII [A-Za-z0-9_-]".to_owned());
    }
    Ok(raw.to_owned())
}

/// Count global `(prepare, feedback, propose, inspect)` operations for `requests`.
pub(crate) fn global_op_counts(requests: usize) -> [usize; 4] {
    let mut counts = [0usize; 4];
    for g in 0..requests {
        match MIXED_CYCLE[g % MIXED_CYCLE.len()] {
            MixedOp::Prepare => counts[0] += 1,
            MixedOp::Feedback => counts[1] += 1,
            MixedOp::Propose => counts[2] += 1,
            MixedOp::Inspect => counts[3] += 1,
        }
    }
    counts
}

/// Partition `requests` across `num_actors` with exact 4:2:1:1 global counts
/// whenever `requests` is a multiple of 8, dealing every tool type evenly
/// across all actors regardless of `gcd(num_actors, 8)` so no actor is starved
/// of `Prepare` (e.g., for 2, 4, 6, or 8 actors), and starting each actor with
/// `Prepare` whenever it receives at least one `Prepare`.
pub(crate) fn build_actor_schedules(requests: usize, num_actors: usize) -> Vec<Vec<MixedOp>> {
    let global = global_op_counts(requests);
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

/// Distribute `prepare_keys` evenly across `num_actors`.
pub(crate) fn distribute_key_caps(prepare_keys: usize, num_actors: usize) -> Vec<usize> {
    let base = prepare_keys / num_actors;
    let rem = prepare_keys % num_actors;
    (0..num_actors)
        .map(|idx| base + usize::from(idx < rem))
        .collect()
}

fn is_ratio_exact(prepare: usize, feedback: usize, propose: usize, inspect: usize) -> bool {
    let total = prepare + feedback + propose + inspect;
    if total == 0 || !total.is_multiple_of(8) {
        return false;
    }
    let unit = total / 8;
    prepare == unit * 4 && feedback == unit * 2 && propose == unit && inspect == unit
}

/// Preflight every configured actor token via `GET /v2/health` to verify
/// reachability, role (`agent` in multi-identity mode), and distinct actors.
fn preflight_actors(
    endpoint: &LoopbackEndpoint,
    tokens: &[String],
) -> Result<Vec<Option<String>>, String> {
    let mut resolved = Vec::with_capacity(tokens.len());
    let mut seen_actors: BTreeSet<String> = BTreeSet::new();

    for (idx, token) in tokens.iter().enumerate() {
        let mut client = HttpClient::new(endpoint.clone(), token.clone());
        let (resp, _) = client
            .get_json("/v2/health")
            .map_err(|(err, _)| format!("actor {idx} preflight GET /v2/health failed: {err}"))?;
        if resp.status != 200 {
            return Err(format!(
                "actor {idx} preflight GET /v2/health returned HTTP {}",
                resp.status
            ));
        }
        if resp.exceeded_read_cap || resp.body_bytes > RESPONSE_MAX_BYTES {
            return Err(format!(
                "actor {idx} preflight GET /v2/health exceeded response size limit"
            ));
        }
        let body: Value = serde_json::from_slice(&resp.body)
            .map_err(|_| format!("actor {idx} preflight GET /v2/health returned invalid JSON"))?;
        let obj = body
            .as_object()
            .ok_or_else(|| format!("actor {idx} preflight GET /v2/health was not a JSON object"))?;
        let caller = obj.get("caller").unwrap_or(&Value::Null);
        if caller.is_null() {
            if tokens.len() > 1 {
                return Err(
                    "multi-actor benchmark requires multi-identity rsia serve (caller was null)"
                        .to_owned(),
                );
            }
            resolved.push(None);
        } else {
            let caller_obj = caller.as_object().ok_or_else(|| {
                format!("actor {idx} preflight GET /v2/health caller was not an object")
            })?;
            let role = caller_obj
                .get("role")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("actor {idx} preflight missing caller.role"))?;
            if role != "agent" {
                return Err(format!(
                    "actor {idx} token has role {role:?}; mixed benchmark requires role \"agent\""
                ));
            }
            let actor_name = caller_obj
                .get("actor")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("actor {idx} preflight missing caller.actor"))?;
            if !seen_actors.insert(actor_name.to_owned()) {
                return Err(format!(
                    "duplicate authenticated actor {actor_name:?} across multiple token files"
                ));
            }
            resolved.push(Some(actor_name.to_owned()));
        }
    }
    Ok(resolved)
}

struct ActorRunner {
    plan: ActorPlan,
    key_prefix: String,
    client: HttpClient,
    observed_single_owner: Option<String>,
    /// Key slot -> `(run_id, snapshot_id)`.
    key_cache: BTreeMap<usize, (String, String)>,
    /// Observed `run_id` -> first key slot that produced it (for intra-actor
    /// deduplication and collision detection).
    run_id_to_slot: BTreeMap<String, usize>,
    /// Ordered list of `(run_id, snapshot_id)` created by this actor.
    prepared_runs: Vec<(String, String)>,
    prepare_seq: usize,
    feedback_seq: usize,
    propose_seq: usize,
    inspect_seq: usize,
    failures: usize,
    shape_violations: usize,
    response_size_violations: usize,
    attribution_mismatches: usize,
    replay_mismatches: usize,
    duplicate_run_ids: usize,
    retries: usize,
    max_response_bytes: usize,
    prepare: ToolSamples,
    feedback: ToolSamples,
    propose: ToolSamples,
    inspect: ToolSamples,
}

impl ActorRunner {
    fn new(endpoint: LoopbackEndpoint, plan: ActorPlan, key_prefix: String) -> Self {
        let client = HttpClient::new(endpoint, plan.token.clone());
        Self {
            plan,
            key_prefix,
            client,
            observed_single_owner: None,
            key_cache: BTreeMap::new(),
            run_id_to_slot: BTreeMap::new(),
            prepared_runs: Vec::new(),
            prepare_seq: 0,
            feedback_seq: 0,
            propose_seq: 0,
            inspect_seq: 0,
            failures: 0,
            shape_violations: 0,
            response_size_violations: 0,
            attribution_mismatches: 0,
            replay_mismatches: 0,
            duplicate_run_ids: 0,
            retries: 0,
            max_response_bytes: 0,
            prepare: ToolSamples::default(),
            feedback: ToolSamples::default(),
            propose: ToolSamples::default(),
            inspect: ToolSamples::default(),
        }
    }

    fn check_owner(&mut self, owner: &str) -> bool {
        if let Some(expected) = &self.plan.authenticated_actor {
            owner == expected
        } else if let Some(prev) = &self.observed_single_owner {
            owner == prev
        } else {
            self.observed_single_owner = Some(owner.to_owned());
            true
        }
    }

    fn execute_op(&mut self, op: MixedOp) {
        match op {
            MixedOp::Prepare => self.exec_prepare(),
            MixedOp::Feedback => self.exec_feedback(),
            MixedOp::Propose => self.exec_propose(),
            MixedOp::Inspect => self.exec_inspect(),
        }
    }

    fn exec_prepare(&mut self) {
        let seq = self.prepare_seq;
        self.prepare_seq += 1;
        self.prepare.requests += 1;

        let slot = seq % self.plan.key_cap;
        let request_key = format!("{}-{}-{}", self.key_prefix, self.plan.actor_index, slot);
        let goal = format!(
            "mixed benchmark prepare actor {} key {}",
            self.plan.actor_index, slot
        );
        let body = format!(
            "{{\"request_key\":{},\"goal\":{},\"capabilities\":[\"fs_read\"]}}",
            json_escape(&request_key),
            json_escape(&goal)
        );

        let start = Instant::now();
        match self.client.post_json("/v1/tools/prepare", &body) {
            Ok((resp, req_retries)) => {
                self.retries += req_retries;
                let elapsed_ms = start.elapsed().as_secs_f64() * 1_000.0;
                self.max_response_bytes = self.max_response_bytes.max(resp.body_bytes);
                let size_bad = resp.exceeded_read_cap || resp.body_bytes > RESPONSE_MAX_BYTES;
                if size_bad {
                    self.response_size_violations += 1;
                }
                if resp.status != 200 || size_bad {
                    self.failures += 1;
                    self.prepare.failures += 1;
                    return;
                }
                let parsed = parse_prepare_response(&resp.body);
                let Ok((run_id, snapshot_id, owner)) = parsed else {
                    self.shape_violations += 1;
                    self.failures += 1;
                    self.prepare.failures += 1;
                    return;
                };
                if !self.check_owner(&owner) {
                    self.attribution_mismatches += 1;
                    self.failures += 1;
                    self.prepare.failures += 1;
                    return;
                }
                if let Some((cached_run, cached_snap)) = self.key_cache.get(&slot) {
                    if cached_run != &run_id || cached_snap != &snapshot_id {
                        self.replay_mismatches += 1;
                        self.failures += 1;
                        self.prepare.failures += 1;
                        return;
                    }
                    self.prepare.replays += 1;
                } else {
                    if self.run_id_to_slot.contains_key(&run_id) {
                        self.duplicate_run_ids += 1;
                        self.replay_mismatches += 1;
                        self.failures += 1;
                        self.prepare.failures += 1;
                        return;
                    }
                    self.run_id_to_slot.insert(run_id.clone(), slot);
                    self.key_cache
                        .insert(slot, (run_id.clone(), snapshot_id.clone()));
                    self.prepared_runs.push((run_id, snapshot_id));
                    self.prepare.new_runs += 1;
                }
                self.prepare.successes += 1;
                self.prepare.latencies_ms.push(elapsed_ms);
            }
            Err((_, req_retries)) => {
                self.retries += req_retries;
                self.failures += 1;
                self.prepare.failures += 1;
            }
        }
    }

    fn exec_feedback(&mut self) {
        let seq = self.feedback_seq;
        self.feedback_seq += 1;
        self.feedback.requests += 1;

        let Some((run_id, _)) = self
            .prepared_runs
            .get(seq % self.prepared_runs.len().max(1))
            .cloned()
        else {
            self.failures += 1;
            self.feedback.failures += 1;
            return;
        };

        let request_key = format!("{}-fb-{}-{}", self.key_prefix, self.plan.actor_index, seq);
        let details = format!(
            "mixed benchmark feedback actor {} seq {}",
            self.plan.actor_index, seq
        );
        let body = format!(
            "{{\"request_key\":{},\"run_id\":{},\"outcome\":\"success\",\"details\":{},\"failure_class\":\"unknown\"}}",
            json_escape(&request_key),
            json_escape(&run_id),
            json_escape(&details)
        );

        let start = Instant::now();
        match self.client.post_json("/v1/tools/feedback", &body) {
            Ok((resp, req_retries)) => {
                self.retries += req_retries;
                let elapsed_ms = start.elapsed().as_secs_f64() * 1_000.0;
                self.max_response_bytes = self.max_response_bytes.max(resp.body_bytes);
                let size_bad = resp.exceeded_read_cap || resp.body_bytes > RESPONSE_MAX_BYTES;
                if size_bad {
                    self.response_size_violations += 1;
                }
                if resp.status != 200 || size_bad {
                    self.failures += 1;
                    self.feedback.failures += 1;
                    return;
                }
                let Ok(owner) = parse_feedback_response(&resp.body, &run_id) else {
                    self.shape_violations += 1;
                    self.failures += 1;
                    self.feedback.failures += 1;
                    return;
                };
                if !self.check_owner(&owner) {
                    self.attribution_mismatches += 1;
                    self.failures += 1;
                    self.feedback.failures += 1;
                    return;
                }
                self.feedback.successes += 1;
                self.feedback.latencies_ms.push(elapsed_ms);
            }
            Err((_, req_retries)) => {
                self.retries += req_retries;
                self.failures += 1;
                self.feedback.failures += 1;
            }
        }
    }

    fn exec_propose(&mut self) {
        let seq = self.propose_seq;
        self.propose_seq += 1;
        self.propose.requests += 1;

        let Some((run_id, snapshot_id)) = self
            .prepared_runs
            .get(seq % self.prepared_runs.len().max(1))
            .cloned()
        else {
            self.failures += 1;
            self.propose.failures += 1;
            return;
        };

        let request_key = format!("{}-prop-{}-{}", self.key_prefix, self.plan.actor_index, seq);
        let hypothesis = format!(
            "mixed benchmark hypothesis actor {} seq {}",
            self.plan.actor_index, seq
        );
        let content = format!(
            "mixed benchmark skill actor {} seq {}",
            self.plan.actor_index, seq
        );
        let body = format!(
            "{{\"request_key\":{},\"run_id\":{},\"kind\":\"skill\",\"parent_snapshot\":{},\"hypothesis\":{},\"applicability\":\"read-only benchmark probes\",\"counterexample\":\"mutating production state\",\"content\":{},\"required_capabilities\":[\"fs_read\"],\"evidence_refs\":[]}}",
            json_escape(&request_key),
            json_escape(&run_id),
            json_escape(&snapshot_id),
            json_escape(&hypothesis),
            json_escape(&content)
        );

        let start = Instant::now();
        match self.client.post_json("/v1/tools/propose", &body) {
            Ok((resp, req_retries)) => {
                self.retries += req_retries;
                let elapsed_ms = start.elapsed().as_secs_f64() * 1_000.0;
                self.max_response_bytes = self.max_response_bytes.max(resp.body_bytes);
                let size_bad = resp.exceeded_read_cap || resp.body_bytes > RESPONSE_MAX_BYTES;
                if size_bad {
                    self.response_size_violations += 1;
                }
                if resp.status != 200 || size_bad {
                    self.failures += 1;
                    self.propose.failures += 1;
                    return;
                }
                let Ok(owner) = parse_propose_response(&resp.body) else {
                    self.shape_violations += 1;
                    self.failures += 1;
                    self.propose.failures += 1;
                    return;
                };
                if !self.check_owner(&owner) {
                    self.attribution_mismatches += 1;
                    self.failures += 1;
                    self.propose.failures += 1;
                    return;
                }
                self.propose.successes += 1;
                self.propose.latencies_ms.push(elapsed_ms);
            }
            Err((_, req_retries)) => {
                self.retries += req_retries;
                self.failures += 1;
                self.propose.failures += 1;
            }
        }
    }

    fn exec_inspect(&mut self) {
        let seq = self.inspect_seq;
        self.inspect_seq += 1;
        self.inspect.requests += 1;

        let Some((run_id, _)) = self
            .prepared_runs
            .get(seq % self.prepared_runs.len().max(1))
            .cloned()
        else {
            self.failures += 1;
            self.inspect.failures += 1;
            return;
        };

        let body = format!("{{\"kind\":\"run\",\"id\":{}}}", json_escape(&run_id));
        let start = Instant::now();
        match self.client.post_json("/v1/tools/inspect", &body) {
            Ok((resp, req_retries)) => {
                self.retries += req_retries;
                let elapsed_ms = start.elapsed().as_secs_f64() * 1_000.0;
                self.max_response_bytes = self.max_response_bytes.max(resp.body_bytes);
                let size_bad = resp.exceeded_read_cap || resp.body_bytes > RESPONSE_MAX_BYTES;
                if size_bad {
                    self.response_size_violations += 1;
                }
                if resp.status != 200 || size_bad {
                    self.failures += 1;
                    self.inspect.failures += 1;
                    return;
                }
                let Ok(owner) = parse_inspect_run_response(&resp.body, &run_id) else {
                    self.shape_violations += 1;
                    self.failures += 1;
                    self.inspect.failures += 1;
                    return;
                };
                if !self.check_owner(&owner) {
                    self.attribution_mismatches += 1;
                    self.failures += 1;
                    self.inspect.failures += 1;
                    return;
                }
                self.inspect.successes += 1;
                self.inspect.latencies_ms.push(elapsed_ms);
            }
            Err((_, req_retries)) => {
                self.retries += req_retries;
                self.failures += 1;
                self.inspect.failures += 1;
            }
        }
    }

    fn finish(self) -> ActorOutcome {
        ActorOutcome {
            actor_index: self.plan.actor_index,
            authenticated_actor: self.plan.authenticated_actor,
            requests: self.plan.ops.len(),
            prepare_requests: self.prepare.requests,
            feedback_requests: self.feedback.requests,
            propose_requests: self.propose.requests,
            inspect_requests: self.inspect.requests,
            distinct_runs: self.run_id_to_slot.len(),
            seen_run_ids: self.run_id_to_slot.into_keys().collect(),
            failures: self.failures,
            shape_violations: self.shape_violations,
            response_size_violations: self.response_size_violations,
            attribution_mismatches: self.attribution_mismatches,
            replay_mismatches: self.replay_mismatches,
            duplicate_run_ids: self.duplicate_run_ids,
            retries: self.retries,
            max_response_bytes: self.max_response_bytes,
            prepare: self.prepare,
            feedback: self.feedback,
            propose: self.propose,
            inspect: self.inspect,
        }
    }
}

fn parse_prepare_response(body: &[u8]) -> Result<(String, String, String), &'static str> {
    let val: Value = serde_json::from_slice(body).map_err(|_| "invalid_json")?;
    let run = val
        .as_object()
        .and_then(|o| o.get("run"))
        .and_then(Value::as_object)
        .ok_or("missing_run")?;
    let id = run
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("missing_run_id")?;
    let snapshot_id = run
        .get("snapshot_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("missing_snapshot_id")?;
    let owner = run
        .get("owner")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("missing_run_owner")?;
    Ok((id.to_owned(), snapshot_id.to_owned(), owner.to_owned()))
}

fn parse_feedback_response(body: &[u8], expected_run_id: &str) -> Result<String, &'static str> {
    let val: Value = serde_json::from_slice(body).map_err(|_| "invalid_json")?;
    let obj = val.as_object().ok_or("non_object")?;
    let _id = obj
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("missing_feedback_id")?;
    if let Some(run_id) = obj.get("run_id").and_then(Value::as_str)
        && run_id != expected_run_id
    {
        return Err("mismatched_feedback_run_id");
    }
    let owner = obj
        .get("owner")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("missing_feedback_owner")?;
    Ok(owner.to_owned())
}

fn parse_propose_response(body: &[u8]) -> Result<String, &'static str> {
    let val: Value = serde_json::from_slice(body).map_err(|_| "invalid_json")?;
    let obj = val.as_object().ok_or("non_object")?;
    let _id = obj
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("missing_candidate_id")?;
    let owner = obj
        .get("owner")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("missing_candidate_owner")?;
    Ok(owner.to_owned())
}

fn parse_inspect_run_response(body: &[u8], expected_run_id: &str) -> Result<String, &'static str> {
    let val: Value = serde_json::from_slice(body).map_err(|_| "invalid_json")?;
    let obj = val.as_object().ok_or("non_object")?;
    let id = obj
        .get("id")
        .and_then(Value::as_str)
        .ok_or("missing_inspect_id")?;
    if id != expected_run_id {
        return Err("mismatched_inspect_id");
    }
    let owner = obj
        .get("owner")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("missing_inspect_owner")?;
    Ok(owner.to_owned())
}

fn run_mixed_workload(args: &MixedArgs, resolved_actors: Vec<Option<String>>) -> MixedStats {
    let num_actors = args.agent_tokens.len();
    let schedules = build_actor_schedules(args.requests, num_actors);
    let key_caps = distribute_key_caps(args.prepare_keys, num_actors);

    let plans: Vec<ActorPlan> = args
        .agent_tokens
        .iter()
        .cloned()
        .zip(resolved_actors)
        .zip(key_caps)
        .zip(schedules)
        .enumerate()
        .map(
            |(actor_index, (((token, authenticated_actor), key_cap), ops))| ActorPlan {
                actor_index,
                token,
                authenticated_actor,
                key_cap,
                ops,
            },
        )
        .collect();

    let wall_start = Instant::now();
    let mut outcomes: Vec<ActorOutcome> = if args.concurrency == 1 {
        // Interleave strictly round-robin across all actors on one thread.
        let mut runners: Vec<(ActorRunner, usize)> = plans
            .into_iter()
            .map(|plan| {
                (
                    ActorRunner::new(args.endpoint.clone(), plan, args.key_prefix.clone()),
                    0usize,
                )
            })
            .collect();
        loop {
            let mut progressed = false;
            for (runner, cursor) in &mut runners {
                if let Some(&op) = runner.plan.ops.get(*cursor) {
                    runner.execute_op(op);
                    *cursor += 1;
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
        runners.into_iter().map(|(r, _)| r.finish()).collect()
    } else {
        let queue = Mutex::new(VecDeque::from(plans));
        let results: Mutex<Vec<ActorOutcome>> = Mutex::new(Vec::with_capacity(num_actors));
        let worker_count = args.concurrency.min(num_actors);
        thread::scope(|scope| {
            for _ in 0..worker_count {
                scope.spawn(|| {
                    loop {
                        let next_plan = {
                            let mut guard = queue.lock().expect("actor plan queue poisoned");
                            guard.pop_front()
                        };
                        let Some(plan) = next_plan else {
                            break;
                        };
                        let ops = plan.ops.clone();
                        let mut runner =
                            ActorRunner::new(args.endpoint.clone(), plan, args.key_prefix.clone());
                        for op in ops {
                            runner.execute_op(op);
                        }
                        let outcome = runner.finish();
                        results
                            .lock()
                            .expect("actor outcome mutex poisoned")
                            .push(outcome);
                    }
                });
            }
        });
        results.into_inner().expect("actor outcome mutex poisoned")
    };
    let elapsed_ms = wall_start.elapsed().as_secs_f64() * 1_000.0;

    outcomes.sort_by_key(|o| o.actor_index);

    let mut prepare = ToolSamples::default();
    let mut feedback = ToolSamples::default();
    let mut propose = ToolSamples::default();
    let mut inspect = ToolSamples::default();
    let mut failures = 0usize;
    let mut shape_violations = 0usize;
    let mut response_size_violations = 0usize;
    let mut attribution_mismatches = 0usize;
    let mut replay_mismatches = 0usize;
    let mut duplicate_run_ids = 0usize;
    let mut retries = 0usize;
    let mut max_response_bytes = 0usize;
    let mut global_distinct_runs: BTreeSet<String> = BTreeSet::new();

    for outcome in &mut outcomes {
        failures += outcome.failures;
        shape_violations += outcome.shape_violations;
        response_size_violations += outcome.response_size_violations;
        attribution_mismatches += outcome.attribution_mismatches;
        replay_mismatches += outcome.replay_mismatches;
        duplicate_run_ids += outcome.duplicate_run_ids;
        retries += outcome.retries;
        max_response_bytes = max_response_bytes.max(outcome.max_response_bytes);
        for run_id in &outcome.seen_run_ids {
            if !global_distinct_runs.insert(run_id.clone()) {
                duplicate_run_ids += 1;
                replay_mismatches += 1;
            }
        }
        prepare.extend_from(std::mem::take(&mut outcome.prepare));
        feedback.extend_from(std::mem::take(&mut outcome.feedback));
        propose.extend_from(std::mem::take(&mut outcome.propose));
        inspect.extend_from(std::mem::take(&mut outcome.inspect));
    }
    let distinct_runs_created = global_distinct_runs.len();

    let mut all_latencies = Vec::with_capacity(
        prepare.latencies_ms.len()
            + feedback.latencies_ms.len()
            + propose.latencies_ms.len()
            + inspect.latencies_ms.len(),
    );
    all_latencies.extend_from_slice(&prepare.latencies_ms);
    all_latencies.extend_from_slice(&feedback.latencies_ms);
    all_latencies.extend_from_slice(&propose.latencies_ms);
    all_latencies.extend_from_slice(&inspect.latencies_ms);

    let p50_ms = nearest_rank_ms(&all_latencies, failures, 50);
    let p95_ms = nearest_rank_ms(&all_latencies, failures, 95);
    let p99_ms = nearest_rank_ms(&all_latencies, failures, 99);
    let max_ms = compute_max_ms(&all_latencies, failures);
    let prepare_p95_ms = nearest_rank_ms(&prepare.latencies_ms, prepare.failures, 95);
    let ratio_exact = is_ratio_exact(
        prepare.requests,
        feedback.requests,
        propose.requests,
        inspect.requests,
    );

    MixedStats {
        actors: num_actors,
        concurrency: args.concurrency,
        requests: args.requests,
        prepare_key_pool: args.prepare_keys,
        distinct_runs_created,
        prepare_replays: prepare.replays,
        successes: all_latencies.len(),
        failures,
        shape_violations,
        response_size_violations,
        attribution_mismatches,
        replay_mismatches,
        duplicate_run_ids,
        retries,
        max_response_bytes,
        elapsed_ms,
        p50_ms,
        p95_ms,
        p99_ms,
        max_ms,
        prepare_p95_ms,
        prepare,
        feedback,
        propose,
        inspect,
        by_actor: outcomes,
        ratio_exact,
    }
}

fn evaluate_mixed(stats: &MixedStats, prepare_p95_limit_ms: f64) -> MixedEvaluation {
    let insufficient_samples = stats.requests < MIN_MIXED_REQUESTS;
    let prepare_p95_within_limit = stats.prepare.failures == 0
        && stats.prepare.successes > 0
        && stats.prepare_p95_ms.is_finite()
        && stats.prepare_p95_ms <= prepare_p95_limit_ms;

    let mut functional_reasons = Vec::new();
    if stats.failures > 0 {
        functional_reasons.push("request_failures".to_owned());
    }
    if stats.shape_violations > 0 {
        functional_reasons.push("shape_violations".to_owned());
    }
    if stats.response_size_violations > 0 || stats.max_response_bytes > RESPONSE_MAX_BYTES {
        functional_reasons.push("response_size_violations".to_owned());
    }
    if stats.attribution_mismatches > 0 {
        functional_reasons.push("attribution_mismatches".to_owned());
    }
    if stats.replay_mismatches > 0 {
        functional_reasons.push("replay_mismatches".to_owned());
    }
    if stats.duplicate_run_ids > 0 {
        functional_reasons.push("duplicate_run_ids".to_owned());
    }
    let expected_sum = stats.prepare.requests
        + stats.feedback.requests
        + stats.propose.requests
        + stats.inspect.requests;
    if expected_sum != stats.requests || stats.successes + stats.failures != stats.requests {
        functional_reasons.push("accounting_inconsistent".to_owned());
    }
    let functional_ok = functional_reasons.is_empty();

    let mut failure_reasons = functional_reasons;
    if insufficient_samples {
        failure_reasons.push("insufficient_samples".to_owned());
    }
    if !prepare_p95_within_limit {
        failure_reasons.push("prepare_p95_exceeded".to_owned());
    }
    let thresholds_met = failure_reasons.is_empty();

    MixedEvaluation {
        insufficient_samples,
        prepare_p95_within_limit,
        functional_ok,
        thresholds_met,
        failure_reasons,
    }
}

pub(crate) fn run_mixed_cmd(args: &[String]) -> Result<ExitCode, String> {
    let mut endpoint_raw: Option<String> = None;
    let mut token_files: Vec<PathBuf> = Vec::new();
    let mut requests = DEFAULT_MIXED_REQUESTS;
    let mut prepare_keys = DEFAULT_PREPARE_KEYS;
    let mut key_prefix = DEFAULT_KEY_PREFIX.to_owned();
    let mut concurrency_opt: Option<usize> = None;
    let mut prepare_p95_limit_ms = DEFAULT_PREPARE_P95_LIMIT_MS;
    let mut enforce_thresholds = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => endpoint_raw = Some(next_flag_value(args, &mut i, "--endpoint")?),
            "--agent-token-file" => {
                token_files.push(PathBuf::from(next_flag_value(
                    args,
                    &mut i,
                    "--agent-token-file",
                )?));
            }
            "--requests" => {
                let raw = next_flag_value(args, &mut i, "--requests")?;
                requests = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --requests: {raw}"))?;
                if requests == 0 {
                    return Err("--requests must be >= 1".to_owned());
                }
            }
            "--prepare-keys" => {
                let raw = next_flag_value(args, &mut i, "--prepare-keys")?;
                prepare_keys = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --prepare-keys: {raw}"))?;
                if prepare_keys == 0 || prepare_keys > MAX_PREPARE_KEYS {
                    return Err(format!("--prepare-keys must be in 1..={MAX_PREPARE_KEYS}"));
                }
            }
            "--key-prefix" => {
                let raw = next_flag_value(args, &mut i, "--key-prefix")?;
                key_prefix = validate_key_prefix(&raw)?;
            }
            "--concurrency" => {
                let raw = next_flag_value(args, &mut i, "--concurrency")?;
                let val = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --concurrency: {raw}"))?;
                if val == 0 || val > MAX_CONCURRENCY {
                    return Err(format!("--concurrency must be in 1..={MAX_CONCURRENCY}"));
                }
                concurrency_opt = Some(val);
            }
            "--prepare-p95-limit-ms" => {
                let raw = next_flag_value(args, &mut i, "--prepare-p95-limit-ms")?;
                prepare_p95_limit_ms = parse_positive_finite_f64("--prepare-p95-limit-ms", &raw)?;
            }
            "--enforce-thresholds" => {
                enforce_thresholds = true;
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }

    let endpoint =
        parse_loopback_endpoint(&endpoint_raw.ok_or_else(|| "missing --endpoint".to_owned())?)?;
    if token_files.is_empty() || token_files.len() > MAX_AGENTS {
        return Err(format!(
            "provide 1..={MAX_AGENTS} --agent-token-file arguments"
        ));
    }
    let mut agent_tokens = Vec::with_capacity(token_files.len());
    let mut unique_tokens: BTreeSet<String> = BTreeSet::new();
    for path in &token_files {
        let tok = read_token_file(path)?;
        if !unique_tokens.insert(tok.clone()) {
            return Err("duplicate bearer token across --agent-token-file inputs".to_owned());
        }
        agent_tokens.push(tok);
    }

    let num_actors = agent_tokens.len();
    if requests < num_actors {
        return Err(format!(
            "--requests ({requests}) must be >= actor count ({num_actors})"
        ));
    }
    let global_prepare = global_op_counts(requests)[0];
    if global_prepare < num_actors {
        return Err(format!(
            "--requests ({requests}) yields only {global_prepare} prepare calls for {num_actors} actors; increase --requests"
        ));
    }
    if prepare_keys < num_actors {
        return Err(format!(
            "--prepare-keys ({prepare_keys}) must be >= actor count ({num_actors})"
        ));
    }
    let default_concurrency = num_actors.min(MAX_CONCURRENCY);
    let concurrency = concurrency_opt.unwrap_or(default_concurrency);
    if concurrency > num_actors {
        return Err(format!(
            "--concurrency ({concurrency}) must be <= actor count ({num_actors})"
        ));
    }

    let resolved_actors = preflight_actors(&endpoint, &agent_tokens)?;
    let parsed = MixedArgs {
        endpoint,
        agent_tokens,
        requests,
        prepare_keys,
        key_prefix,
        concurrency,
        prepare_p95_limit_ms,
        enforce_thresholds,
    };

    let stats = run_mixed_workload(&parsed, resolved_actors);
    let eval = evaluate_mixed(&stats, parsed.prepare_p95_limit_ms);
    let cpu_cores = thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let machine = format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH);

    let by_actor_json: Vec<Value> = stats
        .by_actor
        .iter()
        .map(|a| {
            json!({
                "actor_index": a.actor_index,
                "authenticated_actor": a.authenticated_actor,
                "requests": a.requests,
                "prepare_requests": a.prepare_requests,
                "feedback_requests": a.feedback_requests,
                "propose_requests": a.propose_requests,
                "inspect_requests": a.inspect_requests,
                "distinct_runs": a.distinct_runs,
                "failures": a.failures,
                "attribution_mismatches": a.attribution_mismatches,
                "replay_mismatches": a.replay_mismatches,
                "duplicate_run_ids": a.duplicate_run_ids,
            })
        })
        .collect();

    let report = json!({
        "report_kind": "mixed_benchmark",
        "contract_verdict": "not_evaluated",
        "functional_ok": eval.functional_ok,
        "thresholds_met": eval.thresholds_met,
        "failure_reasons": eval.failure_reasons,
        "load_profile": "a0c_mixed_v1",
        "actors": stats.actors,
        "concurrency": stats.concurrency,
        "requests": stats.requests,
        "min_mixed_requests": MIN_MIXED_REQUESTS,
        "insufficient_samples": eval.insufficient_samples,
        "prepare_key_pool": stats.prepare_key_pool,
        "distinct_runs_created": stats.distinct_runs_created,
        "prepare_replays": stats.prepare_replays,
        "successes": stats.successes,
        "failures": stats.failures,
        "shape_violations": stats.shape_violations,
        "response_size_violations": stats.response_size_violations,
        "attribution_mismatches": stats.attribution_mismatches,
        "replay_mismatches": stats.replay_mismatches,
        "duplicate_run_ids": stats.duplicate_run_ids,
        "retries": stats.retries,
        "max_response_bytes": stats.max_response_bytes,
        "elapsed_ms": finite_json_ms(stats.elapsed_ms),
        "p50_ms": finite_json_ms(stats.p50_ms),
        "p95_ms": finite_json_ms(stats.p95_ms),
        "p99_ms": finite_json_ms(stats.p99_ms),
        "max_ms": finite_json_ms(stats.max_ms),
        "by_tool": {
            "prepare": stats.prepare.summary_json(true),
            "feedback": stats.feedback.summary_json(false),
            "propose": stats.propose.summary_json(false),
            "inspect": stats.inspect.summary_json(false),
        },
        "by_actor": by_actor_json,
        "thresholds": {
            "prepare_p95_limit_ms": finite_json_ms(parsed.prepare_p95_limit_ms),
            "prepare_p95_within_limit": eval.prepare_p95_within_limit,
            "response_max_bytes_limit": RESPONSE_MAX_BYTES,
            "min_mixed_requests": MIN_MIXED_REQUESTS,
            "expected_ratio": "4:2:1:1",
            "ratio_exact": stats.ratio_exact,
        },
        "environment": {
            "machine": machine,
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "cpu_cores": cpu_cores,
            "debug_build": cfg!(debug_assertions),
        },
    });
    println!("{report}");

    let passed = if parsed.enforce_thresholds {
        eval.thresholds_met
    } else {
        eval.functional_ok
    };
    Ok(if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule_2000_three_actors_has_exact_4_2_1_1_and_starts_with_prepare() {
        let schedules = build_actor_schedules(2_000, 3);
        assert_eq!(schedules.len(), 3);
        assert_eq!(schedules[0].len(), 667);
        assert_eq!(schedules[1].len(), 667);
        assert_eq!(schedules[2].len(), 666);

        let mut counts = [0usize; 4];
        for actor_ops in &schedules {
            assert_eq!(actor_ops.first(), Some(&MixedOp::Prepare));
            for op in actor_ops {
                match op {
                    MixedOp::Prepare => counts[0] += 1,
                    MixedOp::Feedback => counts[1] += 1,
                    MixedOp::Propose => counts[2] += 1,
                    MixedOp::Inspect => counts[3] += 1,
                }
            }
        }
        assert_eq!(counts, [1_000, 500, 250, 250]);
        assert!(is_ratio_exact(counts[0], counts[1], counts[2], counts[3]));
    }

    #[test]
    fn schedule_five_actors_guarantees_each_actor_starts_with_prepare() {
        let schedules = build_actor_schedules(40, 5);
        for actor_ops in &schedules {
            assert_eq!(actor_ops.first(), Some(&MixedOp::Prepare));
        }
        let prep_total: usize = schedules
            .iter()
            .flatten()
            .filter(|op| **op == MixedOp::Prepare)
            .count();
        assert_eq!(prep_total, 20);
    }

    #[test]
    fn schedule_all_actor_counts_1_through_8_balanced_and_starts_with_prepare() {
        for num_actors in 1..=MAX_AGENTS {
            let schedules = build_actor_schedules(2_000, num_actors);
            assert_eq!(schedules.len(), num_actors);
            let mut global = [0usize; 4];
            let mut min_len = usize::MAX;
            let mut max_len = 0usize;
            for (idx, actor_ops) in schedules.iter().enumerate() {
                min_len = min_len.min(actor_ops.len());
                max_len = max_len.max(actor_ops.len());
                assert_eq!(
                    actor_ops.first(),
                    Some(&MixedOp::Prepare),
                    "num_actors={num_actors} actor={idx} must start with Prepare"
                );
                let mut local = [0usize; 4];
                for op in actor_ops {
                    let slot = match op {
                        MixedOp::Prepare => 0,
                        MixedOp::Feedback => 1,
                        MixedOp::Propose => 2,
                        MixedOp::Inspect => 3,
                    };
                    local[slot] += 1;
                    global[slot] += 1;
                }
                for (slot, &cnt) in local.iter().enumerate() {
                    assert!(
                        cnt > 0,
                        "num_actors={num_actors} actor={idx} starved of tool slot {slot}"
                    );
                }
            }
            assert!(
                max_len - min_len <= 1,
                "num_actors={num_actors} unbalanced: min={min_len} max={max_len}"
            );
            assert_eq!(global, [1_000, 500, 250, 250], "num_actors={num_actors}");
        }
    }

    #[test]
    fn key_caps_match_d45_for_three_and_one_actor() {
        assert_eq!(distribute_key_caps(300, 3), vec![100, 100, 100]);
        assert_eq!(distribute_key_caps(300, 1), vec![300]);
        assert_eq!(distribute_key_caps(10, 3), vec![4, 3, 3]);
    }

    #[test]
    fn validate_key_prefix_accepts_safe_and_rejects_bad() {
        assert_eq!(validate_key_prefix("bench-m").unwrap(), "bench-m");
        assert_eq!(validate_key_prefix("seq_01").unwrap(), "seq_01");
        for bad in ["", "a/b", "a b", "bad\"key", &"x".repeat(33)] {
            assert!(validate_key_prefix(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn response_parsers_reject_missing_or_mismatched_fields() {
        assert_eq!(
            parse_prepare_response(
                br#"{"run":{"id":"run-1","snapshot_id":"snap-1","owner":"agent-a"}}"#
            ),
            Ok(("run-1".into(), "snap-1".into(), "agent-a".into()))
        );
        assert!(
            parse_prepare_response(br#"{"run":{"id":"","snapshot_id":"s","owner":"a"}}"#).is_err()
        );
        assert!(
            parse_feedback_response(br#"{"id":"fb-1","run_id":"run-2","owner":"a"}"#, "run-1")
                .is_err()
        );
        assert_eq!(
            parse_feedback_response(br#"{"id":"fb-1","run_id":"run-1","owner":"a"}"#, "run-1"),
            Ok("a".into())
        );
        assert!(parse_propose_response(br#"{"id":"","owner":"a"}"#).is_err());
        assert!(parse_inspect_run_response(br#"{"id":"run-2","owner":"a"}"#, "run-1").is_err());
    }
}
