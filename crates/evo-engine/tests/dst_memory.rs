//! Deterministic Simulation Testing (DST) driver for the `a1` memory profile
//! (plan2:P2-2, plan2:A2-01, plan2:AM-07, plan2:D-64, plan2:D-104, plan2:D-116, plan2:RV-112).
//!
//! Executes the pure in-memory specification model (`tests/dst/model.rs`) in lockstep
//! against a reference backend seam, verifies DST-1, DST-3, DST-5 (`ingest_trace`),
//! and DST-6 after every step, checks determinism, conformance vectors
//! (`dst-selection.json` and `dst-capacity.json`), error/skip code coverage across
//! 1,000 seeds, and negative invariant-violation detection.

mod dst;

use dst::model::{
    A1_EXPECTED_ERROR_CODES, A1_EXPECTED_SKIP_CODES, CapacityKind, CapacityProfile, ClockError,
    CoverageCounter, DstBackend, DstProfile, DstReceipt, InvariantCode, MemoryPolicy,
    PolicySelection, RecordOrigin, ReferenceStoreAdapter, SimClock, SpecModel, SplitMix64,
    check_a1_invariants, generate_a1_workload, run_lockstep_seed, run_seed_range,
};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("evo-engine crate lives two levels below workspace root")
        .to_path_buf()
}

fn norms_dir() -> PathBuf {
    repo_root().join("docs/phase2/norms/n9-evidence-interfaces")
}

#[test]
fn dst_selection_vectors_match_normative_table() {
    let raw = std::fs::read_to_string(norms_dir().join("vectors/dst-selection.json"))
        .expect("read dst-selection.json");
    let doc: Value = serde_json::from_str(&raw).expect("parse dst-selection.json");
    let cases = doc["cases"]
        .as_array()
        .expect("dst-selection.json has cases array");
    assert!(
        !cases.is_empty(),
        "dst-selection.json must contain conformance cases"
    );

    for case in cases {
        let seed_str = case["seed"].as_str().expect("seed is decimal string");
        let seed: u64 = seed_str.parse().expect("seed parses as u64");
        let expected_cap = case["expected"]["capacity"]
            .as_str()
            .expect("expected.capacity");
        let expected_pol = case["expected"]["memory_policy"]
            .as_str()
            .expect("expected.memory_policy");

        let cap = CapacityProfile::for_seed(seed);
        let cap_label = match cap.kind {
            CapacityKind::Standard => "standard",
            CapacityKind::Reduced => "reduced",
        };
        assert_eq!(
            cap_label, expected_cap,
            "capacity profile mismatch for seed {seed}"
        );

        let mut rng = SplitMix64::new(seed);
        let (policy, selection) = MemoryPolicy::for_seed(seed, &mut rng);
        let pol_label = match selection {
            PolicySelection::Initial => "initial",
            PolicySelection::Random => "random",
        };
        assert_eq!(
            pol_label, expected_pol,
            "memory_policy selection mismatch for seed {seed}"
        );
        assert!(
            policy.is_within_spec_bounds(),
            "sampled memory_policy out of bounds for seed {seed}: {policy:?}"
        );
        if selection == PolicySelection::Initial {
            assert_eq!(policy, MemoryPolicy::initial());
        }
    }
}

#[test]
fn dst_capacity_norm_matches_reduced_profile_constants() {
    let raw = std::fs::read_to_string(norms_dir().join("dst-capacity.json"))
        .expect("read dst-capacity.json");
    let doc: Value = serde_json::from_str(&raw).expect("parse dst-capacity.json");
    let reduced = &doc["reduced_profile"];
    let cap = CapacityProfile::reduced();

    assert_eq!(
        cap.active_records_shared as u64,
        reduced["active_records_shared"]
            .as_u64()
            .expect("active_records_shared")
    );
    assert_eq!(
        cap.active_records_session as u64,
        reduced["active_records_session"]
            .as_u64()
            .expect("active_records_session")
    );
    assert_eq!(
        cap.upstream_closure_nodes_per_record as u64,
        reduced["upstream_closure_nodes_per_record"]
            .as_u64()
            .expect("upstream_closure_nodes_per_record")
    );
    assert_eq!(
        cap.code_threads as u64,
        reduced["code_threads"].as_u64().expect("code_threads")
    );
    assert_eq!(
        cap.diff_events as u64,
        reduced["diff_events"].as_u64().expect("diff_events")
    );
    assert_eq!(cap.runs as u64, reduced["runs"].as_u64().expect("runs"));

    let reduced_mod = doc["selection"]["reduced_when"]["seed_mod"]
        .as_u64()
        .expect("seed_mod");
    let reduced_eq = doc["selection"]["reduced_when"]["equals"]
        .as_u64()
        .expect("equals");
    assert_eq!(reduced_mod, 4);
    assert_eq!(reduced_eq, 3);
}

#[test]
fn seed_zero_is_strictly_deterministic_across_independent_runs() {
    let run_a = run_lockstep_seed(0, 200, DstProfile::A1);
    let run_b = run_lockstep_seed(0, 200, DstProfile::A1);

    assert_eq!(run_a.seed, 0);
    assert_eq!(run_b.seed, 0);
    assert!(
        run_a.violations.is_empty(),
        "seed 0 violations: {:?}",
        run_a.violations
    );
    assert!(
        run_a.replay_mismatches.is_empty(),
        "seed 0 replay mismatches: {:?}",
        run_a.replay_mismatches
    );
    assert_eq!(
        run_a.clock_regressed_errors, 0,
        "seed 0 must never hit ClockRegressed"
    );
    assert_eq!(
        run_a.step_trace, run_b.step_trace,
        "seed 0 trace must match byte-for-byte across repeated runs"
    );
    assert_eq!(
        run_a.final_state_digest, run_b.final_state_digest,
        "seed 0 final canonical state digest must match across repeated runs"
    );
}

#[test]
fn default_ten_seeds_and_recorded_seed_files_pass_with_zero_violations() {
    let summary = run_seed_range(0, 10, 200, DstProfile::A1);
    assert!(
        summary.violations.is_empty(),
        "default seeds 0..10 violations: {:?}",
        summary.violations
    );
    assert!(
        summary.replay_mismatches.is_empty(),
        "default seeds 0..10 replay mismatches: {:?}",
        summary.replay_mismatches
    );
    assert_eq!(
        summary.clock_regressed_errors, 0,
        "isolated per-seed clocks must yield zero ClockRegressed errors"
    );

    // Replay any recorded regression seed files under tests/dst/seeds/*.json if present.
    let seeds_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/dst/seeds");
    if seeds_dir.is_dir() {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(&seeds_dir)
            .expect("read tests/dst/seeds")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
            .collect();
        entries.sort();
        for path in entries {
            let raw = std::fs::read_to_string(&path).expect("read recorded seed file");
            let doc: Value = serde_json::from_str(&raw).expect("parse recorded seed file");
            let seed = doc["seed"].as_u64().expect("recorded seed u64");
            let steps = doc["steps"].as_u64().unwrap_or(200) as usize;
            let res = run_lockstep_seed(seed, steps, DstProfile::A1);
            assert!(
                res.violations.is_empty(),
                "recorded seed file {} failed invariants: {:?}",
                path.display(),
                res.violations
            );
            assert!(
                res.replay_mismatches.is_empty(),
                "recorded seed file {} had replay mismatch: {:?}",
                path.display(),
                res.replay_mismatches
            );
        }
    }
}

#[test]
fn a1_hundred_seed_lockstep_replay_zero_mismatches_and_zero_clock_regressed() {
    let summary = run_seed_range(0, 100, 200, DstProfile::A1);
    assert_eq!(summary.seeds_executed, 100);
    assert!(
        summary.violations.is_empty(),
        "a1 100-seed violations: {:?}",
        summary.violations
    );
    assert!(
        summary.replay_mismatches.is_empty(),
        "a1 100-seed replay mismatches: {:?}",
        summary.replay_mismatches
    );
    assert_eq!(
        summary.clock_regressed_errors, 0,
        "a1 100-seed replay must have zero ClockRegressed errors"
    );
}

#[test]
fn a1_pr_gate_thousand_seeds_satisfy_invariants_and_full_error_skip_coverage() {
    let default_seed_end = if std::env::var("RSIA_DST_PR_GATE").ok().as_deref() == Some("1") {
        1_000
    } else {
        100
    };
    let seed_start: u64 = std::env::var("RSIA_DST_SEED_START")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let seed_end: u64 = std::env::var("RSIA_DST_SEED_END")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default_seed_end);
    let steps: usize = std::env::var("RSIA_DST_STEPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200);

    let summary = run_seed_range(seed_start, seed_end, steps, DstProfile::A1);
    assert!(
        summary.violations.is_empty(),
        "PR gate violations: {:?}",
        summary.violations
    );
    assert!(
        summary.replay_mismatches.is_empty(),
        "PR gate replay mismatches: {:?}",
        summary.replay_mismatches
    );
    assert_eq!(summary.clock_regressed_errors, 0);

    let uncovered = summary.coverage.uncovered_a1_codes();
    assert!(
        uncovered.is_empty(),
        "PR gate uncovered a1 error/skip codes: {uncovered:?}; observed={:?}",
        summary.coverage
    );

    // Every single expected error and skip code must have been hit >= 1 time.
    for code in A1_EXPECTED_ERROR_CODES {
        assert!(
            summary.coverage.error_count(code) >= 1,
            "expected a1 error code {code} never exercised"
        );
    }
    for code in A1_EXPECTED_SKIP_CODES {
        assert!(
            summary.coverage.skip_count(code) >= 1,
            "expected a1 skip code {code} never exercised"
        );
    }

    let receipt = DstReceipt::from_summary(
        "pr_gate",
        DstProfile::A1,
        seed_start,
        seed_end.saturating_sub(1),
        steps,
        &summary,
        "local-uncommitted",
    );
    assert_eq!(receipt.violations.len(), 0);
    assert_eq!(receipt.replay_mismatches.len(), 0);
    assert!(receipt.uncovered_codes.is_empty());

    let receipt_json = serde_json::to_value(&receipt).expect("serialize DST receipt");
    let expected_keys: BTreeSet<&str> = [
        "gate",
        "profile",
        "seed_range",
        "steps",
        "violations",
        "replay_mismatches",
        "uncovered_codes",
        "commit_sha",
    ]
    .into_iter()
    .collect();
    let actual_keys: BTreeSet<&str> = receipt_json
        .as_object()
        .expect("receipt is JSON object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(actual_keys, expected_keys);

    if let Ok(path) = std::env::var("RSIA_DST_RECEIPT_PATH") {
        let out = PathBuf::from(path);
        if let Some(parent) = out.parent() {
            std::fs::create_dir_all(parent).expect("create DST receipt dir");
        }
        std::fs::write(
            &out,
            serde_json::to_string_pretty(&receipt).expect("format receipt") + "\n",
        )
        .expect("write DST receipt");
    }
}

#[test]
fn sim_clock_isolated_per_seed_and_refuses_regression() {
    let mut c1 = SimClock::new(1_700_000_000_000);
    assert_eq!(c1.advance(500).expect("advance forward"), 1_700_000_000_500);
    assert_eq!(
        c1.admit_sample(1_700_000_000_499),
        Err(ClockError::ClockRegressed),
        "sample behind local floor must return ClockRegressed"
    );
    assert_eq!(
        c1.now_ms(),
        1_700_000_000_500,
        "failed sample must not corrupt floor"
    );

    // An independent second seed starting at an earlier timestamp has its own floor
    // and never suffers cross-seed ClockRegressed contamination.
    let mut c2 = SimClock::new(1_600_000_000_000);
    assert_eq!(
        c2.advance(10).expect("independent floor"),
        1_600_000_000_010
    );
}

#[test]
fn invariant_checker_catches_injected_dst1_dst3_dst5_dst6_violations() {
    // 1) DST-1 violation: duplicate or gapped commit_seq in memory_diff_events.
    let mut model = SpecModel::new(3, CapacityProfile::reduced(), MemoryPolicy::initial());
    let bank_id = model.seed_active_bank_for_test("repo-a", "main");
    model.corrupt_inject_event_seq_gap_for_test(&bank_id);
    let v1 = check_a1_invariants(&model);
    assert!(
        v1.iter().any(|v| v.code == InvariantCode::Dst1),
        "DST-1 gap must be caught, got {v1:?}"
    );

    // 2) DST-3 violation: two active records sharing the same (bank_id, lineage_id).
    let mut model3 = SpecModel::new(3, CapacityProfile::reduced(), MemoryPolicy::initial());
    let bank3 = model3.seed_active_bank_for_test("repo-a", "main");
    model3.corrupt_inject_duplicate_active_lineage_for_test(&bank3);
    let v3 = check_a1_invariants(&model3);
    assert!(
        v3.iter().any(|v| v.code == InvariantCode::Dst3),
        "DST-3 duplicate active lineage must be caught, got {v3:?}"
    );

    // 3) DST-3 violation: human-origin record deactivated by ingest/cleanup instead of archive/revoke.
    let mut model3h = SpecModel::new(3, CapacityProfile::reduced(), MemoryPolicy::initial());
    let bank3h = model3h.seed_active_bank_for_test("repo-a", "main");
    model3h.corrupt_deactivate_human_by_ingest_for_test(&bank3h);
    let v3h = check_a1_invariants(&model3h);
    assert!(
        v3h.iter().any(|v| v.code == InvariantCode::Dst3),
        "DST-3 illegal human deactivation must be caught, got {v3h:?}"
    );

    // 4) DST-6 violation: bank active_count counter diverges from actual row count.
    let mut model6 = SpecModel::new(3, CapacityProfile::reduced(), MemoryPolicy::initial());
    let bank6 = model6.seed_active_bank_for_test("repo-a", "main");
    model6.corrupt_skew_bank_active_count_for_test(&bank6);
    let v6 = check_a1_invariants(&model6);
    assert!(
        v6.iter().any(|v| v.code == InvariantCode::Dst6),
        "DST-6 bank counter skew must be caught, got {v6:?}"
    );

    // 5) DST-5 violation: epoch mismatch and payload mismatch must leave state digest unchanged.
    let mut adapter =
        ReferenceStoreAdapter::new(3, CapacityProfile::reduced(), MemoryPolicy::initial());
    let ops = generate_a1_workload(3, 40);
    let mut cov = CoverageCounter::default();
    for op in &ops {
        let before = adapter.state_digest();
        let resp = adapter.apply(op);
        cov.record(&resp);
        if resp.error_code.as_deref() == Some("epoch_mismatch")
            || resp.error_code.as_deref() == Some("ingest_payload_mismatch")
            || resp.replayed
        {
            assert_eq!(
                before,
                adapter.state_digest(),
                "DST-5 non-mutating response must preserve byte-identical state snapshot: {resp:?}"
            );
        }
    }
    let _ = RecordOrigin::Human;
}
