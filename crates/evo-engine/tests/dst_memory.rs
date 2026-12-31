//! Deterministic Simulation Testing (DST) driver for the `a1` memory profile
//! (plan2:A2-01, plan2:AM-07, plan2:AM-16, plan2:AM-50, plan2:D-36, plan2:D-64,
//! plan2:D-84, plan2:D-104, plan2:D-116, plan2:A1-05, plan2:A1-10, plan2:A1-13,
//! plan2:A1-17, plan2:A1-19, plan2:P1-3).
//!
//! Explicit scope boundaries:
//! - Real SQLite lockstep tests (`real_sqlite_*`) wire `RealSqliteBackend`
//!   (`Store::open_with_seams`, `Clock::injected`, `CapacityLimits`,
//!   `HostService::prepare_complete_with_meta`, `Session`, and `LifecycleStore`)
//!   into the generic `DstBackend` driver across all nine `a1` operations wired
//!   on trunk (`DstProfile::A1Trunk`).
//! - Three `a1` operations are not yet wired on trunk (`memory.records.archive`,
//!   `memory.cleanup.run`, and `memory_record` revocation cleanup), so full
//!   `plan2:A2-01` `a1` sign-off against real SQLite awaits those operations;
//!   `DstProfile::A1` tests continue exercising full `a1` invariants and
//!   permanent bad-backend faults against `ReferenceStoreAdapter`.
//! - Human-origin records are test-seeded via `A1Operation::SeedHumanRecord`
//!   because the `a1` profile does not include `memory.records.correct`.

mod dst;

use dst::model::{
    A1_EXPECTED_ERROR_CODES, A1_EXPECTED_SKIP_CODES, A1_TRUNK_EXPECTED_ERROR_CODES,
    A1_TRUNK_EXPECTED_SKIP_CODES, A1Operation, BackendError, BadBackendFault, BankState,
    CanonicalStateSnapshot, CapacityKind, CapacityProfile, ClockError, DstBackend, DstProfile,
    DstReceipt, FaultyBackend, IngestCandidate, InvariantCode, MAX_UPSTREAM_CLOSURE_NODES,
    MIN_RUN_ARCHIVE_AFTER_DAYS, MS_PER_DAY, MemoryPolicy, OpResponse, PolicySelection,
    RecordOrigin, RecordState, ReferenceStoreAdapter, SimClock, SpecModel, SplitMix64,
    check_a1_invariants, check_a1_invariants_on_snapshot, load_violation_seed_files,
    run_lockstep_seed, run_lockstep_seed_with_backend, run_lockstep_seed_with_clock_and_backend,
    run_seed_range, run_seed_range_with_clock_and_backend,
};
use dst::sqlite_backend::{RealSqliteBackend, real_sqlite_base_clock_ms};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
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

fn recorded_seeds_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/dst/seeds")
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rsia-dst-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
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
        cap.code_rounds, 20_000,
        "code_rounds must stay at standard 20,000 so code_threads=10 is not masked"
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
    let run_a = run_lockstep_seed(0, 200, DstProfile::A1, None);
    let run_b = run_lockstep_seed(0, 200, DstProfile::A1, None);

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
    assert!(
        run_a.backend_errors.is_empty(),
        "seed 0 backend errors: {:?}",
        run_a.backend_errors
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

/// Normal `cargo test` (without `RSIA_DST_PR_GATE=1`) runs seeds `0..10` plus every
/// recorded seed file in `tests/dst/seeds/`. With `RSIA_DST_PR_GATE=1`, runs seeds
/// `0..1000` and verifies 100% coverage of all `a1` error codes, skip codes,
/// `code_threads` saturation, `diff_events` saturation, and invalid `< 30` day rejections.
#[test]
fn a1_dst_suite_respects_seed_range_gate_and_replays_recorded_seeds() {
    let pr_gate = std::env::var("RSIA_DST_PR_GATE").ok().as_deref() == Some("1");
    let default_seed_end = if pr_gate { 1_000 } else { 10 };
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

    let seeds_dir = recorded_seeds_dir();
    let summary = run_seed_range(
        seed_start,
        seed_end,
        steps,
        DstProfile::A1,
        Some(&seeds_dir),
    );
    assert_eq!(
        summary.seeds_executed as u64,
        seed_end.saturating_sub(seed_start)
    );
    assert!(
        summary.violations.is_empty(),
        "DST violations in {seed_start}..{seed_end}: {:?}",
        summary.violations
    );
    assert!(
        summary.replay_mismatches.is_empty(),
        "DST replay mismatches in {seed_start}..{seed_end}: {:?}",
        summary.replay_mismatches
    );
    assert!(
        summary.backend_errors.is_empty(),
        "DST backend errors in {seed_start}..{seed_end}: {:?}",
        summary.backend_errors
    );
    // Holds trivially by construction for isolated in-memory SimClock instances;
    // retained for future real-storage clock-injection verification.
    assert_eq!(summary.clock_regressed_errors, 0);

    // Replay every recorded violation seed file in tests/dst/seeds/*.json.
    let recorded = load_violation_seed_files(&seeds_dir).expect("load tests/dst/seeds");
    for (path, rec) in recorded {
        let res = run_lockstep_seed(rec.seed, rec.steps, DstProfile::A1, Some(&seeds_dir));
        assert!(
            res.violations.is_empty(),
            "recorded seed {} ({}) failed invariants: {:?}",
            rec.seed,
            path.display(),
            res.violations
        );
        assert!(
            res.replay_mismatches.is_empty(),
            "recorded seed {} ({}) had replay mismatch: {:?}",
            rec.seed,
            path.display(),
            res.replay_mismatches
        );
        assert!(
            res.backend_errors.is_empty(),
            "recorded seed {} ({}) had backend error: {:?}",
            rec.seed,
            path.display(),
            res.backend_errors
        );
    }

    if pr_gate || seed_end.saturating_sub(seed_start) >= 1_000 {
        let uncovered = summary.coverage.uncovered_a1_codes();
        assert!(
            uncovered.is_empty(),
            "PR gate uncovered a1 error/skip codes: {uncovered:?}; observed={:?}",
            summary.coverage
        );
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
        assert!(
            summary.max_code_threads_observed >= CapacityProfile::reduced().code_threads,
            "PR gate seeds must actually reach reduced code_threads cap ({}), got {}",
            CapacityProfile::reduced().code_threads,
            summary.max_code_threads_observed
        );
        assert!(
            summary.coverage.limit_name_count("diff_events") >= 1,
            "PR gate seeds must actually hit diff_events capacity limit"
        );
        assert!(
            summary.invalid_run_archive_days_rejected >= 1,
            "PR gate seeds must exercise and reject run_archive_after_days < 30"
        );
    }

    let receipt = DstReceipt::from_summary(
        if pr_gate { "pr_gate" } else { "unit_default" },
        DstProfile::A1,
        seed_start,
        seed_end.saturating_sub(1),
        steps,
        &summary,
        "local-uncommitted",
    );
    assert_eq!(receipt.violations.len(), 0);
    assert_eq!(receipt.replay_mismatches.len(), 0);
    if pr_gate || seed_end.saturating_sub(seed_start) >= 1_000 {
        assert!(receipt.uncovered_codes.is_empty());
    }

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

    let mut c2 = SimClock::new(1_600_000_000_000);
    assert_eq!(
        c2.advance(10).expect("independent floor"),
        1_600_000_000_010
    );
}

#[test]
fn spec_model_rules_match_plan2_contracts_and_check_ordering() {
    let mut m = SpecModel::new(1, CapacityProfile::standard(), MemoryPolicy::initial());

    // 1) Duplicate bank create -> 409 bank_exists (plan2:A1-10), zero writes.
    let create_ok = m
        .apply(&A1Operation::BankCreate {
            repo_id: "r1".to_string(),
            bank_label: "lbl".to_string(),
        })
        .expect("create bank");
    assert_eq!(create_ok.status_code, 200);
    let bank_id = create_ok.returned_ids[0].clone();
    let epoch = create_ok.bank_epoch_id.clone().expect("bank epoch");

    let before_dup = m.canonical_state_digest();
    let create_dup = m
        .apply(&A1Operation::BankCreate {
            repo_id: "r1".to_string(),
            bank_label: "lbl".to_string(),
        })
        .expect("duplicate bank");
    assert_eq!(create_dup.status_code, 409);
    assert_eq!(create_dup.error_code.as_deref(), Some("bank_exists"));
    assert_eq!(before_dup, m.canonical_state_digest());

    // Create two runs: run_active stays active; run_arch will be archived; run_rev will have
    // an unfinished revocation cleanup job.
    for rid in ["run_active", "run_arch", "run_rev"] {
        assert_eq!(
            m.apply(&A1Operation::CreateRun {
                run_id: rid.to_string(),
            })
            .expect("create run")
            .status_code,
            200
        );
    }

    // Fresh bank defaults to extraction_enabled=false (schema default), refusing ingest_trace
    // with 409 extraction_disabled until explicitly enabled via bank.configure.
    assert!(!m.banks[&bank_id].extraction_enabled);
    let r_default_dis = m
        .apply(&A1Operation::IngestTrace {
            bank_id: bank_id.clone(),
            bank_epoch_id: epoch.clone(),
            ingest_id: "ing_before_enable".to_string(),
            run_id: "run_arch".to_string(),
            scope_id: "proj:main".to_string(),
            candidates: vec![IngestCandidate {
                lineage_id: "proj:main:l0".to_string(),
                narrative_summary: "s0".to_string(),
                own_details: "d0".to_string(),
            }],
            has_code_patch: false,
            step_key: "st0".to_string(),
        })
        .expect("ingest before enable");
    assert_eq!(r_default_dis.status_code, 409);
    assert_eq!(
        r_default_dis.error_code.as_deref(),
        Some("extraction_disabled")
    );
    assert_eq!(
        m.apply(&A1Operation::BankConfigure {
            bank_id: bank_id.clone(),
            allow_host_scope_promotion: false,
            extraction_enabled: true,
        })
        .expect("enable extraction")
        .status_code,
        200
    );

    // Commit one ingest on run_arch so we can verify idempotent replay AFTER run + bank archive.
    let first_ingest_op = A1Operation::IngestTrace {
        bank_id: bank_id.clone(),
        bank_epoch_id: epoch.clone(),
        ingest_id: "ing_prior".to_string(),
        run_id: "run_arch".to_string(),
        scope_id: "proj:main".to_string(),
        candidates: vec![IngestCandidate {
            lineage_id: "proj:main:l1".to_string(),
            narrative_summary: "s1".to_string(),
            own_details: "d1".to_string(),
        }],
        has_code_patch: false,
        step_key: "st1".to_string(),
    };
    let first_ingest_resp = m.apply(&first_ingest_op).expect("first ingest");
    assert_eq!(first_ingest_resp.status_code, 200);
    assert_eq!(first_ingest_resp.returned_ids.len(), 1);

    // 2) extraction_enabled=false -> 409 extraction_disabled, zero writes (plan2:D-64).
    assert_eq!(
        m.apply(&A1Operation::BankConfigure {
            bank_id: bank_id.clone(),
            allow_host_scope_promotion: false,
            extraction_enabled: false,
        })
        .expect("disable extraction")
        .status_code,
        200
    );
    let before_dis = m.canonical_state_digest();
    let r_dis = m
        .apply(&A1Operation::IngestTrace {
            bank_id: bank_id.clone(),
            bank_epoch_id: epoch.clone(),
            ingest_id: "ing_dis".to_string(),
            run_id: "run_active".to_string(),
            scope_id: "proj:main".to_string(),
            candidates: vec![IngestCandidate {
                lineage_id: "proj:main:l2".to_string(),
                narrative_summary: "s2".to_string(),
                own_details: "d2".to_string(),
            }],
            has_code_patch: false,
            step_key: "st2".to_string(),
        })
        .expect("ingest disabled");
    assert_eq!(r_dis.status_code, 409);
    assert_eq!(r_dis.error_code.as_deref(), Some("extraction_disabled"));
    assert_eq!(before_dis, m.canonical_state_digest());

    // 4) run_archive_after_days < 30 rejected with 400 invalid_input and zero writes.
    assert_eq!(
        m.apply(&A1Operation::AdvanceClock {
            delta_ms: 35 * MS_PER_DAY,
        })
        .expect("advance 35d")
        .status_code,
        200
    );
    for bad_days in [0u32, 1, 15, MIN_RUN_ARCHIVE_AFTER_DAYS - 1] {
        let before_bad = m.canonical_state_digest();
        let bad_resp = m
            .apply(&A1Operation::CleanupRun {
                bank_id: bank_id.clone(),
                idle_archive_after_days: None,
                session_archive_after_days: None,
                run_archive_after_days: Some(bad_days),
            })
            .expect("cleanup <30");
        assert_eq!(bad_resp.status_code, 400);
        assert_eq!(bad_resp.error_code.as_deref(), Some("invalid_input"));
        assert_eq!(before_bad, m.canonical_state_digest());
    }

    // 7) Unfinished revocation cleanup job blocks service run archival; eligible run is archived
    //    and its idempotency row is marked redacted with response cleared (plan2:D-84, plan2:A1-17).
    assert_eq!(
        m.apply(&A1Operation::SourceRevokeMark {
            run_id: "run_rev".to_string(),
        })
        .expect("revoke mark")
        .status_code,
        200
    );
    assert!(m.runs["run_rev"].has_unfinished_revocation_cleanup);
    let clean_resp = m
        .apply(&A1Operation::CleanupRun {
            bank_id: bank_id.clone(),
            idle_archive_after_days: None,
            session_archive_after_days: None,
            run_archive_after_days: Some(30),
        })
        .expect("cleanup >=30");
    assert_eq!(clean_resp.status_code, 200);
    assert!(
        m.runs["run_arch"].archived,
        "eligible 35-day run must be archived"
    );
    assert!(
        !m.runs["run_rev"].archived,
        "run with unfinished revocation cleanup job must NOT be archived"
    );
    let idem_arch = &m.idempotency_rows["prepare:run_arch"];
    assert!(
        idem_arch.redacted,
        "archived run idempotency row must be marked redacted"
    );
    assert!(
        idem_arch.cached_response_body.is_none(),
        "archived run idempotency row must clear cached response body"
    );
    let replay_create_arch = m
        .apply(&A1Operation::CreateRun {
            run_id: "run_arch".to_string(),
        })
        .expect("replay prepare on archived run");
    assert_eq!(replay_create_arch.status_code, 410);
    assert_eq!(
        replay_create_arch.error_code.as_deref(),
        Some("run_archived")
    );

    // 3) Check ordering on ingest_trace after idempotency:
    //    410 run_archived MUST precede 409 extraction_disabled AND 409 bank_archived!
    let r_arch_before_disabled = m
        .apply(&A1Operation::IngestTrace {
            bank_id: bank_id.clone(),
            bank_epoch_id: epoch.clone(),
            ingest_id: "ing_new_1".to_string(),
            run_id: "run_arch".to_string(),
            scope_id: "proj:main".to_string(),
            candidates: vec![IngestCandidate {
                lineage_id: "proj:main:l3".to_string(),
                narrative_summary: "s3".to_string(),
                own_details: "d3".to_string(),
            }],
            has_code_patch: false,
            step_key: "st3".to_string(),
        })
        .expect("archived run before extraction_disabled");
    assert_eq!(r_arch_before_disabled.status_code, 410);
    assert_eq!(
        r_arch_before_disabled.error_code.as_deref(),
        Some("run_archived")
    );

    // 5) Archiving an already-archived bank is idempotent 200 OK (matching trunk banks.rs).
    let arch1 = m
        .apply(&A1Operation::BankArchive {
            bank_id: bank_id.clone(),
        })
        .expect("archive bank first");
    assert_eq!(arch1.status_code, 200);
    assert_eq!(m.banks[&bank_id].state, BankState::Archived);
    let updated_before_rearchive = m.banks[&bank_id].updated_at_ms;
    assert_eq!(
        m.apply(&A1Operation::AdvanceClock { delta_ms: 5_000 })
            .expect("tick")
            .status_code,
        200
    );
    let arch2 = m
        .apply(&A1Operation::BankArchive {
            bank_id: bank_id.clone(),
        })
        .expect("archive already-archived bank");
    assert_eq!(arch2.status_code, 200);
    assert_eq!(arch2.status_label.as_deref(), Some("archived"));
    assert_eq!(m.banks[&bank_id].updated_at_ms, updated_before_rearchive);

    // 3b) Even when bank is archived, new ingest_id for archived run returns 410 run_archived
    //     (BEFORE 409 bank_archived), while existing ingest_id same-payload replays 200 OK,
    //     and wrong epoch still returns 409 epoch_mismatch first!
    let r_arch_before_bank_arch = m
        .apply(&A1Operation::IngestTrace {
            bank_id: bank_id.clone(),
            bank_epoch_id: epoch.clone(),
            ingest_id: "ing_new_2".to_string(),
            run_id: "run_arch".to_string(),
            scope_id: "proj:main".to_string(),
            candidates: vec![IngestCandidate {
                lineage_id: "proj:main:l4".to_string(),
                narrative_summary: "s4".to_string(),
                own_details: "d4".to_string(),
            }],
            has_code_patch: false,
            step_key: "st4".to_string(),
        })
        .expect("archived run before bank_archived");
    assert_eq!(r_arch_before_bank_arch.status_code, 410);
    assert_eq!(
        r_arch_before_bank_arch.error_code.as_deref(),
        Some("run_archived")
    );

    let r_replay_after_arch = m
        .apply(&first_ingest_op)
        .expect("idempotent replay after run+bank archive");
    assert_eq!(r_replay_after_arch.status_code, 200);
    assert!(r_replay_after_arch.replayed);
    assert!(r_replay_after_arch.eq_modulo_replayed(&first_ingest_resp));

    let r_wrong_epoch = m
        .apply(&A1Operation::IngestTrace {
            bank_id: bank_id.clone(),
            bank_epoch_id: "epoch_bad".to_string(),
            ingest_id: "ing_prior".to_string(),
            run_id: "run_arch".to_string(),
            scope_id: "proj:main".to_string(),
            candidates: vec![],
            has_code_patch: false,
            step_key: "st1".to_string(),
        })
        .expect("wrong epoch precedes idempotency");
    assert_eq!(r_wrong_epoch.status_code, 409);
    assert_eq!(r_wrong_epoch.error_code.as_deref(), Some("epoch_mismatch"));
}

#[test]
fn invariant_checker_catches_injected_dst1_dst3_dst5_dst6_violations() {
    // 1) DST-1 violation: event sequence gap.
    let mut model1 = SpecModel::new(3, CapacityProfile::reduced(), MemoryPolicy::initial());
    let bank1 = model1.seed_active_bank_for_test("repo-a", "main");
    model1.corrupt_inject_event_seq_gap_for_test(&bank1);
    let v1 = check_a1_invariants(&model1);
    assert!(
        v1.iter().any(|v| v.code == InvariantCode::Dst1),
        "DST-1 gap must be caught, got {v1:?}"
    );

    // 2) DST-1 violation: ended_seq overwritten by later revocation event instead of keeping
    //    the first transition leaving active.
    let mut model1b = SpecModel::new(3, CapacityProfile::reduced(), MemoryPolicy::initial());
    let bank1b = model1b.seed_active_bank_for_test("repo-a", "main");
    assert_eq!(
        model1b
            .apply(&A1Operation::CreateRun {
                run_id: "run_1".to_string(),
            })
            .expect("run")
            .status_code,
        200
    );
    let ing = model1b
        .apply(&A1Operation::IngestTrace {
            bank_id: bank1b.clone(),
            bank_epoch_id: "epoch_1".to_string(),
            ingest_id: "ing_1".to_string(),
            run_id: "run_1".to_string(),
            scope_id: "proj:a".to_string(),
            candidates: vec![IngestCandidate {
                lineage_id: "proj:a:l1".to_string(),
                narrative_summary: "s".to_string(),
                own_details: "d".to_string(),
            }],
            has_code_patch: false,
            step_key: "k".to_string(),
        })
        .expect("ingest");
    let rec_id = ing.returned_ids[0].clone();
    assert_eq!(
        model1b
            .apply(&A1Operation::RecordsArchive {
                bank_id: bank1b.clone(),
                record_id: rec_id.clone(),
            })
            .expect("archive record")
            .status_code,
        200
    );
    let first_ended = model1b.records[&rec_id]
        .ended_seq
        .expect("archive ended_seq");
    assert_eq!(
        model1b
            .apply(&A1Operation::SourceRevokeMark {
                run_id: "run_1".to_string(),
            })
            .expect("revoke mark")
            .status_code,
        200
    );
    assert_eq!(
        model1b
            .apply(&A1Operation::SourceRevokeCleanupPage {
                run_id: "run_1".to_string(),
                page_size: 4,
            })
            .expect("revoke cleanup")
            .status_code,
        200
    );
    assert_eq!(
        model1b.records[&rec_id].ended_seq,
        Some(first_ended),
        "revoke cleanup must preserve original ended_seq"
    );
    // Corrupt ended_seq to the later revoke event seq -> DST-1 must flag it.
    let revoke_seq = model1b.diff_events[&bank1b]
        .last()
        .expect("revoke event")
        .commit_seq;
    assert!(revoke_seq > first_ended);
    model1b.records.get_mut(&rec_id).expect("rec").ended_seq = Some(revoke_seq);
    let v1b = check_a1_invariants(&model1b);
    assert!(
        v1b.iter().any(|v| v.code == InvariantCode::Dst1),
        "DST-1 must catch ended_seq overwritten by later revoke event, got {v1b:?}"
    );

    // 3) DST-3 violation: duplicate active lineage.
    let mut model3 = SpecModel::new(3, CapacityProfile::reduced(), MemoryPolicy::initial());
    let bank3 = model3.seed_active_bank_for_test("repo-a", "main");
    model3.corrupt_inject_duplicate_active_lineage_for_test(&bank3);
    let v3 = check_a1_invariants(&model3);
    assert!(
        v3.iter().any(|v| v.code == InvariantCode::Dst3),
        "DST-3 duplicate active lineage must be caught, got {v3:?}"
    );

    // 4) DST-3 violation: human-origin record deactivated by ingest_trace (Supersede).
    let mut model3h = SpecModel::new(3, CapacityProfile::reduced(), MemoryPolicy::initial());
    let bank3h = model3h.seed_active_bank_for_test("repo-a", "main");
    model3h.corrupt_deactivate_human_by_ingest_for_test(&bank3h);
    let v3h = check_a1_invariants(&model3h);
    assert!(
        v3h.iter().any(|v| v.code == InvariantCode::Dst3),
        "DST-3 must reject human record deactivated by ingest_trace (Supersede), got {v3h:?}"
    );

    // 5) DST-6 violation: bank active_count skew + records_total overflow checked on snapshot.
    let mut model6 = SpecModel::new(3, CapacityProfile::reduced(), MemoryPolicy::initial());
    let bank6 = model6.seed_active_bank_for_test("repo-a", "main");
    model6.corrupt_skew_bank_active_count_for_test(&bank6);
    let v6 = check_a1_invariants(&model6);
    assert!(
        v6.iter().any(|v| v.code == InvariantCode::Dst6),
        "DST-6 bank counter skew must be caught, got {v6:?}"
    );
    let mut tiny_cap = CapacityProfile::reduced();
    tiny_cap.records_total = 0;
    let v6_rec_total = check_a1_invariants_on_snapshot(3, 0, &tiny_cap, &model6.snapshot());
    assert!(
        v6_rec_total
            .iter()
            .any(|v| v.code == InvariantCode::Dst6 && v.detail.contains("records_total")),
        "DST-6 must catch records_total overflow, got {v6_rec_total:?}"
    );

    let _ = (RecordOrigin::Human, RecordState::Active);
}

// ---------------------------------------------------------------------------
// Permanent "bad backend" tests (10 fault suites covering 12 BadBackendFault
// modes must FAIL the invariant checker and generic lockstep driver on real
// generated seeds).
// ---------------------------------------------------------------------------

fn assert_bad_backend_caught(
    fault: BadBackendFault,
    seeds: std::ops::Range<u64>,
    expected_invariant: InvariantCode,
) {
    let mut saw_invariant = false;
    let mut saw_mismatch = false;

    for seed in seeds.clone() {
        let res = run_lockstep_seed_with_backend(
            seed,
            200,
            DstProfile::A1,
            |s, cap, pol| Ok(FaultyBackend::new(s, cap, pol, fault)),
            None,
        );
        if res.violations.iter().any(|v| v.code == expected_invariant) {
            saw_invariant = true;
        }
        if !res.replay_mismatches.is_empty() {
            saw_mismatch = true;
        }
        if saw_invariant && saw_mismatch {
            break;
        }
    }

    assert!(
        saw_invariant,
        "bad backend {fault:?} escaped invariant {expected_invariant:?} across seeds {seeds:?}"
    );
    assert!(
        saw_mismatch,
        "bad backend {fault:?} escaped lockstep replay comparison across seeds {seeds:?}"
    );
}

#[test]
fn bad_backend_1_replay_returns_empty_ids_must_fail() {
    assert_bad_backend_caught(
        BadBackendFault::ReplayReturnsEmptyIds,
        0..16,
        InvariantCode::Dst5,
    );
}

#[test]
fn bad_backend_2_revoke_skips_parent_chain_must_fail() {
    assert_bad_backend_caught(
        BadBackendFault::RevokeSkipsParentChain,
        0..32,
        InvariantCode::RevocationClosure,
    );
}

#[test]
fn bad_backend_3_ignores_code_threads_cap_must_fail() {
    assert_bad_backend_caught(
        BadBackendFault::IgnoreCodeThreadsCap,
        0..16,
        InvariantCode::Dst6,
    );
}

#[test]
fn bad_backend_4_wrong_ended_seq_must_fail() {
    assert_bad_backend_caught(BadBackendFault::WrongEndedSeq, 0..16, InvariantCode::Dst1);
}

#[test]
fn bad_backend_5_ignores_diff_events_cap_must_fail() {
    assert_bad_backend_caught(
        BadBackendFault::IgnoreDiffEventsCap,
        0..16,
        InvariantCode::Dst6,
    );
}

#[test]
fn bad_backend_6_archived_bank_allows_writes_must_fail() {
    assert_bad_backend_caught(
        BadBackendFault::ArchivedBankAllowsWrites,
        0..32,
        InvariantCode::Dst1,
    );
}

#[test]
fn bad_backend_7_cleanup_ignores_session_days_must_fail() {
    assert_bad_backend_caught(
        BadBackendFault::CleanupIgnoresSessionDaysThreshold,
        0..32,
        InvariantCode::SessionRetention,
    );
    assert_bad_backend_caught(
        BadBackendFault::CleanupSkipsSessionArchive,
        0..32,
        InvariantCode::SessionRetention,
    );
}

#[test]
fn bad_backend_8_restart_drops_revoke_watermark_must_fail() {
    assert_bad_backend_caught(
        BadBackendFault::RestartDropsRevokeWatermark,
        0..32,
        InvariantCode::WatermarkDurability,
    );
}

#[test]
fn bad_backend_9_revoke_leaves_plaintext_must_fail() {
    assert_bad_backend_caught(
        BadBackendFault::RevokeLeavesPlaintextFields,
        0..32,
        InvariantCode::RevocationClosure,
    );
}

#[test]
fn bad_backend_10_cleanup_ignores_idle_days_must_fail() {
    assert_bad_backend_caught(
        BadBackendFault::CleanupIgnoresIdleDaysThreshold,
        0..32,
        InvariantCode::IdleRetention,
    );
    assert_bad_backend_caught(
        BadBackendFault::CleanupSkipsIdleArchive,
        0..32,
        InvariantCode::IdleRetention,
    );
}

#[test]
fn revoked_run_excluded_from_archival_before_and_after_cleanup_complete() {
    // plan2:AM-50, plan2:D-84, plan2:D-104, plan2:A1-19:
    // Revoked service runs are excluded from archival while revocation cleanup is
    // unfinished, AND remain excluded once cleanup completes (when trunk replaces
    // the run body with rsia.redacted.v1, which valid_service_run_source rejects).
    let mut m = SpecModel::new(1, CapacityProfile::standard(), MemoryPolicy::initial());
    let bank_id = m.seed_active_bank_for_test("repo-a", "main");
    for rid in ["run_normal", "run_revoked"] {
        assert_eq!(
            m.apply(&A1Operation::CreateRun {
                run_id: rid.to_string(),
            })
            .expect("create run")
            .status_code,
            200
        );
    }
    let ing = m
        .apply(&A1Operation::IngestTrace {
            bank_id: bank_id.clone(),
            bank_epoch_id: "epoch_1".to_string(),
            ingest_id: "ing_rev_1".to_string(),
            run_id: "run_revoked".to_string(),
            scope_id: "proj:main".to_string(),
            candidates: vec![IngestCandidate {
                lineage_id: "proj:main:lrev".to_string(),
                narrative_summary: "secret summary".to_string(),
                own_details: "secret details".to_string(),
            }],
            has_code_patch: false,
            step_key: "s1".to_string(),
        })
        .expect("ingest");
    assert_eq!(ing.status_code, 200);
    let rec_id = ing.returned_ids[0].clone();

    assert_eq!(
        m.apply(&A1Operation::SourceRevokeMark {
            run_id: "run_revoked".to_string(),
        })
        .expect("revoke mark")
        .status_code,
        200
    );
    assert_eq!(
        m.apply(&A1Operation::AdvanceClock {
            delta_ms: 35 * MS_PER_DAY,
        })
        .expect("advance 35 days")
        .status_code,
        200
    );

    // 1) While revocation cleanup is unfinished, only run_normal is archived.
    let c1 = m
        .apply(&A1Operation::CleanupRun {
            bank_id: bank_id.clone(),
            idle_archive_after_days: None,
            session_archive_after_days: None,
            run_archive_after_days: Some(30),
        })
        .expect("cleanup while unfinished");
    assert_eq!(c1.status_code, 200);
    assert!(m.runs["run_normal"].archived);
    assert!(!m.runs["run_revoked"].archived);
    assert!(m.runs["run_revoked"].has_unfinished_revocation_cleanup);

    // 2) Complete revocation cleanup: record redacted with empty plaintext fields.
    let p1 = m
        .apply(&A1Operation::SourceRevokeCleanupPage {
            run_id: "run_revoked".to_string(),
            page_size: 4,
        })
        .expect("cleanup page");
    assert_eq!(p1.status_code, 200);
    assert!(m.runs["run_revoked"].cleanup_complete);
    assert!(!m.runs["run_revoked"].has_unfinished_revocation_cleanup);
    assert_eq!(m.records[&rec_id].state, RecordState::Redacted);
    assert!(m.records[&rec_id].narrative_summary.is_empty());
    assert!(m.records[&rec_id].own_details.is_empty());
    assert!(m.records[&rec_id].inherited_details_block.is_none());

    // 3) CleanupRun after revocation cleanup completes STILL excludes run_revoked
    //    because its body is rsia.redacted.v1 (not present form); CreateRun replay
    //    continues returning 409 source_revoked, never 410 run_archived.
    let c2 = m
        .apply(&A1Operation::CleanupRun {
            bank_id: bank_id.clone(),
            idle_archive_after_days: None,
            session_archive_after_days: None,
            run_archive_after_days: Some(30),
        })
        .expect("cleanup after revoke complete");
    assert_eq!(c2.status_code, 200);
    assert!(!m.runs["run_revoked"].archived);
    let replay_rev = m
        .apply(&A1Operation::CreateRun {
            run_id: "run_revoked".to_string(),
        })
        .expect("replay prepare on revoked run");
    assert_eq!(replay_rev.status_code, 409);
    assert_eq!(replay_rev.error_code.as_deref(), Some("source_revoked"));
    assert!(check_a1_invariants(&m).is_empty());
}

// ---------------------------------------------------------------------------
// Violation seed persistence, replay, panic-seed reporting, and generic
// backend ID mapping + fallible error propagation tests.
// ---------------------------------------------------------------------------

#[test]
fn violation_writes_seed_json_and_directory_replay_reexecutes_it() {
    let dir = unique_temp_dir("violation-persist");

    // Run a faulty backend on seed 3 with persistence pointed at temp dir.
    let res = run_lockstep_seed_with_backend(
        3,
        200,
        DstProfile::A1,
        |s, cap, pol| {
            Ok(FaultyBackend::new(
                s,
                cap,
                pol,
                BadBackendFault::IgnoreCodeThreadsCap,
            ))
        },
        Some(&dir),
    );
    assert!(
        !res.violations.is_empty(),
        "faulty backend must violate DST-6"
    );

    let seed_file = dir.join("3.json");
    assert!(
        seed_file.is_file(),
        "violation must write tests/dst/seeds/<seed>.json"
    );
    let loaded = load_violation_seed_files(&dir).expect("load persisted seed files");
    assert_eq!(loaded.len(), 1);
    let (_, rec) = &loaded[0];
    assert_eq!(rec.seed, 3);
    assert_eq!(rec.steps, 200);
    assert_eq!(rec.invariant, "DST-6");
    assert!(rec.step_index < 200);

    // Replaying the persisted seed file against the healthy backend passes cleanly.
    let replay_ok = run_lockstep_seed(rec.seed, rec.steps, DstProfile::A1, None);
    assert!(replay_ok.violations.is_empty());
    assert!(replay_ok.replay_mismatches.is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

struct PanickingBackend {
    panic_on_step: usize,
    seen: usize,
    inner: ReferenceStoreAdapter,
}

impl DstBackend for PanickingBackend {
    fn apply(&mut self, op: &A1Operation) -> Result<OpResponse, BackendError> {
        let cur = self.seen;
        self.seen += 1;
        if cur == self.panic_on_step {
            panic!("synthetic backend panic");
        }
        self.inner.apply(op)
    }

    fn export_state(&self) -> Result<CanonicalStateSnapshot, BackendError> {
        self.inner.export_state()
    }

    fn clock_regressed_errors(&self) -> usize {
        self.inner.clock_regressed_errors()
    }
}

#[test]
fn panic_during_dst_prints_seed_and_writes_seed_file() {
    let dir = unique_temp_dir("panic-seed");
    let caught = catch_unwind(AssertUnwindSafe(|| {
        let _ = run_lockstep_seed_with_backend(
            42,
            20,
            DstProfile::A1,
            |s, cap, pol| {
                Ok(PanickingBackend {
                    panic_on_step: 4,
                    seen: 0,
                    inner: ReferenceStoreAdapter::new(s, cap, pol),
                })
            },
            Some(&dir),
        );
    }));
    let payload = caught.expect_err("panic must propagate after logging seed");
    let msg = payload
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| payload.downcast_ref::<&str>().copied())
        .expect("panic message string");
    assert!(
        msg.contains("seed=42") && msg.contains("step=4"),
        "panic message must report seed and step, got: {msg}"
    );
    let seed_file = dir.join("42.json");
    assert!(seed_file.is_file(), "panic must persist <seed>.json");
    let loaded = load_violation_seed_files(&dir).expect("load panic seed file");
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].1.seed, 42);
    assert_eq!(loaded[0].1.invariant, "PANIC");
    assert_eq!(loaded[0].1.step_index, 4);

    let _ = std::fs::remove_dir_all(&dir);
}

/// Custom backend that mints distinct UUID-shaped IDs (`sql_bank_*`, `sql_epoch_*`,
/// `sql_rec_*`) to prove the generic driver + `IdMap` handles arbitrary backend IDs
/// and fallible `Result<_, BackendError>` returns without driver rewrites.
struct RemappedIdBackend {
    inner: SpecModel,
    bank_prefix: &'static str,
    epoch_prefix: &'static str,
    rec_prefix: &'static str,
    fail_on_step: Option<usize>,
    seen: usize,
    b2m_bank: BTreeMap<String, String>,
    m2b_bank: BTreeMap<String, String>,
    b2m_epoch: BTreeMap<String, String>,
    m2b_epoch: BTreeMap<String, String>,
    b2m_rec: BTreeMap<String, String>,
    m2b_rec: BTreeMap<String, String>,
}

impl RemappedIdBackend {
    fn new(
        seed: u64,
        cap: CapacityProfile,
        pol: MemoryPolicy,
        fail_on_step: Option<usize>,
    ) -> Self {
        Self {
            inner: SpecModel::new(seed, cap, pol),
            bank_prefix: "sql_bank_",
            epoch_prefix: "sql_epoch_",
            rec_prefix: "sql_rec_",
            fail_on_step,
            seen: 0,
            b2m_bank: BTreeMap::new(),
            m2b_bank: BTreeMap::new(),
            b2m_epoch: BTreeMap::new(),
            m2b_epoch: BTreeMap::new(),
            b2m_rec: BTreeMap::new(),
            m2b_rec: BTreeMap::new(),
        }
    }

    fn to_inner_bank(&self, id: &str) -> String {
        self.b2m_bank
            .get(id)
            .cloned()
            .unwrap_or_else(|| id.to_string())
    }

    fn to_inner_epoch(&self, id: &str) -> String {
        self.b2m_epoch
            .get(id)
            .cloned()
            .unwrap_or_else(|| id.to_string())
    }

    fn to_inner_rec(&self, id: &str) -> String {
        self.b2m_rec
            .get(id)
            .cloned()
            .unwrap_or_else(|| id.to_string())
    }

    fn intern_ext_bank(&mut self, id: &str) -> String {
        if let Some(ext) = self.m2b_bank.get(id) {
            return ext.clone();
        }
        let ext = format!("{}{id}", self.bank_prefix);
        self.m2b_bank.insert(id.to_string(), ext.clone());
        self.b2m_bank.insert(ext.clone(), id.to_string());
        ext
    }

    fn intern_ext_epoch(&mut self, id: &str) -> String {
        if let Some(ext) = self.m2b_epoch.get(id) {
            return ext.clone();
        }
        let ext = format!("{}{id}", self.epoch_prefix);
        self.m2b_epoch.insert(id.to_string(), ext.clone());
        self.b2m_epoch.insert(ext.clone(), id.to_string());
        ext
    }

    fn intern_ext_rec(&mut self, id: &str) -> String {
        if let Some(ext) = self.m2b_rec.get(id) {
            return ext.clone();
        }
        let ext = format!("{}{id}", self.rec_prefix);
        self.m2b_rec.insert(id.to_string(), ext.clone());
        self.b2m_rec.insert(ext.clone(), id.to_string());
        ext
    }

    fn get_ext_bank(&self, id: &str) -> String {
        self.m2b_bank
            .get(id)
            .cloned()
            .unwrap_or_else(|| id.to_string())
    }

    fn get_ext_epoch(&self, id: &str) -> String {
        self.m2b_epoch
            .get(id)
            .cloned()
            .unwrap_or_else(|| id.to_string())
    }

    fn get_ext_rec(&self, id: &str) -> String {
        self.m2b_rec
            .get(id)
            .cloned()
            .unwrap_or_else(|| id.to_string())
    }

    fn get_ext_any(&self, id: &str) -> String {
        if let Some(ext) = self.m2b_rec.get(id) {
            return ext.clone();
        }
        if let Some(ext) = self.m2b_bank.get(id) {
            return ext.clone();
        }
        id.to_string()
    }
}

impl DstBackend for RemappedIdBackend {
    fn apply(&mut self, op: &A1Operation) -> Result<OpResponse, BackendError> {
        let cur = self.seen;
        self.seen += 1;
        if self.fail_on_step == Some(cur) {
            return Err(BackendError::new("simulated sqlite io error"));
        }

        let inner_op = match op {
            A1Operation::BankConfigure {
                bank_id,
                allow_host_scope_promotion,
                extraction_enabled,
            } => A1Operation::BankConfigure {
                bank_id: self.to_inner_bank(bank_id),
                allow_host_scope_promotion: *allow_host_scope_promotion,
                extraction_enabled: *extraction_enabled,
            },
            A1Operation::BankArchive { bank_id } => A1Operation::BankArchive {
                bank_id: self.to_inner_bank(bank_id),
            },
            A1Operation::SeedHumanRecord {
                bank_id,
                scope_id,
                lineage_id,
                summary,
                details,
            } => A1Operation::SeedHumanRecord {
                bank_id: self.to_inner_bank(bank_id),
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
                bank_id: self.to_inner_bank(bank_id),
                bank_epoch_id: self.to_inner_epoch(bank_epoch_id),
                ingest_id: ingest_id.clone(),
                run_id: run_id.clone(),
                scope_id: scope_id.clone(),
                candidates: candidates.clone(),
                has_code_patch: *has_code_patch,
                step_key: step_key.clone(),
            },
            A1Operation::RecordsArchive { bank_id, record_id } => A1Operation::RecordsArchive {
                bank_id: self.to_inner_bank(bank_id),
                record_id: self.to_inner_rec(record_id),
            },
            A1Operation::CleanupRun {
                bank_id,
                idle_archive_after_days,
                session_archive_after_days,
                run_archive_after_days,
            } => A1Operation::CleanupRun {
                bank_id: self.to_inner_bank(bank_id),
                idle_archive_after_days: *idle_archive_after_days,
                session_archive_after_days: *session_archive_after_days,
                run_archive_after_days: *run_archive_after_days,
            },
            other => other.clone(),
        };

        let mut resp = self.inner.apply(&inner_op)?;
        if resp.status_code == 200 {
            match op {
                A1Operation::BankCreate { .. } => {
                    resp.returned_ids = resp
                        .returned_ids
                        .iter()
                        .map(|id| self.intern_ext_bank(id))
                        .collect();
                    resp.bank_epoch_id = resp
                        .bank_epoch_id
                        .as_deref()
                        .map(|ep| self.intern_ext_epoch(ep));
                }
                A1Operation::SeedHumanRecord { .. } | A1Operation::IngestTrace { .. } => {
                    resp.returned_ids = resp
                        .returned_ids
                        .iter()
                        .map(|id| self.intern_ext_rec(id))
                        .collect();
                    resp.bank_epoch_id = resp
                        .bank_epoch_id
                        .as_deref()
                        .map(|ep| self.get_ext_epoch(ep));
                    resp.skip_codes = resp
                        .skip_codes
                        .iter()
                        .map(|s| {
                            if let Some(rid) = s.strip_prefix("human_record_protected:") {
                                format!("human_record_protected:{}", self.get_ext_rec(rid))
                            } else {
                                s.clone()
                            }
                        })
                        .collect();
                }
                _ => {
                    resp.returned_ids = resp
                        .returned_ids
                        .iter()
                        .map(|id| self.get_ext_any(id))
                        .collect();
                }
            }
        }
        Ok(resp)
    }

    fn export_state(&self) -> Result<CanonicalStateSnapshot, BackendError> {
        let raw = self.inner.snapshot();
        let mut banks = BTreeMap::new();
        for b in raw.banks.values() {
            let mut nb = b.clone();
            nb.bank_id = self.get_ext_bank(&b.bank_id);
            nb.bank_epoch_id = self.get_ext_epoch(&b.bank_epoch_id);
            banks.insert(nb.bank_id.clone(), nb);
        }
        let mut records = BTreeMap::new();
        for r in raw.records.values() {
            let mut nr = r.clone();
            nr.record_id = self.get_ext_rec(&r.record_id);
            nr.bank_id = self.get_ext_bank(&r.bank_id);
            nr.parent_record_id = r.parent_record_id.as_deref().map(|p| self.get_ext_rec(p));
            records.insert(nr.record_id.clone(), nr);
        }
        let mut diff_events = BTreeMap::new();
        for (bid, evs) in &raw.diff_events {
            let ebid = self.get_ext_bank(bid);
            diff_events.insert(
                ebid.clone(),
                evs.iter()
                    .map(|ev| dst::model::DiffEvent {
                        bank_id: ebid.clone(),
                        commit_seq: ev.commit_seq,
                        record_id: ev.record_id.as_deref().map(|r| self.get_ext_rec(r)),
                        kind: ev.kind,
                        occurred_at_ms: ev.occurred_at_ms,
                    })
                    .collect(),
            );
        }
        let mut ingests = BTreeMap::new();
        for ing in raw.ingests.values() {
            let ebid = self.get_ext_bank(&ing.bank_id);
            let eep = self.get_ext_epoch(&ing.bank_epoch_id);
            let key = format!("{ebid}\u{001f}{eep}\u{001f}{}", ing.ingest_id);
            let mut ning = ing.clone();
            ning.bank_id = ebid;
            ning.bank_epoch_id = eep;
            ning.created_ids = ing
                .created_ids
                .iter()
                .map(|id| self.get_ext_rec(id))
                .collect();
            ning.skip_codes = ing
                .skip_codes
                .iter()
                .map(|s| {
                    if let Some(rid) = s.strip_prefix("human_record_protected:") {
                        format!("human_record_protected:{}", self.get_ext_rec(rid))
                    } else {
                        s.clone()
                    }
                })
                .collect();
            ingests.insert(key, ning);
        }
        let mut code_threads = BTreeMap::new();
        for (bid, ths) in &raw.code_threads {
            code_threads.insert(self.get_ext_bank(bid), ths.clone());
        }
        let mut code_rounds = BTreeMap::new();
        for (bid, &cnt) in &raw.code_rounds {
            code_rounds.insert(self.get_ext_bank(bid), cnt);
        }
        Ok(CanonicalStateSnapshot {
            now_ms: raw.now_ms,
            revoke_watermark_seq: raw.revoke_watermark_seq,
            runs: raw.runs,
            banks,
            records,
            diff_events,
            ingests,
            idempotency_rows: raw.idempotency_rows,
            code_threads,
            code_rounds,
        })
    }

    fn clock_regressed_errors(&self) -> usize {
        self.inner.clock_regressed_count
    }
}

#[test]
fn generic_driver_supports_remapped_backend_ids_and_fallible_errors() {
    // 1) Backend with completely different bank/epoch/record IDs passes lockstep cleanly.
    for seed in [0u64, 3, 7, 11] {
        let res = run_lockstep_seed_with_backend(
            seed,
            200,
            DstProfile::A1,
            |s, cap, pol| Ok(RemappedIdBackend::new(s, cap, pol, None)),
            None,
        );
        assert!(
            res.violations.is_empty(),
            "remapped backend seed {seed} violations: {:?}",
            res.violations
        );
        assert!(
            res.replay_mismatches.is_empty(),
            "remapped backend seed {seed} replay mismatches: {:?}",
            res.replay_mismatches
        );
        assert!(res.backend_errors.is_empty());
    }

    // 2) Fallible Result::Err(BackendError) is captured cleanly and persisted to seeds dir.
    let dir = unique_temp_dir("backend-error");
    let err_res = run_lockstep_seed_with_backend(
        9,
        50,
        DstProfile::A1,
        |s, cap, pol| Ok(RemappedIdBackend::new(s, cap, pol, Some(5))),
        Some(&dir),
    );
    assert_eq!(err_res.backend_errors.len(), 1);
    assert!(err_res.backend_errors[0].contains("simulated sqlite io error"));
    assert!(dir.join("9.json").is_file());
    let loaded = load_violation_seed_files(&dir).expect("load error seed");
    assert_eq!(loaded[0].1.invariant, "BACKEND_ERROR");
    assert_eq!(loaded[0].1.step_index, 5);
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Real SQLite storage lockstep DST tests (`DstProfile::A1Trunk`)
// ---------------------------------------------------------------------------

#[test]
fn real_sqlite_seed_zero_is_strictly_deterministic() {
    let base_clock = real_sqlite_base_clock_ms();
    let run_a = run_lockstep_seed_with_clock_and_backend(
        0,
        150,
        DstProfile::A1Trunk,
        base_clock,
        |s, cap, pol| RealSqliteBackend::new(s, cap, pol, base_clock),
        None,
    );
    let run_b = run_lockstep_seed_with_clock_and_backend(
        0,
        150,
        DstProfile::A1Trunk,
        base_clock,
        |s, cap, pol| RealSqliteBackend::new(s, cap, pol, base_clock),
        None,
    );

    assert!(
        run_a.violations.is_empty(),
        "real SQLite seed 0 violations: {:?}",
        run_a.violations
    );
    assert!(
        run_a.replay_mismatches.is_empty(),
        "real SQLite seed 0 replay mismatches: {:?}",
        run_a.replay_mismatches
    );
    assert!(
        run_a.backend_errors.is_empty(),
        "real SQLite seed 0 backend errors: {:?}",
        run_a.backend_errors
    );
    assert_eq!(run_a.clock_regressed_errors, 0);
    assert_eq!(
        run_a.step_trace, run_b.step_trace,
        "real SQLite seed 0 trace must match byte-for-byte across independent runs"
    );
    assert_eq!(
        run_a.final_state_digest, run_b.final_state_digest,
        "real SQLite seed 0 canonical state digest must match across independent runs"
    );
}

/// Runs `RealSqliteBackend` in lockstep against `SpecModel` across seeds `0..16`
/// (200 steps each by default; covers all 4 reduced stress modes: `3`, `7`, `11`, `15`).
/// Set `RSIA_DST_REAL_SEED_END` (e.g. `100`) to run wider real-SQLite seed sweeps.
#[test]
fn real_sqlite_a1_trunk_lockstep_covers_all_wired_codes_and_reduced_caps() {
    let base_clock = real_sqlite_base_clock_ms();
    let seed_start: u64 = std::env::var("RSIA_DST_REAL_SEED_START")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let seed_end: u64 = std::env::var("RSIA_DST_REAL_SEED_END")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(16);
    let steps: usize = std::env::var("RSIA_DST_REAL_STEPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200);

    let summary = run_seed_range_with_clock_and_backend(
        seed_start,
        seed_end,
        steps,
        DstProfile::A1Trunk,
        base_clock,
        |s, cap, pol| RealSqliteBackend::new(s, cap, pol, base_clock),
        None,
    );

    assert_eq!(
        summary.seeds_executed as u64,
        seed_end.saturating_sub(seed_start)
    );
    assert!(
        summary.violations.is_empty(),
        "real SQLite DST violations in {seed_start}..{seed_end}: {:?}",
        summary.violations
    );
    assert!(
        summary.replay_mismatches.is_empty(),
        "real SQLite DST replay mismatches in {seed_start}..{seed_end}: {:?}",
        summary.replay_mismatches
    );
    assert!(
        summary.backend_errors.is_empty(),
        "real SQLite DST backend errors in {seed_start}..{seed_end}: {:?}",
        summary.backend_errors
    );
    assert_eq!(
        summary.clock_regressed_errors, 0,
        "monotonically advancing seeds must observe zero ClockRegressed errors"
    );

    if seed_end.saturating_sub(seed_start) >= 16 {
        let uncovered = summary.coverage.uncovered_a1_trunk_codes();
        assert!(
            uncovered.is_empty(),
            "real SQLite a1_trunk uncovered codes: {uncovered:?}; coverage={:?}",
            summary.coverage
        );
        for code in A1_TRUNK_EXPECTED_ERROR_CODES {
            assert!(
                summary.coverage.error_count(code) >= 1,
                "real SQLite never hit expected error code {code}"
            );
        }
        for code in A1_TRUNK_EXPECTED_SKIP_CODES {
            assert!(
                summary.coverage.skip_count(code) >= 1,
                "real SQLite never hit expected skip code {code}"
            );
        }
        assert!(
            summary.max_code_threads_observed >= CapacityProfile::reduced().code_threads,
            "real SQLite must hit reduced code_threads cap ({}), got {}",
            CapacityProfile::reduced().code_threads,
            summary.max_code_threads_observed
        );
        for limit in [
            "active_records_session",
            "active_records_shared",
            "diff_events",
        ] {
            assert!(
                summary.coverage.limit_name_count(limit) >= 1,
                "real SQLite never hit reduced capacity limit {limit}; limits={:?}",
                summary.coverage.limit_name_counts
            );
        }
    }
}

#[test]
fn real_sqlite_clock_isolation_regression_refusal_and_restart_durability() {
    let base_a = real_sqlite_base_clock_ms();
    let base_b = base_a + 400 * MS_PER_DAY;
    let mut store_a = RealSqliteBackend::new(
        1,
        CapacityProfile::standard(),
        MemoryPolicy::initial(),
        base_a,
    )
    .expect("open store A");
    let mut store_b = RealSqliteBackend::new(
        2,
        CapacityProfile::standard(),
        MemoryPolicy::initial(),
        base_b,
    )
    .expect("open store B");

    // 1) Isolated injected clocks 400 days apart never interfere with each other.
    let bank_b = store_b
        .apply(&A1Operation::BankCreate {
            repo_id: "r".into(),
            bank_label: "b".into(),
        })
        .expect("bank B");
    assert_eq!(bank_b.status_code, 200);
    let bank_a = store_a
        .apply(&A1Operation::BankCreate {
            repo_id: "r".into(),
            bank_label: "a".into(),
        })
        .expect("bank A");
    assert_eq!(bank_a.status_code, 200);
    assert_eq!(store_a.clock_regressed_errors(), 0);
    assert_eq!(store_b.clock_regressed_errors(), 0);

    // 2) Live backward step triggers real Error::ClockRegressed from Clock::injected.
    let regressed = store_a
        .apply(&A1Operation::AdvanceClock { delta_ms: -1 })
        .expect("backward clock returns 500 clock_regressed");
    assert_eq!(regressed.status_code, 500);
    assert_eq!(regressed.error_code.as_deref(), Some("clock_regressed"));
    assert_eq!(store_a.clock_regressed_errors(), 1);

    // 3) Advance 10 days, create + revoke a run (bumping revoke_watermark_seq), then
    //    verify reopen with a regressed clock is refused by Store::open_with_seams
    //    while normal RestartProcess preserves byte-identical SQLite state & watermark.
    assert_eq!(
        store_a
            .apply(&A1Operation::AdvanceClock {
                delta_ms: 10 * MS_PER_DAY,
            })
            .expect("advance 10d")
            .status_code,
        200
    );
    let run = store_a
        .apply(&A1Operation::CreateRun {
            run_id: "run_clock".into(),
        })
        .expect("create run");
    assert_eq!(run.status_code, 200);
    let real_run_id = run.returned_ids[0].clone();
    let rev = store_a
        .apply(&A1Operation::SourceRevokeMark {
            run_id: real_run_id,
        })
        .expect("revoke mark");
    assert_eq!(rev.status_code, 200);

    let before_restart = store_a.export_state().expect("export before restart");
    assert_eq!(before_restart.revoke_watermark_seq, 1);

    let reopen_err = store_a
        .probe_reopen_with_regressed_clock(1_000)
        .expect_err("Store::open_with_seams must refuse clock behind occurrence floor");
    assert!(
        matches!(reopen_err, evo_core::Error::ClockRegressed),
        "expected Error::ClockRegressed, got {reopen_err:?}"
    );

    assert_eq!(
        store_a
            .apply(&A1Operation::RestartProcess)
            .expect("healthy restart")
            .status_code,
        200
    );
    let after_restart = store_a.export_state().expect("export after restart");
    assert_eq!(
        before_restart.canonical_digest(),
        after_restart.canonical_digest(),
        "RestartProcess must preserve exact durable SQLite state"
    );
    assert_eq!(after_restart.revoke_watermark_seq, 1);
}

#[test]
fn real_sqlite_actual_sql_closure_matches_model_and_refusals_write_zero_rows() {
    let base_clock = real_sqlite_base_clock_ms();
    let cap = CapacityProfile::reduced();
    let mut backend = RealSqliteBackend::new(7, cap, MemoryPolicy::initial(), base_clock)
        .expect("open reduced SQLite backend");

    let bank = backend
        .apply(&A1Operation::BankCreate {
            repo_id: "repo-cl".into(),
            bank_label: "main".into(),
        })
        .expect("create bank");
    let bank_id = bank.returned_ids[0].clone();
    let epoch_id = bank.bank_epoch_id.clone().expect("epoch");

    let run1 = backend
        .apply(&A1Operation::CreateRun {
            run_id: "r1".into(),
        })
        .expect("r1")
        .returned_ids[0]
        .clone();
    let run2 = backend
        .apply(&A1Operation::CreateRun {
            run_id: "r2".into(),
        })
        .expect("r2")
        .returned_ids[0]
        .clone();

    // 1) Refusal before extraction enabled writes zero SQLite rows.
    let counts_before_dis = backend.sqlite_table_counts().expect("counts");
    let r_dis = backend
        .apply(&A1Operation::IngestTrace {
            bank_id: bank_id.clone(),
            bank_epoch_id: epoch_id.clone(),
            ingest_id: "ing_dis".into(),
            run_id: run1.clone(),
            scope_id: "proj:main".into(),
            candidates: vec![IngestCandidate {
                lineage_id: "proj:main:lin-0".into(),
                narrative_summary: "s0".into(),
                own_details: "d0".into(),
            }],
            has_code_patch: false,
            step_key: "k0".into(),
        })
        .expect("disabled ingest");
    assert_eq!(r_dis.status_code, 409);
    assert_eq!(r_dis.error_code.as_deref(), Some("extraction_disabled"));
    assert_eq!(
        backend.sqlite_table_counts().expect("counts after"),
        counts_before_dis,
        "extraction_disabled refusal must leave all SQLite table row counts unchanged"
    );

    assert_eq!(
        backend
            .apply(&A1Operation::BankConfigure {
                bank_id: bank_id.clone(),
                allow_host_scope_promotion: false,
                extraction_enabled: true,
            })
            .expect("enable extraction")
            .status_code,
        200
    );

    // 2) Build a 32-version chain alternating r1/r2 under reduced record_upstream_nodes=30.
    //    Verify real SQLite `dependencies` closure equals snapshot.upstream_closure_size
    //    for every single record and triggers `lineage_restarted` at the exact boundary.
    let mut saw_restart = false;
    let mut first_op: Option<A1Operation> = None;
    for i in 0..32u32 {
        let rid = if i % 2 == 0 { &run1 } else { &run2 };
        let op = A1Operation::IngestTrace {
            bank_id: bank_id.clone(),
            bank_epoch_id: epoch_id.clone(),
            ingest_id: format!("ing_cl_{i:03}"),
            run_id: rid.clone(),
            scope_id: "proj:main".into(),
            candidates: vec![IngestCandidate {
                lineage_id: "proj:main:lin-hot".into(),
                narrative_summary: format!("sum-{i}"),
                own_details: format!("det-{i}"),
            }],
            has_code_patch: false,
            step_key: format!("k{i}"),
        };
        if i == 0 {
            first_op = Some(op.clone());
        }
        let resp = backend.apply(&op).expect("ingest chain");
        assert_eq!(resp.status_code, 200);
        if resp
            .skip_codes
            .iter()
            .any(|s| s.starts_with("lineage_restarted:"))
        {
            saw_restart = true;
        }
    }
    assert!(
        saw_restart,
        "32 alternating updates must hit reduced record_upstream_nodes=30 and emit lineage_restarted"
    );

    let snap = backend.export_state().expect("export snap");
    assert_eq!(snap.records.len(), 32);
    for rec_id in snap.records.keys() {
        let sql_closure = backend
            .actual_sql_upstream_closure_size(rec_id)
            .expect("sql closure");
        let model_closure = snap.upstream_closure_size(rec_id);
        assert_eq!(
            sql_closure, model_closure,
            "SQLite dependencies closure ({sql_closure}) must equal model closure ({model_closure}) for {rec_id}"
        );
        assert!(sql_closure <= cap.upstream_closure_nodes_per_record);
        assert!(sql_closure < MAX_UPSTREAM_CLOSURE_NODES);
    }

    // 3) Verify idempotent replay, epoch_mismatch, and ingest_payload_mismatch leave ALL
    //    SQLite table counts completely unchanged.
    let counts_before = backend.sqlite_table_counts().expect("counts before");
    let first_op = first_op.expect("first_op recorded");
    let replay = backend.apply(&first_op).expect("idempotent replay");
    assert_eq!(replay.status_code, 200);
    assert!(replay.replayed);
    assert_eq!(
        backend.sqlite_table_counts().expect("counts after replay"),
        counts_before
    );

    let mut wrong_epoch = first_op.clone();
    if let A1Operation::IngestTrace {
        ref mut bank_epoch_id,
        ..
    } = wrong_epoch
    {
        *bank_epoch_id = "epoch_bad".into();
    }
    let r_ep = backend.apply(&wrong_epoch).expect("wrong epoch");
    assert_eq!(r_ep.status_code, 409);
    assert_eq!(r_ep.error_code.as_deref(), Some("epoch_mismatch"));
    assert_eq!(
        backend.sqlite_table_counts().expect("counts after epoch"),
        counts_before
    );

    let mut diff_payload = first_op;
    if let A1Operation::IngestTrace {
        ref mut candidates, ..
    } = diff_payload
    {
        candidates[0].own_details.push_str(":tampered");
    }
    let r_mis = backend.apply(&diff_payload).expect("payload mismatch");
    assert_eq!(r_mis.status_code, 409);
    assert_eq!(r_mis.error_code.as_deref(), Some("ingest_payload_mismatch"));
    assert_eq!(
        backend
            .sqlite_table_counts()
            .expect("counts after mismatch"),
        counts_before
    );
}

#[test]
fn real_sqlite_fails_closed_on_unwired_trunk_operations() {
    let base_clock = real_sqlite_base_clock_ms();
    let mut backend = RealSqliteBackend::new(
        0,
        CapacityProfile::standard(),
        MemoryPolicy::initial(),
        base_clock,
    )
    .expect("open SQLite backend");

    for op in [
        A1Operation::RecordsArchive {
            bank_id: "b1".into(),
            record_id: "r1".into(),
        },
        A1Operation::CleanupRun {
            bank_id: "b1".into(),
            idle_archive_after_days: Some(1),
            session_archive_after_days: None,
            run_archive_after_days: None,
        },
        A1Operation::SourceRevokeCleanupPage {
            run_id: "run1".into(),
            page_size: 4,
        },
    ] {
        let err = backend
            .apply(&op)
            .expect_err("unwired trunk operation must fail closed, never silently fake");
        assert!(
            err.to_string().contains("not yet wired on trunk"),
            "unexpected error for {op:?}: {err}"
        );
    }
}
