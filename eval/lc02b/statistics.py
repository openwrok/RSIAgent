"""Offline full-size synthetic statistics verification harness (plan2:LC-02b).

Covers:
  - F1 variance conversion (pilot_sigma_d_for_k3 with kappa_repo=1.15) against
    docs/phase2/norms/n9-evidence-interfaces/vectors/f1-variance.json and 25-cluster pilots;
  - Exact discrete skewed zero-mean counterexample (7.3986% / 4.2097%) and
    tests/statistics/golden/signflip_descriptive_v1.json;
  - Full-size synthetic A-2 L2 (75 clusters x 4 arms x 3 = 900 rows) and A-3 L2
    (75 clusters x 5 arms x 3 = 1,125 rows) outcome tables directly ingested by
    scripts/signflip_descriptive.py;
  - Five-arm six-step fixed-sequence stopping order and static scaffold premise
    (plan2:D-32);
  - Post-backfill worst-case dual calculation and verdict precedence for Gate 0
    (invalid > fail > pass) and L2 (invalid > not_rejected > rejected) with
    role-dependent arm zeroing (plan2:D-105, plan2:D-116).

Python 3.12 standard library only. Zero paid calls; synthetic test-only fixtures.
"""

from __future__ import annotations

from fractions import Fraction
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any, Mapping, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
F1_VECTORS_PATH = (
    REPO_ROOT
    / "docs"
    / "phase2"
    / "norms"
    / "n9-evidence-interfaces"
    / "vectors"
    / "f1-variance.json"
)
SIGNFLIP_GOLDEN_PATH = (
    REPO_ROOT / "tests" / "statistics" / "golden" / "signflip_descriptive_v1.json"
)

GATE0_VERDICT_PRIORITY = {"invalid": 0, "fail": 1, "pass": 2}
L2_STATUS_PRIORITY = {"invalid": 0, "not_rejected": 1, "rejected": 2}
A3_SIX_STEP_HYPOTHESES: tuple[tuple[str, str, str, bool], ...] = (
    ("H1", "B0+C", "A", False),
    ("H2", "B0+C", "B0", False),
    ("H3", "B0+C", "C", False),
    ("H4", "B0+C", "B1", True),
    ("H5", "C", "A", False),
    ("H6", "C", "B1", True),
)
W1_MAX_TRUNCATION_RATIO = Fraction(1, 10)
W2_MAX_INVALID_RATIO = Fraction(1, 10)
MAX_RC = Fraction(11, 10)
MAX_RL = Fraction(12, 10)


def _load_signflip() -> Any:
    mod_name = "rsia_signflip_descriptive"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    path = REPO_ROOT / "scripts" / "signflip_descriptive.py"
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    prev, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = prev
    return mod


sf = _load_signflip()


class SyntheticStatisticsError(ValueError):
    """Raised when synthetic LC-02b statistics checks detect a mismatch or violation."""


def _exact_fraction(payload: Mapping[str, Any]) -> Fraction:
    return Fraction(payload["exact"])


def _deterministic_arm_run_id(seed_tag: str) -> str:
    return hashlib.sha256(seed_tag.encode("utf-8")).hexdigest()[:32]


def _make_outcome_row(
    *,
    repo: str,
    cluster_id: str,
    arm: str,
    run_index: int,
    y: int,
    cost_usd_micros: int,
    latency_ms: int,
    budget_line: str,
    part: str,
    candidate_id: str | None = None,
    truncation_reason: str = "none",
    invalid_reason: str = "",
) -> dict[str, Any]:
    arm_run_id = _deterministic_arm_run_id(
        f"{budget_line}|{cluster_id}|{arm}|{run_index}|{candidate_id}"
    )
    return {
        "repo": repo,
        "cluster_id": cluster_id,
        "arm": arm,
        "run_index": run_index,
        "arm_run_id": arm_run_id,
        "y": y,
        "truncation_reason": truncation_reason,
        "token_cap_exceeded": False,
        "usage_incomplete_requests": 0,
        "over_reserve_requests": 0,
        "unclassified_usage_requests": 0,
        "input_tokens": 50_000,
        "output_tokens": 8_000,
        "usage_by_category": {
            "input": 40_000,
            "cache_write_5m": 4_000,
            "cache_write_1h": 1_000,
            "cache_read": 5_000,
            "output": 8_000,
        },
        "cost_usd_micros": cost_usd_micros,
        "latency_ms": latency_ms,
        "invalid_reason": invalid_reason,
        "budget_line": budget_line,
        "part": part,
        "subtasks": [
            {"subtask_id": f"{cluster_id}-s1", "passed": True, "delivered_items": 0, "delivered_bytes": 0},
            {"subtask_id": f"{cluster_id}-s2", "passed": True, "delivered_items": 1, "delivered_bytes": 64},
            {"subtask_id": f"{cluster_id}-s3", "passed": bool(y), "delivered_items": 1, "delivered_bytes": 64},
        ],
        "moved_paths": [".mcp.json"],
        "candidate_id": candidate_id,
        "host_config_paths_sha256": "a" * 64,
    }


def _arm_pass_outcome(arm: str, cluster_idx: int, run_idx: int, target_rate: float) -> int:
    """Deterministic binary outcome achieving an exact target pass rate across 75 or 80 clusters x 3 runs."""
    # Spread wins evenly across clusters and runs using modular accumulator.
    slot = cluster_idx * 3 + run_idx
    total_slots = 240
    want = int(round(target_rate * total_slots))
    # Use deterministic prime stride so different arms have distinct but realistic patterns.
    arm_offset = sum(ord(ch) for ch in arm) * 7
    bucket = (slot * 29 + arm_offset) % total_slots
    return 1 if bucket < want else 0


def build_synthetic_pilot_clusters(
    *,
    n_clusters: int = 25,
    high_variance: bool = False,
    invalid_count: int = 0,
) -> list[dict[str, Any]]:
    """Build deterministic k=2 pilot cluster outcomes for F1 variance conversion tests."""
    clusters: list[dict[str, Any]] = []
    for idx in range(n_clusters):
        is_invalid = idx < invalid_count
        if high_variance:
            # Alternating +1 and -1 cluster diffs -> large S^2_D (~1.0), failing F1.
            treat = [1, 1] if idx % 2 == 0 else [0, 0]
            ctrl = [0, 0] if idx % 2 == 0 else [1, 1]
        else:
            # Uniform small positive diff with low dispersion -> passes F1 cleanly.
            treat = [1, 1] if idx % 5 != 0 else [1, 0]
            ctrl = [1, 0] if idx % 5 != 0 else [1, 0]
        clusters.append(
            {
                "cluster_id": f"syn-pilot-{idx + 1:02d}",
                "invalid": is_invalid,
                "treatment_y": treat,
                "control_y": ctrl,
            }
        )
    return clusters


def build_synthetic_gate0_outcomes(
    *,
    n_clusters: int = 80,
    treat_pass_rate: float = 0.70,
    ctrl_pass_rate: float = 0.30,
    treat_cost_micros: int = 410_000,
    ctrl_cost_micros: int = 400_000,
    treat_latency_ms: int = 10_500,
    ctrl_latency_ms: int = 10_000,
) -> list[dict[str, Any]]:
    """Build full-size 80-cluster x 2-arm x 3-run (480-row) synthetic Gate 0 outcomes."""
    repos = [f"https://example.invalid/holdout/repo-{idx}" for idx in range(1, 5)]
    rows: list[dict[str, Any]] = []
    for cidx in range(n_clusters):
        repo = repos[cidx % 4]
        cid = f"syn-g0-c{cidx + 1:03d}"
        for run_idx in range(3):
            y_t = _arm_pass_outcome("mem_min", cidx, run_idx, treat_pass_rate)
            y_c = _arm_pass_outcome("no_mem_matched", cidx, run_idx, ctrl_pass_rate)
            rows.append(
                _make_outcome_row(
                    repo=repo,
                    cluster_id=cid,
                    arm="mem_min",
                    run_index=run_idx,
                    y=y_t,
                    cost_usd_micros=treat_cost_micros,
                    latency_ms=treat_latency_ms,
                    budget_line="B-01",
                    part="main",
                )
            )
            rows.append(
                _make_outcome_row(
                    repo=repo,
                    cluster_id=cid,
                    arm="no_mem_matched",
                    run_index=run_idx,
                    y=y_c,
                    cost_usd_micros=ctrl_cost_micros,
                    latency_ms=ctrl_latency_ms,
                    budget_line="B-01",
                    part="main",
                )
            )
    return rows


def build_synthetic_l2_outcomes(
    *,
    stage: str,
    arm_pass_rates: Mapping[str, float],
    n_clusters: int = 75,
) -> list[dict[str, Any]]:
    """Build full-size 75-cluster L2 outcome table (A-2: 4 arms = 900 rows; A-3: 5 arms = 1,125 rows)."""
    if stage == "a2":
        arms = ("A", "B0", "B0x", "Mem-Min")
        budget_line = "B-07"
    elif stage == "a3":
        arms = ("A", "B0", "B1", "C", "B0+C")
        budget_line = "B-09"
    else:
        raise SyntheticStatisticsError(f"unsupported L2 stage: {stage!r}")

    repos = [f"https://example.invalid/holdout/repo-{idx}" for idx in range(1, 5)]
    # 75 clusters across 4 repos: 19, 19, 19, 18.
    repo_for_cluster = [repos[0]] * 19 + [repos[1]] * 19 + [repos[2]] * 19 + [repos[3]] * 18
    if n_clusters != 75:
        repo_for_cluster = [repos[idx % 4] for idx in range(n_clusters)]

    rows: list[dict[str, Any]] = []
    for cidx in range(n_clusters):
        repo = repo_for_cluster[cidx]
        cid = f"syn-{stage}-l2-c{cidx + 1:03d}"
        for arm in arms:
            rate = float(arm_pass_rates[arm])
            for run_idx in range(3):
                y = _arm_pass_outcome(arm, cidx, run_idx, rate)
                rows.append(
                    _make_outcome_row(
                        repo=repo,
                        cluster_id=cid,
                        arm=arm,
                        run_index=run_idx,
                        y=y,
                        cost_usd_micros=400_000,
                        latency_ms=10_000,
                        budget_line=budget_line,
                        part="arms",
                        candidate_id=None,
                    )
                )
    return rows


def verify_f1_variance_vectors(vectors_path: Path = F1_VECTORS_PATH) -> dict[str, Any]:
    """Verify every case in f1-variance.json against scripts/signflip_descriptive.pilot_sigma_d_for_k3."""
    payload = json.loads(vectors_path.read_text(encoding="utf-8"))
    cases = payload["cases"]
    if not cases:
        raise SyntheticStatisticsError("f1-variance.json contains no cases")
    saw_tau2_truncated = False
    for case in cases:
        got = sf.pilot_sigma_d_for_k3(case["input"]["clusters"], m=case["m"])
        expected = case["expected"]
        for key, exp_val in expected.items():
            if got.get(key) != exp_val:
                raise SyntheticStatisticsError(
                    f"f1 vector {case['name']!r} mismatch on {key}: got {got.get(key)!r} != {exp_val!r}"
                )
        if got["tau2_truncated_to_zero"]:
            saw_tau2_truncated = True
        for alt in case.get("other_m", ()):
            got_alt = sf.pilot_sigma_d_for_k3(case["input"]["clusters"], m=alt["m"])
            for key, exp_val in alt.items():
                if got_alt.get(key) != exp_val:
                    raise SyntheticStatisticsError(
                        f"f1 vector {case['name']!r} m={alt['m']} mismatch on {key}: "
                        f"{got_alt.get(key)!r} != {exp_val!r}"
                    )
    return {
        "ok": True,
        "cases_verified": len(cases),
        "saw_tau2_truncated": saw_tau2_truncated,
    }


def verify_signflip_golden_and_skewed_counterexample() -> dict[str, Any]:
    """Verify signflip_descriptive_v1.json golden vectors and exact 7.3986% / 4.2097% counterexample."""
    ok, errors = sf.verify_golden_file(SIGNFLIP_GOLDEN_PATH)
    if not ok or errors:
        raise SyntheticStatisticsError(f"signflip golden verification failed: {errors!r}")
    skew = sf.exact_skewed_zero_mean_counterexample(
        n=80,
        positive_value=Fraction(1, 3),
        negative_value=Fraction(-1, 1),
        p_positive=Fraction(3, 4),
        alphas=(Fraction(1, 20), Fraction(1, 40)),
    )
    levels = {item["alpha"]["exact"]: item["rejection_rate_percent_4dp"] for item in skew["nominal_levels"]}
    r05 = levels.get("1/20")
    r025 = levels.get("1/40")
    if r05 != "7.3986%" or r025 != "4.2097%":
        raise SyntheticStatisticsError(
            f"skewed zero-mean counterexample mismatch: alpha=0.05 -> {r05!r}, alpha=0.025 -> {r025!r}"
        )
    return {
        "ok": True,
        "golden_ok": True,
        "rate_alpha_0_05_pct": r05,
        "rate_alpha_0_025_pct": r025,
    }


def evaluate_a2_l2_outcomes(
    outcomes: Sequence[Mapping[str, Any]],
    *,
    alpha: Fraction = Fraction(1, 20),
    seed: int = 101,
    mc_replicates: int = 10_000,
    bootstrap_replicates: int = 10_000,
) -> dict[str, Any]:
    """Evaluate A-2 L2 outcomes: primary B0 > A sign-flip test + pure descriptive B0 vs Mem-Min."""
    primary = sf.recompute_from_outcomes(
        outcomes,
        treatment_arm="B0",
        control_arm="A",
        seed=seed,
        mc_replicates=mc_replicates,
        bootstrap_replicates=bootstrap_replicates,
    )
    p_primary = _exact_fraction(primary["signflip"]["p"])
    primary_rejected = p_primary < alpha

    b0_vs_b0x = sf.recompute_from_outcomes(
        outcomes,
        treatment_arm="B0",
        control_arm="B0x",
        seed=seed,
        mc_replicates=mc_replicates,
        bootstrap_replicates=bootstrap_replicates,
    )
    secondary_tested = primary_rejected
    secondary_rejected = secondary_tested and (_exact_fraction(b0_vs_b0x["signflip"]["p"]) < alpha)

    # B0 vs Mem-Min is strictly descriptive (NO p-value, NO non-inferiority gate, NO LCB/UCB).
    raw_desc = sf.recompute_from_outcomes(
        outcomes,
        treatment_arm="B0",
        control_arm="Mem-Min",
        seed=seed,
        mc_replicates=100,
        bootstrap_replicates=bootstrap_replicates,
    )
    descriptive_only = {
        "comparison": "B0 vs Mem-Min",
        "descriptive_only": True,
        "valid_clusters": raw_desc["valid_clusters"],
        "point_estimate": raw_desc["signflip"]["point_estimate"],
        "bootstrap_ci_95": raw_desc["signflip"]["bootstrap_ci_95"],
        "repo_strata": raw_desc["signflip"]["repo_strata"],
    }
    return {
        "ok": True,
        "primary_b0_vs_a": primary,
        "primary_rejected": primary_rejected,
        "secondary_b0_vs_b0x": b0_vs_b0x,
        "secondary_tested": secondary_tested,
        "secondary_rejected": secondary_rejected,
        "descriptive_b0_vs_mem_min": descriptive_only,
    }


def evaluate_a3_six_step_sequence(
    outcomes: Sequence[Mapping[str, Any]],
    *,
    alpha: Fraction = Fraction(1, 20),
    seed: int = 202,
    mc_replicates: int = 10_000,
    bootstrap_replicates: int = 10_000,
) -> dict[str, Any]:
    """Evaluate A-3 5-arm 6-step fixed-sequence stopping order and B1>=A baseline premise (plan2:D-32)."""
    b1_vs_a = sf.recompute_from_outcomes(
        outcomes,
        treatment_arm="B1",
        control_arm="A",
        seed=seed,
        mc_replicates=100,
        bootstrap_replicates=bootstrap_replicates,
    )
    b1_pe = _exact_fraction(b1_vs_a["signflip"]["point_estimate"])
    b1_premise_met = b1_pe >= Fraction(0, 1)

    steps: list[dict[str, Any]] = []
    stopped = False
    stopped_at_step: int | None = None

    for step_idx, (hid, treat, ctrl, needs_b1_premise) in enumerate(A3_SIX_STEP_HYPOTHESES, 1):
        recomp = sf.recompute_from_outcomes(
            outcomes,
            treatment_arm=treat,
            control_arm=ctrl,
            seed=seed,
            mc_replicates=mc_replicates,
            bootstrap_replicates=bootstrap_replicates,
        )
        pe = recomp["signflip"]["point_estimate"]
        ci = recomp["signflip"]["bootstrap_ci_95"]
        if stopped:
            steps.append(
                {
                    "step": step_idx,
                    "hypothesis_id": hid,
                    "treatment_arm": treat,
                    "control_arm": ctrl,
                    "tested": False,
                    "rejected": False,
                    "status": "not_tested_stopped_earlier",
                    "point_estimate": pe,
                    "bootstrap_ci_95": ci,
                }
            )
            continue

        if needs_b1_premise and not b1_premise_met:
            stopped = True
            stopped_at_step = step_idx
            steps.append(
                {
                    "step": step_idx,
                    "hypothesis_id": hid,
                    "treatment_arm": treat,
                    "control_arm": ctrl,
                    "tested": True,
                    "rejected": False,
                    "status": "static_scaffold_below_baseline",
                    "point_estimate": pe,
                    "bootstrap_ci_95": ci,
                }
            )
            continue

        p_val = _exact_fraction(recomp["signflip"]["p"])
        rejected = p_val < alpha
        if not rejected:
            stopped = True
            stopped_at_step = step_idx
        steps.append(
            {
                "step": step_idx,
                "hypothesis_id": hid,
                "treatment_arm": treat,
                "control_arm": ctrl,
                "tested": True,
                "rejected": rejected,
                "status": "rejected" if rejected else "not_rejected",
                "p": recomp["signflip"]["p"],
                "point_estimate": pe,
                "bootstrap_ci_95": ci,
            }
        )

    # A-3 effect eligibility requires steps 1..3 (B0+C>A, B0+C>B0, B0+C>C) all rejected!
    effect_eligible = all(steps[i]["rejected"] for i in range(3))
    return {
        "ok": True,
        "b1_baseline_premise_met": b1_premise_met,
        "b1_vs_a_point_estimate": b1_vs_a["signflip"]["point_estimate"],
        "stopped_at_step": stopped_at_step,
        "effect_eligible": effect_eligible,
        "steps": steps,
    }


def _w1_truncation_ok(
    outcomes: Sequence[Mapping[str, Any]],
    *,
    arms: Sequence[str],
    extra_truncated_ids: frozenset[str] = frozenset(),
) -> bool:
    """W1: per-arm truncation rate (truncated_cost_cap / truncated_wall_clock + backfill hits) <= 10%."""
    for arm in arms:
        arm_rows = [
            r for r in outcomes if r["arm"] == arm and not (r.get("invalid_reason") or "").strip()
        ]
        if not arm_rows:
            return False
        truncated = sum(
            1
            for r in arm_rows
            if r.get("truncation_reason") in ("truncated_cost_cap", "truncated_wall_clock")
            or r.get("arm_run_id") in extra_truncated_ids
        )
        if Fraction(truncated, len(arm_rows)) > W1_MAX_TRUNCATION_RATIO:
            return False
    return True


def _gate0_verdict_from_recompute(
    recomp: Mapping[str, Any],
    *,
    w1_ok: bool,
    alpha: Fraction,
) -> str:
    invalid_ratio = _exact_fraction(recomp["invalid_cluster_ratio"])
    if not w1_ok or invalid_ratio > W2_MAX_INVALID_RATIO or recomp["any_ratio_uncomputable"]:
        return "invalid"
    p_val = _exact_fraction(recomp["signflip"]["p"])
    rc_val = _exact_fraction(recomp["R_c"]["ratio"])
    rl_val = _exact_fraction(recomp["R_l"]["ratio"])
    if p_val >= alpha or rc_val > MAX_RC or rl_val > MAX_RL:
        return "fail"
    return "pass"


def _worst_gate0_verdict(verdicts: Sequence[str]) -> str:
    return min(verdicts, key=lambda v: GATE0_VERDICT_PRIORITY[v])


def _worst_l2_status(statuses: Sequence[str]) -> str:
    return min(statuses, key=lambda s: L2_STATUS_PRIORITY[s])


def evaluate_gate0_backfill_worst_case(
    outcomes: Sequence[Mapping[str, Any]],
    *,
    backfill_cap_hit_arm_run_ids: Sequence[str],
    treatment_arm: str = "mem_min",
    control_arm: str = "no_mem_matched",
    alpha: Fraction = Fraction(1, 20),
    seed: int = 401,
    mc_replicates: int = 10_000,
    bootstrap_replicates: int = 10_000,
) -> dict[str, Any]:
    """Gate 0 post-backfill dual evaluation without mutating original rows (invalid > fail > pass)."""
    hit_set = frozenset(backfill_cap_hit_arm_run_ids)
    arms = (treatment_arm, control_arm)

    orig_recomp = sf.recompute_from_outcomes(
        outcomes,
        treatment_arm=treatment_arm,
        control_arm=control_arm,
        seed=seed,
        mc_replicates=mc_replicates,
        bootstrap_replicates=bootstrap_replicates,
    )
    orig_w1 = _w1_truncation_ok(outcomes, arms=arms)
    orig_verdict = _gate0_verdict_from_recompute(orig_recomp, w1_ok=orig_w1, alpha=alpha)

    # Counterfactual: leave original rows untouched; clone rows and zero y ONLY on treatment arm hits;
    # count ALL hit_set runs (both arms) into counterfactual W1.
    cf_rows: list[dict[str, Any]] = []
    for row in outcomes:
        cloned = dict(row)
        if cloned["arm"] == treatment_arm and cloned["arm_run_id"] in hit_set:
            cloned["y"] = 0
        cf_rows.append(cloned)

    cf_recomp = sf.recompute_from_outcomes(
        cf_rows,
        treatment_arm=treatment_arm,
        control_arm=control_arm,
        seed=seed,
        mc_replicates=mc_replicates,
        bootstrap_replicates=bootstrap_replicates,
    )
    cf_w1 = _w1_truncation_ok(outcomes, arms=arms, extra_truncated_ids=hit_set)
    cf_verdict = _gate0_verdict_from_recompute(cf_recomp, w1_ok=cf_w1, alpha=alpha)

    final_verdict = _worst_gate0_verdict((orig_verdict, cf_verdict))
    return {
        "ok": True,
        "backfill_cap_hit_arm_run_ids": sorted(hit_set),
        "original_verdict": orig_verdict,
        "backfill_counterfactual_verdict": cf_verdict,
        "final_verdict": final_verdict,
        "original_w1_ok": orig_w1,
        "counterfactual_w1_ok": cf_w1,
        "original_p": orig_recomp["signflip"]["p"],
        "counterfactual_p": cf_recomp["signflip"]["p"],
    }


def evaluate_l2_hypothesis_backfill_worst_case(
    outcomes: Sequence[Mapping[str, Any]],
    *,
    treatment_arm: str,
    control_arm: str,
    backfill_cap_hit_arm_run_ids: Sequence[str],
    alpha: Fraction = Fraction(1, 20),
    seed: int = 404,
    mc_replicates: int = 10_000,
    bootstrap_replicates: int = 10_000,
) -> dict[str, Any]:
    """L2 per-hypothesis X > Y post-backfill dual evaluation (invalid > not_rejected > rejected).

    Only runs belonging to treatment_arm (X) in backfill_cap_hit_arm_run_ids have y set to 0;
    control_arm (Y) outcomes remain unchanged. W1 checks both arms with hit_set counted.
    """
    hit_set = frozenset(backfill_cap_hit_arm_run_ids)
    arms = (treatment_arm, control_arm)

    orig_recomp = sf.recompute_from_outcomes(
        outcomes,
        treatment_arm=treatment_arm,
        control_arm=control_arm,
        seed=seed,
        mc_replicates=mc_replicates,
        bootstrap_replicates=bootstrap_replicates,
    )
    orig_w1 = _w1_truncation_ok(outcomes, arms=arms)
    orig_status = (
        "invalid"
        if (not orig_w1 or _exact_fraction(orig_recomp["invalid_cluster_ratio"]) > W2_MAX_INVALID_RATIO)
        else ("rejected" if _exact_fraction(orig_recomp["signflip"]["p"]) < alpha else "not_rejected")
    )

    cf_rows: list[dict[str, Any]] = []
    for row in outcomes:
        cloned = dict(row)
        if cloned["arm"] == treatment_arm and cloned["arm_run_id"] in hit_set:
            cloned["y"] = 0
        cf_rows.append(cloned)

    cf_recomp = sf.recompute_from_outcomes(
        cf_rows,
        treatment_arm=treatment_arm,
        control_arm=control_arm,
        seed=seed,
        mc_replicates=mc_replicates,
        bootstrap_replicates=bootstrap_replicates,
    )
    cf_w1 = _w1_truncation_ok(outcomes, arms=arms, extra_truncated_ids=hit_set)
    cf_status = (
        "invalid"
        if (not cf_w1 or _exact_fraction(cf_recomp["invalid_cluster_ratio"]) > W2_MAX_INVALID_RATIO)
        else ("rejected" if _exact_fraction(cf_recomp["signflip"]["p"]) < alpha else "not_rejected")
    )

    return {
        "ok": True,
        "treatment_arm": treatment_arm,
        "control_arm": control_arm,
        "original_t": _exact_fraction(orig_recomp["signflip"]["T"]),
        "counterfactual_t": _exact_fraction(cf_recomp["signflip"]["T"]),
        "original_status": orig_status,
        "counterfactual_status": cf_status,
        "final_status": _worst_l2_status((orig_status, cf_status)),
    }


def run_lc02b_statistics_suite() -> dict[str, Any]:
    """Execute the complete offline synthetic LC-02b statistics verification suite."""
    f1 = verify_f1_variance_vectors()
    golden = verify_signflip_golden_and_skewed_counterexample()

    a2_rows = build_synthetic_l2_outcomes(
        stage="a2",
        arm_pass_rates={"A": 0.30, "B0": 0.70, "B0x": 0.35, "Mem-Min": 0.65},
    )
    a2 = evaluate_a2_l2_outcomes(a2_rows, seed=101, mc_replicates=400, bootstrap_replicates=400)

    a3_rows = build_synthetic_l2_outcomes(
        stage="a3",
        arm_pass_rates={"A": 0.25, "B0": 0.50, "B1": 0.35, "C": 0.55, "B0+C": 0.85},
    )
    a3 = evaluate_a3_six_step_sequence(a3_rows, seed=202, mc_replicates=400, bootstrap_replicates=400)

    g0_rows = build_synthetic_gate0_outcomes(treat_pass_rate=0.70, ctrl_pass_rate=0.30)
    treat_26 = [r["arm_run_id"] for r in g0_rows if r["arm"] == "mem_min" and r["y"] == 1][:26]
    m02 = evaluate_gate0_backfill_worst_case(
        g0_rows,
        backfill_cap_hit_arm_run_ids=treat_26,
        seed=401,
        mc_replicates=400,
        bootstrap_replicates=400,
    )
    return {
        "ok": True,
        "f1_vectors": f1,
        "signflip_golden": golden,
        "a2_l2_rows": len(a2_rows),
        "a3_l2_rows": len(a3_rows),
        "a2_primary_rejected": a2["primary_rejected"],
        "a3_effect_eligible": a3["effect_eligible"],
        "m02_gate0_verdict": m02["final_verdict"],
    }
