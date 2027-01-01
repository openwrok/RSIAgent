"""Offline full-size synthetic statistics verification harness (plan2:LC-02b).

Covers:
  - F1 variance conversion (pilot_sigma_d_for_k3 with kappa_repo=1.15) against
    docs/phase2/norms/n9-evidence-interfaces/vectors/f1-variance.json and 25-cluster pilots;
  - Exact discrete skewed zero-mean counterexample (7.3986% / 4.2097%) and
    tests/statistics/golden/signflip_descriptive_v1.json;
  - Fail-closed validity evaluation (W1..W5, CAL-2, B0x donor map, and budget_stopped)
    with whole-cluster cross-arm exclusion before any hypothesis rejection
    (plan2:D-44, plan2:D-55, plan2:G0-13, plan2:A2-06, plan2:A3-06);
  - Full-size synthetic Gate 0 (80 clusters x 2 arms x 3 = 480 rows), A-2 L2
    (75 clusters x 4 arms x 3 = 900 rows), and A-3 L2 (75 clusters x 5 arms x 3 =
    1,125 rows) outcome tables directly ingested by scripts/signflip_descriptive.py;
  - Five-arm six-step fixed-sequence stopping order and static scaffold premise
    guard (plan2:D-32);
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
A2_L2_ARMS: tuple[str, ...] = ("A", "B0", "B0x", "Mem-Min")
A3_L2_ARMS: tuple[str, ...] = ("A", "B0", "B1", "C", "B0+C")
A3_SIX_STEP_HYPOTHESES: tuple[tuple[str, str, str, bool], ...] = (
    ("H1", "B0+C", "A", False),
    ("H2", "B0+C", "B0", False),
    ("H3", "B0+C", "C", False),
    ("H4", "B0+C", "B1", True),
    ("H5", "C", "A", False),
    ("H6", "C", "B1", True),
)
W1_COUNTED_TRUNCATION_REASONS: frozenset[str] = frozenset(
    {"truncated_cost_cap", "truncated_wall_clock"}
)
W1_MAX_TRUNCATION_RATIO = Fraction(1, 10)
W2_MAX_INVALID_RATIO = Fraction(1, 10)
MAX_RC = Fraction(11, 10)
MAX_RL = Fraction(12, 10)

STATIC_SCAFFOLD_BELOW_BASELINE_STATEMENT = (
    "Static scaffold (B1) did not reach baseline (A); "
    "steps 4 and 6 comparisons are not established."
)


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
    slot = cluster_idx * 3 + run_idx
    total_slots = 240
    want = int(round(target_rate * total_slots))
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
            treat = [1, 1] if idx % 2 == 0 else [0, 0]
            ctrl = [0, 0] if idx % 2 == 0 else [1, 1]
        else:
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
        arms = A2_L2_ARMS
        budget_line = "B-07"
    elif stage == "a3":
        arms = A3_L2_ARMS
        budget_line = "B-09"
    else:
        raise SyntheticStatisticsError(f"unsupported L2 stage: {stage!r}")

    repos = [f"https://example.invalid/holdout/repo-{idx}" for idx in range(1, 5)]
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


def _resolve_l2_stage_arms(
    stage: str,
    outcomes: Sequence[Mapping[str, Any]],
    *,
    treatment_arm: str | None = None,
    control_arm: str | None = None,
) -> tuple[tuple[str, ...], bool]:
    """Validate explicit L2 stage ('a2'/'a3') and outcome arm membership (plan2:A2-06, plan2:A3-06, plan2:D-83)."""
    if type(stage) is not str or stage not in ("a2", "a3"):
        raise SyntheticStatisticsError(
            f"unsupported L2 stage: {stage!r}; expected 'a2' or 'a3'"
        )
    if stage == "a2":
        expected_arms = A2_L2_ARMS
        require_b0x = True
    else:
        expected_arms = A3_L2_ARMS
        require_b0x = False

    expected_set = frozenset(expected_arms)
    if treatment_arm is not None or control_arm is not None:
        if treatment_arm not in expected_set or control_arm not in expected_set:
            raise SyntheticStatisticsError(
                f"stage={stage!r} arms must be in {expected_arms!r}; "
                f"got treatment_arm={treatment_arm!r}, control_arm={control_arm!r}"
            )
        if treatment_arm == control_arm:
            raise SyntheticStatisticsError(
                f"treatment_arm and control_arm must differ; got {treatment_arm!r}"
            )

    observed_arms: set[str] = set()
    for row in outcomes:
        arm = row.get("arm")
        if type(arm) is not str or not arm.strip():
            raise SyntheticStatisticsError("outcome row missing non-empty string arm")
        observed_arms.add(arm)

    unexpected_arms = sorted(observed_arms - expected_set)
    if unexpected_arms:
        raise SyntheticStatisticsError(
            f"stage={stage!r} received unexpected arm(s) {unexpected_arms!r}; "
            f"expected subset of {expected_arms!r}"
        )
    return expected_arms, require_b0x


def evaluate_validity_conditions(
    outcomes: Sequence[Mapping[str, Any]],
    *,
    arms: Sequence[str],
    require_b0x_donor_map: bool,
    w3_ok: bool | None = None,
    w4_ok: bool | None = None,
    w5_ok: bool | None = None,
    cal2_ok: bool | None = None,
    require_cal2: bool = False,
    b0x_donor_map_ok: bool | None = None,
    extra_truncated_ids: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Evaluate W1..W5, CAL-2, B0x donor map, and budget_stopped fail-closed.

    Rules (plan2:D-44, plan2:D-55, plan2:D-83, plan2:G0-13, plan2:D-105, plan2:D-116):
      - Any row on any arm with non-empty invalid_reason or y is None invalidates
        the entire cluster across ALL arms simultaneously.
      - Any row with invalid_reason == 'budget_stopped' fails validity immediately.
      - W2: invalid_clusters / total_clusters <= 10% (total_clusters > 0).
      - W1: for every arm in arms, among valid-cluster runs only,
        (truncated_cost_cap + truncated_wall_clock + extra_truncated_ids) / valid_runs <= 10%
        (token_cap_exceeded is NOT truncation and is excluded).
      - Missing any required arm in arms fails validity immediately.
      - Caller-supplied W3, W4, W5, (when require_cal2=True) CAL-2, and
        (when require_b0x_donor_map=True) b0x_donor_map_ok fail closed unless
        explicitly passed as literal True; require_b0x_donor_map is an explicit
        required bool and is never inferred from outcome rows. When
        require_b0x_donor_map=False (e.g. A-3 or Gate 0), b0x_donor_map_status
        is explicitly 'not_applicable' and b0x_donor_map_ok is None.
    """
    if type(require_b0x_donor_map) is not bool:
        raise SyntheticStatisticsError(
            f"require_b0x_donor_map must be an explicit bool, got {require_b0x_donor_map!r}"
        )

    all_cluster_ids: set[str] = set()
    invalid_cluster_ids: set[str] = set()
    observed_arms: set[str] = set()
    budget_stopped = False

    for row in outcomes:
        cid = row.get("cluster_id")
        if type(cid) is not str or not cid.strip():
            raise SyntheticStatisticsError("outcome row missing non-empty string cluster_id")
        arm = row.get("arm")
        if type(arm) is str and arm.strip():
            observed_arms.add(arm)
        all_cluster_ids.add(cid)
        inv_reason = (row.get("invalid_reason") or "").strip()
        if inv_reason == "budget_stopped":
            budget_stopped = True
        if inv_reason != "" or row.get("y") is None:
            invalid_cluster_ids.add(cid)

    missing_arms = [arm for arm in arms if arm not in observed_arms]

    total_clusters = len(all_cluster_ids)
    valid_cluster_ids = all_cluster_ids - invalid_cluster_ids
    valid_clusters = len(valid_cluster_ids)
    invalid_clusters = len(invalid_cluster_ids)

    if total_clusters == 0:
        invalid_ratio: Fraction | None = None
        w2_ok = False
    else:
        invalid_ratio = Fraction(invalid_clusters, total_clusters)
        w2_ok = invalid_ratio <= W2_MAX_INVALID_RATIO

    per_arm_w1: dict[str, dict[str, Any]] = {}
    w1_ok = bool(arms)
    for arm in arms:
        arm_valid_rows = [
            r
            for r in outcomes
            if r.get("arm") == arm and r["cluster_id"] in valid_cluster_ids
        ]
        valid_run_count = len(arm_valid_rows)
        if valid_run_count == 0:
            per_arm_w1[arm] = {
                "valid_runs": 0,
                "truncated_runs": 0,
                "ratio": None,
                "ok": False,
            }
            w1_ok = False
            continue
        truncated_runs = sum(
            1
            for r in arm_valid_rows
            if r.get("truncation_reason") in W1_COUNTED_TRUNCATION_REASONS
            or r.get("arm_run_id") in extra_truncated_ids
        )
        ratio = Fraction(truncated_runs, valid_run_count)
        arm_ok = ratio <= W1_MAX_TRUNCATION_RATIO
        per_arm_w1[arm] = {
            "valid_runs": valid_run_count,
            "truncated_runs": truncated_runs,
            "ratio": sf.rational_payload(ratio),
            "ok": arm_ok,
        }
        if not arm_ok:
            w1_ok = False

    w3_passed = w3_ok is True
    w4_passed = w4_ok is True
    w5_passed = w5_ok is True
    cal2_passed: bool | None = (cal2_ok is True) if require_cal2 else None
    b0x_required = require_b0x_donor_map
    b0x_passed: bool | None = (b0x_donor_map_ok is True) if b0x_required else None
    b0x_status = (
        ("pass" if b0x_passed else "fail")
        if b0x_required
        else "not_applicable"
    )

    failed_conditions: list[str] = []
    if budget_stopped:
        failed_conditions.append("budget_stopped")
    if missing_arms:
        failed_conditions.append("missing_arms")
    if not w1_ok:
        failed_conditions.append("W1")
    if not w2_ok:
        failed_conditions.append("W2")
    if not w3_passed:
        failed_conditions.append("W3")
    if not w4_passed:
        failed_conditions.append("W4")
    if not w5_passed:
        failed_conditions.append("W5")
    if require_cal2 and not cal2_passed:
        failed_conditions.append("CAL-2")
    if b0x_required and not b0x_passed:
        failed_conditions.append("B0x_donor_map")

    return {
        "valid": len(failed_conditions) == 0,
        "w1_ok": w1_ok,
        "w2_ok": w2_ok,
        "w3_ok": w3_passed,
        "w4_ok": w4_passed,
        "w5_ok": w5_passed,
        "cal2_ok": cal2_passed,
        "b0x_donor_map_ok": b0x_passed,
        "b0x_donor_map_status": b0x_status,
        "budget_stopped": budget_stopped,
        "missing_arms": missing_arms,
        "total_clusters": total_clusters,
        "valid_clusters": valid_clusters,
        "invalid_clusters": invalid_clusters,
        "invalid_cluster_ratio": (
            sf.rational_payload(invalid_ratio) if invalid_ratio is not None else None
        ),
        "per_arm_w1": per_arm_w1,
        "failed_conditions": failed_conditions,
    }


def evaluate_gate0_outcomes(
    outcomes: Sequence[Mapping[str, Any]],
    *,
    treatment_arm: str = "mem_min",
    control_arm: str = "no_mem_matched",
    alpha: Fraction = Fraction(1, 20),
    seed: int = 401,
    mc_replicates: int = 10_000,
    bootstrap_replicates: int = 10_000,
    w3_ok: bool | None = None,
    w4_ok: bool | None = None,
    w5_ok: bool | None = None,
    exploratory: bool = False,
    interim_stopped: bool = False,
    extra_truncated_ids: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Evaluate Gate 0 outcomes with fail-closed W1..W5 validity and spec precedence (plan2:G0-13)."""
    validity = evaluate_validity_conditions(
        outcomes,
        arms=(treatment_arm, control_arm),
        w3_ok=w3_ok,
        w4_ok=w4_ok,
        w5_ok=w5_ok,
        require_cal2=False,
        b0x_donor_map_ok=None,
        require_b0x_donor_map=False,
        extra_truncated_ids=extra_truncated_ids,
    )
    recomp: dict[str, Any] | None = None
    if (
        validity["valid_clusters"] > 0
        and validity["per_arm_w1"][treatment_arm]["valid_runs"] > 0
        and validity["per_arm_w1"][control_arm]["valid_runs"] > 0
    ):
        recomp = sf.recompute_from_outcomes(
            outcomes,
            treatment_arm=treatment_arm,
            control_arm=control_arm,
            seed=seed,
            mc_replicates=mc_replicates,
            bootstrap_replicates=bootstrap_replicates,
        )

    if exploratory:
        verdict = "exploratory"
    elif not validity["valid"] or recomp is None or recomp["any_ratio_uncomputable"]:
        verdict = "invalid"
    elif (
        interim_stopped
        or _exact_fraction(recomp["signflip"]["p"]) >= alpha
        or _exact_fraction(recomp["R_c"]["ratio"]) > MAX_RC
        or _exact_fraction(recomp["R_l"]["ratio"]) > MAX_RL
    ):
        verdict = "fail"
    else:
        verdict = "pass"

    return {
        "ok": True,
        "verdict": verdict,
        "exploratory": exploratory,
        "interim_stopped": interim_stopped,
        "validity": validity,
        "recompute": recomp,
        "p": recomp["signflip"]["p"] if recomp is not None else None,
        "R_c": recomp["R_c"] if recomp is not None else None,
        "R_l": recomp["R_l"] if recomp is not None else None,
    }


def evaluate_a2_l2_outcomes(
    outcomes: Sequence[Mapping[str, Any]],
    *,
    alpha: Fraction = Fraction(1, 20),
    seed: int = 101,
    mc_replicates: int = 10_000,
    bootstrap_replicates: int = 10_000,
    w3_ok: bool | None = None,
    w4_ok: bool | None = None,
    w5_ok: bool | None = None,
    cal2_ok: bool | None = None,
    b0x_donor_map_ok: bool | None = None,
) -> dict[str, Any]:
    """Evaluate A-2 L2 outcomes with fail-closed W1..W5 + CAL-2 + B0x donor map gating (plan2:A2-06, plan2:D-55).

    Computes validity BEFORE any hypothesis rejection: if invalid, returns
    status='invalid', effect_eligible=False, and never rejects any step.
    b0x_donor_map_ok fails closed unless explicitly passed as literal True.
    B0 vs Mem-Min is strictly descriptive (NO p-value, NO non-inferiority gate).
    """
    expected_arms, require_b0x = _resolve_l2_stage_arms("a2", outcomes)
    validity = evaluate_validity_conditions(
        outcomes,
        arms=expected_arms,
        w3_ok=w3_ok,
        w4_ok=w4_ok,
        w5_ok=w5_ok,
        cal2_ok=cal2_ok,
        require_cal2=True,
        b0x_donor_map_ok=b0x_donor_map_ok,
        require_b0x_donor_map=require_b0x,
    )

    descriptive_only: dict[str, Any] | None = None
    if (
        validity["valid_clusters"] > 0
        and validity["per_arm_w1"]["B0"]["valid_runs"] > 0
        and validity["per_arm_w1"]["Mem-Min"]["valid_runs"] > 0
    ):
        raw_desc = sf.recompute_from_outcomes(
            outcomes,
            treatment_arm="B0",
            control_arm="Mem-Min",
            seed=seed,
            mc_replicates=1,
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

    if not validity["valid"]:
        return {
            "ok": True,
            "status": "invalid",
            "effect_eligible": False,
            "validity": validity,
            "primary_b0_vs_a": None,
            "primary_tested": False,
            "primary_rejected": False,
            "primary_status": "invalid",
            "secondary_b0_vs_b0x": None,
            "secondary_tested": False,
            "secondary_rejected": False,
            "secondary_status": "invalid",
            "descriptive_b0_vs_mem_min": descriptive_only,
        }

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
    primary_status = "rejected" if primary_rejected else "not_rejected"

    secondary_tested = primary_rejected
    b0_vs_b0x: dict[str, Any] | None = None
    if secondary_tested:
        b0_vs_b0x = sf.recompute_from_outcomes(
            outcomes,
            treatment_arm="B0",
            control_arm="B0x",
            seed=seed,
            mc_replicates=mc_replicates,
            bootstrap_replicates=bootstrap_replicates,
        )
        secondary_rejected = _exact_fraction(b0_vs_b0x["signflip"]["p"]) < alpha
        secondary_status = "rejected" if secondary_rejected else "not_rejected"
    else:
        secondary_rejected = False
        secondary_status = "not_tested_stopped_earlier"

    effect_eligible = primary_rejected
    return {
        "ok": True,
        "status": "pass" if effect_eligible else "fail",
        "effect_eligible": effect_eligible,
        "validity": validity,
        "primary_b0_vs_a": primary,
        "primary_tested": True,
        "primary_rejected": primary_rejected,
        "primary_status": primary_status,
        "secondary_b0_vs_b0x": b0_vs_b0x,
        "secondary_tested": secondary_tested,
        "secondary_rejected": secondary_rejected,
        "secondary_status": secondary_status,
        "descriptive_b0_vs_mem_min": descriptive_only,
    }


def evaluate_a3_six_step_sequence(
    outcomes: Sequence[Mapping[str, Any]],
    *,
    alpha: Fraction = Fraction(1, 20),
    seed: int = 202,
    mc_replicates: int = 10_000,
    bootstrap_replicates: int = 10_000,
    w3_ok: bool | None = None,
    w4_ok: bool | None = None,
    w5_ok: bool | None = None,
    cal2_ok: bool | None = None,
) -> dict[str, Any]:
    """Evaluate A-3 5-arm 6-step fixed-sequence stopping order and B1>=A premise (plan2:D-32, plan2:D-55).

    Computes validity (W1..W5 + CAL-2) BEFORE any hypothesis rejection: if invalid,
    returns status='invalid', effect_eligible=False, and every step as tested=False,
    rejected=False, status='invalid'. B0x donor mapping does not apply to A-3 and is
    explicitly reported as b0x_donor_map_status='not_applicable'.
    When valid and B1 < A, step 4 is NOT tested (tested=False, no p-value computed),
    carries status='static_scaffold_below_baseline' with STATIC_SCAFFOLD_BELOW_BASELINE_STATEMENT,
    stops steps 5 and 6, and leaves steps 1..3 effect_eligible unaffected.
    """
    expected_arms, require_b0x = _resolve_l2_stage_arms("a3", outcomes)
    validity = evaluate_validity_conditions(
        outcomes,
        arms=expected_arms,
        w3_ok=w3_ok,
        w4_ok=w4_ok,
        w5_ok=w5_ok,
        cal2_ok=cal2_ok,
        require_cal2=True,
        b0x_donor_map_ok=None,
        require_b0x_donor_map=require_b0x,
    )

    if not validity["valid"]:
        invalid_steps = [
            {
                "step": step_idx,
                "hypothesis_id": hid,
                "treatment_arm": treat,
                "control_arm": ctrl,
                "tested": False,
                "rejected": False,
                "status": "invalid",
            }
            for step_idx, (hid, treat, ctrl, _needs) in enumerate(A3_SIX_STEP_HYPOTHESES, 1)
        ]
        return {
            "ok": True,
            "status": "invalid",
            "validity": validity,
            "b0x_donor_map_status": validity["b0x_donor_map_status"],
            "b1_baseline_premise_met": None,
            "b1_vs_a_point_estimate": None,
            "premise_statement": None,
            "stopped_at_step": None,
            "effect_eligible": False,
            "steps": invalid_steps,
        }

    b1_vs_a = sf.recompute_from_outcomes(
        outcomes,
        treatment_arm="B1",
        control_arm="A",
        seed=seed,
        mc_replicates=1,
        bootstrap_replicates=bootstrap_replicates,
    )
    b1_pe = _exact_fraction(b1_vs_a["signflip"]["point_estimate"])
    b1_premise_met = b1_pe >= Fraction(0, 1)
    premise_statement = None if b1_premise_met else STATIC_SCAFFOLD_BELOW_BASELINE_STATEMENT

    steps: list[dict[str, Any]] = []
    stopped = False
    stopped_at_step: int | None = None

    for step_idx, (hid, treat, ctrl, needs_b1_premise) in enumerate(A3_SIX_STEP_HYPOTHESES, 1):
        if stopped:
            desc = sf.recompute_from_outcomes(
                outcomes,
                treatment_arm=treat,
                control_arm=ctrl,
                seed=seed,
                mc_replicates=1,
                bootstrap_replicates=bootstrap_replicates,
            )
            steps.append(
                {
                    "step": step_idx,
                    "hypothesis_id": hid,
                    "treatment_arm": treat,
                    "control_arm": ctrl,
                    "tested": False,
                    "rejected": False,
                    "status": "not_tested_stopped_earlier",
                    "point_estimate": desc["signflip"]["point_estimate"],
                    "bootstrap_ci_95": desc["signflip"]["bootstrap_ci_95"],
                }
            )
            continue

        if needs_b1_premise and not b1_premise_met:
            stopped = True
            stopped_at_step = step_idx
            desc = sf.recompute_from_outcomes(
                outcomes,
                treatment_arm=treat,
                control_arm=ctrl,
                seed=seed,
                mc_replicates=1,
                bootstrap_replicates=bootstrap_replicates,
            )
            steps.append(
                {
                    "step": step_idx,
                    "hypothesis_id": hid,
                    "treatment_arm": treat,
                    "control_arm": ctrl,
                    "tested": False,
                    "rejected": False,
                    "status": "static_scaffold_below_baseline",
                    "note": STATIC_SCAFFOLD_BELOW_BASELINE_STATEMENT,
                    "point_estimate": desc["signflip"]["point_estimate"],
                    "bootstrap_ci_95": desc["signflip"]["bootstrap_ci_95"],
                }
            )
            continue

        recomp = sf.recompute_from_outcomes(
            outcomes,
            treatment_arm=treat,
            control_arm=ctrl,
            seed=seed,
            mc_replicates=mc_replicates,
            bootstrap_replicates=bootstrap_replicates,
        )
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
                "point_estimate": recomp["signflip"]["point_estimate"],
                "bootstrap_ci_95": recomp["signflip"]["bootstrap_ci_95"],
            }
        )

    # A-3 effect eligibility requires steps 1..3 (B0+C>A, B0+C>B0, B0+C>C) all rejected.
    effect_eligible = all(steps[i]["rejected"] for i in range(3))
    return {
        "ok": True,
        "status": "pass" if effect_eligible else "fail",
        "validity": validity,
        "b0x_donor_map_status": validity["b0x_donor_map_status"],
        "b1_baseline_premise_met": b1_premise_met,
        "b1_vs_a_point_estimate": b1_vs_a["signflip"]["point_estimate"],
        "premise_statement": premise_statement,
        "stopped_at_step": stopped_at_step,
        "effect_eligible": effect_eligible,
        "steps": steps,
    }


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
    w3_ok: bool | None = None,
    w4_ok: bool | None = None,
    w5_ok: bool | None = None,
    interim_stopped: bool = False,
) -> dict[str, Any]:
    """Gate 0 post-backfill dual evaluation without mutating original rows (invalid > fail > pass)."""
    hit_set = frozenset(backfill_cap_hit_arm_run_ids)

    orig = evaluate_gate0_outcomes(
        outcomes,
        treatment_arm=treatment_arm,
        control_arm=control_arm,
        alpha=alpha,
        seed=seed,
        mc_replicates=mc_replicates,
        bootstrap_replicates=bootstrap_replicates,
        w3_ok=w3_ok,
        w4_ok=w4_ok,
        w5_ok=w5_ok,
        interim_stopped=interim_stopped,
        extra_truncated_ids=frozenset(),
    )

    # Counterfactual: leave original rows untouched; clone rows and zero y ONLY on treatment arm hits;
    # count ALL hit_set runs (both arms, restricted to valid clusters) into counterfactual W1.
    cf_rows: list[dict[str, Any]] = []
    for row in outcomes:
        cloned = dict(row)
        if (
            cloned.get("arm") == treatment_arm
            and cloned.get("arm_run_id") in hit_set
            and cloned.get("y") is not None
            and not (cloned.get("invalid_reason") or "").strip()
        ):
            cloned["y"] = 0
        cf_rows.append(cloned)

    cf = evaluate_gate0_outcomes(
        cf_rows,
        treatment_arm=treatment_arm,
        control_arm=control_arm,
        alpha=alpha,
        seed=seed,
        mc_replicates=mc_replicates,
        bootstrap_replicates=bootstrap_replicates,
        w3_ok=w3_ok,
        w4_ok=w4_ok,
        w5_ok=w5_ok,
        interim_stopped=interim_stopped,
        extra_truncated_ids=hit_set,
    )

    final_verdict = _worst_gate0_verdict((orig["verdict"], cf["verdict"]))
    return {
        "ok": True,
        "backfill_cap_hit_arm_run_ids": sorted(hit_set),
        "original_verdict": orig["verdict"],
        "backfill_counterfactual_verdict": cf["verdict"],
        "final_verdict": final_verdict,
        "original_w1_ok": orig["validity"]["w1_ok"],
        "counterfactual_w1_ok": cf["validity"]["w1_ok"],
        "original_validity": orig["validity"],
        "counterfactual_validity": cf["validity"],
        "original_t": (
            _exact_fraction(orig["recompute"]["signflip"]["T"])
            if orig["recompute"] is not None
            else None
        ),
        "counterfactual_t": (
            _exact_fraction(cf["recompute"]["signflip"]["T"])
            if cf["recompute"] is not None
            else None
        ),
        "original_p": orig["p"],
        "counterfactual_p": cf["p"],
    }


def evaluate_l2_hypothesis_backfill_worst_case(
    outcomes: Sequence[Mapping[str, Any]],
    *,
    stage: str,
    treatment_arm: str,
    control_arm: str,
    backfill_cap_hit_arm_run_ids: Sequence[str],
    alpha: Fraction = Fraction(1, 20),
    seed: int = 404,
    mc_replicates: int = 10_000,
    bootstrap_replicates: int = 10_000,
    w3_ok: bool | None = None,
    w4_ok: bool | None = None,
    w5_ok: bool | None = None,
    cal2_ok: bool | None = None,
    b0x_donor_map_ok: bool | None = None,
) -> dict[str, Any]:
    """L2 per-hypothesis X > Y post-backfill dual evaluation (invalid > not_rejected > rejected).

    Stage is an explicit required parameter ('a2' or 'a3') and is never inferred from outcome rows
    (plan2:A2-06, plan2:A3-06, plan2:D-55, plan2:D-83, plan2:D-105, plan2:D-116):
      - stage='a2': arm set must be A2_L2_ARMS (A, B0, B0x, Mem-Min); missing any arm or
        b0x_donor_map_ok is not True renders the result invalid; unexpected arms raise.
      - stage='a3': arm set must be A3_L2_ARMS (A, B0, B1, C, B0+C); any B0x or other
        unexpected arm raises SyntheticStatisticsError; missing any arm renders invalid;
        b0x_donor_map_status is explicitly 'not_applicable'.
    Only runs belonging to treatment_arm (X) in backfill_cap_hit_arm_run_ids have y set to 0;
    control_arm (Y) outcomes remain unchanged.
    """
    expected_arms, require_b0x = _resolve_l2_stage_arms(
        stage,
        outcomes,
        treatment_arm=treatment_arm,
        control_arm=control_arm,
    )
    hit_set = frozenset(backfill_cap_hit_arm_run_ids)

    orig_validity = evaluate_validity_conditions(
        outcomes,
        arms=expected_arms,
        w3_ok=w3_ok,
        w4_ok=w4_ok,
        w5_ok=w5_ok,
        cal2_ok=cal2_ok,
        require_cal2=True,
        b0x_donor_map_ok=b0x_donor_map_ok,
        require_b0x_donor_map=require_b0x,
        extra_truncated_ids=frozenset(),
    )
    orig_recomp: dict[str, Any] | None = None
    if (
        orig_validity["valid_clusters"] > 0
        and orig_validity["per_arm_w1"][treatment_arm]["valid_runs"] > 0
        and orig_validity["per_arm_w1"][control_arm]["valid_runs"] > 0
    ):
        orig_recomp = sf.recompute_from_outcomes(
            outcomes,
            treatment_arm=treatment_arm,
            control_arm=control_arm,
            seed=seed,
            mc_replicates=mc_replicates,
            bootstrap_replicates=bootstrap_replicates,
        )
    orig_status = (
        "invalid"
        if (not orig_validity["valid"] or orig_recomp is None)
        else ("rejected" if _exact_fraction(orig_recomp["signflip"]["p"]) < alpha else "not_rejected")
    )

    cf_rows: list[dict[str, Any]] = []
    for row in outcomes:
        cloned = dict(row)
        if (
            cloned.get("arm") == treatment_arm
            and cloned.get("arm_run_id") in hit_set
            and cloned.get("y") is not None
            and not (cloned.get("invalid_reason") or "").strip()
        ):
            cloned["y"] = 0
        cf_rows.append(cloned)

    cf_validity = evaluate_validity_conditions(
        cf_rows,
        arms=expected_arms,
        w3_ok=w3_ok,
        w4_ok=w4_ok,
        w5_ok=w5_ok,
        cal2_ok=cal2_ok,
        require_cal2=True,
        b0x_donor_map_ok=b0x_donor_map_ok,
        require_b0x_donor_map=require_b0x,
        extra_truncated_ids=hit_set,
    )
    cf_recomp: dict[str, Any] | None = None
    if (
        cf_validity["valid_clusters"] > 0
        and cf_validity["per_arm_w1"][treatment_arm]["valid_runs"] > 0
        and cf_validity["per_arm_w1"][control_arm]["valid_runs"] > 0
    ):
        cf_recomp = sf.recompute_from_outcomes(
            cf_rows,
            treatment_arm=treatment_arm,
            control_arm=control_arm,
            seed=seed,
            mc_replicates=mc_replicates,
            bootstrap_replicates=bootstrap_replicates,
        )
    cf_status = (
        "invalid"
        if (not cf_validity["valid"] or cf_recomp is None)
        else ("rejected" if _exact_fraction(cf_recomp["signflip"]["p"]) < alpha else "not_rejected")
    )

    return {
        "ok": True,
        "stage": stage,
        "treatment_arm": treatment_arm,
        "control_arm": control_arm,
        "original_t": _exact_fraction(orig_recomp["signflip"]["T"]) if orig_recomp is not None else None,
        "counterfactual_t": _exact_fraction(cf_recomp["signflip"]["T"]) if cf_recomp is not None else None,
        "original_status": orig_status,
        "counterfactual_status": cf_status,
        "final_status": _worst_l2_status((orig_status, cf_status)),
        "original_validity": orig_validity,
        "counterfactual_validity": cf_validity,
    }


def run_lc02b_statistics_suite() -> dict[str, Any]:
    """Execute the complete offline synthetic LC-02b statistics verification suite."""
    f1 = verify_f1_variance_vectors()
    golden = verify_signflip_golden_and_skewed_counterexample()

    a2_rows = build_synthetic_l2_outcomes(
        stage="a2",
        arm_pass_rates={"A": 0.30, "B0": 0.70, "B0x": 0.35, "Mem-Min": 0.65},
    )
    a2 = evaluate_a2_l2_outcomes(
        a2_rows,
        seed=101,
        mc_replicates=400,
        bootstrap_replicates=400,
        w3_ok=True,
        w4_ok=True,
        w5_ok=True,
        cal2_ok=True,
        b0x_donor_map_ok=True,
    )

    a3_rows = build_synthetic_l2_outcomes(
        stage="a3",
        arm_pass_rates={"A": 0.25, "B0": 0.50, "B1": 0.35, "C": 0.55, "B0+C": 0.85},
    )
    a3 = evaluate_a3_six_step_sequence(
        a3_rows,
        seed=202,
        mc_replicates=400,
        bootstrap_replicates=400,
        w3_ok=True,
        w4_ok=True,
        w5_ok=True,
        cal2_ok=True,
    )

    g0_rows = build_synthetic_gate0_outcomes(treat_pass_rate=0.70, ctrl_pass_rate=0.30)
    treat_26 = [r["arm_run_id"] for r in g0_rows if r["arm"] == "mem_min" and r["y"] == 1][:26]
    m02 = evaluate_gate0_backfill_worst_case(
        g0_rows,
        backfill_cap_hit_arm_run_ids=treat_26,
        seed=401,
        mc_replicates=400,
        bootstrap_replicates=400,
        w3_ok=True,
        w4_ok=True,
        w5_ok=True,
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
