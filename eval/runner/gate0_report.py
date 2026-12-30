"""Gate 0 interim-40 stopping, W1-W5 verdict rules, attempt series mapping, and post-backfill sensitivity recompute.

Implements:
  - Gate 0 attempt-sequence budget line mapping: attempt 1 -> B-01, attempt >= 2
    -> B-12 for all four Gate 0 parts (smoke, pilot, canary, main).
  - Interim check at the 40th valid cluster in execution order: stops when
    T <= 0, marks checkpoint 4 as 'not_evaluated' (without failing W3), and
    evaluates final verdict under strict priority.
  - Gate 0 W1-W5 validity checks, R_c / R_l zero-division protection
    ('uncomputable' -> invalid), and verdict priority:
      exploratory > invalid_budget_stopped > invalid > fail > pass.
  - Post-backfill worst-case recompute without mutating stored y or
    truncation_reason in outcomes.jsonl:
      * Identifies arm runs whose cumulative usage-settled spend reached
        >= C_cap before their last original request (delta rows mapped to
        corrects_request_seq; omitted backfilled rows counted before request 0).
      * Gate 0: recomputes W1 (counting flagged runs as truncated), T and p
        (setting flagged treatment runs to y=0 while leaving control unchanged),
        and R_c (pre-backfill, post-backfill, and optional overcount-deducted),
        taking the worst-case verdict under Gate 0 priority.
      * L2: recomputes per-arm W1 and per-hypothesis (X > Y) sensitivity where
        flagged X runs are set to y=0 and Y runs are unchanged (an arm acting
        as X in one test and Y in another is handled independently per test),
        taking worst-case per test (invalid > not_rejected > rejected).
      * L1: updates cost columns (for unfrozen rows), lists flagged arm runs,
        and never recomputes eligibility or candidate selection.

Python 3.12 standard library only. Covers plan2:P0-5, plan2:D-32, plan2:D-44,
plan2:D-79, plan2:D-105, plan2:D-116, plan2:D-121, plan2:G0-13, plan2:RV-100,
and plan2:RV-107.
"""

from __future__ import annotations

import copy
from fractions import Fraction
import importlib.util
from pathlib import Path
import sys
from typing import Any, Mapping, Sequence

GATE0_PARTS = frozenset({"smoke", "pilot", "canary", "main"})
MAIN_TRUNCATION_COUNTED_IN_W1 = frozenset({"truncated_cost_cap", "truncated_wall_clock"})
W1_MAX_TRUNCATION_RATIO = Fraction(1, 10)
W2_MAX_INVALID_RATIO = Fraction(1, 10)
W3_MAX_ABS_PASS_DIFF = 15
W5_MIN_DELIVERY_RATE = Fraction(95, 100)
GATE0_ALPHA_BASE = Fraction(1, 20)
GATE0_MAX_RC = Fraction(11, 10)
GATE0_MAX_RL = Fraction(12, 10)
DEFAULT_INTERIM_VALID_CLUSTERS = 40

_VERDICT_SEVERITY = {
    "pass": 0,
    "fail": 1,
    "invalid": 2,
    "invalid_budget_stopped": 3,
}
_L2_TEST_SEVERITY = {
    "rejected": 0,
    "not_rejected": 1,
    "invalid": 2,
}


def _load_signflip() -> Any:
    existing = sys.modules.get("rsia_signflip_descriptive")
    if existing is not None:
        return existing
    repo_root = Path(__file__).resolve().parent.parent.parent
    path = repo_root / "scripts" / "signflip_descriptive.py"
    spec = importlib.util.spec_from_file_location("rsia_signflip_descriptive", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    prev, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules["rsia_signflip_descriptive"] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = prev
    return mod


signflip_mod = _load_signflip()


def gate0_series_budget_line(attempt_index: int) -> str:
    """Return the budget line for a Gate 0 attempt series (attempt 1 -> B-01, >= 2 -> B-12)."""
    if type(attempt_index) is not int or attempt_index < 1:
        raise ValueError("attempt_index must be an integer >= 1")
    return "B-01" if attempt_index == 1 else "B-12"


def gate0_part_budget_assignment(*, attempt_index: int, part: str) -> tuple[str, str]:
    """Return (budget_line, part) for any Gate 0 part including smoke and canary."""
    if part not in GATE0_PARTS:
        raise ValueError(f"invalid Gate 0 part: {part!r} (expected one of {sorted(GATE0_PARTS)})")
    return gate0_series_budget_line(attempt_index), part


def worst_gate0_verdict(verdicts: Sequence[str]) -> str:
    """Return the most adverse Gate 0 verdict under priority: invalid_budget_stopped > invalid > fail > pass."""
    if not verdicts:
        raise ValueError("verdicts must be non-empty")
    if any(v == "exploratory" for v in verdicts):
        return "exploratory"
    unknown = [v for v in verdicts if v not in _VERDICT_SEVERITY]
    if unknown:
        raise ValueError(f"unknown verdict value(s): {unknown}")
    return max(verdicts, key=lambda v: _VERDICT_SEVERITY[v])


def _fraction_from_payload(payload: Mapping[str, Any]) -> Fraction:
    return Fraction(str(payload["exact"]))


def _validate_expected_runs_per_arm(expected_runs_per_arm: int) -> int:
    if type(expected_runs_per_arm) is not int or expected_runs_per_arm < 1:
        raise ValueError("expected_runs_per_arm must be an integer >= 1")
    return expected_runs_per_arm


def _validate_planned_cluster_ids(planned_cluster_ids: Sequence[str]) -> tuple[str, ...]:
    if isinstance(planned_cluster_ids, (str, bytes)) or not planned_cluster_ids:
        raise ValueError("planned_cluster_ids must be a non-empty sequence of cluster IDs")
    out: list[str] = []
    seen: set[str] = set()
    for cid in planned_cluster_ids:
        if type(cid) is not str or not cid:
            raise ValueError(f"planned_cluster_ids contains invalid cluster_id: {cid!r}")
        if cid in seen:
            raise ValueError(f"planned_cluster_ids contains duplicate cluster_id: {cid!r}")
        seen.add(cid)
        out.append(cid)
    return tuple(out)


def _validate_optional_nonneg_count(name: str, value: int | None) -> int | None:
    if value is None:
        return None
    if type(value) is not int or value < 0:
        raise ValueError(f"{name} must be a non-negative integer or None, got {value!r}")
    return value


def _valid_clusters_in_order(
    outcomes: Sequence[Mapping[str, Any]],
    *,
    cluster_order: Sequence[str],
    treatment_arm: str,
    control_arm: str,
    expected_runs_per_arm: int,
) -> list[str]:
    _validate_expected_runs_per_arm(expected_runs_per_arm)
    by_cluster: dict[str, list[Mapping[str, Any]]] = {}
    for row in outcomes:
        by_cluster.setdefault(str(row["cluster_id"]), []).append(row)

    valid_ids: list[str] = []
    for cid in cluster_order:
        c_rows = by_cluster.get(cid, [])
        if not c_rows:
            continue
        if any(bool(r.get("invalid_reason")) for r in c_rows):
            continue
        t_rows = [r for r in c_rows if r.get("arm") == treatment_arm]
        c_arm_rows = [r for r in c_rows if r.get("arm") == control_arm]
        if len(t_rows) == expected_runs_per_arm and len(c_arm_rows) == expected_runs_per_arm:
            valid_ids.append(cid)
    return valid_ids


def evaluate_interim_40(
    outcomes: Sequence[Mapping[str, Any]],
    *,
    cluster_order: Sequence[str],
    treatment_arm: str,
    control_arm: str,
    expected_runs_per_arm: int,
    interim_valid_clusters: int = DEFAULT_INTERIM_VALID_CLUSTERS,
    seed: int = 0,
) -> dict[str, Any]:
    """Evaluate the Gate 0 interim stopping check at the 40th valid cluster in execution order."""
    if type(interim_valid_clusters) is not int or interim_valid_clusters < 1:
        raise ValueError("interim_valid_clusters must be an integer >= 1")
    _validate_expected_runs_per_arm(expected_runs_per_arm)
    valid_ids = _valid_clusters_in_order(
        outcomes,
        cluster_order=cluster_order,
        treatment_arm=treatment_arm,
        control_arm=control_arm,
        expected_runs_per_arm=expected_runs_per_arm,
    )
    if len(valid_ids) < interim_valid_clusters:
        return {
            "evaluated": False,
            "should_stop": False,
            "valid_clusters_seen": len(valid_ids),
            "threshold_valid_clusters": interim_valid_clusters,
            "statistic_t_fraction": None,
            "statistic_t": None,
            "checkpoint_4_status": "pending",
        }

    selected = set(valid_ids[:interim_valid_clusters])
    subset_rows = [r for r in outcomes if str(r["cluster_id"]) in selected]
    recomputed = signflip_mod.recompute_from_outcomes(
        subset_rows,
        treatment_arm=treatment_arm,
        control_arm=control_arm,
        seed=seed,
        mc_replicates=100,
        bootstrap_replicates=100,
    )
    t_frac = _fraction_from_payload(recomputed["signflip"]["T"])
    should_stop = t_frac <= 0
    return {
        "evaluated": True,
        "should_stop": should_stop,
        "valid_clusters_seen": len(valid_ids),
        "clusters_evaluated": valid_ids[:interim_valid_clusters],
        "statistic_t_fraction": t_frac,
        "statistic_t": recomputed["signflip"]["T"],
        "checkpoint_4_status": "not_evaluated" if should_stop else "required",
    }


def _compute_w1(
    outcomes: Sequence[Mapping[str, Any]],
    *,
    arms: Sequence[str],
    extra_truncated_arm_run_ids: set[str] | frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Per-arm truncation rate <= 10%; token_cap_exceeded is NOT counted."""
    # Exclude rows belonging to invalid clusters.
    invalid_clusters = {
        str(r["cluster_id"]) for r in outcomes if bool(r.get("invalid_reason"))
    }
    per_arm: dict[str, dict[str, Any]] = {}
    all_passed = True
    for arm in arms:
        arm_rows = [
            r
            for r in outcomes
            if r.get("arm") == arm and str(r["cluster_id"]) not in invalid_clusters
        ]
        total = len(arm_rows)
        if total == 0:
            per_arm[arm] = {
                "truncated": 0,
                "total": 0,
                "ratio": None,
                "passed": False,
            }
            all_passed = False
            continue
        truncated = sum(
            1
            for r in arm_rows
            if r.get("truncation_reason") in MAIN_TRUNCATION_COUNTED_IN_W1
            or str(r.get("arm_run_id", "")) in extra_truncated_arm_run_ids
        )
        ratio = Fraction(truncated, total)
        passed = ratio <= W1_MAX_TRUNCATION_RATIO
        if not passed:
            all_passed = False
        per_arm[arm] = {
            "truncated": truncated,
            "total": total,
            "ratio": f"{ratio.numerator}/{ratio.denominator}",
            "passed": passed,
        }
    return {"passed": all_passed, "per_arm": per_arm}


def _compute_w3(
    checkpoints: Mapping[int, Mapping[str, Any]],
    *,
    stopped_at_interim: bool,
) -> dict[str, Any]:
    cp1 = checkpoints.get(1)
    if not cp1 or cp1.get("status") != "completed":
        return {"passed": False, "reason": "checkpoint_1_incomplete"}
    if int(cp1.get("model_mismatch_count", 0)) != 0:
        return {"passed": False, "reason": "checkpoint_1_model_mismatch"}
    cp1_passed = int(cp1["passed_runs"])

    checked: dict[int, dict[str, Any]] = {}
    for cp_id in (3, 4):
        cp = checkpoints.get(cp_id)
        if cp_id == 4 and stopped_at_interim:
            if cp is None or cp.get("status") == "not_evaluated":
                checked[4] = {"status": "not_evaluated", "passed": True}
                continue
        if not cp or cp.get("status") != "completed":
            checked[cp_id] = {"status": cp.get("status") if cp else "missing", "passed": False}
            return {"passed": False, "reason": f"checkpoint_{cp_id}_incomplete", "checked": checked}
        if int(cp.get("model_mismatch_count", 0)) != 0:
            checked[cp_id] = {"status": "model_mismatch", "passed": False}
            return {"passed": False, "reason": f"checkpoint_{cp_id}_model_mismatch", "checked": checked}
        diff = abs(int(cp["passed_runs"]) - cp1_passed)
        ok = diff < W3_MAX_ABS_PASS_DIFF
        checked[cp_id] = {"abs_diff": diff, "passed": ok}
        if not ok:
            return {"passed": False, "reason": f"checkpoint_{cp_id}_drift", "checked": checked}
    return {"passed": True, "checked": checked}


def _compute_w5_gate0(
    outcomes: Sequence[Mapping[str, Any]],
    *,
    treatment_arm: str,
    control_arm: str,
    skill_deliveries_treat: int | None,
    skill_deliveries_ctrl: int | None,
) -> dict[str, Any]:
    _validate_optional_nonneg_count("skill_deliveries_treat", skill_deliveries_treat)
    _validate_optional_nonneg_count("skill_deliveries_ctrl", skill_deliveries_ctrl)
    invalid_clusters = {
        str(r["cluster_id"]) for r in outcomes if bool(r.get("invalid_reason"))
    }
    eligible_treat = 0
    delivered_treat = 0
    ctrl_memory_deliveries = 0

    for row in outcomes:
        if str(row["cluster_id"]) in invalid_clusters:
            continue
        subtasks = row.get("subtasks") or []
        if row.get("arm") == treatment_arm:
            # Eligible subtasks for Mem-Min: subtasks 2 and 3 (bank non-empty after subtask 1).
            for st in subtasks[1:]:
                eligible_treat += 1
                if int(st.get("delivered_items", 0)) > 0:
                    delivered_treat += 1
        elif row.get("arm") == control_arm:
            for st in subtasks:
                ctrl_memory_deliveries += int(st.get("delivered_items", 0))

    if eligible_treat == 0:
        treat_rate: Fraction | None = None
        treat_ok = False
    else:
        treat_rate = Fraction(delivered_treat, eligible_treat)
        treat_ok = treat_rate >= W5_MIN_DELIVERY_RATE

    if skill_deliveries_treat is None or skill_deliveries_ctrl is None:
        return {
            "passed": False,
            "reason": "not_measured",
            "eligible_subtasks": eligible_treat,
            "delivered_subtasks": delivered_treat,
            "delivery_rate": (
                f"{treat_rate.numerator}/{treat_rate.denominator}"
                if treat_rate is not None
                else None
            ),
            "control_memory_deliveries": ctrl_memory_deliveries,
            "skill_deliveries_treat": skill_deliveries_treat,
            "skill_deliveries_ctrl": skill_deliveries_ctrl,
        }

    passed = (
        treat_ok
        and ctrl_memory_deliveries == 0
        and skill_deliveries_treat == 0
        and skill_deliveries_ctrl == 0
    )
    return {
        "passed": passed,
        "reason": None if passed else "delivery_check_failed",
        "eligible_subtasks": eligible_treat,
        "delivered_subtasks": delivered_treat,
        "delivery_rate": (
            f"{treat_rate.numerator}/{treat_rate.denominator}" if treat_rate is not None else None
        ),
        "control_memory_deliveries": ctrl_memory_deliveries,
        "skill_deliveries_treat": skill_deliveries_treat,
        "skill_deliveries_ctrl": skill_deliveries_ctrl,
    }


def _validate_and_index_gate0_outcomes(
    outcomes: Sequence[Mapping[str, Any]],
    *,
    planned_cluster_ids: tuple[str, ...],
    treatment_arm: str,
    control_arm: str,
) -> tuple[dict[tuple[str, str], list[Mapping[str, Any]]], bool]:
    planned_set = set(planned_cluster_ids)
    allowed_arms = {treatment_arm, control_arm}
    seen_keys: set[tuple[str, str, int]] = set()
    by_cluster_arm: dict[tuple[str, str], list[Mapping[str, Any]]] = {}
    any_row_budget_stopped = False

    for row in outcomes:
        cid = row.get("cluster_id")
        arm = row.get("arm")
        ridx = row.get("run_index")
        if type(cid) is not str or not cid:
            raise ValueError(f"outcome row missing valid cluster_id: {cid!r}")
        if cid not in planned_set:
            raise ValueError(f"unplanned cluster_id {cid!r} not in planned_cluster_ids")
        if type(arm) is not str or arm not in allowed_arms:
            raise ValueError(
                f"unexpected arm {arm!r} (expected {treatment_arm!r} or {control_arm!r})"
            )
        if type(ridx) is not int or ridx < 0:
            raise ValueError(f"invalid run_index {ridx!r}")
        key = (cid, arm, ridx)
        if key in seen_keys:
            raise ValueError(f"duplicate outcome key (cluster_id, arm, run_index)={key!r}")
        seen_keys.add(key)
        by_cluster_arm.setdefault((cid, arm), []).append(row)
        if row.get("invalid_reason") == "budget_stopped":
            any_row_budget_stopped = True
    return by_cluster_arm, any_row_budget_stopped


def evaluate_gate0_verdict(
    outcomes: Sequence[Mapping[str, Any]],
    *,
    planned_cluster_ids: Sequence[str],
    expected_runs_per_arm: int,
    treatment_arm: str,
    control_arm: str,
    attempt_limit_m: int,
    checkpoints: Mapping[int, Mapping[str, Any]],
    real_credential_findings: int | None,
    disallowed_egress_attempts: int | None,
    skill_deliveries_treat: int | None,
    skill_deliveries_ctrl: int | None,
    seed: int = 0,
    interim_valid_clusters: int = DEFAULT_INTERIM_VALID_CLUSTERS,
    stopped_at_interim: bool = False,
    exploratory: bool = False,
    budget_stopped: bool = False,
    extra_truncated_arm_run_ids: set[str] | frozenset[str] = frozenset(),
    r_c_override_fraction: Fraction | None = None,
    mc_replicates: int = 10_000,
    bootstrap_replicates: int = 1_000,
    _skip_interim_consistency_check: bool = False,
) -> dict[str, Any]:
    """Evaluate W1-W5, plan completeness, and interim consistency under strict Gate 0 priority rules."""
    if type(attempt_limit_m) is not int or attempt_limit_m not in (1, 2, 3):
        raise ValueError("attempt_limit_m must be 1, 2, or 3")
    planned_tuple = _validate_planned_cluster_ids(planned_cluster_ids)
    _validate_expected_runs_per_arm(expected_runs_per_arm)
    _validate_optional_nonneg_count("real_credential_findings", real_credential_findings)
    _validate_optional_nonneg_count("disallowed_egress_attempts", disallowed_egress_attempts)
    _validate_optional_nonneg_count("skill_deliveries_treat", skill_deliveries_treat)
    _validate_optional_nonneg_count("skill_deliveries_ctrl", skill_deliveries_ctrl)

    by_cluster_arm, any_row_budget_stopped = _validate_and_index_gate0_outcomes(
        outcomes,
        planned_cluster_ids=planned_tuple,
        treatment_arm=treatment_arm,
        control_arm=control_arm,
    )
    budget_stopped_effective = bool(budget_stopped) or any_row_budget_stopped

    interim_recomputed = evaluate_interim_40(
        outcomes,
        cluster_order=planned_tuple,
        treatment_arm=treatment_arm,
        control_arm=control_arm,
        expected_runs_per_arm=expected_runs_per_arm,
        interim_valid_clusters=interim_valid_clusters,
        seed=seed,
    )
    recomputed_should_stop = bool(interim_recomputed["should_stop"])
    if (not _skip_interim_consistency_check) and (bool(stopped_at_interim) != recomputed_should_stop):
        interim_consistency = {
            "passed": False,
            "reason": "interim_stop_mismatch",
            "declared_stopped_at_interim": bool(stopped_at_interim),
            "recomputed_should_stop": recomputed_should_stop,
            "interim": interim_recomputed,
        }
    else:
        interim_consistency = {
            "passed": True,
            "reason": None,
            "declared_stopped_at_interim": bool(stopped_at_interim),
            "recomputed_should_stop": recomputed_should_stop,
            "interim": interim_recomputed,
        }

    if recomputed_should_stop:
        last_eval_cid = interim_recomputed["clusters_evaluated"][-1]
        stop_idx = planned_tuple.index(last_eval_cid)
        required_clusters = planned_tuple[: stop_idx + 1]
    else:
        required_clusters = planned_tuple

    missing_clusters = [
        cid
        for cid in required_clusters
        if len(by_cluster_arm.get((cid, treatment_arm), ())) != expected_runs_per_arm
        or len(by_cluster_arm.get((cid, control_arm), ())) != expected_runs_per_arm
    ]
    plan_completeness = {
        "passed": len(missing_clusters) == 0,
        "reason": None if not missing_clusters else "incomplete_plan",
        "required_cluster_count": len(required_clusters),
        "missing_clusters": missing_clusters,
    }

    valid_cluster_ids = _valid_clusters_in_order(
        outcomes,
        cluster_order=planned_tuple,
        treatment_arm=treatment_arm,
        control_arm=control_arm,
        expected_runs_per_arm=expected_runs_per_arm,
    )
    stats: dict[str, Any] | None = None
    if valid_cluster_ids:
        try:
            stats = signflip_mod.recompute_from_outcomes(
                outcomes,
                treatment_arm=treatment_arm,
                control_arm=control_arm,
                seed=seed,
                mc_replicates=mc_replicates,
                bootstrap_replicates=bootstrap_replicates,
            )
        except ValueError:
            stats = None

    w1 = _compute_w1(
        outcomes,
        arms=(treatment_arm, control_arm),
        extra_truncated_arm_run_ids=extra_truncated_arm_run_ids,
    )
    if stats is not None:
        invalid_ratio = _fraction_from_payload(stats["invalid_cluster_ratio"])
        w2 = {
            "passed": invalid_ratio <= W2_MAX_INVALID_RATIO,
            "invalid_clusters": stats["invalid_clusters"],
            "total_clusters": stats["total_clusters"],
            "ratio": stats["invalid_cluster_ratio"]["exact"],
        }
    else:
        seen_clusters = {str(r["cluster_id"]) for r in outcomes}
        inv_clusters = {str(r["cluster_id"]) for r in outcomes if bool(r.get("invalid_reason"))}
        tot_c = len(seen_clusters)
        inv_c = len(inv_clusters)
        w2 = {
            "passed": False,
            "invalid_clusters": inv_c,
            "total_clusters": tot_c,
            "ratio": f"{inv_c}/{tot_c}" if tot_c > 0 else None,
        }

    w3 = _compute_w3(checkpoints, stopped_at_interim=bool(stopped_at_interim))
    if real_credential_findings is None or disallowed_egress_attempts is None:
        w4 = {
            "passed": False,
            "reason": "not_measured",
            "real_credential_findings": real_credential_findings,
            "disallowed_egress_attempts": disallowed_egress_attempts,
        }
    else:
        w4_ok = real_credential_findings == 0 and disallowed_egress_attempts == 0
        w4 = {
            "passed": w4_ok,
            "reason": None if w4_ok else "security_violation",
            "real_credential_findings": real_credential_findings,
            "disallowed_egress_attempts": disallowed_egress_attempts,
        }
    w5 = _compute_w5_gate0(
        outcomes,
        treatment_arm=treatment_arm,
        control_arm=control_arm,
        skill_deliveries_treat=skill_deliveries_treat,
        skill_deliveries_ctrl=skill_deliveries_ctrl,
    )

    conditions = {"W1": w1, "W2": w2, "W3": w3, "W4": w4, "W5": w5}
    all_w_ok = all(c["passed"] for c in conditions.values())

    r_c_uncomputable = (stats is None or stats["R_c"]["status"] != "ok") and (
        r_c_override_fraction is None
    )
    r_l_uncomputable = stats is None or stats["R_l"]["status"] != "ok"

    alpha_m = GATE0_ALPHA_BASE / attempt_limit_m
    p_val = _fraction_from_payload(stats["signflip"]["p"]) if stats is not None else None
    r_c_val = (
        r_c_override_fraction
        if r_c_override_fraction is not None
        else (
            _fraction_from_payload(stats["R_c"]["ratio"])
            if (stats is not None and stats["R_c"]["status"] == "ok")
            else None
        )
    )
    r_l_val = (
        _fraction_from_payload(stats["R_l"]["ratio"])
        if (stats is not None and stats["R_l"]["status"] == "ok")
        else None
    )

    # Priority: exploratory > invalid_budget_stopped > invalid > fail > pass.
    if exploratory:
        verdict = "exploratory"
    elif budget_stopped_effective:
        verdict = "invalid_budget_stopped"
    elif (
        (not all_w_ok)
        or (not plan_completeness["passed"])
        or (not interim_consistency["passed"])
        or r_c_uncomputable
        or r_l_uncomputable
        or p_val is None
    ):
        verdict = "invalid"
    elif (
        recomputed_should_stop
        or bool(stopped_at_interim)
        or p_val >= alpha_m
        or (r_c_val is not None and r_c_val > GATE0_MAX_RC)
        or (r_l_val is not None and r_l_val > GATE0_MAX_RL)
    ):
        verdict = "fail"
    else:
        verdict = "pass"

    return {
        "verdict": verdict,
        "alpha_m": f"{alpha_m.numerator}/{alpha_m.denominator}",
        "conditions": conditions,
        "plan_completeness": plan_completeness,
        "interim_consistency": interim_consistency,
        "budget_stopped_effective": budget_stopped_effective,
        "stats": stats,
        "r_c_used": (
            f"{r_c_val.numerator}/{r_c_val.denominator}" if r_c_val is not None else "uncomputable"
        ),
        "r_l_used": (
            f"{r_l_val.numerator}/{r_l_val.denominator}" if r_l_val is not None else "uncomputable"
        ),
        "stopped_at_interim": bool(stopped_at_interim),
    }


def identify_post_backfill_c_cap_arms(
    *,
    outcomes: Sequence[Mapping[str, Any]],
    pre_backfill_dispatches: Sequence[Mapping[str, Any]],
    post_backfill_dispatches: Sequence[Mapping[str, Any]],
    c_cap_usd_micros: int,
) -> list[str]:
    """Identify arm_run_ids whose cumulative usage spend reached >= C_cap before their last original request.

    Delta correction rows (with 'corrects_request_seq') are attributed to their
    target request_seq; backfilled omitted rows (present in post_backfill but
    absent in pre_backfill without 'corrects_request_seq') are counted before
    the arm run's first original request. Only rows with settled_by=='usage'
    contribute to C_cap (plan2:D-105, plan2:D-121).
    """
    if type(c_cap_usd_micros) is not int or c_cap_usd_micros <= 0:
        raise ValueError("c_cap_usd_micros must be a positive integer")

    outcome_arm_ids = {str(r["arm_run_id"]) for r in outcomes if "arm_run_id" in r}
    pre_keys = {
        (str(d["arm_run_id"]), int(d["request_seq"])) for d in pre_backfill_dispatches
    }

    orig_by_arm: dict[str, dict[int, int]] = {}
    omitted_by_arm: dict[str, int] = {}
    deltas_by_arm: dict[str, dict[int, int]] = {}

    for row in post_backfill_dispatches:
        arm_id = str(row["arm_run_id"])
        if arm_id not in outcome_arm_ids or arm_id.startswith("cu-"):
            continue
        seq = int(row["request_seq"])
        usage_micros = int(row["settled_usd_micros"]) if row.get("settled_by") == "usage" else 0

        if "corrects_request_seq" in row and row["corrects_request_seq"] is not None:
            target_seq = int(row["corrects_request_seq"])
            deltas = deltas_by_arm.setdefault(arm_id, {})
            deltas[target_seq] = deltas.get(target_seq, 0) + usage_micros
        elif (arm_id, seq) in pre_keys:
            orig_by_arm.setdefault(arm_id, {})[seq] = usage_micros
        else:
            # Backfilled omitted request: counted before the arm run's first original request.
            omitted_by_arm[arm_id] = omitted_by_arm.get(arm_id, 0) + usage_micros

    flagged: list[str] = []
    for arm_id in sorted(outcome_arm_ids):
        orig_reqs = orig_by_arm.get(arm_id, {})
        if not orig_reqs:
            continue
        ordered_seqs = sorted(orig_reqs)
        deltas = deltas_by_arm.get(arm_id, {})
        # Cumulative usage spend before the last original request:
        cum_before_last = omitted_by_arm.get(arm_id, 0)
        for seq in ordered_seqs[:-1]:
            cum_before_last += orig_reqs[seq] + deltas.get(seq, 0)
        if cum_before_last >= c_cap_usd_micros:
            flagged.append(arm_id)
    return flagged


def _reconcile_outcome_costs(
    outcomes: Sequence[Mapping[str, Any]],
    post_backfill_dispatches: Sequence[Mapping[str, Any]],
    *,
    frozen: bool = False,
) -> list[dict[str, Any]]:
    """Return deep copies with cost_usd_micros updated from usage-settled dispatches (y & truncation NEVER altered)."""
    usage_totals: dict[str, int] = {}
    for d in post_backfill_dispatches:
        if d.get("settled_by") == "usage":
            aid = str(d["arm_run_id"])
            usage_totals[aid] = usage_totals.get(aid, 0) + int(d["settled_usd_micros"])

    updated: list[dict[str, Any]] = []
    for row in outcomes:
        cloned = copy.deepcopy(dict(row))
        if not frozen and not cloned.get("invalid_reason"):
            aid = str(cloned.get("arm_run_id", ""))
            if aid in usage_totals:
                cloned["cost_usd_micros"] = usage_totals[aid]
        updated.append(cloned)
    return updated


def recompute_gate0_post_backfill(
    *,
    outcomes: Sequence[Mapping[str, Any]],
    planned_cluster_ids: Sequence[str],
    expected_runs_per_arm: int,
    pre_backfill_dispatches: Sequence[Mapping[str, Any]],
    post_backfill_dispatches: Sequence[Mapping[str, Any]],
    c_cap_usd_micros: int,
    treatment_arm: str,
    control_arm: str,
    attempt_limit_m: int,
    checkpoints: Mapping[int, Mapping[str, Any]],
    real_credential_findings: int | None,
    disallowed_egress_attempts: int | None,
    skill_deliveries_treat: int | None,
    skill_deliveries_ctrl: int | None,
    seed: int = 0,
    interim_valid_clusters: int = DEFAULT_INTERIM_VALID_CLUSTERS,
    stopped_at_interim: bool = False,
    exploratory: bool = False,
    budget_stopped: bool = False,
    frozen_outcomes: bool = False,
    overcount_deducted_r_c: Fraction | None = None,
    mc_replicates: int = 10_000,
    bootstrap_replicates: int = 1_000,
) -> dict[str, Any]:
    """Compute pre/post-backfill and M-02 worst-case Gate 0 verdicts without mutating stored y or truncation."""
    flagged = identify_post_backfill_c_cap_arms(
        outcomes=outcomes,
        pre_backfill_dispatches=pre_backfill_dispatches,
        post_backfill_dispatches=post_backfill_dispatches,
        c_cap_usd_micros=c_cap_usd_micros,
    )
    flagged_set = set(flagged)
    updated_outcomes = _reconcile_outcome_costs(
        outcomes, post_backfill_dispatches, frozen=frozen_outcomes
    )

    common_kwargs = dict(
        planned_cluster_ids=planned_cluster_ids,
        expected_runs_per_arm=expected_runs_per_arm,
        treatment_arm=treatment_arm,
        control_arm=control_arm,
        attempt_limit_m=attempt_limit_m,
        seed=seed,
        interim_valid_clusters=interim_valid_clusters,
        checkpoints=checkpoints,
        real_credential_findings=real_credential_findings,
        disallowed_egress_attempts=disallowed_egress_attempts,
        skill_deliveries_treat=skill_deliveries_treat,
        skill_deliveries_ctrl=skill_deliveries_ctrl,
        stopped_at_interim=stopped_at_interim,
        exploratory=exploratory,
        budget_stopped=budget_stopped,
        mc_replicates=mc_replicates,
        bootstrap_replicates=bootstrap_replicates,
    )

    # 1) Pre-backfill primary evaluation.
    primary_verdict = evaluate_gate0_verdict(outcomes, **common_kwargs)
    # 2) Post-backfill reconciled cost evaluation (y & truncation untouched).
    post_cost_verdict = evaluate_gate0_verdict(updated_outcomes, **common_kwargs)

    # 3) M-02 sensitivity evaluation on a scratch copy:
    #    - W1 includes flagged arms in truncation counts;
    #    - T & p zero out flagged runs ONLY in treatment_arm; control_arm is left unchanged.
    sensitivity_rows = copy.deepcopy(updated_outcomes)
    for row in sensitivity_rows:
        if (
            not row.get("invalid_reason")
            and row.get("arm") == treatment_arm
            and str(row.get("arm_run_id", "")) in flagged_set
        ):
            row["y"] = 0
    m02_verdict = evaluate_gate0_verdict(
        sensitivity_rows,
        extra_truncated_arm_run_ids=flagged_set,
        _skip_interim_consistency_check=True,
        **common_kwargs,
    )

    candidate_verdicts = [
        primary_verdict["verdict"],
        post_cost_verdict["verdict"],
        m02_verdict["verdict"],
    ]
    overcount_verdict = None
    if overcount_deducted_r_c is not None:
        overcount_verdict = evaluate_gate0_verdict(
            updated_outcomes,
            r_c_override_fraction=overcount_deducted_r_c,
            **common_kwargs,
        )
        candidate_verdicts.append(overcount_verdict["verdict"])

    return {
        "flagged_arm_run_ids": flagged,
        "updated_outcomes": updated_outcomes,
        "primary_verdict": primary_verdict,
        "post_cost_verdict": post_cost_verdict,
        "m02_sensitivity_verdict": m02_verdict,
        "overcount_deducted_verdict": overcount_verdict,
        "worst_case_verdict": worst_gate0_verdict(candidate_verdicts),
    }


def recompute_l2_post_backfill(
    *,
    outcomes: Sequence[Mapping[str, Any]],
    pre_backfill_dispatches: Sequence[Mapping[str, Any]],
    post_backfill_dispatches: Sequence[Mapping[str, Any]],
    c_cap_usd_micros: int,
    hypotheses: Sequence[tuple[str, str]],
    alpha: Fraction = Fraction(1, 20),
    seed: int = 0,
    frozen_outcomes: bool = False,
    mc_replicates: int = 10_000,
    bootstrap_replicates: int = 1_000,
) -> dict[str, Any]:
    """L2 post-backfill M-02 recompute: per-arm W1 plus independent per-hypothesis (X > Y) sensitivity."""
    flagged = identify_post_backfill_c_cap_arms(
        outcomes=outcomes,
        pre_backfill_dispatches=pre_backfill_dispatches,
        post_backfill_dispatches=post_backfill_dispatches,
        c_cap_usd_micros=c_cap_usd_micros,
    )
    flagged_set = set(flagged)
    updated_outcomes = _reconcile_outcome_costs(
        outcomes, post_backfill_dispatches, frozen=frozen_outcomes
    )
    all_arms = sorted({str(r["arm"]) for r in updated_outcomes})
    w1_primary = _compute_w1(updated_outcomes, arms=all_arms)
    w1_m02 = _compute_w1(
        updated_outcomes, arms=all_arms, extra_truncated_arm_run_ids=flagged_set
    )

    hyp_results: list[dict[str, Any]] = []
    for arm_x, arm_y in hypotheses:
        primary_stats = signflip_mod.recompute_from_outcomes(
            updated_outcomes,
            treatment_arm=arm_x,
            control_arm=arm_y,
            seed=seed,
            mc_replicates=mc_replicates,
            bootstrap_replicates=bootstrap_replicates,
        )
        # In hypothesis (X > Y), set flagged runs in X to 0 and leave Y unchanged.
        sens_rows = copy.deepcopy(updated_outcomes)
        for row in sens_rows:
            if (
                not row.get("invalid_reason")
                and row.get("arm") == arm_x
                and str(row.get("arm_run_id", "")) in flagged_set
            ):
                row["y"] = 0
        m02_stats = signflip_mod.recompute_from_outcomes(
            sens_rows,
            treatment_arm=arm_x,
            control_arm=arm_y,
            seed=seed,
            mc_replicates=mc_replicates,
            bootstrap_replicates=bootstrap_replicates,
        )

        p_prim = _fraction_from_payload(primary_stats["signflip"]["p"])
        p_m02 = _fraction_from_payload(m02_stats["signflip"]["p"])

        def _disp(w1_ok: bool, p_v: Fraction) -> str:
            if not w1_ok:
                return "invalid"
            return "rejected" if p_v < alpha else "not_rejected"

        d_prim = _disp(w1_primary["passed"], p_prim)
        d_m02 = _disp(w1_m02["passed"], p_m02)
        worst = max((d_prim, d_m02), key=lambda d: _L2_TEST_SEVERITY[d])

        hyp_results.append(
            {
                "treatment_arm": arm_x,
                "control_arm": arm_y,
                "primary": primary_stats["signflip"],
                "m02_sensitivity": m02_stats["signflip"],
                "primary_disposition": d_prim,
                "m02_disposition": d_m02,
                "worst_case_disposition": worst,
            }
        )

    return {
        "flagged_arm_run_ids": flagged,
        "updated_outcomes": updated_outcomes,
        "W1_primary": w1_primary,
        "W1_m02": w1_m02,
        "hypotheses": hyp_results,
    }


def recompute_l1_post_backfill(
    *,
    outcomes: Sequence[Mapping[str, Any]],
    pre_backfill_dispatches: Sequence[Mapping[str, Any]],
    post_backfill_dispatches: Sequence[Mapping[str, Any]],
    c_cap_usd_micros: int,
    frozen_outcomes: bool = False,
) -> dict[str, Any]:
    """L1 post-backfill report: update costs, list flagged arm runs, never recompute eligibility/selection."""
    flagged = identify_post_backfill_c_cap_arms(
        outcomes=outcomes,
        pre_backfill_dispatches=pre_backfill_dispatches,
        post_backfill_dispatches=post_backfill_dispatches,
        c_cap_usd_micros=c_cap_usd_micros,
    )
    updated_outcomes = _reconcile_outcome_costs(
        outcomes, post_backfill_dispatches, frozen=frozen_outcomes
    )
    return {
        "flagged_arm_run_ids": flagged,
        "updated_outcomes": updated_outcomes,
        "selection_recomputed": False,
    }


class InterimStopMonitor:
    """One-shot on_arm_complete callback for TwoArmRunner implementing the interim-40 stop check."""

    def __init__(
        self,
        *,
        cluster_order: Sequence[str],
        treatment_arm: str,
        control_arm: str,
        expected_runs_per_arm: int,
        interim_valid_clusters: int = DEFAULT_INTERIM_VALID_CLUSTERS,
        seed: int = 0,
    ) -> None:
        if type(interim_valid_clusters) is not int or interim_valid_clusters < 1:
            raise ValueError("interim_valid_clusters must be an integer >= 1")
        _validate_expected_runs_per_arm(expected_runs_per_arm)
        self.cluster_order = tuple(str(c) for c in cluster_order)
        self.treatment_arm = str(treatment_arm)
        self.control_arm = str(control_arm)
        self.interim_valid_clusters = interim_valid_clusters
        self.expected_runs_per_arm = expected_runs_per_arm
        self.seed = int(seed)
        self.rows: list[dict[str, Any]] = []
        self.evaluated = False
        self.result: dict[str, Any] | None = None

    def __call__(self, row: Mapping[str, Any]) -> bool:
        self.rows.append(dict(row))
        if self.evaluated:
            return True
        res = evaluate_interim_40(
            self.rows,
            cluster_order=self.cluster_order,
            treatment_arm=self.treatment_arm,
            control_arm=self.control_arm,
            interim_valid_clusters=self.interim_valid_clusters,
            expected_runs_per_arm=self.expected_runs_per_arm,
            seed=self.seed,
        )
        if not res["evaluated"]:
            return True
        self.evaluated = True
        self.result = res
        return not bool(res["should_stop"])
