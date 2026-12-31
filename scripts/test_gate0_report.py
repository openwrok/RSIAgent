#!/usr/bin/env python3
"""Tests for eval/runner/gate0_report.py (plan2:P0-5, plan2:D-32, plan2:D-44, plan2:D-105, plan2:D-116, plan2:D-121)."""

from __future__ import annotations

from fractions import Fraction
import importlib.util
from pathlib import Path
import sys
from typing import Any
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
RUNNER_DIR = REPO_ROOT / "eval" / "runner"


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    prev, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = prev
    return mod


def _make_row(
    *,
    repo: str,
    cluster_id: str,
    arm: str,
    run_index: int,
    arm_run_id: str,
    y: int | None,
    cost_usd_micros: int | None = 100_000,
    latency_ms: int | None = 1_000,
    truncation_reason: str = "none",
    token_cap_exceeded: bool | None = False,
    invalid_reason: str = "",
    budget_line: str = "B-01",
    part: str | None = "main",
    candidate_id: str | None = None,
    include_candidate_id: bool = False,
    delivered_items_s2_s3: tuple[int, int] = (1, 1),
) -> dict[str, Any]:
    row: dict[str, Any] = {
        "repo": repo,
        "cluster_id": cluster_id,
        "arm": arm,
        "run_index": run_index,
        "arm_run_id": arm_run_id,
        "y": y,
        "truncation_reason": truncation_reason,
        "token_cap_exceeded": token_cap_exceeded,
        "usage_incomplete_requests": 0 if not invalid_reason else None,
        "over_reserve_requests": 0 if not invalid_reason else None,
        "unclassified_usage_requests": 0 if not invalid_reason else None,
        "input_tokens": 1_000 if not invalid_reason else None,
        "output_tokens": 200 if not invalid_reason else None,
        "usage_by_category": {"input": 1_000, "output": 200} if not invalid_reason else None,
        "cost_usd_micros": cost_usd_micros if not invalid_reason else None,
        "latency_ms": latency_ms if not invalid_reason else None,
        "invalid_reason": invalid_reason,
        "budget_line": budget_line,
        "part": part,
        "subtasks": (
            None
            if invalid_reason
            else [
                {"subtask_id": "s1", "passed": True, "delivered_items": 0, "delivered_bytes": 0},
                {
                    "subtask_id": "s2",
                    "passed": True,
                    "delivered_items": delivered_items_s2_s3[0],
                    "delivered_bytes": 100 if delivered_items_s2_s3[0] else 0,
                },
                {
                    "subtask_id": "s3",
                    "passed": bool(y == 1),
                    "delivered_items": delivered_items_s2_s3[1],
                    "delivered_bytes": 100 if delivered_items_s2_s3[1] else 0,
                },
            ]
        ),
        "moved_paths": [],
        "host_config_paths_sha256": "0" * 64,
    }
    if include_candidate_id:
        row["candidate_id"] = candidate_id
    return row


def _build_gate0_dataset(
    *,
    num_clusters: int,
    treat_y: int = 1,
    ctrl_y: int = 0,
    treat_cost: int = 100_000,
    ctrl_cost: int = 100_000,
    treat_latency: int = 1_000,
    ctrl_latency: int = 1_000,
    k: int = 3,
    budget_line: str = "B-01",
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    idx = 0
    for c in range(num_clusters):
        repo = f"syn/repo-{c % 4}"
        cid = f"c-{c:03d}"
        for r in range(k):
            rows.append(
                _make_row(
                    repo=repo,
                    cluster_id=cid,
                    arm="Mem-Min",
                    run_index=r,
                    arm_run_id=f"{idx:032x}",
                    y=treat_y,
                    cost_usd_micros=treat_cost,
                    latency_ms=treat_latency,
                    budget_line=budget_line,
                    delivered_items_s2_s3=(1, 1),
                )
            )
            idx += 1
            rows.append(
                _make_row(
                    repo=repo,
                    cluster_id=cid,
                    arm="No-Mem-Matched",
                    run_index=r,
                    arm_run_id=f"{idx:032x}",
                    y=ctrl_y,
                    cost_usd_micros=ctrl_cost,
                    latency_ms=ctrl_latency,
                    budget_line=budget_line,
                    delivered_items_s2_s3=(0, 0),
                )
            )
            idx += 1
    return rows


def _clean_w3_w4_w5(*, interim_stopped: bool = False) -> dict[str, Any]:
    return {
        "checkpoints": {
            1: {"status": "completed", "passed_runs": 58, "model_mismatch_count": 0},
            3: {"status": "completed", "passed_runs": 55, "model_mismatch_count": 0},
            4: (
                {"status": "not_evaluated"}
                if interim_stopped
                else {"status": "completed", "passed_runs": 56, "model_mismatch_count": 0}
            ),
        },
        "real_credential_findings": 0,
        "disallowed_egress_attempts": 0,
        "skill_deliveries_treat": 0,
        "skill_deliveries_ctrl": 0,
    }


class Gate0ReportAndM02Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_module("rsia_gate0_report", RUNNER_DIR / "gate0_report.py")

    def test_attempt_series_budget_line_mapping(self) -> None:
        self.assertEqual(self.mod.gate0_series_budget_line(1), "B-01")
        self.assertEqual(self.mod.gate0_series_budget_line(2), "B-12")
        self.assertEqual(self.mod.gate0_series_budget_line(3), "B-12")
        for part in ("smoke", "pilot", "canary", "main"):
            self.assertEqual(
                self.mod.gate0_part_budget_assignment(attempt_index=1, part=part),
                ("B-01", part),
            )
            self.assertEqual(
                self.mod.gate0_part_budget_assignment(attempt_index=2, part=part),
                ("B-12", part),
            )
        with self.assertRaises(ValueError):
            self.mod.gate0_series_budget_line(0)
        with self.assertRaises(ValueError):
            self.mod.gate0_part_budget_assignment(attempt_index=1, part="arms")

    def test_interim_40_stops_when_t_le_zero_and_continues_when_t_gt_zero(self) -> None:
        # 40 valid clusters with T = 0 -> stops, checkpoint 4 = not_evaluated, does NOT fail W3, verdict = fail.
        plan_80 = [f"c-{i:03d}" for i in range(80)]
        rows_zero = _build_gate0_dataset(num_clusters=40, treat_y=0, ctrl_y=0, k=3)
        interim = self.mod.evaluate_interim_40(
            rows_zero,
            cluster_order=plan_80,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            expected_runs_per_arm=3,
        )
        self.assertTrue(interim["evaluated"])
        self.assertTrue(interim["should_stop"])
        self.assertEqual(interim["statistic_t_fraction"], Fraction(0, 1))
        self.assertEqual(interim["checkpoint_4_status"], "not_evaluated")

        verdict = self.mod.evaluate_gate0_verdict(
            rows_zero,
            planned_cluster_ids=plan_80,
            expected_runs_per_arm=3,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            attempt_limit_m=1,
            seed=42,
            stopped_at_interim=True,
            exploratory=False,
            budget_stopped=False,
            **_clean_w3_w4_w5(interim_stopped=True),
        )
        self.assertTrue(verdict["conditions"]["W3"]["passed"])
        self.assertTrue(verdict["plan_completeness"]["passed"])
        self.assertTrue(verdict["interim_consistency"]["passed"])
        self.assertEqual(verdict["verdict"], "fail")

        # If W4 fails even when stopped at interim -> invalid takes priority over fail!
        bad_w4 = _clean_w3_w4_w5(interim_stopped=True)
        bad_w4["disallowed_egress_attempts"] = 1
        verdict_inv = self.mod.evaluate_gate0_verdict(
            rows_zero,
            planned_cluster_ids=plan_80,
            expected_runs_per_arm=3,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            attempt_limit_m=1,
            seed=42,
            stopped_at_interim=True,
            exploratory=False,
            budget_stopped=False,
            **bad_w4,
        )
        self.assertEqual(verdict_inv["verdict"], "invalid")

        # 40 valid clusters with T > 0 -> continues!
        rows_pos = _build_gate0_dataset(num_clusters=40, treat_y=1, ctrl_y=0, k=3)
        interim_pos = self.mod.evaluate_interim_40(
            rows_pos,
            cluster_order=plan_80,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            expected_runs_per_arm=3,
        )
        self.assertTrue(interim_pos["evaluated"])
        self.assertFalse(interim_pos["should_stop"])
        self.assertGreater(interim_pos["statistic_t_fraction"], Fraction(0, 1))

        # Fewer than 40 valid clusters -> not yet evaluated.
        rows_39 = _build_gate0_dataset(num_clusters=39, treat_y=0, ctrl_y=0, k=3)
        interim_39 = self.mod.evaluate_interim_40(
            rows_39,
            cluster_order=plan_80,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            expected_runs_per_arm=3,
        )
        self.assertFalse(interim_39["evaluated"])
        self.assertFalse(interim_39["should_stop"])

    def test_gate0_verdict_priority_and_zero_division_protection(self) -> None:
        # Clean passing dataset (20 clusters, all treat=1, ctrl=0 -> p=1/2^20 < 0.05, R_c=1.0, R_l=1.0).
        plan_20 = [f"c-{i:03d}" for i in range(20)]
        rows = _build_gate0_dataset(num_clusters=20, treat_y=1, ctrl_y=0, k=3)
        # token_cap_exceeded MUST NOT count toward W1 truncation!
        for row in rows:
            row["token_cap_exceeded"] = True
        v_pass = self.mod.evaluate_gate0_verdict(
            rows,
            planned_cluster_ids=plan_20,
            expected_runs_per_arm=3,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            attempt_limit_m=1,
            seed=7,
            **_clean_w3_w4_w5(),
        )
        self.assertEqual(v_pass["verdict"], "pass")
        self.assertTrue(v_pass["conditions"]["W1"]["passed"])

        # exploratory=True beats everything (even budget_stopped and W4 failure).
        bad_w4_exp = _clean_w3_w4_w5()
        bad_w4_exp["disallowed_egress_attempts"] = 2
        v_exp = self.mod.evaluate_gate0_verdict(
            rows,
            planned_cluster_ids=plan_20,
            expected_runs_per_arm=3,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            attempt_limit_m=1,
            seed=7,
            exploratory=True,
            budget_stopped=True,
            **bad_w4_exp,
        )
        self.assertEqual(v_exp["verdict"], "exploratory")

        # budget_stopped -> invalid_budget_stopped MUST beat generic invalid (even when W4 fails and plan is incomplete!).
        v_bstop = self.mod.evaluate_gate0_verdict(
            rows[:12],
            planned_cluster_ids=plan_20,
            expected_runs_per_arm=3,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            attempt_limit_m=1,
            seed=7,
            budget_stopped=True,
            **bad_w4_exp,
        )
        self.assertEqual(v_bstop["verdict"], "invalid_budget_stopped")

        # Control cost == 0 -> R_c uncomputable -> invalid (no ZeroDivisionError!).
        rows_zero_cost = _build_gate0_dataset(
            num_clusters=20, treat_y=1, ctrl_y=0, treat_cost=100_000, ctrl_cost=0, k=3
        )
        v_rc_zero = self.mod.evaluate_gate0_verdict(
            rows_zero_cost,
            planned_cluster_ids=plan_20,
            expected_runs_per_arm=3,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            attempt_limit_m=1,
            seed=7,
            **_clean_w3_w4_w5(),
        )
        self.assertEqual(v_rc_zero["verdict"], "invalid")
        self.assertEqual(v_rc_zero["stats"]["R_c"]["status"], "uncomputable")

        # R_c > 1.10 -> fail.
        rows_hi_cost = _build_gate0_dataset(
            num_clusters=20, treat_y=1, ctrl_y=0, treat_cost=120_000, ctrl_cost=100_000, k=3
        )
        v_hi_cost = self.mod.evaluate_gate0_verdict(
            rows_hi_cost,
            planned_cluster_ids=plan_20,
            expected_runs_per_arm=3,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            attempt_limit_m=1,
            seed=7,
            **_clean_w3_w4_w5(),
        )
        self.assertEqual(v_hi_cost["verdict"], "fail")

        # truncated_wall_clock MUST count toward W1 (>10% -> invalid).
        rows_wc = _build_gate0_dataset(num_clusters=20, treat_y=1, ctrl_y=0, k=1)
        for row in rows_wc:
            if row["arm"] == "Mem-Min" and row["cluster_id"] in ("c-000", "c-001", "c-002"):
                row["truncation_reason"] = "truncated_wall_clock"
                row["y"] = 0
        v_wc = self.mod.evaluate_gate0_verdict(
            rows_wc,
            planned_cluster_ids=plan_20,
            expected_runs_per_arm=1,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            attempt_limit_m=1,
            seed=7,
            **_clean_w3_w4_w5(),
        )
        self.assertFalse(v_wc["conditions"]["W1"]["passed"])
        self.assertEqual(v_wc["verdict"], "invalid")

        # W3 exact boundary: abs(cp3 - cp1) == 14 passes, == 15 fails (strict < 15).
        cp_14 = _clean_w3_w4_w5()
        cp_14["checkpoints"][3]["passed_runs"] = cp_14["checkpoints"][1]["passed_runs"] - 14
        v_w3_14 = self.mod.evaluate_gate0_verdict(
            rows,
            planned_cluster_ids=plan_20,
            expected_runs_per_arm=3,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            attempt_limit_m=1,
            seed=7,
            **cp_14,
        )
        self.assertTrue(v_w3_14["conditions"]["W3"]["passed"])

        cp_15 = _clean_w3_w4_w5()
        cp_15["checkpoints"][3]["passed_runs"] = cp_15["checkpoints"][1]["passed_runs"] - 15
        v_w3_15 = self.mod.evaluate_gate0_verdict(
            rows,
            planned_cluster_ids=plan_20,
            expected_runs_per_arm=3,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            attempt_limit_m=1,
            seed=7,
            **cp_15,
        )
        self.assertFalse(v_w3_15["conditions"]["W3"]["passed"])
        self.assertEqual(v_w3_15["verdict"], "invalid")

        # W5 control-arm delivery leak: any delivered_items > 0 on control arm MUST fail W5 -> invalid!
        rows_ctrl_leak = _build_gate0_dataset(num_clusters=20, treat_y=1, ctrl_y=0, k=1)
        for row in rows_ctrl_leak:
            if row["arm"] == "No-Mem-Matched" and row["cluster_id"] == "c-000":
                row["subtasks"][1]["delivered_items"] = 1
                row["subtasks"][1]["delivered_bytes"] = 64
                break
        v_ctrl_leak = self.mod.evaluate_gate0_verdict(
            rows_ctrl_leak,
            planned_cluster_ids=plan_20,
            expected_runs_per_arm=1,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            attempt_limit_m=1,
            seed=7,
            **_clean_w3_w4_w5(),
        )
        self.assertFalse(v_ctrl_leak["conditions"]["W5"]["passed"])
        self.assertEqual(v_ctrl_leak["conditions"]["W5"]["control_memory_deliveries"], 1)
        self.assertEqual(v_ctrl_leak["verdict"], "invalid")

    def test_plan_completeness_row_budget_stopped_interim_consistency_and_required_measurements(
        self,
    ) -> None:
        plan_80 = [f"c-{i:03d}" for i in range(80)]
        # 1) Planned 80 clusters, only 12 all-winning clusters supplied -> invalid (incomplete_plan).
        rows_12 = _build_gate0_dataset(num_clusters=12, treat_y=1, ctrl_y=0, k=3)
        v_12 = self.mod.evaluate_gate0_verdict(
            rows_12,
            planned_cluster_ids=plan_80,
            expected_runs_per_arm=3,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            attempt_limit_m=1,
            seed=7,
            **_clean_w3_w4_w5(),
        )
        self.assertEqual(v_12["verdict"], "invalid")
        self.assertFalse(v_12["plan_completeness"]["passed"])
        self.assertEqual(v_12["plan_completeness"]["reason"], "incomplete_plan")
        self.assertEqual(len(v_12["plan_completeness"]["missing_clusters"]), 68)

        # 2) Expected 3 runs per arm, only 1 run per arm supplied -> invalid (incomplete_plan).
        plan_20 = [f"c-{i:03d}" for i in range(20)]
        rows_k1 = _build_gate0_dataset(num_clusters=20, treat_y=1, ctrl_y=0, k=1)
        v_k_short = self.mod.evaluate_gate0_verdict(
            rows_k1,
            planned_cluster_ids=plan_20,
            expected_runs_per_arm=3,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            attempt_limit_m=1,
            seed=7,
            **_clean_w3_w4_w5(),
        )
        self.assertEqual(v_k_short["verdict"], "invalid")
        self.assertFalse(v_k_short["plan_completeness"]["passed"])
        self.assertEqual(v_k_short["plan_completeness"]["reason"], "incomplete_plan")
        self.assertEqual(v_k_short["plan_completeness"]["missing_clusters"], plan_20)

        # 3) Row carries invalid_reason='budget_stopped' while budget_stopped=False -> invalid_budget_stopped!
        rows_row_bs = _build_gate0_dataset(num_clusters=12, treat_y=1, ctrl_y=0, k=1)
        rows_row_bs[-1]["invalid_reason"] = "budget_stopped"
        rows_row_bs[-1]["y"] = None
        rows_row_bs[-1]["subtasks"] = None
        v_row_bs = self.mod.evaluate_gate0_verdict(
            rows_row_bs,
            planned_cluster_ids=plan_80,
            expected_runs_per_arm=1,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            attempt_limit_m=1,
            seed=7,
            budget_stopped=False,
            **_clean_w3_w4_w5(),
        )
        self.assertEqual(v_row_bs["verdict"], "invalid_budget_stopped")
        self.assertTrue(v_row_bs["budget_stopped_effective"])

        # Even if ONLY a single budget_stopped row exists (0 valid clusters), verdict is invalid_budget_stopped!
        v_only_bs = self.mod.evaluate_gate0_verdict(
            [rows_row_bs[-1]],
            planned_cluster_ids=plan_80,
            expected_runs_per_arm=1,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            attempt_limit_m=1,
            seed=7,
            budget_stopped=False,
            **_clean_w3_w4_w5(),
        )
        self.assertEqual(v_only_bs["verdict"], "invalid_budget_stopped")

        # 4) Lying about stopped_at_interim (both directions) -> invalid (interim_stop_mismatch)!
        rows_40_pos = _build_gate0_dataset(num_clusters=40, treat_y=1, ctrl_y=0, k=1)
        v_lie_true = self.mod.evaluate_gate0_verdict(
            rows_40_pos,
            planned_cluster_ids=plan_80,
            expected_runs_per_arm=1,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            attempt_limit_m=1,
            seed=7,
            stopped_at_interim=True,
            **_clean_w3_w4_w5(interim_stopped=True),
        )
        self.assertEqual(v_lie_true["verdict"], "invalid")
        self.assertFalse(v_lie_true["interim_consistency"]["passed"])
        self.assertEqual(v_lie_true["interim_consistency"]["reason"], "interim_stop_mismatch")

        rows_40_zero = _build_gate0_dataset(num_clusters=40, treat_y=0, ctrl_y=0, k=1)
        v_lie_false = self.mod.evaluate_gate0_verdict(
            rows_40_zero,
            planned_cluster_ids=plan_80,
            expected_runs_per_arm=1,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            attempt_limit_m=1,
            seed=7,
            stopped_at_interim=False,
            **_clean_w3_w4_w5(interim_stopped=False),
        )
        self.assertEqual(v_lie_false["verdict"], "invalid")
        self.assertFalse(v_lie_false["interim_consistency"]["passed"])
        self.assertEqual(v_lie_false["interim_consistency"]["reason"], "interim_stop_mismatch")

        # True interim stop (40 valid clusters T <= 0, stopped_at_interim=True, clusters 41..80 absent) -> fail!
        v_true_stop = self.mod.evaluate_gate0_verdict(
            rows_40_zero,
            planned_cluster_ids=plan_80,
            expected_runs_per_arm=1,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            attempt_limit_m=1,
            seed=7,
            stopped_at_interim=True,
            **_clean_w3_w4_w5(interim_stopped=True),
        )
        self.assertEqual(v_true_stop["verdict"], "fail")
        self.assertTrue(v_true_stop["plan_completeness"]["passed"])
        self.assertTrue(v_true_stop["interim_consistency"]["passed"])

        # 5) Unplanned cluster or duplicate (cluster, arm, run_index) -> raises ValueError!
        rows_unplanned = list(rows_k1) + [
            _make_row(
                repo="syn/repo-0",
                cluster_id="c-unplanned",
                arm="Mem-Min",
                run_index=0,
                arm_run_id="f" * 32,
                y=1,
            )
        ]
        with self.assertRaisesRegex(ValueError, "unplanned"):
            self.mod.evaluate_gate0_verdict(
                rows_unplanned,
                planned_cluster_ids=plan_20,
                expected_runs_per_arm=1,
                treatment_arm="Mem-Min",
                control_arm="No-Mem-Matched",
                attempt_limit_m=1,
                seed=7,
                **_clean_w3_w4_w5(),
            )
        rows_dup = list(rows_k1) + [dict(rows_k1[0], arm_run_id="e" * 32)]
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.mod.evaluate_gate0_verdict(
                rows_dup,
                planned_cluster_ids=plan_20,
                expected_runs_per_arm=1,
                treatment_arm="Mem-Min",
                control_arm="No-Mem-Matched",
                attempt_limit_m=1,
                seed=7,
                **_clean_w3_w4_w5(),
            )

        # 6) Each of the 4 W4/W5 counts passed as None -> invalid with reason='not_measured';
        #    omitting any of the 4 counts or expected_runs_per_arm -> TypeError!
        for count_key, cond_name in (
            ("real_credential_findings", "W4"),
            ("disallowed_egress_attempts", "W4"),
            ("skill_deliveries_treat", "W5"),
            ("skill_deliveries_ctrl", "W5"),
        ):
            with self.subTest(not_measured=count_key):
                kw = _clean_w3_w4_w5()
                kw[count_key] = None
                res_nm = self.mod.evaluate_gate0_verdict(
                    rows_k1,
                    planned_cluster_ids=plan_20,
                    expected_runs_per_arm=1,
                    treatment_arm="Mem-Min",
                    control_arm="No-Mem-Matched",
                    attempt_limit_m=1,
                    seed=7,
                    **kw,
                )
                self.assertEqual(res_nm["verdict"], "invalid")
                self.assertFalse(res_nm["conditions"][cond_name]["passed"])
                self.assertEqual(res_nm["conditions"][cond_name]["reason"], "not_measured")

                kw_omit = {k: v for k, v in _clean_w3_w4_w5().items() if k != count_key}
                with self.assertRaises(TypeError):
                    self.mod.evaluate_gate0_verdict(
                        rows_k1,
                        planned_cluster_ids=plan_20,
                        expected_runs_per_arm=1,
                        treatment_arm="Mem-Min",
                        control_arm="No-Mem-Matched",
                        attempt_limit_m=1,
                        seed=7,
                        **kw_omit,
                    )

        with self.assertRaises(TypeError):
            self.mod.evaluate_interim_40(
                rows_k1,
                cluster_order=plan_20,
                treatment_arm="Mem-Min",
                control_arm="No-Mem-Matched",
            )
        with self.assertRaises(TypeError):
            self.mod.InterimStopMonitor(
                cluster_order=plan_20,
                treatment_arm="Mem-Min",
                control_arm="No-Mem-Matched",
            )

    def test_m02_gate0_post_backfill_worst_case_preserves_y_and_truncation(self) -> None:
        # 12 clusters (k=1 -> 12 treat runs + 12 ctrl runs), treat=1, ctrl=0 except ctrl_rows[0]=1 -> PASS!
        # c_cap = 600_000 micros ($0.60).
        rows = _build_gate0_dataset(
            num_clusters=12, treat_y=1, ctrl_y=0, treat_cost=500_000, ctrl_cost=500_000, k=1
        )
        for r in rows:
            if r["arm"] == "No-Mem-Matched" and r["cluster_id"] == "c-000":
                r["y"] = 1
                break
        # Build pre-backfill dispatches: every arm run had 2 requests (req 0 = 250k, req 1 = 250k).
        pre_dispatches: list[dict[str, Any]] = []
        for row in rows:
            for seq in (0, 1):
                pre_dispatches.append(
                    {
                        "arm_run_id": row["arm_run_id"],
                        "attempt_no": 0,
                        "request_seq": seq,
                        "authorization_seq": 1,
                        "part": "main",
                        "settled_usd_micros": 250_000,
                        "settled_by": "usage",
                        "terminal_reason": "completed",
                    }
                )

        post_dispatches = list(pre_dispatches)
        treat_rows = [r for r in rows if r["arm"] == "Mem-Min"]
        ctrl_rows = [r for r in rows if r["arm"] == "No-Mem-Matched"]

        # 1) Delta correction on req 0 of treat_rows[0]: +350k -> req 0 becomes EXACTLY 600k == c_cap BEFORE req 1 -> FLAGGED!
        #    (Tests >= vs > boundary at exact c_cap_usd_micros.)
        post_dispatches.append(
            {
                "arm_run_id": treat_rows[0]["arm_run_id"],
                "attempt_no": 0,
                "request_seq": 2,
                "authorization_seq": 1,
                "part": "main",
                "settled_usd_micros": 350_000,
                "settled_by": "usage",
                "terminal_reason": "completed",
                "corrects_request_seq": 0,
            }
        )
        # 1b) Delta correction on req 0 of treat_rows[3]: +349_999 -> req 0 becomes 599_999 < 600k BEFORE req 1 -> NOT FLAGGED!
        post_dispatches.append(
            {
                "arm_run_id": treat_rows[3]["arm_run_id"],
                "attempt_no": 0,
                "request_seq": 2,
                "authorization_seq": 1,
                "part": "main",
                "settled_usd_micros": 349_999,
                "settled_by": "usage",
                "terminal_reason": "completed",
                "corrects_request_seq": 0,
            }
        )
        # 2) Backfilled omitted request on treat_rows[1]: +360k counted BEFORE req 0 -> before req 1 cum = 360k + 250k = 610k >= 600k -> FLAGGED!
        post_dispatches.append(
            {
                "arm_run_id": treat_rows[1]["arm_run_id"],
                "attempt_no": 0,
                "request_seq": 2,
                "authorization_seq": 1,
                "part": "main",
                "settled_usd_micros": 360_000,
                "settled_by": "usage",
                "terminal_reason": "completed",
            }
        )
        # 3) Delta correction on LAST request (req 1) of treat_rows[2]: +500k -> before req 1 cum is still 250k < 600k -> NOT FLAGGED!
        post_dispatches.append(
            {
                "arm_run_id": treat_rows[2]["arm_run_id"],
                "attempt_no": 0,
                "request_seq": 2,
                "authorization_seq": 1,
                "part": "main",
                "settled_usd_micros": 500_000,
                "settled_by": "usage",
                "terminal_reason": "completed",
                "corrects_request_seq": 1,
            }
        )
        # 4) Delta correction on req 0 of ctrl_rows[0]: +400k -> FLAGGED in control arm! (Control y MUST NOT be changed in T/p, only W1!)
        post_dispatches.append(
            {
                "arm_run_id": ctrl_rows[0]["arm_run_id"],
                "attempt_no": 0,
                "request_seq": 2,
                "authorization_seq": 1,
                "part": "main",
                "settled_usd_micros": 400_000,
                "settled_by": "usage",
                "terminal_reason": "completed",
                "corrects_request_seq": 0,
            }
        )

        # Keep snapshot of original y & truncation_reason to prove they are NEVER altered.
        orig_y_trunc = [(r["arm_run_id"], r["y"], r["truncation_reason"]) for r in rows]

        res = self.mod.recompute_gate0_post_backfill(
            outcomes=rows,
            planned_cluster_ids=[f"c-{i:03d}" for i in range(12)],
            expected_runs_per_arm=1,
            pre_backfill_dispatches=pre_dispatches,
            post_backfill_dispatches=post_dispatches,
            c_cap_usd_micros=600_000,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            attempt_limit_m=1,
            seed=7,
            **_clean_w3_w4_w5(),
        )

        # Original rows' y and truncation_reason MUST NEVER change!
        self.assertEqual(
            [(r["arm_run_id"], r["y"], r["truncation_reason"]) for r in rows], orig_y_trunc
        )
        self.assertEqual(
            [(r["arm_run_id"], r["y"], r["truncation_reason"]) for r in res["updated_outcomes"]],
            orig_y_trunc,
        )
        # Exactly treat_rows[0], treat_rows[1], and ctrl_rows[0] flagged (NOT treat_rows[2]!).
        self.assertEqual(
            set(res["flagged_arm_run_ids"]),
            {
                treat_rows[0]["arm_run_id"],
                treat_rows[1]["arm_run_id"],
                ctrl_rows[0]["arm_run_id"],
            },
        )
        # Original verdict was PASS; post-backfill W1 has 2/12 = 16.7% > 10% truncated -> worst-case verdict = INVALID!
        self.assertEqual(res["primary_verdict"]["verdict"], "pass")
        self.assertEqual(res["m02_sensitivity_verdict"]["verdict"], "invalid")
        self.assertEqual(res["worst_case_verdict"], "invalid")
        # In M-02 sensitivity T: treat_rows[0] & [1] zeroed while flagged ctrl_rows[0] STAYS y=1!
        # Cluster 0 diff = 0 - 1 = -1, cluster 1 diff = 0 - 0 = 0, clusters 2..11 diff = +1 -> T = 9/12 = 3/4.
        self.assertEqual(
            Fraction(
                res["m02_sensitivity_verdict"]["stats"]["signflip"]["T"]["exact"]
            ),
            Fraction(3, 4),
        )

    def test_m02_l2_asymmetric_xy_role_and_l1_no_selection_recompute(self) -> None:
        # Build L2 rows for 3 arms: A, B0, B0+C across 10 clusters (k=1).
        # B0 has a flagged run in cluster 0; A=0, B0=1, B0+C=1 across all 10 clusters.
        # In hypothesis 1 ("B0", "A"): B0 is X -> B0 cluster 0 set to 0 -> T drops from 1 to 9/10!
        # In hypothesis 2 ("B0+C", "B0"): B0 is Y -> B0 MUST remain unchanged (1), so T stays 0!
        rows: list[dict[str, Any]] = []
        pre_d: list[dict[str, Any]] = []
        idx = 0
        for c in range(10):
            repo = f"syn/r-{c % 2}"
            cid = f"c-{c:02d}"
            for arm, y_val in (("A", 0), ("B0", 1), ("B0+C", 1)):
                rid = f"{idx:032x}"
                idx += 1
                rows.append(
                    _make_row(
                        repo=repo,
                        cluster_id=cid,
                        arm=arm,
                        run_index=0,
                        arm_run_id=rid,
                        y=y_val,
                        cost_usd_micros=400_000,
                        budget_line="B-09",
                        part="arms",
                        candidate_id=None,
                        include_candidate_id=True,
                    )
                )
                for seq in (0, 1):
                    pre_d.append(
                        {
                            "arm_run_id": rid,
                            "attempt_no": 0,
                            "request_seq": seq,
                            "authorization_seq": 1,
                            "part": "arms",
                            "settled_usd_micros": 200_000,
                            "settled_by": "usage",
                            "terminal_reason": "completed",
                        }
                    )

        b0_c0_rid = [r["arm_run_id"] for r in rows if r["cluster_id"] == "c-00" and r["arm"] == "B0"][0]
        post_d = list(pre_d) + [
            {
                "arm_run_id": b0_c0_rid,
                "attempt_no": 0,
                "request_seq": 2,
                "authorization_seq": 1,
                "part": "arms",
                "settled_usd_micros": 450_000,
                "settled_by": "usage",
                "terminal_reason": "completed",
                "corrects_request_seq": 0,
            }
        ]
        orig_y = [(r["arm_run_id"], r["y"], r["truncation_reason"]) for r in rows]

        l2_res = self.mod.recompute_l2_post_backfill(
            outcomes=rows,
            pre_backfill_dispatches=pre_d,
            post_backfill_dispatches=post_d,
            c_cap_usd_micros=600_000,
            hypotheses=[("B0", "A"), ("B0+C", "B0")],
            seed=11,
        )
        # Never mutate y or truncation_reason.
        self.assertEqual([(r["arm_run_id"], r["y"], r["truncation_reason"]) for r in rows], orig_y)
        self.assertEqual(l2_res["flagged_arm_run_ids"], [b0_c0_rid])
        # Test 1 ("B0" > "A"): B0 is X -> M-02 sets B0 c-00 to 0 -> T = 9/10!
        h1 = l2_res["hypotheses"][0]
        self.assertEqual(Fraction(h1["primary"]["T"]["exact"]), Fraction(1, 1))
        self.assertEqual(Fraction(h1["m02_sensitivity"]["T"]["exact"]), Fraction(9, 10))
        # Test 2 ("B0+C" > "B0"): B0 is Y -> B0 stays 1, B0+C has 0 flagged -> T stays 0!
        h2 = l2_res["hypotheses"][1]
        self.assertEqual(Fraction(h2["primary"]["T"]["exact"]), Fraction(0, 1))
        self.assertEqual(Fraction(h2["m02_sensitivity"]["T"]["exact"]), Fraction(0, 1))

        # L1 post-backfill: updates cost columns, lists flagged arms, NEVER recomputes selection!
        l1_rows = [dict(r, budget_line="B-06", part=None, candidate_id="cand-1") for r in rows if r["arm"] in ("A", "B0")]
        l1_res = self.mod.recompute_l1_post_backfill(
            outcomes=l1_rows,
            pre_backfill_dispatches=pre_d,
            post_backfill_dispatches=post_d,
            c_cap_usd_micros=600_000,
        )
        self.assertFalse(l1_res["selection_recomputed"])
        self.assertEqual(l1_res["flagged_arm_run_ids"], [b0_c0_rid])
        updated_b0 = [r for r in l1_res["updated_outcomes"] if r["arm_run_id"] == b0_c0_rid][0]
        self.assertEqual(updated_b0["cost_usd_micros"], 850_000)
        self.assertEqual(updated_b0["y"], 1)
        self.assertEqual(updated_b0["truncation_reason"], "none")

    def test_interim_stop_monitor_callback_stops_at_threshold_and_latches(self) -> None:
        # Stop case (T <= 0 at threshold=4 valid clusters, skipping 1 invalid cluster).
        order = [f"c-{i:02d}" for i in range(6)]
        mon_stop = self.mod.InterimStopMonitor(
            cluster_order=order,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            interim_valid_clusters=4,
            expected_runs_per_arm=1,
            seed=7,
        )
        # Cluster 0 invalid -> skipped from valid count.
        self.assertTrue(
            mon_stop(
                _make_row(
                    repo="syn/r-0",
                    cluster_id="c-00",
                    arm="No-Mem-Matched",
                    run_index=0,
                    arm_run_id="0" * 32,
                    y=None,
                    invalid_reason="infra_failure",
                )
            )
        )
        self.assertTrue(
            mon_stop(
                _make_row(
                    repo="syn/r-0",
                    cluster_id="c-00",
                    arm="Mem-Min",
                    run_index=0,
                    arm_run_id="1" * 32,
                    y=1,
                )
            )
        )
        self.assertFalse(mon_stop.evaluated)

        # Clusters 1..4 valid with equal y=1 (T == 0) -> stops on completion of cluster 4!
        stopped_on: str | None = None
        for idx in range(1, 6):
            cid = f"c-{idx:02d}"
            cont_ctrl = mon_stop(
                _make_row(
                    repo=f"syn/r-{idx % 2}",
                    cluster_id=cid,
                    arm="No-Mem-Matched",
                    run_index=0,
                    arm_run_id=f"{idx:031x}0",
                    y=1,
                )
            )
            self.assertTrue(cont_ctrl)
            cont_treat = mon_stop(
                _make_row(
                    repo=f"syn/r-{idx % 2}",
                    cluster_id=cid,
                    arm="Mem-Min",
                    run_index=0,
                    arm_run_id=f"{idx:031x}1",
                    y=1,
                )
            )
            if not cont_treat:
                stopped_on = cid
                break
        self.assertEqual(stopped_on, "c-04")
        self.assertTrue(mon_stop.evaluated)
        self.assertIsNotNone(mon_stop.result)
        self.assertTrue(mon_stop.result["should_stop"])
        self.assertEqual(mon_stop.result["checkpoint_4_status"], "not_evaluated")

        # Continue case (T > 0 at threshold=4) -> returns True and NEVER re-evaluates after latching!
        from unittest import mock

        mon_cont = self.mod.InterimStopMonitor(
            cluster_order=order,
            treatment_arm="Mem-Min",
            control_arm="No-Mem-Matched",
            interim_valid_clusters=4,
            expected_runs_per_arm=1,
            seed=7,
        )
        eval_calls = 0
        real_eval = self.mod.evaluate_interim_40

        def counting_eval(*args: Any, **kwargs: Any) -> Any:
            nonlocal eval_calls
            eval_calls += 1
            return real_eval(*args, **kwargs)

        with mock.patch.object(self.mod, "evaluate_interim_40", side_effect=counting_eval):
            for idx in range(6):
                cid = f"c-{idx:02d}"
                self.assertTrue(
                    mon_cont(
                        _make_row(
                            repo=f"syn/r-{idx % 2}",
                            cluster_id=cid,
                            arm="No-Mem-Matched",
                            run_index=0,
                            arm_run_id=f"a{idx:030x}0",
                            y=0,
                        )
                    )
                )
                self.assertTrue(
                    mon_cont(
                        _make_row(
                            repo=f"syn/r-{idx % 2}",
                            cluster_id=cid,
                            arm="Mem-Min",
                            run_index=0,
                            arm_run_id=f"a{idx:030x}1",
                            y=1 if idx < 4 else 0,
                        )
                    )
                )
        self.assertTrue(mon_cont.evaluated)
        self.assertEqual(eval_calls, 8)  # 4 clusters x 2 arms; ZERO calls on clusters 4 & 5 after latch!
        self.assertFalse(mon_cont.result["should_stop"])
        self.assertEqual(mon_cont.result["checkpoint_4_status"], "required")
        self.assertEqual(mon_cont.result["clusters_evaluated"], order[:4])


if __name__ == "__main__":
    unittest.main()
