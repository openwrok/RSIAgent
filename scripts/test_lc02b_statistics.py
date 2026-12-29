#!/usr/bin/env python3
"""Offline full-size synthetic statistics verification tests (plan2:LC-02b, plan2:G0-06, plan2:G0-14, plan2:D-32)."""

from __future__ import annotations

from fractions import Fraction
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
STATS_PATH = REPO_ROOT / "eval" / "lc02b" / "statistics.py"


def _load_stats() -> Any:
    mod_name = "rsia_lc02b_statistics"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, STATS_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    prev, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = prev
    return mod


class Lc02bSyntheticStatisticsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_stats()

    def test_f1_variance_vectors_and_25_cluster_pilot_decisions(self) -> None:
        rep = self.mod.verify_f1_variance_vectors()
        self.assertTrue(rep["ok"])
        self.assertGreaterEqual(rep["cases_verified"], 3)
        self.assertTrue(rep["saw_tau2_truncated"])

        # Full 25-cluster pilot: low variance passes F1 (mde_ceil4 <= 1500), high variance fails (> 1500),
        # and < 23 valid clusters returns passed=None.
        low_var = self.mod.build_synthetic_pilot_clusters(n_clusters=25, high_variance=False)
        res_pass = self.mod.sf.pilot_sigma_d_for_k3(low_var, m=1)
        self.assertIs(res_pass["passed"], True)
        self.assertLessEqual(res_pass["mde_ceil4"], 1500)

        high_var = self.mod.build_synthetic_pilot_clusters(n_clusters=25, high_variance=True)
        res_fail = self.mod.sf.pilot_sigma_d_for_k3(high_var, m=3)
        self.assertIs(res_fail["passed"], False)
        self.assertGreater(res_fail["mde_ceil4"], 1500)

        short_pilot = self.mod.build_synthetic_pilot_clusters(n_clusters=25, invalid_count=3)
        res_none = self.mod.sf.pilot_sigma_d_for_k3(short_pilot, m=1)
        self.assertEqual(res_none["n_valid"], 22)
        self.assertIsNone(res_none["passed"])

        # Tampered F1 vector file MUST raise SyntheticStatisticsError!
        with tempfile.TemporaryDirectory() as td:
            bad_vec = Path(td) / "bad_f1.json"
            raw = self.mod.F1_VECTORS_PATH.read_text(encoding="utf-8")
            bad_vec.write_text(raw.replace('"mde_ceil4": 3032', '"mde_ceil4": 9999', 1), encoding="utf-8")
            with self.assertRaises(self.mod.SyntheticStatisticsError):
                self.mod.verify_f1_variance_vectors(bad_vec)

    def test_exact_skewed_zero_mean_73986_42097_and_golden_vectors(self) -> None:
        rep = self.mod.verify_signflip_golden_and_skewed_counterexample()
        self.assertTrue(rep["ok"])
        self.assertTrue(rep["golden_ok"])
        self.assertEqual(rep["rate_alpha_0_05_pct"], "7.3986%")
        self.assertEqual(rep["rate_alpha_0_025_pct"], "4.2097%")
        with mock.patch.object(
            self.mod.sf, "verify_golden_file", return_value=(True, [])
        ), mock.patch.object(
            self.mod.sf,
            "exact_skewed_zero_mean_counterexample",
            return_value={
                "nominal_levels": [
                    {"alpha": {"exact": "1/20"}, "rejection_rate_percent_4dp": "5.0000%"},
                    {"alpha": {"exact": "1/40"}, "rejection_rate_percent_4dp": "2.5000%"},
                ]
            },
        ):
            with self.assertRaises(self.mod.SyntheticStatisticsError):
                self.mod.verify_signflip_golden_and_skewed_counterexample()

    def test_full_size_a2_and_a3_l2_outcome_tables_ingested_by_signflip(self) -> None:
        # A-2 L2: 75 clusters x 4 arms (A, B0, B0x, Mem-Min) x 3 runs = 900 rows.
        a2_rows = self.mod.build_synthetic_l2_outcomes(
            stage="a2",
            arm_pass_rates={"A": 0.30, "B0": 0.70, "B0x": 0.35, "Mem-Min": 0.65},
        )
        self.assertEqual(len(a2_rows), 900)
        self.assertTrue(all(r["candidate_id"] is None for r in a2_rows))
        a2_eval = self.mod.evaluate_a2_l2_outcomes(
            a2_rows, seed=101, mc_replicates=400, bootstrap_replicates=400
        )
        self.assertTrue(a2_eval["ok"])
        self.assertEqual(a2_eval["primary_b0_vs_a"]["valid_clusters"], 75)
        self.assertTrue(a2_eval["primary_rejected"])
        self.assertTrue(a2_eval["secondary_tested"])
        self.assertTrue(a2_eval["secondary_rejected"])
        # Pure descriptive B0 vs Mem-Min MUST NOT contain non-inferiority p-value or LCB/UCB!
        desc = a2_eval["descriptive_b0_vs_mem_min"]
        self.assertNotIn("p_value", desc)
        self.assertNotIn("non_inferiority_p", desc)
        self.assertNotIn("lcb", desc)
        self.assertNotIn("ucb", desc)
        self.assertIn("point_estimate", desc)
        self.assertIn("bootstrap_ci_95", desc)

        # A-3 L2: 75 clusters x 5 arms (A, B0, B1, C, B0+C) x 3 runs = 1,125 rows.
        a3_rows = self.mod.build_synthetic_l2_outcomes(
            stage="a3",
            arm_pass_rates={"A": 0.25, "B0": 0.50, "B1": 0.35, "C": 0.55, "B0+C": 0.85},
        )
        self.assertEqual(len(a3_rows), 1_125)
        a3_eval = self.mod.evaluate_a3_six_step_sequence(
            a3_rows, seed=202, mc_replicates=400, bootstrap_replicates=400
        )
        self.assertEqual(len(a3_eval["steps"]), 6)
        self.assertTrue(all(step["tested"] and step["rejected"] for step in a3_eval["steps"]))
        self.assertTrue(a3_eval["effect_eligible"])

    def test_a3_five_arm_six_step_stopping_order_and_b1_premise_guard(self) -> None:
        # 1) Stop at step 1 (B0+C <= A) -> steps 2..6 MUST NOT be tested; effect_eligible=False!
        rows_stop1 = self.mod.build_synthetic_l2_outcomes(
            stage="a3",
            arm_pass_rates={"A": 0.70, "B0": 0.40, "B1": 0.50, "C": 0.45, "B0+C": 0.65},
        )
        s1 = self.mod.evaluate_a3_six_step_sequence(
            rows_stop1, seed=303, mc_replicates=400, bootstrap_replicates=400
        )
        self.assertEqual(s1["steps"][0]["treatment_arm"], "B0+C")
        self.assertEqual(s1["steps"][0]["control_arm"], "A")
        self.assertTrue(s1["steps"][0]["tested"])
        self.assertFalse(s1["steps"][0]["rejected"])
        self.assertEqual(s1["stopped_at_step"], 1)
        self.assertFalse(s1["effect_eligible"])
        for later in s1["steps"][1:]:
            self.assertFalse(later["tested"])
            self.assertFalse(later["rejected"])
            self.assertEqual(later["status"], "not_tested_stopped_earlier")

        # 2) Pass step 1 (B0+C > A), fail step 2 (B0+C <= B0) -> stops at step 2; steps 3..6 not tested; effect_eligible=False!
        rows_stop2 = self.mod.build_synthetic_l2_outcomes(
            stage="a3",
            arm_pass_rates={"A": 0.20, "B0": 0.70, "B1": 0.30, "C": 0.40, "B0+C": 0.65},
        )
        s2 = self.mod.evaluate_a3_six_step_sequence(
            rows_stop2, seed=304, mc_replicates=400, bootstrap_replicates=400
        )
        self.assertTrue(s2["steps"][0]["rejected"])
        self.assertTrue(s2["steps"][1]["tested"])
        self.assertFalse(s2["steps"][1]["rejected"])
        self.assertEqual(s2["stopped_at_step"], 2)
        self.assertFalse(s2["effect_eligible"])
        self.assertTrue(all(not st["tested"] for st in s2["steps"][2:]))

        # 3) Pass steps 1..3, fail step 4 (B0+C <= B1) -> stops at step 4; steps 5..6 not tested;
        #    steps 1..3 all rejected so effect_eligible=True!
        rows_stop4 = self.mod.build_synthetic_l2_outcomes(
            stage="a3",
            arm_pass_rates={"A": 0.15, "B0": 0.45, "B1": 0.90, "C": 0.50, "B0+C": 0.80},
        )
        s4 = self.mod.evaluate_a3_six_step_sequence(
            rows_stop4, seed=305, mc_replicates=400, bootstrap_replicates=400
        )
        self.assertTrue(all(s4["steps"][i]["rejected"] for i in range(3)))
        self.assertEqual(s4["stopped_at_step"], 4)
        self.assertTrue(s4["effect_eligible"])
        self.assertTrue(all(not st["tested"] for st in s4["steps"][4:]))

        # 4) Static scaffold premise failure (B1 point estimate < A) -> step 4 (B0+C vs B1) fails premise
        #    and stops sequence even though B0+C >> B1!
        rows_b1_low = self.mod.build_synthetic_l2_outcomes(
            stage="a3",
            arm_pass_rates={"A": 0.35, "B0": 0.60, "B1": 0.10, "C": 0.65, "B0+C": 0.95},
        )
        sb1 = self.mod.evaluate_a3_six_step_sequence(
            rows_b1_low, seed=306, mc_replicates=400, bootstrap_replicates=400
        )
        self.assertTrue(all(sb1["steps"][i]["rejected"] for i in range(3)))
        self.assertFalse(sb1["b1_baseline_premise_met"])
        self.assertFalse(sb1["steps"][3]["rejected"])
        self.assertEqual(sb1["steps"][3]["status"], "static_scaffold_below_baseline")
        self.assertEqual(sb1["stopped_at_step"], 4)
        self.assertTrue(sb1["effect_eligible"])

    def test_v337_m02_backfill_worst_case_dual_calc_for_gate0_and_l2(self) -> None:
        # Gate 0: 80 clusters x 2 arms x 3 = 480 rows. Original passes (p < alpha, W1 <= 10%, R_c <= 1.10).
        g0_rows = self.mod.build_synthetic_gate0_outcomes(
            treat_pass_rate=0.70, ctrl_pass_rate=0.30
        )
        # Mark 26 treatment arm_run_ids (> 10% of 240 runs!) as hitting C_cap after dispatch backfill.
        # Original rows MUST keep y and truncation_reason unchanged, while worst-case W1 fails -> INVALID!
        treat_ids = [r["arm_run_id"] for r in g0_rows if r["arm"] == "mem_min" and r["y"] == 1][:26]
        orig_snapshot = [(r["arm_run_id"], r["y"], r["truncation_reason"]) for r in g0_rows]

        res_inv = self.mod.evaluate_gate0_backfill_worst_case(
            g0_rows,
            backfill_cap_hit_arm_run_ids=treat_ids,
            alpha=Fraction(1, 20),
            seed=401,
            mc_replicates=400,
            bootstrap_replicates=400,
        )
        # Original rows were NOT mutated!
        self.assertEqual(
            [(r["arm_run_id"], r["y"], r["truncation_reason"]) for r in g0_rows],
            orig_snapshot,
        )
        self.assertEqual(res_inv["original_verdict"], "pass")
        self.assertEqual(res_inv["backfill_counterfactual_verdict"], "invalid")
        self.assertEqual(res_inv["final_verdict"], "invalid")
        self.assertEqual(len(res_inv["backfill_cap_hit_arm_run_ids"]), 26)

        # Case 2: Smaller backfill hit (18 treatment runs = 7.5% <= 10% so W1 still passes),
        # but zeroing those treatment wins flips p >= alpha -> FAIL beats PASS!
        g0_marginal = self.mod.build_synthetic_gate0_outcomes(
            treat_pass_rate=0.45, ctrl_pass_rate=0.35
        )
        treat_18 = [r["arm_run_id"] for r in g0_marginal if r["arm"] == "mem_min" and r["y"] == 1][:20]
        res_fail = self.mod.evaluate_gate0_backfill_worst_case(
            g0_marginal,
            backfill_cap_hit_arm_run_ids=treat_18,
            alpha=Fraction(1, 20),
            seed=402,
            mc_replicates=400,
            bootstrap_replicates=400,
        )
        self.assertEqual(res_fail["original_verdict"], "pass")
        self.assertEqual(res_fail["backfill_counterfactual_verdict"], "fail")
        self.assertEqual(res_fail["final_verdict"], "fail")

        # Case 3: Control-arm cost == 0 triggers R_c uncomputable -> INVALID (zero-division guard!).
        g0_zero_cost = self.mod.build_synthetic_gate0_outcomes(
            treat_pass_rate=0.70, ctrl_pass_rate=0.30, ctrl_cost_micros=0
        )
        res_zero = self.mod.evaluate_gate0_backfill_worst_case(
            g0_zero_cost,
            backfill_cap_hit_arm_run_ids=(),
            alpha=Fraction(1, 20),
            seed=403,
            mc_replicates=200,
            bootstrap_replicates=200,
        )
        self.assertEqual(res_zero["final_verdict"], "invalid")

        # Case 4: L2 per-hypothesis role-dependent zeroing (plan2:LC-02b, plan2:D-116):
        # B0 is X in (B0 > A) and Y in (B0+C > B0). Backfill-hit runs on B0 MUST be zeroed in (B0 > A),
        # and MUST NOT be zeroed when B0 is Y in (B0+C > B0)!
        a3_rows = self.mod.build_synthetic_l2_outcomes(
            stage="a3",
            arm_pass_rates={"A": 0.35, "B0": 0.50, "B1": 0.40, "C": 0.55, "B0+C": 0.75},
        )
        b0_hits = [r["arm_run_id"] for r in a3_rows if r["arm"] == "B0" and r["y"] == 1][:18]
        l2_h1 = self.mod.evaluate_l2_hypothesis_backfill_worst_case(
            a3_rows,
            treatment_arm="B0",
            control_arm="A",
            backfill_cap_hit_arm_run_ids=b0_hits,
            alpha=Fraction(1, 20),
            seed=404,
            mc_replicates=400,
            bootstrap_replicates=400,
        )
        l2_h2 = self.mod.evaluate_l2_hypothesis_backfill_worst_case(
            a3_rows,
            treatment_arm="B0+C",
            control_arm="B0",
            backfill_cap_hit_arm_run_ids=b0_hits,
            alpha=Fraction(1, 20),
            seed=404,
            mc_replicates=400,
            bootstrap_replicates=400,
        )
        # In H1 (B0 > A), zeroing 18 wins on X=B0 drops T strictly below original T.
        self.assertLess(l2_h1["counterfactual_t"], l2_h1["original_t"])
        # In H2 (B0+C > B0), B0 is Y (control) so its y is untouched -> counterfactual T == original T!
        self.assertEqual(l2_h2["counterfactual_t"], l2_h2["original_t"])
        self.assertEqual(l2_h2["final_status"], "rejected")

    def test_run_lc02b_statistics_suite_end_to_end(self) -> None:
        report = self.mod.run_lc02b_statistics_suite()
        self.assertTrue(report["ok"])
        self.assertTrue(report["f1_vectors"]["ok"])
        self.assertTrue(report["signflip_golden"]["ok"])
        self.assertEqual(report["a2_l2_rows"], 900)
        self.assertEqual(report["a3_l2_rows"], 1_125)
        self.assertEqual(report["m02_gate0_verdict"], "invalid")


if __name__ == "__main__":
    unittest.main()
