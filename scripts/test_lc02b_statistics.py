#!/usr/bin/env python3
"""Offline full-size synthetic statistics verification tests (plan2:LC-02b, plan2:G0-06, plan2:G0-14, plan2:D-32, plan2:D-44, plan2:D-55)."""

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

ALL_L2_VALID = {"w3_ok": True, "w4_ok": True, "w5_ok": True, "cal2_ok": True}
ALL_A2_VALID = {**ALL_L2_VALID, "b0x_donor_map_ok": True}
ALL_G0_VALID = {"w3_ok": True, "w4_ok": True, "w5_ok": True}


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


def _mark_clusters_invalid(
    rows: list[dict[str, Any]],
    cluster_ids: set[str],
    *,
    only_arm: str | None = None,
    reason: str = "infra_failure",
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for r in rows:
        cloned = dict(r)
        if cloned["cluster_id"] in cluster_ids and (only_arm is None or cloned["arm"] == only_arm):
            cloned["invalid_reason"] = reason
            cloned["y"] = None
        out.append(cloned)
    return out


def _mark_runs_truncated(
    rows: list[dict[str, Any]],
    *,
    arm: str,
    count: int,
    reason: str = "truncated_cost_cap",
    valid_only: bool = True,
) -> list[dict[str, Any]]:
    invalid_cids = {r["cluster_id"] for r in rows if (r.get("invalid_reason") or "").strip()}
    out = [dict(r) for r in rows]
    marked = 0
    for r in out:
        if marked >= count:
            break
        if r["arm"] != arm:
            continue
        if valid_only and r["cluster_id"] in invalid_cids:
            continue
        if r.get("invalid_reason"):
            continue
        r["truncation_reason"] = reason
        r["y"] = 0
        marked += 1
    assert marked == count, f"only marked {marked} of requested {count}"
    return out


class Lc02bSyntheticStatisticsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_stats()

    def test_f1_variance_vectors_and_25_cluster_pilot_decisions(self) -> None:
        rep = self.mod.verify_f1_variance_vectors()
        self.assertTrue(rep["ok"])
        self.assertGreaterEqual(rep["cases_verified"], 3)
        self.assertTrue(rep["saw_tau2_truncated"])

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
        a2_rows = self.mod.build_synthetic_l2_outcomes(
            stage="a2",
            arm_pass_rates={"A": 0.30, "B0": 0.70, "B0x": 0.35, "Mem-Min": 0.65},
        )
        self.assertEqual(len(a2_rows), 900)
        self.assertTrue(all(r["candidate_id"] is None for r in a2_rows))
        a2_eval = self.mod.evaluate_a2_l2_outcomes(
            a2_rows, seed=101, mc_replicates=400, bootstrap_replicates=400, **ALL_A2_VALID
        )
        self.assertTrue(a2_eval["ok"])
        self.assertEqual(a2_eval["status"], "pass")
        self.assertEqual(a2_eval["validity"]["b0x_donor_map_status"], "pass")
        self.assertIs(a2_eval["validity"]["b0x_donor_map_ok"], True)
        self.assertTrue(a2_eval["effect_eligible"])
        self.assertEqual(a2_eval["primary_b0_vs_a"]["valid_clusters"], 75)
        self.assertTrue(a2_eval["primary_rejected"])
        self.assertTrue(a2_eval["secondary_tested"])
        self.assertTrue(a2_eval["secondary_rejected"])
        desc = a2_eval["descriptive_b0_vs_mem_min"]
        self.assertNotIn("p_value", desc)
        self.assertNotIn("non_inferiority_p", desc)
        self.assertNotIn("lcb", desc)
        self.assertNotIn("ucb", desc)
        self.assertIn("point_estimate", desc)
        self.assertIn("bootstrap_ci_95", desc)

        a3_rows = self.mod.build_synthetic_l2_outcomes(
            stage="a3",
            arm_pass_rates={"A": 0.25, "B0": 0.50, "B1": 0.35, "C": 0.55, "B0+C": 0.85},
        )
        self.assertEqual(len(a3_rows), 1_125)
        a3_eval = self.mod.evaluate_a3_six_step_sequence(
            a3_rows, seed=202, mc_replicates=400, bootstrap_replicates=400, **ALL_L2_VALID
        )
        self.assertEqual(a3_eval["status"], "pass")
        self.assertEqual(a3_eval["b0x_donor_map_status"], "not_applicable")
        self.assertEqual(a3_eval["validity"]["b0x_donor_map_status"], "not_applicable")
        self.assertIsNone(a3_eval["validity"]["b0x_donor_map_ok"])
        self.assertEqual(len(a3_eval["steps"]), 6)
        self.assertTrue(all(step["tested"] and step["rejected"] for step in a3_eval["steps"]))
        self.assertTrue(a3_eval["effect_eligible"])

    def test_validity_w1_w2_w3_w4_w5_cal2_fail_closed_and_exact_boundaries(self) -> None:
        a3_base = self.mod.build_synthetic_l2_outcomes(
            stage="a3",
            arm_pass_rates={"A": 0.25, "B0": 0.50, "B1": 0.35, "C": 0.55, "B0+C": 0.85},
        )
        a2_base = self.mod.build_synthetic_l2_outcomes(
            stage="a2",
            arm_pass_rates={"A": 0.30, "B0": 0.70, "B0x": 0.35, "Mem-Min": 0.65},
        )
        g0_base = self.mod.build_synthetic_gate0_outcomes(
            treat_pass_rate=0.70, ctrl_pass_rate=0.30
        )

        # 1) Exact W2 > 10% reproducer (20/75 clusters infra_failure) -> status="invalid",
        #    effect_eligible=False, NO step may be "rejected"!
        first_20 = {f"syn-a3-l2-c{i:03d}" for i in range(1, 21)}
        a3_inv20 = _mark_clusters_invalid(a3_base, first_20)
        res_a3_inv20 = self.mod.evaluate_a3_six_step_sequence(
            a3_inv20, seed=202, mc_replicates=200, bootstrap_replicates=200, **ALL_L2_VALID
        )
        self.assertEqual(res_a3_inv20["status"], "invalid")
        self.assertEqual(res_a3_inv20["b0x_donor_map_status"], "not_applicable")
        self.assertEqual(res_a3_inv20["validity"]["b0x_donor_map_status"], "not_applicable")
        self.assertIsNone(res_a3_inv20["validity"]["b0x_donor_map_ok"])
        self.assertNotIn("B0x_donor_map", res_a3_inv20["validity"]["failed_conditions"])
        self.assertFalse(res_a3_inv20["effect_eligible"])
        self.assertTrue(all(not st["rejected"] and st["status"] == "invalid" for st in res_a3_inv20["steps"]))
        self.assertIn("W2", res_a3_inv20["validity"]["failed_conditions"])

        # Same for A-2 with 20/75 invalid clusters:
        first_20_a2 = {f"syn-a2-l2-c{i:03d}" for i in range(1, 21)}
        res_a2_inv20 = self.mod.evaluate_a2_l2_outcomes(
            _mark_clusters_invalid(a2_base, first_20_a2),
            seed=101,
            mc_replicates=200,
            bootstrap_replicates=200,
            **ALL_A2_VALID,
        )
        self.assertEqual(res_a2_inv20["status"], "invalid")
        self.assertFalse(res_a2_inv20["effect_eligible"])
        self.assertFalse(res_a2_inv20["primary_rejected"])
        self.assertFalse(res_a2_inv20["secondary_tested"])
        self.assertFalse(res_a2_inv20["secondary_rejected"])
        self.assertEqual(res_a2_inv20["primary_status"], "invalid")
        self.assertIn("W2", res_a2_inv20["validity"]["failed_conditions"])

        # 2) Exact W1 > 10% reproducer (arm A y=0 rows marked truncated_cost_cap > 10%):
        a3_trunc_a = [dict(r) for r in a3_base]
        for r in a3_trunc_a:
            if r["arm"] == "A" and r["y"] == 0:
                r["truncation_reason"] = "truncated_cost_cap"
        res_a3_w1 = self.mod.evaluate_a3_six_step_sequence(
            a3_trunc_a, seed=202, mc_replicates=200, bootstrap_replicates=200, **ALL_L2_VALID
        )
        self.assertEqual(res_a3_w1["status"], "invalid")
        self.assertFalse(res_a3_w1["effect_eligible"])
        self.assertTrue(all(not st["rejected"] and st["status"] == "invalid" for st in res_a3_w1["steps"]))
        self.assertIn("W1", res_a3_w1["validity"]["failed_conditions"])

        a2_trunc_a = [dict(r) for r in a2_base]
        for r in a2_trunc_a:
            if r["arm"] == "A" and r["y"] == 0:
                r["truncation_reason"] = "truncated_cost_cap"
        res_a2_w1 = self.mod.evaluate_a2_l2_outcomes(
            a2_trunc_a, seed=101, mc_replicates=200, bootstrap_replicates=200, **ALL_A2_VALID
        )
        self.assertEqual(res_a2_w1["status"], "invalid")
        self.assertFalse(res_a2_w1["effect_eligible"])
        self.assertFalse(res_a2_w1["primary_rejected"])
        self.assertIn("W1", res_a2_w1["validity"]["failed_conditions"])

        # 3) Omitted OR False W3/W4/W5/CAL-2 (and b0x_donor_map_ok on A-2) MUST fail closed as "invalid"!
        for missing_key in ("w3_ok", "w4_ok", "w5_ok", "cal2_ok", "b0x_donor_map_ok"):
            kw_a2_omit = {k: v for k, v in ALL_A2_VALID.items() if k != missing_key}
            kw_a2_false = dict(ALL_A2_VALID, **{missing_key: False})
            for tag, kw in (("omit", kw_a2_omit), ("false", kw_a2_false)):
                with self.subTest(stage="a2", key=missing_key, mode=tag):
                    r_a2 = self.mod.evaluate_a2_l2_outcomes(
                        a2_base, seed=101, mc_replicates=100, bootstrap_replicates=100, **kw
                    )
                    self.assertEqual(r_a2["status"], "invalid")
                    self.assertFalse(r_a2["effect_eligible"])
                    self.assertFalse(r_a2["primary_rejected"])
                    if missing_key == "b0x_donor_map_ok":
                        self.assertIn("B0x_donor_map", r_a2["validity"]["failed_conditions"])
                        self.assertIs(r_a2["validity"]["b0x_donor_map_ok"], False)
                        self.assertEqual(r_a2["validity"]["b0x_donor_map_status"], "fail")

        for missing_key in ("w3_ok", "w4_ok", "w5_ok", "cal2_ok"):
            kw_omit = {k: v for k, v in ALL_L2_VALID.items() if k != missing_key}
            kw_false = dict(ALL_L2_VALID, **{missing_key: False})
            for tag, kw in (("omit", kw_omit), ("false", kw_false)):
                with self.subTest(stage="a3", key=missing_key, mode=tag):
                    r_a3 = self.mod.evaluate_a3_six_step_sequence(
                        a3_base, seed=202, mc_replicates=100, bootstrap_replicates=100, **kw
                    )
                    self.assertEqual(r_a3["status"], "invalid")
                    self.assertFalse(r_a3["effect_eligible"])
                    self.assertTrue(all(not st["rejected"] for st in r_a3["steps"]))
                    self.assertEqual(r_a3["b0x_donor_map_status"], "not_applicable")
                    self.assertEqual(r_a3["validity"]["b0x_donor_map_status"], "not_applicable")
                    self.assertIsNone(r_a3["validity"]["b0x_donor_map_ok"])

        for missing_key in ("w3_ok", "w4_ok", "w5_ok"):
            kw_omit = {k: v for k, v in ALL_G0_VALID.items() if k != missing_key}
            kw_false = dict(ALL_G0_VALID, **{missing_key: False})
            for tag, kw in (("omit", kw_omit), ("false", kw_false)):
                with self.subTest(stage="gate0", key=missing_key, mode=tag):
                    r_g0 = self.mod.evaluate_gate0_outcomes(
                        g0_base, seed=401, mc_replicates=100, bootstrap_replicates=100, **kw
                    )
                    self.assertEqual(r_g0["verdict"], "invalid")
                    self.assertEqual(r_g0["validity"]["b0x_donor_map_status"], "not_applicable")
                    self.assertIsNone(r_g0["validity"]["b0x_donor_map_ok"])

        # Non-bool truthy flags (1 / "true"), omitted/False/non-bool b0x_donor_map_ok, and budget_stopped
        # MUST all fail closed as "invalid"!
        r_truthy_int = self.mod.evaluate_a2_l2_outcomes(
            a2_base, seed=101, mc_replicates=100, bootstrap_replicates=100,
            w3_ok=1, w4_ok=True, w5_ok=True, cal2_ok=True, b0x_donor_map_ok=True,  # type: ignore[arg-type]
        )
        self.assertEqual(r_truthy_int["status"], "invalid")
        self.assertIn("W3", r_truthy_int["validity"]["failed_conditions"])

        for bad_b0x in (None, False, 1, "true"):
            r_b0x_bad = self.mod.evaluate_a2_l2_outcomes(
                a2_base, seed=101, mc_replicates=100, bootstrap_replicates=100,
                b0x_donor_map_ok=bad_b0x, **ALL_L2_VALID,  # type: ignore[arg-type]
            )
            self.assertEqual(r_b0x_bad["status"], "invalid")
            self.assertFalse(r_b0x_bad["effect_eligible"])
            self.assertIn("B0x_donor_map", r_b0x_bad["validity"]["failed_conditions"])
            self.assertIs(r_b0x_bad["validity"]["b0x_donor_map_ok"], False)
            self.assertEqual(r_b0x_bad["validity"]["b0x_donor_map_status"], "fail")

        # Direct evaluate_validity_conditions requires explicit require_b0x_donor_map bool:
        # A-2 (require_b0x_donor_map=True) fails closed when b0x_donor_map_ok is omitted,
        # while A-3 (require_b0x_donor_map=False) explicitly reports "not_applicable".
        v_a2_omit = self.mod.evaluate_validity_conditions(
            a2_base,
            arms=self.mod.A2_L2_ARMS,
            require_cal2=True,
            require_b0x_donor_map=True,
            **ALL_L2_VALID,
        )
        self.assertFalse(v_a2_omit["valid"])
        self.assertIs(v_a2_omit["b0x_donor_map_ok"], False)
        self.assertEqual(v_a2_omit["b0x_donor_map_status"], "fail")
        self.assertIn("B0x_donor_map", v_a2_omit["failed_conditions"])

        v_a3_na = self.mod.evaluate_validity_conditions(
            a3_base,
            arms=self.mod.A3_L2_ARMS,
            require_cal2=True,
            require_b0x_donor_map=False,
            **ALL_L2_VALID,
        )
        self.assertTrue(v_a3_na["valid"])
        self.assertIsNone(v_a3_na["b0x_donor_map_ok"])
        self.assertEqual(v_a3_na["b0x_donor_map_status"], "not_applicable")
        self.assertNotIn("B0x_donor_map", v_a3_na["failed_conditions"])

        with self.assertRaises(TypeError):
            self.mod.evaluate_validity_conditions(
                a2_base, arms=self.mod.A2_L2_ARMS, require_cal2=True, **ALL_L2_VALID
            )
        for bad_req in (None, 1, 0, "true"):
            with self.assertRaises(self.mod.SyntheticStatisticsError):
                self.mod.evaluate_validity_conditions(
                    a2_base,
                    arms=self.mod.A2_L2_ARMS,
                    require_cal2=True,
                    require_b0x_donor_map=bad_req,  # type: ignore[arg-type]
                    **ALL_L2_VALID,
                )

        g0_bs = _mark_clusters_invalid(g0_base, {"syn-g0-c001"}, only_arm="mem_min", reason="budget_stopped")
        r_g0_bs = self.mod.evaluate_gate0_outcomes(
            g0_bs, seed=401, mc_replicates=100, bootstrap_replicates=100, **ALL_G0_VALID
        )
        self.assertEqual(r_g0_bs["verdict"], "invalid")
        self.assertTrue(r_g0_bs["validity"]["budget_stopped"])
        self.assertTrue(r_g0_bs["validity"]["w2_ok"])
        self.assertIn("budget_stopped", r_g0_bs["validity"]["failed_conditions"])

        a3_bs = _mark_clusters_invalid(a3_base, {"syn-a3-l2-c001"}, only_arm="B0+C", reason="budget_stopped")
        r_a3_bs = self.mod.evaluate_a3_six_step_sequence(
            a3_bs, seed=202, mc_replicates=100, bootstrap_replicates=100, **ALL_L2_VALID
        )
        self.assertEqual(r_a3_bs["status"], "invalid")
        self.assertFalse(r_a3_bs["effect_eligible"])
        self.assertIn("budget_stopped", r_a3_bs["validity"]["failed_conditions"])

        # Gate 0 precedence: exploratory > invalid > fail (interim_stopped) > pass!
        r_g0_exp = self.mod.evaluate_gate0_outcomes(
            g0_base, seed=401, mc_replicates=100, bootstrap_replicates=100, exploratory=True
        )
        self.assertEqual(r_g0_exp["verdict"], "exploratory")
        r_g0_int_fail = self.mod.evaluate_gate0_outcomes(
            g0_base, seed=401, mc_replicates=100, bootstrap_replicates=100, interim_stopped=True, **ALL_G0_VALID
        )
        self.assertEqual(r_g0_int_fail["verdict"], "fail")
        r_g0_int_inv = self.mod.evaluate_gate0_outcomes(
            g0_base, seed=401, mc_replicates=100, bootstrap_replicates=100, interim_stopped=True,
            w3_ok=False, w4_ok=True, w5_ok=True,
        )
        self.assertEqual(r_g0_int_inv["verdict"], "invalid")

        # 4) Exact W2 boundary: 8/80 == 10% VALID vs 9/80 > 10% INVALID;
        #    and whole-cluster cross-arm exclusion (invalid on ONLY ONE non-primary arm invalidates whole cluster!).
        inv8 = {f"syn-g0-c{i:03d}" for i in range(1, 9)}
        inv9 = {f"syn-g0-c{i:03d}" for i in range(1, 10)}
        g0_w2_eq = self.mod.evaluate_gate0_outcomes(
            _mark_clusters_invalid(g0_base, inv8, only_arm="no_mem_matched"),
            seed=401,
            mc_replicates=200,
            bootstrap_replicates=200,
            **ALL_G0_VALID,
        )
        self.assertEqual(g0_w2_eq["verdict"], "pass")
        self.assertTrue(g0_w2_eq["validity"]["w2_ok"])
        g0_w2_gt = self.mod.evaluate_gate0_outcomes(
            _mark_clusters_invalid(g0_base, inv9, only_arm="no_mem_matched"),
            seed=401,
            mc_replicates=200,
            bootstrap_replicates=200,
            **ALL_G0_VALID,
        )
        self.assertEqual(g0_w2_gt["verdict"], "invalid")
        self.assertFalse(g0_w2_gt["validity"]["w2_ok"])

        # Cross-arm invalidation on A-2: invalid_reason on Mem-Min ONLY in 8/75 clusters (>10%)
        # MUST invalidate all 8 clusters across ALL arms and fail W2!
        inv8_a2 = {f"syn-a2-l2-c{i:03d}" for i in range(1, 9)}
        a2_cross = self.mod.evaluate_a2_l2_outcomes(
            _mark_clusters_invalid(a2_base, inv8_a2, only_arm="Mem-Min"),
            seed=101,
            mc_replicates=200,
            bootstrap_replicates=200,
            **ALL_A2_VALID,
        )
        self.assertEqual(a2_cross["status"], "invalid")
        self.assertFalse(a2_cross["validity"]["w2_ok"])
        self.assertEqual(a2_cross["validity"]["invalid_clusters"], 8)

        # 5) Exact W1 boundary (==10% valid vs >10% invalid), W1 denominator excluding invalid clusters,
        #    truncated_wall_clock counted, and token_cap_exceeded NOT counted!
        #    80 clusters x 3 = 240 valid runs/arm: 24/240 == 10% valid, 25/240 > 10% invalid.
        g0_w1_eq = self.mod.evaluate_gate0_outcomes(
            _mark_runs_truncated(g0_base, arm="no_mem_matched", count=24, reason="truncated_cost_cap"),
            seed=401,
            mc_replicates=200,
            bootstrap_replicates=200,
            **ALL_G0_VALID,
        )
        self.assertEqual(g0_w1_eq["verdict"], "pass")
        self.assertTrue(g0_w1_eq["validity"]["w1_ok"])
        g0_w1_gt = self.mod.evaluate_gate0_outcomes(
            _mark_runs_truncated(g0_base, arm="no_mem_matched", count=25, reason="truncated_cost_cap"),
            seed=401,
            mc_replicates=200,
            bootstrap_replicates=200,
            **ALL_G0_VALID,
        )
        self.assertEqual(g0_w1_gt["verdict"], "invalid")
        self.assertFalse(g0_w1_gt["validity"]["w1_ok"])

        # truncated_wall_clock IS counted in W1:
        g0_wc_eq = self.mod.evaluate_gate0_outcomes(
            _mark_runs_truncated(g0_base, arm="no_mem_matched", count=24, reason="truncated_wall_clock"),
            seed=401,
            mc_replicates=200,
            bootstrap_replicates=200,
            **ALL_G0_VALID,
        )
        self.assertEqual(g0_wc_eq["verdict"], "pass")
        g0_wc_gt = self.mod.evaluate_gate0_outcomes(
            _mark_runs_truncated(g0_base, arm="no_mem_matched", count=25, reason="truncated_wall_clock"),
            seed=401,
            mc_replicates=200,
            bootstrap_replicates=200,
            **ALL_G0_VALID,
        )
        self.assertEqual(g0_wc_gt["verdict"], "invalid")
        self.assertIn("W1", g0_wc_gt["validity"]["failed_conditions"])

        # token_cap_exceeded is NOT truncation -> 100/240 token_cap_exceeded STILL passes W1!
        g0_tok = [dict(r) for r in g0_base]
        marked_tok = 0
        for r in g0_tok:
            if r["arm"] == "mem_min" and marked_tok < 100:
                r["token_cap_exceeded"] = True
                marked_tok += 1
        g0_tok_res = self.mod.evaluate_gate0_outcomes(
            g0_tok, seed=401, mc_replicates=200, bootstrap_replicates=200, **ALL_G0_VALID
        )
        self.assertEqual(g0_tok_res["verdict"], "pass")
        self.assertTrue(g0_tok_res["validity"]["w1_ok"])

        # Exact W1 denominator after whole-cluster exclusion:
        # 75 clusters with 5 invalid clusters on arm B0x only -> 70 valid clusters (210 valid runs/arm).
        # 21/210 == 10% VALID; 22/210 > 10% INVALID (even though 22/225 < 10% if invalid clusters were kept!).
        inv5_a2 = {f"syn-a2-l2-c{i:03d}" for i in range(1, 6)}
        a2_5inv = _mark_clusters_invalid(a2_base, inv5_a2, only_arm="B0x")
        val_21 = self.mod.evaluate_validity_conditions(
            _mark_runs_truncated(a2_5inv, arm="A", count=21, reason="truncated_cost_cap", valid_only=True),
            arms=("A", "B0", "B0x", "Mem-Min"),
            require_cal2=True,
            require_b0x_donor_map=True,
            **ALL_A2_VALID,
        )
        self.assertTrue(val_21["w1_ok"])
        self.assertTrue(val_21["w2_ok"])
        self.assertTrue(val_21["valid"])
        val_22 = self.mod.evaluate_validity_conditions(
            _mark_runs_truncated(a2_5inv, arm="A", count=22, reason="truncated_cost_cap", valid_only=True),
            arms=("A", "B0", "B0x", "Mem-Min"),
            require_cal2=True,
            require_b0x_donor_map=True,
            **ALL_A2_VALID,
        )
        self.assertFalse(val_22["w1_ok"])
        self.assertFalse(val_22["valid"])

        # Exact W1 denominator +1 off-by-one boundary:
        # 75 clusters with 2 invalid clusters -> 73 valid clusters (219 valid runs/arm; 2/75 <= 10% so W2 passes).
        # 21/219 <= 1/10 passes; 22/219 > 1/10 fails, whereas denominator +1 (22/220 == 1/10) would wrongly pass.
        inv2_a2 = {"syn-a2-l2-c001", "syn-a2-l2-c002"}
        a2_2inv = _mark_clusters_invalid(a2_base, inv2_a2, only_arm="B0x")
        a2_219_ok_rows = _mark_runs_truncated(
            a2_2inv, arm="A", count=21, reason="truncated_cost_cap", valid_only=True
        )
        a2_219_gt_rows = _mark_runs_truncated(
            a2_2inv, arm="A", count=22, reason="truncated_cost_cap", valid_only=True
        )
        val_219_ok = self.mod.evaluate_validity_conditions(
            a2_219_ok_rows,
            arms=self.mod.A2_L2_ARMS,
            require_cal2=True,
            require_b0x_donor_map=True,
            **ALL_A2_VALID,
        )
        self.assertTrue(val_219_ok["w2_ok"])
        self.assertTrue(val_219_ok["w1_ok"])
        self.assertTrue(val_219_ok["valid"])
        self.assertEqual(val_219_ok["per_arm_w1"]["A"]["valid_runs"], 219)
        self.assertEqual(val_219_ok["per_arm_w1"]["A"]["ratio"]["exact"], "7/73")

        val_219_gt = self.mod.evaluate_validity_conditions(
            a2_219_gt_rows,
            arms=self.mod.A2_L2_ARMS,
            require_cal2=True,
            require_b0x_donor_map=True,
            **ALL_A2_VALID,
        )
        self.assertTrue(val_219_gt["w2_ok"])
        self.assertFalse(val_219_gt["w1_ok"])
        self.assertFalse(val_219_gt["valid"])
        self.assertEqual(val_219_gt["per_arm_w1"]["A"]["valid_runs"], 219)
        self.assertEqual(val_219_gt["per_arm_w1"]["A"]["ratio"]["exact"], "22/219")
        self.assertIn("W1", val_219_gt["failed_conditions"])

        eval_219_gt = self.mod.evaluate_a2_l2_outcomes(
            a2_219_gt_rows, seed=101, mc_replicates=100, bootstrap_replicates=100, **ALL_A2_VALID
        )
        self.assertEqual(eval_219_gt["status"], "invalid")
        self.assertFalse(eval_219_gt["effect_eligible"])
        self.assertIn("W1", eval_219_gt["validity"]["failed_conditions"])

    def test_exact_decision_boundaries_p_alpha_rc_rl_a2_a3_and_b1_premise(self) -> None:
        # 1) Exact p < alpha vs p == alpha across Gate 0, A-2, and A-3:
        g0_base = self.mod.build_synthetic_gate0_outcomes(treat_pass_rate=0.70, ctrl_pass_rate=0.30)
        recomp_g0 = self.mod.sf.recompute_from_outcomes(
            g0_base,
            treatment_arm="mem_min",
            control_arm="no_mem_matched",
            seed=401,
            mc_replicates=200,
            bootstrap_replicates=200,
        )
        exact_p = Fraction(recomp_g0["signflip"]["p"]["exact"])
        # alpha == exact_p -> p == alpha MUST NOT reject -> Gate 0 "fail"!
        g0_eq_alpha = self.mod.evaluate_gate0_outcomes(
            g0_base, alpha=exact_p, seed=401, mc_replicates=200, bootstrap_replicates=200, **ALL_G0_VALID
        )
        self.assertEqual(g0_eq_alpha["verdict"], "fail")
        # alpha slightly above exact_p -> p < alpha -> Gate 0 "pass"!
        g0_lt_alpha = self.mod.evaluate_gate0_outcomes(
            g0_base,
            alpha=exact_p + Fraction(1, 100_000),
            seed=401,
            mc_replicates=200,
            bootstrap_replicates=200,
            **ALL_G0_VALID,
        )
        self.assertEqual(g0_lt_alpha["verdict"], "pass")

        a2_base = self.mod.build_synthetic_l2_outcomes(
            stage="a2", arm_pass_rates={"A": 0.30, "B0": 0.70, "B0x": 0.35, "Mem-Min": 0.65}
        )
        recomp_a2 = self.mod.sf.recompute_from_outcomes(
            a2_base, treatment_arm="B0", control_arm="A", seed=101, mc_replicates=200, bootstrap_replicates=200
        )
        p_a2 = Fraction(recomp_a2["signflip"]["p"]["exact"])
        a2_eq = self.mod.evaluate_a2_l2_outcomes(
            a2_base, alpha=p_a2, seed=101, mc_replicates=200, bootstrap_replicates=200, **ALL_A2_VALID
        )
        self.assertFalse(a2_eq["primary_rejected"])
        self.assertFalse(a2_eq["secondary_tested"])
        self.assertFalse(a2_eq["effect_eligible"])
        self.assertEqual(a2_eq["status"], "fail")

        a3_base = self.mod.build_synthetic_l2_outcomes(
            stage="a3", arm_pass_rates={"A": 0.25, "B0": 0.50, "B1": 0.35, "C": 0.55, "B0+C": 0.85}
        )
        recomp_a3_h1 = self.mod.sf.recompute_from_outcomes(
            a3_base, treatment_arm="B0+C", control_arm="A", seed=202, mc_replicates=200, bootstrap_replicates=200
        )
        p_a3_h1 = Fraction(recomp_a3_h1["signflip"]["p"]["exact"])
        a3_eq = self.mod.evaluate_a3_six_step_sequence(
            a3_base, alpha=p_a3_h1, seed=202, mc_replicates=200, bootstrap_replicates=200, **ALL_L2_VALID
        )
        self.assertFalse(a3_eq["steps"][0]["rejected"])
        self.assertEqual(a3_eq["stopped_at_step"], 1)
        self.assertFalse(a3_eq["effect_eligible"])

        # 2) Exact R_c == 1.10 passes vs R_c > 1.10 fails; exact R_l == 1.20 passes vs R_l > 1.20 fails:
        g0_rc_eq = self.mod.build_synthetic_gate0_outcomes(
            treat_pass_rate=0.70, ctrl_pass_rate=0.30, treat_cost_micros=440_000, ctrl_cost_micros=400_000
        )
        g0_rc_gt = self.mod.build_synthetic_gate0_outcomes(
            treat_pass_rate=0.70, ctrl_pass_rate=0.30, treat_cost_micros=440_001, ctrl_cost_micros=400_000
        )
        self.assertEqual(
            self.mod.evaluate_gate0_outcomes(
                g0_rc_eq, seed=401, mc_replicates=200, bootstrap_replicates=200, **ALL_G0_VALID
            )["verdict"],
            "pass",
        )
        self.assertEqual(
            self.mod.evaluate_gate0_outcomes(
                g0_rc_gt, seed=401, mc_replicates=200, bootstrap_replicates=200, **ALL_G0_VALID
            )["verdict"],
            "fail",
        )

        g0_rl_eq = self.mod.build_synthetic_gate0_outcomes(
            treat_pass_rate=0.70, ctrl_pass_rate=0.30, treat_latency_ms=12_000, ctrl_latency_ms=10_000
        )
        g0_rl_gt = self.mod.build_synthetic_gate0_outcomes(
            treat_pass_rate=0.70, ctrl_pass_rate=0.30, treat_latency_ms=12_001, ctrl_latency_ms=10_000
        )
        self.assertEqual(
            self.mod.evaluate_gate0_outcomes(
                g0_rl_eq, seed=401, mc_replicates=200, bootstrap_replicates=200, **ALL_G0_VALID
            )["verdict"],
            "pass",
        )
        self.assertEqual(
            self.mod.evaluate_gate0_outcomes(
                g0_rl_gt, seed=401, mc_replicates=200, bootstrap_replicates=200, **ALL_G0_VALID
            )["verdict"],
            "fail",
        )

        # 3) A-2 primary (B0 > A) not rejected -> secondary (B0 > B0x) NOT tested even when B0 >> B0x:
        a2_prim_fail = self.mod.build_synthetic_l2_outcomes(
            stage="a2", arm_pass_rates={"A": 0.65, "B0": 0.55, "B0x": 0.10, "Mem-Min": 0.50}
        )
        r_a2_pf = self.mod.evaluate_a2_l2_outcomes(
            a2_prim_fail, seed=102, mc_replicates=200, bootstrap_replicates=200, **ALL_A2_VALID
        )
        self.assertEqual(r_a2_pf["status"], "fail")
        self.assertFalse(r_a2_pf["primary_rejected"])
        self.assertFalse(r_a2_pf["secondary_tested"])
        self.assertFalse(r_a2_pf["secondary_rejected"])
        self.assertEqual(r_a2_pf["secondary_status"], "not_tested_stopped_earlier")
        self.assertIsNone(r_a2_pf["secondary_b0_vs_b0x"])
        self.assertFalse(r_a2_pf["effect_eligible"])

        # A-2 primary PASS + secondary FAIL (B0 > A passes, B0 <= B0x fails) -> effect_eligible=True, status="pass"!
        a2_sec_fail = self.mod.build_synthetic_l2_outcomes(
            stage="a2", arm_pass_rates={"A": 0.25, "B0": 0.65, "B0x": 0.70, "Mem-Min": 0.60}
        )
        r_a2_sf = self.mod.evaluate_a2_l2_outcomes(
            a2_sec_fail, seed=103, mc_replicates=200, bootstrap_replicates=200, **ALL_A2_VALID
        )
        self.assertEqual(r_a2_sf["status"], "pass")
        self.assertTrue(r_a2_sf["primary_rejected"])
        self.assertTrue(r_a2_sf["secondary_tested"])
        self.assertFalse(r_a2_sf["secondary_rejected"])
        self.assertEqual(r_a2_sf["secondary_status"], "not_rejected")
        self.assertTrue(r_a2_sf["effect_eligible"])

        # 4) L2 status priority (invalid > not_rejected > rejected):
        self.assertEqual(self.mod._worst_l2_status(("invalid", "rejected")), "invalid")
        self.assertEqual(self.mod._worst_l2_status(("rejected", "invalid")), "invalid")
        self.assertEqual(self.mod._worst_l2_status(("invalid", "not_rejected")), "invalid")
        self.assertEqual(self.mod._worst_l2_status(("not_rejected", "rejected")), "not_rejected")
        self.assertEqual(self.mod._worst_l2_status(("rejected", "not_rejected")), "not_rejected")
        self.assertEqual(self.mod._worst_l2_status(("rejected", "rejected")), "rejected")

        # 5) A-3 step 3 (B0+C > C) not rejected -> effect_eligible=False, stops steps 4..6!
        a3_stop3 = self.mod.build_synthetic_l2_outcomes(
            stage="a3", arm_pass_rates={"A": 0.15, "B0": 0.35, "B1": 0.20, "C": 0.80, "B0+C": 0.75}
        )
        r_s3 = self.mod.evaluate_a3_six_step_sequence(
            a3_stop3, seed=310, mc_replicates=200, bootstrap_replicates=200, **ALL_L2_VALID
        )
        self.assertTrue(r_s3["steps"][0]["rejected"])
        self.assertTrue(r_s3["steps"][1]["rejected"])
        self.assertTrue(r_s3["steps"][2]["tested"])
        self.assertFalse(r_s3["steps"][2]["rejected"])
        self.assertEqual(r_s3["stopped_at_step"], 3)
        self.assertFalse(r_s3["effect_eligible"])
        self.assertEqual(r_s3["status"], "fail")
        self.assertTrue(all(not st["tested"] for st in r_s3["steps"][3:]))

        # 6) A-3 H5 / H6 order: H5 is (C > A), H6 is (C > B1).
        #    Fail H5 (C <= A) -> stops at step 5, H6 NOT tested; pass H5 & fail H6 -> stops at step 6.
        a3_stop5 = self.mod.build_synthetic_l2_outcomes(
            stage="a3", arm_pass_rates={"A": 0.45, "B0": 0.45, "B1": 0.45, "C": 0.40, "B0+C": 0.90}
        )
        # Ensure B1 == A exactly by copying A's y values onto B1!
        y_a_map = {(r["cluster_id"], r["run_index"]): r["y"] for r in a3_stop5 if r["arm"] == "A"}
        for r in a3_stop5:
            if r["arm"] == "B1":
                r["y"] = y_a_map[(r["cluster_id"], r["run_index"])]
        r_s5 = self.mod.evaluate_a3_six_step_sequence(
            a3_stop5, seed=311, mc_replicates=200, bootstrap_replicates=200, **ALL_L2_VALID
        )
        # Also verifies exact B1 == A counts as premise MET!
        self.assertTrue(r_s5["b1_baseline_premise_met"])
        self.assertEqual(Fraction(r_s5["b1_vs_a_point_estimate"]["exact"]), Fraction(0, 1))
        self.assertIsNone(r_s5["premise_statement"])
        self.assertTrue(all(r_s5["steps"][i]["rejected"] for i in range(4)))
        self.assertEqual(r_s5["steps"][4]["hypothesis_id"], "H5")
        self.assertEqual((r_s5["steps"][4]["treatment_arm"], r_s5["steps"][4]["control_arm"]), ("C", "A"))
        self.assertTrue(r_s5["steps"][4]["tested"])
        self.assertFalse(r_s5["steps"][4]["rejected"])
        self.assertEqual(r_s5["stopped_at_step"], 5)
        self.assertEqual(r_s5["steps"][5]["hypothesis_id"], "H6")
        self.assertEqual((r_s5["steps"][5]["treatment_arm"], r_s5["steps"][5]["control_arm"]), ("C", "B1"))
        self.assertFalse(r_s5["steps"][5]["tested"])
        self.assertEqual(r_s5["steps"][5]["status"], "not_tested_stopped_earlier")
        self.assertTrue(r_s5["effect_eligible"])

        # Pass H1..H5, fail H6 (C > A passes, C <= B1 fails, B0+C > B1 passes):
        a3_stop6 = self.mod.build_synthetic_l2_outcomes(
            stage="a3", arm_pass_rates={"A": 0.15, "B0": 0.45, "B1": 0.55, "C": 0.50, "B0+C": 0.90}
        )
        r_s6 = self.mod.evaluate_a3_six_step_sequence(
            a3_stop6, seed=312, mc_replicates=200, bootstrap_replicates=200, **ALL_L2_VALID
        )
        self.assertTrue(all(r_s6["steps"][i]["rejected"] for i in range(5)))
        self.assertTrue(r_s6["steps"][5]["tested"])
        self.assertFalse(r_s6["steps"][5]["rejected"])
        self.assertEqual(r_s6["stopped_at_step"], 6)
        self.assertTrue(r_s6["effect_eligible"])

    def test_a3_five_arm_six_step_stopping_order_and_b1_premise_guard(self) -> None:
        # 1) Stop at step 1 (B0+C <= A) -> steps 2..6 MUST NOT be tested; effect_eligible=False!
        rows_stop1 = self.mod.build_synthetic_l2_outcomes(
            stage="a3",
            arm_pass_rates={"A": 0.70, "B0": 0.40, "B1": 0.50, "C": 0.45, "B0+C": 0.65},
        )
        s1 = self.mod.evaluate_a3_six_step_sequence(
            rows_stop1, seed=303, mc_replicates=400, bootstrap_replicates=400, **ALL_L2_VALID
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

        # 2) Pass step 1 (B0+C > A), fail step 2 (B0+C <= B0) -> stops at step 2; steps 3..6 not tested!
        rows_stop2 = self.mod.build_synthetic_l2_outcomes(
            stage="a3",
            arm_pass_rates={"A": 0.20, "B0": 0.70, "B1": 0.30, "C": 0.40, "B0+C": 0.65},
        )
        s2 = self.mod.evaluate_a3_six_step_sequence(
            rows_stop2, seed=304, mc_replicates=400, bootstrap_replicates=400, **ALL_L2_VALID
        )
        self.assertTrue(s2["steps"][0]["rejected"])
        self.assertTrue(s2["steps"][1]["tested"])
        self.assertFalse(s2["steps"][1]["rejected"])
        self.assertEqual(s2["stopped_at_step"], 2)
        self.assertFalse(s2["effect_eligible"])
        self.assertTrue(all(not st["tested"] for st in s2["steps"][2:]))

        # 3) Pass steps 1..3, fail step 4 (B0+C <= B1) -> stops at step 4; steps 1..3 rejected -> effect_eligible=True!
        rows_stop4 = self.mod.build_synthetic_l2_outcomes(
            stage="a3",
            arm_pass_rates={"A": 0.15, "B0": 0.45, "B1": 0.90, "C": 0.50, "B0+C": 0.80},
        )
        s4 = self.mod.evaluate_a3_six_step_sequence(
            rows_stop4, seed=305, mc_replicates=400, bootstrap_replicates=400, **ALL_L2_VALID
        )
        self.assertTrue(all(s4["steps"][i]["rejected"] for i in range(3)))
        self.assertEqual(s4["stopped_at_step"], 4)
        self.assertTrue(s4["effect_eligible"])
        self.assertTrue(all(not st["tested"] for st in s4["steps"][4:]))

        # 4) Static scaffold premise failure (B1 < A): step 4 is NOT tested (no p-value computed!),
        #    status="static_scaffold_below_baseline" with canonical premise statement, stops steps 5..6,
        #    and steps 1..3 effect_eligible remains True!
        rows_b1_low = self.mod.build_synthetic_l2_outcomes(
            stage="a3",
            arm_pass_rates={"A": 0.35, "B0": 0.60, "B1": 0.10, "C": 0.65, "B0+C": 0.95},
        )
        sb1 = self.mod.evaluate_a3_six_step_sequence(
            rows_b1_low, seed=306, mc_replicates=400, bootstrap_replicates=400, **ALL_L2_VALID
        )
        self.assertTrue(all(sb1["steps"][i]["rejected"] for i in range(3)))
        self.assertFalse(sb1["b1_baseline_premise_met"])
        self.assertEqual(sb1["premise_statement"], self.mod.STATIC_SCAFFOLD_BELOW_BASELINE_STATEMENT)
        self.assertFalse(sb1["steps"][3]["tested"])
        self.assertNotIn("p", sb1["steps"][3])
        self.assertFalse(sb1["steps"][3]["rejected"])
        self.assertEqual(sb1["steps"][3]["status"], "static_scaffold_below_baseline")
        self.assertEqual(sb1["steps"][3]["note"], self.mod.STATIC_SCAFFOLD_BELOW_BASELINE_STATEMENT)
        self.assertEqual(sb1["stopped_at_step"], 4)
        self.assertTrue(all(not st["tested"] and st["status"] == "not_tested_stopped_earlier" for st in sb1["steps"][4:]))
        self.assertTrue(sb1["effect_eligible"])

    def test_v337_m02_backfill_worst_case_dual_calc_for_gate0_and_l2(self) -> None:
        g0_rows = self.mod.build_synthetic_gate0_outcomes(
            treat_pass_rate=0.70, ctrl_pass_rate=0.30
        )
        treat_ids = [r["arm_run_id"] for r in g0_rows if r["arm"] == "mem_min" and r["y"] == 1][:26]
        orig_snapshot = [(r["arm_run_id"], r["y"], r["truncation_reason"]) for r in g0_rows]

        res_inv = self.mod.evaluate_gate0_backfill_worst_case(
            g0_rows,
            backfill_cap_hit_arm_run_ids=treat_ids,
            alpha=Fraction(1, 20),
            seed=401,
            mc_replicates=400,
            bootstrap_replicates=400,
            **ALL_G0_VALID,
        )
        self.assertEqual(
            [(r["arm_run_id"], r["y"], r["truncation_reason"]) for r in g0_rows],
            orig_snapshot,
        )
        self.assertEqual(res_inv["original_verdict"], "pass")
        self.assertEqual(res_inv["backfill_counterfactual_verdict"], "invalid")
        self.assertEqual(res_inv["final_verdict"], "invalid")
        self.assertEqual(len(res_inv["backfill_cap_hit_arm_run_ids"]), 26)

        # Omitted W3/W4/W5 in Gate 0 backfill -> final_verdict="invalid" even with 0 backfill hits!
        res_g0_omit = self.mod.evaluate_gate0_backfill_worst_case(
            g0_rows, backfill_cap_hit_arm_run_ids=(), alpha=Fraction(1, 20), seed=401, mc_replicates=100, bootstrap_replicates=100
        )
        self.assertEqual(res_g0_omit["final_verdict"], "invalid")

        # Case 2: 20 treatment backfill hits (8.33% <= 10% so W1 passes), zeroing wins flips p >= alpha -> FAIL beats PASS!
        g0_marginal = self.mod.build_synthetic_gate0_outcomes(
            treat_pass_rate=0.45, ctrl_pass_rate=0.35
        )
        treat_20 = [r["arm_run_id"] for r in g0_marginal if r["arm"] == "mem_min" and r["y"] == 1][:20]
        res_fail = self.mod.evaluate_gate0_backfill_worst_case(
            g0_marginal,
            backfill_cap_hit_arm_run_ids=treat_20,
            alpha=Fraction(1, 20),
            seed=402,
            mc_replicates=400,
            bootstrap_replicates=400,
            **ALL_G0_VALID,
        )
        self.assertEqual(res_fail["original_verdict"], "pass")
        self.assertEqual(res_fail["backfill_counterfactual_verdict"], "fail")
        self.assertEqual(res_fail["final_verdict"], "fail")

        # Case 3: Control-arm cost == 0 triggers R_c uncomputable -> INVALID!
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
            **ALL_G0_VALID,
        )
        self.assertEqual(res_zero["final_verdict"], "invalid")

        # Control-arm backfill hits do NOT zero y, yet DO count toward W1 (24/240 == 10% pass vs 25/240 > 10% invalid)!
        ctrl_24 = [r["arm_run_id"] for r in g0_rows if r["arm"] == "no_mem_matched" and r["y"] == 1][:24]
        ctrl_25 = [r["arm_run_id"] for r in g0_rows if r["arm"] == "no_mem_matched" and r["y"] == 1][:25]
        res_ctrl24 = self.mod.evaluate_gate0_backfill_worst_case(
            g0_rows, backfill_cap_hit_arm_run_ids=ctrl_24, seed=401, mc_replicates=200, bootstrap_replicates=200, **ALL_G0_VALID
        )
        self.assertEqual(res_ctrl24["final_verdict"], "pass")
        self.assertEqual(res_ctrl24["counterfactual_t"], res_ctrl24["original_t"])
        self.assertEqual(res_ctrl24["original_p"], res_ctrl24["counterfactual_p"])
        self.assertLess(res_fail["counterfactual_t"], res_fail["original_t"])
        res_ctrl25 = self.mod.evaluate_gate0_backfill_worst_case(
            g0_rows, backfill_cap_hit_arm_run_ids=ctrl_25, seed=401, mc_replicates=200, bootstrap_replicates=200, **ALL_G0_VALID
        )
        self.assertEqual(res_ctrl25["final_verdict"], "invalid")

        # Case 4: L2 per-hypothesis role-dependent zeroing + worst-case status precedence!
        a3_rows = self.mod.build_synthetic_l2_outcomes(
            stage="a3",
            arm_pass_rates={"A": 0.35, "B0": 0.50, "B1": 0.40, "C": 0.55, "B0+C": 0.75},
        )
        a3_snapshot = [(r["arm_run_id"], r["y"], r["truncation_reason"]) for r in a3_rows]
        b0_hits_18 = [r["arm_run_id"] for r in a3_rows if r["arm"] == "B0" and r["y"] == 1][:18]
        l2_h1 = self.mod.evaluate_l2_hypothesis_backfill_worst_case(
            a3_rows,
            stage="a3",
            treatment_arm="B0",
            control_arm="A",
            backfill_cap_hit_arm_run_ids=b0_hits_18,
            alpha=Fraction(1, 20),
            seed=404,
            mc_replicates=400,
            bootstrap_replicates=400,
            **ALL_L2_VALID,
        )
        self.assertEqual(
            [(r["arm_run_id"], r["y"], r["truncation_reason"]) for r in a3_rows],
            a3_snapshot,
        )
        l2_omit = self.mod.evaluate_l2_hypothesis_backfill_worst_case(
            a3_rows,
            stage="a3",
            treatment_arm="B0+C",
            control_arm="B0",
            backfill_cap_hit_arm_run_ids=(),
            alpha=Fraction(1, 20),
            seed=404,
            mc_replicates=100,
            bootstrap_replicates=100,
        )
        self.assertEqual(l2_omit["final_status"], "invalid")
        l2_h2 = self.mod.evaluate_l2_hypothesis_backfill_worst_case(
            a3_rows,
            stage="a3",
            treatment_arm="B0+C",
            control_arm="B0",
            backfill_cap_hit_arm_run_ids=b0_hits_18,
            alpha=Fraction(1, 20),
            seed=404,
            mc_replicates=400,
            bootstrap_replicates=400,
            **ALL_L2_VALID,
        )
        self.assertLess(l2_h1["counterfactual_t"], l2_h1["original_t"])
        self.assertEqual(l2_h1["original_status"], "rejected")
        self.assertEqual(l2_h1["counterfactual_status"], "not_rejected")
        self.assertEqual(l2_h1["final_status"], "not_rejected")
        self.assertEqual(l2_h2["counterfactual_t"], l2_h2["original_t"])
        self.assertEqual(l2_h2["final_status"], "rejected")

        # L2 backfill W1 > 10% (24/225 > 10%) -> counterfactual_status="invalid", final_status="invalid"!
        b0_hits_24 = [r["arm_run_id"] for r in a3_rows if r["arm"] == "B0" and r["y"] == 1][:24]
        l2_inv = self.mod.evaluate_l2_hypothesis_backfill_worst_case(
            a3_rows,
            stage="a3",
            treatment_arm="B0+C",
            control_arm="B0",
            backfill_cap_hit_arm_run_ids=b0_hits_24,
            alpha=Fraction(1, 20),
            seed=404,
            mc_replicates=200,
            bootstrap_replicates=200,
            **ALL_L2_VALID,
        )
        self.assertEqual(l2_inv["original_status"], "rejected")
        self.assertEqual(l2_inv["counterfactual_status"], "invalid")
        self.assertEqual(l2_inv["final_status"], "invalid")
        self.assertEqual(l2_inv["original_validity"]["b0x_donor_map_status"], "not_applicable")
        self.assertIsNone(l2_inv["original_validity"]["b0x_donor_map_ok"])
        self.assertEqual(l2_inv["counterfactual_validity"]["b0x_donor_map_status"], "not_applicable")
        self.assertIsNone(l2_inv["counterfactual_validity"]["b0x_donor_map_ok"])

    def test_strict_p_lt_alpha_boundaries_for_a2_secondary_and_l2_backfill(self) -> None:
        # 1) A-2 secondary (B0 vs B0x) exact p == alpha MUST NOT reject, while p < alpha rejects.
        a2_sec_boundary = self.mod.build_synthetic_l2_outcomes(
            stage="a2", arm_pass_rates={"A": 0.15, "B0": 0.70, "B0x": 0.60, "Mem-Min": 0.55}
        )
        recomp_prim = self.mod.sf.recompute_from_outcomes(
            a2_sec_boundary,
            treatment_arm="B0",
            control_arm="A",
            seed=104,
            mc_replicates=400,
            bootstrap_replicates=200,
        )
        recomp_sec = self.mod.sf.recompute_from_outcomes(
            a2_sec_boundary,
            treatment_arm="B0",
            control_arm="B0x",
            seed=104,
            mc_replicates=400,
            bootstrap_replicates=200,
        )
        p_prim = Fraction(recomp_prim["signflip"]["p"]["exact"])
        p_sec = Fraction(recomp_sec["signflip"]["p"]["exact"])
        self.assertLess(p_prim, p_sec)

        r_sec_eq = self.mod.evaluate_a2_l2_outcomes(
            a2_sec_boundary,
            alpha=p_sec,
            seed=104,
            mc_replicates=400,
            bootstrap_replicates=200,
            **ALL_A2_VALID,
        )
        self.assertEqual(r_sec_eq["status"], "pass")
        self.assertTrue(r_sec_eq["primary_rejected"])
        self.assertTrue(r_sec_eq["secondary_tested"])
        self.assertFalse(r_sec_eq["secondary_rejected"])
        self.assertEqual(r_sec_eq["secondary_status"], "not_rejected")

        r_sec_lt = self.mod.evaluate_a2_l2_outcomes(
            a2_sec_boundary,
            alpha=p_sec + Fraction(1, 100_000),
            seed=104,
            mc_replicates=400,
            bootstrap_replicates=200,
            **ALL_A2_VALID,
        )
        self.assertTrue(r_sec_lt["primary_rejected"])
        self.assertTrue(r_sec_lt["secondary_tested"])
        self.assertTrue(r_sec_lt["secondary_rejected"])
        self.assertEqual(r_sec_lt["secondary_status"], "rejected")

        # 2) L2 backfill worst-case: exact p == alpha on original AND on counterfactual separately.
        a3_rows = self.mod.build_synthetic_l2_outcomes(
            stage="a3",
            arm_pass_rates={"A": 0.35, "B0": 0.50, "B1": 0.40, "C": 0.55, "B0+C": 0.75},
        )
        hits_10 = [r["arm_run_id"] for r in a3_rows if r["arm"] == "B0" and r["y"] == 1][:10]
        recomp_orig = self.mod.sf.recompute_from_outcomes(
            a3_rows,
            treatment_arm="B0",
            control_arm="A",
            seed=405,
            mc_replicates=400,
            bootstrap_replicates=200,
        )
        cf_rows = []
        hit_set = frozenset(hits_10)
        for r in a3_rows:
            cloned = dict(r)
            if cloned["arm"] == "B0" and cloned["arm_run_id"] in hit_set:
                cloned["y"] = 0
            cf_rows.append(cloned)
        recomp_cf = self.mod.sf.recompute_from_outcomes(
            cf_rows,
            treatment_arm="B0",
            control_arm="A",
            seed=405,
            mc_replicates=400,
            bootstrap_replicates=200,
        )
        p_orig = Fraction(recomp_orig["signflip"]["p"]["exact"])
        p_cf = Fraction(recomp_cf["signflip"]["p"]["exact"])
        self.assertLess(p_orig, p_cf)

        # 2a) Original p == alpha (empty hits -> both orig and cf equal p_orig, MUST NOT reject):
        orig_eq = self.mod.evaluate_l2_hypothesis_backfill_worst_case(
            a3_rows,
            stage="a3",
            treatment_arm="B0",
            control_arm="A",
            backfill_cap_hit_arm_run_ids=(),
            alpha=p_orig,
            seed=405,
            mc_replicates=400,
            bootstrap_replicates=200,
            **ALL_L2_VALID,
        )
        self.assertEqual(orig_eq["original_status"], "not_rejected")
        self.assertEqual(orig_eq["counterfactual_status"], "not_rejected")
        self.assertEqual(orig_eq["final_status"], "not_rejected")

        orig_lt = self.mod.evaluate_l2_hypothesis_backfill_worst_case(
            a3_rows,
            stage="a3",
            treatment_arm="B0",
            control_arm="A",
            backfill_cap_hit_arm_run_ids=(),
            alpha=p_orig + Fraction(1, 100_000),
            seed=405,
            mc_replicates=400,
            bootstrap_replicates=200,
            **ALL_L2_VALID,
        )
        self.assertEqual(orig_lt["original_status"], "rejected")
        self.assertEqual(orig_lt["counterfactual_status"], "rejected")
        self.assertEqual(orig_lt["final_status"], "rejected")

        # 2b) Counterfactual p == alpha while original p < alpha -> orig rejected, cf NOT rejected!
        cf_eq = self.mod.evaluate_l2_hypothesis_backfill_worst_case(
            a3_rows,
            stage="a3",
            treatment_arm="B0",
            control_arm="A",
            backfill_cap_hit_arm_run_ids=hits_10,
            alpha=p_cf,
            seed=405,
            mc_replicates=400,
            bootstrap_replicates=200,
            **ALL_L2_VALID,
        )
        self.assertEqual(cf_eq["original_status"], "rejected")
        self.assertEqual(cf_eq["counterfactual_status"], "not_rejected")
        self.assertEqual(cf_eq["final_status"], "not_rejected")

        cf_lt = self.mod.evaluate_l2_hypothesis_backfill_worst_case(
            a3_rows,
            stage="a3",
            treatment_arm="B0",
            control_arm="A",
            backfill_cap_hit_arm_run_ids=hits_10,
            alpha=p_cf + Fraction(1, 100_000),
            seed=405,
            mc_replicates=400,
            bootstrap_replicates=200,
            **ALL_L2_VALID,
        )
        self.assertEqual(cf_lt["original_status"], "rejected")
        self.assertEqual(cf_lt["counterfactual_status"], "rejected")
        self.assertEqual(cf_lt["final_status"], "rejected")

        # 3) A-2 backfill worst-case also fails closed when b0x_donor_map_ok is omitted / False / non-bool,
        #    and succeeds when b0x_donor_map_ok=True.
        a2_bf_omit = self.mod.evaluate_l2_hypothesis_backfill_worst_case(
            a2_sec_boundary,
            stage="a2",
            treatment_arm="B0",
            control_arm="A",
            backfill_cap_hit_arm_run_ids=(),
            alpha=Fraction(1, 20),
            seed=104,
            mc_replicates=200,
            bootstrap_replicates=200,
            **ALL_L2_VALID,
        )
        self.assertEqual(a2_bf_omit["original_status"], "invalid")
        self.assertEqual(a2_bf_omit["counterfactual_status"], "invalid")
        self.assertEqual(a2_bf_omit["final_status"], "invalid")
        self.assertIn("B0x_donor_map", a2_bf_omit["original_validity"]["failed_conditions"])
        self.assertEqual(a2_bf_omit["original_validity"]["b0x_donor_map_status"], "fail")

        a2_bf_ok = self.mod.evaluate_l2_hypothesis_backfill_worst_case(
            a2_sec_boundary,
            stage="a2",
            treatment_arm="B0",
            control_arm="A",
            backfill_cap_hit_arm_run_ids=(),
            alpha=Fraction(1, 20),
            seed=104,
            mc_replicates=200,
            bootstrap_replicates=200,
            **ALL_A2_VALID,
        )
        self.assertEqual(a2_bf_ok["final_status"], "rejected")
        self.assertEqual(a2_bf_ok["original_validity"]["b0x_donor_map_status"], "pass")

    def test_l2_backfill_and_evaluators_explicit_stage_and_arm_set_enforcement(self) -> None:
        a2_rows = self.mod.build_synthetic_l2_outcomes(
            stage="a2",
            arm_pass_rates={"A": 0.25, "B0": 0.75, "B0x": 0.30, "Mem-Min": 0.65},
        )
        a3_rows = self.mod.build_synthetic_l2_outcomes(
            stage="a3",
            arm_pass_rates={"A": 0.25, "B0": 0.50, "B1": 0.35, "C": 0.55, "B0+C": 0.85},
        )

        # 1) stage="a2" with B0x rows filtered out x b0x_donor_map_ok in (None, False, True):
        #    ALL THREE must be invalid; None and False must also explicitly fail B0x_donor_map
        #    (never silently downgrade to "not_applicable" when B0x rows are absent).
        a2_no_b0x = [r for r in a2_rows if r["arm"] != "B0x"]
        for donor_val in (None, False, True):
            with self.subTest(case="a2_missing_b0x", b0x_donor_map_ok=donor_val):
                res = self.mod.evaluate_l2_hypothesis_backfill_worst_case(
                    a2_no_b0x,
                    stage="a2",
                    treatment_arm="B0",
                    control_arm="A",
                    backfill_cap_hit_arm_run_ids=(),
                    alpha=Fraction(1, 20),
                    seed=406,
                    mc_replicates=200,
                    bootstrap_replicates=200,
                    b0x_donor_map_ok=donor_val,
                    **ALL_L2_VALID,
                )
                self.assertEqual(res["stage"], "a2")
                self.assertEqual(res["original_status"], "invalid")
                self.assertEqual(res["counterfactual_status"], "invalid")
                self.assertEqual(res["final_status"], "invalid")
                for v_key in ("original_validity", "counterfactual_validity"):
                    val = res[v_key]
                    self.assertFalse(val["valid"])
                    self.assertFalse(val["w1_ok"])
                    self.assertIn("B0x", val["missing_arms"])
                    self.assertIn("missing_arms", val["failed_conditions"])
                    if donor_val is True:
                        self.assertIs(val["b0x_donor_map_ok"], True)
                        self.assertEqual(val["b0x_donor_map_status"], "pass")
                        self.assertNotIn("B0x_donor_map", val["failed_conditions"])
                    else:
                        self.assertIs(val["b0x_donor_map_ok"], False)
                        self.assertEqual(val["b0x_donor_map_status"], "fail")
                        self.assertIn("B0x_donor_map", val["failed_conditions"])

        # Comparing directly against the missing arm (B0 vs B0x) also returns invalid without crashing.
        res_vs_missing = self.mod.evaluate_l2_hypothesis_backfill_worst_case(
            a2_no_b0x,
            stage="a2",
            treatment_arm="B0",
            control_arm="B0x",
            backfill_cap_hit_arm_run_ids=(),
            alpha=Fraction(1, 20),
            seed=406,
            mc_replicates=100,
            bootstrap_replicates=100,
            **ALL_A2_VALID,
        )
        self.assertEqual(res_vs_missing["final_status"], "invalid")
        self.assertIsNone(res_vs_missing["original_t"])
        self.assertIsNone(res_vs_missing["counterfactual_t"])

        # 2) stage="a2" missing another required arm (Mem-Min filtered out) -> invalid even with B0x ok.
        a2_no_mem_min = [r for r in a2_rows if r["arm"] != "Mem-Min"]
        res_no_mem = self.mod.evaluate_l2_hypothesis_backfill_worst_case(
            a2_no_mem_min,
            stage="a2",
            treatment_arm="B0",
            control_arm="A",
            backfill_cap_hit_arm_run_ids=(),
            alpha=Fraction(1, 20),
            seed=406,
            mc_replicates=200,
            bootstrap_replicates=200,
            **ALL_A2_VALID,
        )
        self.assertEqual(res_no_mem["original_status"], "invalid")
        self.assertEqual(res_no_mem["counterfactual_status"], "invalid")
        self.assertEqual(res_no_mem["final_status"], "invalid")
        self.assertIn("Mem-Min", res_no_mem["original_validity"]["missing_arms"])
        self.assertIn("missing_arms", res_no_mem["original_validity"]["failed_conditions"])

        # evaluate_a2_l2_outcomes also returns invalid cleanly when Mem-Min or B0x is missing.
        eval_a2_no_mem = self.mod.evaluate_a2_l2_outcomes(
            a2_no_mem_min, seed=101, mc_replicates=100, bootstrap_replicates=100, **ALL_A2_VALID
        )
        self.assertEqual(eval_a2_no_mem["status"], "invalid")
        self.assertFalse(eval_a2_no_mem["effect_eligible"])
        self.assertIsNone(eval_a2_no_mem["descriptive_b0_vs_mem_min"])

        # 3) stage="a3" containing any B0x row MUST raise SyntheticStatisticsError (both backfill and 6-step).
        b0x_row = dict(next(r for r in a2_rows if r["arm"] == "B0x"))
        b0x_row["cluster_id"] = "syn-a3-l2-c001"
        a3_with_b0x = list(a3_rows) + [b0x_row]
        with self.assertRaises(self.mod.SyntheticStatisticsError):
            self.mod.evaluate_l2_hypothesis_backfill_worst_case(
                a3_with_b0x,
                stage="a3",
                treatment_arm="B0+C",
                control_arm="A",
                backfill_cap_hit_arm_run_ids=(),
                alpha=Fraction(1, 20),
                seed=406,
                mc_replicates=100,
                bootstrap_replicates=100,
                **ALL_L2_VALID,
            )
        with self.assertRaises(self.mod.SyntheticStatisticsError):
            self.mod.evaluate_a3_six_step_sequence(
                a3_with_b0x, seed=202, mc_replicates=100, bootstrap_replicates=100, **ALL_L2_VALID
            )

        # stage="a2" containing an A-3 arm (B1) also raises SyntheticStatisticsError.
        b1_row = dict(next(r for r in a3_rows if r["arm"] == "B1"))
        b1_row["cluster_id"] = "syn-a2-l2-c001"
        with self.assertRaises(self.mod.SyntheticStatisticsError):
            self.mod.evaluate_l2_hypothesis_backfill_worst_case(
                list(a2_rows) + [b1_row],
                stage="a2",
                treatment_arm="B0",
                control_arm="A",
                backfill_cap_hit_arm_run_ids=(),
                alpha=Fraction(1, 20),
                seed=406,
                mc_replicates=100,
                bootstrap_replicates=100,
                **ALL_A2_VALID,
            )
        with self.assertRaises(self.mod.SyntheticStatisticsError):
            self.mod.evaluate_a2_l2_outcomes(
                list(a2_rows) + [b1_row], seed=101, mc_replicates=100, bootstrap_replicates=100, **ALL_A2_VALID
            )

        # stage="a3" missing a required arm (B1 filtered out) -> invalid with not_applicable B0x status.
        a3_no_b1 = [r for r in a3_rows if r["arm"] != "B1"]
        res_a3_no_b1 = self.mod.evaluate_l2_hypothesis_backfill_worst_case(
            a3_no_b1,
            stage="a3",
            treatment_arm="B0+C",
            control_arm="A",
            backfill_cap_hit_arm_run_ids=(),
            alpha=Fraction(1, 20),
            seed=406,
            mc_replicates=100,
            bootstrap_replicates=100,
            **ALL_L2_VALID,
        )
        self.assertEqual(res_a3_no_b1["final_status"], "invalid")
        self.assertIn("B1", res_a3_no_b1["original_validity"]["missing_arms"])
        self.assertEqual(res_a3_no_b1["original_validity"]["b0x_donor_map_status"], "not_applicable")

        # 4) Missing stage parameter -> TypeError; invalid stage -> SyntheticStatisticsError;
        #    cross-stage treatment/control arm -> SyntheticStatisticsError.
        with self.assertRaises(TypeError):
            self.mod.evaluate_l2_hypothesis_backfill_worst_case(
                a2_rows,
                treatment_arm="B0",
                control_arm="A",
                backfill_cap_hit_arm_run_ids=(),
                **ALL_A2_VALID,
            )
        for bad_stage in ("a1", "", "A2", "gate0", None, 2):
            for tag, rows_for_bad in (("a2_rows", a2_rows), ("a3_rows", a3_rows)):
                with self.subTest(bad_stage=bad_stage, rows=tag):
                    with self.assertRaisesRegex(
                        self.mod.SyntheticStatisticsError,
                        "unsupported L2 stage",
                    ):
                        self.mod.evaluate_l2_hypothesis_backfill_worst_case(
                            rows_for_bad,
                            stage=bad_stage,  # type: ignore[arg-type]
                            treatment_arm="B0",
                            control_arm="A",
                            backfill_cap_hit_arm_run_ids=(),
                            **ALL_A2_VALID,
                        )
        with self.assertRaises(self.mod.SyntheticStatisticsError):
            self.mod.evaluate_l2_hypothesis_backfill_worst_case(
                a3_rows,
                stage="a3",
                treatment_arm="B0",
                control_arm="B0x",
                backfill_cap_hit_arm_run_ids=(),
                **ALL_L2_VALID,
            )
        with self.assertRaises(self.mod.SyntheticStatisticsError):
            self.mod.evaluate_l2_hypothesis_backfill_worst_case(
                a2_rows,
                stage="a2",
                treatment_arm="B0+C",
                control_arm="A",
                backfill_cap_hit_arm_run_ids=(),
                **ALL_A2_VALID,
            )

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
