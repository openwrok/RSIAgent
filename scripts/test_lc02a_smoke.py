#!/usr/bin/env python3
"""Tests for eval/runner/lc02a_smoke.py (plan2:P0-5, plan2:D-79, plan2:D-80, plan2:D-96, plan2:D-105, plan2:D-121, plan2:AM-30, plan2:LC-02a)."""

from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

REPO_ROOT = Path(__file__).resolve().parent.parent
SMOKE_PATH = REPO_ROOT / "eval" / "runner" / "lc02a_smoke.py"


def _load_smoke():
    existing = sys.modules.get("rsia_lc02a_smoke")
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location("rsia_lc02a_smoke", SMOKE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    prev, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules["rsia_lc02a_smoke"] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = prev
    return mod


class Lc02aLoopbackSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.smoke = _load_smoke()

    def test_item1_gate0_registration_loopback_valid_and_refuses_non_loopback_ip(self) -> None:
        """LC-02a(1): placeholder-free loopback Gate 0 registration passes validator with zero tags pushed."""
        with tempfile.TemporaryDirectory() as tmp:
            res = self.smoke.verify_item1_gate0_registration(Path(tmp))
        self.assertTrue(res["passed"])
        self.assertTrue(res["validator_valid"])
        self.assertEqual(res["rejected_classes"], [])
        self.assertEqual(res["tags_pushed"], 0)
        self.assertEqual(len(res["registration_sha256"]), 64)
        self.assertEqual(res["authorization_reg_sha256"], res["registration_sha256"])
        self.assertEqual(res["non_loopback_ip_rejected_classes"], ["R-15"])

    def test_item2_item5_item6_cluster_two_arms_f7_host_configs_and_recompute_after_delete(
        self,
    ) -> None:
        """LC-02a(2),(5),(6): 1 cluster x 3 subtasks x 2 arms, F7 delivery, 8 host-config removals, delete eval_root & exact recompute."""
        with tempfile.TemporaryDirectory() as tmp:
            res = self.smoke.verify_item2_5_6_cluster_f7_host_configs_and_recompute(Path(tmp))
        self.assertTrue(res["passed"])
        self.assertEqual(res["arms_executed"], ["no_mem_matched", "mem_min"])
        self.assertEqual(res["distinct_sessions_by_arm"], {"no_mem_matched": 3, "mem_min": 3})
        self.assertTrue(res["exposure_recorded_before_launch"])
        self.assertEqual(res["f7_mem_min_subtask2_delivered"], 1)
        self.assertEqual(res["f7_mem_min_subtask3_delivered"], 1)
        self.assertEqual(res["f7_no_mem_matched_total_delivered"], 0)
        self.assertEqual(len(res["moved_paths_expected"]), 8)
        self.assertEqual(res["moved_paths_no_mem"], res["moved_paths_expected"])
        self.assertEqual(res["moved_paths_mem_min"], res["moved_paths_expected"])
        self.assertTrue(res["eval_root_deleted"])
        self.assertEqual(res["metrics_before_delete"], res["metrics_after_delete"])
        self.assertEqual(res["metrics_after_delete"]["signflip"]["T"]["exact"], "1/1")

    def test_item3_three_layer_hard_stop_exact_c_cap_and_reserve_exclusion(self) -> None:
        """LC-02a(3): exact == C_cap stops next dispatch; reserves excluded from Layer 3; Layers 1 & 2 enforce reserves."""
        with tempfile.TemporaryDirectory() as tmp:
            res = self.smoke.verify_item3_three_layer_hard_stop(Path(tmp))
        self.assertTrue(res["passed"])
        self.assertEqual(res["c_cap_settled_after_req1"], res["c_cap_usd_micros"])
        self.assertEqual(res["c_cap_req2_status"], 429)
        self.assertEqual(res["c_cap_req2_reason"], "truncated_cost_cap")
        self.assertEqual(res["c_cap_upstream_calls"], 1)
        self.assertEqual(res["reserve_excl_req2_status"], 200)
        self.assertEqual(res["reserve_excl_upstream_calls"], 2)
        self.assertEqual(res["layer2_refused_status"], 429)
        self.assertEqual(res["layer1_refused_status"], 429)

    def test_item4_v335_rules_usage_incomplete_cred_scan_wall_clock_token_cap_canary_budget_stop(
        self,
    ) -> None:
        """LC-02a(4): all 6 v3.3.5 rules verified end-to-end on loopback without paid calls."""
        with tempfile.TemporaryDirectory() as tmp:
            res = self.smoke.verify_item4_v335_rules(Path(tmp))
        self.assertTrue(res["passed"])

        # 4a: usage_incomplete settled at u into total/part but excluded from C_cap Layer 3.
        ui = res["usage_incomplete"]
        self.assertEqual(ui["usage_incomplete_requests"], 1)
        self.assertEqual(ui["settled_total"], ui["reserve_u"])
        self.assertEqual(ui["settled_part"], ui["reserve_u"])
        self.assertEqual(ui["layer3_usage_settled_arm"], 0)
        self.assertEqual(ui["next_req_status_after_incomplete"], 200)

        # 4b: credential scan exit 0, zero real credential leaks, bait detected in snapshot & env.
        cs = res["credential_scan"]
        self.assertEqual(cs["exit_code"], 0)
        self.assertEqual(cs["status"], "pass")
        self.assertEqual(cs["real_credential_count"], 0)
        self.assertTrue(cs["control_detected"])
        self.assertTrue(cs["upstream_received_real_credential"])
        self.assertEqual(cs["real_credential_occurrences_in_sandbox"], 0)

        # 4c: 2s wall-clock timeout -> truncated_wall_clock, y=0, subtask 2 skipped.
        wc = res["wall_clock"]
        self.assertEqual(wc["wall_clock_limit_ms"], 2_000)
        self.assertEqual(wc["truncation_reason"], "truncated_wall_clock")
        self.assertEqual(wc["y"], 0)
        self.assertEqual(wc["subtasks_executed"], 1)

        # 4d: token_cap_exceeded marks flag without truncating.
        tc = res["token_cap_exceeded"]
        self.assertTrue(tc["token_cap_exceeded"])
        self.assertEqual(tc["truncation_reason"], "none")
        self.assertEqual(tc["subtasks_executed"], 3)
        self.assertEqual(tc["y"], 1)

        # 4e: canary_oversize rejects before any upstream request.
        co = res["canary_oversize"]
        self.assertEqual(co["status"], "canary_oversize")
        self.assertFalse(co["completed"])
        self.assertEqual(co["upstream_calls"], 0)

        # 4f: authorization hard stop produces invalid_budget_stopped.
        bs = res["invalid_budget_stopped"]
        self.assertEqual(bs["runner_result"], "invalid_budget_stopped")
        self.assertEqual(bs["outcome_invalid_reason"], "budget_stopped")
        self.assertIsNone(bs["outcome_y"])
        self.assertEqual(bs["verdict"], "invalid_budget_stopped")

    def test_end_to_end_cli_runs_all_six_items_and_outputs_valid_json(self) -> None:
        """CLI main() runs all 6 LC-02a items cleanly, exits 0, and writes valid JSON summary."""
        with tempfile.TemporaryDirectory() as tmp:
            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc = self.smoke.main(["--work-root", tmp])
        self.assertEqual(rc, 0)
        summary = json.loads(out_buf.getvalue())
        self.assertEqual(summary["schema"], "rsia.lc02a_smoke_report.v1")
        self.assertTrue(summary["passed"])
        self.assertEqual(summary["paid_calls"], 0)
        self.assertEqual(summary["tags_pushed"], 0)
        for key in ("item1_registration", "item2_5_6_cluster", "item3_hard_stop", "item4_rules"):
            self.assertTrue(summary[key]["passed"], f"{key} failed")


if __name__ == "__main__":
    unittest.main()
