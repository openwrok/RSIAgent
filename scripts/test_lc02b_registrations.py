#!/usr/bin/env python3
"""Offline full-size synthetic registration validation tests (plan2:LC-02b, plan2:G0-01, plan2:A2-05)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest
from unittest import mock
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
REGS_PATH = REPO_ROOT / "eval" / "lc02b" / "registrations.py"


def _load_regs() -> Any:
    mod_name = "rsia_lc02b_registrations"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, REGS_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    prev, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = prev
    return mod


class Lc02bSyntheticRegistrationsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_regs()

    def test_gate0_template_passes_and_all_r1_to_r20_single_class_hits(self) -> None:
        rep = self.mod.verify_gate0_r1_to_r20()
        self.assertTrue(rep["ok"])
        self.assertTrue(rep["template_valid"])
        expected_classes = [f"R-{i}" for i in range(1, 21)]
        self.assertEqual(rep["classes_verified"], expected_classes)

    def test_funnel_all_four_templates_pass_and_all_fr1_to_fr14_hit(self) -> None:
        rep = self.mod.verify_funnel_fr1_to_fr14()
        self.assertTrue(rep["ok"])
        self.assertEqual(
            rep["valid_templates"],
            ["A-2:L1", "A-2:L2", "A-3:L1", "A-3:L2"],
        )
        expected_classes = [f"FR-{i}" for i in range(1, 15)]
        self.assertEqual(rep["classes_verified"], expected_classes)

    def test_fr13_rejects_k0_and_4arm_5arm_l2_over_budget(self) -> None:
        rep = self.mod.verify_fr13_budget_boundaries()
        self.assertTrue(rep["ok"])
        self.assertTrue(rep["l1_k1_passed"])
        self.assertEqual(rep["l1_k0_rejected_classes"], ["FR-13"])
        self.assertTrue(rep["a2_l2_4arm_exact_passed"])
        self.assertEqual(rep["a2_l2_4arm_short_rejected_classes"], ["FR-13"])
        self.assertTrue(rep["a3_l2_5arm_exact_passed"])
        self.assertEqual(rep["a3_l2_5arm_short_rejected_classes"], ["FR-13"])

    def test_bc3_recomputes_c_cap_from_registration_price_snapshot_while_inheriting_token_caps(
        self,
    ) -> None:
        rep = self.mod.verify_bc3_price_snapshot_c_cap_recomputation()
        self.assertTrue(rep["ok"])
        self.assertNotEqual(rep["gate0_caps_c_cap_micros"], rep["recomputed_l1_c_cap_micros"])
        self.assertTrue(rep["recomputed_l1_passed"])
        self.assertEqual(rep["stale_gate0_c_cap_rejected_classes"], ["FR-5"])
        self.assertTrue(rep["recomputed_l2_passed"])
        self.assertEqual(rep["stale_gate0_l2_c_cap_rejected_classes"], ["FR-5"])

    def test_run_lc02b_registrations_suite_end_to_end_and_fails_closed_on_defect(self) -> None:
        rep = self.mod.run_lc02b_registrations_suite()
        self.assertTrue(rep["ok"])
        self.assertEqual(len(rep["gate0"]["classes_verified"]), 20)
        self.assertEqual(len(rep["funnel"]["classes_verified"]), 14)
        self.assertTrue(rep["fr13"]["ok"])
        self.assertTrue(rep["bc3"]["ok"])

        with mock.patch.object(
            self.mod.gate0,
            "validate_registration_bytes",
            return_value={"valid": True, "errors": []},
        ):
            with self.assertRaises(self.mod.SyntheticRegistrationsError):
                self.mod.verify_gate0_r1_to_r20()


if __name__ == "__main__":
    unittest.main()
