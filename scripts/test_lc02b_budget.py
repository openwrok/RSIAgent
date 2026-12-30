"""Offline synthetic budget authorization verification tests (plan2:LC-02b, plan2:G0-07, plan2:D-79)."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from eval.lc02b import budget as lc02b_budget


class SyntheticBudgetVerificationTests(unittest.TestCase):
    def test_thirteen_monetary_lines_and_b11_refusal(self) -> None:
        report = lc02b_budget.verify_thirteen_monetary_lines()
        self.assertEqual(report["status"], "ok")
        self.assertEqual(
            report["valid_lines"],
            [
                "B-01",
                "B-02",
                "B-03",
                "B-04",
                "B-05",
                "B-06",
                "B-07",
                "B-08",
                "B-09",
                "B-10",
                "B-12",
                "B-13",
                "B-14",
            ],
        )
        self.assertEqual(
            report["parted_lines"],
            ["B-01", "B-02", "B-07", "B-09", "B-12", "B-14"],
        )
        self.assertEqual(
            report["non_parted_lines"],
            ["B-03", "B-04", "B-05", "B-06", "B-08", "B-10", "B-13"],
        )
        self.assertEqual(report["non_parted_rejected_lines"], report["non_parted_lines"])
        self.assertEqual(report["b11_refusal_code"], "non_monetary_budget_line")

    def test_d79_item6_seven_counterexamples(self) -> None:
        report = lc02b_budget.verify_d79_item6_seven_counterexamples()
        self.assertEqual(report["status"], "ok")
        cases = report["cases"]
        self.assertEqual(
            sorted(cases.keys()),
            [
                "concurrent_effective_same_seq",
                "cumulative_cap_exceeded",
                "main_below_480_c_cap",
                "missing_price_snapshot",
                "non_contiguous_authorization_seq",
                "part_below_formula_by_1_micro",
                "part_not_formula",
            ],
        )
        self.assertEqual(cases["part_not_formula"]["matched_code"], "part_formula_mismatch")
        self.assertEqual(cases["part_below_formula_by_1_micro"]["matched_code"], "part_formula_mismatch")
        self.assertEqual(cases["main_below_480_c_cap"]["matched_code"], "c_cap_exceeds_main")
        self.assertEqual(cases["cumulative_cap_exceeded"]["matched_code"], "cumulative_cap")
        self.assertEqual(cases["non_contiguous_authorization_seq"]["matched_code"], "seq_contiguous")
        self.assertEqual(cases["concurrent_effective_same_seq"]["matched_code"], "duplicate_budget_line")
        self.assertEqual(cases["missing_price_snapshot"]["matched_code"], "price_snapshot_missing")

    def test_f2b_g007_assertions_balanced_flagship_and_attempt2(self) -> None:
        report = lc02b_budget.verify_f2b_g007_assertions()
        self.assertEqual(report["status"], "ok")
        for key in ("attempt_1_B01", "attempt_2_B12"):
            sub = report["attempts"][key]
            self.assertTrue(sub["balanced_pass"]["all_passed"], sub)
            self.assertFalse(sub["flagship_720_intercept"]["all_passed"], sub)
            self.assertFalse(sub["flagship_720_intercept"]["assertions"]["ii_480_c_cap_le_main"], sub)
            self.assertFalse(sub["flagship_720_intercept"]["assertions"]["iv_subsequent_feasible"], sub)
            self.assertEqual(sub["flagship_724_without_manifest_code"], "limit_exceeds_line_cap")
            self.assertFalse(sub["flagship_724_subsequent_1080_intercept"]["all_passed"], sub)
            self.assertTrue(sub["flagship_724_subsequent_1080_intercept"]["assertions"]["i_parts_match_formula"], sub)
            self.assertTrue(sub["flagship_724_subsequent_1080_intercept"]["assertions"]["ii_480_c_cap_le_main"], sub)
            self.assertTrue(sub["flagship_724_subsequent_1080_intercept"]["assertions"]["iii_sum_and_cumulative_cap"], sub)
            self.assertFalse(sub["flagship_724_subsequent_1080_intercept"]["assertions"]["iv_subsequent_feasible"], sub)
            self.assertEqual(
                sub["flagship_724_subsequent_1080_intercept"]["b07_required_usd_micros"],
                1_093_440_000,
            )
            self.assertEqual(
                sub["flagship_724_subsequent_1080_intercept"]["b09_required_usd_micros"],
                1_363_440_000,
            )
            self.assertTrue(sub["flagship_full_raised_pass"]["all_passed"], sub)

        # Flagship B-07 raised alone while B-09 remains at $1,080 must still fail F2(b)(iv).
        b09_only_fail = lc02b_budget.evaluate_f2b_assertions(
            budget_line="B-12",
            attempt_index=2,
            p_in_micros_per_mtok=4_000_000,
            p_out_micros_per_mtok=20_000_000,
            c_cap_usd_micros=1_200_000,
            limit_usd_micros=724_440_000,
            flagship_lines=("B-12", "B-07"),
        )
        self.assertFalse(b09_only_fail["all_passed"])
        self.assertTrue(b09_only_fail["assertions"]["ii_480_c_cap_le_main"])
        self.assertFalse(b09_only_fail["assertions"]["iv_subsequent_feasible"])

        with self.assertRaisesRegex(ValueError, "attempt_index"):
            lc02b_budget.evaluate_f2b_assertions(
                budget_line="B-01",
                attempt_index=2,
                p_in_micros_per_mtok=2_000_000,
                p_out_micros_per_mtok=10_000_000,
                c_cap_usd_micros=600_000,
                limit_usd_micros=720_000_000,
                flagship_lines=(),
            )
        with self.assertRaisesRegex(ValueError, "attempt_index"):
            lc02b_budget.evaluate_f2b_assertions(
                budget_line="B-12",
                attempt_index=1,
                p_in_micros_per_mtok=2_000_000,
                p_out_micros_per_mtok=10_000_000,
                c_cap_usd_micros=600_000,
                limit_usd_micros=720_000_000,
                flagship_lines=(),
            )

    def test_reauthorization_and_remaining_values(self) -> None:
        report = lc02b_budget.verify_reauthorization_and_remaining_values()
        self.assertEqual(report["status"], "ok")
        for key in ("attempt_1_B01", "attempt_2_B12"):
            sub = report["post_pilot_reregistration"][key]
            self.assertTrue(sub["balanced_accepted"], sub)
            self.assertEqual(sub["balanced_main_usd_micros"], 439_920_000)
            self.assertIn("part_limit_non_positive", sub["remaining_on_new_reg_codes"])
            self.assertIn("part_formula_mismatch", sub["remaining_on_new_reg_codes"])
            self.assertEqual(sub["flagship_intercept_code"], "c_cap_exceeds_main")

        rem = report["same_registration_renewal"]
        self.assertTrue(rem["b01_remaining_accepted"])
        self.assertEqual(rem["b01_fixed_part_delta_codes"], ["part_formula_mismatch", "part_formula_mismatch"])
        self.assertIn("part_formula_mismatch", rem["b01_missing_reserve_codes"])
        self.assertIn("renewal_used_amounts_unavailable", rem["b01_missing_records_codes"])
        self.assertTrue(rem["b01_main_started_accepted"])
        self.assertEqual(rem["b01_main_started_c_cap_status"], "not_checked_main_started")

        b02 = report["b02_renewal"]
        self.assertTrue(b02["remaining_70_50_accepted"])
        self.assertIn("cumulative_cap", b02["stale_100_50_codes"])
        self.assertIn("part_formula_mismatch", b02["delta_1_micro_codes"])
        self.assertTrue(b02["overspent_bounded_by_room_accepted"])
        self.assertIn("part_formula_mismatch", b02["overspent_ignoring_room_codes"])
        self.assertIn("renewal_no_room", b02["exhausted_no_room_codes"])

        b07 = report["b07_cumulative_arms"]
        self.assertTrue(b07["full_remainder_573_28_accepted"])
        self.assertTrue(b07["partial_100_cumulative_600_accepted"])
        self.assertIn("renewal_arms_capacity", b07["shortfall_39_999999_codes"])

    def test_bc4_series_scoped_cumulative_cap(self) -> None:
        report = lc02b_budget.verify_bc4_series_scoped_cumulative_cap()
        self.assertEqual(report["status"], "ok")
        self.assertTrue(report["three_series_independent_accepted"])
        self.assertEqual(report["series_count"], 3)
        self.assertIn("cumulative_cap", report["within_attempt2_over_cap_codes"])

    def test_run_all_budget_checks_end_to_end(self) -> None:
        report = lc02b_budget.run_all_budget_checks()
        self.assertEqual(report["status"], "ok")
        self.assertEqual(
            sorted(report["checks"].keys()),
            [
                "bc4_series_scoped_cumulative_cap",
                "d79_item6_seven_counterexamples",
                "f2b_g007_assertions",
                "reauthorization_and_remaining_values",
                "thirteen_monetary_lines",
            ],
        )


if __name__ == "__main__":
    unittest.main()
