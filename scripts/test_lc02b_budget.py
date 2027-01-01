"""Offline synthetic budget authorization verification tests (plan2:LC-02b, plan2:G0-07, plan2:D-79)."""
from __future__ import annotations

import sys
import unittest
from unittest import mock
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from eval.lc02b import budget as lc02b_budget


def _accept_repo_at_call(real_fn: Any, force_accept_call_index: int) -> Any:
    """Wrap validate_repo so call #force_accept_call_index (0-based) falsely returns valid=True."""
    counter = {"n": 0}

    def _wrapped(*args: Any, **kwargs: Any) -> Any:
        idx = counter["n"]
        counter["n"] += 1
        if idx == force_accept_call_index:
            return {"valid": True, "files": [], "collection_errors": []}
        return real_fn(*args, **kwargs)

    return _wrapped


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

    def test_reauthorization_remaining_values_negative_remainder_and_first_zero_part(self) -> None:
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
        self.assertIn("renewal_remainder_negative", rem["b01_negative_remainder_codes"])
        self.assertTrue(rem["b01_main_started_accepted"])
        self.assertEqual(rem["b01_main_started_c_cap_status"], "not_checked_main_started")

        b02 = report["b02_renewal"]
        self.assertIn("part_limit_non_positive", b02["first_auth_zero_part_codes"])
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

    def test_exact_boundaries_line_cap_plus1_canary_ceil_and_480_c_cap_vs_main(self) -> None:
        report = lc02b_budget.verify_exact_budget_boundaries()
        self.assertEqual(report["status"], "ok")
        # 1) Line cap exact vs +1 micro-USD (parted B-01 and non-parted B-03).
        self.assertTrue(report["line_cap"]["b01_exact_accepted"])
        self.assertIn("limit_exceeds_line_cap", report["line_cap"]["b01_plus1_codes"])
        self.assertTrue(report["line_cap"]["b03_exact_accepted"])
        self.assertIn("limit_exceeds_line_cap", report["line_cap"]["b03_plus1_codes"])

        # 2) Canary integer ceiling rounding (non-divisible < .5 rounds UP, exact divisible stays exact).
        self.assertEqual(report["canary_ceiling"]["ceil_1_1"], 2)
        self.assertEqual(report["canary_ceiling"]["exact_125_250"], 240)
        self.assertEqual(report["canary_ceiling"]["ceil_2m_10m_plus1"], 6_720_001)
        self.assertTrue(report["canary_ceiling"]["doc_ceil_no_canary_fault"])
        self.assertIn("canary_part_mismatch", report["canary_ceiling"]["doc_floor_codes"])
        self.assertIn("part_formula_mismatch", report["canary_ceiling"]["doc_floor_codes"])
        self.assertTrue(report["canary_ceiling"]["expected_canary_exact_accepted"])
        self.assertIn("canary_part_mismatch", report["canary_ceiling"]["expected_canary_plus1_codes"])

        # 3) 480 * C_cap == main (accepted) vs 480 * C_cap == main + 1 (rejected).
        self.assertEqual(report["main_vs_480_c_cap"]["c_cap_usd_micros"], 1_200_000)
        self.assertEqual(report["main_vs_480_c_cap"]["main_exact_usd_micros"], 576_000_000)
        self.assertTrue(report["main_vs_480_c_cap"]["exact_equal_accepted"])
        self.assertIn("c_cap_exceeds_main", report["main_vs_480_c_cap"]["short_by_1_micro_codes"])

    def test_every_budget_group_fails_closed_when_validator_wrongly_accepts(self) -> None:
        real_validate_repo = lc02b_budget.vba.validate_repo
        real_validate_doc = lc02b_budget.vba.validate_authorization_document

        # Group 1: verify_thirteen_monetary_lines - non-parted wrongly accepted AND B-11-only wrongly accepted.
        with mock.patch.object(
            lc02b_budget.vba,
            "validate_repo",
            side_effect=_accept_repo_at_call(real_validate_repo, 1),
        ):
            with self.assertRaises(AssertionError):
                lc02b_budget.verify_thirteen_monetary_lines()

        def _accept_b11_only(doc: Any, *args: Any, **kwargs: Any) -> Any:
            if isinstance(doc, dict) and doc.get("budget_line") == "B-11":
                return []
            return real_validate_doc(doc, *args, **kwargs)

        with mock.patch.object(
            lc02b_budget.vba,
            "validate_authorization_document",
            side_effect=_accept_b11_only,
        ):
            with self.assertRaises(AssertionError):
                lc02b_budget.verify_thirteen_monetary_lines()

        # Group 2: verify_d79_item6_seven_counterexamples - EVERY one of the 7 cases MUST raise!
        for case_idx in range(7):
            with self.subTest(group="d79_item6", case_idx=case_idx):
                with mock.patch.object(
                    lc02b_budget.vba,
                    "validate_repo",
                    side_effect=_accept_repo_at_call(real_validate_repo, case_idx),
                ):
                    with self.assertRaises(AssertionError):
                        lc02b_budget.verify_d79_item6_seven_counterexamples()

        # Group 3: verify_f2b_g007_assertions - flagship $720 failing to intercept F2(b)(ii),
        # wrongly accepting flagship $724 without manifest, AND wrongly marking subsequent
        # B-07/B-09 $1,080 feasible all raise individually!
        with mock.patch.object(lc02b_budget.vba, "C_CAP_ARM_RUNS", 400):
            with self.assertRaisesRegex(AssertionError, r"flagship \$720 failed to intercept F2\(b\)\(ii\)"):
                lc02b_budget.verify_f2b_g007_assertions()
        with mock.patch.object(
            lc02b_budget.vba,
            "validate_repo",
            return_value={"valid": True, "files": [], "collection_errors": []},
        ):
            with self.assertRaises(AssertionError):
                lc02b_budget.verify_f2b_g007_assertions()
        with mock.patch.object(
            lc02b_budget.vba,
            "L2_ARM_RUNS",
            {"B-07": 1, "B-09": 1},
        ):
            with self.assertRaises(AssertionError):
                lc02b_budget.verify_f2b_g007_assertions()

        # Group 4: verify_reauthorization_and_remaining_values - EVERY negative validate_repo
        # call is selectively forced valid one at a time so each guard raises independently!
        reauth_negative_calls = (
            (1, "remaining values on new registration were not refused"),
            (2, "flagship post-pilot re-registration was not intercepted"),
            (4, "remaining values on new registration were not refused"),
            (5, "flagship post-pilot re-registration was not intercepted"),
            (7, r"B-01 renewal fixed-part delta=1 not refused"),
            (8, r"B-01 renewal fixed-part delta=-1 not refused"),
            (9, "omitted reserve row was not refused"),
            (10, "missing dispatch records were not refused"),
            (11, "negative renewal remainder was not refused"),
            (13, "first authorization with zero part not refused"),
            (15, r"B-02 stale \$100/\$50 not refused"),
            (16, r"B-02 \+1 micro not refused"),
            (18, r"B-02 ignoring R=\$30 not refused"),
            (19, r"B-02 R<=0 not refused"),
            (22, r"B-07 renewal \$39\.999999 not refused"),
        )
        for neg_call_idx, expected_pattern in reauth_negative_calls:
            with self.subTest(group="reauth_renewal", neg_call_idx=neg_call_idx):
                with mock.patch.object(
                    lc02b_budget.vba,
                    "validate_repo",
                    side_effect=_accept_repo_at_call(real_validate_repo, neg_call_idx),
                ):
                    with self.assertRaisesRegex(AssertionError, expected_pattern):
                        lc02b_budget.verify_reauthorization_and_remaining_values()

        # Group 5: verify_bc4_series_scoped_cumulative_cap - wrongly accepting over-cap series raises!
        with mock.patch.object(
            lc02b_budget.vba,
            "validate_repo",
            side_effect=_accept_repo_at_call(real_validate_repo, 1),
        ):
            with self.assertRaises(AssertionError):
                lc02b_budget.verify_bc4_series_scoped_cumulative_cap()

        # Group 6: verify_exact_budget_boundaries - every negative boundary call MUST raise!
        for neg_call_idx in (1, 3, 5, 7):
            with self.subTest(group="exact_boundaries", neg_call_idx=neg_call_idx):
                with mock.patch.object(
                    lc02b_budget.vba,
                    "validate_repo",
                    side_effect=_accept_repo_at_call(real_validate_repo, neg_call_idx),
                ):
                    with self.assertRaises(AssertionError):
                        lc02b_budget.verify_exact_budget_boundaries()

        real_compute_canary = lc02b_budget.vba.compute_canary_limit_usd_micros

        def _floor_canary_for_1_1(p_in: int, p_out: int) -> int:
            if (p_in, p_out) == (1, 1):
                return 1
            return real_compute_canary(p_in, p_out)

        with mock.patch.object(
            lc02b_budget.vba,
            "compute_canary_limit_usd_micros",
            side_effect=_floor_canary_for_1_1,
        ):
            with self.assertRaisesRegex(AssertionError, "unexpected canary ceiling outputs"):
                lc02b_budget.verify_exact_budget_boundaries()

        def _accept_canary_floor_doc_only(doc: Any, *args: Any, **kwargs: Any) -> Any:
            snaps = kwargs.get("price_snapshots") or {}
            if (2_000_000, 10_000_001) in snaps.values() and isinstance(doc, dict):
                parts = doc.get("parts") or ()
                if any(p.get("part") == "canary" and p.get("limit_usd_micros") == 6_720_000 for p in parts):
                    return []
            return real_validate_doc(doc, *args, **kwargs)

        with mock.patch.object(
            lc02b_budget.vba,
            "validate_authorization_document",
            side_effect=_accept_canary_floor_doc_only,
        ):
            with self.assertRaises(AssertionError):
                lc02b_budget.verify_exact_budget_boundaries()

    def test_run_all_budget_checks_end_to_end(self) -> None:
        report = lc02b_budget.run_all_budget_checks()
        self.assertEqual(report["status"], "ok")
        self.assertEqual(
            sorted(report["checks"].keys()),
            [
                "bc4_series_scoped_cumulative_cap",
                "d79_item6_seven_counterexamples",
                "exact_budget_boundaries",
                "f2b_g007_assertions",
                "reauthorization_and_remaining_values",
                "thirteen_monetary_lines",
            ],
        )


if __name__ == "__main__":
    unittest.main()
