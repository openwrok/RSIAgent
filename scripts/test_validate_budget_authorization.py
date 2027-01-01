"""Unit and adversarial tests for scripts/validate_budget_authorization.py."""
from __future__ import annotations

from contextlib import contextmanager, redirect_stderr, redirect_stdout
import copy
import dataclasses
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from types import MappingProxyType
import unittest
from typing import Callable, Iterator
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import validate_budget_authorization as vba
from test_owner_approval import FakeGitHub, comment

REPO_ROOT = Path(__file__).resolve().parents[1]
HEX_A = "a" * 64
HEX_B = "b" * 64
DEFAULT_TS = "2027-06-01T00:00:00Z"


_VALIDATE_FILES = vba.validate_files


def _validate_files_checked(*args: object, **kwargs: object) -> dict:
    """Every report built in this module: no refused file is reported effective."""
    report = _VALIDATE_FILES(*args, **kwargs)
    for entry in report["files"]:
        if entry["effective"] is True and not entry["valid"]:
            raise AssertionError(f"effective beside a refusal: {entry['path']}: {entry['errors']}")
        if entry["effective"] is not True and entry["effective"] is not False:
            assert entry["effective"] is None and "effective" in entry["not_checked"], entry
    return report


def setUpModule() -> None:
    vba.validate_files = _validate_files_checked


def tearDownModule() -> None:
    vba.validate_files = _VALIDATE_FILES


class BudgetGitHub(FakeGitHub):
    """FakeGitHub that also answers for the head of main on GitHub.

    While head is None GitHub is at the checkout's origin/main, a fetched checkout. A commit id,
    raw bytes, a finished process or an exception replaces that answer.
    """

    ENDPOINT = "repos/openwrok/RSIAgent/git/ref/heads/main"

    def __init__(self, root: Callable[[], Path]) -> None:
        super().__init__()
        self.root = root
        self.head: object = None
        self.head_reads = 0

    def __call__(self, args: list[str]) -> subprocess.CompletedProcess[bytes]:
        if args[3] != self.ENDPOINT:
            return super().__call__(args)
        assert args[:3] == ["api", "--hostname", "github.com"], args
        self.head_reads += 1
        head = self.head
        if isinstance(head, BaseException):
            raise head
        if isinstance(head, subprocess.CompletedProcess):
            return head
        if isinstance(head, bytes):
            return subprocess.CompletedProcess(args, 0, head, b"")
        if head is None:
            found = subprocess.run(
                ["git", "-C", str(self.root()), "rev-parse", "--verify", "refs/remotes/origin/main"],
                capture_output=True, check=True,
                env={key: value for key, value in os.environ.items() if not key.startswith("GIT_")},
            )
            head = found.stdout.decode("ascii").strip()
        answer = {"ref": "refs/heads/main", "object": {"type": "commit", "sha": head}}
        return subprocess.CompletedProcess(args, 0, json.dumps(answer).encode(), b"")


def price_object(p_in: int, p_out: int) -> dict:
    return {"input_micros_per_mtok": p_in, "output_micros_per_mtok": p_out}


def jcs_bytes(value: object) -> bytes:
    # Equals JCS for the integer-and-ASCII objects used here.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def digest_of(value: object) -> str:
    return hashlib.sha256(jcs_bytes(value)).hexdigest()


FLAGSHIP = (4_000_000, 20_000_000)
BALANCED = (2_000_000, 10_000_000)
FLAG_SHA = digest_of(price_object(*FLAGSHIP))
BAL_SHA = digest_of(price_object(*BALANCED))
SNAPSHOT_OBJECTS = {FLAG_SHA: price_object(*FLAGSHIP), BAL_SHA: price_object(*BALANCED)}


def make_valid_doc(line: str, /, **overrides) -> dict:
    """Build a valid rsia.budget_authorization.v1 document for any of the 12 monetary lines."""
    base_by_line = {
        "B-01": {
            "schema": vba.SCHEMA_VERSION,
            "budget_line": "B-01",
            "registration_id": "g0-20270115-a",
            "attempt": 1,
            "limit_usd_micros": 720_000_000,
            "parts": [
                {"part": "smoke", "limit_usd_micros": 15_000_000},
                {"part": "pilot", "limit_usd_micros": 120_000_000},
                {"part": "canary", "limit_usd_micros": 13_440_000},
                {"part": "main", "limit_usd_micros": 571_560_000},
            ],
            "exec_profile_sha256": HEX_A,
            "price_snapshot_sha256": FLAG_SHA,
            "billing_scope": None,
            "authorized_at_utc": DEFAULT_TS,
            "approval_presence": "unenforced",
        },
        "B-02": {
            "schema": vba.SCHEMA_VERSION,
            "budget_line": "B-02",
            "registration_id": None,
            "attempt": None,
            "limit_usd_micros": 150_000_000,
            "parts": [
                {"part": "a0b", "limit_usd_micros": 100_000_000},
                {"part": "m2", "limit_usd_micros": 50_000_000},
            ],
            "exec_profile_sha256": HEX_A,
            "price_snapshot_sha256": FLAG_SHA,
            "billing_scope": None,
            "authorized_at_utc": DEFAULT_TS,
            "approval_presence": "enforced",
        },
        "B-03": {
            "schema": vba.SCHEMA_VERSION,
            "budget_line": "B-03",
            "registration_id": None,
            "attempt": None,
            "limit_usd_micros": 100_000_000,
            "parts": [],
            "exec_profile_sha256": HEX_A,
            "price_snapshot_sha256": FLAG_SHA,
            "billing_scope": None,
            "authorized_at_utc": DEFAULT_TS,
            "approval_presence": "unenforced",
        },
        "B-04": {
            "schema": vba.SCHEMA_VERSION,
            "budget_line": "B-04",
            "registration_id": None,
            "attempt": None,
            "limit_usd_micros": 100_000_000,
            "parts": [],
            "exec_profile_sha256": HEX_A,
            "price_snapshot_sha256": FLAG_SHA,
            "billing_scope": None,
            "authorized_at_utc": DEFAULT_TS,
            "approval_presence": "unenforced",
        },
        "B-05": {
            "schema": vba.SCHEMA_VERSION,
            "budget_line": "B-05",
            "registration_id": None,
            "attempt": None,
            "limit_usd_micros": 120_000_000,
            "parts": [],
            "exec_profile_sha256": HEX_A,
            "price_snapshot_sha256": FLAG_SHA,
            "billing_scope": None,
            "authorized_at_utc": DEFAULT_TS,
            "approval_presence": "enforced",
        },
        "B-06": {
            "schema": vba.SCHEMA_VERSION,
            "budget_line": "B-06",
            "registration_id": "a2-l1-20270520-a",
            "attempt": None,
            "limit_usd_micros": 200_000_000,
            "parts": [],
            "exec_profile_sha256": HEX_A,
            "price_snapshot_sha256": FLAG_SHA,
            "billing_scope": None,
            "authorized_at_utc": DEFAULT_TS,
            "approval_presence": "unenforced",
        },
        "B-07": {
            "schema": vba.SCHEMA_VERSION,
            "budget_line": "B-07",
            "registration_id": "a2-l2-20270601-a",
            "attempt": None,
            "limit_usd_micros": 1_080_000_000,
            "parts": [
                {"part": "canary", "limit_usd_micros": 13_440_000},
                {"part": "arms", "limit_usd_micros": 1_066_560_000},
            ],
            "exec_profile_sha256": HEX_A,
            "price_snapshot_sha256": FLAG_SHA,
            "billing_scope": None,
            "authorized_at_utc": DEFAULT_TS,
            "approval_presence": "unenforced",
        },
        "B-08": {
            "schema": vba.SCHEMA_VERSION,
            "budget_line": "B-08",
            "registration_id": "a3-l1-20270701-a",
            "attempt": None,
            "limit_usd_micros": 200_000_000,
            "parts": [],
            "exec_profile_sha256": HEX_A,
            "price_snapshot_sha256": FLAG_SHA,
            "billing_scope": None,
            "authorized_at_utc": DEFAULT_TS,
            "approval_presence": "unenforced",
        },
        "B-09": {
            "schema": vba.SCHEMA_VERSION,
            "budget_line": "B-09",
            "registration_id": "a3-l2-20270715-a",
            "attempt": None,
            "limit_usd_micros": 1_080_000_000,
            "parts": [
                {"part": "canary", "limit_usd_micros": 13_440_000},
                {"part": "arms", "limit_usd_micros": 1_066_560_000},
            ],
            "exec_profile_sha256": HEX_A,
            "price_snapshot_sha256": FLAG_SHA,
            "billing_scope": None,
            "authorized_at_utc": DEFAULT_TS,
            "approval_presence": "enforced",
        },
        "B-10": {
            "schema": vba.SCHEMA_VERSION,
            "budget_line": "B-10",
            "registration_id": None,
            "attempt": None,
            "limit_usd_micros": 300_000_000,
            "parts": [],
            "exec_profile_sha256": None,
            "price_snapshot_sha256": None,
            "billing_scope": "a3:engine-main_1.0",
            "authorized_at_utc": DEFAULT_TS,
            "approval_presence": "enforced",
        },
        "B-12": {
            "schema": vba.SCHEMA_VERSION,
            "budget_line": "B-12",
            "registration_id": "g0-20270201-b",
            "attempt": 2,
            "limit_usd_micros": 720_000_000,
            "parts": [
                {"part": "smoke", "limit_usd_micros": 15_000_000},
                {"part": "pilot", "limit_usd_micros": 120_000_000},
                {"part": "canary", "limit_usd_micros": 13_440_000},
                {"part": "main", "limit_usd_micros": 571_560_000},
            ],
            "exec_profile_sha256": HEX_A,
            "price_snapshot_sha256": FLAG_SHA,
            "billing_scope": None,
            "authorized_at_utc": DEFAULT_TS,
            "approval_presence": "unenforced",
        },
        "B-13": {
            "schema": vba.SCHEMA_VERSION,
            "budget_line": "B-13",
            "registration_id": None,
            "attempt": None,
            "limit_usd_micros": 50_000_000,
            "parts": [],
            "exec_profile_sha256": None,
            "price_snapshot_sha256": None,
            "billing_scope": "a3:first-promotion_1.0",
            "authorized_at_utc": DEFAULT_TS,
            "approval_presence": "enforced",
        },
    }
    base_by_line["B-14"] = {
        "schema": vba.SCHEMA_VERSION,
        "budget_line": "B-14",
        "registration_id": "a4-20270801-a",
        "attempt": None,
        "limit_usd_micros": 250_000_000,
        "parts": [
            {"part": "search", "limit_usd_micros": 216_000_000},
            {"part": "holdout_meta", "limit_usd_micros": 34_000_000},
        ],
        "exec_profile_sha256": None,
        "price_snapshot_sha256": BAL_SHA,
        "billing_scope": None,
        "authorized_at_utc": DEFAULT_TS,
        "approval_presence": "unenforced",
    }
    doc = copy.deepcopy(base_by_line[line])
    doc.update(
        authorization_seq=1,
        supersedes_authorization_sha256=None,
        prior_settled_usd_micros=0,
        prior_open_reserve_usd_micros=0,
        billing_scopes=scope_items(216_000_000, 34_000_000) if line == "B-14" else None,
    )
    doc.update(overrides)
    return doc


def write_json(path: Path, obj: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
    return path


def error_codes(errors: list[dict]) -> set[str]:
    return {item["code"] for item in errors}


# The line fixtures cite flagship unit prices; B-14 cites balanced ones.
OLD_SNAPSHOTS = {FLAG_SHA: FLAGSHIP, BAL_SHA: BALANCED}


def validate_doc(doc, **kwargs) -> list:
    return vba.validate_authorization_document(doc, price_snapshots=OLD_SNAPSHOTS, **kwargs)


def validate_all(docs, **kwargs) -> dict:
    return vba.validate_authorization_collection(docs, price_snapshots=OLD_SNAPSHOTS, **kwargs)


class BudgetAuthorizationValidatorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="rsia-budget-auth-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def run_cli(self, *args: str) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            try:
                code = vba.main(list(args))
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 1
        return code, stdout.getvalue(), stderr.getvalue()

    # ------------------------------------------------------------------
    # Positive tests: all 12 monetary lines, tightening, permutations, series
    # ------------------------------------------------------------------
    def test_all_thirteen_monetary_budget_lines_pass(self) -> None:
        expected_lines = {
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
        }
        self.assertEqual(set(vba.BUDGET_LINE_CAPS), expected_lines)
        self.assertNotIn("B-11", vba.BUDGET_LINE_CAPS)
        self.assertEqual(vba.PARTED_BUDGET_LINES, {"B-01", "B-02", "B-07", "B-09", "B-12", "B-14"})
        self.assertEqual(
            vba.NON_PARTED_BUDGET_LINES,
            {"B-03", "B-04", "B-05", "B-06", "B-08", "B-10", "B-13"},
        )
        for line in sorted(expected_lines):
            with self.subTest(budget_line=line):
                doc = make_valid_doc(line)
                errs = validate_doc(doc, registrations={"a4-20270801-a": meta_registration()})
                self.assertEqual(errs, [], f"{line} unexpectedly failed: {errs}")

    def test_tighter_budgets_and_permuted_part_order_pass(self) -> None:
        b01_tight = make_valid_doc(
            "B-01",
            limit_usd_micros=500_000_000,
            parts=[
                {"part": "main", "limit_usd_micros": 351_560_000},
                {"part": "canary", "limit_usd_micros": 13_440_000},
                {"part": "pilot", "limit_usd_micros": 120_000_000},
                {"part": "smoke", "limit_usd_micros": 15_000_000},
            ],
            authorized_at_utc="2028-02-29T23:59:59Z",
        )
        self.assertEqual(validate_doc(b01_tight), [])

        b02_tight = make_valid_doc(
            "B-02",
            limit_usd_micros=120_000_000,
            parts=[
                {"part": "m2", "limit_usd_micros": 40_000_000},
                {"part": "a0b", "limit_usd_micros": 80_000_000},
            ],
        )
        self.assertEqual(error_codes(validate_doc(b02_tight)), {"part_formula_mismatch"})

        b07_reordered = make_valid_doc(
            "B-07",
            limit_usd_micros=900_000_000,
            parts=[
                {"part": "arms", "limit_usd_micros": 886_560_000},
                {"part": "canary", "limit_usd_micros": 13_440_000},
            ],
        )
        self.assertEqual(validate_doc(b07_reordered), [])

    def test_gate0_series_attempts_1_and_1_2_and_1_2_3_pass(self) -> None:
        a1 = make_valid_doc("B-01", registration_id="g0-a1", attempt=1)
        a2 = make_valid_doc("B-12", registration_id="g0-a2", attempt=2)
        a3 = make_valid_doc("B-12", registration_id="g0-a3", attempt=3)

        r1 = validate_all([a1], max_attempts_m=1)
        self.assertTrue(r1["valid"], r1)

        r2 = validate_all([a1, a2], max_attempts_m=2)
        self.assertTrue(r2["valid"], r2)

        r3 = validate_all([a1, a2, a3], max_attempts_m=3)
        self.assertTrue(r3["valid"], r3)

        # Full 12-line collection with 3 Gate 0 attempts (13 files total) passes.
        all_docs = [a1, a2, a3] + [
            make_valid_doc(line)
            for line in (
                "B-02",
                "B-03",
                "B-04",
                "B-05",
                "B-06",
                "B-07",
                "B-08",
                "B-09",
                "B-10",
                "B-13",
            )
        ]
        full = validate_all(all_docs, max_attempts_m=3)
        self.assertTrue(full["valid"], full)
        self.assertEqual(full["files_checked"], 13)

    def test_repository_scan_validates_all_committed_authorizations(self) -> None:
        code, stdout, stderr = self.run_cli("--repo-root", str(REPO_ROOT))
        self.assertEqual(code, 0, stderr or stdout)
        report = json.loads(stdout)
        self.assertEqual(report["schema_version"], vba.RESULT_SCHEMA_VERSION)
        self.assertTrue(report["valid"])
        self.assertTrue(report["paths_checked"])
        self.assertTrue(report["series_checked"])
        self.assertEqual(report["collection_errors"], [])

    def test_repo_root_discovers_all_canonical_files_and_ignores_non_auth_gate0_files(self) -> None:
        docs = [
            make_valid_doc("B-01", registration_id="g0-r1", attempt=1),
            make_valid_doc("B-12", registration_id="g0-r2", attempt=2),
            make_valid_doc("B-12", registration_id="g0-r3", attempt=3),
            make_valid_doc("B-02"),
            make_valid_doc("B-03"),
            make_valid_doc("B-04"),
            make_valid_doc("B-05"),
            make_valid_doc("B-06"),
            make_valid_doc("B-07"),
            make_valid_doc("B-08"),
            make_valid_doc("B-09"),
            make_valid_doc("B-10"),
            make_valid_doc("B-13"),
            make_valid_doc("B-14"),
        ]
        for doc in docs:
            seed_price_source(self.root, doc)
            rel = vba.canonical_relative_path(doc["budget_line"], doc["registration_id"])
            write_json(self.root / rel, doc)

        # Non-budget-auth JSON files under eval/gate0/ must be ignored by discovery.
        write_json(self.root / "eval/gate0/schema/template.registration.json", {"ignored": True})
        write_json(self.root / "eval/gate0/g0-r1/gate0-authorization.json", {"ignored": True})
        write_json(self.root / "eval/gate0/g0-r1/seeds.json", {"ignored": True})

        report = vba.validate_repo(self.root)
        self.assertTrue(report["valid"], report)
        self.assertEqual(report["files_checked"], 14)

    # ------------------------------------------------------------------
    # Counterexamples: JSON parsing, schema keys, budget_line, limit_usd_micros
    # ------------------------------------------------------------------
    def test_strict_json_rejects_duplicate_keys_nan_infinity_and_non_object(self) -> None:
        dup_path = self.root / "dup.json"
        dup_path.write_text(
            '{"schema": "rsia.budget_authorization.v1", "schema": "rsia.budget_authorization.v1"}',
            encoding="utf-8",
        )
        res = vba.validate_files([dup_path], check_series=False)
        self.assertFalse(res["valid"])
        self.assertIn("invalid_json", error_codes(res["files"][0]["errors"]))

        for bad_const in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(constant=bad_const):
                path = self.root / f"const_{bad_const}.json"
                path.write_text(f'{{"limit_usd_micros": {bad_const}}}', encoding="utf-8")
                res = vba.validate_files([path], check_series=False)
                self.assertFalse(res["valid"])
                self.assertIn("invalid_json", error_codes(res["files"][0]["errors"]))

        arr_path = self.root / "arr.json"
        arr_path.write_text("[]", encoding="utf-8")
        res = vba.validate_files([arr_path], check_series=False)
        self.assertFalse(res["valid"])
        self.assertIn("top_level_not_object", error_codes(res["files"][0]["errors"]))

    def test_unknown_missing_and_invalid_schema_keys_rejected(self) -> None:
        unknown = make_valid_doc("B-03")
        unknown["extra_key"] = 1
        self.assertIn("unknown_keys", error_codes(validate_doc(unknown)))

        missing = make_valid_doc("B-03")
        del missing["approval_presence"]
        self.assertIn("missing_keys", error_codes(validate_doc(missing)))

        bad_schema = make_valid_doc("B-03", schema="rsia.budget_authorization.v2")
        self.assertIn("invalid_schema", error_codes(validate_doc(bad_schema)))

    def test_b11_and_unknown_budget_lines_rejected(self) -> None:
        b11 = make_valid_doc("B-03", budget_line="B-11")
        self.assertIn(
            "non_monetary_budget_line",
            error_codes(validate_doc(b11)),
        )

        for bad_line in ("B-00", "B-15", "b-01", "", None, 1):
            with self.subTest(budget_line=bad_line):
                doc = make_valid_doc("B-03", budget_line=bad_line)
                self.assertIn(
                    "unknown_budget_line",
                    error_codes(validate_doc(doc)),
                )

    def test_limit_usd_micros_bounds_and_types_rejected(self) -> None:
        for line, cap in vba.BUDGET_LINE_CAPS.items():
            with self.subTest(budget_line=line):
                over = make_valid_doc(line, limit_usd_micros=cap + 1)
                self.assertIn(
                    "limit_exceeds_line_cap",
                    error_codes(validate_doc(over)),
                )

        for non_pos in (0, -1, -100_000):
            with self.subTest(limit=non_pos):
                doc = make_valid_doc("B-03", limit_usd_micros=non_pos)
                self.assertIn(
                    "limit_non_positive",
                    error_codes(validate_doc(doc)),
                )

        for bad_type in (True, False, 100_000_000.0, "100000000", None):
            with self.subTest(limit=bad_type):
                doc = make_valid_doc("B-03", limit_usd_micros=bad_type)
                self.assertIn(
                    "invalid_limit_type",
                    error_codes(validate_doc(doc)),
                )

    # ------------------------------------------------------------------
    # Counterexamples: parted vs non-parted conservation & part caps
    # ------------------------------------------------------------------
    def test_parted_lines_reject_empty_short_mismatch_missing_extra_duplicate_and_bad_part_limits(
        self,
    ) -> None:
        for line in sorted(vba.PARTED_BUDGET_LINES):
            with self.subTest(case="empty_parts", line=line):
                doc = make_valid_doc(line, parts=[])
                codes = error_codes(validate_doc(doc))
                self.assertIn("parted_line_too_few_parts", codes)
                self.assertIn("missing_parts", codes)

        single_part = make_valid_doc(
            "B-07",
            parts=[{"part": "canary", "limit_usd_micros": 1_080_000_000}],
        )
        codes = error_codes(validate_doc(single_part))
        self.assertIn("parted_line_too_few_parts", codes)
        self.assertIn("missing_parts", codes)

        sum_mismatch = make_valid_doc(
            "B-07",
            parts=[
                {"part": "canary", "limit_usd_micros": 13_440_000},
                {"part": "arms", "limit_usd_micros": 1_066_559_999},
            ],
        )
        self.assertIn(
            "parts_sum_mismatch",
            error_codes(validate_doc(sum_mismatch)),
        )

        b01_missing = make_valid_doc(
            "B-01",
            parts=[
                {"part": "smoke", "limit_usd_micros": 15_000_000},
                {"part": "pilot", "limit_usd_micros": 120_000_000},
                {"part": "main", "limit_usd_micros": 585_000_000},
            ],
        )
        self.assertIn(
            "missing_parts",
            error_codes(validate_doc(b01_missing)),
        )

        extra_part = make_valid_doc(
            "B-02",
            parts=[
                {"part": "a0b", "limit_usd_micros": 90_000_000},
                {"part": "m2", "limit_usd_micros": 50_000_000},
                {"part": "bonus", "limit_usd_micros": 10_000_000},
            ],
        )
        self.assertIn(
            "unexpected_part",
            error_codes(validate_doc(extra_part)),
        )

        dup_part = make_valid_doc(
            "B-02",
            parts=[
                {"part": "a0b", "limit_usd_micros": 75_000_000},
                {"part": "a0b", "limit_usd_micros": 75_000_000},
            ],
        )
        dup_codes = error_codes(validate_doc(dup_part))
        self.assertIn("duplicate_part", dup_codes)
        self.assertIn("missing_parts", dup_codes)

        for bad_part_limit, expected_code in (
            (0, "part_limit_non_positive"),
            (-5, "part_limit_non_positive"),
            (True, "invalid_part_limit_type"),
            (False, "invalid_part_limit_type"),
            (10.5, "invalid_part_limit_type"),
            ("10", "invalid_part_limit_type"),
        ):
            with self.subTest(part_limit=bad_part_limit):
                doc = make_valid_doc(
                    "B-07",
                    parts=[
                        {"part": "canary", "limit_usd_micros": bad_part_limit},
                        {"part": "arms", "limit_usd_micros": 1_000_000},
                    ],
                )
                self.assertIn(
                    expected_code,
                    error_codes(validate_doc(doc)),
                )

        # Part item closed keys & type checks.
        unknown_part_key = make_valid_doc(
            "B-02",
            parts=[
                {"part": "a0b", "limit_usd_micros": 100_000_000, "extra": 1},
                {"part": "m2", "limit_usd_micros": 50_000_000},
            ],
        )
        self.assertIn(
            "invalid_part_entry",
            error_codes(validate_doc(unknown_part_key)),
        )

        # Part cap upper bounds on B-01, B-12, and B-02.
        b01_over_smoke = make_valid_doc(
            "B-01",
            parts=[
                {"part": "smoke", "limit_usd_micros": 15_000_001},
                {"part": "pilot", "limit_usd_micros": 120_000_000},
                {"part": "canary", "limit_usd_micros": 13_440_000},
                {"part": "main", "limit_usd_micros": 571_559_999},
            ],
        )
        self.assertIn(
            "part_limit_exceeds_cap",
            error_codes(validate_doc(b01_over_smoke)),
        )

        b12_over_pilot = make_valid_doc(
            "B-12",
            parts=[
                {"part": "smoke", "limit_usd_micros": 15_000_000},
                {"part": "pilot", "limit_usd_micros": 120_000_001},
                {"part": "canary", "limit_usd_micros": 13_440_000},
                {"part": "main", "limit_usd_micros": 571_559_999},
            ],
        )
        self.assertIn(
            "part_limit_exceeds_cap",
            error_codes(validate_doc(b12_over_pilot)),
        )

        b02_over_a0b = make_valid_doc(
            "B-02",
            parts=[
                {"part": "a0b", "limit_usd_micros": 100_000_001},
                {"part": "m2", "limit_usd_micros": 49_999_999},
            ],
        )
        self.assertIn(
            "part_limit_exceeds_cap",
            error_codes(validate_doc(b02_over_a0b)),
        )

        b02_over_m2 = make_valid_doc(
            "B-02",
            parts=[
                {"part": "a0b", "limit_usd_micros": 99_999_999},
                {"part": "m2", "limit_usd_micros": 50_000_001},
            ],
        )
        self.assertIn(
            "part_limit_exceeds_cap",
            error_codes(validate_doc(b02_over_m2)),
        )

    def test_non_parted_lines_reject_non_empty_parts_and_bad_parts_type(self) -> None:
        for line in sorted(vba.NON_PARTED_BUDGET_LINES):
            with self.subTest(line=line):
                doc = make_valid_doc(
                    line,
                    parts=[{"part": "all", "limit_usd_micros": vba.BUDGET_LINE_CAPS[line]}],
                )
                self.assertIn(
                    "non_parted_line_has_parts",
                    error_codes(validate_doc(doc)),
                )

        bad_parts_type = make_valid_doc("B-03", parts=None)
        self.assertIn(
            "invalid_parts_type",
            error_codes(validate_doc(bad_parts_type)),
        )

    # ------------------------------------------------------------------
    # Counterexamples: registration_id, attempt, hashes, billing_scope, timestamp, presence
    # ------------------------------------------------------------------
    def test_registration_id_rules_and_path_safety(self) -> None:
        for bad_reg in (
            None,
            "",
            "../escape",
            "a..b",
            "reg.",
            "reg.lock",
            "-leading",
            "bad/slash",
            "bad:colon",
            "bad space",
            "a" * 129,
            123,
        ):
            with self.subTest(bad_reg=bad_reg):
                doc = make_valid_doc("B-01", registration_id=bad_reg)
                self.assertIn(
                    "invalid_registration_id",
                    error_codes(validate_doc(doc)),
                )

        for line in ("B-02", "B-03", "B-04", "B-05", "B-10", "B-13"):
            with self.subTest(forbidden_reg_on=line):
                doc = make_valid_doc(line, registration_id="unexpected-reg")
                self.assertIn(
                    "invalid_registration_id",
                    error_codes(validate_doc(doc)),
                )

    def test_attempt_rules(self) -> None:
        for bad_b01 in (None, 0, 2, 3, True, False, "1"):
            with self.subTest(b01_attempt=bad_b01):
                doc = make_valid_doc("B-01", attempt=bad_b01)
                self.assertIn(
                    "invalid_attempt",
                    error_codes(validate_doc(doc)),
                )

        for bad_b12 in (None, 0, 1, 4, -2, True, "2"):
            with self.subTest(b12_attempt=bad_b12):
                doc = make_valid_doc("B-12", attempt=bad_b12)
                self.assertIn(
                    "invalid_attempt",
                    error_codes(validate_doc(doc)),
                )

        # B-12 attempt=3 rejected when max_attempts_m=2.
        b12_a3 = make_valid_doc("B-12", attempt=3)
        self.assertEqual(validate_doc(b12_a3, max_attempts_m=3), [])
        self.assertIn(
            "invalid_attempt",
            error_codes(validate_doc(b12_a3, max_attempts_m=2)),
        )

        # Non-Gate-0 lines reject non-null attempt.
        for line in ("B-02", "B-03", "B-06", "B-07", "B-10", "B-13"):
            with self.subTest(non_gate0_line=line):
                doc = make_valid_doc(line, attempt=1)
                self.assertIn(
                    "invalid_attempt",
                    error_codes(validate_doc(doc)),
                )

    def test_x_plane_hashes_and_billing_scope_rules(self) -> None:
        for bad_sha in (None, "", "A" * 64, "a" * 63, "a" * 65, "g" * 64, HEX_A + "\n", 123):
            with self.subTest(bad_sha=bad_sha):
                doc_ep = make_valid_doc("B-01", exec_profile_sha256=bad_sha)
                self.assertIn(
                    "invalid_exec_profile_sha256",
                    error_codes(validate_doc(doc_ep)),
                )
                doc_ps = make_valid_doc("B-07", price_snapshot_sha256=bad_sha)
                self.assertIn(
                    "invalid_price_snapshot_sha256",
                    error_codes(validate_doc(doc_ps)),
                )

        for line in ("B-10", "B-13"):
            with self.subTest(e_plane_line=line):
                self.assertIn(
                    "invalid_exec_profile_sha256",
                    error_codes(
                        validate_doc(
                            make_valid_doc(line, exec_profile_sha256=HEX_A)
                        )
                    ),
                )
                self.assertIn(
                    "invalid_price_snapshot_sha256",
                    error_codes(
                        validate_doc(
                            make_valid_doc(line, price_snapshot_sha256=HEX_B)
                        )
                    ),
                )

        for bad_scope in (
            None,
            "",
            "smoke:svc1:0123456789abcdef",
            "smoke:",
            "bad scope",
            "bad/scope",
            "bad@scope",
            "a" * 129,
            "scope\n",
            42,
        ):
            with self.subTest(bad_scope=bad_scope):
                doc = make_valid_doc("B-10", billing_scope=bad_scope)
                self.assertIn(
                    "invalid_billing_scope",
                    error_codes(validate_doc(doc)),
                )

        for line in ("B-01", "B-02", "B-05", "B-07", "B-12"):
            with self.subTest(x_plane_with_scope=line):
                doc = make_valid_doc(line, billing_scope="unexpected-scope")
                self.assertIn(
                    "invalid_billing_scope",
                    error_codes(validate_doc(doc)),
                )

    def test_authorized_at_utc_and_approval_presence_rules(self) -> None:
        for bad_ts in (
            None,
            "",
            "2027-02-29T00:00:00Z",  # 2027 is not a leap year
            "2027-04-31T00:00:00Z",
            "2027-06-01T24:00:00Z",
            "2027-06-01T00:00:60Z",
            "2027-06-01T00:00:00+00:00",
            "2027-06-01T00:00:00.000Z",
            "2027-06-01t00:00:00z",
            "2027-06-01 00:00:00Z",
            "2027-06-01T00:00:00Z\n",
            "\uff12\uff10\uff12\uff17-06-01T00:00:00Z",
            1700000000,
        ):
            with self.subTest(bad_ts=bad_ts):
                doc = make_valid_doc("B-03", authorized_at_utc=bad_ts)
                self.assertIn(
                    "invalid_authorized_at_utc",
                    error_codes(validate_doc(doc)),
                )

        for bad_presence in (None, "", "ENFORCED", "optional", True, 1):
            with self.subTest(bad_presence=bad_presence):
                doc = make_valid_doc("B-03", approval_presence=bad_presence)
                self.assertIn(
                    "invalid_approval_presence",
                    error_codes(validate_doc(doc)),
                )

    # ------------------------------------------------------------------
    # Counterexamples: collection / series conservation
    # ------------------------------------------------------------------
    def test_collection_conservation_counterexamples(self) -> None:
        # 1. Duplicate Gate 0 attempt (two attempt=2 B-12 files).
        a1 = make_valid_doc("B-01", registration_id="g0-1", attempt=1)
        a2a = make_valid_doc("B-12", registration_id="g0-2a", attempt=2)
        a2b = make_valid_doc("B-12", registration_id="g0-2b", attempt=2)
        res_dup_attempt = validate_all([a1, a2a, a2b])
        self.assertFalse(res_dup_attempt["valid"])
        self.assertIn("duplicate_gate0_attempt", error_codes(res_dup_attempt["collection_errors"]))

        # Two attempt=1 B-01 files trigger both duplicate_budget_line and duplicate_gate0_attempt.
        a1b = make_valid_doc("B-01", registration_id="g0-1b", attempt=1)
        res_dup_b01 = validate_all([a1, a1b])
        self.assertFalse(res_dup_b01["valid"])
        dup_b01_codes = error_codes(res_dup_b01["collection_errors"])
        self.assertIn("duplicate_gate0_attempt", dup_b01_codes)
        self.assertIn("duplicate_budget_line", dup_b01_codes)

        # 2. Non-contiguous Gate 0 attempts: [1, 3] and [2].
        a3 = make_valid_doc("B-12", registration_id="g0-3", attempt=3)
        res_gap_1_3 = validate_all([a1, a3])
        self.assertFalse(res_gap_1_3["valid"])
        self.assertIn(
            "non_contiguous_gate0_attempts",
            error_codes(res_gap_1_3["collection_errors"]),
        )

        res_only_2 = validate_all([a2a])
        self.assertFalse(res_only_2["valid"])
        self.assertIn(
            "non_contiguous_gate0_attempts",
            error_codes(res_only_2["collection_errors"]),
        )

        # 3. Duplicate registration_id across Gate 0 and across non-Gate-0 lines.
        a2_same_reg = make_valid_doc("B-12", registration_id="g0-1", attempt=2)
        res_dup_reg_g0 = validate_all([a1, a2_same_reg])
        self.assertFalse(res_dup_reg_g0["valid"])
        self.assertIn(
            "duplicate_registration_id",
            error_codes(res_dup_reg_g0["collection_errors"]),
        )

        b06 = make_valid_doc("B-06", registration_id="shared-reg")
        b07 = make_valid_doc("B-07", registration_id="shared-reg")
        res_dup_reg_funnel = validate_all([b06, b07])
        self.assertFalse(res_dup_reg_funnel["valid"])
        self.assertIn(
            "duplicate_registration_id",
            error_codes(res_dup_reg_funnel["collection_errors"]),
        )

        # 4. Duplicate non-attempt budget line (e.g. two B-05 authorizations).
        res_dup_line = validate_all(
            [make_valid_doc("B-05"), make_valid_doc("B-05")]
        )
        self.assertFalse(res_dup_line["valid"])
        self.assertIn(
            "duplicate_budget_line",
            error_codes(res_dup_line["collection_errors"]),
        )

        # 5. Duplicate billing_scope across B-10 and B-13.
        b10 = make_valid_doc("B-10", billing_scope="shared-scope")
        b13 = make_valid_doc("B-13", billing_scope="shared-scope")
        res_dup_scope = validate_all([b10, b13])
        self.assertFalse(res_dup_scope["valid"])
        self.assertIn(
            "duplicate_billing_scope",
            error_codes(res_dup_scope["collection_errors"]),
        )

        # 6. Series exceeding max_attempts_m=2.
        res_exceeds_m = validate_all(
            [a1, a2a, a3], max_attempts_m=2
        )
        self.assertFalse(res_exceeds_m["valid"])
        self.assertIn(
            "gate0_attempts_exceed_max",
            error_codes(res_exceeds_m["collection_errors"]),
        )

    # ------------------------------------------------------------------
    # Canary exact integer ceiling arithmetic & price snapshot cross-check
    # ------------------------------------------------------------------
    def test_canary_exact_integer_ceiling_and_price_snapshot_crosscheck(self) -> None:
        # $4/Mtok input, $20/Mtok output -> exact $13.44 = 13,440,000 micros.
        self.assertEqual(
            vba.compute_canary_limit_usd_micros(4_000_000, 20_000_000),
            13_440_000,
        )
        # Non-divisible numerator rounds UP strictly (no float rounding).
        # 240 * (4000 * 1 + 2000 * 1) = 1,440,000 -> ceil(1.44) = 2.
        self.assertEqual(vba.compute_canary_limit_usd_micros(1, 1), 2)
        # Exact divisibility boundary: 240 * (4000 * 125 + 2000 * 250) = 240,000,000 -> exact 240.
        self.assertEqual(vba.compute_canary_limit_usd_micros(125, 250), 240)
        # Rejects bool / zero / negative inputs.
        for bad_in, bad_out in ((0, 1), (-1, 1), (True, 1), (1, False), (1.0, 1)):
            with self.subTest(p_in=bad_in, p_out=bad_out):
                with self.assertRaises(ValueError):
                    vba.compute_canary_limit_usd_micros(bad_in, bad_out)

        snap_path = write_json(
            self.root / "price_snapshot.json",
            price_object(*FLAGSHIP),
        )
        b07_ok = write_json(self.root / "b07.json", make_valid_doc("B-07"))
        code, stdout, _ = self.run_cli("--price-snapshot", str(snap_path), str(b07_ok))
        self.assertEqual(code, 0, stdout)
        self.assertTrue(json.loads(stdout)["valid"])

        # Wrong canary part value fails cross-check.
        b07_bad_canary = write_json(
            self.root / "b07_bad_canary.json",
            make_valid_doc(
                "B-07",
                parts=[
                    {"part": "canary", "limit_usd_micros": 13_440_001},
                    {"part": "arms", "limit_usd_micros": 1_066_559_999},
                ],
            ),
        )
        code, stdout, _ = self.run_cli(
            "--price-snapshot", str(snap_path), str(b07_bad_canary)
        )
        self.assertEqual(code, 1)
        self.assertIn(
            "canary_part_mismatch",
            error_codes(json.loads(stdout)["files"][0]["errors"]),
        )

        # Wrong price_snapshot_sha256 fails cross-check.
        b07_bad_sha = write_json(
            self.root / "b07_bad_sha.json",
            make_valid_doc("B-07", price_snapshot_sha256="c" * 64),
        )
        code, stdout, _ = self.run_cli(
            "--price-snapshot", str(snap_path), str(b07_bad_sha)
        )
        self.assertEqual(code, 1)
        self.assertIn(
            "price_snapshot_sha256_mismatch",
            error_codes(json.loads(stdout)["files"][0]["errors"]),
        )

    # ------------------------------------------------------------------
    # Canonical paths, symlinks, CLI modes & exit codes
    # ------------------------------------------------------------------
    def test_canonical_path_checks_and_symlink_refusals(self) -> None:
        good_b05 = write_json(
            self.root / "eval/budget/budget-auth-a1-gold.json",
            make_valid_doc("B-05"),
        )
        code, stdout, _ = self.run_cli(
            "--repo-root", str(self.root), "--check-paths", str(good_b05)
        )
        self.assertEqual(code, 0, stdout)

        wrong_b05 = write_json(
            self.root / "eval/budget/wrong-name.json",
            make_valid_doc("B-05"),
        )
        code, stdout, _ = self.run_cli(
            "--repo-root", str(self.root), "--check-paths", str(wrong_b05)
        )
        self.assertEqual(code, 1)
        self.assertIn(
            "non_canonical_path",
            error_codes(json.loads(stdout)["files"][0]["errors"]),
        )

        # Misplaced Gate 0 file caught by --repo-root discovery.
        wrong_b05.unlink()
        good_b05.unlink()
        write_json(
            self.root / "eval/gate0/other-dir/budget-auth-gate0-g0-20270115-a.json",
            make_valid_doc("B-01", registration_id="g0-20270115-a"),
        )
        repo_res = vba.validate_repo(self.root, price_snapshots=OLD_SNAPSHOTS)
        self.assertFalse(repo_res["valid"])
        self.assertIn("non_canonical_path", error_codes(repo_res["files"][0]["errors"]))

        # Symlink file refused.
        outside = write_json(self.root / "outside.json", make_valid_doc("B-05"))
        sym_path = self.root / "eval/budget/budget-auth-a1-gold.json"
        sym_path.parent.mkdir(parents=True, exist_ok=True)
        sym_path.symlink_to(outside)
        sym_res = vba.validate_files([sym_path], repo_root=self.root, check_paths=True)
        self.assertFalse(sym_res["valid"])
        self.assertIn("unsafe_path", error_codes(sym_res["files"][0]["errors"]))

        # Repo discovery refuses symlinked eval/budget file.
        repo_sym = vba.validate_repo(self.root)
        self.assertFalse(repo_sym["valid"])
        self.assertIn("unsafe_path", error_codes(repo_sym["collection_errors"]))

    def test_cli_exit_codes_and_single_vs_series_modes(self) -> None:
        b12_path = write_json(self.root / "b12.json", make_valid_doc("B-12", attempt=2))
        snap = str(write_json(
            self.root / "snap.json",
            price_object(*FLAGSHIP),
        ))

        # Single positional B-12 validates the standalone document (series_checked=False).
        code, stdout, _ = self.run_cli("--price-snapshot", snap, str(b12_path))
        self.assertEqual(code, 0, stdout)
        parsed = json.loads(stdout)
        self.assertTrue(parsed["valid"])
        self.assertFalse(parsed["series_checked"])
        self.assertEqual(
            parsed["files"][0]["sha256"],
            hashlib.sha256(b12_path.read_bytes()).hexdigest(),
        )

        # Explicit --check-series catches non-contiguous [2] on CLI with exit code 1.
        code, stdout, _ = self.run_cli("--price-snapshot", snap, "--check-series", str(b12_path))
        self.assertEqual(code, 1)
        parsed = json.loads(stdout)
        self.assertFalse(parsed["valid"])
        self.assertIn("non_contiguous_gate0_attempts", error_codes(parsed["collection_errors"]))

        # --repo-root with only B-12 (attempt=2) also fails series conservation.
        only_b12_repo = self.root / "only-b12-repo"
        doc_b12 = make_valid_doc("B-12", registration_id="g0-only2", attempt=2)
        write_json(
            only_b12_repo / vba.canonical_relative_path("B-12", "g0-only2"),
            doc_b12,
        )
        code, stdout, _ = self.run_cli("--price-snapshot", snap, "--repo-root", str(only_b12_repo))
        self.assertEqual(code, 1)
        self.assertIn(
            "non_contiguous_gate0_attempts",
            error_codes(json.loads(stdout)["collection_errors"]),
        )

        # Missing arguments returns exit code 2.
        code, _, _ = self.run_cli()
        self.assertEqual(code, 2)

        # --commit without --verify-git-commit returns exit code 2.
        code, _, _ = self.run_cli("--commit", "HEAD", str(b12_path))
        self.assertEqual(code, 2)

        # Real subprocess CLI invocation verifies script entrypoint directly.
        proc = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "scripts/validate_budget_authorization.py"),
                "--repo-root",
                str(REPO_ROOT),
            ],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["valid"])

    # ------------------------------------------------------------------
    # Git commit, owner approval & timestamp verification (--verify-git-commit)
    # ------------------------------------------------------------------
    def _git(self, repo: Path, *args: str, when: str | None = None) -> str:
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(
            GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_CONFIG_SYSTEM=os.devnull,
        )
        if when:
            env.update(GIT_AUTHOR_DATE=when, GIT_COMMITTER_DATE=when)
        identity = ["-c", "user.name=RSIA Test", "-c", "user.email=test@example.test"]
        return subprocess.run(
            ["git", *identity, *args],
            cwd=str(repo),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

    def _init_approved_repo(self) -> tuple[Path, FakeGitHub]:
        repo = self.root / "git-repo"
        repo.mkdir()
        self._git(repo, "init", "--initial-branch=main")
        self._git(repo, "symbolic-ref", "refs/remotes/origin/main", "refs/heads/main")
        github = BudgetGitHub(lambda: repo)
        patcher = patch.object(vba.owner_approval, "_run_gh", github)
        patcher.start()
        self.addCleanup(patcher.stop)
        return repo, github

    def _commit_authorization(self, repo: Path, rel: str, authorized_at: str, when: str, limit: int | None = None) -> str:
        line = next(name for name in ("B-03", "B-04", "B-05") if vba.canonical_relative_path(name) == rel)
        overrides: dict = {"authorized_at_utc": authorized_at}
        if limit is not None:
            overrides["limit_usd_micros"] = limit
        write_json(repo / rel, make_valid_doc(line, **overrides))
        self._git(repo, "add", rel)
        self._git(repo, "commit", "-m", "Budget authorization", when=when)
        return self._git(repo, "rev-parse", "HEAD")

    def _approve(self, repo: Path, rel: str, number: int, at: str) -> dict:
        digest = hashlib.sha256((repo / rel).read_bytes()).hexdigest()
        commit = self._git(repo, "rev-parse", "HEAD")
        return comment(f"RSIA approve file {rel} commit {commit} sha256 {digest}", number, at)

    def _entry_errors(self, repo: Path, *args: str) -> set[str]:
        code, stdout, _ = self.run_cli("--repo-root", str(repo), "--verify-git-commit", *args)
        entry = json.loads(stdout)["files"][0]
        self.assertEqual(code, 0 if not entry["errors"] else 1, stdout)
        return set(error_codes(entry["errors"]))

    def test_verify_git_commit_approval_timestamp_drift_and_env_isolation(self) -> None:
        repo, github = self._init_approved_repo()
        auth_rel = vba.canonical_relative_path("B-05")
        auth_path = repo / auth_rel
        self._commit_authorization(repo, auth_rel, "2027-06-01T00:00:00Z", "2027-06-01T00:00:00Z")

        # Committed but not approved fails closed.
        self.assertEqual(self._entry_errors(repo), {"approval_missing"})

        github.comments = [self._approve(repo, auth_rel, 1, "2027-06-01T00:00:00Z")]
        # Passes even when hostile GIT_* redirect variables exist in os.environ.
        with patch.dict(
            os.environ,
            {
                "GIT_DIR": "/nonexistent/evil-git-dir",
                "GIT_WORK_TREE": "/nonexistent/evil-worktree",
                "GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_KEY_0": "core.hooksPath",
                "GIT_CONFIG_VALUE_0": "/nonexistent/evil-hooks",
            },
        ):
            code, stdout, _ = self.run_cli("--repo-root", str(repo), "--verify-git-commit")
        self.assertEqual(code, 0, stdout)
        report = json.loads(stdout)
        self.assertTrue(report["valid"])
        info = report["files"][0]["git_commit"]
        self.assertNotIn("signature_verified", info)
        url, at = github.comments[0]["html_url"], "2027-06-01T00:00:00Z"
        self.assertEqual(
            info["approval"],
            {
                "comment_id": 1,
                "url": url,
                "created_at": at,
                "effective_at": at,
                "effective_comment_id": 1,
                "effective_url": url,
            },
        )
        self.assertEqual(info["committer_timestamp_utc"], "2027-06-01T00:00:00Z")

        # Working-tree drift fails closed.
        original_bytes = auth_path.read_bytes()
        auth_path.write_bytes(original_bytes + b"\n")
        self.assertIn("git_working_tree_drift", self._entry_errors(repo))
        auth_path.write_bytes(original_bytes)

        # Staged index drift (index != HEAD while working tree == HEAD) fails closed.
        auth_path.write_bytes(original_bytes + b"\n")
        self._git(repo, "add", auth_rel)
        auth_path.write_bytes(original_bytes)
        self.assertIn("git_working_tree_drift", self._entry_errors(repo))
        self._git(repo, "add", auth_rel)

        # Untracked file fails closed.
        untracked_rel = vba.canonical_relative_path("B-03")
        write_json(repo / untracked_rel, make_valid_doc("B-03"))
        code, stdout, _ = self.run_cli("--repo-root", str(repo), "--verify-git-commit")
        self.assertEqual(code, 1)
        by_path = {entry["path"]: entry for entry in json.loads(stdout)["files"]}
        self.assertIn("git_untracked_file", error_codes(by_path[untracked_rel]["errors"]))
        self.assertTrue(by_path[auth_rel]["valid"])

    def test_verify_git_commit_time_order(self) -> None:
        repo, github = self._init_approved_repo()
        rel = vba.canonical_relative_path("B-04")
        # authorized_at_utc may equal the approval time, and may not be later than it.
        self._commit_authorization(repo, rel, "2027-06-05T00:00:01Z", "2027-06-05T00:00:01Z")
        github.comments = [self._approve(repo, rel, 1, "2027-06-05T00:00:01Z")]
        self.assertEqual(self._entry_errors(repo), set())
        github.comments = [self._approve(repo, rel, 1, "2027-06-05T00:00:00Z")]
        self.assertEqual(self._entry_errors(repo), {"authorized_at_after_approval"})
        # Saying the same again later does not move the approval time.
        github.comments.append(self._approve(repo, rel, 2, "2027-06-09T00:00:00Z"))
        self.assertEqual(self._entry_errors(repo), {"authorized_at_after_approval"})
        # Nor later than the commit.
        self._commit_authorization(repo, rel, "2027-06-07T00:00:00Z", "2027-06-06T00:00:00Z")
        github.comments = [self._approve(repo, rel, 2, "2027-06-08T00:00:00Z")]
        # Committing the file again also rewrites it.
        self.assertEqual(
            self._entry_errors(repo), {"authorized_at_after_commit", "authorization_history_rewritten"}
        )

    def test_verify_git_commit_refuses_an_older_authorization_brought_back(self) -> None:
        repo, github = self._init_approved_repo()
        rel = vba.canonical_relative_path("B-05")
        old = self._commit_authorization(repo, rel, "2027-06-01T00:00:00Z", "2027-06-01T00:00:00Z")
        old_bytes = (repo / rel).read_bytes()
        first = self._approve(repo, rel, 1, "2027-06-01T00:00:00Z")
        self._commit_authorization(repo, rel, "2027-06-02T00:00:00Z", "2027-06-02T00:00:00Z")
        github.comments = [first, self._approve(repo, rel, 2, "2027-06-02T00:00:00Z")]
        # The newer bytes are approved, but the file was rewritten: the run refuses it.
        code, stdout, _ = self.run_cli("--repo-root", str(repo), "--verify-git-commit")
        report = json.loads(stdout)
        self.assertEqual(code, 1, stdout)
        self.assertEqual(error_codes(report["files"][0]["errors"]), {"authorization_history_rewritten"})
        self.assertEqual(error_codes(report["collection_errors"]), {"authorization_history_rewritten"})
        self.assertIn("approval_digest_mismatch", self._entry_errors(repo, "--commit", old, str(repo / rel)))
        (repo / rel).write_bytes(old_bytes)
        self._git(repo, "commit", "-am", "Go back", when="2027-06-03T00:00:00Z")
        self.assertEqual(self._entry_errors(repo), {"approval_digest_mismatch", "authorization_history_rewritten"})

    def test_verify_git_commit_refuses_when_github_cannot_be_read(self) -> None:
        repo, github = self._init_approved_repo()
        rel = vba.canonical_relative_path("B-05")
        self._commit_authorization(repo, rel, "2027-06-01T00:00:00Z", "2027-06-01T00:00:00Z")
        github.pages = {1: {"message": "Bad credentials"}}
        self.assertEqual(self._entry_errors(repo), {"approval_source_error"})

    def test_additional_edge_cases_paths_snapshots_and_malformed_parts(self) -> None:
        # Canonical path helper covers all 12 lines accurately and rejects B-11.
        self.assertEqual(
            vba.canonical_relative_path("B-01", "g0-1"),
            "eval/gate0/g0-1/budget-auth-gate0-g0-1.json",
        )
        self.assertEqual(
            vba.canonical_relative_path("B-12", "g0-2"),
            "eval/gate0/g0-2/budget-auth-gate0-g0-2.json",
        )
        self.assertEqual(
            vba.canonical_relative_path("B-10"),
            "eval/budget/budget-auth-a3-engine.json",
        )
        self.assertEqual(
            vba.canonical_relative_path("B-13"),
            "eval/budget/budget-auth-a3-first-promotion.json",
        )
        with self.assertRaises(ValueError):
            vba.canonical_relative_path("B-11")

        # File outside --repo-root fails with path_outside_root under --check-paths.
        sub_repo = self.root / "sub-repo"
        sub_repo.mkdir()
        outside_file = write_json(self.root / "outside_b05.json", make_valid_doc("B-05"))
        res_out = vba.validate_files([outside_file], repo_root=sub_repo, check_paths=True)
        self.assertFalse(res_out["valid"])
        self.assertIn("path_outside_root", error_codes(res_out["files"][0]["errors"]))

        # Nested cost_metric.price_snapshot format works, and malformed snapshot fails closed.
        nested_reg = write_json(
            self.root / "reg_with_price.json",
            {
                "cost_metric": {"price_snapshot": price_object(*FLAGSHIP)}
            },
        )
        b01_file = write_json(self.root / "b01_ok.json", make_valid_doc("B-01"))
        code, stdout, _ = self.run_cli("--price-snapshot", str(nested_reg), str(b01_file))
        self.assertEqual(code, 0, stdout)
        code, stdout, _ = self.run_cli("--expected-canary-micros", "13440000", str(b01_file))
        self.assertEqual(code, 1, stdout)
        self.assertEqual(error_codes(json.loads(stdout)["files"][0]["errors"]), {"price_snapshot_missing"})
        code, stdout, _ = self.run_cli("--expected-canary-micros", "13440001", str(b01_file))
        self.assertEqual(code, 1)
        self.assertIn(
            "canary_part_mismatch",
            error_codes(json.loads(stdout)["files"][0]["errors"]),
        )

        bad_snap = self.root / "bad_snap.json"
        bad_snap.write_text('{"input_micros_per_mtok": true, "output_micros_per_mtok": 1}', encoding="utf-8")
        code, stdout, _ = self.run_cli("--price-snapshot", str(bad_snap), str(b01_file))
        self.assertEqual(code, 1)
        self.assertIn("invalid_price_snapshot", error_codes(json.loads(stdout)["collection_errors"]))

        # Invalid --max-attempts rejected by CLI parser (exit code 2).
        for bad_m in ("0", "4", "-1", "abc"):
            code, _, _ = self.run_cli("--max-attempts", bad_m, str(b01_file))
            self.assertEqual(code, 2)

        # Non-dict part entries and empty part name rejected cleanly without crashing.
        bad_parts_entries = make_valid_doc("B-02", parts=["a0b", {"part": "", "limit_usd_micros": 1}])
        codes = error_codes(validate_doc(bad_parts_entries))
        self.assertIn("invalid_part_entry", codes)
        self.assertIn("invalid_part_name", codes)

        # Non-git directory under --verify-git-commit fails closed with git_repo_error.
        non_git = self.root / "not-a-git-repo"
        non_git_file = write_json(
            non_git / vba.canonical_relative_path("B-05"),
            make_valid_doc("B-05"),
        )
        code, stdout, _ = self.run_cli(
            "--repo-root", str(non_git), "--verify-git-commit", str(non_git_file)
        )
        self.assertEqual(code, 1)
        self.assertIn("git_repo_error", error_codes(json.loads(stdout)["files"][0]["errors"]))

        # Symlinked directory inside eval/gate0/ refused by validate_repo.
        sym_repo = self.root / "sym-dir-repo"
        real_dir = self.root / "real_outside_dir"
        write_json(real_dir / "budget-auth-gate0-g0-1.json", make_valid_doc("B-01", registration_id="g0-1"))
        (sym_repo / "eval/gate0").mkdir(parents=True)
        (sym_repo / "eval/gate0/g0-1").symlink_to(real_dir)
        sym_report = vba.validate_repo(sym_repo)
        self.assertFalse(sym_report["valid"])
        self.assertIn("unsafe_path", error_codes(sym_report["collection_errors"]))


# ----------------------------------------------------------------------
# plan2:D-79 / plan2:D-116 / plan2:D-121 / plan2:RV-95 / plan2:RV-97: reauthorization series,
# dispatch-record recomputation, part formulas and B-14.
# ----------------------------------------------------------------------
VECTOR_DIR = REPO_ROOT / "docs/phase2/norms/n9-evidence-interfaces/vectors"


def read_vectors(name: str) -> dict:
    return json.loads((VECTOR_DIR / name).read_text(encoding="utf-8"))


def meta_budget(search: int, holdout: int) -> dict:
    return {"budget_line": "B-14", "search_micros": search, "holdout_meta_micros": holdout,
            "per_group_micros": search // 9, "per_stream_meta_micros": holdout // 3}


def meta_registration(registration_id: str = "a4-20270801-a", prefix: str = "a4") -> dict:
    return {
        "schema": "rsia.meta_registration.v1",
        "registration_id": registration_id,
        "price_snapshot": price_object(*BALANCED),
        "budget": meta_budget(216_000_000, 34_000_000),
        "streams": [
            {
                "stream_seq": seq,
                "trial_id": f"{prefix}-trial-{seq}",
                "billing_scopes": {
                    name: f"{prefix}:{seq}:{name}" for name in ("fixed", "evolving", "random", "meta")
                },
            }
            for seq in range(3)
        ],
    }


def scope_items(search: int, holdout: int, prefix: str = "a4") -> list:
    items = [
        {"part": "search", "stream": s, "group": g, "billing_scope": f"{prefix}:{s}:{g}",
         "limit_usd_micros": search // 9}
        for s in range(3)
        for g in ("fixed", "evolving", "random")
    ]
    items += [
        {"part": "holdout_meta", "stream": s, "group": None, "billing_scope": f"{prefix}:{s}:meta",
         "limit_usd_micros": holdout // 3}
        for s in range(3)
    ]
    return items


def b14_doc(**overrides) -> dict:
    return make_valid_doc("B-14", **overrides)


def row(seq: int, amount: int, part=None, by: str = "usage", **overrides) -> dict:
    record = {
        "arm_run_id": "a" * 32,
        "attempt_no": 0,
        "request_seq": None,
        "authorization_seq": seq,
        "part": part,
        "settled_usd_micros": amount,
        "settled_by": by,
        "terminal_reason": "completed" if by == "usage" else "no_response",
    }
    record.update(overrides)
    return record


def seed_price_source(root: Path, doc: dict, **registration) -> None:
    """Repository source of the price snapshot a fixture cites, if absent."""
    snapshot = SNAPSHOT_OBJECTS.get(doc.get("price_snapshot_sha256"))
    line, reg = doc["budget_line"], doc.get("registration_id")
    if snapshot is None:
        return
    if line in ("B-01", "B-12"):
        rel = f"eval/gate0/{reg}/registration.json"
        body = {"registration_id": reg, "max_attempts_M": 3, "cost_metric": {"price_snapshot": snapshot}}
    elif line == "B-14":
        rel = f"eval/registrations/{reg}.json"
        body = dict(meta_registration(reg), price_snapshot=snapshot)
    elif reg is not None:
        rel = f"eval/registrations/{reg}.json"
        body = {"registration_id": reg, "cost_metric": {"price_snapshot": snapshot}}
    else:
        path = root / f"eval/price-snapshots/{digest_of(snapshot)}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(jcs_bytes(snapshot))
        return
    if not os.path.lexists(root / rel):
        write_json(root / rel, dict(body, **registration))


class _RepoCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="rsia-budget-reauth-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve() / "repo"
        self.root.mkdir()

    # helpers ----------------------------------------------------------
    def scan(self, *extra: str) -> tuple[int, dict]:
        args = ["--repo-root", str(self.root)]
        stdout = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            try:
                code = vba.main(args + list(extra))
            except SystemExit as exc:
                code = exc.code
        return code, json.loads(stdout.getvalue() or '{"files": [], "collection_errors": []}')

    def codes(self, report: dict) -> set:
        found = set(error_codes(report["collection_errors"]))
        for entry in report["files"]:
            found |= set(error_codes(entry["errors"]))
        return found

    def assert_rejected(self, code_name: str, *extra: str) -> dict:
        code, report = self.scan(*extra)
        self.assertEqual(code, 1, report)
        self.assertIn(code_name, self.codes(report), report)
        return report

    def assert_accepted(self, *extra: str) -> dict:
        code, report = self.scan(*extra)
        self.assertEqual(code, 0, json.dumps(report, indent=1))
        return report

    def seed(self, doc: dict, **registration) -> None:
        seed_price_source(self.root, doc, **registration)

    def put(self, doc: dict, *, renewal: bool | None = None, seed: bool = True) -> Path:
        seq = doc["authorization_seq"]
        rel = vba.canonical_relative_path(
            doc["budget_line"], doc["registration_id"], seq,
            same_registration_renewal=seq > 1 if renewal is None else renewal,
        )
        if seed:
            self.seed(doc)
        return write_json(self.root / rel, doc)

    def renew(self, previous: Path, line: str, seq: int, *, settled: int, reserve: int = 0, **overrides) -> dict:
        return make_valid_doc(
            line,
            authorization_seq=seq,
            supersedes_authorization_sha256=hashlib.sha256(previous.read_bytes()).hexdigest(),
            prior_settled_usd_micros=settled,
            prior_open_reserve_usd_micros=reserve,
            **overrides,
        )

    def records(self, rel_dir: str, rows: list) -> Path:
        path = self.root / rel_dir / "dispatches.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        numbered, counts = [], {}
        for item in rows:
            if item["request_seq"] is None:
                item = dict(item, request_seq=counts.get(item["arm_run_id"], 0))
            counts[item["arm_run_id"]] = item["request_seq"] + 1
            numbered.append(item)
        path.write_text("".join(json.dumps(r) + "\n" for r in numbered), encoding="utf-8")
        return path

    def b05_series(self, rows: list | None, *, settled: int = 7, reserve: int = 3, **overrides) -> None:
        first = self.put(make_valid_doc("B-05", limit_usd_micros=1_000_000))
        self.put(self.renew(first, "B-05", 2, settled=settled, reserve=reserve, limit_usd_micros=1_000_000, **overrides))
        if rows is not None:
            self.records("reports/budget/B-05", rows)

    def git_repo(self, manifest: object) -> BudgetGitHub:
        github = BudgetGitHub(lambda: self.root)
        patcher = patch.object(vba.owner_approval, "_run_gh", github)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.git("init", "--initial-branch=main")
        self.git("symbolic-ref", "refs/remotes/origin/main", "refs/heads/main")
        if manifest is not None:
            write_json(self.root / "governance/plan2-manifest.json", manifest)
        return github

    def git(self, *args: str, when: str = DEFAULT_TS) -> str:
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull,
                   GIT_AUTHOR_DATE=when, GIT_COMMITTER_DATE=when)
        identity = ["-c", "user.name=RSIA Test", "-c", "user.email=test@example.test"]
        return subprocess.run(["git", *identity, *args], cwd=str(self.root), env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, check=True).stdout.strip()

    def commit(self, when: str = DEFAULT_TS) -> None:
        self.git("add", "-A", when=when)
        self.git("commit", "-m", "Fixture", when=when)

    def approve_all(self, github: FakeGitHub, *rels: str) -> None:
        head = self.git("rev-parse", "HEAD")
        github.comments = [
            comment(
                f"RSIA approve file {rel} commit {head} sha256 "
                f"{hashlib.sha256((self.root / rel).read_bytes()).hexdigest()}",
                number, "2027-06-09T00:00:00Z",
            )
            for number, rel in enumerate(rels, 1)
        ]


class ReauthorizationTests(_RepoCase):
    GOOD_ROWS = [row(1, 7), row(1, 3, by="reserve"), row(2, 999)]

    # plan2:D-79 item 5 ------------------------------------------------
    def test_new_fields_are_required(self) -> None:
        for key in (
            "authorization_seq",
            "supersedes_authorization_sha256",
            "prior_settled_usd_micros",
            "prior_open_reserve_usd_micros",
            "billing_scopes",
        ):
            with self.subTest(key=key):
                doc = make_valid_doc("B-05")
                del doc[key]
                self.assertIn("missing_keys", error_codes(vba.validate_authorization_document(doc)))

    def test_new_field_types(self) -> None:
        cases = [
            ("authorization_seq", (0, -1, True, 1.0, "1", None), "invalid_authorization_seq"),
            ("prior_settled_usd_micros", (-1, False, 0.0, "0", None), "invalid_prior_amount"),
            ("prior_open_reserve_usd_micros", (-1, True, 0.5, None), "invalid_prior_amount"),
            ("supersedes_authorization_sha256", ("A" * 64, "a" * 63, 1, ""), "supersedes_digest"),
        ]
        for field, values, code_name in cases:
            for value in values:
                with self.subTest(field=field, value=value):
                    doc = make_valid_doc("B-05", **{field: value})
                    self.assertIn(code_name, error_codes(vba.validate_authorization_document(doc)))

    def test_first_authorization_has_no_predecessor(self) -> None:
        for field, value, code_name in (
            ("supersedes_authorization_sha256", HEX_A, "supersedes_digest"),
            ("prior_settled_usd_micros", 1, "prior_totals"),
            ("prior_open_reserve_usd_micros", 1, "prior_totals"),
        ):
            with self.subTest(field=field):
                doc = make_valid_doc("B-05", **{field: value})
                self.assertIn(code_name, error_codes(vba.validate_authorization_document(doc)))

    def test_valid_renewal_and_only_newest_is_effective(self) -> None:
        self.b05_series(self.GOOD_ROWS)
        report = self.assert_accepted()
        effective = {e["authorization_seq"]: e["effective"] for e in report["files"]}
        self.assertEqual(effective, {1: False, 2: None})  # offline releases nothing
        sources = {e["authorization_seq"]: e["prior_totals_source"] for e in report["files"]}
        self.assertEqual(sources, {1: "first", 2: "dispatch_records"})

    def test_sequence_gap_and_missing_predecessor(self) -> None:
        first = self.put(make_valid_doc("B-05", limit_usd_micros=5))
        third = self.put(self.renew(first, "B-05", 3, settled=0, limit_usd_micros=5))
        self.records("reports/budget/B-05", [])
        self.assert_rejected("seq_contiguous")
        first.unlink()
        self.assert_rejected("prior_files_supplied")
        code, report = self.scan(str(third))
        self.assertEqual(code, 1)
        self.assertIn("prior_files_supplied", self.codes(report))

    def test_two_files_with_the_same_seq(self) -> None:
        first = self.put(make_valid_doc("B-05", limit_usd_micros=5))
        second = self.renew(first, "B-05", 2, settled=0, limit_usd_micros=5)
        path = self.put(second)
        write_json(path.with_name("budget-auth-a1-gold-other.json"), dict(second, limit_usd_micros=6))
        self.records("reports/budget/B-05", [])
        self.assert_rejected("single_effective")

    def test_wrong_previous_digest_covers_byte_changes(self) -> None:
        self.b05_series(self.GOOD_ROWS)
        first = self.root / "eval/budget/budget-auth-a1-gold.json"
        first.write_bytes(first.read_bytes() + b"\n")
        self.assert_rejected("supersedes_digest")

    def test_settled_total_may_not_decrease(self) -> None:
        first = self.put(make_valid_doc("B-05", limit_usd_micros=5))
        second = self.put(self.renew(first, "B-05", 2, settled=7, limit_usd_micros=5))
        self.put(self.renew(second, "B-05", 3, settled=6, limit_usd_micros=5))
        self.records("reports/budget/B-05", [row(1, 6)])
        # The third file is right; the second declared too much and is superseded.
        self.assert_accepted()
        self.records("reports/budget/B-05", [row(1, 8)])
        self.assert_rejected("prior_totals")

    def test_cumulative_amount_over_line_cap(self) -> None:
        cap = vba.BUDGET_LINE_CAPS["B-05"]
        first = self.put(make_valid_doc("B-05", limit_usd_micros=cap))
        self.records("reports/budget/B-05", [row(1, 7), row(1, 3, by="reserve")])
        second = self.renew(first, "B-05", 2, settled=7, reserve=3, limit_usd_micros=cap - 10)
        path = self.put(second)
        self.assert_accepted()
        write_json(path, dict(second, limit_usd_micros=cap - 9))
        self.assert_rejected("cumulative_cap")

    def test_renewal_file_names(self) -> None:
        self.assertEqual(vba.canonical_relative_path("B-05", None, 2), "eval/budget/budget-auth-a1-gold-s2.json")
        self.assertEqual(
            vba.canonical_relative_path("B-01", "g0-1", 2, same_registration_renewal=True),
            "eval/gate0/g0-1/budget-auth-gate0-g0-1-s2.json",
        )
        self.assertEqual(
            vba.canonical_relative_path("B-01", "g0-1", 2),
            "eval/gate0/g0-1/budget-auth-gate0-g0-1.json",
        )
        first = self.put(make_valid_doc("B-05", limit_usd_micros=5))
        write_json(first.with_name("budget-auth-a1-gold-s3.json"), self.renew(first, "B-05", 2, settled=0, limit_usd_micros=5))
        self.records("reports/budget/B-05", [])
        self.assert_rejected("non_canonical_path")

    def gate0_series(self, second_registration: str) -> None:
        # A renewal of the same registration takes what is left of smoke; a new registration does not.
        same = second_registration == "g0-20270115-a"
        smoke = 15_000_000 - (11 if same else 0)
        first = self.put(make_valid_doc("B-01"))
        renewed = self.renew(
            first, "B-01", 2, settled=11, reserve=0,
            registration_id=second_registration, limit_usd_micros=700_000_000,
            parts=[
                {"part": "smoke", "limit_usd_micros": smoke},
                {"part": "pilot", "limit_usd_micros": 120_000_000},
                {"part": "canary", "limit_usd_micros": 13_440_000},
                {"part": "main", "limit_usd_micros": 566_560_000 - smoke},
            ],
        )
        self.put(renewed, renewal=same)
        self.records("reports/gate0/g0-20270115-a", [row(1, 11, part="smoke")])

    def test_gate0_renewal_of_the_same_registration(self) -> None:
        self.gate0_series("g0-20270115-a")
        self.assert_accepted()

    def test_gate0_reregistration_keeps_plain_name(self) -> None:
        self.gate0_series("g0-20270301-b")
        self.assert_accepted()

    def test_one_registration_id_cannot_serve_two_series(self) -> None:
        self.put(make_valid_doc("B-06"))
        self.put(make_valid_doc("B-08", registration_id="a2-l1-20270520-a"))
        self.assert_rejected("duplicate_registration_id")

    # plan2:D-121 dispatch records -------------------------------------
    def test_dispatch_totals_must_match(self) -> None:
        for settled, reserve in ((8, 3), (7, 2), (10, 0)):
            with self.subTest(settled=settled, reserve=reserve):
                self.b05_series(self.GOOD_ROWS, settled=settled, reserve=reserve)
                self.assert_rejected("prior_totals")

    def test_dispatch_rows_in_any_order(self) -> None:
        self.b05_series(list(reversed(self.GOOD_ROWS)))
        self.assert_accepted()

    def test_dispatch_records_missing_has_no_fallback(self) -> None:
        self.b05_series(None, settled=0, reserve=0)
        self.assert_rejected("dispatch_records_missing")

    def test_dispatch_records_need_a_repo_root(self) -> None:
        self.b05_series(self.GOOD_ROWS)
        files = sorted(str(p) for p in (self.root / "eval/budget").iterdir())
        result = vba.validate_files(files)
        self.assertFalse(result["valid"])
        self.assertIn("dispatch_records_missing", self.codes(result))

    def test_dispatch_records_of_another_line_do_not_count(self) -> None:
        self.b05_series(None)
        self.records("reports/budget/B-03", self.GOOD_ROWS)
        self.assert_rejected("dispatch_records_missing")

    def test_row_filed_under_the_wrong_registration(self) -> None:
        self.gate0_series("g0-20270301-b")
        path = self.root / "reports/gate0/g0-20270115-a/dispatches.jsonl"
        first = self.root / "eval/gate0/g0-20270115-a/budget-auth-gate0-g0-20270115-a.json"
        second = self.root / "eval/gate0/g0-20270301-b/budget-auth-gate0-g0-20270301-b.json"
        third = self.renew(second, "B-01", 3, settled=11, registration_id="g0-20270301-b",
                           limit_usd_micros=700_000_000,
                           parts=json.loads(second.read_text())["parts"])
        self.put(third)
        self.records("reports/gate0/g0-20270301-b", [])
        self.assert_accepted()
        path.write_text(json.dumps(row(2, 0, part="smoke", request_seq=0)) + "\n")
        self.assertTrue(first.exists())
        self.assert_rejected("invalid_dispatch_record")

    def test_dispatch_row_part_must_belong_to_releasing_authorization(self) -> None:
        self.b05_series([row(1, 7, part="smoke"), row(1, 3, by="reserve")])
        self.assert_rejected("part_not_in_authorization")

    def test_malformed_dispatch_rows(self) -> None:
        def line(seq: int, amount: int, **overrides) -> str:
            # A row that is well numbered, so that only the named fault can refuse it.
            return json.dumps(row(seq, amount, **{"request_seq": 2, **overrides})) + "\n"

        def without(key: str) -> str:
            record = row(1, 0, request_seq=2)
            del record[key]
            return json.dumps(record) + "\n"

        good = line(1, 7, request_seq=0) + line(1, 3, request_seq=1, by="reserve")
        bad = {
            "no_seq": without("authorization_seq"),
            "no_part": without("part"),
            "duplicate_key": line(1, 0)[:-2] + ',"authorization_seq":2}\n',
            "bool_amount": line(1, True),
            "float_amount": line(1, 1.0),
            "negative": line(1, -1),
            "bool_seq": line(True, 0),
            "zero_seq": line(0, 0),
            "bool_request_seq": line(1, 0, request_seq=True),
            "float_request_seq": line(1, 0, request_seq=2.0),
            "settled_by": line(1, 0, by="other"),
            "terminal_pairing": line(1, 0, terminal_reason="usage_incomplete"),
            "http_error_charged": line(1, 5, terminal_reason="http_error"),
            "arm_run_id": line(1, 0, request_seq=0, arm_run_id="../x"),
            "array": "[]\n",
            "blank_line": "\n",
            "nan": '{"authorization_seq": NaN}\n',
            "deep": "[" * 100_000 + "\n",
        }
        self.b05_series([])
        path = self.root / "reports/budget/B-05/dispatches.jsonl"
        path.write_text(good + line(1, 0), encoding="utf-8")
        self.assert_accepted()
        for name, extra in bad.items():
            with self.subTest(name=name):
                path.write_text(good + extra, encoding="utf-8")
                self.assert_rejected("invalid_dispatch_record")
        path.write_bytes(b"\xff\xfe\n")
        self.assert_rejected("invalid_dispatch_record")
        path.write_text(good + line(1, 10), encoding="utf-8")
        self.assert_rejected("prior_totals")

    def test_dispatch_records_symlink_and_path_escape(self) -> None:
        self.b05_series(None)
        outside = self.root.parent / "outside"
        outside.mkdir()
        (outside / "dispatches.jsonl").write_text(
            "".join(json.dumps(r) + "\n" for r in self.GOOD_ROWS), encoding="utf-8"
        )
        (self.root / "reports/budget").mkdir(parents=True)
        (self.root / "reports/budget/B-05").symlink_to(outside)
        self.assert_rejected("unsafe_path")
        (self.root / "reports/budget/B-05").unlink()
        (self.root / "reports/budget/B-05").mkdir()
        (self.root / "reports/budget/B-05/dispatches.jsonl").symlink_to(outside / "dispatches.jsonl")
        self.assert_rejected("unsafe_path")

    # plan2:D-79 item 4 part formulas and item 6 counterexamples ---------
    def test_parts_must_equal_formula(self) -> None:
        base = make_valid_doc("B-01")
        for name, values in {
            "pilot_115_56_main_576": (15_000_000, 115_560_000, 13_440_000, 576_000_000),
            "pilot_one_low": (15_000_000, 119_999_999, 13_440_000, 571_560_001),
            "smoke_one_low": (14_999_999, 120_000_000, 13_440_000, 571_560_001),
            "canary_one_low": (15_000_000, 120_000_000, 13_439_999, 571_560_001),
        }.items():
            with self.subTest(name=name):
                parts = [{"part": p, "limit_usd_micros": v} for p, v in zip(("smoke", "pilot", "canary", "main"), values)]
                self.put(dict(base, parts=parts, limit_usd_micros=sum(values)))
                self.assert_rejected("part_formula_mismatch")

    def test_price_snapshot_is_required_and_bound(self) -> None:
        self.put(make_valid_doc("B-07"), seed=False)
        self.assert_rejected("price_snapshot_missing")
        path = self.root / "eval/registrations/a2-l2-20270601-a.json"
        body = {"registration_id": "a2-l2-20270601-a", "cost_metric": {"price_snapshot": price_object(*FLAGSHIP)}}
        write_json(path, body)
        self.assert_accepted()
        body["cost_metric"]["price_snapshot"]["output_micros_per_mtok"] += 1
        write_json(path, body)
        self.assert_rejected("price_snapshot_sha256_mismatch")
        write_json(path, dict(body, registration_id="a2-l2-other"))
        self.assert_rejected("invalid_registration_file")

    def test_two_tiers_quoting_one_page_digest_validate_together(self) -> None:
        for line, reg, prices in (("B-07", "r-flag", FLAGSHIP), ("B-09", "r-balanced", BALANCED)):
            snapshot = dict(price_object(*prices), sha256=HEX_A)
            canary = vba.compute_canary_limit_usd_micros(*prices)
            doc = make_valid_doc(
                line, registration_id=reg, price_snapshot_sha256=digest_of(snapshot),
                parts=[{"part": "canary", "limit_usd_micros": canary},
                       {"part": "arms", "limit_usd_micros": 1_080_000_000 - canary}])
            write_json(self.root / f"eval/registrations/{reg}.json",
                       {"registration_id": reg, "cost_metric": {"price_snapshot": snapshot}})
            self.put(doc)
        self.assert_accepted()

    def test_unregistered_lines_read_a_content_addressed_snapshot(self) -> None:
        self.put(make_valid_doc("B-05"), seed=False)
        self.assertEqual(self.assert_accepted()["files"][0]["price_snapshot"], "not_checked")
        path = self.root / f"eval/price-snapshots/{FLAG_SHA}.json"
        path.parent.mkdir(parents=True)
        path.write_bytes(jcs_bytes(price_object(*FLAGSHIP)))
        self.assertEqual(self.assert_accepted()["files"][0]["price_snapshot"], "matched_repository")
        for bad in (jcs_bytes(price_object(*FLAGSHIP)) + b"\n", jcs_bytes(price_object(*BALANCED))):
            path.write_bytes(bad)
            self.assert_rejected("invalid_price_snapshot")

    def test_snapshot_under_the_budget_directory_is_refused(self) -> None:
        self.put(make_valid_doc("B-05"))
        write_json(self.root / "eval/budget/price.json", price_object(*FLAGSHIP))
        self.assert_rejected("missing_keys")

    def test_supplied_snapshot_must_agree_with_the_repository(self) -> None:
        self.put(make_valid_doc("B-07"))
        same = write_json(self.root.parent / "same.json", price_object(*FLAGSHIP))
        self.assert_accepted("--price-snapshot", str(same))
        other = write_json(self.root.parent / "other.json", price_object(3_000_000, 15_000_000))
        self.assert_rejected("price_snapshot_conflict", "--price-snapshot", str(other))

    def test_jcs_digest_equals_the_registration_validator(self) -> None:
        spec = importlib.util.spec_from_file_location("gate0", REPO_ROOT / "eval/gate0/rsia-gate0-validate.py")
        gate0 = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gate0)
        value = {"b": [1, "\u00e9\n\u007f\u001f\\\"", None, True], "a": {"\U0001f600": 2, "\uffff": 3}}
        self.assertEqual(vba.price_snapshot_digest(value), gate0.jcs_sha256(value))
        for bad in ({"a": 1.5}, {"a": 2**53}):
            with self.assertRaises(ValueError):
                vba.price_snapshot_digest(bad)

    def test_price_source_must_be_committed_with_the_authorization(self) -> None:
        github = self.git_repo(None)
        rel = "eval/budget/budget-auth-a1-gold.json"
        self.put(make_valid_doc("B-05"), seed=False)
        self.commit()
        self.seed(make_valid_doc("B-05"))
        self.commit("2027-06-02T00:00:00Z")
        self.approve_all(github, rel)
        self.assert_rejected("price_source_late", "--verify-git-commit")

    def test_unknown_price_tier_is_refused(self) -> None:
        other = price_object(3_000_000, 15_000_000)
        doc = make_valid_doc(
            "B-07", price_snapshot_sha256=digest_of(other),
            parts=[{"part": "canary", "limit_usd_micros": 10_080_000},
                   {"part": "arms", "limit_usd_micros": 1_069_920_000}])
        write_json(self.root / "eval/registrations/a2-l2-20270601-a.json",
                   {"registration_id": "a2-l2-20270601-a", "cost_metric": {"price_snapshot": other}})
        self.put(doc)
        self.assert_rejected("price_tier_unknown")

    # plan2:D-79 F2(b) (ii) --------------------------------------------
    def test_c_cap_times_480_within_main(self) -> None:
        self.put(make_valid_doc("B-01"))
        caps = {
            "schema": "rsia.gate0_caps.v1", "registration_id": "g0-20270115-a", "cap_in": 1, "cap_out": 1,
            "c_cap_usd_micros": 1_100_000, "pilot_outcomes_sha256": HEX_A,
        }
        path = write_json(self.root.parent / "caps.json", caps)
        self.assertEqual(self.assert_accepted("--caps", str(path))["files"][0]["c_cap_check"], "passed")
        write_json(path, dict(caps, c_cap_usd_micros=1_200_000))
        self.assertEqual(self.assert_accepted("--caps", str(path))["files"][0]["c_cap_check"], "exceeds_main")
        for bad in (dict(caps, c_cap_usd_micros=True), dict(caps, c_cap_usd_micros=-100_000),
                    dict(caps, c_cap_usd_micros=100_001), dict(caps, extra=1),
                    dict(caps, registration_id="g0-unrelated")):
            with self.subTest(bad=bad):
                write_json(path, bad)
                self.assert_rejected("invalid_caps", "--caps", str(path))

    def test_require_caps_needs_a_repository(self) -> None:
        path = write_json(self.root / "b.json", make_valid_doc("B-05"))
        stderr = io.StringIO()
        with redirect_stderr(stderr), self.assertRaises(SystemExit) as caught:
            vba.main(["--require-caps", "g0-20270115-a", str(path)])
        self.assertEqual(caught.exception.code, 2)

    # plan2:D-79 item 5, plan2:D-121 -----------------------------------
    def test_dispatch_records_must_be_committed_no_later_than_renewal(self) -> None:
        github = self.git_repo(None)
        rels = ("eval/budget/budget-auth-a1-gold.json", "eval/budget/budget-auth-a1-gold-s2.json")
        first = self.put(make_valid_doc("B-05", limit_usd_micros=100))
        self.commit()
        records = self.records("reports/budget/B-05", [row(1, 7)])
        self.put(self.renew(first, "B-05", 2, settled=7, limit_usd_micros=100))
        self.commit()
        self.approve_all(github, *rels)
        self.assert_accepted("--verify-git-commit")
        # a later row of the new authorization does not disturb the check
        records.write_text(records.read_text() + json.dumps(row(2, 1, arm_run_id="b" * 32, request_seq=0)) + "\n")
        self.assert_rejected("git_working_tree_drift", "--verify-git-commit")
        self.commit("2027-06-02T00:00:00Z")
        self.approve_all(github, *rels)
        self.assert_accepted("--verify-git-commit")
        # an earlier-seq row that arrives after the renewal is refused
        records.write_text(records.read_text() + json.dumps(row(1, 0, arm_run_id="c" * 32, request_seq=0)) + "\n")
        self.commit("2027-06-03T00:00:00Z")
        self.approve_all(github, *rels)
        self.assert_rejected("dispatch_records_late", "--verify-git-commit")

    def test_dispatch_records_committed_after_renewal_are_late(self) -> None:
        github = self.git_repo(None)
        first = self.put(make_valid_doc("B-05", limit_usd_micros=100))
        self.put(self.renew(first, "B-05", 2, settled=7, limit_usd_micros=100))
        self.commit()
        self.records("reports/budget/B-05", [row(1, 7)])
        self.commit("2027-06-02T00:00:00Z")
        self.approve_all(github, "eval/budget/budget-auth-a1-gold.json", "eval/budget/budget-auth-a1-gold-s2.json")
        self.assert_rejected("dispatch_records_late", "--verify-git-commit")

    # plan2:D-105 / plan2:D-121 B-14 -----------------------------------------
    def test_b14_accepted_against_its_registration(self) -> None:
        write_json(self.root / "eval/registrations/a4-20270801-a.json", meta_registration())
        self.put(b14_doc())
        self.assert_accepted()

    def test_b14_parts_and_scopes(self) -> None:
        write_json(self.root / "eval/registrations/a4-20270801-a.json", meta_registration())
        good = b14_doc()
        uneven = scope_items(216_000_000, 34_000_000)
        uneven[0]["limit_usd_micros"] -= 1
        swapped = scope_items(216_000_000, 34_000_000)
        swapped[0]["billing_scope"], swapped[1]["billing_scope"] = swapped[1]["billing_scope"], swapped[0]["billing_scope"]
        boolean = scope_items(216_000_000, 34_000_000)
        boolean[3]["stream"] = True
        extra = scope_items(216_000_000, 34_000_000)
        extra[0]["note"] = "x"
        smoke = scope_items(216_000_000, 34_000_000)
        smoke[0]["billing_scope"] = "smoke:a:b"
        low_search = [{"part": "search", "limit_usd_micros": 215_999_999},
                      {"part": "holdout_meta", "limit_usd_micros": 34_000_001}]
        cases = [
            ({"billing_scopes": None}, "invalid_billing_scopes"),
            ({"billing_scopes": uneven}, "billing_scope_split_mismatch"),
            ({"billing_scopes": swapped}, "billing_scope_registration_mismatch"),
            ({"billing_scopes": boolean}, "invalid_billing_scopes"),
            ({"billing_scopes": extra}, "invalid_billing_scopes"),
            ({"billing_scopes": smoke}, "invalid_billing_scopes"),
            ({"parts": low_search}, "part_formula_mismatch"),
            ({"exec_profile_sha256": HEX_A}, "invalid_exec_profile_sha256"),
            ({"price_snapshot_sha256": None}, "invalid_price_snapshot_sha256"),
            ({"billing_scope": "a4:main"}, "invalid_billing_scope"),
            ({"registration_id": None}, "invalid_registration_id"),
            ({"attempt": 1}, "invalid_attempt"),
            ({"limit_usd_micros": 250_000_001}, "limit_exceeds_line_cap"),
        ]
        for overrides, code_name in cases:
            with self.subTest(code=code_name, keys=list(overrides)):
                self.put(good)
                write_json(self.root / "eval/budget/budget-auth-a4.json", dict(good, **overrides))
                self.assert_rejected(code_name)
        other = make_valid_doc("B-05", billing_scopes=scope_items(216_000_000, 34_000_000))
        self.assertIn("invalid_billing_scopes", error_codes(vba.validate_authorization_document(other)))

    def test_b14_registration_missing_or_supplementary(self) -> None:
        self.put(b14_doc(), seed=False)
        self.assert_rejected("registration_unavailable")
        path = self.root / "eval/registrations/a4-20270801-a.json"
        supplement = {"schema": "rsia.meta_registration_supplement.v1", "registration_id": "a4-20270801-a"}
        write_json(path, supplement)
        self.assert_rejected("supplement_registration_not_authorizable")
        write_json(path, meta_registration("a4-other"))
        self.assert_rejected("invalid_registration_file")
        path.unlink()
        outside = write_json(self.root.parent / "reg.json", meta_registration())
        path.symlink_to(outside)
        self.assert_rejected("unsafe_path")

    def test_skipped_recomputation_is_not_reported_as_done(self) -> None:
        first = self.put(make_valid_doc("B-05", limit_usd_micros=5))
        second = self.put(self.renew(first, "B-05", 2, settled=0, limit_usd_micros=5))
        code, report = self.scan(str(second))
        self.assertEqual(code, 1)
        self.assertEqual(report["files"][0]["prior_totals_source"], "unverified")
        self.assertEqual(report["files"][0]["canonical_path"], "eval/budget/budget-auth-a1-gold-s2.json")

    def test_registration_file_must_match_the_commit(self) -> None:
        github = self.git_repo(None)
        path = write_json(self.root / "eval/registrations/a4-20270801-a.json", meta_registration())
        self.put(b14_doc())
        self.commit()
        self.approve_all(github, "eval/budget/budget-auth-a4.json")
        self.assert_accepted("--verify-git-commit")
        path.write_text(path.read_text() + "\n", encoding="utf-8")
        self.assert_rejected("git_working_tree_drift", "--verify-git-commit")

    # plan2 vectors, read from the frozen definition files ---------------
    def test_vector_filenames(self) -> None:
        cases = read_vectors("budget-authorization.json")["filename"]
        self.assertGreater(len(cases), 0)
        for case in cases:
            with self.subTest(case=case["name"]):
                data = case["input"]
                self.assertEqual(
                    vba.renewal_path(
                        data["base_path"],
                        path_has_registration_id=data["path_has_registration_id"],
                        authorization_seq=data["authorization_seq"],
                        same_registration_renewal=data["same_registration_renewal"],
                    ),
                    case["expected"],
                )

    def test_vector_series(self) -> None:
        cases = read_vectors("budget-authorization.json")["series"]
        self.assertGreater(len(cases), 0)
        for case in cases:
            with self.subTest(case=case["name"]):
                data = case["input"]
                priors = [
                    (vba.parse_strict_json(text), hashlib.sha256(text.encode()).hexdigest())
                    for text in data["prior_files_utf8"]
                ]
                failures = vba.series_failures(
                    vba.parse_strict_json(data["target_file_utf8"]), priors,
                    line_cap=data["line_cap_usd_micros"],
                )
                expected = case["expected"]
                self.assertEqual(not failures, expected["accepted"], failures)
                if failures:
                    self.assertEqual(failures[0][0], expected["failed_check"], failures)

    def test_vector_billing_scopes(self) -> None:
        cases = read_vectors("budget-authorization.json")["billing_scopes"]["cases"]
        self.assertGreater(len(cases), 0)
        for case in cases:
            with self.subTest(case=case["name"]):
                failures = vba.billing_scope_failures(case["value"], {"search": 9000, "holdout_meta": 1500})
                self.assertEqual(not failures, case["valid"], failures)

    def test_vector_dispatch_prior(self) -> None:
        cases = read_vectors("dispatch-prior.json")["cases"]
        self.assertGreater(len(cases), 0)
        for case in cases:
            with self.subTest(case=case["name"]):
                data = case["input"]
                failures = vba.prior_dispatch_failures(
                    target_seq=data["target_seq"],
                    declared_settled=data["declared_settled"],
                    declared_open_reserve=data["declared_open_reserve"],
                    previous_file_settled=data["previous_file_settled"],
                    parts_by_seq={int(k): v for k, v in data["parts_by_seq"].items()},
                    rows=data["prior_dispatches"],
                    same_series=data["same_series"],
                )
                expected = case["expected"]
                self.assertEqual(not failures, expected["accepted"], failures)
                if failures:
                    self.assertEqual(failures[0][0], expected["failed_check"], failures)


class RulingPointTests(_RepoCase):
    """Cases the ruling asks for beside its defect list."""

    def b14_renewal(self, registration_id: str, prefix: str) -> None:
        first = self.put(b14_doc())
        self.put(self.renew(
            first, "B-14", 2, settled=0, registration_id=registration_id,
            billing_scopes=scope_items(216_000_000, 34_000_000, prefix),
            limit_usd_micros=250_000_000), renewal=True)
        if registration_id != "a4-20270801-a":
            write_json(self.root / f"eval/registrations/{registration_id}.json",
                       meta_registration(registration_id, prefix))

    def test_b14_second_file_under_the_same_registration_may_only_correct_the_first(self) -> None:
        self.b14_renewal("a4-20270801-a", "a4")
        self.assert_accepted()
        self.b14_renewal("a4-20270801-a", "a4b")
        report = self.assert_rejected("b14_correction_mismatch")
        self.assertNotIn("ledger_totals_unverified", self.codes(report))

    def test_b14_second_file_under_a_new_registration_needs_a_reading(self) -> None:
        self.b14_renewal("a4-20270901-b", "a4b")
        report = self.assert_rejected("ledger_readout_missing")
        self.assertEqual(self.codes(report), {"ledger_readout_missing"})
        self.assertIn("eval/budget/budget-auth-a4-s2.json", [e["path"] for e in report["files"]])

    def test_b10_renewal_needs_a_new_billing_scope(self) -> None:
        first = self.put(make_valid_doc("B-10", billing_scope="a3:e1", limit_usd_micros=100))
        second = self.renew(first, "B-10", 2, settled=0, billing_scope="a3:e1", limit_usd_micros=100)
        self.put(second)
        self.assert_rejected("duplicate_billing_scope")
        self.put(dict(second, billing_scope="a3:e2"))
        self.assertNotIn("duplicate_billing_scope", self.codes(self.assert_rejected("ledger_readout_missing")))

    def test_one_registration_cannot_serve_b01_and_b12(self) -> None:
        first = self.put(make_valid_doc("B-01", registration_id="g0-x"))
        doc = make_valid_doc(
            "B-12", registration_id="g0-x", authorization_seq=2, supersedes_authorization_sha256=HEX_A)
        write_json(self.root / "eval/gate0/g0-x/budget-auth-gate0-g0-x-s2.json", doc)
        report = self.assert_rejected("duplicate_registration_id")
        self.assertIn("more than one", json.dumps(report["collection_errors"]))
        self.assertTrue(first.exists())

    def test_newer_file_removed_from_the_working_tree_is_noticed(self) -> None:
        github = self.git_repo(None)
        self.b05_series([row(1, 7), row(1, 3, by="reserve")])
        self.commit()
        first = "eval/budget/budget-auth-a1-gold.json"
        self.approve_all(github, first)
        (self.root / "eval/budget/budget-auth-a1-gold-s2.json").unlink()
        self.assert_rejected("git_working_tree_drift", "--verify-git-commit", str(self.root / first))

    def test_unreadable_file_beside_a_single_file_fails_closed(self) -> None:
        path = self.put(make_valid_doc("B-05"))
        (self.root / "eval/budget/budget-auth-a3-engine.json").write_text("{", encoding="utf-8")
        self.assert_rejected("unreadable_series_context", str(path))


class RulingDefectTests(_RepoCase):
    """Trigger inputs of the defects listed in the ruling on the earlier local commit."""

    def test_defect_02_a_superseded_file_given_alone_is_not_effective(self) -> None:
        self.b05_series([row(1, 7), row(1, 3, by="reserve")])
        first = self.root / "eval/budget/budget-auth-a1-gold.json"
        code, report = self.scan(str(first))
        self.assertEqual(code, 1, report)
        self.assertIs(report["files"][0]["effective"], False)
        newest = self.root / "eval/budget/budget-auth-a1-gold-s2.json"
        code, report = self.scan(str(newest))
        self.assertEqual(code, 0, report)
        self.assertIsNone(report["files"][0]["effective"])  # not False, but offline cannot say True
        self.assertEqual(report["files"][0]["prior_totals_source"], "dispatch_records")
        report = vba.validate_files([first], price_snapshots=OLD_SNAPSHOTS)
        self.assertIsNone(report["files"][0]["effective"])

    def test_defect_03_dispatch_rows_are_unique_contiguous_and_owned(self) -> None:
        arm = "b" * 32
        cases = {
            "repeated": [row(1, 7, request_seq=0), row(1, 3, by="reserve", request_seq=1),
                         row(1, 0, request_seq=1)],
            "gap": [row(1, 7, request_seq=0), row(1, 3, by="reserve", request_seq=2)],
            "starts_at_one": [row(1, 7, request_seq=1), row(1, 3, by="reserve", request_seq=2)],
            "two_attempts": [row(1, 7), row(1, 3, by="reserve", attempt_no=1)],
            "unknown_seq": [row(1, 7), row(1, 3, by="reserve"), row(99, 500_000_000, arm_run_id=arm)],
            "current_seq_repeated": [row(1, 7), row(1, 3, by="reserve"), row(2, 1, arm_run_id=arm, request_seq=0),
                                     row(2, 1, arm_run_id=arm, request_seq=0)],
        }
        for name, rows in cases.items():
            with self.subTest(case=name):
                self.b05_series(rows)
                report = self.assert_rejected("invalid_dispatch_record")
                self.assertNotIn("dispatch_records", [e["prior_totals_source"] for e in report["files"]])

    def test_defect_03_first_file_alone_and_empty_file(self) -> None:
        self.put(make_valid_doc("B-05"))
        self.records("reports/budget/B-05", [row(1, 7, request_seq=0), row(1, 7, request_seq=0)])
        self.assert_rejected("invalid_dispatch_record")
        self.records("reports/budget/B-05", [])
        self.assert_accepted()

    def gate0_three_attempts(self, **registration) -> None:
        docs = [
            make_valid_doc("B-01", registration_id="g0-m1"),
            make_valid_doc("B-12", registration_id="g0-m2", attempt=2),
            make_valid_doc("B-12", registration_id="g0-m3", attempt=3),
        ]
        self.seed(docs[0], **registration)
        for doc in docs:
            self.put(doc)

    def test_defect_04_attempt_bound_comes_from_the_first_registration(self) -> None:
        self.gate0_three_attempts(max_attempts_M=2)
        self.assert_rejected("gate0_attempts_exceed_max")
        self.assert_rejected("gate0_attempts_exceed_max", "--max-attempts", "3")

    def test_defect_04_unreadable_bound_is_two(self) -> None:
        self.gate0_three_attempts(max_attempts_M=True)
        self.assertEqual(self.assert_rejected("gate0_attempts_exceed_max")["max_attempts_m"], 2)

    def test_defect_04_registered_bound_of_three_and_a_smaller_one(self) -> None:
        self.gate0_three_attempts(max_attempts_M=3)
        self.assert_accepted()
        self.assert_rejected("gate0_attempts_exceed_max", "--max-attempts", "2")

    def test_defect_05_b12_has_a_price_tier(self) -> None:
        cheap = price_object(1, 1)
        doc = make_valid_doc(
            "B-12", price_snapshot_sha256=digest_of(cheap),
            parts=[{"part": p, "limit_usd_micros": v} for p, v in zip(
                ("smoke", "pilot", "canary", "main"), (15_000_000, 120_000_000, 2, 584_999_998))],
        )
        errors = vba.validate_authorization_document(doc, price_snapshots={digest_of(cheap): (1, 1)})
        self.assertIn("price_tier_unknown", error_codes(errors))

    def test_defect_05_snapshot_digest_binds_the_prices(self) -> None:
        page = dict(price_object(*FLAGSHIP), sha256=HEX_A)
        one = write_json(self.root / "one.json", page)
        two = write_json(self.root / "two.json", dict(page, input_micros_per_mtok=4_000_001))
        self.assertEqual(vba.load_price_snapshot(one)[2], digest_of(page))
        self.assertNotEqual(vba.load_price_snapshot(one)[2], vba.load_price_snapshot(two)[2])

    def b01_renewal_with_caps(self, c_cap: int) -> tuple:
        small = make_valid_doc(
            "B-01", limit_usd_micros=500_000_000,
            parts=[{"part": p, "limit_usd_micros": v} for p, v in zip(
                ("smoke", "pilot", "canary", "main"), (15_000_000, 120_000_000, 13_440_000, 351_560_000))])
        first = self.put(small)
        second = self.put(self.renew(
            first, "B-01", 2, settled=0, limit_usd_micros=713_000_000,
            parts=[{"part": p, "limit_usd_micros": v} for p, v in zip(
                ("smoke", "pilot", "canary", "main"), (15_000_000, 120_000_000, 13_440_000, 564_560_000))]))
        self.records("reports/gate0/g0-20270115-a", [])
        caps = {"schema": "rsia.gate0_caps.v1", "registration_id": "g0-20270115-a", "cap_in": 1, "cap_out": 1,
                "c_cap_usd_micros": c_cap, "pilot_outcomes_sha256": HEX_A}
        return first, second, caps

    def effective_entry(self, report: dict) -> dict:
        # Offline, the newest file is the one not ruled out.
        return next(e for e in report["files"] if e["effective"] is not False)

    def test_defect_07_caps_are_not_applied_to_a_superseded_file(self) -> None:
        first, second, caps = self.b01_renewal_with_caps(900_000)
        report = vba.validate_files(
            [first, second], repo_root=self.root, price_snapshots={},
            caps={"g0-20270115-a": 900_000})
        self.assertTrue(report["valid"], report)
        self.assertEqual([e["c_cap_check"] for e in report["files"]], ["superseded_not_checked", "passed"])

    def test_defect_07_missing_caps_is_reported_and_required_mode_refuses(self) -> None:
        _, _, caps = self.b01_renewal_with_caps(900_000)
        rel = self.root / "reports/gate0/g0-20270115-a/caps.json"
        report = self.assert_accepted()
        self.assertEqual(self.effective_entry(report)["c_cap_check"], "not_checked_no_caps")
        self.assertIn("c_cap", self.effective_entry(report)["not_checked"])
        require = ("--require-caps", "g0-20270115-a")
        self.assert_rejected("caps_missing", *require)
        write_json(rel, caps)
        self.assert_accepted(*require)
        write_json(rel, dict(caps, c_cap_usd_micros=0))
        self.assert_rejected("caps_zero", *require)
        report = self.assert_accepted()
        self.assertEqual(self.effective_entry(report)["c_cap_check"], "not_checked_zero_c_cap")
        write_json(rel, dict(caps, c_cap_usd_micros=1_200_000))
        report = self.assert_accepted()
        self.assertEqual(self.effective_entry(report)["c_cap_check"], "exceeds_main")
        self.assert_rejected("c_cap_exceeds_main", *require)
        write_json(rel, dict(caps, registration_id="g0-other"))
        self.assert_rejected("invalid_caps")
        self.assert_rejected("invalid_caps", *require)

    def test_defect_07_required_registration_must_be_effective(self) -> None:
        first = self.put(make_valid_doc("B-01", registration_id="g0-old"))
        self.put(self.renew(first, "B-01", 2, settled=0, registration_id="g0-new",
                            limit_usd_micros=700_000_000,
                            parts=[{"part": p, "limit_usd_micros": v} for p, v in zip(
                                ("smoke", "pilot", "canary", "main"),
                                (15_000_000, 120_000_000, 13_440_000, 551_560_000))]), renewal=False)
        self.records("reports/gate0/g0-old", [])
        caps = {"schema": "rsia.gate0_caps.v1", "registration_id": "g0-old", "cap_in": 1, "cap_out": 1,
                "c_cap_usd_micros": 100_000, "pilot_outcomes_sha256": HEX_A}
        write_json(self.root / "reports/gate0/g0-old/caps.json", caps)
        self.assert_rejected("caps_not_effective", "--require-caps", "g0-old")
        self.assert_rejected("caps_not_effective", "--require-caps", "g0-absent")

    def test_defect_07_supplied_caps_must_agree_with_the_repository(self) -> None:
        _, _, caps = self.b01_renewal_with_caps(100_000)
        write_json(self.root / "reports/gate0/g0-20270115-a/caps.json", caps)
        other = write_json(self.root.parent / "caps.json", dict(caps, c_cap_usd_micros=200_000))
        self.assert_rejected("invalid_caps", "--caps", str(other))

    def test_defect_08_offline_scan_of_parted_lines_needs_no_arguments(self) -> None:
        for line in ("B-01", "B-02", "B-07"):
            self.put(make_valid_doc(line))
        report = self.assert_accepted()
        self.assertEqual({e["price_snapshot"] for e in report["files"]}, {"matched_repository"})
        self.assertIn("approval_comment", report["files"][0]["not_checked"])

    def test_defect_09_one_price_page_may_quote_two_tiers(self) -> None:
        paths = [write_json(self.root / f"{n}.json", dict(price_object(*p), sha256=HEX_A))
                 for n, p in (("flag", FLAGSHIP), ("balanced", BALANCED))]
        self.assertEqual(sorted(vba.load_price_snapshots(paths).values()), [BALANCED, FLAGSHIP])

    def b12_flagship(self, **overrides) -> dict:
        parts = [{"part": p, "limit_usd_micros": v} for p, v in zip(
            ("smoke", "pilot", "canary", "main"), (15_000_000, 120_000_000, 13_440_000, 576_000_000))]
        return make_valid_doc("B-12", limit_usd_micros=724_440_000, parts=parts, **overrides)

    def test_defect_10_b12_has_its_own_flagship_cap(self) -> None:
        def check(lines, **overrides) -> set:
            return error_codes(vba.validate_authorization_document(
                self.b12_flagship(**overrides), price_snapshots=dict(OLD_SNAPSHOTS),
                flagship_lines=frozenset(lines)))

        self.assertEqual(check({"B-12"}), set())
        self.assertEqual(check({"B-01"}), {"limit_exceeds_line_cap"})
        self.assertEqual(check(set()), {"limit_exceeds_line_cap"})
        self.assertIn("price_tier_unknown", error_codes(vba.validate_authorization_document(
            self.b12_flagship(), price_snapshots={FLAG_SHA: (3_000_000, 15_000_000)},
            flagship_lines=frozenset({"B-12"}))))


class RepositoryWideTests(_RepoCase):
    """Checks that reach beyond the files named on the command line."""

    B13 = "eval/budget/budget-auth-a3-first-promotion.json"
    FIRST = "eval/budget/budget-auth-a1-gold.json"
    SECOND = "eval/budget/budget-auth-a1-gold-s2.json"
    ROWS = [row(1, 7), row(1, 3, by="reserve")]

    def test_duplicate_billing_scope_of_another_file_is_found(self) -> None:
        self.put(make_valid_doc("B-10", billing_scope="a3:x"))
        self.put(make_valid_doc("B-13", billing_scope="a3:x"))
        for extra in ((), ("--check-series",)):
            report = self.assert_rejected("duplicate_billing_scope", str(self.root / self.B13), *extra)
            self.assertTrue(report["series_checked"])

    def test_duplicate_registration_id_of_another_file_is_found(self) -> None:
        path = self.put(make_valid_doc("B-06"))
        self.put(make_valid_doc("B-08", registration_id="a2-l1-20270520-a"))
        self.assert_rejected("duplicate_registration_id", str(path))

    def test_faults_among_other_files_only_are_not_reported(self) -> None:
        self.put(make_valid_doc("B-10", billing_scope="a3:x"))
        self.put(make_valid_doc("B-13", billing_scope="a3:x"))
        self.put(make_valid_doc("B-05"))
        self.assert_accepted(str(self.root / self.FIRST))

    def test_b12_alone_counts_the_b01_of_the_repository(self) -> None:
        self.put(make_valid_doc("B-01"))
        path = self.put(make_valid_doc("B-12", registration_id="g0-b"))
        self.assert_accepted(str(path), "--check-series")

    def test_price_message_names_the_repository_source(self) -> None:
        path = self.put(make_valid_doc("B-07"))
        source = self.root / "eval/registrations/a2-l2-20270601-a.json"
        body = json.loads(source.read_text())
        body["cost_metric"]["price_snapshot"]["output_micros_per_mtok"] += 1
        write_json(source, body)
        report = self.assert_rejected("price_snapshot_sha256_mismatch", str(path))
        messages = [e["message"] for e in report["files"][0]["errors"] if e["code"] == "price_snapshot_sha256_mismatch"]
        self.assertIn("eval/registrations/a2-l2-20270601-a.json", messages[0])
        self.assertNotIn("supplied", messages[0])

    def test_engine_plane_renewals_need_a_ledger_reading(self) -> None:
        for line, extra in (("B-10", {"billing_scope": "a3:e2"}), ("B-13", {"billing_scope": "a3:p2"})):
            with self.subTest(line=line):
                first = self.put(make_valid_doc(line, limit_usd_micros=100))
                self.assert_accepted()
                second = self.put(self.renew(first, line, 2, settled=0, limit_usd_micros=100, **extra))
                report = self.assert_rejected("ledger_readout_missing", str(second))
                self.assertEqual(self.codes(report), {"ledger_readout_missing"})
                self.assertIn("prior_totals", report["files"][0]["not_checked"])
                second.unlink()
                first.unlink()

    def test_superseded_file_alone_does_not_exit_zero(self) -> None:
        self.b05_series(self.ROWS)
        report = self.assert_rejected("superseded_authorization", str(self.root / self.FIRST))
        self.assertIs(report["files"][0]["effective"], False)
        self.assert_accepted()
        self.assert_accepted(str(self.root / self.FIRST), str(self.root / self.SECOND))

    def test_file_outside_the_repository_has_unknown_effect(self) -> None:
        first = self.put(make_valid_doc("B-05", limit_usd_micros=1_000_000))
        forged = write_json(self.root.parent / "forged.json",
                            self.renew(first, "B-05", 2, settled=0, limit_usd_micros=1_000_000))
        self.records("reports/budget/B-05", [])
        _, report = self.scan(str(forged))
        self.assertIsNone(report["files"][0]["effective"])
        self.assertIn("effective", report["files"][0]["not_checked"])
        _, report = self.scan(str(forged), str(first))
        self.assertIsNone(self.entry(report, self.FIRST)["effective"])  # not superseded by the outsider
        inside = write_json(self.root / "drafts/a.json", make_valid_doc("B-05"))
        first.unlink()
        _, report = self.scan(str(inside))
        self.assertIsNone(report["files"][0]["effective"])

    def test_file_outside_the_repository_cannot_satisfy_required_caps(self) -> None:
        caps = {"schema": "rsia.gate0_caps.v1", "registration_id": "g0-20270115-a", "cap_in": 1, "cap_out": 1,
                "c_cap_usd_micros": 100_000, "pilot_outcomes_sha256": HEX_A}
        self.seed(make_valid_doc("B-01"))
        write_json(self.root / "reports/gate0/g0-20270115-a/caps.json", caps)
        outside = write_json(self.root.parent / "b01.json", make_valid_doc("B-01"))
        self.assert_rejected("caps_not_effective", "--require-caps", "g0-20270115-a", str(outside))

    def entry(self, report: dict, rel: str) -> dict:
        return next(e for e in report["files"] if e["path"] == rel)

    def test_misnamed_authorization_files_are_errors(self) -> None:
        for name in ("eval/budget/budget-auth-a1-gold-s2.JSON", "eval/Budget/budget-auth-a1-gold-s2.json",
                     "eval/gate0/g0-x/Budget-Auth-gate0-g0-x.json", "eval/Gate0/g0-x/budget-auth-gate0-g0-x.json"):
            with self.subTest(name=name):
                first = self.put(make_valid_doc("B-05"))
                path = write_json(self.root / name, {"budget_line": "B-05"})
                self.assert_rejected("non_canonical_path")
                self.assert_rejected("non_canonical_path", str(first))
                path.unlink()
                self.assert_accepted()

    def test_wrong_budget_line_beside_the_checked_file_is_an_error(self) -> None:
        self.b05_series(self.ROWS)
        newer = self.root / self.SECOND
        good = json.loads(newer.read_text())
        for line in ("B-5", "B-03", None):
            with self.subTest(line=line):
                write_json(newer, dict(good, budget_line=line))
                self.assert_rejected("unreadable_series_context", str(self.root / self.FIRST))


class WrittenOnceTests(_RepoCase):
    """An authorization file that reached main is written once (first-parent history)."""

    FIRST = "eval/budget/budget-auth-a1-gold.json"
    OTHER = "eval/budget/budget-auth-a0b-codex.json"
    NEW = "eval/budget/budget-auth-a0b-claude-code.json"
    VERIFY = "--verify-git-commit"
    REWRITTEN = "authorization_history_rewritten"

    def start(self) -> FakeGitHub:
        self.github = self.git_repo(None)
        self.put(make_valid_doc("B-05"))
        self.put(make_valid_doc("B-03"))
        self.commit()
        return self.github

    def approve_present(self) -> None:
        self.approve_all(self.github, *sorted(
            p.relative_to(self.root).as_posix() for p in (self.root / "eval").rglob("budget-auth-*.json")
            if p.is_file()))

    def passes(self, *extra: str) -> dict:
        self.approve_present()
        return self.assert_accepted(self.VERIFY, *extra)

    def refused(self, code_name: str = REWRITTEN, *extra: str) -> dict:
        self.approve_present()
        return self.assert_rejected(code_name, self.VERIFY, *extra)

    def entry(self, report: dict, rel: str) -> dict:
        return next(e for e in report["files"] if e["path"] == rel)

    def branch(self, name: str = "side", start: str = "HEAD") -> None:
        self.git("checkout", "-q", "-b", name, start)

    def merge(self, branch: str = "side", *extra: str) -> None:
        self.git("checkout", "-q", "main")
        self.git("merge", "-q", "--no-ff", *extra, "-m", "Merge", branch)

    def rewrite(self, line: str = "B-05") -> None:
        self.put(make_valid_doc(line, authorized_at_utc="2027-05-31T00:00:00Z"))

    def test_untouched_history_passes(self) -> None:
        self.start()
        report = self.passes("--main-ref", "refs/heads/main")
        history = report["history"]
        self.assertEqual((history["basis"], history["main_ref"]), ("first_parent", "refs/heads/main"))
        self.assertEqual(history["commit"], history["main_commit"])
        self.assertIs(history["commit_is_main_head"], True)

    def test_add_then_change_on_a_branch_passes(self) -> None:
        self.start()
        self.branch()
        self.put(make_valid_doc("B-02"))
        self.commit()
        self.rewrite("B-02")
        self.commit()
        self.merge()
        self.passes()

    def test_delete_and_restore_on_a_branch_passes(self) -> None:
        self.start()
        self.branch()
        raw = (self.root / self.OTHER).read_bytes()
        (self.root / self.OTHER).unlink()
        self.commit()
        (self.root / self.OTHER).write_bytes(raw)
        self.commit()
        self.merge()
        self.passes()

    def test_a_branch_that_changes_a_file_of_main_is_refused(self) -> None:
        self.start()
        self.branch()
        self.rewrite()
        self.commit()
        self.merge()
        report = self.refused()
        self.assertIn(self.git("rev-parse", "HEAD"), json.dumps(report["history"]["violations"]))

    def test_a_branch_that_deletes_a_file_of_main_is_refused(self) -> None:
        self.start()
        self.branch()
        (self.root / self.OTHER).unlink()
        self.commit()
        self.merge()
        self.refused()

    def test_delete_and_restore_on_main_is_refused(self) -> None:
        self.start()
        raw = (self.root / self.OTHER).read_bytes()
        (self.root / self.OTHER).unlink()
        self.commit()
        (self.root / self.OTHER).write_bytes(raw)
        self.commit()
        self.refused()

    def test_renamed_on_main(self) -> None:
        self.start()
        self.git("mv", self.OTHER, "eval/kept.json")
        self.commit()
        self.refused()

    def test_type_changed_on_main(self) -> None:
        self.start()
        path = self.root / self.OTHER
        path.unlink()
        path.symlink_to("budget-auth-a1-gold.json")
        self.commit()
        path.unlink()
        self.commit()
        self.refused()

    def test_mode_changed_on_main(self) -> None:
        self.start()
        (self.root / self.OTHER).chmod(0o755)
        self.commit()
        self.refused()

    def test_gate0_replaced_registration_marks_the_new_file(self) -> None:
        self.start()
        old = self.put(make_valid_doc("B-01", registration_id="r1"))
        self.commit()
        old.unlink()
        new = self.put(make_valid_doc("B-01", registration_id="r2"))
        self.commit()
        report = self.refused()
        rel = new.relative_to(self.root).as_posix()
        self.assertIn(self.REWRITTEN, error_codes(self.entry(report, rel)["errors"]))
        self.assertEqual(self.entry(report, self.FIRST)["errors"], [])

    def test_file_that_never_reached_main_may_be_dropped(self) -> None:
        self.start()
        self.branch()
        self.put(make_valid_doc("B-02"))
        self.commit()
        self.merge("side", "-s", "ours")
        self.git("config", "log.diffMerges", "off")
        self.passes()

    def test_a_merge_that_drops_a_file_of_main_is_refused(self) -> None:
        self.start()
        self.branch()
        self.git("checkout", "-q", "main")
        self.put(make_valid_doc("B-02"))
        self.commit()
        self.git("checkout", "-q", "side")
        self.git("merge", "-q", "-s", "ours", "-m", "Drop", "main")
        self.merge()
        self.assertFalse((self.root / self.NEW).exists())
        self.refused()

    def rewritten_branch_taking_main_in(self) -> None:
        self.github = self.git_repo(None)
        write_json(self.root / "note.json", {})
        self.commit()
        self.branch("forged")
        self.rewrite()
        self.commit()
        self.git("checkout", "-q", "main")
        self.put(make_valid_doc("B-05"))
        self.commit()
        self.git("checkout", "-q", "forged")
        self.git("merge", "-q", "-s", "ours", "-m", "Take main", "main")

    def test_branch_head_that_hides_a_rewrite_is_not_on_main(self) -> None:
        self.rewritten_branch_taking_main_in()
        self.refused("commit_not_on_main")

    def test_that_branch_is_refused_once_merged(self) -> None:
        self.rewritten_branch_taking_main_in()
        self.merge("forged")
        self.refused()

    def test_unmerged_head_and_the_trial_merge(self) -> None:
        self.start()
        self.branch()
        self.put(make_valid_doc("B-02"))
        self.commit()
        self.refused("commit_not_on_main")
        self.branch("trial", "main")
        self.git("merge", "-q", "--no-ff", "-m", "Trial", "side")
        code, report = self.scan("--check-history", "HEAD")
        self.assertEqual(code, 0, report)

    def test_main_ref_and_shallow_clone(self) -> None:
        self.start()
        self.refused("main_ref_missing", "--main-ref", "refs/heads/absent")
        write_json(self.root / "note.json", {})
        self.commit()
        clone = self.root.parent / "shallow"
        self.git("clone", "-q", "--depth", "1", self.root.as_uri(), str(clone))
        self.root = clone
        self.refused("shallow_history")
        code, report = self.scan("--check-history")
        self.assertEqual(code, 1, report)
        self.assertIn("shallow_history", self.codes(report))
        self.assert_accepted()

    def test_check_history_needs_a_repository(self) -> None:
        code, report = self.scan("--check-history")
        self.assertEqual(code, 1, report)
        self.assertIn("git_history_error", self.codes(report))

    def test_scope_is_the_budget_line(self) -> None:
        self.github = self.git_repo(None)
        seven = self.put(make_valid_doc("B-07"))
        nine = self.put(make_valid_doc("B-09"))
        self.commit()
        self.rewrite("B-07")
        self.commit()
        rels = [p.relative_to(self.root).as_posix() for p in (seven, nine)]
        report = self.passes(str(nine))
        self.assertEqual([v["path"] for v in report["history"]["violations"]], rels[:1])
        self.assertEqual(report["history"]["violations"][0]["lines"], ["B-07"])
        self.assertIn(self.REWRITTEN, error_codes(self.refused(self.REWRITTEN, str(seven))["files"][0]["errors"]))
        report = self.refused()
        self.assertTrue(self.entry(report, rels[1])["valid"])
        self.assertFalse(self.entry(report, rels[0])["valid"])

    def test_unrecognised_name_counts_for_every_line(self) -> None:
        self.start()
        stray = write_json(self.root / "eval/budget/notes.json", {})
        self.commit()
        stray.unlink()
        self.commit()
        for rel in (self.FIRST, self.OTHER):
            report = self.refused(self.REWRITTEN, str(self.root / rel))
            self.assertIn(self.REWRITTEN, error_codes(report["files"][0]["errors"]))

    def test_repository_tricks_do_not_hide_history(self) -> None:
        self.start()
        self.rewrite()
        self.commit()
        self.git("config", "log.diffMerges", "off")
        self.refused()
        grafts = self.root / ".git/info/grafts"
        grafts.parent.mkdir(exist_ok=True)
        grafts.write_text(self.git("rev-parse", "HEAD") + "\n")
        self.refused()
        grafts.unlink()
        self.git("replace", "--graft", "HEAD")
        self.refused()

    def test_check_history_is_offline_and_repository_wide(self) -> None:
        self.start()

        def no_network(*args: object) -> None:
            raise AssertionError("GitHub was called")

        with patch.object(vba.owner_approval, "_run_gh", no_network):
            code, report = self.scan("--check-history")
            self.assertEqual(code, 0, report)
            self.assertEqual(report["history"]["basis"], "first_parent")
            self.rewrite()
            self.commit()
            code, report = self.scan("--check-history")
        self.assertEqual(code, 1, report)
        self.assertIn(self.REWRITTEN, self.codes(report))

    def test_without_repo_root(self) -> None:
        self.start()
        self.rewrite()
        self.commit()
        self.approve_present()
        result = vba.validate_files([self.root / self.FIRST], verify_git_commit=True,
                                    price_snapshots=dict(OLD_SNAPSHOTS))
        self.assertIn(self.REWRITTEN, self.codes(result))

class UnreadableTreeTests(_RepoCase):
    """A tree git cannot list refuses the run; it never reads as holding no authorization file."""

    FIRST = "eval/budget/budget-auth-a1-gold.json"
    SECOND = "eval/budget/budget-auth-a1-gold-s2.json"
    VERIFY = "--verify-git-commit"

    def approved_first(self) -> FakeGitHub:
        github = self.git_repo(None)
        self.put(make_valid_doc("B-05", limit_usd_micros=1_000_000))
        self.commit()
        self.approve_all(github, self.FIRST)
        return github

    @contextmanager
    def failing_tree(self, only: int | None = None) -> Iterator[list]:
        """Fail the listing of the committed authorization files: every one, or only the nth."""
        calls: list = []
        real = vba._run_git

        def run(cwd, args, **kwargs):
            if args[0] == "ls-tree" and tuple(args[-2:]) == ("eval/budget", "eval/gate0"):
                calls.append(args)
                if only in (None, len(calls)):
                    return subprocess.CompletedProcess(args, 128, b"", b"")
            return real(cwd, args, **kwargs)

        with patch.object(vba, "_run_git", run):
            yield calls

    def assert_unreadable(self, *extra: str) -> dict:
        report = self.assert_rejected("git_history_error", *extra)
        found = [e for e in report["collection_errors"] if e["code"] == "git_history_error"]
        self.assertEqual([e["source"] for e in found], [None], report)
        for entry in report["files"]:
            self.assertIsNot(entry["effective"], True, entry)
        return report

    def test_a_deleted_successor_is_not_overlooked(self) -> None:
        self.approved_first()
        self.put(self.renew(self.root / self.FIRST, "B-05", 2, settled=0, limit_usd_micros=1_000_000))
        self.commit()
        (self.root / self.SECOND).unlink()
        for named in ((), (str(self.root / self.FIRST),)):
            self.assert_rejected("git_working_tree_drift", self.VERIFY, *named)
        with self.failing_tree(only=1) as calls:
            report = self.assert_unreadable(self.VERIFY)
        self.assertTrue(calls)
        self.assertIsNone(report["files"][0]["effective"], report)

    def test_the_same_layout_is_accepted_while_git_works(self) -> None:
        self.approved_first()
        with self.failing_tree(only=0) as calls:  # counts the listings and fails none
            report = self.assert_accepted(self.VERIFY)
            self.assert_accepted("--check-history", "HEAD")
        self.assertIs(report["files"][0]["effective"], True)
        self.assertEqual(len(calls), 2)

    def test_the_check_of_entry_records_refuses(self) -> None:
        self.approved_first()
        with self.failing_tree():
            report = self.assert_unreadable("--check-history", "HEAD")
        self.assertEqual(report["history"]["violations"], [])

    def test_the_lines_of_a_rewritten_record_refuse(self) -> None:
        self.approved_first()
        path = self.records("reports/experiments/exp-1", [row(1, 7)])
        self.commit()
        path.unlink()
        self.commit()
        before = self.scan("--check-history", "HEAD")[1]
        self.assertNotIn("git_history_error", self.codes(before))
        for only, extra in ((1, ("--check-history", "HEAD")), (2, (self.VERIFY,))):
            with self.subTest(extra):
                with self.failing_tree(only=only) as calls:
                    report = self.assert_unreadable(*extra)
                self.assertGreaterEqual(len(calls), only)
                # What the history did show is still listed, on every line.
                self.assertEqual(report["history"]["violations"], before["history"]["violations"])

    def test_every_listing_failing_gives_one_error(self) -> None:
        self.approved_first()
        path = self.records("reports/experiments/exp-1", [row(1, 7)])
        self.commit()
        path.unlink()
        self.commit()
        for extra in (("--check-history", "HEAD"), (self.VERIFY,)):
            with self.subTest(extra), self.failing_tree():
                self.assert_unreadable(*extra)


class SeriesEquivalenceTests(_RepoCase):
    """Naming one file of a series gives the verdict of naming the series and of the full scan."""

    FIRST = "eval/budget/budget-auth-a1-gold.json"
    SECOND = "eval/budget/budget-auth-a1-gold-s2.json"
    THIRD = "eval/budget/budget-auth-a1-gold-s3.json"
    RECORDS = "reports/budget/B-05"
    VERIFY = "--verify-git-commit"
    UNIT = 12_000_000

    def three_files(self, fault: str | None = None) -> FakeGitHub:
        """s1 spends 12M, s2 spends 12M, s3 releases the rest of the line; one fault at most."""
        github = self.git_repo(None)
        spent = lambda seq, arm: row(seq, self.UNIT, arm_run_id=arm * 32, request_seq=0)
        late_first = {"authorized_at_utc": "2027-12-01T00:00:00Z"} if fault == "dated_after_commit" else {}
        first = self.put(make_valid_doc("B-05", limit_usd_micros=self.UNIT, **late_first),
                         seed=fault != "price_source_late")
        records = self.records(self.RECORDS, [spent(1, "a")])
        if fault == "records_of_s1_late":
            records.unlink()
        self.commit()
        second = self.renew(first, "B-05", 2, settled=self.UNIT, limit_usd_micros=self.UNIT)
        if fault == "wrong_digest":
            second["supersedes_authorization_sha256"] = HEX_A
        if fault == "wrong_prior":
            second["prior_settled_usd_micros"] = self.UNIT - 1
        if fault == "bad_member_document":
            second["approval_presence"] = "maybe"
        second = self.put(second, seed=fault != "price_source_late")
        self.commit()
        if fault == "price_source_late":
            self.seed(make_valid_doc("B-05"))
        if fault == "records_of_s1_late":
            self.records(self.RECORDS, [spent(1, "a")])
            self.commit()
        rows = [spent(1, "a"), spent(2, "b")]
        settled = 2 * self.UNIT
        if fault == "records_rewritten":
            rows, settled = [spent(2, "b")], self.UNIT
        if fault == "bad_record_row":
            rows.append(row(9, 1, arm_run_id="c" * 32, request_seq=0))
        self.records(self.RECORDS, rows)
        self.put(self.renew(second, "B-05", 3, settled=settled, limit_usd_micros=120_000_000 - settled))
        self.commit()
        if fault == "predecessor_rewritten":
            write_json(first, make_valid_doc("B-05", limit_usd_micros=self.UNIT - 1))
            self.commit()
        if fault == "predecessor_missing":
            first.unlink()
            self.commit()
        if fault == "two_files_one_seq":
            write_json(second.with_name("budget-auth-a1-gold-other.json"), json.loads(second.read_text()))
            self.commit()
        if fault == "predecessor_misnamed":
            self.git("mv", self.SECOND, "eval/budget/budget-auth-a1-gold-s9.json")
            self.commit()
        rels = sorted(p.relative_to(self.root).as_posix() for p in (self.root / "eval/budget").glob("*.json"))
        if fault == "predecessor_unapproved":
            rels.remove(self.FIRST)
        self.approve_all(github, *rels)
        if fault == "predecessor_revoked":
            github.comments.append(comment(f"RSIA revoke file {self.FIRST}", 9, "2027-07-01T00:00:00Z"))
        return github

    FAULTS = (
        "records_rewritten", "records_of_s1_late", "price_source_late", "dated_after_commit", "wrong_digest",
        "wrong_prior", "bad_member_document", "bad_record_row", "predecessor_rewritten", "predecessor_missing",
        "two_files_one_seq", "predecessor_misnamed", "predecessor_unapproved", "predecessor_revoked",
    )

    def verdict(self, *names: str) -> tuple:
        code, report = self.scan(self.VERIFY, *(str(self.root / n) for n in names))
        entry = next(e for e in report["files"] if e["path"] == self.THIRD)
        return code, entry["effective"], sorted(error_codes(entry["errors"]))

    def test_records_rewritten_after_a_renewal_refuse_the_newest_alone(self) -> None:
        self.three_files("records_rewritten")
        report = self.assert_rejected("dispatch_records_late", self.VERIFY, str(self.root / self.THIRD))
        self.assertEqual([e["path"] for e in report["files"]], [self.THIRD])
        self.assertIn(self.SECOND, json.dumps(report["files"][0]["errors"]))

    def test_one_file_the_series_and_the_full_scan_agree(self) -> None:
        base = self.root
        for fault in (None, *self.FAULTS):
            with self.subTest(fault=fault):
                self.root = base / str(fault)
                self.root.mkdir()
                self.three_files(fault)
                scan = self.verdict()
                present = [r for r in (self.FIRST, self.SECOND, self.THIRD) if (self.root / r).is_file()]
                self.assertEqual(self.verdict(self.THIRD), scan)
                self.assertEqual(self.verdict(*present), scan)
                # The revocation of a superseded file is reported, not failed on.
                self.assertEqual(scan[0], 0 if fault in (None, "predecessor_revoked") else 1, scan)

    def test_an_unapproved_superseded_file_refuses_the_newest_named_alone(self) -> None:
        github = self.git_repo(None)
        first = self.put(make_valid_doc("B-05", limit_usd_micros=self.UNIT))
        self.records(self.RECORDS, [])
        self.commit()
        self.put(self.renew(first, "B-05", 2, settled=0, limit_usd_micros=self.UNIT))
        self.commit()
        self.approve_all(github, self.SECOND)
        report = self.assert_rejected("approval_missing", self.VERIFY, str(self.root / self.SECOND))
        self.assertIn(self.FIRST, json.dumps(report["files"][0]["errors"]))
        github.comments.append(comment(f"RSIA revoke file {self.FIRST}", 9, "2027-07-01T00:00:00Z"))
        self.assert_accepted(self.VERIFY, str(self.root / self.SECOND))

    def test_a_superseded_file_named_alone_satisfies_no_required_caps(self) -> None:
        first = self.put(make_valid_doc("B-01"))
        self.put(self.renew(first, "B-01", 2, settled=0, limit_usd_micros=700_000_000, parts=[
            {"part": p, "limit_usd_micros": v} for p, v in zip(
                ("smoke", "pilot", "canary", "main"), (15_000_000, 120_000_000, 13_440_000, 551_560_000))]))
        self.records("reports/gate0/g0-20270115-a", [])
        write_json(self.root / "reports/gate0/g0-20270115-a/caps.json", {
            "schema": "rsia.gate0_caps.v1", "registration_id": "g0-20270115-a", "cap_in": 1, "cap_out": 1,
            "c_cap_usd_micros": 100_000, "pilot_outcomes_sha256": HEX_A})
        report = self.assert_rejected("caps_not_effective", "--require-caps", "g0-20270115-a", str(first))
        self.assertIn("superseded_authorization", self.codes(report))

    def test_only_the_head_of_main_says_what_is_effective(self) -> None:
        github = self.git_repo(None)
        self.put(make_valid_doc("B-05", limit_usd_micros=100))
        self.commit()
        old = self.git("rev-parse", "HEAD")
        write_json(self.root / "note.json", {})
        self.commit()
        self.git("checkout", "-q", "--detach", old)
        self.approve_all(github, self.FIRST)
        report = self.assert_accepted(self.VERIFY)
        entry = report["files"][0]
        self.assertIsNone(entry["effective"])
        self.assertIn("effective", entry["not_checked"])
        self.assertIn("effective_needs_the_head_of_main", entry["not_checked"])
        self.git("checkout", "-q", "main")
        self.approve_all(github, self.FIRST)
        entry = self.assert_accepted(self.VERIFY)["files"][0]
        self.assertIs(entry["effective"], True)
        self.assertNotIn("effective_needs_the_head_of_main", entry["not_checked"])

    def test_commit_ids_do_not_depend_on_the_log_encoding(self) -> None:
        self.git_repo(None)
        path = self.put(make_valid_doc("B-05"))
        self.commit()
        path.unlink()
        self.commit()
        self.git("config", "i18n.logOutputEncoding", "UTF-16")
        report = self.assert_rejected("authorization_history_rewritten", "--check-history")
        self.assertEqual(report["history"]["violations"][0]["commit"], self.git("rev-parse", "HEAD"))


class ApprovedManifestAndSupersededApprovalTests(_RepoCase):
    """The approval-reading part: flagship manifest and superseded files."""

    MANIFEST = "governance/plan2-manifest.json"
    FLAGSHIP_REL = "eval/budget/budget-auth-a2-l2.json"
    FIRST = "eval/budget/budget-auth-a1-gold.json"
    SECOND = "eval/budget/budget-auth-a1-gold-s2.json"

    def put_flagship(self) -> None:
        self.put(make_valid_doc(
            "B-07", limit_usd_micros=1_093_440_000,
            parts=[{"part": "canary", "limit_usd_micros": 13_440_000},
                   {"part": "arms", "limit_usd_micros": 1_080_000_000}]))

    def statements(self, github: FakeGitHub, *lines: tuple) -> None:
        head = self.git("rev-parse", "HEAD")
        found = []
        for number, (verb, rel) in enumerate(lines, 1):
            body = f"RSIA {verb} file {rel}"
            if verb == "approve":
                body += f" commit {head} sha256 {hashlib.sha256((self.root / rel).read_bytes()).hexdigest()}"
            found.append(comment(body, number, f"2027-06-{8 + number:02d}T00:00:00Z"))
        github.comments = found

    def revoked_then_reauthorized(self) -> FakeGitHub:
        github = self.git_repo(None)
        self.b05_series([row(1, 7), row(1, 3, by="reserve")])
        self.commit()
        self.statements(github, ("approve", self.FIRST), ("revoke", self.FIRST), ("approve", self.SECOND))
        return github

    def entry(self, report: dict, rel: str) -> dict:
        return next(e for e in report["files"] if e["path"] == rel)

    def test_defect_06_a_stopped_superseded_file_does_not_block_the_new_one(self) -> None:
        self.revoked_then_reauthorized()
        for extra in ((), (str(self.root / self.FIRST), str(self.root / self.SECOND))):
            with self.subTest(files=len(extra)):
                report = self.assert_accepted("--verify-git-commit", *extra)
                old = self.entry(report, self.FIRST)
                self.assertEqual([e["code"] for e in old["superseded_approval"]], ["approval_revoked"])
                self.assertIs(old["effective"], False)
                new = self.entry(report, self.SECOND)
                self.assertIsNone(new["superseded_approval"])
                self.assertIsNotNone(new["git_commit"]["approval"])

    def test_only_a_revocation_of_a_superseded_file_is_tolerated(self) -> None:
        github = self.revoked_then_reauthorized()
        self.statements(github, ("approve", self.SECOND))
        report = self.assert_rejected("approval_missing", "--verify-git-commit")
        self.assertIsNone(self.entry(report, self.FIRST)["superseded_approval"])
        self.assertIn("approval_comment", self.entry(report, self.FIRST)["not_checked"])
        self.statements(github, ("approve", self.FIRST), ("approve", self.SECOND))
        real = vba.owner_approval.verify_file
        for code in ("approval_source_error", "approval_commit_missing"):
            with self.subTest(code=code):
                def unreadable(root, commit, path, code=code):
                    if path == self.FIRST:
                        raise vba.owner_approval.ApprovalError(code, "unreadable")
                    return real(root, commit, path)

                with patch.object(vba.owner_approval, "verify_file", unreadable):
                    report = self.assert_rejected(code, "--verify-git-commit")
                self.assertIn("approval_comment", self.entry(report, self.FIRST)["not_checked"])
                self.assertNotIn("approval_comment", self.entry(report, self.SECOND)["not_checked"])

    def predecessor_replaced(self, line: str, amount: int, part: str, *, delete: bool) -> None:
        """The first file is approved and spends; then it is replaced by one the owner never saw."""
        github = self.git_repo(None)
        kind = "gate0" if line == "B-01" else "experiments"
        old = self.put(make_valid_doc(line, registration_id="r1"))
        self.records(f"reports/{kind}/r1", [row(1, amount, part=part)])
        self.commit()
        rel = old.relative_to(self.root).as_posix()
        first_head = self.git("rev-parse", "HEAD")
        first_digest = hashlib.sha256(old.read_bytes()).hexdigest()
        if delete:
            old.unlink()
            self.commit()
        forged = self.put(make_valid_doc(line, registration_id="r2"))
        new = self.put(self.renew(forged, line, 2, settled=0, registration_id="r2"))
        self.records(f"reports/{kind}/r2", [])
        self.commit()
        self.approve_all(github, new.relative_to(self.root).as_posix())
        github.comments.append(comment(
            f"RSIA approve file {rel} commit {first_head} sha256 {first_digest}", 9, "2027-06-02T00:00:00Z"))

    def test_a_rewritten_predecessor_is_refused(self) -> None:
        self.predecessor_replaced("B-07", 900_000_000, "arms", delete=False)
        self.assert_rejected("authorization_history_rewritten", "--verify-git-commit")

    def test_a_deleted_and_forged_predecessor_is_refused(self) -> None:
        self.predecessor_replaced("B-01", 570_000_000, "main", delete=True)
        self.assert_rejected("authorization_history_rewritten", "--verify-git-commit")

    def test_flagship_without_repo_root_says_why(self) -> None:
        self.git_repo({"budget_flagship_lines": ["B-07"]})
        self.put_flagship()
        self.commit()
        result = vba.validate_files([self.root / self.FLAGSHIP_REL], verify_git_commit=True,
                                    price_snapshots=dict(OLD_SNAPSHOTS))
        self.assertIn("flagship_manifest_unavailable", self.codes(result))
        self.assertIn("--repo-root", json.dumps(result))

    def test_help_names_the_tolerated_revocation(self) -> None:
        text = " ".join(vba.build_arg_parser().format_help().split())
        self.assertIn("superseded_approval", text)
        self.assertIn("each effective file is approved", text)

    def test_superseded_file_alone_is_still_refused(self) -> None:
        self.revoked_then_reauthorized()
        self.assert_rejected("approval_revoked", "--verify-git-commit", str(self.root / self.FIRST))

    def test_effective_file_is_still_checked_in_full(self) -> None:
        github = self.revoked_then_reauthorized()
        self.statements(github, ("approve", self.FIRST))
        report = self.assert_rejected("approval_missing", "--verify-git-commit")
        self.assertFalse(self.entry(report, self.SECOND)["valid"])

    def test_superseded_file_keeps_its_other_checks(self) -> None:
        github = self.git_repo(None)
        first = self.put(make_valid_doc("B-05", limit_usd_micros=100, attempt=1))
        self.put(self.renew(first, "B-05", 2, settled=0, limit_usd_micros=100))
        self.records("reports/budget/B-05", [])
        self.commit()
        self.statements(github, ("approve", self.FIRST), ("approve", self.SECOND))
        self.assert_rejected("invalid_attempt", "--verify-git-commit")

    def test_defect_08_offline_scan_reads_the_working_tree_manifest(self) -> None:
        self.put_flagship()
        self.assert_rejected("limit_exceeds_line_cap")
        write_json(self.root / self.MANIFEST, {"budget_flagship_lines": ["B-07"]})
        report = self.assert_accepted()
        self.assertIn("flagship_manifest_approval", report["files"][0]["not_checked"])
        for listed in ([], ["B-01"]):
            write_json(self.root / self.MANIFEST, {"budget_flagship_lines": listed})
            self.assert_rejected("limit_exceeds_line_cap")
        for bad in (["B-05"], ["B-07", "B-07"], "B-07"):
            with self.subTest(bad=bad):
                write_json(self.root / self.MANIFEST, {"budget_flagship_lines": bad})
                self.assert_rejected("invalid_flagship_manifest")

    def test_flagship_cap_needs_approved_manifest(self) -> None:
        github = self.git_repo({"budget_flagship_lines": ["B-07"]})
        self.put_flagship()
        self.commit()
        self.approve_all(github, self.FLAGSHIP_REL)
        self.assert_rejected("approval_missing", "--verify-git-commit")
        self.approve_all(github, self.FLAGSHIP_REL, self.MANIFEST)
        report = self.assert_accepted("--verify-git-commit")
        self.assertNotIn("flagship_manifest_approval", report["files"][0]["not_checked"])
        self.assertNotIn("flagship_manifest", report["files"][0]["not_checked"])
        for listed in ([], ["B-01"]):
            with self.subTest(listed=listed):
                write_json(self.root / self.MANIFEST, {"budget_flagship_lines": listed})
                self.commit()
                self.approve_all(github, self.FLAGSHIP_REL, self.MANIFEST)
                self.assert_rejected("limit_exceeds_line_cap", "--verify-git-commit")
        for bad in (["B-05"], ["B-07", "B-07"], "B-07"):
            with self.subTest(bad=bad):
                write_json(self.root / self.MANIFEST, {"budget_flagship_lines": bad})
                self.commit()
                self.approve_all(github, self.FLAGSHIP_REL, self.MANIFEST)
                self.assert_rejected("invalid_flagship_manifest", "--verify-git-commit")


class SupersededFileRepairTests(_RepoCase):
    """Repairing a wrong authorization that reached main: revoke it, approve the next one."""

    FIRST = "eval/budget/budget-auth-a1-gold.json"
    SECOND = "eval/budget/budget-auth-a1-gold-s2.json"
    VERIFY = "--verify-git-commit"
    LATER = "2027-06-02T00:00:00Z"

    def say(self, github: FakeGitHub, *verbs: tuple) -> None:
        head = self.git("rev-parse", "HEAD")
        found = []
        for number, (verb, rel) in enumerate(verbs, 1):
            body = f"RSIA {verb} file {rel}"
            if verb == "approve":
                body += f" commit {head} sha256 {hashlib.sha256((self.root / rel).read_bytes()).hexdigest()}"
            found.append(comment(body, number, f"2027-07-{number:02d}T00:00:00Z"))
        github.comments = found

    def entry(self, report: dict, rel: str) -> dict:
        return next(e for e in report["files"] if e["path"] == rel)

    def series(self, *, first_at: str | None = None, source_late: bool = False) -> FakeGitHub:
        github = self.git_repo(None)
        overrides = {} if first_at is None else {"authorized_at_utc": first_at}
        first = self.put(make_valid_doc("B-05", limit_usd_micros=100, **overrides), seed=not source_late)
        self.commit()
        self.put(self.renew(first, "B-05", 2, settled=0, limit_usd_micros=100))
        self.records("reports/budget/B-05", [])
        self.commit()
        return github

    def check_tolerated_only_when_revoked(self, code_name: str, **fault) -> None:
        github = self.series(**fault)
        self.say(github, ("revoke", self.FIRST), ("approve", self.SECOND))
        report = self.assert_accepted(self.VERIFY)
        old = self.entry(report, self.FIRST)
        self.assertEqual({e["code"] for e in old["superseded_approval"]}, {"approval_revoked", code_name})
        self.assert_rejected(code_name, self.VERIFY, str(self.root / self.FIRST))
        self.say(github, ("approve", self.FIRST), ("approve", self.SECOND))
        self.assert_rejected(code_name, self.VERIFY)

    def test_never_approved_then_revoked_is_repaired(self) -> None:
        github = self.series()
        self.say(github, ("revoke", self.FIRST), ("approve", self.SECOND))
        self.assert_accepted(self.VERIFY)

    def test_a_revoked_file_dated_after_its_commit_is_only_reported(self) -> None:
        self.check_tolerated_only_when_revoked("authorized_at_after_commit", first_at="2027-12-01T00:00:00Z")

    def test_a_revoked_file_committed_before_its_price_source_is_only_reported(self) -> None:
        self.check_tolerated_only_when_revoked("price_source_late", source_late=True)

    def test_an_edited_or_ill_formed_statement_fails_until_revoked(self) -> None:
        github = self.series()
        head = self.git("rev-parse", "HEAD")
        digest = hashlib.sha256((self.root / self.FIRST).read_bytes()).hexdigest()
        line = f"RSIA approve file {self.FIRST} commit {head} sha256 {digest}"
        for code_name, bad in (
            ("approval_edited", comment(line, 5, "2027-07-05T00:00:00Z", updated_at="2027-07-06T00:00:00Z")),
            ("approval_malformed", comment(line + " please", 5, "2027-07-05T00:00:00Z")),
        ):
            with self.subTest(code=code_name):
                self.say(github, ("approve", self.SECOND))
                github.comments.append(bad)
                self.assert_rejected(code_name, self.VERIFY)
                github.comments.append(comment(f"RSIA revoke file {self.FIRST}", 7, "2027-07-07T00:00:00Z"))
                self.assert_accepted(self.VERIFY)

    def test_the_effective_file_dated_after_its_commit_is_refused(self) -> None:
        github = self.series()
        third = self.renew(self.root / self.SECOND, "B-05", 3, settled=0, limit_usd_micros=100,
                           authorized_at_utc="2027-12-01T00:00:00Z")
        rel = self.put(third).relative_to(self.root).as_posix()
        self.commit()
        self.say(github, ("revoke", self.FIRST), ("revoke", self.SECOND), ("approve", rel))
        report = self.assert_rejected("authorized_at_after_commit", self.VERIFY)
        self.assertFalse(self.entry(report, rel)["valid"])

    def test_a_revoked_file_may_not_be_rewritten(self) -> None:
        github = self.series()
        self.put(make_valid_doc("B-05", limit_usd_micros=90))
        self.put(self.renew(self.root / self.FIRST, "B-05", 2, settled=0, limit_usd_micros=100))
        self.commit()
        self.say(github, ("revoke", self.FIRST), ("approve", self.SECOND))
        self.assert_rejected("authorization_history_rewritten", self.VERIFY)

    # "Committed" is the commit of the first-parent chain that brought the file.
    def branch_series(self, *, late: str) -> FakeGitHub:
        github = self.git_repo(None)
        first = self.put(make_valid_doc("B-05", limit_usd_micros=100), seed=late != "source")
        if late == "records":
            self.seed(make_valid_doc("B-05"))
        self.commit()
        self.git("checkout", "-q", "-b", "renewal")
        self.put(self.renew(first, "B-05", 2, settled=7, limit_usd_micros=100), seed=False)
        self.commit()
        return github

    def later_change(self, late: str) -> None:
        if late == "records":
            self.records("reports/budget/B-05", [row(1, 7)])
        else:
            self.seed(make_valid_doc("B-05"))
            self.records("reports/budget/B-05", [row(1, 7)])
        self.commit(self.LATER)

    def merge(self, branch: str) -> None:
        self.git("checkout", "-q", "main")
        self.git("merge", "-q", "--no-ff", "-m", "Merge", branch, when=self.LATER)

    def one_pull_request(self, late: str) -> None:
        github = self.branch_series(late=late)
        self.later_change(late)
        self.merge("renewal")
        self.say(github, ("approve", self.FIRST), ("approve", self.SECOND))
        if late == "source":
            self.say(github, ("revoke", self.FIRST), ("approve", self.SECOND))
        report = self.assert_accepted(self.VERIFY)
        self.assertEqual(self.entry(report, self.SECOND)["errors"], [])

    def two_pull_requests(self, late: str, code_name: str) -> None:
        github = self.branch_series(late=late)
        if late == "source":
            self.records("reports/budget/B-05", [row(1, 7)])
            self.commit()
        self.merge("renewal")
        self.git("checkout", "-q", "-b", "after")
        self.later_change(late)
        self.merge("after")
        self.say(github, ("revoke", self.FIRST), ("approve", self.SECOND))
        report = self.assert_rejected(code_name, self.VERIFY)
        self.assertIn(code_name, error_codes(self.entry(report, self.SECOND)["errors"]))

    def test_dispatch_records_of_the_same_pull_request_are_in_time(self) -> None:
        self.one_pull_request("records")

    def test_dispatch_records_of_a_later_pull_request_are_late(self) -> None:
        self.two_pull_requests("records", "dispatch_records_late")

    def test_price_source_of_the_same_pull_request_is_in_time(self) -> None:
        self.one_pull_request("source")

    def test_price_source_of_a_later_pull_request_is_late(self) -> None:
        self.two_pull_requests("source", "price_source_late")

    def test_help_says_what_a_revocation_covers(self) -> None:
        text = " ".join(vba.build_arg_parser().format_help().split())
        self.assertIn("names the path only", text)


class PriceSnapshotAtCommitTests(_RepoCase):
    """A source that was there but did not hold the cited snapshot is a price fault too."""

    VERIFY = "--verify-git-commit"
    LATE = "price_source_late"
    BOTH = {"price_source_late", "price_snapshot_sha256_mismatch"}
    say = SupersededFileRepairTests.say
    entry = SupersededFileRepairTests.entry

    @staticmethod
    def source_of(doc: dict) -> tuple[str, bytes]:
        """The price source of a fixture, as (path, correct bytes)."""
        with tempfile.TemporaryDirectory() as other:
            root = Path(other)
            seed_price_source(root, doc)
            path = next(p for p in root.rglob("*") if p.is_file())
            return path.relative_to(root).as_posix(), path.read_bytes()

    def write(self, rel: str, raw: bytes) -> None:
        (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
        (self.root / rel).write_bytes(raw)

    @staticmethod
    def other_bytes(rel: str, raw: bytes, doc: dict) -> bytes:
        """The same source holding another snapshot than the file cites."""
        other = next(v for k, v in SNAPSHOT_OBJECTS.items() if k != doc["price_snapshot_sha256"])
        if rel.startswith("eval/price-snapshots/"):
            return jcs_bytes(other)
        body = json.loads(raw)
        if "cost_metric" in body:
            body["cost_metric"]["price_snapshot"] = other
        else:
            body["price_snapshot"] = other
        return json.dumps(body).encode()

    def superseded(self, line: str, *, early: str, spend: int) -> tuple[FakeGitHub, str, str]:
        """A first file committed over `early`, the source then corrected, a renewal."""
        github = self.git_repo(None)
        over = {"authorized_at_utc": "2027-05-01T00:00:00Z"}
        if line == "B-01":
            records = "reports/gate0/g0-20270115-a"
        else:
            over["limit_usd_micros"] = 100
        doc = make_valid_doc(line, **over)
        rel, raw = self.source_of(doc)
        if early != "absent":
            self.write(rel, self.other_bytes(rel, raw, doc) if early == "other" else raw)
        first = self.put(doc, seed=False)
        self.commit()
        if line != "B-01":
            records = vba.dispatch_directory(line, doc.get("registration_id"))
        rows = [row(1, spend, part="smoke", arm_run_id="a" * 32, request_seq=0)] if line == "B-01" else [row(1, spend)]
        self.records(records, rows if spend else [])
        self.commit()
        if early != "same":
            self.write(rel, raw)
            self.commit()
        if line != "B-01":
            second = self.put(self.renew(first, line, 2, settled=spend, limit_usd_micros=100), seed=False)
        else:
            parts = [{"part": "smoke", "limit_usd_micros": 15_000_000},
                     {"part": "pilot", "limit_usd_micros": 120_000_000},
                     {"part": "canary", "limit_usd_micros": 13_440_000},
                     {"part": "main", "limit_usd_micros": 571_560_000 - spend}]
            second = self.put(self.renew(first, line, 2, settled=spend, registration_id="g0-20270301-b",
                                         limit_usd_micros=720_000_000 - spend, parts=parts), renewal=False)
        self.commit()
        old, new = (p.relative_to(self.root).as_posix() for p in (first, second))
        self.say(github, ("revoke", old), ("approve", new))
        return github, old, new

    def price_codes(self, entry: dict) -> set:
        return set(error_codes(entry["errors"])) & self.BOTH

    def test_another_snapshot_at_commit_with_spend_is_refused(self) -> None:
        for line in ("B-01", "B-05"):
            with self.subTest(line=line):
                self.setUp()
                _, old, new = self.superseded(line, early="other", spend=5)
                code, report = self.scan(self.VERIFY)
                self.assertEqual(code, 1, report)
                self.assertIn("price_snapshot_sha256_mismatch", error_codes(self.entry(report, old)["errors"]))
                self.assertIn(self.LATE, report["superseded_faults"][0]["codes"])
                self.assertFalse(self.entry(report, new)["effective"] and report["valid"])

    def test_another_snapshot_at_commit_without_spend_is_listed(self) -> None:
        for line in ("B-01", "B-05"):
            with self.subTest(line=line):
                self.setUp()
                self.superseded(line, early="other", spend=0)
                report = self.assert_accepted(self.VERIFY)
                self.assertEqual([set(f["codes"]) for f in report["superseded_faults"]], [self.BOTH])

    def test_a_source_absent_at_commit_stays_an_order_fault(self) -> None:
        for line in ("B-01", "B-05"):
            for spend in (0, 5):
                with self.subTest(line=line, spend=spend):
                    self.setUp()
                    self.superseded(line, early="absent", spend=spend)
                    report = self.assert_accepted(self.VERIFY)
                    self.assertEqual([f["codes"] for f in report["superseded_faults"]], [[self.LATE]])

    def test_a_git_failure_reading_the_source_at_commit_is_refused(self) -> None:
        for failing in (("show",), ("show", "ls-tree")):
            with self.subTest(failing=failing):
                self.setUp()
                _, old, _ = self.superseded("B-05", early="same", spend=5)
                self.assert_accepted(self.VERIFY)
                rel = self.source_of(make_valid_doc("B-05"))[0]
                code, report = self.scan_failing(rel, failing)
                self.assertEqual(code, 1, report)
                self.assertEqual(self.price_codes(self.entry(report, old)), {"price_snapshot_sha256_mismatch"})

    def scan_failing(self, rel: str, failing: tuple) -> tuple[int, dict]:
        """Scan while these git commands fail for rel at the first commit."""
        first = self.git("log", "--reverse", "--format=%H").splitlines()[0]
        real = vba._run_git

        def run(root, args, **kwargs):
            hit = (args[0] == "show" and args[1] == f"{first}:{rel}") or (
                args[0] == "ls-tree" and first in args and args[-1] == rel)
            if hit and args[0] in failing:
                return subprocess.CompletedProcess(args, 128, b"", b"fatal")
            return real(root, args, **kwargs)

        with patch.object(vba, "_run_git", run):
            return self.scan(self.VERIFY)

    def delete_source(self, line: str) -> str:
        rel = self.source_of(make_valid_doc(line, **({} if line == "B-01" else {"limit_usd_micros": 100})))[0]
        self.git("rm", "-q", rel)
        self.commit()
        return rel

    # B-05 cites a content-addressed file, B-08 a registration; neither has parts.
    DELETED_LINES = ("B-01", "B-05", "B-08")

    def test_another_snapshot_then_deleted_with_spend_is_refused(self) -> None:
        for line in self.DELETED_LINES:
            with self.subTest(line=line):
                self.setUp()
                _, old, new = self.superseded(line, early="other", spend=5)
                self.delete_source(line)
                code, report = self.scan(self.VERIFY)
                self.assertEqual(code, 1, report)
                codes = [e["code"] for e in self.entry(report, old)["errors"]]
                self.assertEqual(codes.count("price_snapshot_sha256_mismatch"), 1, report)
                self.assertNotIn(self.LATE, self.codes(report))
                self.assertIsNot(self.entry(report, new)["effective"], True)

    def test_another_snapshot_then_deleted_without_spend_is_listed(self) -> None:
        for line in ("B-05", "B-08"):
            with self.subTest(line=line):
                self.setUp()
                self.superseded(line, early="other", spend=0)
                self.delete_source(line)
                report = self.assert_accepted(self.VERIFY)
                self.assertEqual([f["codes"] for f in report["superseded_faults"]],
                                 [["price_snapshot_sha256_mismatch"]])

    def test_a_source_that_matched_or_never_was_then_deleted_adds_nothing(self) -> None:
        for line in self.DELETED_LINES:
            for early in ("same", "absent"):
                for spend in (0, 5):
                    with self.subTest(line=line, early=early, spend=spend):
                        self.setUp()
                        self.superseded(line, early=early, spend=spend)
                        self.delete_source(line)
                        _, report = self.scan(self.VERIFY)
                        self.assertFalse(self.BOTH & self.codes(report), report)
                        self.assertEqual(report["superseded_faults"], [])

    def test_a_git_failure_with_the_source_deleted_is_refused(self) -> None:
        for line in ("B-05", "B-08"):
            with self.subTest(line=line):
                self.setUp()
                _, old, _ = self.superseded(line, early="same", spend=5)
                rel = self.delete_source(line)
                self.assert_accepted(self.VERIFY)
                code, report = self.scan_failing(rel, ("show", "ls-tree"))
                self.assertEqual(code, 1, report)
                self.assertEqual(self.price_codes(self.entry(report, old)), {"price_snapshot_sha256_mismatch"})

    def test_a_present_mismatch_is_reported_once(self) -> None:
        _, old, _ = self.superseded("B-08", early="other", spend=5)
        rel, raw = self.source_of(make_valid_doc("B-08", limit_usd_micros=100))
        self.write(rel, self.other_bytes(rel, raw, make_valid_doc("B-08")))
        self.commit()
        _, report = self.scan(self.VERIFY)
        self.assertEqual([e["code"] for e in self.entry(report, old)["errors"]].count("price_snapshot_sha256_mismatch"), 1)

    def only_file(self, line: str, early, **overrides) -> dict:
        """One effective file whose source held `early` when it was committed."""
        github = self.git_repo(None)
        doc = make_valid_doc(line, **overrides)
        rel, raw = self.source_of(doc)
        before = early(rel, raw, doc)
        if before is not None:
            self.write(rel, before)
        path = self.put(doc, seed=False)
        self.commit()
        self.write(rel, raw)
        self.commit("2027-06-02T00:00:00Z")
        self.approve_all(github, path.relative_to(self.root).as_posix())
        code, report = self.scan(self.VERIFY)
        self.assertEqual(code, 1, report)
        return report["files"][0]

    def test_every_kind_of_source_tells_the_two_faults_apart(self) -> None:
        kinds = [("B-01", {}), ("B-12", {}), ("B-07", {}), ("B-09", {"registration_id": "r-balanced"}),
                 ("B-14", {}), ("B-05", {})]
        for line, overrides in kinds:
            with self.subTest(line=line, early="other"):
                self.setUp()
                self.assertEqual(self.price_codes(self.only_file(line, self.other_bytes, **overrides)), self.BOTH)
            with self.subTest(line=line, early="malformed"):
                self.setUp()
                self.assertEqual(self.price_codes(self.only_file(line, lambda *_: b"{", **overrides)), self.BOTH)
            with self.subTest(line=line, early="absent"):
                self.setUp()
                self.assertEqual(self.price_codes(self.only_file(line, lambda *_: None, **overrides)), {self.LATE})

    def test_a_registration_without_a_snapshot_at_commit_is_not_absent(self) -> None:
        def bare(rel: str, raw: bytes, doc: dict) -> bytes:
            return json.dumps({"registration_id": doc["registration_id"]}).encode()

        self.assertEqual(self.price_codes(self.only_file("B-07", bare)), self.BOTH)


# ----------------------------------------------------------------------
# plan2:D-121: remaining values of a renewal, ledger readings, B-14
# corrections and reruns; plan2:D-79: which file is effective.
# ----------------------------------------------------------------------
def write_jcs(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(jcs_bytes(value))
    return path


def parts_of(**amounts: int) -> list:
    return [{"part": name, "limit_usd_micros": value} for name, value in amounts.items()]


class RemainingValueTests(_RepoCase):
    """A later file of one registration carries what is left of each part."""

    B02_DIR = "reports/budget/B-02"
    GATE0_DIR = "reports/gate0/g0-20270115-a"

    def b02(self, spent: dict, limit: int | None = None, *, rows: bool = True, **parts: int) -> Path:
        first = self.put(make_valid_doc("B-02"))
        total = sum(spent.values())
        second = self.renew(
            first, "B-02", 2, settled=total, parts=parts_of(**parts),
            limit_usd_micros=sum(parts.values()) if limit is None else limit)
        path = self.put(second)
        if rows:
            self.records(self.B02_DIR, [row(1, v, part=k) for k, v in spent.items()])
        return path

    def test_b02_second_file_takes_what_is_left(self) -> None:
        self.b02({"a0b": 30_000_000}, a0b=70_000_000, m2=50_000_000)
        self.assert_accepted()
        for delta in (1, -1):
            with self.subTest(delta=delta):
                self.b02({"a0b": 30_000_000}, a0b=70_000_000 + delta, m2=50_000_000)
                self.assert_rejected("part_formula_mismatch")
        self.b02({"a0b": 30_000_000}, a0b=100_000_000, m2=50_000_000)
        self.assert_rejected("cumulative_cap")

    def test_b02_overspent_part_bounds_the_other_by_the_room_left(self) -> None:
        self.b02({"a0b": 120_000_000}, a0b=0, m2=30_000_000)
        self.assert_accepted()
        self.b02({"a0b": 120_000_000}, a0b=0, m2=50_000_000)
        self.assert_rejected("part_formula_mismatch")
        self.b02({"a0b": 120_000_000}, a0b=0, m2=30_000_001)
        self.assert_rejected("cumulative_cap")

    def test_b02_without_room_is_refused(self) -> None:
        self.b02({"a0b": 100_000_000, "m2": 49_999_999}, a0b=0, m2=1)
        self.assert_accepted()
        self.b02({"a0b": 100_000_000, "m2": 50_000_000}, a0b=0, m2=1)
        self.assert_rejected("renewal_no_room")

    def test_b02_pure_document_has_no_used_amounts(self) -> None:
        doc = make_valid_doc("B-02", authorization_seq=2, supersedes_authorization_sha256=HEX_A)
        found = vba.validate_authorization_document(doc, price_snapshots=dict([(FLAG_SHA, FLAGSHIP)]))
        self.assertIn("renewal_used_amounts_unavailable", error_codes(found))

    GATE0_USED = (("smoke", 15_000_000), ("pilot", 120_000_000), ("canary", 3_360_000))

    def b01(self, parts: dict | None = None, *, rows: list | None = None, registration: str | None = None,
            limit: int = 581_640_000, **first_overrides) -> Path:
        base = {"price_snapshot_sha256": BAL_SHA}
        first_parts = parts_of(smoke=15_000_000, pilot=120_000_000, canary=6_720_000, main=578_280_000)
        first = self.put(make_valid_doc("B-01", parts=first_parts, **base, **first_overrides))
        values = {"smoke": 0, "pilot": 0, "canary": 3_360_000, "main": 578_280_000, **(parts or {})}
        second = self.renew(
            first, "B-01", 2, settled=138_360_000, parts=parts_of(**values), limit_usd_micros=limit,
            registration_id=registration or "g0-20270115-a", **base)
        path = self.put(second, renewal=registration is None)
        if rows is None:
            rows = [row(1, v, part=k) for k, v in self.GATE0_USED]
        self.records(self.GATE0_DIR, rows)
        return path

    def test_gate0_example_of_a_renewal(self) -> None:
        self.b01()
        self.assert_accepted()

    def test_gate0_fixed_parts_are_exact_to_one_micro_dollar(self) -> None:
        cases = (("smoke", 1), ("pilot", 1), ("canary", 1), ("canary", -1))
        for name, delta in cases:
            with self.subTest(part=name, delta=delta):
                base = {"smoke": 0, "pilot": 0, "canary": 3_360_000, "main": 578_280_000}
                base[name] += delta
                base["main"] -= delta
                self.b01(base)
                self.assert_rejected("part_formula_mismatch")

    def test_reserve_rows_count_as_used(self) -> None:
        rows = [row(1, v, part=k) for k, v in self.GATE0_USED[:2]]
        rows.append(row(1, 3_360_000, part="canary", by="reserve"))
        first = self.b01(rows=rows)
        write_json(first, dict(json.loads(first.read_text()), prior_settled_usd_micros=135_000_000,
                               prior_open_reserve_usd_micros=3_360_000))
        self.assert_accepted()
        write_json(first, dict(json.loads(first.read_text()),
                               parts=parts_of(smoke=0, pilot=0, canary=6_720_000, main=574_920_000)))
        self.assert_rejected("part_formula_mismatch")

    def test_missing_records_never_fall_back_to_the_formula(self) -> None:
        path = self.b01()
        write_json(path, dict(json.loads(path.read_text()), limit_usd_micros=581_640_000,
                              parts=parts_of(smoke=15_000_000, pilot=120_000_000, canary=6_720_000, main=439_920_000)))
        (self.root / self.GATE0_DIR / "dispatches.jsonl").unlink()
        report = self.assert_rejected("renewal_used_amounts_unavailable")
        self.assertIn("dispatch_records_missing", self.codes(report))

    def test_new_registration_takes_formula_values_and_no_zero_part(self) -> None:
        formula = {"smoke": 15_000_000, "pilot": 120_000_000, "canary": 6_720_000, "main": 439_920_000}
        self.b01(formula, registration="g0-20270301-b")
        self.assert_accepted()
        self.b01(registration="g0-20270301-b")
        report = self.assert_rejected("part_limit_non_positive")
        self.assertIn("part_formula_mismatch", self.codes(report))

    def test_first_file_may_not_carry_a_zero_part(self) -> None:
        self.put(make_valid_doc("B-02", parts=parts_of(a0b=150_000_000, m2=0)))
        self.assert_rejected("part_limit_non_positive")

    def test_remainder_may_not_be_negative(self) -> None:
        self.b01({"main": 0}, rows=[], limit=3_360_000)
        self.assert_rejected("renewal_remainder_negative")

    def test_expected_canary_argument_counts_what_was_used(self) -> None:
        self.b01()
        self.assert_accepted("--expected-canary-micros", "6720000")
        self.assert_rejected("canary_part_mismatch", "--expected-canary-micros", "6720001")

    # plan2:D-121 item 43 (b): the arms part of an L2 renewal --------------
    L2_REG = "a2-l2-20270601-a"

    def l2_registration(self, **overrides) -> dict:
        body = {
            "registration_id": self.L2_REG,
            "cost_metric": {"price_snapshot": SNAPSHOT_OBJECTS[BAL_SHA]},
            "arms": [{}] * 4, "clusters": ["c"] * 75, "n": 75, "k": 3,
            "caps": {"c_cap_usd_micros": 600_000},
        }
        return dict(body, **overrides)

    def b07(self, arms: int, *, used_arms: int = 500_000_000, registration: dict | None = None) -> Path:
        base = {"price_snapshot_sha256": BAL_SHA}
        write_json(self.root / f"eval/registrations/{self.L2_REG}.json", registration or self.l2_registration())
        first = self.put(make_valid_doc(
            "B-07", parts=parts_of(canary=6_720_000, arms=1_073_280_000), **base))
        second = self.renew(
            first, "B-07", 2, settled=used_arms + 3_360_000, parts=parts_of(canary=3_360_000, arms=arms),
            limit_usd_micros=3_360_000 + arms, **base)
        path = self.put(second)
        self.records(f"reports/experiments/{self.L2_REG}",
                     [row(1, 3_360_000, part="canary"), row(1, used_arms, part="arms")])
        return path

    def test_l2_renewal_must_still_pay_for_every_arm_run(self) -> None:
        for arms in (573_280_000, 100_000_000, 40_000_000, 40_000_001):
            with self.subTest(arms=arms):
                self.b07(arms)
                self.assert_accepted()
        for arms in (39_999_999,):
            self.b07(arms)
            self.assert_rejected("renewal_arms_capacity")

    def test_l2_renewal_needs_a_registration_that_gives_the_cost(self) -> None:
        cases = (
            {"caps": None}, {"caps": {"c_cap_usd_micros": 0}}, {"n": 74}, {"k": 2}, {"arms": [{}] * 3},
        )
        for overrides in cases:
            with self.subTest(overrides=overrides):
                self.b07(100_000_000, registration=self.l2_registration(**overrides))
                self.assert_rejected("renewal_capacity_unavailable")

    def test_l2_registration_values_are_those_committed_with_the_renewal(self) -> None:
        github = self.git_repo(None)
        self.b07(100_000_000)
        self.commit()
        self.approve_all(github, "eval/budget/budget-auth-a2-l2.json", "eval/budget/budget-auth-a2-l2-s2.json")
        self.assert_accepted("--verify-git-commit")
        write_json(self.root / f"eval/registrations/{self.L2_REG}.json",
                   self.l2_registration(caps={"c_cap_usd_micros": 500_000}))
        self.commit()
        self.assert_rejected("registration_late", "--verify-git-commit")

    def test_c_cap_is_not_applied_once_the_main_run_started(self) -> None:
        caps = {"schema": "rsia.gate0_caps.v1", "registration_id": "g0-20270115-a", "cap_in": 1, "cap_out": 1,
                "c_cap_usd_micros": 600_000, "pilot_outcomes_sha256": HEX_A}
        required = ("--require-caps", "g0-20270115-a")
        for started, main_used in ((False, 0), (True, 400_000_000)):
            with self.subTest(started=started):
                used = list(self.GATE0_USED) + ([("main", main_used)] if started else [])
                total = sum(v for _, v in used)
                main = 100_000_000
                path = self.b01(
                    {"main": main}, rows=[row(1, v, part=k) for k, v in used], limit=3_360_000 + main)
                write_json(path, dict(json.loads(path.read_text()), prior_settled_usd_micros=total))
                write_json(self.root / self.GATE0_DIR / "caps.json", caps)
                if started:
                    report = self.assert_accepted(*required)
                    newest = next(e for e in report["files"] if e["authorization_seq"] == 2)
                    self.assertEqual(newest["c_cap_check"], "not_checked_main_started")
                    self.assertIn("c_cap", newest["not_checked"])
                else:
                    self.assert_rejected("c_cap_exceeds_main", *required)
        (self.root / self.GATE0_DIR / "caps.json").unlink()
        self.assert_rejected("caps_missing", *required)


def ledger_root(scope: str, total: int, *, spent: int = 0, calls: tuple = (), amends: int = 0, **overrides) -> dict:
    found = {
        "billing_scope": scope, "basis": "ledger", "unreadable_reason": None, "full_limit_counted_micros": None,
        "ledger": {"namespace": "ns", "engine_git_sha": "c" * 40, "audit_genesis_digest": None},
        "as_of_ms": 1, "root_budget_id": f"root-{scope}", "currency": "USD", "pricing_version": "p1",
        "total_limit_micros": total, "per_call_cap_micros": 1, "spent_micros": spent,
        "reserved_micros": sum(c["reserved_micros"] for c in calls if c["state"] != "finalized"),
        "stopped": True, "limit_amend_count": amends, "open_calls_anchor": "d" * 64, "open_calls": list(calls),
    }
    return dict(found, **overrides)


def full_root(scope: str, counted: int, **overrides) -> dict:
    found = dict.fromkeys(vba.ROOT_LEDGER_KEYS)
    found.update(billing_scope=scope, basis="full_limit", unreadable_reason="D-000 volume lost",
                 full_limit_counted_micros=counted, open_calls=[])
    return dict(found, **overrides)


def call(call_id, reserved: int, actual: int | None = None, state: str = "uncertain") -> dict:
    return {"call_id": call_id, "state": state, "reserved_micros": reserved, "actual_cost_micros": actual}


class _LedgerCase(_RepoCase):
    def reading(self, path: Path, roots: list, *, settled: int, open_reserve: int, **overrides) -> Path:
        doc = json.loads(path.read_text())
        body = {
            "schema": "rsia.budget_ledger_readout.v1", "budget_line": doc["budget_line"],
            "authorization_seq": doc["authorization_seq"],
            "authorization_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "read_at_utc": DEFAULT_TS, "roots": roots,
            "settled_usd_micros": settled, "open_reserve_usd_micros": open_reserve,
        }
        rel = vba.readout_path(doc["budget_line"], doc["authorization_seq"])
        return write_json(self.root / rel, dict(body, **overrides))


class LedgerReadingTests(_LedgerCase):
    LIMIT = 100_000_000
    SCOPE = "a3:e1"

    def series(self, roots: list | None = None, *, settled: int = 7, open_reserve: int = 0,
               prior: tuple | None = None, **reading) -> Path:
        first = self.put(make_valid_doc("B-10", billing_scope=self.SCOPE, limit_usd_micros=self.LIMIT))
        if roots is None:
            roots = [ledger_root(self.SCOPE, self.LIMIT, spent=settled)]
        read = self.reading(first, roots, settled=settled, open_reserve=open_reserve, **reading)
        declared = prior or (settled, open_reserve)
        self.put(self.renew(first, "B-10", 2, settled=declared[0], reserve=declared[1],
                            billing_scope="a3:e2", limit_usd_micros=self.LIMIT))
        return read

    def test_reading_gives_the_prior_totals_exactly(self) -> None:
        self.series()
        report = self.assert_accepted()
        newest = next(e for e in report["files"] if e["authorization_seq"] == 2)
        self.assertEqual(newest["prior_totals_source"], "ledger_readouts")
        self.assertIn("ledger_readout_authenticity", newest["not_checked"])
        for prior in ((8, 0), (6, 0), (7, 1)):
            with self.subTest(prior=prior):
                self.series(prior=prior)
                self.assert_rejected("ledger_prior_totals")

    def test_cap_counts_the_reading(self) -> None:
        room = 300_000_000 - self.LIMIT
        self.series(settled=room)
        self.assert_accepted()
        self.series(settled=room + 1)
        self.assert_rejected("cumulative_cap")

    def test_unsettled_calls_and_smoke_bound(self) -> None:
        calls = (call("a", 10, None, "reserved"), call("b", 20, 25, "dispatched"), call("c", 30, 1),
                 call("d", 40, 40, "finalized"))
        # settled 7; unsettled 10 + 25 + 30; smoke min(100M - 90M, 3 x 5M)
        root = ledger_root(self.SCOPE, 90_000_000, spent=7, calls=calls, amends=3)
        self.series([root], open_reserve=10_000_065)
        self.assert_accepted()
        for wrong in (10_000_064, 10_000_066):
            self.series([root], open_reserve=wrong)
            self.assert_rejected("ledger_readout_totals")
        one = ledger_root(self.SCOPE, 90_000_000, spent=7, amends=1)
        self.series([one], open_reserve=5_000_000)
        self.assert_accepted()

    def test_placeholder_root_counts_nothing(self) -> None:
        placeholder = ledger_root(self.SCOPE, 1)
        self.series([placeholder], settled=0)
        self.assert_accepted()
        self.series([dict(placeholder, stopped=False)], settled=0)
        self.assert_rejected("ledger_root_not_stopped")

    def test_unreadable_root_counts_at_least_its_full_limit(self) -> None:
        self.series([full_root(self.SCOPE, self.LIMIT)], settled=0, open_reserve=self.LIMIT)
        report = self.assert_accepted()
        self.assertEqual(report["full_limit_roots"],
                         [{"billing_scope": self.SCOPE, "unreadable_reason": "D-000 volume lost"}])
        low = self.LIMIT - 1
        self.series([full_root(self.SCOPE, low)], settled=0, open_reserve=low)
        self.assert_rejected("ledger_full_limit_too_low")

    def test_reading_faults(self) -> None:
        good = ledger_root(self.SCOPE, self.LIMIT, spent=7)
        two = (call("a", 1), call("a", 1))
        cases = [
            ([dict(good, stopped=False)], {}, "ledger_root_not_stopped"),
            ([dict(good, currency="EUR")], {}, "ledger_currency"),
            ([dict(good, reserved_micros=1)], {}, "ledger_open_calls"),
            ([ledger_root(self.SCOPE, self.LIMIT, spent=7, calls=two)], {"open_reserve": 2}, "ledger_open_calls"),
            ([ledger_root(self.SCOPE, self.LIMIT, spent=7, calls=(call(None, 1),))], {"open_reserve": 1},
             "ledger_open_calls"),
            ([dict(good, total_limit_micros=self.LIMIT + 1)], {}, "ledger_limit_above_authorization"),
            ([good, ledger_root("smoke:s:h", 1)], {}, "invalid_ledger_readout"),
            ([good, ledger_root("a3:other", 1)], {}, "ledger_scope_mismatch"),
            ([], {}, "ledger_scope_mismatch"),
            ([good, good], {}, "ledger_scope_mismatch"),
            ([dict(good, extra=1)], {}, "invalid_ledger_readout"),
            ([dict(good, basis="guess")], {}, "invalid_ledger_readout"),
            ([dict(good, spent_micros=True)], {}, "invalid_ledger_readout"),
            ([full_root(self.SCOPE, self.LIMIT, unreadable_reason="")], {}, "invalid_ledger_readout"),
            ([full_root(self.SCOPE, self.LIMIT, stopped=True)], {}, "invalid_ledger_readout"),
            ([good], {"authorization_sha256": HEX_A}, "ledger_readout_mismatch"),
            ([good], {"budget_line": "B-13"}, "ledger_readout_mismatch"),
            ([good], {"read_at_utc": "2027-06-01T00:00:01Z"}, "ledger_readout_after_authorization"),
            ([good], {"note": "x"}, "invalid_ledger_readout"),
        ]
        for roots, overrides, code_name in cases:
            with self.subTest(code=code_name, keys=list(overrides)):
                open_reserve = overrides.pop("open_reserve", 0)
                self.series(roots, open_reserve=open_reserve, **overrides)
                self.assert_rejected(code_name)

    def test_spend_above_the_root_limit_counts_in_full(self) -> None:
        over = self.LIMIT + 1
        self.series([ledger_root(self.SCOPE, self.LIMIT, spent=over)], settled=over)
        self.assert_accepted()

    def test_reading_is_committed_no_later_than_the_next_file_and_stays(self) -> None:
        github = self.git_repo(None)
        read = self.series()
        self.commit()
        rels = ("eval/budget/budget-auth-a3-engine.json", "eval/budget/budget-auth-a3-engine-s2.json")
        self.approve_all(github, *rels)
        self.assert_accepted("--verify-git-commit")
        read.write_text(read.read_text() + "\n", encoding="utf-8")
        self.commit()
        self.assert_rejected("ledger_readout_late", "--verify-git-commit")


class CorrectionAndRerunTests(_LedgerCase):
    FIRST = "eval/budget/budget-auth-a4.json"
    REG = "a4-20270801-a"
    RERUN = "a4-20270901-r"
    ITEM = 24_000_000
    HOLDOUT = 11_333_333

    def register(self, registration_id: str, prefix: str) -> Path:
        return write_jcs(self.root / f"eval/registrations/{registration_id}.json",
                         meta_registration(registration_id, prefix))

    def first(self, **overrides) -> Path:
        self.register(self.REG, "a4")
        return self.put(b14_doc(**overrides))

    def roots(self, spent: int = 0, prefix: str = "a4") -> list:
        found = [
            ledger_root(i["billing_scope"], i["limit_usd_micros"])
            for i in scope_items(216_000_000, 34_000_000, prefix)
        ]
        found[0]["spent_micros"] = spent
        return found

    def correction(self, previous: Path, seq: int = 2, *, settled: int = 0, **overrides) -> Path:
        return self.put(self.renew(previous, "B-14", seq, settled=settled, **overrides), renewal=True)

    def test_correction_needs_no_reading_of_the_corrected_file(self) -> None:
        first = self.first()
        second = self.correction(first)
        self.assert_accepted()
        self.correction(second, 3)
        self.assert_accepted()

    def test_correction_faults(self) -> None:
        first = self.first()
        self.correction(first, settled=1)
        self.assert_rejected("ledger_prior_totals")
        self.correction(first)
        self.reading(first, self.roots(), settled=0, open_reserve=0)
        self.assert_rejected("ledger_readout_of_corrected_file")

    def test_correction_may_not_skip_over_another_registration(self) -> None:
        first = self.first()
        self.register("a4-b", "a4b")
        second = self.put(self.renew(first, "B-14", 2, settled=0, registration_id="a4-b",
                                     billing_scopes=scope_items(216_000_000, 34_000_000, "a4b")), renewal=True)
        third = self.put(self.renew(second, "B-14", 3, settled=0), renewal=True)
        self.assertTrue(third.exists())
        self.assert_rejected("b14_registration_reused")

    def test_original_registration_budget_must_equal_the_authorization(self) -> None:
        self.first()
        path = self.root / f"eval/registrations/{self.REG}.json"
        good = meta_registration(self.REG)
        self.assert_accepted()
        for key in ("search_micros", "holdout_meta_micros", "per_group_micros", "per_stream_meta_micros"):
            for delta in (1, -1):
                with self.subTest(key=key, delta=delta):
                    write_json(path, dict(good, budget=dict(good["budget"], **{key: good["budget"][key] + delta})))
                    self.assert_rejected("registration_budget_mismatch")

    def test_a_malformed_registration_budget_has_its_own_code(self) -> None:
        self.first()
        path = self.root / f"eval/registrations/{self.REG}.json"
        good = meta_registration(self.REG)
        budget = good["budget"]
        malformed = (
            ("not an object", [budget]),
            ("missing key", {k: v for k, v in budget.items() if k != "search_micros"}),
            ("extra key", dict(budget, note=1)),
            ("wrong line", dict(budget, budget_line="B-05")),
            ("text", dict(budget, search_micros=str(budget["search_micros"]))),
            ("boolean", dict(budget, per_group_micros=True)),
        )
        for name, value in malformed:
            with self.subTest(name):
                write_json(path, dict(good, budget=value))
                codes = self.codes(self.assert_rejected("registration_budget_invalid"))
                self.assertNotIn("registration_budget_mismatch", codes)
        write_json(path, dict(good, budget=dict(budget, search_micros=-1)))
        self.assertNotIn("registration_budget_invalid",
                         self.codes(self.assert_rejected("registration_budget_mismatch")))

    def supplement(self, registration_id: str = RERUN, *, stream_seq: int = 1, prefix: str = "r",
                   **overrides) -> Path:
        original = (self.root / f"eval/registrations/{self.REG}.json").read_bytes()
        body = {
            "schema": "rsia.meta_registration_supplement.v1",
            "registration_id": registration_id,
            "supplements": digest_of(json.loads(original)),
            "replaces_trial_id": f"a4-trial-{stream_seq}",
            "stream": {
                "stream_seq": stream_seq, "trial_id": f"{prefix}-trial", "s0_template_digest": HEX_A,
                "billing_scopes": {n: f"{prefix}:{n}" for n in ("fixed", "evolving", "random", "meta")},
            },
            "budget": {"budget_line": "B-14", "search_micros": 3 * self.ITEM, "holdout_meta_micros": self.HOLDOUT,
                       "per_group_micros": self.ITEM, "per_stream_meta_micros": self.HOLDOUT},
        }
        return write_jcs(self.root / f"eval/registrations/{registration_id}.json", dict(body, **overrides))

    def rerun_scopes(self, stream_seq: int = 1, prefix: str = "r") -> list:
        items = [{"part": "search", "stream": stream_seq, "group": g, "billing_scope": f"{prefix}:{g}",
                  "limit_usd_micros": self.ITEM} for g in ("fixed", "evolving", "random")]
        items.append({"part": "holdout_meta", "stream": stream_seq, "group": None,
                      "billing_scope": f"{prefix}:meta", "limit_usd_micros": self.HOLDOUT})
        return items

    def rerun(self, previous: Path, seq: int = 2, *, settled: int = 0, registration_id: str = RERUN,
              stream_seq: int = 1, prefix: str = "r", **overrides) -> Path:
        fields = dict(
            registration_id=registration_id,
            limit_usd_micros=3 * self.ITEM + self.HOLDOUT,
            parts=parts_of(search=3 * self.ITEM, holdout_meta=self.HOLDOUT),
            billing_scopes=self.rerun_scopes(stream_seq, prefix),
        )
        fields.update(overrides)
        return self.put(self.renew(previous, "B-14", seq, settled=settled, **fields),
                        renewal=True, seed=False)

    def rerun_series(self, *, spent: int = 0, **overrides) -> Path:
        first = self.first()
        self.reading(first, self.roots(spent), settled=spent, open_reserve=0)
        self.supplement()
        return self.rerun(first, settled=spent, **overrides)

    def test_rerun_fits_in_what_is_left_of_the_line(self) -> None:
        room = 250_000_000 - 83_333_333
        self.rerun_series(spent=room)
        report = self.assert_accepted()
        newest = next(e for e in report["files"] if e["authorization_seq"] == 2)
        self.assertIsNone(newest["effective"])
        self.rerun_series(spent=room + 1)
        self.assert_rejected("cumulative_cap")

    def test_rerun_amounts_are_the_original_item_limits(self) -> None:
        for delta in (1, -1):
            with self.subTest(delta=delta):
                scopes = self.rerun_scopes()
                scopes[0]["limit_usd_micros"] += delta
                self.rerun_series(billing_scopes=scopes)
                self.assert_rejected("billing_scope_split_mismatch")
                for item in scopes[1:3]:  # equal shares that add up to the declared part
                    item["limit_usd_micros"] += delta
                search = 3 * (self.ITEM + delta)
                self.rerun_series(billing_scopes=scopes, limit_usd_micros=search + self.HOLDOUT,
                                  parts=parts_of(search=search, holdout_meta=self.HOLDOUT))
                self.assert_rejected("supplement_limit_mismatch")
                self.rerun_series(parts=parts_of(search=3 * self.ITEM + delta, holdout_meta=self.HOLDOUT),
                                  limit_usd_micros=3 * self.ITEM + self.HOLDOUT + delta)
                self.assert_rejected("part_formula_mismatch")
        self.rerun_series(parts=parts_of(search=216_000_000, holdout_meta=34_000_000), limit_usd_micros=250_000_000)
        self.assert_rejected("part_formula_mismatch")

    def test_rerun_faults(self) -> None:
        swapped = self.rerun_scopes()
        swapped[0]["billing_scope"], swapped[1]["billing_scope"] = swapped[1]["billing_scope"], swapped[0]["billing_scope"]
        self.rerun_series(billing_scopes=swapped)
        self.assert_rejected("billing_scope_registration_mismatch")
        self.rerun_series(billing_scopes=self.rerun_scopes(2))
        self.assert_rejected("invalid_billing_scopes")
        self.rerun_series(price_snapshot_sha256=FLAG_SHA)
        self.assert_rejected("price_snapshot_sha256_mismatch")
        cases = (
            ({"supplements": HEX_A}, "supplement_registration_not_authorizable"),
            ({"replaces_trial_id": "a4-trial-0"}, "invalid_supplement_registration"),
            ({"budget": {"budget_line": "B-14"}}, "invalid_supplement_registration"),
            ({"note": "x"}, "invalid_supplement_registration"),
            ({"budget": {"budget_line": "B-14", "search_micros": 3 * self.ITEM + 1,
                         "holdout_meta_micros": self.HOLDOUT, "per_group_micros": self.ITEM,
                         "per_stream_meta_micros": self.HOLDOUT}}, "registration_budget_mismatch"),
        )
        for overrides, code_name in cases:
            with self.subTest(code=code_name, keys=list(overrides)):
                self.rerun_series()
                self.supplement(**overrides)
                self.assert_rejected(code_name)

    def test_rerun_scopes_are_new(self) -> None:
        self.rerun_series()
        self.supplement(prefix="r", stream=dict(
            json.loads((self.root / f"eval/registrations/{self.RERUN}.json").read_text())["stream"],
            billing_scopes={"fixed": "a4:0:fixed", "evolving": "r:evolving", "random": "r:random", "meta": "r:meta"}))
        scopes = self.rerun_scopes()
        scopes[0]["billing_scope"] = "a4:0:fixed"
        first = self.root / self.FIRST
        self.rerun(first, billing_scopes=scopes)
        self.assert_rejected("duplicate_billing_scope")

    def second_rerun(self, stream_seq: int) -> None:
        second = self.rerun_series()
        roots = [ledger_root(i["billing_scope"], i["limit_usd_micros"]) for i in self.rerun_scopes()]
        self.reading(second, roots, settled=0, open_reserve=0)
        self.supplement("a4-r2", stream_seq=stream_seq, prefix="s")
        self.rerun(second, 3, registration_id="a4-r2", stream_seq=stream_seq, prefix="s")

    def test_each_stream_position_is_rerun_once(self) -> None:
        self.second_rerun(2)
        self.assert_accepted()
        self.second_rerun(1)
        self.assert_rejected("supplement_stream_reused")

    def test_rerun_of_a_rerun_is_refused(self) -> None:
        self.second_rerun(2)
        raw = (self.root / f"eval/registrations/{self.RERUN}.json").read_bytes()
        self.supplement("a4-r2", stream_seq=2, prefix="s", supplements=hashlib.sha256(raw).hexdigest())
        self.assert_rejected("invalid_supplement_registration")

    def test_corrected_rerun_counts_only_earlier_authorizations(self) -> None:
        second = self.rerun_series(spent=5)
        self.rerun(second, 3, settled=5)
        self.assert_accepted()
        self.rerun(second, 3, settled=6)
        self.assert_rejected("ledger_prior_totals")

    def test_a_rerun_priced_right_gets_no_price_fault_when_its_supplement_is_deleted(self) -> None:
        github = self.git_repo(None)
        self.rerun_series()
        self.commit()
        self.approve_all(github, self.FIRST)
        self.git("rm", "-q", f"eval/registrations/{self.RERUN}.json")
        self.commit()
        report = self.assert_rejected("price_snapshot_missing", "--verify-git-commit")
        self.assertNotIn("price_snapshot_sha256_mismatch", self.codes(report))

    def late_messages(self, report: dict) -> list:
        return [e["message"] for f in report["files"] for e in f["errors"] if e["code"] == "registration_late"]

    def test_a_late_rerun_registration_says_it_cannot_be_cured_in_place(self) -> None:
        github = self.git_repo(None)
        first = self.first()
        self.reading(first, self.roots(), settled=0, open_reserve=0)
        self.rerun(first)
        self.commit()
        self.supplement()
        self.commit()
        self.approve_all(github, self.FIRST, "eval/budget/budget-auth-a4-s2.json")
        messages = self.late_messages(self.assert_rejected("registration_late", "--verify-git-commit"))
        self.assertIn(f"eval/registrations/{self.RERUN}.json was not in the repository when the "
                      "authorization was committed; this cannot be cured in place", messages)
        self.assertFalse([m for m in messages if "changed after" in m])

    def test_a_registration_that_could_not_be_read_is_not_called_missing(self) -> None:
        github = self.git_repo(None)
        self.rerun_series()
        self.commit()
        then = self.git("rev-parse", "HEAD")
        write_json(self.root / "note.json", {})
        self.commit()
        self.approve_all(github, self.FIRST, "eval/budget/budget-auth-a4-s2.json")
        self.assert_accepted("--verify-git-commit")
        rel = f"eval/registrations/{self.RERUN}.json"
        run = vba._run_git
        for name, listing_fails in (("show", False), ("show and listing", True)):
            def broken(cwd: Path, args: list, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
                if list(args) == ["show", f"{then}:{rel}"] or (
                    listing_fails and args[0] == "ls-tree" and then in args and rel in args
                ):
                    return subprocess.CompletedProcess(["git"], 128, b"", b"fatal")
                return run(cwd, args, **kwargs)

            with self.subTest(name), patch.object(vba, "_run_git", broken):
                messages = self.late_messages(self.assert_rejected("registration_late", "--verify-git-commit"))
                self.assertEqual(messages, [f"{rel} could not be read at the commit of the authorization"])

    def test_rerun_registration_is_committed_no_later_than_the_rerun(self) -> None:
        github = self.git_repo(None)
        self.rerun_series()
        self.commit()
        self.approve_all(github, self.FIRST, "eval/budget/budget-auth-a4-s2.json")
        self.assert_accepted("--verify-git-commit")
        path = self.root / f"eval/registrations/{self.RERUN}.json"
        path.write_text(path.read_text() + "\n", encoding="utf-8")
        self.commit()
        messages = self.late_messages(self.assert_rejected("registration_late", "--verify-git-commit"))
        self.assertIn(f"eval/registrations/{self.RERUN}.json changed after the authorization was committed: "
                      "it did not hold these bytes then", messages)
        self.assertFalse([m for m in messages if "was not in the repository" in m])

    def test_holdout_call_ids_are_not_written(self) -> None:
        first = self.first()
        self.register("a4-b", "a4b")
        for call_id, accepted in ((None, True), ("mh-1", False)):
            with self.subTest(call_id=call_id):
                roots = self.roots()
                roots[0] = ledger_root("a4:0:fixed", self.ITEM, calls=(call(call_id, 3),))
                self.reading(first, roots, settled=0, open_reserve=3)
                self.put(self.renew(first, "B-14", 2, settled=0, reserve=3, registration_id="a4-b",
                                    billing_scopes=scope_items(216_000_000, 34_000_000, "a4b"),
                                    limit_usd_micros=250_000_000 - 3,
                                    parts=parts_of(search=216_000_000, holdout_meta=34_000_000 - 3)), renewal=True)
                body = meta_registration("a4-b", "a4b")
                body["budget"] = meta_budget(216_000_000, 34_000_000 - 3)
                write_json(self.root / "eval/registrations/a4-b.json", body)
                items = scope_items(216_000_000, 34_000_000 - 3, "a4b")
                path = self.root / "eval/budget/budget-auth-a4-s2.json"
                write_json(path, dict(json.loads(path.read_text()), billing_scopes=items))
                if accepted:
                    self.assert_accepted()
                else:
                    self.assert_rejected("ledger_open_calls")


class EffectiveFileTests(_RepoCase):
    """Which file releases money, and which one dates T0 (plan2:D-79, plan2:D-121)."""

    FIRST = "eval/budget/budget-auth-a1-gold.json"
    SECOND = "eval/budget/budget-auth-a1-gold-s2.json"
    VERIFY = "--verify-git-commit"

    def say(self, github: FakeGitHub, *verbs: tuple) -> None:
        head = self.git("rev-parse", "HEAD")
        found = []
        for number, (verb, rel) in enumerate(verbs, 1):
            body = f"RSIA {verb} file {rel}"
            if verb == "approve":
                body += f" commit {head} sha256 {hashlib.sha256((self.root / rel).read_bytes()).hexdigest()}"
            found.append(comment(body, number, f"2027-07-{number:02d}T00:00:00Z"))
        github.comments = found

    def b05(self) -> FakeGitHub:
        github = self.git_repo(None)
        self.b05_series([])
        first = self.root / self.FIRST
        write_json(self.root / self.SECOND, self.renew(first, "B-05", 2, settled=0, limit_usd_micros=1_000_000))
        self.commit()
        return github

    def only_entry(self, report: dict) -> dict:
        self.assertEqual(len(report["files"]), 1)
        return report["files"][0]

    def test_a_silent_newer_file_stops_the_approved_one(self) -> None:
        github = self.b05()
        first = str(self.root / self.FIRST)
        self.say(github, ("approve", self.FIRST))
        report = self.assert_rejected("successor_on_main", self.VERIFY, first)
        entry = self.only_entry(report)
        self.assertEqual(self.codes(report), {"successor_on_main"})
        self.assertIsNone(entry["effective"])
        self.assertEqual(entry["unapproved_successors"], [self.SECOND])
        self.assertIn("deleted_approval_comments", entry["not_checked"])
        newest = str(self.root / self.SECOND)
        report = self.assert_rejected("approval_missing", self.VERIFY, newest)
        self.assertNotIn("successor_on_main", self.codes(report))
        self.assertIn("earlier_dispatch_after_totals", self.only_entry(report)["not_checked"])
        self.say(github, ("approve", self.FIRST), ("approve", self.SECOND))
        self.assert_accepted(self.VERIFY, newest)
        self.assert_rejected("superseded_authorization", self.VERIFY, first)

    def test_two_unapproved_files_do_not_supersede_each_other(self) -> None:
        github = self.b05()
        write_json(self.root / "eval/budget/budget-auth-a1-gold-s3.json",
                   self.renew(self.root / self.SECOND, "B-05", 3, settled=0, limit_usd_micros=1_000_000))
        self.commit()
        self.say(github, ("approve", self.FIRST))
        report = self.assert_rejected("approval_missing", self.VERIFY, str(self.root / self.SECOND))
        self.assertNotIn("superseded_authorization", self.codes(report))

    def test_a_deleted_approval_does_not_bring_the_older_file_back(self) -> None:
        github = self.b05()
        self.records("reports/budget/B-05", [row(2, 90)])
        self.commit()
        self.say(github, ("approve", self.FIRST))
        self.assert_rejected("successor_on_main", self.VERIFY, str(self.root / self.FIRST))

    def test_a_third_file_replaces_a_never_approved_second(self) -> None:
        github = self.b05()
        second = self.root / self.SECOND
        third = "eval/budget/budget-auth-a1-gold-s3.json"
        write_json(self.root / third, self.renew(second, "B-05", 3, settled=0, limit_usd_micros=1_000_000))
        self.commit()
        self.say(github, ("approve", self.FIRST), ("revoke", self.SECOND), ("approve", third))
        self.assert_accepted(self.VERIFY, str(self.root / third))

    def test_revoked_newest_does_not_bring_the_older_back(self) -> None:
        github = self.b05()
        for statements in (
            (("approve", self.FIRST), ("approve", self.SECOND), ("revoke", self.SECOND)),
            (("approve", self.FIRST), ("revoke", self.SECOND)),
        ):
            with self.subTest(count=len(statements)):
                self.say(github, *statements)
                self.assert_rejected("superseded_authorization", self.VERIFY, str(self.root / self.FIRST))
        self.say(github, ("approve", self.FIRST))
        github.comments.append(comment(f"please cancel {self.SECOND}", 9, "2027-07-09T00:00:00Z"))
        self.assert_rejected("superseded_authorization", self.VERIFY, str(self.root / self.FIRST))

    def test_engine_file_that_was_read_does_not_stay(self) -> None:
        github = self.git_repo(None)
        first = self.put(make_valid_doc("B-10", billing_scope="a3:e1", limit_usd_micros=100))
        self.put(self.renew(first, "B-10", 2, settled=0, billing_scope="a3:e2", limit_usd_micros=100))
        self.reading_of(first)
        self.commit()
        rel = "eval/budget/budget-auth-a3-engine.json"
        self.say(github, ("approve", rel))
        self.assert_rejected("superseded_authorization", self.VERIFY, str(self.root / rel))

    def reading_of(self, first: Path) -> None:
        write_json(self.root / "reports/budget/B-10/ledger-readout-s1.json", {
            "schema": "rsia.budget_ledger_readout.v1", "budget_line": "B-10", "authorization_seq": 1,
            "authorization_sha256": hashlib.sha256(first.read_bytes()).hexdigest(), "read_at_utc": DEFAULT_TS,
            "roots": [ledger_root("a3:e1", 100)], "settled_usd_micros": 0, "open_reserve_usd_micros": 0})

    def test_only_a_run_that_read_an_approval_says_a_file_is_effective(self) -> None:
        github = self.git_repo(None)
        self.put(make_valid_doc("B-05"))
        self.records("reports/budget/B-05", [])
        self.commit()
        entry = self.assert_accepted()["files"][0]  # never approved
        self.assertIsNone(entry["effective"])
        self.assertLessEqual({"effective", "effective_needs_verify_git_commit"}, set(entry["not_checked"]))
        self.say(github, ("approve", self.FIRST))
        entry = self.assert_accepted(self.VERIFY)["files"][0]
        self.assertIs(entry["effective"], True)
        self.assertNotIn("effective", entry["not_checked"])

    # The 14-day check counted from T0 ----------------------------------
    T0_WINDOW = "--require-t0-window"
    NOW = datetime(2027, 6, 1, tzinfo=timezone.utc)

    def at(self, **before) -> str:
        return (self.NOW - timedelta(**before)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def fault(self, status: str, at: str | None = None, *candidates: str | None) -> str | None:
        t0 = {"status": status, "path": None, "authorized_at_utc": at}
        if candidates:
            t0["candidates"] = [{"path": str(n), "authorized_at_utc": c} for n, c in enumerate(candidates)]
        return vba._t0_window_fault(t0, self.NOW)

    def test_t0_window_of_a_set_date_ends_at_14_days(self) -> None:
        self.assertIsNone(self.fault("set", self.at()))
        self.assertIsNone(self.fault("set", self.at(days=14, seconds=-1)))
        for before in ({"days": 14}, {"days": 14, "seconds": 1}):
            with self.subTest(before):
                self.assertIn("14 days or more", self.fault("set", self.at(**before)))
        self.assertIn("future", self.fault("set", self.at(seconds=-1)))
        self.assertIsNotNone(self.fault("set", None))

    def test_t0_window_of_an_undetermined_date_counts_from_the_earliest_candidate(self) -> None:
        fresh, stale = self.at(days=1), self.at(days=14)
        self.assertIsNone(self.fault("undetermined", None, fresh, self.at(days=13)))
        for candidates in ((stale, fresh), (fresh, stale)):
            with self.subTest(candidates=candidates):
                self.assertIn("14 days or more", self.fault("undetermined", None, *candidates))
        self.assertIsNone(self.fault("undetermined", None, self.at(days=14, seconds=-1)))
        for candidates in ((None,), (fresh, None), (fresh, "soon")):
            with self.subTest(candidates=candidates):
                self.assertIn("without a date", self.fault("undetermined", None, *candidates))
        self.assertIn("future", self.fault("undetermined", None, fresh, self.at(seconds=-1)))
        self.assertIn("no candidate", self.fault("undetermined"))

    def test_t0_window_of_no_t0(self) -> None:
        self.assertIsNone(self.fault("not_set"))
        self.assertIsNotNone(vba._t0_window_fault(None, self.NOW))
        self.assertIsNotNone(self.fault("something_else", self.at()))

    def window(self, now: str, *extra: str) -> tuple[int, dict]:
        with patch.object(vba, "_utc_now", return_value=vba.parse_iso_utc(now)):
            return self.scan(*extra)

    def test_t0_window_option_changes_only_the_exit_code(self) -> None:
        github = self.gate0()
        self.say(github, ("approve", self.G1), ("approve", self.G2))
        plain_code, plain = self.scan(self.VERIFY)
        self.assertEqual(plain_code, 0, plain)
        self.assertEqual(plain["gate0_t0"]["authorized_at_utc"], "2027-05-01T00:00:00Z")
        for now, expected in (("2027-05-14T23:59:59Z", 0), ("2027-05-15T00:00:00Z", 1),
                              ("2027-04-30T23:59:59Z", 1)):
            with self.subTest(now):
                self.assertEqual(self.window(now, self.VERIFY, self.T0_WINDOW), (expected, plain))
                self.assertEqual(self.window(now, self.VERIFY), (0, plain))

    def test_t0_window_option_keeps_a_refused_run_refused(self) -> None:
        github = self.gate0()
        self.say(github)  # nothing approved: T0 is not set, and the run is refused
        code, report = self.window("2027-05-02T00:00:00Z", self.VERIFY, self.T0_WINDOW)
        self.assertEqual((code, report["valid"], report["gate0_t0"]["status"]), (1, False, "not_set"))

    def test_t0_window_option_needs_the_approvals(self) -> None:
        for args in (["--repo-root", ".", self.T0_WINDOW], [self.T0_WINDOW, "--check-history"]):
            with self.subTest(args=args):
                stderr = io.StringIO()
                with redirect_stderr(stderr), self.assertRaises(SystemExit) as caught:
                    vba.main(args)
                self.assertEqual(caught.exception.code, 2)
                self.assertIn(self.T0_WINDOW, stderr.getvalue())
        self.assertIn(self.T0_WINDOW, vba.build_arg_parser().format_help())

    def usage_error(self, *args: str) -> str:
        stderr = io.StringIO()
        with redirect_stderr(stderr), self.assertRaises(SystemExit) as caught:
            vba.main(list(args))
        self.assertEqual(caught.exception.code, 2)
        return stderr.getvalue()

    def test_t0_window_option_needs_a_full_scan(self) -> None:
        github = self.gate0()
        self.say(github, ("approve", self.G1), ("approve", self.G2))
        named = str(self.root / self.G2)
        for args in (["--repo-root", str(self.root), named], [named]):
            with self.subTest(args=len(args)):
                self.assertIn(f"{self.T0_WINDOW} needs a full scan",
                              self.usage_error(*args, self.VERIFY, self.T0_WINDOW))
        self.assertIn("full scan", vba.build_arg_parser().format_help())

    def no_gate0(self) -> FakeGitHub:
        """An approved B-05 file and no Gate 0 authorization at all."""
        github = self.git_repo(None)
        self.put(make_valid_doc("B-05"))
        self.records("reports/budget/B-05", [])
        self.commit()
        self.say(github, ("approve", self.FIRST))
        return github

    def assert_window_refused(self, *extra: str) -> dict:
        code, report = self.window("2027-05-02T00:00:00Z", self.VERIFY, self.T0_WINDOW, *extra)
        self.assertEqual(code, 1, report)
        self.assertIsNone(report["gate0_t0"])
        return report

    def test_t0_window_without_a_gate0_file_has_not_started(self) -> None:
        self.no_gate0()
        plain_code, plain = self.scan(self.VERIFY)
        self.assertEqual((plain_code, plain["gate0_t0"]), (0, None), plain)
        self.assertEqual(self.window("2027-05-02T00:00:00Z", self.VERIFY, self.T0_WINDOW), (0, plain))

    def test_t0_window_without_a_gate0_file_needs_a_valid_report(self) -> None:
        github = self.no_gate0()
        self.say(github)
        report = self.assert_window_refused()
        history = report["history"]
        self.assertEqual(
            (report["valid"], history["commit_is_main_head"], history["main_is_github_head"]),
            (False, True, True),
        )

    def test_t0_window_without_a_gate0_file_needs_the_head_of_main(self) -> None:
        self.no_gate0()
        old = self.git("rev-parse", "HEAD")
        write_json(self.root / "note.json", {})
        self.commit()
        report = self.assert_window_refused("--commit", old)
        self.assertEqual((report["valid"], report["history"]["commit_is_main_head"]), (True, False))

    def test_t0_window_without_a_gate0_file_needs_githubs_head(self) -> None:
        github = self.no_gate0()
        github.head = "f" * 40
        report = self.assert_window_refused()
        self.assertIs(report["history"]["main_is_github_head"], False)

    def test_t0_not_started_needs_every_condition(self) -> None:
        def report(**changes: object) -> dict:
            history = {"commit_is_main_head": True, "main_is_github_head": True}
            history.update({k: changes.pop(k) for k in list(changes) if k in history})
            return {"valid": True, "gate0_t0": None, "history": history,
                    "files": [{"path": self.FIRST}], **changes}

        self.assertTrue(vba._t0_not_started(report()))
        for name, changes in (
            ("invalid", {"valid": False}),
            ("not the head of main", {"commit_is_main_head": False}),
            ("not GitHub's head", {"main_is_github_head": False}),
            ("GitHub's head not read", {"main_is_github_head": None}),
            ("no history", {"history": None}),
            ("a T0", {"gate0_t0": {"status": "not_set"}}),
            ("a B-01 file", {"files": [{"path": self.FIRST}, {"path": self.G1}]}),
            ("a path that does not tell", {"files": [{"path": "elsewhere.json"}]}),
        ):
            with self.subTest(name):
                self.assertFalse(vba._t0_not_started(report(**changes)))
        without = report()
        del without["gate0_t0"]
        self.assertFalse(vba._t0_not_started(without))

    def test_t0_window_refuses_a_b01_file_deleted_on_main(self) -> None:
        github = self.no_gate0()
        path = self.put(make_valid_doc("B-01"))
        self.commit()
        path.unlink()
        self.commit()
        self.say(github, ("approve", self.FIRST))
        report = self.assert_window_refused()
        self.assertIn("authorization_history_rewritten", self.codes(report))

    def test_t0_window_refuses_a_b01_approval_that_is_not_on_main(self) -> None:
        github = self.no_gate0()
        github.comments.append(comment(
            f"RSIA approve file {self.G1} commit {self.git('rev-parse', 'HEAD')} sha256 {HEX_A}",
            9, "2027-07-09T00:00:00Z",
        ))
        report = self.assert_window_refused()
        self.assertFalse(report["valid"])

    # T0 ----------------------------------------------------------------
    G1 = "eval/gate0/g0-20270115-a/budget-auth-gate0-g0-20270115-a.json"
    G2 = "eval/gate0/g0-20270301-b/budget-auth-gate0-g0-20270301-b.json"

    def gate0(self) -> FakeGitHub:
        github = self.git_repo(None)
        first = self.put(make_valid_doc("B-01", authorized_at_utc="2027-05-01T00:00:00Z"))
        self.put(self.renew(first, "B-01", 2, settled=0, registration_id="g0-20270301-b",
                            limit_usd_micros=720_000_000), renewal=False)
        self.records("reports/gate0/g0-20270115-a", [])
        self.commit()
        return github

    def t0(self, github: FakeGitHub, *statements: tuple) -> dict:
        self.say(github, *statements)
        return self.scan(self.VERIFY)[1]["gate0_t0"]

    def test_t0_is_the_first_file_ever_approved(self) -> None:
        github = self.gate0()
        first = {"status": "set", "path": self.G1, "authorized_at_utc": "2027-05-01T00:00:00Z"}
        self.assertEqual(self.t0(github, ("approve", self.G1)), first)
        self.assertEqual(self.t0(github, ("approve", self.G1), ("approve", self.G2)), first)
        self.assertEqual(self.t0(github, ("approve", self.G1), ("revoke", self.G1), ("approve", self.G2)), first)
        candidates = [
            {"path": self.G1, "authorized_at_utc": "2027-05-01T00:00:00Z"},
            {"path": self.G2, "authorized_at_utc": DEFAULT_TS},
        ]
        for statements in ((("approve", self.G2),), (("revoke", self.G1), ("approve", self.G2))):
            with self.subTest(statements=len(statements)):
                found = self.t0(github, *statements)
                self.assertEqual((found["status"], found["authorized_at_utc"]), ("undetermined", None))
                self.assertEqual(found["candidates"], candidates)
        nothing = self.t0(github)
        self.assertEqual(nothing["status"], "not_set")
        self.assertEqual(nothing["not_checked"], ["deleted_approval_comments"])

    def two_attempts(self, line: str) -> tuple:
        """B-01 attempt 1 and an attempt-2 file of the given line, dated earlier."""
        github = self.git_repo(None)
        parts = parts_of(smoke=15_000_000, pilot=120_000_000, canary=6_720_000, main=578_280_000)
        first = self.put(make_valid_doc("B-01", price_snapshot_sha256=BAL_SHA, parts=parts))
        second = self.put(make_valid_doc(
            line, price_snapshot_sha256=BAL_SHA, parts=parts, attempt=2,
            registration_id="g0-20270301-b", authorized_at_utc="2027-05-01T00:00:00Z",
        ), renewal=False)
        self.records("reports/gate0/g0-20270115-a", [])
        self.records("reports/gate0/g0-20270301-b", [])
        self.commit()
        return github, *(path.relative_to(self.root).as_posix() for path in (first, second))

    def reports(self, *names: str) -> list:
        """gate0_t0 of the full scan and of each run that names one of the files."""
        runs = [self.scan(self.VERIFY)] + [self.scan(self.VERIFY, str(self.root / n)) for n in names]
        return [report["gate0_t0"] for _, report in runs]

    def test_a_later_attempt_on_b12_does_not_date_t0(self) -> None:
        github, first, second = self.two_attempts("B-12")
        self.say(github, ("approve", first), ("approve", second))
        self.assert_accepted(self.VERIFY)
        expected = {"status": "set", "path": first, "authorized_at_utc": DEFAULT_TS}
        self.assertEqual(self.reports(first), [expected, expected])

    def test_every_run_reads_every_b01_file(self) -> None:
        # B-01 has attempt 1 only; a second attempt under that line is refused and still read.
        github, first, second = self.two_attempts("B-01")
        for statements, status in (
            ((("approve", first), ("approve", second)), "set"),
            ((("approve", second),), "undetermined"),
        ):
            with self.subTest(status=status):
                self.say(github, *statements)
                self.assertIn("invalid_attempt", self.codes(self.scan(self.VERIFY)[1]))
                full, one, other = self.reports(first, second)
                self.assertEqual((full["status"], one, other), (status, full, full))
                self.assertEqual(full["path"], first if status == "set" else None)

    def test_t0_is_not_guessed(self) -> None:
        github = self.gate0()
        (self.root / self.G1).write_text((self.root / self.G1).read_text() + "\n", encoding="utf-8")
        self.commit()
        self.assertEqual(self.t0(github, ("approve", self.G1))["status"], "undetermined")


# ----------------------------------------------------------------------
# plan2:D-121: what reached main is not rewritten, and is checked on entry.
# ----------------------------------------------------------------------
class RecordHistoryTests(_LedgerCase):
    ROWS = "reports/budget/B-05/dispatches.jsonl"
    CODE = "spend_record_rewritten"

    def history(self) -> set:
        return self.codes(self.scan("--check-history", "HEAD")[1])

    def committed_rows(self) -> Path:
        self.git_repo(None)
        self.put(make_valid_doc("B-05", limit_usd_micros=1000))
        path = self.records("reports/budget/B-05", [row(1, 7), row(1, 5)])
        self.commit()
        return path

    def test_appending_rows_is_accepted(self) -> None:
        self.committed_rows()
        self.records("reports/budget/B-05", [row(1, 7), row(1, 5), row(1, 3)])
        self.commit()
        self.assertEqual(self.history(), set())

    def test_rows_may_not_be_removed_changed_or_deleted(self) -> None:
        for name, change in (
            ("removed", lambda p: self.records("reports/budget/B-05", [row(1, 7)])),
            ("lowered", lambda p: self.records("reports/budget/B-05", [row(1, 7), row(1, 4)])),
            ("reordered", lambda p: self.records("reports/budget/B-05", [row(1, 5), row(1, 7)])),
            ("deleted", lambda p: p.unlink()),
            ("renamed", lambda p: p.rename(p.with_name("old.jsonl"))),
        ):
            with self.subTest(name):
                self.setUp()
                change(self.committed_rows())
                self.commit()
                self.assertEqual(self.history(), {self.CODE})

    def test_rows_may_not_be_replaced_by_deleting_or_renaming_first(self) -> None:
        for name, take_away in (("deleted", lambda p: p.unlink()),
                                ("renamed", lambda p: p.rename(p.with_name("old.jsonl")))):
            for commits in (2, 3):
                with self.subTest(name, commits=commits):
                    self.setUp()
                    path = self.committed_rows()
                    take_away(path)
                    self.commit()
                    if commits == 3:
                        write_json(self.root / "note.json", {})
                        self.commit()
                    self.records("reports/budget/B-05", [row(1, 6)])
                    self.commit()
                    self.assertEqual(self.history(), {self.CODE})

    def test_a_row_without_its_newline_may_not_be_extended(self) -> None:
        path = self.committed_rows()
        path.write_bytes(path.read_bytes() + b'{"a":1}')
        self.commit()
        path.write_bytes(path.read_bytes() + b"2\n")
        self.commit()
        # The row so completed is not a record either.
        self.assertEqual(self.history(), {self.CODE, "invalid_dispatch_record"})

    def test_changes_on_a_branch_before_its_merge_do_not_count(self) -> None:
        self.git_repo(None)
        self.put(make_valid_doc("B-05", limit_usd_micros=1000))
        self.commit()
        self.git("checkout", "-q", "-b", "work")
        self.records("reports/budget/B-05", [row(1, 7)])
        self.commit()
        self.records("reports/budget/B-05", [row(1, 6)])
        self.commit()
        self.git("checkout", "-q", "main")
        self.git("merge", "-q", "--no-ff", "-m", "Merge", "work")
        self.assertEqual(self.history(), set())

    def test_the_violation_belongs_to_the_line_of_the_record(self) -> None:
        self.git_repo(None)
        arm = self.put(make_valid_doc("B-07"))
        other = self.put(make_valid_doc("B-05"))
        reg = json.loads(arm.read_text())["registration_id"]
        rows = self.records(f"reports/experiments/{reg}", [row(1, 7, part="canary")])
        self.commit()
        rows.unlink()
        self.commit()
        self.assertIn(self.CODE, self.codes(self.scan("--verify-git-commit", str(arm))[1]))
        self.assertNotIn(self.CODE, self.codes(self.scan("--verify-git-commit", str(other))[1]))

    def test_a_record_of_an_unknown_registration_belongs_to_every_line(self) -> None:
        self.git_repo(None)
        other = self.put(make_valid_doc("B-05"))
        rows = self.records("reports/experiments/nobody", [row(1, 7)])
        self.commit()
        rows.unlink()
        self.commit()
        self.assertIn(self.CODE, self.codes(self.scan("--verify-git-commit", str(other))[1]))

    def test_a_row_lowered_on_main_refuses_the_run_that_releases_money(self) -> None:
        # 300 was spent; the row is then rewritten to 100 and later files carry 100.
        github = self.git_repo(None)
        first = self.put(make_valid_doc("B-05", limit_usd_micros=1000))
        self.records("reports/budget/B-05", [row(1, 300)])
        self.commit()
        self.records("reports/budget/B-05", [row(1, 100)])
        self.commit()
        second = self.put(self.renew(first, "B-05", 2, settled=100, limit_usd_micros=100))
        self.commit()
        third = self.put(self.renew(second, "B-05", 3, settled=100, limit_usd_micros=100))
        self.commit()
        # A later commit that leaves the file alone does not hide the earlier rewrite.
        rels = [p.relative_to(self.root).as_posix() for p in (first, second, third)]
        SupersededFileRepairTests.say(
            self, github, ("approve", rels[0]), ("revoke", rels[1]), ("approve", rels[2]))
        for names in ((), (str(third),)):
            with self.subTest(named=bool(names)):
                report = self.assert_rejected(self.CODE, "--verify-git-commit", *names)
                newest = next(e for e in report["files"] if e["authorization_seq"] == 3)
                self.assertIn(self.CODE, {e["code"] for e in newest["errors"]})

    def test_a_row_recorded_too_low_is_made_up_by_a_further_row(self) -> None:
        # plan2:D-121: the old row stays. The further row copies it, takes the next
        # request_seq and names the request it corrects; an http_error row is made
        # up as a completed one.
        for name, original in (
            ("usage", row(1, 30, request_seq=0)),
            ("reserve", row(1, 30, by="reserve", request_seq=0)),
            ("http_error", row(1, 0, request_seq=0, terminal_reason="http_error")),
        ):
            with self.subTest(name):
                self.setUp()
                self.git_repo(None)
                first = self.put(make_valid_doc("B-05", limit_usd_micros=1000))
                self.records("reports/budget/B-05", [original])
                self.commit()
                further = dict(original, request_seq=1, settled_usd_micros=270, corrects_request_seq=0)
                if original["terminal_reason"] == "http_error":
                    further.update(settled_by="usage", terminal_reason="completed")
                self.records("reports/budget/B-05", [original, further])
                before = original["settled_usd_micros"]
                reserved = original["settled_by"] == "reserve"
                totals = dict(settled=0, reserve=before + 270) if reserved else dict(settled=before + 270, reserve=0)
                second = self.renew(first, "B-05", 2, limit_usd_micros=100, **totals)
                path = self.put(second)
                self.commit()
                self.assert_accepted("--check-history", "HEAD")
                self.assert_accepted()
                short = "prior_open_reserve_usd_micros" if reserved else "prior_settled_usd_micros"
                write_json(path, dict(second, **{short: before}))
                self.assert_rejected("prior_totals")

    def test_a_reading_is_written_once(self) -> None:
        for name in ("edited", "removed"):
            with self.subTest(name):
                self.setUp()
                self.git_repo(None)
                first = self.put(make_valid_doc("B-10", billing_scope="a3:e1", limit_usd_micros=100_000_000))
                self.commit()
                read = self.reading(first, [ledger_root("a3:e1", 100_000_000, spent=90)], settled=90, open_reserve=0)
                self.commit()
                self.assertEqual(self.history(), set())
                if name == "edited":
                    self.reading(first, [ledger_root("a3:e1", 100_000_000, spent=7)], settled=7, open_reserve=0)
                else:
                    read.unlink()
                self.commit()
                self.assertEqual(self.history(), {self.CODE})


class EnteredRecordTests(_LedgerCase):
    def test_a_row_names_a_part_of_its_own_file_at_once(self) -> None:
        self.put(make_valid_doc("B-02"))
        self.records("reports/budget/B-02", [row(1, 5, part="a0b")])
        self.assert_accepted()
        for part in ("main", None):
            with self.subTest(part=part):
                self.records("reports/budget/B-02", [row(1, 5, part=part)])
                self.assert_rejected("part_not_in_authorization")

    def test_a_reading_is_checked_before_any_file_uses_it(self) -> None:
        first = self.put(make_valid_doc("B-10", billing_scope="a3:e1", limit_usd_micros=100_000_000))
        root = ledger_root("a3:e1", 100_000_000, spent=7)
        self.reading(first, [root], settled=7, open_reserve=0)
        self.assert_accepted()
        for roots, settled, code_name in (
            ([root], 6, "ledger_readout_totals"),
            ([dict(root, stopped=False)], 7, "ledger_root_not_stopped"),
            ([ledger_root("a3:e9", 100_000_000, spent=7)], 7, "ledger_scope_mismatch"),
        ):
            with self.subTest(code_name):
                self.reading(first, roots, settled=settled, open_reserve=0)
                self.assert_rejected(code_name)
        self.reading(first, [root], settled=7, open_reserve=0, extra=1)
        self.assert_rejected("invalid_ledger_readout")

    def test_a_reading_without_its_authorization_is_refused(self) -> None:
        first = self.put(make_valid_doc("B-10", billing_scope="a3:e1", limit_usd_micros=100_000_000))
        write_json(self.root / "reports/budget/B-10/ledger-readout-s7.json", {})
        self.assertTrue(first.exists())
        self.assert_rejected("ledger_readout_mismatch")


class RegistrationDigestTests(CorrectionAndRerunTests):
    def indented_original(self) -> Path:
        first = self.first()
        path = self.root / f"eval/registrations/{self.REG}.json"
        path.write_text(json.dumps(json.loads(path.read_text()), indent=2) + "\n", encoding="utf-8")
        self.reading(first, self.roots(), settled=0, open_reserve=0)
        return first

    def test_the_canonical_digest_names_the_original(self) -> None:
        for name, digest, expected in (
            ("canonical", lambda raw: digest_of(json.loads(raw)), True),
            ("file bytes", lambda raw: hashlib.sha256(raw).hexdigest(), False),
        ):
            with self.subTest(name):
                first = self.indented_original()
                raw = (self.root / f"eval/registrations/{self.REG}.json").read_bytes()
                self.supplement(supplements=digest(raw))
                self.rerun(first)
                if expected:
                    self.assert_accepted()
                else:
                    self.assert_rejected("supplement_registration_not_authorizable")

    def test_an_original_changed_in_one_value_is_not_the_named_one(self) -> None:
        first = self.indented_original()
        path = self.root / f"eval/registrations/{self.REG}.json"
        self.supplement(supplements=digest_of(json.loads(path.read_text())))
        changed = json.loads(path.read_text())
        changed["streams"][0]["trial_id"] += "x"
        write_jcs(path, changed)
        self.rerun(first)
        self.assert_rejected("supplement_registration_not_authorizable")

    def test_an_original_without_a_canonical_digest_is_never_named(self) -> None:
        first = self.indented_original()
        path = self.root / f"eval/registrations/{self.REG}.json"
        self.supplement(supplements=None)
        write_json(path, dict(json.loads(path.read_text()), note=1.5))
        self.rerun(first)
        self.assert_rejected("supplement_registration_not_authorizable")


# Only the digest tests above; the inherited ones already run in their own class.
for _name in [n for n in dir(CorrectionAndRerunTests) if n.startswith("test_")]:
    setattr(RegistrationDigestTests, _name, None)


class CorrectionLimitTests(_LedgerCase):
    FIRST = "eval/budget/budget-auth-a4.json"

    def pair(self, **changed) -> Path:
        write_jcs(self.root / "eval/registrations/a4-20270801-a.json", meta_registration("a4-20270801-a"))
        first = self.put(b14_doc(approval_presence="enforced"))
        return self.put(self.renew(first, "B-14", 2, settled=0, **changed), renewal=True)

    def test_a_correction_may_differ_in_date_and_presence(self) -> None:
        self.pair(approval_presence="unenforced", authorized_at_utc="2027-07-01T00:00:00Z")
        report = self.assert_accepted()
        notes = {e["authorization_seq"]: e["not_checked"] for e in report["files"]}
        self.assertIn("corrected_scopes_never_authorized", notes[2])
        self.assertNotIn("corrected_scopes_never_authorized", notes[1])

    def test_a_correction_may_not_move_scopes_parts_or_items(self) -> None:
        items = scope_items(216_000_000, 34_000_000)
        moved = [dict(item) for item in items]
        moved[0]["billing_scope"] = "a4:other"
        changed = [dict(item) for item in items]
        changed[0]["limit_usd_micros"] += 1
        for name, overrides in (
            ("scope", {"billing_scopes": moved}),
            ("item", {"billing_scopes": changed}),
            ("part", {"parts": parts_of(search=216_000_000, holdout_meta=33_999_999),
                      "limit_usd_micros": 249_999_999}),
        ):
            with self.subTest(name):
                self.pair(**overrides)
                self.assert_rejected("b14_correction_mismatch")

    def test_a_wrong_price_digest_of_an_unused_file_is_corrected(self) -> None:
        write_jcs(self.root / "eval/registrations/a4-20270801-a.json", meta_registration("a4-20270801-a"))
        first = self.put(b14_doc(price_snapshot_sha256=HEX_A), seed=False)
        self.put(self.renew(first, "B-14", 2, settled=0, price_snapshot_sha256=BAL_SHA), renewal=True)
        report = self.assert_accepted()
        self.assertEqual(report["superseded_faults"], [
            {"path": "eval/budget/budget-auth-a4.json", "codes": ["price_snapshot_sha256_mismatch"],
             "spent_usd_micros": None, "not_checked": ["corrected_file_usage"]}
        ])
        first = next(e for e in report["files"] if e["authorization_seq"] == 1)
        self.assertIn("corrected_file_usage", first["not_checked"])
        self.assertIn("superseded_faults_revocation", report["not_checked"])


class BoundaryInputTests(_LedgerCase):
    def test_a_huge_authorization_seq_is_refused_without_building_a_range(self) -> None:
        for line, overrides in (("B-10", {"billing_scope": "s2"}), ("B-05", {})):
            with self.subTest(line):
                self.setUp()
                first = self.put(make_valid_doc(line, **({"billing_scope": "s1"} if overrides else {})))
                self.assertTrue(first.exists())
                self.put(make_valid_doc(
                    line, authorization_seq=10**18, supersedes_authorization_sha256=HEX_A,
                    prior_settled_usd_micros=0, prior_open_reserve_usd_micros=0, **overrides))
                self.assert_rejected("seq_contiguous")

    def test_wrong_types_are_refused_not_raised(self) -> None:
        cases = CorrectionAndRerunTests("test_correction_faults")
        for name, where, key, value in (
            ("streams number", "eval/registrations/a4-20270801-a.json", "streams", 5),
            ("streams boolean", "eval/registrations/a4-20270801-a.json", "streams", True),
            ("scopes number", "eval/budget/budget-auth-a4.json", "billing_scopes", 5),
            ("part list", "eval/budget/budget-auth-a4.json", "billing_scopes", [{"part": [], "limit_usd_micros": []}]),
            ("line list", "eval/budget/budget-auth-a4.json", "budget_line", []),
            ("registration list", "eval/budget/budget-auth-a4.json", "registration_id", []),
        ):
            with self.subTest(name):
                cases.setUp()
                cases.rerun_series()
                path = cases.root / where
                write_jcs(path, dict(json.loads(path.read_text()), **{key: value}))
                self.assertFalse(cases.scan()[1]["valid"])
                cases.doCleanups()


class MutationGapTests(_LedgerCase):
    def test_an_engine_renewal_without_a_repository_is_never_accepted(self) -> None:
        first = make_valid_doc("B-10", billing_scope="s1", limit_usd_micros=100)
        second = make_valid_doc(
            "B-10", billing_scope="s2", limit_usd_micros=100, authorization_seq=2,
            supersedes_authorization_sha256=HEX_A, prior_settled_usd_micros=0, prior_open_reserve_usd_micros=0)
        report = vba.validate_authorization_collection([("a", first), ("b", second)])
        self.assertFalse(report["valid"])
        self.assertIn("ledger_totals_unverified", self.codes(report))
        one = self.put(first)
        two = self.put(dict(second, supersedes_authorization_sha256=hashlib.sha256(one.read_bytes()).hexdigest()))
        self.assertIn("ledger_totals_unverified", self.codes(vba.validate_files([one, two])))

    def b02_second(self, a0b: int, m2: int, spent: int, rows: list) -> None:
        first = self.put(make_valid_doc("B-02"))
        self.put(self.renew(first, "B-02", 2, settled=spent, limit_usd_micros=a0b + m2,
                            parts=parts_of(a0b=a0b, m2=m2)))
        self.records("reports/budget/B-02", rows)

    def test_rows_of_the_file_itself_are_not_spent_amounts(self) -> None:
        self.b02_second(70_000_000, 50_000_000, 30_000_000,
                        [row(1, 30_000_000, part="a0b"), row(2, 5_000_000, part="a0b", arm_run_id="e" * 32)])
        self.assert_accepted()

    def test_an_overspent_fixed_part_is_zero_not_negative(self) -> None:
        self.b02_second(0, 49_999_999, 100_000_001, [row(1, 100_000_001, part="a0b")])
        self.assert_accepted()

    def test_an_overspent_smoke_part_is_zero_not_negative(self) -> None:
        cases = RemainingValueTests("test_gate0_example_of_a_renewal")
        cases.setUp()
        used = [("smoke", 15_000_001), ("pilot", 120_000_000), ("canary", 3_360_000)]
        total = sum(v for _, v in used)
        path = cases.b01(rows=[row(1, v, part=k) for k, v in used], limit=581_639_999,
                         parts={"main": 578_279_999})
        write_json(path, dict(json.loads(path.read_text()), prior_settled_usd_micros=total))
        cases.assert_accepted()
        cases.doCleanups()

    def test_a_rerun_budget_repeats_the_original_item_limits(self) -> None:
        cases = CorrectionAndRerunTests("test_correction_faults")
        for key, item in (("per_group_micros", 1), ("per_stream_meta_micros", 1)):
            with self.subTest(key):
                cases.setUp()
                cases.rerun_series()
                group = cases.ITEM + (item if key == "per_group_micros" else 0)
                meta = cases.HOLDOUT + (item if key == "per_stream_meta_micros" else 0)
                cases.supplement(budget={
                    "budget_line": "B-14", "search_micros": 3 * group, "holdout_meta_micros": meta,
                    "per_group_micros": group, "per_stream_meta_micros": meta})
                self.assertIn("registration_budget_mismatch", self.codes(cases.scan()[1]))
                cases.doCleanups()

    def test_c_cap_stays_checked_until_the_records_recompute(self) -> None:
        cases = RemainingValueTests("test_gate0_example_of_a_renewal")
        cases.setUp()
        used = list(cases.GATE0_USED) + [("main", 1)]
        cases.b01({"main": 100_000_000}, rows=[row(1, v, part=k) for k, v in used], limit=103_360_000)
        write_json(cases.root / cases.GATE0_DIR / "caps.json", {
            "schema": "rsia.gate0_caps.v1", "registration_id": "g0-20270115-a", "cap_in": 1, "cap_out": 1,
            "c_cap_usd_micros": 600_000, "pilot_outcomes_sha256": HEX_A})
        report = cases.scan()[1]  # prior_settled leaves out the main row
        self.assertIn("prior_totals", self.codes(report))
        newest = next(e for e in report["files"] if e["authorization_seq"] == 2)
        self.assertEqual(newest["c_cap_check"], "exceeds_main")
        cases.doCleanups()


# ----------------------------------------------------------------------
# What no longer matters about a revoked, superseded file.
# ----------------------------------------------------------------------
class SupersededToleranceTests(_LedgerCase):
    VERIFY = "--verify-git-commit"
    F1 = "eval/budget/budget-auth-a1-gold.json"
    F2 = "eval/budget/budget-auth-a1-gold-s2.json"
    F3 = "eval/budget/budget-auth-a1-gold-s3.json"
    T1, T2 = "2027-06-02T00:00:00Z", "2027-06-03T00:00:00Z"
    ROWS = "reports/budget/B-05"
    say = SupersededFileRepairTests.say

    def entry(self, report: dict, rel: str) -> dict:
        return next(e for e in report["files"] if e["path"] == rel)

    def listed(self, report: dict) -> list:
        return [(f["path"], f["codes"], f["spent_usd_micros"]) for f in report["superseded_faults"]]

    def over_cap(self) -> FakeGitHub:
        github = self.git_repo(None)
        first = self.put(make_valid_doc("B-05", limit_usd_micros=vba.BUDGET_LINE_CAPS["B-05"] + 1))
        self.commit()
        self.put(self.renew(first, "B-05", 2, settled=0, limit_usd_micros=100))
        self.records(self.ROWS, [])
        self.commit(self.T1)
        return github

    def test_a_revoked_over_cap_file_is_repaired_by_the_next(self) -> None:
        github = self.over_cap()
        offline = self.assert_accepted()
        self.assertEqual(self.listed(offline), [(self.F1, ["limit_exceeds_line_cap"], 0)])
        self.assertIn("superseded_faults_revocation", offline["not_checked"])
        self.assertIn("superseded_faults_revocation", self.entry(offline, self.F1)["not_checked"])
        self.say(github, ("revoke", self.F1), ("approve", self.F2))
        report = self.assert_accepted(self.VERIFY)
        self.assertEqual(self.listed(report), [(self.F1, ["limit_exceeds_line_cap"], 0)])
        self.assertNotIn("superseded_faults_revocation", report["not_checked"])
        # Naming the newest file gives the verdict of the whole series.
        named = self.assert_accepted(self.VERIFY, str(self.root / self.F2))
        self.assertEqual(self.listed(named), self.listed(report))
        self.assert_rejected("limit_exceeds_line_cap", self.VERIFY, str(self.root / self.F1))

    def test_without_the_revocation_the_fault_refuses(self) -> None:
        github = self.over_cap()
        self.say(github, ("approve", self.F1), ("approve", self.F2))
        report = self.assert_rejected("limit_exceeds_line_cap", self.VERIFY)
        self.assertEqual(report["superseded_faults"], [])

    def test_a_revocation_without_a_next_file_refuses(self) -> None:
        github = self.git_repo(None)
        self.put(make_valid_doc("B-05", limit_usd_micros=vba.BUDGET_LINE_CAPS["B-05"] + 1))
        self.commit()
        self.say(github, ("revoke", self.F1))
        self.assert_rejected("limit_exceeds_line_cap", self.VERIFY)
        self.assert_rejected("limit_exceeds_line_cap")

    def test_the_next_file_must_itself_be_faultless(self) -> None:
        cap = vba.BUDGET_LINE_CAPS["B-05"]
        first = self.put(make_valid_doc("B-05", limit_usd_micros=cap + 10))
        self.records(self.ROWS, [row(1, cap - 1)])
        second = self.renew(first, "B-05", 2, settled=cap - 1, limit_usd_micros=1)
        path = self.put(second)
        self.assert_accepted()
        write_json(path, dict(second, limit_usd_micros=2))
        report = self.assert_rejected("cumulative_cap")
        self.assertIn("limit_exceeds_line_cap", self.codes(report))
        self.assertEqual(report["superseded_faults"], [])

    def test_the_next_file_must_recompute_the_totals(self) -> None:
        first = self.put(make_valid_doc("B-05", limit_usd_micros=vba.BUDGET_LINE_CAPS["B-05"] + 1))
        self.put(self.renew(first, "B-05", 2, settled=0, limit_usd_micros=100))
        report = self.assert_rejected("dispatch_records_missing")
        self.assertIn("limit_exceeds_line_cap", self.codes(report))

    def overdeclared(self, spent: int) -> None:
        github = self.git_repo(None)
        first = self.put(make_valid_doc("B-05", limit_usd_micros=1000))
        self.records(self.ROWS, [row(1, spent)])
        self.commit()
        second = self.put(self.renew(first, "B-05", 2, settled=10, limit_usd_micros=100))
        self.commit(self.T1)
        self.put(self.renew(second, "B-05", 3, settled=7, limit_usd_micros=100))
        self.commit(self.T2)
        self.say(github, ("approve", self.F1), ("revoke", self.F2), ("approve", self.F3))

    def test_an_overstated_total_does_not_hold_the_next_file_down(self) -> None:
        self.overdeclared(7)
        report = self.assert_accepted(self.VERIFY)
        self.assertEqual(self.listed(report), [(self.F2, ["prior_totals"], 0)])
        self.assertEqual(self.entry(report, self.F3)["prior_totals_source"], "dispatch_records")

    def test_the_next_file_may_not_understate_what_was_spent(self) -> None:
        self.overdeclared(8)
        report = self.assert_rejected("prior_totals", self.VERIFY)
        self.assertIn("settled_below_previous", self.codes(report))
        self.assertEqual(report["superseded_faults"], [])

    def test_a_total_below_a_file_that_was_not_revoked_stays_refused(self) -> None:
        github = self.git_repo(None)
        previous = self.put(make_valid_doc("B-05", limit_usd_micros=1000))
        self.records(self.ROWS, [row(1, 7)])
        self.commit()
        for seq, total in ((2, 20), (3, 30), (4, 7)):
            previous = self.put(self.renew(previous, "B-05", seq, settled=total, limit_usd_micros=100))
            self.commit()
        rels = [self.F1, self.F2, self.F3, "eval/budget/budget-auth-a1-gold-s4.json"]
        self.say(github, ("approve", rels[0]), ("approve", rels[1]), ("revoke", rels[2]), ("approve", rels[3]))
        report = self.assert_rejected("settled_below_previous", self.VERIFY)
        self.assertEqual(report["superseded_faults"], [])

    def test_a_row_that_arrives_late_can_be_told(self) -> None:
        github = self.git_repo(None)
        first = self.put(make_valid_doc("B-05", limit_usd_micros=1000))
        self.records(self.ROWS, [row(1, 7)])
        self.commit()
        second = self.put(self.renew(first, "B-05", 2, settled=7, limit_usd_micros=100))
        self.commit(self.T1)
        self.records(self.ROWS, [row(1, 7), row(1, 5)])
        self.put(self.renew(second, "B-05", 3, settled=12, limit_usd_micros=100))
        self.commit(self.T2)
        self.assert_accepted()
        self.say(github, ("approve", self.F1), ("revoke", self.F2), ("approve", self.F3))
        report = self.assert_accepted(self.VERIFY)
        self.assertEqual([f[0] for f in self.listed(report)], [self.F2])
        self.assertIn("dispatch_records_late", self.listed(report)[0][1])

    def test_a_removed_row_is_not_tolerated(self) -> None:
        github = self.git_repo(None)
        first = self.put(make_valid_doc("B-05", limit_usd_micros=1000))
        self.records(self.ROWS, [row(1, 7), row(1, 5)])
        self.commit()
        second = self.put(self.renew(first, "B-05", 2, settled=12, limit_usd_micros=100))
        self.commit(self.T1)
        self.records(self.ROWS, [row(1, 7)])
        self.put(self.renew(second, "B-05", 3, settled=7, limit_usd_micros=100))
        self.commit(self.T2)
        self.assert_rejected("spend_record_rewritten", "--check-history", "HEAD")
        self.say(github, ("approve", self.F1), ("revoke", self.F2), ("approve", self.F3))
        self.assert_rejected("spend_record_rewritten", self.VERIFY, str(self.root / self.F3))

    def late_reading(self, third_declares: int) -> list:
        github = self.git_repo(None)
        engine = {"limit_usd_micros": 100_000_000}
        first = self.put(make_valid_doc("B-10", billing_scope="a3:e1", **engine))
        self.commit()
        second = self.put(self.renew(first, "B-10", 2, settled=0, billing_scope="a3:e2", **engine))
        self.commit(self.T1)
        self.reading(first, [ledger_root("a3:e1", 100_000_000, spent=7)], settled=7, open_reserve=0,
                     read_at_utc=self.T2)
        self.reading(second, [ledger_root("a3:e2", 1)], settled=0, open_reserve=0, read_at_utc=self.T2)
        third = self.put(self.renew(second, "B-10", 3, settled=third_declares, billing_scope="a3:e3",
                                    authorized_at_utc=self.T2, **engine))
        self.commit(self.T2)
        rels = [p.relative_to(self.root).as_posix() for p in (first, second, third)]
        self.say(github, ("approve", rels[0]), ("revoke", rels[1]), ("approve", rels[2]))
        return rels

    def test_a_reading_that_arrives_late_can_be_told(self) -> None:
        rels = self.late_reading(7)
        report = self.assert_accepted(self.VERIFY)
        self.assertEqual([(f[0], f[2]) for f in self.listed(report)], [(rels[1], 0)])
        self.assertEqual(self.entry(report, rels[2])["prior_totals_source"], "ledger_readouts")

    def test_a_late_reading_still_has_to_be_counted(self) -> None:
        self.late_reading(0)
        self.assert_rejected("ledger_prior_totals", self.VERIFY)

    def test_a_wrong_price_is_refused_once_anything_was_spent(self) -> None:
        # plan2:D-121 B-14: the registration names the price its authorization must cite.
        cases = CorrectionAndRerunTests("test_correction_faults")
        cases.setUp()
        first = cases.first(price_snapshot_sha256=HEX_A)
        cases.reading(first, cases.roots(5), settled=5, open_reserve=0)
        cases.supplement()
        cases.rerun(first, settled=5)
        report = cases.scan()[1]
        self.assertIn("price_snapshot_sha256_mismatch", self.codes(report))
        self.assertEqual(report["superseded_faults"], [])
        cases.doCleanups()

    def test_a_registration_edited_to_match_a_wrong_billing_domain_refuses(self) -> None:
        cases = CorrectionAndRerunTests("test_correction_faults")
        cases.setUp()
        self.addCleanup(cases.doCleanups)
        github = cases.git_repo(None)
        first = cases.first()
        cases.reading(first, cases.roots(), settled=0, open_reserve=0)
        cases.commit()
        cases.supplement()
        scopes = cases.rerun_scopes(prefix="x")  # not the billing scopes the registration names
        second = cases.rerun(first, billing_scopes=scopes)
        cases.commit()
        cases.reading(second, [ledger_root(e["billing_scope"], e["limit_usd_micros"]) for e in scopes],
                      settled=0, open_reserve=0)
        cases.supplement("a4-20270915-r2", stream_seq=2, prefix="r2")
        third = cases.rerun(second, 3, registration_id="a4-20270915-r2", stream_seq=2, prefix="r2")
        cases.commit()
        rels = [path.relative_to(cases.root).as_posix() for path in (first, second, third)]
        verbs = (("approve", rels[0]), ("revoke", rels[1]), ("approve", rels[2]))
        self.say.__func__(cases, github, *verbs)
        cases.assert_rejected("billing_scope_registration_mismatch", self.VERIFY, str(third))
        cases.supplement(prefix="x")  # edited afterwards to agree with the second file
        cases.commit()
        self.say.__func__(cases, github, *verbs)
        report = cases.assert_rejected("registration_late", self.VERIFY, str(third))
        self.assertEqual(report["superseded_faults"], [])

    def test_a_corrected_file_written_low_refuses_though_revoked(self) -> None:
        cases = CorrectionAndRerunTests("test_correction_faults")
        cases.setUp()
        self.addCleanup(cases.doCleanups)
        github = cases.git_repo(None)
        items = scope_items(216_000_000, 34_000_000)
        items[0]["limit_usd_micros"] -= 1
        low = dict(billing_scopes=items, limit_usd_micros=249_999_999,
                   parts=parts_of(search=215_999_999, holdout_meta=34_000_000))
        first = cases.first(**low)
        second = cases.correction(first, **low)
        cases.register("a4-b", "a4b")
        third = cases.put(cases.renew(second, "B-14", 3, settled=0, registration_id="a4-b",
                                      billing_scopes=scope_items(216_000_000, 34_000_000, "a4b")), renewal=True)
        cases.reading(second, [ledger_root(i["billing_scope"], i["limit_usd_micros"]) for i in items],
                      settled=0, open_reserve=0)
        cases.commit()
        rels = [path.relative_to(cases.root).as_posix() for path in (first, second, third)]
        self.say.__func__(cases, github, ("revoke", rels[0]), ("revoke", rels[1]), ("approve", rels[2]))
        report = cases.assert_rejected("part_formula_mismatch", self.VERIFY)
        # The correction's own reading covers it; the file it corrects has none and is not set aside.
        self.assertEqual([found["path"] for found in report["superseded_faults"]], [rels[1]])
        entry = self.entry(report, rels[0])
        self.assertFalse(entry["valid"])
        self.assertIn("billing_scope_split_mismatch", [error["code"] for error in entry["errors"]])

    def test_a_b14_limit_above_the_registration_is_listed_without_ledger_conditions(self) -> None:
        cases = CorrectionAndRerunTests("test_correction_faults")
        cases.setUp()
        self.addCleanup(cases.doCleanups)
        github = cases.git_repo(None)
        first = cases.first(limit_usd_micros=250_000_001)
        roots = cases.roots(5)
        roots[0]["limit_amend_count"] = 1  # a low limit would refuse on this reading
        cases.reading(first, roots, settled=5, open_reserve=0)
        smaller = dict(meta_registration("a4-b", "a4b"), budget=meta_budget(216_000_000, 31_000_000))
        write_jcs(cases.root / "eval/registrations/a4-b.json", smaller)  # leaves room for what was spent
        following = dict(registration_id="a4-b", billing_scopes=scope_items(216_000_000, 31_000_000, "a4b"),
                         parts=parts_of(search=216_000_000, holdout_meta=31_000_000), limit_usd_micros=247_000_000)
        second = cases.put(cases.renew(first, "B-14", 2, settled=5, **following), renewal=True)
        cases.commit()
        rels = [path.relative_to(cases.root).as_posix() for path in (first, second)]
        verbs = (("revoke", rels[0]), ("approve", rels[1]))
        self.say.__func__(cases, github, *verbs)
        report = cases.assert_accepted(self.VERIFY)
        found, = report["superseded_faults"]
        self.assertEqual((found["path"], found["spent_usd_micros"]), (rels[0], 5))
        self.assertEqual(found["codes"], ["limit_exceeds_line_cap"])
        # What was spent under it still counts.
        cases.put(cases.renew(first, "B-14", 2, settled=0, **following), renewal=True)
        cases.commit()
        self.say.__func__(cases, github, *verbs)
        cases.assert_rejected("ledger_prior_totals", self.VERIFY)

    def test_a_rerun_may_not_copy_a_revoked_limit_above_the_registration(self) -> None:
        cases = CorrectionAndRerunTests("test_correction_faults")
        cases.setUp()
        self.addCleanup(cases.doCleanups)
        github = cases.git_repo(None)
        first = cases.first(limit_usd_micros=250_000_001)
        cases.reading(first, cases.roots(), settled=0, open_reserve=0)
        cases.commit()
        cases.supplement()
        second = cases.rerun(first)
        cases.commit()
        rels = [path.relative_to(cases.root).as_posix() for path in (first, second)]
        self.say.__func__(cases, github, ("revoke", rels[0]), ("approve", rels[1]))
        report = cases.assert_rejected("supplement_registration_not_authorizable", self.VERIFY)
        self.assertFalse(self.entry(report, rels[1])["valid"])

    def test_a_faulty_original_is_not_copied_by_a_rerun(self) -> None:
        cases = CorrectionAndRerunTests("test_correction_faults")
        cases.setUp()
        first = cases.first(limit_usd_micros=250_000_001)
        cases.reading(first, cases.roots(), settled=0, open_reserve=0)
        cases.supplement()
        cases.rerun(first)
        report = cases.scan()[1]
        self.assertIn("supplement_registration_not_authorizable", self.codes(report))
        self.assertFalse(report["valid"])
        cases.doCleanups()

    def test_only_the_listed_faults_are_set_aside(self) -> None:
        price = sorted(vba.SUPERSEDED_PRICE_FAULTS)
        refused = [
            "price_snapshot_missing", "dispatch_records_missing", "ledger_readout_missing",
            "flagship_manifest_unavailable", "flagship_manifest_approval", "invalid_flagship_manifest",
            "renewal_used_amounts_unavailable", "renewal_capacity_unavailable", "approval_missing",
            "approval_edited", "approval_malformed", "invalid_json", "unknown_budget_line",
            "invalid_registration_id", "non_canonical_path", "seq_contiguous", "single_effective",
            "supersedes_digest", "series_mismatch", "billing_scope_registration_mismatch",
            "duplicate_billing_scope", "invalid_billing_scopes", "invalid_dispatch_record",
            "part_not_in_authorization", "ledger_readout_totals", "ledger_root_not_stopped",
            "ledger_scope_mismatch", "invalid_ledger_readout", "ledger_readout_of_corrected_file",
            "b14_registration_reused", "b14_correction_mismatch", "invalid_supplement_registration",
            "supplement_registration_not_authorizable", "supplement_stream_reused", "spend_record_rewritten",
            "authorization_history_rewritten", "top_level_not_object", "ledger_readout_after_commit",
            "record_without_authorization", "a_code_nobody_listed_yet",
        ]
        for code_name, unused, tolerated in (
            [(c, unused, True) for c in sorted(vba.SUPERSEDED_VALUE_FAULTS) for unused in (True, False)]
            + [(c, True, True) for c in price]
            + [(c, False, False) for c in price]
            + [(c, True, False) for c in refused]
        ):
            with self.subTest(code_name, unused=unused):
                found, old = self.judge(code_name, unused=unused)
                self.assertEqual((bool(found), old["valid"]), (tolerated, tolerated))
        # Each tolerated code is refused again when one condition fails.
        for code_name in sorted(vba.SUPERSEDED_VALUE_FAULTS) + price:
            for name, how in (
                ("not revoked", {"approvals_read": True}),
                ("checked file at fault", {"top_errors": [{"code": code_name, "message": "x"}]}),
                ("totals not recomputed", {"top_source": "unverified"}),
                ("low limit that counts", {"low_limits": {"old"}}),
            ):
                with self.subTest(code_name, why=name):
                    found, old = self.judge(code_name, **how)
                    self.assertEqual((found, old["valid"]), ([], False))

    def judge(self, code_name: str, *, unused: bool = True, approvals_read: bool = False,
              top_errors: list | None = None, top_source: str = "dispatch_records",
              low_limits: set | None = None) -> tuple:
        docs = {
            "old": make_valid_doc("B-05"),
            "new": make_valid_doc("B-05", authorization_seq=2, supersedes_authorization_sha256=HEX_A,
                                  prior_settled_usd_micros=0, prior_open_reserve_usd_micros=0),
        }
        results = [
            {"path": "old", "effective": False, "valid": False,
             "errors": [{"code": code_name, "message": "x", "source": "old"}],
             "superseded_faults": [], "superseded_approval": None, "prior_totals_source": "first"},
            {"path": "new", "effective": True, "valid": not top_errors, "errors": list(top_errors or []),
             "superseded_faults": [], "superseded_approval": None, "prior_totals_source": top_source},
        ]
        found = vba._apply_superseded_approval(
            results, list(docs.items()), {}, {"old", "new"}, [], approvals_read=approvals_read,
            usage={"old": vba._Usage(0 if unused else 1, unused)}, low_limits=low_limits or set(), supplemented={})
        return found, results[0]

    def test_a_row_or_a_reading_total_means_the_file_was_used(self) -> None:
        docs = [("a", make_valid_doc("B-05"))]
        for rows, unused in (([], True), ([row(2, 5)], True), ([row(1, 0)], False), ([row(1, 1)], False)):
            with self.subTest(rows=len(rows), unused=unused):
                self.records(self.ROWS, rows)
                found = vba._file_usage(vba._series_groups(docs), root=self.root, commit=None)
                self.assertIs(found["a"].unused, unused)
        first = self.put(make_valid_doc("B-10", billing_scope="a3:e1", limit_usd_micros=100))
        engine = [("b", json.loads(first.read_text()))]
        for settled, open_reserve, unused in ((0, 0, True), (1, 0, False), (0, 1, False)):
            with self.subTest(settled=settled, open_reserve=open_reserve):
                self.reading(first, [ledger_root("a3:e1", 100)], settled=settled, open_reserve=open_reserve)
                found = vba._file_usage(vba._series_groups(engine), root=self.root, commit=None)
                self.assertIs(found["b"].unused, unused)

    def test_a_low_limit_is_below_one_or_below_the_registration(self) -> None:
        def low(doc: dict) -> bool:
            return vba._limit_written_low(doc, root=self.root, commit=None)

        for total, expected in ((0, True), (1, False)):
            self.assertIs(low(make_valid_doc("B-10", billing_scope="s", limit_usd_micros=total)), expected)
        write_jcs(self.root / "eval/registrations/a4-20270801-a.json", meta_registration())
        good = b14_doc()
        self.assertFalse(low(good))
        for delta, expected in ((-1, True), (1, False)):
            with self.subTest(delta=delta):
                self.assertIs(low(dict(good, limit_usd_micros=good["limit_usd_micros"] + delta)), expected)
                items = [dict(item) for item in good["billing_scopes"]]
                items[0]["limit_usd_micros"] += delta
                self.assertIs(low(dict(good, billing_scopes=items)), expected)
                part = [dict(item) for item in good["parts"]]
                part[0]["limit_usd_micros"] += delta
                self.assertIs(low(dict(good, parts=part)), expected)

    def test_a_rerun_below_its_original_is_low_though_it_matches_its_supplement(self) -> None:
        cases = CorrectionAndRerunTests("test_correction_faults")
        cases.setUp()
        self.addCleanup(cases.doCleanups)
        first = cases.first()
        cases.reading(first, cases.roots(), settled=0, open_reserve=0)
        item, meta = cases.ITEM - 1, cases.HOLDOUT
        cases.supplement(budget={"budget_line": "B-14", "search_micros": 3 * item, "holdout_meta_micros": meta,
                                 "per_group_micros": item, "per_stream_meta_micros": meta})
        scopes = cases.rerun_scopes()
        for entry in scopes[:3]:
            entry["limit_usd_micros"] = item
        second = cases.rerun(first, limit_usd_micros=3 * item + meta,
                             parts=parts_of(search=3 * item, holdout_meta=meta), billing_scopes=scopes)
        docs = [json.loads(p.read_text()) for p in (first, second)]
        self.assertTrue(vba._limit_written_low(docs[1], root=cases.root, commit=None, series=docs))
        groups = vba._series_groups(list(zip(("first", "second"), docs)))
        # It is set aside only when every root of its reading was counted from the ledger.
        roots = [ledger_root(e["billing_scope"], e["limit_usd_micros"]) for e in scopes]
        for amended, found in ((0, set()), (1, {"second"})):
            with self.subTest(amended=amended):
                roots[0]["limit_amend_count"] = amended
                cases.reading(second, roots, settled=0, open_reserve=0)
                self.assertEqual(vba._low_limits_that_count(groups, root=cases.root, commit=None), found)

    def test_a_rerun_is_held_to_the_limits_of_its_original_not_its_totals(self) -> None:
        for code_name, copied in (("prior_totals", True), ("ledger_prior_totals", True),
                                  ("authorized_at_after_commit", True), ("registration_budget_mismatch", False),
                                  ("registration_budget_invalid", False),
                                  ("billing_scope_split_mismatch", False), ("limit_exceeds_line_cap", False)):
            with self.subTest(code_name):
                docs = {
                    "old": make_valid_doc("B-14"),
                    "new": make_valid_doc("B-14", authorization_seq=2, registration_id="a4-rerun",
                                          supersedes_authorization_sha256=HEX_A,
                                          prior_settled_usd_micros=0, prior_open_reserve_usd_micros=0),
                }
                results = [
                    {"path": "old", "effective": False, "valid": False,
                     "errors": [{"code": code_name, "message": "x", "source": "old"}],
                     "superseded_faults": [], "superseded_approval": None, "prior_totals_source": "first"},
                    {"path": "new", "effective": True, "valid": True, "errors": [],
                     "superseded_faults": [], "superseded_approval": None,
                     "prior_totals_source": "ledger_readouts"},
                ]
                vba._apply_superseded_approval(
                    results, list(docs.items()), {}, {"old", "new"}, [], approvals_read=False, usage={},
                    low_limits=set(), supplemented={"new": docs["old"]["registration_id"]})
                self.assertEqual(results[1]["valid"], copied)

    def test_a_malformed_registration_budget_is_never_set_aside(self) -> None:
        for name, change, code_name in (
            ("malformed", {"note": 1}, "registration_budget_invalid"),
            ("differs", {"per_group_micros": 23_999_999}, "registration_budget_mismatch"),
        ):
            with self.subTest(name):
                cases = CorrectionAndRerunTests("test_correction_faults")
                cases.setUp()
                self.addCleanup(cases.doCleanups)
                github = cases.git_repo(None)
                first = cases.first()
                path = cases.root / f"eval/registrations/{cases.REG}.json"
                body = json.loads(path.read_text())
                body["budget"].update(change)
                write_jcs(path, body)
                cases.commit()
                cases.reading(first, cases.roots(), settled=0, open_reserve=0)
                cases.register("a4-b", "a4b")
                second = cases.put(cases.renew(first, "B-14", 2, settled=0, registration_id="a4-b",
                                               billing_scopes=scope_items(216_000_000, 34_000_000, "a4b")),
                                   renewal=True)
                cases.commit(self.T1)
                rels = [p.relative_to(cases.root).as_posix() for p in (first, second)]
                SupersededFileRepairTests.say(cases, github, ("revoke", rels[0]), ("approve", rels[1]))
                code, report = cases.scan(self.VERIFY)
                old = self.entry(report, rels[0])
                self.assertIsNotNone(old["superseded_approval"], report)
                if name == "differs":
                    self.assertEqual(code, 0, report)
                    self.assertEqual([f[:2] for f in self.listed(report)], [(rels[0], [code_name])])
                else:
                    self.assertEqual((code, report["valid"], old["valid"]), (1, False, False), report)
                    self.assertEqual(error_codes(old["errors"]), {code_name})
                    self.assertEqual(report["superseded_faults"], [])

    def test_a_row_recorded_too_low_and_made_up_can_be_told(self) -> None:
        github = self.git_repo(None)
        first = self.put(make_valid_doc("B-05", limit_usd_micros=1000))
        self.records(self.ROWS, [row(1, 30)])
        self.commit()
        second = self.put(self.renew(first, "B-05", 2, settled=30, limit_usd_micros=100))
        self.commit(self.T1)
        self.records(self.ROWS, [row(1, 30), row(1, 270, corrects_request_seq=0)])
        third = self.renew(second, "B-05", 3, settled=300, limit_usd_micros=100)
        path = self.put(third)
        self.commit(self.T2)
        self.say(github, ("approve", self.F1), ("revoke", self.F2), ("approve", self.F3))
        self.assert_accepted(self.VERIFY)
        write_json(path, dict(third, prior_settled_usd_micros=30))
        self.assert_rejected("prior_totals")

    def test_offline_the_newest_file_stays_red(self) -> None:
        first = self.put(make_valid_doc("B-05", limit_usd_micros=100))
        self.records(self.ROWS, [])
        self.put(self.renew(first, "B-05", 2, settled=0, limit_usd_micros=vba.BUDGET_LINE_CAPS["B-05"] + 1))
        report = self.assert_rejected("limit_exceeds_line_cap")
        self.assertEqual(report["superseded_faults"], [])

    def low_b14(self, **root_changes) -> dict:
        """A first B-14 file below its registration, read, then another registration."""
        cases = CorrectionAndRerunTests("test_correction_faults")
        cases.setUp()
        self.addCleanup(cases.doCleanups)
        items = scope_items(216_000_000, 34_000_000)
        for item in items[-3:]:
            item["limit_usd_micros"] -= 1
        holdout = sum(item["limit_usd_micros"] for item in items[-3:])
        first = cases.first(limit_usd_micros=216_000_000 + holdout, billing_scopes=items,
                            parts=parts_of(search=216_000_000, holdout_meta=holdout))
        roots = [ledger_root(i["billing_scope"], i["limit_usd_micros"]) for i in items]
        if root_changes.get("basis") == "full_limit":
            roots[0] = full_root(items[0]["billing_scope"], items[0]["limit_usd_micros"])
        else:
            roots[0].update(root_changes)
        spent = roots[0]["full_limit_counted_micros"] or 0
        cases.reading(first, roots, settled=0, open_reserve=spent)
        cases.register("a4-b", "a4b")
        cases.put(cases.renew(first, "B-14", 2, settled=0, reserve=spent, registration_id="a4-b",
                              limit_usd_micros=250_000_000 - spent,
                              billing_scopes=scope_items(216_000_000, 34_000_000, "a4b")), renewal=True)
        return cases.scan()[1]

    def test_a_low_b14_limit_needs_a_reading_taken_from_the_ledger(self) -> None:
        report = self.low_b14()
        self.assertIn("registration_budget_mismatch",
                      {c for f in report["superseded_faults"] for c in f["codes"]})
        for name, changes in (("amended", {"limit_amend_count": 1}), ("full limit", {"basis": "full_limit"})):
            with self.subTest(name):
                refused = self.low_b14(**changes)
                self.assertEqual(refused["superseded_faults"], [])
                self.assertIn("registration_budget_mismatch", self.codes(refused))


# ----------------------------------------------------------------------
# The interface pack's vectors that the classes above do not run.
#
# The vectors keep only the keys their case is about and use small stand-in
# amounts.  Each case is turned into a temporary repository: the missing keys
# come from make_valid_doc, the file digests are recomputed, and the line caps,
# formula values and multipliers are set to the stand-ins.
# ----------------------------------------------------------------------
VECTOR_NAMES = {
    "budget-authorization.json": {
        "filename": """
            first renewal_2 renewal_3 reregistration_no_suffix fixed_first fixed_renewal_2
            fixed_reregistration_2 fixed_third fixed_no_registration_id_2 rerun_fixed_name_line
        """,
        "series": """
            first second third_at_cap prior_files_missing seq_gap two_effective
            superseded_not_effective wrong_previous_digest first_with_digest first_with_prior_amount
            cumulative_over_cap
        """,
        "series_e_plane": """
            eval_plane_with_readout eval_plane_without_readout
        """,
        "billing_scopes": """
            twelve eleven wrong_split reordered stream_out_of_range search_null_group
            holdout_with_group duplicate_combination bad_identifier duplicate_billing_scope
        """,
        "billing_scopes_rerun": """
            rerun_four rerun_stream_mixed rerun_group_repeated rerun_five
        """,
        "documents": """
            correction_of_first_twelve rerun_four_second four_as_first
        """,
        "renewal_parts": """
            renewal_takes_remainder renewal_part_zero_allowed fixed_part_one_more
            fixed_part_one_less used_misses_reserve_rows remainder_negative records_missing
            new_registration_keeps_formula new_registration_uses_remainder first_part_zero
            new_registration_part_zero arms_line_remainder b02_second b02_second_still_formula
            b02_capped_by_room b02_ignores_room b02_no_room
        """,
        "c_cap_main": """
            enough short unsigned_no_caps tag_run_no_caps after_main_started superseded_not_checked
        """,
        "arms_capacity_renewal": """
            unused_full_room used_plus_this_short used_plus_this_enough
        """,
        "price_snapshot_digest": """
            digest standalone_file
        """,
        "rerun": """
            rerun_fits rerun_over_line_cap original_root_not_stopped original_root_missing
            rerun_with_twelve_items original_with_four_items stream_mismatch groups_incomplete
            search_item_reduced meta_item_differs search_part_uses_formula limit_not_sum
            price_digest_differs supplements_unknown supplement_of_supplement original_file_absent
            same_position_twice billing_scope_reused replaces_other_trial trial_id_reused
            original_registration_again second_position second_position_missing_first_rerun_readout
            rerun_as_first supplement_budget_differs original_matches_registration
            original_item_below_registration original_search_part_differs original_meta_item_differs
            four_full_limit_no_room
        """,
    },
    "dispatch-prior.json": {
        "cases": """
            first_zero second_sums third_sums_later_rows_ignored mismatch_settled mismatch_reserve
            records_missing lower_than_previous_file part_not_in_releasing_file unpartitioned_null
            unpartitioned_with_part partitioned_with_null other_series_file correction_of_reserve_row
            correction_of_http_error_row correction_of_completed_row
        """,
        "integrity_cases": """
            duplicate_request_key request_seq_gap attempt_no_mixed authorization_file_missing
            correction_row_zero_amount correction_row_http_error correction_row_http_error_nonzero
            correction_row_authorization_seq_differs correction_row_part_differs correction_row_settled_by_differs
            correction_row_after_http_error_not_completed correction_row_target_absent correction_row_target_later
            correction_row_target_in_other_arm correction_row_of_correction_row
        """,
    },
    "ledger-readout-prior.json": {
        "cases": """
            no_readouts_zero_totals single_authorization_needs_none declared_zero_with_spend
            at_line_cap over_line_cap authorization_digest_mismatch root_not_stopped
            reserved_sum_mismatch uncertain_counted_as_zero actual_above_reserved_undercounted
            actual_above_reserved finalized_call_not_added_twice root_limit_above_authorization
            smoke_bound_omitted smoke_bound_takes_gap smoke_bound_takes_count_omitted
            smoke_bound_takes_count no_amend_no_smoke_bound authorized_lower_in_kernel
            spent_above_authorization_kept spent_capped_to_authorization full_limit_root
            full_limit_declared_zero full_limit_bill_higher full_limit_below_authorization
            full_limit_null_amount full_limit_zero_amount full_limit_empty_reason
            full_limit_null_reason full_limit_with_ledger_key full_limit_with_open_calls
            ledger_with_reason ledger_with_full_amount ledger_null_key basis_third_value
            state_unknown currency_not_usd unknown_key missing_key negative_amount
            non_integer_amount duplicate_call_id read_after_next_authorization committed_after_next
            committed_with_next modified_after_commit path_seq_mismatch dispatch_records_instead
            readout_for_dispatch_plane last_effective_readout_only third_sums_two third_drops_first
            scope_in_two_readouts meta_twelve_roots meta_eleven_roots meta_extra_root
            meta_repeated_root meta_smoke_root meta_holdout_call_id meta_holdout_call_id_null
            meta_four_full_eight_ledger correction_first correction_price_digest_only
            wrong_one_neither_corrected_nor_read corrected_after_readout correction_not_adjacent
            correction_of_rerun correction_totals_count_corrected_one
            abandoned_rerun_placeholder_then_next
            abandoned_rerun_same_position_again placeholder_b10_then_new_scope
            placeholder_not_stopped
        """,
        "recheck": """
            reread_above_original reread_within_original full_limit_now_readable instance_gone
        """,
    },
}

# The vectors' names of a check, and the validator codes that report it.
VECTOR_CHECKS = {
    "arms_capacity": {"renewal_arms_capacity"},
    "authorization_file_missing": {"no authorization file"},
    "correction_amount_zero": {"correction_amount_zero"},
    "correction_terminal_http_error": {"correction_terminal_http_error"},
    "correction_target_invalid": {"correction_target_invalid"},
    "correction_key_mismatch": {"correction_key_mismatch"},
    "authorization_mismatch": {"ledger_readout_mismatch"},
    "attempt_no_mixed": {"different attempt_no"},
    "billing_scope_reused": {"duplicate_billing_scope"},
    "billing_scopes_count": {"invalid_billing_scopes"},
    "billing_scopes_shape": {"invalid_billing_scopes"},
    "commit_order": {"ledger_readout_late"},
    "correction_after_readout": {"ledger_readout_of_corrected_file"},
    "correction_not_adjacent": {"b14_registration_reused"},
    "cumulative_cap": {"cumulative_cap"},
    "currency": {"ledger_currency"},
    "dispatch_records_missing": {"dispatch_records_missing"},
    "duplicate_call_id": {"ledger_open_calls"},
    "duplicate_position": {"supplement_stream_reused"},
    "duplicate_request_key": {"repeats for"},
    "file_modified": {"ledger_readout_late"},
    "full_below_limit": {"ledger_full_limit_too_low"},
    "holdout_call_id": {"ledger_open_calls"},
    "item_limit": {"supplement_limit_mismatch", "billing_scope_split_mismatch"},
    "missing_readout": {"ledger_readout_missing"},
    "negative_g": {"ledger_limit_above_authorization"},
    "no_room": {"renewal_no_room"},
    "not_stopped": {"ledger_root_not_stopped"},
    "part_not_formula": {"part_formula_mismatch"},
    "part_not_positive": {"part_limit_non_positive"},
    "part_not_remainder": {"part_formula_mismatch"},
    "parts": {"part_formula_mismatch", "parts_sum_mismatch"},
    "price_snapshot": {"price_snapshot_sha256_mismatch"},
    "prior_totals": {"ledger_prior_totals"},
    "read_after_authorized": {"ledger_readout_after_authorization"},
    "readout_incomplete": {"ledger_root_not_stopped", "ledger_scope_mismatch", "ledger_readout_missing"},
    "registration_budget": {"registration_budget_mismatch"},
    "remainder_negative": {"renewal_remainder_negative"},
    "replaces_trial": {"invalid_supplement_registration"},
    "request_seq_gap": {"does not run"},
    "rerun_needs_prior": {"supplement_registration_not_authorizable"},
    "reserved_sum": {"ledger_open_calls"},
    "scope_set": {"ledger_scope_mismatch", "invalid_ledger_readout", "duplicate_billing_scope"},
    "shape": {"invalid_ledger_readout"},
    "stream_mismatch": {"invalid_billing_scopes"},
    "supplements": {"supplement_registration_not_authorizable", "invalid_supplement_registration"},
    "totals_recompute": {"ledger_readout_totals"},
}

# Where the pack's vector and the validator differ.  c_cap_main "short" says
# "refused" without saying which run.  The rule refuses in the run before the
# main tag (--require-caps); any other run reports exceeds_main and passes.
# The pack's wording is to be corrected later; the test asserts both runs.
C_CAP_REFUSED_ONLY_IN_TAG_RUN = ("short",)

# Cases both refuse, under another check: case name -> the validator's exact codes.
# The vector breaks a second rule too, and the validator stops at that one (items
# that are not the ninth or third of their part are not compared with the
# registration), or reads a zero full-limit amount as too low rather than as a
# malformed file.
REFUSED_UNDER_ANOTHER_CHECK = {
    "full_limit_zero_amount": {"ledger_full_limit_too_low", "ledger_readout_totals"},
    "original_item_below_registration": {"billing_scope_split_mismatch"},
    "original_search_part_differs": {"billing_scope_split_mismatch", "part_formula_mismatch"},
    "original_meta_item_differs": {"billing_scope_split_mismatch"},
}

# A correction may fix a wrong price snapshot digest.  The corrected file keeps its
# own price fault, which is listed rather than fatal once a later file supersedes
# it, and releasing needs the owner to have revoked it.
CORRECTED_PRICE_DIGEST = "correction_price_digest_only"


class RegistrationInPlaceTests(_LedgerCase):
    """The scopes and budget of a B-14 registration are those its authorization came in with."""

    REG = CorrectionAndRerunTests.REG
    VERIFY = "--verify-git-commit"
    register = CorrectionAndRerunTests.register
    first = CorrectionAndRerunTests.first
    roots = CorrectionAndRerunTests.roots
    say = SupersededFileRepairTests.say

    def setUp(self) -> None:
        super().setUp()
        self.github = self.git_repo(None)
        self.path = self.root / f"eval/registrations/{self.REG}.json"

    def rel(self, path: Path) -> str:
        return path.relative_to(self.root).as_posix()

    def release(self, path: Path, *verbs: tuple) -> tuple[int, dict]:
        self.say(self.github, *(verbs or (("approve", self.rel(path)),)))
        return self.scan(self.VERIFY, str(path))

    def released(self, path: Path, *verbs: tuple) -> dict:
        code, report = self.release(path, *verbs)
        self.assertEqual(code, 0, report)
        return report

    def refused(self, path: Path, *verbs: tuple) -> dict:
        code, report = self.release(path, *verbs)
        self.assertEqual(code, 1, report)
        self.assertIn("registration_late", self.codes(report))
        return report

    def assert_not_set_aside(self, path: Path) -> None:
        """Other faults of a revoked file may be listed; this one stays on the file."""
        report = self.scan(self.VERIFY)[1]  # the whole series, so that the revoked file is reported
        entry = next(e for e in report["files"] if e["path"] == self.rel(path))
        self.assertIn("registration_late", [error["code"] for error in entry["errors"]])
        self.assertNotIn("registration_late", [c for f in report["superseded_faults"] for c in f["codes"]])

    def edit(self, change) -> None:
        doc = json.loads(self.path.read_text())
        change(doc)
        write_jcs(self.path, doc)
        self.commit()

    def next_file(self, first: Path, roots: list | None = None) -> tuple[Path, tuple]:
        """A file under a new registration, with the first one revoked and read."""
        self.register("a4-b", "a4b")
        second = self.put(self.renew(first, "B-14", 2, settled=0, registration_id="a4-b",
                                     billing_scopes=scope_items(216_000_000, 34_000_000, "a4b")), renewal=True)
        self.reading(first, self.roots() if roots is None else roots, settled=0, open_reserve=0)
        self.commit()
        return second, (("revoke", self.rel(first)), ("approve", self.rel(second)))

    def other_scopes(self) -> Path:
        """A first file that lists scopes its registration does not name."""
        first = self.first(billing_scopes=scope_items(216_000_000, 34_000_000, "x"))
        self.commit()
        return first

    def written_low(self) -> tuple[Path, list]:
        """A first file below its registration, and roots on which that does not pass."""
        items = scope_items(216_000_000, 34_000_000)
        items[0]["limit_usd_micros"] -= 1
        first = self.first(billing_scopes=items, limit_usd_micros=249_999_999,
                           parts=parts_of(search=215_999_999, holdout_meta=34_000_000))
        roots = [ledger_root(i["billing_scope"], i["limit_usd_micros"]) for i in items]
        roots[1]["limit_amend_count"] = 1
        return first, roots

    @staticmethod
    def lower_budget(doc: dict) -> None:
        doc["budget"]["search_micros"] -= 1
        doc["budget"]["per_group_micros"] -= 1

    def test_a_registration_committed_with_the_authorization_is_in_place(self) -> None:
        first = self.first()
        self.commit()
        self.released(first)

    def test_keys_that_are_not_read_and_the_layout_may_change(self) -> None:
        first = self.first()
        self.commit()
        self.edit(lambda doc: doc.update(note="added later"))
        self.released(first)
        self.path.write_text(json.dumps(json.loads(self.path.read_text()), indent=4), encoding="utf-8")
        self.commit()
        self.released(first)

    def test_scopes_and_budget_changed_and_put_back_are_in_place(self) -> None:
        first = self.first()
        self.commit()
        good = self.path.read_bytes()
        for change in (self.lower_budget,
                       lambda doc: doc["streams"][0]["billing_scopes"].update(meta="a4:0:other")):
            self.edit(change)
            self.assertEqual(self.release(first)[0], 1)
            self.path.write_bytes(good)
            self.commit()
            self.released(first)

    def test_a_price_snapshot_added_late_without_spend_lists_price_and_order_faults(self) -> None:
        first = self.first()
        price = json.loads(self.path.read_text())["price_snapshot"]
        self.edit(lambda doc: doc.pop("price_snapshot"))
        self.edit(lambda doc: doc.update(price_snapshot=price))
        second, verbs = self.next_file(first)
        report = self.released(second, *verbs)
        # The registration was there without a snapshot: the price fault is listed with the order fault.
        self.assertEqual([found["codes"] for found in report["superseded_faults"]],
                         [["price_snapshot_sha256_mismatch", "price_source_late"]])

    def test_scopes_edited_to_match_the_file_in_use_refuse(self) -> None:
        first = self.other_scopes()
        self.assertEqual(self.release(first)[0], 1)
        self.register(self.REG, "x")
        self.commit()
        self.refused(first)

    def test_scopes_edited_to_match_a_revoked_file_refuse(self) -> None:
        first = self.other_scopes()
        second, verbs = self.next_file(first, self.roots(prefix="x"))
        self.register(self.REG, "x")
        self.commit()
        report = self.refused(second, *verbs)
        self.assertEqual(report["superseded_faults"], [])

    def test_a_budget_lowered_to_fit_a_revoked_file_refuses(self) -> None:
        first, roots = self.written_low()
        second, verbs = self.next_file(first, roots)
        self.assertEqual(self.release(second, *verbs)[0], 1)
        self.edit(self.lower_budget)
        self.refused(second, *verbs)
        self.assert_not_set_aside(first)

    def absent_then(self, first: Path, change=None) -> None:
        """The authorization goes in alone; its registration is committed afterwards."""
        doc = json.loads(self.path.read_text())
        self.path.unlink()
        self.commit()
        if change is not None:
            change(doc)
        write_jcs(self.path, doc)
        self.commit()

    def test_a_registration_that_arrives_late_refuses_the_file_in_use(self) -> None:
        first = self.first()
        self.absent_then(first)
        self.refused(first)

    def test_a_registration_written_late_to_fit_refuses_the_revoked_file(self) -> None:
        first, roots = self.written_low()
        self.absent_then(first, self.lower_budget)
        second, verbs = self.next_file(first, roots)
        self.refused(second, *verbs)
        self.assert_not_set_aside(first)

    def test_a_registration_that_could_not_be_read_then_refuses(self) -> None:
        first = self.first()
        good = self.path.read_bytes()
        self.path.write_bytes(b"{")
        self.commit()
        self.path.write_bytes(good)
        second, verbs = self.next_file(first)
        self.refused(second, *verbs)
        self.assert_not_set_aside(first)


class RegisteredAttemptBoundTests(_RepoCase):
    """max_attempts_M as the registration held it when the first authorization came in."""

    VERIFY = "--verify-git-commit"

    def setUp(self) -> None:
        super().setUp()
        self.github = self.git_repo(None)
        self.docs = [
            make_valid_doc("B-01", registration_id="g0-m1"),
            make_valid_doc("B-12", registration_id="g0-m2", attempt=2),
            make_valid_doc("B-12", registration_id="g0-m3", attempt=3),
        ]
        self.path = self.root / "eval/gate0/g0-m1/registration.json"
        self.files: list[Path] = []

    def add(self, *numbers: int) -> None:
        self.files += [self.put(self.docs[number]) for number in numbers]
        self.commit()

    def set_bound(self, bound: int) -> None:
        write_json(self.path, dict(json.loads(self.path.read_text()), max_attempts_M=bound))
        self.commit()

    def verdict(self) -> tuple[int, dict]:
        self.approve_all(self.github, *(path.relative_to(self.root).as_posix() for path in self.files))
        return self.scan(self.VERIFY)

    def assert_bound(self, bound: int, accepted: bool) -> None:
        code, report = self.verdict()
        self.assertEqual((code, report["max_attempts_m"]), (0 if accepted else 1, bound), report)
        self.assertEqual("gate0_attempts_exceed_max" in self.codes(report), not accepted)

    def test_three_registered_when_authorized_admits_a_third_attempt(self) -> None:
        self.seed(self.docs[0], max_attempts_M=3)
        self.add(0, 1)
        self.add(2)
        self.assert_bound(3, True)

    def test_a_bound_raised_afterwards_admits_no_further_attempt(self) -> None:
        self.seed(self.docs[0], max_attempts_M=2)
        self.add(0, 1)
        self.add(2)
        self.assert_bound(2, False)
        self.set_bound(3)
        self.assert_bound(2, False)

    def test_a_bound_lowered_afterwards_still_counts(self) -> None:
        self.seed(self.docs[0], max_attempts_M=3)
        self.add(0, 1)
        self.add(2)
        self.set_bound(2)
        self.assert_bound(2, False)

    def test_a_registration_that_arrives_late_raises_no_bound(self) -> None:
        self.seed(self.docs[0], max_attempts_M=3)
        body = self.path.read_bytes()
        self.path.unlink()
        self.files.append(self.put(self.docs[0], seed=False))
        self.commit()
        self.path.write_bytes(body)
        self.add(1, 2)
        self.assert_bound(2, False)

    def test_drafts_outside_the_repository_keep_the_registered_bound(self) -> None:
        self.seed(self.docs[0], max_attempts_M=3)
        self.commit()
        with tempfile.TemporaryDirectory() as outside:
            drafts = [str(write_json(Path(outside) / f"draft{n}.json", doc)) for n, doc in enumerate(self.docs)]
            report = self.scan(*drafts)[1]
        self.assertEqual(report["max_attempts_m"], 3)
        self.assertNotIn("gate0_attempts_exceed_max", self.codes(report))

    def test_an_authorization_not_yet_committed_keeps_the_registered_bound(self) -> None:
        self.seed(self.docs[0], max_attempts_M=3)
        self.commit()
        self.files += [self.put(doc) for doc in self.docs]
        report = self.verdict()[1]
        self.assertEqual(report["max_attempts_m"], 3)
        self.assertNotIn("gate0_attempts_exceed_max", self.codes(report))

    def test_an_entry_commit_that_cannot_be_read_counts_as_unregistered(self) -> None:
        self.seed(self.docs[0], max_attempts_M=3)
        self.add(0, 1, 2)
        run = vba._run_git
        for name, returncode in (("git log fails", 1), ("git log lists nothing", 0)):
            def unreadable(cwd, args, returncode=returncode, **kwargs):
                if args[0] == "log" and "--format=%H" in args:
                    return subprocess.CompletedProcess(args, returncode, b"", b"")
                return run(cwd, args, **kwargs)

            with self.subTest(name), patch.object(vba, "_run_git", unreadable):
                self.assert_bound(2, False)


class _VectorCase(_LedgerCase):
    def fresh(self) -> None:
        self.root = Path(tempfile.mkdtemp(dir=self.temp.name)).resolve()

    def stand_in(self, **values) -> None:
        """Replace module constants of the validator for the rest of the test case."""
        patcher = patch.multiple(vba, **values)
        patcher.start()
        self.addCleanup(patcher.stop)

    def stand_in_line_cap(self, line: str, cap: int) -> None:
        rule = dataclasses.replace(vba.BUDGET_LINE_RULES[line], cap_usd_micros=cap, flagship_cap_usd_micros=None)
        self.stand_in(
            BUDGET_LINE_RULES=MappingProxyType(dict(vba.BUDGET_LINE_RULES, **{line: rule})),
            BUDGET_LINE_CAPS=MappingProxyType(dict(vba.BUDGET_LINE_CAPS, **{line: cap})),
        )

    def stand_in_formula(self, line: str, formula) -> None:
        real = vba.part_formula
        self.stand_in(part_formula=lambda name, prices, limit: (
            formula(limit) if name == line else real(name, prices, limit)))

    def outcome(self, *extra: str) -> tuple[set, dict]:
        code, report = self.scan(*extra)
        codes = self.codes(report)
        self.assertEqual(code, 1 if codes else 0, report)
        return codes, report

    def assert_vector(self, expected: dict, codes: set) -> None:
        self.assertEqual(not codes, expected["accepted"], sorted(codes))
        if expected["failed_check"] is not None:
            self.assertTrue(codes & VECTOR_CHECKS[expected["failed_check"]], sorted(codes))

    def cases(self, name: str, key: str) -> list:
        found = read_vectors(name)[key]
        found = found["cases"] if isinstance(found, dict) else found
        self.assertEqual([c["name"] for c in found], VECTOR_NAMES[name][key].split())
        return found

    def vector_doc(self, fields: dict) -> dict:
        """A whole authorization file around the keys a vector gives."""
        doc = make_valid_doc(fields["budget_line"])
        doc.update(fields)
        if doc["budget_line"] == "B-14":
            doc["price_snapshot_sha256"] = fields.get("price_snapshot_sha256", BAL_SHA).replace("a" * 64, BAL_SHA)
            doc["registration_id"] = fields["registration_id"]
            if "parts" not in fields:
                amounts: dict = {}
                for item in doc["billing_scopes"]:
                    amounts[item["part"]] = amounts.get(item["part"], 0) + item["limit_usd_micros"]
                doc["parts"] = parts_of(**amounts)
                doc["limit_usd_micros"] = sum(amounts.values())
        return doc

    def write_authorization(self, doc: dict, *, same_registration: bool = True) -> Path:
        seq = doc["authorization_seq"]
        rel = vba.canonical_relative_path(
            doc["budget_line"], doc["registration_id"], seq,
            same_registration_renewal=seq > 1 and same_registration)
        return write_json(self.root / rel, doc)

    # B-14 registrations ------------------------------------------------
    def original_registration(self, doc: dict, budget: dict | None = None) -> None:
        items = doc["billing_scopes"]
        streams = [
            {"stream_seq": seq, "trial_id": f"syn-trial-{seq}",
             "billing_scopes": {(i["group"] or "meta"): i["billing_scope"] for i in items if i["stream"] == seq}}
            for seq in range(3)
        ]
        search, holdout = (sum(i["limit_usd_micros"] for i in items if i["part"] == p)
                           for p in ("search", "holdout_meta"))
        write_jcs(self.root / f"eval/registrations/{doc['registration_id']}.json", {
            "schema": "rsia.meta_registration.v1", "registration_id": doc["registration_id"],
            "price_snapshot": price_object(*BALANCED),
            "budget": budget or meta_budget(search, holdout), "streams": streams})

    def rerun_registration(self, doc: dict, original_id: str) -> None:
        items = doc["billing_scopes"]
        stream = items[0]["stream"]
        search, holdout = items[0]["limit_usd_micros"], items[-1]["limit_usd_micros"]
        write_jcs(self.root / f"eval/registrations/{doc['registration_id']}.json", {
            "schema": "rsia.meta_registration_supplement.v1", "registration_id": doc["registration_id"],
            "supplements": hashlib.sha256(
                (self.root / f"eval/registrations/{original_id}.json").read_bytes()).hexdigest(),
            "replaces_trial_id": f"syn-trial-{stream}",
            "stream": {"stream_seq": stream, "trial_id": f"{doc['registration_id']}-trial",
                       "s0_template_digest": HEX_A,
                       "billing_scopes": {(i["group"] or "meta"): i["billing_scope"] for i in items}},
            "budget": {"budget_line": "B-14", "search_micros": 3 * search, "holdout_meta_micros": holdout,
                       "per_group_micros": search, "per_stream_meta_micros": holdout}})


class EngineSeriesVectorTests(_VectorCase):
    def build(self, authorizations: list, readouts: list, *, line_cap: int, records: bool = False) -> dict:
        """Write one series from the vector's file texts; readings keyed to the new file digests."""
        self.fresh()
        digests: dict = {}
        files, earlier, original = [], [], None
        for text in authorizations:
            fields = json.loads(text.replace("2000-", "2027-"))
            line = fields["budget_line"]
            if fields["supersedes_authorization_sha256"] in digests:
                fields["supersedes_authorization_sha256"] = digests[fields["supersedes_authorization_sha256"]]
            if line == "B-01":
                fields.pop("billing_scope")
                fields.pop("billing_scopes")
                limit = fields["limit_usd_micros"]
                fields["parts"] = parts_of(smoke=1, pilot=1, canary=1, main=limit - 3)
            doc = self.vector_doc(fields)
            path = self.write_authorization(doc, same_registration=doc["registration_id"] in earlier)
            if line == "B-14" and doc["registration_id"] not in earlier:
                if len(doc["billing_scopes"]) == 12:
                    original = doc["registration_id"]
                    self.original_registration(doc)
                else:
                    self.rerun_registration(doc, original)
            elif line == "B-01":
                seed_price_source(self.root, doc)
            earlier.append(doc["registration_id"])
            digests[hashlib.sha256(text.encode()).hexdigest()] = hashlib.sha256(path.read_bytes()).hexdigest()
            files.append(path)
        readings = {}
        for name, value in readouts:
            value = json.loads(json.dumps(value).replace("2000-", "2027-"))
            value["authorization_sha256"] = digests.get(value["authorization_sha256"], value["authorization_sha256"])
            readings[name] = value
        if records:
            self.records(f"reports/budget/{line}", [row(1, 0)])
        self.stand_in_line_cap(line, line_cap)
        return {"files": files, "readings": readings}

    def run_series(self, built: dict, history: dict) -> tuple[set, dict]:
        """history: reading path -> (committed, modified_after_commit)."""
        files, readings = built["files"], built["readings"]
        if all(when == ("before_next", False) for when in history.values()):
            for name, value in readings.items():
                write_json(self.root / name, value)
            return self.outcome()
        github = self.git_repo(None)
        (name, (committed, modified)), = history.items()
        last = files[-1]
        held = last.read_bytes()
        if committed == "before_next":
            last.unlink()
            write_json(self.root / name, readings[name])
            self.commit()
            last.write_bytes(held)
        elif committed == "with_next":
            write_json(self.root / name, readings[name])
        else:
            self.assertEqual(committed, "after_next")
        self.commit()
        if committed == "after_next":
            write_json(self.root / name, readings[name])
            self.commit()
        if modified:
            path = self.root / name
            path.write_text(path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
            self.commit()
        self.approve_all(github, *(p.relative_to(self.root).as_posix() for p in files))
        return self.outcome("--verify-git-commit")

    def stand_ins_for_engine_cases(self, smoke_cap: int) -> None:
        self.stand_in(SMOKE_ROOT_BOUND_USD_MICROS=smoke_cap)
        self.stand_in_formula("B-14", lambda limit: {"search": 72, "holdout_meta": limit - 72})
        self.stand_in_formula("B-01", lambda limit: {"smoke": 1, "pilot": 1, "canary": 1, "main": limit - 3})

    def ledger_case(self, case: dict) -> tuple[set, dict]:
        data = case["input"]
        self.stand_ins_for_engine_cases(data["smoke_cap_usd_micros"])
        built = self.build(
            data["authorizations_utf8"], [(r["path"], r["value"]) for r in data["readouts"]],
            line_cap=data["line_cap_usd_micros"], records=data["dispatch_records_given"])
        history = {r["path"]: (r["committed"], r["modified_after_commit"]) for r in data["readouts"]}
        return self.run_series(built, history)

    def test_vector_ledger_readout_prior(self) -> None:
        for case in self.cases("ledger-readout-prior.json", "cases"):
            with self.subTest(case=case["name"]):
                expected = case["expected"]
                codes, report = self.ledger_case(case)
                if case["name"] == CORRECTED_PRICE_DIGEST:
                    self.assertTrue(expected["accepted"])
                    self.assert_corrected_price_digest(codes, report)
                    continue
                self.assertEqual(not codes, expected["accepted"], sorted(codes))
                if case["name"] in REFUSED_UNDER_ANOTHER_CHECK:
                    self.assertEqual(codes, REFUSED_UNDER_ANOTHER_CHECK[case["name"]])
                    self.assertEqual(expected["failed_check"], "shape")
                    continue
                if codes:
                    allowed = set(VECTOR_CHECKS[expected["failed_check"]])
                    for also in case.get("also_accepted", ()):
                        allowed |= VECTOR_CHECKS[also]
                    self.assertTrue(codes & allowed, sorted(codes))
                    continue
                self.assertIsNone(expected["failed_check"])
                full = report.get("full_limit_roots", [])
                self.assertEqual(
                    sorted(r["billing_scope"] for r in full), sorted(expected.get("full_limit_scopes", [])))
                self.assertTrue(all(r["unreadable_reason"] for r in full))
                self.assertEqual(bool(full), expected.get("rulings_listed", False))

    say = SupersededFileRepairTests.say

    def assert_corrected_price_digest(self, codes: set, report: dict) -> None:
        """The corrected file's price fault is listed; a release also needs its revocation."""
        first, second = "eval/budget/budget-auth-a4.json", "eval/budget/budget-auth-a4-s2.json"
        wanted = [(first, ["price_snapshot_sha256_mismatch"], ["corrected_file_usage"])]

        def listed(found: dict) -> list:
            return [(f["path"], f["codes"], f["not_checked"]) for f in found["superseded_faults"]]

        self.assertEqual(codes, set())
        self.assertEqual(listed(report), wanted)
        self.assertIn("superseded_faults_revocation", report["not_checked"])
        github = self.git_repo(None)
        self.commit()
        self.say(github, ("approve", first), ("approve", second))
        self.assertIn("price_snapshot_sha256_mismatch", self.outcome("--verify-git-commit")[0])
        self.say(github, ("revoke", first), ("approve", second))
        codes, report = self.outcome("--verify-git-commit")
        self.assertEqual(codes, set())
        self.assertEqual(listed(report), wanted)

    def test_vector_series_e_plane(self) -> None:
        for case in self.cases("budget-authorization.json", "series_e_plane"):
            with self.subTest(case=case["name"]):
                data = case["input"]
                self.stand_ins_for_engine_cases(5_000_000)
                readouts = [json.loads(t) for t in data["readout_files_utf8"]]
                readouts = [
                    (vba.readout_path(v["budget_line"], v["authorization_seq"]), v) for v in readouts]
                built = self.build(
                    data["prior_files_utf8"] + [data["target_file_utf8"]], readouts,
                    line_cap=data["line_cap_usd_micros"])
                codes, _ = self.run_series(built, {name: ("before_next", False) for name, _ in readouts})
                self.assert_vector(case["expected"], codes)

    def test_vector_rerun(self) -> None:
        for case in self.cases("budget-authorization.json", "rerun"):
            with self.subTest(case=case["name"]):
                codes = self.rerun_case(case["input"])
                if case["name"] in REFUSED_UNDER_ANOTHER_CHECK:
                    self.assertEqual(case["expected"], {"accepted": False, "failed_check": "registration_budget"})
                    self.assertEqual(codes, REFUSED_UNDER_ANOTHER_CHECK[case["name"]])
                    continue
                self.assert_vector(case["expected"], codes)

    def rerun_case(self, data: dict) -> set:
        self.fresh()
        self.stand_in_line_cap("B-14", data["line_cap_usd_micros"])
        self.stand_in_formula("B-14", lambda limit: {"search": 72, "holdout_meta": limit - 72})
        digests = {"a" * 64: BAL_SHA}

        def renamed(text: str) -> str:
            for old, new in digests.items():
                text = text.replace(old, new)
            return text

        for text in data["registration_files_utf8"]:
            body = json.loads(renamed(text))
            if body["schema"] == "rsia.meta_registration.v1":
                del body["price_snapshot_sha256"]
                body["price_snapshot"] = price_object(*BALANCED)
                body["budget"].setdefault("budget_line", "B-14")
            else:  # the vector keeps only the keys its case is about
                budget = body["budget"]
                budget.setdefault("budget_line", "B-14")
                budget.setdefault("search_micros", 3 * budget["per_group_micros"])
                budget.setdefault("holdout_meta_micros", budget["per_stream_meta_micros"])
                body["stream"].setdefault("s0_template_digest", HEX_A)
            path = write_jcs(self.root / f"eval/registrations/{body['registration_id']}.json", body)
            digests[hashlib.sha256(text.encode()).hexdigest()] = hashlib.sha256(path.read_bytes()).hexdigest()

        previous, total = None, 0

        def put(fields: dict) -> tuple[Path, dict]:
            doc = self.vector_doc(dict(
                json.loads(renamed(json.dumps(fields))), budget_line="B-14",
                supersedes_authorization_sha256=previous,
                prior_settled_usd_micros=total, prior_open_reserve_usd_micros=0))
            if isinstance(doc.get("parts"), dict):
                doc["parts"] = parts_of(**doc["parts"])
            return self.write_authorization(doc), doc

        for entry in data["prior"]:
            path, doc = put(entry["authorization"])
            previous = hashlib.sha256(path.read_bytes()).hexdigest()
            if entry.get("readout_roots") is None:
                continue
            limits = {i["billing_scope"]: i["limit_usd_micros"] for i in doc["billing_scopes"]}
            roots = []
            for given in entry["readout_roots"]:
                scope, counted = given["billing_scope"], given["counted_usd_micros"]
                if given.get("basis") == "full_limit":
                    roots.append(full_root(scope, counted))
                else:
                    roots.append(ledger_root(scope, limits.get(scope, 8), spent=counted, stopped=given["stopped"]))
            settled = sum(r["spent_micros"] or 0 for r in roots)
            reserve = sum(r["full_limit_counted_micros"] or 0 for r in roots)
            self.reading(path, roots, settled=settled, open_reserve=reserve)
            total += settled + reserve
        put(data["target"])
        return self.outcome()[0]


class ExecutorPlaneVectorTests(_VectorCase):
    def test_vector_renewal_parts(self) -> None:
        for case in self.cases("budget-authorization.json", "renewal_parts"):
            with self.subTest(case=case["name"]):
                self.assert_vector(case["expected"], self.renewal_case(case["input"]))

    def renewal_case(self, data: dict) -> set:
        self.fresh()
        line, seq, reg = data["budget_line"], data["authorization_seq"], data["registration_id"]
        formula, rows = data["formula"], data["prior_dispatches"]
        if line == "B-02":
            self.stand_in(A0B_PART_USD_MICROS=formula["a0b"], M2_PART_USD_MICROS=formula["m2"])
            self.stand_in_line_cap(line, data["line_cap_usd_micros"])
        else:
            rest = "arms" if line == "B-07" else "main"
            self.stand_in_formula(line, lambda limit: dict(formula, **{rest: limit - sum(formula.values())}))
        earlier_reg = reg if data["same_registration_as_earlier"] else "syn-r1"
        if line == "B-07":  # capacity is not this vector's subject: one arm run at a cost of 1
            self.stand_in(L2_ARM_RUNS=MappingProxyType({"B-07": 1, "B-09": 1}), C_CAP_STEP_USD_MICROS=1)
        previous, settled = None, 0
        for n in range(1, seq + 1):
            last = n == seq
            fields = dict(
                registration_id=None if line == "B-02" else reg if last else earlier_reg,
                authorization_seq=n, supersedes_authorization_sha256=previous,
                price_snapshot_sha256=BAL_SHA,
            )
            reserve = 0
            if last and n > 1:
                if rows is None:
                    settled = data.get("prior_totals_usd_micros", 0)
                else:
                    reserve = sum(r["settled_usd_micros"] for r in rows if r["settled_by"] == "reserve")
                    settled = sum(r["settled_usd_micros"] for r in rows) - reserve
                if "prior_totals_usd_micros" in data:
                    self.assertEqual(settled + reserve, data["prior_totals_usd_micros"])
            parts = data["declared_parts"]
            if not last:  # an earlier first file of the line: the formula values
                parts = dict(formula) if line == "B-02" else dict(formula, **{rest: 1})
            fields.update(
                parts=parts_of(**parts),
                limit_usd_micros=data["limit_usd_micros"] if last else sum(parts.values()),
                prior_settled_usd_micros=settled, prior_open_reserve_usd_micros=reserve)
            doc = make_valid_doc(line, **fields)
            path = self.write_authorization(doc, same_registration=fields["registration_id"] == (
                None if line == "B-02" else earlier_reg))
            previous = hashlib.sha256(path.read_bytes()).hexdigest()
            if line == "B-07":
                write_json(self.root / f"eval/registrations/{reg}.json", {
                    "registration_id": reg, "cost_metric": {"price_snapshot": price_object(*BALANCED)},
                    "arms": [{}], "clusters": ["c"], "n": 1, "k": 1, "caps": {"c_cap_usd_micros": 1}})
            else:
                seed_price_source(self.root, doc)
        for directory, found in self.row_directories(line, reg, earlier_reg, rows):
            self.records(directory, found)
        codes, report = self.outcome()
        for entry in report["files"]:  # the stand-in earlier files must not be what is refused
            if entry["authorization_seq"] < seq:
                self.assertEqual(entry["errors"], [])
        return codes

    def row_directories(self, line: str, reg: str, earlier_reg: str, rows: list | None) -> list:
        if not rows:
            return []
        found: dict = {}
        for r in rows:
            directory = vba.dispatch_directory(line, None if line == "B-02" else r["registration_id"])
            found.setdefault(directory, []).append(
                row(r["authorization_seq"], r["settled_usd_micros"], part=r["part"], by=r["settled_by"]))
        return list(found.items())

    def test_vector_arms_capacity_renewal(self) -> None:
        unit = 1_000_000
        for case in self.cases("budget-authorization.json", "arms_capacity_renewal"):
            with self.subTest(case=case["name"]):
                self.fresh()
                required, used, this = (case["input"][f"{n}_arms_usd_micros"] * unit
                                        for n in ("required", "used", "this"))
                runs = required // unit
                self.stand_in(L2_ARM_RUNS=MappingProxyType({"B-07": runs, "B-09": runs}))
                reg = RemainingValueTests.L2_REG
                write_json(self.root / f"eval/registrations/{reg}.json", {
                    "registration_id": reg, "cost_metric": {"price_snapshot": price_object(*BALANCED)},
                    "arms": [{}], "clusters": ["c"] * runs, "n": runs, "k": 1,
                    "caps": {"c_cap_usd_micros": unit}})
                first = self.put(make_valid_doc(
                    "B-07", price_snapshot_sha256=BAL_SHA,
                    parts=parts_of(canary=6_720_000, arms=1_073_280_000)))
                self.put(self.renew(
                    first, "B-07", 2, settled=used + 3_360_000, price_snapshot_sha256=BAL_SHA,
                    parts=parts_of(canary=3_360_000, arms=this), limit_usd_micros=3_360_000 + this))
                self.records(f"reports/experiments/{reg}",
                             [row(1, 3_360_000, part="canary"), row(1, used, part="arms")])
                self.assert_vector(case["expected"], self.outcome()[0])

    def c_cap_case(self, data: dict) -> str:
        """Write one Gate 0 series as the vector describes it; returns its registration id."""
        self.fresh()
        self.stand_in(C_CAP_ARM_RUNS=data["required_multiple"], C_CAP_STEP_USD_MICROS=1)
        reg, main = "g0-20270115-a", data["main_usd_micros"]
        started = data["main_dispatch_rows_exist"]
        fixed = {"smoke": 1, "pilot": 1, "canary": 1}
        self.stand_in_formula("B-01", lambda limit: dict(fixed, main=limit - 3))

        def put(seq: int, previous: str | None, parts: dict, settled: int) -> str:
            doc = make_valid_doc(
                "B-01", authorization_seq=seq, supersedes_authorization_sha256=previous,
                parts=parts_of(**parts), limit_usd_micros=sum(parts.values()),
                price_snapshot_sha256=BAL_SHA, prior_settled_usd_micros=settled)
            path = self.write_authorization(doc)
            seed_price_source(self.root, doc)
            return hashlib.sha256(path.read_bytes()).hexdigest()

        if started or data["superseded"]:
            used = dict(fixed, main=5) if started else fixed
            previous = put(1, None, dict(fixed, main=main), 0)
            put(2, previous, {"smoke": 0, "pilot": 0, "canary": 0, "main": main}, sum(used.values()))
            self.records(f"reports/gate0/{reg}", [row(1, v, part=k) for k, v in used.items()])
        else:
            put(1, None, dict(fixed, main=main), 0)
        if data["caps_file_present"]:
            write_json(self.root / f"reports/gate0/{reg}/caps.json", {
                "schema": "rsia.gate0_caps.v1", "registration_id": reg, "cap_in": 1, "cap_out": 1,
                "c_cap_usd_micros": data["c_cap_usd_micros"], "pilot_outcomes_sha256": HEX_A})
        return reg

    def test_vector_c_cap_main(self) -> None:
        for case in self.cases("budget-authorization.json", "c_cap_main"):
            with self.subTest(case=case["name"]):
                data = case["input"]
                reg = self.c_cap_case(data)
                tag_run = data["before_main_tag_run"]
                codes, report = self.outcome(*(("--require-caps", reg) if tag_run else ()))
                files = sorted(report["files"], key=lambda e: e["authorization_seq"])
                checked = (files[0] if data["superseded"] else files[-1])["c_cap_check"]
                expected = case["expected"]
                if case["name"] in C_CAP_REFUSED_ONLY_IN_TAG_RUN:
                    self.assertEqual((expected, codes, checked), ("拒绝", set(), "exceeds_main"))
                    self.assertEqual(self.outcome("--require-caps", reg)[0], {"c_cap_exceeds_main"})
                    continue
                if expected == "拒绝":
                    self.assertTrue(codes & {"c_cap_exceeds_main", "caps_missing"}, sorted(codes))
                    continue
                self.assertEqual(codes, set())
                self.assertIn(checked, {
                    "通过": {"passed"},
                    "未核": {"not_checked_no_caps", "not_checked_main_started"},
                    "不核": {"superseded_not_checked"},
                }[expected])

    def test_vector_price_snapshot_digest(self) -> None:
        for case in self.cases("budget-authorization.json", "price_snapshot_digest"):
            with self.subTest(case=case["name"]):
                snapshot = case["input"]
                if "canonical_utf8" in case:
                    self.assertEqual(vba.price_snapshot_digest(snapshot), case["expected"])
                    self.assertEqual(
                        hashlib.sha256(case["canonical_utf8"].encode()).hexdigest(), case["expected"])
                    continue
                self.fresh()
                raw = case["file_utf8"].encode()
                self.assertEqual(json.loads(raw), snapshot)
                path = self.root / case["expected_path"]
                path.parent.mkdir(parents=True)
                path.write_bytes(raw)
                self.put(make_valid_doc("B-05", price_snapshot_sha256=path.stem), seed=False)
                self.assertEqual(self.outcome()[0], set())

    def test_vector_billing_scopes_rerun(self) -> None:
        for case in self.cases("budget-authorization.json", "billing_scopes_rerun"):
            with self.subTest(case=case["name"]):
                stream = case["value"][0]["stream"]
                slots = [("search", stream, group) for group in vba.SEARCH_GROUPS]
                failures = vba.billing_scope_failures(
                    case["value"], slot_set=slots + [("holdout_meta", stream, None)],
                    part_counts=vba.RERUN_SCOPE_COUNTS)
                self.assertEqual(not failures, case["valid"], failures)

    def test_vector_documents(self) -> None:
        for case in self.cases("budget-authorization.json", "documents"):
            with self.subTest(case=case["name"]):
                self.fresh()
                self.stand_in_formula("B-14", lambda limit: {"search": limit - holdout, "holdout_meta": holdout})
                value = case["value"]
                items = value["billing_scopes"]
                holdout = sum(i["limit_usd_micros"] for i in items if i["part"] == "holdout_meta")
                fields = dict(value, registration_id="syn-meta", price_snapshot_sha256=BAL_SHA)
                if value["authorization_seq"] == 1:
                    doc = self.vector_doc(fields)
                    self.write_authorization(doc)
                    twelve = scope_items(216_000_000, 34_000_000)
                    self.original_registration(dict(doc, billing_scopes=twelve))
                else:
                    # The first file this one supersedes: twelve items of the same amounts.
                    rerun = len(items) == 4
                    each = {i["part"]: i["limit_usd_micros"] for i in items}
                    first_items = scope_items(9 * each["search"], 3 * each["holdout_meta"], "syn") if rerun else items
                    holdout = 3 * each["holdout_meta"]
                    first = self.vector_doc(dict(
                        budget_line="B-14", registration_id="syn-meta", billing_scopes=first_items,
                        authorization_seq=1, supersedes_authorization_sha256=None,
                        prior_settled_usd_micros=0, prior_open_reserve_usd_micros=0))
                    path = self.write_authorization(first)
                    self.original_registration(first)
                    fields["supersedes_authorization_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
                    if rerun:
                        holdout = each["holdout_meta"]
                        fields["registration_id"] = "syn-supp"
                        self.reading(path, [ledger_root(i["billing_scope"], i["limit_usd_micros"])
                                            for i in first_items], settled=0, open_reserve=0)
                    doc = self.vector_doc(fields)
                    self.write_authorization(doc)
                    if rerun:
                        self.rerun_registration(doc, "syn-meta")
                        # The first file keeps its own formula values.
                        self.stand_in_formula("B-14", lambda limit: {
                            "search": limit - (holdout if limit == doc["limit_usd_micros"] else 3 * holdout),
                            "holdout_meta": holdout if limit == doc["limit_usd_micros"] else 3 * holdout})
                codes = self.outcome()[0]
                self.assertEqual(not codes, case["valid"], sorted(codes))
                if codes:
                    self.assertEqual(codes, {"invalid_billing_scopes"})


class VectorCoverageTests(unittest.TestCase):
    """Every key and case of the three vector files is named above."""

    def test_no_vector_is_dropped_or_left_unnamed(self) -> None:
        for name, keys in VECTOR_NAMES.items():
            with self.subTest(file=name):
                data = read_vectors(name)
                self.assertEqual(set(data) - {"anchors", "note"}, set(keys))
                for key, names in keys.items():
                    found = data[key]["cases"] if isinstance(data[key], dict) else data[key]
                    self.assertEqual([c["name"] for c in found], names.split(), key)

    def test_vector_dispatch_integrity(self) -> None:
        for case in read_vectors("dispatch-prior.json")["integrity_cases"]:
            with self.subTest(case=case["name"]):
                data, expected = case["input"], case["expected"]
                known = {int(seq) for seq in data["parts_by_seq"]}
                rows = data["prior_dispatches"]
                try:
                    # Older rows leave out keys a file must carry; correction rows are whole.
                    if expected["failed_check"] in (
                            None, "correction_amount_zero", "correction_terminal_http_error",
                            "correction_target_invalid", "correction_key_mismatch") \
                            and any("corrects_request_seq" in r for r in rows):
                        rows = vba.parse_dispatch_records("".join(json.dumps(r) + "\n" for r in rows).encode())
                    failures = vba.dispatch_integrity_failures(rows, known)
                except ValueError as exc:
                    failures = [str(exc)]
                self.assertEqual(not failures, expected["accepted"], failures)
                if failures:
                    self.assertEqual(len(failures), 1, failures)
                    fragment, = VECTOR_CHECKS[expected["failed_check"]]
                    self.assertIn(fragment, failures[0])

    def test_vector_correction_rows_are_read_from_a_file(self) -> None:
        found = [c for c in read_vectors("dispatch-prior.json")["cases"] if c["name"].startswith("correction_of")]
        self.assertEqual(len(found), 3)
        for case in found:
            with self.subTest(case=case["name"]):
                raw = "".join(json.dumps(r) + "\n" for r in case["input"]["prior_dispatches"]).encode()
                self.assertEqual(vba.dispatch_integrity_failures(vba.parse_dispatch_records(raw), {1}), [])

    def test_a_correction_row_points_at_an_earlier_row_of_its_arm_run(self) -> None:
        def failures(*rows: dict) -> list:
            return vba.dispatch_integrity_failures(list(rows), {1})

        def one(number: int, arm: str = "a", attempt: int = 0, **more) -> dict:
            return row(1, 5, request_seq=number, arm_run_id=arm * 32, attempt_no=attempt, **more)

        self.assertEqual(failures(one(0), one(1, corrects_request_seq=0)), [])
        for name, rows in (
            ("itself", (one(0), one(1, corrects_request_seq=1))),
            ("a later row", (one(0, corrects_request_seq=1), one(1))),
            ("a row further down the file", (one(1, corrects_request_seq=0), one(0))),
            ("another arm run", (one(0), one(0, "b"), one(1, "b"), one(2, "a"), one(3, "a", corrects_request_seq=1),
                                 one(1, "a"))),
        ):
            with self.subTest(name):
                self.assertTrue(any(f.startswith("correction_target_invalid: ") for f in failures(*rows)), failures(*rows))
        for value in (-1, "0", True, None):
            with self.subTest(value=value):
                line = json.dumps(one(1, corrects_request_seq=value)).encode() + b"\n"
                self.assertRaises(ValueError, vba.parse_dispatch_records, line)

    def test_a_correction_row_repeats_the_other_keys_of_the_row_it_corrects(self) -> None:
        def failures(original: dict, correction: dict) -> list:
            rows = [dict(original, request_seq=0), dict(correction, request_seq=1, corrects_request_seq=0)]
            return vba.dispatch_integrity_failures(rows, {1, 2})

        plain = row(1, 5, part="main")
        self.assertEqual(failures(plain, row(1, 7, part="main")), [])
        reserve = row(1, 5, by="reserve", part="main")
        self.assertEqual(failures(reserve, row(1, 7, by="reserve", part="main")), [])
        refused = row(1, 0, part="main", terminal_reason="http_error")
        self.assertEqual(failures(refused, row(1, 7, part="main")), [])
        for name, original, correction in (
            ("authorization_seq", plain, row(2, 7, part="main")),
            ("part", plain, row(1, 7, part="canary")),
            ("settled_by", plain, row(1, 7, by="reserve", part="main")),
            ("made up as reserve", refused, row(1, 7, by="reserve", part="main")),
        ):
            with self.subTest(name):
                found = failures(original, correction)
                self.assertTrue(any(f.startswith("correction_key_mismatch: ") for f in found), found)

    def test_vector_recheck_is_not_the_validators(self) -> None:
        # The pack's note gives the re-read comparison to the reviewer's tool, not to
        # this validator. Only the expectations are held here, so none goes missing.
        found = {c["name"]: c["expected"] for c in read_vectors("ledger-readout-prior.json")["recheck"]}
        self.assertEqual(found, {
            "reread_above_original": "超出上报", "reread_within_original": "无超出",
            "full_limit_now_readable": "不符上报", "instance_gone": "未能复核"})


# ----------------------------------------------------------------------
# Refusals added after review: junk files, records that could never be
# completed, and cases no other test would have missed.
# ----------------------------------------------------------------------
class RefusedOnEntryTests(_LedgerCase):
    VERIFY = "--verify-git-commit"
    ROWS = "reports/budget/B-05"

    def test_a_file_that_is_not_an_object_is_refused_without_a_traceback(self) -> None:
        self.git_repo(None)
        good = self.put(make_valid_doc("B-05"))
        junk = self.root / "eval/budget/junk.json"
        for text in ("[]", "[{}]", "-1", '""', "true", "null"):
            junk.write_text(text, encoding="utf-8")
            self.commit()
            for args in ((), (self.VERIFY,), (str(junk),), (self.VERIFY, str(junk))):
                with self.subTest(text=text, args=args[:1]):
                    self.assert_rejected("top_level_not_object", *args)
            with self.subTest(text=text, named="the other file"):
                self.assert_rejected("unreadable_series_context", self.VERIFY, str(good))

    def test_a_records_file_ends_with_a_newline_when_it_arrives(self) -> None:
        self.put(make_valid_doc("B-05"))
        path = self.records(self.ROWS, [row(1, 7)])
        self.assert_accepted()
        path.write_bytes(path.read_bytes().rstrip(b"\n"))
        self.assert_rejected("invalid_dispatch_record")
        path.write_bytes(b"")
        self.assert_accepted()

    def test_a_reading_is_not_dated_after_the_commit_that_adds_it(self) -> None:
        later, code_name = "2027-06-01T00:00:01Z", "ledger_readout_after_commit"
        for read_at, when, refused in ((DEFAULT_TS, DEFAULT_TS, False), (later, DEFAULT_TS, True)):
            with self.subTest(refused=refused):
                self.fresh_git()
                first = self.put(make_valid_doc("B-10", billing_scope="a3:e1", limit_usd_micros=100))
                self.commit()
                self.reading(first, [ledger_root("a3:e1", 100)], settled=0, open_reserve=0, read_at_utc=read_at)
                self.commit(when)
                for args in (("--check-history", "HEAD"), (self.VERIFY, str(first))):
                    self.assertEqual(code_name in self.codes(self.scan(*args)[1]), refused, args)
                # A later commit does not change which commit added the reading.
                write_json(self.root / "note.json", {})
                self.commit("2027-07-01T00:00:00Z")
                codes = self.codes(self.scan("--check-history", "HEAD")[1])
                self.assertEqual(code_name in codes, refused)

    def fresh_git(self) -> None:
        self.setUp()
        self.git_repo(None)

    def test_records_no_authorization_answers_for_are_refused_by_the_full_scan(self) -> None:
        code_name = "record_without_authorization"
        other = self.put(make_valid_doc("B-02"))
        for directory in (self.ROWS, "reports/gate0/g0-none", "reports/experiments/nobody"):
            with self.subTest(directory=directory):
                path = self.records(directory, [])
                self.assert_accepted()
                self.records(directory, [row(1, 7)])
                self.assert_rejected(code_name)
                self.assert_accepted(str(other))  # a full-scan rule
                path.unlink()
        for rel in ("reports/budget/B-10/ledger-readout-s1.json",
                    "reports/experiments/nobody/ledger-readout-s1.json"):
            with self.subTest(rel=rel):
                path = write_json(self.root / rel, {})
                self.assert_rejected(code_name)
                path.unlink()

    def test_records_answered_for_by_their_authorization_pass(self) -> None:
        self.put(make_valid_doc("B-05"))
        self.records(self.ROWS, [row(1, 7)])
        self.assert_accepted()

    def history_of(self) -> set:
        self.commit()
        return self.codes(self.scan("--check-history", "HEAD")[1])

    def test_the_history_check_refuses_a_last_row_without_its_newline(self) -> None:
        self.git_repo(None)
        self.put(make_valid_doc("B-05"))
        path = self.records(self.ROWS, [row(1, 7)])
        self.assertEqual(self.history_of(), set())
        path.write_bytes(path.read_bytes().rstrip(b"\n"))
        # Only the last commit counts here, so the history rule itself has nothing to say.
        self.git("checkout", "-q", "--orphan", "other")
        self.assertIn("invalid_dispatch_record", self.history_of())

    def test_the_history_check_refuses_records_without_authorization(self) -> None:
        code_name = "record_without_authorization"
        self.git_repo(None)
        self.put(make_valid_doc("B-05"))
        self.put(make_valid_doc("B-10", billing_scope="a3:e1", limit_usd_micros=100))
        self.records(self.ROWS, [row(1, 7)])
        empty = self.records("reports/experiments/nobody", [])
        write_json(self.root / "reports/budget/B-10/ledger-readout-s1.json", {})
        self.assertEqual(self.history_of(), set())
        for number, (rel, content) in enumerate((
            ("reports/experiments/nobody/dispatches.jsonl", [row(1, 7)]),
            ("reports/gate0/g0-none/dispatches.jsonl", [row(1, 7)]),
            (f"{self.ROWS}/dispatches.jsonl", [row(1, 7), row(2, 1)]),  # no second file
            ("reports/budget/B-10/ledger-readout-s2.json", {}),
            ("reports/budget/B-13/ledger-readout-s1.json", {}),
            ("reports/experiments/nobody/ledger-readout-s1.json", {}),
        )):
            with self.subTest(rel=rel, number=number):
                self.git("checkout", "-q", "--orphan", f"case{number}")
                path = self.root / rel
                held = path.read_bytes() if path.exists() else None
                if rel.endswith(".jsonl"):
                    self.records(rel.rsplit("/", 1)[0], content)
                else:
                    write_json(path, content)
                self.assertEqual(self.history_of(), {code_name})
                if held is None:
                    path.unlink()
                else:
                    path.write_bytes(held)
        self.assertEqual(empty.read_bytes(), b"")

    def test_the_history_check_reads_the_commit_not_the_working_tree(self) -> None:
        self.git_repo(None)
        self.put(make_valid_doc("B-05"))
        self.commit()
        self.records("reports/experiments/nobody", [row(1, 7)])
        self.assertEqual(self.codes(self.scan("--check-history", "HEAD")[1]), set())

    def test_an_amount_made_up_may_not_move_to_a_newer_authorization(self) -> None:
        # 7 recorded too low under the first file; booked on the second it would leave
        # the totals the second file states untouched.
        self.git_repo(None)
        first = self.put(make_valid_doc("B-05", limit_usd_micros=1000))
        self.put(self.renew(first, "B-05", 2, settled=30, limit_usd_micros=100))
        self.records(self.ROWS, [row(1, 30)])
        self.assertEqual(self.history_of(), set())
        self.records(self.ROWS, [row(1, 30), row(2, 7, corrects_request_seq=0)])
        self.assert_rejected("invalid_dispatch_record")
        self.assertEqual(self.history_of(), {"invalid_dispatch_record"})

    def test_the_history_check_refuses_a_repeated_row_key(self) -> None:
        self.git_repo(None)
        self.put(make_valid_doc("B-05"))
        self.records(self.ROWS, [row(1, 7, request_seq=0), row(1, 5, request_seq=0)])
        self.assertEqual(self.history_of(), {"invalid_dispatch_record"})

    def test_the_history_check_refuses_two_attempts_in_one_arm_run(self) -> None:
        self.git_repo(None)
        self.put(make_valid_doc("B-05"))
        self.records(self.ROWS, [row(1, 7, request_seq=0), row(1, 5, request_seq=1, attempt_no=1)])
        self.assertEqual(self.history_of(), {"invalid_dispatch_record"})

    def test_a_part_name_on_a_line_without_parts_is_refused_on_entry(self) -> None:
        self.put(make_valid_doc("B-05"))
        self.records(self.ROWS, [row(1, 7, part="main")])
        self.assert_rejected("part_not_in_authorization")

    def test_the_reading_of_a_correction_is_checked_on_entry(self) -> None:
        self.register("a4-20270801-a")
        first = self.put(b14_doc())
        second = self.put(self.renew(first, "B-14", 2, settled=0), renewal=True)
        roots = [ledger_root(i["billing_scope"], i["limit_usd_micros"])
                 for i in scope_items(216_000_000, 34_000_000)]
        self.reading(second, roots, settled=0, open_reserve=0)
        self.assert_accepted()
        self.reading(second, [dict(roots[0], stopped=False), *roots[1:]], settled=0, open_reserve=0)
        self.assert_rejected("ledger_root_not_stopped")

    def register(self, registration_id: str) -> None:
        write_jcs(self.root / f"eval/registrations/{registration_id}.json", meta_registration(registration_id))

    def test_a_record_turned_into_a_link_and_back_is_a_rewrite(self) -> None:
        self.git_repo(None)
        self.put(make_valid_doc("B-05"))
        path = self.records(self.ROWS, [row(1, 7)])
        self.commit()
        path.unlink()
        path.symlink_to("elsewhere")
        self.commit()
        path.unlink()
        self.records(self.ROWS, [row(1, 6)])
        self.commit()
        self.assert_rejected("spend_record_rewritten", "--check-history", "HEAD")

    def test_a_reading_that_only_grows_is_a_rewrite(self) -> None:
        self.git_repo(None)
        first = self.put(make_valid_doc("B-10", billing_scope="a3:e1", limit_usd_micros=100))
        path = self.reading(first, [ledger_root("a3:e1", 100)], settled=0, open_reserve=0)
        self.commit()
        self.assertTrue(path.read_bytes().endswith(b"\n"))  # so whole lines can be added
        path.write_bytes(path.read_bytes() + b"\n")
        self.commit()
        self.assert_rejected("spend_record_rewritten", "--check-history", "HEAD")

    def test_a_record_that_becomes_a_link_is_a_rewrite(self) -> None:
        self.git_repo(None)
        self.put(make_valid_doc("B-05"))
        path = self.records(self.ROWS, [row(1, 7)])
        self.commit()
        rows = path.read_text(encoding="utf-8")
        path.unlink()
        path.symlink_to(rows + "x")  # the link's blob starts with every earlier row
        self.commit()
        self.assert_rejected("spend_record_rewritten", "--check-history", "HEAD")

    def test_every_records_directory_of_a_series_is_checked_on_entry(self) -> None:
        parts = parts_of(smoke=15_000_000, pilot=120_000_000, canary=6_720_000, main=578_280_000)
        first = self.put(make_valid_doc("B-01", price_snapshot_sha256=BAL_SHA, parts=parts))
        self.put(self.renew(first, "B-01", 2, settled=0, registration_id="g0-20270301-b",
                            price_snapshot_sha256=BAL_SHA, parts=parts), renewal=False)
        self.records("reports/gate0/g0-20270115-a", [])
        self.records("reports/gate0/g0-20270301-b", [row(2, 1, part="smoke")])
        self.assert_accepted()
        self.records("reports/gate0/g0-20270301-b", [row(2, 1, part="arms")])
        self.assert_rejected("part_not_in_authorization")

    def test_a_rewritten_gate0_record_also_stops_b12(self) -> None:
        self.git_repo(None)
        retry = self.put(make_valid_doc("B-12"))
        path = self.records("reports/gate0/g0-other", [row(1, 7)])
        self.commit()
        path.unlink()
        self.commit()
        self.assert_rejected("spend_record_rewritten", self.VERIFY, str(retry))
        found = self.scan("--check-history", "HEAD")[1]["history"]["violations"]
        self.assertEqual([v["lines"] for v in found], [["B-01", "B-12"]])

    def test_record_history_that_cannot_be_read_refuses(self) -> None:
        self.git_repo(None)
        self.put(make_valid_doc("B-05"))
        self.commit()
        real = vba._run_git
        for marker in ("--diff-filter=DMT", "--diff-filter=A"):
            def fail(cwd, args, **kwargs):
                if marker in args:
                    return subprocess.CompletedProcess(args, 1, b"", b"")
                return real(cwd, args, **kwargs)

            with self.subTest(marker=marker), patch.object(vba, "_run_git", fail):
                self.assert_rejected("git_history_error", "--check-history", "HEAD")

    def test_no_approval_on_an_older_commit_does_not_say_t0_is_unset(self) -> None:
        self.git_repo(None)
        self.put(make_valid_doc("B-01"))
        self.records("reports/gate0/g0-20270115-a", [])
        self.commit()
        self.assertEqual(self.scan(self.VERIFY)[1]["gate0_t0"]["status"], "not_set")
        write_json(self.root / "note.json", {})
        self.commit()
        report = self.scan(self.VERIFY, "--commit", "HEAD~1")[1]
        self.assertEqual(report["gate0_t0"]["status"], "undetermined")


# ----------------------------------------------------------------------
# plan2:D-79: a main that lacks a file the owner spoke about is out of date.
# ----------------------------------------------------------------------
class StaleMainTests(_RepoCase):
    VERIFY = "--verify-git-commit"
    CODE = "owner_statement_path_not_on_main"
    F1 = "eval/budget/budget-auth-a1-gold.json"
    F2 = "eval/budget/budget-auth-a1-gold-s2.json"
    OTHER = "eval/budget/budget-auth-a2-l1.json"

    def one_file(self) -> tuple[FakeGitHub, str]:
        """A checkout whose main holds only the first B-05 file, and the approval of it."""
        github = self.git_repo(None)
        self.put(make_valid_doc("B-05"))
        self.records("reports/budget/B-05", [])
        self.commit()
        digest = hashlib.sha256((self.root / self.F1).read_bytes()).hexdigest()
        approval = f"RSIA approve file {self.F1} commit {self.git('rev-parse', 'HEAD')} sha256 {digest}"
        return github, approval

    def statements(self, github: FakeGitHub, *bodies: str) -> None:
        github.comments = [comment(body, n, "2027-06-09T00:00:00Z") for n, body in enumerate(bodies, 1)]

    def refused(self, *extra: str) -> None:
        report = self.assert_rejected(self.CODE, self.VERIFY, *extra, str(self.root / self.F1))
        self.assertFalse(report["files"][0]["valid"])
        self.assert_no_effective_file(report["files"][0])

    def assert_no_effective_file(self, entry: dict) -> None:
        self.assertIsNone(entry["effective"])
        self.assertLessEqual(
            {"effective", "effective_needs_the_owner_statements_on_main"}, set(entry["not_checked"])
        )

    def released(self, *extra: str) -> None:
        report = self.assert_accepted(self.VERIFY, *extra, str(self.root / self.F1))
        self.assertIs(report["files"][0]["effective"], True)

    def test_an_unfetched_main_releases_nothing(self) -> None:
        github = self.git_repo(None)
        first = self.put(make_valid_doc("B-05", limit_usd_micros=1_000_000))
        self.records("reports/budget/B-05", [])
        self.commit()
        old = self.git("rev-parse", "HEAD")
        self.approve_all(github, self.F1)
        approval = github.comments[0]["body"]
        self.put(self.renew(first, "B-05", 2, settled=0, limit_usd_micros=1_000_000))
        self.commit()
        digest = hashlib.sha256((self.root / self.F2).read_bytes()).hexdigest()
        second = f"RSIA approve file {self.F2} commit {self.git('rev-parse', 'HEAD')} sha256 {digest}"
        self.git("branch", "newer")  # keeps the commit the approval names
        self.git("reset", "-q", "--hard", old)
        self.statements(github, approval, second)
        self.refused()
        self.refused("--main-ref", "HEAD")
        self.assert_rejected(self.CODE, self.VERIFY)
        self.assert_accepted(str(self.root / self.F1))  # offline reads no statement and releases nothing

    def test_any_statement_about_a_missing_path_counts(self) -> None:
        github, approval = self.one_file()
        head = self.git("rev-parse", "HEAD")
        for name, body in (
            ("approval", f"RSIA approve file {self.F2} commit {head} sha256 {HEX_A}"),
            ("revocation", f"RSIA revoke file {self.F2}"),
            ("mistyped", f"please revoke {self.F2}"),
            ("linked", f"撤销 https://github.com/openwrok/RSIAgent/blob/main/{self.F2}"),
            ("prefixed", f"RSIA revoke file ./{self.F2}"),
            ("other letter case", f"RSIA revoke file {self.F2.upper()}"),
        ):
            with self.subTest(name):
                self.statements(github, approval, body)
                self.refused()
        # Once the statement is deleted it no longer counts.
        self.statements(github, approval)
        self.released()

    def test_a_comment_that_names_no_missing_authorization_path_changes_nothing(self) -> None:
        github, approval = self.one_file()
        for name, body in (
            ("present path", f"I will not revoke {self.F1}.bak"),
            ("no statement word", f"the next one will be {self.F2}"),
            ("another file", "RSIA revoke file eval/registrations/a4-x.json"),
            ("no authorization name", "RSIA revoke file eval/budget/junk.json"),
            ("suffix that cannot be", "RSIA revoke file eval/budget/budget-auth-a1-gold-s1.json"),
            ("gate0 names differ", "RSIA revoke file eval/gate0/a/budget-auth-gate0-b.json"),
            ("cut off", "please revoke eval/budget/budget-auth-a1-gold-s2"),
            ("longer name", f"please revoke {self.F2}.bak"),
        ):
            with self.subTest(name):
                self.statements(github, approval, body)
                self.released()

    def test_only_the_lines_of_the_missing_path_are_refused(self) -> None:
        github, approval = self.one_file()
        self.statements(github, approval, f"RSIA revoke file {self.OTHER}")
        self.released()
        self.assert_rejected(self.CODE, self.VERIFY)  # the full scan reports it
        gate0 = "eval/gate0/g0-20270115-a/budget-auth-gate0-g0-20270115-a.json"
        self.statements(github, approval, f"RSIA revoke file {gate0}")
        self.released()
        retry = self.put(make_valid_doc("B-12"))
        self.records("reports/gate0/g0-20270115-a", [])
        self.commit()
        self.assert_rejected(self.CODE, self.VERIFY, str(retry))

    def test_a_full_scan_reports_no_effective_file_of_the_refused_line(self) -> None:
        github, approval = self.one_file()
        self.statements(github, approval, f"RSIA revoke file {self.F2}")
        report = self.assert_rejected(self.CODE, self.VERIFY)
        self.assert_no_effective_file(report["files"][0])
        # A path of another line refuses the scan, not the file of this line.
        self.statements(github, approval, f"RSIA revoke file {self.OTHER}")
        report = self.assert_rejected(self.CODE, self.VERIFY)
        self.assertIs(report["files"][0]["effective"], True)

    def test_statements_that_cannot_be_checked_leave_no_file_effective(self) -> None:
        github, approval = self.one_file()
        self.statements(github, approval)

        def broken(root: Path, main_commit: str) -> list[str]:
            raise vba.owner_approval.ApprovalError("approval_source_error", "comments unreadable")

        with patch.object(vba, "_paths_missing_from_main", broken):
            for named in ((str(self.root / self.F1),), ()):
                with self.subTest(named=bool(named)):
                    report = self.assert_rejected("approval_source_error", self.VERIFY, *named)
                    self.assert_no_effective_file(report["files"][0])

    def test_a_deleted_file_still_counts(self) -> None:
        github, approval = self.one_file()
        second = self.put(self.renew(self.root / self.F1, "B-05", 2, settled=0))
        self.commit()
        second.unlink()
        self.commit()
        self.statements(github, approval, f"RSIA revoke file {self.F2}")
        self.refused()


# ----------------------------------------------------------------------
# plan2:D-79: only a main that is the head of main on GitHub may release money.
# ----------------------------------------------------------------------
class MainHeadTests(_RepoCase):
    VERIFY = "--verify-git-commit"
    STALE = "main_ref_stale"
    UNAVAILABLE = "main_head_unavailable"
    F1 = "eval/budget/budget-auth-a1-gold.json"
    F2 = "eval/budget/budget-auth-a1-gold-s2.json"
    NEWER = "f" * 40

    def approved(self) -> BudgetGitHub:
        github = self.git_repo(None)
        self.put(make_valid_doc("B-05", limit_usd_micros=1_000_000))
        self.records("reports/budget/B-05", [])
        self.commit()
        self.approve_all(github, self.F1)
        return github

    def assert_not_released(self, code_name: str, *extra: str) -> None:
        for named in ((str(self.root / self.F1),), ()):
            with self.subTest(named=bool(named)):
                report = self.assert_rejected(code_name, self.VERIFY, *extra, *named)
                entry, = report["files"]
                self.assertFalse(entry["valid"])
                self.assertIsNone(entry["effective"])
                self.assertLessEqual({"effective", "effective_needs_the_head_of_main"}, set(entry["not_checked"]))
                self.assertIn(code_name, error_codes(report["collection_errors"]))

    def test_a_checkout_at_the_head_of_main_releases(self) -> None:
        github = self.approved()
        report = self.assert_accepted(self.VERIFY, str(self.root / self.F1))
        self.assertIs(report["files"][0]["effective"], True)
        self.assertEqual(github.head_reads, 1)

    def test_a_main_behind_github_releases_nothing(self) -> None:
        github = self.approved()
        github.head = self.NEWER
        self.assert_not_released(self.STALE)
        self.assert_not_released(self.STALE, "--main-ref", "HEAD")
        self.assert_not_released(self.STALE, "--main-ref", "refs/heads/main")

    def test_a_successor_nobody_spoke_about_is_not_missed(self) -> None:
        # The newer file is on GitHub only and no comment names it, so the comments cannot tell.
        github = self.approved()
        old = self.git("rev-parse", "HEAD")
        self.put(self.renew(self.root / self.F1, "B-05", 2, settled=0, limit_usd_micros=1_000_000))
        self.commit()
        github.head = self.git("rev-parse", "HEAD")
        self.git("reset", "-q", "--hard", old)
        self.assert_not_released(self.STALE)

    def test_a_main_ahead_of_github_releases_nothing(self) -> None:
        github = self.approved()
        github.head = self.git("rev-parse", "HEAD")
        write_json(self.root / "note.json", {})
        self.commit()
        self.assert_not_released(self.STALE)

    def test_a_head_that_cannot_be_read_releases_nothing(self) -> None:
        github = self.approved()
        head = self.git("rev-parse", "HEAD")

        def answer(ref: object = "refs/heads/main", **target: object) -> bytes:
            return json.dumps({"ref": ref, "object": target}).encode()

        def failed(code: int, stderr: bytes) -> subprocess.CompletedProcess[bytes]:
            body = answer(type="commit", sha=head)
            return subprocess.CompletedProcess(["gh"], code, body, stderr)

        for name, broken in (
            ("gh missing", OSError("no gh")),
            ("timeout", subprocess.TimeoutExpired("gh", 60)),
            ("offline", failed(1, b"error connecting to api.github.com")),
            ("rate limit", failed(1, b"HTTP 403: API rate limit exceeded")),
            ("not found", failed(1, b"HTTP 404: Not Found")),
            ("empty", b""),
            ("not json", b"<html>"),
            ("not utf-8", b"\xff"),
            ("deeply nested", b"[" * 100_000),
            ("a list", json.dumps([json.loads(answer(type="commit", sha=head))]).encode()),
            ("no ref", json.dumps({"object": {"type": "commit", "sha": head}}).encode()),
            ("another ref", answer("refs/heads/main-old", type="commit", sha=head)),
            ("no object", json.dumps({"ref": "refs/heads/main"}).encode()),
            ("object not an object", json.dumps({"ref": "refs/heads/main", "object": head}).encode()),
            ("no type", answer(sha=head)),
            ("a tag", answer(type="tag", sha=head)),
            ("no sha", answer(type="commit")),
            ("short sha", answer(type="commit", sha=head[:12])),
            ("upper case sha", answer(type="commit", sha=head.upper())),
            ("sha not text", answer(type="commit", sha=1)),
            ("sha twice", answer(type="commit", sha=head)[:-2] + b', "sha": "' + head.encode() + b'"}}'),
        ):
            with self.subTest(name):
                github.head = broken
                self.assert_not_released(self.UNAVAILABLE)
        github.head = None
        self.assert_accepted(self.VERIFY)

    def test_a_superseded_file_is_not_set_aside_on_a_stale_main(self) -> None:
        github = self.git_repo(None)
        self.b05_series([], settled=0, reserve=0)
        self.commit()
        self.approve_all(github, self.F1, self.F2)
        github.comments.append(comment(f"RSIA revoke file {self.F1}", 3, "2027-06-10T00:00:00Z"))
        args = (self.VERIFY, str(self.root / self.F1), str(self.root / self.F2))
        self.assert_accepted(*args)
        github.head = self.NEWER
        report = self.assert_rejected(self.STALE, *args)
        self.assertEqual([entry["valid"] for entry in report["files"]], [False, False])
        self.assertNotIn(True, [entry["effective"] for entry in report["files"]])

    def flagship_and_successor(self) -> BudgetGitHub:
        """An approved manifest, a flagship file and a series of two, all approved."""
        github = self.git_repo({"schema": "plan2.manifest.v1", "budget_flagship_lines": ["B-07"]})
        self.put(make_valid_doc(
            "B-07", limit_usd_micros=1_093_440_000,
            parts=[{"part": "canary", "limit_usd_micros": 13_440_000},
                   {"part": "arms", "limit_usd_micros": 1_080_000_000}]))
        self.b05_series([], settled=0, reserve=0)
        self.commit()
        self.approve_all(
            github, "governance/plan2-manifest.json", "eval/budget/budget-auth-a2-l2.json", self.F1, self.F2)
        return github

    def test_every_approval_is_read_before_the_head_of_main(self) -> None:
        github = self.flagship_and_successor()
        events: list[str] = []
        verify = vba.owner_approval.verify_file

        def approval(root, commit, path):
            events.append(path)
            return verify(root, commit, path)

        def gh(args):
            if args[3] == BudgetGitHub.ENDPOINT:
                events.append("head")
            return github(args)

        with patch.object(vba.owner_approval, "verify_file", approval), \
                patch.object(vba.owner_approval, "_run_gh", gh):
            self.assert_accepted(self.VERIFY)
        self.assertEqual(events.count("head"), 1)
        self.assertEqual(
            sorted(events[: events.index("head")]),
            sorted(["governance/plan2-manifest.json", "eval/budget/budget-auth-a2-l2.json", self.F1, self.F2]),
        )
        self.assertEqual(events[events.index("head") + 1 :], [])

    def test_a_main_that_moves_while_approvals_are_read_releases_nothing(self) -> None:
        github = self.approved()

        def gh(args):
            if args[3] != BudgetGitHub.ENDPOINT:
                github.head = self.NEWER  # main moves once the first comment page is asked for
            return github(args)

        with patch.object(vba.owner_approval, "_run_gh", gh):
            self.assert_not_released(self.STALE)

    def test_without_repo_root_a_stale_main_refuses(self) -> None:
        github = self.approved()
        path = [self.root / self.F1]
        self.assertTrue(vba.validate_files(path, verify_git_commit=True)["valid"])
        github.head = self.NEWER
        report = vba.validate_files(path, verify_git_commit=True)
        self.assertFalse(report["valid"])
        self.assertIn(self.STALE, self.codes(report))

    def test_a_stale_main_dates_no_t0(self) -> None:
        github = self.git_repo(None)
        first = self.put(make_valid_doc("B-01"))
        self.records("reports/gate0/g0-20270115-a", [])
        self.commit()
        rel = first.relative_to(self.root).as_posix()
        for statements, status in (((rel,), "set"), ((), "not_set")):
            with self.subTest(status):
                self.approve_all(github, *statements)
                github.head = None
                self.assertEqual(self.scan(self.VERIFY)[1]["gate0_t0"]["status"], status)
                github.head = self.NEWER
                self.assertEqual(self.scan(self.VERIFY)[1]["gate0_t0"]["status"], "undetermined")

    def test_runs_that_release_nothing_do_not_ask(self) -> None:
        github = self.approved()
        github.head = OSError("no network")
        entry = self.assert_accepted()["files"][0]
        self.assertIsNone(entry["effective"])
        self.assert_accepted("--check-history")
        self.assertEqual(github.head_reads, 0)


# The interface pack's pending item N9-P1: a superseded file's faults, both
# sides of each entry of its if_revoked block, held by named tests.
# ----------------------------------------------------------------------
T_ = "SupersededToleranceTests."
# if_revoked entry: (a test where it is set aside or allowed, a test where it refuses)
R_ = "RegistrationInPlaceTests."
IF_REVOKED_TESTS = {
    "funds_spending": (T_ + "test_a_revoked_over_cap_file_is_repaired_by_the_next",
                       T_ + "test_a_revocation_without_a_next_file_refuses"),
    "listed_only": (T_ + "test_a_revoked_over_cap_file_is_repaired_by_the_next",
                    T_ + "test_without_the_revocation_the_fault_refuses"),
    "conditional price": ("CorrectionLimitTests.test_a_wrong_price_digest_of_an_unused_file_is_corrected",
                          T_ + "test_a_wrong_price_is_refused_once_anything_was_spent"),
    "conditional low limit": (T_ + "test_a_low_b14_limit_needs_a_reading_taken_from_the_ledger",
                              T_ + "test_a_rerun_below_its_original_is_low_though_it_matches_its_supplement"),
    "above_registered": (T_ + "test_a_b14_limit_above_the_registration_is_listed_without_ledger_conditions",
                         T_ + "test_a_rerun_may_not_copy_a_revoked_limit_above_the_registration"),
    "still_rejected": (T_ + "test_a_row_that_arrives_late_can_be_told",
                       T_ + "test_a_removed_row_is_not_tolerated",
                       R_ + "test_a_registration_committed_with_the_authorization_is_in_place",
                       R_ + "test_keys_that_are_not_read_and_the_layout_may_change",
                       R_ + "test_scopes_edited_to_match_a_revoked_file_refuse",
                       R_ + "test_a_budget_lowered_to_fit_a_revoked_file_refuses",
                       R_ + "test_a_registration_written_late_to_fit_refuses_the_revoked_file",
                       R_ + "test_a_registration_that_could_not_be_read_then_refuses"),
    "allow_list": (T_ + "test_only_the_listed_faults_are_set_aside",
                   T_ + "test_only_the_listed_faults_are_set_aside"),
    "readout_time_and_commit_order": (T_ + "test_a_reading_that_arrives_late_can_be_told",
                                      T_ + "test_a_late_reading_still_has_to_be_counted"),
    "checked_file": (T_ + "test_a_row_recorded_too_low_and_made_up_can_be_told",
                     T_ + "test_offline_the_newest_file_stays_red"),
    "offline": (T_ + "test_a_revoked_over_cap_file_is_repaired_by_the_next",
                T_ + "test_offline_the_newest_file_stays_red"),
}


class RefusedIsNeverEffectiveTests(_RepoCase):
    """effective is true only for the newest file, faultless, on a faultless line."""

    FIRST = "eval/budget/budget-auth-a1-gold.json"
    SECOND = "eval/budget/budget-auth-a1-gold-s2.json"
    OTHER = "eval/budget/budget-auth-a2-l1.json"  # B-06
    VERIFY = "--verify-git-commit"
    REASON = "effective_needs_a_faultless_file_and_line"

    def one_file(self) -> tuple[BudgetGitHub, str]:
        github = self.git_repo(None)
        self.put(make_valid_doc("B-05", limit_usd_micros=1_000_000))
        self.records("reports/budget/B-05", [])
        self.commit()
        self.approve_all(github, self.FIRST)
        return github, github.comments[0]["body"]

    def entry(self, report: dict, rel: str) -> dict:
        found, = [e for e in report["files"] if e["path"].endswith(rel)]
        return found

    def assert_withheld(self, entry: dict) -> None:
        self.assertFalse(entry["valid"], entry)
        self.assertIsNone(entry["effective"])
        self.assertLessEqual({"effective", self.REASON}, set(entry["not_checked"]))

    def test_every_refused_approval_withholds_the_file(self) -> None:
        github, approval = self.one_file()
        later = "2027-06-10T00:00:00Z"
        cases = {
            "approval_missing": [],
            "approval_revoked": [approval, f"RSIA revoke file {self.FIRST}"],
            "approval_digest_mismatch": [approval[:-64] + HEX_A],
            "approval_malformed": [approval + " please"],
        }
        for code_name, bodies in cases.items():
            with self.subTest(code_name):
                github.comments = [comment(body, n, later) for n, body in enumerate(bodies, 1)]
                for named in ((str(self.root / self.FIRST),), ()):
                    report = self.assert_rejected(code_name, self.VERIFY, *named)
                    self.assert_withheld(self.entry(report, self.FIRST))
        github.comments = [comment(approval, 1, later)]
        report = self.assert_accepted(self.VERIFY, str(self.root / self.FIRST))
        self.assertIs(report["files"][0]["effective"], True)

    def test_a_newer_unapproved_file_withholds_both(self) -> None:
        github, _ = self.one_file()
        self.put(self.renew(self.root / self.FIRST, "B-05", 2, settled=0, limit_usd_micros=1_000_000))
        self.commit()
        report = self.assert_rejected("successor_on_main", self.VERIFY)
        self.assert_withheld(self.entry(report, self.FIRST))
        self.assert_withheld(self.entry(report, self.SECOND))

    def test_a_superseded_file_stays_false(self) -> None:
        github, _ = self.one_file()
        self.put(self.renew(self.root / self.FIRST, "B-05", 2, settled=0, limit_usd_micros=1_000_000))
        self.commit()
        self.approve_all(github, self.FIRST, self.SECOND)
        report = self.assert_rejected(
            "superseded_authorization", self.VERIFY, str(self.root / self.FIRST)
        )
        self.assertIs(report["files"][0]["effective"], False)

    def test_a_fault_of_one_line_does_not_reach_another(self) -> None:
        github = self.git_repo(None)
        for line in ("B-05", "B-06"):
            self.put(make_valid_doc(line))
        self.records("reports/budget/B-05", [])
        self.commit()
        self.approve_all(github, self.FIRST, self.OTHER)
        report = self.assert_accepted(self.VERIFY)
        for rel in (self.FIRST, self.OTHER):
            self.assertIs(self.entry(report, rel)["effective"], True)
        github.comments = github.comments[1:]
        report = self.assert_rejected("approval_missing", self.VERIFY)
        self.assert_withheld(self.entry(report, self.FIRST))
        self.assertIs(self.entry(report, self.OTHER)["effective"], True)

    def test_a_wrong_line_in_a_successor_slot_withholds_the_earlier_file(self) -> None:
        for name, line in (
            ("another line", "B-06"), ("unknown line", "B-99"), ("list", ["B-05"]),
            ("object", {"x": 1}), ("null", None),
        ):
            for both in (False, True):
                with self.subTest(name, both=both):
                    self.setUp()  # an authorization file is written once: a fresh repository
                    github, _ = self.one_file()
                    doc = self.renew(self.root / self.FIRST, "B-05", 2, settled=0, limit_usd_micros=1_000_000)
                    write_json(self.root / self.SECOND, {**doc, "budget_line": line})
                    self.commit()
                    self.approve_all(github, *((self.FIRST, self.SECOND) if both else (self.FIRST,)))
                    code, report = self.scan(self.VERIFY)
                    self.assertEqual(code, 1, report)
                    entry = self.entry(report, self.FIRST)
                    self.assertIsNone(entry["effective"], entry)
                    self.assertIn(self.REASON, entry["not_checked"])

    def successor(self, line: str = "B-05", first: str = FIRST, **fields) -> dict:
        return self.renew(self.root / first, line, 2, settled=0, **fields)

    def assert_withheld_line(self, entry: dict) -> None:
        self.assertIsNone(entry["effective"], entry)
        self.assertIn(self.REASON, entry["not_checked"])

    def test_an_unusable_sequence_in_a_successor_slot_withholds_the_earlier_file(self) -> None:
        for name, seq in (
            ("missing", ...), ("string", "2"), ("zero", 0), ("true", True),
            ("float", 2.0), ("null", None),
        ):
            for both in (False, True):
                with self.subTest(name, both=both):
                    self.setUp()  # an authorization file is written once: a fresh repository
                    github, _ = self.one_file()
                    doc = self.successor(limit_usd_micros=1_000_000)
                    if seq is ...:
                        del doc["authorization_seq"]
                    else:
                        doc["authorization_seq"] = seq
                    write_json(self.root / self.SECOND, doc)
                    self.commit()
                    self.approve_all(github, *((self.FIRST, self.SECOND) if both else (self.FIRST,)))
                    code, report = self.scan(self.VERIFY)
                    self.assertEqual(code, 1, report)
                    entry = self.entry(report, self.FIRST)
                    self.assertIsNone(entry["effective"], entry)
                    self.assertIn(self.REASON, entry["not_checked"])

    def gate0_files(self, *lines: str) -> tuple[BudgetGitHub, list[str]]:
        github = self.git_repo(None)
        rels = []
        for line in lines:
            doc = make_valid_doc(line)
            rels.append(self.put(doc).relative_to(self.root).as_posix())
            self.records(f"reports/gate0/{doc['registration_id']}", [])
        return github, rels

    def test_an_unordered_file_in_a_gate0_successor_slot_withholds_the_earlier_file(self) -> None:
        for name, lines, taken in (
            ("B-01 without a sequence", ("B-01",), 0),
            ("B-12 without a sequence", ("B-01", "B-12"), 1),
            ("another registration's B-12 file", ("B-01",), 0),
        ):
            with self.subTest(name):
                self.setUp()
                github, rels = self.gate0_files(*lines)
                slot = rels[taken].replace(".json", "-s2.json")
                if name.startswith("another"):
                    doc = make_valid_doc("B-12")
                    self.seed(doc)
                else:
                    doc = self.successor(lines[taken], rels[taken])
                    del doc["authorization_seq"]
                write_json(self.root / slot, doc)
                self.commit()
                self.approve_all(github, *rels)
                code, report = self.scan(self.VERIFY)
                self.assertEqual(code, 1, report)
                for rel in rels:
                    self.assert_withheld_line(self.entry(report, rel))

    def test_an_unordered_file_of_this_line_in_another_lines_place_withholds_it(self) -> None:
        github, _ = self.one_file()
        doc = self.successor(limit_usd_micros=1_000_000)
        del doc["authorization_seq"]
        write_json(self.root / self.OTHER, doc)
        self.commit()
        self.approve_all(github, self.FIRST)
        for named in ((str(self.root / self.FIRST),), ()):
            with self.subTest(named=bool(named)):
                code, report = self.scan(self.VERIFY, *named)
                self.assertEqual(code, 1, report)
                self.assert_withheld_line(self.entry(report, self.FIRST))

    def test_an_unreadable_file_in_another_lines_place_is_left_to_that_line(self) -> None:
        github, _ = self.one_file()
        (self.root / self.OTHER).write_bytes(b"{")
        self.commit()
        self.approve_all(github, self.FIRST)
        for named in ((str(self.root / self.FIRST),), ()):
            with self.subTest(named=bool(named)):
                code, report = self.scan(self.VERIFY, *named)
                self.assertEqual(code, 1, report)
                self.assertIs(self.entry(report, self.FIRST)["effective"], True)

    def test_which_lines_a_collection_error_reaches(self) -> None:
        record = "reports/budget/B-05/dispatches.jsonl"
        history = {"violations": [{"path": record, "lines": ["B-05"]}]}
        for source, expected in (
            ("a.json", {"B-05"}),
            (record, {"B-05"}),
            ("reports/budget/B-02/dispatches.jsonl", {"B-02"}),
            (self.OTHER, {"B-06"}),
            (self.SECOND, {"B-05"}),
            ("eval/budget/unknown.json", None),
            ("reports/gate0/g/dispatches.jsonl", None),
            ("somewhere else", None),
            (None, None),
        ):
            with self.subTest(source=source):
                got = vba._lines_reached(
                    vba._error("x", "y", source=source), {"a.json": "B-05"}, history
                )
                self.assertEqual(set(got), expected or set(vba.BUDGET_LINE_RULES))

    def test_the_gate_withholds_for_any_error_code(self) -> None:
        source = Path(vba.__file__).read_text(encoding="utf-8")
        codes = sorted(set(re.findall(r'"([a-z][a-z0-9]*(?:_[a-z0-9]+)+)"', source)))
        self.assertIn("approval_missing", source)
        for code_name in [*codes, "a_code_added_later"]:
            for own, shared in ((True, False), (False, True)):
                entry = {
                    "path": "a.json", "budget_line": "B-05", "effective": True,
                    "valid": not own, "not_checked": [],
                    "errors": [vba._error(code_name, "x", source="a.json")] if own else [],
                }
                errors = [vba._error(code_name, "x")] if shared else []
                vba._withhold_effective([entry], errors, {}, None, superseded=set())
                self.assertIsNone(entry["effective"], (code_name, own, shared))


class N9P1CoverageTests(unittest.TestCase):
    def test_every_entry_of_if_revoked_has_a_passing_and_a_refusing_test(self) -> None:
        path = VECTOR_DIR.parent / "gate0-registration.delta.json"

        def blocks(value: object) -> list:
            if isinstance(value, dict):
                return ([value["if_revoked"]] if "if_revoked" in value else []) + \
                    [b for v in value.values() for b in blocks(v)]
            return [b for v in value for b in blocks(v)] if isinstance(value, list) else []

        found, = blocks(json.loads(path.read_text(encoding="utf-8")))
        entries = set(found) - {"conditional"} | {"conditional price", "conditional low limit"}
        self.assertEqual(entries, set(IF_REVOKED_TESTS))  # a new entry needs its tests
        self.assertEqual(len(found["conditional"]), 2)
        for name in {name for pair in IF_REVOKED_TESTS.values() for name in pair}:
            owner, test = name.split(".")
            self.assertTrue(callable(getattr(globals()[owner], test)), name)


if __name__ == "__main__":
    unittest.main()
