"""Offline synthetic budget authorization verification harness (plan2:LC-02b, plan2:G0-07, plan2:D-79).

Exercises the repository's read-only budget authorization validator
(scripts/validate_budget_authorization.py) against self-contained synthetic
repositories with zero paid calls, zero external network calls, and zero
confidential assets.
"""
from __future__ import annotations

import copy
import hashlib
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Mapping, Sequence

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import validate_budget_authorization as vba  # noqa: E402

BALANCED_PRICES: tuple[int, int] = vba.BALANCED_TIER
FLAGSHIP_PRICES: tuple[int, int] = vba.FLAGSHIP_TIER
DEFAULT_EXEC_PROFILE_SHA256 = "1" * 64
DEFAULT_PILOT_OUTCOMES_SHA256 = "2" * 64
DEFAULT_TS = "2027-06-01T00:00:00Z"

ALL_MONETARY_LINES: tuple[str, ...] = (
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
)
PARTED_LINES: tuple[str, ...] = ("B-01", "B-02", "B-07", "B-09", "B-12", "B-14")
NON_PARTED_LINES: tuple[str, ...] = ("B-03", "B-04", "B-05", "B-06", "B-08", "B-10", "B-13")


def _jcs_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _sha256_jcs(value: Any) -> str:
    return hashlib.sha256(_jcs_bytes(value)).hexdigest()


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def _price_snapshot_obj(p_in: int, p_out: int) -> dict[str, int]:
    return {
        "input_micros_per_mtok": p_in,
        "output_micros_per_mtok": p_out,
    }


BALANCED_SNAPSHOT = _price_snapshot_obj(*BALANCED_PRICES)
FLAGSHIP_SNAPSHOT = _price_snapshot_obj(*FLAGSHIP_PRICES)
BALANCED_SHA = _sha256_jcs(BALANCED_SNAPSHOT)
FLAGSHIP_SHA = _sha256_jcs(FLAGSHIP_SNAPSHOT)
KNOWN_SNAPSHOTS: dict[str, dict[str, int]] = {
    BALANCED_SHA: BALANCED_SNAPSHOT,
    FLAGSHIP_SHA: FLAGSHIP_SNAPSHOT,
}


def _parts_of(**amounts: int) -> list[dict[str, Any]]:
    return [{"part": name, "limit_usd_micros": value} for name, value in amounts.items()]


def _scope_items(search_micros: int, holdout_micros: int, prefix: str = "a4") -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = [
        {
            "part": "search",
            "stream": stream_seq,
            "group": group,
            "billing_scope": f"{prefix}:{stream_seq}:{group}",
            "limit_usd_micros": search_micros // 9,
        }
        for stream_seq in range(3)
        for group in ("fixed", "evolving", "random")
    ]
    items.extend(
        {
            "part": "holdout_meta",
            "stream": stream_seq,
            "group": None,
            "billing_scope": f"{prefix}:{stream_seq}:meta",
            "limit_usd_micros": holdout_micros // 3,
        }
        for stream_seq in range(3)
    )
    return items


def _meta_registration(
    registration_id: str,
    *,
    search_micros: int = 216_000_000,
    holdout_micros: int = 34_000_000,
    price_snapshot: Mapping[str, int] | None = None,
    prefix: str = "a4",
) -> dict[str, Any]:
    return {
        "schema": "rsia.meta_registration.v1",
        "registration_id": registration_id,
        "price_snapshot": dict(price_snapshot or BALANCED_SNAPSHOT),
        "budget": {
            "budget_line": "B-14",
            "search_micros": search_micros,
            "holdout_meta_micros": holdout_micros,
            "per_group_micros": search_micros // 9,
            "per_stream_meta_micros": holdout_micros // 3,
        },
        "streams": [
            {
                "stream_seq": stream_seq,
                "trial_id": f"{prefix}-trial-{stream_seq}",
                "billing_scopes": {
                    name: f"{prefix}:{stream_seq}:{name}"
                    for name in ("fixed", "evolving", "random", "meta")
                },
            }
            for stream_seq in range(3)
        ],
    }


def _make_doc(line: str, *, tier: str = "balanced", **overrides: Any) -> dict[str, Any]:
    if tier == "balanced":
        prices = BALANCED_PRICES
        price_sha = BALANCED_SHA
    elif tier == "flagship":
        prices = FLAGSHIP_PRICES
        price_sha = FLAGSHIP_SHA
    else:
        raise ValueError(f"unsupported tier: {tier!r}")

    canary = vba.compute_canary_limit_usd_micros(*prices)
    base: dict[str, dict[str, Any]] = {
        "B-01": {
            "registration_id": "g0-20270115-a",
            "attempt": 1,
            "limit_usd_micros": 720_000_000,
            "parts": _parts_of(
                smoke=15_000_000,
                pilot=120_000_000,
                canary=canary,
                main=720_000_000 - 15_000_000 - 120_000_000 - canary,
            ),
            "exec_profile_sha256": DEFAULT_EXEC_PROFILE_SHA256,
            "price_snapshot_sha256": price_sha,
            "billing_scope": None,
            "billing_scopes": None,
        },
        "B-02": {
            "registration_id": None,
            "attempt": None,
            "limit_usd_micros": 150_000_000,
            "parts": _parts_of(a0b=100_000_000, m2=50_000_000),
            "exec_profile_sha256": DEFAULT_EXEC_PROFILE_SHA256,
            "price_snapshot_sha256": price_sha,
            "billing_scope": None,
            "billing_scopes": None,
        },
        "B-03": {
            "registration_id": None,
            "attempt": None,
            "limit_usd_micros": 100_000_000,
            "parts": [],
            "exec_profile_sha256": DEFAULT_EXEC_PROFILE_SHA256,
            "price_snapshot_sha256": price_sha,
            "billing_scope": None,
            "billing_scopes": None,
        },
        "B-04": {
            "registration_id": None,
            "attempt": None,
            "limit_usd_micros": 100_000_000,
            "parts": [],
            "exec_profile_sha256": DEFAULT_EXEC_PROFILE_SHA256,
            "price_snapshot_sha256": price_sha,
            "billing_scope": None,
            "billing_scopes": None,
        },
        "B-05": {
            "registration_id": None,
            "attempt": None,
            "limit_usd_micros": 120_000_000,
            "parts": [],
            "exec_profile_sha256": DEFAULT_EXEC_PROFILE_SHA256,
            "price_snapshot_sha256": price_sha,
            "billing_scope": None,
            "billing_scopes": None,
        },
        "B-06": {
            "registration_id": "a2-l1-20270520-a",
            "attempt": None,
            "limit_usd_micros": 200_000_000,
            "parts": [],
            "exec_profile_sha256": DEFAULT_EXEC_PROFILE_SHA256,
            "price_snapshot_sha256": price_sha,
            "billing_scope": None,
            "billing_scopes": None,
        },
        "B-07": {
            "registration_id": "a2-l2-20270601-a",
            "attempt": None,
            "limit_usd_micros": 1_080_000_000,
            "parts": _parts_of(canary=canary, arms=1_080_000_000 - canary),
            "exec_profile_sha256": DEFAULT_EXEC_PROFILE_SHA256,
            "price_snapshot_sha256": price_sha,
            "billing_scope": None,
            "billing_scopes": None,
        },
        "B-08": {
            "registration_id": "a3-l1-20270701-a",
            "attempt": None,
            "limit_usd_micros": 200_000_000,
            "parts": [],
            "exec_profile_sha256": DEFAULT_EXEC_PROFILE_SHA256,
            "price_snapshot_sha256": price_sha,
            "billing_scope": None,
            "billing_scopes": None,
        },
        "B-09": {
            "registration_id": "a3-l2-20270715-a",
            "attempt": None,
            "limit_usd_micros": 1_080_000_000,
            "parts": _parts_of(canary=canary, arms=1_080_000_000 - canary),
            "exec_profile_sha256": DEFAULT_EXEC_PROFILE_SHA256,
            "price_snapshot_sha256": price_sha,
            "billing_scope": None,
            "billing_scopes": None,
        },
        "B-10": {
            "registration_id": None,
            "attempt": None,
            "limit_usd_micros": 300_000_000,
            "parts": [],
            "exec_profile_sha256": None,
            "price_snapshot_sha256": None,
            "billing_scope": "a3:engine-main_1.0",
            "billing_scopes": None,
        },
        "B-12": {
            "registration_id": "g0-20270201-b",
            "attempt": 2,
            "limit_usd_micros": 720_000_000,
            "parts": _parts_of(
                smoke=15_000_000,
                pilot=120_000_000,
                canary=canary,
                main=720_000_000 - 15_000_000 - 120_000_000 - canary,
            ),
            "exec_profile_sha256": DEFAULT_EXEC_PROFILE_SHA256,
            "price_snapshot_sha256": price_sha,
            "billing_scope": None,
            "billing_scopes": None,
        },
        "B-13": {
            "registration_id": None,
            "attempt": None,
            "limit_usd_micros": 50_000_000,
            "parts": [],
            "exec_profile_sha256": None,
            "price_snapshot_sha256": None,
            "billing_scope": "a3:first-promotion_1.0",
            "billing_scopes": None,
        },
        "B-14": {
            "registration_id": "a4-20270801-a",
            "attempt": None,
            "limit_usd_micros": 250_000_000,
            "parts": _parts_of(search=216_000_000, holdout_meta=34_000_000),
            "exec_profile_sha256": None,
            "price_snapshot_sha256": BALANCED_SHA,
            "billing_scope": None,
            "billing_scopes": _scope_items(216_000_000, 34_000_000),
        },
    }
    doc: dict[str, Any] = {
        "schema": vba.SCHEMA_VERSION,
        "budget_line": line,
        "authorization_seq": 1,
        "supersedes_authorization_sha256": None,
        "prior_settled_usd_micros": 0,
        "prior_open_reserve_usd_micros": 0,
        "authorized_at_utc": DEFAULT_TS,
        "approval_presence": "unenforced",
    }
    doc.update(copy.deepcopy(base[line]))
    doc.update(overrides)
    return doc


def _report_error_codes(report: Mapping[str, Any]) -> set[str]:
    codes: set[str] = {err["code"] for err in report.get("collection_errors", ())}
    for entry in report.get("files", ()):
        codes.update(err["code"] for err in entry.get("errors", ()))
    return codes


class _SyntheticBudgetRepo:
    """Self-contained temporary repository for offline validate_repo calls."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)

    def write_flagship_manifest(self, lines: Sequence[str]) -> Path:
        return _write_json(
            self.root / vba.FLAGSHIP_MANIFEST_PATH,
            {"schema": "plan2.manifest.v1", vba.FLAGSHIP_MANIFEST_KEY: list(lines)},
        )

    def seed_price_source(
        self,
        doc: Mapping[str, Any],
        *,
        max_attempts_m: int = 3,
        registration_extra: Mapping[str, Any] | None = None,
    ) -> None:
        price_sha = doc.get("price_snapshot_sha256")
        if price_sha is None or price_sha not in KNOWN_SNAPSHOTS:
            return
        snapshot = KNOWN_SNAPSHOTS[price_sha]
        line = doc["budget_line"]
        reg_id = doc.get("registration_id")
        if line in ("B-01", "B-12"):
            rel = f"eval/gate0/{reg_id}/registration.json"
            body: dict[str, Any] = {
                "registration_id": reg_id,
                "max_attempts_M": max_attempts_m,
                "cost_metric": {"price_snapshot": snapshot},
            }
            if registration_extra:
                body.update(registration_extra)
            if not (self.root / rel).exists():
                _write_json(self.root / rel, body)
        elif line == "B-14":
            rel = f"eval/registrations/{reg_id}.json"
            body = _meta_registration(str(reg_id), price_snapshot=snapshot)
            if registration_extra:
                body.update(registration_extra)
            if not (self.root / rel).exists():
                _write_json(self.root / rel, body)
        elif reg_id is not None:
            rel = f"eval/registrations/{reg_id}.json"
            body = {
                "registration_id": reg_id,
                "cost_metric": {"price_snapshot": snapshot},
            }
            if registration_extra:
                body.update(registration_extra)
            if not (self.root / rel).exists():
                _write_json(self.root / rel, body)
        else:
            snap_path = self.root / f"eval/price-snapshots/{price_sha}.json"
            snap_path.parent.mkdir(parents=True, exist_ok=True)
            snap_path.write_bytes(_jcs_bytes(snapshot))

    def put_auth(
        self,
        doc: Mapping[str, Any],
        *,
        same_registration_renewal: bool | None = None,
        seed_price: bool = True,
        max_attempts_m: int = 3,
        registration_extra: Mapping[str, Any] | None = None,
        rel_override: str | None = None,
    ) -> Path:
        seq = int(doc["authorization_seq"])
        if rel_override is not None:
            rel = rel_override
        else:
            rel = vba.canonical_relative_path(
                doc["budget_line"],
                doc.get("registration_id"),
                seq,
                same_registration_renewal=seq > 1 if same_registration_renewal is None else same_registration_renewal,
            )
        if seed_price:
            self.seed_price_source(
                doc,
                max_attempts_m=max_attempts_m,
                registration_extra=registration_extra,
            )
        return _write_json(self.root / rel, doc)

    def write_caps(self, registration_id: str, c_cap_usd_micros: int) -> Path:
        return _write_json(
            self.root / f"reports/gate0/{registration_id}/caps.json",
            {
                "schema": vba.CAPS_SCHEMA,
                "registration_id": registration_id,
                "cap_in": 150_000,
                "cap_out": 30_000,
                "c_cap_usd_micros": c_cap_usd_micros,
                "pilot_outcomes_sha256": DEFAULT_PILOT_OUTCOMES_SHA256,
            },
        )

    def write_dispatches(self, rel_dir: str, rows: Sequence[Mapping[str, Any]]) -> Path:
        path = self.root / rel_dir / vba.DISPATCH_FILE_NAME
        path.parent.mkdir(parents=True, exist_ok=True)
        lines: list[str] = []
        seq_by_run: dict[str, int] = {}
        for item in rows:
            rec = dict(item)
            run_id = str(rec.get("arm_run_id", "a" * 32))
            if rec.get("request_seq") is None:
                seq = seq_by_run.get(run_id, 0)
                rec["request_seq"] = seq
                seq_by_run[run_id] = seq + 1
            lines.append(json.dumps(rec, sort_keys=True))
        path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        return path

    def validate(self, **kwargs: Any) -> dict[str, Any]:
        return vba.validate_repo(self.root, **kwargs)


def _dispatch_row(
    authorization_seq: int,
    amount_micros: int,
    *,
    part: str | None,
    settled_by: str = "usage",
    arm_run_id: str = "a" * 32,
) -> dict[str, Any]:
    return {
        "arm_run_id": arm_run_id,
        "attempt_no": 0,
        "request_seq": None,
        "authorization_seq": authorization_seq,
        "part": part,
        "settled_usd_micros": amount_micros,
        "settled_by": settled_by,
        "terminal_reason": "completed" if settled_by == "usage" else "no_response",
    }


def _gate0_formula_parts(limit_usd_micros: int, prices: tuple[int, int]) -> list[dict[str, Any]]:
    canary = vba.compute_canary_limit_usd_micros(*prices)
    return _parts_of(
        smoke=vba.SMOKE_PART_USD_MICROS,
        pilot=vba.PILOT_PART_USD_MICROS,
        canary=canary,
        main=limit_usd_micros - vba.SMOKE_PART_USD_MICROS - vba.PILOT_PART_USD_MICROS - canary,
    )


def verify_thirteen_monetary_lines() -> dict[str, Any]:
    """Verify all 13 monetary budget lines pass and non-parted / B-11 counterexamples fail."""
    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-budget-13-") as tmp:
        repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
        for line in ALL_MONETARY_LINES:
            repo.put_auth(_make_doc(line, tier="balanced"))
        report = repo.validate()
        if not report["valid"]:
            raise AssertionError(f"13 monetary lines unexpectedly rejected: {report}")
        valid_lines = sorted(
            entry["budget_line"] for entry in report["files"] if entry.get("valid")
        )
        if valid_lines != list(ALL_MONETARY_LINES):
            raise AssertionError(f"valid lines mismatch: {valid_lines}")

    non_parted_rejected: list[str] = []
    for line in NON_PARTED_LINES:
        with tempfile.TemporaryDirectory(prefix=f"rsia-lc02b-nonparted-{line}-") as tmp:
            repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
            doc = _make_doc(line, tier="balanced")
            doc["parts"] = _parts_of(main=int(doc["limit_usd_micros"]))
            repo.put_auth(doc)
            report = repo.validate()
            codes = _report_error_codes(report)
            if report["valid"] or "non_parted_line_has_parts" not in codes:
                raise AssertionError(
                    f"non-parted line {line} did not reject non-empty parts: {codes}"
                )
            non_parted_rejected.append(line)

    b11_doc = _make_doc("B-03", tier="balanced", budget_line="B-11")
    b11_errors = vba.validate_authorization_document(
        b11_doc,
        price_snapshots={BALANCED_SHA: BALANCED_PRICES},
    )
    b11_codes = {err["code"] for err in b11_errors}
    if "non_monetary_budget_line" not in b11_codes:
        raise AssertionError(f"B-11 was not refused as non_monetary_budget_line: {b11_codes}")

    return {
        "status": "ok",
        "valid_lines": valid_lines,
        "parted_lines": sorted(vba.PARTED_BUDGET_LINES),
        "non_parted_lines": sorted(NON_PARTED_LINES),
        "non_parted_rejected_lines": sorted(non_parted_rejected),
        "b11_refusal_code": "non_monetary_budget_line",
    }


def verify_d79_item6_seven_counterexamples() -> dict[str, Any]:
    """Verify all 7 D-79 item 6 counterexample classes are refused by the real validator."""
    cases: dict[str, dict[str, Any]] = {}

    def record(name: str, expected_code: str, report: Mapping[str, Any]) -> None:
        codes = _report_error_codes(report)
        if report.get("valid") or expected_code not in codes:
            raise AssertionError(
                f"D-79 item 6 counterexample {name!r} expected {expected_code!r}, got valid={report.get('valid')} codes={sorted(codes)}"
            )
        cases[name] = {"matched_code": expected_code, "all_codes": sorted(codes)}

    # 1. Part does not equal formula value (pilot=$115.56, main=$576.00, sum still $720).
    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-d79-1-") as tmp:
        repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
        doc = _make_doc(
            "B-01",
            tier="flagship",
            parts=_parts_of(
                smoke=15_000_000,
                pilot=115_560_000,
                canary=13_440_000,
                main=576_000_000,
            ),
        )
        repo.put_auth(doc)
        record("part_not_formula", "part_formula_mismatch", repo.validate())

    # 2. Part 1 micro-dollar below formula value.
    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-d79-2-") as tmp:
        repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
        doc = _make_doc(
            "B-01",
            tier="balanced",
            parts=_parts_of(
                smoke=15_000_000,
                pilot=120_000_000,
                canary=6_719_999,
                main=578_280_001,
            ),
        )
        repo.put_auth(doc)
        record("part_below_formula_by_1_micro", "part_formula_mismatch", repo.validate())

    # 3. 480 * C_cap > main (flagship $720 cap: 480 * $1.20 = $576.00 > $571.56).
    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-d79-3-") as tmp:
        repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
        reg_id = "g0-20270115-flag"
        doc = _make_doc("B-01", tier="flagship", registration_id=reg_id)
        repo.put_auth(doc)
        repo.write_caps(reg_id, 1_200_000)
        record("main_below_480_c_cap", "c_cap_exceeds_main", repo.validate(require_caps=(reg_id,)))

    # 4. Cumulative cap exceeded across a series.
    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-d79-4-") as tmp:
        repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
        reg1 = "g0-20270115-a"
        reg2 = "g0-20270201-b"
        first = repo.put_auth(_make_doc("B-01", tier="balanced", registration_id=reg1))
        repo.write_dispatches(
            f"reports/gate0/{reg1}",
            [
                _dispatch_row(1, 15_000_000, part="smoke"),
                _dispatch_row(1, 120_000_000, part="pilot"),
                _dispatch_row(1, 65_000_000, part="main"),
            ],
        )
        limit2 = 520_000_001
        second = _make_doc(
            "B-01",
            tier="balanced",
            registration_id=reg2,
            authorization_seq=2,
            supersedes_authorization_sha256=_sha256_file(first),
            prior_settled_usd_micros=200_000_000,
            prior_open_reserve_usd_micros=0,
            limit_usd_micros=limit2,
            parts=_gate0_formula_parts(limit2, BALANCED_PRICES),
        )
        repo.put_auth(second, same_registration_renewal=False)
        record("cumulative_cap_exceeded", "cumulative_cap", repo.validate())

    # 5. Non-contiguous authorization_seq (seq 1 followed by seq 3).
    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-d79-5-") as tmp:
        repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
        reg1 = "g0-20270115-a"
        reg3 = "g0-20270301-c"
        first = repo.put_auth(_make_doc("B-01", tier="balanced", registration_id=reg1))
        repo.write_dispatches(
            f"reports/gate0/{reg1}",
            [_dispatch_row(1, 15_000_000, part="smoke")],
        )
        limit3 = 500_000_000
        third = _make_doc(
            "B-01",
            tier="balanced",
            registration_id=reg3,
            authorization_seq=3,
            supersedes_authorization_sha256=_sha256_file(first),
            prior_settled_usd_micros=15_000_000,
            prior_open_reserve_usd_micros=0,
            limit_usd_micros=limit3,
            parts=_gate0_formula_parts(limit3, BALANCED_PRICES),
        )
        repo.put_auth(third, same_registration_renewal=False)
        record("non_contiguous_authorization_seq", "seq_contiguous", repo.validate())

    # 6. Two files simultaneously effective at the same authorization_seq in one series.
    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-d79-6-") as tmp:
        repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
        repo.put_auth(_make_doc("B-01", tier="balanced", registration_id="g0-20270115-a"))
        repo.put_auth(_make_doc("B-01", tier="balanced", registration_id="g0-20270116-b"))
        record("concurrent_effective_same_seq", "duplicate_budget_line", repo.validate())

    # 7. Missing price snapshot.
    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-d79-7-") as tmp:
        repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
        doc = _make_doc("B-01", tier="balanced", price_snapshot_sha256="9" * 64)
        repo.put_auth(doc, seed_price=False)
        record("missing_price_snapshot", "price_snapshot_missing", repo.validate())

    return {"status": "ok", "cases": cases}


def evaluate_f2b_assertions(
    *,
    budget_line: str,
    attempt_index: int,
    p_in_micros_per_mtok: int,
    p_out_micros_per_mtok: int,
    c_cap_usd_micros: int,
    limit_usd_micros: int,
    flagship_lines: Sequence[str] = (),
    prior_settled_usd_micros: int = 0,
    prior_open_reserve_usd_micros: int = 0,
) -> dict[str, Any]:
    """Evaluate all four plan2:D-79 / plan2:G0-07 F2(b) assertions for attempt 1 (B-01) or retry (B-12)."""
    if attempt_index == 1 and budget_line != "B-01":
        raise ValueError("attempt_index 1 must use budget_line B-01")
    if attempt_index >= 2 and budget_line != "B-12":
        raise ValueError("attempt_index >= 2 must use budget_line B-12")
    if attempt_index < 1 or attempt_index > vba.MAX_GATE0_ATTEMPTS:
        raise ValueError(f"attempt_index must be in 1..{vba.MAX_GATE0_ATTEMPTS}")

    prices = (p_in_micros_per_mtok, p_out_micros_per_mtok)
    if prices == BALANCED_PRICES:
        tier = "balanced"
    elif prices == FLAGSHIP_PRICES:
        tier = "flagship"
    else:
        raise ValueError(f"unsupported price tier: {prices!r}")

    flagship_set = frozenset(flagship_lines)
    canary = vba.compute_canary_limit_usd_micros(*prices)
    parts = _gate0_formula_parts(limit_usd_micros, prices)
    main_usd_micros = next(item["limit_usd_micros"] for item in parts if item["part"] == "main")

    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-f2b-") as tmp:
        repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
        if flagship_set:
            repo.write_flagship_manifest(sorted(flagship_set))
        if budget_line == "B-12":
            repo.put_auth(_make_doc("B-01", tier="balanced", registration_id="g0-attempt1-base"))
        reg_id = f"g0-f2b-a{attempt_index}"
        doc = _make_doc(
            budget_line,
            tier=tier,
            registration_id=reg_id,
            attempt=attempt_index,
            limit_usd_micros=limit_usd_micros,
            parts=parts,
            prior_settled_usd_micros=prior_settled_usd_micros,
            prior_open_reserve_usd_micros=prior_open_reserve_usd_micros,
        )
        repo.put_auth(doc)
        repo.write_caps(reg_id, c_cap_usd_micros)
        val_report = repo.validate(require_caps=(reg_id,))
        val_codes = _report_error_codes(val_report)

    i_parts_ok = "part_formula_mismatch" not in val_codes and "part_limit_non_positive" not in val_codes
    ii_main_ok = (
        main_usd_micros >= vba.C_CAP_ARM_RUNS * c_cap_usd_micros
        and "c_cap_exceeds_main" not in val_codes
    )
    iii_sum_and_cap_ok = (
        sum(int(item["limit_usd_micros"]) for item in parts) == limit_usd_micros
        and "parts_sum_mismatch" not in val_codes
        and "limit_exceeds_line_cap" not in val_codes
        and "cumulative_cap" not in val_codes
    )

    b07_rule = vba.BUDGET_LINE_RULES["B-07"]
    b09_rule = vba.BUDGET_LINE_RULES["B-09"]
    b07_cap = (
        b07_rule.flagship_cap_usd_micros
        if tier == "flagship" and "B-07" in flagship_set and b07_rule.flagship_cap_usd_micros is not None
        else b07_rule.cap_usd_micros
    )
    b09_cap = (
        b09_rule.flagship_cap_usd_micros
        if tier == "flagship" and "B-09" in flagship_set and b09_rule.flagship_cap_usd_micros is not None
        else b09_rule.cap_usd_micros
    )
    b07_required = vba.L2_ARM_RUNS["B-07"] * c_cap_usd_micros + canary
    b09_required = vba.L2_ARM_RUNS["B-09"] * c_cap_usd_micros + canary
    iv_subsequent_ok = b07_required <= b07_cap and b09_required <= b09_cap

    assertions = {
        "i_parts_match_formula": i_parts_ok,
        "ii_480_c_cap_le_main": ii_main_ok,
        "iii_sum_and_cumulative_cap": iii_sum_and_cap_ok,
        "iv_subsequent_feasible": iv_subsequent_ok,
    }
    return {
        "budget_line": budget_line,
        "attempt_index": attempt_index,
        "tier": tier,
        "all_passed": all(assertions.values()) and bool(val_report["valid"]),
        "assertions": assertions,
        "validator_valid": bool(val_report["valid"]),
        "validator_error_codes": sorted(val_codes),
        "canary_usd_micros": canary,
        "main_usd_micros": main_usd_micros,
        "required_main_usd_micros": vba.C_CAP_ARM_RUNS * c_cap_usd_micros,
        "b07_required_usd_micros": b07_required,
        "b07_cap_usd_micros": b07_cap,
        "b09_required_usd_micros": b09_required,
        "b09_cap_usd_micros": b09_cap,
    }


def verify_f2b_g007_assertions() -> dict[str, Any]:
    """Verify F2(b) / G0-07 balanced, flagship interception, and raised-cap acceptance on B-01 and B-12."""
    attempts: dict[str, dict[str, Any]] = {}
    for key, line, attempt in (("attempt_1_B01", "B-01", 1), ("attempt_2_B12", "B-12", 2)):
        balanced_pass = evaluate_f2b_assertions(
            budget_line=line,
            attempt_index=attempt,
            p_in_micros_per_mtok=BALANCED_PRICES[0],
            p_out_micros_per_mtok=BALANCED_PRICES[1],
            c_cap_usd_micros=600_000,
            limit_usd_micros=720_000_000,
        )
        if not balanced_pass["all_passed"]:
            raise AssertionError(f"{key} balanced F2(b) unexpectedly failed: {balanced_pass}")

        flagship_720 = evaluate_f2b_assertions(
            budget_line=line,
            attempt_index=attempt,
            p_in_micros_per_mtok=FLAGSHIP_PRICES[0],
            p_out_micros_per_mtok=FLAGSHIP_PRICES[1],
            c_cap_usd_micros=1_200_000,
            limit_usd_micros=720_000_000,
        )
        if flagship_720["all_passed"] or flagship_720["assertions"]["ii_480_c_cap_le_main"]:
            raise AssertionError(f"{key} flagship $720 failed to intercept F2(b)(ii): {flagship_720}")

        flagship_724_no_manifest = evaluate_f2b_assertions(
            budget_line=line,
            attempt_index=attempt,
            p_in_micros_per_mtok=FLAGSHIP_PRICES[0],
            p_out_micros_per_mtok=FLAGSHIP_PRICES[1],
            c_cap_usd_micros=1_200_000,
            limit_usd_micros=724_440_000,
            flagship_lines=(),
        )
        if "limit_exceeds_line_cap" not in flagship_724_no_manifest["validator_error_codes"]:
            raise AssertionError(
                f"{key} flagship $724.44 without manifest did not refuse: {flagship_724_no_manifest}"
            )

        flagship_724_subsequent_1080 = evaluate_f2b_assertions(
            budget_line=line,
            attempt_index=attempt,
            p_in_micros_per_mtok=FLAGSHIP_PRICES[0],
            p_out_micros_per_mtok=FLAGSHIP_PRICES[1],
            c_cap_usd_micros=1_200_000,
            limit_usd_micros=724_440_000,
            flagship_lines=(line,),
        )
        if (
            flagship_724_subsequent_1080["all_passed"]
            or not flagship_724_subsequent_1080["assertions"]["ii_480_c_cap_le_main"]
            or flagship_724_subsequent_1080["assertions"]["iv_subsequent_feasible"]
        ):
            raise AssertionError(
                f"{key} flagship $724.44 with $1,080 B-07/B-09 did not intercept (iv): {flagship_724_subsequent_1080}"
            )

        flagship_full_raised = evaluate_f2b_assertions(
            budget_line=line,
            attempt_index=attempt,
            p_in_micros_per_mtok=FLAGSHIP_PRICES[0],
            p_out_micros_per_mtok=FLAGSHIP_PRICES[1],
            c_cap_usd_micros=1_200_000,
            limit_usd_micros=724_440_000,
            flagship_lines=(line, "B-07", "B-09"),
        )
        if not flagship_full_raised["all_passed"]:
            raise AssertionError(f"{key} flagship raised F2(b) failed: {flagship_full_raised}")

        # Also validate actual flagship B-07 ($1,093.44) and B-09 ($1,363.44) files via validator.
        with tempfile.TemporaryDirectory(prefix=f"rsia-lc02b-f2b-l2-{key}-") as tmp:
            repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
            repo.write_flagship_manifest([line, "B-07", "B-09"])
            if line == "B-12":
                repo.put_auth(_make_doc("B-01", tier="balanced", registration_id="g0-attempt1-base"))
            canary_flag = vba.compute_canary_limit_usd_micros(*FLAGSHIP_PRICES)
            repo.put_auth(
                _make_doc(
                    line,
                    tier="flagship",
                    registration_id=f"g0-raised-a{attempt}",
                    attempt=attempt,
                    limit_usd_micros=724_440_000,
                    parts=_gate0_formula_parts(724_440_000, FLAGSHIP_PRICES),
                )
            )
            repo.put_auth(
                _make_doc(
                    "B-07",
                    tier="flagship",
                    limit_usd_micros=1_093_440_000,
                    parts=_parts_of(canary=canary_flag, arms=1_093_440_000 - canary_flag),
                )
            )
            repo.put_auth(
                _make_doc(
                    "B-09",
                    tier="flagship",
                    limit_usd_micros=1_363_440_000,
                    parts=_parts_of(canary=canary_flag, arms=1_363_440_000 - canary_flag),
                )
            )
            repo.write_caps(f"g0-raised-a{attempt}", 1_200_000)
            l2_report = repo.validate(require_caps=(f"g0-raised-a{attempt}",))
            if not l2_report["valid"]:
                raise AssertionError(f"{key} flagship B-07/B-09 repo rejected: {l2_report}")

        attempts[key] = {
            "balanced_pass": balanced_pass,
            "flagship_720_intercept": flagship_720,
            "flagship_724_without_manifest_code": "limit_exceeds_line_cap",
            "flagship_724_subsequent_1080_intercept": flagship_724_subsequent_1080,
            "flagship_full_raised_pass": flagship_full_raised,
        }

    return {"status": "ok", "attempts": attempts}


def verify_reauthorization_and_remaining_values() -> dict[str, Any]:
    """Verify post-pilot re-registration, same-registration renewals, B-02, and B-07 cumulative arms."""
    post_pilot: dict[str, dict[str, Any]] = {}
    for key, line, attempt in (("attempt_1_B01", "B-01", 1), ("attempt_2_B12", "B-12", 2)):
        # Balanced post-pilot-failure re-registration: $138.36 spent -> $581.64 limit, main=$439.92 >= $288.
        with tempfile.TemporaryDirectory(prefix=f"rsia-lc02b-reauth-bal-{key}-") as tmp:
            repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
            if line == "B-12":
                repo.put_auth(_make_doc("B-01", tier="balanced", registration_id="g0-attempt1-base"))
            reg1 = f"g0-pilot-fail-a{attempt}-1"
            reg2 = f"g0-pilot-fail-a{attempt}-2"
            first = repo.put_auth(_make_doc(line, tier="balanced", registration_id=reg1, attempt=attempt))
            repo.write_dispatches(
                f"reports/gate0/{reg1}",
                [
                    _dispatch_row(1, 15_000_000, part="smoke"),
                    _dispatch_row(1, 120_000_000, part="pilot"),
                    _dispatch_row(1, 3_360_000, part="canary"),
                ],
            )
            limit2 = 581_640_000
            parts2 = _gate0_formula_parts(limit2, BALANCED_PRICES)
            main2 = next(item["limit_usd_micros"] for item in parts2 if item["part"] == "main")
            second = _make_doc(
                line,
                tier="balanced",
                registration_id=reg2,
                attempt=attempt,
                authorization_seq=2,
                supersedes_authorization_sha256=_sha256_file(first),
                prior_settled_usd_micros=138_360_000,
                prior_open_reserve_usd_micros=0,
                limit_usd_micros=limit2,
                parts=parts2,
            )
            repo.put_auth(second, same_registration_renewal=False)
            repo.write_caps(reg2, 600_000)
            rep = repo.validate(require_caps=(reg2,))
            if not rep["valid"]:
                raise AssertionError(f"{key} balanced post-pilot re-registration rejected: {rep}")

        # Counterexample: using remaining values (smoke=0, pilot=0) on a NEW registration_id.
        with tempfile.TemporaryDirectory(prefix=f"rsia-lc02b-reauth-badrem-{key}-") as tmp:
            repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
            if line == "B-12":
                repo.put_auth(_make_doc("B-01", tier="balanced", registration_id="g0-attempt1-base"))
            reg1 = f"g0-pilot-fail-a{attempt}-1"
            reg2 = f"g0-pilot-fail-a{attempt}-2"
            first = repo.put_auth(_make_doc(line, tier="balanced", registration_id=reg1, attempt=attempt))
            repo.write_dispatches(
                f"reports/gate0/{reg1}",
                [
                    _dispatch_row(1, 15_000_000, part="smoke"),
                    _dispatch_row(1, 120_000_000, part="pilot"),
                    _dispatch_row(1, 3_360_000, part="canary"),
                ],
            )
            bad_second = _make_doc(
                line,
                tier="balanced",
                registration_id=reg2,
                attempt=attempt,
                authorization_seq=2,
                supersedes_authorization_sha256=_sha256_file(first),
                prior_settled_usd_micros=138_360_000,
                prior_open_reserve_usd_micros=0,
                limit_usd_micros=581_640_000,
                parts=_parts_of(smoke=0, pilot=0, canary=3_360_000, main=578_280_000),
            )
            repo.put_auth(bad_second, same_registration_renewal=False)
            bad_rep = repo.validate()
            bad_rem_codes = sorted(_report_error_codes(bad_rep))
            if bad_rep["valid"] or "part_limit_non_positive" not in bad_rem_codes:
                raise AssertionError(
                    f"{key} remaining values on new registration were not refused: {bad_rem_codes}"
                )

        # Flagship post-pilot-failure re-registration within $724.44: main=$434.28 < $576 -> intercepted.
        with tempfile.TemporaryDirectory(prefix=f"rsia-lc02b-reauth-flag-{key}-") as tmp:
            repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
            repo.write_flagship_manifest([line])
            if line == "B-12":
                repo.put_auth(_make_doc("B-01", tier="balanced", registration_id="g0-attempt1-base"))
            reg1 = f"g0-pilot-flag-a{attempt}-1"
            reg2 = f"g0-pilot-flag-a{attempt}-2"
            first = repo.put_auth(
                _make_doc(
                    line,
                    tier="flagship",
                    registration_id=reg1,
                    attempt=attempt,
                    limit_usd_micros=724_440_000,
                    parts=_gate0_formula_parts(724_440_000, FLAGSHIP_PRICES),
                )
            )
            repo.write_dispatches(
                f"reports/gate0/{reg1}",
                [
                    _dispatch_row(1, 15_000_000, part="smoke"),
                    _dispatch_row(1, 120_000_000, part="pilot"),
                    _dispatch_row(1, 6_720_000, part="canary"),
                ],
            )
            limit2_flag = 582_720_000
            second_flag = _make_doc(
                line,
                tier="flagship",
                registration_id=reg2,
                attempt=attempt,
                authorization_seq=2,
                supersedes_authorization_sha256=_sha256_file(first),
                prior_settled_usd_micros=141_720_000,
                prior_open_reserve_usd_micros=0,
                limit_usd_micros=limit2_flag,
                parts=_gate0_formula_parts(limit2_flag, FLAGSHIP_PRICES),
            )
            repo.put_auth(second_flag, same_registration_renewal=False)
            repo.write_caps(reg2, 1_200_000)
            flag_rep = repo.validate(require_caps=(reg2,))
            flag_codes = _report_error_codes(flag_rep)
            if flag_rep["valid"] or "c_cap_exceeds_main" not in flag_codes:
                raise AssertionError(
                    f"{key} flagship post-pilot re-registration was not intercepted: {flag_codes}"
                )

        post_pilot[key] = {
            "balanced_accepted": True,
            "balanced_main_usd_micros": main2,
            "remaining_on_new_reg_codes": bad_rem_codes,
            "flagship_intercept_code": "c_cap_exceeds_main",
        }

    # Same-registration B-01 renewal (plan2:D-121 item 41).
    def build_b01_renewal(
        tmp_dir: Path,
        *,
        parts: dict[str, int] | None = None,
        rows: Sequence[dict[str, Any]] | None = None,
        limit: int = 581_640_000,
        prior_settled: int = 138_360_000,
        prior_reserve: int = 0,
        write_records: bool = True,
    ) -> _SyntheticBudgetRepo:
        repo = _SyntheticBudgetRepo(tmp_dir / "repo")
        reg_id = "g0-20270115-a"
        first = repo.put_auth(_make_doc("B-01", tier="balanced", registration_id=reg_id))
        part_map = {"smoke": 0, "pilot": 0, "canary": 3_360_000, "main": 578_280_000}
        if parts is not None:
            part_map.update(parts)
        second = _make_doc(
            "B-01",
            tier="balanced",
            registration_id=reg_id,
            authorization_seq=2,
            supersedes_authorization_sha256=_sha256_file(first),
            prior_settled_usd_micros=prior_settled,
            prior_open_reserve_usd_micros=prior_reserve,
            limit_usd_micros=limit,
            parts=_parts_of(**part_map),
        )
        repo.put_auth(second, same_registration_renewal=True)
        if write_records:
            use_rows = list(rows) if rows is not None else [
                _dispatch_row(1, 15_000_000, part="smoke"),
                _dispatch_row(1, 120_000_000, part="pilot"),
                _dispatch_row(1, 3_360_000, part="canary"),
            ]
            repo.write_dispatches(f"reports/gate0/{reg_id}", use_rows)
        return repo

    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-b01-rem-ok-") as tmp:
        rep = build_b01_renewal(Path(tmp)).validate()
        if not rep["valid"]:
            raise AssertionError(f"B-01 same-registration renewal rejected: {rep}")

    delta_codes: list[str] = []
    for delta in (1, -1):
        with tempfile.TemporaryDirectory(prefix=f"rsia-lc02b-b01-delta-{delta}-") as tmp:
            rep = build_b01_renewal(
                Path(tmp),
                parts={"canary": 3_360_000 + delta, "main": 578_280_000 - delta},
            ).validate()
            codes = _report_error_codes(rep)
            if rep["valid"] or "part_formula_mismatch" not in codes:
                raise AssertionError(f"B-01 renewal fixed-part delta={delta} not refused: {codes}")
            delta_codes.append("part_formula_mismatch")

    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-b01-resv-") as tmp:
        reserve_rows = [
            _dispatch_row(1, 15_000_000, part="smoke"),
            _dispatch_row(1, 120_000_000, part="pilot"),
            _dispatch_row(1, 3_360_000, part="canary", settled_by="reserve"),
        ]
        # Omitting reserve from used canary leaves canary=$6.72 instead of $3.36 -> refused.
        rep = build_b01_renewal(
            Path(tmp),
            parts={"smoke": 0, "pilot": 0, "canary": 6_720_000, "main": 574_920_000},
            rows=reserve_rows,
            prior_settled=135_000_000,
            prior_reserve=3_360_000,
        ).validate()
        missing_reserve_codes = sorted(_report_error_codes(rep))
        if rep["valid"] or "part_formula_mismatch" not in missing_reserve_codes:
            raise AssertionError(f"omitted reserve row was not refused: {missing_reserve_codes}")

    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-b01-norec-") as tmp:
        rep = build_b01_renewal(
            Path(tmp),
            parts={"smoke": 15_000_000, "pilot": 120_000_000, "canary": 6_720_000, "main": 439_920_000},
            write_records=False,
        ).validate()
        missing_records_codes = sorted(_report_error_codes(rep))
        if rep["valid"] or "renewal_used_amounts_unavailable" not in missing_records_codes:
            raise AssertionError(f"missing dispatch records were not refused: {missing_records_codes}")

    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-b01-negrem-") as tmp:
        rep = build_b01_renewal(
            Path(tmp),
            parts={"smoke": 0, "pilot": 0, "canary": 3_360_000, "main": 0},
            rows=[],
            prior_settled=0,
            limit=3_360_000,
        ).validate()
        negative_remainder_codes = sorted(_report_error_codes(rep))
        if rep["valid"] or "renewal_remainder_negative" not in negative_remainder_codes:
            raise AssertionError(f"negative renewal remainder was not refused: {negative_remainder_codes}")

    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-b01-started-") as tmp:
        started_rows = [
            _dispatch_row(1, 15_000_000, part="smoke"),
            _dispatch_row(1, 120_000_000, part="pilot"),
            _dispatch_row(1, 3_360_000, part="canary"),
            _dispatch_row(1, 400_000_000, part="main"),
        ]
        repo = build_b01_renewal(
            Path(tmp),
            parts={"smoke": 0, "pilot": 0, "canary": 3_360_000, "main": 100_000_000},
            rows=started_rows,
            limit=103_360_000,
            prior_settled=538_360_000,
        )
        repo.write_caps("g0-20270115-a", 600_000)
        rep = repo.validate(require_caps=("g0-20270115-a",))
        if not rep["valid"]:
            raise AssertionError(f"post-main-start renewal unexpectedly rejected: {rep}")
        s2_entry = next(
            entry for entry in rep["files"] if entry["path"].endswith("-s2.json")
        )
        main_started_status = s2_entry.get("c_cap_check")
        if main_started_status != "not_checked_main_started":
            raise AssertionError(f"expected not_checked_main_started, got {main_started_status!r}")

    # First authorization carrying a zero part MUST be refused (plan2:D-121 item 41).
    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-b02-first-zero-") as tmp:
        repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
        repo.put_auth(_make_doc("B-02", tier="balanced", parts=_parts_of(a0b=150_000_000, m2=0)))
        first_zero_rep = repo.validate()
        first_zero_codes = sorted(_report_error_codes(first_zero_rep))
        if first_zero_rep["valid"] or "part_limit_non_positive" not in first_zero_codes:
            raise AssertionError(f"first authorization with zero part not refused: {first_zero_codes}")

    # B-02 seq 2 remaining values & counterexamples.
    def run_b02_case(
        spent: Mapping[str, int],
        *,
        a0b: int,
        m2: int,
        limit: int | None = None,
    ) -> dict[str, Any]:
        with tempfile.TemporaryDirectory(prefix="rsia-lc02b-b02-") as tmp:
            repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
            first = repo.put_auth(_make_doc("B-02", tier="balanced"))
            total_spent = sum(spent.values())
            second = _make_doc(
                "B-02",
                tier="balanced",
                authorization_seq=2,
                supersedes_authorization_sha256=_sha256_file(first),
                prior_settled_usd_micros=total_spent,
                prior_open_reserve_usd_micros=0,
                limit_usd_micros=(a0b + m2) if limit is None else limit,
                parts=_parts_of(a0b=a0b, m2=m2),
            )
            repo.put_auth(second, same_registration_renewal=True)
            repo.write_dispatches(
                "reports/budget/B-02",
                [_dispatch_row(1, amount, part=part) for part, amount in spent.items()],
            )
            return repo.validate()

    b02_ok = run_b02_case({"a0b": 30_000_000}, a0b=70_000_000, m2=50_000_000)
    if not b02_ok["valid"]:
        raise AssertionError(f"B-02 ($70/$50/$120) unexpectedly rejected: {b02_ok}")
    b02_stale = run_b02_case({"a0b": 30_000_000}, a0b=100_000_000, m2=50_000_000)
    b02_stale_codes = sorted(_report_error_codes(b02_stale))
    if b02_stale["valid"] or "cumulative_cap" not in b02_stale_codes:
        raise AssertionError(f"B-02 stale $100/$50 not refused: {b02_stale_codes}")
    b02_delta = run_b02_case({"a0b": 30_000_000}, a0b=70_000_001, m2=50_000_000)
    b02_delta_codes = sorted(_report_error_codes(b02_delta))
    if b02_delta["valid"] or "part_formula_mismatch" not in b02_delta_codes:
        raise AssertionError(f"B-02 +1 micro not refused: {b02_delta_codes}")
    b02_over_ok = run_b02_case({"a0b": 120_000_000}, a0b=0, m2=30_000_000)
    if not b02_over_ok["valid"]:
        raise AssertionError(f"B-02 overspent bounded by R=$30 rejected: {b02_over_ok}")
    b02_over_bad = run_b02_case({"a0b": 120_000_000}, a0b=0, m2=50_000_000)
    b02_over_bad_codes = sorted(_report_error_codes(b02_over_bad))
    if b02_over_bad["valid"] or "part_formula_mismatch" not in b02_over_bad_codes:
        raise AssertionError(f"B-02 ignoring R=$30 not refused: {b02_over_bad_codes}")
    b02_exhausted = run_b02_case({"a0b": 100_000_000, "m2": 50_000_000}, a0b=0, m2=1)
    b02_exhausted_codes = sorted(_report_error_codes(b02_exhausted))
    if b02_exhausted["valid"] or "renewal_no_room" not in b02_exhausted_codes:
        raise AssertionError(f"B-02 R<=0 not refused: {b02_exhausted_codes}")

    # B-07 cumulative arms check (plan2:D-121 item 43(b)).
    def run_b07_renewal(arms_micros: int, *, used_arms: int = 500_000_000) -> dict[str, Any]:
        with tempfile.TemporaryDirectory(prefix="rsia-lc02b-b07-") as tmp:
            repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
            reg_id = "a2-l2-20270601-a"
            l2_reg = {
                "registration_id": reg_id,
                "cost_metric": {"price_snapshot": BALANCED_SNAPSHOT},
                "arms": [{}] * 4,
                "clusters": ["c"] * 75,
                "n": 75,
                "k": 3,
                "caps": {"c_cap_usd_micros": 600_000},
            }
            _write_json(repo.root / f"eval/registrations/{reg_id}.json", l2_reg)
            first = repo.put_auth(_make_doc("B-07", tier="balanced", registration_id=reg_id), seed_price=False)
            second = _make_doc(
                "B-07",
                tier="balanced",
                registration_id=reg_id,
                authorization_seq=2,
                supersedes_authorization_sha256=_sha256_file(first),
                prior_settled_usd_micros=used_arms + 3_360_000,
                prior_open_reserve_usd_micros=0,
                limit_usd_micros=3_360_000 + arms_micros,
                parts=_parts_of(canary=3_360_000, arms=arms_micros),
            )
            repo.put_auth(second, same_registration_renewal=True, seed_price=False)
            repo.write_dispatches(
                f"reports/experiments/{reg_id}",
                [
                    _dispatch_row(1, 3_360_000, part="canary"),
                    _dispatch_row(1, used_arms, part="arms"),
                ],
            )
            return repo.validate()

    b07_full = run_b07_renewal(573_280_000)
    if not b07_full["valid"]:
        raise AssertionError(f"B-07 renewal $573.28 rejected: {b07_full}")
    b07_partial = run_b07_renewal(100_000_000)
    if not b07_partial["valid"]:
        raise AssertionError(f"B-07 renewal $100 (cumulative $600 >= $540) rejected: {b07_partial}")
    b07_short = run_b07_renewal(39_999_999)
    b07_short_codes = sorted(_report_error_codes(b07_short))
    if b07_short["valid"] or "renewal_arms_capacity" not in b07_short_codes:
        raise AssertionError(f"B-07 renewal $39.999999 not refused: {b07_short_codes}")

    return {
        "status": "ok",
        "post_pilot_reregistration": post_pilot,
        "same_registration_renewal": {
            "b01_remaining_accepted": True,
            "b01_fixed_part_delta_codes": delta_codes,
            "b01_missing_reserve_codes": missing_reserve_codes,
            "b01_missing_records_codes": missing_records_codes,
            "b01_negative_remainder_codes": negative_remainder_codes,
            "b01_main_started_accepted": True,
            "b01_main_started_c_cap_status": main_started_status,
        },
        "b02_renewal": {
            "first_auth_zero_part_codes": first_zero_codes,
            "remaining_70_50_accepted": True,
            "stale_100_50_codes": b02_stale_codes,
            "delta_1_micro_codes": b02_delta_codes,
            "overspent_bounded_by_room_accepted": True,
            "overspent_ignoring_room_codes": b02_over_bad_codes,
            "exhausted_no_room_codes": b02_exhausted_codes,
        },
        "b07_cumulative_arms": {
            "full_remainder_573_28_accepted": True,
            "partial_100_cumulative_600_accepted": True,
            "shortfall_39_999999_codes": b07_short_codes,
        },
    }


def verify_bc4_series_scoped_cumulative_cap() -> dict[str, Any]:
    """Verify cumulative cap is scoped per (budget_line, attempt) series (plan2:D-79, plan2:LC-02b)."""
    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-bc4-ok-") as tmp:
        repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
        # Series 1: (B-01, 1) uses full $720 across seq 1 + seq 2.
        reg1a = "g0-20270115-a1"
        reg1b = "g0-20270120-a1b"
        b01_s1 = repo.put_auth(_make_doc("B-01", tier="balanced", registration_id=reg1a, attempt=1))
        repo.write_dispatches(
            f"reports/gate0/{reg1a}",
            [
                _dispatch_row(1, 15_000_000, part="smoke"),
                _dispatch_row(1, 120_000_000, part="pilot"),
                _dispatch_row(1, 3_360_000, part="canary"),
            ],
        )
        b01_s2 = _make_doc(
            "B-01",
            tier="balanced",
            registration_id=reg1b,
            attempt=1,
            authorization_seq=2,
            supersedes_authorization_sha256=_sha256_file(b01_s1),
            prior_settled_usd_micros=138_360_000,
            prior_open_reserve_usd_micros=0,
            limit_usd_micros=581_640_000,
            parts=_gate0_formula_parts(581_640_000, BALANCED_PRICES),
        )
        repo.put_auth(b01_s2, same_registration_renewal=False)
        # Series 2: (B-12, 2) gets its own full $720 cap.
        repo.put_auth(_make_doc("B-12", tier="balanced", registration_id="g0-20270201-a2", attempt=2))
        # Series 3: (B-12, 3) gets its own full $720 cap, independent of attempt 2.
        repo.put_auth(_make_doc("B-12", tier="balanced", registration_id="g0-20270301-a3", attempt=3))
        ok_rep = repo.validate()
        if not ok_rep["valid"]:
            raise AssertionError(f"independent (B-01,1), (B-12,2), (B-12,3) series rejected: {ok_rep}")
        observed_series = sorted(
            {(entry["budget_line"], entry["attempt"]) for entry in ok_rep["files"]}
        )

    # Counterexample: over-cap inside (B-12, 2) is rejected even though (B-12, 3) has $0 spent.
    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-bc4-over-") as tmp:
        repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
        repo.put_auth(_make_doc("B-01", tier="balanced", registration_id="g0-20270115-a1", attempt=1))
        reg2a = "g0-20270201-a2"
        reg2b = "g0-20270210-a2b"
        b12_s1 = repo.put_auth(_make_doc("B-12", tier="balanced", registration_id=reg2a, attempt=2))
        repo.write_dispatches(
            f"reports/gate0/{reg2a}",
            [
                _dispatch_row(1, 15_000_000, part="smoke"),
                _dispatch_row(1, 120_000_000, part="pilot"),
                _dispatch_row(1, 65_000_000, part="main"),
            ],
        )
        limit_over = 520_000_001
        b12_s2 = _make_doc(
            "B-12",
            tier="balanced",
            registration_id=reg2b,
            attempt=2,
            authorization_seq=2,
            supersedes_authorization_sha256=_sha256_file(b12_s1),
            prior_settled_usd_micros=200_000_000,
            prior_open_reserve_usd_micros=0,
            limit_usd_micros=limit_over,
            parts=_gate0_formula_parts(limit_over, BALANCED_PRICES),
        )
        repo.put_auth(b12_s2, same_registration_renewal=False)
        repo.put_auth(_make_doc("B-12", tier="balanced", registration_id="g0-20270301-a3", attempt=3))
        over_rep = repo.validate()
        over_codes = sorted(_report_error_codes(over_rep))
        if over_rep["valid"] or "cumulative_cap" not in over_codes:
            raise AssertionError(f"(B-12, 2) over-cap was not refused: {over_codes}")

    return {
        "status": "ok",
        "three_series_independent_accepted": True,
        "series_count": len(observed_series),
        "observed_series": [list(item) for item in observed_series],
        "within_attempt2_over_cap_codes": over_codes,
    }


def verify_exact_budget_boundaries() -> dict[str, Any]:
    """Verify exact 1-micro-USD line cap, canary ceiling rounding, and 480*C_cap == main boundaries."""
    # 1) Line cap exact vs +1 micro-USD (parted B-01 and non-parted B-03).
    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-cap-b01-ok-") as tmp:
        repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
        repo.put_auth(_make_doc("B-01", tier="balanced", limit_usd_micros=720_000_000))
        b01_ok = repo.validate()
        if not b01_ok["valid"]:
            raise AssertionError(f"B-01 exact line cap rejected: {b01_ok}")

    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-cap-b01-plus1-") as tmp:
        repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
        over_limit = 720_000_001
        repo.put_auth(
            _make_doc(
                "B-01",
                tier="balanced",
                limit_usd_micros=over_limit,
                parts=_gate0_formula_parts(over_limit, BALANCED_PRICES),
            )
        )
        b01_plus1 = repo.validate()
        b01_plus1_codes = sorted(_report_error_codes(b01_plus1))
        if b01_plus1["valid"] or "limit_exceeds_line_cap" not in b01_plus1_codes:
            raise AssertionError(f"B-01 +1 micro over line cap not refused: {b01_plus1_codes}")

    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-cap-b03-ok-") as tmp:
        repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
        repo.put_auth(_make_doc("B-03", tier="balanced", limit_usd_micros=100_000_000))
        b03_ok = repo.validate()
        if not b03_ok["valid"]:
            raise AssertionError(f"B-03 exact line cap rejected: {b03_ok}")

    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-cap-b03-plus1-") as tmp:
        repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
        repo.put_auth(_make_doc("B-03", tier="balanced", limit_usd_micros=100_000_001))
        b03_plus1 = repo.validate()
        b03_plus1_codes = sorted(_report_error_codes(b03_plus1))
        if b03_plus1["valid"] or "limit_exceeds_line_cap" not in b03_plus1_codes:
            raise AssertionError(f"B-03 +1 micro over line cap not refused: {b03_plus1_codes}")

    # 2) Canary ceiling rounding (non-divisible < .5 strictly rounds UP; exact divisibility stays exact).
    ceil_1_1 = vba.compute_canary_limit_usd_micros(1, 1)
    exact_125_250 = vba.compute_canary_limit_usd_micros(125, 250)
    ceil_2m_10m_plus1 = vba.compute_canary_limit_usd_micros(2_000_000, 10_000_001)
    if ceil_1_1 != 2 or exact_125_250 != 240 or ceil_2m_10m_plus1 != 6_720_001:
        raise AssertionError(
            f"unexpected canary ceiling outputs: {(ceil_1_1, exact_125_250, ceil_2m_10m_plus1)!r}"
        )

    custom_prices = (2_000_000, 10_000_001)
    custom_snap = _price_snapshot_obj(*custom_prices)
    custom_sha = _sha256_jcs(custom_snap)
    doc_ceil = _make_doc(
        "B-01",
        tier="balanced",
        price_snapshot_sha256=custom_sha,
        parts=_parts_of(
            smoke=15_000_000,
            pilot=120_000_000,
            canary=ceil_2m_10m_plus1,
            main=720_000_000 - 135_000_000 - ceil_2m_10m_plus1,
        ),
    )
    doc_ceil_codes = {
        err["code"]
        for err in vba.validate_authorization_document(
            doc_ceil, price_snapshots={custom_sha: custom_prices}
        )
    }
    if "canary_part_mismatch" in doc_ceil_codes or "part_formula_mismatch" in doc_ceil_codes:
        raise AssertionError(f"canary ceiling value unexpectedly triggered canary fault: {sorted(doc_ceil_codes)}")

    doc_floor = _make_doc(
        "B-01",
        tier="balanced",
        price_snapshot_sha256=custom_sha,
        parts=_parts_of(
            smoke=15_000_000,
            pilot=120_000_000,
            canary=ceil_2m_10m_plus1 - 1,
            main=720_000_000 - 135_000_000 - (ceil_2m_10m_plus1 - 1),
        ),
    )
    doc_floor_codes = sorted(
        {
            err["code"]
            for err in vba.validate_authorization_document(
                doc_floor, price_snapshots={custom_sha: custom_prices}
            )
        }
    )
    if "canary_part_mismatch" not in doc_floor_codes or "part_formula_mismatch" not in doc_floor_codes:
        raise AssertionError(f"canary floor value was not refused: {doc_floor_codes}")

    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-canary-exp-ok-") as tmp:
        repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
        repo.put_auth(_make_doc("B-01", tier="balanced"))
        exp_ok = repo.validate(expected_canary_micros=6_720_000)
        if not exp_ok["valid"]:
            raise AssertionError(f"exact expected_canary_micros rejected: {exp_ok}")

    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-canary-exp-plus1-") as tmp:
        repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
        repo.put_auth(_make_doc("B-01", tier="balanced"))
        exp_bad = repo.validate(expected_canary_micros=6_720_001)
        exp_bad_codes = sorted(_report_error_codes(exp_bad))
        if exp_bad["valid"] or "canary_part_mismatch" not in exp_bad_codes:
            raise AssertionError(f"expected_canary_micros +1 not refused: {exp_bad_codes}")

    # 3) 480 * C_cap == main (exact accepted) vs 480 * C_cap == main + 1 (rejected by 1 micro-USD).
    c_cap_exact = 1_200_000
    main_exact = 480 * c_cap_exact  # 576_000_000
    limit_exact = vba.SMOKE_PART_USD_MICROS + vba.PILOT_PART_USD_MICROS + 6_720_000 + main_exact  # 717_720_000
    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-main-eq-") as tmp:
        repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
        reg_id = "g0-20270115-eq"
        repo.put_auth(
            _make_doc(
                "B-01",
                tier="balanced",
                registration_id=reg_id,
                limit_usd_micros=limit_exact,
                parts=_gate0_formula_parts(limit_exact, BALANCED_PRICES),
            )
        )
        repo.write_caps(reg_id, c_cap_exact)
        main_eq_rep = repo.validate(require_caps=(reg_id,))
        if not main_eq_rep["valid"]:
            raise AssertionError(f"480*C_cap == main unexpectedly rejected: {main_eq_rep}")

    with tempfile.TemporaryDirectory(prefix="rsia-lc02b-main-short1-") as tmp:
        repo = _SyntheticBudgetRepo(Path(tmp) / "repo")
        reg_id = "g0-20270115-short1"
        short_limit = limit_exact - 1  # 717_719_999 -> main == 575_999_999 == 480*C_cap - 1
        repo.put_auth(
            _make_doc(
                "B-01",
                tier="balanced",
                registration_id=reg_id,
                limit_usd_micros=short_limit,
                parts=_gate0_formula_parts(short_limit, BALANCED_PRICES),
            )
        )
        repo.write_caps(reg_id, c_cap_exact)
        main_short_rep = repo.validate(require_caps=(reg_id,))
        main_short_codes = sorted(_report_error_codes(main_short_rep))
        if main_short_rep["valid"] or "c_cap_exceeds_main" not in main_short_codes:
            raise AssertionError(f"480*C_cap == main + 1 not refused: {main_short_codes}")

    return {
        "status": "ok",
        "line_cap": {
            "b01_exact_accepted": True,
            "b01_plus1_codes": b01_plus1_codes,
            "b03_exact_accepted": True,
            "b03_plus1_codes": b03_plus1_codes,
        },
        "canary_ceiling": {
            "ceil_1_1": ceil_1_1,
            "exact_125_250": exact_125_250,
            "ceil_2m_10m_plus1": ceil_2m_10m_plus1,
            "doc_ceil_no_canary_fault": True,
            "doc_floor_codes": doc_floor_codes,
            "expected_canary_exact_accepted": True,
            "expected_canary_plus1_codes": exp_bad_codes,
        },
        "main_vs_480_c_cap": {
            "c_cap_usd_micros": c_cap_exact,
            "main_exact_usd_micros": main_exact,
            "exact_equal_accepted": True,
            "short_by_1_micro_codes": main_short_codes,
        },
    }


def run_all_budget_checks() -> dict[str, Any]:
    """Run the full offline synthetic budget verification suite (plan2:LC-02b)."""
    return {
        "status": "ok",
        "checks": {
            "thirteen_monetary_lines": verify_thirteen_monetary_lines(),
            "d79_item6_seven_counterexamples": verify_d79_item6_seven_counterexamples(),
            "f2b_g007_assertions": verify_f2b_g007_assertions(),
            "reauthorization_and_remaining_values": verify_reauthorization_and_remaining_values(),
            "bc4_series_scoped_cumulative_cap": verify_bc4_series_scoped_cumulative_cap(),
            "exact_budget_boundaries": verify_exact_budget_boundaries(),
        },
    }
