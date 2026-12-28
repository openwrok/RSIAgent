#!/usr/bin/env python3
"""Strict validator for rsia.budget_authorization.v1 files and collections.

Validates single budget authorization documents, reauthorization series
(plan2:D-79, plan2:RV-95), part formulas against the cited price snapshot, the
prior totals recomputed from dispatch records (plan2:D-121), canonical repository
paths, and optional Git commit, timestamp and owner-approval bindings using only
the Python standard library.

With --repo-root the repository is the source of the series, the price
snapshots, the Gate 0 attempt bound and caps.json. Every result lists what was
not checked.

A later file of a series under the same registration (every later B-02 file)
carries remaining values, recomputed from the dispatch records (plan2:D-121).
Engine-plane lines (B-10, B-13, B-14) keep their spend in the root budget ledger;
their earlier totals are recomputed from one rsia.budget_ledger_readout.v1 file
per earlier authorization. A B-14 authorization may be followed at once by a
correction of itself, or by the authorization of a supplementary (rerun)
registration.

The effective file of a series is the one with the highest authorization_seq; an
earlier one releases nothing. Only a run with --verify-git-commit also reads the
owner approval, so only such a run may release money, and a run without it reports
effective as null, never true.
A newer file on main also stops the one before it while it awaits its own
approval (successor_on_main), so a deleted comment brings no earlier file back.
A statement about an authorization path that main lacks refuses that budget line
in a verifying run (owner_statement_path_not_on_main), and reports no file of it
as effective.
effective is true only when the file is the newest of its series at the head of
main, it is valid, and no collection error reaches its budget line (one that
names no line reaches every line). A superseded file is false; all else is null.
A verifying run also reads the head of main from GitHub and refuses when the
reference standing for main is another commit (main_ref_stale) or the head cannot
be read (main_head_unavailable): a checkout that was not fetched releases nothing.

A revoked file that a later, faultless file supersedes releases nothing: its own
faults of amount and order are listed (superseded_faults) instead of failing the
run; a wrong price only if the file has no dispatch row and its reading totals
are 0, and a low engine-plane limit only if its reading counted every root from
the ledger with no limit amendment. Its identity, scopes,
parts, records and readings are checked like any other file's.

An authorization file that reached main is written once. Along the first-parent
chain of the checked commit it may only appear; any other change refuses the
budget line it belongs to (B-01 and B-12 together; every line where the path does
not name one). Git verification also asks for the commit to be on the first-parent
chain of main. The rule relies on main taking changes through pull requests only,
without force pushes. --check-history runs the history part offline, and refuses
the records at the commit that could never be put right once on main.

The same chain holds the spending records under reports/: rows of a
dispatches.jsonl are only added at the end and a ledger reading is never changed,
renamed or removed (spend_record_rewritten).
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
from types import MappingProxyType
from typing import Any, Mapping, Sequence

try:
    import owner_approval
except ImportError:  # pragma: no cover - when imported as scripts.validate_budget_authorization
    from scripts import owner_approval

SCHEMA_VERSION = "rsia.budget_authorization.v1"
RESULT_SCHEMA_VERSION = "rsia.budget_authorization_validation.v1"

TOP_LEVEL_KEYS = frozenset(
    {
        "schema",
        "budget_line",
        "registration_id",
        "attempt",
        "limit_usd_micros",
        "parts",
        "exec_profile_sha256",
        "price_snapshot_sha256",
        "billing_scope",
        "authorized_at_utc",
        "approval_presence",
        "authorization_seq",
        "supersedes_authorization_sha256",
        "prior_settled_usd_micros",
        "prior_open_reserve_usd_micros",
        "billing_scopes",
    }
)
PART_KEYS = frozenset({"part", "limit_usd_micros"})
APPROVAL_PRESENCE_VALUES = frozenset({"enforced", "unenforced"})

MAX_GATE0_ATTEMPTS = 3
UNREGISTERED_GATE0_ATTEMPTS = 2  # when the first registration cannot be read
NON_MONETARY_BUDGET_LINES = frozenset({"B-11"})

CANARY_TOTAL_CALLS = 240
CANARY_INPUT_TOKENS_PER_CALL = 4_000
CANARY_OUTPUT_TOKENS_PER_CALL = 2_000
MICROS_PER_MTOK_DIVISOR = 1_000_000

# plan2:D-79 part formulas.
SMOKE_PART_USD_MICROS = 15_000_000
PILOT_PART_USD_MICROS = 120_000_000
A0B_PART_USD_MICROS = 100_000_000
M2_PART_USD_MICROS = 50_000_000
# plan2:RV-97: (input, output) micro-dollars per million tokens of the two tiers.
BALANCED_TIER = (2_000_000, 10_000_000)
FLAGSHIP_TIER = (4_000_000, 20_000_000)
C_CAP_ARM_RUNS = 480  # plan2:D-79 F2(b) (ii)
C_CAP_STEP_USD_MICROS = 100_000

FLAGSHIP_MANIFEST_PATH = "governance/plan2-manifest.json"
FLAGSHIP_MANIFEST_KEY = "budget_flagship_lines"
PRICE_SNAPSHOT_DIR = "eval/price-snapshots"
CAPS_SCHEMA = "rsia.gate0_caps.v1"
CAPS_KEYS = frozenset(
    {"schema", "registration_id", "cap_in", "cap_out", "c_cap_usd_micros", "pilot_outcomes_sha256"}
)
META_REGISTRATION_SCHEMA = "rsia.meta_registration.v1"
META_SUPPLEMENT_SCHEMA = "rsia.meta_registration_supplement.v1"

# plan2:B-14: nine search scopes and three holdout_meta scopes.
STREAMS = (0, 1, 2)
SEARCH_GROUPS = ("fixed", "evolving", "random")
SCOPE_KEYS = frozenset({"part", "stream", "group", "billing_scope", "limit_usd_micros"})
SCOPE_SLOTS = tuple(("search", stream, group) for stream in STREAMS for group in SEARCH_GROUPS) + tuple(
    ("holdout_meta", stream, None) for stream in STREAMS
)
SCOPE_PART_COUNTS = MappingProxyType({"search": 9, "holdout_meta": 3})

ENGINE_PLANE_LINES = frozenset({"B-10", "B-13", "B-14"})
# plan2:D-121: parted lines whose later files of one registration carry remaining values.
REMAINING_VALUE_LINES = frozenset({"B-01", "B-02", "B-07", "B-09", "B-12"})
# plan2:D-79 F2(b) (iv): the arm runs whose cost the arms part of B-07 and B-09 must still cover.
L2_ARM_RUNS = MappingProxyType({"B-07": 900, "B-09": 1_125})

# plan2:D-121: ledger readings of engine-plane authorizations.
READOUT_SCHEMA = "rsia.budget_ledger_readout.v1"
READOUT_KEYS = frozenset(
    {
        "schema", "budget_line", "authorization_seq", "authorization_sha256", "read_at_utc", "roots",
        "settled_usd_micros", "open_reserve_usd_micros",
    }
)
ROOT_LEDGER_KEYS = (
    "ledger", "as_of_ms", "root_budget_id", "currency", "pricing_version", "total_limit_micros",
    "per_call_cap_micros", "spent_micros", "reserved_micros", "stopped", "limit_amend_count",
    "open_calls_anchor",
)
ROOT_KEYS = frozenset(
    {"billing_scope", "basis", "unreadable_reason", "full_limit_counted_micros", "open_calls", *ROOT_LEDGER_KEYS}
)
LEDGER_ID_KEYS = frozenset({"namespace", "engine_git_sha", "audit_genesis_digest"})
OPEN_CALL_KEYS = frozenset({"call_id", "state", "reserved_micros", "actual_cost_micros"})
UNSETTLED_CALL_STATES = frozenset({"reserved", "dispatched", "uncertain"})
CALL_STATES = UNSETTLED_CALL_STATES | {"finalized"}
SMOKE_ROOT_BOUND_USD_MICROS = 5_000_000
# Spending records under reports/: what reached main may not be rewritten.
RECORD_PATH_RE = re.compile(
    r"reports/(?:budget/(?P<line>B-[0-9]{2})|gate0/(?P<gate0>[^/]+)|experiments/(?P<experiment>[^/]+))/"
    r"(?:dispatches\.jsonl|ledger-readout-s[0-9]+\.json)"
)
READOUT_NAME_RE = re.compile(r"ledger-readout-s([1-9][0-9]*)\.json")
HOLDOUT_CALL_PREFIX = "mh-"

SUPPLEMENT_KEYS = frozenset(
    {"schema", "registration_id", "supplements", "replaces_trial_id", "stream", "budget"}
)
SUPPLEMENT_STREAM_KEYS = frozenset({"stream_seq", "trial_id", "s0_template_digest", "billing_scopes"})
META_BUDGET_KEYS = frozenset(
    {"budget_line", "search_micros", "holdout_meta_micros", "per_group_micros", "per_stream_meta_micros"}
)
RERUN_SCOPE_COUNTS = MappingProxyType({"search": 3, "holdout_meta": 1})

DISPATCH_FILE_NAME = "dispatches.jsonl"
DISPATCH_REQUIRED_KEYS = frozenset(
    {
        "arm_run_id",
        "attempt_no",
        "request_seq",
        "authorization_seq",
        "part",
        "settled_usd_micros",
        "settled_by",
        "terminal_reason",
    }
)
DISPATCH_PARTS = frozenset({"smoke", "pilot", "canary", "main", "a0b", "m2", "arms"})
ARM_RUN_ID_RE = re.compile(r"\A(cu-)?[0-9a-f]{32}\Z")
# terminal_reason -> required settled_by
TERMINAL_SETTLEMENT = MappingProxyType(
    {"completed": "usage", "usage_incomplete": "reserve", "http_error": "usage", "no_response": "reserve"}
)

SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
COMMIT_SHA_RE = re.compile(r"\A[0-9a-f]{40}\Z")
ISO_UTC_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z"
)
# Exact parity with evo_core::identifier() (ASCII alphanumeric and -_.:, 1..=128 bytes).
BILLING_SCOPE_RE = re.compile(r"\A[A-Za-z0-9_.:\-]{1,128}\Z")
# Safe single filesystem & Git tag segment, subset of evo_core::identifier().
REGISTRATION_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")


@dataclass(frozen=True)
class BudgetLineRule:
    line: str
    cap_usd_micros: int
    parted: bool
    required_parts: frozenset[str]
    part_caps: Mapping[str, int]
    requires_registration_id: bool
    attempt_mode: str  # "one", "retry", or "null"
    requires_exec_profile: bool
    requires_price_snapshot: bool
    requires_billing_scope: bool
    canonical_filename: str | None
    flagship_cap_usd_micros: int | None  # set only on the lines with a tiered cap


def _rule(
    line: str,
    cap_usd_micros: int,
    *,
    parted: bool,
    required_parts: Sequence[str] = (),
    part_caps: Mapping[str, int] | None = None,
    requires_registration_id: bool,
    attempt_mode: str,
    requires_x_plane_hashes: bool,
    requires_billing_scope: bool,
    canonical_filename: str | None,
    requires_price_snapshot: bool | None = None,
    flagship_cap_usd_micros: int | None = None,
) -> BudgetLineRule:
    return BudgetLineRule(
        line=line,
        cap_usd_micros=cap_usd_micros,
        parted=parted,
        required_parts=frozenset(required_parts),
        part_caps=MappingProxyType(dict(part_caps or {})),
        requires_registration_id=requires_registration_id,
        attempt_mode=attempt_mode,
        requires_exec_profile=requires_x_plane_hashes,
        requires_price_snapshot=(
            requires_x_plane_hashes if requires_price_snapshot is None else requires_price_snapshot
        ),
        requires_billing_scope=requires_billing_scope,
        canonical_filename=canonical_filename,
        flagship_cap_usd_micros=flagship_cap_usd_micros,
    )


BUDGET_LINE_RULES: Mapping[str, BudgetLineRule] = MappingProxyType(
    {
        "B-01": _rule(
            "B-01",
            720_000_000,
            parted=True,
            required_parts=("smoke", "pilot", "canary", "main"),
            part_caps={"smoke": 15_000_000, "pilot": 120_000_000},
            flagship_cap_usd_micros=724_440_000,
            requires_registration_id=True,
            attempt_mode="one",
            requires_x_plane_hashes=True,
            requires_billing_scope=False,
            canonical_filename=None,
        ),
        "B-02": _rule(
            "B-02",
            150_000_000,
            parted=True,
            required_parts=("a0b", "m2"),
            part_caps={"a0b": 100_000_000, "m2": 50_000_000},
            requires_registration_id=False,
            attempt_mode="null",
            requires_x_plane_hashes=True,
            requires_billing_scope=False,
            canonical_filename="budget-auth-a0b-claude-code.json",
        ),
        "B-03": _rule(
            "B-03",
            100_000_000,
            parted=False,
            requires_registration_id=False,
            attempt_mode="null",
            requires_x_plane_hashes=True,
            requires_billing_scope=False,
            canonical_filename="budget-auth-a0b-codex.json",
        ),
        "B-04": _rule(
            "B-04",
            100_000_000,
            parted=False,
            requires_registration_id=False,
            attempt_mode="null",
            requires_x_plane_hashes=True,
            requires_billing_scope=False,
            canonical_filename="budget-auth-a0b-antigravity.json",
        ),
        "B-05": _rule(
            "B-05",
            120_000_000,
            parted=False,
            requires_registration_id=False,
            attempt_mode="null",
            requires_x_plane_hashes=True,
            requires_billing_scope=False,
            canonical_filename="budget-auth-a1-gold.json",
        ),
        "B-06": _rule(
            "B-06",
            200_000_000,
            parted=False,
            requires_registration_id=True,
            attempt_mode="null",
            requires_x_plane_hashes=True,
            requires_billing_scope=False,
            canonical_filename="budget-auth-a2-l1.json",
        ),
        "B-07": _rule(
            "B-07",
            1_080_000_000,
            parted=True,
            required_parts=("canary", "arms"),
            requires_registration_id=True,
            attempt_mode="null",
            requires_x_plane_hashes=True,
            requires_billing_scope=False,
            canonical_filename="budget-auth-a2-l2.json",
            flagship_cap_usd_micros=1_093_440_000,
        ),
        "B-08": _rule(
            "B-08",
            200_000_000,
            parted=False,
            requires_registration_id=True,
            attempt_mode="null",
            requires_x_plane_hashes=True,
            requires_billing_scope=False,
            canonical_filename="budget-auth-a3-l1.json",
        ),
        "B-09": _rule(
            "B-09",
            1_080_000_000,
            parted=True,
            required_parts=("canary", "arms"),
            requires_registration_id=True,
            attempt_mode="null",
            requires_x_plane_hashes=True,
            requires_billing_scope=False,
            canonical_filename="budget-auth-a3-l2.json",
            flagship_cap_usd_micros=1_363_440_000,
        ),
        "B-10": _rule(
            "B-10",
            300_000_000,
            parted=False,
            requires_registration_id=False,
            attempt_mode="null",
            requires_x_plane_hashes=False,
            requires_billing_scope=True,
            canonical_filename="budget-auth-a3-engine.json",
        ),
        "B-12": _rule(
            "B-12",
            720_000_000,
            parted=True,
            required_parts=("smoke", "pilot", "canary", "main"),
            part_caps={"smoke": 15_000_000, "pilot": 120_000_000},
            flagship_cap_usd_micros=724_440_000,
            requires_registration_id=True,
            attempt_mode="retry",
            requires_x_plane_hashes=True,
            requires_billing_scope=False,
            canonical_filename=None,
        ),
        "B-13": _rule(
            "B-13",
            50_000_000,
            parted=False,
            requires_registration_id=False,
            attempt_mode="null",
            requires_x_plane_hashes=False,
            requires_billing_scope=True,
            canonical_filename="budget-auth-a3-first-promotion.json",
        ),
        "B-14": _rule(
            "B-14",
            250_000_000,
            parted=True,
            required_parts=("search", "holdout_meta"),
            requires_registration_id=True,
            attempt_mode="null",
            requires_x_plane_hashes=False,
            requires_price_snapshot=True,
            requires_billing_scope=False,
            canonical_filename="budget-auth-a4.json",
            flagship_cap_usd_micros=500_000_000,
        ),
    }
)

BUDGET_LINE_CAPS: Mapping[str, int] = MappingProxyType(
    {line: rule.cap_usd_micros for line, rule in BUDGET_LINE_RULES.items()}
)
PARTED_BUDGET_LINES = frozenset(
    line for line, rule in BUDGET_LINE_RULES.items() if rule.parted
)
NON_PARTED_BUDGET_LINES = frozenset(
    line for line, rule in BUDGET_LINE_RULES.items() if not rule.parted
)
GATE0_BUDGET_LINES = frozenset({"B-01", "B-12"})
DEFAULT_MAIN_REF = "refs/remotes/origin/main"
FLAGSHIP_LINES = frozenset(
    line for line, rule in BUDGET_LINE_RULES.items() if rule.flagship_cap_usd_micros is not None
)


def _error(
    code: str,
    message: str,
    *,
    field: str | None = None,
    source: str | None = None,
) -> dict[str, Any]:
    return {
        "code": code,
        "field": field,
        "message": message,
        "source": source,
    }


def is_exact_int(value: Any) -> bool:
    return type(value) is int


def is_valid_sha256(value: Any) -> bool:
    return type(value) is str and SHA256_RE.fullmatch(value) is not None


def is_valid_registration_id(value: Any) -> bool:
    if type(value) is not str:
        return False
    if REGISTRATION_ID_RE.fullmatch(value) is None:
        return False
    if ".." in value or value.endswith(".") or value.endswith(".lock"):
        return False
    return True


def is_valid_billing_scope(value: Any) -> bool:
    if type(value) is not str:
        return False
    if BILLING_SCOPE_RE.fullmatch(value) is None:
        return False
    if value.startswith("smoke:"):
        return False
    return True


def parse_iso_utc(value: Any) -> datetime | None:
    if type(value) is not str or ISO_UTC_RE.fullmatch(value) is None:
        return None
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        )
    except ValueError:
        return None
    if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
        return None
    return parsed


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant not allowed: {token!r}")


def parse_strict_json(raw: bytes | str) -> Any:
    if isinstance(raw, bytes):
        text = raw.decode("utf-8")
    elif isinstance(raw, str):
        text = raw
    else:
        raise TypeError("expected bytes or str for JSON input")
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except RecursionError as exc:
        raise ValueError("JSON nesting is too deep") from exc


def compute_canary_limit_usd_micros(
    input_micros_per_mtok: int,
    output_micros_per_mtok: int,
) -> int:
    """Compute ceil(240 * (4000 * p_in + 2000 * p_out) / 10^6) in exact integers."""
    if not is_exact_int(input_micros_per_mtok) or input_micros_per_mtok <= 0:
        raise ValueError("input_micros_per_mtok must be a positive integer")
    if not is_exact_int(output_micros_per_mtok) or output_micros_per_mtok <= 0:
        raise ValueError("output_micros_per_mtok must be a positive integer")
    numerator = CANARY_TOTAL_CALLS * (
        CANARY_INPUT_TOKENS_PER_CALL * input_micros_per_mtok
        + CANARY_OUTPUT_TOKENS_PER_CALL * output_micros_per_mtok
    )
    return (numerator + MICROS_PER_MTOK_DIVISOR - 1) // MICROS_PER_MTOK_DIVISOR


def _digest_of_json(value: Any) -> str | None:
    """SHA-256 of the JCS bytes of a parsed document, None when it has none."""
    try:
        return hashlib.sha256(_jcs(value).encode("utf-8")).hexdigest()
    except (ValueError, TypeError, UnicodeEncodeError):
        return None


def _jcs(value: Any) -> str:
    """RFC 8785 text; floats and unsafe integers are refused."""
    if value is None or type(value) is bool:
        return json.dumps(value)
    if type(value) is int and abs(value) < 2**53:
        return str(value)
    if type(value) is str:
        return json.dumps(value, ensure_ascii=False)
    if type(value) is list:
        return "[" + ",".join(map(_jcs, value)) + "]"
    if type(value) is dict:
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(f"{_jcs(k)}:{_jcs(value[k])}" for k in keys) + "}"
    raise ValueError(f"a document with a canonical digest may not hold this {type(value).__name__} value")


def price_snapshot_digest(snapshot: Mapping[str, Any]) -> str:
    """SHA-256 of the JCS bytes of the whole price snapshot object.

    A sha256 key inside the object is the digest of the price page, not this one.
    """
    return hashlib.sha256(_jcs(snapshot).encode("utf-8")).hexdigest()


def _price_entry(snapshot: Any) -> tuple[int, int, str]:
    if not isinstance(snapshot, dict):
        raise ValueError("price snapshot must be an object")
    for key in ("input_micros_per_mtok", "output_micros_per_mtok"):
        if key not in snapshot:
            raise ValueError(
                "price snapshot must include input_micros_per_mtok and output_micros_per_mtok"
            )
        if not is_exact_int(snapshot[key]) or snapshot[key] <= 0:
            raise ValueError(f"{key} must be a positive integer")
    return (
        snapshot["input_micros_per_mtok"],
        snapshot["output_micros_per_mtok"],
        price_snapshot_digest(snapshot),
    )


def load_price_snapshot(path: Path | str) -> tuple[int, int, str]:
    """Load a price snapshot JSON (or a registration JSON holding one).

    Returns (input_micros_per_mtok, output_micros_per_mtok, snapshot digest).
    """
    data = parse_strict_json(_read_regular_file(Path(path)))
    if not isinstance(data, dict):
        raise ValueError("price snapshot JSON must be an object")
    snapshot: Any = data
    if "input_micros_per_mtok" not in data:
        if isinstance(data.get("cost_metric"), dict) and isinstance(
            data["cost_metric"].get("price_snapshot"), dict
        ):
            snapshot = data["cost_metric"]["price_snapshot"]
        elif isinstance(data.get("price_snapshot"), dict):  # A-4 registration
            snapshot = data["price_snapshot"]
    return _price_entry(snapshot)


def load_price_snapshot_canary_spec(path: Path | str) -> tuple[int, str]:
    """Return (expected_canary_usd_micros, price snapshot digest)."""
    p_in, p_out, sha = load_price_snapshot(path)
    return compute_canary_limit_usd_micros(p_in, p_out), sha


def load_price_snapshots(paths: Sequence[Path | str]) -> dict[str, tuple[int, int]]:
    """Index supplied snapshots by their digest."""
    found: dict[str, tuple[int, int]] = {}
    for path in paths:
        p_in, p_out, sha = load_price_snapshot(path)
        found[sha] = (p_in, p_out)
    return found


def parse_gate0_caps(raw: bytes, label: str) -> tuple[str, int]:
    """Read one rsia.gate0_caps.v1 object into (registration_id, c_cap_usd_micros)."""
    data = parse_strict_json(raw)
    if not isinstance(data, dict) or set(data) != CAPS_KEYS or data["schema"] != CAPS_SCHEMA:
        raise ValueError(f"{label}: not a {CAPS_SCHEMA} object with exactly its six keys")
    c_cap = data["c_cap_usd_micros"]
    if not is_exact_int(c_cap) or c_cap < 0 or c_cap % C_CAP_STEP_USD_MICROS:
        raise ValueError(f"{label}: c_cap_usd_micros must be a non-negative multiple of 100000")
    if not all(is_exact_int(data[k]) and data[k] >= 0 for k in ("cap_in", "cap_out")):
        raise ValueError(f"{label}: cap_in and cap_out must be non-negative integers")
    if not is_valid_sha256(data["pilot_outcomes_sha256"]):
        raise ValueError(f"{label}: pilot_outcomes_sha256 must be 64 lowercase hex characters")
    if not is_valid_registration_id(data["registration_id"]):
        raise ValueError(f"{label}: invalid registration_id")
    return data["registration_id"], c_cap


def load_gate0_caps(paths: Sequence[Path | str]) -> dict[str, int]:
    """Read supplied caps files into {registration_id: c_cap_usd_micros}."""
    found: dict[str, int] = {}
    for path in paths:
        reg_id, c_cap = parse_gate0_caps(_read_regular_file(Path(path)), str(path))
        if reg_id in found:
            raise ValueError(f"{path}: repeated registration_id")
        found[reg_id] = c_cap
    return found


def part_formula(line: str, prices: tuple[int, int], limit_usd_micros: int) -> dict[str, int]:
    """The exact amount of every part of a parted line (plan2:D-79)."""
    p_in, p_out = prices
    if line == "B-02":
        return {"a0b": A0B_PART_USD_MICROS, "m2": M2_PART_USD_MICROS}
    if line == "B-14":
        numerator = 648 * (40_000 * p_in + 4_000 * p_out) + 3_456 * (10_000 * p_in + 2_000 * p_out)
        search = (numerator + MICROS_PER_MTOK_DIVISOR - 1) // MICROS_PER_MTOK_DIVISOR
        return {"search": search, "holdout_meta": limit_usd_micros - search}
    canary = compute_canary_limit_usd_micros(p_in, p_out)
    if line in ("B-07", "B-09"):
        return {"canary": canary, "arms": limit_usd_micros - canary}
    if line in GATE0_BUDGET_LINES:
        return {
            "smoke": SMOKE_PART_USD_MICROS,
            "pilot": PILOT_PART_USD_MICROS,
            "canary": canary,
            "main": limit_usd_micros - SMOKE_PART_USD_MICROS - PILOT_PART_USD_MICROS - canary,
        }
    raise ValueError(f"{line} has no part formula")


def renewal_part_formula(
    line: str,
    prices: tuple[int, int],
    limit_usd_micros: int,
    used: Mapping[str, int],
    prior_total_usd_micros: int,
) -> dict[str, int]:
    """Remaining values of a later file under the same registration (plan2:D-121).

    used holds what the earlier files of the registration spent, by part. The
    remainder part of a line may come out negative; the caller refuses that.
    """
    full = part_formula(line, prices, limit_usd_micros)
    if line == "B-02":
        room = BUDGET_LINE_CAPS["B-02"] - prior_total_usd_micros
        return {name: max(0, min(max(0, value - used.get(name, 0)), room)) for name, value in full.items()}
    remainder = "arms" if line in L2_ARM_RUNS else "main"
    found = {name: max(0, value - used.get(name, 0)) for name, value in full.items() if name != remainder}
    found[remainder] = limit_usd_micros - sum(found.values())
    return found


def same_registration_renewal(doc: Mapping[str, Any], others: Sequence[Mapping[str, Any]]) -> bool:
    """True when an earlier file of the series serves the same registration (every later B-02 file)."""
    line, seq = doc.get("budget_line"), _seq_of(doc)
    if type(line) is not str or line not in REMAINING_VALUE_LINES or seq is None or seq == 1:
        return False
    if line == "B-02":
        return True
    reg_id = doc.get("registration_id")
    return any(
        _series_key(other) == _series_key(doc)
        and (_seq_of(other) or seq) < seq
        and other.get("registration_id") == reg_id
        for other in others
    )


def authorization_groups(
    members: Sequence[tuple[str, Mapping[str, Any]]],
) -> list[list[tuple[str, Mapping[str, Any]]]]:
    """The files of one series in order, a B-14 file and its corrections together (plan2:D-121).

    A correction is the next file under the same registration_id.
    """
    groups: list[list[tuple[str, Mapping[str, Any]]]] = []
    for label, doc in sorted(members, key=lambda item: item[1]["authorization_seq"]):
        last = groups[-1][-1][1] if groups else None
        if (
            last is not None
            and doc.get("budget_line") == "B-14"
            and doc.get("registration_id") == last.get("registration_id")
            and doc["authorization_seq"] == last["authorization_seq"] + 1
        ):
            groups[-1].append((label, doc))
        else:
            groups.append([(label, doc)])
    return groups


@dataclass(frozen=True)
class Supplement:
    """What the registrations say a rerun authorization must hold (plan2:D-121)."""

    scopes: Mapping[tuple[str, int, str | None], str]
    item_limits: Mapping[str, int]
    original_registration_id: str
    price_snapshot_sha256: Any


@dataclass(frozen=True)
class Renewal:
    """What the repository says about a later file of one registration."""

    used: Mapping[str, int] | None
    main_started: bool
    arms_needed: int | None


def billing_scope_failures(
    value: Any,
    part_limits: Mapping[str, int] | None = None,
    *,
    slot_set: Sequence[tuple[str, int, str | None]] = SCOPE_SLOTS,
    part_counts: Mapping[str, int] = SCOPE_PART_COUNTS,
) -> list[tuple[str, str]]:
    """Check the B-14 billing_scopes array; order of the items does not matter."""
    bad = "invalid_billing_scopes"
    if not isinstance(value, list) or len(value) != len(slot_set):
        return [(bad, f"billing_scopes must be an array of exactly {len(slot_set)} items")]
    slots: set[tuple[str, int, str | None]] = set()
    scopes: set[str] = set()
    amounts: dict[str, set[int]] = {}
    for index, item in enumerate(value):
        where = f"billing_scopes[{index}]"
        if not isinstance(item, dict) or set(item) != SCOPE_KEYS:
            return [(bad, f"{where} must have exactly the keys {sorted(SCOPE_KEYS)}")]
        part, stream, group = item["part"], item["stream"], item["group"]
        if (
            type(part) is not str
            or not is_exact_int(stream)
            or not (group is None or type(group) is str)
            or (part, stream, group) not in slot_set
        ):
            return [(bad, f"{where} names no search or holdout_meta slot")]
        if (part, stream, group) in slots:
            return [(bad, f"{where} repeats a part, stream and group")]
        slots.add((part, stream, group))
        if not is_valid_billing_scope(item["billing_scope"]):
            return [(bad, f"{where}.billing_scope is not a usable billing scope")]
        if item["billing_scope"] in scopes:
            return [("duplicate_billing_scope", f"{where}.billing_scope is used twice")]
        scopes.add(item["billing_scope"])
        amount = item["limit_usd_micros"]
        if not is_exact_int(amount) or amount < 0:
            return [(bad, f"{where}.limit_usd_micros must be a non-negative integer")]
        amounts.setdefault(part, set()).add(amount)
    for part, found in sorted(amounts.items()):
        expected = None
        if part_limits is not None and part in part_limits:
            expected = part_limits[part] // part_counts[part]
        if len(found) != 1 or (expected is not None and found != {expected}):
            return [
                (
                    "billing_scope_split_mismatch",
                    f"{part} scopes must all carry the same share ({expected if expected is not None else 'equal'})",
                )
            ]
    return []


def registration_scopes(doc: Any, registration_id: str) -> dict[tuple[str, int, str | None], str]:
    """Scopes an original A-4 registration assigns to the twelve slots."""
    if isinstance(doc, dict) and doc.get("schema") == META_SUPPLEMENT_SCHEMA:
        raise _RegistrationError(
            "supplement_registration_not_authorizable",
            "a supplementary (rerun) registration is authorized only under --repo-root, after an "
            "authorization of the registration it supplements",
        )
    broken = _RegistrationError(
        "invalid_registration_file",
        f"registration file is not a {META_REGISTRATION_SCHEMA} for {registration_id!r} with three streams",
    )
    if (
        not isinstance(doc, dict)
        or doc.get("schema") != META_REGISTRATION_SCHEMA
        or doc.get("registration_id") != registration_id
        or not isinstance(doc.get("streams"), list)
        or len(doc["streams"]) != len(STREAMS)
    ):
        raise broken
    found: dict[tuple[str, int, str | None], str] = {}
    for stream in doc["streams"]:
        if not isinstance(stream, dict) or not is_exact_int(stream.get("stream_seq")):
            raise broken
        seq, names = stream["stream_seq"], stream.get("billing_scopes")
        if (
            seq not in STREAMS
            or ("holdout_meta", seq, None) in found
            or not isinstance(names, dict)
            or set(names) != {*SEARCH_GROUPS, "meta"}
            or not all(is_valid_billing_scope(v) for v in names.values())
        ):
            raise broken
        for group in SEARCH_GROUPS:
            found[("search", seq, group)] = names[group]
        found[("holdout_meta", seq, None)] = names["meta"]
    return found


def _registration_values(doc: Any, registration_id: str) -> tuple[Any, str] | None:
    """The scopes and budget block of an original registration; None if they cannot be read."""
    try:
        scopes = registration_scopes(doc, registration_id)
    except _RegistrationError:
        return None
    budget = doc.get("budget")
    return (scopes, json.dumps(budget, sort_keys=True)) if isinstance(budget, dict) else None


def renewal_path(
    base_path: str,
    *,
    path_has_registration_id: bool,
    authorization_seq: int,
    same_registration_renewal: bool,
) -> str:
    """Add the -s<seq> suffix where plan2:D-121 asks for it."""
    if not is_exact_int(authorization_seq) or authorization_seq < 1:
        raise ValueError("authorization_seq must be a positive integer")
    if authorization_seq == 1 or (path_has_registration_id and not same_registration_renewal):
        return base_path
    if not base_path.endswith(".json"):
        raise ValueError("authorization path must end in .json")
    return f"{base_path[:-len('.json')]}-s{authorization_seq}.json"


def canonical_relative_path(
    budget_line: str,
    registration_id: str | None = None,
    authorization_seq: int = 1,
    *,
    same_registration_renewal: bool = False,
) -> str:
    rule = BUDGET_LINE_RULES.get(budget_line)
    if rule is None:
        raise ValueError(f"unsupported or non-monetary budget_line: {budget_line!r}")
    if rule.canonical_filename is not None:
        base = f"eval/budget/{rule.canonical_filename}"
    elif not is_valid_registration_id(registration_id):
        raise ValueError(
            f"valid registration_id is required to build canonical path for {budget_line}"
        )
    else:
        base = f"eval/gate0/{registration_id}/budget-auth-gate0-{registration_id}.json"
    return renewal_path(
        base,
        path_has_registration_id=rule.canonical_filename is None,
        authorization_seq=authorization_seq,
        same_registration_renewal=same_registration_renewal,
    )


def _validate_max_attempts_m(max_attempts_m: int) -> None:
    if not is_exact_int(max_attempts_m) or not (1 <= max_attempts_m <= MAX_GATE0_ATTEMPTS):
        raise ValueError(
            f"max_attempts_m must be an integer between 1 and {MAX_GATE0_ATTEMPTS}"
        )


def validate_authorization_document(
    doc: Any,
    *,
    source: str | None = None,
    max_attempts_m: int = MAX_GATE0_ATTEMPTS,
    expected_canary_micros: int | None = None,
    expected_price_snapshot_sha256: str | None = None,
    price_snapshots: Mapping[str, tuple[int, int]] | None = None,
    flagship_lines: frozenset[str] = frozenset(),
    registrations: Mapping[str, Any] | None = None,
    price_source: str | None = None,
    renewal: Renewal | None = None,
    supplement: Supplement | None = None,
    ledger_recomputed: bool = False,
) -> list[dict[str, Any]]:
    """Validate a single parsed rsia.budget_authorization.v1 document.

    Rules that need other files (the series, the dispatch records and the caps) are not here.
    renewal is given for a later file of one registration, supplement for a rerun
    authorization, and ledger_recomputed once the earlier totals of an engine-plane
    renewal have been recomputed from ledger readings.
    """
    _validate_max_attempts_m(max_attempts_m)
    if expected_canary_micros is not None and (
        not is_exact_int(expected_canary_micros) or expected_canary_micros <= 0
    ):
        raise ValueError("expected_canary_micros must be a positive integer")
    if expected_price_snapshot_sha256 is not None and not is_valid_sha256(
        expected_price_snapshot_sha256
    ):
        raise ValueError("expected_price_snapshot_sha256 must be 64 lowercase hex characters")

    errors: list[dict[str, Any]] = []
    if not isinstance(doc, dict):
        errors.append(
            _error(
                "top_level_not_object",
                "authorization document must be a JSON object",
                source=source,
            )
        )
        return errors

    actual_keys = set(doc.keys())
    missing = sorted(TOP_LEVEL_KEYS - actual_keys)
    unknown = sorted(actual_keys - TOP_LEVEL_KEYS)
    if missing:
        errors.append(
            _error(
                "missing_keys",
                f"missing required top-level keys: {', '.join(missing)}",
                source=source,
            )
        )
    if unknown:
        errors.append(
            _error(
                "unknown_keys",
                f"unknown top-level keys not permitted: {', '.join(unknown)}",
                source=source,
            )
        )

    if "schema" in doc and doc["schema"] != SCHEMA_VERSION:
        errors.append(
            _error(
                "invalid_schema",
                f"schema must equal {SCHEMA_VERSION!r}",
                field="schema",
                source=source,
            )
        )

    if "authorized_at_utc" in doc and parse_iso_utc(doc["authorized_at_utc"]) is None:
        errors.append(
            _error(
                "invalid_authorized_at_utc",
                "authorized_at_utc must be a valid UTC timestamp in YYYY-MM-DDTHH:MM:SSZ format",
                field="authorized_at_utc",
                source=source,
            )
        )

    if "approval_presence" in doc and (
        type(doc["approval_presence"]) is not str
        or doc["approval_presence"] not in APPROVAL_PRESENCE_VALUES
    ):
        errors.append(
            _error(
                "invalid_approval_presence",
                "approval_presence must be 'enforced' or 'unenforced'",
                field="approval_presence",
                source=source,
            )
        )

    if "budget_line" not in doc:
        return errors

    budget_line = doc["budget_line"]
    if type(budget_line) is not str:
        errors.append(
            _error(
                "unknown_budget_line",
                "budget_line must be a string naming one of the 12 monetary budget lines",
                field="budget_line",
                source=source,
            )
        )
        return errors
    if budget_line in NON_MONETARY_BUDGET_LINES:
        errors.append(
            _error(
                "non_monetary_budget_line",
                f"budget_line {budget_line!r} is non-monetary (labor hours) and forbids authorization files",
                field="budget_line",
                source=source,
            )
        )
        return errors
    rule = BUDGET_LINE_RULES.get(budget_line)
    if rule is None:
        errors.append(
            _error(
                "unknown_budget_line",
                f"unknown budget_line {budget_line!r}",
                field="budget_line",
                source=source,
            )
        )
        return errors

    _validate_reauthorization_fields(doc, errors=errors, source=source)
    if budget_line in ENGINE_PLANE_LINES and (_seq_of(doc) or 1) > 1 and not ledger_recomputed:
        errors.append(
            _error(
                "ledger_totals_unverified",
                f"a later {budget_line} file needs its earlier totals recomputed from the ledger readings "
                "of the earlier authorizations",
                field="authorization_seq",
                source=source,
            )
        )
    if budget_line == "B-02" and (_seq_of(doc) or 1) > 1 and renewal is None:
        renewal = Renewal(used=None, main_started=False, arms_needed=None)
    if renewal is not None and budget_line not in REMAINING_VALUE_LINES:
        renewal = None

    prices: tuple[int, int] | None = None
    snapshot_sha = doc.get("price_snapshot_sha256")
    if rule.requires_price_snapshot and is_valid_sha256(snapshot_sha):
        prices = (price_snapshots or {}).get(snapshot_sha)
        if prices is None:
            if price_snapshots:
                errors.append(
                    _error(
                        "price_snapshot_sha256_mismatch",
                        f"price_snapshot_sha256 differs from the digest of the snapshot in {price_source}"
                        if price_source is not None
                        else "price_snapshot_sha256 matches no supplied price snapshot",
                        field="price_snapshot_sha256",
                        source=source,
                    )
                )
            elif rule.parted:
                errors.append(
                    _error(
                        "price_snapshot_missing",
                        f"{rule.line} is checked against the price snapshot it cites; none is available",
                        field="price_snapshot_sha256",
                        source=source,
                    )
                )

    cap = rule.cap_usd_micros
    if rule.flagship_cap_usd_micros is not None and prices is not None:
        if prices not in (BALANCED_TIER, FLAGSHIP_TIER):
            errors.append(
                _error(
                    "price_tier_unknown",
                    f"prices {prices} equal neither price tier of {rule.line}",
                    field="price_snapshot_sha256",
                    source=source,
                )
            )
        elif prices == FLAGSHIP_TIER and rule.line in flagship_lines:
            cap = rule.flagship_cap_usd_micros

    limit_value: int | None = None
    if "limit_usd_micros" in doc:
        raw_limit = doc["limit_usd_micros"]
        if not is_exact_int(raw_limit):
            errors.append(
                _error(
                    "invalid_limit_type",
                    "limit_usd_micros must be an exact integer (booleans and floats rejected)",
                    field="limit_usd_micros",
                    source=source,
                )
            )
        elif raw_limit <= 0:
            errors.append(
                _error(
                    "limit_non_positive",
                    "limit_usd_micros must be >= 1",
                    field="limit_usd_micros",
                    source=source,
                )
            )
        elif raw_limit > cap:
            errors.append(
                _error(
                    "limit_exceeds_line_cap",
                    f"limit_usd_micros ({raw_limit}) exceeds cap ({cap}) for {rule.line}"
                    + (
                        "; the flagship cap of this line is not enabled"
                        if rule.flagship_cap_usd_micros is not None
                        and prices == FLAGSHIP_TIER
                        and rule.line not in flagship_lines
                        else ""
                    ),
                    field="limit_usd_micros",
                    source=source,
                )
            )
        else:
            limit_value = raw_limit

    settled = doc.get("prior_settled_usd_micros")
    reserve = doc.get("prior_open_reserve_usd_micros")
    if limit_value is not None and all(is_exact_int(v) and v >= 0 for v in (settled, reserve)):
        if settled + reserve + limit_value > cap:
            errors.append(
                _error(
                    "cumulative_cap",
                    f"prior amounts plus limit ({settled + reserve + limit_value}) exceed the {rule.line} cap ({cap})",
                    field="limit_usd_micros",
                    source=source,
                )
            )

    if "registration_id" in doc:
        reg_id = doc["registration_id"]
        if rule.requires_registration_id:
            if not is_valid_registration_id(reg_id):
                errors.append(
                    _error(
                        "invalid_registration_id",
                        f"{rule.line} requires a path-safe registration_id matching [A-Za-z0-9][A-Za-z0-9._-]{{0,127}} without '..' or trailing '.'/'.lock'",
                        field="registration_id",
                        source=source,
                    )
                )
        else:
            if reg_id is not None:
                errors.append(
                    _error(
                        "invalid_registration_id",
                        f"{rule.line} requires registration_id to be null",
                        field="registration_id",
                        source=source,
                    )
                )

    if "attempt" in doc:
        attempt = doc["attempt"]
        if rule.attempt_mode == "one":
            if not is_exact_int(attempt) or attempt != 1:
                errors.append(
                    _error(
                        "invalid_attempt",
                        f"{rule.line} requires attempt to be exact integer 1",
                        field="attempt",
                        source=source,
                    )
                )
        elif rule.attempt_mode == "retry":
            if not is_exact_int(attempt) or not (2 <= attempt <= max_attempts_m):
                errors.append(
                    _error(
                        "invalid_attempt",
                        f"{rule.line} requires attempt to be an exact integer in 2..={max_attempts_m}",
                        field="attempt",
                        source=source,
                    )
                )
        else:
            if attempt is not None:
                errors.append(
                    _error(
                        "invalid_attempt",
                        f"{rule.line} requires attempt to be null",
                        field="attempt",
                        source=source,
                    )
                )

    for hash_field, err_code, required in (
        ("exec_profile_sha256", "invalid_exec_profile_sha256", rule.requires_exec_profile),
        ("price_snapshot_sha256", "invalid_price_snapshot_sha256", rule.requires_price_snapshot),
    ):
        if hash_field not in doc:
            continue
        val = doc[hash_field]
        if required:
            if not is_valid_sha256(val):
                errors.append(
                    _error(
                        err_code,
                        f"{rule.line} requires {hash_field} to be a 64-character lowercase hex SHA-256",
                        field=hash_field,
                        source=source,
                    )
                )
        else:
            if val is not None:
                errors.append(
                    _error(
                        err_code,
                        f"{rule.line} requires {hash_field} to be null",
                        field=hash_field,
                        source=source,
                    )
                )

    if (
        expected_price_snapshot_sha256 is not None
        and rule.requires_price_snapshot
        and is_valid_sha256(doc.get("price_snapshot_sha256"))
        and doc["price_snapshot_sha256"] != expected_price_snapshot_sha256
    ):
        errors.append(
            _error(
                "price_snapshot_sha256_mismatch",
                f"price_snapshot_sha256 does not match expected snapshot digest {expected_price_snapshot_sha256}",
                field="price_snapshot_sha256",
                source=source,
            )
        )

    if "billing_scope" in doc:
        scope = doc["billing_scope"]
        if rule.requires_billing_scope:
            if not is_valid_billing_scope(scope):
                errors.append(
                    _error(
                        "invalid_billing_scope",
                        f"{rule.line} requires billing_scope to match [A-Za-z0-9_.:-]{{1,128}} and must not start with 'smoke:'",
                        field="billing_scope",
                        source=source,
                    )
                )
        else:
            if scope is not None:
                errors.append(
                    _error(
                        "invalid_billing_scope",
                        f"{rule.line} requires billing_scope to be null",
                        field="billing_scope",
                        source=source,
                    )
                )

    if renewal is not None and expected_canary_micros is not None:
        expected_canary_micros = (
            None if renewal.used is None else max(0, expected_canary_micros - renewal.used.get("canary", 0))
        )
    if "parts" in doc:
        _validate_parts(
            doc["parts"],
            rule=rule,
            limit_value=limit_value,
            expected_canary_micros=expected_canary_micros,
            allow_zero=renewal is not None,
            errors=errors,
            source=source,
        )

    amounts = _part_amounts(doc.get("parts"))

    def refuse(code: str, message: str) -> None:
        errors.append(_error(code, message, field="parts", source=source))

    prior_total = None
    if all(is_exact_int(v) and v >= 0 for v in (settled, reserve)):
        prior_total = settled + reserve
    if renewal is not None:
        if renewal.used is None:
            refuse(
                "renewal_used_amounts_unavailable",
                "the parts of a later file under one registration are what is left after the dispatch "
                "records of the earlier files, which are not available",
            )
        if budget_line == "B-02" and prior_total is not None and rule.cap_usd_micros - prior_total <= 0:
            refuse("renewal_no_room", f"earlier files already used the whole {rule.line} cap")
        if budget_line in L2_ARM_RUNS:
            if renewal.arms_needed is None:
                refuse(
                    "renewal_capacity_unavailable",
                    "the registration file must give arms, n, clusters, k and caps.c_cap_usd_micros",
                )
            elif renewal.used is not None and renewal.used.get("arms", 0) + amounts.get("arms", 0) < renewal.arms_needed:
                refuse(
                    "renewal_arms_capacity",
                    f"arms already spent ({renewal.used.get('arms', 0)}) plus this arms part "
                    f"({amounts.get('arms', 0)}) is below {renewal.arms_needed}",
                )

    if rule.parted and prices is not None and limit_value is not None:
        formula: dict[str, int] = {}
        if supplement is not None:
            formula = {name: count * supplement.item_limits[name] for name, count in RERUN_SCOPE_COUNTS.items()}
        elif renewal is None:
            formula = part_formula(rule.line, prices, limit_value)
        elif renewal.used is not None and prior_total is not None:
            formula = renewal_part_formula(rule.line, prices, limit_value, renewal.used, prior_total)
            if any(value < 0 for value in formula.values()):
                refuse("renewal_remainder_negative", "the limit does not cover the fixed parts that are left")
        for name, expected in formula.items():
            if name in amounts and amounts[name] != expected:
                refuse("part_formula_mismatch", f"part {name!r} must equal {expected}, got {amounts[name]}")
        if "canary" in amounts and amounts["canary"] != formula.get("canary", amounts["canary"]):
            refuse("canary_part_mismatch", "canary part differs from its formula")

    if "billing_scopes" in doc:
        _validate_billing_scopes_field(
            doc, rule=rule, amounts=amounts, registrations=registrations, supplement=supplement,
            errors=errors, source=source,
        )

    return errors


def _part_amounts(parts: Any) -> dict[str, int]:
    """Well-formed part amounts; malformed entries are reported by _validate_parts."""
    found: dict[str, int] = {}
    if isinstance(parts, list):
        for entry in parts:
            if isinstance(entry, dict):
                name, amount = entry.get("part"), entry.get("limit_usd_micros")
                if type(name) is str and is_exact_int(amount):
                    found.setdefault(name, amount)
    return found


def _validate_reauthorization_fields(
    doc: Mapping[str, Any], *, errors: list[dict[str, Any]], source: str | None
) -> None:
    seq = doc.get("authorization_seq")
    seq_ok = is_exact_int(seq) and seq >= 1
    if "authorization_seq" in doc and not seq_ok:
        errors.append(
            _error(
                "invalid_authorization_seq",
                "authorization_seq must be an integer >= 1",
                field="authorization_seq",
                source=source,
            )
        )
    if "supersedes_authorization_sha256" in doc:
        digest = doc["supersedes_authorization_sha256"]
        if (
            (digest is not None and not is_valid_sha256(digest))
            or (seq_ok and (digest is None) != (seq == 1))
        ):
            errors.append(
                _error(
                    "supersedes_digest",
                    "supersedes_authorization_sha256 is null on the first file and a SHA-256 afterwards",
                    field="supersedes_authorization_sha256",
                    source=source,
                )
            )
    for key in ("prior_settled_usd_micros", "prior_open_reserve_usd_micros"):
        if key not in doc:
            continue
        value = doc[key]
        if not is_exact_int(value) or value < 0:
            errors.append(
                _error("invalid_prior_amount", f"{key} must be a non-negative integer", field=key, source=source)
            )
        elif seq_ok and seq == 1 and value != 0:
            errors.append(
                _error("prior_totals", f"{key} must be 0 on the first file", field=key, source=source)
            )


def _validate_billing_scopes_field(
    doc: Mapping[str, Any],
    *,
    rule: BudgetLineRule,
    amounts: Mapping[str, int],
    registrations: Mapping[str, Any] | None,
    supplement: Supplement | None,
    errors: list[dict[str, Any]],
    source: str | None,
) -> None:
    value = doc["billing_scopes"]

    def add(code: str, message: str) -> None:
        errors.append(_error(code, message, field="billing_scopes", source=source))

    if rule.line != "B-14":
        if value is not None:
            add("invalid_billing_scopes", f"{rule.line} requires billing_scopes to be null")
        return
    if supplement is None:
        failures = billing_scope_failures(value, amounts)
    else:
        failures = billing_scope_failures(
            value, amounts, slot_set=tuple(supplement.scopes), part_counts=RERUN_SCOPE_COUNTS
        )
    for code, message in failures:
        add(code, message)
    reg_id = doc.get("registration_id")
    if failures or not is_valid_registration_id(reg_id):
        return
    if supplement is not None:
        if any(supplement.scopes[(i["part"], i["stream"], i["group"])] != i["billing_scope"] for i in value):
            add("billing_scope_registration_mismatch", "billing_scopes differ from the supplementary registration")
        if any(i["limit_usd_micros"] != supplement.item_limits[i["part"]] for i in value):
            add("supplement_limit_mismatch", "a rerun carries the item limits of the original authorization")
        if doc.get("price_snapshot_sha256") != supplement.price_snapshot_sha256:
            add("price_snapshot_sha256_mismatch", "a rerun cites the price snapshot of the original authorization")
        return
    if registrations is None or reg_id not in registrations:
        add("registration_unavailable", f"eval/registrations/{reg_id}.json is needed under --repo-root")
        return
    try:
        expected = registration_scopes(registrations[reg_id], reg_id)
    except _RegistrationError as exc:
        add(exc.code, str(exc))
        return
    if any(expected[(i["part"], i["stream"], i["group"])] != i["billing_scope"] for i in value):
        add("billing_scope_registration_mismatch", "billing_scopes differ from the registration file")
    budget = registrations[reg_id].get("budget")
    items = {i["part"]: i["limit_usd_micros"] for i in value}
    if (
        not isinstance(budget, dict)
        or set(budget) != META_BUDGET_KEYS
        or budget["budget_line"] != "B-14"
        or not all(is_exact_int(budget[key]) for key in META_BUDGET_KEYS - {"budget_line"})
    ):
        add("registration_budget_invalid", "budget of the registration file is malformed")
    elif (
        (budget["search_micros"], budget["holdout_meta_micros"]) != (amounts.get("search"), amounts.get("holdout_meta"))
        or (budget["per_group_micros"], budget["per_stream_meta_micros"]) != (items["search"], items["holdout_meta"])
    ):
        add("registration_budget_mismatch", "budget of the registration file differs from the parts and item limits")


def _validate_parts(
    parts: Any,
    *,
    rule: BudgetLineRule,
    limit_value: int | None,
    expected_canary_micros: int | None,
    allow_zero: bool,
    errors: list[dict[str, Any]],
    source: str | None,
) -> None:
    if not isinstance(parts, list):
        errors.append(
            _error(
                "invalid_parts_type",
                "parts must be a JSON array",
                field="parts",
                source=source,
            )
        )
        return

    if not rule.parted:
        if len(parts) != 0:
            errors.append(
                _error(
                    "non_parted_line_has_parts",
                    f"non-parted budget line {rule.line} requires parts == []",
                    field="parts",
                    source=source,
                )
            )
        return

    if len(parts) < 2:
        errors.append(
            _error(
                "parted_line_too_few_parts",
                f"parted budget line {rule.line} requires at least 2 parts (expected {sorted(rule.required_parts)})",
                field="parts",
                source=source,
            )
        )

    seen_parts: dict[str, int] = {}
    all_part_limits_valid = True
    parts_total = 0

    for idx, entry in enumerate(parts):
        entry_field = f"parts[{idx}]"
        if not isinstance(entry, dict):
            all_part_limits_valid = False
            errors.append(
                _error(
                    "invalid_part_entry",
                    f"{entry_field} must be a JSON object",
                    field=entry_field,
                    source=source,
                )
            )
            continue

        entry_keys = set(entry.keys())
        missing_p = sorted(PART_KEYS - entry_keys)
        unknown_p = sorted(entry_keys - PART_KEYS)
        if missing_p or unknown_p:
            all_part_limits_valid = False
            detail_parts = []
            if missing_p:
                detail_parts.append(f"missing {', '.join(missing_p)}")
            if unknown_p:
                detail_parts.append(f"unknown {', '.join(unknown_p)}")
            errors.append(
                _error(
                    "invalid_part_entry",
                    f"{entry_field} must have exact keys {{'part', 'limit_usd_micros'}} ({'; '.join(detail_parts)})",
                    field=entry_field,
                    source=source,
                )
            )

        part_name = entry.get("part")
        valid_name = False
        if "part" in entry:
            if type(part_name) is not str or not part_name:
                errors.append(
                    _error(
                        "invalid_part_name",
                        f"{entry_field}.part must be a non-empty string",
                        field=f"{entry_field}.part",
                        source=source,
                    )
                )
            elif part_name not in rule.required_parts:
                errors.append(
                    _error(
                        "unexpected_part",
                        f"unexpected part {part_name!r} for {rule.line}; expected one of {sorted(rule.required_parts)}",
                        field=f"{entry_field}.part",
                        source=source,
                    )
                )
            elif part_name in seen_parts:
                errors.append(
                    _error(
                        "duplicate_part",
                        f"duplicate part {part_name!r} in {rule.line}",
                        field=f"{entry_field}.part",
                        source=source,
                    )
                )
            else:
                valid_name = True

        part_limit = entry.get("limit_usd_micros")
        valid_limit = False
        if "limit_usd_micros" in entry:
            if not is_exact_int(part_limit):
                all_part_limits_valid = False
                errors.append(
                    _error(
                        "invalid_part_limit_type",
                        f"{entry_field}.limit_usd_micros must be an exact integer",
                        field=f"{entry_field}.limit_usd_micros",
                        source=source,
                    )
                )
            elif part_limit < (0 if allow_zero else 1):
                all_part_limits_valid = False
                errors.append(
                    _error(
                        "part_limit_non_positive",
                        f"{entry_field}.limit_usd_micros must be >= {0 if allow_zero else 1}",
                        field=f"{entry_field}.limit_usd_micros",
                        source=source,
                    )
                )
            else:
                valid_limit = True
                parts_total += part_limit
                if valid_name and part_name in rule.part_caps:
                    part_cap = rule.part_caps[part_name]
                    if part_limit > part_cap:
                        errors.append(
                            _error(
                                "part_limit_exceeds_cap",
                                f"part {part_name!r} limit_usd_micros ({part_limit}) exceeds cap ({part_cap}) for {rule.line}",
                                field=f"{entry_field}.limit_usd_micros",
                                source=source,
                            )
                        )
        else:
            all_part_limits_valid = False

        if valid_name:
            seen_parts[part_name] = part_limit if valid_limit else -1

    missing_parts = sorted(rule.required_parts - set(seen_parts.keys()))
    if missing_parts:
        errors.append(
            _error(
                "missing_parts",
                f"missing required parts for {rule.line}: {', '.join(missing_parts)}",
                field="parts",
                source=source,
            )
        )

    if len(parts) >= 2 and all_part_limits_valid and limit_value is not None:
        if parts_total != limit_value:
            errors.append(
                _error(
                    "parts_sum_mismatch",
                    f"sum of parts.limit_usd_micros ({parts_total}) does not equal limit_usd_micros ({limit_value})",
                    field="parts",
                    source=source,
                )
            )

    if (
        expected_canary_micros is not None
        and "canary" in rule.required_parts
        and "canary" in seen_parts
        and seen_parts["canary"] >= 0
        and seen_parts["canary"] != expected_canary_micros
    ):
        errors.append(
            _error(
                "canary_part_mismatch",
                f"canary part limit_usd_micros ({seen_parts['canary']}) does not equal expected canary bound ({expected_canary_micros})",
                field="parts",
                source=source,
            )
        )


def _series_key(doc: Mapping[str, Any]) -> tuple[str, int | None]:
    line = doc.get("budget_line")
    attempt = doc.get("attempt")
    return (
        line if type(line) is str else "",
        attempt if type(line) is str and line in GATE0_BUDGET_LINES and is_exact_int(attempt) else None,
    )


def _seq_of(doc: Any) -> int | None:
    value = doc.get("authorization_seq") if isinstance(doc, dict) else None
    return value if is_exact_int(value) and value >= 1 else None


def _correction_items(doc: Mapping[str, Any]) -> str:
    scopes = doc.get("billing_scopes")
    if isinstance(scopes, list):
        scopes = sorted(json.dumps(item, sort_keys=True) for item in scopes)
    return json.dumps(
        [_part_amounts(doc.get("parts")), scopes, doc.get("limit_usd_micros")],
        sort_keys=True,
    )


def series_failures(
    target: Mapping[str, Any],
    priors: Sequence[tuple[Mapping[str, Any], str | None]],
    *,
    line_cap: int | None = None,
) -> list[tuple[str, str]]:
    """Check one authorization against the earlier files of its series.

    priors holds (document, sha256 of its file bytes). Failures are ordered; the
    codes are the check names of the frozen vectors.
    """
    seq = _seq_of(target)
    if seq is None:
        return [("seq_contiguous", "authorization_seq is not a positive integer")]
    if any(_series_key(doc) != _series_key(target) for doc, _ in priors):
        return [("series_mismatch", "an earlier file belongs to another budget line or attempt")]
    if seq > 1 and not priors:
        return [("prior_files_supplied", "the earlier files of this series were not supplied")]
    seqs = [_seq_of(doc) for doc, _ in priors]
    if any(n is not None and n >= seq for n in seqs) or len(set(seqs)) != len(seqs):
        return [("single_effective", "another file holds this or a later authorization_seq")]
    if None in seqs or sorted(seqs) != list(range(1, len(seqs) + 1)) or len(seqs) != seq - 1:
        return [("seq_contiguous", f"authorization_seq must run 1..{seq} without a gap")]

    failures: list[tuple[str, str]] = []
    previous = max(priors, key=lambda item: item[0]["authorization_seq"], default=None)
    if target.get("budget_line") == "B-14" and previous is not None:
        same = sorted(
            doc["authorization_seq"]
            for doc, _ in priors
            if doc.get("registration_id") == target.get("registration_id")
        )
        if same and same != list(range(seq - len(same), seq)):
            failures.append(
                (
                    "b14_registration_reused",
                    "a registration carries one B-14 authorization and only its immediate corrections; "
                    "reauthorizing needs a new registration with new billing scopes",
                )
            )
        elif same and _correction_items(target) != _correction_items(previous[0]):
            failures.append(
                (
                    "b14_correction_mismatch",
                    "a correction keeps the billing scopes, parts and limits of the file it corrects",
                )
            )
    digest = target.get("supersedes_authorization_sha256")
    if previous is None:
        if digest is not None:
            failures.append(("supersedes_digest", "the first file supersedes nothing"))
        if target.get("prior_settled_usd_micros") != 0 or target.get("prior_open_reserve_usd_micros") != 0:
            failures.append(("prior_totals", "the first file has no prior amounts"))
    else:
        if previous[1] is None or digest != previous[1]:
            failures.append(
                ("supersedes_digest", "supersedes_authorization_sha256 is not the previous file's SHA-256")
            )
        now = target.get("prior_settled_usd_micros")
        before = previous[0].get("prior_settled_usd_micros")
        if is_exact_int(now) and is_exact_int(before) and now < before:
            failures.append(("settled_below_previous", "prior_settled_usd_micros went down"))
    amounts = [
        target.get(key)
        for key in ("prior_settled_usd_micros", "prior_open_reserve_usd_micros", "limit_usd_micros")
    ]
    if line_cap is not None and all(is_exact_int(v) for v in amounts) and sum(amounts) > line_cap:
        failures.append(("cumulative_cap", "prior amounts plus limit exceed the line cap"))
    return failures


def prior_dispatch_failures(
    *,
    target_seq: int,
    declared_settled: Any,
    declared_open_reserve: Any,
    previous_file_settled: Any,
    parts_by_seq: Mapping[int, Sequence[str]],
    rows: Sequence[Mapping[str, Any]] | None,
    same_series: bool,
) -> list[tuple[str, str]]:
    """Recompute the prior totals from dispatch rows with a lower authorization_seq."""
    if not same_series:
        return [("series_mismatch", "an earlier file belongs to another budget line or attempt")]
    if target_seq == 1:
        rows = rows or []
    if rows is None:
        return [("dispatch_records_missing", "dispatch records of the earlier authorizations are missing")]
    failures: list[tuple[str, str]] = []
    if is_exact_int(previous_file_settled) and is_exact_int(declared_settled):
        if declared_settled < previous_file_settled:
            failures.append(("settled_below_previous", "prior_settled_usd_micros went down"))
    totals = {"usage": 0, "reserve": 0}
    for record in rows:
        seq = record["authorization_seq"]
        if seq >= target_seq:
            continue
        names = parts_by_seq.get(seq)
        if names is None or (record["part"] not in names if names else record["part"] is not None):
            failures.append(
                (
                    "part_not_in_authorization",
                    f"a row of authorization_seq {seq} names part {record['part']!r}, which that file does not have",
                )
            )
            break
        totals[record["settled_by"]] += record["settled_usd_micros"]
    else:
        if (declared_settled, declared_open_reserve) != (totals["usage"], totals["reserve"]):
            failures.append(
                (
                    "prior_totals",
                    f"dispatch records add up to settled {totals['usage']} and reserve {totals['reserve']}",
                )
            )
    return failures


def parse_dispatch_records(raw: bytes) -> list[dict[str, Any]]:
    """Strict reader of dispatches.jsonl (plan2:D-121). Unknown keys are allowed."""
    lines = raw.split(b"\n")
    if lines.pop() != b"":
        raise ValueError("the last row does not end with a newline, so no row could be added after it")
    records: list[dict[str, Any]] = []
    for number, line in enumerate(lines, 1):
        try:
            record = parse_strict_json(line)
            _check_dispatch_record(record)
        except (UnicodeDecodeError, ValueError, TypeError) as exc:
            raise ValueError(f"line {number}: {exc}") from exc
        records.append(record)
    return records


def _check_dispatch_record(record: Any) -> None:
    if not isinstance(record, dict):
        raise ValueError("row is not an object")
    missing = sorted(DISPATCH_REQUIRED_KEYS - set(record))
    if missing:
        raise ValueError(f"missing keys: {', '.join(missing)}")
    if type(record["arm_run_id"]) is not str or ARM_RUN_ID_RE.fullmatch(record["arm_run_id"]) is None:
        raise ValueError("arm_run_id is malformed")
    for key, minimum in (("attempt_no", 0), ("authorization_seq", 1), ("settled_usd_micros", 0)):
        if not is_exact_int(record[key]) or record[key] < minimum:
            raise ValueError(f"{key} must be an integer >= {minimum}")
    if not is_exact_int(record["request_seq"]):
        raise ValueError("request_seq must be an integer")
    part = record["part"]
    if part is not None and (type(part) is not str or part not in DISPATCH_PARTS):
        raise ValueError("part is not a known part name")
    reason, settled_by = record["terminal_reason"], record["settled_by"]
    if type(reason) is not str or reason not in TERMINAL_SETTLEMENT:
        raise ValueError("unknown terminal_reason")
    # A row that makes up an amount recorded too low (plan2:D-121). http_error is named
    # first where a row is wrong both ways.
    if "corrects_request_seq" in record:
        target = record["corrects_request_seq"]
        if not is_exact_int(target) or target < 0:
            raise ValueError("corrects_request_seq must be an integer >= 0")
        if reason == "http_error":
            raise ValueError("correction_terminal_http_error: a correction row may not be an http_error row")
        if record["settled_usd_micros"] == 0:
            raise ValueError("correction_amount_zero: a correction row states the missing amount")
    if settled_by != TERMINAL_SETTLEMENT[reason]:
        raise ValueError(f"terminal_reason {reason} requires settled_by {TERMINAL_SETTLEMENT[reason]}")
    if reason == "http_error" and record["settled_usd_micros"] != 0:
        raise ValueError("http_error rows settle 0")


def dispatch_directory(budget_line: str, registration_id: str | None) -> str:
    """Where the dispatch records of an executor-plane authorization live."""
    if budget_line in ENGINE_PLANE_LINES or budget_line not in BUDGET_LINE_RULES:
        raise ValueError(f"{budget_line!r} has no dispatch records")
    if not BUDGET_LINE_RULES[budget_line].requires_registration_id:
        return f"reports/budget/{budget_line}"
    if not is_valid_registration_id(registration_id):
        raise ValueError("a path-safe registration_id is required")
    kind = "gate0" if budget_line in GATE0_BUDGET_LINES else "experiments"
    return f"reports/{kind}/{registration_id}"


def _one_b14_group(users: Sequence[tuple[str, Mapping[str, Any]]]) -> bool:
    if any(doc.get("budget_line") != "B-14" or _seq_of(doc) is None for _, doc in users):
        return False
    return len(authorization_groups(users)) == 1


def validate_collection_conservation(
    entries: Sequence[tuple[str, Any]],
    *,
    max_attempts_m: int = MAX_GATE0_ATTEMPTS,
    digests: Mapping[str, str] | None = None,
    series_context: Sequence[tuple[str, Any]] = (),
) -> list[dict[str, Any]]:
    """Validate cross-file conservation invariants over a sequence of (source, doc) pairs.

    series_context holds the other authorization files of the repository. They count
    in every rule, but a fault is reported only when it involves one of the entries.
    """
    _validate_max_attempts_m(max_attempts_m)
    errors: list[dict[str, Any]] = []

    keys = {_series_key(doc) for _, doc in entries if isinstance(doc, dict)}
    series = [(name, doc) for name, doc in series_context if _series_key(doc) in keys]
    errors.extend(_chain_errors([*entries, *series], digests or {}))
    focus = {source for source, _ in entries}

    by_slot: dict[tuple[str, int | None, int | None], list[str]] = {}
    by_registration_id: dict[str, list[tuple[str, tuple[str, int | None], int | None]]] = {}
    by_billing_scope: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    gate0_by_attempt: dict[int, list[str]] = {}
    gate0_slots: dict[tuple[int, int | None], list[str]] = {}

    for source, doc in [*entries, *series_context]:
        if not isinstance(doc, dict):
            continue
        budget_line = doc.get("budget_line")
        if type(budget_line) is str and budget_line in BUDGET_LINE_RULES:
            by_slot.setdefault((*_series_key(doc), _seq_of(doc)), []).append(source)

        reg_id = doc.get("registration_id")
        if type(reg_id) is str and reg_id:
            by_registration_id.setdefault(reg_id, []).append((source, _series_key(doc), _seq_of(doc)))

        scope = doc.get("billing_scope")
        used = {scope} if type(scope) is str and scope else set()
        if isinstance(doc.get("billing_scopes"), list):
            used |= {
                item["billing_scope"]
                for item in doc["billing_scopes"]
                if isinstance(item, dict) and type(item.get("billing_scope")) is str
            }
        for name in used:
            by_billing_scope.setdefault(name, []).append((source, doc))

        if type(budget_line) is str and budget_line in GATE0_BUDGET_LINES:
            attempt = doc.get("attempt")
            if is_exact_int(attempt):
                gate0_by_attempt.setdefault(attempt, []).append(source)
                gate0_slots.setdefault((attempt, _seq_of(doc)), []).append(source)

    # 1. One file per (budget_line, attempt, authorization_seq), B-12 covered by rule 4.
    for slot in sorted(by_slot, key=repr):
        line, _, seq = slot
        sources = by_slot[slot]
        if line != "B-12" and len(sources) > 1 and focus.intersection(sources):
            errors.append(
                _error(
                    "duplicate_budget_line",
                    f"budget_line {line} authorization_seq {seq} appears {len(sources)} times ({', '.join(sources)})",
                    field="budget_line",
                )
            )

    # 2. A registration_id serves one series, once per authorization_seq.
    for reg_id in sorted(by_registration_id):
        uses = by_registration_id[reg_id]
        if not focus.intersection(source for source, _, _ in uses):
            continue
        names = ", ".join(source for source, _, _ in uses)
        if len({key for _, key, _ in uses}) > 1:
            errors.append(
                _error(
                    "duplicate_registration_id",
                    f"registration_id {reg_id!r} serves more than one (budget_line, attempt) series: {names}",
                    field="registration_id",
                )
            )
        elif len({seq for _, _, seq in uses}) != len(uses):
            errors.append(
                _error(
                    "duplicate_registration_id",
                    f"registration_id {reg_id!r} holds one authorization_seq of its series twice: {names}",
                    field="registration_id",
                )
            )

    # 3. billing_scope uniqueness across all files; a B-14 file and its corrections are one.
    for scope in sorted(by_billing_scope):
        users = by_billing_scope[scope]
        sources = [source for source, _ in users]
        if len(sources) > 1 and focus.intersection(sources) and not _one_b14_group(users):
            errors.append(
                _error(
                    "duplicate_billing_scope",
                    f"billing_scope {scope!r} appears in multiple authorizations: {', '.join(sources)}",
                    field="billing_scope",
                )
            )

    # 4. Gate 0 attempt series conservation (unique, contiguous 1..=k, k <= max_attempts_m <= 3).
    if focus.intersection(source for sources in gate0_by_attempt.values() for source in sources):
        for attempt, seq in sorted(gate0_slots, key=repr):
            sources = gate0_slots[(attempt, seq)]
            if len(sources) > 1 and focus.intersection(sources):
                errors.append(
                    _error(
                        "duplicate_gate0_attempt",
                        f"duplicate Gate 0 attempt {attempt} across authorizations: {', '.join(sources)}",
                        field="attempt",
                    )
                )

        unique_attempts = sorted(gate0_by_attempt)
        expected_attempts = list(range(1, len(unique_attempts) + 1))
        if unique_attempts != expected_attempts:
            errors.append(
                _error(
                    "non_contiguous_gate0_attempts",
                    f"Gate 0 attempts {unique_attempts} must form a contiguous 1..=k sequence starting at 1",
                    field="attempt",
                )
            )
        if len(unique_attempts) > max_attempts_m or max(unique_attempts) > max_attempts_m:
            errors.append(
                _error(
                    "gate0_attempts_exceed_max",
                    f"Gate 0 attempts {unique_attempts} exceed max_attempts_m ({max_attempts_m})",
                    field="attempt",
                )
            )

    return errors


def _series_groups(
    entries: Sequence[tuple[str, Any]],
) -> dict[tuple[str, int | None], list[tuple[str, dict[str, Any]]]]:
    groups: dict[tuple[str, int | None], list[tuple[str, dict[str, Any]]]] = {}
    for source, doc in entries:
        if _seq_of(doc) is None:
            continue
        line = doc.get("budget_line")
        if type(line) is str and line in BUDGET_LINE_RULES:
            groups.setdefault(_series_key(doc), []).append((source, doc))
    return groups


def _chain_errors(
    entries: Sequence[tuple[str, Any]], digests: Mapping[str, str]
) -> list[dict[str, Any]]:
    errors: list[dict[str, Any]] = []
    for members in _series_groups(entries).values():
        seqs = [doc["authorization_seq"] for _, doc in members]
        if len(set(seqs)) != len(seqs):
            errors.append(
                _error(
                    "single_effective",
                    "two files share one authorization_seq: " + ", ".join(source for source, _ in members),
                    field="authorization_seq",
                )
            )
            continue
        for source, doc in members:
            priors = [
                (other, digests.get(name))
                for name, other in members
                if other["authorization_seq"] < doc["authorization_seq"]
            ]
            for code, message in series_failures(doc, priors):
                errors.append(_error(code, message, field="authorization_seq", source=source))
    return errors


def _drop_implied_errors(
    collection_errors: Sequence[Mapping[str, Any]], file_results: Sequence[dict[str, Any]]
) -> None:
    """A reused B-14 registration is the fault to name, not what follows from it."""
    reused = {e["source"] for e in collection_errors if e["code"] == "b14_registration_reused"}
    implied = ("billing_scope_registration_mismatch", "ledger_totals_unverified")
    for result in file_results:
        if result["path"] in reused:
            result["errors"] = [e for e in result["errors"] if e["code"] not in implied]
            result["valid"] = not result["errors"]


def _lines_reached(
    error: Mapping[str, Any], path_lines: Mapping[str, Any], history: Mapping[str, Any] | None
) -> set[str]:
    """The budget lines a collection error concerns: every line where it names none.

    An error about an authorization path also concerns the lines of that path,
    whatever line the file there states.
    """
    source = error.get("source")
    if type(source) is str:
        placed = set(authorization_lines(source)) if _is_authorization_path(source) else set()
        for violation in (history or {}).get("violations", ()):
            if violation["path"] == source:
                return set(violation["lines"])
        stated = path_lines.get(source)
        if type(stated) is str and stated in BUDGET_LINE_RULES:
            return {stated} | placed
        record = RECORD_PATH_RE.fullmatch(source)
        if record is not None and record["line"] in BUDGET_LINE_RULES:
            return {record["line"]}
        return set(authorization_lines(source))
    return set(BUDGET_LINE_RULES)


def _withhold_effective(
    file_results: Sequence[dict[str, Any]],
    collection_errors: Sequence[Mapping[str, Any]],
    path_lines: Mapping[str, Any],
    history: Mapping[str, Any] | None,
    *,
    superseded: set[str],
) -> None:
    """Report effective as true only beside no refusal (plan2:D-79, plan2:D-117).

    Runs after every decision that reads effective. It only takes a claim away: a
    superseded file stays false, everything else refused becomes null.
    """
    reached: set[str] = set()
    for error in collection_errors:
        reached |= _lines_reached(error, path_lines, history)
    # A refused file that cannot be ordered in the series of its own path stands in that
    # series: it states no line of the path, has no usable authorization_seq, or shares its
    # place (the path without -s<seq>) with a file that states another line. Without a
    # usable authorization_seq it also stands in the series of the line it states.
    def place(path: str) -> str:
        return re.sub(r"-s[0-9]+(?=\.json\Z)", "", path)

    stated: dict[str, set[Any]] = {}
    for result in file_results:
        if _is_authorization_path(result["path"]):
            stated.setdefault(place(result["path"]), set()).add(result["budget_line"])
    for result in file_results:
        path, line = result["path"], result["budget_line"]
        if result["valid"] or not _is_authorization_path(path):
            continue
        placed = authorization_lines(path)
        known = type(line) is str and line in BUDGET_LINE_RULES
        if result["authorization_seq"] is None:
            reached |= placed | ({line} if known else set())
        elif not (known and line in placed) or len(stated[place(path)]) > 1:
            reached |= placed
    for result in file_results:
        line = result["budget_line"]
        refused = (
            not result["valid"]
            or line in reached
            or bool(reached) and line not in BUDGET_LINE_RULES
        )
        if result["effective"] is False and result["path"] in superseded:
            continue
        if result["effective"] is False or refused:
            result["effective"] = None
            result["not_checked"] = sorted(
                {*result["not_checked"], "effective", "effective_needs_a_faultless_file_and_line"}
            )


def validate_authorization_collection(
    documents: Sequence[tuple[str, Any]] | Sequence[Mapping[str, Any]],
    *,
    max_attempts_m: int = MAX_GATE0_ATTEMPTS,
    expected_canary_micros: int | None = None,
    expected_price_snapshot_sha256: str | None = None,
    price_snapshots: Mapping[str, tuple[int, int]] | None = None,
    registrations: Mapping[str, Any] | None = None,
    digests: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Validate a collection of authorization documents (per-doc + series conservation)."""
    _validate_max_attempts_m(max_attempts_m)
    labeled: list[tuple[str, Any]] = []
    for idx, item in enumerate(documents):
        if isinstance(item, tuple) and len(item) == 2 and type(item[0]) is str:
            labeled.append((item[0], item[1]))
        else:
            labeled.append((f"item[{idx}]", item))

    file_results: list[dict[str, Any]] = []
    for label, doc in labeled:
        doc_errors = validate_authorization_document(
            doc,
            source=label,
            max_attempts_m=max_attempts_m,
            expected_canary_micros=expected_canary_micros,
            expected_price_snapshot_sha256=expected_price_snapshot_sha256,
            price_snapshots=price_snapshots,
            registrations=registrations,
            renewal=(
                Renewal(used=None, main_started=False, arms_needed=None)
                if isinstance(doc, dict)
                and same_registration_renewal(doc, [d for _, d in labeled if isinstance(d, dict)])
                else None
            ),
        )
        if (_seq_of(doc) or 1) > 1 and _series_key(doc)[0] not in ENGINE_PLANE_LINES:
            doc_errors.append(
                _error(
                    "dispatch_records_missing",
                    "parsed documents carry no dispatch records; validate the files under a repo root",
                    source=label,
                )
            )
        file_results.append(
            _build_entry_summary(
                path_label=label,
                doc=doc,
                sha256_hex=None,
                errors=doc_errors,
                git_info=None,
                price_status=_supplied_price_status(doc, price_snapshots or {}),
            )
        )

    collection_errors = validate_collection_conservation(
        labeled,
        max_attempts_m=max_attempts_m,
        digests=digests,
    )
    _annotate_series(labeled, file_results)
    _drop_implied_errors(collection_errors, file_results)
    for result in file_results:
        _list_not_checked(result, git_checked=False)
    _withhold_effective(
        file_results, collection_errors,
        {result["path"]: result["budget_line"] for result in file_results}, None, superseded=set(),
    )
    overall_valid = not collection_errors and all(item["valid"] for item in file_results)
    return {
        "schema_version": RESULT_SCHEMA_VERSION,
        "valid": overall_valid,
        "files_checked": len(file_results),
        "paths_checked": False,
        "series_checked": True,
        "max_attempts_m": max_attempts_m,
        "not_checked": ["canonical_paths"],
        "files": file_results,
        "collection_errors": collection_errors,
    }


class _PathOutsideRootError(ValueError):
    """Raised when a target path does not reside inside the expected root."""


class _UnsafePathError(ValueError):
    """Raised when a symlink or non-regular path component is encountered."""


class _RegistrationError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class _SourceError(ValueError):
    """A repository file the check needs is unusable."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _read_regular_file(path: Path) -> bytes:
    try:
        info = path.lstat()
    except OSError as exc:
        raise OSError(f"cannot stat {path}: {exc}") from exc
    if stat.S_ISLNK(info.st_mode):
        raise _UnsafePathError(f"symlink not permitted: {path}")
    if not stat.S_ISREG(info.st_mode):
        raise _UnsafePathError(f"not a regular file: {path}")
    return path.read_bytes()


def _verify_no_symlinks_under(root: Path, target: Path) -> str:
    """Verify target is strictly under root with zero symlink path components beneath root."""
    root_resolved = root.resolve()
    target_abs = Path(os.path.abspath(os.fspath(target)))

    rel: Path | None = None
    for ancestor in target_abs.parents:
        try:
            if ancestor.resolve() == root_resolved:
                rel = target_abs.relative_to(ancestor)
                break
        except OSError:
            continue
    if rel is None:
        raise _PathOutsideRootError(f"path {target} is outside root {root}")

    parts = PurePosixPath(rel.as_posix()).parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise _UnsafePathError(f"unsafe relative path: {rel}")

    current = root_resolved
    for part in parts[:-1]:
        current = current / part
        info = current.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise _UnsafePathError(f"non-directory or symlink component under root: {current}")
    leaf = current / parts[-1]
    leaf_info = leaf.lstat()
    if stat.S_ISLNK(leaf_info.st_mode) or not stat.S_ISREG(leaf_info.st_mode):
        raise _UnsafePathError(f"non-regular or symlink file under root: {leaf}")
    return "/".join(parts)


def discover_repo_authorization_files(repo_root: Path | str) -> list[Path]:
    """Discover all authorization JSON files under eval/budget/ and eval/gate0/."""
    root = Path(repo_root)
    if not root.exists():
        raise ValueError(f"repo_root does not exist: {root}")
    root_resolved = root.resolve()
    if not stat.S_ISDIR(root_resolved.lstat().st_mode):
        raise ValueError(f"repo_root is not a directory: {root}")

    eval_dir = root_resolved / "eval"
    if not eval_dir.exists() and not eval_dir.is_symlink():
        return []
    eval_stat = eval_dir.lstat()
    if stat.S_ISLNK(eval_stat.st_mode) or not stat.S_ISDIR(eval_stat.st_mode):
        raise ValueError(f"eval/ is a symlink or not a directory: {eval_dir}")

    discovered: list[tuple[str, Path]] = []

    budget_dir = eval_dir / "budget"
    if budget_dir.exists() or budget_dir.is_symlink():
        budget_stat = budget_dir.lstat()
        if stat.S_ISLNK(budget_stat.st_mode) or not stat.S_ISDIR(budget_stat.st_mode):
            raise ValueError(f"eval/budget/ is a symlink or not a directory: {budget_dir}")
        for dirpath, dirnames, filenames in os.walk(budget_dir, followlinks=False):
            dirnames.sort()
            filenames.sort()
            base = Path(dirpath)
            for dname in dirnames:
                dpath = base / dname
                if stat.S_ISLNK(dpath.lstat().st_mode):
                    raise ValueError(f"symlink directory under eval/budget/: {dpath}")
            for fname in filenames:
                if not fname.endswith(".json"):
                    continue
                fpath = base / fname
                rel = _verify_no_symlinks_under(root_resolved, fpath)
                discovered.append((rel, fpath))

    gate0_dir = eval_dir / "gate0"
    if gate0_dir.exists() or gate0_dir.is_symlink():
        gate0_stat = gate0_dir.lstat()
        if stat.S_ISLNK(gate0_stat.st_mode) or not stat.S_ISDIR(gate0_stat.st_mode):
            raise ValueError(f"eval/gate0/ is a symlink or not a directory: {gate0_dir}")
        for dirpath, dirnames, filenames in os.walk(gate0_dir, followlinks=False):
            dirnames.sort()
            filenames.sort()
            base = Path(dirpath)
            for dname in dirnames:
                dpath = base / dname
                if stat.S_ISLNK(dpath.lstat().st_mode):
                    raise ValueError(f"symlink directory under eval/gate0/: {dpath}")
            for fname in filenames:
                if not (fname.startswith("budget-auth-") and fname.endswith(".json")):
                    continue
                fpath = base / fname
                rel = _verify_no_symlinks_under(root_resolved, fpath)
                discovered.append((rel, fpath))

    discovered.sort(key=lambda item: item[0])
    return [item[1] for item in discovered]


def _is_authorization_path(rel: str) -> bool:
    """The repository paths that discovery reads authorization files from."""
    name = rel.rsplit("/", 1)[-1]
    if not name.endswith(".json"):
        return False
    return rel.startswith("eval/budget/") or (rel.startswith("eval/gate0/") and name.startswith("budget-auth-"))


def misnamed_authorization_paths(root: Path) -> list[str]:
    """Files that differ from an authorization path only in letter case; discovery skips them."""
    found: list[str] = []
    for top in sorted(os.listdir(root)):
        if top.casefold() != "eval" or not (root / top).is_dir():
            continue
        for sub in sorted(os.listdir(root / top)):
            if sub.casefold() not in ("budget", "gate0"):
                continue
            base = root / top / sub
            if base.is_symlink():
                if (top, sub) != ("eval", sub.casefold()):
                    found.append(f"{top}/{sub}")
                continue  # discovery refuses a symlink under the exact name
            for dirpath, _, filenames in os.walk(base, followlinks=False):
                for name in filenames:
                    rel = (Path(dirpath) / name).relative_to(root).as_posix()
                    if _is_authorization_path(rel.casefold()) and not _is_authorization_path(rel):
                        found.append(rel)
    return sorted(found)


def authorization_lines(rel: str | None) -> frozenset[str]:
    """The budget lines a path belongs to; every line where the path does not tell."""
    if rel is not None and _is_authorization_path(rel):
        if rel.startswith("eval/gate0/"):
            return GATE0_BUDGET_LINES
        name = re.sub(r"-s[0-9]+(?=\.json\Z)", "", rel.removeprefix("eval/budget/"))
        for line, rule in BUDGET_LINE_RULES.items():
            if rule.canonical_filename == name:
                return frozenset({line})
    return frozenset(BUDGET_LINE_RULES)


def _unreadable_history() -> dict[str, Any]:
    return _error("git_history_error", "the history of the checked commit cannot be read")


def authorization_history(
    repo_root: Path, commit_ref: str, main_ref: str | None = None
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], list[dict[str, Any]]]:
    """Read the first-parent history of the checked commit.

    Returns what was read, the errors that refuse the whole run, and one violation
    per authorization path and commit that did something other than add it. With
    main_ref the commit must be on the first-parent chain of that reference.
    """
    env = _sanitized_git_env()
    env["GIT_GRAFT_FILE"] = os.devnull  # a graft would hide history
    unreadable = [_unreadable_history()]

    def git(cwd: Path, *args: str) -> str | None:
        proc = _run_git(cwd, args, env=env)
        return proc.stdout.decode("utf-8", errors="replace") if proc.returncode == 0 else None

    def commit_of(cwd: Path, ref: str) -> str | None:
        if not ref or ref.startswith("-"):
            return None
        found = git(cwd, "rev-parse", "--verify", f"{ref}^{{commit}}")
        return None if found is None else found.strip()

    top = git(repo_root, "rev-parse", "--show-toplevel")
    if top is None:
        return None, unreadable, []
    root = Path(top.strip())
    if (git(root, "rev-parse", "--is-shallow-repository") or "").strip() != "false":
        message = "the clone is shallow, so earlier changes cannot be ruled out; fetch the full history"
        return None, [_error("shallow_history", message)], []
    commit = commit_of(root, commit_ref)
    if commit is None:
        return None, unreadable, []
    info: dict[str, Any] = {"basis": "first_parent", "commit": commit}
    errors: list[dict[str, Any]] = []
    if main_ref is not None:
        main = commit_of(root, main_ref)
        info.update(main_ref=main_ref, main_commit=main, commit_is_main_head=main == commit)
        chain = None if main is None else git(root, "rev-list", "--first-parent", main)
        if chain is None:
            errors.append(_error("main_ref_missing", f"{main_ref!r} does not resolve to a commit; fetch main"))
        elif commit not in chain.split():
            errors.append(
                _error("commit_not_on_main", f"{commit} is not on the first-parent chain of {main_ref}")
            )
    log = git(
        root,
        "-c", "i18n.logOutputEncoding=UTF-8",
        "log", "--first-parent", "--diff-merges=first-parent", "--no-renames", "--no-relative",
        "--no-show-signature", "--diff-filter=DMTR", "--name-only", "--format=%x01%H", "-z",
        commit, "--", ":(icase)eval",
    )
    if log is None:
        return info, errors + unreadable, []
    violations: list[dict[str, Any]] = []
    changed_in = None
    for token in log.split("\0"):
        token = token.lstrip("\n")
        if token.startswith("\x01"):
            changed_in = token[1:].strip()
        elif _is_authorization_path(token.casefold()):
            violations.append({"path": token, "commit": changed_in, "lines": sorted(authorization_lines(token))})
    unlisted: list[str] = []  # records whose lines could not be looked up
    found = _record_violations(root, git, commit, unlisted)
    early = _early_reading_violations(root, git, commit, unlisted)
    found = None if found is None or early is None else found + early
    if found is None:
        return info, errors + unreadable, violations
    return info, errors + (unreadable if unlisted else []), violations + found


def _record_lines(root: Path, commit: str, match: re.Match[str], unlisted: list[str]) -> list[str]:
    """The budget lines whose spend a record file holds; every line where that is unknown."""
    if match["line"] in BUDGET_LINE_RULES:
        return [match["line"]]
    if match["gate0"] is not None:
        return sorted(GATE0_BUDGET_LINES)
    lines = set()
    paths = _committed_authorization_paths(root, commit)
    if paths is None:
        unlisted.append(match.string)
    for rel in paths or ():
        raw = _git_blob(root, commit, rel)
        try:
            doc = None if raw is None else parse_strict_json(raw)
        except (UnicodeDecodeError, ValueError, TypeError):
            doc = None
        if isinstance(doc, dict) and doc.get("registration_id") == match["experiment"]:
            line = doc.get("budget_line")
            if type(line) is str and line in BUDGET_LINE_RULES:
                lines.add(line)
    return sorted(lines or BUDGET_LINE_RULES)


def _record_violations(
    root: Path, git: Any, commit: str, unlisted: list[str]
) -> list[dict[str, Any]] | None:
    """Spending records on main are append-only and ledger readings are written once.

    One violation per record file and first-parent commit that removed it, changed
    its type, or did anything but add whole rows at the end. None when unreadable.
    """
    log = git(
        root,
        "-c", "i18n.logOutputEncoding=UTF-8",
        "log", "--first-parent", "--diff-merges=first-parent", "--no-renames", "--no-relative",
        "--no-show-signature", "--diff-filter=DMT", "--name-status", "--format=%x01%H", "-z",
        commit, "--", ":(icase)reports",
    )
    if log is None:
        return None
    found: list[dict[str, Any]] = []
    changed_in, status = None, None
    for token in log.split("\0"):
        token = token.lstrip("\n")
        if token.startswith("\x01"):
            changed_in = token[1:].strip()
            continue
        if token in ("D", "M", "T"):
            status = token
            continue
        match = RECORD_PATH_RE.fullmatch(token)
        if match is None:
            continue
        if status == "M" and token.endswith(".jsonl"):
            before, after = _git_blob(root, f"{changed_in}^1", token), _git_blob(root, changed_in, token)
            whole = before is not None and (before == b"" or before.endswith(b"\n"))
            if whole and after is not None and after.startswith(before):
                continue
        found.append({"path": token, "commit": changed_in, "lines": _record_lines(root, commit, match, unlisted)})
    return found


def _early_reading_violations(
    root: Path, git: Any, commit: str, unlisted: list[str]
) -> list[dict[str, Any]] | None:
    """A ledger reading may not be dated after the first-parent commit that added it.

    It is written once, and the next authorization may be neither dated before it nor
    after its own commit, so a reading from the future would stop its budget line.
    """
    log = git(
        root,
        "-c", "i18n.logOutputEncoding=UTF-8",
        "log", "--first-parent", "--diff-merges=first-parent", "--no-renames", "--no-relative",
        "--no-show-signature", "--diff-filter=A", "--name-only", "--format=%x01%H %ct", "-z",
        commit, "--", ":(icase)reports",
    )
    if log is None:
        return None
    found: list[dict[str, Any]] = []
    added_in, added_at = None, 0
    for token in log.split("\0"):
        token = token.lstrip("\n")
        if token.startswith("\x01"):
            added_in, stamp = token[1:].split()
            added_at = int(stamp)
            continue
        match = RECORD_PATH_RE.fullmatch(token)
        if match is None or not token.endswith(".json"):
            continue
        raw = _git_blob(root, added_in, token)
        try:
            data = None if raw is None else parse_strict_json(raw)
        except (UnicodeDecodeError, ValueError, TypeError):
            continue  # the reading check refuses it
        read_at = parse_iso_utc(data.get("read_at_utc")) if isinstance(data, dict) else None
        if read_at is not None and read_at > datetime.fromtimestamp(added_at, tz=timezone.utc):
            found.append({
                "path": token, "commit": added_in, "lines": _record_lines(root, commit, match, unlisted),
                "rule": "read_after_commit",
            })
    return found


def _history_error(violation: Mapping[str, Any], *, source: str) -> dict[str, Any]:
    if violation.get("rule") == "read_after_commit":
        return _error(
            "ledger_readout_after_commit",
            f"{violation['path']} has a read_at_utc later than commit {violation['commit']} that added it",
            source=source,
        )
    if violation["path"].casefold().startswith("reports/"):
        return _error(
            "spend_record_rewritten",
            f"{violation['path']} was rewritten or removed by commit {violation['commit']}; dispatch records "
            "on main only grow at the end and a ledger reading is written once",
            source=source,
        )
    return _error(
        "authorization_history_rewritten",
        f"{violation['path']} was changed or removed by commit {violation['commit']}; an authorization "
        "file that reached main is written once",
        source=source,
    )


def _entry_record_errors(root: Path, commit: str) -> list[dict[str, Any]]:
    """Records the commit holds that could never be put right once on main.

    A row cannot be added after a last row without its newline, and neither a row
    nor a reading can be removed, so each needs its authorization file when it
    arrives. Read from the commit, not from the working tree.
    """
    top = _run_git(root, ["rev-parse", "--show-toplevel"])
    if top.returncode == 0:
        root = Path(top.stdout.decode("utf-8", errors="replace").rstrip("\n"))
    listed = _run_git(root, ["ls-tree", "-r", "-z", "--full-tree", "--name-only", commit])
    if top.returncode != 0 or listed.returncode != 0:
        return [_error("git_history_error", "cannot list the files of the commit")]
    rows_known: dict[str, set[int]] = {}
    readings_known: set[str] = set()
    paths = _committed_authorization_paths(root, commit)
    if paths is None:
        return [_unreadable_history()]
    for rel in paths:
        raw = _git_blob(root, commit, rel)
        try:
            doc = None if raw is None else parse_strict_json(raw)
        except (UnicodeDecodeError, ValueError, TypeError):
            continue  # the scan refuses the file
        line = doc.get("budget_line") if isinstance(doc, dict) else None
        seq = _seq_of(doc)
        if seq is None or type(line) is not str or line not in BUDGET_LINE_RULES:
            continue
        if line in ENGINE_PLANE_LINES:
            readings_known.add(readout_path(line, seq))
            continue
        try:
            rows_known.setdefault(dispatch_directory(line, doc.get("registration_id")), set()).add(seq)
        except ValueError:
            continue  # the scan refuses the registration_id
    errors: list[dict[str, Any]] = []
    for rel in listed.stdout.decode("utf-8", errors="replace").split("\0"):
        if RECORD_PATH_RE.fullmatch(rel) is None:
            continue
        directory, name = rel.rsplit("/", 1)
        if name != DISPATCH_FILE_NAME:
            if rel not in readings_known:
                errors.append(_error(
                    "record_without_authorization", f"no authorization file answers for {rel}", source=rel
                ))
            continue
        raw = _git_blob(root, commit, rel)
        try:
            if raw is None:
                raise ValueError("cannot be read")
            rows = parse_dispatch_records(raw)
        except ValueError as exc:
            errors.append(_error("invalid_dispatch_record", f"{rel}: {exc}", source=rel))
            continue
        # Neither a wrong correction row nor a clash of row keys could be taken out again.
        arms: dict[str, list[dict[str, Any]]] = {}
        for record in rows:
            arms.setdefault(record["arm_run_id"], []).append(record)
        broken = [message for arm, found in sorted(arms.items()) for message in _row_key_failures(arm, found)]
        errors.extend(
            _error("invalid_dispatch_record", f"{rel}: {message}", source=rel)
            for message in broken + _correction_target_failures(rows)
        )
        unknown = sorted({r["authorization_seq"] for r in rows} - rows_known.get(directory, set()))
        if unknown:
            errors.append(_error(
                "record_without_authorization",
                f"no authorization file answers for authorization_seq {unknown} in {rel}",
                source=rel,
            ))
    return errors


def check_history(repo_root: Path | str, commit_ref: str = "HEAD") -> dict[str, Any]:
    """The history rule and the records at the commit: Git only, offline, on any branch."""
    info, errors, violations = authorization_history(Path(repo_root), commit_ref)
    errors = errors + [_history_error(v, source=v["path"]) for v in violations]
    if info is not None:
        errors += [e for e in _entry_record_errors(Path(repo_root), info["commit"]) if e not in errors]
    return {
        "schema_version": RESULT_SCHEMA_VERSION,
        "valid": not errors,
        "files": [],
        "history": None if info is None else {**info, "violations": violations},
        "collection_errors": errors,
    }


def _sanitized_git_env() -> dict[str, str]:
    """Strip all GIT_* redirect/config environment variables and disable replace objects."""
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    return env


def _run_git(
    cwd: Path,
    args: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    argv = [
        "git",
        "-c",
        f"core.hooksPath={os.devnull}",
        "-c",
        "core.fsmonitor=false",
        *args,
    ]
    return subprocess.run(
        argv,
        cwd=str(cwd),
        env=dict(_sanitized_git_env() if env is None else env),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
    )


def verify_file_git_commit(
    file_path: Path,
    raw_bytes: bytes,
    authorized_at_utc: str,
    *,
    repo_root: Path | None = None,
    commit_ref: str = "HEAD",
    source: str | None = None,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Verify commit tracking, zero drift, owner approval, and timestamp <= commit and approval times."""
    errors: list[dict[str, Any]] = []
    if not commit_ref or commit_ref.startswith("-"):
        errors.append(
            _error(
                "git_commit_not_found",
                f"invalid commit reference: {commit_ref!r}",
                source=source,
            )
        )
        return None, errors

    auth_dt = parse_iso_utc(authorized_at_utc)
    if auth_dt is None:
        # Schema validation already records invalid_authorized_at_utc; still fail closed.
        errors.append(
            _error(
                "authorized_at_after_commit",
                "cannot verify commit timestamp without a valid authorized_at_utc",
                field="authorized_at_utc",
                source=source,
            )
        )
        return None, errors

    probe_dir = (repo_root if repo_root is not None else file_path.parent).resolve()
    env = _sanitized_git_env()

    top_proc = _run_git(probe_dir, ["rev-parse", "--show-toplevel"], env=env)
    if top_proc.returncode != 0:
        errors.append(
            _error(
                "git_repo_error",
                "unable to locate Git repository root for commit verification",
                source=source,
            )
        )
        return None, errors

    git_root = Path(top_proc.stdout.decode("utf-8", errors="replace").strip()).resolve()
    if repo_root is not None and git_root != repo_root.resolve():
        errors.append(
            _error(
                "git_repo_error",
                f"repo_root ({repo_root.resolve()}) differs from Git toplevel ({git_root})",
                source=source,
            )
        )
        return None, errors

    try:
        rel_posix = _verify_no_symlinks_under(git_root, file_path)
    except _PathOutsideRootError as exc:
        errors.append(_error("path_outside_root", str(exc), source=source))
        return None, errors
    except (OSError, _UnsafePathError, ValueError) as exc:
        errors.append(_error("unsafe_path", str(exc), source=source))
        return None, errors

    rev_proc = _run_git(git_root, ["rev-parse", "--verify", f"{commit_ref}^{{commit}}"], env=env)
    if rev_proc.returncode != 0:
        errors.append(
            _error(
                "git_commit_not_found",
                f"unable to resolve Git commit {commit_ref!r}",
                source=source,
            )
        )
        return None, errors
    target_commit = rev_proc.stdout.decode("ascii", errors="replace").strip()
    if COMMIT_SHA_RE.fullmatch(target_commit) is None:
        errors.append(
            _error(
                "git_commit_not_found",
                f"resolved commit reference is not a valid 40-hex SHA: {target_commit!r}",
                source=source,
            )
        )
        return None, errors

    show_proc = _run_git(git_root, ["show", f"{target_commit}:{rel_posix}"], env=env)
    if show_proc.returncode != 0:
        errors.append(
            _error(
                "git_untracked_file",
                f"file {rel_posix} is not tracked at commit {target_commit}",
                source=source,
            )
        )
        return None, errors

    committed_bytes = show_proc.stdout
    if committed_bytes != raw_bytes:
        errors.append(
            _error(
                "git_working_tree_drift",
                f"working-tree bytes of {rel_posix} differ from committed blob at {target_commit}",
                source=source,
            )
        )

    if commit_ref == "HEAD":
        index_proc = _run_git(git_root, ["show", f":{rel_posix}"], env=env)
        if index_proc.returncode != 0 or index_proc.stdout != committed_bytes:
            errors.append(
                _error(
                    "git_working_tree_drift",
                    f"staged index bytes of {rel_posix} differ from HEAD:{rel_posix}",
                    source=source,
                )
            )

    log_proc = _run_git(
        git_root,
        # The commit of the first-parent chain that brought the file, not one inside a branch.
        ["log", "--first-parent", "-n", "1", "--format=%H%n%ct", target_commit, "--", rel_posix],
        env=env,
    )
    if log_proc.returncode != 0:
        errors.append(
            _error(
                "git_commit_not_found",
                f"unable to resolve latest modifying commit for {rel_posix}",
                source=source,
            )
        )
        return None, errors
    lines = log_proc.stdout.decode("ascii", errors="replace").strip().splitlines()
    if len(lines) != 2 or COMMIT_SHA_RE.fullmatch(lines[0]) is None:
        errors.append(
            _error(
                "git_commit_not_found",
                f"no modifying commit found for {rel_posix} at/before {target_commit}",
                source=source,
            )
        )
        return None, errors

    modifying_commit = lines[0]
    try:
        committer_unix = int(lines[1])
    except ValueError:
        errors.append(
            _error(
                "git_commit_not_found",
                f"invalid committer timestamp for commit {modifying_commit}",
                source=source,
            )
        )
        return None, errors

    approval: owner_approval.Approval | None = None
    try:
        approval = owner_approval.verify_file(git_root, target_commit, rel_posix)
    except owner_approval.ApprovalError as exc:
        errors.append(_error(exc.code, exc.message, source=source))
    if approval is not None and auth_dt > parse_iso_utc(approval.effective_at):
        errors.append(
            _error(
                "authorized_at_after_approval",
                f"authorized_at_utc ({authorized_at_utc}) is later than the owner approval ({approval.effective_at})",
                field="authorized_at_utc",
                source=source,
            )
        )

    committer_dt = datetime.fromtimestamp(committer_unix, tz=timezone.utc)
    committer_iso = committer_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    if auth_dt > committer_dt:
        errors.append(
            _error(
                "authorized_at_after_commit",
                f"authorized_at_utc ({authorized_at_utc}) is later than commit timestamp ({committer_iso}) on {modifying_commit}",
                field="authorized_at_utc",
                source=source,
            )
        )

    git_info = {
        "target_commit": target_commit,
        "modifying_commit": modifying_commit,
        "committer_timestamp_utc": committer_iso,
        "approval": None if approval is None else approval.as_dict(),
    }
    return git_info, errors


def _read_repo_file(root: Path, rel: str) -> bytes | None:
    """Bytes of a regular file under root, None if absent; symlinks are refused."""
    path = root / rel
    if not os.path.lexists(path):
        return None
    _verify_no_symlinks_under(root, path)
    return _read_regular_file(path)


def _git_blob(root: Path, commit: str, rel: str) -> bytes | None:
    if not commit or commit.startswith("-"):
        return None
    proc = _run_git(root, ["show", f"{commit}:{rel}"])
    return proc.stdout if proc.returncode == 0 else None


def _absent_at(root: Path, commit: str, rel: str) -> bool:
    """Whether the commit was listed and has no such path; a failed git call says nothing."""
    if not commit or commit.startswith("-"):
        return False
    proc = _run_git(root, ["ls-tree", "--full-tree", "--name-only", commit, "--", rel])
    return proc.returncode == 0 and not proc.stdout.strip()


def _read_source(root: Path, rel: str, commit: str | None) -> bytes | None:
    """A source file under root. With a commit, the working tree must hold the committed bytes."""
    raw = _read_repo_file(root, rel)
    if commit is None:
        return raw
    blob = _git_blob(root, commit, rel)
    if blob == raw:
        return raw
    if blob is None:
        raise _SourceError("git_untracked_file", f"{rel} is not tracked at {commit}")
    raise _SourceError("git_working_tree_drift", f"working-tree bytes of {rel} differ from {commit}")


def _snapshot_location(doc: Mapping[str, Any]) -> tuple[str, tuple[str, ...]] | None:
    """(repository file, keys down to the snapshot) for the snapshot a file cites."""
    line, reg_id = doc.get("budget_line"), doc.get("registration_id")
    rule = BUDGET_LINE_RULES.get(line) if type(line) is str else None
    if rule is None or not rule.requires_price_snapshot:
        return None
    if not rule.requires_registration_id:
        sha = doc.get("price_snapshot_sha256")
        return (f"{PRICE_SNAPSHOT_DIR}/{sha}.json", ()) if is_valid_sha256(sha) else None
    if not is_valid_registration_id(reg_id):
        return None
    if line in GATE0_BUDGET_LINES:
        return f"eval/gate0/{reg_id}/registration.json", ("cost_metric", "price_snapshot")
    if line == "B-14":
        return f"eval/registrations/{reg_id}.json", ("price_snapshot",)
    return f"eval/registrations/{reg_id}.json", ("cost_metric", "price_snapshot")


def _snapshot_from(raw: bytes, rel: str, keys: Sequence[str], reg_id: Any) -> tuple[int, int, str]:
    try:
        data = parse_strict_json(raw)
        if not keys:
            entry = _price_entry(data)
            # A content-addressed file: its name and its bytes are both the JCS digest.
            if hashlib.sha256(raw).hexdigest() != PurePosixPath(rel).stem or entry[2] != PurePosixPath(rel).stem:
                raise ValueError("file name, file bytes and JCS bytes must have one SHA-256")
            return entry
        if isinstance(data, dict) and data.get("schema") == META_SUPPLEMENT_SCHEMA:
            raise _SourceError(
                "supplement_registration_not_authorizable",
                "a supplementary (rerun) registration may not have an authorization (plan2:RV-124)",
            )
        if not isinstance(data, dict) or data.get("registration_id") != reg_id:
            raise ValueError(f"registration_id differs from {reg_id!r}")
        for key in keys:
            if not isinstance(data, dict) or key not in data:
                raise ValueError(f"no {'.'.join(keys)}")
            data = data[key]
        return _price_entry(data)
    except _SourceError:
        raise
    except (UnicodeDecodeError, ValueError, TypeError) as exc:
        code = "invalid_price_snapshot" if not keys else "invalid_registration_file"
        raise _SourceError(code, f"{rel}: {exc}") from exc


def _snapshot_digest_then(
    raw: bytes, location: tuple[str, Sequence[str]], reg_id: Any, doc: Mapping[str, Any],
    others: Sequence[Mapping[str, Any]], *, root: Path, commit: str,
) -> str | None:
    """Digest the price source gave at a commit, None when it gave none.

    The source of a B-14 rerun is the registration it supplements. Where the
    supplement cannot be read now, location names the supplement itself.
    """
    rel, keys = location
    try:
        return _snapshot_from(raw, rel, keys, reg_id)[2]
    except _SourceError as exc:
        if exc.code != "supplement_registration_not_authorizable" or doc.get("budget_line") != "B-14":
            return None
    supplements = parse_strict_json(raw).get("supplements")
    if not is_valid_sha256(supplements):
        return None
    for other in others:
        name = other.get("registration_id")
        if other.get("budget_line") != "B-14" or not is_valid_registration_id(name):
            continue
        rel = f"eval/registrations/{name}.json"
        blob = _git_blob(root, commit, rel)
        if blob is None:
            continue
        try:
            if _digest_of_json(parse_strict_json(blob)) != supplements:
                continue
            return _snapshot_from(blob, rel, ("price_snapshot",), name)[2]
        except (_SourceError, UnicodeDecodeError, ValueError, TypeError):
            continue
    return None


def _registered_attempt_bound(
    root: Path, commit: str | None, entries: Sequence[tuple[str, Any]]
) -> int | None:
    """max_attempts_M of the registration the first B-01 authorization serves.

    With a commit, the registration that came in with that authorization bounds it
    too: a value raised or written afterwards admits nothing.
    """
    firsts = [
        (label, doc) for label, doc in entries
        if isinstance(doc, dict) and doc.get("budget_line") == "B-01" and _seq_of(doc) == 1
    ]
    found = [doc.get("registration_id") for _, doc in firsts]
    if not all(type(value) is str for value in found):
        return None  # the document check refuses such a file
    ids = set(found)
    if len(ids) != 1:
        return None
    reg_id = ids.pop()
    if not is_valid_registration_id(reg_id):
        return None
    rel = f"eval/gate0/{reg_id}/registration.json"
    try:
        raws = [_read_source(root, rel, commit)]
        for path, _ in firsts if commit is not None else ():
            if path is None:
                continue  # outside the repository: no commit brought it in
            proc = _run_git(root, ["log", "--first-parent", "-n", "1", "--format=%H", commit, "--", path])
            entered = proc.stdout.decode("ascii", errors="replace").strip()
            if proc.returncode == 0 and entered:
                raws.append(_git_blob(root, entered, rel))
                continue
            # Only a file that is not committed yet has no such commit.
            listed = _run_git(root, ["ls-tree", "--name-only", commit, "--", path])
            if listed.returncode != 0 or listed.stdout.strip():
                return None
    except (OSError, ValueError):
        return None
    bounds = [_attempt_bound_in(raw, reg_id) for raw in raws]
    return None if None in bounds else min(bounds)


def _attempt_bound_in(raw: bytes | None, reg_id: str) -> int | None:
    try:
        data = None if raw is None else parse_strict_json(raw)
    except (UnicodeDecodeError, ValueError, TypeError):
        return None
    if not isinstance(data, dict) or data.get("registration_id") != reg_id:
        return None
    bound = data.get("max_attempts_M")
    return bound if is_exact_int(bound) and 1 <= bound <= MAX_GATE0_ATTEMPTS else None


def _committed_authorization_paths(root: Path, commit: str) -> list[str] | None:
    """The authorization files of the commit; None, never empty, where they cannot be listed."""
    if commit.startswith("-"):
        return None
    proc = _run_git(root, ["ls-tree", "-r", "-z", "--name-only", commit, "--", "eval/budget", "eval/gate0"])
    if proc.returncode != 0:
        return None
    found = []
    for name in proc.stdout.decode("utf-8", errors="replace").split("\0"):
        leaf = name.rsplit("/", 1)[-1]
        if name.endswith(".json") and (name.startswith("eval/budget/") or leaf.startswith("budget-auth-")):
            found.append(name)
    return found


def _correction_target_failures(rows: Sequence[Mapping[str, Any]]) -> list[str]:
    """A correction row points at an earlier row of its arm run and attempt and repeats its other keys."""
    seen: dict[tuple[str, int, int], Mapping[str, Any]] = {}
    failures: list[str] = []
    for record in rows:
        arm, attempt, number = record["arm_run_id"], record["attempt_no"], record["request_seq"]
        target = record.get("corrects_request_seq")
        original = seen.get((arm, attempt, target)) if target is not None and target < number else None
        if target is not None and original is None:
            failures.append(f"correction_target_invalid: corrects_request_seq {target} of {arm} names no earlier row of that arm run and attempt")
        elif original is not None:
            # Only an http_error row is made up as a completed one.
            wanted = (original["settled_by"], original["terminal_reason"])
            if original["terminal_reason"] == "http_error":
                wanted = ("usage", "completed")
            if (record["authorization_seq"], record["part"], record["settled_by"], record["terminal_reason"]) != (
                original["authorization_seq"], original["part"], *wanted
            ):
                failures.append(f"correction_key_mismatch: correction row {number} of {arm} does not repeat the other keys of row {target}")
        seen[(arm, attempt, number)] = record
    return failures


def _row_key_failures(arm: str, found: Sequence[Mapping[str, Any]]) -> list[str]:
    """What no later row could undo in one arm run; a gap in request_seq can still be filled."""
    failures: list[str] = []
    if len({r["request_seq"] for r in found}) != len(found):
        failures.append(f"(arm_run_id, request_seq) repeats for {arm}")
    if len({r["attempt_no"] for r in found}) != 1:
        failures.append(f"rows of {arm} carry different attempt_no")
    return failures


def dispatch_integrity_failures(rows: Sequence[Mapping[str, Any]], known_seqs: set[int]) -> list[str]:
    """What a whole dispatches.jsonl must satisfy, whatever authorization is checked."""
    failures: list[str] = []
    arms: dict[str, list[Mapping[str, Any]]] = {}
    for record in rows:
        arms.setdefault(record["arm_run_id"], []).append(record)
    for arm, found in sorted(arms.items()):
        failures.extend(_row_key_failures(arm, found))
        numbers = sorted(r["request_seq"] for r in found)
        if len(set(numbers)) == len(numbers) and numbers != list(range(len(numbers))):
            failures.append(f"request_seq of {arm} does not run 0..{len(numbers) - 1}")
    failures.extend(_correction_target_failures(rows))
    unknown = sorted({r["authorization_seq"] for r in rows} - known_seqs)
    if unknown:
        failures.append(f"authorization_seq {unknown} has no authorization file for this directory")
    return failures


def _series_record_errors(
    members: Sequence[tuple[str, Mapping[str, Any]]],
    targets: Sequence[str],
    *,
    root: Path | None,
    commit: str | None,
    git_infos: Mapping[str, Mapping[str, Any] | None],
) -> tuple[dict[str, list[dict[str, Any]]], set[str], bool]:
    """Check the dispatch records of one executor-plane series.

    Returns errors per target, the targets whose prior totals were recomputed, and
    whether any record file was read.
    """
    errors: dict[str, list[dict[str, Any]]] = {label: [] for label in targets}
    recomputed: set[str] = set()
    by_seq = {doc["authorization_seq"]: doc for _, doc in members}

    def fail(label: str, code: str, message: str) -> None:
        errors[label].append(_error(code, message, source=label))

    if root is None:
        for label, doc in members:
            if label in errors and doc["authorization_seq"] > 1:
                fail(label, "dispatch_records_missing", "pass --repo-root so the dispatch records can be read")
        return errors, recomputed, False
    if len(by_seq) != len(members):
        return errors, recomputed, False  # refused as single_effective

    directories: dict[int, str] = {}
    for _, doc in members:
        try:
            directories[doc["authorization_seq"]] = dispatch_directory(
                doc["budget_line"], doc.get("registration_id")
            )
        except ValueError:
            continue  # the document check reports the registration_id

    files: dict[str, list[dict[str, Any]]] = {}
    broken: list[tuple[str, str]] = []
    for directory in sorted(set(directories.values())):
        rel = f"{directory}/{DISPATCH_FILE_NAME}"
        try:
            raw = _read_source(root, rel, commit)
            if raw is None:
                continue
            rows = parse_dispatch_records(raw)
        except _SourceError as exc:
            broken.append((exc.code, str(exc)))
            continue
        except _UnsafePathError as exc:
            broken.append(("unsafe_path", str(exc)))
            continue
        except (OSError, ValueError) as exc:
            broken.append(("invalid_dispatch_record", f"{rel}: {exc}"))
            continue
        known = {seq for seq, where in directories.items() if where == directory}
        found = dispatch_integrity_failures(rows, known)
        broken.extend(("invalid_dispatch_record", f"{rel}: {message}") for message in found)
        files[directory] = rows
    for label in errors:
        for code, message in broken:
            fail(label, code, message)
    if broken:
        return errors, recomputed, True
    # A row may not be rewritten once on main: its part name is checked when it enters.
    for rows in files.values():
        for record in rows:
            owner = by_seq.get(record["authorization_seq"])
            if owner is None:
                continue
            names = _part_amounts(owner.get("parts"))
            if record["part"] not in names if names else record["part"] is not None:
                broken.append((
                    "part_not_in_authorization",
                    f"a row of authorization_seq {record['authorization_seq']} names part "
                    f"{record['part']!r}, which that file does not have",
                ))
                break
    for label in errors:
        for code, message in broken:
            fail(label, code, message)
    if broken:
        return errors, recomputed, True

    for label, doc in members:
        seq = doc["authorization_seq"]
        if label not in errors or seq == 1 or not all(n in by_seq and n in directories for n in range(1, seq)):
            continue  # an incomplete chain is refused by the series check
        needed = sorted({directories[n] for n in range(1, seq)})
        absent = [d for d in needed if d not in files]
        if absent:
            fail(label, "dispatch_records_missing", f"{absent[0]}/{DISPATCH_FILE_NAME} is missing")
            continue
        git_info = git_infos.get(label)
        late = None
        for directory in needed if git_info is not None else ():
            rel = f"{directory}/{DISPATCH_FILE_NAME}"
            # The records were complete when the renewal itself was committed.
            then = _git_blob(root, git_info["modifying_commit"], rel)
            try:
                earlier = None if then is None else parse_dispatch_records(then)
            except ValueError:
                earlier = None

            def canonical(items: Sequence[Mapping[str, Any]]) -> list[str]:
                return sorted(json.dumps(r, sort_keys=True) for r in items if r["authorization_seq"] < seq)

            if earlier is None or canonical(earlier) != canonical(files[directory]):
                late = rel
                break
        if late is not None:
            fail(label, "dispatch_records_late", f"{late} did not hold the earlier rows when this authorization was committed")
            continue
        failures = prior_dispatch_failures(
            target_seq=seq,
            declared_settled=doc.get("prior_settled_usd_micros"),
            declared_open_reserve=doc.get("prior_open_reserve_usd_micros"),
            previous_file_settled=by_seq[seq - 1].get("prior_settled_usd_micros"),
            parts_by_seq={n: sorted(_part_amounts(by_seq[n].get("parts"))) for n in range(1, seq)},
            rows=[r for d in needed for r in files[d]],
            same_series=True,
        )
        for code, message in failures:
            fail(label, code, message)
        if all(code == "settled_below_previous" for code, _ in failures):
            recomputed.add(label)
    return errors, recomputed, bool(files)


def _unauthorized_record_errors(
    root: Path, commit: str | None, documents: Sequence[Any]
) -> list[dict[str, Any]]:
    """Spending records that no authorization file of the repository answers for.

    A row names the authorization that released its request and a reading the one
    it reads (section 4.4). Once on main neither can be removed, so one that has no
    such file is refused when it arrives. A records file without rows says nothing.
    """
    directories: set[str] = set()
    lines: set[str] = set()
    for doc in documents:
        line = doc.get("budget_line") if isinstance(doc, dict) else None
        if type(line) is not str or line not in BUDGET_LINE_RULES:
            continue
        lines.add(line)
        try:
            directories.add(dispatch_directory(line, doc.get("registration_id")))
        except ValueError:
            continue  # an engine-plane line, or a registration_id the document check reports
    found = []
    for dirpath, _, filenames in os.walk(root / "reports", followlinks=False):
        for name in filenames:
            rel = (Path(dirpath) / name).relative_to(root).as_posix()
            match = RECORD_PATH_RE.fullmatch(rel)
            if match is None:
                continue
            if rel.rsplit("/", 1)[0] in directories:
                continue
            if name == DISPATCH_FILE_NAME:
                try:
                    if _read_source(root, rel, commit) in (None, b""):
                        continue
                except (_SourceError, _UnsafePathError, OSError, ValueError):
                    pass  # records that cannot be read are not known to be empty
            elif match["line"] in lines:
                continue  # a reading is matched to its authorization with that line's files
            found.append(_error(
                "record_without_authorization",
                f"{rel} holds spending records that no authorization file of this repository answers for",
                source=rel,
            ))
    return sorted(found, key=lambda item: item["source"])


def _quiet_json(root: Path, rel: str, commit: str | None) -> tuple[bytes | None, Any]:
    """A repository JSON file for context; (None, None) when unusable. Its own checks report why."""
    try:
        raw = _read_source(root, rel, commit)
        return raw, None if raw is None else parse_strict_json(raw)
    except (_SourceError, OSError, UnicodeDecodeError, ValueError, TypeError):
        return None, None


def _arms_needed(data: Any, reg_id: str, line: str) -> int | None:
    """arms x clusters x k x c_cap of an L2 registration, None when it does not say so consistently."""
    if not isinstance(data, dict) or data.get("registration_id") != reg_id:
        return None
    arms, clusters, n, k, caps = (data.get(key) for key in ("arms", "clusters", "n", "k", "caps"))
    c_cap = caps.get("c_cap_usd_micros") if isinstance(caps, dict) else None
    if (
        not isinstance(arms, list)
        or not isinstance(clusters, list)
        or not all(is_exact_int(v) and v > 0 for v in (n, k, c_cap))
        or n != len(clusters)
        or c_cap % C_CAP_STEP_USD_MICROS
        or len(arms) * len(clusters) * k != L2_ARM_RUNS[line]
    ):
        return None
    return L2_ARM_RUNS[line] * c_cap


def _renewal_context(
    doc: Mapping[str, Any], others: Sequence[Mapping[str, Any]], *, root: Path | None, commit: str | None
) -> Renewal | None:
    """What a later file of one registration may hold, from the dispatch records and the registration."""
    if not same_registration_renewal(doc, others):
        return None
    line, reg_id, seq = doc["budget_line"], doc.get("registration_id"), doc["authorization_seq"]
    used: dict[str, int] | None = None
    main_started = False
    needed = None
    if root is not None:
        seqs = {
            other["authorization_seq"]
            for other in others
            if _series_key(other) == _series_key(doc)
            and (_seq_of(other) or seq) < seq
            and other.get("registration_id") == reg_id
        }
        try:
            raw = _read_source(root, f"{dispatch_directory(line, reg_id)}/{DISPATCH_FILE_NAME}", commit)
            if raw is not None:
                used = {}
                for record in parse_dispatch_records(raw):
                    if record["authorization_seq"] in seqs and record["part"] is not None:
                        used[record["part"]] = used.get(record["part"], 0) + record["settled_usd_micros"]
                        main_started = main_started or record["part"] == "main"
        except (_SourceError, OSError, ValueError):
            used, main_started = None, False  # the record check reports it
        if line in L2_ARM_RUNS and is_valid_registration_id(reg_id):
            needed = _arms_needed(_quiet_json(root, f"eval/registrations/{reg_id}.json", commit)[1], reg_id, line)
    return Renewal(used=used, main_started=main_started, arms_needed=needed)


def _supplement_context(
    doc: Mapping[str, Any], others: Sequence[Mapping[str, Any]], *, root: Path, commit: str | None
) -> tuple[Supplement | None, list[tuple[str, str]]]:
    """Read a B-14 authorization whose registration is a supplementary (rerun) one (plan2:D-121)."""
    reg_id, seq = doc.get("registration_id"), _seq_of(doc)
    if doc.get("budget_line") != "B-14" or seq is None or not is_valid_registration_id(reg_id):
        return None, []
    data = _quiet_json(root, f"eval/registrations/{reg_id}.json", commit)[1]
    if not isinstance(data, dict) or data.get("schema") != META_SUPPLEMENT_SCHEMA:
        return None, []

    def registration_of(other: Mapping[str, Any]) -> tuple[bytes | None, Any]:
        name = other.get("registration_id")
        if not is_valid_registration_id(name):
            return None, None
        return _quiet_json(root, f"eval/registrations/{name}.json", commit)

    earlier = sorted(
        (
            other for other in others
            if other.get("budget_line") == "B-14"
            and (_seq_of(other) or seq) < seq
            and other.get("registration_id") != reg_id
        ),
        key=lambda other: other["authorization_seq"],
    )
    original: Mapping[str, Any] | None = None
    registration: Any = None
    for other in earlier:
        raw, parsed = registration_of(other)
        # plan2:D-121: registration_sha256, the digest of the canonical (JCS) document.
        if raw is not None and data.get("supplements") == _digest_of_json(parsed) is not None:
            original, registration = other, parsed  # the last of a file and its corrections
    if original is None:
        return None, [(
            "supplement_registration_not_authorizable",
            "no earlier authorization of this series cites the registration file it supplements",
        )]

    failures: list[tuple[str, str]] = []
    invalid = "invalid_supplement_registration"
    stream, budget = data.get("stream"), data.get("budget")
    if (
        set(data) != SUPPLEMENT_KEYS
        or data["registration_id"] != reg_id
        or not isinstance(stream, dict)
        or set(stream) != SUPPLEMENT_STREAM_KEYS
        or not is_exact_int(stream["stream_seq"])
        or stream["stream_seq"] not in STREAMS
        or not isinstance(stream["billing_scopes"], dict)
        or set(stream["billing_scopes"]) != {*SEARCH_GROUPS, "meta"}
        or not all(is_valid_billing_scope(v) for v in stream["billing_scopes"].values())
        or not isinstance(budget, dict)
        or set(budget) != META_BUDGET_KEYS
        or budget["budget_line"] != "B-14"
        or not all(is_exact_int(budget[key]) and budget[key] >= 0 for key in META_BUDGET_KEYS - {"budget_line"})
    ):
        return None, [(invalid, f"eval/registrations/{reg_id}.json is not a complete supplementary registration")]
    if not isinstance(registration, dict) or registration.get("schema") != META_REGISTRATION_SCHEMA:
        return None, [(invalid, "only an original registration can be supplemented, not a rerun")]

    stream_seq = stream["stream_seq"]
    streams = registration.get("streams")
    replaced = [
        entry for entry in (streams if isinstance(streams, list) else ())
        if isinstance(entry, dict) and entry.get("stream_seq") == stream_seq
    ]
    old_trial = replaced[0].get("trial_id") if len(replaced) == 1 else None
    if type(old_trial) is not str or data["replaces_trial_id"] != old_trial or stream["trial_id"] == old_trial:
        failures.append((invalid, "replaces_trial_id must name the replaced stream's trial, with a new trial_id"))

    items: dict[str, set[Any]] = {"search": set(), "holdout_meta": set()}
    scoped = original.get("billing_scopes")
    for item in scoped if isinstance(scoped, list) else ():
        if isinstance(item, dict) and type(item.get("part")) is str and item["part"] in items:
            amount = item.get("limit_usd_micros")
            items[item["part"]].add(amount if is_exact_int(amount) else None)
    if not all(len(found) == 1 and None not in found for found in items.values()):
        return None, [(invalid, "the original authorization has no single item limit per part")]
    limits = {part: found.pop() for part, found in items.items()}
    if (
        budget["per_group_micros"] != limits["search"]
        or budget["per_stream_meta_micros"] != limits["holdout_meta"]
        or budget["search_micros"] != 3 * budget["per_group_micros"]
        or budget["holdout_meta_micros"] != budget["per_stream_meta_micros"]
    ):
        failures.append(("registration_budget_mismatch", "a rerun budget repeats the original item limits"))

    for other in earlier:
        parsed = registration_of(other)[1]
        if (
            isinstance(parsed, dict)
            and parsed.get("schema") == META_SUPPLEMENT_SCHEMA
            and parsed.get("supplements") == data["supplements"]
            and isinstance(parsed.get("stream"), dict)
            and parsed["stream"].get("stream_seq") == stream_seq
        ):
            failures.append(("supplement_stream_reused", "each stream position may be rerun once"))
            break

    names = stream["billing_scopes"]
    scopes = {("search", stream_seq, group): names[group] for group in SEARCH_GROUPS}
    scopes[("holdout_meta", stream_seq, None)] = names["meta"]
    return (
        Supplement(
            scopes=scopes,
            item_limits=limits,
            original_registration_id=original["registration_id"],
            price_snapshot_sha256=original.get("price_snapshot_sha256"),
        ),
        failures,
    )


def parse_ledger_readout(raw: bytes) -> dict[str, Any]:
    """Strict shape of one rsia.budget_ledger_readout.v1 file (plan2:D-121)."""
    data = parse_strict_json(raw)

    def amount(value: Any) -> bool:
        return is_exact_int(value) and value >= 0

    def text(value: Any) -> bool:
        return type(value) is str and value != ""

    def need(ok: bool, what: str) -> None:
        if not ok:
            raise ValueError(what)

    need(isinstance(data, dict) and set(data) == READOUT_KEYS, f"exactly the keys {sorted(READOUT_KEYS)}")
    need(data["schema"] == READOUT_SCHEMA, f"schema must equal {READOUT_SCHEMA!r}")
    need(text(data["budget_line"]), "budget_line")
    need(is_exact_int(data["authorization_seq"]) and data["authorization_seq"] >= 1, "authorization_seq")
    need(is_valid_sha256(data["authorization_sha256"]), "authorization_sha256")
    need(parse_iso_utc(data["read_at_utc"]) is not None, "read_at_utc")
    need(amount(data["settled_usd_micros"]) and amount(data["open_reserve_usd_micros"]), "totals")
    need(isinstance(data["roots"], list), "roots must be an array")
    for root in data["roots"]:
        need(isinstance(root, dict) and set(root) == ROOT_KEYS, f"each root has exactly {sorted(ROOT_KEYS)}")
        need(is_valid_billing_scope(root["billing_scope"]), "billing_scope")
        need(isinstance(root["open_calls"], list), "open_calls must be an array")
        if root["basis"] == "full_limit":
            need(text(root["unreadable_reason"]), "full_limit needs unreadable_reason")
            need(amount(root["full_limit_counted_micros"]), "full_limit_counted_micros")
            need(all(root[key] is None for key in ROOT_LEDGER_KEYS) and not root["open_calls"],
                 "a full_limit root carries no ledger values")
            continue
        need(root["basis"] == "ledger", "basis is ledger or full_limit")
        need(root["unreadable_reason"] is None and root["full_limit_counted_micros"] is None,
             "a ledger root has null unreadable_reason and full_limit_counted_micros")
        identity = root["ledger"]
        need(isinstance(identity, dict) and set(identity) == LEDGER_ID_KEYS, "ledger identity keys")
        need(text(identity["namespace"]) and text(identity["engine_git_sha"]), "ledger identity")
        need(identity["audit_genesis_digest"] is None or is_valid_sha256(identity["audit_genesis_digest"]),
             "audit_genesis_digest")
        for key in ("as_of_ms", "total_limit_micros", "per_call_cap_micros", "spent_micros",
                    "reserved_micros", "limit_amend_count"):
            need(amount(root[key]), f"{key} must be a non-negative integer")
        for key in ("root_budget_id", "currency", "pricing_version", "open_calls_anchor"):
            need(text(root[key]), f"{key} must be a non-empty string")
        need(type(root["stopped"]) is bool, "stopped must be a boolean")
        for call in root["open_calls"]:
            need(isinstance(call, dict) and set(call) == OPEN_CALL_KEYS, f"each call has exactly {sorted(OPEN_CALL_KEYS)}")
            need(call["call_id"] is None or text(call["call_id"]), "call_id")
            need(type(call["state"]) is str and call["state"] in CALL_STATES, "call state")
            need(amount(call["reserved_micros"]), "call reserved_micros")
            need(call["actual_cost_micros"] is None or amount(call["actual_cost_micros"]), "actual_cost_micros")
    return data


def _authorized_scopes(doc: Mapping[str, Any]) -> dict[str, int] | None:
    """billing_scope -> limit of one engine-plane authorization."""
    if doc.get("budget_line") == "B-14":
        items = doc.get("billing_scopes")
        if not isinstance(items, list) or not all(
            isinstance(i, dict) and type(i.get("billing_scope")) is str and is_exact_int(i.get("limit_usd_micros"))
            for i in items
        ):
            return None
        found = {i["billing_scope"]: i["limit_usd_micros"] for i in items}
        return found if len(found) == len(items) else None
    scope, limit = doc.get("billing_scope"), doc.get("limit_usd_micros")
    return {scope: limit} if type(scope) is str and is_exact_int(limit) else None


def ledger_readout_failures(
    readout: Mapping[str, Any], doc: Mapping[str, Any], sha256_hex: str | None
) -> tuple[list[tuple[str, str]], int, int, list[dict[str, str]]]:
    """Check a parsed reading against the authorization it reads and recompute its two totals.

    Returns the failures, settled, open reserve and the roots counted at their full limit.
    """
    failures: list[tuple[str, str]] = []

    def fail(code: str, message: str) -> None:
        failures.append((code, message))

    line, seq = doc.get("budget_line"), doc.get("authorization_seq")
    if (readout["budget_line"], readout["authorization_seq"]) != (line, seq) or readout["authorization_sha256"] != sha256_hex:
        fail("ledger_readout_mismatch", f"the reading does not name {line} authorization_seq {seq} and its bytes")
    limits = _authorized_scopes(doc)
    names = [root["billing_scope"] for root in readout["roots"]]
    if limits is None or sorted(names) != sorted(limits):
        fail("ledger_scope_mismatch", "roots must be exactly the billing scopes of that authorization, once each")
        return failures, 0, 0, []
    settled = open_reserve = 0
    full: list[dict[str, str]] = []
    call_ids: set[str] = set()
    for root in readout["roots"]:
        scope, limit = root["billing_scope"], limits[root["billing_scope"]]
        if root["basis"] == "full_limit":
            if root["full_limit_counted_micros"] < limit:
                fail("ledger_full_limit_too_low", f"{scope}: an unreadable root counts at least its full limit {limit}")
            open_reserve += root["full_limit_counted_micros"]
            full.append({"billing_scope": scope, "unreadable_reason": root["unreadable_reason"]})
            continue
        if root["stopped"] is not True:
            fail("ledger_root_not_stopped", f"{scope}: a root is read only after it stopped")
        if root["currency"] != "USD":
            fail("ledger_currency", f"{scope}: currency must be USD")
        unsettled = [c for c in root["open_calls"] if c["state"] in UNSETTLED_CALL_STATES]
        if sum(c["reserved_micros"] for c in unsettled) != root["reserved_micros"]:
            fail("ledger_open_calls", f"{scope}: unsettled calls do not add up to reserved_micros")
        for call in root["open_calls"]:
            call_id = call["call_id"]
            if call_id is None:
                if line != "B-14":
                    fail("ledger_open_calls", f"{scope}: only B-14 readings may leave call_id null")
                continue
            if call_id in call_ids:
                fail("ledger_open_calls", f"{scope}: a call_id repeats")
            call_ids.add(call_id)
            if line == "B-14" and call_id.startswith(HOLDOUT_CALL_PREFIX):
                fail("ledger_open_calls", f"{scope}: a B-14 reading writes null for holdout call ids")
        gap = limit - root["total_limit_micros"]
        if gap < 0:
            fail("ledger_limit_above_authorization", f"{scope}: the root limit exceeds the authorized {limit}")
        settled += root["spent_micros"]
        open_reserve += sum(
            max(c["reserved_micros"], c["actual_cost_micros"] or 0) for c in unsettled
        ) + max(0, min(gap, root["limit_amend_count"] * SMOKE_ROOT_BOUND_USD_MICROS))
    if (readout["settled_usd_micros"], readout["open_reserve_usd_micros"]) != (settled, open_reserve):
        fail("ledger_readout_totals", f"the reading adds up to settled {settled} and open reserve {open_reserve}")
    return failures, settled, open_reserve, full


@dataclass
class _LedgerResult:
    failures: list[tuple[str, str]]
    full_limit_roots: list[dict[str, str]]
    # (reading path, its bytes, label of the authorization committed next after the one it reads)
    readings: list[tuple[str, bytes, str]]


def readout_path(budget_line: str, authorization_seq: int) -> str:
    return f"reports/budget/{budget_line}/ledger-readout-s{authorization_seq}.json"


def _ledger_recompute(
    label: str,
    members: Sequence[tuple[str, Mapping[str, Any]]],
    digests: Mapping[str, str | None],
    *,
    root: Path,
    commit: str | None,
) -> _LedgerResult | None:
    """Recompute the earlier totals of one engine-plane file from the ledger readings.

    None when the series is not whole; the series check refuses that.
    """
    target = dict(members)[label]
    seq, line = target["authorization_seq"], target["budget_line"]
    chain = [(name, doc) for name, doc in members if doc["authorization_seq"] <= seq]
    # The length first: authorization_seq is the file's own claim and may be huge.
    if len(chain) != seq or sorted(doc["authorization_seq"] for _, doc in chain) != list(range(1, seq + 1)):
        return None
    result = _LedgerResult([], [], [])
    by_seq = {doc["authorization_seq"]: (name, doc) for name, doc in chain}
    settled = open_reserve = 0
    seen: set[str] = set()

    def fail(code: str, message: str) -> None:
        result.failures.append((code, message))

    groups = authorization_groups(chain)
    for index, group in enumerate(groups):
        # A file and its corrections are one; only the last of them is read.
        for _, doc in group[:-1]:
            rel = readout_path(line, doc["authorization_seq"])
            if os.path.lexists(root / rel):
                fail("ledger_readout_of_corrected_file", f"{rel}: a file that was read may not be corrected")
        if index == len(groups) - 1:
            continue  # the target's own group is not an earlier authorization
        name, doc = group[-1]
        k = doc["authorization_seq"]
        rel = readout_path(line, k)
        try:
            raw = _read_source(root, rel, commit)
            if raw is None:
                fail("ledger_readout_missing", f"{rel} is missing")
                continue
            readout = parse_ledger_readout(raw)
        except _SourceError as exc:
            fail(exc.code, str(exc))
            continue
        except (OSError, UnicodeDecodeError, ValueError, TypeError) as exc:
            fail("invalid_ledger_readout", f"{rel}: {exc}")
            continue
        found, part_settled, part_open, full = ledger_readout_failures(readout, doc, digests.get(name))
        for code, message in found:
            fail(code, f"{rel}: {message}")
        scopes = {r["billing_scope"] for r in readout["roots"]}
        if scopes & seen:
            fail("duplicate_billing_scope", f"{rel}: a billing scope appears in two readings")
        seen |= scopes
        settled += part_settled
        open_reserve += part_open
        result.full_limit_roots += full
        # Time and commit order are held against the file being checked; an earlier
        # file is held against its own readings when it is checked itself.
        read_at, authorized = parse_iso_utc(readout["read_at_utc"]), parse_iso_utc(target.get("authorized_at_utc"))
        if authorized is None or read_at > authorized:
            fail("ledger_readout_after_authorization", f"{rel} was read after this authorization was dated")
        result.readings.append((rel, raw, label))
    declared = (target.get("prior_settled_usd_micros"), target.get("prior_open_reserve_usd_micros"))
    if not result.failures and declared != (settled, open_reserve):
        fail("ledger_prior_totals", f"the ledger readings add up to settled {settled} and open reserve {open_reserve}")
    return result


def _entered_reading_failures(
    label: str,
    members: Sequence[tuple[str, Mapping[str, Any]]],
    digests: Mapping[str, str | None],
    *,
    root: Path,
    commit: str | None,
) -> list[tuple[str, str]]:
    """Check the reading of one engine-plane file, and that no reading lacks its file.

    A reading may not be changed once on main, so it is checked as soon as it is
    there, whether or not a later authorization uses it yet.
    """
    target = dict(members)[label]
    seq, line = target["authorization_seq"], target["budget_line"]
    failures: list[tuple[str, str]] = []
    directory = root / "reports/budget" / line
    names = sorted(os.listdir(directory)) if directory.is_dir() else []
    known = {str(doc["authorization_seq"]) for _, doc in members}
    for name in names:
        match = READOUT_NAME_RE.fullmatch(name)
        if match and match[1] not in known:
            failures.append(("ledger_readout_mismatch", f"reports/budget/{line}/{name} reads no authorization file"))
    for group in authorization_groups(members):
        if group[-1][0] != label:
            continue  # a corrected file has no reading of its own; that is checked with the series
        rel = readout_path(line, seq)
        try:
            raw = _read_source(root, rel, commit)
            if raw is None:
                continue
            readout = parse_ledger_readout(raw)
        except _SourceError as exc:
            failures.append((exc.code, str(exc)))
            continue
        except (OSError, UnicodeDecodeError, ValueError, TypeError) as exc:
            failures.append(("invalid_ledger_readout", f"{rel}: {exc}"))
            continue
        found = ledger_readout_failures(readout, target, digests.get(label))[0]
        failures.extend((code, f"{rel}: {message}") for code, message in found)
    return failures


# An authorization path named anywhere in a comment; _canonical_mention sorts out the rest.
_MENTION_RE = re.compile(r"eval/(?:budget|gate0)/[A-Za-z0-9._/-]*\.json", re.IGNORECASE)


def _canonical_mention(path: str) -> str | None:
    """The path if an authorization file can be stored there, else None."""
    lowered = path.lower()
    for rule in BUDGET_LINE_RULES.values():
        if rule.canonical_filename is not None:
            stem = re.escape(f"eval/budget/{rule.canonical_filename.removesuffix('.json')}")
            if re.fullmatch(rf"{stem}(?:-s(?:[2-9]|[1-9][0-9]+))?\.json", lowered):
                return lowered
    match = re.fullmatch(
        r"(?i:eval/gate0)/([^/]+)/(?i:budget-auth-gate0)-\1(?:-s(?:[2-9]|[1-9][0-9]+))?(?i:\.json)", path
    )
    return path if match and is_valid_registration_id(match[1]) else None


def _paths_missing_from_main(root: Path, main_commit: str) -> list[str]:
    """Authorization paths the owner made a statement about and this checkout's main lacks.

    Such a main is older than the statement, or the file was taken away. Either
    way it cannot say which file of that budget line is the newest (plan2:D-79).
    A statement is an approval, a revocation, or a mistyped one of either.
    """
    named: set[str] = set()
    for item in owner_approval.owner_comments():
        for found in _MENTION_RE.findall(item.body):
            path = _canonical_mention(found)
            if path is not None and owner_approval._concerns(item.body, path):
                named.add(path)
    if not named:
        return []
    listed = _run_git(root, ["ls-tree", "-r", "-z", "--full-tree", "--name-only", main_commit])
    if listed.returncode != 0:
        raise owner_approval.ApprovalError("git_history_error", "the files of main cannot be listed")
    held = {name.lower() for name in listed.stdout.decode("utf-8", errors="replace").split("\0")}
    return sorted(path for path in named if path.lower() not in held)


def _github_main_head() -> str:
    """The commit that main is at on GitHub; anything but a clear answer raises."""
    def unread(reason: str) -> owner_approval.ApprovalError:
        return owner_approval.ApprovalError(
            "main_head_unavailable", f"the head of main cannot be read from GitHub: {reason}"
        )

    endpoint = f"repos/{owner_approval.REPOSITORY}/git/ref/heads/main"
    try:
        proc = owner_approval._run_gh(["api", "--hostname", "github.com", endpoint])
    except (OSError, subprocess.SubprocessError) as exc:
        raise unread(f"cannot run gh: {exc}") from exc
    if proc.returncode != 0:
        raise unread(proc.stderr.decode("utf-8", errors="replace").strip() or f"gh exit {proc.returncode}")
    try:
        data = parse_strict_json(proc.stdout)
    except (ValueError, RecursionError) as exc:
        raise unread(f"the answer is not JSON: {exc}") from exc
    target = data.get("object") if isinstance(data, dict) and data.get("ref") == "refs/heads/main" else None
    sha = target.get("sha") if isinstance(target, dict) and target.get("type") == "commit" else None
    if type(sha) is not str or COMMIT_SHA_RE.fullmatch(sha) is None:
        raise unread("the answer does not name the commit of refs/heads/main")
    return sha


def _main_head_error(main_commits: set[str], main_ref: str) -> dict[str, Any] | None:
    """Why main_ref of these commits cannot stand for main, or None if it is GitHub's head."""
    try:
        head = _github_main_head()
    except owner_approval.ApprovalError as exc:
        return _error(exc.code, exc.message)
    if main_commits == {head}:
        return None
    held = ", ".join(sorted(main_commits))
    return _error("main_ref_stale", f"{main_ref!r} is at {held}, but main on GitHub is at {head}; fetch main")


def _stale_main_errors(
    targets: Sequence[Mapping[str, Any]],
    file_results: Sequence[dict[str, Any]],
    collection_errors: list[dict[str, Any]],
    *,
    root: Path,
    main_commit: str,
    full_scan: bool,
) -> set[str]:
    """Refuse the files of each budget line about which the owner knows more than main does.

    Returns the results, by path, that this leaves without an effective file: the
    refused ones, or all of them where the statements could not be checked.
    """
    try:
        missing = _paths_missing_from_main(root, main_commit)
    except owner_approval.ApprovalError as exc:
        collection_errors.append(_error(exc.code, str(exc)))
        return {result["path"] for result in file_results}
    refused: set[str] = set()
    for path in missing:
        error = _error(
            "owner_statement_path_not_on_main",
            f"the owner made a statement about {path}, which main of this checkout does not have; "
            "fetch main, and if it is the head of main the owner deletes that comment",
            source=path,
        )
        lines = authorization_lines(path)
        hit = full_scan
        for target, result in zip(targets, file_results):
            if lines & authorization_lines(target["rel"]):
                result["errors"].append(dict(error, source=result["path"]))
                result["valid"] = False
                refused.add(result["path"])
                hit = True
        if hit:
            collection_errors.append(error)
    return refused


def _was_approved(root: Path, rel: str, digest: str) -> bool:
    """Whether the owner ever wrote a valid approval of these bytes, whatever was said later."""
    return any(
        owner_approval._concerns(item.body, rel)
        and owner_approval._refusal(root, item, "file", rel, {"digest": digest}) is None
        for item in owner_approval.owner_comments()
    )


def _gate0_t0(
    members: Sequence[tuple[str, Mapping[str, Any]]],
    digests: Mapping[str, str | None],
    git_infos: Mapping[str, Mapping[str, Any] | None],
    approval_codes: Mapping[str, set[str]],
    *,
    root: Path,
    trusted: bool,
) -> dict[str, Any]:
    """plan2:D-121: T0 is authorized_at_utc of the first B-01 file the owner ever approved.

    A deleted approval cannot be seen, so a date is given only when no earlier file
    lacks a visible approval. Otherwise the answer is undetermined and lists every
    file that may date T0; a reader takes the earliest of them.
    """

    def answer(status: str, path: str | None = None, at: Any = None, **more: Any) -> dict[str, Any]:
        return {"status": status, "path": path, "authorized_at_utc": at, **more}

    def order(item: tuple[str, Mapping[str, Any]]) -> tuple[bool, int, int]:
        attempt = _series_key(item[1])[1]
        return attempt is None, attempt or 0, item[1]["authorization_seq"]

    ordered = sorted(members, key=order)
    held: dict[tuple[str, int | None], list[int]] = {}
    for _, doc in ordered:
        held.setdefault(_series_key(doc), []).append(doc["authorization_seq"])
    if not trusted or any(seqs != list(range(1, len(seqs) + 1)) for seqs in held.values()):
        return answer("undetermined")
    unseen: list[dict[str, Any]] = []  # earlier files without a visible approval
    for label, doc in ordered:
        info = git_infos.get(label)
        approved = info is not None and info.get("approval") is not None
        if not approved:
            if info is None:
                return answer("undetermined")
            if approval_codes.get(label) != {"approval_missing"}:
                try:
                    approved = _was_approved(root, label, digests[label])
                except owner_approval.ApprovalError:
                    return answer("undetermined")
        candidate = {"path": label, "authorized_at_utc": doc.get("authorized_at_utc")}
        if not approved:
            unseen.append(candidate)
            continue
        if parse_iso_utc(doc.get("authorized_at_utc")) is None:
            return answer("undetermined")
        if unseen:
            return answer("undetermined", candidates=[*unseen, candidate])
        return answer("set", label, doc["authorized_at_utc"])
    return answer("not_set", not_checked=["deleted_approval_comments"])


T0_WINDOW = timedelta(days=14)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _t0_window_fault(t0: Mapping[str, Any] | None, now: datetime) -> str | None:
    """Why the 14-day check counted from the report's gate0_t0 does not pass; None if it does.

    An undetermined T0 counts from the earliest candidate. A T0 that is not set has
    not started the 14 days; a report without gate0_t0 says nothing and does not pass.
    """
    if t0 is None:
        return "the report has no gate0_t0"
    status = t0.get("status")
    if status == "not_set":
        return None
    if status == "set":
        dates = [t0.get("authorized_at_utc")]
    elif status == "undetermined":
        dates = [candidate.get("authorized_at_utc") for candidate in t0.get("candidates") or ()]
    else:
        return f"unknown gate0_t0 status {status!r}"
    if not dates:
        return "T0 is undetermined and there is no candidate to count from"
    parsed = [parse_iso_utc(value) for value in dates]
    if None in parsed:
        return "T0 may be a file without a date"
    if max(parsed) > now:
        return "authorized_at_utc is in the future"
    if now - min(parsed) >= T0_WINDOW:
        return f"14 days or more since {min(parsed):%Y-%m-%dT%H:%M:%SZ}; stop and report"
    return None


def _t0_not_started(report: Mapping[str, Any]) -> bool:
    """Whether a full scan at the head of main found no Gate 0 (B-01) authorization file at all.

    gate0_t0 is null then, and the 14 days have not started. A null for any other reason does not count.
    """
    history = report.get("history") or {}
    return (
        report["valid"] is True
        and history.get("commit_is_main_head") is True
        and history.get("main_is_github_head") is True
        and "gate0_t0" in report
        and report["gate0_t0"] is None
        and not any("B-01" in authorization_lines(entry["path"]) for entry in report["files"])
    )


def _never_approved_successors(
    groups: Mapping[Any, Sequence[tuple[str, Mapping[str, Any]]]],
    approval_codes: Mapping[str, set[str]],
    *,
    root: Path,
) -> dict[str, list[str]]:
    """Per series, the newest files about which the owner has said nothing at all.

    They do not yet close the approved file before them (plan2:D-79), which is then
    refused as successor_on_main: the totals of a newer file were taken after the
    older one stopped. A deleted approval comment also reads as silence. A revoked,
    edited or mistyped statement does not, and an engine-plane file that was already
    read has stopped for good.
    """
    found: dict[str, list[str]] = {}
    for key, members in groups.items():
        ordered = sorted(members, key=lambda item: item[1]["authorization_seq"])
        tail: list[str] = []
        while ordered and approval_codes.get(ordered[-1][0]) == {"approval_missing"}:
            tail.append(ordered.pop()[0])
        if not tail or not ordered:
            continue
        label, doc = ordered[-1]
        if key[0] in ENGINE_PLANE_LINES and os.path.lexists(root / readout_path(key[0], doc["authorization_seq"])):
            continue
        found[label] = tail[::-1]
    return found


def load_flagship_lines(
    repo_root: Path, commit: str | None, *, source: str | None = None
) -> tuple[frozenset[str], list[dict[str, Any]]]:
    """Lines whose flagship cap the plan2 manifest enables (plan2:RV-97).

    With a commit, its bytes are used and only after the owner approval check passes.
    Without one (offline), the working-tree list is read and no approval is checked;
    the result then says so.
    """
    if commit is not None:
        rev = _run_git(repo_root, ["rev-parse", "--verify", f"{commit}^{{commit}}"])
        if commit.startswith("-") or rev.returncode != 0:
            return frozenset(), []
        resolved = rev.stdout.decode("ascii", errors="replace").strip()
        raw = _git_blob(repo_root, resolved, FLAGSHIP_MANIFEST_PATH)
        if raw is None:
            return frozenset(), []
        try:
            owner_approval.verify_file(repo_root, resolved, FLAGSHIP_MANIFEST_PATH)
        except owner_approval.ApprovalError as exc:
            return frozenset(), [_error(exc.code, f"{FLAGSHIP_MANIFEST_PATH}: {exc.message}", source=source)]
    try:
        if commit is None:
            raw = _read_repo_file(repo_root, FLAGSHIP_MANIFEST_PATH)
            if raw is None:
                return frozenset(), []
        data = parse_strict_json(raw)
        lines = data.get(FLAGSHIP_MANIFEST_KEY, []) if isinstance(data, dict) else None
        if (
            not isinstance(lines, list)
            or not all(type(line) is str and line in FLAGSHIP_LINES for line in lines)
            or len(set(lines)) != len(lines)
        ):
            raise ValueError(f"{FLAGSHIP_MANIFEST_KEY} must list distinct lines among {sorted(FLAGSHIP_LINES)}")
    except (OSError, UnicodeDecodeError, ValueError, TypeError) as exc:
        return frozenset(), [_error("invalid_flagship_manifest", str(exc), source=source)]
    return frozenset(lines), []


def _needs_flagship(doc: Mapping[str, Any], price_snapshots: Mapping[str, tuple[int, int]]) -> bool:
    """True when a file only passes if the flagship cap is enabled for its line."""
    line, sha = doc.get("budget_line"), doc.get("price_snapshot_sha256")
    if type(line) is not str or line not in FLAGSHIP_LINES or type(sha) is not str:
        return False
    if price_snapshots.get(sha) != FLAGSHIP_TIER:
        return False
    amounts = [
        doc.get(key)
        for key in ("limit_usd_micros", "prior_settled_usd_micros", "prior_open_reserve_usd_micros")
    ]
    total = sum(v for v in amounts if is_exact_int(v) and v > 0)
    return total > BUDGET_LINE_RULES[line].cap_usd_micros


# Faults of a revoked, superseded file that say only what it could release and when.
# Anything not listed here refuses, as do all faults of identity, place in the series,
# billing scopes, part names, dispatch records and ledger readings.
SUPERSEDED_ORDER_FAULTS = frozenset({
    "authorized_at_after_commit", "price_source_late", "dispatch_records_late",
    "ledger_readout_late", "ledger_readout_after_authorization",
})
SUPERSEDED_VALUE_FAULTS = SUPERSEDED_ORDER_FAULTS | frozenset({
    "limit_exceeds_line_cap", "limit_non_positive", "cumulative_cap", "part_formula_mismatch",
    "part_limit_exceeds_cap", "part_limit_non_positive", "parts_sum_mismatch", "canary_part_mismatch",
    "registration_budget_mismatch", "billing_scope_split_mismatch", "supplement_limit_mismatch",
    "renewal_arms_capacity", "renewal_no_room", "renewal_remainder_negative",
    "prior_totals", "ledger_prior_totals", "settled_below_previous",
})
# A wrong price also prices what was spent, so these need a file that spent nothing.
SUPERSEDED_PRICE_FAULTS = frozenset({"price_snapshot_sha256_mismatch", "price_tier_unknown"})
# Of those, the ones that say a limit itself was written wrong: a rerun copies limits.
_WRONG_LIMIT_CODES = frozenset({
    "limit_exceeds_line_cap", "limit_non_positive", "part_formula_mismatch", "part_limit_exceeds_cap",
    "part_limit_non_positive", "parts_sum_mismatch", "canary_part_mismatch", "registration_budget_mismatch",
    "billing_scope_split_mismatch", "supplement_limit_mismatch",
})
# A file that keeps one of these may not stand as what a later total was compared with.
_WRONG_TOTAL_CODES = frozenset({"prior_totals", "ledger_prior_totals", "dispatch_records_late"})


@dataclass(frozen=True)
class _Usage:
    """What the committed records show about one file."""

    spent_usd_micros: int | None = None  # None: the records cannot say
    unused: bool = False  # no dispatch row at all, and both reading totals are 0
    checked: bool = True  # False: a corrected file, which has no reading of its own


def _file_usage(
    groups: Mapping[Any, Sequence[tuple[str, Mapping[str, Any]]]], *, root: Path | None, commit: str | None
) -> dict[str, _Usage]:
    found: dict[str, _Usage] = {}
    if root is None:
        return found
    for key, members in groups.items():
        if key[0] in ENGINE_PLANE_LINES:
            for group in authorization_groups(members):
                # A file that was read may not be corrected; the correction's own
                # authorization would collide with any scope the corrected file opened.
                found.update({name: _Usage(0, True, checked=False) for name, _ in group[:-1]})
                name, doc = group[-1]
                body = _quiet_json(root, readout_path(key[0], doc["authorization_seq"]), commit)[1]
                totals = [
                    body.get(field) if isinstance(body, dict) else None
                    for field in ("settled_usd_micros", "open_reserve_usd_micros")
                ]
                if all(map(is_exact_int, totals)):
                    found[name] = _Usage(sum(totals), totals == [0, 0])
            continue
        for name, doc in members:
            try:
                directory = dispatch_directory(key[0], doc.get("registration_id"))
                raw = _read_source(root, f"{directory}/{DISPATCH_FILE_NAME}", commit)
                rows = None if raw is None else parse_dispatch_records(raw)
            except (_SourceError, OSError, ValueError):
                continue
            if rows is not None:
                own = [r["settled_usd_micros"] for r in rows if r["authorization_seq"] == doc["authorization_seq"]]
                found[name] = _Usage(sum(own), not own)
    return found


def _limit_written_low(
    doc: Mapping[str, Any], *, root: Path, commit: str | None, series: Sequence[Mapping[str, Any]] = ()
) -> bool:
    """A limit below 1, or below what the referenced B-14 registration fixes.

    A rerun is also held to the item limits of the original authorization in series,
    whatever its own supplementary registration says.
    """
    total, parts = doc.get("limit_usd_micros"), _part_amounts(doc.get("parts"))
    scoped = doc.get("billing_scopes")
    items = [i for i in scoped if isinstance(i, dict)] if isinstance(scoped, list) else []
    amounts = [total, *parts.values(), *(i.get("limit_usd_micros") for i in items)]
    if any(is_exact_int(amount) and amount < 1 for amount in amounts):
        return True
    if doc.get("budget_line") != "B-14":
        return False  # no registration fixes the limits of the other engine lines
    reg_id = doc.get("registration_id")
    data = _quiet_json(root, f"eval/registrations/{reg_id}.json", commit)[1] if is_valid_registration_id(reg_id) else None
    if isinstance(data, dict) and data.get("schema") == META_SUPPLEMENT_SCHEMA:
        supplement = _supplement_context(doc, series, root=root, commit=commit)[0]
        if supplement is None:
            return True  # what the original authorization gives cannot be read
        budget = data.get("budget")
        least_item = dict(supplement.item_limits)
        if isinstance(budget, dict):
            for part, key in (("search", "per_group_micros"), ("holdout_meta", "per_stream_meta_micros")):
                if is_exact_int(budget.get(key)):
                    least_item[part] = max(least_item[part], budget[key])
        search, meta = 3 * least_item["search"], least_item["holdout_meta"]
        data = {"budget": {
            "budget_line": "B-14", "search_micros": search, "holdout_meta_micros": meta,
            "per_group_micros": least_item["search"], "per_stream_meta_micros": meta,
        }}
    budget = data.get("budget") if isinstance(data, dict) else None
    if not isinstance(budget, dict) or not all(is_exact_int(budget.get(k)) for k in META_BUDGET_KEYS - {"budget_line"}):
        return True  # what the registration fixes cannot be read
    fixed = [
        (total, budget["search_micros"] + budget["holdout_meta_micros"]),
        (parts.get("search"), budget["search_micros"]),
        (parts.get("holdout_meta"), budget["holdout_meta_micros"]),
    ]
    per_item = {"search": budget["per_group_micros"], "holdout_meta": budget["per_stream_meta_micros"]}
    fixed += [
        (i.get("limit_usd_micros"), per_item[i["part"]])
        for i in items if type(i.get("part")) is str and i["part"] in per_item
    ]
    return any(is_exact_int(value) and value < least for value, least in fixed)


def _low_limits_that_count(
    groups: Mapping[Any, Sequence[tuple[str, Mapping[str, Any]]]], *, root: Path | None, commit: str | None
) -> set[str]:
    """Engine-plane files whose low limit could have lowered what their reading counts.

    It could not when every root was counted from the ledger and no limit was ever
    amended. A file with no such reading stays refused.
    """
    found: set[str] = set()
    if root is None:
        return found
    for key, members in groups.items():
        if key[0] not in ENGINE_PLANE_LINES:
            continue
        for group in authorization_groups(members):
            for name, doc in group:
                if not _limit_written_low(doc, root=root, commit=commit, series=[d for _, d in members]):
                    continue
                body = None
                if name == group[-1][0]:
                    body = _quiet_json(root, readout_path(key[0], doc["authorization_seq"]), commit)[1]
                roots = body.get("roots") if isinstance(body, dict) else None
                if not isinstance(roots, list) or not roots or not all(
                    isinstance(r, dict) and r.get("basis") == "ledger" and r.get("limit_amend_count") == 0
                    for r in roots
                ):
                    found.add(name)
    return found


def _apply_superseded_approval(
    file_results: Sequence[dict[str, Any]],
    entries: Sequence[tuple[str, Any]],
    approval_errors: Mapping[str, list[dict[str, Any]]],
    named: set[str],
    collection_errors: list[dict[str, Any]],
    *,
    approvals_read: bool,
    usage: Mapping[str, _Usage],
    low_limits: set[str],
    supplemented: Mapping[str, str],
) -> list[dict[str, Any]]:
    """Report, rather than fail on, what no longer matters about a superseded file.

    A named file needs the file that superseded it to be named in the same run; an
    unnamed earlier file of a series is read against the whole series.

    The revocation of a revoked, superseded file is reported. Its faults of amount
    and order are too (superseded_faults), but only when the file that releases
    money now has no fault of its own and its earlier totals were recomputed: it can
    no longer be corrected in place. Without Git verification no revocation can be
    read and nothing is released, so those faults are listed for the same series.
    Returns the summary of the listed faults.
    """
    docs = dict(entries)
    by_path = {r["path"]: r for r in file_results}
    released = [r["path"] for r in file_results if r["effective"] is True and r["path"] in docs]
    effective = {_series_key(docs[path]): path for path in released}
    effective_named = {_series_key(docs[path]) for path in released if path in named}
    moot = ("authorized_at_after_commit", "price_source_late")

    def faults(path: str) -> list[dict[str, Any]]:
        own = by_path[path]["errors"]
        return own + [e for e in collection_errors if e.get("source") == path and e not in own]

    def drop(path: str, found: Sequence[Mapping[str, Any]]) -> None:
        result = by_path[path]
        result["errors"] = [e for e in result["errors"] if e not in found]
        result["valid"] = not result["errors"]
        collection_errors[:] = [e for e in collection_errors if e not in found]

    summary: list[dict[str, Any]] = []
    for key, top in effective.items():
        members = sorted(
            (p for p in by_path if _seq_of(docs.get(p)) is not None and _series_key(docs[p]) == key),
            key=lambda p: _seq_of(docs[p]),
        )
        held: dict[str, list[dict[str, Any]]] = {}
        unreadable: set[str] = set()  # never tolerated; a rerun may not copy from these either
        for path in members:
            if by_path[path]["effective"] is not False or _seq_of(docs[path]) >= _seq_of(docs[top]):
                continue
            if approvals_read and not approval_errors.get(path):
                continue
            if path in named and key not in effective_named:
                continue
            if path in low_limits:
                continue
            unused = usage.get(path, _Usage()).unused
            allowed = SUPERSEDED_VALUE_FAULTS | (SUPERSEDED_PRICE_FAULTS if unused else frozenset())
            if any(e["code"] == "registration_budget_invalid" for e in faults(path)):
                unreadable.add(path)
            found = [e for e in faults(path) if e["code"] in allowed]
            if found:
                held[path] = found

        # A lower total than a file whose own total was wrong is no fault of a later one.
        wrong = {p for p, found in held.items() if _WRONG_TOTAL_CODES & {e["code"] for e in found}}
        relieved: dict[str, list[dict[str, Any]]] = {}
        floor = 0
        below_wrong = False
        for path in members:
            total = docs[path].get("prior_settled_usd_micros")
            if path in wrong:
                below_wrong = True
                continue
            if not is_exact_int(total):
                continue
            if below_wrong and total >= floor and path not in held:
                relieved[path] = [e for e in faults(path) if e["code"] == "settled_below_previous"]
            floor = max(floor, total)

        codes = {e["code"] for e in faults(top) if e not in relieved.get(top, ())}
        clean = (
            not codes - {"successor_on_main"}
            and not approval_errors.get(top)
            and by_path[top]["prior_totals_source"] in ("dispatch_records", "ledger_readouts")
        )
        if not clean:
            continue
        for path, found in relieved.items():
            drop(path, found)
        for path, found in held.items():
            drop(path, found)
            by_path[path]["superseded_faults"] = found
            used = usage.get(path, _Usage())
            summary.append({
                "path": path,
                "codes": sorted({e["code"] for e in found}),
                # Null where no record can say, a corrected file among them: never a claimed 0.
                "spent_usd_micros": used.spent_usd_micros if used.checked else None,
                "not_checked": ["corrected_file_usage"] if not used.checked else [],
            })

        # A rerun repeats its original's item limits, so it may not copy a wrong one.
        for path in members:
            original = supplemented.get(path)
            if original is None:
                continue
            tainted = sorted(
                other for other in held.keys() | unreadable
                if docs[other].get("registration_id") == original
                and _seq_of(docs[other]) < _seq_of(docs[path])
                and (other in unreadable or _WRONG_LIMIT_CODES & {e["code"] for e in held[other]})
            )
            if tainted:
                by_path[path]["errors"].append(_error(
                    "supplement_registration_not_authorizable",
                    f"{tainted[0]} states a wrong limit; a rerun may not copy it",
                    source=path,
                ))
                by_path[path]["valid"] = False

    for result in file_results:
        path = result["path"]
        found = approval_errors.get(path)
        if not found:
            continue
        current = effective_named if path in named else effective
        if result["effective"] is False and _series_key(docs[path]) in current:
            listed = [e for e in result["superseded_faults"] if e["code"] in moot]
            listed += [e for e in result["errors"] if e["code"] in moot]
            result["superseded_approval"] = found + listed
            result["errors"] = [e for e in result["errors"] if e["code"] not in moot]
            result["valid"] = not result["errors"]
        else:
            result["errors"].extend(found)
            result["valid"] = False
    return sorted(summary, key=lambda item: item["path"])


def _annotate_series(
    entries: Sequence[tuple[str, Any]],
    file_results: list[dict[str, Any]],
    recomputed: frozenset[str] | set[str] = frozenset(),
    *,
    placed: set[str] | None = None,
    outsiders: set[str] | frozenset[str] = frozenset(),
) -> None:
    """Mark the effective file of each series and where its prior totals come from.

    Which file is effective is only known with the repository's files at hand:
    placed names the checked files that sit at their repository path, outsiders
    the checked files that are no authorization file of the repository.
    """
    groups = _series_groups(entries)
    docs = dict(entries)
    for result in file_results:
        doc = docs.get(result["path"])
        seq = _seq_of(doc)
        if seq is None or _series_key(doc) not in groups:
            continue
        seqs = [
            other["authorization_seq"] for name, other in groups[_series_key(doc)] if name not in outsiders
        ]
        if placed is not None and result["path"] in placed:
            result["effective"] = seq == max(seqs) and seqs.count(seq) == 1
        if seq == 1:
            result["prior_totals_source"] = "first"
        elif doc["budget_line"] in ENGINE_PLANE_LINES:
            result["prior_totals_source"] = "ledger_readouts" if result["path"] in recomputed else "unverified"
        else:
            result["prior_totals_source"] = (
                "dispatch_records" if result["path"] in recomputed else "unverified"
            )


def _inherit_member_errors(
    docs: Mapping[str, Any], file_results: Sequence[dict[str, Any]], named: set[str]
) -> None:
    """Put the faults of earlier files of a series on the named files that build on them.

    Naming one file then gives the verdict of naming its series or scanning the repository.
    """
    own = {r["path"]: list(r["errors"]) for r in file_results}
    for result in file_results:
        doc = docs.get(result["path"])
        seq = _seq_of(doc)
        if result["path"] not in named or seq is None:
            continue
        for member, errors in own.items():
            other = docs.get(member)
            if _seq_of(other) is None or _series_key(other) != _series_key(doc) or _seq_of(other) >= seq:
                continue
            result["errors"].extend(
                {**e, "source": result["path"], "message": f"{member}: {e['message']}"}
                for e in errors
                if e["code"] not in ("superseded_authorization", "successor_on_main")
            )
        result["valid"] = not result["errors"]


def _list_not_checked(
    result: dict[str, Any],
    *,
    git_checked: bool,
    records_read: bool = False,
    manifest: str | None = None,
    correction: bool = False,
) -> None:
    """Name what this result does not vouch for."""
    line = result["budget_line"]
    rule = BUDGET_LINE_RULES.get(line) if line is not None else None
    if rule is None:
        result["not_checked"] = ["content"]
        return
    git_info = result["git_commit"]
    found = ["approval_presence", "spend_against_limits"]
    if not git_checked or git_info is None:
        found.append("git_commit_binding")
    # A reported revocation is an approval comment that was read.
    if (git_info is None or git_info.get("approval") is None) and not result["superseded_approval"]:
        found.append("approval_comment")
    if rule.requires_exec_profile:
        found.append("exec_profile_sha256")
    if rule.requires_price_snapshot:
        if result["price_snapshot"] in (None, "not_checked"):
            found.append("price_snapshot")
        elif rule.requires_registration_id and result["price_snapshot"] == "matched_repository":
            found.append("registration_tag_approval")
    if rule.flagship_cap_usd_micros is not None and manifest != "approved":
        found.append("flagship_manifest" if manifest is None else "flagship_manifest_approval")
    if line in GATE0_BUDGET_LINES:
        found.append(
            "caps_file_authenticity" if result["c_cap_check"] in ("passed", "exceeds_main") else "c_cap"
        )
    if line not in ENGINE_PLANE_LINES:
        # A record that was read may still be missing calls; one that was not read says nothing.
        found.append("dispatch_record_completeness" if records_read else "dispatch_records")
    seq = result["authorization_seq"] or 1
    if seq > 1 and result["prior_totals_source"] not in ("dispatch_records", "ledger_readouts"):
        found.append("prior_totals")
    if result["prior_totals_source"] == "ledger_readouts":
        # A reading is a copy made by the party that spends; the ledger itself is not read here.
        found.append("ledger_readout_authenticity")
    if result["effective"] is None:
        found.append("effective")
    if line not in ENGINE_PLANE_LINES and seq > 1:
        # An earlier file may have dispatched again after the totals were taken.
        found.append("earlier_dispatch_after_totals")
    if git_checked:
        # A deleted comment reads like one that was never written.
        found.append("deleted_approval_comments")
    if correction:
        # The kernel alone knows whether the corrected file's scopes were authorized.
        found.append("corrected_scopes_never_authorized")
    result["not_checked"] = sorted(found)


def _build_entry_summary(
    *,
    path_label: str,
    doc: Any,
    sha256_hex: str | None,
    errors: list[dict[str, Any]],
    git_info: dict[str, Any] | None,
    price_status: str | None = None,
) -> dict[str, Any]:
    budget_line = doc.get("budget_line") if isinstance(doc, dict) else None
    registration_id = doc.get("registration_id") if isinstance(doc, dict) else None
    attempt = doc.get("attempt") if isinstance(doc, dict) else None
    limit_val = doc.get("limit_usd_micros") if isinstance(doc, dict) else None

    canonical: str | None = None
    if type(budget_line) is str and budget_line in BUDGET_LINE_RULES:
        try:
            canonical = canonical_relative_path(
                budget_line,
                registration_id if type(registration_id) is str else None,
                _seq_of(doc) or 1,
            )
        except ValueError:
            canonical = None

    return {
        "path": path_label,
        "sha256": sha256_hex,
        "budget_line": budget_line if type(budget_line) is str else None,
        "registration_id": registration_id if type(registration_id) is str else None,
        "attempt": attempt if is_exact_int(attempt) else None,
        "authorization_seq": _seq_of(doc),
        "effective": None,
        "prior_totals_source": None,
        "price_snapshot": price_status,
        "c_cap_check": None,
        "full_limit_roots": [],
        "unapproved_successors": [],
        "superseded_approval": None,
        "superseded_faults": [],
        "limit_usd_micros": limit_val if is_exact_int(limit_val) else None,
        "canonical_path": canonical,
        "git_commit": git_info,
        "valid": len(errors) == 0,
        "errors": errors,
    }


def _supplied_price_status(doc: Any, supplied: Mapping[str, tuple[int, int]]) -> str | None:
    line = doc.get("budget_line") if isinstance(doc, dict) else None
    rule = BUDGET_LINE_RULES.get(line) if type(line) is str else None
    if rule is None or not rule.requires_price_snapshot or not is_valid_sha256(doc.get("price_snapshot_sha256")):
        return None
    if doc["price_snapshot_sha256"] in supplied:
        return "matched_supplied"
    return "mismatch" if supplied else "not_checked"


def _apply_history(
    targets: Sequence[Mapping[str, Any]],
    file_results: Sequence[dict[str, Any]],
    collection_errors: list[dict[str, Any]],
    *,
    root: Path | None,
    commit_ref: str,
    main_ref: str,
    full_scan: bool,
) -> dict[str, Any] | None:
    """Put each history violation on the files of its budget line.

    With named files only the lines of those files fail the run; a full scan
    fails on every violation. All of them are listed.
    """
    if root is not None:
        roots = [root]
    else:
        roots = sorted({t["fpath"].resolve().parent for t in targets})
    history: dict[str, Any] | None = None
    seen: set[str] = set()
    main_commits: set[str] = set()
    for start in roots:
        if not start.is_dir():
            continue  # the file check reports it
        top = _run_git(start, ["rev-parse", "--show-toplevel"])
        if root is None and top.returncode != 0:
            continue  # the file check reports git_repo_error
        info, errors, violations = authorization_history(start, commit_ref, main_ref)
        if info is not None and info.get("main_commit"):
            main_commits.add(info["main_commit"])
        for error in errors:
            if error["code"] not in seen:
                seen.add(error["code"])
                collection_errors.append(error)
        if info is None or info["commit"] in seen:
            continue
        seen.add(info["commit"])
        if history is None:
            history = {**info, "violations": []}
        history["violations"] += violations
        here = Path(top.stdout.decode("utf-8", errors="replace").strip())
        lines_of: list[frozenset[str]] = []
        for target, result in zip(targets, file_results):
            rel = target["rel"]
            if root is None:
                try:
                    rel = target["fpath"].resolve().relative_to(here).as_posix()
                except ValueError:
                    rel = None
            lines = authorization_lines(rel)
            lines_of.append(lines)
            found = [_history_error(v, source=result["path"]) for v in violations if lines & set(v["lines"])]
            if found:
                result["errors"].extend(found)
                result["valid"] = False
        for violation in violations:
            if full_scan or any(lines & set(violation["lines"]) for lines in lines_of):
                collection_errors.append(_history_error(violation, source=violation["path"]))
    if main_commits:
        # After the approvals of the files were read, so that a main that moved meanwhile refuses.
        head_error = _main_head_error(main_commits, main_ref)
        if history is not None:
            history["main_is_github_head"] = head_error is None
        if head_error is not None:
            collection_errors.append(head_error)
            for result in file_results:
                result["errors"].append(dict(head_error, source=result["path"]))
                result["valid"] = False
    return history


def validate_files(
    paths: Sequence[Path | str],
    *,
    repo_root: Path | str | None = None,
    check_paths: bool = False,
    check_series: bool = True,
    max_attempts_m: int | None = None,
    expected_canary_micros: int | None = None,
    expected_price_snapshot_sha256: str | None = None,
    verify_git_commit: bool = False,
    commit_ref: str = "HEAD",
    price_snapshots: Mapping[str, tuple[int, int]] | None = None,
    caps: Mapping[str, int] | None = None,
    require_caps: Sequence[str] = (),
    main_ref: str = DEFAULT_MAIN_REF,
    full_scan: bool = False,
) -> dict[str, Any]:
    """Validate one or more authorization JSON files on disk."""
    if max_attempts_m is not None:
        _validate_max_attempts_m(max_attempts_m)
    if require_caps and repo_root is None:
        raise ValueError("require_caps needs repo_root")
    base_root = Path(repo_root).resolve() if repo_root is not None else Path.cwd().resolve()
    have_repository = repo_root is not None
    check_series = check_series or have_repository
    commit = commit_ref if verify_git_commit and have_repository else None
    supplied = dict(price_snapshots or {})

    collection_errors: list[dict[str, Any]] = []
    targets: list[dict[str, Any]] = []
    for raw_path in paths:
        fpath = Path(raw_path)
        label = str(fpath)
        rel_posix: str | None = None
        if repo_root is not None:
            try:
                rel_posix = fpath.resolve().relative_to(base_root).as_posix()
                label = rel_posix
            except ValueError:
                rel_posix = None

        errors: list[dict[str, Any]] = []
        raw_bytes: bytes | None = None
        sha256_hex: str | None = None
        doc: Any = None
        parsed = False  # JSON null parses to None and must still be checked

        try:
            if check_paths or repo_root is not None:
                try:
                    rel_posix = _verify_no_symlinks_under(base_root, fpath)
                    label = rel_posix
                except _PathOutsideRootError as exc:
                    if check_paths:
                        errors.append(_error("path_outside_root", str(exc), source=label))
                except _UnsafePathError as exc:
                    errors.append(_error("unsafe_path", str(exc), source=label))
            if not any(err["code"] == "unsafe_path" for err in errors):
                raw_bytes = _read_regular_file(fpath)
                sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
        except _UnsafePathError as exc:
            errors.append(_error("unsafe_path", str(exc), source=label))
        except OSError as exc:
            errors.append(_error("file_read_error", str(exc), source=label))

        if raw_bytes is not None:
            try:
                doc = parse_strict_json(raw_bytes)
                parsed = True
            except (UnicodeDecodeError, ValueError, TypeError) as exc:
                errors.append(_error("invalid_json", str(exc), source=label))
        targets.append(
            {"fpath": fpath, "label": label, "rel": rel_posix, "errors": errors,
             "raw": raw_bytes, "sha": sha256_hex, "doc": doc, "parsed": parsed}
        )

    # Every other authorization file in the repository: it decides which file is effective.
    others: list[tuple[str, Any, str | None]] = []
    unlisted = False  # the authorization files of the commit could not be listed
    if have_repository:
        checked = {t["rel"] for t in targets if t["rel"] is not None}
        try:
            discovered = discover_repo_authorization_files(base_root)
        except (OSError, ValueError) as exc:
            discovered = []
            collection_errors.append(_error("unsafe_path", str(exc)))
        for path in discovered:
            rel = path.relative_to(base_root).as_posix()
            if rel in checked:
                continue
            try:
                raw = _read_regular_file(path)
                if commit is not None and _git_blob(base_root, commit, rel) not in (None, raw):
                    collection_errors.append(
                        _error("git_working_tree_drift", f"working-tree bytes of {rel} differ from {commit}", source=rel)
                    )
                others.append((rel, parse_strict_json(raw), hashlib.sha256(raw).hexdigest()))
            except (OSError, UnicodeDecodeError, ValueError, TypeError):
                others.append((rel, None, None))
        if commit is not None:
            committed = _committed_authorization_paths(base_root, commit)
            unlisted = committed is None
            for rel in committed or ():
                if not os.path.lexists(base_root / rel):
                    collection_errors.append(
                        _error("git_working_tree_drift", f"{rel} of {commit} is not in the working tree", source=rel)
                    )

    if have_repository:
        try:
            misnamed = misnamed_authorization_paths(base_root)
        except OSError as exc:
            misnamed = []
            collection_errors.append(_error("unsafe_path", str(exc)))
        for rel in misnamed:
            collection_errors.append(
                _error("non_canonical_path", f"{rel} differs from an authorization path in letter case", source=rel)
            )

    wanted = {_series_key(t["doc"]) for t in targets if _seq_of(t["doc"]) is not None}
    wanted_lines = {key[0] for key in wanted}
    def stem(name: str) -> str:
        return re.sub(r"-s[0-9]+(?=\.json\Z)", "", name)

    checked_lines = {
        stem(t["rel"]): t["doc"].get("budget_line")
        for t in targets
        if t["rel"] is not None and isinstance(t["doc"], dict)
    }
    repository: list[tuple[str, Any]] = []
    context: list[tuple[str, Any]] = []  # the other files of the checked series
    digests: dict[str, str] = {}
    for rel, doc, sha in others:
        line = doc.get("budget_line") if isinstance(doc, dict) else None
        known = type(line) is str and line in BUDGET_LINE_RULES
        # A file that names no line, or another line than its neighbour of the same name.
        misplaced = not known or checked_lines.get(stem(rel), line) != line
        if targets and (misplaced or (_seq_of(doc) is None and line in wanted_lines)):
            collection_errors.append(
                _error("unreadable_series_context", f"{rel} cannot be placed in a series", source=rel)
            )
        if not isinstance(doc, dict):
            continue
        repository.append((rel, doc))
        digests[rel] = sha
        # T0 reads every B-01 file, whatever attempt its series has.
        dates_t0 = verify_git_commit and line == "B-01" and "B-01" in wanted_lines
        if _seq_of(doc) is not None and (_series_key(doc) in wanted or dates_t0):
            context.append((rel, doc))

    bound_source = "argument" if max_attempts_m is not None else "default"
    bound = max_attempts_m or UNREGISTERED_GATE0_ATTEMPTS
    if have_repository:
        registered = _registered_attempt_bound(
            base_root, commit, [*((t["rel"], t["doc"]) for t in targets), *((r, d) for r, d, _ in others)]
        )
        ceiling = registered or UNREGISTERED_GATE0_ATTEMPTS
        if max_attempts_m is None or ceiling <= max_attempts_m:
            bound, bound_source = ceiling, "registration" if registered else "default"
        else:
            bound, bound_source = max_attempts_m, "argument"

    # The other files of a named series get every check a named file gets; their faults
    # are then put on the named files that build on them.
    named = {t["label"] for t in targets}
    if context:
        members = {rel for rel, _ in context}
        repository = [(rel, doc) for rel, doc in repository if rel not in members]
        for rel, doc in context:
            raw = _read_regular_file(base_root / rel)
            targets.append(
                {"fpath": base_root / rel, "label": rel, "rel": rel, "errors": [],
                 "raw": raw, "sha": digests[rel], "doc": doc, "parsed": True}
            )

    file_results: list[dict[str, Any]] = []
    parsed_entries: list[tuple[str, Any]] = []
    git_infos: dict[str, dict[str, Any] | None] = {}
    canonical_checks: list[tuple[str, str, dict[str, Any]]] = []
    repository_digests: set[str] = set()
    approval_errors: dict[str, list[dict[str, Any]]] = {}
    approval_codes: dict[str, set[str]] = {}
    supplemented: dict[str, str] = {}  # a rerun file -> the registration it supplements
    series_docs = [t["doc"] for t in targets if _seq_of(t["doc"]) is not None] + [
        doc for name, doc in repository if _seq_of(doc) is not None
    ]
    all_digests = {**digests, **{t["label"]: t["sha"] for t in targets}}
    target_groups = _series_groups([(t["label"], t["doc"]) for t in targets])
    renewals: dict[str, Renewal] = {}
    ledgers: dict[str, _LedgerResult] = {}
    flagship: tuple[frozenset[str], list[dict[str, Any]]] | None = None
    manifest_state: dict[str, str] = {}

    for target in targets:
        fpath, label, rel_posix, errors, raw_bytes, sha256_hex, doc = (
            target[key] for key in ("fpath", "label", "rel", "errors", "raw", "sha", "doc")
        )
        git_info: dict[str, Any] | None = None
        price_status: str | None = None
        source_root = base_root if have_repository else None
        renewal: Renewal | None = None
        supplement: Supplement | None = None
        if isinstance(doc, dict):
            renewal = _renewal_context(doc, series_docs, root=source_root, commit=commit)
            if renewal is not None:
                renewals[label] = renewal
            if source_root is not None:
                supplement, found = _supplement_context(doc, series_docs, root=source_root, commit=commit)
                errors.extend(_error(code, message, source=label) for code, message in found)
                key = _series_key(doc)
                if key[0] in ENGINE_PLANE_LINES and _seq_of(doc) is not None and label in dict(target_groups.get(key, ())):
                    for code, message in _entered_reading_failures(
                        label, target_groups[key], all_digests, root=source_root, commit=commit
                    ):
                        errors.append(_error(code, message, source=label))
                if key[0] in ENGINE_PLANE_LINES and (_seq_of(doc) or 1) > 1 and label in dict(target_groups.get(key, ())):
                    recomputation = _ledger_recompute(
                        label, target_groups[key], all_digests, root=source_root, commit=commit
                    )
                    if recomputation is not None:
                        ledgers[label] = recomputation
                        errors.extend(_error(code, message, source=label) for code, message in recomputation.failures)

        if target["parsed"]:
            flagship_lines: frozenset[str] = frozenset()
            registrations: dict[str, Any] = {}
            prices: Mapping[str, tuple[int, int]] = supplied
            price_source: str | None = None
            location = _snapshot_location(doc) if isinstance(doc, dict) else None
            location_id = doc.get("registration_id") if isinstance(doc, dict) else None
            if supplement is not None:
                supplemented[label] = supplement.original_registration_id
                location_id = supplement.original_registration_id
                location = (f"eval/registrations/{location_id}.json", ("price_snapshot",))
            price_status = _supplied_price_status(doc, supplied)
            if have_repository and price_status is not None:
                prices, price_status = {}, "not_checked"
                if location is not None:
                    try:
                        source_raw = _read_source(base_root, location[0], commit)
                        if source_raw is not None:
                            p_in, p_out, sha = _snapshot_from(source_raw, location[0], location[1], location_id)
                            prices = {sha: (p_in, p_out)}
                            price_source = location[0]
                            repository_digests.add(sha)
                            price_status = (
                                "matched_repository" if sha == doc["price_snapshot_sha256"] else "mismatch"
                            )
                    except _SourceError as exc:
                        errors.append(_error(exc.code, str(exc), source=label))
                    except (OSError, ValueError) as exc:
                        errors.append(_error("unsafe_path", str(exc), source=label))
            if isinstance(doc, dict):
                reg_id = doc.get("registration_id")
                if have_repository and doc.get("budget_line") == "B-14" and is_valid_registration_id(reg_id):
                    try:
                        raw = _read_source(base_root, f"eval/registrations/{reg_id}.json", commit)
                        if raw is not None:
                            registrations[reg_id] = parse_strict_json(raw)
                    except _SourceError as exc:
                        errors.append(_error(exc.code, str(exc), source=label))
                    except (_UnsafePathError, _PathOutsideRootError, OSError) as exc:
                        errors.append(_error("unsafe_path", str(exc), source=label))
                    except (UnicodeDecodeError, ValueError, TypeError) as exc:
                        errors.append(_error("invalid_registration_file", str(exc), source=label))
            if isinstance(doc, dict) and _needs_flagship(doc, prices) and not have_repository:
                errors.append(
                    _error(
                        "flagship_manifest_unavailable",
                        f"the flagship cap needs {FLAGSHIP_MANIFEST_PATH}, which is read only under "
                        "--repo-root; pass --repo-root",
                        source=label,
                    )
                )
            elif isinstance(doc, dict) and _needs_flagship(doc, prices):
                if flagship is None:
                    flagship = load_flagship_lines(base_root, commit)
                flagship_lines = flagship[0]
                errors.extend(dict(err, source=label) for err in flagship[1])
                manifest_state[label] = "approved" if commit is not None and not flagship[1] else "unapproved"
            errors.extend(
                validate_authorization_document(
                    doc,
                    source=label,
                    max_attempts_m=bound,
                    expected_canary_micros=expected_canary_micros if label in named else None,
                    expected_price_snapshot_sha256=(
                        expected_price_snapshot_sha256 if label in named else None
                    ),
                    price_snapshots=prices,
                    flagship_lines=flagship_lines,
                    registrations=registrations,
                    price_source=price_source,
                    renewal=renewal,
                    supplement=supplement,
                    # A ledger fault is already listed; this refuses what was never recomputed.
                    ledger_recomputed=label in ledgers,
                )
            )
            parsed_entries.append((label, doc))
            digests[label] = sha256_hex

            if check_paths or have_repository:
                if check_paths and rel_posix is None:
                    try:
                        rel_posix = _verify_no_symlinks_under(base_root, fpath)
                    except (OSError, ValueError) as exc:
                        if not any(err["code"] in ("unsafe_path", "path_outside_root") for err in errors):
                            errors.append(_error("path_outside_root", str(exc), source=label))
                if rel_posix is not None and isinstance(doc, dict):
                    canonical_checks.append((label, rel_posix, doc))

            if verify_git_commit and isinstance(doc, dict):
                auth_utc = doc.get("authorized_at_utc")
                git_info, git_errors = verify_file_git_commit(
                    fpath,
                    raw_bytes,
                    auth_utc if type(auth_utc) is str else "",
                    repo_root=Path(repo_root) if repo_root is not None else None,
                    commit_ref=commit_ref,
                    source=label,
                )
                approval_codes[label] = {e["code"] for e in git_errors if e["code"].startswith("approval_")}
                # A revocation is held back until it is known which files are superseded.
                held = [e for e in git_errors if e["code"] == "approval_revoked"]
                errors.extend(e for e in git_errors if e not in held)
                if git_info is not None:
                    approval_errors[label] = held
                else:
                    errors.extend(held)
                git_infos[label] = git_info
                # The price source held this snapshot when the authorization was committed,
                # whatever it holds now.
                if git_info is not None and have_repository and price_status is not None and location is not None:
                    then_at = git_info["modifying_commit"]
                    then = _git_blob(base_root, then_at, location[0])
                    earlier = None if then is None else _snapshot_digest_then(
                        then, location, location_id, doc, series_docs, root=base_root, commit=then_at
                    )
                    if earlier != doc["price_snapshot_sha256"]:
                        if price_status == "matched_repository":
                            errors.append(
                                _error(
                                    "price_source_late",
                                    f"{location[0]} did not hold this snapshot when the authorization was committed",
                                    source=label,
                                )
                            )
                        # A source that was there, or may have been, held no proof of this
                        # digest: the price was wrong as well, and it priced what was spent.
                        if not any(e["code"] == "price_snapshot_sha256_mismatch" for e in errors) and (
                            then is not None or not _absent_at(base_root, then_at, location[0])
                        ):
                            errors.append(
                                _error(
                                    "price_snapshot_sha256_mismatch",
                                    f"{location[0]} did not give price_snapshot_sha256, or could not be read, "
                                    "at the commit of the authorization",
                                    field="price_snapshot_sha256",
                                    source=label,
                                )
                            )
                # The other registration values a file is checked against were in place as well.
                if git_info is not None and have_repository:
                    then_at = git_info["modifying_commit"]
                    reg_id = doc.get("registration_id")
                    rel = f"eval/registrations/{reg_id}.json"
                    if supplement is not None:
                        blob = _git_blob(base_root, then_at, rel)
                        if blob != _read_repo_file(base_root, rel):
                            if blob is not None:
                                message = (f"{rel} changed after the authorization was committed: "
                                           "it did not hold these bytes then")
                            elif _absent_at(base_root, then_at, rel):
                                message = (f"{rel} was not in the repository when the authorization was committed; "
                                           "this cannot be cured in place")
                            else:
                                message = f"{rel} could not be read at the commit of the authorization"
                            errors.append(_error("registration_late", message, source=label))
                    # The file names an original B-14 registration, not its bytes: the scopes and
                    # budget it is checked against are those that came in with the authorization.
                    now = registrations.get(reg_id) if is_valid_registration_id(reg_id) else None
                    if (
                        supplement is None
                        and doc.get("budget_line") == "B-14"
                        and is_valid_registration_id(reg_id)
                        and not (isinstance(now, dict) and now.get("schema") == META_SUPPLEMENT_SCHEMA)
                    ):
                        blob = _git_blob(base_root, then_at, rel)
                        try:
                            then = None if blob is None else _registration_values(parse_strict_json(blob), reg_id)
                        except (UnicodeDecodeError, ValueError, TypeError):
                            then = None
                        if then is None or then != _registration_values(now, reg_id):
                            errors.append(_error(
                                "registration_late",
                                f"{rel} did not hold these scopes and budget when the authorization was committed",
                                source=label,
                            ))
                    if renewal is not None and renewal.arms_needed is not None:
                        blob = _git_blob(base_root, then_at, rel)
                        try:
                            then_needed = None if blob is None else _arms_needed(
                                parse_strict_json(blob), reg_id, doc["budget_line"]
                            )
                        except (UnicodeDecodeError, ValueError, TypeError):
                            then_needed = None
                        if then_needed != renewal.arms_needed:
                            errors.append(_error(
                                "registration_late",
                                f"{rel} did not require the same arm cost when the authorization was committed",
                                source=label,
                            ))

        file_results.append(
            _build_entry_summary(
                path_label=label,
                doc=doc,
                sha256_hex=sha256_hex,
                errors=errors,
                git_info=git_info,
                price_status=price_status,
            )
        )

    results_by_path = {result["path"]: result for result in file_results}
    groups = _series_groups(parsed_entries)

    def add(label: str, found: Sequence[dict[str, Any]]) -> None:
        results_by_path[label]["errors"].extend(found)
        results_by_path[label]["valid"] = not results_by_path[label]["errors"]

    placed: set[str] = set()
    for label, rel, doc in canonical_checks:
        line, reg_id, seq = doc.get("budget_line"), doc.get("registration_id"), _seq_of(doc)
        if type(line) is not str or line not in BUDGET_LINE_RULES:
            continue
        renewal = seq is not None and any(
            other["authorization_seq"] < seq and other.get("registration_id") == reg_id
            for _, other in groups.get(_series_key(doc), ())
        )
        try:
            expected_rel = canonical_relative_path(
                line,
                reg_id if type(reg_id) is str else None,
                seq or 1,
                same_registration_renewal=renewal,
            )
        except ValueError:
            continue
        results_by_path[label]["canonical_path"] = expected_rel
        if have_repository and rel == expected_rel:
            placed.add(label)
        if (check_paths or label not in named) and rel != expected_rel:
            add(label, [_error("non_canonical_path", f"expected canonical path {expected_rel!r}, got {rel!r}", source=label)])

    recomputed: set[str] = set()
    records_read: set[str] = set()
    for label, ledger in ledgers.items():
        results_by_path[label]["full_limit_roots"] = ledger.full_limit_roots
        late = []
        for rel, raw, successor in ledger.readings:
            info = git_infos.get(successor)
            if info is not None and _git_blob(base_root, info["modifying_commit"], rel) != raw:
                late.append(_error(
                    "ledger_readout_late",
                    f"{rel} did not hold these bytes when the next authorization was committed",
                    source=label,
                ))
        add(label, late)
        if not ledger.failures and not late:
            recomputed.add(label)
    target_labels = {label for label, _ in parsed_entries}
    for key, members in groups.items():
        here = [label for label, _ in members if label in target_labels]
        if not here or key[0] in ENGINE_PLANE_LINES:
            continue
        found_errors, done, read = _series_record_errors(
            members, here, root=base_root if have_repository else None, commit=commit, git_infos=git_infos
        )
        recomputed |= done
        records_read |= set(here) if read else set()
        for label, found in found_errors.items():
            add(label, found)

    if check_series:
        collection_errors += validate_collection_conservation(
            parsed_entries, max_attempts_m=bound, digests=digests, series_context=repository
        )
    else:
        collection_errors += _chain_errors(parsed_entries, digests)

    _drop_implied_errors(collection_errors, file_results)

    # Checked files that are no authorization file of this repository decide nothing.
    outsiders = {
        t["label"] for t in targets
        if have_repository and (t["rel"] is None or not _is_authorization_path(t["rel"]))
    }

    if full_scan and have_repository:
        collection_errors += _unauthorized_record_errors(
            base_root, commit, [*(doc for _, doc in parsed_entries), *(doc for _, doc in repository)]
        )

    history: dict[str, Any] | None = None
    unsettled: set[str] = set()  # results about which the owner's statements refuse or were not checked
    if verify_git_commit:
        history = _apply_history(
            targets, file_results, collection_errors,
            root=base_root if have_repository else None,
            commit_ref=commit_ref, main_ref=main_ref, full_scan=full_scan,
        )
        if history is not None and history.get("main_commit"):
            unsettled = _stale_main_errors(
                targets, file_results, collection_errors,
                root=base_root if have_repository else targets[0]["fpath"].resolve().parent,
                main_commit=history["main_commit"], full_scan=full_scan,
            )
    # A missing file may have gone unnoticed. The history may have reported the same already.
    if unlisted and _unreadable_history() not in collection_errors:
        collection_errors.append(_unreadable_history())

    # A newer file on main stops the one before it, approved or not (plan2:D-79). Until
    # the newer one is approved neither releases anything.
    waiting: dict[str, list[str]] = {}
    if verify_git_commit and have_repository:
        waiting = _never_approved_successors(groups, approval_codes, root=base_root)
    pending = {label for tail in waiting.values() for label in tail}
    for label, tail in waiting.items():
        results_by_path[label]["unapproved_successors"] = tail
        add(label, [_error(
            "successor_on_main",
            "a newer authorization of this series is on main, so this one may not dispatch again: " + ", ".join(tail),
            source=label,
        )])

    # plan2:D-79 F2(b): 480 x c_cap within the main part, for the effective Gate 0 file only.
    effective_by_registration: dict[str, tuple[str, int | None, int | None]] = {}
    for label, doc in parsed_entries:
        seq = _seq_of(doc)
        if seq is None or _series_key(doc)[0] not in GATE0_BUDGET_LINES:
            continue
        result = results_by_path[label]
        seqs = [
            other["authorization_seq"]
            for name, other in groups[_series_key(doc)]
            if name not in outsiders and name not in pending
        ]
        if seqs and seq < max(seqs):
            result["c_cap_check"] = "superseded_not_checked"
            continue
        reg_id = doc.get("registration_id")
        result["c_cap_check"] = "not_checked_no_caps"
        if not is_valid_registration_id(reg_id):
            continue
        stored: int | None = None
        rel = f"reports/gate0/{reg_id}/caps.json"
        if have_repository:
            try:
                raw = _read_source(base_root, rel, commit)
                if raw is not None:
                    found_id, c_cap = parse_gate0_caps(raw, rel)
                    if found_id != reg_id:
                        raise ValueError(f"{rel} names registration_id {found_id!r}")
                    stored = c_cap
            except _SourceError as exc:
                add(label, [_error(exc.code, str(exc), source=label)])
            except (OSError, UnicodeDecodeError, ValueError, TypeError) as exc:
                add(label, [_error("invalid_caps", str(exc), source=label)])
        given = (caps or {}).get(reg_id)
        if stored is not None and given is not None and given != stored:
            add(label, [_error("invalid_caps", f"the supplied caps of {reg_id} differ from {rel}", source=label)])
        value = stored if stored is not None else given
        main_part = _part_amounts(doc.get("parts")).get("main")
        if value == 0:
            result["c_cap_check"] = "not_checked_zero_c_cap"
        elif value is not None:
            fits = main_part is not None and C_CAP_ARM_RUNS * value <= main_part
            result["c_cap_check"] = "passed" if fits else "exceeds_main"
        started = label in recomputed and label in renewals and renewals[label].main_started
        if started and result["c_cap_check"] in ("passed", "exceeds_main"):
            result["c_cap_check"] = "not_checked_main_started"  # main is a remainder by now
        if label in named and label not in pending and seqs.count(seq) == 1 and (
            not have_repository or label in placed
        ):
            effective_by_registration[reg_id] = (label, stored, None if started else main_part)

    for reg_id in require_caps:
        if reg_id not in effective_by_registration:
            collection_errors.append(
                _error("caps_not_effective", f"no effective Gate 0 authorization of {reg_id!r} was checked")
            )
            continue
        label, stored, main_part = effective_by_registration[reg_id]
        started = results_by_path[label]["c_cap_check"] == "not_checked_main_started" or (
            label in recomputed and label in renewals and renewals[label].main_started
        )
        if stored is None:
            code, message = "caps_missing", f"reports/gate0/{reg_id}/caps.json is required"
        elif stored == 0:
            code, message = "caps_zero", "c_cap_usd_micros is 0"
        elif not started and (main_part is None or C_CAP_ARM_RUNS * stored > main_part):
            code = "c_cap_exceeds_main"
            message = f"{C_CAP_ARM_RUNS} x c_cap ({stored}) does not fit in the main part ({main_part})"
        else:
            continue
        add(label, [_error(code, message, source=label)])

    gate0_ids = {
        doc.get("registration_id")
        for _, doc in parsed_entries
        if isinstance(doc, dict) and _series_key(doc)[0] in GATE0_BUDGET_LINES
        and type(doc.get("registration_id")) is str
    }
    for reg_id in sorted(set(caps or {}) - gate0_ids):
        collection_errors.append(
            _error("invalid_caps", f"no Gate 0 authorization has registration_id {reg_id!r}")
        )
    if repository_digests:
        for sha in sorted(set(supplied) - repository_digests):
            collection_errors.append(
                _error("price_snapshot_conflict", f"supplied price snapshot {sha} differs from the repository's")
            )

    _annotate_series(
        parsed_entries, file_results, recomputed, placed=placed, outsiders=outsiders | pending
    )
    superseded_faults = _apply_superseded_approval(
        file_results, parsed_entries, approval_errors, named, collection_errors,
        approvals_read=verify_git_commit,
        usage=_file_usage(groups, root=base_root if have_repository else None, commit=commit),
        low_limits=_low_limits_that_count(groups, root=base_root if have_repository else None, commit=commit),
        supplemented=supplemented,
    )
    # A superseded file checked without the file that releases money now must not exit 0.
    docs = dict(parsed_entries)
    current = {
        _series_key(docs[r["path"]]) for r in file_results if r["path"] in named and r["effective"] is True
    }
    for result in file_results:
        label = result["path"]
        if result["effective"] is False and _series_key(docs[label]) not in current:
            later = any(
                other["authorization_seq"] > docs[label]["authorization_seq"] and name not in pending
                for name, other in groups[_series_key(docs[label])]
            )
            if later:
                add(label, [_error(
                    "superseded_authorization",
                    "a later authorization_seq of this series exists; this file releases nothing",
                    source=label,
                )])
    _inherit_member_errors(docs, file_results, named)
    t0: dict[str, Any] | None = None
    first_line = [
        (label, doc) for label, doc in parsed_entries
        if isinstance(doc, dict) and doc.get("budget_line") == "B-01" and _seq_of(doc) is not None
        and label not in outsiders
    ] if verify_git_commit and have_repository else []
    if first_line:
        trusted = history is not None and not any(
            "B-01" in violation["lines"] for violation in history["violations"]
        ) and not any(
            e["code"] in (
                "shallow_history", "git_history_error", "commit_not_on_main", "main_ref_missing",
                "main_ref_stale", "main_head_unavailable",
            )
            for e in collection_errors
        )
        t0 = _gate0_t0(first_line, all_digests, git_infos, approval_codes, root=base_root, trusted=trusted)
        if t0["status"] == "not_set" and not history["commit_is_main_head"]:
            t0["status"] = "undetermined"

    corrections = {
        name
        for key, members in groups.items() if key[0] == "B-14"
        for group in authorization_groups(members)
        for name, _ in group[1:]
    }
    file_results = [r for r in file_results if r["path"] in named]
    for result in file_results:
        _list_not_checked(
            result,
            git_checked=verify_git_commit,
            records_read=result["path"] in records_read,
            manifest=manifest_state.get(result["path"]),
            correction=result["path"] in corrections,
        )
        for item in superseded_faults:
            if item["path"] == result["path"] and item["not_checked"]:
                result["not_checked"] = sorted([*result["not_checked"], *item["not_checked"]])
        if result["superseded_faults"] and not verify_git_commit:
            result["not_checked"] = sorted([*result["not_checked"], "superseded_faults_revocation"])
        # An older commit, one main does not have, or a main that GitHub has moved past or
        # never had cannot say what releases money now.
        at_head = history is not None and history["commit_is_main_head"] and history.get("main_is_github_head")
        if result["effective"] is True and not (verify_git_commit and at_head):
            # Which file is effective is decided among the approved ones; a run that read no
            # approval at the head of main cannot say so (plan2:D-79).
            result["effective"] = None
            result["not_checked"] = sorted([
                *result["not_checked"], "effective",
                "effective_needs_the_head_of_main" if verify_git_commit else "effective_needs_verify_git_commit",
            ])
        # A caller that reads effective alone must not release what the statements refuse.
        if result["effective"] is True and result["path"] in unsettled:
            result["effective"] = None
            result["not_checked"] = sorted(
                [*result["not_checked"], "effective", "effective_needs_the_owner_statements_on_main"]
            )
    # Last, so that no decision above reads what this takes away.
    _withhold_effective(
        file_results, collection_errors,
        {
            # also the files that were not checked: an error about one of them reaches the line it states
            **{rel: doc.get("budget_line") for rel, doc, _ in others if isinstance(doc, dict)},
            **{label: doc.get("budget_line") for label, doc in parsed_entries if isinstance(doc, dict)},
        },
        history,
        superseded={
            label
            for members in groups.values()
            for label, doc in members
            if any(
                other["authorization_seq"] > doc["authorization_seq"]
                for name, other in members
                if name not in outsiders and name not in pending
            )
        },
    )
    skipped = []
    if not check_paths:
        skipped.append("canonical_paths")
    if not check_series:
        skipped.append("series_conservation")
    if not have_repository:
        skipped.append("repository_series")
    if superseded_faults and not verify_git_commit:
        skipped.append("superseded_faults_revocation")

    overall_valid = not collection_errors and all(item["valid"] for item in file_results)
    return {
        "schema_version": RESULT_SCHEMA_VERSION,
        "valid": overall_valid,
        "files_checked": len(file_results),
        "paths_checked": check_paths,
        "series_checked": check_series,
        "max_attempts_m": bound,
        "max_attempts_source": bound_source,
        "history": history,
        "gate0_t0": t0,
        "superseded_faults": superseded_faults,
        "full_limit_roots": sorted(
            (root for r in file_results for root in r["full_limit_roots"]),
            key=lambda item: item["billing_scope"],
        ),
        "not_checked": skipped,
        "files": file_results,
        "collection_errors": collection_errors,
    }


def validate_repo(
    repo_root: Path | str,
    *,
    max_attempts_m: int | None = None,
    expected_canary_micros: int | None = None,
    expected_price_snapshot_sha256: str | None = None,
    verify_git_commit: bool = False,
    commit_ref: str = "HEAD",
    price_snapshots: Mapping[str, tuple[int, int]] | None = None,
    caps: Mapping[str, int] | None = None,
    require_caps: Sequence[str] = (),
    main_ref: str = DEFAULT_MAIN_REF,
) -> dict[str, Any]:
    """Discover and validate all committed authorization files under repo_root."""
    if max_attempts_m is not None:
        _validate_max_attempts_m(max_attempts_m)
    try:
        files = discover_repo_authorization_files(repo_root)
    except (OSError, ValueError) as exc:
        return _refused_report(
            _error("unsafe_path", str(exc)), paths=True, series=True, max_attempts_m=max_attempts_m
        )
    return validate_files(
        files,
        repo_root=repo_root,
        check_paths=True,
        check_series=True,
        max_attempts_m=max_attempts_m,
        expected_canary_micros=expected_canary_micros,
        expected_price_snapshot_sha256=expected_price_snapshot_sha256,
        verify_git_commit=verify_git_commit,
        commit_ref=commit_ref,
        price_snapshots=price_snapshots,
        caps=caps,
        require_caps=require_caps,
        main_ref=main_ref,
        full_scan=True,
    )


def _refused_report(
    error: dict[str, Any], *, paths: bool, series: bool, max_attempts_m: int | None
) -> dict[str, Any]:
    """The report of a run that stopped before any file was checked."""
    return {
        "schema_version": RESULT_SCHEMA_VERSION,
        "valid": False,
        "files_checked": 0,
        "paths_checked": paths,
        "series_checked": series,
        "max_attempts_m": max_attempts_m,
        "not_checked": ["content"],
        "files": [],
        "collection_errors": [error],
    }


def _positive_int_arg(raw: str) -> int:
    try:
        val = int(raw, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer: {raw!r}") from exc
    if val <= 0:
        raise argparse.ArgumentTypeError("value must be a positive integer")
    return val


def _max_attempts_arg(raw: str) -> int:
    val = _positive_int_arg(raw)
    if not (1 <= val <= MAX_GATE0_ATTEMPTS):
        raise argparse.ArgumentTypeError(
            f"max-attempts must be between 1 and {MAX_GATE0_ATTEMPTS}"
        )
    return val


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Validate rsia.budget_authorization.v1 JSON files, series conservation "
            "rules, canonical repository paths, and optional Git commit and owner-approval bindings."
        )
    )
    parser.add_argument(
        "files",
        nargs="*",
        help="One or more budget authorization JSON files to validate.",
    )
    parser.add_argument(
        "--repo-root",
        default=None,
        help=(
            "Repository root directory. Without positional files, discovers and "
            "validates all authorization files under eval/budget/ and eval/gate0/ "
            "with canonical path and series checks enabled. With positional files, the series and "
            "scope checks also read the other authorization files of the repository."
        ),
    )
    parser.add_argument(
        "--check-paths",
        action="store_true",
        help="Enforce canonical relative file paths under --repo-root (or current directory).",
    )
    parser.add_argument(
        "--check-series",
        action="store_true",
        help=(
            "Enforce cross-file series conservation checks even for a single positional file "
            "(always enabled for --repo-root discovery and multi-file invocations)."
        ),
    )
    parser.add_argument(
        "--max-attempts",
        type=_max_attempts_arg,
        default=None,
        help=(
            "Gate 0 attempt bound. With --repo-root it can only lower max_attempts_M of the first "
            f"registration; where that cannot be read the bound is {UNREGISTERED_GATE0_ATTEMPTS}."
        ),
    )
    canary_group = parser.add_mutually_exclusive_group()
    canary_group.add_argument(
        "--expected-canary-micros",
        type=_positive_int_arg,
        default=None,
        help="Expected canary part limit_usd_micros for canary-bearing lines (B-01, B-07, B-09, B-12).",
    )
    canary_group.add_argument(
        "--price-snapshot",
        action="append",
        default=None,
        help=(
            "Price snapshot JSON (or a registration JSON holding one), for files outside a repository. "
            "Repeat for each snapshot cited. With --repo-root the repository is the source."
        ),
    )
    parser.add_argument(
        "--caps",
        action="append",
        default=None,
        help=(
            "rsia.gate0_caps.v1 file for use outside a repository; reports 480 x c_cap against the main "
            "part of the effective Gate 0 file."
        ),
    )
    parser.add_argument(
        "--require-caps",
        action="append",
        default=[],
        metavar="REGISTRATION_ID",
        help=(
            "Fail unless reports/gate0/<id>/caps.json exists and 480 x c_cap fits the effective "
            "authorization of that registration. Needs --repo-root."
        ),
    )
    parser.add_argument(
        "--verify-git-commit",
        action="store_true",
        help="Fail-closed check that each file is cleanly tracked and each effective file is approved by the owner's GitHub comment (a superseded file checked together with the effective one may instead be revoked; that is reported in superseded_approval; a revocation names the path only, not the content, and that a revoked file is not rewritten rests on the history rule), with authorized_at_utc <= commit and approval times. The commit must be on the first-parent chain of --main-ref, and --main-ref must be at the commit GitHub gives for main (read with gh; a run that cannot read it is refused); a shallow clone is refused, and so is a budget line one of whose authorization files that chain changes, deletes or renames, or about one of whose authorization paths, absent from --main-ref, the owner made a statement.",
    )
    parser.add_argument(
        "--require-t0-window",
        action="store_true",
        help=(
            "Also exit 1 unless the 14 days counted from T0 (gate0_t0 in the report) are still running: "
            "less than 14 days since its authorized_at_utc (exactly 14 is expired), or since the earliest "
            "candidate where T0 is undetermined. A T0 that is not set passes, as does a valid report at "
            "the head of main, GitHub's too, with no B-01 authorization file; no usable candidate, a "
            "candidate without a date, a future date or any other report without gate0_t0 does not. The "
            "reason goes to stderr; the report is unchanged. Needs --verify-git-commit and a full scan "
            "(--repo-root without named files)."
        ),
    )
    parser.add_argument(
        "--main-ref",
        default=None,
        help=f"The reference that stands for main under --verify-git-commit (default: {DEFAULT_MAIN_REF}).",
    )
    parser.add_argument(
        "--check-history",
        nargs="?",
        const="HEAD",
        default=None,
        metavar="COMMIT",
        help=(
            "Only check that the first-parent history of COMMIT (default: HEAD) never changes, deletes or "
            "renames an authorization file, or rewrites a spending record under reports/, anywhere in "
            "--repo-root (default: the current directory). Also refuse records at COMMIT that no "
            "authorization file answers for, and rows that cannot be read or added to. "
            "Uses Git only; no network, and the commit need not be on main."
        ),
    )
    parser.add_argument(
        "--commit",
        default=None,
        help="Git commit reference to verify against when --verify-git-commit is enabled (default: HEAD).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.check_history is not None:
        if args.files or args.verify_git_commit or args.require_caps or args.require_t0_window:
            parser.error(
                "--check-history takes no files, --verify-git-commit, --require-caps or --require-t0-window"
            )
        report = check_history(args.repo_root or ".", args.check_history)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["valid"] else 1

    if args.main_ref is not None and not args.verify_git_commit:
        parser.error("--main-ref requires --verify-git-commit")
    if args.require_t0_window and not args.verify_git_commit:
        parser.error("--require-t0-window requires --verify-git-commit")
    if args.require_t0_window and args.files:
        parser.error("--require-t0-window needs a full scan: --repo-root without named files")
    main_ref = args.main_ref if args.main_ref is not None else DEFAULT_MAIN_REF

    if not args.files and args.repo_root is None:
        parser.error("provide at least one authorization file or --repo-root")

    if args.commit is not None and not args.verify_git_commit:
        parser.error("--commit requires --verify-git-commit")

    if args.require_caps and args.repo_root is None:
        parser.error("--require-caps requires --repo-root")

    expected_canary = args.expected_canary_micros
    price_snapshots: dict[str, tuple[int, int]] = {}
    caps: dict[str, int] = {}
    for code, paths, loader, target in (
        ("invalid_price_snapshot", args.price_snapshot, load_price_snapshots, price_snapshots),
        ("invalid_caps", args.caps, load_gate0_caps, caps),
    ):
        try:
            target.update(loader(paths or ()))
        except (OSError, ValueError, TypeError) as exc:
            report = _refused_report(
                _error(code, str(exc), source=" ".join(map(str, paths or ()))),
                paths=bool(args.check_paths or (args.repo_root and not args.files)),
                series=bool(
                    args.check_series or (args.repo_root and not args.files) or len(args.files) > 1
                ),
                max_attempts_m=args.max_attempts,
            )
            print(json.dumps(report, indent=2, sort_keys=True))
            return 1

    commit_ref = args.commit if args.commit is not None else "HEAD"

    if args.repo_root is not None and not args.files:
        report = validate_repo(
            args.repo_root,
            max_attempts_m=args.max_attempts,
            expected_canary_micros=expected_canary,
            price_snapshots=price_snapshots,
            caps=caps,
            verify_git_commit=args.verify_git_commit,
            commit_ref=commit_ref,
            require_caps=args.require_caps,
            main_ref=main_ref,
        )
    else:
        check_series = bool(args.check_series or len(args.files) > 1)
        report = validate_files(
            args.files,
            repo_root=args.repo_root,
            check_paths=args.check_paths,
            check_series=check_series,
            max_attempts_m=args.max_attempts,
            expected_canary_micros=expected_canary,
            price_snapshots=price_snapshots,
            caps=caps,
            verify_git_commit=args.verify_git_commit,
            commit_ref=commit_ref,
            require_caps=args.require_caps,
            main_ref=main_ref,
        )

    print(json.dumps(report, indent=2, sort_keys=True))
    passed = report["valid"]
    if args.require_t0_window and not _t0_not_started(report):
        fault = _t0_window_fault(report.get("gate0_t0"), _utc_now())
        if fault is not None:
            print(f"--require-t0-window: {fault}", file=sys.stderr)
            passed = False
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
