"""Three-tier budget hard stops and crash-safe dispatch ledger for the metering proxy.

Implements:
  - Deterministic JCS-hashed arm_run_id (rsia.arm_run.v1) and call_unit_id
    (rsia.call_unit.v1) derivation from immutable preimages and call-unit
    outcome key checks.
  - Pure three-tier hard-stop decision logic (authorization total, part limit,
    arm-run c_cap excluding reserve/inflight), unweakable smoke per-call
    $5 ceiling, and B-05 golden_trace per-call-unit $1.20 cumulative ceiling
    selected strictly by unit kind.
  - Dispatch-record schema, correction-row, integrity, and prior-total checks
    matching docs/phase2/norms/n9-evidence-interfaces/schemas/dispatch-record.schema.json,
    vectors/dispatch-prior.json, and scripts/validate_budget_authorization.py.
  - Crash-safe HardStopDispatchLedger (thread-safe DispatchGate) with:
      * cross-process exclusive directory lock (fcntl.flock) held until close;
      * explicit first-time storage initialization with file + directory fsync;
      * pinned open-fd (dev, inode, size) verification before every write;
      * pre-forward fsynced WAL persistence and torn-tail backup + repair;
      * durable persistent stop marker surviving restarts (including on Layer 1/2
        refusals and stop_dispatch);
      * multi-registration prior series loading and exact prior_sum() parity
        with validate_budget_authorization.py.

Python 3.12 standard library only. Covers plan2:P0-5, plan2:B-01, plan2:B-05,
plan2:G0-03, plan2:D-79, plan2:D-105, plan2:D-116, plan2:D-121, plan2:RV-101,
and plan2:LC-02a.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import threading
import time
from types import MappingProxyType
from typing import Any, Callable, Mapping, Sequence
import uuid

ARM_RUN_SCHEMA = "rsia.arm_run.v1"
CALL_UNIT_SCHEMA = "rsia.call_unit.v1"
STOP_MARKER_SCHEMA = "rsia.dispatch_stop.v1"
SUCCESSOR_MARKER_SCHEMA = "rsia.dispatch_successor.v1"
WAL_HEADER_SCHEMA = "rsia.dispatch_wal.v1"
INIT_SENTINEL_NAME = ".dispatch-init-in-progress.json"
INIT_SENTINEL_SCHEMA = "rsia.dispatch_init.v1"
LEDGER_INIT_MARKER_NAME = "ledger-init.json"
LEDGER_INIT_MARKER_SCHEMA = "rsia.ledger_init.v1"

# Persistent non-loopback fixed roots and isolated loopback roots (plan2:P0-5, plan2:D-79).
# Run configs, CLI flags, and environment variables MUST NOT override these constants.
FIXED_LEDGER_ROOT: Path = Path("/var/lib/rsia-eval-ledger")
FIXED_LEDGER_INIT_ROOT: Path = Path("/var/lib/rsia-eval-ledger-init")
LOOPBACK_EVAL_ROOT: Path = Path("/var/tmp/rsia-eval-loopback")
LOOPBACK_LEDGER_ROOT: Path = Path("/var/tmp/rsia-eval-loopback/ledger")
_STOP_MARKER_NAME_RE = re.compile(r"\A\.dispatch-stopped-s([1-9][0-9]*)\.json\Z")
_SUCCESSOR_MARKER_NAME_RE = re.compile(r"\A\.dispatch-successor-s([1-9][0-9]*)\.json\Z")
_DISPATCH_TMP_NAME_RE = re.compile(r"\A\.dispatch-.*\.[0-9a-f]{8}\.tmp\Z")
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_ISO_UTC_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
_LEDGER_INIT_MARKER_KEYS = frozenset(
    {
        "schema",
        "budget_line",
        "registration_id",
        "authorization_seq",
        "limit_digest",
        "ledger_instance_id",
        "created_at_utc",
    }
)
REGISTRATION_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
GATE0_BUDGET_LINES = frozenset({"B-01", "B-12"})
BUDGET_LINES_REQUIRING_REGISTRATION_ID = frozenset(
    {"B-01", "B-06", "B-07", "B-08", "B-09", "B-12"}
)


def is_valid_ledger_instance_id(value: Any) -> bool:
    """Validate 64-char lowercase hex ledger_instance_id (256-bit random token)."""
    return type(value) is str and _HEX64_RE.fullmatch(value) is not None


def generate_ledger_instance_id() -> str:
    """Generate a cryptographically random 256-bit lowercase hex ledger_instance_id."""
    return secrets.token_hex(32)


def expected_ledger_init_marker_rel_path(
    budget_line: str, registration_id: str | None
) -> str:
    """Return canonical repo/init-root relative POSIX path for ledger-init.json."""
    return (
        expected_dispatch_relative_dir(budget_line, registration_id)
        / LEDGER_INIT_MARKER_NAME
    ).as_posix()


def is_valid_registration_id(value: Any) -> bool:
    """Validate path-safe registration_id (matches scripts/validate_budget_authorization.py)."""
    if type(value) is not str:
        return False
    if REGISTRATION_ID_RE.fullmatch(value) is None:
        return False
    if ".." in value or value.endswith(".") or value.endswith(".lock"):
        return False
    return True


def expected_dispatch_relative_dir(budget_line: str, registration_id: str | None) -> Path:
    """Derive canonical ledger relative directory from (budget_line, registration_id)."""
    if type(budget_line) is not str or budget_line not in mp.X_PLANE_BUDGET_LINES:
        raise ValueError(f"invalid X-plane budget_line: {budget_line!r}")
    if budget_line not in BUDGET_LINES_REQUIRING_REGISTRATION_ID:
        if registration_id is not None:
            raise ValueError(
                f"budget_line {budget_line} does not take a registration_id (got {registration_id!r})"
            )
        return Path("reports") / "budget" / budget_line
    if not is_valid_registration_id(registration_id):
        raise ValueError(
            f"budget_line {budget_line} requires a valid path-safe registration_id (got {registration_id!r})"
        )
    assert registration_id is not None
    kind = "gate0" if budget_line in GATE0_BUDGET_LINES else "experiments"
    return Path("reports") / kind / registration_id

MONETARY_BUDGET_LINES = frozenset(
    {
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
)
ITEMIZED_DISPATCH_LINES = frozenset({"B-01", "B-02", "B-07", "B-09", "B-12"})
CALL_UNIT_KINDS = frozenset({"smoke", "canary", "golden_trace"})
UNIT_KINDS = frozenset({"arm_run", "smoke", "canary", "golden_trace"})
DISPATCH_PARTS = frozenset({"smoke", "pilot", "canary", "main", "a0b", "m2", "arms"})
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
TERMINAL_SETTLEMENT = MappingProxyType(
    {
        "completed": "usage",
        "usage_incomplete": "reserve",
        "http_error": "usage",
        "no_response": "reserve",
    }
)
ARM_RUN_ID_RE = re.compile(r"\A(cu-)?[0-9a-f]{32}\Z")
CALL_UNIT_ID_RE = re.compile(r"\Acu-[0-9a-f]{32}\Z")

# Hard normative ceilings that configuration may only tighten, never disable or relax.
SMOKE_PER_CALL_CEILING_MAX_MICROS = 5_000_000
DEFAULT_SMOKE_PER_CALL_CEILING_MICROS = SMOKE_PER_CALL_CEILING_MAX_MICROS
GOLDEN_TRACE_UNIT_CEILING_MAX_MICROS = 1_200_000
DEFAULT_GOLDEN_TRACE_UNIT_CEILING_MICROS = GOLDEN_TRACE_UNIT_CEILING_MAX_MICROS

_PROCESS_LOCK_GUARD = threading.Lock()
_PROCESS_HELD_LOCKS: set[tuple[int, int]] = set()


def _load_metering_proxy() -> Any:
    path = Path(__file__).resolve().parent / "metering_proxy.py"
    spec = importlib.util.spec_from_file_location("rsia_metering_proxy", path)
    assert spec is not None and spec.loader is not None
    module = sys.modules.get("rsia_metering_proxy")
    if module is not None:
        return module
    module = importlib.util.module_from_spec(spec)
    previous, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules["rsia_metering_proxy"] = module
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


mp = _load_metering_proxy()


def _is_exact_int(value: Any) -> bool:
    return type(value) is int


def _is_nonneg_int(value: Any) -> bool:
    return type(value) is int and value >= 0


def _is_pos_int(value: Any) -> bool:
    return type(value) is int and value > 0


def _validate_ceiling(value: Any, *, max_allowed: int, name: str) -> int:
    if not _is_pos_int(value) or value > max_allowed:
        raise ValueError(
            f"{name} must be an exact integer in 1..{max_allowed}, got {value!r}"
        )
    return value


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key!r}")
        out[key] = value
    return out


def _reject_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant: {token}")


def _strict_json_loads(text: str) -> Any:
    try:
        return json.loads(
            text,
            object_pairs_hook=_unique_pairs,
            parse_constant=_reject_constant,
        )
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc


def canonical_jcs_bytes(obj: Any) -> bytes:
    """Serialize a JSON data value in RFC 8785 JCS form (UTF-16 key order, UTF-8)."""
    if obj is None or type(obj) is bool:
        return json.dumps(obj).encode("utf-8")
    if type(obj) is int:
        return str(obj).encode("ascii")
    if type(obj) is str:
        return json.dumps(obj, ensure_ascii=False).encode("utf-8")
    if isinstance(obj, list):
        inner = b",".join(canonical_jcs_bytes(item) for item in obj)
        return b"[" + inner + b"]"
    if isinstance(obj, Mapping):
        items = sorted(obj.items(), key=lambda kv: str(kv[0]).encode("utf-16-be"))
        parts: list[bytes] = []
        for k, v in items:
            if type(k) is not str:
                raise ValueError("JCS object keys must be strings")
            parts.append(
                json.dumps(k, ensure_ascii=False).encode("utf-8")
                + b":"
                + canonical_jcs_bytes(v)
            )
        return b"{" + b",".join(parts) + b"}"
    raise ValueError(f"unsupported value type for JCS serialization: {type(obj).__name__}")


def derive_arm_run_id(
    *,
    registration_id: str,
    cluster_id: str,
    arm: str,
    candidate_id: str | None,
    run_index: int,
    attempt_no: int,
) -> str:
    """Derive 32-hex arm_run_id from rsia.arm_run.v1 preimage (plan2:RV-101, plan2:D-116)."""
    if (
        type(registration_id) is not str
        or not registration_id
        or type(cluster_id) is not str
        or not cluster_id
        or type(arm) is not str
        or not arm
    ):
        raise ValueError("registration_id, cluster_id, and arm must be non-empty strings")
    if candidate_id is not None and (type(candidate_id) is not str or not candidate_id):
        raise ValueError("candidate_id must be a non-empty string or None")
    if not _is_nonneg_int(run_index) or not _is_nonneg_int(attempt_no):
        raise ValueError("run_index and attempt_no must be non-negative integers")
    preimage = {
        "schema": ARM_RUN_SCHEMA,
        "registration_id": registration_id,
        "cluster_id": cluster_id,
        "arm": arm,
        "candidate_id": candidate_id,
        "run_index": run_index,
        "attempt_no": attempt_no,
    }
    return hashlib.sha256(canonical_jcs_bytes(preimage)).hexdigest()[:32]


def derive_call_unit_id(
    budget_line: str,
    registration_id: str | None,
    kind: str,
    name: str,
    attempt_no: int,
) -> str:
    """Derive cu-<32-hex> call_unit_id from rsia.call_unit.v1 preimage (plan2:D-116, plan2:D-121)."""
    if type(budget_line) is not str or budget_line not in MONETARY_BUDGET_LINES:
        raise ValueError(f"unknown monetary budget_line: {budget_line!r}")
    if registration_id is not None and (type(registration_id) is not str or not registration_id):
        raise ValueError("registration_id must be a non-empty string or None")
    if type(kind) is not str or kind not in CALL_UNIT_KINDS:
        raise ValueError(f"invalid call unit kind: {kind!r}")
    if type(name) is not str or not name:
        raise ValueError("name must be a non-empty string")
    if not _is_nonneg_int(attempt_no):
        raise ValueError("attempt_no must be a non-negative integer")
    preimage = {
        "schema": CALL_UNIT_SCHEMA,
        "budget_line": budget_line,
        "registration_id": registration_id,
        "kind": kind,
        "name": name,
        "attempt_no": attempt_no,
    }
    return "cu-" + hashlib.sha256(canonical_jcs_bytes(preimage)).hexdigest()[:32]


def derive_unit_id_from_preimage(preimage: Any) -> str:
    """Derive arm_run_id or call_unit_id directly from an immutable preimage object."""
    if isinstance(preimage, mp.ArmRunPreimage):
        return derive_arm_run_id(
            registration_id=preimage.registration_id,
            cluster_id=preimage.cluster_id,
            arm=preimage.arm,
            candidate_id=preimage.candidate_id,
            run_index=preimage.run_index,
            attempt_no=preimage.attempt_no,
        )
    if isinstance(preimage, mp.CallUnitPreimage):
        return derive_call_unit_id(
            budget_line=preimage.budget_line,
            registration_id=preimage.registration_id,
            kind=preimage.kind,
            name=preimage.name,
            attempt_no=preimage.attempt_no,
        )
    raise ValueError(f"unsupported preimage type: {type(preimage).__name__}")


def validate_call_unit_outcome_keys(record: Any) -> list[str]:
    """Validate required call-unit outcome keys (plan2:D-116, plan2:D-121)."""
    if not isinstance(record, Mapping):
        return ["record must be a JSON object"]
    defects: list[str] = []
    for key in ("budget_line", "name"):
        val = record.get(key)
        if type(val) is not str or not val:
            defects.append(f"{key} must be a non-empty string")
    attempt_no = record.get("attempt_no")
    if not _is_nonneg_int(attempt_no):
        defects.append("attempt_no must be a non-negative integer")
    cuid = record.get("call_unit_id")
    if type(cuid) is not str or CALL_UNIT_ID_RE.fullmatch(cuid) is None:
        defects.append("call_unit_id must match ^cu-[0-9a-f]{32}$")

    budget_line = record.get("budget_line")
    has_part = "part" in record
    part = record.get("part")
    if part is not None and (type(part) is not str or part not in DISPATCH_PARTS):
        defects.append(f"invalid part: {part!r}")

    if type(budget_line) is str and budget_line in ITEMIZED_DISPATCH_LINES:
        if not has_part or part is None:
            defects.append(f"budget_line {budget_line} requires a non-null part")
    elif type(budget_line) is str:
        if has_part and part is not None:
            defects.append(f"budget_line {budget_line!r} requires null or omitted part")
    return defects


@dataclass(frozen=True)
class HardStopDecision:
    refused: bool
    layers_hit: tuple[int, ...]
    reason: str


def check_hard_stops(
    *,
    settled_total: int,
    inflight_total: int,
    u: int,
    limit_total: int,
    settled_part: int | None = None,
    inflight_part: int | None = None,
    limit_part: int | None = None,
    usage_reported_settled_arm: int | None = None,
    c_cap: int | None = None,
    unit_kind: str | None = None,
    is_call_unit: bool = False,
    part: str | None = None,
    smoke_per_call_ceiling: int = SMOKE_PER_CALL_CEILING_MAX_MICROS,
    golden_trace_unit_ceiling: int = GOLDEN_TRACE_UNIT_CEILING_MAX_MICROS,
    settled_call_unit: int = 0,
    inflight_call_unit: int = 0,
) -> HardStopDecision:
    """Evaluate three spend hard-stop layers plus kind-based smoke ($5) and B-05 ($1.20) ceilings.

    Ceilings are selected strictly by unit_kind ('arm_run', 'smoke', 'canary',
    'golden_trace'), never by string prefix inspection (plan2:D-79, plan2:D-105,
    plan2:B-05).
    """
    for label, val in (
        ("settled_total", settled_total),
        ("inflight_total", inflight_total),
        ("u", u),
        ("limit_total", limit_total),
        ("settled_call_unit", settled_call_unit),
        ("inflight_call_unit", inflight_call_unit),
    ):
        if not _is_nonneg_int(val):
            raise ValueError(f"{label} must be a non-negative integer")

    smoke_ceil = _validate_ceiling(
        smoke_per_call_ceiling,
        max_allowed=SMOKE_PER_CALL_CEILING_MAX_MICROS,
        name="smoke_per_call_ceiling",
    )
    golden_ceil = _validate_ceiling(
        golden_trace_unit_ceiling,
        max_allowed=GOLDEN_TRACE_UNIT_CEILING_MAX_MICROS,
        name="golden_trace_unit_ceiling",
    )

    if unit_kind is None:
        if is_call_unit:
            resolved_kind = "smoke" if part == "smoke" else ("canary" if part == "canary" else "golden_trace")
        elif part == "smoke":
            resolved_kind = "smoke"
        else:
            resolved_kind = "arm_run"
    else:
        if type(unit_kind) is not str or unit_kind not in UNIT_KINDS:
            raise ValueError(f"invalid unit_kind: {unit_kind!r}")
        resolved_kind = unit_kind

    if resolved_kind == "smoke" and u > smoke_ceil:
        return HardStopDecision(
            refused=True, layers_hit=(), reason="smoke_per_call_ceiling"
        )

    if resolved_kind == "golden_trace" and settled_call_unit + inflight_call_unit + u > golden_ceil:
        return HardStopDecision(
            refused=True, layers_hit=(), reason="golden_trace_unit_ceiling"
        )

    layers: list[int] = []
    if settled_total + inflight_total + u > limit_total:
        layers.append(1)

    if limit_part is not None:
        if not _is_nonneg_int(limit_part):
            raise ValueError("limit_part must be a non-negative integer")
        sp = 0 if settled_part is None else settled_part
        ip = 0 if inflight_part is None else inflight_part
        if not _is_nonneg_int(sp) or not _is_nonneg_int(ip):
            raise ValueError("settled_part and inflight_part must be non-negative integers")
        if sp + ip + u > limit_part:
            layers.append(2)

    if resolved_kind == "arm_run" and c_cap is not None:
        if not _is_nonneg_int(c_cap):
            raise ValueError("c_cap must be a non-negative integer")
        arm_usage = 0 if usage_reported_settled_arm is None else usage_reported_settled_arm
        if not _is_nonneg_int(arm_usage):
            raise ValueError("usage_reported_settled_arm must be a non-negative integer")
        if arm_usage >= c_cap:
            layers.append(3)

    if not layers:
        return HardStopDecision(refused=False, layers_hit=(), reason="")
    if 1 in layers or 2 in layers:
        reason = "budget_stopped"
    else:
        reason = "truncated_cost_cap"
    return HardStopDecision(refused=True, layers_hit=tuple(layers), reason=reason)


def validate_dispatch_row(record: Any) -> None:
    """Validate one dispatches.jsonl row against dispatch-record.schema.json (plan2:D-116, plan2:D-121)."""
    if not isinstance(record, Mapping):
        raise ValueError("dispatch row must be a JSON object")
    missing = sorted(DISPATCH_REQUIRED_KEYS - set(record))
    if missing:
        raise ValueError(f"missing required keys: {', '.join(missing)}")
    arm_run_id = record["arm_run_id"]
    if type(arm_run_id) is not str or ARM_RUN_ID_RE.fullmatch(arm_run_id) is None:
        raise ValueError("arm_run_id is malformed")
    for key, minimum in (
        ("attempt_no", 0),
        ("request_seq", 0),
        ("authorization_seq", 1),
        ("settled_usd_micros", 0),
    ):
        if not _is_exact_int(record[key]) or record[key] < minimum:
            raise ValueError(f"{key} must be an integer >= {minimum}")
    part = record["part"]
    if part is not None and (type(part) is not str or part not in DISPATCH_PARTS):
        raise ValueError(f"invalid part: {part!r}")
    reason = record["terminal_reason"]
    settled_by = record["settled_by"]
    if type(reason) is not str or reason not in TERMINAL_SETTLEMENT:
        raise ValueError(f"unknown terminal_reason: {reason!r}")
    if "corrects_request_seq" in record:
        target = record["corrects_request_seq"]
        if not _is_nonneg_int(target):
            raise ValueError("corrects_request_seq must be an integer >= 0")
        if reason == "http_error":
            raise ValueError("correction_terminal_http_error")
        if record["settled_usd_micros"] == 0:
            raise ValueError("correction_amount_zero")
    if settled_by != TERMINAL_SETTLEMENT[reason]:
        raise ValueError(
            f"terminal_reason {reason!r} requires settled_by {TERMINAL_SETTLEMENT[reason]!r}"
        )
    if reason == "http_error" and record["settled_usd_micros"] != 0:
        raise ValueError("http_error row must settle 0")


@dataclass(frozen=True)
class PriorDispatchCheckResult:
    accepted: bool
    failed_check: str | None
    recomputed_settled: int = 0
    recomputed_open_reserve: int = 0


def verify_prior_dispatches(
    *,
    target_seq: int,
    declared_settled: int,
    declared_open_reserve: int,
    previous_file_settled: int | None,
    parts_by_seq: Mapping[int, Sequence[str]],
    prior_dispatches: Sequence[Mapping[str, Any]] | None,
    same_series: bool,
) -> PriorDispatchCheckResult:
    """Verify prior dispatch rows, row/correction integrity, and totals (plan2:D-79, plan2:D-121)."""
    if not same_series:
        return PriorDispatchCheckResult(False, "series_mismatch")
    if prior_dispatches is None:
        return PriorDispatchCheckResult(False, "dispatch_records_missing")

    keyed_rows = [r for r in prior_dispatches if "arm_run_id" in r or "request_seq" in r]
    if keyed_rows:
        by_arm: dict[str, list[Mapping[str, Any]]] = {}
        seen_keys: set[tuple[str, int]] = set()
        seen_rows: dict[tuple[str, int, int], Mapping[str, Any]] = {}
        for row in keyed_rows:
            if row["authorization_seq"] not in parts_by_seq:
                return PriorDispatchCheckResult(False, "authorization_file_missing")
            arm = row["arm_run_id"]
            seq = row["request_seq"]
            attempt = row["attempt_no"]
            if (arm, seq) in seen_keys:
                return PriorDispatchCheckResult(False, "duplicate_request_key")
            seen_keys.add((arm, seq))
            by_arm.setdefault(arm, []).append(row)

            if "corrects_request_seq" in row:
                if row.get("terminal_reason") == "http_error":
                    return PriorDispatchCheckResult(False, "correction_terminal_http_error")
                if row["settled_usd_micros"] == 0:
                    return PriorDispatchCheckResult(False, "correction_amount_zero")
                target = row["corrects_request_seq"]
                orig = (
                    seen_rows.get((arm, attempt, target))
                    if _is_nonneg_int(target) and target < seq
                    else None
                )
                if orig is None:
                    return PriorDispatchCheckResult(False, "correction_target_invalid")
                wanted = (
                    ("usage", "completed")
                    if orig.get("terminal_reason") == "http_error"
                    else (orig["settled_by"], orig.get("terminal_reason"))
                )
                actual = (
                    row["authorization_seq"],
                    row["part"],
                    row["settled_by"],
                    row.get("terminal_reason"),
                )
                expected = (orig["authorization_seq"], orig["part"], *wanted)
                if actual != expected:
                    return PriorDispatchCheckResult(False, "correction_key_mismatch")
            seen_rows[(arm, attempt, seq)] = row

        for arm, arm_rows in by_arm.items():
            if len({r["attempt_no"] for r in arm_rows}) != 1:
                return PriorDispatchCheckResult(False, "attempt_no_mixed")
            seqs = sorted(r["request_seq"] for r in arm_rows)
            if seqs != list(range(len(seqs))):
                return PriorDispatchCheckResult(False, "request_seq_gap")

    recomputed_settled = 0
    recomputed_reserve = 0
    for row in prior_dispatches:
        auth_seq = row["authorization_seq"]
        if auth_seq not in parts_by_seq:
            return PriorDispatchCheckResult(False, "authorization_file_missing")
        allowed_parts = parts_by_seq[auth_seq]
        part = row.get("part")
        if allowed_parts:
            if part not in allowed_parts:
                return PriorDispatchCheckResult(False, "part_not_in_authorization")
        else:
            if part is not None:
                return PriorDispatchCheckResult(False, "part_not_in_authorization")

        if auth_seq < target_seq:
            amount = row["settled_usd_micros"]
            if row["settled_by"] == "usage":
                recomputed_settled += amount
            elif row["settled_by"] == "reserve":
                recomputed_reserve += amount
            else:
                return PriorDispatchCheckResult(False, "invalid_settled_by")

    if previous_file_settled is not None and declared_settled < previous_file_settled:
        return PriorDispatchCheckResult(
            False, "settled_below_previous", recomputed_settled, recomputed_reserve
        )
    if declared_settled != recomputed_settled or declared_open_reserve != recomputed_reserve:
        return PriorDispatchCheckResult(
            False, "prior_totals", recomputed_settled, recomputed_reserve
        )
    return PriorDispatchCheckResult(True, None, recomputed_settled, recomputed_reserve)


class LedgerError(Exception):
    """Base error for hard-stop dispatch ledger operations."""


class LedgerLockError(LedgerError):
    """Raised when another process or instance holds the exclusive ledger directory lock."""


class LedgerStateError(LedgerError):
    """Raised when an operation is forbidden in the current ledger state."""


def _fixed_root_setup_hint() -> str:
    return (
        "create persistent fixed roots once with: "
        f"sudo install -d -m 0700 -o <user> -g <user> {FIXED_LEDGER_ROOT} {FIXED_LEDGER_INIT_ROOT}"
    )


def verify_fixed_root_ownership(root: Path) -> None:
    """Verify a fixed root directory exists, is canonical 0700 owned by euid, with safe ancestors.

    Checks all five startup invariants without ever creating ``root``:
      1. ``lstat(root)`` is a real directory and not a symlink;
      2. ``root.resolve() == root``;
      3. ``st_uid == os.geteuid()``;
      4. ``(st_mode & 0o077) == 0``;
      5. every ancestor from ``/`` to ``root.parent`` is a real non-symlink directory
         owned by ``root`` (uid 0) or ``os.geteuid()`` with ``(st_mode & 0o022) == 0``.

    Raises ``LedgerStateError`` with the operator ``install -d -m 0700`` command on any failure.
    """
    hint = _fixed_root_setup_hint()
    if (
        not isinstance(root, Path)
        or not root.is_absolute()
        or root == Path("/")
        or ".." in root.parts
    ):
        raise LedgerStateError(
            f"fixed root must be a canonical non-root absolute Path ({root!r}); {hint}"
        )
    try:
        st = os.lstat(root)
    except FileNotFoundError as exc:
        raise LedgerStateError(
            f"fixed root directory does not exist: {root}; {hint}"
        ) from exc
    except OSError as exc:
        raise LedgerStateError(
            f"cannot stat fixed root directory {root}: {exc}; {hint}"
        ) from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise LedgerStateError(
            f"fixed root must be a real directory and not a symlink: {root}; {hint}"
        )
    try:
        resolved = root.resolve()
    except (OSError, RuntimeError) as exc:
        raise LedgerStateError(
            f"cannot resolve fixed root directory {root}: {exc}; {hint}"
        ) from exc
    if resolved != root:
        raise LedgerStateError(
            f"fixed root must equal its resolved canonical path ({root} != {resolved}); {hint}"
        )
    euid = os.geteuid()
    if st.st_uid != euid:
        raise LedgerStateError(
            f"fixed root {root} owner uid ({st.st_uid}) does not match current euid ({euid}); {hint}"
        )
    mode = stat.S_IMODE(st.st_mode)
    if (mode & 0o077) != 0:
        raise LedgerStateError(
            f"fixed root {root} mode {oct(mode)} must restrict group/other access (0700 required); {hint}"
        )
    for parent in reversed(root.parents):
        try:
            pst = os.lstat(parent)
        except OSError as exc:
            raise LedgerStateError(
                f"cannot stat ancestor {parent} of fixed root {root}: {exc}; {hint}"
            ) from exc
        if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
            raise LedgerStateError(
                f"ancestor {parent} of fixed root {root} must be a real non-symlink directory; {hint}"
            )
        if pst.st_uid not in (0, euid):
            raise LedgerStateError(
                f"ancestor {parent} of fixed root {root} owner uid ({pst.st_uid}) must be 0 or {euid}; {hint}"
            )
        pmode = stat.S_IMODE(pst.st_mode)
        if (pmode & 0o022) != 0:
            raise LedgerStateError(
                f"ancestor {parent} of fixed root {root} mode {oct(pmode)} must not be group/world-writable; {hint}"
            )


class LedgerDamagedError(LedgerStateError):
    """Raised when dispatches.jsonl, inflight WAL, or stop marker is missing, corrupt, or invalid."""


def _fsync_dir(dir_path: Path) -> None:
    fd = os.open(os.fsencode(str(dir_path)), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _read_regular_bytes(path: Path) -> bytes:
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(os.fsencode(str(path)), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise LedgerDamagedError(f"not a regular file: {path.name}")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            return handle.read()
    finally:
        if fd >= 0:
            os.close(fd)


def _create_regular_with_bytes_fsync(path: Path, initial_bytes: bytes = b"") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(
        os.fsencode(str(path)),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )
    try:
        view = memoryview(initial_bytes)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError(f"short write creating {path.name}")
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    _fsync_dir(path.parent)


def _write_backup_file_fsync(src_path: Path, raw: bytes) -> Path:
    stamp = f"{time.time_ns()}-{uuid.uuid4().hex[:8]}"
    bak_path = src_path.with_name(f"{src_path.name}.torn.{stamp}.bak")
    fd = os.open(
        os.fsencode(str(bak_path)),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )
    try:
        view = memoryview(raw)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write saving torn-tail backup")
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    _fsync_dir(bak_path.parent)
    return bak_path


def _truncate_regular_fsync(path: Path, new_size: int) -> None:
    fd = os.open(os.fsencode(str(path)), os.O_RDWR | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise LedgerDamagedError(f"not a regular file: {path.name}")
        os.ftruncate(fd, new_size)
        os.fsync(fd)
    finally:
        os.close(fd)
    _fsync_dir(path.parent)


LEGACY_LEDGER_MESSAGE = (
    "ledger written by an older version without WAL limit_sha256 "
    "(not corrupted; no in-place migration is provided; this version cannot open it; "
    "spend recorded in it still counts against its authorization)"
)


def _legacy_ledger_error_message(config: HardStopConfig) -> str:
    return f"{LEGACY_LEDGER_MESSAGE}; {_manual_remediation_hint(config)}"


class _MissingLimitDigestError(ValueError):
    """Internal marker raised when a valid WAL header/open_seq entry lacks limit_sha256."""


def _validate_wal_entry(obj: Any) -> None:
    if not isinstance(obj, dict):
        raise ValueError("WAL entry must be a JSON object")
    op = obj.get("op")
    if op == "header":
        if obj.get("schema") != WAL_HEADER_SCHEMA:
            raise ValueError("invalid WAL header schema")
        if (
            type(obj.get("budget_line")) is not str
            or obj["budget_line"] not in mp.X_PLANE_BUDGET_LINES
        ):
            raise ValueError("invalid budget_line in WAL header")
        if not _is_pos_int(obj.get("authorization_seq")):
            raise ValueError("invalid authorization_seq in WAL header")
        if "limit_sha256" not in obj:
            raise _MissingLimitDigestError("missing limit_sha256 in WAL header")
        if type(obj["limit_sha256"]) is not str or _HEX64_RE.fullmatch(obj["limit_sha256"]) is None:
            raise ValueError("invalid limit_sha256 in WAL header")
        if not is_valid_ledger_instance_id(obj.get("ledger_instance_id")):
            raise ValueError("missing or invalid ledger_instance_id in WAL header")
        return
    if op == "open_seq":
        if (
            type(obj.get("budget_line")) is not str
            or obj["budget_line"] not in mp.X_PLANE_BUDGET_LINES
        ):
            raise ValueError("invalid budget_line in WAL open_seq")
        if not _is_pos_int(obj.get("authorization_seq")):
            raise ValueError("invalid authorization_seq in WAL open_seq")
        if "limit_sha256" not in obj:
            raise _MissingLimitDigestError("missing limit_sha256 in WAL open_seq")
        if type(obj["limit_sha256"]) is not str or _HEX64_RE.fullmatch(obj["limit_sha256"]) is None:
            raise ValueError("invalid limit_sha256 in WAL open_seq")
        return
    if op == "stopped":
        if (
            type(obj.get("budget_line")) is not str
            or obj["budget_line"] not in mp.X_PLANE_BUDGET_LINES
        ):
            raise ValueError("invalid budget_line in WAL stopped")
        if not _is_pos_int(obj.get("authorization_seq")):
            raise ValueError("invalid authorization_seq in WAL stopped")
        if type(obj.get("reason")) is not str or not obj["reason"]:
            raise ValueError("invalid reason in WAL stopped")
        return
    if op == "correction":
        if (
            type(obj.get("arm_run_id")) is not str
            or ARM_RUN_ID_RE.fullmatch(obj["arm_run_id"]) is None
        ):
            raise ValueError("invalid arm_run_id in WAL correction")
        if (
            not _is_nonneg_int(obj.get("attempt_no"))
            or not _is_nonneg_int(obj.get("request_seq"))
            or not _is_nonneg_int(obj.get("corrects_request_seq"))
            or not _is_pos_int(obj.get("authorization_seq"))
            or not _is_pos_int(obj.get("settled_usd_micros"))
        ):
            raise ValueError("invalid integer field in WAL correction")
        part = obj.get("part")
        if part is not None and (type(part) is not str or part not in DISPATCH_PARTS):
            raise ValueError(f"invalid part in WAL correction: {part!r}")
        if "after_prior_sum" in obj and type(obj["after_prior_sum"]) is not bool:
            raise ValueError("after_prior_sum in WAL correction must be boolean")
        return
    if op == "prior_sum_taken":
        if (
            type(obj.get("budget_line")) is not str
            or obj["budget_line"] not in mp.X_PLANE_BUDGET_LINES
        ):
            raise ValueError("invalid budget_line in WAL prior_sum_taken")
        if not _is_pos_int(obj.get("authorization_seq")):
            raise ValueError("invalid authorization_seq in WAL prior_sum_taken")
        if not _is_nonneg_int(obj.get("prior_settled_usd_micros")) or not _is_nonneg_int(
            obj.get("prior_open_reserve_usd_micros")
        ):
            raise ValueError("invalid totals in WAL prior_sum_taken")
        return
    if op == "kernel_attempt":
        if (
            type(obj.get("budget_line")) is not str
            or obj["budget_line"] not in mp.X_PLANE_BUDGET_LINES
        ):
            raise ValueError("invalid budget_line in WAL kernel_attempt")
        if not _is_pos_int(obj.get("authorization_seq")):
            raise ValueError("invalid authorization_seq in WAL kernel_attempt")
        if not is_valid_ledger_instance_id(obj.get("ledger_instance_id")):
            raise ValueError("invalid ledger_instance_id in WAL kernel_attempt")
        if (
            type(obj.get("arm_run_id")) is not str
            or ARM_RUN_ID_RE.fullmatch(obj["arm_run_id"]) is None
        ):
            raise ValueError("invalid arm_run_id in WAL kernel_attempt")
        if (
            type(obj.get("kernel_binary_sha256")) is not str
            or _HEX64_RE.fullmatch(obj["kernel_binary_sha256"]) is None
        ):
            raise ValueError("invalid kernel_binary_sha256 in WAL kernel_attempt")
        if (
            type(obj.get("attempt_nonce")) is not str
            or _HEX64_RE.fullmatch(obj["attempt_nonce"]) is None
        ):
            raise ValueError("invalid attempt_nonce in WAL kernel_attempt")
        return
    req_id = obj.get("request_id")
    if type(req_id) is not str or not req_id:
        raise ValueError("missing request_id")
    if op == "begin":
        required = {
            "op",
            "request_id",
            "arm_run_id",
            "attempt_no",
            "request_seq",
            "authorization_seq",
            "part",
            "u",
        }
        if not required.issubset(obj):
            raise ValueError("incomplete begin entry")
        if type(obj["arm_run_id"]) is not str or ARM_RUN_ID_RE.fullmatch(obj["arm_run_id"]) is None:
            raise ValueError("invalid arm_run_id in WAL begin")
        if not _is_nonneg_int(obj["attempt_no"]) or not _is_nonneg_int(obj["request_seq"]):
            raise ValueError("invalid attempt_no or request_seq in WAL begin")
        if not _is_pos_int(obj["authorization_seq"]) or not _is_nonneg_int(obj["u"]):
            raise ValueError("invalid authorization_seq or u in WAL begin")
        part = obj["part"]
        if part is not None and (type(part) is not str or part not in DISPATCH_PARTS):
            raise ValueError(f"invalid part in WAL begin: {part!r}")
    elif op == "settled":
        if type(obj.get("arm_run_id")) is not str or not _is_nonneg_int(obj.get("request_seq")):
            raise ValueError("incomplete settled entry")
    else:
        raise ValueError(f"unknown WAL op {op!r}")


def _parse_single_jsonl_line(raw_line: bytes, validator: Callable[[Any], None]) -> dict[str, Any]:
    if not raw_line or b"\r" in raw_line:
        raise ValueError("blank or CR-terminated JSONL line")
    text = raw_line.decode("utf-8")
    obj = _strict_json_loads(text)
    if not isinstance(obj, dict):
        raise ValueError("expected JSON object")
    validator(obj)
    return obj


@dataclass(frozen=True)
class _TailInspection:
    rows: list[dict[str, Any]]
    tail_state: str  # "clean", "complete_no_nl", "unparseable"
    last_parsed: dict[str, Any] | None
    prefix_len: int
    raw: bytes


def _inspect_jsonl_tail(
    path: Path, *, validator: Callable[[Any], None]
) -> _TailInspection:
    """Read-only inspection of JSONL file; NEVER modifies disk. Mid-file corruption raises immediately."""
    try:
        raw = _read_regular_bytes(path)
    except OSError as exc:
        raise LedgerDamagedError(f"cannot read {path.name}: {exc}") from exc
    if not raw:
        return _TailInspection(rows=[], tail_state="clean", last_parsed=None, prefix_len=0, raw=raw)

    has_trailing_nl = raw.endswith(b"\n")
    raw_lines = raw.split(b"\n")[:-1] if has_trailing_nl else raw.split(b"\n")

    valid_rows: list[dict[str, Any]] = []
    for idx, raw_line in enumerate(raw_lines[:-1], 1):
        try:
            valid_rows.append(_parse_single_jsonl_line(raw_line, validator))
        except (UnicodeDecodeError, ValueError) as exc:
            raise LedgerDamagedError(f"{path.name}:{idx}: mid-file corruption: {exc}") from exc

    last_line = raw_lines[-1]
    prefix_len = sum(len(line) + 1 for line in raw_lines[:-1])
    try:
        last_obj = _parse_single_jsonl_line(last_line, validator)
    except (UnicodeDecodeError, ValueError):
        return _TailInspection(
            rows=valid_rows,
            tail_state="unparseable",
            last_parsed=None,
            prefix_len=prefix_len,
            raw=raw,
        )

    if has_trailing_nl:
        valid_rows.append(last_obj)
        return _TailInspection(
            rows=valid_rows,
            tail_state="clean",
            last_parsed=None,
            prefix_len=len(raw),
            raw=raw,
        )
    return _TailInspection(
        rows=valid_rows,
        tail_state="complete_no_nl",
        last_parsed=last_obj,
        prefix_len=prefix_len,
        raw=raw,
    )


def _inspect_wal_tail(path: Path, *, config: HardStopConfig) -> _TailInspection:
    """Read-only whole-file WAL inspection; reports older-version ONLY when every header/open_seq lacks limit_sha256."""
    try:
        raw = _read_regular_bytes(path)
    except OSError as exc:
        raise LedgerDamagedError(f"cannot read {path.name}: {exc}") from exc
    if not raw:
        return _TailInspection(rows=[], tail_state="clean", last_parsed=None, prefix_len=0, raw=raw)

    has_trailing_nl = raw.endswith(b"\n")
    raw_lines = raw.split(b"\n")[:-1] if has_trailing_nl else raw.split(b"\n")

    valid_rows: list[dict[str, Any]] = []
    with_digest_count = 0
    missing_digest_lines: list[tuple[int, str]] = []
    mid_corrupt_lines: list[tuple[int, str]] = []

    for idx, raw_line in enumerate(raw_lines[:-1], 1):
        try:
            obj = _parse_single_jsonl_line(raw_line, _validate_wal_entry)
        except _MissingLimitDigestError as exc:
            missing_digest_lines.append((idx, str(exc)))
        except (UnicodeDecodeError, ValueError) as exc:
            mid_corrupt_lines.append((idx, str(exc)))
        else:
            if obj.get("op") in ("header", "open_seq"):
                with_digest_count += 1
            valid_rows.append(obj)

    last_line = raw_lines[-1]
    last_idx = len(raw_lines)
    prefix_len = sum(len(line) + 1 for line in raw_lines[:-1])
    last_obj: dict[str, Any] | None = None
    last_error: str | None = None
    try:
        last_obj = _parse_single_jsonl_line(last_line, _validate_wal_entry)
    except _MissingLimitDigestError as exc:
        if has_trailing_nl:
            missing_digest_lines.append((last_idx, str(exc)))
        else:
            last_error = str(exc)
    except (UnicodeDecodeError, ValueError) as exc:
        last_error = str(exc)
    else:
        if last_obj.get("op") in ("header", "open_seq"):
            with_digest_count += 1

    if mid_corrupt_lines:
        idx, detail = mid_corrupt_lines[0]
        raise LedgerDamagedError(f"{path.name}:{idx}: mid-file corruption: {detail}")

    if missing_digest_lines:
        if last_error is not None:
            if has_trailing_nl:
                raise LedgerDamagedError(f"{path.name}:{last_idx}: {last_error}")
            idx, detail = missing_digest_lines[0]
            raise LedgerDamagedError(
                f"{path.name}:{idx}: corrupted WAL: {detail} (file also has trailing corruption)"
            )
        if with_digest_count == 0:
            raise LedgerDamagedError(f"{path.name}: {_legacy_ledger_error_message(config)}")
        idx, detail = missing_digest_lines[0]
        raise LedgerDamagedError(
            f"{path.name}:{idx}: corrupted WAL: {detail} "
            "(mixed with entries that include limit_sha256)"
        )

    if last_error is not None:
        if has_trailing_nl and ("limit_sha256" in last_error or "ledger_instance_id" in last_error):
            raise LedgerDamagedError(f"{path.name}:{last_idx}: {last_error}")
        return _TailInspection(
            rows=valid_rows,
            tail_state="unparseable",
            last_parsed=None,
            prefix_len=prefix_len,
            raw=raw,
        )

    assert last_obj is not None
    if has_trailing_nl:
        valid_rows.append(last_obj)
        return _TailInspection(
            rows=valid_rows,
            tail_state="clean",
            last_parsed=None,
            prefix_len=len(raw),
            raw=raw,
        )
    return _TailInspection(
        rows=valid_rows,
        tail_state="complete_no_nl",
        last_parsed=last_obj,
        prefix_len=prefix_len,
        raw=raw,
    )


def _load_jsonl_strict(path: Path) -> list[dict[str, Any]]:
    try:
        raw = _read_regular_bytes(path)
    except OSError as exc:
        raise LedgerDamagedError(f"cannot read {path.name}: {exc}") from exc
    if not raw:
        return []
    if not raw.endswith(b"\n"):
        raise LedgerDamagedError(f"truncated trailing line in {path.name}")
    raw_lines = raw.split(b"\n")[:-1]
    rows: list[dict[str, Any]] = []
    for idx, raw_line in enumerate(raw_lines, 1):
        if not raw_line or b"\r" in raw_line:
            raise LedgerDamagedError(f"{path.name}:{idx}: blank or CR-terminated JSONL line")
        try:
            text = raw_line.decode("utf-8")
            obj = _strict_json_loads(text)
        except (UnicodeDecodeError, ValueError) as exc:
            raise LedgerDamagedError(f"{path.name}:{idx}: {exc}") from exc
        if not isinstance(obj, dict):
            raise LedgerDamagedError(f"{path.name}:{idx}: expected JSON object")
        rows.append(obj)
    return rows


def load_dispatch_rows(path: Path) -> list[dict[str, Any]]:
    """Read and validate every row of a dispatches.jsonl file strictly (no repair)."""
    rows = _load_jsonl_strict(path)
    for idx, row in enumerate(rows, 1):
        try:
            validate_dispatch_row(row)
        except ValueError as exc:
            raise LedgerDamagedError(f"{path.name}:{idx}: {exc}") from exc
    return rows


def _detect_legacy_wal_without_limit_digest(
    path: Path, *, config: HardStopConfig
) -> str | None:
    """Read-only whole-file check returning older-version message ONLY when every header/open_seq lacks limit_sha256."""
    if not path.exists() or path.is_symlink() or not path.is_file():
        return None
    try:
        raw = _read_regular_bytes(path)
    except (OSError, LedgerDamagedError):
        return None
    if not raw or not raw.endswith(b"\n"):
        return None
    raw_lines = raw.split(b"\n")[:-1]
    with_digest_count = 0
    missing_digest_count = 0
    for raw_line in raw_lines:
        try:
            obj = _parse_single_jsonl_line(raw_line, _validate_wal_entry)
        except _MissingLimitDigestError:
            missing_digest_count += 1
        except (UnicodeDecodeError, ValueError):
            return None
        else:
            if obj.get("op") in ("header", "open_seq"):
                with_digest_count += 1
    if missing_digest_count > 0 and with_digest_count == 0:
        return f"{path.name}: {_legacy_ledger_error_message(config)}"
    return None


def _load_wal_strict(
    path: Path, *, config: HardStopConfig | None = None
) -> list[dict[str, Any]]:
    rows = _load_jsonl_strict(path)
    with_digest_count = 0
    missing_digest_lines: list[tuple[int, str]] = []
    for idx, entry in enumerate(rows, 1):
        try:
            _validate_wal_entry(entry)
        except _MissingLimitDigestError as exc:
            missing_digest_lines.append((idx, str(exc)))
        except ValueError as exc:
            raise LedgerDamagedError(f"{path.name}:{idx}: {exc}") from exc
        else:
            if entry.get("op") in ("header", "open_seq"):
                with_digest_count += 1
    if missing_digest_lines:
        if with_digest_count == 0:
            msg = (
                _legacy_ledger_error_message(config)
                if config is not None
                else LEGACY_LEDGER_MESSAGE
            )
            raise LedgerDamagedError(f"{path.name}: {msg}")
        idx, detail = missing_digest_lines[0]
        raise LedgerDamagedError(
            f"{path.name}:{idx}: corrupted WAL: {detail} "
            "(mixed with entries that include limit_sha256)"
        )
    return rows


def _read_and_validate_stop_marker(
    marker_path: Path, *, expected_budget_line: str, expected_seq: int
) -> dict[str, Any]:
    if not marker_path.exists() and not marker_path.is_symlink():
        raise LedgerStateError(
            f"missing stop marker for authorization_seq {expected_seq}: {marker_path.name}"
        )
    try:
        raw = _read_regular_bytes(marker_path)
        obj = _strict_json_loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, LedgerDamagedError) as exc:
        raise LedgerDamagedError(f"corrupt or symlinked stop marker: {exc}") from exc
    if (
        not isinstance(obj, dict)
        or obj.get("schema") != STOP_MARKER_SCHEMA
        or obj.get("budget_line") != expected_budget_line
        or obj.get("authorization_seq") != expected_seq
        or type(obj.get("reason")) is not str
        or not obj["reason"]
    ):
        raise LedgerDamagedError(
            f"invalid stop marker payload for authorization_seq {expected_seq}"
        )
    return obj


def _acquire_dir_lock_handle(dir_path: Path, *, create_dir: bool) -> tuple[int, tuple[int, int], int]:
    if create_dir:
        dir_path.mkdir(parents=True, exist_ok=True)
    elif not dir_path.is_dir():
        raise LedgerDamagedError(f"ledger directory does not exist: {dir_path}")
    lock_path = dir_path / ".dispatch-ledger.lock"
    existed = lock_path.exists()
    fd = os.open(
        os.fsencode(str(lock_path)),
        os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
        0o600,
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise LedgerLockError("ledger lock path is not a regular file")
        if not existed:
            os.fsync(fd)
            _fsync_dir(dir_path)
        key = (st.st_dev, st.st_ino)
        with _PROCESS_LOCK_GUARD:
            if key in _PROCESS_HELD_LOCKS:
                raise LedgerLockError(
                    f"ledger directory already locked in this process: {dir_path}"
                )
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                    raise LedgerLockError(
                        f"ledger directory is locked by another process: {dir_path}"
                    ) from exc
                raise
            _PROCESS_HELD_LOCKS.add(key)
        return fd, key, os.getpid()
    except Exception:
        os.close(fd)
        raise


def _release_dir_lock_handle(fd: int, key: tuple[int, int] | None, owner_pid: int) -> None:
    """Release directory lock ONLY if called by the PID that acquired it (fork-safe)."""
    is_owner = os.getpid() == owner_pid
    if fd >= 0:
        if is_owner:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass
    if is_owner and key is not None:
        with _PROCESS_LOCK_GUARD:
            _PROCESS_HELD_LOCKS.discard(key)


@dataclass(frozen=True)
class PriorAuthorizationSpec:
    """Explicit prior authorization metadata from authorization files (never guessed)."""

    authorization_seq: int
    dispatches_path: Path
    part_names: tuple[str, ...] = ()
    inflight_log_path: Path | None = None
    registration_id: str | None = None

    def __post_init__(self) -> None:
        if not _is_pos_int(self.authorization_seq):
            raise ValueError("prior authorization_seq must be a positive integer")
        if not isinstance(self.dispatches_path, Path):
            raise ValueError("dispatches_path must be a Path")
        if self.inflight_log_path is not None and not isinstance(self.inflight_log_path, Path):
            raise ValueError("inflight_log_path must be a Path or None")
        if self.registration_id is not None and not is_valid_registration_id(self.registration_id):
            raise ValueError(f"invalid prior registration_id: {self.registration_id!r}")
        if not isinstance(self.part_names, tuple) or any(
            type(p) is not str or p not in DISPATCH_PARTS for p in self.part_names
        ):
            raise ValueError(f"invalid prior part_names: {self.part_names!r}")

    @property
    def resolved_inflight_path(self) -> Path:
        if self.inflight_log_path is not None:
            return self.inflight_log_path
        return self.dispatches_path.parent / "inflight.jsonl"


@dataclass(frozen=True)
class HardStopConfig:
    budget_line: str
    authorization_seq: int
    limit_total_usd_micros: int
    part_limits_usd_micros: Mapping[str, int]
    dispatches_path: Path
    inflight_log_path: Path
    ledger_root: Path
    registration_id: str | None = None
    smoke_per_call_ceiling_usd_micros: int = SMOKE_PER_CALL_CEILING_MAX_MICROS
    golden_trace_unit_ceiling_usd_micros: int = GOLDEN_TRACE_UNIT_CEILING_MAX_MICROS
    prior_authorizations: tuple[PriorAuthorizationSpec, ...] = ()


def _compute_limit_digest(config: HardStopConfig) -> str:
    """Compute canonical JCS SHA-256 over the authorization's budget limits and ceilings."""
    payload = {
        "authorization_seq": config.authorization_seq,
        "budget_line": config.budget_line,
        "golden_trace_unit_ceiling_usd_micros": config.golden_trace_unit_ceiling_usd_micros,
        "limit_total_usd_micros": config.limit_total_usd_micros,
        "part_limits_usd_micros": {
            k: config.part_limits_usd_micros[k]
            for k in sorted(config.part_limits_usd_micros)
        },
        "smoke_per_call_ceiling_usd_micros": config.smoke_per_call_ceiling_usd_micros,
    }
    return hashlib.sha256(canonical_jcs_bytes(payload)).hexdigest()


def build_ledger_init_marker_payload(
    config: HardStopConfig,
    *,
    ledger_instance_id: str,
    authorization_seq: int | None = None,
    limit_digest: str | None = None,
    created_at_utc: str | None = None,
) -> dict[str, Any]:
    """Construct a strict rsia.ledger_init.v1 JSON document bound to ledger_instance_id."""
    if not is_valid_ledger_instance_id(ledger_instance_id):
        raise ValueError(f"invalid ledger_instance_id: {ledger_instance_id!r}")
    eff_seq = config.authorization_seq if authorization_seq is None else authorization_seq
    if not _is_pos_int(eff_seq):
        raise ValueError(f"invalid marker authorization_seq: {eff_seq!r}")
    eff_digest = _compute_limit_digest(config) if limit_digest is None else limit_digest
    if type(eff_digest) is not str or _HEX64_RE.fullmatch(eff_digest) is None:
        raise ValueError(f"invalid marker limit_digest: {eff_digest!r}")
    ts = (
        datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if created_at_utc is None
        else created_at_utc
    )
    if type(ts) is not str or _ISO_UTC_RE.fullmatch(ts) is None:
        raise ValueError(f"invalid marker created_at_utc: {ts!r}")
    return {
        "schema": LEDGER_INIT_MARKER_SCHEMA,
        "budget_line": config.budget_line,
        "registration_id": config.registration_id,
        "authorization_seq": eff_seq,
        "limit_digest": eff_digest,
        "ledger_instance_id": ledger_instance_id,
        "created_at_utc": ts,
    }


def validate_ledger_init_marker_doc(
    doc: Any,
    *,
    expected_budget_line: str,
    expected_registration_id: str | None,
    expected_max_seq: int,
    expected_wal_header_seq: int | None = None,
    expected_wal_header_limit_sha256: str | None = None,
    expected_ledger_instance_id: str | None = None,
    source_label: str = LEDGER_INIT_MARKER_NAME,
) -> dict[str, Any]:
    """Strictly validate a parsed rsia.ledger_init.v1 JSON document against expected bindings."""
    if not isinstance(doc, dict):
        raise LedgerDamagedError(f"{source_label}: init marker must be a JSON object")
    if set(doc.keys()) != _LEDGER_INIT_MARKER_KEYS:
        raise LedgerDamagedError(
            f"{source_label}: init marker keys mismatch "
            f"(got {sorted(doc.keys())}, expected {sorted(_LEDGER_INIT_MARKER_KEYS)})"
        )
    if doc.get("schema") != LEDGER_INIT_MARKER_SCHEMA:
        raise LedgerDamagedError(
            f"{source_label}: invalid init marker schema {doc.get('schema')!r}"
        )
    if doc.get("budget_line") != expected_budget_line:
        raise LedgerDamagedError(
            f"{source_label}: init marker budget_line {doc.get('budget_line')!r} "
            f"!= expected {expected_budget_line!r}"
        )
    if doc.get("registration_id") != expected_registration_id:
        raise LedgerDamagedError(
            f"{source_label}: init marker registration_id {doc.get('registration_id')!r} "
            f"!= expected {expected_registration_id!r}"
        )
    marker_seq = doc.get("authorization_seq")
    if not _is_pos_int(marker_seq) or marker_seq > expected_max_seq:
        raise LedgerDamagedError(
            f"{source_label}: init marker authorization_seq {marker_seq!r} "
            f"out of range 1..{expected_max_seq}"
        )
    if expected_wal_header_seq is not None and marker_seq != expected_wal_header_seq:
        raise LedgerDamagedError(
            f"{source_label}: init marker authorization_seq ({marker_seq}) "
            f"!= WAL header authorization_seq ({expected_wal_header_seq})"
        )
    marker_digest = doc.get("limit_digest")
    if type(marker_digest) is not str or _HEX64_RE.fullmatch(marker_digest) is None:
        raise LedgerDamagedError(f"{source_label}: invalid init marker limit_digest")
    if expected_wal_header_limit_sha256 is not None and not hmac.compare_digest(
        marker_digest, expected_wal_header_limit_sha256
    ):
        raise LedgerDamagedError(
            f"{source_label}: init marker limit_digest does not match WAL header limit_sha256"
        )
    marker_instance = doc.get("ledger_instance_id")
    if not is_valid_ledger_instance_id(marker_instance):
        raise LedgerDamagedError(
            f"{source_label}: invalid or missing ledger_instance_id {marker_instance!r}"
        )
    if expected_ledger_instance_id is not None and not hmac.compare_digest(
        marker_instance, expected_ledger_instance_id
    ):
        raise LedgerDamagedError(
            f"{source_label}: ledger_instance_id mismatch "
            f"(marker={marker_instance[:12]}... != wal={expected_ledger_instance_id[:12]}...)"
        )
    created_at = doc.get("created_at_utc")
    if type(created_at) is not str or _ISO_UTC_RE.fullmatch(created_at) is None:
        raise LedgerDamagedError(
            f"{source_label}: invalid created_at_utc {created_at!r}"
        )
    return dict(doc)


def read_wal_header_from_disk(
    inflight_path: Path, *, expected_budget_line: str | None = None
) -> dict[str, Any]:
    """Read and strictly validate line 1 (WAL header) of inflight.jsonl via O_NOFOLLOW."""
    try:
        raw = _read_regular_bytes(inflight_path)
    except OSError as exc:
        raise LedgerDamagedError(f"cannot read WAL header from {inflight_path}: {exc}") from exc
    if not raw or b"\n" not in raw:
        raise LedgerDamagedError(f"{inflight_path.name}: missing complete WAL header line")
    first_line = raw.split(b"\n", 1)[0]
    try:
        hdr = _parse_single_jsonl_line(first_line, _validate_wal_entry)
    except (UnicodeDecodeError, ValueError) as exc:
        raise LedgerDamagedError(f"{inflight_path.name}: invalid WAL header: {exc}") from exc
    if hdr.get("op") != "header" or hdr.get("schema") != WAL_HEADER_SCHEMA:
        raise LedgerDamagedError(f"{inflight_path.name}: line 1 is not a valid WAL header")
    if expected_budget_line is not None and hdr.get("budget_line") != expected_budget_line:
        raise LedgerDamagedError(
            f"{inflight_path.name}: WAL header budget_line {hdr.get('budget_line')!r} "
            f"!= expected {expected_budget_line!r}"
        )
    return hdr


def _is_dispatch_ledger_instance(obj: Any) -> bool:
    if isinstance(obj, HardStopDispatchLedger):
        return True
    cls = type(obj)
    if cls.__name__ != "HardStopDispatchLedger":
        return False
    mod = sys.modules.get(cls.__module__)
    mod_file = getattr(mod, "__file__", None)
    if not mod_file:
        return False
    try:
        return Path(mod_file).resolve() == Path(__file__).resolve()
    except OSError:
        return False


def verify_local_init_marker_for_ledger(ledger: Any) -> dict[str, Any]:
    """Verify persistent FIXED_LEDGER_INIT_ROOT marker exists and binds to ledger's WAL ledger_instance_id."""
    if not _is_dispatch_ledger_instance(ledger):
        raise TypeError(
            f"ledger must be a HardStopDispatchLedger instance; got {type(ledger).__name__}"
        )
    verify_fixed_root_ownership(FIXED_LEDGER_ROOT)
    verify_fixed_root_ownership(FIXED_LEDGER_INIT_ROOT)
    cfg = ledger.config
    _validate_config_ledger_paths(cfg)
    with ledger._lock:
        ledger._check_owner_pid_locked()
        if ledger.damaged or not ledger.backfill_done:
            raise LedgerStateError(
                "ledger is damaged or has not completed recover(); refusing dispatch setup"
            )
        ledger._verify_pinned_locked(ledger._pinned_inflight, "inflight.jsonl")
        mem_instance_id = ledger._ledger_instance_id
        mem_hdr_seq = ledger._wal_header_authorization_seq
        mem_hdr_limit = ledger._wal_header_limit_sha256
    if (
        not is_valid_ledger_instance_id(mem_instance_id)
        or not _is_pos_int(mem_hdr_seq)
        or type(mem_hdr_limit) is not str
        or _HEX64_RE.fullmatch(mem_hdr_limit) is None
    ):
        raise LedgerDamagedError("ledger missing verified in-memory WAL header identity")
    assert mem_instance_id is not None and mem_hdr_seq is not None

    disk_hdr = read_wal_header_from_disk(
        cfg.inflight_log_path, expected_budget_line=cfg.budget_line
    )
    if (
        not hmac.compare_digest(disk_hdr["ledger_instance_id"], mem_instance_id)
        or disk_hdr["authorization_seq"] != mem_hdr_seq
        or not hmac.compare_digest(disk_hdr["limit_sha256"], mem_hdr_limit)
    ):
        raise LedgerDamagedError(
            "on-disk WAL header identity diverges from in-memory recovered ledger"
        )

    rel_dir = expected_dispatch_relative_dir(cfg.budget_line, cfg.registration_id)
    cur = FIXED_LEDGER_INIT_ROOT
    for part in rel_dir.parts:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                raise LedgerStateError(
                    f"ledger not initialized for ({cfg.budget_line}, {cfg.registration_id!r}): "
                    f"missing init marker directory {cur}"
                ) from exc
            raise LedgerDamagedError(f"cannot inspect init marker directory {cur}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise LedgerDamagedError(
                f"init marker directory component must be a real non-symlink directory: {cur}"
            )

    marker_path = cur / LEDGER_INIT_MARKER_NAME
    try:
        raw = _read_regular_bytes(marker_path)
    except FileNotFoundError as exc:
        raise LedgerStateError(
            f"ledger not initialized for ({cfg.budget_line}, {cfg.registration_id!r}): "
            f"missing init marker at {marker_path}"
        ) from exc
    except OSError as exc:
        raise LedgerDamagedError(f"cannot read init marker {marker_path}: {exc}") from exc
    try:
        doc = _strict_json_loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise LedgerDamagedError(
            f"corrupt JSON in local init marker {marker_path}: {exc}"
        ) from exc
    return validate_ledger_init_marker_doc(
        doc,
        expected_budget_line=cfg.budget_line,
        expected_registration_id=cfg.registration_id,
        expected_max_seq=cfg.authorization_seq,
        expected_wal_header_seq=mem_hdr_seq,
        expected_wal_header_limit_sha256=mem_hdr_limit,
        expected_ledger_instance_id=mem_instance_id,
        source_label=str(marker_path),
    )


def _manual_remediation_hint(config: HardStopConfig) -> str:
    if config.registration_id is not None:
        return (
            "verify prior spend against main and external archives, preserve existing files "
            "and backups for audit, and either restore verified files for recover() or "
            "re-register under a new registration_id"
        )
    return (
        "verify prior spend against main and external archives, preserve existing files "
        "and backups for audit, and manually reconcile or restore verified dispatches.jsonl "
        "and inflight.jsonl under this budget line directory (this budget line has no registration_id)"
    )


def _successor_marker_path(prior_dir: Path, prior_seq: int) -> Path:
    return prior_dir / f".dispatch-successor-s{prior_seq}.json"


def _parse_successor_marker(path: Path) -> dict[str, Any]:
    raw = _read_regular_bytes(path)
    obj = _strict_json_loads(raw.decode("utf-8"))
    if (
        not isinstance(obj, dict)
        or obj.get("schema") != SUCCESSOR_MARKER_SCHEMA
        or type(obj.get("budget_line")) is not str
        or obj["budget_line"] not in mp.X_PLANE_BUDGET_LINES
        or not _is_pos_int(obj.get("authorization_seq"))
        or not _is_pos_int(obj.get("prior_authorization_seq"))
    ):
        raise LedgerDamagedError(f"invalid successor marker payload: {path.name}")
    reg = obj.get("registration_id")
    if reg is not None and not is_valid_registration_id(reg):
        raise LedgerDamagedError(f"invalid registration_id in successor marker: {path.name}")
    return obj


def _cleanup_dispatch_tmp_files(directory: Path) -> None:
    """Remove leftover atomic-publish .tmp trash files in an already-locked directory."""
    if not directory.is_dir() or directory.is_symlink():
        return
    removed = False
    for entry in directory.iterdir():
        if (
            _DISPATCH_TMP_NAME_RE.fullmatch(entry.name)
            and not entry.is_symlink()
            and entry.is_file()
        ):
            try:
                entry.unlink()
                removed = True
            except FileNotFoundError:
                pass
    if removed:
        _fsync_dir(directory)


def _publish_marker_exclusive_atomic(
    target: Path,
    payload: bytes,
    *,
    hook: Callable[[str], None] | None,
    hook_prefix: str,
) -> bool:
    """Atomically publish a marker via O_EXCL temp -> fsync -> os.link -> dir fsync -> unlink tmp.

    Returns True if published by this call, or False if ``target`` already existed on ``os.link``
    (in which case the temp file is unlinked and the caller must re-read ``target`` without retrying).
    """
    tmp_path = target.parent / f"{target.name}.{uuid.uuid4().hex[:8]}.tmp"
    fd = os.open(
        os.fsencode(str(tmp_path)),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )
    try:
        split_at = max(1, len(payload) // 2)
        view1 = memoryview(payload[:split_at])
        while view1:
            written = os.write(fd, view1)
            if written <= 0:
                raise OSError(f"short write creating {tmp_path.name}")
            view1 = view1[written:]
        if hook is not None:
            hook(f"partial_write:{hook_prefix}")
        view2 = memoryview(payload[split_at:])
        while view2:
            written = os.write(fd, view2)
            if written <= 0:
                raise OSError(f"short write creating {tmp_path.name}")
            view2 = view2[written:]
        if hook is not None:
            hook(f"after_write:{hook_prefix}")
        os.fsync(fd)
    finally:
        os.close(fd)
    if hook is not None:
        hook(f"after_fsync_tmp:{hook_prefix}")
    try:
        os.link(str(tmp_path), str(target))
    except FileExistsError:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        return False
    if hook is not None:
        hook(f"after_link:{hook_prefix}")
    _fsync_dir(target.parent)
    if hook is not None:
        hook(f"after_fsync_dir:{hook_prefix}")
    tmp_path.unlink(missing_ok=True)
    if hook is not None:
        hook(f"after_unlink_tmp:{hook_prefix}")
    return True


def _validate_config_ledger_paths(config: HardStopConfig) -> Path:
    """Enforce absolute paths, zero symlinks below ledger_root, and derived canonical dirs."""
    if not isinstance(config.ledger_root, Path):
        raise ValueError("ledger_root is required and must be a Path")
    if not config.ledger_root.is_absolute():
        raise ValueError(f"ledger_root must be an absolute path: {config.ledger_root}")
    if not config.dispatches_path.is_absolute():
        raise ValueError(f"dispatches_path must be an absolute path: {config.dispatches_path}")
    if not config.inflight_log_path.is_absolute():
        raise ValueError(f"inflight_log_path must be an absolute path: {config.inflight_log_path}")
    if config.dispatches_path.name != "dispatches.jsonl":
        raise ValueError(f"dispatches_path must be named 'dispatches.jsonl': {config.dispatches_path}")
    if config.inflight_log_path.name != "inflight.jsonl":
        raise ValueError(f"inflight_log_path must be named 'inflight.jsonl': {config.inflight_log_path}")

    expected_rel = expected_dispatch_relative_dir(config.budget_line, config.registration_id)
    try:
        effective_root = config.ledger_root.resolve()
        expected_dir = effective_root / expected_rel
        if expected_dir.resolve() != expected_dir:
            raise ValueError(
                f"symlink forbidden below ledger_root for derived directory {expected_dir}"
            )
        if config.dispatches_path.parent.is_symlink() or config.inflight_log_path.parent.is_symlink():
            raise ValueError("ledger directory must not be a symlink")
        d_parent = config.dispatches_path.parent.resolve()
        i_parent = config.inflight_log_path.parent.resolve()
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"cannot resolve ledger path: {exc}") from exc

    if d_parent != i_parent:
        raise ValueError("dispatches_path and inflight_log_path must reside in the same directory")
    if d_parent != expected_dir:
        raise ValueError(
            f"ledger directory {d_parent} does not match derived directory {expected_dir} "
            f"for ({config.budget_line}, {config.registration_id!r}) under ledger_root {effective_root}"
        )

    for spec in config.prior_authorizations:
        if not spec.dispatches_path.is_absolute():
            raise ValueError(
                f"prior authorization_seq {spec.authorization_seq} dispatches_path must be absolute: {spec.dispatches_path}"
            )
        prior_inflight = spec.resolved_inflight_path
        if not prior_inflight.is_absolute():
            raise ValueError(
                f"prior authorization_seq {spec.authorization_seq} inflight_log_path must be absolute: {prior_inflight}"
            )
        if spec.dispatches_path.name != "dispatches.jsonl":
            raise ValueError(
                f"prior authorization_seq {spec.authorization_seq} dispatch file must be named 'dispatches.jsonl'"
            )
        prior_reg = (
            spec.registration_id
            if spec.registration_id is not None
            else (
                config.registration_id
                if config.budget_line in BUDGET_LINES_REQUIRING_REGISTRATION_ID
                else None
            )
        )
        prior_rel = expected_dispatch_relative_dir(config.budget_line, prior_reg)
        try:
            expected_prior_dir = effective_root / prior_rel
            if expected_prior_dir.resolve() != expected_prior_dir:
                raise ValueError(
                    f"symlink forbidden below ledger_root for prior directory {expected_prior_dir}"
                )
            if spec.dispatches_path.parent.is_symlink() or prior_inflight.parent.is_symlink():
                raise ValueError(
                    f"prior authorization_seq {spec.authorization_seq} directory must not be a symlink"
                )
            actual_prior_dir = spec.dispatches_path.parent.resolve()
            actual_prior_inflight_dir = prior_inflight.parent.resolve()
        except (OSError, RuntimeError) as exc:
            raise ValueError(f"cannot resolve prior ledger path: {exc}") from exc
        if actual_prior_dir != expected_prior_dir:
            raise ValueError(
                f"prior authorization_seq {spec.authorization_seq} directory {actual_prior_dir} "
                f"does not match derived directory {expected_prior_dir} "
                f"for ({config.budget_line}, {prior_reg!r}); same-registration renewals cannot split directories"
            )
        if actual_prior_inflight_dir != actual_prior_dir:
            raise ValueError(
                f"prior authorization_seq {spec.authorization_seq} inflight log must reside in prior ledger directory"
            )
    return effective_root


@dataclass
class _PinnedFile:
    path: Path
    fd: int
    dev: int
    ino: int
    size: int


@dataclass(frozen=True)
class _InflightEntry:
    request_id: str
    arm_run_id: str
    attempt_no: int
    request_seq: int
    authorization_seq: int
    part: str | None
    u: int
    unit_kind: str


class HardStopDispatchLedger:
    """Crash-safe, process-locked three-tier hard-stop gate and append-only dispatches.jsonl writer.

    Thread-safe across concurrent arm runs (different MeteringProxyServer instances).
    Holds an exclusive directory lock until close() / process exit.
    """

    def __init__(
        self,
        config: HardStopConfig,
        *,
        _write_hook: Callable[[str], None] | None = None,
    ) -> None:
        if type(config.budget_line) is not str or config.budget_line not in mp.X_PLANE_BUDGET_LINES:
            raise ValueError(f"invalid X-plane budget_line: {config.budget_line!r}")
        if not _is_pos_int(config.authorization_seq):
            raise ValueError("authorization_seq must be a positive integer")
        if not _is_pos_int(config.limit_total_usd_micros):
            raise ValueError("limit_total_usd_micros must be a positive integer")

        allowed_line_parts = mp.BUDGET_LINE_PARTS[config.budget_line]
        if allowed_line_parts:
            if not config.part_limits_usd_micros:
                raise ValueError(
                    f"itemized budget_line {config.budget_line} requires part_limits_usd_micros"
                )
            for part_name, limit_val in config.part_limits_usd_micros.items():
                if type(part_name) is not str or part_name not in allowed_line_parts:
                    raise ValueError(
                        f"part {part_name!r} is not valid for budget_line {config.budget_line}"
                    )
                if not _is_nonneg_int(limit_val):
                    raise ValueError(
                        f"part limit must be non-negative integer for {part_name!r}"
                    )
        else:
            if config.part_limits_usd_micros:
                raise ValueError(
                    f"non-itemized budget_line {config.budget_line} must have empty part_limits_usd_micros"
                )

        _validate_ceiling(
            config.smoke_per_call_ceiling_usd_micros,
            max_allowed=SMOKE_PER_CALL_CEILING_MAX_MICROS,
            name="smoke_per_call_ceiling_usd_micros",
        )
        _validate_ceiling(
            config.golden_trace_unit_ceiling_usd_micros,
            max_allowed=GOLDEN_TRACE_UNIT_CEILING_MAX_MICROS,
            name="golden_trace_unit_ceiling_usd_micros",
        )

        # Require explicit prior authorization records for EVERY seq in 1..authorization_seq-1.
        expected_prior_seqs = set(range(1, config.authorization_seq))
        seen_prior_seqs: set[int] = set()
        for spec in config.prior_authorizations:
            if not isinstance(spec, PriorAuthorizationSpec):
                raise ValueError("prior_authorizations entries must be PriorAuthorizationSpec")
            if spec.authorization_seq in seen_prior_seqs:
                raise ValueError(f"duplicate prior authorization_seq {spec.authorization_seq}")
            if spec.authorization_seq not in expected_prior_seqs:
                raise ValueError(
                    f"unexpected prior authorization_seq {spec.authorization_seq} for seq {config.authorization_seq}"
                )
            seen_prior_seqs.add(spec.authorization_seq)
        if seen_prior_seqs != expected_prior_seqs:
            missing = sorted(expected_prior_seqs - seen_prior_seqs)
            raise ValueError(
                f"missing prior authorization specs for authorization_seq {missing}"
            )

        self._effective_root = _validate_config_ledger_paths(config)

        self.config = config
        self._write_hook = _write_hook
        self._ledger_dir = config.dispatches_path.parent
        self._stop_marker_path = (
            self._ledger_dir / f".dispatch-stopped-s{config.authorization_seq}.json"
        )
        self._init_sentinel_path = self._ledger_dir / INIT_SENTINEL_NAME
        self._lock = threading.Lock()
        self.backfill_done = False
        self.damaged = False
        self.stopped = False
        self.stop_reason: str | None = None
        self.escalations: list[dict[str, Any]] = []

        self._rows: list[dict[str, Any]] = []
        self._prior_external_rows: list[dict[str, Any]] = []
        self._settled_total_current = 0
        self._settled_part_current: dict[str, int] = {}
        self._usage_settled_by_arm: dict[str, int] = {}
        self._total_settled_by_unit: dict[str, int] = {}
        self._next_seq_by_arm: dict[str, int] = {}
        self._attempt_no_by_arm: dict[str, int] = {}
        self._inflight: dict[str, _InflightEntry] = {}
        self._stopped_settled_entries: dict[str, _InflightEntry] = {}
        self._active_proxies: set[str] = set()
        self._prior_sum_taken: bool = False
        self._prior_sum_snapshot: dict[str, int] | None = None
        self._ledger_instance_id: str | None = None
        self._wal_header_authorization_seq: int | None = None
        self._wal_header_limit_sha256: str | None = None
        self._kernel_attempts: dict[str, dict[str, str]] = {}
        self._prior_external_kernel_attempts: dict[str, dict[str, str]] = {}
        self._begun_arm_ids: set[str] = set()
        self._prior_external_begun_arm_ids: set[str] = set()

        self._dir_lock_fd: int = -1
        self._dir_lock_key: tuple[int, int] | None = None
        self._dir_lock_pid: int = -1
        self._prior_dir_locks: list[tuple[int, tuple[int, int], int]] = []
        self._pinned_dispatches: _PinnedFile | None = None
        self._pinned_inflight: _PinnedFile | None = None

        self._acquire_all_directory_locks()

    def _check_owner_pid_locked(self) -> None:
        if os.getpid() != self._dir_lock_pid:
            raise LedgerLockError(
                "ledger handle belongs to parent process and cannot be used in a forked child"
            )

    def register_proxy(self, proxy_id: str) -> None:
        with self._lock:
            self._check_owner_pid_locked()
            self._active_proxies.add(str(proxy_id))

    def unregister_proxy(self, proxy_id: str) -> None:
        with self._lock:
            self._check_owner_pid_locked()
            self._active_proxies.discard(str(proxy_id))

    @property
    def budget_line(self) -> str:
        return self.config.budget_line

    @property
    def settled_total_current(self) -> int:
        with self._lock:
            self._check_owner_pid_locked()
            return self._settled_total_current

    @property
    def ledger_instance_id(self) -> str | None:
        with self._lock:
            self._check_owner_pid_locked()
            return self._ledger_instance_id

    @property
    def wal_header_authorization_seq(self) -> int | None:
        with self._lock:
            self._check_owner_pid_locked()
            return self._wal_header_authorization_seq

    @property
    def wal_header_limit_sha256(self) -> str | None:
        with self._lock:
            self._check_owner_pid_locked()
            return self._wal_header_limit_sha256

    def _acquire_all_directory_locks(self) -> None:
        current_dir_resolved = self._ledger_dir.resolve()
        external_dirs_map: dict[Path, Path] = {}
        for spec in self.config.prior_authorizations:
            pdir = spec.dispatches_path.parent
            pres = pdir.resolve()
            if pres != current_dir_resolved and pres not in external_dirs_map:
                external_dirs_map[pres] = pdir

        # Acquire all distinct external prior dir locks FIRST (sorted) so a busy prior dir
        # never leaves an orphan lock file in a fresh renewal directory, then lock current dir.
        try:
            for pres in sorted(external_dirs_map, key=str):
                pdir = external_dirs_map[pres]
                pfd, pkey, ppid = _acquire_dir_lock_handle(pdir, create_dir=False)
                self._prior_dir_locks.append((pfd, pkey, ppid))
            fd, key, pid = _acquire_dir_lock_handle(self._ledger_dir, create_dir=True)
            self._dir_lock_fd = fd
            self._dir_lock_key = key
            self._dir_lock_pid = pid
        except Exception:
            self.close()
            raise

    def __enter__(self) -> HardStopDispatchLedger:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _close_pinned_locked(self) -> None:
        for slot in (self._pinned_dispatches, self._pinned_inflight):
            if slot is not None and slot.fd >= 0:
                try:
                    os.close(slot.fd)
                except OSError:
                    pass
                slot.fd = -1
        self._pinned_dispatches = None
        self._pinned_inflight = None

    def close(self) -> None:
        """Close pinned file descriptors and release locks owned by this PID (fork-safe)."""
        with self._lock:
            self._close_pinned_locked()
            for pfd, pkey, ppid in self._prior_dir_locks:
                _release_dir_lock_handle(pfd, pkey, ppid)
            self._prior_dir_locks.clear()
            if self._dir_lock_fd >= 0 or self._dir_lock_key is not None:
                _release_dir_lock_handle(
                    self._dir_lock_fd, self._dir_lock_key, self._dir_lock_pid
                )
                self._dir_lock_fd = -1
                self._dir_lock_key = None
                self._dir_lock_pid = -1

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _cleanup_all_locked_tmp_files_locked(self) -> None:
        dirs: set[Path] = {self._ledger_dir.resolve()}
        for spec in self.config.prior_authorizations:
            dirs.add(spec.dispatches_path.parent.resolve())
        for d in sorted(dirs, key=str):
            _cleanup_dispatch_tmp_files(d)

    @classmethod
    def _has_ledger_traces(cls, config: HardStopConfig) -> list[str]:
        ledger_dir = config.dispatches_path.parent
        traces: list[str] = []
        for p in (config.dispatches_path, config.inflight_log_path):
            if p.exists() or p.is_symlink():
                traces.append(p.name)
        if ledger_dir.is_dir():
            for entry in ledger_dir.iterdir():
                name = entry.name
                if (
                    _DISPATCH_TMP_NAME_RE.fullmatch(name)
                    and not entry.is_symlink()
                    and entry.is_file()
                ):
                    continue
                if name not in traces:
                    traces.append(name)
        return sorted(traces)

    @classmethod
    def _expected_prior_targets(cls, config: HardStopConfig) -> list[dict[str, Any]]:
        return [
            {
                "authorization_seq": spec.authorization_seq,
                "dir": str(spec.dispatches_path.parent.resolve()),
            }
            for spec in sorted(config.prior_authorizations, key=lambda s: s.authorization_seq)
        ]

    @classmethod
    def _build_init_sentinel_bytes(
        cls, config: HardStopConfig, *, ledger_instance_id: str | None = None
    ) -> bytes:
        eff_id = generate_ledger_instance_id() if ledger_instance_id is None else ledger_instance_id
        if not is_valid_ledger_instance_id(eff_id):
            raise ValueError(f"invalid ledger_instance_id: {eff_id!r}")
        return (
            json.dumps(
                {
                    "schema": INIT_SENTINEL_SCHEMA,
                    "budget_line": config.budget_line,
                    "registration_id": config.registration_id,
                    "authorization_seq": config.authorization_seq,
                    "ledger_instance_id": eff_id,
                    "prior_targets": cls._expected_prior_targets(config),
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")

    @classmethod
    def _parse_and_validate_init_sentinel(
        cls, sentinel_path: Path, config: HardStopConfig
    ) -> dict[str, Any]:
        if sentinel_path.is_symlink() or not sentinel_path.is_file():
            raise LedgerDamagedError(f"init sentinel is symlink or non-regular: {sentinel_path.name}")
        raw_s = _read_regular_bytes(sentinel_path)
        if not raw_s.endswith(b"\n"):
            raise LedgerDamagedError("init sentinel is incomplete or truncated")
        try:
            s_obj = _strict_json_loads(raw_s.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise LedgerDamagedError(f"init sentinel is unparseable: {exc}") from exc
        if (
            not isinstance(s_obj, dict)
            or s_obj.get("schema") != INIT_SENTINEL_SCHEMA
            or s_obj.get("budget_line") != config.budget_line
            or s_obj.get("registration_id") != config.registration_id
            or s_obj.get("authorization_seq") != config.authorization_seq
            or not is_valid_ledger_instance_id(s_obj.get("ledger_instance_id"))
            or s_obj.get("prior_targets") != cls._expected_prior_targets(config)
        ):
            raise LedgerDamagedError("init sentinel metadata does not match config")
        return s_obj

    @classmethod
    def _can_prove_interrupted_zero_spend_init(
        cls, config: HardStopConfig
    ) -> tuple[bool, str, dict[str, Any] | None]:
        """Return (True, reason, parsed_sentinel_or_None) ONLY when zero prior spend is provable.

        Ignores atomic-publish trash files matching _DISPATCH_TMP_NAME_RE. Two provable cases:
          1. Directory contains ONLY `.dispatch-ledger.lock`, with NO other files.
          2. Directory contains `.dispatch-ledger.lock` + complete config-matching
             `.dispatch-init-in-progress.json`, plus optionally empty dispatches.jsonl
             and/or header-only (or torn first-line) inflight.jsonl, and NO other files.
        """
        ledger_dir = config.dispatches_path.parent
        if not ledger_dir.is_dir() or ledger_dir.is_symlink():
            return False, "ledger directory does not exist or is a symlink", None

        allowed_names = {
            ".dispatch-ledger.lock",
            INIT_SENTINEL_NAME,
            config.dispatches_path.name,
            config.inflight_log_path.name,
        }
        names: set[str] = set()
        for entry in ledger_dir.iterdir():
            name = entry.name
            if (
                _DISPATCH_TMP_NAME_RE.fullmatch(name)
                and not entry.is_symlink()
                and entry.is_file()
            ):
                continue
            if entry.is_symlink():
                return False, f"symlink present in ledger directory: {name}", None
            if name not in allowed_names:
                return False, f"non-init file/trace present: {name}", None
            names.add(name)

        if not names:
            return False, "no interrupted initialization traces present", None

        sentinel_path = ledger_dir / INIT_SENTINEL_NAME
        d_path = config.dispatches_path
        i_path = config.inflight_log_path
        has_d = config.dispatches_path.name in names
        has_i = config.inflight_log_path.name in names
        has_sentinel = INIT_SENTINEL_NAME in names

        # Case 1: lock-only (no sentinel, no ledger files).
        if not has_sentinel:
            if not has_d and not has_i and names == {".dispatch-ledger.lock"}:
                return True, "ok_lock_only", None
            return False, "missing init sentinel while ledger files exist", None

        # Case 2: init sentinel present -> MUST be complete, regular, and config-matching.
        try:
            parsed_sentinel = cls._parse_and_validate_init_sentinel(sentinel_path, config)
        except (OSError, LedgerDamagedError) as exc:
            return False, str(exc), None

        if has_d:
            try:
                if _read_regular_bytes(d_path) != b"":
                    return False, "dispatches.jsonl is non-empty", None
            except (OSError, LedgerDamagedError) as exc:
                return False, f"cannot verify dispatches.jsonl: {exc}", None

        if has_i:
            try:
                raw_i = _read_regular_bytes(i_path)
            except (OSError, LedgerDamagedError) as exc:
                return False, f"cannot verify inflight.jsonl: {exc}", None
            if raw_i:
                lines = raw_i.split(b"\n")
                non_empty = [ln for ln in lines if ln]
                if len(non_empty) > 1:
                    return False, "inflight.jsonl has more than a header line", None
                if raw_i.endswith(b"\n"):
                    try:
                        hdr = _parse_single_jsonl_line(non_empty[0], _validate_wal_entry)
                    except _MissingLimitDigestError:
                        return False, _legacy_ledger_error_message(config), None
                    except (UnicodeDecodeError, ValueError) as exc:
                        return False, f"inflight.jsonl header invalid: {exc}", None
                    if (
                        hdr.get("op") != "header"
                        or hdr.get("budget_line") != config.budget_line
                        or hdr.get("authorization_seq") != config.authorization_seq
                        or hdr.get("limit_sha256") != _compute_limit_digest(config)
                        or hdr.get("ledger_instance_id") != parsed_sentinel.get("ledger_instance_id")
                    ):
                        return False, "inflight.jsonl line 1 is not matching WAL header", None
                else:
                    for forbidden in (b'"begin"', b'"settled"', b'"stopped"', b'"correction"', b'"open_seq"'):
                        if forbidden in raw_i:
                            return False, "inflight.jsonl contains non-header WAL op", None
        return True, "ok_with_complete_sentinel", parsed_sentinel

    def _prior_identities(self) -> tuple[tuple[str, str | None, int], set[tuple[str, str | None, int]]]:
        self_identity = (
            self.config.budget_line,
            self.config.registration_id,
            self.config.authorization_seq,
        )
        prior_identities: set[tuple[str, str | None, int]] = set()
        for spec in self.config.prior_authorizations:
            prior_reg = (
                spec.registration_id
                if spec.registration_id is not None
                else (
                    self.config.registration_id
                    if self.config.budget_line in BUDGET_LINES_REQUIRING_REGISTRATION_ID
                    else None
                )
            )
            prior_identities.add((self.config.budget_line, prior_reg, spec.authorization_seq))
        return self_identity, prior_identities

    def _validate_existing_successor_marker_locked(
        self,
        marker: Path,
        prior_seq: int,
        self_identity: tuple[str, str | None, int],
        prior_identities: set[tuple[str, str | None, int]],
        *,
        allow_self_claim: bool,
    ) -> None:
        if marker.is_symlink() or not marker.is_file():
            raise LedgerDamagedError(
                f"prior authorization_seq {prior_seq} successor marker {marker.name} is a symlink "
                f"or non-regular file; manual remediation required: {_manual_remediation_hint(self.config)}"
            )
        try:
            existing = _parse_successor_marker(marker)
        except (OSError, UnicodeDecodeError, ValueError, LedgerDamagedError) as exc:
            raise LedgerDamagedError(
                f"prior authorization_seq {prior_seq} has unparseable/corrupt successor marker "
                f"{marker.name}; manual remediation required: {_manual_remediation_hint(self.config)}"
            ) from exc
        if existing["prior_authorization_seq"] != prior_seq:
            raise LedgerDamagedError(
                f"successor marker {marker.name} has mismatched prior_authorization_seq; "
                f"manual remediation required: {_manual_remediation_hint(self.config)}"
            )
        target = (
            existing["budget_line"],
            existing["registration_id"],
            existing["authorization_seq"],
        )
        if target == self_identity:
            if not allow_self_claim:
                raise LedgerDamagedError(
                    f"prior authorization_seq {prior_seq} is already claimed by this successor "
                    f"{self_identity!r} without intact ledger files or complete init sentinel; "
                    f"manual remediation required: {_manual_remediation_hint(self.config)}"
                )
            return
        if target in prior_identities:
            return
        raise LedgerStateError(
            f"prior authorization_seq {prior_seq} is already claimed by another successor {target!r}"
        )

    def _verify_priors_claimable_locked(self, *, allow_self_claim: bool) -> None:
        """Read-only check before initialize_new or resume publishes an init sentinel."""
        if not self.config.prior_authorizations:
            return
        self_identity, prior_identities = self._prior_identities()
        for spec in sorted(self.config.prior_authorizations, key=lambda s: s.authorization_seq):
            prior_dir = spec.dispatches_path.parent.resolve()
            marker = _successor_marker_path(prior_dir, spec.authorization_seq)
            if not marker.exists() and not marker.is_symlink():
                continue
            self._validate_existing_successor_marker_locked(
                marker,
                spec.authorization_seq,
                self_identity,
                prior_identities,
                allow_self_claim=allow_self_claim,
            )

    def _claim_prior_successors_locked(self, *, allow_self_claim: bool) -> None:
        """Atomically and exclusively claim every prior authorization directory."""
        if not self.config.prior_authorizations:
            return
        self_identity, prior_identities = self._prior_identities()
        for spec in sorted(self.config.prior_authorizations, key=lambda s: s.authorization_seq):
            prior_dir = spec.dispatches_path.parent.resolve()
            marker = _successor_marker_path(prior_dir, spec.authorization_seq)
            if marker.exists() or marker.is_symlink():
                self._validate_existing_successor_marker_locked(
                    marker,
                    spec.authorization_seq,
                    self_identity,
                    prior_identities,
                    allow_self_claim=allow_self_claim,
                )
                continue

            payload_bytes = (
                json.dumps(
                    {
                        "schema": SUCCESSOR_MARKER_SCHEMA,
                        "budget_line": self.config.budget_line,
                        "registration_id": self.config.registration_id,
                        "authorization_seq": self.config.authorization_seq,
                        "prior_authorization_seq": spec.authorization_seq,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                )
                + "\n"
            ).encode("utf-8")

            published = _publish_marker_exclusive_atomic(
                marker,
                payload_bytes,
                hook=self._write_hook,
                hook_prefix=f"successor_marker:s{spec.authorization_seq}",
            )
            if not published:
                # Marker appeared before os.link (concurrent successor): re-read without retrying!
                self._validate_existing_successor_marker_locked(
                    marker,
                    spec.authorization_seq,
                    self_identity,
                    prior_identities,
                    allow_self_claim=allow_self_claim,
                )

    @classmethod
    def _wal_header_bytes(
        cls, config: HardStopConfig, *, ledger_instance_id: str | None = None
    ) -> bytes:
        eff_id = generate_ledger_instance_id() if ledger_instance_id is None else ledger_instance_id
        if not is_valid_ledger_instance_id(eff_id):
            raise ValueError(f"invalid ledger_instance_id: {eff_id!r}")
        return (
            json.dumps(
                {
                    "op": "header",
                    "schema": WAL_HEADER_SCHEMA,
                    "budget_line": config.budget_line,
                    "authorization_seq": config.authorization_seq,
                    "ledger_instance_id": eff_id,
                    "limit_sha256": _compute_limit_digest(config),
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")

    @classmethod
    def initialize_new(
        cls,
        config: HardStopConfig,
        *,
        _write_hook: Callable[[str], None] | None = None,
    ) -> HardStopDispatchLedger:
        """Explicit first-time ledger activation in a clean directory with WAL header + dir fsync.

        Refuses if ANY ledger trace exists in the directory or if any prior authorization
        shares the same directory/file path (same-directory renewals must call recover()).
        """
        _validate_config_ledger_paths(config)

        current_dir_resolved = config.dispatches_path.parent.resolve()
        current_file_resolved = config.dispatches_path.resolve()
        for spec in config.prior_authorizations:
            if (
                spec.dispatches_path.resolve() == current_file_resolved
                or spec.dispatches_path.parent.resolve() == current_dir_resolved
            ):
                raise LedgerStateError(
                    "same-directory renewal shares prior path; call recover() instead of initialize_new()"
                )

        traces = cls._has_ledger_traces(config)
        if traces:
            provable, why, _ = cls._can_prove_interrupted_zero_spend_init(config)
            if provable:
                raise LedgerStateError(
                    "initialize_new refused: interrupted zero-spend initialization detected "
                    f"({why}); call HardStopDispatchLedger.resume_interrupted_init(config) to complete initialization"
                )
            legacy_msg = _detect_legacy_wal_without_limit_digest(
                config.inflight_log_path, config=config
            )
            if legacy_msg is not None:
                raise LedgerStateError(f"initialize_new refused: {legacy_msg}")
            raise LedgerStateError(
                f"initialize_new refused: ledger traces already exist in directory ({traces}) "
                f"and zero prior spend cannot be proven ({why}); manual remediation required: "
                f"{_manual_remediation_hint(config)}"
            )

        ledger = cls(config, _write_hook=_write_hook)
        sentinel_path = ledger._init_sentinel_path
        try:
            with ledger._lock:
                ledger._cleanup_all_locked_tmp_files_locked()
            d_path = config.dispatches_path
            i_path = config.inflight_log_path
            if d_path.exists() or d_path.is_symlink() or i_path.exists() or i_path.is_symlink():
                raise LedgerStateError(
                    "initialize_new requires non-existent dispatches.jsonl and inflight.jsonl"
                )
            # Verify external prior authorizations AND confirm every prior is claimable
            # BEFORE publishing the init sentinel (allow_self_claim=False blocks re-init after ledger deletion).
            with ledger._lock:
                ledger._load_external_prior_files_locked()
                ledger._verify_priors_claimable_locked(allow_self_claim=False)
            instance_id = generate_ledger_instance_id()
            sentinel_bytes = cls._build_init_sentinel_bytes(
                config, ledger_instance_id=instance_id
            )
            published_sentinel = _publish_marker_exclusive_atomic(
                sentinel_path,
                sentinel_bytes,
                hook=_write_hook,
                hook_prefix="init_sentinel",
            )
            if not published_sentinel:
                existing_sentinel = cls._parse_and_validate_init_sentinel(sentinel_path, config)
                instance_id = str(existing_sentinel["ledger_instance_id"])

            # Exclusively claim prior authorization directories before creating ledger files.
            with ledger._lock:
                ledger._claim_prior_successors_locked(allow_self_claim=False)

            _create_regular_with_bytes_fsync(d_path, b"")
            if _write_hook is not None:
                _write_hook("after_fsync:init_dispatches")

            _create_regular_with_bytes_fsync(
                i_path, cls._wal_header_bytes(config, ledger_instance_id=instance_id)
            )
            if _write_hook is not None:
                _write_hook("after_fsync:init_inflight")

            sentinel_path.unlink()
            _fsync_dir(sentinel_path.parent)
            if _write_hook is not None:
                _write_hook("after_unlink:init_sentinel")

            ledger.recover()
            return ledger
        except BaseException:
            # Once the init sentinel is published on disk, keep both lock and sentinel so the
            # next attempt runs resume_interrupted_init(); only unlink the lock if sentinel was never linked.
            if not sentinel_path.exists() and not sentinel_path.is_symlink():
                try:
                    (config.dispatches_path.parent / ".dispatch-ledger.lock").unlink(missing_ok=True)
                except OSError:
                    pass
            ledger.close()
            raise

    @classmethod
    def resume_interrupted_init(
        cls,
        config: HardStopConfig,
        *,
        _write_hook: Callable[[str], None] | None = None,
    ) -> HardStopDispatchLedger:
        """Complete an initialize_new() interrupted by crash ONLY when zero spend is provable."""
        _validate_config_ledger_paths(config)
        current_dir_resolved = config.dispatches_path.parent.resolve()
        current_file_resolved = config.dispatches_path.resolve()
        for spec in config.prior_authorizations:
            if (
                spec.dispatches_path.resolve() == current_file_resolved
                or spec.dispatches_path.parent.resolve() == current_dir_resolved
            ):
                raise LedgerStateError(
                    "same-directory renewal shares prior path; call recover() instead of resume_interrupted_init()"
                )

        # Check pre-existing traces BEFORE cls(config) creates a new lock file on an empty directory!
        pre_traces = cls._has_ledger_traces(config)
        if not pre_traces:
            raise LedgerStateError(
                "resume_interrupted_init refused: no interrupted initialization traces exist; "
                "call initialize_new(config) for a clean directory"
            )
        # Validate zero-spend provability before creating a missing lock file (preserves disk bytes on refusal!).
        pre_provable, pre_why, _ = cls._can_prove_interrupted_zero_spend_init(config)
        if not pre_provable:
            legacy_msg = _detect_legacy_wal_without_limit_digest(
                config.inflight_log_path, config=config
            )
            if legacy_msg is not None:
                raise LedgerDamagedError(f"resume_interrupted_init refused: {legacy_msg}")
            raise LedgerDamagedError(
                f"resume_interrupted_init refused: cannot prove zero prior spend ({pre_why}); "
                f"manual remediation required: {_manual_remediation_hint(config)}"
            )

        ledger = cls(config, _write_hook=_write_hook)
        try:
            with ledger._lock:
                ledger._cleanup_all_locked_tmp_files_locked()
            provable, why, parsed_sentinel = cls._can_prove_interrupted_zero_spend_init(config)
            if not provable:
                raise LedgerDamagedError(
                    f"resume_interrupted_init refused: cannot prove zero prior spend ({why}); "
                    f"manual remediation required: {_manual_remediation_hint(config)}"
                )
            had_complete_sentinel = parsed_sentinel is not None
            with ledger._lock:
                ledger._load_external_prior_files_locked()
                ledger._verify_priors_claimable_locked(allow_self_claim=had_complete_sentinel)
            # Ensure a complete init sentinel is published atomically before claiming priors / writing files.
            sentinel_path = ledger._init_sentinel_path
            if had_complete_sentinel:
                assert parsed_sentinel is not None
                instance_id = str(parsed_sentinel["ledger_instance_id"])
            else:
                instance_id = generate_ledger_instance_id()
                published_sentinel = _publish_marker_exclusive_atomic(
                    sentinel_path,
                    cls._build_init_sentinel_bytes(config, ledger_instance_id=instance_id),
                    hook=_write_hook,
                    hook_prefix="init_sentinel",
                )
                if not published_sentinel:
                    existing_sentinel = cls._parse_and_validate_init_sentinel(sentinel_path, config)
                    instance_id = str(existing_sentinel["ledger_instance_id"])
            with ledger._lock:
                ledger._claim_prior_successors_locked(allow_self_claim=had_complete_sentinel)
            d_path = config.dispatches_path
            i_path = config.inflight_log_path
            if not d_path.exists():
                _create_regular_with_bytes_fsync(d_path, b"")
                if _write_hook is not None:
                    _write_hook("after_fsync:init_dispatches")
            if i_path.exists():
                i_path.unlink()
                _fsync_dir(i_path.parent)
            _create_regular_with_bytes_fsync(
                i_path, cls._wal_header_bytes(config, ledger_instance_id=instance_id)
            )
            if _write_hook is not None:
                _write_hook("after_fsync:init_inflight")
            sentinel_path.unlink(missing_ok=True)
            _fsync_dir(ledger._ledger_dir)
            if _write_hook is not None:
                _write_hook("after_unlink:init_sentinel")
            ledger.recover()
            return ledger
        except BaseException:
            ledger.close()
            raise

    def _fail_damaged_locked(self, reason: str) -> None:
        self.damaged = True
        self.stopped = True
        self.stop_reason = self.stop_reason or "dispatch_record_damaged"
        self.backfill_done = False
        self.escalations.append({"reason": "dispatch_record_damaged_or_missing", "detail": reason})
        raise LedgerDamagedError(reason)

    def _open_and_pin_locked(self, path: Path) -> _PinnedFile:
        try:
            fd = os.open(os.fsencode(str(path)), os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
        except OSError as exc:
            self._fail_damaged_locked(f"cannot open {path.name}: {exc}")
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                os.close(fd)
                self._fail_damaged_locked(f"{path.name} is not a regular file")
            return _PinnedFile(
                path=path, fd=fd, dev=st.st_dev, ino=st.st_ino, size=st.st_size
            )
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

    def _verify_pinned_locked(self, slot: _PinnedFile | None, label: str) -> _PinnedFile:
        if self.damaged:
            raise LedgerDamagedError("ledger is damaged; refusing further writes")
        if slot is None or slot.fd < 0:
            self._fail_damaged_locked(f"{label} descriptor is not pinned")
        assert slot is not None
        try:
            lst = os.lstat(slot.path)
            fst = os.fstat(slot.fd)
        except OSError as exc:
            self._fail_damaged_locked(f"{label} vanished or unreadable: {exc}")
        if not stat.S_ISREG(lst.st_mode) or not stat.S_ISREG(fst.st_mode):
            self._fail_damaged_locked(f"{label} replaced with non-regular file")
        if (lst.st_dev, lst.st_ino) != (slot.dev, slot.ino) or (fst.st_dev, fst.st_ino) != (
            slot.dev,
            slot.ino,
        ):
            self._fail_damaged_locked(f"{label} device/inode changed on disk")
        if lst.st_size != slot.size or fst.st_size != slot.size:
            self._fail_damaged_locked(
                f"{label} length changed externally (expected {slot.size}, disk {lst.st_size})"
            )
        return slot

    def _append_pinned_jsonl_locked(
        self,
        slot: _PinnedFile | None,
        record: Mapping[str, Any],
        *,
        label: str,
        hook_stage: str,
    ) -> None:
        pinned = self._verify_pinned_locked(slot, label)
        line = (
            json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
                "utf-8"
            )
            + b"\n"
        )
        try:
            view = memoryview(line)
            while view:
                written = os.write(pinned.fd, view)
                if written <= 0:
                    raise OSError(f"short write to {label}")
                view = view[written:]
            if self._write_hook is not None:
                self._write_hook(f"after_write:{hook_stage}")
            os.fsync(pinned.fd)
            if self._write_hook is not None:
                self._write_hook(f"after_fsync:{hook_stage}")
            pinned.size += len(line)
        except BaseException as exc:
            self.damaged = True
            self.stopped = True
            self.stop_reason = self.stop_reason or f"{hook_stage}_write_failed"
            self.backfill_done = False
            self.escalations.append({"reason": f"{hook_stage}_write_failed", "detail": str(exc)})
            if isinstance(exc, LedgerDamagedError):
                raise
            if isinstance(exc, OSError):
                raise LedgerDamagedError(f"{label} write/fsync failed: {exc}") from exc
            raise

    def _persist_stop_marker_locked(self, reason: str) -> None:
        if self.damaged:
            raise LedgerDamagedError("ledger is damaged; cannot persist stop marker")
        # Halt in-memory dispatches immediately even if subsequent disk persistence fails.
        self.stopped = True
        self.stop_reason = reason
        # 1) Append durable stop record into WAL FIRST so restart stays stopped even if marker write fails/vanishes.
        if self._pinned_inflight is not None:
            self._append_pinned_jsonl_locked(
                self._pinned_inflight,
                {
                    "op": "stopped",
                    "budget_line": self.config.budget_line,
                    "authorization_seq": self.config.authorization_seq,
                    "reason": reason,
                },
                label="inflight.jsonl",
                hook_stage="wal_stopped",
            )
        # 2) Atomically write + fsync + replace + dir-fsync the stop marker file.
        marker_path = self._stop_marker_path
        payload = (
            json.dumps(
                {
                    "schema": STOP_MARKER_SCHEMA,
                    "budget_line": self.config.budget_line,
                    "authorization_seq": self.config.authorization_seq,
                    "reason": reason,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")
        tmp_path = marker_path.with_name(f"{marker_path.name}.{uuid.uuid4().hex[:8]}.tmp")
        try:
            fd = os.open(
                os.fsencode(str(tmp_path)),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
            )
            try:
                view = memoryview(payload)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise OSError("short write on stop marker")
                    view = view[written:]
                if self._write_hook is not None:
                    self._write_hook("after_write:stop_marker")
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp_path, marker_path)
            _fsync_dir(marker_path.parent)
            if self._write_hook is not None:
                self._write_hook("after_fsync:stop_marker")
        except BaseException as exc:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            self.damaged = True
            self.stopped = True
            self.stop_reason = reason
            self.backfill_done = False
            self.escalations.append({"reason": "stop_marker_write_failed", "detail": str(exc)})
            if isinstance(exc, OSError):
                raise LedgerDamagedError(f"failed to persist stop marker: {exc}") from exc
            raise
        self.stopped = True
        self.stop_reason = reason

    def _load_stop_marker_locked(self) -> None:
        marker_path = self._stop_marker_path
        if not marker_path.exists() and not marker_path.is_symlink():
            return
        try:
            obj = _read_and_validate_stop_marker(
                marker_path,
                expected_budget_line=self.config.budget_line,
                expected_seq=self.config.authorization_seq,
            )
        except LedgerError as exc:
            self._fail_damaged_locked(str(exc))
        self.stopped = True
        self.stop_reason = obj["reason"]

    def _parts_by_seq_map(self) -> dict[int, tuple[str, ...]]:
        mapping: dict[int, tuple[str, ...]] = {
            spec.authorization_seq: spec.part_names
            for spec in self.config.prior_authorizations
        }
        mapping[self.config.authorization_seq] = tuple(self.config.part_limits_usd_micros.keys())
        return mapping

    def _validate_file_rows_locked(
        self, rows: Sequence[Mapping[str, Any]], known_seqs: set[int]
    ) -> None:
        parts_by_seq = {
            seq: parts for seq, parts in self._parts_by_seq_map().items() if seq in known_seqs
        }
        settled = sum(r["settled_usd_micros"] for r in rows if r["settled_by"] == "usage")
        reserve = sum(r["settled_usd_micros"] for r in rows if r["settled_by"] == "reserve")
        res = verify_prior_dispatches(
            target_seq=self.config.authorization_seq + 1,
            declared_settled=settled,
            declared_open_reserve=reserve,
            previous_file_settled=None,
            parts_by_seq=parts_by_seq,
            prior_dispatches=rows,
            same_series=True,
        )
        if not res.accepted:
            self._fail_damaged_locked(f"dispatch integrity failed: {res.failed_check}")

    def _verify_rows_backed_by_wal_locked(
        self,
        rows: Sequence[Mapping[str, Any]],
        begins_by_key: Mapping[tuple[str, int], Mapping[str, Any]],
        corrections_by_key: Mapping[tuple[str, int], Mapping[str, Any]],
        *,
        label: str,
    ) -> None:
        for idx, row in enumerate(rows, 1):
            key = (row["arm_run_id"], row["request_seq"])
            if "corrects_request_seq" in row:
                target_key = (row["arm_run_id"], row["corrects_request_seq"])
                corr_wal = corrections_by_key.get(key)
                target_begin = begins_by_key.get(target_key)
                if corr_wal is None or target_begin is None:
                    self._fail_damaged_locked(
                        f"{label}:{idx}: correction row {key!r} missing matching WAL record"
                    )
                if (
                    target_begin["attempt_no"] != corr_wal["attempt_no"]
                    or target_begin["authorization_seq"] != corr_wal["authorization_seq"]
                    or target_begin["part"] != corr_wal["part"]
                ):
                    self._fail_damaged_locked(
                        f"{label}:{idx}: WAL correction {key!r} disagrees with WAL begin"
                    )
                if (
                    corr_wal["attempt_no"] != row["attempt_no"]
                    or corr_wal["authorization_seq"] != row["authorization_seq"]
                    or corr_wal["part"] != row["part"]
                    or corr_wal["corrects_request_seq"] != row["corrects_request_seq"]
                    or corr_wal["settled_usd_micros"] != row["settled_usd_micros"]
                ):
                    self._fail_damaged_locked(
                        f"{label}:{idx}: correction row {key!r} fields disagree with WAL correction"
                    )
            else:
                begin = begins_by_key.get(key)
                if begin is None:
                    self._fail_damaged_locked(
                        f"{label}:{idx}: dispatch row {key!r} has no matching WAL begin entry"
                    )
                if (
                    begin["attempt_no"] != row["attempt_no"]
                    or begin["authorization_seq"] != row["authorization_seq"]
                    or begin["part"] != row["part"]
                ):
                    self._fail_damaged_locked(
                        f"{label}:{idx}: dispatch row {key!r} metadata disagrees with WAL begin"
                    )

    def _parse_wal_records_locked(
        self, wal_entries: Sequence[Mapping[str, Any]], *, label: str
    ) -> tuple[
        dict[str, dict[str, Any]],
        dict[tuple[str, int], dict[str, Any]],
        set[str],
        dict[tuple[str, int], dict[str, Any]],
        dict[int, str],
        set[int],
        dict[int, dict[str, int]],
        dict[int, str],
        dict[str, dict[str, str]],
    ]:
        if not wal_entries or wal_entries[0].get("op") != "header":
            self._fail_damaged_locked(f"{label}: missing mandatory WAL header line")
        hdr = wal_entries[0]
        if (
            hdr.get("schema") != WAL_HEADER_SCHEMA
            or hdr.get("budget_line") != self.config.budget_line
        ):
            self._fail_damaged_locked(f"{label}: WAL header budget_line/schema mismatch")
        hdr_instance_id = str(hdr["ledger_instance_id"])

        begins: dict[str, dict[str, Any]] = {}
        begins_by_key: dict[tuple[str, int], dict[str, Any]] = {}
        begun_arm_ids: set[str] = set()
        settled_ids: set[str] = set()
        corrections_by_key: dict[tuple[str, int], dict[str, Any]] = {}
        stopped_by_seq: dict[int, str] = {}
        seen_seqs: set[int] = {int(hdr["authorization_seq"])}
        prior_sum_taken_map: dict[int, dict[str, int]] = {}
        limit_digests_by_seq: dict[int, str] = {
            int(hdr["authorization_seq"]): str(hdr["limit_sha256"])
        }
        kernel_attempts: dict[str, dict[str, str]] = {}

        for idx, entry in enumerate(wal_entries, 1):
            op = entry["op"]
            if op == "header":
                if idx != 1:
                    self._fail_damaged_locked(f"{label}:{idx}: duplicate WAL header")
                seen_seqs.add(int(entry["authorization_seq"]))
            elif op == "open_seq":
                if entry["budget_line"] != self.config.budget_line:
                    self._fail_damaged_locked(f"{label}:{idx}: WAL open_seq budget_line mismatch")
                seq_val = int(entry["authorization_seq"])
                lsha = str(entry["limit_sha256"])
                prev_sha = limit_digests_by_seq.get(seq_val)
                if prev_sha is not None and prev_sha != lsha:
                    self._fail_damaged_locked(
                        f"{label}:{idx}: conflicting WAL limit_sha256 for authorization_seq {seq_val}"
                    )
                limit_digests_by_seq[seq_val] = lsha
                seen_seqs.add(seq_val)
            elif op == "stopped":
                if entry["budget_line"] != self.config.budget_line:
                    self._fail_damaged_locked(f"{label}:{idx}: WAL stopped budget_line mismatch")
                seq_val = int(entry["authorization_seq"])
                stopped_by_seq[seq_val] = str(entry["reason"])
                seen_seqs.add(seq_val)
            elif op == "prior_sum_taken":
                if entry["budget_line"] != self.config.budget_line:
                    self._fail_damaged_locked(
                        f"{label}:{idx}: WAL prior_sum_taken budget_line mismatch"
                    )
                seq_val = int(entry["authorization_seq"])
                if seq_val not in prior_sum_taken_map:
                    prior_sum_taken_map[seq_val] = {
                        "prior_settled_usd_micros": int(entry["prior_settled_usd_micros"]),
                        "prior_open_reserve_usd_micros": int(entry["prior_open_reserve_usd_micros"]),
                    }
                seen_seqs.add(seq_val)
            elif op == "kernel_attempt":
                if entry["budget_line"] != self.config.budget_line:
                    self._fail_damaged_locked(
                        f"{label}:{idx}: WAL kernel_attempt budget_line mismatch"
                    )
                if not hmac.compare_digest(str(entry["ledger_instance_id"]), hdr_instance_id):
                    self._fail_damaged_locked(
                        f"{label}:{idx}: WAL kernel_attempt ledger_instance_id does not match WAL header"
                    )
                aid = str(entry["arm_run_id"])
                if aid in kernel_attempts:
                    self._fail_damaged_locked(
                        f"{label}:{idx}: duplicate WAL kernel_attempt for arm_run_id {aid!r}"
                    )
                if aid in begun_arm_ids:
                    self._fail_damaged_locked(
                        f"{label}:{idx}: WAL kernel_attempt for arm_run_id {aid!r} appears after WAL begin (post-dispatch backfill refused)"
                    )
                kernel_attempts[aid] = {
                    "ledger_instance_id": str(entry["ledger_instance_id"]),
                    "arm_run_id": aid,
                    "kernel_binary_sha256": str(entry["kernel_binary_sha256"]),
                    "attempt_nonce": str(entry["attempt_nonce"]),
                }
                seen_seqs.add(int(entry["authorization_seq"]))
            elif op == "correction":
                ck = (entry["arm_run_id"], entry["request_seq"])
                if ck in corrections_by_key:
                    self._fail_damaged_locked(
                        f"{label}:{idx}: duplicate WAL correction key {ck!r}"
                    )
                corrections_by_key[ck] = dict(entry)
                seen_seqs.add(int(entry["authorization_seq"]))
            elif op == "begin":
                req_id = entry["request_id"]
                if req_id in begins:
                    self._fail_damaged_locked(
                        f"{label}:{idx}: duplicate begin request_id {req_id!r}"
                    )
                key = (entry["arm_run_id"], entry["request_seq"])
                if key in begins_by_key:
                    self._fail_damaged_locked(
                        f"{label}:{idx}: duplicate begin key {key!r}"
                    )
                begins[req_id] = dict(entry)
                begins_by_key[key] = dict(entry)
                begun_arm_ids.add(str(entry["arm_run_id"]))
                seen_seqs.add(int(entry["authorization_seq"]))
            elif op == "settled":
                settled_ids.add(entry["request_id"])
            else:
                self._fail_damaged_locked(f"{label}:{idx}: unknown WAL op {op!r}")

        return (
            begins,
            begins_by_key,
            settled_ids,
            corrections_by_key,
            stopped_by_seq,
            seen_seqs,
            prior_sum_taken_map,
            limit_digests_by_seq,
            kernel_attempts,
        )

    def _load_external_prior_files_locked(self) -> tuple[list[dict[str, Any]], set[int]]:
        """Strictly verify EVERY prior authorization (stop marker, zero unsettled WAL, no tail repair)."""
        current_resolved = self.config.dispatches_path.resolve()
        seqs_by_resolved: dict[Path, set[int]] = {current_resolved: {self.config.authorization_seq}}
        specs_by_resolved: dict[Path, list[PriorAuthorizationSpec]] = {}

        for spec in self.config.prior_authorizations:
            # EVERY prior authorization (same-dir or external) MUST have a valid persisted stop marker!
            prior_marker = (
                spec.dispatches_path.parent / f".dispatch-stopped-s{spec.authorization_seq}.json"
            )
            try:
                _read_and_validate_stop_marker(
                    prior_marker,
                    expected_budget_line=self.config.budget_line,
                    expected_seq=spec.authorization_seq,
                )
            except LedgerError as exc:
                self._fail_damaged_locked(
                    f"prior authorization_seq {spec.authorization_seq} stop marker invalid/missing: {exc}"
                )

            if not spec.dispatches_path.exists() and not spec.dispatches_path.is_symlink():
                self._fail_damaged_locked(
                    f"prior dispatch file missing for authorization_seq {spec.authorization_seq}: "
                    f"{spec.dispatches_path}"
                )
            if spec.dispatches_path.is_symlink():
                self._fail_damaged_locked(
                    f"prior dispatch file is a symlink: {spec.dispatches_path}"
                )
            resolved = spec.dispatches_path.resolve()
            seqs_by_resolved.setdefault(resolved, set()).add(spec.authorization_seq)
            specs_by_resolved.setdefault(resolved, []).append(spec)

        external_rows: list[dict[str, Any]] = []
        external_kernel_attempts: dict[str, dict[str, str]] = {}
        external_begun_arm_ids: set[str] = set()
        for resolved, seqs in sorted(seqs_by_resolved.items()):
            if resolved == current_resolved:
                continue
            spec_group = specs_by_resolved[resolved]
            d_file = spec_group[0].dispatches_path
            i_file = spec_group[0].resolved_inflight_path
            # Strict read ONLY — never modify or repair prior authorization files!
            try:
                rows = load_dispatch_rows(d_file)
                wal_entries = _load_wal_strict(i_file, config=self.config)
            except LedgerDamagedError as exc:
                self._fail_damaged_locked(str(exc))

            (
                begins,
                begins_by_key,
                _settled_ids,
                corrections_by_key,
                _stopped_map,
                _seen_seqs,
                _prior_sum_seqs,
                _prior_limit_digests,
                prior_kernel_attempts,
            ) = self._parse_wal_records_locked(wal_entries, label=str(i_file))
            for be in begins.values():
                baid = be.get("arm_run_id")
                if isinstance(baid, str) and baid:
                    external_begun_arm_ids.add(baid)
            for ka_aid, ka_rec in prior_kernel_attempts.items():
                if ka_aid in external_kernel_attempts:
                    self._fail_damaged_locked(
                        f"duplicate kernel_attempt for arm_run_id {ka_aid!r} across prior ledger files"
                    )
                external_kernel_attempts[ka_aid] = dict(ka_rec)
            existing_keys = {(r["arm_run_id"], r["request_seq"]) for r in rows}
            unsettled_prior = [
                e for e in begins.values() if (e["arm_run_id"], e["request_seq"]) not in existing_keys
            ]
            if unsettled_prior:
                self._fail_damaged_locked(
                    f"prior authorization file {i_file} still has {len(unsettled_prior)} unsettled inflight entry(ies); "
                    "prior authorization must recover() and stop_dispatch() before handoff"
                )
            unflushed_prior_corr = [
                c for ck, c in corrections_by_key.items() if ck not in existing_keys
            ]
            if unflushed_prior_corr:
                self._fail_damaged_locked(
                    f"prior authorization file {i_file} still has {len(unflushed_prior_corr)} un-flushed correction entry(ies); "
                    "prior authorization must recover() before handoff"
                )
            self._verify_rows_backed_by_wal_locked(
                rows, begins_by_key, corrections_by_key, label=str(d_file)
            )
            self._validate_file_rows_locked(rows, seqs)
            external_rows.extend(rows)

        self._prior_external_kernel_attempts = external_kernel_attempts
        self._prior_external_begun_arm_ids = external_begun_arm_ids
        return external_rows, seqs_by_resolved[current_resolved]

    def _check_no_newer_seq_traces_locked(
        self,
        d_rows: Sequence[Mapping[str, Any]],
        wal_seen_seqs: set[int],
    ) -> None:
        cur_seq = self.config.authorization_seq
        if self._ledger_dir.is_dir():
            for entry in self._ledger_dir.iterdir():
                m = _STOP_MARKER_NAME_RE.fullmatch(entry.name)
                if m and int(m.group(1)) > cur_seq:
                    raise LedgerStateError(
                        f"cannot recover authorization_seq {cur_seq}: newer stop marker {entry.name} exists"
                    )
        if any(int(r["authorization_seq"]) > cur_seq for r in d_rows):
            raise LedgerStateError(
                f"cannot recover authorization_seq {cur_seq}: dispatches.jsonl contains newer authorization_seq"
            )
        if any(seq > cur_seq for seq in wal_seen_seqs):
            raise LedgerStateError(
                f"cannot recover authorization_seq {cur_seq}: inflight.jsonl contains newer authorization_seq"
            )

    def _rebuild_counters_locked(
        self, current_rows: Sequence[Mapping[str, Any]], external_rows: Sequence[Mapping[str, Any]]
    ) -> None:
        self._rows = [dict(r) for r in current_rows]
        self._prior_external_rows = [dict(r) for r in external_rows]
        self._settled_total_current = 0
        self._settled_part_current = {}
        self._usage_settled_by_arm = {}
        self._total_settled_by_unit = {}
        self._next_seq_by_arm = {}
        self._attempt_no_by_arm = {}

        for row in (*self._prior_external_rows, *self._rows):
            arm = row["arm_run_id"]
            seq = row["request_seq"]
            self._next_seq_by_arm[arm] = max(self._next_seq_by_arm.get(arm, 0), seq + 1)
            self._attempt_no_by_arm[arm] = row["attempt_no"]
            amount = row["settled_usd_micros"]
            if row["authorization_seq"] == self.config.authorization_seq:
                self._settled_total_current += amount
                part = row["part"]
                if part is not None:
                    self._settled_part_current[part] = (
                        self._settled_part_current.get(part, 0) + amount
                    )
            self._total_settled_by_unit[arm] = self._total_settled_by_unit.get(arm, 0) + amount
            if row["settled_by"] == "usage":
                self._usage_settled_by_arm[arm] = (
                    self._usage_settled_by_arm.get(arm, 0) + amount
                )

    def _wal_open_seq_record(self, expected_limit_sha: str) -> dict[str, Any]:
        return {
            "op": "open_seq",
            "budget_line": self.config.budget_line,
            "authorization_seq": self.config.authorization_seq,
            "limit_sha256": expected_limit_sha,
        }

    def _wal_open_seq_line_bytes(self, expected_limit_sha: str) -> bytes:
        return (
            json.dumps(
                self._wal_open_seq_record(expected_limit_sha),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
            + b"\n"
        )

    def recover(self) -> list[dict[str, Any]]:
        """Verify files strictly, decide torn-tail eligibility BEFORE any disk mutation, and backfill."""
        with self._lock:
            self._check_owner_pid_locked()
            if self._inflight:
                raise LedgerStateError("cannot call recover() while requests are inflight")
            if self._stopped_settled_entries:
                raise LedgerStateError(
                    "cannot call recover() while late settlements from stop_dispatch() are pending"
                )
            if self.damaged:
                raise LedgerDamagedError("ledger is damaged; cannot recover")

            self._cleanup_all_locked_tmp_files_locked()

            if self._init_sentinel_path.exists() or self._init_sentinel_path.is_symlink():
                provable, why, _ = self._can_prove_interrupted_zero_spend_init(self.config)
                if provable:
                    raise LedgerStateError(
                        "recover refused: interrupted zero-spend initialization detected "
                        f"({why}); call HardStopDispatchLedger.resume_interrupted_init(config)"
                    )
                legacy_msg = _detect_legacy_wal_without_limit_digest(
                    self.config.inflight_log_path, config=self.config
                )
                if legacy_msg is not None:
                    self._fail_damaged_locked(legacy_msg)
                self._fail_damaged_locked(
                    f"init sentinel present but zero prior spend cannot be proven ({why}); "
                    f"manual remediation required: {_manual_remediation_hint(self.config)}"
                )

            self._close_pinned_locked()
            self._load_stop_marker_locked()

            d_path = self.config.dispatches_path
            i_path = self.config.inflight_log_path

            # Both files MUST already exist on normal startup (first-time setup uses initialize_new).
            if not d_path.exists() or d_path.is_symlink():
                self._fail_damaged_locked("dispatches.jsonl is missing or a symlink")
            if not i_path.exists() or i_path.is_symlink():
                self._fail_damaged_locked("inflight.jsonl is missing or a symlink")

            # Strictly verify all prior authorizations (stop markers, zero unsettled WAL, no tail repair).
            external_rows, _current_known_seqs = self._load_external_prior_files_locked()

            # PHASE 1: Read-only inspection (ZERO disk writes until every precondition succeeds!).
            try:
                d_insp = _inspect_jsonl_tail(d_path, validator=validate_dispatch_row)
                i_insp = _inspect_wal_tail(i_path, config=self.config)
            except LedgerDamagedError as exc:
                self._fail_damaged_locked(str(exc))

            rows = list(d_insp.rows)
            wal_entries = list(i_insp.rows)

            (
                begins,
                begins_by_key,
                settled_ids,
                corrections_by_key,
                wal_stopped_map,
                wal_seen_seqs,
                prior_sum_taken_map,
                wal_limit_digests,
                wal_kernel_attempts,
            ) = self._parse_wal_records_locked(wal_entries, label="inflight.jsonl")
            wal_hdr = wal_entries[0]
            wal_hdr_instance_id = str(wal_hdr["ledger_instance_id"])
            wal_hdr_seq = int(wal_hdr["authorization_seq"])
            wal_hdr_limit_sha = str(wal_hdr["limit_sha256"])

            # Verify recorded WAL limit_sha256 matches current config (prevents silently raising limits on reopen).
            expected_limit_sha = _compute_limit_digest(self.config)
            recorded_limit_sha = wal_limit_digests.get(self.config.authorization_seq)
            seq_has_traces = (
                self.config.authorization_seq in wal_seen_seqs
                or any(r["authorization_seq"] == self.config.authorization_seq for r in rows)
            )
            if recorded_limit_sha is None:
                if seq_has_traces:
                    self._fail_damaged_locked(
                        f"authorization_seq {self.config.authorization_seq} has WAL/dispatch traces "
                        "without a recorded WAL limit_sha256 header/open_seq"
                    )
            elif recorded_limit_sha != expected_limit_sha:
                self._fail_damaged_locked(
                    f"WAL limit_sha256 mismatch for authorization_seq {self.config.authorization_seq}; "
                    "refusing reopen with altered budget limits"
                )

            # Refuse recovering an older authorization_seq once any newer authorization_seq trace exists!
            self._check_no_newer_seq_traces_locked(rows, wal_seen_seqs)

            # During initial shared-directory handoff to authorization_seq > 1 (before open_seq is written),
            # every existing line belongs to prior authorization(s): read strictly, NEVER repair prior torn tails!
            # Exception: a torn tail in inflight.jsonl that is an exact byte prefix (without newline) of the
            # pending open_seq line for this authorization belongs to an interrupted open_seq write and may
            # be backed up, truncated, and rewritten cleanly.
            if self.config.authorization_seq > 1 and self.config.authorization_seq not in wal_seen_seqs:
                if d_insp.tail_state != "clean":
                    self._fail_damaged_locked(
                        "prior authorization dispatches.jsonl has a torn tail; refusing to repair prior authorization during handoff"
                    )
                if i_insp.tail_state != "clean":
                    expected_open_seq_body = self._wal_open_seq_line_bytes(expected_limit_sha)[:-1]
                    head = b'{"authorization_seq":%d,' % self.config.authorization_seq
                    if not expected_open_seq_body.startswith(head):
                        raise AssertionError(
                            "expected_open_seq_body must start with authorization_seq head prefix"
                        )
                    tail_bytes = i_insp.raw[i_insp.prefix_len :]
                    if (
                        i_insp.raw.endswith(b"\n")
                        or not tail_bytes
                        or not expected_open_seq_body.startswith(tail_bytes)
                    ):
                        self._fail_damaged_locked(
                            "prior authorization inflight.jsonl has a non-open_seq torn tail; "
                            "refusing to repair prior authorization during handoff"
                        )
                    if not tail_bytes.startswith(head):
                        self._fail_damaged_locked(
                            "prior authorization inflight.jsonl torn tail is too short to identify "
                            "its writer; verify prior spend against provider usage before remediation: "
                            f"{_manual_remediation_hint(self.config)}"
                        )

            # Every existing dispatch row MUST be backed by its WAL entry.
            self._verify_rows_backed_by_wal_locked(
                rows, begins_by_key, corrections_by_key, label="dispatches.jsonl"
            )

            existing_keys = {(r["arm_run_id"], r["request_seq"]) for r in rows}
            orphans = [
                entry
                for req_id, entry in begins.items()
                if (entry["arm_run_id"], entry["request_seq"]) not in existing_keys
            ]
            orphans.sort(key=lambda e: (e["arm_run_id"], e["request_seq"]))
            orphan_keys = {(e["arm_run_id"], e["request_seq"]): e for e in orphans}

            # Any WAL begin already marked 'settled' whose dispatch row is missing from dispatches.jsonl
            # indicates post-settlement truncation/damage (never downgrade settled actual spend to u!).
            settled_missing_rows = [e for e in orphans if e["request_id"] in settled_ids]
            if settled_missing_rows:
                self._fail_damaged_locked(
                    "WAL contains settled request(s) missing from dispatches.jsonl; "
                    "refusing to truncate or backfill at reserve without mutating file"
                )

            orphan_corrections = [
                c
                for ck, c in sorted(corrections_by_key.items())
                if ck not in existing_keys
            ]
            orphan_correction_map = {
                (c["arm_run_id"], c["request_seq"]): c for c in orphan_corrections
            }

            # Same-dir prior authorization MUST NOT have unsettled inflight or un-flushed correction entries!
            prior_orphans = [
                e for e in orphans if e["authorization_seq"] < self.config.authorization_seq
            ]
            if prior_orphans:
                self._fail_damaged_locked(
                    "prior authorization has unsettled inflight entry in shared WAL; "
                    "prior authorization must recover() and stop_dispatch() before handoff"
                )
            prior_orphan_corrs = [
                c
                for c in orphan_corrections
                if c["authorization_seq"] < self.config.authorization_seq
            ]
            if prior_orphan_corrs:
                self._fail_damaged_locked(
                    "prior authorization has un-flushed correction entry in shared WAL; "
                    "prior authorization must recover() before handoff"
                )

            # Decide dispatches.jsonl tail repair eligibility STRICTLY BEFORE mutating disk!
            if d_insp.tail_state == "complete_no_nl":
                assert d_insp.last_parsed is not None
                lp = d_insp.last_parsed
                lp_key = (lp["arm_run_id"], lp["request_seq"])
                if "corrects_request_seq" in lp:
                    mc = orphan_correction_map.get(lp_key)
                    if (
                        mc is None
                        or mc["attempt_no"] != lp["attempt_no"]
                        or mc["authorization_seq"] != lp["authorization_seq"]
                        or mc["part"] != lp["part"]
                        or mc["corrects_request_seq"] != lp["corrects_request_seq"]
                        or mc["settled_usd_micros"] != lp["settled_usd_micros"]
                    ):
                        self._fail_damaged_locked(
                            "complete trailing correction row missing newline has no matching un-flushed WAL correction; "
                            "refusing without mutating file"
                        )
                else:
                    matching_orphan = orphan_keys.get(lp_key)
                    if (
                        matching_orphan is None
                        or matching_orphan["request_id"] in settled_ids
                        or matching_orphan["attempt_no"] != lp["attempt_no"]
                        or matching_orphan["authorization_seq"] != lp["authorization_seq"]
                        or matching_orphan["part"] != lp["part"]
                    ):
                        self._fail_damaged_locked(
                            "complete trailing dispatch row missing newline has no matching unsettled WAL begin; "
                            "refusing without mutating file"
                        )
            elif d_insp.tail_state == "unparseable":
                if not orphans and not orphan_corrections:
                    self._fail_damaged_locked(
                        "unparseable trailing line in dispatches.jsonl has no unsettled WAL entry; "
                        "refusing without mutating file"
                    )

            candidate_backfill: list[tuple[dict[str, Any], dict[str, Any]]] = []
            seen_orphan_keys: set[tuple[str, int]] = set()
            for entry in orphans:
                key = (entry["arm_run_id"], entry["request_seq"])
                if key in seen_orphan_keys:
                    self._fail_damaged_locked(
                        f"inflight.jsonl has duplicate unsettled key {key!r}"
                    )
                seen_orphan_keys.add(key)
                row = {
                    "arm_run_id": entry["arm_run_id"],
                    "attempt_no": entry["attempt_no"],
                    "request_seq": entry["request_seq"],
                    "authorization_seq": entry["authorization_seq"],
                    "part": entry["part"],
                    "settled_usd_micros": entry["u"],
                    "settled_by": "reserve",
                    "terminal_reason": "no_response",
                }
                try:
                    validate_dispatch_row(row)
                except ValueError as exc:
                    self._fail_damaged_locked(f"invalid backfill row: {exc}")
                candidate_backfill.append((entry, row))

            candidate_corr_rows: list[dict[str, Any]] = []
            for centry in orphan_corrections:
                ck = (centry["arm_run_id"], centry["request_seq"])
                if ck in seen_orphan_keys:
                    self._fail_damaged_locked(
                        f"inflight.jsonl correction key {ck!r} collides with unsettled begin"
                    )
                seen_orphan_keys.add(ck)
                crow = {
                    "arm_run_id": centry["arm_run_id"],
                    "attempt_no": centry["attempt_no"],
                    "request_seq": centry["request_seq"],
                    "authorization_seq": centry["authorization_seq"],
                    "part": centry["part"],
                    "settled_usd_micros": centry["settled_usd_micros"],
                    "settled_by": "reserve",
                    "terminal_reason": "no_response",
                    "corrects_request_seq": centry["corrects_request_seq"],
                }
                try:
                    validate_dispatch_row(crow)
                except ValueError as exc:
                    self._fail_damaged_locked(f"invalid correction backfill row: {exc}")
                candidate_corr_rows.append(crow)

            # Validate full series integrity (prior external + current + backfill + corrections) BEFORE mutating disk.
            all_known_seqs = set(range(1, self.config.authorization_seq + 1))
            self._validate_file_rows_locked(
                [*external_rows, *rows, *(r for _, r in candidate_backfill), *candidate_corr_rows],
                all_known_seqs,
            )

            # Enforce exclusive successor claims on prior authorization directories (including same-dir renewals).
            self._claim_prior_successors_locked(allow_self_claim=True)

            # PHASE 2: All checks passed -> apply eligible torn-tail repairs (backup + truncate + dir fsync).
            if i_insp.tail_state != "clean":
                try:
                    i_bak = _write_backup_file_fsync(i_path, i_insp.raw)
                    _truncate_regular_fsync(i_path, i_insp.prefix_len)
                except OSError as exc:
                    self._fail_damaged_locked(f"failed to repair torn tail in inflight.jsonl: {exc}")
                self.escalations.append(
                    {
                        "reason": "torn_tail_repaired",
                        "file": "inflight.jsonl",
                        "backup": str(i_bak),
                    }
                )
            if d_insp.tail_state != "clean":
                try:
                    d_bak = _write_backup_file_fsync(d_path, d_insp.raw)
                    _truncate_regular_fsync(d_path, d_insp.prefix_len)
                except OSError as exc:
                    self._fail_damaged_locked(f"failed to repair torn tail in dispatches.jsonl: {exc}")
                self.escalations.append(
                    {
                        "reason": "torn_tail_repaired",
                        "file": "dispatches.jsonl",
                        "backup": str(d_bak),
                    }
                )

            # Pin file descriptors now so backfill and open_seq writes use verified pinned handles.
            self._pinned_dispatches = self._open_and_pin_locked(d_path)
            self._pinned_inflight = self._open_and_pin_locked(i_path)
            self._ledger_instance_id = wal_hdr_instance_id
            self._wal_header_authorization_seq = wal_hdr_seq
            self._wal_header_limit_sha256 = wal_hdr_limit_sha

            # Record open_seq in WAL for seq > 1 so smaller authorization_seqs can never recover() here again.
            if self.config.authorization_seq not in wal_seen_seqs:
                self._append_pinned_jsonl_locked(
                    self._pinned_inflight,
                    self._wal_open_seq_record(expected_limit_sha),
                    label="inflight.jsonl",
                    hook_stage="wal_open_seq",
                )

            backfilled: list[dict[str, Any]] = []
            for entry, row in candidate_backfill:
                self._append_pinned_jsonl_locked(
                    self._pinned_dispatches,
                    row,
                    label="dispatches.jsonl",
                    hook_stage="backfill_dispatch",
                )
                if entry["request_id"] not in settled_ids:
                    self._append_pinned_jsonl_locked(
                        self._pinned_inflight,
                        {
                            "op": "settled",
                            "request_id": entry["request_id"],
                            "arm_run_id": entry["arm_run_id"],
                            "request_seq": entry["request_seq"],
                        },
                        label="inflight.jsonl",
                        hook_stage="backfill_wal_settled",
                    )
                rows.append(row)
                backfilled.append(row)

            for crow in candidate_corr_rows:
                self._append_pinned_jsonl_locked(
                    self._pinned_dispatches,
                    crow,
                    label="dispatches.jsonl",
                    hook_stage="backfill_correction",
                )
                rows.append(crow)
                backfilled.append(crow)

            # Also append missing WAL 'settled' markers for rows already present in dispatches.jsonl.
            for req_id, entry in sorted(
                begins.items(), key=lambda kv: (kv[1]["arm_run_id"], kv[1]["request_seq"])
            ):
                if (
                    (entry["arm_run_id"], entry["request_seq"]) in existing_keys
                    and req_id not in settled_ids
                ):
                    self._append_pinned_jsonl_locked(
                        self._pinned_inflight,
                        {
                            "op": "settled",
                            "request_id": req_id,
                            "arm_run_id": entry["arm_run_id"],
                            "request_seq": entry["request_seq"],
                        },
                        label="inflight.jsonl",
                        hook_stage="recover_wal_settled",
                    )

            # Apply durable stop state, prior_sum_taken snapshot, and late-delta escalations from WAL.
            if self.config.authorization_seq in wal_stopped_map:
                self.stopped = True
                self.stop_reason = self.stop_reason or wal_stopped_map[self.config.authorization_seq]
            if self.config.authorization_seq in prior_sum_taken_map:
                self._prior_sum_taken = True
                self._prior_sum_snapshot = dict(prior_sum_taken_map[self.config.authorization_seq])
            for ck, centry in sorted(corrections_by_key.items()):
                if centry.get("after_prior_sum") is True:
                    esc = {
                        "reason": "late_delta_after_prior_sum",
                        "arm_run_id": centry["arm_run_id"],
                        "request_seq": centry["request_seq"],
                        "corrects_request_seq": centry["corrects_request_seq"],
                        "delta_usd_micros": centry["settled_usd_micros"],
                    }
                    if esc not in self.escalations:
                        self.escalations.append(esc)

            self._validate_file_rows_locked([*external_rows, *rows], all_known_seqs)
            self._rebuild_counters_locked(rows, external_rows)
            self._kernel_attempts = {k: dict(v) for k, v in wal_kernel_attempts.items()}
            self._begun_arm_ids = {
                str(be["arm_run_id"])
                for be in begins.values()
                if isinstance(be.get("arm_run_id"), str) and be.get("arm_run_id")
            }
            self._inflight.clear()
            self._stopped_settled_entries.clear()
            self.backfill_done = True
            return backfilled

    def record_kernel_attempt(
        self, *, arm_run_id: str, kernel_binary_sha256: str
    ) -> dict[str, str]:
        """Durably bind `(ledger_instance_id, arm_run_id, kernel_binary_sha256, attempt_nonce)` in WAL before backend launch."""
        with self._lock:
            self._check_owner_pid_locked()
            if self.damaged:
                raise LedgerDamagedError("ledger is damaged; cannot record kernel attempt")
            if not self.backfill_done or self._pinned_inflight is None:
                raise LedgerStateError("recover() must complete before recording kernel attempt")
            inst_id = self._ledger_instance_id
            if not is_valid_ledger_instance_id(inst_id):
                raise LedgerDamagedError("ledger_instance_id is missing or invalid")
            assert inst_id is not None
            if type(arm_run_id) is not str or ARM_RUN_ID_RE.fullmatch(arm_run_id) is None:
                raise ValueError(f"invalid arm_run_id for kernel_attempt: {arm_run_id!r}")
            if (
                type(kernel_binary_sha256) is not str
                or _HEX64_RE.fullmatch(kernel_binary_sha256) is None
            ):
                raise ValueError(
                    f"invalid kernel_binary_sha256 for kernel_attempt: {kernel_binary_sha256!r}"
                )
            if (
                arm_run_id in self._kernel_attempts
                or arm_run_id in self._prior_external_kernel_attempts
            ):
                raise LedgerStateError(
                    f"kernel_attempt already recorded in dispatch ledger for arm_run_id {arm_run_id!r}"
                )
            if (
                arm_run_id in self._next_seq_by_arm
                or arm_run_id in self._begun_arm_ids
                or arm_run_id in self._prior_external_begun_arm_ids
                or any(r.get("arm_run_id") == arm_run_id for r in self._rows)
                or any(r.get("arm_run_id") == arm_run_id for r in self._prior_external_rows)
                or any(e.arm_run_id == arm_run_id for e in self._inflight.values())
            ):
                raise LedgerStateError(
                    f"cannot backfill kernel_attempt after dispatches already exist for arm_run_id {arm_run_id!r}"
                )
            nonce = secrets.token_hex(32)
            wal_rec = {
                "op": "kernel_attempt",
                "budget_line": self.config.budget_line,
                "authorization_seq": self.config.authorization_seq,
                "ledger_instance_id": inst_id,
                "arm_run_id": arm_run_id,
                "kernel_binary_sha256": kernel_binary_sha256,
                "attempt_nonce": nonce,
            }
            self._append_pinned_jsonl_locked(
                self._pinned_inflight,
                wal_rec,
                label="inflight.jsonl",
                hook_stage="wal_kernel_attempt",
            )
            binding = {
                "ledger_instance_id": inst_id,
                "arm_run_id": arm_run_id,
                "kernel_binary_sha256": kernel_binary_sha256,
                "attempt_nonce": nonce,
            }
            self._kernel_attempts[arm_run_id] = dict(binding)
            return binding

    def kernel_attempt_binding(self, arm_run_id: str) -> dict[str, str] | None:
        """Return durable `(ledger_instance_id, arm_run_id, kernel_binary_sha256, attempt_nonce)` binding if present."""
        with self._lock:
            self._check_owner_pid_locked()
            rec = self._kernel_attempts.get(str(arm_run_id))
            if rec is None:
                rec = self._prior_external_kernel_attempts.get(str(arm_run_id))
            return None if rec is None else dict(rec)

    def recorded_kernel_attempt_ids(self) -> frozenset[str]:
        """Return all arm_run_id values that have a durable kernel_attempt WAL record."""
        with self._lock:
            self._check_owner_pid_locked()
            return frozenset(self._kernel_attempts) | frozenset(
                self._prior_external_kernel_attempts
            )

    def usage_reported_settled_for_arm(self, arm_run_id: str) -> int:
        with self._lock:
            self._check_owner_pid_locked()
            return self._usage_settled_by_arm.get(arm_run_id, 0)

    def before_forward(self, ctx: Any) -> Any:
        """Gate one dispatch from a runner-bound context and persist WAL before forward."""
        with self._lock:
            self._check_owner_pid_locked()
            if self.damaged:
                return mp.PreForwardDecision(
                    allowed=False, http_status=503, reason="dispatch_record_damaged"
                )
            if self._init_sentinel_path.exists() or self._init_sentinel_path.is_symlink():
                return mp.PreForwardDecision(
                    allowed=False, http_status=503, reason="initialization_incomplete"
                )
            if not self.backfill_done:
                return mp.PreForwardDecision(
                    allowed=False, http_status=503, reason="backfill_incomplete"
                )
            if self.stopped:
                return mp.PreForwardDecision(
                    allowed=False,
                    http_status=429,
                    reason="authorization_stopped",
                )

            # Verify BOTH pinned files on disk BEFORE allowing any dispatch!
            try:
                self._verify_pinned_locked(self._pinned_dispatches, "dispatches.jsonl")
                self._verify_pinned_locked(self._pinned_inflight, "inflight.jsonl")
            except LedgerDamagedError:
                return mp.PreForwardDecision(
                    allowed=False, http_status=503, reason="dispatch_record_damaged"
                )

            bound = getattr(ctx, "bound_context", None)
            if not isinstance(bound, mp.BoundDispatchContext):
                return mp.PreForwardDecision(
                    allowed=False, http_status=400, reason="missing_bound_context"
                )
            if bound.budget_line != self.config.budget_line:
                return mp.PreForwardDecision(
                    allowed=False, http_status=400, reason="budget_line_mismatch"
                )
            if bound.registration_id != self.config.registration_id:
                return mp.PreForwardDecision(
                    allowed=False, http_status=400, reason="registration_id_mismatch"
                )

            # Derive unit ID directly from immutable preimage (never accept raw strings).
            try:
                unit_id = derive_unit_id_from_preimage(bound.preimage)
            except ValueError:
                return mp.PreForwardDecision(
                    allowed=False, http_status=400, reason="invalid_preimage"
                )
            attempt_no = bound.attempt_no
            part = bound.part
            unit_kind = bound.unit_kind
            c_cap = bound.c_cap_usd_micros

            # Enforce single-inflight-per-unit inside the ledger itself (not relying solely on proxy lock).
            if any(e.arm_run_id == unit_id for e in self._inflight.values()):
                return mp.PreForwardDecision(
                    allowed=False,
                    http_status=409,
                    reason="arm_run_inflight_conflict",
                    layers_hit=(),
                )

            prev_attempt = self._attempt_no_by_arm.get(unit_id)
            if prev_attempt is not None and prev_attempt != attempt_no:
                return mp.PreForwardDecision(
                    allowed=False, http_status=400, reason="attempt_no_mismatch"
                )

            part_limits = self.config.part_limits_usd_micros
            if part_limits:
                if part not in part_limits:
                    return mp.PreForwardDecision(
                        allowed=False, http_status=400, reason="part_not_in_authorization"
                    )
                limit_part: int | None = part_limits[part]
                settled_part: int | None = self._settled_part_current.get(part, 0)
                inflight_part: int | None = sum(
                    e.u for e in self._inflight.values() if e.part == part
                )
            else:
                if part is not None:
                    return mp.PreForwardDecision(
                        allowed=False, http_status=400, reason="part_not_in_authorization"
                    )
                limit_part = None
                settled_part = None
                inflight_part = None

            inflight_total = sum(e.u for e in self._inflight.values())
            inflight_unit = sum(
                e.u for e in self._inflight.values() if e.arm_run_id == unit_id
            )
            decision = check_hard_stops(
                settled_total=self._settled_total_current,
                inflight_total=inflight_total,
                u=ctx.reserve_u,
                limit_total=self.config.limit_total_usd_micros,
                settled_part=settled_part,
                inflight_part=inflight_part,
                limit_part=limit_part,
                usage_reported_settled_arm=self._usage_settled_by_arm.get(unit_id, 0),
                c_cap=c_cap,
                unit_kind=unit_kind,
                part=part,
                smoke_per_call_ceiling=self.config.smoke_per_call_ceiling_usd_micros,
                golden_trace_unit_ceiling=self.config.golden_trace_unit_ceiling_usd_micros,
                settled_call_unit=self._total_settled_by_unit.get(unit_id, 0),
                inflight_call_unit=inflight_unit,
            )
            if decision.refused:
                # Layer 1 or Layer 2 refusal permanently halts dispatch and persists stop marker!
                if 1 in decision.layers_hit or 2 in decision.layers_hit:
                    stop_why = (
                        "authorization_total_exceeded"
                        if 1 in decision.layers_hit
                        else "part_limit_exceeded"
                    )
                    try:
                        self._persist_stop_marker_locked(stop_why)
                    except LedgerDamagedError:
                        return mp.PreForwardDecision(
                            allowed=False, http_status=503, reason="stop_marker_write_failed"
                        )
                    self.escalations.append(
                        {"reason": stop_why, "layers_hit": list(decision.layers_hit)}
                    )
                return mp.PreForwardDecision(
                    allowed=False,
                    http_status=429,
                    reason=decision.reason,
                    layers_hit=decision.layers_hit,
                )

            seq = self._next_seq_by_arm.get(unit_id, 0)
            req_id = uuid.uuid4().hex
            wal_entry = {
                "op": "begin",
                "request_id": req_id,
                "arm_run_id": unit_id,
                "attempt_no": attempt_no,
                "request_seq": seq,
                "authorization_seq": self.config.authorization_seq,
                "part": part,
                "u": ctx.reserve_u,
            }
            try:
                self._append_pinned_jsonl_locked(
                    self._pinned_inflight,
                    wal_entry,
                    label="inflight.jsonl",
                    hook_stage="wal_begin",
                )
            except LedgerDamagedError:
                return mp.PreForwardDecision(
                    allowed=False, http_status=503, reason="wal_write_failed"
                )

            self._next_seq_by_arm[unit_id] = seq + 1
            self._attempt_no_by_arm[unit_id] = attempt_no
            self._begun_arm_ids.add(unit_id)
            self._inflight[req_id] = _InflightEntry(
                request_id=req_id,
                arm_run_id=unit_id,
                attempt_no=attempt_no,
                request_seq=seq,
                authorization_seq=self.config.authorization_seq,
                part=part,
                u=ctx.reserve_u,
                unit_kind=unit_kind,
            )
            return mp.PreForwardDecision(allowed=True, token=req_id)

    def _settle_entry_locked(
        self,
        entry: _InflightEntry,
        *,
        settled_usd_micros: int,
        settled_by: str,
        terminal_reason: str,
    ) -> dict[str, Any]:
        row = {
            "arm_run_id": entry.arm_run_id,
            "attempt_no": entry.attempt_no,
            "request_seq": entry.request_seq,
            "authorization_seq": entry.authorization_seq,
            "part": entry.part,
            "settled_usd_micros": settled_usd_micros,
            "settled_by": settled_by,
            "terminal_reason": terminal_reason,
        }
        validate_dispatch_row(row)
        self._append_pinned_jsonl_locked(
            self._pinned_dispatches,
            row,
            label="dispatches.jsonl",
            hook_stage="dispatch_row",
        )
        self._append_pinned_jsonl_locked(
            self._pinned_inflight,
            {
                "op": "settled",
                "request_id": entry.request_id,
                "arm_run_id": entry.arm_run_id,
                "request_seq": entry.request_seq,
            },
            label="inflight.jsonl",
            hook_stage="wal_settled",
        )
        self._rows.append(row)
        if entry.authorization_seq == self.config.authorization_seq:
            self._settled_total_current += settled_usd_micros
            if entry.part is not None:
                self._settled_part_current[entry.part] = (
                    self._settled_part_current.get(entry.part, 0) + settled_usd_micros
                )
        self._total_settled_by_unit[entry.arm_run_id] = (
            self._total_settled_by_unit.get(entry.arm_run_id, 0) + settled_usd_micros
        )
        if settled_by == "usage":
            self._usage_settled_by_arm[entry.arm_run_id] = (
                self._usage_settled_by_arm.get(entry.arm_run_id, 0) + settled_usd_micros
            )
        return row

    def after_settle(
        self,
        ctx: Any,  # noqa: ARG002
        token: Any,
        *,
        settled_usd_micros: int,
        settled_by: str,
        terminal_reason: str,
    ) -> None:
        """Persist one settled dispatch row (removes inflight only after write; handles late actual > u)."""
        with self._lock:
            self._check_owner_pid_locked()
            tok = str(token)
            entry = self._inflight.get(tok)
            if entry is None:
                stopped_entry = self._stopped_settled_entries.pop(tok, None)
                if stopped_entry is None:
                    self.escalations.append(
                        {
                            "reason": "settle_unknown_token",
                            "settled_usd_micros": settled_usd_micros,
                            "settled_by": settled_by,
                        }
                    )
                    return
                if settled_usd_micros > stopped_entry.u:
                    delta = settled_usd_micros - stopped_entry.u
                    after_prior_sum = self._prior_sum_taken
                    if self.damaged:
                        raise LedgerDamagedError(
                            "ledger is damaged; cannot append late over-reserve correction row"
                        )
                    corr_seq = self._next_seq_by_arm.get(
                        stopped_entry.arm_run_id, stopped_entry.request_seq + 1
                    )
                    corr_row = {
                        "arm_run_id": stopped_entry.arm_run_id,
                        "attempt_no": stopped_entry.attempt_no,
                        "request_seq": corr_seq,
                        "authorization_seq": stopped_entry.authorization_seq,
                        "part": stopped_entry.part,
                        "settled_usd_micros": delta,
                        "settled_by": "reserve",
                        "terminal_reason": "no_response",
                        "corrects_request_seq": stopped_entry.request_seq,
                    }
                    wal_corr: dict[str, Any] = {
                        "op": "correction",
                        "arm_run_id": stopped_entry.arm_run_id,
                        "attempt_no": stopped_entry.attempt_no,
                        "request_seq": corr_seq,
                        "corrects_request_seq": stopped_entry.request_seq,
                        "authorization_seq": stopped_entry.authorization_seq,
                        "part": stopped_entry.part,
                        "settled_usd_micros": delta,
                    }
                    if after_prior_sum:
                        wal_corr["after_prior_sum"] = True
                    # Persist WAL + dispatches.jsonl (with fsync) BEFORE recording escalation!
                    try:
                        validate_dispatch_row(corr_row)
                        self._append_pinned_jsonl_locked(
                            self._pinned_inflight,
                            wal_corr,
                            label="inflight.jsonl",
                            hook_stage="wal_correction",
                        )
                        self._append_pinned_jsonl_locked(
                            self._pinned_dispatches,
                            corr_row,
                            label="dispatches.jsonl",
                            hook_stage="dispatch_correction",
                        )
                    except (ValueError, OSError, LedgerDamagedError) as exc:
                        self.damaged = True
                        self.stopped = True
                        self.backfill_done = False
                        self.escalations.append(
                            {"reason": "dispatch_write_failed", "detail": str(exc)}
                        )
                        raise
                    self._rows.append(corr_row)
                    self._next_seq_by_arm[stopped_entry.arm_run_id] = corr_seq + 1
                    if stopped_entry.authorization_seq == self.config.authorization_seq:
                        self._settled_total_current += delta
                        if stopped_entry.part is not None:
                            self._settled_part_current[stopped_entry.part] = (
                                self._settled_part_current.get(stopped_entry.part, 0) + delta
                            )
                    self._total_settled_by_unit[stopped_entry.arm_run_id] = (
                        self._total_settled_by_unit.get(stopped_entry.arm_run_id, 0) + delta
                    )
                    if after_prior_sum:
                        # Persisted to WAL & dispatches.jsonl (fsynced); prior_sum() snapshot stays frozen!
                        self.escalations.append(
                            {
                                "reason": "late_delta_after_prior_sum",
                                "arm_run_id": stopped_entry.arm_run_id,
                                "request_seq": corr_seq,
                                "corrects_request_seq": stopped_entry.request_seq,
                                "delta_usd_micros": delta,
                            }
                        )
                    else:
                        self.escalations.append(
                            {
                                "reason": "late_actual_gt_reserve",
                                "arm_run_id": stopped_entry.arm_run_id,
                                "corrects_request_seq": stopped_entry.request_seq,
                                "reserve_u": stopped_entry.u,
                                "actual_usd_micros": settled_usd_micros,
                                "delta_usd_micros": delta,
                            }
                        )
                return
            try:
                self._settle_entry_locked(
                    entry,
                    settled_usd_micros=settled_usd_micros,
                    settled_by=settled_by,
                    terminal_reason=terminal_reason,
                )
            except (ValueError, OSError, LedgerDamagedError) as exc:
                self.damaged = True
                self.stopped = True
                self.backfill_done = False
                self.escalations.append({"reason": "dispatch_write_failed", "detail": str(exc)})
                raise
            self._inflight.pop(tok, None)

    def stop_dispatch(self, *, reason: str = "manual_stop") -> list[dict[str, Any]]:
        """Persist durable WAL stop record + stop marker, then settle inflight one-by-one."""
        if type(reason) is not str or not reason:
            raise ValueError("stop reason must be a non-empty string")
        with self._lock:
            self._check_owner_pid_locked()
            if self.damaged:
                raise LedgerDamagedError("ledger is damaged; cannot stop_dispatch cleanly")
            if (
                not self.backfill_done
                or self._pinned_inflight is None
                or self._pinned_dispatches is None
            ):
                raise LedgerStateError("call recover() before stop_dispatch()")
            self._persist_stop_marker_locked(reason)
            pending = sorted(
                self._inflight.values(), key=lambda e: (e.arm_run_id, e.request_seq)
            )
            settled_rows: list[dict[str, Any]] = []
            for entry in pending:
                try:
                    row = self._settle_entry_locked(
                        entry,
                        settled_usd_micros=entry.u,
                        settled_by="reserve",
                        terminal_reason="no_response",
                    )
                except (ValueError, OSError, LedgerDamagedError) as exc:
                    self.damaged = True
                    self.stopped = True
                    self.backfill_done = False
                    self.escalations.append(
                        {"reason": "stop_dispatch_write_failed", "detail": str(exc)}
                    )
                    raise
                self._inflight.pop(entry.request_id, None)
                self._stopped_settled_entries[entry.request_id] = entry
                settled_rows.append(row)
            return settled_rows

    def prior_sum(self, target_seq: int | None = None) -> dict[str, int]:
        """Return prior_settled and prior_open_reserve ONLY after durable stop_dispatch() and proxy close."""
        with self._lock:
            self._check_owner_pid_locked()
            expected_target = self.config.authorization_seq + 1
            if target_seq is not None:
                if type(target_seq) is not int or target_seq != expected_target:
                    raise ValueError(
                        f"target_seq must be None or authorization_seq + 1 ({expected_target}), got {target_seq!r}"
                    )
            if self.damaged:
                raise LedgerDamagedError("ledger is damaged; cannot compute prior_sum")
            if not self.backfill_done:
                raise LedgerStateError("backfill_incomplete: run recover() before prior_sum()")
            if self._inflight:
                raise LedgerStateError(
                    "inflight requests exist: call stop_dispatch() before prior_sum()"
                )
            if self._active_proxies:
                raise LedgerStateError(
                    "proxy_still_running: close all attached proxies before calling prior_sum()"
                )
            if not self.stopped:
                raise LedgerStateError(
                    "not_stopped: call stop_dispatch() before computing prior_sum()"
                )
            # Verify persisted stop marker on disk matches this budget_line and authorization_seq!
            _read_and_validate_stop_marker(
                self._stop_marker_path,
                expected_budget_line=self.config.budget_line,
                expected_seq=self.config.authorization_seq,
            )
            # Re-verify BOTH pinned files are intact on disk.
            self._verify_pinned_locked(self._pinned_dispatches, "dispatches.jsonl")
            self._verify_pinned_locked(self._pinned_inflight, "inflight.jsonl")
            cutoff = expected_target
            all_series_rows = [*self._prior_external_rows, *self._rows]
            settled = sum(
                r["settled_usd_micros"]
                for r in all_series_rows
                if r["authorization_seq"] < cutoff and r["settled_by"] == "usage"
            )
            open_reserve = sum(
                r["settled_usd_micros"]
                for r in all_series_rows
                if r["authorization_seq"] < cutoff and r["settled_by"] == "reserve"
            )
            if not self._prior_sum_taken:
                self._append_pinned_jsonl_locked(
                    self._pinned_inflight,
                    {
                        "op": "prior_sum_taken",
                        "budget_line": self.config.budget_line,
                        "authorization_seq": self.config.authorization_seq,
                        "prior_settled_usd_micros": settled,
                        "prior_open_reserve_usd_micros": open_reserve,
                    },
                    label="inflight.jsonl",
                    hook_stage="wal_prior_sum_taken",
                )
                self._prior_sum_taken = True
                self._prior_sum_snapshot = {
                    "prior_settled_usd_micros": settled,
                    "prior_open_reserve_usd_micros": open_reserve,
                }
            assert self._prior_sum_snapshot is not None
            return dict(self._prior_sum_snapshot)
