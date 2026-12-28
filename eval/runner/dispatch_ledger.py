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
import errno
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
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


class LedgerDamagedError(LedgerStateError):
    """Raised when dispatches.jsonl, inflight WAL, or stop marker is missing, corrupt, or invalid."""


def _fsync_dir(dir_path: Path) -> None:
    fd = os.open(os.fsencode(str(dir_path)), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _read_regular_bytes(path: Path) -> bytes:
    fd = os.open(os.fsencode(str(path)), os.O_RDONLY | os.O_NOFOLLOW)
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


def _create_empty_regular_fsync(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(
        os.fsencode(str(path)),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )
    try:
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


def _validate_wal_entry(obj: Any) -> None:
    if not isinstance(obj, dict):
        raise ValueError("WAL entry must be a JSON object")
    op = obj.get("op")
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


def _load_jsonl_with_torn_tail_repair(
    path: Path, *, validator: Callable[[Any], None]
) -> tuple[list[dict[str, Any]], bool, Path | None]:
    """Read JSONL strictly; repair ONLY a torn final line after saving a fsynced backup."""
    try:
        raw = _read_regular_bytes(path)
    except OSError as exc:
        raise LedgerDamagedError(f"cannot read {path.name}: {exc}") from exc
    if not raw:
        return [], False, None

    has_trailing_nl = raw.endswith(b"\n")
    raw_lines = raw.split(b"\n")[:-1] if has_trailing_nl else raw.split(b"\n")

    # Every non-final line MUST be strictly valid; mid-file corruption ALWAYS fails closed.
    valid_rows: list[dict[str, Any]] = []
    for idx, raw_line in enumerate(raw_lines[:-1], 1):
        try:
            valid_rows.append(_parse_single_jsonl_line(raw_line, validator))
        except (UnicodeDecodeError, ValueError) as exc:
            raise LedgerDamagedError(f"{path.name}:{idx}: mid-file corruption: {exc}") from exc

    # Inspect the final line.
    last_line = raw_lines[-1]
    last_is_valid = False
    last_obj: dict[str, Any] | None = None
    if has_trailing_nl:
        try:
            last_obj = _parse_single_jsonl_line(last_line, validator)
            last_is_valid = True
        except (UnicodeDecodeError, ValueError):
            last_is_valid = False

    if last_is_valid and last_obj is not None:
        valid_rows.append(last_obj)
        return valid_rows, False, None

    # Only the last line is torn -> save full original backup, then truncate tail cleanly.
    try:
        backup_path = _write_backup_file_fsync(path, raw)
        prefix_len = sum(len(line) + 1 for line in raw_lines[:-1])
        _truncate_regular_fsync(path, prefix_len)
    except OSError as exc:
        raise LedgerDamagedError(f"failed to repair torn tail in {path.name}: {exc}") from exc
    return valid_rows, True, backup_path


def _load_jsonl_strict(path: Path) -> list[dict[str, Any]]:
    try:
        raw = _read_regular_bytes(path)
    except OSError as exc:
        raise LedgerDamagedError(f"cannot read {path.name}: {exc}") from exc
    if not raw:
        return []
    if not raw.endswith(b"\n"):
        raise LedgerDamagedError(f"truncated trailing line in {path.name}")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise LedgerDamagedError(f"invalid UTF-8 in {path.name}: {exc}") from exc
    rows: list[dict[str, Any]] = []
    for idx, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            raise LedgerDamagedError(f"blank line {idx} in {path.name}")
        try:
            obj = _strict_json_loads(line)
        except ValueError as exc:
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


@dataclass(frozen=True)
class PriorAuthorizationSpec:
    """Explicit prior authorization metadata from authorization files (never guessed)."""

    authorization_seq: int
    dispatches_path: Path
    part_names: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not _is_pos_int(self.authorization_seq):
            raise ValueError("prior authorization_seq must be a positive integer")
        if not isinstance(self.dispatches_path, Path):
            raise ValueError("dispatches_path must be a Path")
        if not isinstance(self.part_names, tuple) or any(
            type(p) is not str or p not in DISPATCH_PARTS for p in self.part_names
        ):
            raise ValueError(f"invalid prior part_names: {self.part_names!r}")


@dataclass(frozen=True)
class HardStopConfig:
    budget_line: str
    authorization_seq: int
    limit_total_usd_micros: int
    part_limits_usd_micros: Mapping[str, int]
    dispatches_path: Path
    inflight_log_path: Path
    smoke_per_call_ceiling_usd_micros: int = SMOKE_PER_CALL_CEILING_MAX_MICROS
    golden_trace_unit_ceiling_usd_micros: int = GOLDEN_TRACE_UNIT_CEILING_MAX_MICROS
    prior_authorizations: tuple[PriorAuthorizationSpec, ...] = ()
    stop_marker_path: Path | None = None
    lock_dir: Path | None = None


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

        self.config = config
        self._write_hook = _write_hook
        self._stop_marker_path = (
            config.stop_marker_path
            if config.stop_marker_path is not None
            else config.dispatches_path.parent
            / f".dispatch-stopped-s{config.authorization_seq}.json"
        )
        self._lock_dir = (
            config.lock_dir if config.lock_dir is not None else config.dispatches_path.parent
        )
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

        self._dir_lock_fd: int = -1
        self._dir_lock_key: tuple[int, int] | None = None
        self._pinned_dispatches: _PinnedFile | None = None
        self._pinned_inflight: _PinnedFile | None = None

        self._acquire_directory_lock()

    def _acquire_directory_lock(self) -> None:
        self._lock_dir.mkdir(parents=True, exist_ok=True)
        lock_path = self._lock_dir / ".dispatch-ledger.lock"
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
                _fsync_dir(self._lock_dir)
            key = (st.st_dev, st.st_ino)
            with _PROCESS_LOCK_GUARD:
                if key in _PROCESS_HELD_LOCKS:
                    raise LedgerLockError(
                        f"ledger directory already locked in this process: {self._lock_dir}"
                    )
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError as exc:
                    if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                        raise LedgerLockError(
                            f"ledger directory is locked by another process: {self._lock_dir}"
                        ) from exc
                    raise
                _PROCESS_HELD_LOCKS.add(key)
            self._dir_lock_fd = fd
            self._dir_lock_key = key
        except Exception:
            os.close(fd)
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
        """Close pinned file descriptors and release the exclusive directory lock."""
        with self._lock:
            self._close_pinned_locked()
            if self._dir_lock_fd >= 0:
                try:
                    fcntl.flock(self._dir_lock_fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                try:
                    os.close(self._dir_lock_fd)
                except OSError:
                    pass
                self._dir_lock_fd = -1
            if self._dir_lock_key is not None:
                with _PROCESS_LOCK_GUARD:
                    _PROCESS_HELD_LOCKS.discard(self._dir_lock_key)
                self._dir_lock_key = None

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    @classmethod
    def initialize_new(
        cls,
        config: HardStopConfig,
        *,
        _write_hook: Callable[[str], None] | None = None,
    ) -> HardStopDispatchLedger:
        """Explicit first-time ledger activation: creates dispatches.jsonl & inflight.jsonl with dir fsync."""
        ledger = cls(config, _write_hook=_write_hook)
        try:
            d_path = config.dispatches_path
            i_path = config.inflight_log_path
            if d_path.exists() or d_path.is_symlink() or i_path.exists() or i_path.is_symlink():
                raise LedgerStateError(
                    "initialize_new requires non-existent dispatches.jsonl and inflight.jsonl"
                )
            _create_empty_regular_fsync(d_path)
            _create_empty_regular_fsync(i_path)
            ledger.recover()
            return ledger
        except Exception:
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
            raw = _read_regular_bytes(marker_path)
            obj = _strict_json_loads(raw.decode("utf-8"))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            self._fail_damaged_locked(f"corrupt or symlinked stop marker: {exc}")
        if (
            not isinstance(obj, dict)
            or obj.get("schema") != STOP_MARKER_SCHEMA
            or obj.get("authorization_seq") != self.config.authorization_seq
            or type(obj.get("reason")) is not str
            or not obj["reason"]
        ):
            self._fail_damaged_locked("invalid stop marker payload")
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

    def _load_external_prior_files_locked(self) -> tuple[list[dict[str, Any]], set[int]]:
        """Load and verify all prior authorization dispatch files outside dispatches_path."""
        current_resolved = self.config.dispatches_path.resolve()
        seqs_by_resolved: dict[Path, set[int]] = {current_resolved: {self.config.authorization_seq}}
        path_for_resolved: dict[Path, Path] = {current_resolved: self.config.dispatches_path}

        for spec in self.config.prior_authorizations:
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
            path_for_resolved.setdefault(resolved, spec.dispatches_path)

        external_rows: list[dict[str, Any]] = []
        for resolved, seqs in sorted(seqs_by_resolved.items()):
            if resolved == current_resolved:
                continue
            p = path_for_resolved[resolved]
            try:
                rows = load_dispatch_rows(p)
            except LedgerDamagedError as exc:
                self._fail_damaged_locked(str(exc))
            self._validate_file_rows_locked(rows, seqs)
            external_rows.extend(rows)

        return external_rows, seqs_by_resolved[current_resolved]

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

    def recover(self) -> list[dict[str, Any]]:
        """Verify files, repair torn tail lines safely, and backfill unsettled WAL entries."""
        with self._lock:
            if self._inflight:
                raise LedgerStateError("cannot call recover() while requests are inflight")
            if self.damaged:
                raise LedgerDamagedError("ledger is damaged; cannot recover")

            self._close_pinned_locked()
            self._load_stop_marker_locked()

            d_path = self.config.dispatches_path
            i_path = self.config.inflight_log_path

            # Both files MUST already exist on normal startup (first-time setup uses initialize_new).
            if not d_path.exists() or d_path.is_symlink():
                self._fail_damaged_locked("dispatches.jsonl is missing or a symlink")
            if not i_path.exists() or i_path.is_symlink():
                self._fail_damaged_locked("inflight.jsonl is missing or a symlink")

            external_rows, current_known_seqs = self._load_external_prior_files_locked()

            # Load with torn-tail repair (mid-file corruption fails closed).
            try:
                rows, d_repaired, d_bak = _load_jsonl_with_torn_tail_repair(
                    d_path, validator=validate_dispatch_row
                )
                wal_entries, i_repaired, i_bak = _load_jsonl_with_torn_tail_repair(
                    i_path, validator=_validate_wal_entry
                )
            except LedgerDamagedError as exc:
                self._fail_damaged_locked(str(exc))

            if i_repaired:
                self.escalations.append(
                    {
                        "reason": "torn_tail_repaired",
                        "file": "inflight.jsonl",
                        "backup": str(i_bak),
                    }
                )
            if d_repaired:
                self.escalations.append(
                    {
                        "reason": "torn_tail_repaired",
                        "file": "dispatches.jsonl",
                        "backup": str(d_bak),
                    }
                )

            existing_keys = {(r["arm_run_id"], r["request_seq"]) for r in rows}
            begins: dict[str, dict[str, Any]] = {}
            settled_ids: set[str] = set()
            for idx, entry in enumerate(wal_entries, 1):
                op = entry["op"]
                req_id = entry["request_id"]
                if op == "begin":
                    if req_id in begins:
                        self._fail_damaged_locked(
                            f"inflight.jsonl:{idx}: duplicate begin request_id {req_id!r}"
                        )
                    begins[req_id] = entry
                elif op == "settled":
                    settled_ids.add(req_id)

            orphans = [
                entry
                for req_id, entry in begins.items()
                if (entry["arm_run_id"], entry["request_seq"]) not in existing_keys
            ]
            orphans.sort(key=lambda e: (e["arm_run_id"], e["request_seq"]))

            # A torn tail in dispatches.jsonl MUST correspond to an unsettled WAL begin entry.
            if d_repaired and not orphans:
                self._fail_damaged_locked(
                    "torn tail in dispatches.jsonl has no matching inflight WAL entry"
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

            # Validate full series integrity (prior external + current + backfill) BEFORE mutating disk.
            all_known_seqs = set(range(1, self.config.authorization_seq + 1))
            self._validate_file_rows_locked(
                [*external_rows, *rows, *(r for _, r in candidate_backfill)], all_known_seqs
            )

            # Pin file descriptors now so backfill writes go through verified pinned handles.
            self._pinned_dispatches = self._open_and_pin_locked(d_path)
            self._pinned_inflight = self._open_and_pin_locked(i_path)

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

            self._validate_file_rows_locked([*external_rows, *rows], all_known_seqs)
            self._rebuild_counters_locked(rows, external_rows)
            self._inflight.clear()
            self.backfill_done = True
            return backfilled

    def usage_reported_settled_for_arm(self, arm_run_id: str) -> int:
        with self._lock:
            return self._usage_settled_by_arm.get(arm_run_id, 0)

    def before_forward(self, ctx: Any) -> Any:
        """Gate one dispatch from a runner-bound context and persist WAL before forward."""
        with self._lock:
            if self.damaged:
                return mp.PreForwardDecision(
                    allowed=False, http_status=503, reason="dispatch_record_damaged"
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

            bound = getattr(ctx, "bound_context", None)
            if not isinstance(bound, mp.BoundDispatchContext):
                return mp.PreForwardDecision(
                    allowed=False, http_status=400, reason="missing_bound_context"
                )
            if bound.budget_line != self.config.budget_line:
                return mp.PreForwardDecision(
                    allowed=False, http_status=400, reason="budget_line_mismatch"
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
        """Persist one settled dispatch row to dispatches.jsonl (only removes inflight after write)."""
        with self._lock:
            entry = self._inflight.get(str(token))
            if entry is None:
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
            self._inflight.pop(str(token), None)

    def stop_dispatch(self, *, reason: str = "manual_stop") -> list[dict[str, Any]]:
        """Persist durable stop marker, then settle inflight requests one-by-one removing only after write."""
        if type(reason) is not str or not reason:
            raise ValueError("stop reason must be a non-empty string")
        with self._lock:
            if self.damaged:
                raise LedgerDamagedError("ledger is damaged; cannot stop_dispatch cleanly")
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
                settled_rows.append(row)
            return settled_rows

    def prior_sum(self, target_seq: int | None = None) -> dict[str, int]:
        """Return prior_settled and prior_open_reserve across the entire series for seq < target_seq."""
        with self._lock:
            if self.damaged:
                raise LedgerDamagedError("ledger is damaged; cannot compute prior_sum")
            if not self.backfill_done:
                raise LedgerStateError("backfill_incomplete: run recover() before prior_sum()")
            if self._inflight:
                raise LedgerStateError(
                    "inflight requests exist: call stop_dispatch() before prior_sum()"
                )
            # Re-verify current pinned file is still intact on disk.
            self._verify_pinned_locked(self._pinned_dispatches, "dispatches.jsonl")
            cutoff = (
                self.config.authorization_seq + 1 if target_seq is None else target_seq
            )
            if not _is_pos_int(cutoff):
                raise ValueError("target_seq must be a positive integer")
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
            return {
                "prior_settled_usd_micros": settled,
                "prior_open_reserve_usd_micros": open_reserve,
            }
