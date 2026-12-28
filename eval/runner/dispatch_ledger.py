"""Three-tier budget hard stops and crash-safe dispatch ledger for the metering proxy.

Implements:
  - Deterministic JCS-hashed arm_run_id (rsia.arm_run.v1) and call_unit_id
    (rsia.call_unit.v1) derivation and call-unit outcome key checks.
  - Pure three-tier hard-stop decision logic (authorization total, part limit,
    arm-run c_cap excluding reserve/inflight and cu- call units, plus smoke
    per-call ceiling).
  - Dispatch-record schema, correction-row, integrity, and prior-total checks
    matching docs/phase2/norms/n9-evidence-interfaces/schemas/dispatch-record.schema.json
    and vectors/dispatch-prior.json.
  - Crash-safe HardStopDispatchLedger (DispatchGate) with pre-forward fsynced
    WAL persistence, restart backfill as reserve/no_response, stop_dispatch
    inflight settlement, and fail-closed damaged/missing record handling.

Python 3.12 standard library only. Covers plan2:P0-5, plan2:B-01, plan2:G0-03,
plan2:D-79, plan2:D-105, plan2:D-116, plan2:D-121, plan2:RV-101, and plan2:LC-02a.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
import threading
from types import MappingProxyType
from typing import Any, Mapping, Sequence
import uuid

ARM_RUN_SCHEMA = "rsia.arm_run.v1"
CALL_UNIT_SCHEMA = "rsia.call_unit.v1"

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
DEFAULT_SMOKE_PER_CALL_CEILING_MICROS = 5_000_000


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
    if not isinstance(registration_id, str) or not isinstance(cluster_id, str) or not isinstance(arm, str):
        raise ValueError("registration_id, cluster_id, and arm must be strings")
    if candidate_id is not None and not isinstance(candidate_id, str):
        raise ValueError("candidate_id must be a string or None")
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
    if budget_line not in MONETARY_BUDGET_LINES:
        raise ValueError(f"unknown monetary budget_line: {budget_line!r}")
    if registration_id is not None and not isinstance(registration_id, str):
        raise ValueError("registration_id must be a string or None")
    if kind not in CALL_UNIT_KINDS:
        raise ValueError(f"invalid call unit kind: {kind!r}")
    if not isinstance(name, str) or not name:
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

    if budget_line in ITEMIZED_DISPATCH_LINES:
        if not has_part or part is None:
            defects.append(f"budget_line {budget_line} requires a non-null part")
    else:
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
    is_call_unit: bool = False,
    part: str | None = None,
    smoke_per_call_ceiling: int | None = None,
) -> HardStopDecision:
    """Evaluate all three spend hard-stop layers plus smoke per-call ceiling (plan2:D-79, plan2:D-105)."""
    for label, val in (
        ("settled_total", settled_total),
        ("inflight_total", inflight_total),
        ("u", u),
        ("limit_total", limit_total),
    ):
        if not _is_nonneg_int(val):
            raise ValueError(f"{label} must be a non-negative integer")

    if (
        part == "smoke"
        and smoke_per_call_ceiling is not None
        and _is_nonneg_int(smoke_per_call_ceiling)
        and u > smoke_per_call_ceiling
    ):
        return HardStopDecision(
            refused=True, layers_hit=(), reason="smoke_per_call_ceiling"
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

    if not is_call_unit and c_cap is not None:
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

    # 1. Row-key & correction integrity when rows carry arm_run_id / request_seq.
    keyed_rows = [r for r in prior_dispatches if "arm_run_id" in r or "request_seq" in r]
    if keyed_rows:
        # Check authorization_seq existence first and per-row correction rules.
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
                # Precedence: http_error and zero_amount before target_invalid before key_mismatch.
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

    # 2. Check part membership and sum rows with authorization_seq < target_seq.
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


class LedgerStateError(LedgerError):
    """Raised when an operation is forbidden in the current ledger state."""


class LedgerDamagedError(LedgerStateError):
    """Raised when dispatches.jsonl or inflight WAL is missing, corrupt, or invalid."""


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


def _append_jsonl_fsync(path: Path, record: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = (
        json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
        + b"\n"
    )
    fd = os.open(
        os.fsencode(str(path)),
        os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW,
        0o600,
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise LedgerDamagedError(f"not a regular file: {path.name}")
        view = memoryview(line)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write appending JSONL record")
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)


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
    """Read and validate every row of a dispatches.jsonl file."""
    rows = _load_jsonl_strict(path)
    for idx, row in enumerate(rows, 1):
        try:
            validate_dispatch_row(row)
        except ValueError as exc:
            raise LedgerDamagedError(f"{path.name}:{idx}: {exc}") from exc
    return rows


@dataclass(frozen=True)
class HardStopConfig:
    authorization_seq: int
    limit_total_usd_micros: int
    part_limits_usd_micros: Mapping[str, int]
    dispatches_path: Path
    inflight_log_path: Path
    c_cap_usd_micros: int | None = None
    smoke_per_call_ceiling_usd_micros: int | None = DEFAULT_SMOKE_PER_CALL_CEILING_MICROS
    prior_parts_by_seq: Mapping[int, Sequence[str]] = field(default_factory=dict)


@dataclass(frozen=True)
class _InflightEntry:
    request_id: str
    arm_run_id: str
    attempt_no: int
    request_seq: int
    authorization_seq: int
    part: str | None
    u: int


class HardStopDispatchLedger:
    """Crash-safe three-tier hard-stop gate and append-only dispatches.jsonl writer."""

    def __init__(self, config: HardStopConfig) -> None:
        if not _is_pos_int(config.authorization_seq):
            raise ValueError("authorization_seq must be a positive integer")
        if not _is_pos_int(config.limit_total_usd_micros):
            raise ValueError("limit_total_usd_micros must be a positive integer")
        for part_name, limit_val in config.part_limits_usd_micros.items():
            if part_name not in DISPATCH_PARTS:
                raise ValueError(f"unknown part in part_limits: {part_name!r}")
            if not _is_nonneg_int(limit_val):
                raise ValueError(f"part limit must be non-negative integer for {part_name!r}")
        if config.c_cap_usd_micros is not None and not _is_pos_int(config.c_cap_usd_micros):
            raise ValueError("c_cap_usd_micros must be a positive integer or None")

        self.config = config
        self._lock = threading.Lock()
        self.backfill_done = False
        self.damaged = False
        self.stopped = False
        self.escalations: list[dict[str, Any]] = []

        self._rows: list[dict[str, Any]] = []
        self._settled_total_current = 0
        self._settled_part_current: dict[str, int] = {}
        self._usage_settled_by_arm: dict[str, int] = {}
        self._next_seq_by_arm: dict[str, int] = {}
        self._attempt_no_by_arm: dict[str, int] = {}
        self._inflight: dict[str, _InflightEntry] = {}

    def _parts_by_seq_map(self) -> dict[int, tuple[str, ...]]:
        mapping: dict[int, tuple[str, ...]] = {
            int(seq): tuple(parts) for seq, parts in self.config.prior_parts_by_seq.items()
        }
        mapping[self.config.authorization_seq] = tuple(self.config.part_limits_usd_micros.keys())
        for seq in range(1, self.config.authorization_seq):
            if seq not in mapping:
                mapping[seq] = tuple(self.config.part_limits_usd_micros.keys())
        return mapping

    def _fail_damaged_locked(self, reason: str) -> None:
        self.damaged = True
        self.stopped = True
        self.backfill_done = False
        self.escalations.append({"reason": "dispatch_record_damaged_or_missing", "detail": reason})
        raise LedgerDamagedError(reason)

    def _validate_all_rows_locked(self, rows: Sequence[Mapping[str, Any]]) -> None:
        parts_by_seq = self._parts_by_seq_map()
        # Validate full series integrity using target_seq = authorization_seq + 1.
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

    def _rebuild_counters_locked(self, rows: Sequence[Mapping[str, Any]]) -> None:
        self._rows = [dict(r) for r in rows]
        self._settled_total_current = 0
        self._settled_part_current = {}
        self._usage_settled_by_arm = {}
        self._next_seq_by_arm = {}
        self._attempt_no_by_arm = {}
        for row in self._rows:
            arm = row["arm_run_id"]
            seq = row["request_seq"]
            self._next_seq_by_arm[arm] = max(self._next_seq_by_arm.get(arm, 0), seq + 1)
            self._attempt_no_by_arm[arm] = row["attempt_no"]
            amount = row["settled_usd_micros"]
            if row["authorization_seq"] == self.config.authorization_seq:
                self._settled_total_current += amount
                part = row["part"]
                if part is not None:
                    self._settled_part_current[part] = self._settled_part_current.get(part, 0) + amount
            if row["settled_by"] == "usage":
                self._usage_settled_by_arm[arm] = self._usage_settled_by_arm.get(arm, 0) + amount

    def recover(self) -> list[dict[str, Any]]:
        """Verify persisted records and backfill any unsettled WAL entries as reserve/no_response."""
        with self._lock:
            d_path = self.config.dispatches_path
            i_path = self.config.inflight_log_path

            d_exists = d_path.exists() or d_path.is_symlink()
            i_exists = i_path.exists() or i_path.is_symlink()

            if not d_exists:
                if i_exists or self.config.authorization_seq > 1:
                    self._fail_damaged_locked("dispatches.jsonl is missing")
                try:
                    _create_empty_regular_fsync(d_path)
                except OSError as exc:
                    self._fail_damaged_locked(f"cannot create dispatches.jsonl: {exc}")

            try:
                rows = load_dispatch_rows(d_path)
            except LedgerDamagedError as exc:
                self._fail_damaged_locked(str(exc))

            wal_entries: list[dict[str, Any]] = []
            if i_exists:
                try:
                    wal_entries = _load_jsonl_strict(i_path)
                except LedgerDamagedError as exc:
                    self._fail_damaged_locked(str(exc))

            # Identify unsettled WAL begin entries whose (arm_run_id, request_seq) is absent.
            existing_keys = {(r["arm_run_id"], r["request_seq"]) for r in rows}
            begins: dict[str, dict[str, Any]] = {}
            settled_ids: set[str] = set()
            for idx, entry in enumerate(wal_entries, 1):
                op = entry.get("op")
                req_id = entry.get("request_id")
                if not isinstance(req_id, str) or not req_id:
                    self._fail_damaged_locked(f"inflight.jsonl:{idx}: missing request_id")
                if op == "begin":
                    if req_id in begins:
                        self._fail_damaged_locked(
                            f"inflight.jsonl:{idx}: duplicate begin request_id {req_id!r}"
                        )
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
                    if not required.issubset(entry):
                        self._fail_damaged_locked(f"inflight.jsonl:{idx}: incomplete begin entry")
                    if not _is_nonneg_int(entry["u"]):
                        self._fail_damaged_locked(f"inflight.jsonl:{idx}: invalid u")
                    begins[req_id] = entry
                elif op == "settled":
                    settled_ids.add(req_id)
                else:
                    self._fail_damaged_locked(f"inflight.jsonl:{idx}: unknown op {op!r}")

            orphans = [
                entry
                for req_id, entry in begins.items()
                if (entry["arm_run_id"], entry["request_seq"]) not in existing_keys
            ]
            orphans.sort(key=lambda e: (e["arm_run_id"], e["request_seq"]))

            # Validate candidate backfill rows in memory before appending any bytes to disk.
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

            # Verify combined integrity BEFORE mutating dispatches.jsonl on disk.
            self._validate_all_rows_locked([*rows, *(r for _, r in candidate_backfill)])

            backfilled: list[dict[str, Any]] = []
            for entry, row in candidate_backfill:
                try:
                    _append_jsonl_fsync(d_path, row)
                    if entry["request_id"] not in settled_ids:
                        _append_jsonl_fsync(
                            i_path,
                            {
                                "op": "settled",
                                "request_id": entry["request_id"],
                                "arm_run_id": entry["arm_run_id"],
                                "request_seq": entry["request_seq"],
                            },
                        )
                except (OSError, LedgerDamagedError) as exc:
                    self._fail_damaged_locked(f"backfill failed: {exc}")
                rows.append(row)
                backfilled.append(row)

            self._validate_all_rows_locked(rows)
            self._rebuild_counters_locked(rows)
            self._inflight.clear()
            self.backfill_done = True
            return backfilled

    def usage_reported_settled_for_arm(self, arm_run_id: str) -> int:
        with self._lock:
            return self._usage_settled_by_arm.get(arm_run_id, 0)

    def before_forward(self, ctx: Any) -> Any:
        """Gate one dispatch under all three hard-stop layers and persist WAL before forward."""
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
                    allowed=False, http_status=429, reason="authorization_stopped"
                )

            if type(ctx.arm_run_id) is not str or ARM_RUN_ID_RE.fullmatch(ctx.arm_run_id) is None:
                return mp.PreForwardDecision(
                    allowed=False, http_status=400, reason="invalid_arm_run_id"
                )
            if not _is_nonneg_int(ctx.attempt_no):
                return mp.PreForwardDecision(
                    allowed=False, http_status=400, reason="invalid_attempt_no"
                )
            prev_attempt = self._attempt_no_by_arm.get(ctx.arm_run_id)
            if prev_attempt is not None and prev_attempt != ctx.attempt_no:
                return mp.PreForwardDecision(
                    allowed=False, http_status=400, reason="attempt_no_mismatch"
                )

            part_limits = self.config.part_limits_usd_micros
            if part_limits:
                if ctx.part not in part_limits:
                    return mp.PreForwardDecision(
                        allowed=False, http_status=400, reason="part_not_in_authorization"
                    )
                limit_part: int | None = part_limits[ctx.part]
                settled_part: int | None = self._settled_part_current.get(ctx.part, 0)
                inflight_part: int | None = sum(
                    e.u for e in self._inflight.values() if e.part == ctx.part
                )
            else:
                if ctx.part is not None:
                    return mp.PreForwardDecision(
                        allowed=False, http_status=400, reason="part_not_in_authorization"
                    )
                limit_part = None
                settled_part = None
                inflight_part = None

            inflight_total = sum(e.u for e in self._inflight.values())
            is_call_unit = ctx.arm_run_id.startswith("cu-")
            decision = check_hard_stops(
                settled_total=self._settled_total_current,
                inflight_total=inflight_total,
                u=ctx.reserve_u,
                limit_total=self.config.limit_total_usd_micros,
                settled_part=settled_part,
                inflight_part=inflight_part,
                limit_part=limit_part,
                usage_reported_settled_arm=self._usage_settled_by_arm.get(ctx.arm_run_id, 0),
                c_cap=self.config.c_cap_usd_micros,
                is_call_unit=is_call_unit,
                part=ctx.part,
                smoke_per_call_ceiling=self.config.smoke_per_call_ceiling_usd_micros,
            )
            if decision.refused:
                # Refused dispatch writes NO row and allocates NO request_seq.
                return mp.PreForwardDecision(
                    allowed=False,
                    http_status=429,
                    reason=decision.reason,
                    layers_hit=decision.layers_hit,
                )

            seq = self._next_seq_by_arm.get(ctx.arm_run_id, 0)
            req_id = uuid.uuid4().hex
            wal_entry = {
                "op": "begin",
                "request_id": req_id,
                "arm_run_id": ctx.arm_run_id,
                "attempt_no": ctx.attempt_no,
                "request_seq": seq,
                "authorization_seq": self.config.authorization_seq,
                "part": ctx.part,
                "u": ctx.reserve_u,
            }
            try:
                _append_jsonl_fsync(self.config.inflight_log_path, wal_entry)
            except (OSError, LedgerDamagedError) as exc:
                self.damaged = True
                self.stopped = True
                self.escalations.append({"reason": "wal_write_failed", "detail": str(exc)})
                return mp.PreForwardDecision(
                    allowed=False, http_status=503, reason="wal_write_failed"
                )

            self._next_seq_by_arm[ctx.arm_run_id] = seq + 1
            self._attempt_no_by_arm[ctx.arm_run_id] = ctx.attempt_no
            self._inflight[req_id] = _InflightEntry(
                request_id=req_id,
                arm_run_id=ctx.arm_run_id,
                attempt_no=ctx.attempt_no,
                request_seq=seq,
                authorization_seq=self.config.authorization_seq,
                part=ctx.part,
                u=ctx.reserve_u,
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
        _append_jsonl_fsync(self.config.dispatches_path, row)
        _append_jsonl_fsync(
            self.config.inflight_log_path,
            {
                "op": "settled",
                "request_id": entry.request_id,
                "arm_run_id": entry.arm_run_id,
                "request_seq": entry.request_seq,
            },
        )
        self._rows.append(row)
        if entry.authorization_seq == self.config.authorization_seq:
            self._settled_total_current += settled_usd_micros
            if entry.part is not None:
                self._settled_part_current[entry.part] = (
                    self._settled_part_current.get(entry.part, 0) + settled_usd_micros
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
        """Persist one settled dispatch row to dispatches.jsonl (no-op if already stopped/settled)."""
        with self._lock:
            entry = self._inflight.pop(str(token), None)
            if entry is None:
                # Already settled during stop_dispatch().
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
                self.escalations.append({"reason": "dispatch_write_failed", "detail": str(exc)})
                raise

    def stop_dispatch(self) -> list[dict[str, Any]]:
        """Halt dispatch and settle any inflight requests as reserve/no_response (plan2:D-121)."""
        with self._lock:
            self.stopped = True
            pending = sorted(
                self._inflight.values(), key=lambda e: (e.arm_run_id, e.request_seq)
            )
            self._inflight.clear()
            settled_rows: list[dict[str, Any]] = []
            for entry in pending:
                row = self._settle_entry_locked(
                    entry,
                    settled_usd_micros=entry.u,
                    settled_by="reserve",
                    terminal_reason="no_response",
                )
                settled_rows.append(row)
            return settled_rows

    def prior_sum(self, target_seq: int | None = None) -> dict[str, int]:
        """Return prior_settled and prior_open_reserve for authorization_seq < target_seq."""
        with self._lock:
            if self.damaged:
                raise LedgerDamagedError("ledger is damaged; cannot compute prior_sum")
            if not self.backfill_done:
                raise LedgerStateError("backfill_incomplete: run recover() before prior_sum()")
            if self._inflight:
                raise LedgerStateError(
                    "inflight requests exist: call stop_dispatch() before prior_sum()"
                )
            cutoff = (
                self.config.authorization_seq + 1 if target_seq is None else target_seq
            )
            if not _is_pos_int(cutoff):
                raise ValueError("target_seq must be a positive integer")
            settled = sum(
                r["settled_usd_micros"]
                for r in self._rows
                if r["authorization_seq"] < cutoff and r["settled_by"] == "usage"
            )
            open_reserve = sum(
                r["settled_usd_micros"]
                for r in self._rows
                if r["authorization_seq"] < cutoff and r["settled_by"] == "reserve"
            )
            return {
                "prior_settled_usd_micros": settled,
                "prior_open_reserve_usd_micros": open_reserve,
            }
