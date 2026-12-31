"""Loopback metering and egress proxy for evaluation runs.

Handles credential isolation (0600 file, injected only on requests to the
configured model endpoint), destination allowlist enforcement, pre-dispatch
reserve bounds (general and canary), SSE and JSON usage extraction, exact
integer micro-dollar settlement, wall-clock tracking, and token cap tracking.

Python 3.12 standard library only. Covers plan2:P0-5, plan2:D-66, plan2:D-105,
plan2:D-116, plan2:D-121, plan2:AS-06, plan2:RV-98, plan2:RV-99, plan2:RV-104,
and plan2:LC-02a.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys
import threading
import time
from typing import Any, Callable, Mapping, Protocol, Sequence
import urllib.parse
import uuid

_TRANSPORT_REQUEST_HEADERS = frozenset(
    {"host", "content-length", "transfer-encoding", "connection", "accept-encoding"}
)

MICROS_PER_MTOK = 1_000_000
DEFAULT_MARGIN_BYTES = 4_096  # plan2:AS-06
DEFAULT_CANARY_PROBE_IN_TOKENS = 4_000  # plan2:RV-98, plan2:D-121
DEFAULT_CANARY_PROBE_OUT_TOKENS = 2_000  # plan2:D-105, plan2:D-121
DEFAULT_WALL_CLOCK_LIMIT_MS = 3_600_000  # plan2:RV-104 (provisional 60 min)
DEFAULT_PILOT_INPUT_TOKEN_CAP = 3_000_000  # plan2:P0-6
DEFAULT_PILOT_OUTPUT_TOKEN_CAP = 80_000  # plan2:P0-6
MAX_REQUEST_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB (initial value)
MAX_RESPONSE_BODY_BYTES = 32 * 1024 * 1024  # 32 MiB
CLIENT_SOCKET_TIMEOUT_SECS = 30.0

ARM_RUN_SCHEMA = "rsia.arm_run.v1"
CALL_UNIT_SCHEMA = "rsia.call_unit.v1"
CALL_UNIT_KINDS = frozenset({"smoke", "canary", "golden_trace"})
X_PLANE_BUDGET_LINES = frozenset(
    {"B-01", "B-02", "B-03", "B-04", "B-05", "B-06", "B-07", "B-08", "B-09", "B-12"}
)
BUDGET_LINE_PARTS: Mapping[str, frozenset[str]] = {
    "B-01": frozenset({"smoke", "pilot", "canary", "main"}),
    "B-02": frozenset({"a0b", "m2"}),
    "B-03": frozenset(),
    "B-04": frozenset(),
    "B-05": frozenset(),
    "B-06": frozenset(),
    "B-07": frozenset({"canary", "arms"}),
    "B-08": frozenset(),
    "B-09": frozenset({"canary", "arms"}),
    "B-12": frozenset({"smoke", "pilot", "canary", "main"}),
}
ARM_RUN_BUDGET_LINES = frozenset({"B-01", "B-06", "B-07", "B-08", "B-09", "B-12"})
ARM_RUN_ALLOWED_PARTS = frozenset({"pilot", "main", "arms"})
SMOKE_ALLOWED_LINE_PARTS: frozenset[tuple[str, str | None]] = frozenset(
    {
        ("B-01", "smoke"),
        ("B-12", "smoke"),
        ("B-02", "a0b"),
        ("B-02", "m2"),
        ("B-03", None),
        ("B-04", None),
    }
)
CANARY_ALLOWED_LINE_PARTS: frozenset[tuple[str, str | None]] = frozenset(
    {
        ("B-01", "canary"),
        ("B-12", "canary"),
        ("B-07", "canary"),
        ("B-09", "canary"),
    }
)
GOLDEN_TRACE_ALLOWED_LINE_PARTS: frozenset[tuple[str, str | None]] = frozenset(
    {
        ("B-05", None),
    }
)

OUTPUT_CAP_KEYS = ("max_tokens", "max_output_tokens", "max_completion_tokens")
VALID_PARTS = frozenset({"smoke", "pilot", "canary", "main", "a0b", "m2", "arms"})
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
    }
)
_AUTH_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-goog-api-key",
        "cookie",
    }
)
_DIGITS_RE = re.compile(r"\A[0-9]+\Z")
_CLIENT_DISCONNECT_ERRORS = (
    BrokenPipeError,
    ConnectionResetError,
    ConnectionAbortedError,
    TimeoutError,
)


def _is_auth_header(lower_name: str, cred_header_lower: str) -> bool:
    if lower_name == cred_header_lower or lower_name in _AUTH_HEADERS:
        return True
    return (
        "api-key" in lower_name
        or "apikey" in lower_name
        or "auth-token" in lower_name
        or "access-token" in lower_name
        or "authorization" in lower_name
    )


def _canonical_jcs_bytes(obj: Any) -> bytes:
    """RFC 8785 JCS serializer for preimage hashing (UTF-16 key order, UTF-8)."""
    if obj is None or type(obj) is bool:
        return json.dumps(obj).encode("utf-8")
    if type(obj) is int:
        return str(obj).encode("ascii")
    if type(obj) is str:
        return json.dumps(obj, ensure_ascii=False).encode("utf-8")
    if isinstance(obj, list):
        return b"[" + b",".join(_canonical_jcs_bytes(v) for v in obj) + b"]"
    if isinstance(obj, Mapping):
        items = sorted(obj.items(), key=lambda kv: str(kv[0]).encode("utf-16-be"))
        parts = []
        for k, v in items:
            if type(k) is not str:
                raise ValueError("JCS object keys must be strings")
            parts.append(
                json.dumps(k, ensure_ascii=False).encode("utf-8")
                + b":"
                + _canonical_jcs_bytes(v)
            )
        return b"{" + b",".join(parts) + b"}"
    raise ValueError(f"unsupported JCS value type: {type(obj).__name__}")


@dataclass(frozen=True)
class ArmRunPreimage:
    """Immutable preimage for deterministic rsia.arm_run.v1 arm_run_id derivation."""

    registration_id: str
    cluster_id: str
    arm: str
    candidate_id: str | None
    run_index: int
    attempt_no: int = 0

    def __post_init__(self) -> None:
        for field_name in ("registration_id", "cluster_id", "arm"):
            val = getattr(self, field_name)
            if type(val) is not str or not val:
                raise ValueError(f"{field_name} must be a non-empty string")
        if self.candidate_id is not None and (
            type(self.candidate_id) is not str or not self.candidate_id
        ):
            raise ValueError("candidate_id must be a non-empty string or None")
        if not _is_nonneg_int(self.run_index):
            raise ValueError("run_index must be a non-negative integer")
        if not _is_nonneg_int(self.attempt_no):
            raise ValueError("attempt_no must be a non-negative integer")

    def derive_id(self) -> str:
        payload = {
            "schema": ARM_RUN_SCHEMA,
            "registration_id": self.registration_id,
            "cluster_id": self.cluster_id,
            "arm": self.arm,
            "candidate_id": self.candidate_id,
            "run_index": self.run_index,
            "attempt_no": self.attempt_no,
        }
        return hashlib.sha256(_canonical_jcs_bytes(payload)).hexdigest()[:32]


@dataclass(frozen=True)
class CallUnitPreimage:
    """Immutable preimage for deterministic rsia.call_unit.v1 call_unit_id derivation."""

    budget_line: str
    registration_id: str | None
    kind: str
    name: str
    attempt_no: int = 0

    def __post_init__(self) -> None:
        if type(self.budget_line) is not str or self.budget_line not in X_PLANE_BUDGET_LINES:
            raise ValueError(f"invalid X-plane budget_line: {self.budget_line!r}")
        if self.registration_id is not None and (
            type(self.registration_id) is not str or not self.registration_id
        ):
            raise ValueError("registration_id must be a non-empty string or None")
        if type(self.kind) is not str or self.kind not in CALL_UNIT_KINDS:
            raise ValueError(f"invalid call_unit kind: {self.kind!r}")
        if type(self.name) is not str or not self.name:
            raise ValueError("call_unit name must be a non-empty string")
        if not _is_nonneg_int(self.attempt_no):
            raise ValueError("attempt_no must be a non-negative integer")

    def derive_id(self) -> str:
        payload = {
            "schema": CALL_UNIT_SCHEMA,
            "budget_line": self.budget_line,
            "registration_id": self.registration_id,
            "kind": self.kind,
            "name": self.name,
            "attempt_no": self.attempt_no,
        }
        return "cu-" + hashlib.sha256(_canonical_jcs_bytes(payload)).hexdigest()[:32]


@dataclass(frozen=True)
class BoundDispatchContext:
    """Immutable runner-bound dispatch context (one listening port = one immutable context).

    Sandboxed clients cannot override any field via HTTP headers. Unit IDs are
    derived exclusively from preimages, never accepted as raw strings.
    """

    budget_line: str
    registration_id: str | None
    preimage: ArmRunPreimage | CallUnitPreimage
    part: str | None
    attempt_no: int
    c_cap_usd_micros: int | None = None

    def __post_init__(self) -> None:
        if type(self.budget_line) is not str or self.budget_line not in X_PLANE_BUDGET_LINES:
            raise ValueError(f"invalid X-plane budget_line: {self.budget_line!r}")
        if self.registration_id is not None and (
            type(self.registration_id) is not str or not self.registration_id
        ):
            raise ValueError("registration_id must be a non-empty string or None")
        if not _is_nonneg_int(self.attempt_no):
            raise ValueError("attempt_no must be a non-negative integer")

        allowed_parts = BUDGET_LINE_PARTS[self.budget_line]
        if allowed_parts:
            if type(self.part) is not str or self.part not in allowed_parts:
                raise ValueError(
                    f"itemized budget_line {self.budget_line} requires part in {sorted(allowed_parts)}, got {self.part!r}"
                )
        else:
            if self.part is not None:
                raise ValueError(
                    f"non-itemized budget_line {self.budget_line} requires part=None, got {self.part!r}"
                )

        if isinstance(self.preimage, ArmRunPreimage):
            if self.budget_line not in ARM_RUN_BUDGET_LINES:
                raise ValueError(f"budget_line {self.budget_line} does not support arm runs")
            if self.part is not None and self.part not in ARM_RUN_ALLOWED_PARTS:
                raise ValueError(f"part {self.part!r} does not accept arm runs")
            if self.registration_id is None or self.preimage.registration_id != self.registration_id:
                raise ValueError("arm run context requires matching non-empty registration_id")
            if self.preimage.attempt_no != self.attempt_no:
                raise ValueError("attempt_no must match preimage.attempt_no")
            # Pilot runs have no C_cap (plan2:D-116); all non-pilot arm runs REQUIRE positive c_cap.
            if self.part == "pilot":
                if self.c_cap_usd_micros is not None:
                    raise ValueError("pilot arm runs must not set c_cap_usd_micros")
            else:
                if not _is_pos_int(self.c_cap_usd_micros):
                    raise ValueError(
                        "non-pilot arm runs require positive integer c_cap_usd_micros"
                    )
        elif isinstance(self.preimage, CallUnitPreimage):
            if self.preimage.budget_line != self.budget_line:
                raise ValueError("call unit preimage budget_line must match context budget_line")
            if self.preimage.registration_id != self.registration_id:
                raise ValueError(
                    "call unit preimage registration_id must match context registration_id"
                )
            if self.preimage.attempt_no != self.attempt_no:
                raise ValueError("attempt_no must match preimage.attempt_no")
            if self.c_cap_usd_micros is not None:
                raise ValueError("call units must not specify c_cap_usd_micros")
            pair = (self.budget_line, self.part)
            if self.preimage.kind == "smoke" and pair not in SMOKE_ALLOWED_LINE_PARTS:
                raise ValueError(f"smoke call unit not permitted for ({self.budget_line}, {self.part!r})")
            if self.preimage.kind == "canary" and pair not in CANARY_ALLOWED_LINE_PARTS:
                raise ValueError(f"canary call unit not permitted for ({self.budget_line}, {self.part!r})")
            if self.preimage.kind == "golden_trace" and pair not in GOLDEN_TRACE_ALLOWED_LINE_PARTS:
                raise ValueError(
                    f"golden_trace call unit not permitted for ({self.budget_line}, {self.part!r})"
                )
        else:
            raise ValueError("preimage must be ArmRunPreimage or CallUnitPreimage")

    @property
    def unit_id(self) -> str:
        return self.preimage.derive_id()

    @property
    def unit_kind(self) -> str:
        if isinstance(self.preimage, CallUnitPreimage):
            return self.preimage.kind
        return "arm_run"

    @property
    def is_canary(self) -> bool:
        return self.unit_kind == "canary"


def _load_canary_probes() -> Any:
    """Load eval/runner/canary_probes.py without writing bytecode."""
    path = Path(__file__).resolve().parent / "canary_probes.py"
    spec = importlib.util.spec_from_file_location("rsia_canary_probes", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    previous, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


canary_probes = _load_canary_probes()
DEFAULT_CANARY_BODY_BYTES_MAX: int = canary_probes.MAX_PROBE_BODY_BYTES


def _is_exact_int(value: Any) -> bool:
    return type(value) is int


def _is_nonneg_int(value: Any) -> bool:
    return type(value) is int and value >= 0


def _is_pos_int(value: Any) -> bool:
    return type(value) is int and value > 0


def ceil_div_million(numerator: int) -> int:
    """Exact integer ceil(numerator / 1_000_000) for non-negative integers."""
    if not _is_nonneg_int(numerator):
        raise ValueError("numerator must be a non-negative integer")
    if numerator == 0:
        return 0
    return (numerator + MICROS_PER_MTOK - 1) // MICROS_PER_MTOK


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key!r}")
        out[key] = value
    return out


def _reject_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant: {token}")


def _strict_json_loads(raw: bytes) -> Any:
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_pairs,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ValueError(f"invalid strict JSON: {exc}") from exc


@dataclass(frozen=True)
class PriceCategory:
    usage_field: str
    kind: str
    micros_per_mtok: int
    category: str = "other"


@dataclass(frozen=True)
class PriceSnapshot:
    p_in: int
    p_out: int
    other: tuple[PriceCategory, ...]
    input_field: str = "input_tokens"
    output_field: str = "output_tokens"
    subset_fields: tuple[str, ...] = ()
    aggregate_subsets: tuple[tuple[str, tuple[str, ...]], ...] | None = None
    exclude_default_aggregates: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.exclude_default_aggregates, tuple) or not all(
            isinstance(x, str) and x for x in self.exclude_default_aggregates
        ):
            raise ValueError("exclude_default_aggregates must be a tuple of non-empty strings")
        seen_fields = self.priced_fields
        excluded = set(self.exclude_default_aggregates)
        merged_agg: dict[str, tuple[str, ...]] = {}
        if (
            "cache_creation_input_tokens" not in seen_fields
            and "cache_creation_input_tokens" not in excluded
        ):
            cache_write_members = tuple(
                c.usage_field
                for c in self.other
                if c.usage_field.startswith("cache_creation.")
                or c.category.startswith("cache_write")
            )
            if cache_write_members:
                merged_agg["cache_creation_input_tokens"] = cache_write_members

        if self.aggregate_subsets is not None:
            for agg_field, members in self.aggregate_subsets:
                if not isinstance(agg_field, str) or not agg_field or agg_field in seen_fields:
                    raise ValueError(f"invalid aggregate_subsets key: {agg_field!r}")
                if not members or not all(isinstance(m, str) and m in seen_fields for m in members):
                    raise ValueError(
                        f"aggregate_subsets[{agg_field!r}] must name non-empty priced member fields"
                    )
                merged_agg[agg_field] = tuple(members)

        object.__setattr__(self, "aggregate_subsets", tuple(merged_agg.items()))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PriceSnapshot:
        """Build from either the registration price_snapshot or n9 vector shape."""
        if not isinstance(data, Mapping):
            raise ValueError("price snapshot must be a mapping")
        p_in = data.get("p_in", data.get("input_micros_per_mtok"))
        p_out = data.get("p_out", data.get("output_micros_per_mtok"))
        if not _is_pos_int(p_in) or not _is_pos_int(p_out):
            raise ValueError("base input and output prices must be positive integers")

        usage_fields = data.get("usage_fields")
        if not isinstance(usage_fields, Mapping):
            raise ValueError("usage_fields must be a mapping")
        input_field = usage_fields.get("input")
        output_field = usage_fields.get("output")
        if (
            not isinstance(input_field, str)
            or not input_field
            or not isinstance(output_field, str)
            or not output_field
            or input_field == output_field
        ):
            raise ValueError("usage_fields.input and usage_fields.output must be distinct non-empty strings")

        raw_other = data.get("other", data.get("other_categories", ()))
        if not isinstance(raw_other, (list, tuple)):
            raise ValueError("other categories must be a sequence")
        seen_fields = {input_field, output_field}
        categories: list[PriceCategory] = []
        for item in raw_other:
            if not isinstance(item, Mapping):
                raise ValueError("other category entry must be a mapping")
            uf = item.get("usage_field")
            kind = item.get("kind")
            rate = item.get("micros_per_mtok")
            cat = item.get("category", "other")
            if not isinstance(uf, str) or not uf or uf in seen_fields:
                raise ValueError(f"invalid or duplicate usage_field: {uf!r}")
            if kind not in ("input", "output"):
                raise ValueError(f"invalid category kind: {kind!r}")
            if not _is_pos_int(rate):
                raise ValueError(f"micros_per_mtok must be positive integer for {uf!r}")
            if not isinstance(cat, str) or not cat:
                raise ValueError(f"invalid category label: {cat!r}")
            seen_fields.add(uf)
            categories.append(
                PriceCategory(
                    usage_field=uf, kind=kind, micros_per_mtok=rate, category=cat
                )
            )

        raw_subsets = data.get("subset_fields", ())
        if not isinstance(raw_subsets, (list, tuple)) or not all(
            isinstance(s, str) and s for s in raw_subsets
        ):
            raise ValueError("subset_fields must be a sequence of non-empty strings")

        raw_agg = data.get("aggregate_subsets", usage_fields.get("aggregate_subsets"))
        agg_value: tuple[tuple[str, tuple[str, ...]], ...] | None = None
        if raw_agg is not None:
            if not isinstance(raw_agg, Mapping):
                raise ValueError("aggregate_subsets must be a mapping")
            agg_pairs: list[tuple[str, tuple[str, ...]]] = []
            for agg_field, members in raw_agg.items():
                if not isinstance(agg_field, str) or not agg_field or agg_field in seen_fields:
                    raise ValueError(f"invalid aggregate_subsets key: {agg_field!r}")
                if (
                    not isinstance(members, (list, tuple))
                    or not members
                    or not all(isinstance(m, str) and m in seen_fields for m in members)
                ):
                    raise ValueError(
                        f"aggregate_subsets[{agg_field!r}] must name non-empty priced member fields"
                    )
                agg_pairs.append((agg_field, tuple(members)))
            agg_value = tuple(agg_pairs)

        raw_excl = data.get(
            "exclude_default_aggregates", usage_fields.get("exclude_default_aggregates", ())
        )
        if not isinstance(raw_excl, (list, tuple)) or not all(
            isinstance(x, str) and x for x in raw_excl
        ):
            raise ValueError("exclude_default_aggregates must be a sequence of non-empty strings")

        return cls(
            p_in=p_in,
            p_out=p_out,
            other=tuple(categories),
            input_field=input_field,
            output_field=output_field,
            subset_fields=tuple(raw_subsets),
            aggregate_subsets=agg_value,
            exclude_default_aggregates=tuple(raw_excl),
        )

    @property
    def p_in_max(self) -> int:
        return max(
            (self.p_in, *(c.micros_per_mtok for c in self.other if c.kind == "input"))
        )

    @property
    def priced_fields(self) -> frozenset[str]:
        return frozenset(
            (self.input_field, self.output_field, *(c.usage_field for c in self.other))
        )

    @property
    def category_names(self) -> tuple[str, ...]:
        seen = ["input", "output"]
        for cat in self.other:
            if cat.category not in seen:
                seen.append(cat.category)
        return tuple(seen)

    def zero_usage_by_category(self) -> dict[str, int]:
        return {name: 0 for name in self.category_names}


def compute_general_reserve(
    prices: PriceSnapshot,
    body_bytes: int,
    declared_max_out: int | None,
    profile_max_out: int,
    margin_bytes: int = DEFAULT_MARGIN_BYTES,
) -> int:
    """Compute pre-dispatch reserve upper bound u in USD micros (plan2:AS-06)."""
    if not _is_nonneg_int(body_bytes):
        raise ValueError("body_bytes must be a non-negative integer")
    if not _is_nonneg_int(margin_bytes):
        raise ValueError("margin_bytes must be a non-negative integer")
    if not _is_nonneg_int(profile_max_out):
        raise ValueError("profile_max_out must be a non-negative integer")
    if declared_max_out is None:
        max_out = profile_max_out
    else:
        if not _is_nonneg_int(declared_max_out):
            raise ValueError("declared_max_out must be a non-negative integer or None")
        max_out = declared_max_out
    numerator = (body_bytes + margin_bytes) * prices.p_in_max + max_out * prices.p_out
    return ceil_div_million(numerator)


def compute_canary_reserve(
    p_in: int,
    p_out: int,
    probe_in_tokens: int = DEFAULT_CANARY_PROBE_IN_TOKENS,
    probe_out_tokens: int = DEFAULT_CANARY_PROBE_OUT_TOKENS,
) -> int:
    """Compute single canary call reserve in USD micros (plan2:RV-98, plan2:D-116)."""
    if (
        not _is_pos_int(p_in)
        or not _is_pos_int(p_out)
        or not _is_nonneg_int(probe_in_tokens)
        or not _is_nonneg_int(probe_out_tokens)
    ):
        raise ValueError("canary reserve arguments must be valid integers")
    return ceil_div_million(probe_in_tokens * p_in + probe_out_tokens * p_out)


@dataclass(frozen=True)
class CanaryDecision:
    dispatch: bool
    mark: str | None
    reserve_micros: int | None
    num_micro_times_1e6: int | None
    defects: tuple[str, ...] = ()


def evaluate_canary_request(
    prices: PriceSnapshot,
    raw_body: bytes | None = None,
    *,
    body_bytes: int | None = None,
    body_bytes_max: int = DEFAULT_CANARY_BODY_BYTES_MAX,
    probe_in_tokens: int = DEFAULT_CANARY_PROBE_IN_TOKENS,
    probe_out_tokens: int = DEFAULT_CANARY_PROBE_OUT_TOKENS,
) -> CanaryDecision:
    """Check canary preconditions on raw request bytes and compute reserve (plan2:RV-98)."""
    if not _is_pos_int(body_bytes_max):
        raise ValueError("body_bytes_max must be a positive integer")
    if raw_body is not None:
        measured_bytes = len(raw_body)
        defects: list[str] = []
        if measured_bytes > body_bytes_max:
            defects.append(f"body exceeds {body_bytes_max} bytes")
        try:
            body_text = raw_body.decode("utf-8")
        except UnicodeDecodeError as exc:
            defects.append(f"body is not UTF-8: {exc}")
            body_text = None
        if body_text is not None:
            for defect in canary_probes.probe_body_defects(body_text):
                # Avoid duplicating the default-limit size defect when custom limit applies.
                if defect.startswith("body exceeds "):
                    continue
                defects.append(defect)
        if defects:
            return CanaryDecision(
                dispatch=False,
                mark=canary_probes.OVERSIZE_CODE,
                reserve_micros=None,
                num_micro_times_1e6=None,
                defects=tuple(defects),
            )
    else:
        if not _is_nonneg_int(body_bytes):
            raise ValueError("either raw_body or non-negative body_bytes is required")
        if body_bytes > body_bytes_max:
            return CanaryDecision(
                dispatch=False,
                mark=canary_probes.OVERSIZE_CODE,
                reserve_micros=None,
                num_micro_times_1e6=None,
                defects=(f"body exceeds {body_bytes_max} bytes",),
            )

    num = probe_in_tokens * prices.p_in + probe_out_tokens * prices.p_out
    return CanaryDecision(
        dispatch=True,
        mark=None,
        reserve_micros=ceil_div_million(num),
        num_micro_times_1e6=num,
    )


def extract_declared_max_out(raw_body: bytes) -> int | None:
    """Extract declared output token limit from raw JSON request body."""
    if not raw_body:
        return None
    parsed = _strict_json_loads(raw_body)
    if not isinstance(parsed, dict):
        raise ValueError("request body must be a JSON object")
    found: list[int] = []
    for key in OUTPUT_CAP_KEYS:
        if key in parsed and parsed[key] is not None:
            value = parsed[key]
            if not _is_nonneg_int(value):
                raise ValueError(f"{key} must be a non-negative integer")
            found.append(value)
    if not found:
        return None
    return max(found)


def _get_nested(obj: Mapping[str, Any], dotted_path: str) -> tuple[bool, Any]:
    current: Any = obj
    for part in dotted_path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return False, None
        current = current[part]
    return True, current


def _delete_nested(obj: dict[str, Any], dotted_path: str) -> None:
    parts = dotted_path.split(".")
    current: Any = obj
    for part in parts[:-1]:
        if not isinstance(current, dict) or part not in current:
            return
        current = current[part]
    if isinstance(current, dict):
        current.pop(parts[-1], None)


def _deep_copy_dict(obj: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in obj.items():
        if isinstance(value, Mapping):
            out[key] = _deep_copy_dict(value)
        elif isinstance(value, list):
            out[key] = list(value)
        else:
            out[key] = value
    return out


def _deep_merge_into(target: dict[str, Any], patch: Mapping[str, Any]) -> None:
    for key, value in patch.items():
        if isinstance(value, Mapping) and isinstance(target.get(key), dict):
            _deep_merge_into(target[key], value)
        elif isinstance(value, Mapping):
            target[key] = _deep_copy_dict(value)
        elif isinstance(value, list):
            target[key] = list(value)
        else:
            target[key] = value


def find_unpriced_token_fields(
    prices: PriceSnapshot, usage: Mapping[str, Any]
) -> tuple[str, ...]:
    """Return sorted dotted paths of positive numeric usage fields neither priced nor declared subset."""
    known = (
        prices.priced_fields
        | frozenset(prices.subset_fields)
        | frozenset(agg for agg, _ in prices.aggregate_subsets)
    )
    unpriced: set[str] = set()

    def walk(node: Mapping[str, Any], prefix: str) -> None:
        for key, value in node.items():
            path = f"{prefix}.{key}" if prefix else key
            if isinstance(value, Mapping):
                walk(value, path)
            elif (
                not isinstance(value, bool)
                and isinstance(value, (int, float))
                and value > 0
                and path not in known
            ):
                unpriced.add(path)

    walk(usage, "")
    return tuple(sorted(unpriced))


@dataclass(frozen=True)
class SettlementResult:
    usage_incomplete: bool
    settled: int
    counts_layer3: int
    settled_by: str
    terminal_reason: str
    unpriced_token_fields: tuple[str, ...]
    over_reserve: bool
    input_tokens: int
    output_tokens: int
    usage_by_category: dict[str, int]


def _sse_has_first_token(raw_body: bytes) -> bool:
    """Return True if an SSE response body contains at least one model output token/content delta."""
    if not raw_body:
        return False
    text = raw_body.decode("utf-8", errors="replace")
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line.startswith("data:"):
            continue
        payload_str = line[5:].strip()
        if not payload_str or payload_str == "[DONE]":
            continue
        try:
            evt = json.loads(payload_str)
        except ValueError:
            continue
        if not isinstance(evt, dict):
            continue
        etype = evt.get("type")
        if etype == "content_block_delta":
            delta = evt.get("delta")
            if isinstance(delta, dict):
                for key in ("text", "thinking", "partial_json"):
                    val = delta.get(key)
                    if isinstance(val, str) and val:
                        return True
        if etype == "content_block_start":
            cb = evt.get("content_block")
            if isinstance(cb, dict):
                if isinstance(cb.get("text"), str) and cb["text"]:
                    return True
                if cb.get("type") == "tool_use" and cb.get("name"):
                    return True
        usage = evt.get("usage")
        if isinstance(usage, dict):
            for ukey in ("output_tokens", "completion_tokens"):
                uval = usage.get(ukey)
                if type(uval) is int and uval > 0:
                    return True
        choices = evt.get("choices")
        if isinstance(choices, list):
            for ch in choices:
                if not isinstance(ch, dict):
                    continue
                delta = ch.get("delta")
                if isinstance(delta, dict):
                    for key in ("content", "reasoning_content"):
                        val = delta.get(key)
                        if isinstance(val, str) and val:
                            return True
                    if delta.get("tool_calls"):
                        return True
                txt = ch.get("text")
                if isinstance(txt, str) and txt:
                    return True
    return False


def settle_response(
    prices: PriceSnapshot,
    status: int,
    usage: Mapping[str, Any] | None,
    reserve_u: int,
    *,
    broken_before_message_delta: bool = False,
) -> SettlementResult:
    """Settle one completed HTTP response according to metering dispositions (plan2:D-105, plan2:RV-99)."""
    if not _is_exact_int(status):
        raise ValueError("status must be an integer")
    if not _is_nonneg_int(reserve_u):
        raise ValueError("reserve_u must be a non-negative integer")

    zeros = prices.zero_usage_by_category()
    if status < 200 or status >= 300:
        return SettlementResult(
            usage_incomplete=False,
            settled=0,
            counts_layer3=0,
            settled_by="usage",
            terminal_reason="http_error",
            unpriced_token_fields=(),
            over_reserve=False,
            input_tokens=0,
            output_tokens=0,
            usage_by_category=zeros,
        )

    if broken_before_message_delta or not isinstance(usage, Mapping):
        return SettlementResult(
            usage_incomplete=True,
            settled=reserve_u,
            counts_layer3=0,
            settled_by="reserve",
            terminal_reason="usage_incomplete",
            unpriced_token_fields=(),
            over_reserve=False,
            input_tokens=0,
            output_tokens=0,
            usage_by_category=zeros,
        )

    has_in, base_in = _get_nested(usage, prices.input_field)
    has_out, base_out = _get_nested(usage, prices.output_field)
    if not has_in or not has_out or not _is_nonneg_int(base_in) or not _is_nonneg_int(base_out):
        return SettlementResult(
            usage_incomplete=True,
            settled=reserve_u,
            counts_layer3=0,
            settled_by="reserve",
            terminal_reason="usage_incomplete",
            unpriced_token_fields=(),
            over_reserve=False,
            input_tokens=0,
            output_tokens=0,
            usage_by_category=zeros,
        )

    numerator = base_in * prices.p_in + base_out * prices.p_out
    total_in = base_in
    total_out = base_out
    by_cat = dict(zeros)
    by_cat["input"] = base_in
    by_cat["output"] = base_out
    priced_counts: dict[str, int] = {
        prices.input_field: base_in,
        prices.output_field: base_out,
    }
    rate_by_field: dict[str, int] = {
        prices.input_field: prices.p_in,
        prices.output_field: prices.p_out,
    }
    kind_by_field: dict[str, str] = {
        prices.input_field: "input",
        prices.output_field: "output",
    }

    for cat in prices.other:
        present, raw_val = _get_nested(usage, cat.usage_field)
        if not present:
            count = 0
        elif _is_nonneg_int(raw_val):
            count = raw_val
        else:
            return SettlementResult(
                usage_incomplete=True,
                settled=reserve_u,
                counts_layer3=0,
                settled_by="reserve",
                terminal_reason="usage_incomplete",
                unpriced_token_fields=(),
                over_reserve=False,
                input_tokens=0,
                output_tokens=0,
                usage_by_category=zeros,
            )
        priced_counts[cat.usage_field] = count
        rate_by_field[cat.usage_field] = cat.micros_per_mtok
        kind_by_field[cat.usage_field] = cat.kind
        numerator += count * cat.micros_per_mtok
        by_cat[cat.category] = by_cat.get(cat.category, 0) + count
        if cat.kind == "input":
            total_in += count
        else:
            total_out += count

    # Aggregate-subset residual pricing (e.g., bare cache_creation_input_tokens without tier breakdown):
    # residual = aggregate - sum(members); when residual > 0, price at max member rate and flag unclassified.
    residual_unclassified: set[str] = set()
    for agg_field, member_fields in prices.aggregate_subsets:
        present, raw_agg = _get_nested(usage, agg_field)
        if not present:
            continue
        if not _is_nonneg_int(raw_agg):
            return SettlementResult(
                usage_incomplete=True,
                settled=reserve_u,
                counts_layer3=0,
                settled_by="reserve",
                terminal_reason="usage_incomplete",
                unpriced_token_fields=(),
                over_reserve=False,
                input_tokens=0,
                output_tokens=0,
                usage_by_category=zeros,
            )
        member_sum = sum(priced_counts.get(mf, 0) for mf in member_fields)
        residual = raw_agg - member_sum
        if residual > 0:
            max_member_rate = max(rate_by_field[mf] for mf in member_fields)
            numerator += residual * max_member_rate
            if any(kind_by_field.get(mf) == "input" for mf in member_fields):
                total_in += residual
            else:
                total_out += residual
            residual_unclassified.add(agg_field)

    actual_cost = ceil_div_million(numerator)
    unpriced = tuple(
        sorted(set(find_unpriced_token_fields(prices, usage)) | residual_unclassified)
    )
    return SettlementResult(
        usage_incomplete=False,
        settled=actual_cost,
        counts_layer3=actual_cost,
        settled_by="usage",
        terminal_reason="completed",
        unpriced_token_fields=unpriced,
        over_reserve=actual_cost > reserve_u,
        input_tokens=total_in,
        output_tokens=total_out,
        usage_by_category=by_cat,
    )


def sum_arm_token_totals(
    prices: PriceSnapshot, usages: Sequence[Mapping[str, Any]]
) -> dict[str, int]:
    """Sum priced input and output tokens across an arm run's usage dicts."""
    total_in = 0
    total_out = 0
    for usage in usages:
        if not isinstance(usage, Mapping):
            continue
        has_in, base_in = _get_nested(usage, prices.input_field)
        has_out, base_out = _get_nested(usage, prices.output_field)
        if has_in and _is_nonneg_int(base_in):
            total_in += base_in
        if has_out and _is_nonneg_int(base_out):
            total_out += base_out
        for cat in prices.other:
            present, val = _get_nested(usage, cat.usage_field)
            if present and _is_nonneg_int(val):
                if cat.kind == "input":
                    total_in += val
                else:
                    total_out += val
    return {"input_tokens": total_in, "output_tokens": total_out}


def evaluate_wall_clock(
    sessions_ms: Sequence[tuple[int, int]],
    limit_ms: int = DEFAULT_WALL_CLOCK_LIMIT_MS,
) -> dict[str, Any]:
    """Sum executor session durations excluding inter-session gaps (plan2:RV-104)."""
    if not _is_pos_int(limit_ms):
        raise ValueError("limit_ms must be a positive integer")
    total = 0
    for pair in sessions_ms:
        if len(pair) != 2:
            raise ValueError("each session must be a (start_ms, exit_ms) pair")
        start_ms, exit_ms = pair
        if not _is_nonneg_int(start_ms) or not _is_nonneg_int(exit_ms) or exit_ms < start_ms:
            raise ValueError("session timestamps must be non-negative with exit_ms >= start_ms")
        total += exit_ms - start_ms
    return {
        "wall_clock_ms": total,
        "truncated_wall_clock": total >= limit_ms,
    }


def _set_nested(obj: dict[str, Any], dotted_path: str, value: Any) -> None:
    parts = dotted_path.split(".")
    current: dict[str, Any] = obj
    for part in parts[:-1]:
        existing = current.get(part)
        if not isinstance(existing, dict):
            existing = {}
            current[part] = existing
        current = existing
    current[parts[-1]] = value


def _flatten_leaves(obj: Mapping[str, Any], prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in obj.items():
        path = f"{prefix}.{key}" if prefix else key
        if isinstance(value, Mapping):
            out.update(_flatten_leaves(value, path))
        else:
            out[path] = value
    return out


@dataclass(frozen=True)
class SSEParseResult:
    usage: dict[str, Any] | None
    model: str | None
    broken_before_message_delta: bool
    text_output: str
    input_mismatch_fields: tuple[str, ...] = ()
    missing_message_stop: bool = False
    malformed_usage_event: bool = False
    duplicate_message_start: bool = False
    delta_after_stop: bool = False
    decreasing_usage_fields: tuple[str, ...] = ()
    models_seen: tuple[str, ...] = ()


def parse_sse_usage(
    raw_stream: bytes,
    prices: PriceSnapshot,
    *,
    stream_complete: bool = True,
) -> SSEParseResult:
    """Extract SSE usage taking monotonic max across all events; never raises.

    Stricter than the literal message_start/last-message_delta clause: every
    numeric usage field takes the maximum observed across all events so
    duplicate message_start, shrinking message_delta, or post-stop deltas can
    never undercount spend, while every anomaly is counted and escalated.
    Corrupted or unparseable usage events settle as usage_incomplete at u.
    """
    text = raw_stream.decode("utf-8", errors="replace").replace("\r\n", "\n")
    blocks = text.split("\n\n")
    complete_blocks = blocks[:-1]
    trailing_fragment = blocks[-1]

    input_fields = {prices.input_field} | {
        cat.usage_field for cat in prices.other if cat.kind == "input"
    }
    aggregate_fields = {agg for agg, _ in prices.aggregate_subsets}
    strict_int_fields = (
        prices.priced_fields | aggregate_fields | frozenset(prices.subset_fields)
    )

    max_numeric: dict[str, int | float] = {}
    preserved_meta: dict[str, Any] = {}
    start_input_values: dict[str, int] = {}
    decreasing_fields: set[str] = set()
    input_mismatch_fields: set[str] = set()

    start_count = 0
    saw_delta = False
    saw_stop = False
    saw_start_input = False
    saw_delta_output = False
    duplicate_message_start = False
    delta_after_stop = False
    malformed_usage_event = False
    model: str | None = None
    models_seen_list: list[str] = []
    text_parts: list[str] = []

    def _merge_usage(usage_obj: Any, *, is_start: bool, is_delta: bool) -> None:
        nonlocal malformed_usage_event, saw_start_input, saw_delta_output
        if not isinstance(usage_obj, Mapping):
            malformed_usage_event = True
            return
        leaves = _flatten_leaves(usage_obj)
        for path, val in leaves.items():
            if path in strict_int_fields or path.endswith("_tokens"):
                if not _is_nonneg_int(val):
                    malformed_usage_event = True
                    continue
                if is_start and path == prices.input_field:
                    saw_start_input = True
                if is_delta and path == prices.output_field:
                    saw_delta_output = True
                if is_start and (path in input_fields or path in aggregate_fields):
                    prev_s = start_input_values.get(path)
                    if prev_s is None:
                        start_input_values[path] = val
                    else:
                        if val < prev_s:
                            decreasing_fields.add(path)
                        if val > prev_s:
                            start_input_values[path] = val
                elif is_delta and (
                    path in input_fields
                    or path in aggregate_fields
                    or path in start_input_values
                ):
                    if path not in start_input_values or val != start_input_values[path]:
                        input_mismatch_fields.add(path)
                prev = max_numeric.get(path)
                if prev is not None:
                    if val < prev:
                        decreasing_fields.add(path)
                    elif val > prev:
                        max_numeric[path] = val
                else:
                    max_numeric[path] = val
            elif not isinstance(val, bool) and isinstance(val, (int, float)):
                if isinstance(val, float) and (val != val or val in (float("inf"), float("-inf"))):
                    malformed_usage_event = True
                    continue
                if val < 0:
                    malformed_usage_event = True
                    continue
                prev = max_numeric.get(path)
                if prev is not None:
                    if val < prev:
                        decreasing_fields.add(path)
                    elif val > prev:
                        max_numeric[path] = val
                else:
                    max_numeric[path] = val
            else:
                preserved_meta[path] = val

    for block in complete_blocks:
        if not block.strip():
            continue
        event_name: str | None = None
        data_lines: list[str] = []
        for line in block.split("\n"):
            if line.startswith(":"):
                continue
            field_name, sep, value = line.partition(":")
            if not sep:
                continue
            if value.startswith(" "):
                value = value[1:]
            if field_name == "event":
                event_name = value
            elif field_name == "data":
                data_lines.append(value)
        if not data_lines:
            continue
        data_text = "\n".join(data_lines)
        if data_text == "[DONE]":
            continue
        looks_usage_bearing = (
            event_name in ("message_start", "message_delta")
            or "usage" in data_text
            or "message_start" in data_text
            or "message_delta" in data_text
        )
        try:
            payload = _strict_json_loads(data_text.encode("utf-8"))
        except ValueError:
            if looks_usage_bearing:
                malformed_usage_event = True
            continue
        if not isinstance(payload, dict):
            if looks_usage_bearing:
                malformed_usage_event = True
            continue

        ev_type = event_name or payload.get("type")
        if ev_type == "message_stop":
            saw_stop = True
            continue
        if ev_type == "message_start":
            start_count += 1
            if start_count > 1:
                duplicate_message_start = True
            if saw_stop:
                delta_after_stop = True
            message = payload.get("message")
            if isinstance(message, dict):
                if isinstance(message.get("model"), str):
                    if model is None:
                        model = message["model"]
                    models_seen_list.append(message["model"])
                _merge_usage(message.get("usage"), is_start=True, is_delta=False)
            elif "usage" in payload:
                _merge_usage(payload.get("usage"), is_start=True, is_delta=False)
            else:
                malformed_usage_event = True
        elif ev_type == "message_delta":
            saw_delta = True
            if saw_stop:
                delta_after_stop = True
            if "usage" in payload:
                _merge_usage(payload.get("usage"), is_start=False, is_delta=True)
            else:
                malformed_usage_event = True
        elif ev_type == "content_block_delta":
            delta = payload.get("delta")
            if (
                isinstance(delta, dict)
                and delta.get("type") == "text_delta"
                and isinstance(delta.get("text"), str)
            ):
                text_parts.append(delta["text"])
        elif "usage" in payload:
            if saw_stop:
                delta_after_stop = True
            _merge_usage(payload.get("usage"), is_start=False, is_delta=True)

    # An unterminated trailing usage-bearing SSE fragment marks the stream malformed.
    if trailing_fragment.strip() and (
        '"usage"' in trailing_fragment
        or "message_start" in trailing_fragment
        or "message_delta" in trailing_fragment
    ):
        malformed_usage_event = True

    missing_stop = bool(saw_delta and not saw_stop)
    broken = not (stream_complete and start_count >= 1 and saw_delta and not malformed_usage_event)
    if broken:
        return SSEParseResult(
            usage=None,
            model=model,
            broken_before_message_delta=True,
            text_output="".join(text_parts),
            input_mismatch_fields=tuple(sorted(input_mismatch_fields)),
            missing_message_stop=missing_stop,
            malformed_usage_event=malformed_usage_event,
            duplicate_message_start=duplicate_message_start,
            delta_after_stop=delta_after_stop,
            decreasing_usage_fields=tuple(sorted(decreasing_fields)),
            models_seen=tuple(models_seen_list),
        )

    merged: dict[str, Any] = {}
    for path, val in preserved_meta.items():
        _set_nested(merged, path, val)
    for path, val in max_numeric.items():
        _set_nested(merged, path, val)
    # Output must appear in at least one message_delta (cannot rely solely on message_start's placeholder),
    # and input must appear in at least one message_start.
    if not saw_delta_output:
        _delete_nested(merged, prices.output_field)
    if not saw_start_input:
        _delete_nested(merged, prices.input_field)

    return SSEParseResult(
        usage=merged,
        model=model,
        broken_before_message_delta=False,
        text_output="".join(text_parts),
        input_mismatch_fields=tuple(sorted(input_mismatch_fields)),
        missing_message_stop=missing_stop,
        malformed_usage_event=False,
        duplicate_message_start=duplicate_message_start,
        delta_after_stop=delta_after_stop,
        decreasing_usage_fields=tuple(sorted(decreasing_fields)),
        models_seen=tuple(models_seen_list),
    )


def load_credential_file(path: Path) -> str:
    """Read credential from a regular 0600 file owned by the current user without blocking on FIFOs."""
    flags = os.O_RDONLY | os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    fd = os.open(os.fsencode(str(path)), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("credential path must be a regular file")
        mode = stat.S_IMODE(st.st_mode)
        if mode != 0o600:
            raise ValueError(f"credential file mode must be 0600, got {oct(mode)}")
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise ValueError("credential file must be owned by the current user")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw = handle.read(65_536)
    finally:
        if fd >= 0:
            os.close(fd)

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("credential file must be valid UTF-8") from exc
    secret = text.rstrip("\r\n")
    if not secret or "\n" in secret or "\r" in secret or "\x00" in secret:
        raise ValueError("credential file must contain a single non-empty line")
    return secret


def _validate_loopback_bind(host: str) -> str:
    try:
        addr = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError(f"bind_host must be a loopback IP literal, got {host!r}") from exc
    if not addr.is_loopback:
        raise ValueError(f"bind_host must be loopback, got {host!r}")
    return host


def _parse_http_url(url: str) -> tuple[str, str, int, str]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme: {scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL userinfo is forbidden")
    host = parsed.hostname
    if not host:
        raise ValueError("URL missing hostname")
    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return scheme, host.lower(), port, path


def _host_port_label(host: str, port: int) -> str:
    if ":" in host:
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def _normalize_allowlist(entries: Sequence[str]) -> tuple[frozenset[str], frozenset[str]]:
    """Split allowlist into bare hostnames and explicit host:port entries."""
    bare_hosts: set[str] = set()
    host_ports: set[str] = set()
    for raw in entries:
        entry = raw.strip().lower()
        if not entry:
            raise ValueError("network_allowlist contains an empty entry")
        if entry.startswith("["):
            if "]:" in entry:
                host_part, port_str = entry[1:].rsplit("]:", 1)
                port = int(port_str)
                host_ports.add(_host_port_label(host_part, port))
            elif entry.endswith("]"):
                bare_hosts.add(entry[1:-1])
            else:
                raise ValueError(f"malformed IPv6 allowlist entry: {raw!r}")
        elif entry.count(":") == 1:
            host_part, port_str = entry.split(":", 1)
            port = int(port_str)
            host_ports.add(_host_port_label(host_part, port))
        else:
            bare_hosts.add(entry)
    return frozenset(bare_hosts), frozenset(host_ports)


@dataclass(frozen=True)
class PreForwardContext:
    bound_context: BoundDispatchContext
    reserve_u: int

    @property
    def arm_run_id(self) -> str:
        return self.bound_context.unit_id

    @property
    def attempt_no(self) -> int:
        return self.bound_context.attempt_no

    @property
    def part(self) -> str | None:
        return self.bound_context.part

    @property
    def is_canary(self) -> bool:
        return self.bound_context.is_canary

    @property
    def unit_kind(self) -> str:
        return self.bound_context.unit_kind

    @property
    def c_cap_usd_micros(self) -> int | None:
        return self.bound_context.c_cap_usd_micros


@dataclass(frozen=True)
class PreForwardDecision:
    allowed: bool
    http_status: int = 429
    reason: str = ""
    layers_hit: tuple[int, ...] = ()
    token: Any = None


class DispatchGate(Protocol):
    """Thread-safe hook implemented by the hard-stop ledger to gate and record dispatches.

    Concurrency contract:
      - One MeteringProxyServer serializes all model dispatches for its bound
        arm run / call unit (next request does not check or forward until the
        previous request has settled).
      - Different MeteringProxyServer instances (different arm runs / call units)
        may invoke the same DispatchGate concurrently; implementations MUST be
        thread-safe across concurrent arm runs.
    """

    @property
    def budget_line(self) -> str: ...

    def before_forward(self, ctx: PreForwardContext) -> PreForwardDecision: ...

    def after_settle(
        self,
        ctx: PreForwardContext,
        token: Any,
        *,
        settled_usd_micros: int,
        settled_by: str,
        terminal_reason: str,
    ) -> None: ...


@dataclass(frozen=True)
class MeteringProxyConfig:
    model_endpoint: str
    network_allowlist: tuple[str, ...]
    prices: PriceSnapshot
    profile_max_output_tokens: int
    bound_context: BoundDispatchContext
    dispatch_gate: DispatchGate
    expected_model_version: str
    allowed_request_body_keys: Sequence[str] | frozenset[str]
    allowed_request_headers: Sequence[str] | frozenset[str]
    allowed_tool_types: Sequence[str] | frozenset[str] = ()
    bind_host: str = "127.0.0.1"
    bind_port: int = 0
    credential_file: Path | None = None
    credential_header: str = "x-api-key"
    credential_prefix: str = ""
    margin_bytes: int = DEFAULT_MARGIN_BYTES
    canary_body_bytes_max: int = DEFAULT_CANARY_BODY_BYTES_MAX
    canary_probe_in_tokens: int = DEFAULT_CANARY_PROBE_IN_TOKENS
    canary_probe_out_tokens: int = DEFAULT_CANARY_PROBE_OUT_TOKENS
    wall_clock_limit_ms: int = DEFAULT_WALL_CLOCK_LIMIT_MS
    main_cap_in: int | None = None
    main_cap_out: int | None = None
    pilot_cap_in: int = DEFAULT_PILOT_INPUT_TOKEN_CAP
    pilot_cap_out: int = DEFAULT_PILOT_OUTPUT_TOKEN_CAP
    max_request_body_bytes: int = MAX_REQUEST_BODY_BYTES
    max_response_body_bytes: int = MAX_RESPONSE_BODY_BYTES
    client_socket_timeout_secs: float = CLIENT_SOCKET_TIMEOUT_SECS
    upstream_timeout_secs: float = 120.0
    clock_ms: Callable[[], int] = field(
        default_factory=lambda: (lambda: time.monotonic_ns() // 1_000_000)
    )


@dataclass
class ArmMeteringState:
    arm_run_id: str
    usage_by_category: dict[str, int]
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd_micros: int = 0
    reserve_settled_usd_micros: int = 0
    usage_incomplete_requests: int = 0
    over_reserve_requests: int = 0
    unclassified_usage_requests: int = 0
    compressed_response_requests: int = 0
    sse_input_mismatch_requests: int = 0
    sse_missing_message_stop_requests: int = 0
    sse_malformed_usage_requests: int = 0
    sse_duplicate_message_start_requests: int = 0
    sse_decreasing_usage_requests: int = 0
    sse_delta_after_stop_requests: int = 0
    request_model_mismatch_requests: int = 0
    response_model_mismatch_requests: int = 0
    upstream_pre_first_token_error_requests: int = 0
    disallowed_request_key_requests: int = 0
    disallowed_tool_type_requests: int = 0
    disallowed_request_header_requests: int = 0
    token_cap_exceeded: bool = False
    truncation_reason: str = "none"
    y_forced: int | None = None
    canary_oversize: bool = False
    models_seen: list[str] = field(default_factory=list)
    sessions_ms: list[tuple[int, int]] = field(default_factory=list)
    active_session_start_ms: int | None = None
    escalations: list[dict[str, Any]] = field(default_factory=list)
    gate_refusals: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True)
class EgressEvent:
    host: str
    port: int
    allowed: bool
    is_model_endpoint: bool
    credential_injected: bool


class _PayloadTooLargeError(Exception):
    pass


class _QuietThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._serve_lock = threading.RLock()
        self._stop_requested = False
        self._serving = False
        super().__init__(*args, **kwargs)

    @staticmethod
    def _serve_lock_rc(lock: threading.RLock) -> int:
        is_owned_fn = getattr(lock, "_is_owned", None)
        if callable(is_owned_fn) and not is_owned_fn():
            return 0
        rc_fn = getattr(lock, "_recursion_count", None)
        if callable(rc_fn):
            return int(rc_fn())
        raw_count = getattr(lock, "_count", None)
        return raw_count if type(raw_count) is int else 0

    def serve_forever(self, poll_interval: float = 0.5) -> None:
        should_serve = False
        before_rc = self._serve_lock_rc(self._serve_lock)
        try:
            with self._serve_lock:
                if not self._stop_requested:
                    self._serving = True
                    should_serve = True
        except BaseException:
            while self._serve_lock_rc(self._serve_lock) > before_rc:
                self._serve_lock.release()
            raise
        if not should_serve:
            return
        try:
            super().serve_forever(poll_interval=poll_interval)
        finally:
            fin_rc = self._serve_lock_rc(self._serve_lock)
            try:
                with self._serve_lock:
                    self._serving = False
            except BaseException:
                while self._serve_lock_rc(self._serve_lock) > fin_rc:
                    self._serve_lock.release()
                raise

    def mark_stop_requested(self) -> bool:
        """Atomically request stop; return True iff serve_forever is currently active."""
        was_serving = False
        before_rc = self._serve_lock_rc(self._serve_lock)
        try:
            with self._serve_lock:
                self._stop_requested = True
                was_serving = self._serving
        except BaseException:
            while self._serve_lock_rc(self._serve_lock) > before_rc:
                self._serve_lock.release()
            raise
        return was_serving

    def shutdown(self) -> None:
        need_super = False
        before_rc = self._serve_lock_rc(self._serve_lock)
        try:
            with self._serve_lock:
                self._stop_requested = True
                need_super = self._serving
        except BaseException:
            while self._serve_lock_rc(self._serve_lock) > before_rc:
                self._serve_lock.release()
            raise
        if need_super:
            super().shutdown()

    def handle_error(self, request: Any, client_address: Any) -> None:
        _, exc_val, _ = sys.exc_info()
        if isinstance(exc_val, _CLIENT_DISCONNECT_ERRORS):
            return
        super().handle_error(request, client_address)


def _is_loopback_ip_literal(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _pre_forward_decision_classes() -> tuple[type, ...]:
    """Return all loaded PreForwardDecision classes originating from this metering_proxy.py."""
    target = Path(__file__).resolve()
    classes: list[type] = [PreForwardDecision]
    for mod in list(sys.modules.values()):
        mod_file = getattr(mod, "__file__", None)
        if not mod_file:
            continue
        try:
            if Path(mod_file).resolve() == target:
                cls = getattr(mod, "PreForwardDecision", None)
                if isinstance(cls, type) and cls not in classes:
                    classes.append(cls)
        except OSError:
            continue
    return tuple(classes)


def _guarded_dispatch_gate_classes() -> tuple[type, ...]:
    """Return all loaded GuardedDispatchGate classes originating from sibling main_dispatch_verify.py."""
    target = (Path(__file__).resolve().parent / "main_dispatch_verify.py").resolve()
    classes: list[type] = []
    for mod in list(sys.modules.values()):
        mod_file = getattr(mod, "__file__", None)
        if not mod_file:
            continue
        try:
            if Path(mod_file).resolve() == target:
                cls = getattr(mod, "GuardedDispatchGate", None)
                if isinstance(cls, type) and cls not in classes:
                    classes.append(cls)
        except OSError:
            continue
    if not classes:
        spec = importlib.util.spec_from_file_location("rsia_main_dispatch_verify", target)
        if spec is not None and spec.loader is not None:
            mod = importlib.util.module_from_spec(spec)
            prev, sys.dont_write_bytecode = sys.dont_write_bytecode, True
            try:
                sys.modules["rsia_main_dispatch_verify"] = mod
                spec.loader.exec_module(mod)
            finally:
                sys.dont_write_bytecode = prev
            cls = getattr(mod, "GuardedDispatchGate", None)
            if isinstance(cls, type):
                classes.append(cls)
    return tuple(classes)


def _parse_host_header(raw_host: str, *, default_port: int) -> tuple[str, int]:
    cleaned = raw_host.strip().lower()
    if not cleaned or "/" in cleaned or "@" in cleaned or " " in cleaned:
        raise ValueError(f"malformed Host header: {raw_host!r}")
    if cleaned.startswith("["):
        end = cleaned.find("]")
        if end < 0:
            raise ValueError(f"malformed IPv6 Host header: {raw_host!r}")
        host = cleaned[1:end]
        rest = cleaned[end + 1 :]
        if not rest:
            return host, default_port
        if not rest.startswith(":") or not _DIGITS_RE.fullmatch(rest[1:]):
            raise ValueError(f"malformed IPv6 Host port: {raw_host!r}")
        port = int(rest[1:])
    elif ":" in cleaned:
        host, port_str = cleaned.rsplit(":", 1)
        if not host or not _DIGITS_RE.fullmatch(port_str):
            raise ValueError(f"malformed Host port: {raw_host!r}")
        port = int(port_str)
    else:
        host, port = cleaned, default_port
    if not (1 <= port <= 65535):
        raise ValueError(f"Host port out of range: {port}")
    return host, port


def _is_non_identity_encoding(raw_header: str | None) -> bool:
    if not raw_header:
        return False
    tokens = [tok.strip().lower() for tok in raw_header.split(",") if tok.strip()]
    return any(tok != "identity" for tok in tokens)


class MeteringProxyServer:
    """Loopback HTTP metering proxy bound to one immutable runner-assigned context."""

    def __init__(self, config: MeteringProxyConfig) -> None:
        if not isinstance(config.bound_context, BoundDispatchContext):
            raise ValueError("bound_context must be a BoundDispatchContext instance")
        if (
            config.dispatch_gate is None
            or not callable(getattr(config.dispatch_gate, "before_forward", None))
            or not callable(getattr(config.dispatch_gate, "after_settle", None))
        ):
            raise ValueError("dispatch_gate is required and must implement DispatchGate")
        gate_budget_line = getattr(config.dispatch_gate, "budget_line", None)
        if gate_budget_line != config.bound_context.budget_line:
            raise ValueError(
                f"dispatch_gate budget_line ({gate_budget_line!r}) must match "
                f"bound_context.budget_line ({config.bound_context.budget_line!r})"
            )
        if type(config.expected_model_version) is not str or not config.expected_model_version:
            raise ValueError("expected_model_version must be a non-empty string")
        try:
            expected_model_bytes = config.expected_model_version.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("expected_model_version must be valid UTF-8") from exc
        if (
            isinstance(config.allowed_request_body_keys, (str, bytes))
            or not isinstance(config.allowed_request_body_keys, (list, tuple, set, frozenset))
            or not all(
                type(k) is str and bool(k) for k in config.allowed_request_body_keys
            )
        ):
            raise ValueError("allowed_request_body_keys must be a sequence/set of non-empty strings")
        allowed_body_keys = frozenset(config.allowed_request_body_keys)
        if "model" not in allowed_body_keys or "max_tokens" not in allowed_body_keys:
            raise ValueError(
                "allowed_request_body_keys must explicitly include 'model' and 'max_tokens'"
            )
        if (
            isinstance(config.allowed_request_headers, (str, bytes))
            or not isinstance(config.allowed_request_headers, (list, tuple, set, frozenset))
            or not all(
                type(h) is str and bool(h.strip()) for h in config.allowed_request_headers
            )
        ):
            raise ValueError("allowed_request_headers must be a sequence/set of non-empty strings")
        cred_hdr_lower = config.credential_header.lower()
        allowed_req_headers: set[str] = set()
        for raw_h in config.allowed_request_headers:
            h_low = raw_h.strip().lower()
            if (
                _is_auth_header(h_low, cred_hdr_lower)
                or h_low.startswith("x-rsia-")
                or h_low == "accept-encoding"
            ):
                raise ValueError(
                    f"header {raw_h!r} cannot appear in allowed_request_headers"
                )
            allowed_req_headers.add(h_low)
        if (
            isinstance(config.allowed_tool_types, (str, bytes))
            or not isinstance(config.allowed_tool_types, (list, tuple, set, frozenset))
            or not all(type(t) is str and bool(t) for t in config.allowed_tool_types)
        ):
            raise ValueError("allowed_tool_types must be a sequence/set of non-empty strings")

        self.config = config
        self._bound_context = config.bound_context
        self._bound_unit_id = config.bound_context.unit_id
        self._expected_model_bytes = expected_model_bytes
        self._allowed_body_keys = allowed_body_keys
        self._allowed_request_headers = frozenset(allowed_req_headers)
        self._allowed_tool_types = frozenset(config.allowed_tool_types)
        self._proxy_id = uuid.uuid4().hex
        self._registered_with_gate = False
        self._closing = False
        self._start_attempted = False
        self._started_cleanly = False
        self.bind_host = _validate_loopback_bind(config.bind_host)
        if not _is_nonneg_int(config.profile_max_output_tokens):
            raise ValueError("profile_max_output_tokens must be a non-negative integer")
        if not _is_pos_int(config.wall_clock_limit_ms):
            raise ValueError("wall_clock_limit_ms must be a positive integer")
        if not _is_pos_int(config.max_request_body_bytes):
            raise ValueError("max_request_body_bytes must be a positive integer")
        if not _is_pos_int(config.max_response_body_bytes):
            raise ValueError("max_response_body_bytes must be a positive integer")
        if isinstance(config.client_socket_timeout_secs, bool) or config.client_socket_timeout_secs <= 0:
            raise ValueError("client_socket_timeout_secs must be positive")

        self._model_scheme, self._model_host, self._model_port, self._model_path = (
            _parse_http_url(config.model_endpoint)
        )
        if not _is_loopback_ip_literal(self._model_host):
            if self._model_scheme == "http":
                raise ValueError(
                    "plaintext http:// model_endpoint is forbidden for non-loopback hosts"
                )
            gate_classes = _guarded_dispatch_gate_classes()
            if not gate_classes or not isinstance(config.dispatch_gate, gate_classes):
                raise ValueError(
                    "non-loopback model_endpoint requires dispatch_gate to be a GuardedDispatchGate"
                )
        self._allow_hosts, self._allow_host_ports = _normalize_allowlist(
            config.network_allowlist
        )
        if not self._is_allowlisted(self._model_host, self._model_port):
            raise ValueError("model_endpoint host must appear in network_allowlist")

        self._credential: str | None = (
            load_credential_file(config.credential_file)
            if config.credential_file is not None
            else None
        )

        self._lock = threading.Lock()
        # Serializes all model dispatches for this bound arm run / call unit.
        self._dispatch_serial_lock = threading.RLock()
        self._close_lock = threading.RLock()
        self._close_depth = 0
        self._arms: dict[str, ArmMeteringState] = {}
        self._egress_log: list[EgressEvent] = []
        self._disallowed_egress_attempts = 0
        self._server: _QuietThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def bound_context(self) -> BoundDispatchContext:
        return self._bound_context

    @property
    def upstream_is_loopback(self) -> bool:
        """Return True iff the configured model_endpoint host is a loopback IP literal."""
        return _is_loopback_ip_literal(self._model_host)

    def dispatch_stop_status(self, arm_run_id: str | None = None) -> dict[str, Any]:
        """Read-only snapshot of ledger hard-stop state and per-arm dispatch-gate refusals.

        Reads ledger stopped/stop_reason under the ledger lock (when backed by a
        HardStopDispatchLedger or GuardedDispatchGate). gate_refusals includes ONLY
        refusals produced by dispatch_gate.before_forward (disallowed decision,
        raised exception, or invalid return type), never pre-gate proxy request checks.
        """
        target_id = self._resolve_arm_id_arg(arm_run_id)
        gate = self.config.dispatch_gate
        snap_fn = getattr(gate, "ledger_stop_snapshot", None)
        if callable(snap_fn):
            ledger_stopped, stop_reason = snap_fn()
            ledger_stopped = bool(ledger_stopped)
        else:
            inner = getattr(gate, "_inner_gate", gate)
            inner_lock = getattr(inner, "_lock", None)
            if inner_lock is not None and hasattr(inner, "stopped"):
                with inner_lock:
                    ledger_stopped = bool(inner.stopped)
                    stop_reason = getattr(inner, "stop_reason", None)
            else:
                ledger_stopped = bool(getattr(inner, "stopped", False))
                stop_reason = getattr(inner, "stop_reason", None)
        with self._lock:
            state = self._get_or_create_arm_locked(target_id)
            refusals = [
                {
                    "http_status": int(item["http_status"]),
                    "reason": str(item["reason"]),
                    "layers_hit": [int(x) for x in item["layers_hit"]],
                }
                for item in state.gate_refusals
            ]
        return {
            "ledger_stopped": ledger_stopped,
            "stop_reason": stop_reason,
            "gate_refusals": refusals,
        }

    def recorded_arm_run_ids(self) -> frozenset[str]:
        """Return all arm_run_id values recorded in the backing dispatch ledger (if any)."""
        gate = self.config.dispatch_gate
        rec_fn = getattr(gate, "recorded_arm_run_ids", None)
        if callable(rec_fn):
            return frozenset(rec_fn())
        inner = getattr(gate, "_inner_gate", gate)
        inner_lock = getattr(inner, "_lock", None)
        if inner_lock is not None and hasattr(inner, "_rows"):
            with inner_lock:
                ids: set[str] = set()
                for row in getattr(inner, "_rows", ()):
                    val = row.get("arm_run_id") if isinstance(row, Mapping) else None
                    if isinstance(val, str) and val:
                        ids.add(val)
                for row in getattr(inner, "_prior_external_rows", ()):
                    val = row.get("arm_run_id") if isinstance(row, Mapping) else None
                    if isinstance(val, str) and val:
                        ids.add(val)
                inflight = getattr(inner, "_inflight", None)
                if isinstance(inflight, Mapping):
                    for entry in inflight.values():
                        val = getattr(entry, "arm_run_id", None)
                        if isinstance(val, str) and val:
                            ids.add(val)
                return frozenset(ids)
        return frozenset()

    def arm_spend_summary(self, arm_run_ids: Sequence[str]) -> dict[str, int]:
        """Return settled spend summed across ledger rows matching arm_run_ids."""
        gate = self.config.dispatch_gate
        sum_fn = getattr(gate, "arm_spend_summary", None)
        if callable(sum_fn):
            return dict(sum_fn(arm_run_ids))
        target = {str(x) for x in arm_run_ids if isinstance(x, str) and x}
        inner = getattr(gate, "_inner_gate", gate)
        inner_lock = getattr(inner, "_lock", None)
        cost_usd_micros = 0
        row_count = 0
        usage_incomplete = 0
        if inner_lock is not None and hasattr(inner, "_rows"):
            with inner_lock:
                for row in (
                    *getattr(inner, "_rows", ()),
                    *getattr(inner, "_prior_external_rows", ()),
                ):
                    if not isinstance(row, Mapping):
                        continue
                    if row.get("arm_run_id") not in target:
                        continue
                    row_count += 1
                    settled = row.get("settled_usd_micros")
                    if type(settled) is int and settled >= 0:
                        cost_usd_micros += settled
                    if row.get("terminal_reason") in ("usage_incomplete", "no_response"):
                        usage_incomplete += 1
        return {
            "cost_usd_micros": cost_usd_micros,
            "row_count": row_count,
            "usage_incomplete_requests": usage_incomplete,
        }

    def _resolve_arm_id_arg(self, arm_run_id: str | None) -> str:
        if arm_run_id is None:
            return self._bound_unit_id
        if arm_run_id != self._bound_unit_id:
            raise ValueError(
                f"arm_run_id {arm_run_id!r} does not match bound context {self._bound_unit_id!r}"
            )
        return self._bound_unit_id

    def _is_allowlisted(self, host: str, port: int) -> bool:
        return host in self._allow_hosts or _host_port_label(host, port) in self._allow_host_ports

    def _is_exact_model_endpoint(
        self, method: str, scheme: str, host: str, port: int, path: str
    ) -> bool:
        return (
            method == "POST"
            and scheme == self._model_scheme
            and host == self._model_host
            and port == self._model_port
            and path == self._model_path
        )

    def _get_or_create_arm_locked(self, arm_run_id: str) -> ArmMeteringState:
        state = self._arms.get(arm_run_id)
        if state is None:
            state = ArmMeteringState(
                arm_run_id=arm_run_id,
                usage_by_category=self.config.prices.zero_usage_by_category(),
            )
            self._arms[arm_run_id] = state
        return state

    def arm_state(self, arm_run_id: str | None = None) -> ArmMeteringState:
        target_id = self._resolve_arm_id_arg(arm_run_id)
        with self._lock:
            state = self._get_or_create_arm_locked(target_id)
            return ArmMeteringState(
                arm_run_id=state.arm_run_id,
                usage_by_category=dict(state.usage_by_category),
                input_tokens=state.input_tokens,
                output_tokens=state.output_tokens,
                cost_usd_micros=state.cost_usd_micros,
                reserve_settled_usd_micros=state.reserve_settled_usd_micros,
                usage_incomplete_requests=state.usage_incomplete_requests,
                over_reserve_requests=state.over_reserve_requests,
                unclassified_usage_requests=state.unclassified_usage_requests,
                compressed_response_requests=state.compressed_response_requests,
                sse_input_mismatch_requests=state.sse_input_mismatch_requests,
                sse_missing_message_stop_requests=state.sse_missing_message_stop_requests,
                sse_malformed_usage_requests=state.sse_malformed_usage_requests,
                sse_duplicate_message_start_requests=state.sse_duplicate_message_start_requests,
                sse_decreasing_usage_requests=state.sse_decreasing_usage_requests,
                sse_delta_after_stop_requests=state.sse_delta_after_stop_requests,
                request_model_mismatch_requests=state.request_model_mismatch_requests,
                response_model_mismatch_requests=state.response_model_mismatch_requests,
                upstream_pre_first_token_error_requests=state.upstream_pre_first_token_error_requests,
                disallowed_request_key_requests=state.disallowed_request_key_requests,
                disallowed_tool_type_requests=state.disallowed_tool_type_requests,
                disallowed_request_header_requests=state.disallowed_request_header_requests,
                token_cap_exceeded=state.token_cap_exceeded,
                truncation_reason=state.truncation_reason,
                y_forced=state.y_forced,
                canary_oversize=state.canary_oversize,
                models_seen=list(state.models_seen),
                sessions_ms=list(state.sessions_ms),
                active_session_start_ms=state.active_session_start_ms,
                escalations=list(state.escalations),
                gate_refusals=[
                    {
                        "http_status": int(item["http_status"]),
                        "reason": str(item["reason"]),
                        "layers_hit": [int(x) for x in item["layers_hit"]],
                    }
                    for item in state.gate_refusals
                ],
            )

    @property
    def disallowed_egress_attempts(self) -> int:
        with self._lock:
            return self._disallowed_egress_attempts

    @property
    def egress_log(self) -> list[EgressEvent]:
        with self._lock:
            return list(self._egress_log)

    @property
    def base_url(self) -> str:
        if ":" in self.bind_host:
            return f"http://[{self.bind_host}]:{self.port}"
        return f"http://{self.bind_host}:{self.port}"

    def start_session(
        self, arm_run_id: str | None = None, start_ms: int | None = None
    ) -> int:
        """Mark the start of an active executor session for live wall-clock tracking."""
        target_id = self._resolve_arm_id_arg(arm_run_id)
        now = self.config.clock_ms() if start_ms is None else start_ms
        if not _is_nonneg_int(now):
            raise ValueError("start_ms must be a non-negative integer")
        with self._lock:
            state = self._get_or_create_arm_locked(target_id)
            if state.active_session_start_ms is not None:
                raise ValueError(f"session already active for {target_id}")
            state.active_session_start_ms = now
        return now

    def end_session(
        self, arm_run_id: str | None = None, exit_ms: int | None = None
    ) -> dict[str, Any]:
        """Close the active executor session and record its duration."""
        target_id = self._resolve_arm_id_arg(arm_run_id)
        now = self.config.clock_ms() if exit_ms is None else exit_ms
        if not _is_nonneg_int(now):
            raise ValueError("exit_ms must be a non-negative integer")
        with self._lock:
            state = self._get_or_create_arm_locked(target_id)
            if state.active_session_start_ms is None:
                raise ValueError(f"no active session for {target_id}")
            start_ms = state.active_session_start_ms
            updated = [*state.sessions_ms, (start_ms, now)]
            summary = evaluate_wall_clock(updated, limit_ms=self.config.wall_clock_limit_ms)
            state.sessions_ms = updated
            state.active_session_start_ms = None
            if summary["truncated_wall_clock"] and state.truncation_reason == "none":
                state.truncation_reason = "truncated_wall_clock"
                state.y_forced = 0
            return summary

    def record_session(
        self, arm_run_id: str | None, start_ms: int, exit_ms: int
    ) -> dict[str, Any]:
        """Record one completed executor session and update wall-clock truncation."""
        target_id = self._resolve_arm_id_arg(arm_run_id)
        with self._lock:
            state = self._get_or_create_arm_locked(target_id)
            updated = [*state.sessions_ms, (start_ms, exit_ms)]
            summary = evaluate_wall_clock(updated, limit_ms=self.config.wall_clock_limit_ms)
            state.sessions_ms = updated
            if summary["truncated_wall_clock"] and state.truncation_reason == "none":
                state.truncation_reason = "truncated_wall_clock"
                state.y_forced = 0
            return summary

    def _check_live_wall_clock_locked(self, arm: ArmMeteringState) -> bool:
        sessions = list(arm.sessions_ms)
        if arm.active_session_start_ms is not None:
            now = self.config.clock_ms()
            if now < arm.active_session_start_ms:
                now = arm.active_session_start_ms
            sessions.append((arm.active_session_start_ms, now))
        summary = evaluate_wall_clock(sessions, limit_ms=self.config.wall_clock_limit_ms)
        if summary["truncated_wall_clock"] and arm.truncation_reason == "none":
            arm.truncation_reason = "truncated_wall_clock"
            arm.y_forced = 0
        return bool(summary["truncated_wall_clock"])

    def _make_handler_class(self) -> type[BaseHTTPRequestHandler]:
        proxy = self

        class _ProxyHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = proxy.config.client_socket_timeout_secs

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_CONNECT(self) -> None:  # noqa: N802
                host_port = self.path
                host, _, port_str = host_port.rpartition(":")
                host_clean = host.strip("[]").lower()
                port = int(port_str) if port_str.isdigit() else 443
                with proxy._lock:
                    if not proxy._is_allowlisted(host_clean, port):
                        proxy._disallowed_egress_attempts += 1
                    proxy._egress_log.append(
                        EgressEvent(host_clean, port, False, False, False)
                    )
                proxy._write_json(
                    self, 403, {"error": "connect_tunnel_forbidden"}, close_conn=True
                )

            def _handle_any(self) -> None:
                proxy._handle_request(self)

            do_GET = _handle_any
            do_POST = _handle_any
            do_PUT = _handle_any
            do_DELETE = _handle_any
            do_PATCH = _handle_any
            do_HEAD = _handle_any

        return _ProxyHandler

    def start(self) -> None:
        if self._closing:
            raise RuntimeError(
                "metering proxy is closing or closed; complete close() and construct a new instance"
            )
        before_rc = self._lock_recursion_count(self._close_lock)
        try:
            with self._close_lock:
                self._start_locked()
        except BaseException:
            if before_rc is not None:
                while (self._lock_recursion_count(self._close_lock) or 0) > before_rc:
                    self._close_lock.release()
            raise

    def _start_locked(self) -> None:
        if self._closing:
            raise RuntimeError(
                "metering proxy is closing or closed; complete close() and construct a new instance"
            )
        if (
            self._started_cleanly
            and self._server is not None
            and self._thread is not None
            and self._thread.is_alive()
        ):
            return
        if (
            self._start_attempted
            or self._server is not None
            or self._thread is not None
            or self._registered_with_gate
            or self._gate_has_proxy_registered(self.config.dispatch_gate, self._proxy_id)
        ):
            raise RuntimeError(
                "metering proxy has incomplete or interrupted lifecycle state; "
                "complete close() and construct a new instance"
            )
        handler_cls = self._make_handler_class()
        self._start_attempted = True
        try:
            self._server = _QuietThreadingHTTPServer(
                (self.bind_host, self.config.bind_port), handler_cls
            )
            self.port = int(self._server.server_address[1])
            if self._closing:
                raise RuntimeError("metering proxy was closed during start()")
            reg_fn = getattr(self.config.dispatch_gate, "register_proxy", None)
            if callable(reg_fn):
                self._registered_with_gate = True
                reg_fn(self._proxy_id)
            if self._closing:
                raise RuntimeError("metering proxy was closed during start()")
            self._thread = threading.Thread(
                target=self._server.serve_forever,
                kwargs={"poll_interval": 0.05},
                daemon=True,
            )
            self._thread.start()
            self._started_cleanly = True
        except BaseException:
            self._closing = True
            self._run_cleanup_locked()
            raise

    @staticmethod
    def _gate_ledger_closed(gate: Any) -> bool:
        inner = getattr(gate, "_inner_gate", gate)
        return getattr(inner, "_dir_lock_pid", None) == -1

    @staticmethod
    def _gate_has_proxy_registered(gate: Any, proxy_id: str) -> bool:
        inner = getattr(gate, "_inner_gate", gate)
        active = getattr(inner, "_active_proxies", None)
        if not isinstance(active, (set, frozenset)):
            return False
        lock = getattr(inner, "_lock", None)
        if lock is None:
            return str(proxy_id) in active
        acquired = False
        found = False
        try:
            acquired = bool(lock.acquire())
            found = str(proxy_id) in active
            acquired = lock.release() is not None
        except BaseException:
            if acquired:
                acquired = lock.release() is not None
            raise
        return found

    @staticmethod
    def _lock_recursion_count(lock: Any) -> int | None:
        is_owned_fn = getattr(lock, "_is_owned", None)
        if callable(is_owned_fn) and not is_owned_fn():
            return 0
        rc_fn = getattr(lock, "_recursion_count", None)
        if callable(rc_fn):
            return int(rc_fn())
        raw_count = getattr(lock, "_count", None)
        if type(raw_count) is int:
            return raw_count
        return None

    def _drain_dispatch_serial_lock(self) -> None:
        # Drain any in-flight serialized model dispatch before signaling gate unregister,
        # preserving any outer recursion depth if close() was re-entered on a dispatch thread.
        before_serial_rc = self._lock_recursion_count(self._dispatch_serial_lock)
        try:
            with self._dispatch_serial_lock:
                _drained = True
        except BaseException:
            if before_serial_rc is not None:
                while (
                    self._lock_recursion_count(self._dispatch_serial_lock) or 0
                ) > before_serial_rc:
                    self._dispatch_serial_lock.release()
            raise

    def _unregister_from_gate(self) -> None:
        if self._registered_with_gate or self._gate_has_proxy_registered(
            self.config.dispatch_gate, self._proxy_id
        ):
            unreg_fn = getattr(self.config.dispatch_gate, "unregister_proxy", None)
            if callable(unreg_fn):
                try:
                    unreg_fn(self._proxy_id)
                except Exception:
                    if not self._gate_ledger_closed(self.config.dispatch_gate):
                        raise
            if not self._gate_ledger_closed(
                self.config.dispatch_gate
            ) and self._gate_has_proxy_registered(
                self.config.dispatch_gate, self._proxy_id
            ):
                raise RuntimeError(
                    "metering proxy remained registered with dispatch gate after unregister"
                )
            self._registered_with_gate = False

    def _run_cleanup_locked(self) -> None:
        if self._lock_recursion_count(self._close_lock) == 1:
            self._close_depth = 0
        if self._close_depth == 0:
            try:
                self._close_depth = 1
                if self._server is not None:
                    if self._thread is not None and (
                        self._thread.is_alive() or self._server.mark_stop_requested()
                    ):
                        self._server.shutdown()
                    else:
                        self._server.mark_stop_requested()
                if self._thread is not None:
                    if self._thread.ident is not None or self._thread.is_alive():
                        self._thread.join(timeout=5)
                        if self._thread.is_alive():
                            raise RuntimeError(
                                "metering proxy server thread did not exit before close timeout"
                            )
                    self._thread = None
                if self._server is not None:
                    self._server.server_close()
                    self._server = None
                self.port = 0
                self._drain_dispatch_serial_lock()
                self._unregister_from_gate()
            finally:
                self._close_depth = 0

    def close(self) -> None:
        # Mark closing FIRST so any handler acquiring _dispatch_serial_lock after this point
        # refuses immediately (503, zero outbound, zero gate calls) and start() refuses to run.
        self._closing = True
        before_rc = self._lock_recursion_count(self._close_lock)
        try:
            with self._close_lock:
                self._run_cleanup_locked()
        except BaseException:
            if before_rc is not None:
                while (self._lock_recursion_count(self._close_lock) or 0) > before_rc:
                    self._close_lock.release()
            raise

    @staticmethod
    def _write_json(
        handler: BaseHTTPRequestHandler,
        status: int,
        payload: Mapping[str, Any],
        *,
        close_conn: bool = False,
    ) -> None:
        if close_conn:
            handler.close_connection = True
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        try:
            handler.send_response(status)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(body)))
            if close_conn:
                handler.send_header("Connection", "close")
            handler.end_headers()
            handler.wfile.write(body)
        except _CLIENT_DISCONNECT_ERRORS + (OSError,):
            handler.close_connection = True

    @staticmethod
    def _write_raw_response(
        handler: BaseHTTPRequestHandler,
        status: int,
        headers: Sequence[tuple[str, str]],
        body: bytes,
    ) -> None:
        try:
            handler.send_response(status)
            for k, v in headers:
                if k.lower() not in _HOP_BY_HOP_HEADERS:
                    handler.send_header(k, v)
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
        except _CLIENT_DISCONNECT_ERRORS + (OSError,):
            handler.close_connection = True

    def _resolve_target(
        self, handler: BaseHTTPRequestHandler
    ) -> tuple[str, str, int, str]:
        raw_target = handler.path
        if "://" in raw_target:
            return _parse_http_url(raw_target)
        if not raw_target.startswith("/"):
            raise ValueError(f"unsupported request-target: {raw_target!r}")
        raw_host = handler.headers.get("Host")
        if raw_host:
            h_host, h_port = _parse_host_header(raw_host, default_port=self._model_port)
            is_proxy_self = (
                h_port == self.port
                and (h_host == self.bind_host.lower() or h_host in ("127.0.0.1", "::1", "localhost"))
            )
            if is_proxy_self or (h_host == self._model_host and h_port == self._model_port):
                return self._model_scheme, self._model_host, self._model_port, raw_target
            return "http", h_host, h_port, raw_target
        return self._model_scheme, self._model_host, self._model_port, raw_target

    def _read_request_body(self, handler: BaseHTTPRequestHandler) -> bytes:
        te_values = handler.headers.get_all("Transfer-Encoding") or []
        cl_values = handler.headers.get_all("Content-Length") or []
        if te_values and cl_values:
            raise ValueError("Transfer-Encoding and Content-Length must not both be present")

        limit = self.config.max_request_body_bytes
        if te_values:
            if len(te_values) != 1 or te_values[0].strip().lower() != "chunked":
                raise ValueError(f"unsupported Transfer-Encoding: {te_values!r}")
            chunks: list[bytes] = []
            total = 0
            while True:
                size_line = handler.rfile.readline(4096)
                if not size_line or not size_line.endswith(b"\n"):
                    raise ValueError("truncated chunked size line")
                size_str = size_line.split(b";", 1)[0].strip()
                try:
                    chunk_size = int(size_str, 16)
                except ValueError as exc:
                    raise ValueError("invalid chunk size") from exc
                if chunk_size < 0:
                    raise ValueError("negative chunk size")
                if chunk_size == 0:
                    while True:
                        trailer = handler.rfile.readline(4096)
                        if trailer in (b"\r\n", b"\n"):
                            break
                        if not trailer:
                            raise ValueError("truncated chunked trailer")
                    break
                total += chunk_size
                if total > limit:
                    raise _PayloadTooLargeError("request body exceeds size limit")
                data = bytearray()
                while len(data) < chunk_size:
                    piece = handler.rfile.read(chunk_size - len(data))
                    if not piece:
                        raise ValueError("truncated chunk data")
                    data.extend(piece)
                crlf = handler.rfile.readline(16)
                if crlf not in (b"\r\n", b"\n"):
                    raise ValueError("missing chunk terminator")
                chunks.append(bytes(data))
            return b"".join(chunks)

        if not cl_values:
            return b""
        if len(cl_values) != 1:
            raise ValueError("multiple Content-Length headers are forbidden")
        raw_len = cl_values[0].strip()
        if not _DIGITS_RE.fullmatch(raw_len):
            raise ValueError(f"invalid Content-Length: {raw_len!r}")
        length = int(raw_len)
        if length > limit:
            raise _PayloadTooLargeError("request body exceeds size limit")
        if length == 0:
            return b""
        buf = bytearray()
        while len(buf) < length:
            piece = handler.rfile.read(length - len(buf))
            if not piece:
                raise ValueError("request body shorter than Content-Length")
            buf.extend(piece)
        return bytes(buf)

    def _forward_headers(
        self, handler: BaseHTTPRequestHandler, *, inject_credential: bool
    ) -> dict[str, str]:
        headers: dict[str, str] = {}
        cred_header_lower = self.config.credential_header.lower()
        for key, value in handler.headers.items():
            lower = key.lower()
            if lower in _HOP_BY_HOP_HEADERS or lower.startswith("x-rsia-"):
                continue
            if _is_auth_header(lower, cred_header_lower):
                continue
            if inject_credential:
                if lower == "accept-encoding":
                    continue
                if lower not in self._allowed_request_headers and lower != "host":
                    continue
            headers[key] = value
        if inject_credential:
            headers["Accept-Encoding"] = "identity"
            if self._credential is not None:
                headers[self.config.credential_header] = (
                    self.config.credential_prefix + self._credential
                )
        return headers

    def _check_model_request_headers(
        self, handler: BaseHTTPRequestHandler, arm_run_id: str
    ) -> bool:
        cred_header_lower = self.config.credential_header.lower()
        disallowed: list[str] = []
        for key in handler.headers.keys():
            lower = key.lower()
            if (
                lower in _TRANSPORT_REQUEST_HEADERS
                or _is_auth_header(lower, cred_header_lower)
                or lower in self._allowed_request_headers
            ):
                continue
            disallowed.append(lower)
        if disallowed:
            bad_sorted = sorted(set(disallowed))
            with self._lock:
                arm = self._get_or_create_arm_locked(arm_run_id)
                arm.disallowed_request_header_requests += 1
                arm.escalations.append(
                    {"reason": "request_disallowed_header", "headers": bad_sorted}
                )
            self._write_json(
                handler,
                400,
                {"error": "request_disallowed_header", "headers": bad_sorted},
                close_conn=True,
            )
            return False
        return True

    def _check_model_request_body(
        self, handler: BaseHTTPRequestHandler, raw_body: bytes, arm_run_id: str
    ) -> dict[str, Any] | None:
        try:
            parsed_req = _strict_json_loads(raw_body)
        except ValueError as exc:
            self._write_json(
                handler,
                400,
                {"error": "invalid_request_body", "detail": str(exc)},
                close_conn=True,
            )
            return None
        if not isinstance(parsed_req, dict):
            self._write_json(
                handler,
                400,
                {"error": "invalid_request_body", "detail": "request body must be a JSON object"},
                close_conn=True,
            )
            return None
        disallowed_keys = sorted(k for k in parsed_req.keys() if k not in self._allowed_body_keys)
        if disallowed_keys:
            with self._lock:
                arm = self._get_or_create_arm_locked(arm_run_id)
                arm.disallowed_request_key_requests += 1
                arm.escalations.append(
                    {"reason": "request_disallowed_body_key", "keys": disallowed_keys}
                )
            self._write_json(
                handler,
                400,
                {"error": "request_disallowed_body_key", "keys": disallowed_keys},
                close_conn=True,
            )
            return None
        if "tools" in parsed_req and parsed_req["tools"] is not None:
            raw_tools = parsed_req["tools"]
            if not isinstance(raw_tools, list):
                with self._lock:
                    arm = self._get_or_create_arm_locked(arm_run_id)
                    arm.disallowed_tool_type_requests += 1
                    arm.escalations.append(
                        {"reason": "request_disallowed_tool_type", "tool_type": type(raw_tools).__name__}
                    )
                self._write_json(
                    handler,
                    400,
                    {"error": "request_disallowed_tool_type"},
                    close_conn=True,
                )
                return None
            for item in raw_tools:
                if not isinstance(item, dict):
                    with self._lock:
                        arm = self._get_or_create_arm_locked(arm_run_id)
                        arm.disallowed_tool_type_requests += 1
                        arm.escalations.append(
                            {"reason": "request_disallowed_tool_type", "tool_type": type(item).__name__}
                        )
                    self._write_json(
                        handler,
                        400,
                        {"error": "request_disallowed_tool_type"},
                        close_conn=True,
                    )
                    return None
                if "type" in item:
                    t_val = item["type"]
                    if type(t_val) is not str or (
                        t_val != "custom" and t_val not in self._allowed_tool_types
                    ):
                        with self._lock:
                            arm = self._get_or_create_arm_locked(arm_run_id)
                            arm.disallowed_tool_type_requests += 1
                            arm.escalations.append(
                                {"reason": "request_disallowed_tool_type", "tool_type": t_val}
                            )
                        self._write_json(
                            handler,
                            400,
                            {"error": "request_disallowed_tool_type", "tool_type": str(t_val)},
                            close_conn=True,
                        )
                        return None
        req_model = parsed_req.get("model")
        if type(req_model) is not str or req_model != self.config.expected_model_version:
            with self._lock:
                arm = self._get_or_create_arm_locked(arm_run_id)
                arm.request_model_mismatch_requests += 1
                arm.escalations.append(
                    {
                        "reason": "request_model_mismatch",
                        "seen": req_model,
                        "expected": self.config.expected_model_version,
                    }
                )
            self._write_json(
                handler,
                400,
                {"error": "request_model_mismatch"},
                close_conn=True,
            )
            return None
        return parsed_req

    def _open_connection(self, scheme: str, host: str, port: int) -> http.client.HTTPConnection:
        if scheme == "https":
            return http.client.HTTPSConnection(
                host, port, timeout=self.config.upstream_timeout_secs
            )
        return http.client.HTTPConnection(
            host, port, timeout=self.config.upstream_timeout_secs
        )

    @staticmethod
    def _has_header_control_char(text: str) -> bool:
        return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)

    def _handle_request(self, handler: BaseHTTPRequestHandler) -> None:
        # Reject folded headers or any control characters (CR/LF/NUL/CTL) in header names or values.
        for key, value in handler.headers.items():
            if self._has_header_control_char(key) or self._has_header_control_char(value):
                with self._lock:
                    arm = self._get_or_create_arm_locked(self._bound_unit_id)
                    arm.disallowed_request_header_requests += 1
                    arm.escalations.append(
                        {
                            "reason": "request_disallowed_header",
                            "headers": [key.lower()],
                            "detail": "control_character_in_header",
                        }
                    )
                self._write_json(
                    handler,
                    400,
                    {"error": "request_disallowed_header", "detail": "control_character_in_header"},
                    close_conn=True,
                )
                return

        # Reject any client-supplied X-RSIA-* header outright (bound context is runner-only).
        for key in handler.headers.keys():
            if key.lower().startswith("x-rsia-"):
                self._write_json(
                    handler,
                    400,
                    {"error": "reserved_header_forbidden", "header": key},
                    close_conn=True,
                )
                return

        try:
            scheme, host, port, path = self._resolve_target(handler)
            raw_body = self._read_request_body(handler)
        except _PayloadTooLargeError as exc:
            self._write_json(
                handler, 413, {"error": "payload_too_large", "detail": str(exc)}, close_conn=True
            )
            return
        except (ValueError, TimeoutError) as exc:
            self._write_json(
                handler, 400, {"error": "invalid_request", "detail": str(exc)}, close_conn=True
            )
            return

        # Requests targeting the configured model host must match scheme, host, port, path, and POST exactly,
        # unless targeting a distinct explicitly allowlisted host:port service (e.g. loopback package mirror).
        is_distinct_allowlisted_port = (
            (host, port) != (self._model_host, self._model_port)
            and _host_port_label(host, port) in self._allow_host_ports
        )
        if host == self._model_host and not is_distinct_allowlisted_port:
            if not self._is_exact_model_endpoint(handler.command, scheme, host, port, path):
                with self._lock:
                    self._disallowed_egress_attempts += 1
                    self._egress_log.append(EgressEvent(host, port, False, False, False))
                self._write_json(
                    handler, 403, {"error": "model_endpoint_mismatch"}, close_conn=True
                )
                return
            self._forward_model(handler, scheme, host, port, path, raw_body)
            return

        if not self._is_allowlisted(host, port):
            with self._lock:
                self._disallowed_egress_attempts += 1
                self._egress_log.append(EgressEvent(host, port, False, False, False))
            self._write_json(handler, 403, {"error": "host_not_allowlisted"}, close_conn=True)
            return

        self._forward_non_model(handler, scheme, host, port, path, raw_body)

    def _forward_non_model(
        self,
        handler: BaseHTTPRequestHandler,
        scheme: str,
        host: str,
        port: int,
        path: str,
        raw_body: bytes,
    ) -> None:
        if self._closing:
            self._write_json(handler, 503, {"error": "proxy_closing"}, close_conn=True)
            return
        with self._lock:
            self._egress_log.append(EgressEvent(host, port, True, False, False))
        out_headers = self._forward_headers(handler, inject_credential=False)
        if raw_body:
            out_headers["Content-Length"] = str(len(raw_body))
        conn = self._open_connection(scheme, host, port)
        try:
            conn.request(handler.command, path, body=raw_body, headers=out_headers)
            resp = conn.getresponse()
            max_resp = self.config.max_response_body_bytes
            chunks: list[bytes] = []
            total = 0
            while True:
                piece = resp.read(16_384)
                if not piece:
                    break
                total += len(piece)
                if total > max_resp:
                    self._write_json(
                        handler, 502, {"error": "response_body_too_large"}, close_conn=True
                    )
                    return
                chunks.append(piece)
            self._write_raw_response(handler, resp.status, resp.getheaders(), b"".join(chunks))
        except OSError:
            self._write_json(handler, 502, {"error": "upstream_unavailable"})
        finally:
            conn.close()

    def _forward_model(
        self,
        handler: BaseHTTPRequestHandler,
        scheme: str,
        host: str,
        port: int,
        path: str,
        raw_body: bytes,
    ) -> None:
        bound = self._bound_context
        arm_run_id = self._bound_unit_id
        part = bound.part
        is_canary = bound.is_canary

        # Serialize every dispatch within this bound arm run / call unit so two
        # concurrent requests cannot simultaneously bypass truncation checks.
        with self._dispatch_serial_lock:
            if self._closing:
                self._write_json(handler, 503, {"error": "proxy_closing"}, close_conn=True)
                return
            with self._lock:
                arm = self._get_or_create_arm_locked(arm_run_id)
                self._check_live_wall_clock_locked(arm)
                if arm.truncation_reason in ("truncated_wall_clock", "truncated_pilot"):
                    reason = arm.truncation_reason
                    self._write_json(handler, 429, {"error": reason})
                    return

            if not self._check_model_request_headers(handler, arm_run_id):
                return

            if is_canary:
                decision = evaluate_canary_request(
                    self.config.prices,
                    raw_body,
                    body_bytes_max=self.config.canary_body_bytes_max,
                    probe_in_tokens=self.config.canary_probe_in_tokens,
                    probe_out_tokens=self.config.canary_probe_out_tokens,
                )
                if not decision.dispatch or decision.reserve_micros is None:
                    with self._lock:
                        arm = self._get_or_create_arm_locked(arm_run_id)
                        arm.canary_oversize = True
                        arm.escalations.append(
                            {
                                "reason": canary_probes.OVERSIZE_CODE,
                                "defects": list(decision.defects),
                            }
                        )
                    self._write_json(
                        handler,
                        400,
                        {
                            "error": canary_probes.OVERSIZE_CODE,
                            "defects": list(decision.defects),
                        },
                        close_conn=True,
                    )
                    return
                if self._check_model_request_body(handler, raw_body, arm_run_id) is None:
                    return
                reserve_u = decision.reserve_micros
            else:
                if self._check_model_request_body(handler, raw_body, arm_run_id) is None:
                    return
                try:
                    declared_max_out = extract_declared_max_out(raw_body)
                except ValueError as exc:
                    self._write_json(
                        handler,
                        400,
                        {"error": "invalid_request_body", "detail": str(exc)},
                        close_conn=True,
                    )
                    return
                if (
                    declared_max_out is not None
                    and declared_max_out > self.config.profile_max_output_tokens
                ):
                    self._write_json(
                        handler,
                        400,
                        {
                            "error": "declared_output_exceeds_profile",
                            "declared_max_output_tokens": declared_max_out,
                            "profile_max_output_tokens": self.config.profile_max_output_tokens,
                        },
                        close_conn=True,
                    )
                    return
                reserve_u = compute_general_reserve(
                    self.config.prices,
                    len(raw_body),
                    declared_max_out,
                    self.config.profile_max_output_tokens,
                    margin_bytes=self.config.margin_bytes,
                )

            ctx = PreForwardContext(bound_context=bound, reserve_u=reserve_u)
            gate = self.config.dispatch_gate
            try:
                gate_decision = gate.before_forward(ctx)
            except Exception as exc:
                with self._lock:
                    arm = self._get_or_create_arm_locked(arm_run_id)
                    arm.escalations.append(
                        {"reason": "dispatch_gate_error", "detail": str(exc)}
                    )
                    arm.gate_refusals.append(
                        {
                            "http_status": 503,
                            "reason": "dispatch_gate_error",
                            "layers_hit": [],
                        }
                    )
                self._write_json(
                    handler,
                    503,
                    {"error": "dispatch_gate_error"},
                    close_conn=True,
                )
                return
            if not isinstance(gate_decision, _pre_forward_decision_classes()):
                with self._lock:
                    arm = self._get_or_create_arm_locked(arm_run_id)
                    arm.escalations.append(
                        {
                            "reason": "dispatch_gate_invalid_decision",
                            "got_type": type(gate_decision).__name__,
                        }
                    )
                    arm.gate_refusals.append(
                        {
                            "http_status": 503,
                            "reason": "dispatch_gate_invalid_decision",
                            "layers_hit": [],
                        }
                    )
                self._write_json(
                    handler,
                    503,
                    {"error": "dispatch_gate_invalid_decision", "layers_hit": []},
                    close_conn=True,
                )
                return
            if not gate_decision.allowed:
                layers_hit = [int(x) for x in gate_decision.layers_hit]
                reason = str(gate_decision.reason or "dispatch_refused")
                http_status = int(gate_decision.http_status)
                with self._lock:
                    arm = self._get_or_create_arm_locked(arm_run_id)
                    arm.gate_refusals.append(
                        {
                            "http_status": http_status,
                            "reason": reason,
                            "layers_hit": list(layers_hit),
                        }
                    )
                    if 3 in layers_hit:
                        if arm.truncation_reason == "none":
                            arm.truncation_reason = "truncated_cost_cap"
                            arm.y_forced = 0
                self._write_json(
                    handler,
                    http_status,
                    {
                        "error": reason,
                        "layers_hit": list(layers_hit),
                    },
                )
                return
            gate_token = gate_decision.token

            # Catch-all post-gate settlement guard: once gate.before_forward allowed the dispatch,
            # ANY exception before gate.after_settle MUST settle as (reserve, no_response) so
            # the arm never wedges in an inflight 409 state.
            gate_settle_attempted = False
            arm_recorded = False
            conn: http.client.HTTPConnection | None = None
            response_too_large = False
            status = 502
            resp_headers: list[tuple[str, str]] = []
            resp_body = b""
            try:
                with self._lock:
                    self._egress_log.append(
                        EgressEvent(host, port, True, True, self._credential is not None)
                    )

                out_headers = self._forward_headers(handler, inject_credential=True)
                out_headers["Content-Length"] = str(len(raw_body))

                conn = self._open_connection(scheme, host, port)
                content_encoding = ""
                try:
                    conn.request(handler.command, path, body=raw_body, headers=out_headers)
                    resp = conn.getresponse()
                    status = resp.status
                    resp_headers = resp.getheaders()
                    content_type = (resp.getheader("Content-Type") or "").lower()
                    content_encoding = resp.getheader("Content-Encoding") or ""
                    is_sse = content_type.startswith("text/event-stream")

                    chunks: list[bytes] = []
                    total_resp_bytes = 0
                    max_resp = self.config.max_response_body_bytes
                    stream_complete = True
                    declared_resp_cl: int | None = None
                    if not getattr(resp, "chunked", False):
                        raw_cl = resp.getheader("Content-Length")
                        if raw_cl is not None:
                            cleaned_cl = raw_cl.strip()
                            if _DIGITS_RE.fullmatch(cleaned_cl) and len(cleaned_cl) <= 20:
                                declared_resp_cl = int(cleaned_cl)
                            else:
                                stream_complete = False
                    try:
                        while True:
                            chunk = resp.read(16_384)
                            if not chunk:
                                break
                            total_resp_bytes += len(chunk)
                            if total_resp_bytes > max_resp:
                                response_too_large = True
                                stream_complete = False
                                break
                            chunks.append(chunk)
                    except (http.client.IncompleteRead, OSError) as exc:
                        if isinstance(exc, http.client.IncompleteRead) and exc.partial:
                            if total_resp_bytes + len(exc.partial) <= max_resp:
                                chunks.append(exc.partial)
                            else:
                                response_too_large = True
                        stream_complete = False
                    if declared_resp_cl is not None and total_resp_bytes != declared_resp_cl:
                        stream_complete = False
                    resp_body = b"".join(chunks)
                finally:
                    if conn is not None:
                        conn.close()
                        conn = None

                response_compressed = _is_non_identity_encoding(content_encoding)
                pre_first_token_error = False
                if 500 <= status <= 599:
                    pre_first_token_error = True
                elif (
                    200 <= status < 300
                    and not stream_complete
                    and not response_too_large
                    and not response_compressed
                ):
                    if is_sse:
                        if not _sse_has_first_token(resp_body):
                            pre_first_token_error = True
                    elif not resp_body:
                        pre_first_token_error = True
                usage: Mapping[str, Any] | None = None
                models_seen_in_resp: list[Any] = []
                broken_sse = False
                sse_input_mismatch_fields: tuple[str, ...] = ()
                sse_missing_message_stop = False
                sse_malformed_usage_event = False
                sse_duplicate_message_start = False
                sse_delta_after_stop = False
                sse_decreasing_usage_fields: tuple[str, ...] = ()

                if response_too_large:
                    broken_sse = True
                elif response_compressed:
                    # Compressed model responses bypass parsing; settle as usage_incomplete and escalate.
                    broken_sse = True
                elif 200 <= status < 300:
                    if is_sse:
                        sse = parse_sse_usage(
                            resp_body, self.config.prices, stream_complete=stream_complete
                        )
                        usage = sse.usage
                        models_seen_in_resp.extend(sse.models_seen)
                        broken_sse = sse.broken_before_message_delta
                        sse_input_mismatch_fields = sse.input_mismatch_fields
                        sse_missing_message_stop = sse.missing_message_stop
                        sse_malformed_usage_event = sse.malformed_usage_event
                        sse_duplicate_message_start = sse.duplicate_message_start
                        sse_delta_after_stop = sse.delta_after_stop
                        sse_decreasing_usage_fields = sse.decreasing_usage_fields
                    elif stream_complete:
                        try:
                            parsed_resp = _strict_json_loads(resp_body)
                        except ValueError:
                            parsed_resp = None
                        if isinstance(parsed_resp, dict):
                            if "model" in parsed_resp:
                                models_seen_in_resp.append(parsed_resp["model"])
                            raw_usage = parsed_resp.get("usage")
                            if isinstance(raw_usage, dict):
                                usage = raw_usage
                    else:
                        broken_sse = True

                settlement = settle_response(
                    self.config.prices,
                    status=status if not (response_too_large or response_compressed) else 200,
                    usage=usage,
                    reserve_u=reserve_u,
                    broken_before_message_delta=broken_sse,
                )

                self._record_settlement(
                    arm_run_id=arm_run_id,
                    part=part,
                    is_canary=is_canary,
                    models_seen=tuple(models_seen_in_resp),
                    settlement=settlement,
                    reserve_u=reserve_u,
                    response_compressed=response_compressed,
                    content_encoding=content_encoding,
                    response_too_large=response_too_large,
                    sse_input_mismatch_fields=sse_input_mismatch_fields,
                    sse_missing_message_stop=sse_missing_message_stop,
                    sse_malformed_usage_event=sse_malformed_usage_event,
                    sse_duplicate_message_start=sse_duplicate_message_start,
                    sse_delta_after_stop=sse_delta_after_stop,
                    sse_decreasing_usage_fields=sse_decreasing_usage_fields,
                    pre_first_token_error=pre_first_token_error,
                )
                arm_recorded = True

                gate_settle_attempted = True
                gate.after_settle(
                    ctx,
                    gate_token,
                    settled_usd_micros=settlement.settled,
                    settled_by=settlement.settled_by,
                    terminal_reason=settlement.terminal_reason,
                )
            except Exception as exc:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
                if not arm_recorded:
                    with self._lock:
                        arm = self._get_or_create_arm_locked(arm_run_id)
                        arm.reserve_settled_usd_micros += reserve_u
                        if isinstance(exc, (http.client.HTTPException, OSError)):
                            arm.upstream_pre_first_token_error_requests += 1
                        else:
                            arm.escalations.append(
                                {"reason": "post_gate_dispatch_exception", "detail": str(exc)}
                            )
                if not gate_settle_attempted:
                    gate.after_settle(
                        ctx,
                        gate_token,
                        settled_usd_micros=reserve_u,
                        settled_by="reserve",
                        terminal_reason="no_response",
                    )
                    self._write_json(handler, 502, {"error": "upstream_no_response"}, close_conn=True)
                    return
                self._write_json(handler, 503, {"error": "dispatch_gate_settle_failed"}, close_conn=True)
                return

        if response_too_large:
            self._write_json(
                handler, 502, {"error": "response_body_too_large"}, close_conn=True
            )
            return

        self._write_raw_response(handler, status, resp_headers, resp_body)

    def _record_settlement(
        self,
        *,
        arm_run_id: str,
        part: str | None,
        is_canary: bool,
        model_seen: str | None = None,
        models_seen: tuple[Any, ...] = (),
        settlement: SettlementResult,
        reserve_u: int,
        response_compressed: bool = False,
        content_encoding: str = "",
        response_too_large: bool = False,
        sse_input_mismatch_fields: tuple[str, ...] = (),
        sse_missing_message_stop: bool = False,
        sse_malformed_usage_event: bool = False,
        sse_duplicate_message_start: bool = False,
        sse_delta_after_stop: bool = False,
        sse_decreasing_usage_fields: tuple[str, ...] = (),
        pre_first_token_error: bool = False,
    ) -> None:
        with self._lock:
            arm = self._get_or_create_arm_locked(arm_run_id)
            if pre_first_token_error:
                arm.upstream_pre_first_token_error_requests += 1
            # Record usage and cost settlement FIRST so model-name checks can never
            # drop or downgrade usage-based accounting (even on lone surrogate strings).
            if settlement.usage_incomplete:
                arm.usage_incomplete_requests += 1
                arm.reserve_settled_usd_micros += settlement.settled
            elif settlement.terminal_reason == "completed":
                arm.cost_usd_micros += settlement.settled
                arm.input_tokens += settlement.input_tokens
                arm.output_tokens += settlement.output_tokens
                for cat, val in settlement.usage_by_category.items():
                    arm.usage_by_category[cat] = arm.usage_by_category.get(cat, 0) + val

            all_models: list[Any] = list(models_seen)
            if model_seen is not None and not all_models:
                all_models.append(model_seen)
            mismatched_models: list[Any] = []
            for seen in all_models:
                if isinstance(seen, str):
                    arm.models_seen.append(seen)
                    if seen != self.config.expected_model_version:
                        mismatched_models.append(seen)
                else:
                    mismatched_models.append(seen)
            if mismatched_models:
                arm.response_model_mismatch_requests += 1
                for seen in mismatched_models:
                    arm.escalations.append(
                        {
                            "reason": "response_model_mismatch",
                            "seen": seen,
                            "expected": self.config.expected_model_version,
                        }
                    )

            if response_compressed:
                arm.compressed_response_requests += 1
                arm.escalations.append(
                    {
                        "reason": "compressed_model_response",
                        "content_encoding": content_encoding,
                    }
                )
            if response_too_large:
                arm.escalations.append(
                    {
                        "reason": "response_body_too_large",
                        "limit_bytes": self.config.max_response_body_bytes,
                    }
                )
            if sse_input_mismatch_fields:
                arm.sse_input_mismatch_requests += 1
                arm.escalations.append(
                    {
                        "reason": "sse_input_usage_mismatch",
                        "fields": list(sse_input_mismatch_fields),
                    }
                )
            if sse_missing_message_stop:
                arm.sse_missing_message_stop_requests += 1
                arm.escalations.append({"reason": "sse_missing_message_stop"})
            if sse_malformed_usage_event:
                arm.sse_malformed_usage_requests += 1
                arm.escalations.append({"reason": "sse_malformed_usage_event"})
            if sse_duplicate_message_start:
                arm.sse_duplicate_message_start_requests += 1
                arm.escalations.append({"reason": "sse_duplicate_message_start"})
            if sse_delta_after_stop:
                arm.sse_delta_after_stop_requests += 1
                arm.escalations.append({"reason": "sse_delta_after_stop"})
            if sse_decreasing_usage_fields:
                arm.sse_decreasing_usage_requests += 1
                arm.escalations.append(
                    {
                        "reason": "sse_decreasing_usage",
                        "fields": list(sse_decreasing_usage_fields),
                    }
                )
            if settlement.over_reserve:
                arm.over_reserve_requests += 1
                arm.escalations.append(
                    {
                        "reason": "actual_gt_reserve",
                        "actual_usd_micros": settlement.settled,
                        "reserve_usd_micros": reserve_u,
                    }
                )
            if settlement.unpriced_token_fields:
                arm.unclassified_usage_requests += 1
                arm.escalations.append(
                    {
                        "reason": "unclassified_usage",
                        "fields": list(settlement.unpriced_token_fields),
                    }
                )
            if is_canary and settlement.input_tokens > self.config.canary_probe_in_tokens:
                arm.canary_oversize = True
                arm.escalations.append(
                    {
                        "reason": canary_probes.OVERSIZE_CODE,
                        "response_input_tokens": settlement.input_tokens,
                    }
                )

            if part == "pilot" and arm.truncation_reason == "none":
                if (
                    arm.input_tokens >= self.config.pilot_cap_in
                    or arm.output_tokens >= self.config.pilot_cap_out
                ):
                    arm.truncation_reason = "truncated_pilot"
                    arm.y_forced = 0
            elif part == "main":
                if (
                    self.config.main_cap_in is not None
                    and arm.input_tokens > self.config.main_cap_in
                ) or (
                    self.config.main_cap_out is not None
                    and arm.output_tokens > self.config.main_cap_out
                ):
                    arm.token_cap_exceeded = True
