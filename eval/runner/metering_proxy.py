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
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import stat
import sys
import threading
import time
from typing import Any, Callable, Mapping, Protocol, Sequence
import urllib.parse

MICROS_PER_MTOK = 1_000_000
DEFAULT_MARGIN_BYTES = 4_096  # plan2:AS-06
DEFAULT_CANARY_PROBE_IN_TOKENS = 4_000  # plan2:RV-98, plan2:D-121
DEFAULT_CANARY_PROBE_OUT_TOKENS = 2_000  # plan2:D-105, plan2:D-121
DEFAULT_WALL_CLOCK_LIMIT_MS = 3_600_000  # plan2:RV-104 (provisional 60 min)
DEFAULT_PILOT_INPUT_TOKEN_CAP = 3_000_000  # plan2:P0-6
DEFAULT_PILOT_OUTPUT_TOKEN_CAP = 80_000  # plan2:P0-6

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
_AUTH_HEADERS = frozenset({"authorization", "x-api-key", "api-key"})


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
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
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
        return cls(
            p_in=p_in,
            p_out=p_out,
            other=tuple(categories),
            input_field=input_field,
            output_field=output_field,
            subset_fields=tuple(raw_subsets),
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
    """Return sorted dotted paths of positive *_tokens fields neither priced nor subset."""
    known = prices.priced_fields | frozenset(prices.subset_fields)
    unpriced: set[str] = set()

    def walk(node: Mapping[str, Any], prefix: str) -> None:
        for key, value in node.items():
            path = f"{prefix}.{key}" if prefix else key
            if isinstance(value, Mapping):
                walk(value, path)
            elif (
                key.endswith("_tokens")
                and not isinstance(value, bool)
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
        numerator += count * cat.micros_per_mtok
        by_cat[cat.category] = by_cat.get(cat.category, 0) + count
        if cat.kind == "input":
            total_in += count
        else:
            total_out += count

    actual_cost = ceil_div_million(numerator)
    unpriced = find_unpriced_token_fields(prices, usage)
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


@dataclass(frozen=True)
class SSEParseResult:
    usage: dict[str, Any] | None
    model: str | None
    broken_before_message_delta: bool
    text_output: str


def parse_sse_usage(
    raw_stream: bytes,
    prices: PriceSnapshot,
    *,
    stream_complete: bool = True,
) -> SSEParseResult:
    """Extract input usage from message_start and output usage from last message_delta."""
    text = raw_stream.decode("utf-8", errors="replace").replace("\r\n", "\n")
    blocks = text.split("\n\n")
    # Only fully delimited SSE events (ending in a blank line) are dispatched.
    complete_blocks = blocks[:-1]

    start_usage: dict[str, Any] | None = None
    last_delta_usage: dict[str, Any] | None = None
    saw_start = False
    saw_delta = False
    model: str | None = None
    text_parts: list[str] = []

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
        try:
            payload = json.loads(data_text)
        except json.JSONDecodeError:
            continue
        if not isinstance(payload, dict):
            continue
        ev_type = event_name or payload.get("type")
        if ev_type == "message_start":
            saw_start = True
            message = payload.get("message")
            if isinstance(message, dict):
                if isinstance(message.get("model"), str):
                    model = message["model"]
                if isinstance(message.get("usage"), dict):
                    start_usage = _deep_copy_dict(message["usage"])
            elif isinstance(payload.get("usage"), dict):
                start_usage = _deep_copy_dict(payload["usage"])
        elif ev_type == "message_delta":
            saw_delta = True
            if isinstance(payload.get("usage"), dict):
                last_delta_usage = _deep_copy_dict(payload["usage"])
            else:
                last_delta_usage = {}
        elif ev_type == "content_block_delta":
            delta = payload.get("delta")
            if (
                isinstance(delta, dict)
                and delta.get("type") == "text_delta"
                and isinstance(delta.get("text"), str)
            ):
                text_parts.append(delta["text"])

    broken = not (stream_complete and saw_start and saw_delta)
    if broken or start_usage is None or last_delta_usage is None:
        return SSEParseResult(
            usage=None,
            model=model,
            broken_before_message_delta=broken,
            text_output="".join(text_parts),
        )

    merged = _deep_copy_dict(start_usage)
    # Output fields must come from the last message_delta, never from message_start.
    _delete_nested(merged, prices.output_field)
    for cat in prices.other:
        if cat.kind == "output":
            _delete_nested(merged, cat.usage_field)
    _deep_merge_into(merged, last_delta_usage)
    return SSEParseResult(
        usage=merged,
        model=model,
        broken_before_message_delta=False,
        text_output="".join(text_parts),
    )


def load_credential_file(path: Path) -> str:
    """Read credential from a regular 0600 file owned by the current user (plan2:D-105)."""
    fd = os.open(os.fsencode(str(path)), os.O_RDONLY | os.O_NOFOLLOW)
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
    arm_run_id: str
    attempt_no: int
    part: str | None
    reserve_u: int
    is_canary: bool


@dataclass(frozen=True)
class PreForwardDecision:
    allowed: bool
    http_status: int = 429
    reason: str = ""
    layers_hit: tuple[int, ...] = ()
    token: Any = None


class DispatchGate(Protocol):
    """Hook implemented by the hard-stop ledger to gate and record dispatches."""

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
    upstream_timeout_secs: float = 120.0
    default_arm_run_id: str = "0" * 32
    default_part: str | None = None
    dispatch_gate: DispatchGate | None = None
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
    token_cap_exceeded: bool = False
    truncation_reason: str = "none"
    y_forced: int | None = None
    canary_oversize: bool = False
    models_seen: list[str] = field(default_factory=list)
    sessions_ms: list[tuple[int, int]] = field(default_factory=list)
    active_session_start_ms: int | None = None
    escalations: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True)
class EgressEvent:
    host: str
    port: int
    allowed: bool
    is_model_endpoint: bool
    credential_injected: bool


class MeteringProxyServer:
    """Loopback HTTP metering proxy for model and allowlisted egress requests."""

    def __init__(self, config: MeteringProxyConfig) -> None:
        self.config = config
        self.bind_host = _validate_loopback_bind(config.bind_host)
        if not _is_nonneg_int(config.profile_max_output_tokens):
            raise ValueError("profile_max_output_tokens must be a non-negative integer")
        if not _is_pos_int(config.wall_clock_limit_ms):
            raise ValueError("wall_clock_limit_ms must be a positive integer")

        self._model_scheme, self._model_host, self._model_port, self._model_path = (
            _parse_http_url(config.model_endpoint)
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
        self._arms: dict[str, ArmMeteringState] = {}
        self._egress_log: list[EgressEvent] = []
        self._disallowed_egress_attempts = 0
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    def _is_allowlisted(self, host: str, port: int) -> bool:
        return host in self._allow_hosts or _host_port_label(host, port) in self._allow_host_ports

    def _is_model_endpoint(self, scheme: str, host: str, port: int) -> bool:
        return (
            scheme == self._model_scheme
            and host == self._model_host
            and port == self._model_port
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

    def arm_state(self, arm_run_id: str) -> ArmMeteringState:
        with self._lock:
            state = self._get_or_create_arm_locked(arm_run_id)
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
                token_cap_exceeded=state.token_cap_exceeded,
                truncation_reason=state.truncation_reason,
                y_forced=state.y_forced,
                canary_oversize=state.canary_oversize,
                models_seen=list(state.models_seen),
                sessions_ms=list(state.sessions_ms),
                active_session_start_ms=state.active_session_start_ms,
                escalations=list(state.escalations),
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

    def start_session(self, arm_run_id: str, start_ms: int | None = None) -> int:
        """Mark the start of an active executor session for live wall-clock tracking."""
        now = self.config.clock_ms() if start_ms is None else start_ms
        if not _is_nonneg_int(now):
            raise ValueError("start_ms must be a non-negative integer")
        with self._lock:
            state = self._get_or_create_arm_locked(arm_run_id)
            if state.active_session_start_ms is not None:
                raise ValueError(f"session already active for {arm_run_id}")
            state.active_session_start_ms = now
        return now

    def end_session(self, arm_run_id: str, exit_ms: int | None = None) -> dict[str, Any]:
        """Close the active executor session and record its duration."""
        now = self.config.clock_ms() if exit_ms is None else exit_ms
        if not _is_nonneg_int(now):
            raise ValueError("exit_ms must be a non-negative integer")
        with self._lock:
            state = self._get_or_create_arm_locked(arm_run_id)
            if state.active_session_start_ms is None:
                raise ValueError(f"no active session for {arm_run_id}")
            start_ms = state.active_session_start_ms
            updated = [*state.sessions_ms, (start_ms, now)]
            summary = evaluate_wall_clock(updated, limit_ms=self.config.wall_clock_limit_ms)
            state.sessions_ms = updated
            state.active_session_start_ms = None
            if summary["truncated_wall_clock"] and state.truncation_reason == "none":
                state.truncation_reason = "truncated_wall_clock"
                state.y_forced = 0
            return summary

    def record_session(self, arm_run_id: str, start_ms: int, exit_ms: int) -> dict[str, Any]:
        """Record one completed executor session and update wall-clock truncation."""
        with self._lock:
            state = self._get_or_create_arm_locked(arm_run_id)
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

    def start(self) -> None:
        if self._server is not None:
            return
        proxy = self

        class _ProxyHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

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
                proxy._write_json(self, 403, {"error": "connect_tunnel_forbidden"})

            def _handle_any(self) -> None:
                proxy._handle_request(self)

            do_GET = _handle_any
            do_POST = _handle_any
            do_PUT = _handle_any
            do_DELETE = _handle_any
            do_PATCH = _handle_any
            do_HEAD = _handle_any

        server = ThreadingHTTPServer((self.bind_host, self.config.bind_port), _ProxyHandler)
        self._server = server
        self.port = int(server.server_address[1])
        self._thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self._thread.start()

    def close(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    @staticmethod
    def _write_json(
        handler: BaseHTTPRequestHandler, status: int, payload: Mapping[str, Any]
    ) -> None:
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    def _resolve_target(
        self, handler: BaseHTTPRequestHandler
    ) -> tuple[str, str, int, str]:
        override = handler.headers.get("X-RSIA-Target-Url")
        if override:
            return _parse_http_url(override.strip())
        if handler.path.startswith(("http://", "https://")):
            return _parse_http_url(handler.path)
        req_path = handler.path or self._model_path
        return self._model_scheme, self._model_host, self._model_port, req_path

    def _parse_request_context(
        self, handler: BaseHTTPRequestHandler
    ) -> tuple[str, int, str | None]:
        arm_run_id = (
            handler.headers.get("X-RSIA-Arm-Run-Id") or self.config.default_arm_run_id
        ).strip()
        raw_attempt = handler.headers.get("X-RSIA-Attempt-No", "0").strip()
        try:
            attempt_no = int(raw_attempt)
        except ValueError as exc:
            raise ValueError("invalid X-RSIA-Attempt-No") from exc
        if attempt_no < 0:
            raise ValueError("X-RSIA-Attempt-No must be non-negative")
        raw_part = handler.headers.get("X-RSIA-Part")
        if raw_part is None:
            part = self.config.default_part
        else:
            stripped = raw_part.strip()
            part = stripped if stripped else None
        if part is not None and part not in VALID_PARTS:
            raise ValueError(f"invalid part: {part!r}")
        return arm_run_id, attempt_no, part

    def _read_request_body(self, handler: BaseHTTPRequestHandler) -> bytes:
        transfer_encoding = (handler.headers.get("Transfer-Encoding") or "").strip().lower()
        if transfer_encoding:
            if transfer_encoding != "chunked":
                raise ValueError(f"unsupported Transfer-Encoding: {transfer_encoding!r}")
            chunks: list[bytes] = []
            while True:
                size_line = handler.rfile.readline()
                if not size_line:
                    raise ValueError("truncated chunked body")
                size_str = size_line.split(b";", 1)[0].strip()
                try:
                    chunk_size = int(size_str, 16)
                except ValueError as exc:
                    raise ValueError("invalid chunk size") from exc
                if chunk_size < 0:
                    raise ValueError("negative chunk size")
                if chunk_size == 0:
                    while True:
                        trailer = handler.rfile.readline()
                        if trailer in (b"\r\n", b"\n", b""):
                            break
                    break
                data = handler.rfile.read(chunk_size)
                if len(data) != chunk_size:
                    raise ValueError("truncated chunk data")
                crlf = handler.rfile.readline()
                if crlf not in (b"\r\n", b"\n"):
                    raise ValueError("missing chunk terminator")
                chunks.append(data)
            return b"".join(chunks)

        raw_len = handler.headers.get("Content-Length")
        if raw_len is None:
            return b""
        length = int(raw_len)
        if length < 0:
            raise ValueError("negative Content-Length")
        return handler.rfile.read(length) if length > 0 else b""

    def _forward_headers(
        self, handler: BaseHTTPRequestHandler, *, inject_credential: bool
    ) -> dict[str, str]:
        headers: dict[str, str] = {}
        cred_header_lower = self.config.credential_header.lower()
        for key, value in handler.headers.items():
            lower = key.lower()
            if lower in _HOP_BY_HOP_HEADERS or lower.startswith("x-rsia-"):
                continue
            if not inject_credential and (lower in _AUTH_HEADERS or lower == cred_header_lower):
                continue
            if inject_credential and lower == cred_header_lower:
                continue
            headers[key] = value
        if inject_credential and self._credential is not None:
            headers[self.config.credential_header] = (
                self.config.credential_prefix + self._credential
            )
        return headers

    def _open_connection(self, scheme: str, host: str, port: int) -> http.client.HTTPConnection:
        if scheme == "https":
            return http.client.HTTPSConnection(
                host, port, timeout=self.config.upstream_timeout_secs
            )
        return http.client.HTTPConnection(
            host, port, timeout=self.config.upstream_timeout_secs
        )

    def _handle_request(self, handler: BaseHTTPRequestHandler) -> None:
        try:
            scheme, host, port, path = self._resolve_target(handler)
            raw_body = self._read_request_body(handler)
        except ValueError as exc:
            self._write_json(handler, 400, {"error": "invalid_request", "detail": str(exc)})
            return

        if not self._is_allowlisted(host, port):
            with self._lock:
                self._disallowed_egress_attempts += 1
                self._egress_log.append(EgressEvent(host, port, False, False, False))
            self._write_json(handler, 403, {"error": "host_not_allowlisted"})
            return

        is_model = self._is_model_endpoint(scheme, host, port)
        if not is_model:
            self._forward_non_model(handler, scheme, host, port, path, raw_body)
            return

        self._forward_model(handler, scheme, host, port, path, raw_body)

    def _forward_non_model(
        self,
        handler: BaseHTTPRequestHandler,
        scheme: str,
        host: str,
        port: int,
        path: str,
        raw_body: bytes,
    ) -> None:
        with self._lock:
            self._egress_log.append(EgressEvent(host, port, True, False, False))
        out_headers = self._forward_headers(handler, inject_credential=False)
        if raw_body:
            out_headers["Content-Length"] = str(len(raw_body))
        conn = self._open_connection(scheme, host, port)
        try:
            conn.request(handler.command, path, body=raw_body, headers=out_headers)
            resp = conn.getresponse()
            resp_body = resp.read()
            handler.send_response(resp.status)
            for k, v in resp.getheaders():
                if k.lower() not in _HOP_BY_HOP_HEADERS:
                    handler.send_header(k, v)
            handler.send_header("Content-Length", str(len(resp_body)))
            handler.end_headers()
            handler.wfile.write(resp_body)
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
        try:
            arm_run_id, attempt_no, part = self._parse_request_context(handler)
        except ValueError as exc:
            self._write_json(handler, 400, {"error": "invalid_context", "detail": str(exc)})
            return

        # Enforce arm-level truncation already triggered (live wall clock or pilot cap).
        with self._lock:
            arm = self._get_or_create_arm_locked(arm_run_id)
            self._check_live_wall_clock_locked(arm)
            if arm.truncation_reason in ("truncated_wall_clock", "truncated_pilot"):
                reason = arm.truncation_reason
                self._write_json(handler, 429, {"error": reason})
                return

        is_canary = part == "canary"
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
                )
                return
            reserve_u = decision.reserve_micros
        else:
            try:
                declared_max_out = extract_declared_max_out(raw_body)
            except ValueError as exc:
                self._write_json(
                    handler, 400, {"error": "invalid_request_body", "detail": str(exc)}
                )
                return
            reserve_u = compute_general_reserve(
                self.config.prices,
                len(raw_body),
                declared_max_out,
                self.config.profile_max_output_tokens,
                margin_bytes=self.config.margin_bytes,
            )

        ctx = PreForwardContext(
            arm_run_id=arm_run_id,
            attempt_no=attempt_no,
            part=part,
            reserve_u=reserve_u,
            is_canary=is_canary,
        )
        gate = self.config.dispatch_gate
        gate_token: Any = None
        if gate is not None:
            gate_decision = gate.before_forward(ctx)
            if not gate_decision.allowed:
                if 3 in gate_decision.layers_hit:
                    with self._lock:
                        arm = self._get_or_create_arm_locked(arm_run_id)
                        if arm.truncation_reason == "none":
                            arm.truncation_reason = "truncated_cost_cap"
                            arm.y_forced = 0
                self._write_json(
                    handler,
                    gate_decision.http_status,
                    {
                        "error": gate_decision.reason or "dispatch_refused",
                        "layers_hit": list(gate_decision.layers_hit),
                    },
                )
                return
            gate_token = gate_decision.token

        with self._lock:
            self._egress_log.append(
                EgressEvent(host, port, True, True, self._credential is not None)
            )

        out_headers = self._forward_headers(handler, inject_credential=True)
        out_headers["Content-Length"] = str(len(raw_body))

        conn = self._open_connection(scheme, host, port)
        try:
            conn.request(handler.command, path, body=raw_body, headers=out_headers)
            resp = conn.getresponse()
            status = resp.status
            resp_headers = resp.getheaders()
            content_type = (resp.getheader("Content-Type") or "").lower()
            is_sse = content_type.startswith("text/event-stream")

            chunks: list[bytes] = []
            stream_complete = True
            try:
                while True:
                    chunk = resp.read(16_384)
                    if not chunk:
                        break
                    chunks.append(chunk)
            except (http.client.IncompleteRead, OSError) as exc:
                if isinstance(exc, http.client.IncompleteRead) and exc.partial:
                    chunks.append(exc.partial)
                stream_complete = False
            resp_body = b"".join(chunks)
        except (http.client.HTTPException, OSError):
            with self._lock:
                arm = self._get_or_create_arm_locked(arm_run_id)
                arm.reserve_settled_usd_micros += reserve_u
            if gate is not None:
                gate.after_settle(
                    ctx,
                    gate_token,
                    settled_usd_micros=reserve_u,
                    settled_by="reserve",
                    terminal_reason="no_response",
                )
            self._write_json(handler, 502, {"error": "upstream_no_response"})
            return
        finally:
            conn.close()

        # Extract usage and model from SSE or JSON response body.
        usage: Mapping[str, Any] | None = None
        model_seen: str | None = None
        broken_sse = False
        if 200 <= status < 300:
            if is_sse:
                sse = parse_sse_usage(
                    resp_body, self.config.prices, stream_complete=stream_complete
                )
                usage = sse.usage
                model_seen = sse.model
                broken_sse = sse.broken_before_message_delta
            elif stream_complete:
                try:
                    parsed_resp = _strict_json_loads(resp_body)
                except ValueError:
                    parsed_resp = None
                if isinstance(parsed_resp, dict):
                    if isinstance(parsed_resp.get("model"), str):
                        model_seen = parsed_resp["model"]
                    raw_usage = parsed_resp.get("usage")
                    if isinstance(raw_usage, dict):
                        usage = raw_usage
            else:
                broken_sse = True

        settlement = settle_response(
            self.config.prices,
            status=status,
            usage=usage,
            reserve_u=reserve_u,
            broken_before_message_delta=broken_sse,
        )

        self._record_settlement(
            arm_run_id=arm_run_id,
            part=part,
            is_canary=is_canary,
            model_seen=model_seen,
            settlement=settlement,
            reserve_u=reserve_u,
        )

        if gate is not None:
            gate.after_settle(
                ctx,
                gate_token,
                settled_usd_micros=settlement.settled,
                settled_by=settlement.settled_by,
                terminal_reason=settlement.terminal_reason,
            )

        handler.send_response(status)
        for k, v in resp_headers:
            if k.lower() not in _HOP_BY_HOP_HEADERS:
                handler.send_header(k, v)
        handler.send_header("Content-Length", str(len(resp_body)))
        handler.end_headers()
        handler.wfile.write(resp_body)

    def _record_settlement(
        self,
        *,
        arm_run_id: str,
        part: str | None,
        is_canary: bool,
        model_seen: str | None,
        settlement: SettlementResult,
        reserve_u: int,
    ) -> None:
        with self._lock:
            arm = self._get_or_create_arm_locked(arm_run_id)
            if model_seen is not None:
                arm.models_seen.append(model_seen)
            if settlement.usage_incomplete:
                arm.usage_incomplete_requests += 1
                arm.reserve_settled_usd_micros += settlement.settled
            elif settlement.terminal_reason == "completed":
                arm.cost_usd_micros += settlement.settled
                arm.input_tokens += settlement.input_tokens
                arm.output_tokens += settlement.output_tokens
                for cat, val in settlement.usage_by_category.items():
                    arm.usage_by_category[cat] = arm.usage_by_category.get(cat, 0) + val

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
