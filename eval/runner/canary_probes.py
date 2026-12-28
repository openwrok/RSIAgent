"""Checks on Gate 0 canary probes (rsia.canary_probe_set.v1, plan2:RV-98, plan2:D-121).

The registration validator runs them when a registration is checked; the runner
reuses the body size check before it dispatches a probe. A probe body is the
exact request text: it is measured and checked as written, never re-serialized.
Python 3.12 standard library only.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

PROBE_SET_SCHEMA = "rsia.canary_probe_set.v1"
PROBE_SET_FILE = "canary-probes.json"
PROBE_COUNT = 20
MAX_PROBE_BODY_BYTES = 3_900
PROBE_OUTPUT_CAP = 2_000
OVERSIZE_CODE = "canary_oversize"

_PROBE_KEYS = frozenset({"probe_id", "body", "answer"})
_OUTPUT_CAP_KEYS = ("max_tokens", "max_output_tokens", "max_completion_tokens")


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON object key: {key!r}")
        out[key] = value
    return out


def _reject_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant: {token}")


def _loads(text: str) -> Any:
    try:
        return json.loads(
            text, object_pairs_hook=_unique_pairs, parse_constant=_reject_constant
        )
    except RecursionError as exc:
        raise ValueError("JSON is nested too deeply") from exc


def probe_set_digest(raw: bytes) -> str:
    """Digest a registration binds: SHA-256 of the file bytes."""
    return hashlib.sha256(raw).hexdigest()


def probe_body_too_large(body: str) -> bool:
    """True if the body must not be dispatched (``canary_oversize``)."""
    return len(body.encode("utf-8")) > MAX_PROBE_BODY_BYTES


def _has_cache_key(value: Any) -> bool:
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            if any("cache" in key.lower() for key in item):
                return True
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return False


def probe_body_defects(body: str) -> list[str]:
    """Return what is wrong with one request body; empty if it is acceptable."""
    defects: list[str] = []
    if probe_body_too_large(body):
        defects.append(f"body exceeds {MAX_PROBE_BODY_BYTES} bytes")
    try:
        parsed = _loads(body)
    except ValueError as exc:
        return [*defects, f"body is not strict JSON: {exc}"]
    if not isinstance(parsed, dict):
        return [*defects, "body is not a JSON object"]
    if "tools" in parsed or _has_cache_key(parsed):
        defects.append("body carries a cache marker")
    caps = [parsed[key] for key in _OUTPUT_CAP_KEYS if key in parsed]
    if len(caps) != 1 or type(caps[0]) is not int or caps[0] != PROBE_OUTPUT_CAP:
        defects.append(
            f"body needs exactly one of {', '.join(_OUTPUT_CAP_KEYS)} "
            f"equal to {PROBE_OUTPUT_CAP}"
        )
    return defects


def _is_text(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def probe_set_defects(raw: bytes) -> list[str]:
    """Return what is wrong with a probe set file; empty if it is acceptable."""
    try:
        doc = _loads(raw.decode("utf-8"))
    except ValueError as exc:
        return [f"not strict UTF-8 JSON: {exc}"]
    if (
        not isinstance(doc, dict)
        or set(doc) != {"schema", "probes"}
        or doc["schema"] != PROBE_SET_SCHEMA
        or not isinstance(doc["probes"], list)
    ):
        return [f"must be exactly {{schema: {PROBE_SET_SCHEMA!r}, probes: [...]}}"]
    defects: list[str] = []
    if len(doc["probes"]) != PROBE_COUNT:
        defects.append(f"needs exactly {PROBE_COUNT} probes, has {len(doc['probes'])}")
    seen: set[str] = set()
    for index, probe in enumerate(doc["probes"]):
        where = f"probes[{index}]"
        if (
            not isinstance(probe, dict)
            or set(probe) != _PROBE_KEYS
            or not all(_is_text(value) for value in probe.values())
        ):
            defects.append(
                f"{where} needs exactly the non-empty strings probe_id, body, answer"
            )
            continue
        if probe["probe_id"] in seen:
            defects.append(f"{where} repeats probe_id {probe['probe_id']!r}")
        seen.add(probe["probe_id"])
        defects.extend(f"{where} {d}" for d in probe_body_defects(probe["body"]))
    return defects
