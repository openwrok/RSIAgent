"""Two-arm serial evaluation runner, outcome table writer, canary runner, and checkpoint driver.

Implements:
  - Outcome row and outcome table validation matching
    docs/phase2/norms/n9-evidence-interfaces/schemas/outcome-row.schema.json,
    outcome-row-l1l2.schema.json, gate0-result.schema.json, and
    gate0-caps.schema.json.
  - Safe rsia-checkpoint caller wrapper enforcing:
      1) whole-group/cgroup termination before rollback;
      2) non-zero rollback exit marks workspace unknown and forbids reuse;
      3) rsia-checkpoint stderr is never persisted, returned, or uploaded;
      4) external RSIA_CHECKPOINT_STATE_DIR is cleaned up at run end;
      5) rollback is allowed only on Linux.
  - Canary checkpoint dispatcher reusing canary_probes.py pre-dispatch byte
    checks, exact model matching, verbatim request forwarding, and trimmed
    ASCII whitespace answer comparison.
  - ExposureLedger writer persisting L1/L2 exposure strictly before executor
    launch.
  - Transcript watermark delivery counter for F7 / W5 verification.
  - Serial TwoArmRunner coordinating sandbox preparation, 3-subtask distinct
    executor sessions, memory ingest, worktree-copy grading, wall-clock and
    token/cost hard-stop handling, infra_failure reruns (up to 2), and
    outcomes.jsonl + transcript-manifest persistence.

Python 3.12 standard library only. Covers plan2:P0-5, plan2:D-32, plan2:D-44,
plan2:D-85, plan2:D-96, plan2:D-105, plan2:D-116, plan2:D-121, plan2:RV-98,
plan2:RV-101, plan2:RV-104, plan2:RV-107, and plan2:LC-02a.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
from typing import Any, Callable, Mapping, Sequence
import urllib.error
import urllib.parse
import urllib.request
import uuid

GATE0_RESULT_ENUM = frozenset(
    {
        "pass",
        "fail",
        "invalid",
        "invalid_budget_stopped",
        "exploratory",
        "pilot_only",
    }
)
TRUNCATION_REASONS = frozenset(
    {
        "none",
        "truncated_pilot",
        "truncated_main",
        "truncated_cost_cap",
        "truncated_wall_clock",
    }
)
INVALID_REASONS = frozenset(
    {
        "",
        "infra_failure",
        "model_mismatch",
        "budget_stopped",
    }
)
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
ITEMIZED_BUDGET_LINES = frozenset({"B-01", "B-02", "B-07", "B-09", "B-12"})
VALID_PARTS = frozenset({"smoke", "pilot", "canary", "main", "a0b", "m2", "arms"})
MAX_INFRA_RERUNS = 2
DEFAULT_WALL_CLOCK_LIMIT_MS = 3_600_000
DEFAULT_PILOT_INPUT_CAP = 3_000_000
DEFAULT_PILOT_OUTPUT_CAP = 80_000
CANARY_REPEATS_PER_PROBE = 3
CANARY_MAX_INPUT_TOKENS = 4_000

_HEX40_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_EDGE_WS_RE = re.compile(
    r"^[\t-\r\u001c-\u0020\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]"
    r"|[\t-\r\u001c-\u0020\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]\Z"
)
_OUTCOME_REQUIRED_GATE0 = frozenset(
    {
        "repo",
        "cluster_id",
        "arm",
        "run_index",
        "arm_run_id",
        "y",
        "truncation_reason",
        "token_cap_exceeded",
        "usage_incomplete_requests",
        "over_reserve_requests",
        "unclassified_usage_requests",
        "input_tokens",
        "output_tokens",
        "usage_by_category",
        "cost_usd_micros",
        "latency_ms",
        "invalid_reason",
        "budget_line",
        "part",
        "subtasks",
        "moved_paths",
        "host_config_paths_sha256",
    }
)
_OUTCOME_REQUIRED_L1L2 = _OUTCOME_REQUIRED_GATE0 | frozenset({"candidate_id"})
_SUBTASK_REQUIRED = frozenset({"subtask_id", "passed", "delivered_items", "delivered_bytes"})
_FORBIDDEN_TRANSCRIPT_KEYS = frozenset({"transcript", "transcript_text", "raw_transcript"})
_MEMORY_BLOCK_RE = re.compile(
    r"<rsia_memory_context\b[^>]*>(.*?)</rsia_memory_context>", re.DOTALL
)
_SKILL_BLOCK_RE = re.compile(
    r"<rsia_skills_context\b[^>]*>(.*?)</rsia_skills_context>", re.DOTALL
)
_ITEM_TAG_RE = re.compile(r"<item\b[^>]*>.*?</item>", re.DOTALL)


def _load_sibling(module_name: str, filename: str) -> Any:
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    path = (Path(__file__).resolve().parent / filename).resolve()
    for mod in list(sys.modules.values()):
        mod_file = getattr(mod, "__file__", None)
        if mod_file is not None:
            try:
                if Path(mod_file).resolve() == path:
                    sys.modules[module_name] = mod
                    return mod
            except OSError:
                continue
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    prev, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules[module_name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = prev
    return mod


canary_probes = _load_sibling("rsia_canary_probes", "canary_probes.py")
metering_proxy = _load_sibling("rsia_metering_proxy", "metering_proxy.py")
dispatch_ledger = _load_sibling("rsia_dispatch_ledger", "dispatch_ledger.py")
grader_mod = _load_sibling("rsia_grader", "grader.py")
sandbox_mod = _load_sibling("rsia_sandbox", "sandbox.py")
bwrap_mod = _load_sibling("rsia_bwrap_isolation", "bwrap_isolation.py")
main_dispatch_verify_mod = _load_sibling("rsia_main_dispatch_verify", "main_dispatch_verify.py")

CANARY_OVERSIZE_CODE = canary_probes.OVERSIZE_CODE


def _hard_stop_dispatch_ledger_classes() -> tuple[type, ...]:
    """Return all loaded HardStopDispatchLedger classes from sibling dispatch_ledger.py."""
    target = (Path(__file__).resolve().parent / "dispatch_ledger.py").resolve()
    classes: list[type] = []
    base_cls = getattr(dispatch_ledger, "HardStopDispatchLedger", None)
    if isinstance(base_cls, type):
        classes.append(base_cls)
    for mod in list(sys.modules.values()):
        mod_file = getattr(mod, "__file__", None)
        if not mod_file:
            continue
        try:
            if Path(mod_file).resolve() == target:
                cls = getattr(mod, "HardStopDispatchLedger", None)
                if isinstance(cls, type) and cls not in classes:
                    classes.append(cls)
        except OSError:
            continue
    return tuple(classes)


def make_guarded_dispatch_gate(
    ledger: Any,
    *,
    repo_root: Path,
    expected_main_commit: str,
) -> Any:
    """Wrap a HardStopDispatchLedger in the pre-first-dispatch Git origin/main verification gate."""
    if not isinstance(ledger, _hard_stop_dispatch_ledger_classes()):
        raise TypeError(
            "ledger must be a HardStopDispatchLedger instance; "
            f"got {type(ledger).__name__}"
        )
    return main_dispatch_verify_mod.GuardedDispatchGate(
        ledger,
        repo_root=Path(repo_root),
        expected_main_commit=expected_main_commit,
    )


def make_bound_proxy_factory(
    *,
    model_endpoint: str,
    network_allowlist: Sequence[str],
    prices: Any,
    profile_max_output_tokens: int,
    ledger: Any,
    repo_root: Path,
    expected_main_commit: str,
    expected_model_version: str,
    allowed_request_body_keys: Sequence[str] | frozenset[str],
    allowed_request_headers: Sequence[str] | frozenset[str],
    allowed_tool_types: Sequence[str] | frozenset[str] = (),
    bind_host: str = "127.0.0.1",
    credential_file: Path | None = None,
    credential_header: str = "x-api-key",
    credential_prefix: str = "",
    wall_clock_limit_ms: int = DEFAULT_WALL_CLOCK_LIMIT_MS,
    main_cap_in: int | None = None,
    main_cap_out: int | None = None,
    pilot_cap_in: int = DEFAULT_PILOT_INPUT_CAP,
    pilot_cap_out: int = DEFAULT_PILOT_OUTPUT_CAP,
) -> Callable[[Any], Any]:
    """Build a runner-side factory wrapping ledger in GuardedDispatchGate internally before opening any proxy."""
    guarded_gate = make_guarded_dispatch_gate(
        ledger,
        repo_root=Path(repo_root),
        expected_main_commit=expected_main_commit,
    )
    price_obj = (
        prices
        if isinstance(prices, metering_proxy.PriceSnapshot)
        else metering_proxy.PriceSnapshot.from_dict(prices)
    )
    allowlist_tuple = tuple(network_allowlist)

    def _factory(bound_context: Any) -> Any:
        cfg = metering_proxy.MeteringProxyConfig(
            model_endpoint=model_endpoint,
            network_allowlist=allowlist_tuple,
            prices=price_obj,
            profile_max_output_tokens=profile_max_output_tokens,
            bound_context=bound_context,
            dispatch_gate=guarded_gate,
            expected_model_version=expected_model_version,
            allowed_request_body_keys=allowed_request_body_keys,
            allowed_request_headers=allowed_request_headers,
            allowed_tool_types=allowed_tool_types,
            bind_host=bind_host,
            bind_port=0,
            credential_file=credential_file,
            credential_header=credential_header,
            credential_prefix=credential_prefix,
            wall_clock_limit_ms=wall_clock_limit_ms,
            main_cap_in=main_cap_in,
            main_cap_out=main_cap_out,
            pilot_cap_in=pilot_cap_in,
            pilot_cap_out=pilot_cap_out,
        )
        proxy = metering_proxy.MeteringProxyServer(cfg)
        proxy.start()
        return proxy

    return _factory


def make_verified_bound_proxy_factory(
    *,
    ledger: Any,
    repo_root: Path,
    authorization_file: Path | str,
    model_endpoint: str,
    network_allowlist: Sequence[str],
    prices: Any,
    profile_max_output_tokens: int,
    expected_model_version: str,
    allowed_request_body_keys: Sequence[str] | frozenset[str],
    allowed_request_headers: Sequence[str] | frozenset[str],
    allowed_tool_types: Sequence[str] | frozenset[str] = (),
    bind_host: str = "127.0.0.1",
    credential_file: Path | None = None,
    credential_header: str = "x-api-key",
    credential_prefix: str = "",
    wall_clock_limit_ms: int = DEFAULT_WALL_CLOCK_LIMIT_MS,
    main_cap_in: int | None = None,
    main_cap_out: int | None = None,
    pilot_cap_in: int = DEFAULT_PILOT_INPUT_CAP,
    pilot_cap_out: int = DEFAULT_PILOT_OUTPUT_CAP,
    validator_script: Path | None = None,
    main_ref: str = main_dispatch_verify_mod.MAIN_REF,
    validator_timeout_secs: float = 120.0,
) -> tuple[Callable[[Any], Any], str]:
    """Verify budget authorization online (--verify-git-commit) and construct the bound proxy factory in one step.

    Runs the budget authorization validator with ``--verify-git-commit`` against
    ``main_ref`` (which verifies against GitHub's live ``main`` head and owner
    approval comments), requires ``valid is True`` and ``effective is True`` for
    ``authorization_file``, and passes that exact verified ``main_commit`` SHA to
    ``make_bound_proxy_factory``. Raises ``PreDispatchCheckError`` without
    constructing any gate or proxy on any refusal.
    """
    if not isinstance(ledger, _hard_stop_dispatch_ledger_classes()):
        raise TypeError(
            "ledger must be a HardStopDispatchLedger instance; "
            f"got {type(ledger).__name__}"
        )
    repo_root_path = Path(repo_root).resolve()
    raw_auth = Path(authorization_file)
    if raw_auth.is_absolute():
        try:
            auth_rel = raw_auth.resolve().relative_to(repo_root_path).as_posix()
        except ValueError as exc:
            raise PreDispatchCheckError(
                f"authorization_file {authorization_file!r} is outside repo_root {repo_root_path}"
            ) from exc
    else:
        auth_rel = raw_auth.as_posix().lstrip("./")
    if not auth_rel or ".." in auth_rel.split("/"):
        raise PreDispatchCheckError(f"invalid authorization_file path: {authorization_file!r}")

    validator_path = (
        Path(validator_script).resolve()
        if validator_script is not None
        else (repo_root_path / "scripts" / "validate_budget_authorization.py")
    )
    if not validator_path.is_file():
        raise PreDispatchCheckError(f"budget validator script missing: {validator_path}")

    cmd = [
        sys.executable,
        "-B",
        str(validator_path),
        "--repo-root",
        str(repo_root_path),
        "--verify-git-commit",
        "--main-ref",
        str(main_ref),
        "--commit",
        str(main_ref),
    ]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root_path),
            capture_output=True,
            text=True,
            check=False,
            timeout=float(validator_timeout_secs),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PreDispatchCheckError(f"budget validator failed to run: {exc}") from exc

    if proc.returncode != 0:
        raise PreDispatchCheckError(
            f"budget validator refused authorization {auth_rel!r} (rc={proc.returncode})"
        )
    try:
        report = json.loads(proc.stdout)
    except ValueError as exc:
        raise PreDispatchCheckError(f"budget validator produced invalid JSON: {exc}") from exc
    if not isinstance(report, dict) or report.get("valid") is not True:
        raise PreDispatchCheckError(
            f"budget validator report is not valid for {auth_rel!r}"
        )

    history = report.get("history")
    if not isinstance(history, dict):
        raise PreDispatchCheckError(
            f"budget validator report missing verified history metadata for {auth_rel!r}"
        )
    if history.get("main_ref") != str(main_ref):
        raise PreDispatchCheckError(
            f"budget validator history.main_ref ({history.get('main_ref')!r}) "
            f"does not match {main_ref!r}"
        )
    if history.get("commit_is_main_head") is not True:
        raise PreDispatchCheckError(
            f"budget validator history.commit_is_main_head is not True for {auth_rel!r}"
        )
    if history.get("main_is_github_head") is not True:
        raise PreDispatchCheckError(
            f"budget validator history.main_is_github_head is not True for {auth_rel!r}"
        )
    verified_main_commit = history.get("main_commit")
    if type(verified_main_commit) is not str or _HEX40_RE.fullmatch(verified_main_commit) is None:
        raise PreDispatchCheckError(
            f"budget validator missing 40-char verified history.main_commit for {auth_rel!r}"
        )

    raw_files = report.get("files")
    if not isinstance(raw_files, list):
        raise PreDispatchCheckError("budget validator report missing files list")
    matches = [
        entry
        for entry in raw_files
        if isinstance(entry, dict) and entry.get("path") == auth_rel
    ]
    if len(matches) != 1:
        raise PreDispatchCheckError(
            f"budget validator report must contain exactly 1 entry for {auth_rel!r}, got {len(matches)}"
        )
    entry = matches[0]
    if entry.get("valid") is not True:
        raise PreDispatchCheckError(
            f"authorization {auth_rel!r} is not valid in validator report"
        )
    if entry.get("effective") is not True:
        raise PreDispatchCheckError(
            f"authorization {auth_rel!r} is not effective (effective={entry.get('effective')!r}); "
            "refusing to construct proxy"
        )
    cfg = ledger.config
    if (
        entry.get("budget_line") != cfg.budget_line
        or entry.get("registration_id") != cfg.registration_id
        or entry.get("authorization_seq") != cfg.authorization_seq
        or entry.get("limit_usd_micros") != cfg.limit_total_usd_micros
    ):
        raise PreDispatchCheckError(
            f"authorization {auth_rel!r} metadata does not match ledger config "
            f"({cfg.budget_line}, {cfg.registration_id!r}, seq={cfg.authorization_seq}, "
            f"limit={cfg.limit_total_usd_micros})"
        )

    factory = make_bound_proxy_factory(
        model_endpoint=model_endpoint,
        network_allowlist=network_allowlist,
        prices=prices,
        profile_max_output_tokens=profile_max_output_tokens,
        ledger=ledger,
        repo_root=repo_root_path,
        expected_main_commit=verified_main_commit,
        expected_model_version=expected_model_version,
        allowed_request_body_keys=allowed_request_body_keys,
        allowed_request_headers=allowed_request_headers,
        allowed_tool_types=allowed_tool_types,
        bind_host=bind_host,
        credential_file=credential_file,
        credential_header=credential_header,
        credential_prefix=credential_prefix,
        wall_clock_limit_ms=wall_clock_limit_ms,
        main_cap_in=main_cap_in,
        main_cap_out=main_cap_out,
        pilot_cap_in=pilot_cap_in,
        pilot_cap_out=pilot_cap_out,
    )
    return factory, verified_main_commit


class RunnerError(Exception):
    """Base error for two-arm runner failures."""


class InfraFailureError(RunnerError):
    """Transient infrastructure failure eligible for up to two reruns (plan2:D-44)."""


class CleanupHaltError(InfraFailureError):
    """Unconfirmed grader or sandbox descendant cleanup; halts all subsequent arm runs immediately."""


class ProxyHardStopSignal(RunnerError):
    """Raised by an executor callback when the metering proxy rejects a call with 429."""

    def __init__(self, reason: str, layers_hit: Sequence[int] = ()) -> None:
        super().__init__(reason)
        self.reason = reason
        self.layers_hit = tuple(int(x) for x in layers_hit)


class ModelMismatchError(RunnerError):
    """Raised when an upstream response model field diverges from the registered string."""


class PreDispatchCheckError(RunnerError):
    """Raised when a pre-first-dispatch verification hook refuses execution."""


class RollbackUnsupportedPlatformError(RunnerError):
    """Raised when rsia-checkpoint rollback is requested outside Linux."""


class WorkspaceUnknownError(RunnerError):
    """Raised when rsia-checkpoint rollback exits non-zero and poisons the worktree."""


def _is_nonneg_int(val: Any) -> bool:
    return type(val) is int and val >= 0


def _is_clean_nonempty_str(val: Any) -> bool:
    return type(val) is str and len(val) >= 1 and _EDGE_WS_RE.search(val) is None


def is_valid_gate0_result(value: Any) -> bool:
    """Return True iff value belongs to gate0-result.schema.json enum."""
    return type(value) is str and value in GATE0_RESULT_ENUM


def validate_gate0_caps(doc: Mapping[str, Any]) -> list[str]:
    """Validate an rsia.gate0_caps.v1 payload against gate0-caps.schema.json."""
    errors: list[str] = []
    if not isinstance(doc, Mapping):
        return ["caps document must be a JSON object"]
    expected = {
        "schema",
        "registration_id",
        "cap_in",
        "cap_out",
        "c_cap_usd_micros",
        "pilot_outcomes_sha256",
    }
    if set(doc) != expected:
        errors.append(f"caps keys must be exactly {sorted(expected)}")
        return errors
    if doc["schema"] != "rsia.gate0_caps.v1":
        errors.append("schema must be rsia.gate0_caps.v1")
    if type(doc["registration_id"]) is not str or not doc["registration_id"]:
        errors.append("registration_id must be a non-empty string")
    if not _is_nonneg_int(doc["cap_in"]):
        errors.append("cap_in must be a non-negative integer")
    if not _is_nonneg_int(doc["cap_out"]):
        errors.append("cap_out must be a non-negative integer")
    if not _is_nonneg_int(doc["c_cap_usd_micros"]) or doc["c_cap_usd_micros"] % 100_000 != 0:
        errors.append("c_cap_usd_micros must be a non-negative multiple of 100000")
    if (
        type(doc["pilot_outcomes_sha256"]) is not str
        or _HEX64_RE.fullmatch(doc["pilot_outcomes_sha256"]) is None
    ):
        errors.append("pilot_outcomes_sha256 must be 64 lowercase hex characters")
    return errors


def validate_outcome_row(
    row: Mapping[str, Any],
    *,
    level: str = "gate0",
) -> list[str]:
    """Validate one outcome row against outcome-row(.l1l2).schema.json (plan2:D-116, plan2:RV-101).

    Unknown extra keys are accepted except raw transcript body keys.
    level may be 'gate0', 'l1', 'l2', or 'l1l2'.
    """
    errors: list[str] = []
    if not isinstance(row, Mapping):
        return ["outcome row must be a JSON object"]
    if level not in ("gate0", "l1", "l2", "l1l2"):
        return [f"unknown outcome level: {level!r}"]

    required = _OUTCOME_REQUIRED_GATE0 if level == "gate0" else _OUTCOME_REQUIRED_L1L2
    missing = sorted(required - set(row))
    if missing:
        errors.append(f"missing required keys: {missing}")
        return errors

    forbidden_present = sorted(_FORBIDDEN_TRANSCRIPT_KEYS & set(row))
    if forbidden_present:
        errors.append(f"raw transcript keys forbidden in outcomes.jsonl: {forbidden_present}")

    for field_name in ("repo", "cluster_id", "arm"):
        if not _is_clean_nonempty_str(row[field_name]):
            errors.append(f"{field_name} must be a non-empty string without leading/trailing whitespace")

    if not _is_nonneg_int(row["run_index"]):
        errors.append("run_index must be a non-negative integer")
    if type(row["arm_run_id"]) is not str:
        errors.append("arm_run_id must be a string")

    y = row["y"]
    if y not in (0, 1, None) or type(y) is bool:
        errors.append("y must be 0, 1, or null")

    trunc = row["truncation_reason"]
    if type(trunc) is not str or trunc not in TRUNCATION_REASONS:
        errors.append(f"invalid truncation_reason: {trunc!r}")

    inv = row["invalid_reason"]
    if type(inv) is not str or inv not in INVALID_REASONS:
        errors.append(f"invalid invalid_reason: {inv!r}")

    bl = row["budget_line"]
    if type(bl) is not str or bl not in MONETARY_BUDGET_LINES:
        errors.append(f"invalid budget_line: {bl!r}")

    part = row["part"]
    if part is not None and (type(part) is not str or part not in VALID_PARTS):
        errors.append(f"invalid part: {part!r}")
    if bl in ITEMIZED_BUDGET_LINES:
        if part is None:
            errors.append(f"budget_line {bl} requires non-null part")
    elif bl in MONETARY_BUDGET_LINES:
        if part is not None:
            errors.append(f"non-itemized budget_line {bl} requires null part")

    hsha = row["host_config_paths_sha256"]
    if type(hsha) is not str or _HEX64_RE.fullmatch(hsha) is None:
        errors.append("host_config_paths_sha256 must be 64 lowercase hex characters")

    if level in ("l1", "l2", "l1l2"):
        cid = row["candidate_id"]
        if cid is not None and type(cid) is not str:
            errors.append("candidate_id must be string or null")
        if level == "l1" and (type(cid) is not str or not cid):
            errors.append("l1 outcome rows require non-empty string candidate_id")
        if level == "l2" and cid is not None:
            errors.append("l2 outcome rows require null candidate_id")

    # Nullable metric fields.
    tce = row["token_cap_exceeded"]
    if tce is not None and type(tce) is not bool:
        errors.append("token_cap_exceeded must be boolean or null")

    for int_field in (
        "usage_incomplete_requests",
        "over_reserve_requests",
        "unclassified_usage_requests",
        "input_tokens",
        "output_tokens",
        "cost_usd_micros",
        "latency_ms",
    ):
        val = row[int_field]
        if val is not None and not _is_nonneg_int(val):
            errors.append(f"{int_field} must be non-negative integer or null")

    ubc = row["usage_by_category"]
    if ubc is not None:
        if not isinstance(ubc, Mapping):
            errors.append("usage_by_category must be an object or null")
        else:
            if "input" not in ubc or "output" not in ubc:
                errors.append("usage_by_category must include input and output")
            for k, v in ubc.items():
                if type(k) is not str or not _is_nonneg_int(v):
                    errors.append(f"usage_by_category[{k!r}] must be non-negative integer")

    subtasks = row["subtasks"]
    if subtasks is not None:
        if not isinstance(subtasks, list):
            errors.append("subtasks must be an array or null")
        else:
            for idx, st in enumerate(subtasks):
                if not isinstance(st, Mapping):
                    errors.append(f"subtasks[{idx}] must be an object")
                    continue
                st_missing = sorted(_SUBTASK_REQUIRED - set(st))
                if st_missing:
                    errors.append(f"subtasks[{idx}] missing keys: {st_missing}")
                    continue
                if type(st["subtask_id"]) is not str:
                    errors.append(f"subtasks[{idx}].subtask_id must be string")
                if type(st["passed"]) is not bool:
                    errors.append(f"subtasks[{idx}].passed must be boolean")
                if not _is_nonneg_int(st["delivered_items"]):
                    errors.append(f"subtasks[{idx}].delivered_items must be non-negative integer")
                if not _is_nonneg_int(st["delivered_bytes"]):
                    errors.append(f"subtasks[{idx}].delivered_bytes must be non-negative integer")
                if "spawn_errno_name" in st:
                    sen = st["spawn_errno_name"]
                    if type(sen) is not str:
                        errors.append(f"subtasks[{idx}].spawn_errno_name must be string")
                    elif sen and st["passed"] is not False:
                        errors.append(
                            f"subtasks[{idx}] with non-empty spawn_errno_name must have passed=False"
                        )

    # Cross-field schema allOf constraints.
    if trunc in ("truncated_pilot", "truncated_main", "truncated_cost_cap", "truncated_wall_clock"):
        if y not in (0, None):
            errors.append(f"truncation_reason={trunc} requires y in (0, null)")

    if inv == "":
        for non_null_field in (
            "y",
            "token_cap_exceeded",
            "usage_incomplete_requests",
            "over_reserve_requests",
            "unclassified_usage_requests",
            "input_tokens",
            "output_tokens",
            "usage_by_category",
            "cost_usd_micros",
            "latency_ms",
            "subtasks",
        ):
            if row[non_null_field] is None:
                errors.append(f"valid row requires non-null {non_null_field}")
    elif inv in INVALID_REASONS:
        if y is not None:
            errors.append(f"invalid row ({inv}) requires y=null")

    return errors


def validate_outcome_table(
    rows: Sequence[Mapping[str, Any]],
    *,
    level: str = "gate0",
) -> list[str]:
    """Validate an entire outcome table for row validity, uniqueness, and uniform host_config_paths_sha256."""
    errors: list[str] = []
    seen_keys: set[tuple[Any, ...]] = set()
    shared_sha: str | None = None
    for idx, row in enumerate(rows):
        row_errors = validate_outcome_row(row, level=level)
        for err in row_errors:
            errors.append(f"row[{idx}]: {err}")
        if row_errors:
            continue
        if level == "gate0":
            key: tuple[Any, ...] = (row["cluster_id"], row["arm"], row["run_index"])
        else:
            key = (row["cluster_id"], row["arm"], row["run_index"], row["candidate_id"])
        if key in seen_keys:
            errors.append(f"row[{idx}]: duplicate unique key {key!r}")
        seen_keys.add(key)
        sha = row["host_config_paths_sha256"]
        if shared_sha is None:
            shared_sha = sha
        elif sha != shared_sha:
            errors.append(
                f"row[{idx}]: host_config_paths_sha256 differs across table ({sha} != {shared_sha})"
            )
    return errors


def count_transcript_deliveries(transcript: str) -> tuple[int, int, int]:
    """Count (memory_items, memory_bytes, skill_items) strictly from executor transcript watermarks.

    Never trusts hook-local logs (plan2:D-85, plan2:G0-05).
    """
    mem_items = 0
    mem_bytes = 0
    for match in _MEMORY_BLOCK_RE.finditer(transcript):
        inner = match.group(1)
        items = _ITEM_TAG_RE.findall(inner)
        if items:
            mem_items += len(items)
        elif inner.strip():
            mem_items += 1
        mem_bytes += len(match.group(0).encode("utf-8"))

    skill_items = 0
    for match in _SKILL_BLOCK_RE.finditer(transcript):
        inner = match.group(1)
        items = _ITEM_TAG_RE.findall(inner)
        if items:
            skill_items += len(items)
        elif inner.strip():
            skill_items += 1

    return mem_items, mem_bytes, skill_items


class CheckpointDriver:
    """Safe wrapper around rsia-checkpoint enforcing containment, secrecy, and cleanup rules.

    Rules enforced (plan2:A1-04, plan2:D-37):
      1. Before invoking rollback, kills the entire contained process group / cgroup.
      2. Any non-zero exit from rollback marks the workspace unknown and refuses further calls.
      3. rsia-checkpoint stderr is never returned, persisted, logged, or included in exceptions.
      4. RSIA_CHECKPOINT_STATE_DIR is kept outside the worktree and deleted on cleanup().
      5. rollback is refused on non-Linux platforms without spawning rsia-checkpoint.
    """

    def __init__(
        self,
        *,
        binary: Path,
        worktree_dir: Path,
        state_dir: Path,
        kill_group_fn: Callable[[], None] | None = None,
        cgroup_kill_path: Path | None = None,
        process_group_id: int | None = None,
        platform_name: str | None = None,
        timeout_secs: float = 120.0,
    ) -> None:
        self.binary = Path(binary)
        self.worktree_dir = Path(worktree_dir)
        self.state_dir = Path(state_dir)
        self._kill_group_fn = kill_group_fn
        self._cgroup_kill_path = cgroup_kill_path
        self._process_group_id = process_group_id
        self._platform = platform_name if platform_name is not None else platform.system()
        self._timeout_secs = timeout_secs
        self.workspace_unknown = False
        self._ensure_state_dir_outside_worktree()

    def _ensure_state_dir_outside_worktree(self) -> None:
        wt = self.worktree_dir.resolve()
        st = self.state_dir.resolve()
        if st == wt or wt in st.parents:
            raise RunnerError("checkpoint state_dir must be outside the worktree")

    def __enter__(self) -> CheckpointDriver:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.cleanup()

    def cleanup(self) -> None:
        """Delete the external checkpoint state directory at run end."""
        shutil.rmtree(self.state_dir, ignore_errors=True)

    def _kill_contained_processes(self) -> None:
        killed = False
        if self._kill_group_fn is not None:
            self._kill_group_fn()
            killed = True
        if self._cgroup_kill_path is not None:
            self._cgroup_kill_path.write_text("1\n", encoding="utf-8")
            killed = True
        if self._process_group_id is not None:
            try:
                os.killpg(self._process_group_id, signal.SIGKILL)
            except ProcessLookupError:
                pass
            killed = True
        if not killed:
            raise RunnerError(
                "rollback requires a process-group, cgroup, or container termination handle"
            )

    def _invoke(self, subcommand: str, args: Sequence[str]) -> tuple[int, dict[str, Any]]:
        if self.workspace_unknown:
            raise WorkspaceUnknownError("worktree state is unknown after a failed rollback")
        self.state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state_dir, 0o700)
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "RSIA_CHECKPOINT_STATE_DIR": str(self.state_dir),
        }
        proc = subprocess.run(
            [str(self.binary), subcommand, *args],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,  # Never capture, log, persist, or upload stderr!
            timeout=self._timeout_secs,
            check=False,
        )
        payload: dict[str, Any] = {}
        if proc.stdout:
            try:
                parsed = json.loads(proc.stdout.decode("utf-8"))
                if isinstance(parsed, dict):
                    payload = parsed
            except ValueError:
                payload = {}
        return int(proc.returncode), payload

    def capture_pre(self, *, run_id: str, step_key: str, turn: int) -> dict[str, Any]:
        rc, payload = self._invoke(
            "capture-pre",
            [
                "--worktree",
                str(self.worktree_dir),
                "--run-id",
                run_id,
                "--step-key",
                step_key,
                "--turn",
                str(turn),
            ],
        )
        if rc != 0:
            raise InfraFailureError(f"rsia-checkpoint capture-pre failed with exit code {rc}")
        return payload

    def capture_post(self, *, run_id: str, step_key: str, turn: int) -> dict[str, Any]:
        rc, payload = self._invoke(
            "capture-post",
            [
                "--worktree",
                str(self.worktree_dir),
                "--run-id",
                run_id,
                "--step-key",
                step_key,
                "--turn",
                str(turn),
            ],
        )
        if rc != 0:
            raise InfraFailureError(f"rsia-checkpoint capture-post failed with exit code {rc}")
        return payload

    def diff_verify(
        self,
        *,
        pre_tree: str,
        post_tree: str,
        max_bytes: int | None = None,
        redact_rules: Path | None = None,
    ) -> dict[str, Any]:
        args = [
            "--worktree",
            str(self.worktree_dir),
            "--pre-tree",
            pre_tree,
            "--post-tree",
            post_tree,
        ]
        if max_bytes is not None:
            args.extend(["--max-bytes", str(max_bytes)])
        if redact_rules is not None:
            args.extend(["--redact-rules", str(redact_rules)])
        rc, payload = self._invoke("diff-verify", args)
        if rc != 0:
            raise InfraFailureError(f"rsia-checkpoint diff-verify failed with exit code {rc}")
        return payload

    def rollback(
        self,
        *,
        pre_ref: str,
        expected_post_ref: str,
        expected_index_sha256: str,
        expected_head: str,
        expected_branch: str,
        expected_worktree_state_sha256: str,
    ) -> dict[str, Any]:
        if self._platform != "Linux":
            raise RollbackUnsupportedPlatformError(
                f"rsia-checkpoint rollback is restricted to Linux hosts (current: {self._platform})"
            )
        if self.workspace_unknown:
            raise WorkspaceUnknownError("worktree state is unknown; refusing rollback")
        self._kill_contained_processes()
        rc, payload = self._invoke(
            "rollback",
            [
                "--worktree",
                str(self.worktree_dir),
                "--pre-ref",
                pre_ref,
                "--expected-post-ref",
                expected_post_ref,
                "--expected-index-sha256",
                expected_index_sha256,
                "--expected-head",
                expected_head,
                "--expected-branch",
                expected_branch,
                "--expected-worktree-state-sha256",
                expected_worktree_state_sha256,
            ],
        )
        if rc != 0:
            self.workspace_unknown = True
            raise WorkspaceUnknownError(
                f"rsia-checkpoint rollback exited {rc}; worktree state is unknown and must not be reused"
            )
        return payload


def _extract_response_text(resp_obj: Mapping[str, Any]) -> str:
    content = resp_obj.get("content")
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, Mapping) and type(item.get("text")) is str:
                parts.append(item["text"])
        return "".join(parts)
    if type(content) is str:
        return content
    choices = resp_obj.get("choices")
    if isinstance(choices, list):
        parts = []
        for ch in choices:
            if isinstance(ch, Mapping):
                msg = ch.get("message")
                if isinstance(msg, Mapping) and type(msg.get("content")) is str:
                    parts.append(msg["content"])
        return "".join(parts)
    return ""


def _strip_ascii_ws(text: str) -> str:
    return text.strip(" \t\r\n\x0b\x0c")


def run_canary_checkpoint(
    *,
    probe_set_path: Path,
    expected_probe_set_sha256: str,
    checkpoint_id: int,
    proxy_factory: Callable[[Any], Any],
    model_host: str,
    model_version_string: str,
    budget_line: str,
    registration_id: str | None,
    repeats_per_probe: int = CANARY_REPEATS_PER_PROBE,
    attempt_no: int = 0,
    request_path: str = "/v1/messages",
    pre_first_dispatch_check: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Execute one canary checkpoint (20 probes x 3 repeats) via runner-bound proxies.

    Binds one immutable CallUnitPreimage / BoundDispatchContext per probe repeat
    outside the client (zero X-RSIA-* headers sent). Pre-checks UTF-8 byte length
    before forwarding; oversize bodies refuse with zero upstream dispatch and
    status='canary_oversize' (plan2:RV-98, plan2:D-121).
    """
    raw = probe_set_path.read_bytes()
    actual_sha = canary_probes.probe_set_digest(raw)
    if actual_sha != expected_probe_set_sha256:
        raise RunnerError(
            f"canary probe set sha256 mismatch: {actual_sha} != {expected_probe_set_sha256}"
        )
    doc = json.loads(raw.decode("utf-8"))
    probes = doc.get("probes") if isinstance(doc, Mapping) else None
    if not isinstance(probes, list) or len(probes) != canary_probes.PROBE_COUNT:
        raise RunnerError("invalid canary probe set structure")

    # Pre-dispatch byte check across all probes before sending any paid request.
    oversize_probes = [
        p["probe_id"]
        for p in probes
        if isinstance(p, Mapping)
        and isinstance(p.get("body"), str)
        and canary_probes.probe_body_too_large(p["body"])
    ]
    if oversize_probes:
        return {
            "checkpoint_id": checkpoint_id,
            "status": CANARY_OVERSIZE_CODE,
            "completed": False,
            "oversize_probes": oversize_probes,
            "total_runs": 0,
            "passed_runs": 0,
            "model_mismatch_count": 0,
            "outcomes": [],
        }

    defects = canary_probes.probe_set_defects(raw)
    if defects:
        raise RunnerError(f"invalid canary probe set: {defects[0]}")

    if pre_first_dispatch_check is not None:
        pre_first_dispatch_check()

    canary_part = "canary" if budget_line in ITEMIZED_BUDGET_LINES else None
    outcomes: list[dict[str, Any]] = []
    passed_runs = 0
    model_mismatch_count = 0
    for probe in probes:
        probe_id = probe["probe_id"]
        body_bytes = probe["body"].encode("utf-8")
        expected_answer = probe["answer"]
        for rep in range(repeats_per_probe):
            unit_name = f"cp{checkpoint_id}:{probe_id}:r{rep}"
            preimage = metering_proxy.CallUnitPreimage(
                budget_line=budget_line,
                registration_id=registration_id,
                kind="canary",
                name=unit_name,
                attempt_no=attempt_no,
            )
            bound_ctx = metering_proxy.BoundDispatchContext(
                budget_line=budget_line,
                registration_id=registration_id,
                preimage=preimage,
                part=canary_part,
                attempt_no=attempt_no,
                c_cap_usd_micros=None,
            )
            cu_id = bound_ctx.unit_id
            proxy = proxy_factory(bound_ctx)
            try:
                req = urllib.request.Request(
                    f"{proxy.base_url.rstrip('/')}{request_path}",
                    data=body_bytes,
                    headers={
                        "Host": model_host,
                        "Content-Type": "application/json",
                    },
                    method="POST",
                )
                try:
                    with urllib.request.urlopen(req, timeout=60) as resp:
                        resp_obj = json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as err:
                    err_body = err.read().decode("utf-8", errors="replace")
                    try:
                        err_json = json.loads(err_body)
                    except ValueError:
                        err_json = {}
                    if err.code == 400 and err_json.get("error") == CANARY_OVERSIZE_CODE:
                        return {
                            "checkpoint_id": checkpoint_id,
                            "status": CANARY_OVERSIZE_CODE,
                            "completed": False,
                            "oversize_probes": [probe_id],
                            "total_runs": len(outcomes),
                            "passed_runs": passed_runs,
                            "model_mismatch_count": model_mismatch_count,
                            "outcomes": outcomes,
                        }
                    if err.code == 429:
                        return {
                            "checkpoint_id": checkpoint_id,
                            "status": "budget_stopped",
                            "completed": False,
                            "total_runs": len(outcomes),
                            "passed_runs": passed_runs,
                            "model_mismatch_count": model_mismatch_count,
                            "outcomes": outcomes,
                        }
                    raise InfraFailureError(f"canary request failed with HTTP {err.code}") from err
            finally:
                proxy.close()

            usage = resp_obj.get("usage") if isinstance(resp_obj, Mapping) else None
            in_tok = usage.get("input_tokens") if isinstance(usage, Mapping) else None
            if type(in_tok) is int and in_tok > CANARY_MAX_INPUT_TOKENS:
                return {
                    "checkpoint_id": checkpoint_id,
                    "status": CANARY_OVERSIZE_CODE,
                    "completed": False,
                    "oversize_probes": [probe_id],
                    "total_runs": len(outcomes),
                    "passed_runs": passed_runs,
                    "model_mismatch_count": model_mismatch_count,
                    "outcomes": outcomes,
                }

            model_seen = resp_obj.get("model") if isinstance(resp_obj, Mapping) else None
            model_ok = model_seen == model_version_string
            if not model_ok:
                model_mismatch_count += 1
            text_out = _strip_ascii_ws(_extract_response_text(resp_obj))
            answer_ok = text_out == expected_answer
            if model_ok and answer_ok:
                passed_runs += 1
            outcomes.append(
                {
                    "arm_run_id": cu_id,
                    "budget_line": budget_line,
                    "part": "canary",
                    "probe_id": probe_id,
                    "repeat": rep,
                    "model_ok": model_ok,
                    "passed": bool(model_ok and answer_ok),
                }
            )

    return {
        "checkpoint_id": checkpoint_id,
        "status": "completed",
        "completed": True,
        "total_runs": len(outcomes),
        "passed_runs": passed_runs,
        "model_mismatch_count": model_mismatch_count,
        "outcomes": outcomes,
    }


class ExposureLedger:
    """Append-only L1/L2 exposure ledger persisted strictly before executor launch (plan2:D-41)."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def _load(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        data = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise RunnerError(f"exposure ledger must be a JSON array: {self.path}")
        return data

    def record_before_launch(
        self,
        *,
        cluster_id: str,
        registration_id: str,
        level: str,
        arm: str,
        candidate_id: str | None,
        run_index: int,
        arm_run_id: str,
    ) -> dict[str, Any]:
        if level not in ("gate0", "l1", "l2"):
            raise ValueError("exposure ledger level must be 'gate0', 'l1', or 'l2'")
        entries = self._load()
        entry = {
            "cluster_id": cluster_id,
            "registration_id": registration_id,
            "level": level,
            "arm": arm,
            "candidate_id": candidate_id,
            "run_index": run_index,
            "arm_run_id": arm_run_id,
            "recorded_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        entries.append(entry)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.path.with_suffix(".json.tmp")
        tmp_path.write_text(
            json.dumps(entries, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        with tmp_path.open("rb") as handle:
            os.fsync(handle.fileno())
        os.replace(tmp_path, self.path)
        dir_fd = os.open(os.fsencode(str(self.path.parent)), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        return entry


@dataclass(frozen=True)
class SubtaskSpec:
    subtask_id: str
    prompt: str
    test_command: str | Sequence[str] | None = None
    hidden_test_file: Path | None = None
    hidden_tests_dir: Path | None = None
    answer_file: Path | None = None
    expected_answer_path: Path | None = None
    grader_timeout_secs: float = 600.0


@dataclass(frozen=True)
class ArmRunSpec:
    repo: str
    cluster_id: str
    arm: str
    run_index: int
    repo_source: Path
    base_commit: str
    subtasks: tuple[SubtaskSpec, ...]
    candidate_id: str | None = None


@dataclass(frozen=True)
class ExecutorContext:
    registration_id: str
    cluster_id: str
    arm: str
    run_index: int
    attempt_no: int
    arm_run_id: str
    session_id: str
    subtask: SubtaskSpec
    sandbox: Any
    env: dict[str, str]
    proxy_url: str
    budget_line: str
    part: str | None
    remaining_wall_clock_ms: int
    bwrap_config: Any = None


@dataclass(frozen=True)
class ExecutorSessionResult:
    transcript: str
    elapsed_ms: int | None = None
    hook_reported_items: int | None = None
    model_mismatch: bool = False


def validate_fixed_executor_argv(
    argv: Sequence[str],
    *,
    eval_root: Path,
    worktree_dir: Path | None = None,
    home_dir: Path | None = None,
    moved_out_dir: Path | None = None,
) -> tuple[str, ...]:
    """Validate that bwrap_executor_argv names a runner-fixed host executable, never a candidate binary."""
    if not isinstance(argv, (list, tuple)) or not argv:
        raise ValueError("bwrap_executor_argv must be a non-empty sequence of strings")
    checked: list[str] = []
    for item in argv:
        if type(item) is not str or not item or "\x00" in item:
            raise ValueError(f"bwrap_executor_argv contains invalid argument: {item!r}")
        if item in sandbox_mod._FORBIDDEN_HOOK_SKIP_FLAGS:
            raise ValueError(f"bwrap_executor_argv must not skip hooks: {item!r}")
        checked.append(item)
    raw_exe = checked[0]
    if not os.path.isabs(raw_exe):
        raise ValueError(f"bwrap_executor_argv[0] must be an absolute path: {raw_exe!r}")
    forbidden_roots: list[Path] = [
        Path(bwrap_mod.CONTAINER_WORKSPACE),
        Path(bwrap_mod.CONTAINER_HOME),
        Path(bwrap_mod.CONTAINER_SOCK_DIR),
        Path("/tmp"),
        Path("/dev/shm"),
        Path(os.path.realpath(eval_root)),
    ]
    for extra in (worktree_dir, home_dir, moved_out_dir):
        if extra is not None:
            forbidden_roots.append(Path(os.path.realpath(extra)))
    for candidate_path in (Path(raw_exe), Path(os.path.realpath(raw_exe))):
        for forb in forbidden_roots:
            if candidate_path == forb or forb in candidate_path.parents or candidate_path in forb.parents:
                raise ValueError(
                    f"bwrap_executor_argv[0] ({raw_exe!r}) must not execute from candidate or staging path ({forb})"
                )
    return tuple(checked)


class TwoArmRunner:
    """Serial two-arm (and multi-arm) evaluation runner producing validated outcomes.jsonl.

    Binds one immutable BoundDispatchContext and starts one dedicated loopback
    MeteringProxyServer per arm run outside the sandbox (zero X-RSIA-* headers).
    """

    def __init__(
        self,
        *,
        registration_id: str,
        level: str,
        eval_root: Path,
        outcomes_path: Path,
        transcript_manifest_path: Path,
        registration_repo_root: Path,
        registration_commit: str,
        shared_host_config_dir: Path,
        expected_hook_config_sha256: str,
        proxy_factory: Callable[[Any], Any],
        arm_loopback_port: int,
        agent_token_source: Path,
        budget_line: str,
        part: str | None,
        price_snapshot: Mapping[str, Any],
        executor_fn: Callable[[ExecutorContext], ExecutorSessionResult],
        host_config_paths_rel_path: str = "governance/host-config-paths.txt",
        c_cap_usd_micros: int | None = None,
        memory_ingest_fn: Callable[[str, str, str, str], None] | None = None,
        exposure_ledger_path: Path | None = None,
        forbidden_arm_names: Sequence[str] = (),
        bait_credential: str | None = None,
        expected_model_version: str | None = None,
        cap_in: int | None = None,
        cap_out: int | None = None,
        pilot_cap_in: int = DEFAULT_PILOT_INPUT_CAP,
        pilot_cap_out: int = DEFAULT_PILOT_OUTPUT_CAP,
        wall_clock_limit_ms: int = DEFAULT_WALL_CLOCK_LIMIT_MS,
        max_infra_reruns: int = MAX_INFRA_RERUNS,
        pre_first_dispatch_check: Callable[[], None] | None = None,
        on_arm_complete: Callable[[dict[str, Any]], bool] | None = None,
        require_bwrap_isolation: bool = False,
        bwrap_path: Path = bwrap_mod.DEFAULT_BWRAP_PATH,
        bwrap_env_record_path: Path | None = None,
        bwrap_forbidden_paths: Sequence[Path] = (),
        bwrap_extra_ro_paths: Sequence[Path] = (),
        bwrap_executor_argv: Sequence[str] | None = None,
    ) -> None:
        if level not in ("gate0", "l1", "l2"):
            raise ValueError(f"unsupported runner level: {level!r}")
        if budget_line not in MONETARY_BUDGET_LINES:
            raise ValueError(f"invalid budget_line: {budget_line!r}")
        if budget_line in ITEMIZED_BUDGET_LINES and part is None:
            raise ValueError(f"budget_line {budget_line} requires non-null part")
        if budget_line not in ITEMIZED_BUDGET_LINES and part is not None:
            raise ValueError(f"non-itemized budget_line {budget_line} requires null part")
        if part == "pilot":
            if c_cap_usd_micros is not None:
                raise ValueError("pilot arm runs must not set c_cap_usd_micros")
        else:
            if not (type(c_cap_usd_micros) is int and c_cap_usd_micros > 0):
                raise ValueError("non-pilot arm runs require positive integer c_cap_usd_micros")

        eval_root_p = Path(eval_root)
        reg_repo_p = Path(registration_repo_root)
        shared_cfg_p = Path(shared_host_config_dir)
        agent_tok_p = Path(agent_token_source)
        for label, path_val in (
            ("eval_root", eval_root_p),
            ("registration_repo_root", reg_repo_p),
            ("shared_host_config_dir", shared_cfg_p),
            ("agent_token_source", agent_tok_p),
        ):
            if not path_val.is_absolute():
                raise ValueError(f"{label} must be an absolute path: {path_val!r}")

        self.registration_id = registration_id
        self.level = level
        self.eval_root = eval_root_p
        self.outcomes_path = Path(outcomes_path)
        self.transcript_manifest_path = Path(transcript_manifest_path)
        self.registration_repo_root = reg_repo_p
        self.registration_commit = str(registration_commit)
        self.host_config_paths_rel_path = str(host_config_paths_rel_path)
        self.shared_host_config_dir = shared_cfg_p
        self.expected_hook_config_sha256 = expected_hook_config_sha256
        self.proxy_factory = proxy_factory
        self.arm_loopback_port = arm_loopback_port
        self.agent_token_source = agent_tok_p
        self.budget_line = budget_line
        self.part = part
        self.c_cap_usd_micros = c_cap_usd_micros
        self.price_snapshot = price_snapshot
        self.executor_fn = executor_fn
        self.memory_ingest_fn = memory_ingest_fn
        self.exposure_ledger = (
            ExposureLedger(exposure_ledger_path) if exposure_ledger_path is not None else None
        )
        self.forbidden_arm_names = tuple(forbidden_arm_names)
        self.bait_credential = bait_credential
        self.expected_model_version = expected_model_version
        self.cap_in = cap_in
        self.cap_out = cap_out
        self.pilot_cap_in = pilot_cap_in
        self.pilot_cap_out = pilot_cap_out
        self.wall_clock_limit_ms = wall_clock_limit_ms
        self.max_infra_reruns = max_infra_reruns
        self.pre_first_dispatch_check = pre_first_dispatch_check
        self.on_arm_complete = on_arm_complete
        self.require_bwrap_isolation = bool(require_bwrap_isolation)
        self.bwrap_path = Path(bwrap_path)
        self.bwrap_env_record_path = (
            Path(bwrap_env_record_path) if bwrap_env_record_path is not None else None
        )
        self.bwrap_forbidden_paths = tuple(Path(p) for p in bwrap_forbidden_paths)
        self.bwrap_extra_ro_paths = tuple(Path(p) for p in bwrap_extra_ro_paths)
        self.bwrap_executor_argv: tuple[str, ...] | None = (
            validate_fixed_executor_argv(bwrap_executor_argv, eval_root=eval_root_p)
            if bwrap_executor_argv is not None
            else None
        )
        self.bwrap_env_record: dict[str, Any] | None = None
        self._first_dispatch_checked = False
        _, self.host_config_paths_sha256 = sandbox_mod.load_host_config_paths_from_git(
            self.registration_repo_root,
            self.registration_commit,
            self.host_config_paths_rel_path,
        )

    def _collect_bwrap_forbidden_path_tokens(self) -> tuple[str, ...]:
        tokens: list[str] = []
        if self.bait_credential:
            tokens.append(str(self.bait_credential))
        try:
            st = os.lstat(self.agent_token_source)
            if stat.S_ISREG(st.st_mode) and st.st_size <= 4096:
                tok = self.agent_token_source.read_text(encoding="utf-8", errors="ignore").strip()
                if tok and tok not in tokens:
                    tokens.append(tok)
        except OSError:
            pass
        return tuple(tokens)

    def build_bwrap_config(
        self,
        sb: Any,
        *,
        extra_env: Mapping[str, str] | None = None,
        timeout_secs: float | None = None,
    ) -> Any:
        """Build a BwrapSandboxConfig with forbidden paths covering moved-out and external secrets."""
        parsed = urllib.parse.urlsplit(str(sb.proxy_url))
        if parsed.port is None:
            raise RunnerError(f"proxy_url missing loopback port: {sb.proxy_url!r}")
        forbidden = (sb.moved_out_dir, *self.bwrap_forbidden_paths)
        default_timeout = min(
            float(bwrap_mod.MAX_SANDBOX_TIMEOUT_SECS),
            max(1.0, self.wall_clock_limit_ms / 1000.0),
        )
        return bwrap_mod.BwrapSandboxConfig(
            worktree_dir=sb.worktree_dir,
            home_dir=sb.home_dir,
            proxy_port=int(parsed.port),
            arm_port=int(sb.arm_loopback_port),
            bwrap_path=self.bwrap_path,
            ro_bind_paths=self.bwrap_extra_ro_paths,
            forbidden_paths=forbidden,
            forbidden_ancestors=(self.eval_root,),
            forbidden_path_tokens=self._collect_bwrap_forbidden_path_tokens(),
            env=extra_env,
            timeout_secs=float(timeout_secs if timeout_secs is not None else default_timeout),
        )

    def run_in_bwrap(
        self,
        sb: Any,
        *,
        extra_args: Sequence[str] = (),
        extra_env: Mapping[str, str] | None = None,
        timeout_secs: float | None = None,
    ) -> Any:
        """Run the runner-pinned executor inside the Linux bwrap sandbox (never a candidate binary)."""
        if self.bwrap_executor_argv is None:
            raise RunnerError(
                "bwrap_executor_argv must be configured on TwoArmRunner before calling run_in_bwrap"
            )
        try:
            pinned = validate_fixed_executor_argv(
                self.bwrap_executor_argv,
                eval_root=self.eval_root,
                worktree_dir=sb.worktree_dir,
                home_dir=sb.home_dir,
                moved_out_dir=sb.moved_out_dir,
            )
        except ValueError as exc:
            raise RunnerError(str(exc)) from exc
        extra_checked: list[str] = []
        for arg in extra_args:
            if type(arg) is not str or not arg or "\x00" in arg:
                raise RunnerError(f"invalid extra_args item for bwrap executor: {arg!r}")
            if arg in sandbox_mod._FORBIDDEN_HOOK_SKIP_FLAGS:
                raise RunnerError(f"extra_args must not skip hooks: {arg!r}")
            extra_checked.append(arg)
        cfg = self.build_bwrap_config(sb, extra_env=extra_env, timeout_secs=timeout_secs)
        return bwrap_mod.run_in_bwrap_sandbox(cfg, (*pinned, *extra_checked))

    def run_bwrap_session(
        self,
        ctx: ExecutorContext,
        *,
        extra_args: Sequence[str] = (),
        extra_env: Mapping[str, str] | None = None,
    ) -> ExecutorSessionResult:
        """Run one subtask session inside bwrap, treating exit status strictly as self-reported.

        Post-launch outcomes (any non-zero exit code, signal kill, or in-sandbox bridge drop)
        never count as infrastructure failures and never decide task pass/fail; grading comes
        exclusively from the independent worktree grader. BwrapTimeoutError propagates to
        _run_one_attempt as truncated_wall_clock (y = 0) with captured output and duration.
        """
        timeout_secs = min(
            float(bwrap_mod.MAX_SANDBOX_TIMEOUT_SECS),
            max(1.0, ctx.remaining_wall_clock_ms / 1000.0),
        )
        res = self.run_in_bwrap(
            ctx.sandbox,
            extra_args=extra_args,
            extra_env=extra_env,
            timeout_secs=timeout_secs,
        )
        transcript = res.stdout.decode("utf-8", errors="replace")
        return ExecutorSessionResult(transcript=transcript, elapsed_ms=int(res.duration_ms))

    def _run_pre_first_dispatch_once(self) -> None:
        if self._first_dispatch_checked:
            return
        if self.pre_first_dispatch_check is not None:
            try:
                self.pre_first_dispatch_check()
            except Exception as exc:
                raise PreDispatchCheckError(str(exc)) from exc
        self._first_dispatch_checked = True

    def _grade_subtask(
        self,
        worktree_dir: Path,
        subtask: SubtaskSpec,
        *,
        repo_source: Path | str,
        base_commit: str,
    ) -> tuple[bool, str]:
        if subtask.test_command is not None:
            try:
                outcome = grader_mod.grade_worktree_copy(
                    repo_source=repo_source,
                    base_commit=base_commit,
                    worktree_dir=worktree_dir,
                    test_command=subtask.test_command,
                    timeout_secs=subtask.grader_timeout_secs,
                    hidden_test_file=subtask.hidden_test_file,
                    hidden_tests_dir=subtask.hidden_tests_dir,
                )
            except grader_mod.GraderCleanupError as exc:
                raise CleanupHaltError(f"grader cleanup unconfirmed: {exc}") from exc
            except (grader_mod.GraderTimeoutError, grader_mod.GraderError) as exc:
                raise InfraFailureError(f"grader failed: {exc}") from exc
            # Non-empty rejected_reason or spawn_errno_name is always a task failure, never passed or infra_failure.
            rejected_reason = str(getattr(outcome, "rejected_reason", "") or "")
            spawn_errno_name = str(getattr(outcome, "spawn_errno_name", "") or "")
            if rejected_reason or spawn_errno_name:
                return False, spawn_errno_name
            return bool(outcome.passed), ""
        if subtask.answer_file is not None and subtask.expected_answer_path is not None:
            rel_ans = Path(subtask.answer_file)
            if rel_ans.is_absolute() or ".." in rel_ans.parts:
                return False, ""
            actual_path = worktree_dir / rel_ans
            worktree_resolved = worktree_dir.resolve()
            cur = worktree_dir
            for part in rel_ans.parts[:-1]:
                cur = cur / part
                if cur.is_symlink():
                    return False, ""
            if (
                actual_path.parent.resolve() != worktree_resolved
                and worktree_resolved not in actual_path.parent.resolve().parents
            ):
                return False, ""
            try:
                fd = os.open(
                    os.fsencode(str(actual_path)),
                    os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0),
                )
            except OSError:
                return False, ""
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    return False, ""
                with os.fdopen(fd, "rb") as handle:
                    fd = -1
                    actual_bytes = handle.read(1 << 20)
            finally:
                if fd >= 0:
                    os.close(fd)
            expected_bytes = subtask.expected_answer_path.read_bytes()
            return (
                bool(
                    grader_mod.compare_final_line_exact(
                        [actual_bytes.decode("utf-8", errors="replace")],
                        expected_bytes.decode("utf-8", errors="replace"),
                    )
                ),
                "",
            )
        raise InfraFailureError(f"subtask {subtask.subtask_id} has no grader configuration")

    def _zero_usage_by_category(self) -> dict[str, int]:
        out = {"input": 0, "output": 0}
        raw_other = self.price_snapshot.get("other", self.price_snapshot.get("other_categories", ()))
        if isinstance(raw_other, (list, tuple)):
            for item in raw_other:
                if isinstance(item, Mapping) and isinstance(item.get("category"), str):
                    out.setdefault(item["category"], 0)
        return out

    def _extract_proxy_metrics(self, proxy: Any, arm_run_id: str) -> dict[str, Any]:
        st = proxy.arm_state(arm_run_id)
        if st is None:
            return {
                "input_tokens": 0,
                "output_tokens": 0,
                "usage_by_category": self._zero_usage_by_category(),
                "cost_usd_micros": 0,
                "usage_incomplete_requests": 0,
                "over_reserve_requests": 0,
                "unclassified_usage_requests": 0,
                "token_cap_exceeded": False,
                "truncation_reason": "none",
                "models_seen": [],
            }
        if isinstance(st, Mapping):
            return dict(st)
        return {
            "input_tokens": int(getattr(st, "input_tokens", 0)),
            "output_tokens": int(getattr(st, "output_tokens", 0)),
            "usage_by_category": dict(
                getattr(st, "usage_by_category", self._zero_usage_by_category())
            ),
            "cost_usd_micros": int(getattr(st, "cost_usd_micros", 0)),
            "usage_incomplete_requests": int(getattr(st, "usage_incomplete_requests", 0)),
            "over_reserve_requests": int(getattr(st, "over_reserve_requests", 0)),
            "unclassified_usage_requests": int(getattr(st, "unclassified_usage_requests", 0)),
            "token_cap_exceeded": bool(getattr(st, "token_cap_exceeded", False)),
            "truncation_reason": str(getattr(st, "truncation_reason", "none")),
            "models_seen": list(getattr(st, "models_seen", ())),
        }

    def _build_outcome_row(
        self,
        spec: ArmRunSpec,
        *,
        arm_run_id: str,
        y: int | None,
        truncation_reason: str,
        invalid_reason: str,
        moved_paths: Sequence[str],
        latency_ms: int | None,
        subtasks: list[dict[str, Any]] | None,
        metrics: Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        if invalid_reason:
            y = None
        if truncation_reason != "none" and y == 1:
            y = 0

        if metrics is not None:
            in_tok = metrics["input_tokens"]
            out_tok = metrics["output_tokens"]
            ubc = dict(metrics["usage_by_category"])
            cost = metrics["cost_usd_micros"]
            u_inc = metrics["usage_incomplete_requests"]
            over_r = metrics["over_reserve_requests"]
            unclass = metrics["unclassified_usage_requests"]
            tok_cap = bool(metrics["token_cap_exceeded"])
            if self.part == "main":
                if (self.cap_in is not None and in_tok > self.cap_in) or (
                    self.cap_out is not None and out_tok > self.cap_out
                ):
                    tok_cap = True
        else:
            in_tok = None
            out_tok = None
            ubc = None
            cost = None
            u_inc = None
            over_r = None
            unclass = None
            tok_cap = None

        row: dict[str, Any] = {
            "repo": spec.repo,
            "cluster_id": spec.cluster_id,
            "arm": spec.arm,
            "run_index": spec.run_index,
            "arm_run_id": arm_run_id,
            "y": y,
            "truncation_reason": truncation_reason,
            "token_cap_exceeded": tok_cap,
            "usage_incomplete_requests": u_inc,
            "over_reserve_requests": over_r,
            "unclassified_usage_requests": unclass,
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "usage_by_category": ubc,
            "cost_usd_micros": cost,
            "latency_ms": latency_ms,
            "invalid_reason": invalid_reason,
            "budget_line": self.budget_line,
            "part": self.part,
            "subtasks": subtasks,
            "moved_paths": sorted(moved_paths),
            "host_config_paths_sha256": self.host_config_paths_sha256,
        }
        if self.level in ("l1", "l2"):
            row["candidate_id"] = spec.candidate_id
        schema_level = "gate0" if self.level == "gate0" else self.level
        errs = validate_outcome_row(row, level=schema_level)
        if errs:
            raise RunnerError(f"internal outcome row validation failed: {errs}")
        return row

    def _run_one_attempt(
        self, spec: ArmRunSpec, *, attempt_no: int
    ) -> tuple[dict[str, Any], list[dict[str, Any]], bool]:
        """Run one arm attempt on a dedicated runner-bound proxy. Returns (outcome_row, transcript_hashes, budget_stopped)."""
        preimage = metering_proxy.ArmRunPreimage(
            registration_id=self.registration_id,
            cluster_id=spec.cluster_id,
            arm=spec.arm,
            candidate_id=spec.candidate_id if self.level == "l1" else None,
            run_index=spec.run_index,
            attempt_no=attempt_no,
        )
        bound_ctx = metering_proxy.BoundDispatchContext(
            budget_line=self.budget_line,
            registration_id=self.registration_id,
            preimage=preimage,
            part=self.part,
            attempt_no=attempt_no,
            c_cap_usd_micros=self.c_cap_usd_micros,
        )
        arm_run_id = bound_ctx.unit_id
        proxy = self.proxy_factory(bound_ctx)
        try:
            try:
                sb = sandbox_mod.prepare_sandbox(
                    sandbox_mod.SandboxSpec(
                        eval_root=self.eval_root,
                        registration_id=self.registration_id,
                        arm_run_id=arm_run_id,
                        repo_source=spec.repo_source,
                        base_commit=spec.base_commit,
                        registration_repo_root=self.registration_repo_root,
                        registration_commit=self.registration_commit,
                        host_config_paths_rel_path=self.host_config_paths_rel_path,
                        shared_host_config_dir=self.shared_host_config_dir,
                        expected_hook_config_sha256=self.expected_hook_config_sha256,
                        proxy_url=proxy.base_url,
                        arm_loopback_port=self.arm_loopback_port,
                        agent_token_source=self.agent_token_source,
                        forbidden_arm_names=self.forbidden_arm_names,
                        bait_credential=self.bait_credential,
                    )
                )
            except sandbox_mod.SandboxSetupError as exc:
                raise InfraFailureError(f"sandbox setup failed: {exc}") from exc

            # Record exposure strictly BEFORE launching executor (plan2:D-41, plan2:LC-02a).
            if self.exposure_ledger is not None and self.level in ("gate0", "l1", "l2"):
                self.exposure_ledger.record_before_launch(
                    cluster_id=spec.cluster_id,
                    registration_id=self.registration_id,
                    level=self.level,
                    arm=spec.arm,
                    candidate_id=spec.candidate_id,
                    run_index=spec.run_index,
                    arm_run_id=arm_run_id,
                )

            exec_env = sandbox_mod.build_executor_env(sb)
            moved_paths_set: set[str] = set(sb.moved_paths)
            cumulative_exec_ms = 0
            subtask_results: list[dict[str, Any]] = []
            transcript_hashes: list[dict[str, Any]] = []
            truncation_reason = "none"
            invalid_reason = ""
            budget_stopped = False

            for subtask_idx, subtask in enumerate(spec.subtasks):
                remaining_ms = self.wall_clock_limit_ms - cumulative_exec_ms
                if remaining_ms <= 0:
                    truncation_reason = "truncated_wall_clock"
                    break

                # Before starting session 2/3 in a preserved worktree, remove any reappeared host configs.
                if subtask_idx > 0:
                    try:
                        reappeared = sandbox_mod.remove_reappeared_host_configs(sb)
                    except sandbox_mod.SandboxSetupError as exc:
                        raise InfraFailureError(
                            f"failed to remove reappeared host configs before subtask {subtask.subtask_id}: {exc}"
                        ) from exc
                    moved_paths_set.update(reappeared)

                session_id = f"{arm_run_id}-{subtask.subtask_id}-{uuid.uuid4().hex[:8]}"
                bwrap_cfg = (
                    self.build_bwrap_config(sb, timeout_secs=max(1.0, remaining_ms / 1000.0))
                    if self.require_bwrap_isolation
                    else None
                )
                ctx = ExecutorContext(
                    registration_id=self.registration_id,
                    cluster_id=spec.cluster_id,
                    arm=spec.arm,
                    run_index=spec.run_index,
                    attempt_no=attempt_no,
                    arm_run_id=arm_run_id,
                    session_id=session_id,
                    subtask=subtask,
                    sandbox=sb,
                    env=dict(exec_env),
                    proxy_url=proxy.base_url,
                    budget_line=self.budget_line,
                    part=self.part,
                    remaining_wall_clock_ms=remaining_ms,
                    bwrap_config=bwrap_cfg,
                )
                t0 = time.monotonic_ns()
                try:
                    exec_res = self.executor_fn(ctx)
                except bwrap_mod.BwrapCleanupError as exc:
                    # Unconfirmed bwrap cleanup: halt immediately without grading, rollback, or reading worktree.
                    raise CleanupHaltError(f"bwrap cleanup unconfirmed: {exc}") from exc
                except bwrap_mod.BwrapTimeoutError as exc:
                    exc_dur = getattr(exc, "duration_ms", None)
                    elapsed = (
                        int(exc_dur)
                        if isinstance(exc_dur, int) and exc_dur > 0
                        else int((time.monotonic_ns() - t0) // 1_000_000)
                    )
                    cumulative_exec_ms += max(0, elapsed)
                    partial_out = getattr(exc, "stdout", b"")
                    if isinstance(partial_out, (bytes, bytearray)) and partial_out:
                        transcript_hashes.append(
                            {
                                "subtask_id": subtask.subtask_id,
                                "session_id": session_id,
                                "sha256": hashlib.sha256(bytes(partial_out)).hexdigest(),
                                "bytes": len(partial_out),
                            }
                        )
                    truncation_reason = "truncated_wall_clock"
                    break
                except bwrap_mod.BwrapIsolationError as exc:
                    raise InfraFailureError(f"bwrap isolation failed: {exc}") from exc
                except ProxyHardStopSignal as stop_sig:
                    elapsed = (time.monotonic_ns() - t0) // 1_000_000
                    cumulative_exec_ms += int(elapsed)
                    layers = set(stop_sig.layers_hit)
                    if 3 in layers and 1 not in layers and 2 not in layers:
                        truncation_reason = "truncated_cost_cap"
                    elif (
                        "arm_run_cost_cap" in stop_sig.reason
                        or "c_cap" in stop_sig.reason
                    ) and 1 not in layers and 2 not in layers:
                        truncation_reason = "truncated_cost_cap"
                    else:
                        invalid_reason = "budget_stopped"
                        budget_stopped = True
                    break
                except ModelMismatchError:
                    elapsed = (time.monotonic_ns() - t0) // 1_000_000
                    cumulative_exec_ms += int(elapsed)
                    invalid_reason = "model_mismatch"
                    break

                elapsed_ms = (
                    int(exec_res.elapsed_ms)
                    if exec_res.elapsed_ms is not None
                    else int((time.monotonic_ns() - t0) // 1_000_000)
                )
                cumulative_exec_ms += max(0, elapsed_ms)

                transcript_bytes = exec_res.transcript.encode("utf-8")
                transcript_hashes.append(
                    {
                        "subtask_id": subtask.subtask_id,
                        "session_id": session_id,
                        "sha256": hashlib.sha256(transcript_bytes).hexdigest(),
                        "bytes": len(transcript_bytes),
                    }
                )

                # Check model mismatch from executor or proxy state.
                metrics_now = self._extract_proxy_metrics(proxy, arm_run_id)
                if exec_res.model_mismatch or (
                    self.expected_model_version is not None
                    and any(m != self.expected_model_version for m in metrics_now["models_seen"])
                ):
                    invalid_reason = "model_mismatch"
                    break

                # Check wall-clock limit (executor-only cumulative duration).
                if cumulative_exec_ms >= self.wall_clock_limit_ms:
                    truncation_reason = "truncated_wall_clock"
                    break

                # Check proxy-reported truncation (e.g. Layer 3 c_cap or pilot cap).
                if metrics_now["truncation_reason"] != "none":
                    truncation_reason = metrics_now["truncation_reason"]
                    break

                # Check pilot token truncation (plan2:D-66).
                if self.part == "pilot" and (
                    metrics_now["input_tokens"] >= self.pilot_cap_in
                    or metrics_now["output_tokens"] >= self.pilot_cap_out
                ):
                    truncation_reason = "truncated_pilot"
                    break

                # Feed transcript to arm memory module BEFORE grading (grader output never enters memory).
                if self.memory_ingest_fn is not None:
                    self.memory_ingest_fn(
                        spec.arm, arm_run_id, subtask.subtask_id, exec_res.transcript
                    )

                # Grade isolated copy of worktree; grader time is EXCLUDED from executor wall clock.
                passed, spawn_errno_name = self._grade_subtask(
                    sb.worktree_dir,
                    subtask,
                    repo_source=spec.repo_source,
                    base_commit=spec.base_commit,
                )
                deliv_items, deliv_bytes, _ = count_transcript_deliveries(exec_res.transcript)
                st_entry: dict[str, Any] = {
                    "subtask_id": subtask.subtask_id,
                    "passed": bool(passed),
                    "delivered_items": deliv_items,
                    "delivered_bytes": deliv_bytes,
                }
                if spawn_errno_name:
                    st_entry["spawn_errno_name"] = spawn_errno_name
                subtask_results.append(st_entry)
        finally:
            proxy.close()

        # Read final settled proxy metrics strictly after proxy.close() drains in-flight calls.
        metrics_final = self._extract_proxy_metrics(proxy, arm_run_id)
        if not invalid_reason and truncation_reason == "none":
            if metrics_final["truncation_reason"] != "none":
                truncation_reason = metrics_final["truncation_reason"]

        if invalid_reason:
            y_val: int | None = None
        elif truncation_reason != "none":
            y_val = 0
        else:
            # Primary outcome y = 1 iff final (3rd) subtask passed (plan2:D-32).
            y_val = 1 if (subtask_results and subtask_results[-1]["passed"]) else 0

        row = self._build_outcome_row(
            spec,
            arm_run_id=arm_run_id,
            y=y_val,
            truncation_reason=truncation_reason,
            invalid_reason=invalid_reason,
            moved_paths=sorted(moved_paths_set),
            latency_ms=cumulative_exec_ms,
            subtasks=None if invalid_reason else subtask_results,
            metrics=metrics_final,
        )
        return row, transcript_hashes, budget_stopped

    def _append_outcome_row(self, row: Mapping[str, Any]) -> None:
        self.outcomes_path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
        with self.outcomes_path.open("a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())

    def _write_transcript_manifest(self, entries: Sequence[Mapping[str, Any]]) -> None:
        self.transcript_manifest_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema": "rsia.transcript_manifest.v1",
            "registration_id": self.registration_id,
            "entries": list(entries),
        }
        self.transcript_manifest_path.write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    def run_all(self, plan: Sequence[ArmRunSpec]) -> dict[str, Any]:
        """Execute scheduled arm runs strictly serially and persist final outcomes."""
        if self.require_bwrap_isolation:
            rec = bwrap_mod.self_check_bwrap(self.bwrap_path)
            self.bwrap_env_record = rec.to_dict() if hasattr(rec, "to_dict") else dict(rec)
            if self.bwrap_env_record_path is not None:
                self.bwrap_env_record_path.parent.mkdir(parents=True, exist_ok=True)
                self.bwrap_env_record_path.write_text(
                    json.dumps(self.bwrap_env_record, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )

        self._run_pre_first_dispatch_once()
        outcomes: list[dict[str, Any]] = []
        manifest_entries: list[dict[str, Any]] = []
        stopped_reason: str | None = None
        result_label: str | None = None
        halted_unconfirmed_cleanup = False

        for spec in plan:
            final_row: dict[str, Any] | None = None
            final_hashes: list[dict[str, Any]] = []
            budget_stopped = False
            cleanup_halted = False

            for attempt_no in range(self.max_infra_reruns + 1):
                try:
                    row, hashes, budget_stopped = self._run_one_attempt(
                        spec, attempt_no=attempt_no
                    )
                    final_row = row
                    final_hashes = hashes
                    break
                except CleanupHaltError:
                    arm_run_id = dispatch_ledger.derive_arm_run_id(
                        registration_id=self.registration_id,
                        cluster_id=spec.cluster_id,
                        arm=spec.arm,
                        candidate_id=spec.candidate_id if self.level == "l1" else None,
                        run_index=spec.run_index,
                        attempt_no=attempt_no,
                    )
                    final_row = self._build_outcome_row(
                        spec,
                        arm_run_id=arm_run_id,
                        y=None,
                        truncation_reason="none",
                        invalid_reason="infra_failure",
                        moved_paths=(),
                        latency_ms=None,
                        subtasks=None,
                        metrics=None,
                    )
                    final_hashes = []
                    cleanup_halted = True
                    break
                except InfraFailureError:
                    if attempt_no >= self.max_infra_reruns:
                        arm_run_id = dispatch_ledger.derive_arm_run_id(
                            registration_id=self.registration_id,
                            cluster_id=spec.cluster_id,
                            arm=spec.arm,
                            candidate_id=spec.candidate_id if self.level == "l1" else None,
                            run_index=spec.run_index,
                            attempt_no=attempt_no,
                        )
                        final_row = self._build_outcome_row(
                            spec,
                            arm_run_id=arm_run_id,
                            y=None,
                            truncation_reason="none",
                            invalid_reason="infra_failure",
                            moved_paths=(),
                            latency_ms=None,
                            subtasks=None,
                            metrics=None,
                        )
                        final_hashes = []
                        break

            assert final_row is not None
            self._append_outcome_row(final_row)
            outcomes.append(final_row)
            manifest_entries.append(
                {
                    "arm_run_id": final_row["arm_run_id"],
                    "cluster_id": spec.cluster_id,
                    "arm": spec.arm,
                    "run_index": spec.run_index,
                    "subtasks": final_hashes,
                }
            )
            self._write_transcript_manifest(manifest_entries)

            if cleanup_halted:
                halted_unconfirmed_cleanup = True
                stopped_reason = "cleanup_unconfirmed"
                result_label = "invalid"
                break

            if budget_stopped:
                stopped_reason = "budget_stopped"
                result_label = "invalid_budget_stopped"
                break

            if self.on_arm_complete is not None and not self.on_arm_complete(final_row):
                stopped_reason = "callback_stop"
                break

        return {
            "registration_id": self.registration_id,
            "level": self.level,
            "outcomes": outcomes,
            "stopped_reason": stopped_reason,
            "result": result_label,
            "halted_unconfirmed_cleanup": halted_unconfirmed_cleanup,
            "bwrap_env_record": self.bwrap_env_record,
        }
