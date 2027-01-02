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

import contextlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
import fcntl
from fractions import Fraction
import hashlib
import hmac
import importlib
import importlib.util
import json
import logging
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import threading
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
MAX_GRADER_RETRIES = 2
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
WATERMARK_PREFIX = "rsia-derived:"
_WATERMARK_ALLOWED_TAGS = frozenset(
    {"rsia_memory_context", "rsia_skill_context", "rsia_notice"}
)
_LOWER_HEX_CHARS = frozenset("0123456789abcdef")
_ITEM_TAG_RE = re.compile(r"<item\b[^>]*>.*?</item>", re.DOTALL)
_NO_ENV_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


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


def _load_rsia_backend() -> Any:
    """Load canonical eval.memmin.rsia_backend deduplicated by realpath."""
    path = (Path(__file__).resolve().parents[1] / "memmin" / "rsia_backend.py").resolve()
    target = os.path.realpath(str(path))
    for mod in list(sys.modules.values()):
        ef = getattr(mod, "__file__", None)
        if ef and os.path.realpath(ef) == target:
            return mod
    repo_root = str(Path(__file__).resolve().parents[2])
    added = False
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
        added = True
    prev, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        return importlib.import_module("eval.memmin.rsia_backend")
    finally:
        sys.dont_write_bytecode = prev
        if added and repo_root in sys.path:
            sys.path.remove(repo_root)


_LOGGER = logging.getLogger(__name__)


def _active_rsia_backend() -> Any:
    candidate = sys.modules.get("eval.memmin.rsia_backend")
    if candidate is not None:
        return candidate
    return rsia_backend_mod


canary_probes = _load_sibling("rsia_canary_probes", "canary_probes.py")
metering_proxy = _load_sibling("rsia_metering_proxy", "metering_proxy.py")
dispatch_ledger = _load_sibling("rsia_dispatch_ledger", "dispatch_ledger.py")
grader_mod = _load_sibling("rsia_grader", "grader.py")
sandbox_mod = _load_sibling("rsia_sandbox", "sandbox.py")
bwrap_mod = _load_sibling("rsia_bwrap_isolation", "bwrap_isolation.py")
main_dispatch_verify_mod = _load_sibling("rsia_main_dispatch_verify", "main_dispatch_verify.py")
rsia_backend_mod = _load_rsia_backend()

CANARY_OVERSIZE_CODE = canary_probes.OVERSIZE_CODE
_OUTCOMES_LOCK_GUARD = threading.Lock()
_HELD_OUTCOMES_LOCKS: set[str] = set()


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


def _dispatch_ledger_error_classes() -> tuple[type[BaseException], ...]:
    """Return all loaded LedgerError classes from sibling dispatch_ledger.py."""
    target = (Path(__file__).resolve().parent / "dispatch_ledger.py").resolve()
    classes: list[type[BaseException]] = []
    base_cls = getattr(dispatch_ledger, "LedgerError", None)
    if isinstance(base_cls, type) and issubclass(base_cls, BaseException):
        classes.append(base_cls)
    for mod in list(sys.modules.values()):
        mod_file = getattr(mod, "__file__", None)
        if not mod_file:
            continue
        try:
            if Path(mod_file).resolve() == target:
                cls = getattr(mod, "LedgerError", None)
                if (
                    isinstance(cls, type)
                    and issubclass(cls, BaseException)
                    and cls not in classes
                ):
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
    lcfg = getattr(ledger, "config", None)
    l_root = getattr(lcfg, "ledger_root", None)
    if isinstance(l_root, Path):
        fixed_ledger_root = dispatch_ledger.FIXED_LEDGER_ROOT
        try:
            l_resolved = l_root.resolve()
            f_resolved = fixed_ledger_root.resolve()
        except (OSError, RuntimeError):
            l_resolved = l_root
            f_resolved = fixed_ledger_root
        if any(
            l_resolved == cand or cand in l_resolved.parents or l_resolved in cand.parents
            for cand in (f_resolved, fixed_ledger_root)
        ):
            try:
                dispatch_ledger.verify_local_init_marker_for_ledger(ledger)
            except (*_dispatch_ledger_error_classes(), ValueError) as exc:
                raise PreDispatchCheckError(str(exc)) from exc
    return main_dispatch_verify_mod.GuardedDispatchGate(
        ledger,
        repo_root=Path(repo_root),
        expected_main_commit=expected_main_commit,
    )


def _validate_ledger_root_for_endpoint(*, model_endpoint: str, ledger: Any) -> None:
    """Enforce fixed persistent ledger roots for non-loopback runs and prohibit loopback overlap."""
    if not isinstance(ledger, _hard_stop_dispatch_ledger_classes()):
        raise TypeError(
            "ledger must be a HardStopDispatchLedger instance; "
            f"got {type(ledger).__name__}"
        )
    try:
        _scheme, host, _port, _path = metering_proxy._parse_http_url(model_endpoint)
    except ValueError as exc:
        raise PreDispatchCheckError(f"invalid model_endpoint {model_endpoint!r}: {exc}") from exc
    is_loopback = metering_proxy._is_loopback_ip_literal(host)

    lcfg = getattr(ledger, "config", None)
    if lcfg is None:
        raise PreDispatchCheckError("ledger must expose a HardStopConfig via .config")
    l_root = getattr(lcfg, "ledger_root", None)
    if not isinstance(l_root, Path) or not l_root.is_absolute():
        raise PreDispatchCheckError(f"ledger.config.ledger_root must be an absolute Path: {l_root!r}")

    fixed_ledger_root = dispatch_ledger.FIXED_LEDGER_ROOT
    fixed_init_root = dispatch_ledger.FIXED_LEDGER_INIT_ROOT
    if not is_loopback:
        if l_root.is_symlink():
            raise PreDispatchCheckError(
                f"non-loopback ledger_root must not be a symlink: {l_root}"
            )
        try:
            l_root_resolved = l_root.resolve()
        except (OSError, RuntimeError) as exc:
            raise PreDispatchCheckError(f"cannot resolve ledger_root {l_root}: {exc}") from exc
        if l_root_resolved != fixed_ledger_root:
            raise PreDispatchCheckError(
                f"non-loopback runs require ledger_root={fixed_ledger_root}, got {l_root!r}"
            )
        dispatch_ledger.verify_fixed_root_ownership(fixed_ledger_root)
        dispatch_ledger.verify_fixed_root_ownership(fixed_init_root)
        try:
            dispatch_ledger._validate_config_ledger_paths(lcfg)
        except ValueError as exc:
            raise PreDispatchCheckError(str(exc)) from exc
        try:
            dispatch_ledger.verify_local_init_marker_for_ledger(ledger)
        except _dispatch_ledger_error_classes() as exc:
            raise PreDispatchCheckError(str(exc)) from exc
    else:
        try:
            actual_resolved = l_root.resolve()
            fixed_resolved = fixed_ledger_root.resolve()
        except (OSError, RuntimeError) as exc:
            raise PreDispatchCheckError(f"cannot resolve loopback ledger_root {l_root}: {exc}") from exc
        for fixed_cand in (fixed_resolved, fixed_ledger_root):
            if (
                actual_resolved == fixed_cand
                or fixed_cand in actual_resolved.parents
                or actual_resolved in fixed_cand.parents
            ):
                raise PreDispatchCheckError(
                    f"loopback runs must not use or overlap FIXED_LEDGER_ROOT ({fixed_ledger_root}): "
                    f"got {l_root!r}"
                )


def _validate_kernel_handle_strict(kernel_handle: Any) -> Any:
    """Validate that `kernel_handle` is an exact, live, untampered, registered-digest VerifiedKernelHandle."""
    rb = _active_rsia_backend()
    try:
        return rb.verify_registered_kernel_handle(kernel_handle)
    except rb.PaidKernelIdentityError as exc:
        raise PreDispatchCheckError(str(exc)) from exc


def _kernel_handle_prop(kernel_handle: Any, prop_name: str) -> Any:
    """Read a VerifiedKernelHandle property via unbound class descriptor after exact-type check."""
    rb = _active_rsia_backend()
    if type(kernel_handle) is not rb.VerifiedKernelHandle:
        raise PreDispatchCheckError(
            "paid evaluation refused: exact VerifiedKernelHandle instance is required "
            f"(got {type(kernel_handle).__name__})"
        )
    prop = getattr(rb.VerifiedKernelHandle, prop_name)
    return prop.fget(kernel_handle)


class _KernelBoundDispatchGate:
    """DispatchGate wrapper enforcing managed kernel liveness/identity before every forwarded model call.

    Tracks mid-run backend exits per `arm_run_id` so a dead attempt immediately
    stops forwarding (HTTP 503, zero extra upstream calls) while allowing the
    existing `infra_failure` rerun loop to launch a fresh attempt with a new
    `arm_run_id`, PID, and empty DB. Non-exit identity violations (such as
    handle tampering or `/proc/<pid>/exe` mismatch) block all further calls
    immediately.
    """

    def __init__(self, inner_gate: Any, kernel_handle: Any) -> None:
        self._inner_gate = inner_gate
        self._kernel_handle = _validate_kernel_handle_strict(kernel_handle)
        self._lock = threading.Lock()
        self._lost_by_arm_id: dict[str, str] = {}
        self._identity_violation: str | None = None

    @property
    def budget_line(self) -> str:
        return str(self._inner_gate.budget_line)

    @property
    def ledger_instance_id(self) -> str | None:
        return getattr(self._inner_gate, "ledger_instance_id", None)

    def record_kernel_attempt(
        self, *, arm_run_id: str, kernel_binary_sha256: str
    ) -> dict[str, str]:
        return self._inner_gate.record_kernel_attempt(
            arm_run_id=arm_run_id,
            kernel_binary_sha256=kernel_binary_sha256,
        )

    def kernel_attempt_binding(self, arm_run_id: str) -> dict[str, str] | None:
        fn = getattr(self._inner_gate, "kernel_attempt_binding", None)
        if callable(fn):
            return fn(arm_run_id)
        return None

    def recorded_kernel_attempt_ids(self) -> frozenset[str]:
        fn = getattr(self._inner_gate, "recorded_kernel_attempt_ids", None)
        if callable(fn):
            return frozenset(fn())
        return frozenset()

    @property
    def identity_violation(self) -> str | None:
        with self._lock:
            return self._identity_violation

    def lost_reason_for(self, arm_run_id: str) -> str | None:
        with self._lock:
            return self._lost_by_arm_id.get(str(arm_run_id))

    def before_forward(self, ctx: Any) -> Any:
        rb = _active_rsia_backend()
        unit_id = str(
            getattr(ctx, "arm_run_id", None)
            or getattr(getattr(ctx, "bound_context", None), "unit_id", "")
        )
        with self._lock:
            if self._identity_violation is not None:
                return metering_proxy.PreForwardDecision(
                    allowed=False,
                    http_status=503,
                    reason="kernel_identity_violation",
                    layers_hit=(),
                )
            if unit_id and unit_id in self._lost_by_arm_id:
                return metering_proxy.PreForwardDecision(
                    allowed=False,
                    http_status=503,
                    reason="kernel_backend_lost",
                    layers_hit=(),
                )
        try:
            if type(self._kernel_handle) is not rb.VerifiedKernelHandle:
                raise rb.PaidKernelIdentityError(
                    "paid evaluation refused: exact VerifiedKernelHandle instance is required "
                    f"(got {type(self._kernel_handle).__name__})"
                )
            rb.VerifiedKernelHandle.assert_backend_alive(self._kernel_handle)
            # Verify the dispatch ledger has a durable kernel_attempt binding for this arm_run_id
            # matching the active attempt, active ledger_instance_id, and this handle's verified digest.
            kb_fn = getattr(self._inner_gate, "kernel_attempt_binding", None)
            if not unit_id or not callable(kb_fn):
                raise rb.PaidKernelIdentityError(
                    "paid evaluation refused: dispatch gate lacks arm_run_id or kernel_attempt_binding"
                )
            binding = kb_fn(unit_id)
            handle_sha = rb.VerifiedKernelHandle.binary_sha256.fget(self._kernel_handle)
            active_aid = rb.VerifiedKernelHandle.active_arm_run_id.fget(self._kernel_handle)
            led_inst = getattr(self._inner_gate, "ledger_instance_id", None)
            if (
                not isinstance(binding, Mapping)
                or type(binding.get("kernel_binary_sha256")) is not str
                or not hmac.compare_digest(binding["kernel_binary_sha256"], handle_sha)
                or type(led_inst) is not str
                or type(binding.get("ledger_instance_id")) is not str
                or not hmac.compare_digest(binding["ledger_instance_id"], led_inst)
                or type(active_aid) is not str
                or active_aid != unit_id
            ):
                raise rb.PaidKernelIdentityError(
                    f"paid evaluation refused: arm_run_id {unit_id!r} lacks a matching "
                    "active kernel_attempt binding in dispatch ledger"
                )
        except rb.ManagedBackendExitedError as exc:
            with self._lock:
                self._lost_by_arm_id[unit_id or "__unknown__"] = str(exc)
            return metering_proxy.PreForwardDecision(
                allowed=False,
                http_status=503,
                reason="kernel_backend_lost",
                layers_hit=(),
            )
        except rb.PaidKernelIdentityError as exc:
            with self._lock:
                self._identity_violation = str(exc)
            return metering_proxy.PreForwardDecision(
                allowed=False,
                http_status=503,
                reason="kernel_identity_violation",
                layers_hit=(),
            )
        return self._inner_gate.before_forward(ctx)

    def after_settle(self, *args: Any, **kwargs: Any) -> Any:
        return self._inner_gate.after_settle(*args, **kwargs)

    def ledger_stop_snapshot(self) -> tuple[bool, str | None]:
        snap_fn = getattr(self._inner_gate, "ledger_stop_snapshot", None)
        if callable(snap_fn):
            return snap_fn()
        return False, None

    def recorded_arm_run_ids(self) -> Any:
        return self._inner_gate.recorded_arm_run_ids()

    def arm_spend_summary(self, *args: Any, **kwargs: Any) -> Any:
        return self._inner_gate.arm_spend_summary(*args, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner_gate, name)


def _make_bound_proxy_factory(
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
    kernel_handle: Any | None = None,
) -> Callable[[Any], Any]:
    """Module-private factory wrapping ledger in GuardedDispatchGate before opening any proxy."""
    _validate_ledger_root_for_endpoint(model_endpoint=model_endpoint, ledger=ledger)
    _scheme, _host, _port, _path = metering_proxy._parse_http_url(model_endpoint)
    is_loopback = metering_proxy._is_loopback_ip_literal(_host)
    if (not is_loopback) or (kernel_handle is not None):
        _validate_kernel_handle_strict(kernel_handle)
    guarded_gate = make_guarded_dispatch_gate(
        ledger,
        repo_root=Path(repo_root),
        expected_main_commit=expected_main_commit,
    )
    effective_gate: Any = (
        _KernelBoundDispatchGate(guarded_gate, kernel_handle)
        if kernel_handle is not None
        else guarded_gate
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
            dispatch_gate=effective_gate,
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

    _factory.dispatch_gate = effective_gate  # type: ignore[attr-defined]
    _factory.recorded_arm_run_ids = effective_gate.recorded_arm_run_ids  # type: ignore[attr-defined]
    _factory.arm_spend_summary = effective_gate.arm_spend_summary  # type: ignore[attr-defined]
    _factory.record_kernel_attempt = effective_gate.record_kernel_attempt  # type: ignore[attr-defined]
    _factory.kernel_attempt_binding = effective_gate.kernel_attempt_binding  # type: ignore[attr-defined]
    _factory.recorded_kernel_attempt_ids = effective_gate.recorded_kernel_attempt_ids  # type: ignore[attr-defined]
    _factory.ledger_instance_id = effective_gate.ledger_instance_id  # type: ignore[attr-defined]
    _factory.kernel_handle = kernel_handle  # type: ignore[attr-defined]
    _factory.upstream_is_loopback = is_loopback  # type: ignore[attr-defined]
    return _factory


def make_loopback_test_proxy_factory(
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
    kernel_handle: Any | None = None,
) -> Callable[[Any], Any]:
    """Test-only proxy factory strictly restricted to loopback IP model endpoints."""
    _scheme, host, _port, _path = metering_proxy._parse_http_url(model_endpoint)
    if not metering_proxy._is_loopback_ip_literal(host):
        raise ValueError(
            "make_loopback_test_proxy_factory accepts loopback IP endpoints only; "
            f"got {model_endpoint!r}"
        )
    return _make_bound_proxy_factory(
        model_endpoint=model_endpoint,
        network_allowlist=network_allowlist,
        prices=prices,
        profile_max_output_tokens=profile_max_output_tokens,
        ledger=ledger,
        repo_root=repo_root,
        expected_main_commit=expected_main_commit,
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
        kernel_handle=kernel_handle,
    )


def _verify_authorization_online(
    *,
    ledger: Any,
    repo_root_path: Path,
    auth_rel: str,
    validator_path: Path,
    main_ref: str,
    validator_timeout_secs: float,
) -> str:
    """Run the budget authorization validator online (--verify-git-commit) and return verified main_commit."""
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
    return verified_main_commit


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
    kernel_handle: Any | None = None,
) -> tuple[Callable[[Any], Any], str]:
    """Verify budget authorization online (--verify-git-commit) and construct the bound proxy factory in one step.

    Runs the budget authorization validator with ``--verify-git-commit`` against
    ``main_ref`` (which verifies against GitHub's live ``main`` head and owner
    approval comments), requires ``valid is True`` and ``effective is True`` for
    ``authorization_file``, and passes that exact verified ``main_commit`` SHA to
    ``_make_bound_proxy_factory``. Attaches ``reverify_authorization`` so callers
    and ``TwoArmRunner`` re-verify authorization effectiveness before every arm run.
    For non-loopback ``model_endpoint`` values, ``validator_script`` MUST be
    ``None``, ``main_ref`` MUST be the default ``refs/remotes/origin/main``, and
    ``kernel_handle`` MUST be a valid, unclosed, registered-digest
    ``VerifiedKernelHandle``. Raises ``PreDispatchCheckError`` without
    constructing any gate or proxy on refusal.
    """
    if not isinstance(ledger, _hard_stop_dispatch_ledger_classes()):
        raise TypeError(
            "ledger must be a HardStopDispatchLedger instance; "
            f"got {type(ledger).__name__}"
        )
    try:
        _scheme, _host, _port, _path = metering_proxy._parse_http_url(model_endpoint)
    except ValueError as exc:
        raise PreDispatchCheckError(f"invalid model_endpoint {model_endpoint!r}: {exc}") from exc
    is_loopback = metering_proxy._is_loopback_ip_literal(_host)
    if not is_loopback:
        if validator_script is not None:
            raise PreDispatchCheckError(
                "validator_script override is forbidden for non-loopback model_endpoint"
            )
        if main_ref != main_dispatch_verify_mod.MAIN_REF:
            raise PreDispatchCheckError(
                f"main_ref override ({main_ref!r}) is forbidden for non-loopback model_endpoint; "
                f"must equal default {main_dispatch_verify_mod.MAIN_REF!r}"
            )
    _validate_ledger_root_for_endpoint(model_endpoint=model_endpoint, ledger=ledger)
    if (not is_loopback) or (kernel_handle is not None):
        _validate_kernel_handle_strict(kernel_handle)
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
    verified_main_commit = _verify_authorization_online(
        ledger=ledger,
        repo_root_path=repo_root_path,
        auth_rel=auth_rel,
        validator_path=validator_path,
        main_ref=main_ref,
        validator_timeout_secs=validator_timeout_secs,
    )

    factory = _make_bound_proxy_factory(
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
        kernel_handle=kernel_handle,
    )

    def _reverify_authorization() -> str:
        return _verify_authorization_online(
            ledger=ledger,
            repo_root_path=repo_root_path,
            auth_rel=auth_rel,
            validator_path=validator_path,
            main_ref=main_ref,
            validator_timeout_secs=validator_timeout_secs,
        )

    factory.reverify_authorization = _reverify_authorization  # type: ignore[attr-defined]
    return factory, verified_main_commit


class RunnerError(Exception):
    """Base error for two-arm runner failures."""


class InfraFailureError(RunnerError):
    """Transient infrastructure failure eligible for up to two reruns (plan2:D-44)."""


class CleanupHaltError(InfraFailureError):
    """Unconfirmed grader or sandbox descendant cleanup; halts all subsequent arm runs immediately."""


class _GraderRetriesExhaustedError(RunnerError):
    """Internal signal: grader retries on preserved worktree exhausted (no whole-arm rerun)."""


class ProxyHardStopSignal(RunnerError):
    """Optional executor hint when proxy returns 429; authoritative stop classification reads proxy state."""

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

    if "kernel_binary_sha256" in row:
        ksha = row["kernel_binary_sha256"]
        if ksha is not None and (type(ksha) is not str or _HEX64_RE.fullmatch(ksha) is None):
            errors.append("kernel_binary_sha256 must be 64 lowercase hex characters or null")

    if "backend_pid" in row:
        bpid = row["backend_pid"]
        if bpid is not None and (type(bpid) is not int or bpid <= 0):
            errors.append("backend_pid must be a positive integer or null")

    if "endpoint_class" in row:
        ec = row["endpoint_class"]
        if ec not in ("loopback", "non_loopback"):
            errors.append(f"invalid endpoint_class: {ec!r}")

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


def format_watermarked_block(tag_name: str, body: str) -> str:
    """Wrap body in spec watermark block `<tag watermark="rsia-derived:<sha256>">\\n<body>\\n</tag>` (plan2:AM-32)."""
    if tag_name not in _WATERMARK_ALLOWED_TAGS:
        raise ValueError(f"unsupported watermark tag: {tag_name!r}")
    inner = f"\n{body}\n"
    digest = hashlib.sha256(inner.encode("utf-8")).hexdigest()
    return f'<{tag_name} watermark="{WATERMARK_PREFIX}{digest}">{inner}</{tag_name}>'


def iter_valid_watermarked_blocks(text: str, tag_name: str) -> list[tuple[str, str, str]]:
    """Return `(full_block, sha256_hex, inner_text)` for strictly valid watermarked blocks.

    A block is counted only when all three hold (plan2:AM-32, plan2:D-85, plan2:G0-05, plan2:LC-02a):
      1. Opening tag matches `<tag_name watermark="rsia-derived:<64 lowercase hex>">` byte-for-byte.
      2. A matching closing tag `</tag_name>` follows it.
      3. SHA-256 of the exact UTF-8 bytes between `>` and `</tag_name>` equals `<64 lowercase hex>`.
    Blocks failing any condition are ignored (counted as 0).
    """
    if tag_name not in _WATERMARK_ALLOWED_TAGS:
        raise ValueError(f"unsupported watermark tag: {tag_name!r}")
    open_prefix = f'<{tag_name} watermark="{WATERMARK_PREFIX}'
    close_tag = f"</{tag_name}>"
    prefix_len = len(open_prefix)
    close_len = len(close_tag)
    valid: list[tuple[str, str, str]] = []
    pos = 0
    n = len(text)
    while pos < n:
        idx = text.find(open_prefix, pos)
        if idx < 0:
            break
        digest_start = idx + prefix_len
        digest_end = digest_start + 64
        if digest_end + 2 <= n and text[digest_end : digest_end + 2] == '">':
            digest = text[digest_start:digest_end]
            if all(ch in _LOWER_HEX_CHARS for ch in digest):
                body_start = digest_end + 2
                close_idx = text.find(close_tag, body_start)
                if close_idx >= 0:
                    inner = text[body_start:close_idx]
                    actual = hashlib.sha256(inner.encode("utf-8")).hexdigest()
                    if actual == digest:
                        end_idx = close_idx + close_len
                        valid.append((text[idx:end_idx], digest, inner))
                        pos = end_idx
                        continue
        pos = idx + 1
    return valid


def count_transcript_deliveries(transcript: str) -> tuple[int, int, int]:
    """Count (memory_items, memory_bytes, skill_items) strictly from valid transcript watermarks.

    Only blocks with a byte-exact opening tag, matching closing tag, and matching SHA-256
    over all bytes between the opening and closing tags are counted (plan2:AM-32, plan2:D-85,
    plan2:G0-05, plan2:LC-02a). Never trusts hook-local logs.
    """
    mem_items = 0
    mem_bytes = 0
    for _full, _digest, inner in iter_valid_watermarked_blocks(transcript, "rsia_memory_context"):
        items = _ITEM_TAG_RE.findall(inner)
        if items:
            mem_items += len(items)
        elif inner.strip():
            mem_items += 1
        mem_bytes += len(inner.encode("utf-8"))

    skill_items = 0
    for _full, _digest, inner in iter_valid_watermarked_blocks(transcript, "rsia_skill_context"):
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


def _read_proxy_stop_status(proxy: Any, arm_run_id: str) -> dict[str, Any]:
    """Read authoritative stop/refusal state from proxy.dispatch_stop_status(arm_run_id)."""
    status_fn = getattr(proxy, "dispatch_stop_status", None)
    if not callable(status_fn):
        return {"ledger_stopped": False, "stop_reason": None, "gate_refusals": []}
    raw = status_fn(arm_run_id)
    if not isinstance(raw, Mapping):
        raise RunnerError(f"proxy.dispatch_stop_status returned non-mapping: {type(raw).__name__}")
    return {
        "ledger_stopped": bool(raw.get("ledger_stopped", False)),
        "stop_reason": raw.get("stop_reason"),
        "gate_refusals": list(raw.get("gate_refusals") or ()),
    }


def _classify_stop_status(
    stop_status: Mapping[str, Any],
) -> tuple[bool, bool, str | None]:
    """Classify proxy dispatch_stop_status into (budget_stopped, layer3_only_trunc, stop_reason).

    Rules (plan2:D-105, plan2:D-116):
      - ledger_stopped=True OR any dispatch-gate refusal whose layers_hit is not strictly {3}
        (429/403/503/400/409 from gate.before_forward) -> budget_stopped=True.
      - Otherwise, if any gate refusal has layers_hit strictly {3} -> layer3_only_trunc=True.
      - Pre-gate proxy refusals (400 malformed body, 413 oversize, 403 non-allowlisted host,
        503 proxy_closing) are not gate refusals and do not trigger budget_stopped.
    """
    ledger_stopped = bool(stop_status.get("ledger_stopped", False))
    raw_reason = stop_status.get("stop_reason")
    stop_reason = str(raw_reason) if raw_reason else None
    raw_refusals = stop_status.get("gate_refusals") or ()
    has_non_l3_refusal = False
    has_l3_only_refusal = False
    last_non_l3_reason: str | None = None
    for item in raw_refusals:
        if not isinstance(item, Mapping):
            has_non_l3_refusal = True
            continue
        layers = {int(x) for x in (item.get("layers_hit") or ())}
        if layers == {3}:
            has_l3_only_refusal = True
        else:
            has_non_l3_refusal = True
            r_txt = item.get("reason")
            if r_txt:
                last_non_l3_reason = str(r_txt)
    if ledger_stopped or has_non_l3_refusal:
        return True, False, stop_reason or last_non_l3_reason or "budget_stopped"
    if has_l3_only_refusal:
        return False, True, "truncated_cost_cap"
    return False, False, None


def _paths_overlap(path_a: Path, path_b: Path) -> bool:
    """Return True if path_a and path_b are equal or either is an ancestor of the other."""
    variants_a = (Path(os.path.abspath(str(path_a))), Path(os.path.realpath(str(path_a))))
    variants_b = (Path(os.path.abspath(str(path_b))), Path(os.path.realpath(str(path_b))))
    for va in variants_a:
        for vb in variants_b:
            if va == vb or va in vb.parents or vb in va.parents:
                return True
    return False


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
            "stopped_reason": CANARY_OVERSIZE_CODE,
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
            resp_obj: Any = None
            stop_result: dict[str, Any] | None = None
            try:
                pre_stop_st = _read_proxy_stop_status(proxy, cu_id)
                pre_stopped, _, pre_reason = _classify_stop_status(pre_stop_st)
                if pre_stopped:
                    stop_result = {
                        "checkpoint_id": checkpoint_id,
                        "status": "budget_stopped",
                        "completed": False,
                        "stopped_reason": pre_reason or "budget_stopped",
                        "total_runs": len(outcomes),
                        "passed_runs": passed_runs,
                        "model_mismatch_count": model_mismatch_count,
                        "outcomes": outcomes,
                    }
                else:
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
                        with _NO_ENV_PROXY_OPENER.open(req, timeout=60) as resp:
                            resp_obj = json.loads(resp.read().decode("utf-8"))
                    except urllib.error.HTTPError as err:
                        try:
                            err_body = err.read().decode("utf-8", errors="replace")
                        finally:
                            err.close()
                        try:
                            err_json = json.loads(err_body)
                        except ValueError:
                            err_json = {}
                        if err.code == 400 and err_json.get("error") == CANARY_OVERSIZE_CODE:
                            stop_result = {
                                "checkpoint_id": checkpoint_id,
                                "status": CANARY_OVERSIZE_CODE,
                                "completed": False,
                                "stopped_reason": CANARY_OVERSIZE_CODE,
                                "oversize_probes": [probe_id],
                                "total_runs": len(outcomes),
                                "passed_runs": passed_runs,
                                "model_mismatch_count": model_mismatch_count,
                                "outcomes": outcomes,
                            }
                        else:
                            err_stop_st = _read_proxy_stop_status(proxy, cu_id)
                            err_stopped, err_l3, err_reason = _classify_stop_status(err_stop_st)
                            if (
                                err_stopped
                                or err_l3
                                or bool(err_stop_st.get("gate_refusals"))
                                or err.code == 429
                            ):
                                reason_txt = (
                                    err_reason
                                    or (
                                        str(err_json.get("error"))
                                        if err_json.get("error")
                                        else f"http_{err.code}"
                                    )
                                )
                                stop_result = {
                                    "checkpoint_id": checkpoint_id,
                                    "status": "budget_stopped",
                                    "completed": False,
                                    "stopped_reason": reason_txt,
                                    "total_runs": len(outcomes),
                                    "passed_runs": passed_runs,
                                    "model_mismatch_count": model_mismatch_count,
                                    "outcomes": outcomes,
                                }
                            else:
                                raise InfraFailureError(
                                    f"canary request failed with HTTP {err.code}"
                                ) from err
            finally:
                proxy.close()

            if stop_result is not None:
                return stop_result

            post_stop_st = _read_proxy_stop_status(proxy, cu_id)
            post_stopped, _, post_reason = _classify_stop_status(post_stop_st)

            usage = resp_obj.get("usage") if isinstance(resp_obj, Mapping) else None
            in_tok = usage.get("input_tokens") if isinstance(usage, Mapping) else None
            if not post_stopped and type(in_tok) is int and in_tok > CANARY_MAX_INPUT_TOKENS:
                return {
                    "checkpoint_id": checkpoint_id,
                    "status": CANARY_OVERSIZE_CODE,
                    "completed": False,
                    "stopped_reason": CANARY_OVERSIZE_CODE,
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

            if post_stopped:
                return {
                    "checkpoint_id": checkpoint_id,
                    "status": "budget_stopped",
                    "completed": False,
                    "stopped_reason": post_reason or "budget_stopped",
                    "total_runs": len(outcomes),
                    "passed_runs": passed_runs,
                    "model_mismatch_count": model_mismatch_count,
                    "outcomes": outcomes,
                }

    return {
        "checkpoint_id": checkpoint_id,
        "status": "completed",
        "completed": True,
        "stopped_reason": None,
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

    def recorded_arm_run_ids(self) -> frozenset[str]:
        """Return all arm_run_id values recorded in the exposure ledger."""
        ids: set[str] = set()
        for entry in self._load():
            if isinstance(entry, Mapping):
                val = entry.get("arm_run_id")
                if isinstance(val, str) and val:
                    ids.add(val)
        return frozenset(ids)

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
        agent_token_source: Path,
        budget_line: str,
        part: str | None,
        price_snapshot: Mapping[str, Any],
        expected_model_version: str,
        arm_loopback_port: int | None = None,
        kernel_handle: Any | None = None,
        executor_fn: Callable[[ExecutorContext], ExecutorSessionResult] | None = None,
        host_config_paths_rel_path: str = "governance/host-config-paths.txt",
        c_cap_usd_micros: int | None = None,
        memory_ingest_fn: Callable[[str, str, str, str], None] | None = None,
        exposure_ledger_path: Path | None = None,
        forbidden_arm_names: Sequence[str] = (),
        bait_credential: str | None = None,
        cap_in: int | None = None,
        cap_out: int | None = None,
        pilot_cap_in: int = DEFAULT_PILOT_INPUT_CAP,
        pilot_cap_out: int = DEFAULT_PILOT_OUTPUT_CAP,
        wall_clock_limit_ms: int = DEFAULT_WALL_CLOCK_LIMIT_MS,
        max_infra_reruns: int = MAX_INFRA_RERUNS,
        max_grader_retries: int = MAX_GRADER_RETRIES,
        pre_first_dispatch_check: Callable[[], None] | None = None,
        per_arm_auth_check: Callable[[], Any] | None = None,
        on_arm_complete: Callable[[dict[str, Any]], bool] | None = None,
        allow_resume: bool = False,
        require_bwrap_isolation: bool = False,
        require_grader_bwrap_isolation: bool | None = None,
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
        if type(expected_model_version) is not str or not expected_model_version.strip():
            raise ValueError("expected_model_version must be a non-empty string")
        try:
            expected_model_version.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("expected_model_version must be valid UTF-8") from exc
        if not _is_nonneg_int(max_grader_retries):
            raise ValueError("max_grader_retries must be a non-negative integer")
        if executor_fn is None and not bool(require_bwrap_isolation):
            raise ValueError("executor_fn is required when require_bwrap_isolation is False")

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
        factory_is_non_loopback = getattr(proxy_factory, "upstream_is_loopback", None) is False
        factory_kernel_handle = getattr(proxy_factory, "kernel_handle", None)
        if kernel_handle is not None:
            _validate_kernel_handle_strict(kernel_handle)
            kh_stage_dir = Path(_kernel_handle_prop(kernel_handle, "stage_dir"))
            if _paths_overlap(kh_stage_dir, eval_root_p):
                raise PreDispatchCheckError(
                    f"VerifiedKernelHandle stage_dir ({kh_stage_dir}) "
                    f"must not overlap eval_root ({eval_root_p})"
                )
        if factory_is_non_loopback:
            if kernel_handle is None:
                raise PreDispatchCheckError(
                    "non-loopback TwoArmRunner requires a VerifiedKernelHandle at construction"
                )
            if factory_kernel_handle is not None and kernel_handle is not factory_kernel_handle:
                raise PreDispatchCheckError(
                    "TwoArmRunner kernel_handle must match proxy_factory.kernel_handle"
                )
            if arm_loopback_port is not None:
                raise PreDispatchCheckError(
                    "arm_loopback_port is forbidden for non-loopback TwoArmRunner"
                )
        elif (
            kernel_handle is not None
            and factory_kernel_handle is not None
            and kernel_handle is not factory_kernel_handle
        ):
            raise PreDispatchCheckError(
                "TwoArmRunner kernel_handle must match proxy_factory.kernel_handle"
            )

        if kernel_handle is None:
            if type(arm_loopback_port) is not int or not (1 <= arm_loopback_port <= 65535):
                raise ValueError(
                    f"arm_loopback_port must be an integer 1..65535 when kernel_handle is None: {arm_loopback_port!r}"
                )
            self.arm_loopback_port: int | None = arm_loopback_port
        else:
            if arm_loopback_port is not None:
                raise PreDispatchCheckError(
                    "arm_loopback_port is forbidden when VerifiedKernelHandle manages backend ports"
                )
            self.arm_loopback_port = None

        self.kernel_handle = kernel_handle
        self.proxy_factory = proxy_factory
        self.agent_token_source = agent_tok_p
        self.budget_line = budget_line
        self.part = part
        self.c_cap_usd_micros = c_cap_usd_micros
        self.price_snapshot = price_snapshot
        self.executor_fn: Callable[[ExecutorContext], ExecutorSessionResult] = (
            self.run_bwrap_session if executor_fn is None else executor_fn
        )
        self.memory_ingest_fn = memory_ingest_fn
        self.exposure_ledger = (
            ExposureLedger(exposure_ledger_path) if exposure_ledger_path is not None else None
        )
        self.forbidden_arm_names = tuple(forbidden_arm_names)
        self.bait_credential = bait_credential
        self.expected_model_version: str = expected_model_version
        self.cap_in = cap_in
        self.cap_out = cap_out
        self.pilot_cap_in = pilot_cap_in
        self.pilot_cap_out = pilot_cap_out
        self.wall_clock_limit_ms = wall_clock_limit_ms
        self.max_infra_reruns = max_infra_reruns
        self.max_grader_retries = max_grader_retries
        self.pre_first_dispatch_check = pre_first_dispatch_check
        self.per_arm_auth_check = per_arm_auth_check
        self.on_arm_complete = on_arm_complete
        self.allow_resume = bool(allow_resume)
        self.require_bwrap_isolation = bool(require_bwrap_isolation)
        self._grader_isolation_enabled = (
            bool(require_bwrap_isolation)
            if require_grader_bwrap_isolation is None
            else bool(require_grader_bwrap_isolation)
        )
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
        self._plan_grader_forbidden_paths: tuple[Path, ...] = ()
        _, self.host_config_paths_sha256 = sandbox_mod.load_host_config_paths_from_git(
            self.registration_repo_root,
            self.registration_commit,
            self.host_config_paths_rel_path,
        )

    def _collect_bwrap_forbidden_path_tokens(self) -> tuple[str, ...]:
        tokens: list[str] = []
        if self.bait_credential:
            tokens.append(str(self.bait_credential))
        if self.kernel_handle is not None:
            active_tok = _kernel_handle_prop(self.kernel_handle, "active_http_token")
            if isinstance(active_tok, str) and active_tok and active_tok not in tokens:
                tokens.append(active_tok)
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
        extra_forb: list[Path] = [sb.moved_out_dir, *self.bwrap_forbidden_paths]
        if self.kernel_handle is not None:
            stage_d = _kernel_handle_prop(self.kernel_handle, "stage_dir")
            if stage_d is not None:
                extra_forb.append(Path(stage_d))
            staged_p = _kernel_handle_prop(self.kernel_handle, "staged_binary_path")
            if staged_p is not None and Path(staged_p).parent not in extra_forb:
                extra_forb.append(Path(staged_p).parent)
        forbidden = tuple(extra_forb)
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

    def _is_own_bwrap_executor(self) -> bool:
        fn = self.executor_fn
        return (
            getattr(fn, "__func__", None) is TwoArmRunner.run_bwrap_session
            and getattr(fn, "__self__", None) is self
            and self.bwrap_executor_argv is not None
        )

    def _check_non_loopback_static_interlock(
        self,
        proxy: Any,
        *,
        plan_has_test_command: bool,
    ) -> None:
        """Fail closed on static non-loopback isolation and handle prerequisites before backend start."""
        is_loopback = getattr(proxy, "upstream_is_loopback", False) is True
        if is_loopback:
            return
        if not self.require_bwrap_isolation:
            raise PreDispatchCheckError(
                "non-loopback model endpoint requires require_bwrap_isolation=True"
            )
        if not self._is_own_bwrap_executor():
            raise PreDispatchCheckError(
                "non-loopback model endpoint requires runner's own run_bwrap_session executor "
                "with pinned bwrap_executor_argv (external executor_fn is forbidden)"
            )
        if plan_has_test_command and not self._grader_isolation_enabled:
            raise PreDispatchCheckError(
                "non-loopback model endpoint forbids test_command subtasks while grader "
                "bwrap isolation is not enabled"
            )
        if not callable(getattr(proxy, "dispatch_stop_status", None)):
            raise PreDispatchCheckError(
                "non-loopback model endpoint requires proxy.dispatch_stop_status()"
            )
        if self.kernel_handle is None:
            raise PreDispatchCheckError(
                "non-loopback model endpoint requires a VerifiedKernelHandle"
            )
        _validate_kernel_handle_strict(self.kernel_handle)

    def _check_non_loopback_interlock(
        self,
        proxy: Any,
        *,
        plan_has_test_command: bool,
    ) -> None:
        """Fail closed whenever proxy targets non-loopback without full isolation, valid handle, and live child."""
        is_loopback = getattr(proxy, "upstream_is_loopback", False) is True
        if is_loopback:
            return
        self._check_non_loopback_static_interlock(
            proxy, plan_has_test_command=plan_has_test_command
        )
        assert self.kernel_handle is not None
        rb = _active_rsia_backend()
        try:
            if type(self.kernel_handle) is not rb.VerifiedKernelHandle:
                raise rb.PaidKernelIdentityError(
                    "paid evaluation refused: exact VerifiedKernelHandle instance is required "
                    f"(got {type(self.kernel_handle).__name__})"
                )
            rb.VerifiedKernelHandle.assert_backend_alive(self.kernel_handle)
        except rb.PaidKernelIdentityError as exc:
            raise PreDispatchCheckError(
                f"non-loopback model endpoint requires live managed kernel backend child process: {exc}"
            ) from exc

    def _assert_managed_kernel_alive(
        self,
        proxy: Any,
        *,
        arm_run_id: str,
    ) -> None:
        """Check managed kernel liveness/identity; route mid-run death to InfraFailureError rerun."""
        if self.kernel_handle is None:
            return
        rb = _active_rsia_backend()
        if type(self.kernel_handle) is not rb.VerifiedKernelHandle:
            raise PreDispatchCheckError(
                "paid evaluation refused: exact VerifiedKernelHandle instance is required "
                f"(got {type(self.kernel_handle).__name__})"
            )
        gate = getattr(getattr(proxy, "config", None), "dispatch_gate", None)
        id_violation = getattr(gate, "identity_violation", None)
        if id_violation is not None:
            rb.VerifiedKernelHandle.stop_arm_attempt(self.kernel_handle)
            raise PreDispatchCheckError(
                f"managed kernel identity violation during dispatch: {id_violation}"
            )
        lost_fn = getattr(gate, "lost_reason_for", None)
        gate_lost = lost_fn(arm_run_id) if callable(lost_fn) else None

        def _has_real_budget_stop() -> bool:
            st = _read_proxy_stop_status(proxy, arm_run_id)
            if st.get("ledger_stopped"):
                return True
            for item in st.get("gate_refusals", ()):
                if not isinstance(item, Mapping):
                    continue
                if item.get("reason") == "kernel_backend_lost":
                    continue
                layers = {int(x) for x in (item.get("layers_hit") or ())}
                if layers != {3}:
                    return True
            return False

        if gate_lost is not None:
            rb.VerifiedKernelHandle.stop_arm_attempt(self.kernel_handle)
            if _has_real_budget_stop():
                return
            raise InfraFailureError(
                f"managed kernel backend exited during dispatch: {gate_lost}"
            )
        try:
            rb.VerifiedKernelHandle.assert_backend_alive(self.kernel_handle)
        except rb.ManagedBackendExitedError as exc:
            if _has_real_budget_stop():
                return
            raise InfraFailureError(
                f"managed kernel backend health/liveness check failed: {exc}"
            ) from exc
        except rb.PaidKernelIdentityError as exc:
            raise PreDispatchCheckError(
                f"managed kernel identity check failed: {exc}"
            ) from exc

    def _verify_proxy_before_arm_launch(
        self,
        proxy: Any,
        *,
        plan_has_test_command: bool,
        preflight_planned_ids: frozenset[str] | None = None,
    ) -> None:
        """Enforce static non-loopback interlock, expected_model_version equality, and ledger anti-duplicate check."""
        self._check_non_loopback_static_interlock(
            proxy, plan_has_test_command=plan_has_test_command
        )
        proxy_cfg = getattr(proxy, "config", None)
        proxy_model = (
            getattr(proxy_cfg, "expected_model_version", None)
            if proxy_cfg is not None
            else getattr(proxy, "expected_model_version", None)
        )
        if proxy_model != self.expected_model_version:
            raise PreDispatchCheckError(
                f"proxy expected_model_version ({proxy_model!r}) does not match "
                f"runner expected_model_version ({self.expected_model_version!r})"
            )
        if preflight_planned_ids:
            rec_fn = getattr(proxy, "recorded_arm_run_ids", None)
            if callable(rec_fn):
                existing_ids = frozenset(rec_fn())
                overlap = sorted(preflight_planned_ids & existing_ids)
                if overlap:
                    raise PreDispatchCheckError(
                        "dispatch ledger already contains rows for planned arm_run_id(s): "
                        f"{overlap}; resume is not enabled"
                    )

    def _parse_test_command_argv(
        self, subtask_id: str, test_command: str | Sequence[str]
    ) -> list[str]:
        if isinstance(test_command, str):
            try:
                argv = shlex.split(test_command)
            except ValueError as exc:
                raise PreDispatchCheckError(
                    f"subtask {subtask_id!r} has invalid test_command syntax: {exc}"
                ) from exc
        else:
            argv = list(test_command)
        if not argv or not all(type(arg) is str and bool(arg) and "\x00" not in arg for arg in argv):
            raise PreDispatchCheckError(
                f"subtask {subtask_id!r} test_command must be a non-empty sequence of non-empty strings"
            )
        return argv

    def _verify_hidden_paths_disjoint_from_mounts(
        self, plan: Sequence[ArmRunSpec]
    ) -> None:
        """Preflight grader test_command[0] availability/mounts and refuse hidden-path mount overlaps."""
        mount_sources: list[tuple[str, Path]] = [
            ("eval_root", self.eval_root),
            ("shared_host_config_dir", self.shared_host_config_dir),
            *bwrap_mod.collect_sandbox_ro_mount_sources(
                self.bwrap_extra_ro_paths,
                python_executable=None,
                command_argv=self.bwrap_executor_argv,
            ),
        ]
        if self.bwrap_executor_argv is not None:
            mount_sources.append(("bwrap_executor_argv[0]", Path(self.bwrap_executor_argv[0])))

        seen_cmd0s: set[str] = set()
        for spec_idx, spec in enumerate(plan):
            mount_sources.append((f"plan[{spec_idx}].repo_source", Path(spec.repo_source)))
            for subtask in spec.subtasks:
                if subtask.test_command is None:
                    continue
                cmd_argv = self._parse_test_command_argv(
                    subtask.subtask_id, subtask.test_command
                )
                cmd0 = cmd_argv[0]
                if cmd0 in seen_cmd0s:
                    continue
                seen_cmd0s.add(cmd0)
                if grader_mod._is_in_tree_relative_command(cmd0):
                    # In-tree relative script belongs to submission or hidden tests inside /workspace.
                    continue
                if os.path.isabs(cmd0):
                    resolved_cmd0 = bwrap_mod.resolve_sandbox_executable(cmd0)
                    if not os.path.isfile(resolved_cmd0):
                        raise PreDispatchCheckError(
                            f"subtask {subtask.subtask_id!r} test_command[0] does not exist on host: "
                            f"{cmd0!r} (resolved={resolved_cmd0!r})"
                        )
                    for m_label, mp in bwrap_mod.collect_sandbox_ro_mount_sources(
                        self.bwrap_extra_ro_paths,
                        python_executable=None,
                        command_argv=[cmd0],
                    ):
                        mount_sources.append((f"test_command({cmd0}):{m_label}", mp))
                elif "/" not in cmd0 and cmd0 not in (".", ".."):
                    found_bare = shutil.which(cmd0, path=bwrap_mod.DEFAULT_PATH_ENV)
                    if found_bare is None:
                        raise PreDispatchCheckError(
                            f"subtask {subtask.subtask_id!r} bare test_command[0] {cmd0!r} not found "
                            f"in sandbox PATH ({bwrap_mod.DEFAULT_PATH_ENV})"
                        )
                    for m_label, mp in bwrap_mod.collect_sandbox_ro_mount_sources(
                        self.bwrap_extra_ro_paths,
                        python_executable=None,
                        command_argv=[cmd0],
                    ):
                        mount_sources.append((f"test_command({cmd0}):{m_label}", mp))
                else:
                    raise PreDispatchCheckError(
                        f"subtask {subtask.subtask_id!r} test_command[0] is not a valid absolute, "
                        f"bare, or in-tree relative command: {cmd0!r}"
                    )

        if self.kernel_handle is not None:
            stage_dir_p = Path(_kernel_handle_prop(self.kernel_handle, "stage_dir"))
            for m_label, mp in mount_sources:
                if _paths_overlap(stage_dir_p, mp):
                    raise PreDispatchCheckError(
                        f"VerifiedKernelHandle stage_dir ({stage_dir_p}) overlaps "
                        f"sandbox mount source {m_label} ({mp})"
                    )

        for spec in plan:
            for subtask in spec.subtasks:
                for label, secret_p in (
                    ("hidden_test_file", subtask.hidden_test_file),
                    ("hidden_tests_dir", subtask.hidden_tests_dir),
                    ("expected_answer_path", subtask.expected_answer_path),
                ):
                    if secret_p is None:
                        continue
                    sp = Path(secret_p)
                    for m_label, mp in mount_sources:
                        if _paths_overlap(sp, mp):
                            raise PreDispatchCheckError(
                                f"subtask {subtask.subtask_id!r} {label} ({sp}) overlaps "
                                f"sandbox mount source {m_label} ({mp})"
                            )

    def _outcome_key_from_row(self, row: Mapping[str, Any]) -> tuple[Any, ...]:
        cid = row.get("cluster_id")
        arm = row.get("arm")
        ridx = row.get("run_index")
        if type(cid) is not str or not cid or type(arm) is not str or not arm or not _is_nonneg_int(ridx):
            raise PreDispatchCheckError(
                f"outcomes.jsonl row missing valid (cluster_id, arm, run_index): {row!r}"
            )
        if self.level == "l1":
            return (cid, arm, ridx, row.get("candidate_id"))
        return (cid, arm, ridx)

    def _outcome_key_from_spec(self, spec: ArmRunSpec) -> tuple[Any, ...]:
        if self.level == "l1":
            return (spec.cluster_id, spec.arm, spec.run_index, spec.candidate_id)
        return (spec.cluster_id, spec.arm, spec.run_index)

    def _load_existing_outcome_rows_strict(
        self,
    ) -> tuple[list[dict[str, Any]], set[tuple[Any, ...]]]:
        """Strictly parse outcomes.jsonl and fail closed on corruption or duplicate keys."""
        if not os.path.lexists(self.outcomes_path):
            return [], set()
        if self.outcomes_path.is_symlink() or not self.outcomes_path.is_file():
            raise PreDispatchCheckError(
                f"outcomes_path is not a regular file: {self.outcomes_path}"
            )
        try:
            raw = self.outcomes_path.read_bytes()
        except OSError as exc:
            raise PreDispatchCheckError(f"failed to read outcomes_path: {exc}") from exc
        if not raw:
            return [], set()
        if not raw.endswith(b"\n"):
            raise PreDispatchCheckError(
                f"outcomes_path has truncated trailing line without newline: {self.outcomes_path}"
            )
        rows: list[dict[str, Any]] = []
        seen_keys: set[tuple[Any, ...]] = set()
        for line_no, raw_line in enumerate(raw.split(b"\n")[:-1], start=1):
            if not raw_line.strip():
                raise PreDispatchCheckError(
                    f"outcomes_path line {line_no} is blank: {self.outcomes_path}"
                )
            try:
                obj = json.loads(raw_line.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise PreDispatchCheckError(
                    f"outcomes_path line {line_no} is invalid JSON: {exc}"
                ) from exc
            if not isinstance(obj, dict):
                raise PreDispatchCheckError(
                    f"outcomes_path line {line_no} is not a JSON object"
                )
            key = self._outcome_key_from_row(obj)
            if key in seen_keys:
                raise PreDispatchCheckError(
                    f"outcomes_path contains duplicate outcome key {key!r} at line {line_no}"
                )
            seen_keys.add(key)
            rows.append(obj)
        return rows, seen_keys

    def _collect_planned_arm_run_ids(self, plan: Sequence[ArmRunSpec]) -> frozenset[str]:
        max_attempt = max(2, self.max_infra_reruns)
        ids: set[str] = set()
        for spec in plan:
            for attempt_no in range(max_attempt + 1):
                ids.add(
                    dispatch_ledger.derive_arm_run_id(
                        registration_id=self.registration_id,
                        cluster_id=spec.cluster_id,
                        arm=spec.arm,
                        candidate_id=spec.candidate_id if self.level == "l1" else None,
                        run_index=spec.run_index,
                        attempt_no=attempt_no,
                    )
                )
        return frozenset(ids)

    def _preflight_no_resume_and_outcome_keys(
        self, plan: Sequence[ArmRunSpec]
    ) -> frozenset[str]:
        """Refuse duplicate keys, non-empty outcomes.jsonl, pre-existing run dirs, or prior ledger dispatches."""
        plan_keys: set[tuple[Any, ...]] = set()
        for spec in plan:
            key = self._outcome_key_from_spec(spec)
            if key in plan_keys:
                raise PreDispatchCheckError(f"plan contains duplicate outcome key: {key!r}")
            plan_keys.add(key)

        existing_rows, _existing_keys = self._load_existing_outcome_rows_strict()
        if existing_rows:
            raise PreDispatchCheckError(
                f"outcomes_path already contains {len(existing_rows)} row(s); "
                "resume is not enabled (refusing to overwrite or re-dispatch)"
            )

        planned_ids = self._collect_planned_arm_run_ids(plan)
        runs_parent = self.eval_root / self.registration_id / "runs"
        instances_parent = self.eval_root / self.registration_id / "instances"
        for arm_run_id in sorted(planned_ids):
            run_dir = runs_parent / arm_run_id
            if os.path.lexists(run_dir):
                raise PreDispatchCheckError(
                    f"run directory already exists for planned arm_run_id {arm_run_id!r}: "
                    f"{run_dir}; refusing to run or delete existing artifacts"
                )
            inst_dir = instances_parent / arm_run_id
            if os.path.lexists(inst_dir):
                raise PreDispatchCheckError(
                    f"instance directory already exists for planned arm_run_id {arm_run_id!r}: "
                    f"{inst_dir}; refusing to reuse or overwrite existing backend DB"
                )

        rec_fn = getattr(self.proxy_factory, "recorded_arm_run_ids", None)
        if callable(rec_fn):
            existing_ids = frozenset(rec_fn())
            overlap = sorted(planned_ids & existing_ids)
            if overlap:
                raise PreDispatchCheckError(
                    "dispatch ledger already contains rows for planned arm_run_id(s): "
                    f"{overlap}; refusing to run or re-dispatch"
                )
        ka_fn = getattr(self.proxy_factory, "recorded_kernel_attempt_ids", None)
        if callable(ka_fn):
            existing_ka = frozenset(ka_fn())
            ka_overlap = sorted(planned_ids & existing_ka)
            if ka_overlap:
                raise PreDispatchCheckError(
                    "dispatch ledger already contains kernel_attempt record(s) for planned arm_run_id(s): "
                    f"{ka_overlap}; refusing to run or re-dispatch"
                )
        return planned_ids

    def _run_pre_first_dispatch_once(self) -> None:
        if self._first_dispatch_checked:
            return
        if self.pre_first_dispatch_check is not None:
            try:
                self.pre_first_dispatch_check()
            except Exception as exc:
                raise PreDispatchCheckError(str(exc)) from exc
        self._first_dispatch_checked = True

    def _collect_grader_forbidden_paths(
        self, proxy: Any | None = None
    ) -> tuple[tuple[Path, ...], tuple[Path, ...]]:
        forb: list[Path] = [
            self.eval_root,
            self.outcomes_path,
            self.outcomes_path.parent,
            self.shared_host_config_dir,
            self.agent_token_source,
            *self.bwrap_forbidden_paths,
            *self._plan_grader_forbidden_paths,
        ]
        if self.exposure_ledger is not None:
            exp_path = getattr(self.exposure_ledger, "path", None)
            if exp_path is not None:
                forb.append(Path(exp_path))
        if self.kernel_handle is not None:
            stage_d = _kernel_handle_prop(self.kernel_handle, "stage_dir")
            if stage_d is not None:
                forb.append(Path(stage_d))
            staged_p = _kernel_handle_prop(self.kernel_handle, "staged_binary_path")
            if staged_p is not None:
                forb.append(Path(staged_p).parent)
        if proxy is not None:
            p_cfg = getattr(proxy, "config", None)
            for attr_holder in (proxy, p_cfg, getattr(p_cfg, "dispatch_gate", None)):
                if attr_holder is None:
                    continue
                for attr_name in (
                    "ledger_path",
                    "wal_path",
                    "dispatches_path",
                    "inflight_log_path",
                    "ledger_root",
                ):
                    val = getattr(attr_holder, attr_name, None)
                    if val is not None:
                        forb.append(Path(val))
                inner_gate = getattr(attr_holder, "_inner_gate", None)
                if inner_gate is not None:
                    icfg = getattr(inner_gate, "config", None)
                    if icfg is not None:
                        for attr_name in (
                            "ledger_path",
                            "wal_path",
                            "dispatches_path",
                            "inflight_log_path",
                            "ledger_root",
                        ):
                            val = getattr(icfg, attr_name, None)
                            if val is not None:
                                forb.append(Path(val))
        dedup: list[Path] = []
        seen: set[Path] = set()
        for p in forb:
            if p not in seen:
                seen.add(p)
                dedup.append(p)
        ancestors = (self.eval_root, self.outcomes_path.parent, self.shared_host_config_dir)
        return tuple(dedup), ancestors

    def _grade_subtask(
        self,
        worktree_dir: Path,
        subtask: SubtaskSpec,
        *,
        repo_source: Path | str,
        base_commit: str,
        proxy: Any | None = None,
    ) -> tuple[bool, str]:
        if subtask.test_command is not None:
            outcome: Any = None
            grader_extra_kwargs: dict[str, Any] = {}
            if self._grader_isolation_enabled:
                forb_paths, forb_ancestors = self._collect_grader_forbidden_paths(proxy)
                grader_extra_kwargs = {
                    "use_bwrap": True,
                    "bwrap_path": self.bwrap_path,
                    "bwrap_extra_ro_paths": self.bwrap_extra_ro_paths,
                    "bwrap_forbidden_paths": forb_paths,
                    "bwrap_forbidden_ancestors": forb_ancestors,
                }
            for grade_try in range(self.max_grader_retries + 1):
                try:
                    outcome = grader_mod.grade_worktree_copy(
                        repo_source=repo_source,
                        base_commit=base_commit,
                        worktree_dir=worktree_dir,
                        test_command=subtask.test_command,
                        timeout_secs=subtask.grader_timeout_secs,
                        hidden_test_file=subtask.hidden_test_file,
                        hidden_tests_dir=subtask.hidden_tests_dir,
                        **grader_extra_kwargs,
                    )
                    break
                except grader_mod.GraderCleanupError as exc:
                    raise CleanupHaltError(f"grader cleanup unconfirmed: {exc}") from exc
                except (grader_mod.GraderTimeoutError, grader_mod.GraderError) as exc:
                    if grade_try < self.max_grader_retries:
                        continue
                    raise _GraderRetriesExhaustedError(
                        f"grader failed after {grade_try + 1} attempts on preserved worktree: {exc}"
                    ) from exc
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
                "request_model_mismatch_requests": 0,
                "response_model_mismatch_requests": 0,
                "upstream_pre_first_token_error_requests": 0,
                "token_cap_exceeded": False,
                "truncation_reason": "none",
                "models_seen": [],
            }
        if isinstance(st, Mapping):
            out = dict(st)
            out.setdefault("request_model_mismatch_requests", 0)
            out.setdefault("response_model_mismatch_requests", 0)
            out.setdefault("upstream_pre_first_token_error_requests", 0)
            return out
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
            "request_model_mismatch_requests": int(
                getattr(st, "request_model_mismatch_requests", 0)
            ),
            "response_model_mismatch_requests": int(
                getattr(st, "response_model_mismatch_requests", 0)
            ),
            "upstream_pre_first_token_error_requests": int(
                getattr(st, "upstream_pre_first_token_error_requests", 0)
            ),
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
        kernel_binary_sha256: str | None = None,
        backend_pid: int | None = None,
        endpoint_class: str | None = None,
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
        if self.kernel_handle is not None or kernel_binary_sha256 is not None or backend_pid is not None:
            row["kernel_binary_sha256"] = (
                kernel_binary_sha256
                if kernel_binary_sha256 is not None
                else (
                    _kernel_handle_prop(self.kernel_handle, "binary_sha256")
                    if self.kernel_handle is not None
                    else None
                )
            )
            row["backend_pid"] = backend_pid
        if endpoint_class is not None:
            row["endpoint_class"] = endpoint_class
        schema_level = "gate0" if self.level == "gate0" else self.level
        errs = validate_outcome_row(row, level=schema_level)
        if errs:
            raise RunnerError(f"internal outcome row validation failed: {errs}")
        return row

    def _run_one_attempt(
        self,
        spec: ArmRunSpec,
        *,
        attempt_no: int,
        plan_has_test_command: bool = False,
        preflight_planned_ids: frozenset[str] | None = None,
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
        moved_paths_set: set[str] = set()
        cumulative_exec_ms = 0
        subtask_results: list[dict[str, Any]] = []
        transcript_hashes: list[dict[str, Any]] = []
        truncation_reason = "none"
        invalid_reason = ""
        budget_stopped = False
        attempt_backend_pid: int | None = None
        attempt_token_path: Path | None = None
        attempt_kernel_sha256: str | None = (
            _kernel_handle_prop(self.kernel_handle, "binary_sha256")
            if self.kernel_handle is not None
            else None
        )
        propagating_exc: BaseException | None = None
        try:
            self._verify_proxy_before_arm_launch(
                proxy,
                plan_has_test_command=plan_has_test_command,
                preflight_planned_ids=preflight_planned_ids,
            )

            # Site 1: Check proxy stop/refusal state BEFORE creating sandbox or writing exposure ledger.
            pre_stopped, pre_l3, _ = _classify_stop_status(
                _read_proxy_stop_status(proxy, arm_run_id)
            )
            if pre_stopped:
                invalid_reason = "budget_stopped"
                budget_stopped = True
            elif pre_l3:
                truncation_reason = "truncated_cost_cap"
            else:
                effective_arm_port: int
                effective_agent_token_source: Path
                if self.kernel_handle is not None:
                    instance_dir = (
                        self.eval_root / self.registration_id / "instances" / arm_run_id
                    )
                    rb = _active_rsia_backend()
                    try:
                        if type(self.kernel_handle) is not rb.VerifiedKernelHandle:
                            raise rb.PaidKernelIdentityError(
                                "paid evaluation refused: exact VerifiedKernelHandle instance is required "
                                f"(got {type(self.kernel_handle).__name__})"
                            )
                        if os.path.lexists(instance_dir):
                            raise rb.PaidKernelIdentityError(
                                f"paid evaluation refused: instance directory already exists for {arm_run_id!r}: {instance_dir}"
                            )
                        rec_ka_fn, _kb_fn, _ka_ids_fn, _led_inst_id = (
                            self._require_kernel_attempt_ledger_binding()
                        )
                        handle_sha = rb.VerifiedKernelHandle.binary_sha256.fget(self.kernel_handle)
                        try:
                            ka_binding = rec_ka_fn(
                                arm_run_id=arm_run_id,
                                kernel_binary_sha256=handle_sha,
                            )
                        except Exception as exc:
                            raise PreDispatchCheckError(
                                f"failed to bind kernel_attempt in dispatch ledger for {arm_run_id!r}: {exc}"
                            ) from exc
                        effective_arm_port, managed_tok, attempt_backend_pid = (
                            rb.VerifiedKernelHandle.start_arm_attempt(
                                self.kernel_handle,
                                arm_run_id=arm_run_id,
                                instance_dir=instance_dir,
                                arm=spec.arm,
                                namespace=f"{self.registration_id}-{arm_run_id}",
                                actor=f"arm-{spec.arm}",
                                ledger_instance_id=ka_binding["ledger_instance_id"],
                                attempt_nonce=ka_binding["attempt_nonce"],
                            )
                        )
                    except rb.PaidKernelIdentityError as exc:
                        raise PreDispatchCheckError(
                            f"managed kernel backend failed startup identity/health verification: {exc}"
                        ) from exc
                    self._check_non_loopback_interlock(
                        proxy, plan_has_test_command=plan_has_test_command
                    )
                    assert isinstance(managed_tok, str) and len(managed_tok) >= 16
                    tok_path = instance_dir / "agent.token"
                    attempt_token_path = tok_path
                    tfd = os.open(
                        os.fsencode(str(tok_path)),
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                        0o600,
                    )
                    try:
                        os.write(tfd, (managed_tok + "\n").encode("utf-8"))
                        os.fsync(tfd)
                    finally:
                        os.close(tfd)
                    effective_agent_token_source = tok_path
                else:
                    assert self.arm_loopback_port is not None
                    effective_arm_port = int(self.arm_loopback_port)
                    effective_agent_token_source = self.agent_token_source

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
                            arm_loopback_port=effective_arm_port,
                            agent_token_source=effective_agent_token_source,
                            forbidden_arm_names=self.forbidden_arm_names,
                            bait_credential=self.bait_credential,
                        )
                    )
                except sandbox_mod.SandboxSetupError as exc:
                    raise InfraFailureError(f"sandbox setup failed: {exc}") from exc

                # Record Gate 0 / L1 / L2 exposure STRICTLY BEFORE launching executor (plan2:D-41, plan2:LC-02a).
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
                moved_paths_set.update(sb.moved_paths)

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
                    self._assert_managed_kernel_alive(proxy, arm_run_id=arm_run_id)
                    t0 = time.monotonic_ns()
                    exec_res: ExecutorSessionResult | None = None
                    exec_exc: BaseException | None = None
                    try:
                        exec_res = self.executor_fn(ctx)
                    except bwrap_mod.BwrapCleanupError as exc:
                        # Unconfirmed bwrap cleanup: halt immediately without grading, rollback, or reading worktree.
                        raise CleanupHaltError(f"bwrap cleanup unconfirmed: {exc}") from exc
                    except Exception as exc:
                        exec_exc = exc

                    self._assert_managed_kernel_alive(proxy, arm_run_id=arm_run_id)

                    # Site 2: ALWAYS read proxy stop/refusal state after executor returns OR raises ANY exception.
                    post_exec_stopped, post_exec_l3, _ = _classify_stop_status(
                        _read_proxy_stop_status(proxy, arm_run_id)
                    )
                    if post_exec_stopped:
                        elapsed_now = (
                            int(exec_res.elapsed_ms)
                            if (exec_res is not None and exec_res.elapsed_ms is not None)
                            else int((time.monotonic_ns() - t0) // 1_000_000)
                        )
                        cumulative_exec_ms += max(0, elapsed_now)
                        invalid_reason = "budget_stopped"
                        budget_stopped = True
                        break
                    if post_exec_l3:
                        elapsed_now = (
                            int(exec_res.elapsed_ms)
                            if (exec_res is not None and exec_res.elapsed_ms is not None)
                            else int((time.monotonic_ns() - t0) // 1_000_000)
                        )
                        cumulative_exec_ms += max(0, elapsed_now)
                        truncation_reason = "truncated_cost_cap"
                        break

                    if exec_exc is not None:
                        if isinstance(exec_exc, bwrap_mod.BwrapTimeoutError):
                            exc_dur = getattr(exec_exc, "duration_ms", None)
                            elapsed = (
                                int(exc_dur)
                                if isinstance(exc_dur, int) and exc_dur > 0
                                else int((time.monotonic_ns() - t0) // 1_000_000)
                            )
                            cumulative_exec_ms += max(0, elapsed)
                            partial_out = getattr(exec_exc, "stdout", b"")
                            if isinstance(partial_out, (bytes, bytearray)) and partial_out:
                                partial_bytes = bytes(partial_out)
                                self._persist_transcript_file(
                                    sb.run_dir,
                                    subtask_idx,
                                    subtask.subtask_id,
                                    session_id,
                                    partial_bytes,
                                )
                                transcript_hashes.append(
                                    {
                                        "subtask_id": subtask.subtask_id,
                                        "session_id": session_id,
                                        "sha256": hashlib.sha256(partial_bytes).hexdigest(),
                                        "bytes": len(partial_bytes),
                                    }
                                )
                            truncation_reason = "truncated_wall_clock"
                            break
                        if isinstance(exec_exc, bwrap_mod.BwrapIsolationError):
                            raise InfraFailureError(
                                f"bwrap isolation failed: {exec_exc}"
                            ) from exec_exc
                        if isinstance(exec_exc, ModelMismatchError):
                            elapsed = (time.monotonic_ns() - t0) // 1_000_000
                            cumulative_exec_ms += max(0, int(elapsed))
                            invalid_reason = "model_mismatch"
                            break
                        raise exec_exc

                    assert exec_res is not None
                    elapsed_ms = (
                        int(exec_res.elapsed_ms)
                        if exec_res.elapsed_ms is not None
                        else int((time.monotonic_ns() - t0) // 1_000_000)
                    )
                    cumulative_exec_ms += max(0, elapsed_ms)

                    transcript_bytes = exec_res.transcript.encode("utf-8")
                    self._persist_transcript_file(
                        sb.run_dir,
                        subtask_idx,
                        subtask.subtask_id,
                        session_id,
                        transcript_bytes,
                    )
                    transcript_hashes.append(
                        {
                            "subtask_id": subtask.subtask_id,
                            "session_id": session_id,
                            "sha256": hashlib.sha256(transcript_bytes).hexdigest(),
                            "bytes": len(transcript_bytes),
                        }
                    )

                    # Check model mismatch from executor or proxy request/response mismatch counters.
                    metrics_now = self._extract_proxy_metrics(proxy, arm_run_id)
                    if (
                        exec_res.model_mismatch
                        or metrics_now["request_model_mismatch_requests"] > 0
                        or metrics_now["response_model_mismatch_requests"] > 0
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
                    if self.kernel_handle is not None:
                        rb_ing = _active_rsia_backend()
                        rb_ing.VerifiedKernelHandle.ingest_session_transcript(
                            self.kernel_handle,
                            arm_run_id,
                            subtask.subtask_id,
                            exec_res.transcript,
                        )
                    if self.memory_ingest_fn is not None:
                        self.memory_ingest_fn(
                            spec.arm, arm_run_id, subtask.subtask_id, exec_res.transcript
                        )

                    # Site 3: Check proxy stop/refusal state strictly BEFORE grading.
                    pre_grade_stopped, pre_grade_l3, _ = _classify_stop_status(
                        _read_proxy_stop_status(proxy, arm_run_id)
                    )
                    if pre_grade_stopped:
                        invalid_reason = "budget_stopped"
                        budget_stopped = True
                        break
                    if pre_grade_l3:
                        truncation_reason = "truncated_cost_cap"
                        break

                    # Pre-first-token upstream 5xx or disconnect triggers infra rerun (plan2:D-44).
                    pre_grade_metrics = self._extract_proxy_metrics(proxy, arm_run_id)
                    if pre_grade_metrics["upstream_pre_first_token_error_requests"] > 0:
                        raise InfraFailureError(
                            "upstream model call failed with 5xx or disconnect before first token"
                        )

                    # Grade isolated copy of worktree; grader retries stay on the same worktree with zero re-dispatch.
                    try:
                        passed, spawn_errno_name = self._grade_subtask(
                            sb.worktree_dir,
                            subtask,
                            repo_source=spec.repo_source,
                            base_commit=spec.base_commit,
                            proxy=proxy,
                        )
                    except _GraderRetriesExhaustedError:
                        invalid_reason = "infra_failure"
                        break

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
        except BaseException as exc:
            propagating_exc = exc
            raise
        finally:
            proxy.close()
            if self.kernel_handle is not None:
                rb_fin = _active_rsia_backend()
                if type(self.kernel_handle) is rb_fin.VerifiedKernelHandle:
                    rb_fin.VerifiedKernelHandle.stop_arm_attempt(self.kernel_handle)
            if attempt_token_path is not None:
                try:
                    attempt_token_path.unlink(missing_ok=True)
                except OSError:
                    pass
            if isinstance(propagating_exc, InfraFailureError):
                try:
                    propagating_exc._settled_metrics = self._extract_proxy_metrics(proxy, arm_run_id)  # type: ignore[attr-defined]
                    propagating_exc._moved_paths = sorted(moved_paths_set)  # type: ignore[attr-defined]
                    propagating_exc._latency_ms = cumulative_exec_ms  # type: ignore[attr-defined]
                    propagating_exc._backend_pid = attempt_backend_pid  # type: ignore[attr-defined]
                    propagating_exc._kernel_binary_sha256 = attempt_kernel_sha256  # type: ignore[attr-defined]
                    propagating_exc._endpoint_class = (  # type: ignore[attr-defined]
                        "loopback"
                        if getattr(proxy, "upstream_is_loopback", None) is True
                        else None
                    )
                except Exception:
                    pass

        # Site 4: Read authoritative stop status & settled metrics strictly AFTER proxy.close() drains in-flight calls.
        post_close_stopped, post_close_l3, _ = _classify_stop_status(
            _read_proxy_stop_status(proxy, arm_run_id)
        )
        metrics_final = self._extract_proxy_metrics(proxy, arm_run_id)
        if post_close_stopped:
            invalid_reason = "budget_stopped"
            budget_stopped = True
        elif not invalid_reason:
            if (
                metrics_final["request_model_mismatch_requests"] > 0
                or metrics_final["response_model_mismatch_requests"] > 0
            ):
                invalid_reason = "model_mismatch"
            elif truncation_reason == "none":
                if post_close_l3:
                    truncation_reason = "truncated_cost_cap"
                elif metrics_final["truncation_reason"] != "none":
                    truncation_reason = metrics_final["truncation_reason"]
                elif metrics_final["upstream_pre_first_token_error_requests"] > 0:
                    err = InfraFailureError(
                        "upstream model call failed with 5xx or disconnect before first token"
                    )
                    err._settled_metrics = metrics_final  # type: ignore[attr-defined]
                    err._moved_paths = sorted(moved_paths_set)  # type: ignore[attr-defined]
                    err._latency_ms = cumulative_exec_ms  # type: ignore[attr-defined]
                    err._backend_pid = attempt_backend_pid  # type: ignore[attr-defined]
                    err._kernel_binary_sha256 = attempt_kernel_sha256  # type: ignore[attr-defined]
                    raise err

        if invalid_reason:
            y_val: int | None = None
        elif truncation_reason != "none":
            y_val = 0
        else:
            if len(subtask_results) != len(spec.subtasks) or not subtask_results:
                raise RunnerError(
                    f"arm run {arm_run_id!r} completed without truncation or invalid_reason "
                    f"but graded {len(subtask_results)} of {len(spec.subtasks)} planned subtasks"
                )
            # Primary outcome y = 1 iff final (3rd) subtask passed (plan2:D-32).
            y_val = 1 if subtask_results[-1]["passed"] else 0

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
            kernel_binary_sha256=attempt_kernel_sha256,
            backend_pid=attempt_backend_pid,
            endpoint_class=(
                "loopback"
                if getattr(proxy, "upstream_is_loopback", None) is True
                else None
            ),
        )
        return row, transcript_hashes, budget_stopped

    def _append_outcome_row(self, row: Mapping[str, Any]) -> None:
        key = self._outcome_key_from_row(row)
        _existing_rows, existing_keys = self._load_existing_outcome_rows_strict()
        if key in existing_keys:
            raise PreDispatchCheckError(
                f"refusing to append duplicate outcome key {key!r} to {self.outcomes_path}"
            )
        self.outcomes_path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
        with self.outcomes_path.open("a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())

    def _load_existing_transcript_manifest_strict(self) -> list[dict[str, Any]]:
        """Strictly load an existing rsia.transcript_manifest.v1 file when resuming."""
        if not os.path.lexists(self.transcript_manifest_path):
            return []
        if self.transcript_manifest_path.is_symlink() or not self.transcript_manifest_path.is_file():
            raise PreDispatchCheckError(
                f"transcript_manifest_path is not a regular file: {self.transcript_manifest_path}"
            )
        try:
            doc = json.loads(self.transcript_manifest_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            raise PreDispatchCheckError(
                f"failed to parse transcript_manifest_path {self.transcript_manifest_path}: {exc}"
            ) from exc
        if (
            not isinstance(doc, dict)
            or doc.get("schema") != "rsia.transcript_manifest.v1"
            or doc.get("registration_id") != self.registration_id
            or not isinstance(doc.get("entries"), list)
        ):
            raise PreDispatchCheckError(
                f"invalid or mismatched transcript manifest: {self.transcript_manifest_path}"
            )
        return [dict(item) for item in doc["entries"] if isinstance(item, Mapping)]

    @staticmethod
    def _manifest_total_cost_all_attempts(entries: Sequence[Mapping[str, Any]]) -> int:
        total = 0
        for entry in entries:
            attempts = entry.get("attempts")
            if isinstance(attempts, list):
                total += sum(
                    int(a.get("cost_usd_micros", 0) or 0)
                    for a in attempts
                    if isinstance(a, Mapping)
                )
            elif "total_attempts_cost_usd_micros" in entry:
                total += int(entry["total_attempts_cost_usd_micros"] or 0)
        return total

    def _write_transcript_manifest(self, entries: Sequence[Mapping[str, Any]]) -> int:
        self.transcript_manifest_path.parent.mkdir(parents=True, exist_ok=True)
        total_all = self._manifest_total_cost_all_attempts(entries)
        payload = {
            "schema": "rsia.transcript_manifest.v1",
            "registration_id": self.registration_id,
            "total_cost_usd_micros_all_attempts": total_all,
            "entries": list(entries),
        }
        tmp_path = self.transcript_manifest_path.with_suffix(".json.tmp")
        tmp_path.write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        with tmp_path.open("rb") as handle:
            os.fsync(handle.fileno())
        os.replace(tmp_path, self.transcript_manifest_path)
        return total_all

    def _acquire_outcomes_dir_lock(self) -> tuple[int, str]:
        """Acquire a non-blocking exclusive lock on outcomes_path.parent (.rsia-outcomes.lock)."""
        lock_dir = self.outcomes_path.parent
        lock_dir.mkdir(parents=True, exist_ok=True)
        lock_path = lock_dir / ".rsia-outcomes.lock"
        if os.path.islink(lock_path):
            raise PreDispatchCheckError(
                f"refusing symlinked outcomes directory lock file: {lock_path}"
            )
        lock_key = os.path.realpath(str(lock_path))
        with _OUTCOMES_LOCK_GUARD:
            if lock_key in _HELD_OUTCOMES_LOCKS:
                raise PreDispatchCheckError(
                    f"outcomes directory is already locked in-process: {lock_dir}"
                )
            fd = os.open(
                os.fsencode(str(lock_path)),
                os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                os.close(fd)
                raise PreDispatchCheckError(
                    f"outcomes directory is already locked by another active runner: {lock_dir}"
                ) from exc
            _HELD_OUTCOMES_LOCKS.add(lock_key)
        return fd, lock_key

    @staticmethod
    def _release_outcomes_dir_lock(fd: int, lock_key: str) -> None:
        with _OUTCOMES_LOCK_GUARD:
            _HELD_OUTCOMES_LOCKS.discard(lock_key)
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass

    def _run_per_arm_auth_check(self) -> str | None:
        """Re-verify online budget authorization before launching an arm; return failure reason or None."""
        fn = self.per_arm_auth_check
        if fn is None:
            candidate = getattr(self.proxy_factory, "reverify_authorization", None)
            if callable(candidate):
                fn = candidate
        if fn is None:
            return None
        try:
            fn()
        except Exception as exc:
            return f"authorization_reverify_failed: {exc}"
        return None

    def _ledger_metrics_for_exhausted_attempts(
        self, used_arm_run_ids: Sequence[str]
    ) -> dict[str, Any]:
        sum_fn = getattr(self.proxy_factory, "arm_spend_summary", None)
        cost_usd_micros = 0
        usage_incomplete = 0
        if callable(sum_fn):
            summary = sum_fn(used_arm_run_ids)
            if isinstance(summary, Mapping):
                cost_usd_micros = int(summary.get("cost_usd_micros", 0) or 0)
                usage_incomplete = int(summary.get("usage_incomplete_requests", 0) or 0)
        return {
            "input_tokens": 0,
            "output_tokens": 0,
            "usage_by_category": self._zero_usage_by_category(),
            "cost_usd_micros": cost_usd_micros,
            "usage_incomplete_requests": usage_incomplete,
            "over_reserve_requests": 0,
            "unclassified_usage_requests": 0,
            "request_model_mismatch_requests": 0,
            "response_model_mismatch_requests": 0,
            "upstream_pre_first_token_error_requests": 0,
            "token_cap_exceeded": False,
            "truncation_reason": "none",
            "models_seen": [],
        }

    @property
    def halt_marker_path(self) -> Path:
        return self.outcomes_path.parent / "halt.json"

    def _write_halt_marker(
        self,
        *,
        reason: str,
        result: str,
        arm_run_id: str | None,
    ) -> dict[str, Any]:
        """Atomically persist a durable halt marker (halt.json) with fsync."""
        self.outcomes_path.parent.mkdir(parents=True, exist_ok=True)
        marker_path = self.halt_marker_path
        if os.path.islink(marker_path):
            raise PreDispatchCheckError(f"refusing symlinked halt marker: {marker_path}")
        payload = {
            "schema": "rsia.runner_halt.v1",
            "registration_id": self.registration_id,
            "reason": str(reason),
            "result": str(result),
            "arm_run_id": arm_run_id,
            "halted_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        tmp_path = marker_path.with_suffix(".json.tmp")
        if os.path.islink(tmp_path):
            raise PreDispatchCheckError(f"refusing symlinked halt temp file: {tmp_path}")
        encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
        fd = os.open(
            os.fsencode(str(tmp_path)),
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            os.write(fd, encoded)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, marker_path)
        try:
            dir_fd = os.open(os.fsencode(str(marker_path.parent)), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
        return payload

    def _load_halt_marker_strict(self) -> dict[str, Any] | None:
        marker_path = self.halt_marker_path
        if not os.path.lexists(marker_path):
            return None
        if marker_path.is_symlink() or not marker_path.is_file():
            raise PreDispatchCheckError(f"halt marker is not a regular file: {marker_path}")
        try:
            doc = json.loads(marker_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            raise PreDispatchCheckError(
                f"failed to parse halt marker {marker_path}: {exc}"
            ) from exc
        if (
            not isinstance(doc, dict)
            or doc.get("schema") != "rsia.runner_halt.v1"
            or doc.get("registration_id") != self.registration_id
            or type(doc.get("reason")) is not str
            or not doc["reason"]
            or doc.get("result") not in ("invalid", "invalid_budget_stopped")
        ):
            raise PreDispatchCheckError(f"invalid or mismatched halt marker: {marker_path}")
        return doc

    @staticmethod
    def _persist_transcript_file(
        run_dir: Path,
        subtask_idx: int,
        subtask_id: str,
        session_id: str,
        transcript_bytes: bytes,
    ) -> None:
        """Persist raw transcript outside worktree/home under runs/<arm_run_id>/transcripts/ for recovery."""
        t_dir = run_dir / "transcripts"
        if os.path.islink(t_dir):
            raise InfraFailureError(f"refusing symlinked transcripts directory: {t_dir}")
        t_dir.mkdir(mode=0o700, parents=False, exist_ok=True)
        safe_st = re.sub(r"[^A-Za-z0-9._-]+", "_", str(subtask_id)).strip("._") or "subtask"
        safe_sid = re.sub(r"[^A-Za-z0-9._-]+", "_", str(session_id)).strip("._") or "session"
        t_path = t_dir / f"{subtask_idx:03d}__{safe_st}__{safe_sid}.txt"
        fd = os.open(
            os.fsencode(str(t_path)),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            os.write(fd, transcript_bytes)
            os.fsync(fd)
        finally:
            os.close(fd)

    def _recover_transcript_hashes_from_run_dir(
        self, final_aid: str, row: Mapping[str, Any]
    ) -> list[dict[str, Any]]:
        t_dir = self.eval_root / self.registration_id / "runs" / final_aid / "transcripts"
        if not os.path.lexists(t_dir) or t_dir.is_symlink() or not t_dir.is_dir():
            return []
        row_subtasks = row.get("subtasks") if isinstance(row.get("subtasks"), list) else []
        recovered: list[dict[str, Any]] = []
        for idx, path in enumerate(sorted(t_dir.iterdir(), key=lambda p: p.name)):
            if path.is_symlink() or not path.is_file():
                continue
            try:
                fd = os.open(
                    os.fsencode(str(path)),
                    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
                )
            except OSError:
                continue
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    continue
                with os.fdopen(fd, "rb") as handle:
                    fd = -1
                    raw = handle.read()
            finally:
                if fd >= 0:
                    os.close(fd)
            parts = path.stem.split("__", 2)
            if len(parts) == 3:
                st_id, sess_id = parts[1], parts[2]
            else:
                st_id = (
                    str(row_subtasks[idx].get("subtask_id"))
                    if idx < len(row_subtasks) and isinstance(row_subtasks[idx], Mapping)
                    else path.stem
                )
                sess_id = path.stem
            recovered.append(
                {
                    "subtask_id": st_id,
                    "session_id": sess_id,
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "bytes": len(raw),
                }
            )
        return recovered

    def _require_kernel_attempt_ledger_binding(
        self,
    ) -> tuple[Callable[..., dict[str, str]], Callable[[str], dict[str, str] | None], Callable[[], frozenset[str]], str]:
        """Require dispatch-ledger mutual-binding hooks on proxy_factory whenever kernel_handle is active."""
        rec_fn = getattr(self.proxy_factory, "record_kernel_attempt", None)
        kb_fn = getattr(self.proxy_factory, "kernel_attempt_binding", None)
        ids_fn = getattr(self.proxy_factory, "recorded_kernel_attempt_ids", None)
        led_inst = getattr(self.proxy_factory, "ledger_instance_id", None)
        if (
            not callable(rec_fn)
            or not callable(kb_fn)
            or not callable(ids_fn)
            or not dispatch_ledger.is_valid_ledger_instance_id(led_inst)
        ):
            raise PreDispatchCheckError(
                "kernel_handle runs require a dispatch ledger exposing record_kernel_attempt, "
                "kernel_attempt_binding, recorded_kernel_attempt_ids, and a valid ledger_instance_id"
            )
        assert isinstance(led_inst, str)
        return rec_fn, kb_fn, ids_fn, led_inst

    @staticmethod
    def _outcome_row_has_zero_spend_and_tokens(row: Mapping[str, Any] | None) -> bool:
        """Return True iff `row` is a mapping whose cost and all token/usage counters are exact integer 0."""
        if not isinstance(row, Mapping):
            return False
        for req_key in ("cost_usd_micros", "input_tokens", "output_tokens"):
            val = row.get(req_key)
            if type(val) is not int or val != 0:
                return False
        for opt_key in (
            "usage_incomplete_requests",
            "over_reserve_requests",
            "unclassified_usage_requests",
        ):
            if opt_key in row and row[opt_key] is not None:
                val = row[opt_key]
                if type(val) is not int or val != 0:
                    return False
        if "usage_by_category" in row and row["usage_by_category"] is not None:
            ubc = row["usage_by_category"]
            if not isinstance(ubc, Mapping):
                return False
            for v in ubc.values():
                if type(v) is not int or v != 0:
                    return False
        return True

    def _verify_completed_arm_attempt_binding(
        self,
        *,
        aid: str,
        outcome_row: Mapping[str, Any] | None,
        instances_parent: Path,
        expected_ksha: str,
        dispatch_recorded_ids: frozenset[str],
        existing_exposure_ids: frozenset[str],
        related_aids: Sequence[str] = (),
    ) -> str:
        """Unified completed-arm verification used across manifest recovery, outcome preflight, and manifest preflight.

        - If `aid` has a recorded dispatch in `dispatch_recorded_ids`: verify
          ledger binding and on-disk `kernel_attempt.json` as usual.
        - If `aid` has ZERO dispatches (not even a WAL `begin`): allow ONLY when
          the outcome row's cost and every token/usage counter are 0 (or, for an
          exhausted `infra_failure` row, a related prior attempt has a recorded
          dispatch) AND ledger binding matches. On-disk `kernel_attempt.json`
          is required unless ALL four hold: `invalid_reason == "infra_failure"`,
          `backend_pid is None`, zero dispatches for `aid`, and `aid` has no
          exposure row (in which case a missing record file is allowed while
          ledger binding and any present record file must still match). Any
          non-zero cost/token or missing/mismatched binding, directory, or
          record fails closed with `PreDispatchCheckError`.
        """
        has_dispatch = aid in dispatch_recorded_ids
        allow_missing_record = (
            isinstance(outcome_row, Mapping)
            and outcome_row.get("invalid_reason") == "infra_failure"
            and outcome_row.get("backend_pid") is None
            and not has_dispatch
            and aid not in existing_exposure_ids
        )
        verified_ksha = self._verify_prior_used_attempt_kernel_digest(
            aid=aid,
            instances_parent=instances_parent,
            expected_ksha=expected_ksha,
            has_dispatch=has_dispatch,
            has_exposure_or_outcome=not allow_missing_record,
        )
        if not has_dispatch:
            if not isinstance(outcome_row, Mapping):
                raise PreDispatchCheckError(
                    f"resume refused: completed attempt {aid!r} has zero dispatches in dispatch ledger "
                    "and no matching outcome row"
                )
            is_infra = str(outcome_row.get("invalid_reason") or "") == "infra_failure"
            has_related_dispatch = is_infra and any(
                a in dispatch_recorded_ids for a in related_aids
            )
            if not has_related_dispatch and not self._outcome_row_has_zero_spend_and_tokens(
                outcome_row
            ):
                raise PreDispatchCheckError(
                    f"resume refused: completed attempt {aid!r} has zero dispatches in dispatch ledger "
                    "but non-zero spend or token counters in outcome row"
                )
        return verified_ksha

    def _verify_prior_used_attempt_kernel_digest(
        self,
        *,
        aid: str,
        instances_parent: Path,
        expected_ksha: str,
        has_dispatch: bool = True,
        has_exposure_or_outcome: bool = False,
    ) -> str:
        """Mutually verify `<instances_parent>/<aid>/kernel_attempt.json` AND dispatch ledger WAL against `expected_ksha`.

        Fails closed with `PreDispatchCheckError` whenever:
          - the dispatch ledger WAL lacks a matching `kernel_attempt` binding
            (`ledger_instance_id` and `kernel_binary_sha256`),
          - `kernel_attempt.json` exists on disk (regardless of dispatch count)
            and is corrupt, a symlink, or disagrees with the ledger binding,
          - `instances/<aid>` is a symlink or non-directory, or
          - `kernel_attempt.json` is missing when the ledger has any dispatch
            (including WAL `begin`), exposure record, or outcome row for `aid`.

        When the ledger has a valid `kernel_attempt` binding matching the active
        ledger and kernel digest, ZERO dispatches (not even a WAL `begin`),
        ZERO exposure/outcome records, and NO `kernel_attempt.json` on disk
        (interrupted between WAL append and record rename, or ENOSPC on mkdir),
        logs a warning and treats the attempt as consumed so resume advances to
        the next attempt number without reusing `aid`.
        """
        _rec_fn, kb_fn, _ids_fn, expected_led_inst = self._require_kernel_attempt_ledger_binding()
        ledger_binding = kb_fn(aid)
        if not isinstance(ledger_binding, Mapping):
            raise PreDispatchCheckError(
                f"resume refused: prior used attempt {aid!r} has no matching kernel_attempt "
                "binding in dispatch ledger (possible backfilled or swapped directory)"
            )
        b_led_inst = ledger_binding.get("ledger_instance_id")
        b_ksha = ledger_binding.get("kernel_binary_sha256")
        b_nonce = ledger_binding.get("attempt_nonce")
        if (
            type(b_led_inst) is not str
            or not hmac.compare_digest(b_led_inst, expected_led_inst)
        ):
            raise PreDispatchCheckError(
                f"resume refused: prior used attempt {aid!r} dispatch ledger binding "
                f"ledger_instance_id ({b_led_inst!r}) does not match active ledger ({expected_led_inst!r})"
            )
        if type(b_ksha) is not str or not hmac.compare_digest(b_ksha, expected_ksha):
            raise PreDispatchCheckError(
                f"resume refused: prior used attempt {aid!r} dispatch ledger kernel_binary_sha256 "
                f"({b_ksha!r}) does not match current VerifiedKernelHandle ({expected_ksha!r})"
            )
        rb = _active_rsia_backend()
        inst_dir = instances_parent / aid
        if os.path.islink(inst_dir) or (os.path.lexists(inst_dir) and not os.path.isdir(inst_dir)):
            raise PreDispatchCheckError(
                f"resume refused: prior used attempt {aid!r} has missing or invalid "
                f"kernel digest record: instance directory is not a real directory: {inst_dir}"
            )
        rec_path = inst_dir / rb.KERNEL_ATTEMPT_RECORD_NAME
        if (
            not os.path.lexists(rec_path)
            and not has_dispatch
            and not has_exposure_or_outcome
        ):
            _LOGGER.warning(
                "resume: prior ledger-bound attempt %s has zero dispatches, exposure, or outcome "
                "and no %s on disk (interrupted before record commit); treating attempt as used "
                "and advancing to next attempt number",
                aid,
                rb.KERNEL_ATTEMPT_RECORD_NAME,
            )
            return b_ksha
        try:
            prior_ksha = rb.read_kernel_attempt_record_strict(
                inst_dir,
                expected_arm_run_id=aid,
                expected_ledger_instance_id=b_led_inst,
                expected_attempt_nonce=b_nonce if isinstance(b_nonce, str) else None,
                require_ledger_binding=True,
            )
        except rb.PaidKernelIdentityError as exc:
            raise PreDispatchCheckError(
                f"resume refused: prior used attempt {aid!r} has missing or invalid "
                f"kernel digest record: {exc}"
            ) from exc
        if not hmac.compare_digest(prior_ksha, expected_ksha):
            raise PreDispatchCheckError(
                f"resume refused: prior used attempt {aid!r} kernel_binary_sha256 "
                f"({prior_ksha!r}) does not match current VerifiedKernelHandle ({expected_ksha!r})"
            )
        return prior_ksha

    def _recover_missing_manifest_entries(
        self,
        *,
        existing_rows: Sequence[Mapping[str, Any]],
        manifest_entries: list[dict[str, Any]],
        runs_parent: Path,
        instances_parent: Path | None = None,
        existing_exposure_ids: frozenset[str],
        existing_ledger_ids: frozenset[str],
        dispatch_recorded_ids: frozenset[str] | None = None,
        existing_outcome_aids: frozenset[str] = frozenset(),
    ) -> bool:
        """Recover manifest entries for outcomes persisted before a crash prior to manifest write."""
        known_aids = {str(e.get("arm_run_id", "")) for e in manifest_entries}
        sum_fn = getattr(self.proxy_factory, "arm_spend_summary", None)
        has_ledger_sum = callable(sum_fn)
        eff_instances_parent = (
            instances_parent
            if instances_parent is not None
            else (self.eval_root / self.registration_id / "instances")
        )
        eff_dispatch_ids = (
            existing_ledger_ids if dispatch_recorded_ids is None else dispatch_recorded_ids
        )
        expected_ksha = (
            _kernel_handle_prop(self.kernel_handle, "binary_sha256")
            if self.kernel_handle is not None
            else None
        )
        recovered_any = False

        for row in existing_rows:
            final_aid = str(row.get("arm_run_id", ""))
            if not final_aid or final_aid in known_aids:
                continue
            cid = str(row["cluster_id"])
            arm = str(row["arm"])
            ridx = int(row["run_index"])
            cand_id = row.get("candidate_id") if self.level == "l1" else None

            matched_attempts: list[tuple[int, str]] = []
            seen_final = False
            for att in range(self.max_infra_reruns + 1):
                aid = dispatch_ledger.derive_arm_run_id(
                    registration_id=self.registration_id,
                    cluster_id=cid,
                    arm=arm,
                    candidate_id=cand_id,
                    run_index=ridx,
                    attempt_no=att,
                )
                if aid == final_aid:
                    seen_final = True
                    matched_attempts.append((att, aid))
                elif (
                    os.path.lexists(runs_parent / aid)
                    or os.path.lexists(eff_instances_parent / aid)
                    or aid in existing_exposure_ids
                    or aid in existing_ledger_ids
                ):
                    matched_attempts.append((att, aid))
            if not seen_final:
                matched_attempts.append((self.max_infra_reruns, final_aid))

            rec_attempts: list[dict[str, Any]] = []
            for att, aid in matched_attempts:
                if has_ledger_sum:
                    m = self._ledger_metrics_for_exhausted_attempts([aid])
                    cost_micros = int(m["cost_usd_micros"])
                    u_inc = int(m["usage_incomplete_requests"])
                elif aid == final_aid:
                    cost_micros = int(row.get("cost_usd_micros") or 0)
                    u_inc = int(row.get("usage_incomplete_requests") or 0)
                else:
                    cost_micros = 0
                    u_inc = 0
                if aid == final_aid:
                    inv = str(row.get("invalid_reason") or "")
                    trunc = str(row.get("truncation_reason") or "none")
                    status = inv or (trunc if trunc != "none" else "completed")
                    in_tok = int(row.get("input_tokens") or 0)
                    out_tok = int(row.get("output_tokens") or 0)
                    over_r = int(row.get("over_reserve_requests") or 0)
                    unclass = int(row.get("unclassified_usage_requests") or 0)
                    lat_ms = row.get("latency_ms")
                else:
                    status = "prior_used_attempt"
                    in_tok = 0
                    out_tok = 0
                    over_r = 0
                    unclass = 0
                    lat_ms = None
                rec_entry: dict[str, Any] = {
                    "attempt_no": att,
                    "arm_run_id": aid,
                    "status": status,
                    "cost_usd_micros": cost_micros,
                    "input_tokens": in_tok,
                    "output_tokens": out_tok,
                    "usage_incomplete_requests": u_inc,
                    "over_reserve_requests": over_r,
                    "unclassified_usage_requests": unclass,
                    "latency_ms": lat_ms,
                }
                if aid != final_aid and expected_ksha is not None:
                    rec_entry["kernel_binary_sha256"] = self._verify_prior_used_attempt_kernel_digest(
                        aid=aid,
                        instances_parent=eff_instances_parent,
                        expected_ksha=expected_ksha,
                        has_dispatch=(aid in eff_dispatch_ids),
                        has_exposure_or_outcome=(
                            aid in existing_exposure_ids or aid in existing_outcome_aids
                        ),
                    )
                    rec_entry["backend_pid"] = None
                elif aid == final_aid and expected_ksha is not None:
                    rec_entry["kernel_binary_sha256"] = self._verify_completed_arm_attempt_binding(
                        aid=final_aid,
                        outcome_row=row,
                        instances_parent=eff_instances_parent,
                        expected_ksha=expected_ksha,
                        dispatch_recorded_ids=eff_dispatch_ids,
                        existing_exposure_ids=existing_exposure_ids,
                        related_aids=tuple(a for _att, a in matched_attempts),
                    )
                elif aid == final_aid and "kernel_binary_sha256" in row:
                    rec_entry["kernel_binary_sha256"] = row.get("kernel_binary_sha256")
                if aid == final_aid and "backend_pid" in row:
                    rec_entry["backend_pid"] = row.get("backend_pid")
                rec_attempts.append(rec_entry)

            subtask_hashes = self._recover_transcript_hashes_from_run_dir(final_aid, row)
            manifest_entries.append(
                {
                    "arm_run_id": final_aid,
                    "cluster_id": cid,
                    "arm": arm,
                    "run_index": ridx,
                    "subtasks": subtask_hashes,
                    "attempts": rec_attempts,
                    "total_attempts_cost_usd_micros": sum(
                        int(a["cost_usd_micros"]) for a in rec_attempts
                    ),
                    "recovered": True,
                }
            )
            known_aids.add(final_aid)
            recovered_any = True

        if recovered_any:
            self._write_transcript_manifest(manifest_entries)
        return recovered_any

    @staticmethod
    def _json_safe_value(value: Any) -> Any:
        if isinstance(value, Fraction):
            return f"{value.numerator}/{value.denominator}"
        if isinstance(value, Mapping):
            return {str(k): TwoArmRunner._json_safe_value(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [TwoArmRunner._json_safe_value(v) for v in value]
        return value

    def _snapshot_interim_result(self) -> dict[str, Any] | None:
        cb = self.on_arm_complete
        if cb is None or not (hasattr(cb, "evaluated") and hasattr(cb, "result")):
            return None
        res = getattr(cb, "result", None)
        if not isinstance(res, Mapping):
            return None
        return self._json_safe_value(res)

    def run_all(self, plan: Sequence[ArmRunSpec]) -> dict[str, Any]:
        """Execute scheduled arm runs strictly serially and persist final outcomes."""
        self._verify_hidden_paths_disjoint_from_mounts(plan)
        plan_hidden: list[Path] = []
        for sp in plan:
            for st in sp.subtasks:
                for p in (st.hidden_test_file, st.hidden_tests_dir, st.expected_answer_path):
                    if p is not None:
                        plan_hidden.append(Path(p))
        self._plan_grader_forbidden_paths = tuple(plan_hidden)
        plan_has_test_command = any(
            subtask.test_command is not None for spec in plan for subtask in spec.subtasks
        )

        lock_fd, lock_key = self._acquire_outcomes_dir_lock()
        sig_cm: Any = (
            _active_rsia_backend().install_kernel_handle_signal_cleanup()
            if self.kernel_handle is not None
            else contextlib.nullcontext()
        )
        try:
            with sig_cm:
                return self._run_all_locked(
                    plan,
                    plan_has_test_command=plan_has_test_command,
                )
        finally:
            self._release_outcomes_dir_lock(lock_fd, lock_key)

    def _run_all_locked(
        self,
        plan: Sequence[ArmRunSpec],
        *,
        plan_has_test_command: bool,
    ) -> dict[str, Any]:
        # FIRST check after lock: durable halt marker or prior budget_stopped outcome blocks ALL work
        # (zero self_check_bwrap, zero proxy, zero sandbox, zero dispatches).
        halt_doc = self._load_halt_marker_strict()
        existing_rows_early, _ = self._load_existing_outcome_rows_strict()
        has_budget_stopped_row = any(
            r.get("invalid_reason") == "budget_stopped" for r in existing_rows_early
        )
        if halt_doc is not None or has_budget_stopped_row:
            early_manifest_entries = self._load_existing_transcript_manifest_strict()
            if halt_doc is not None:
                halt_result = str(halt_doc["result"])
                halt_reason = str(halt_doc["reason"])
                halted_cleanup = halt_reason == "cleanup_unconfirmed"
            else:
                halt_result = "invalid_budget_stopped"
                halt_reason = "budget_stopped"
                halted_cleanup = False
            return {
                "registration_id": self.registration_id,
                "level": self.level,
                "outcomes": existing_rows_early,
                "stopped_reason": halt_reason,
                "result": halt_result,
                "halted_unconfirmed_cleanup": halted_cleanup,
                "bwrap_env_record": self.bwrap_env_record,
                "interim_result": self._snapshot_interim_result(),
                "total_cost_usd_micros_all_attempts": self._manifest_total_cost_all_attempts(
                    early_manifest_entries
                ),
            }

        if self.kernel_handle is not None:
            _validate_kernel_handle_strict(self.kernel_handle)

        existing_rows: list[dict[str, Any]] = []
        existing_keys: set[tuple[Any, ...]] = set()
        existing_exposure_ids: frozenset[str] = frozenset()
        dispatch_recorded_ids: frozenset[str] = frozenset()
        existing_ledger_ids: frozenset[str] = frozenset()
        existing_outcome_aids: frozenset[str] = frozenset()
        manifest_entries: list[dict[str, Any]] = []
        planned_arm_run_ids: frozenset[str] | None = None
        runs_parent = self.eval_root / self.registration_id / "runs"
        instances_parent = self.eval_root / self.registration_id / "instances"
        verified_prior_attempt_digests: dict[str, str] = {}

        if self.allow_resume:
            plan_keys: set[tuple[Any, ...]] = set()
            for spec in plan:
                key = self._outcome_key_from_spec(spec)
                if key in plan_keys:
                    raise PreDispatchCheckError(
                        f"plan contains duplicate outcome key: {key!r}"
                    )
                plan_keys.add(key)
            existing_rows, existing_keys = self._load_existing_outcome_rows_strict()
            manifest_entries = self._load_existing_transcript_manifest_strict()
            existing_rows_by_aid: dict[str, Mapping[str, Any]] = {
                str(r["arm_run_id"]): r
                for r in existing_rows
                if isinstance(r.get("arm_run_id"), str) and r.get("arm_run_id")
            }
            existing_outcome_aids = frozenset(existing_rows_by_aid)
            expected_ksha: str | None = (
                _kernel_handle_prop(self.kernel_handle, "binary_sha256")
                if self.kernel_handle is not None
                else None
            )
            if expected_ksha is not None:
                for idx, prior_row in enumerate(existing_rows):
                    prior_ksha = prior_row.get("kernel_binary_sha256")
                    if type(prior_ksha) is not str or not hmac.compare_digest(
                        prior_ksha, expected_ksha
                    ):
                        raise PreDispatchCheckError(
                            f"resume refused: prior outcomes.jsonl row[{idx}] kernel_binary_sha256 "
                            f"({prior_ksha!r}) does not match current VerifiedKernelHandle ({expected_ksha!r})"
                        )
                for m_idx, m_entry in enumerate(manifest_entries):
                    attempts = m_entry.get("attempts")
                    if not isinstance(attempts, list):
                        continue
                    for a_idx, att_obj in enumerate(attempts):
                        if not isinstance(att_obj, Mapping):
                            continue
                        att_ksha = att_obj.get("kernel_binary_sha256")
                        if type(att_ksha) is not str or not hmac.compare_digest(
                            att_ksha, expected_ksha
                        ):
                            raise PreDispatchCheckError(
                                f"resume refused: prior transcript_manifest entry[{m_idx}].attempts[{a_idx}] "
                                f"kernel_binary_sha256 ({att_ksha!r}) does not match current "
                                f"VerifiedKernelHandle ({expected_ksha!r})"
                            )
            if self.exposure_ledger is not None:
                existing_exposure_ids = self.exposure_ledger.recorded_arm_run_ids()
            rec_fn = getattr(self.proxy_factory, "recorded_arm_run_ids", None)
            if callable(rec_fn):
                dispatch_recorded_ids = frozenset(rec_fn())
            existing_ledger_ids = dispatch_recorded_ids
            ka_ids_fn = getattr(self.proxy_factory, "recorded_kernel_attempt_ids", None)
            if callable(ka_ids_fn):
                existing_ledger_ids = existing_ledger_ids | frozenset(ka_ids_fn())
            self._recover_missing_manifest_entries(
                existing_rows=existing_rows,
                manifest_entries=manifest_entries,
                runs_parent=runs_parent,
                instances_parent=instances_parent,
                existing_exposure_ids=existing_exposure_ids,
                existing_ledger_ids=existing_ledger_ids,
                dispatch_recorded_ids=dispatch_recorded_ids,
                existing_outcome_aids=existing_outcome_aids,
            )
            # Preflight EVERY completed arm AND EVERY unfinished spec's prior used attempts
            # against dispatch ledger WAL bindings + on-disk kernel_attempt.json BEFORE launching
            # any arm or sending any request (zero dispatches on tampering/mismatch).
            if expected_ksha is not None:
                for idx, prior_row in enumerate(existing_rows):
                    final_aid = prior_row.get("arm_run_id")
                    if type(final_aid) is not str or not final_aid:
                        raise PreDispatchCheckError(
                            f"resume refused: prior outcomes.jsonl row[{idx}] has invalid arm_run_id {final_aid!r}"
                        )
                    cid = str(prior_row["cluster_id"])
                    arm = str(prior_row["arm"])
                    ridx = int(prior_row["run_index"])
                    cand_id = prior_row.get("candidate_id") if self.level == "l1" else None
                    valid_aids = [
                        dispatch_ledger.derive_arm_run_id(
                            registration_id=self.registration_id,
                            cluster_id=cid,
                            arm=arm,
                            candidate_id=cand_id,
                            run_index=ridx,
                            attempt_no=att,
                        )
                        for att in range(self.max_infra_reruns + 1)
                    ]
                    if final_aid not in valid_aids:
                        raise PreDispatchCheckError(
                            f"resume refused: prior outcomes.jsonl row[{idx}] arm_run_id "
                            f"({final_aid!r}) does not match any derived attempt for ({cid!r}, {arm!r}, {ridx})"
                        )
                    verified_prior_attempt_digests[final_aid] = (
                        self._verify_completed_arm_attempt_binding(
                            aid=final_aid,
                            outcome_row=prior_row,
                            instances_parent=instances_parent,
                            expected_ksha=expected_ksha,
                            dispatch_recorded_ids=dispatch_recorded_ids,
                            existing_exposure_ids=existing_exposure_ids,
                            related_aids=tuple(valid_aids),
                        )
                    )
                    for other_aid in valid_aids:
                        if other_aid == final_aid:
                            continue
                        if (
                            os.path.lexists(runs_parent / other_aid)
                            or os.path.lexists(instances_parent / other_aid)
                            or other_aid in existing_exposure_ids
                            or other_aid in existing_ledger_ids
                        ):
                            verified_prior_attempt_digests[other_aid] = (
                                self._verify_prior_used_attempt_kernel_digest(
                                    aid=other_aid,
                                    instances_parent=instances_parent,
                                    expected_ksha=expected_ksha,
                                    has_dispatch=(other_aid in dispatch_recorded_ids),
                                    has_exposure_or_outcome=(
                                        other_aid in existing_exposure_ids
                                        or other_aid in existing_outcome_aids
                                    ),
                                )
                            )
                for m_idx, m_entry in enumerate(manifest_entries):
                    m_aid = m_entry.get("arm_run_id")
                    if type(m_aid) is not str or not m_aid:
                        raise PreDispatchCheckError(
                            f"resume refused: prior transcript_manifest entry[{m_idx}] has invalid arm_run_id {m_aid!r}"
                        )
                    if m_aid not in verified_prior_attempt_digests:
                        m_att_aids = tuple(
                            str(a.get("arm_run_id", ""))
                            for a in (m_entry.get("attempts") or ())
                            if isinstance(a, Mapping)
                            and isinstance(a.get("arm_run_id"), str)
                            and a.get("arm_run_id")
                        )
                        verified_prior_attempt_digests[m_aid] = (
                            self._verify_completed_arm_attempt_binding(
                                aid=m_aid,
                                outcome_row=existing_rows_by_aid.get(m_aid),
                                instances_parent=instances_parent,
                                expected_ksha=expected_ksha,
                                dispatch_recorded_ids=dispatch_recorded_ids,
                                existing_exposure_ids=existing_exposure_ids,
                                related_aids=m_att_aids,
                            )
                        )
                    m_atts = m_entry.get("attempts")
                    if isinstance(m_atts, list):
                        for a_idx, att_obj in enumerate(m_atts):
                            if not isinstance(att_obj, Mapping):
                                continue
                            att_aid = att_obj.get("arm_run_id")
                            if type(att_aid) is not str or not att_aid:
                                raise PreDispatchCheckError(
                                    f"resume refused: prior transcript_manifest entry[{m_idx}].attempts[{a_idx}] "
                                    f"has invalid arm_run_id {att_aid!r}"
                                )
                            if att_aid not in verified_prior_attempt_digests:
                                verified_prior_attempt_digests[att_aid] = (
                                    self._verify_prior_used_attempt_kernel_digest(
                                        aid=att_aid,
                                        instances_parent=instances_parent,
                                        expected_ksha=expected_ksha,
                                        has_dispatch=(att_aid in dispatch_recorded_ids),
                                        has_exposure_or_outcome=(
                                            att_aid in existing_exposure_ids
                                            or att_aid in existing_outcome_aids
                                        ),
                                    )
                                )
                for spec in plan:
                    if self._outcome_key_from_spec(spec) in existing_keys:
                        continue
                    for att in range(self.max_infra_reruns + 1):
                        aid = dispatch_ledger.derive_arm_run_id(
                            registration_id=self.registration_id,
                            cluster_id=spec.cluster_id,
                            arm=spec.arm,
                            candidate_id=spec.candidate_id if self.level == "l1" else None,
                            run_index=spec.run_index,
                            attempt_no=att,
                        )
                        if (
                            os.path.lexists(runs_parent / aid)
                            or os.path.lexists(instances_parent / aid)
                            or aid in existing_exposure_ids
                            or aid in existing_ledger_ids
                        ):
                            verified_prior_attempt_digests[aid] = (
                                self._verify_prior_used_attempt_kernel_digest(
                                    aid=aid,
                                    instances_parent=instances_parent,
                                    expected_ksha=expected_ksha,
                                    has_dispatch=(aid in dispatch_recorded_ids),
                                    has_exposure_or_outcome=(
                                        aid in existing_exposure_ids
                                        or aid in existing_outcome_aids
                                    ),
                                )
                            )
        else:
            planned_arm_run_ids = self._preflight_no_resume_and_outcome_keys(plan)

        if self.require_bwrap_isolation or self._grader_isolation_enabled:
            rec = bwrap_mod.self_check_bwrap(self.bwrap_path)
            self.bwrap_env_record = rec.to_dict() if hasattr(rec, "to_dict") else dict(rec)
            if self.bwrap_env_record_path is not None:
                self.bwrap_env_record_path.parent.mkdir(parents=True, exist_ok=True)
                self.bwrap_env_record_path.write_text(
                    json.dumps(self.bwrap_env_record, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )

        self._run_pre_first_dispatch_once()
        outcomes: list[dict[str, Any]] = list(existing_rows)
        stopped_reason: str | None = None
        result_label: str | None = None
        halted_unconfirmed_cleanup = False
        first_proxy_ledger_checked = self.allow_resume

        if self.allow_resume and self.on_arm_complete is not None:
            for prev_row in existing_rows:
                if not self.on_arm_complete(prev_row):
                    stopped_reason = "callback_stop"
                    return {
                        "registration_id": self.registration_id,
                        "level": self.level,
                        "outcomes": outcomes,
                        "stopped_reason": stopped_reason,
                        "result": result_label,
                        "halted_unconfirmed_cleanup": halted_unconfirmed_cleanup,
                        "bwrap_env_record": self.bwrap_env_record,
                        "interim_result": self._snapshot_interim_result(),
                        "total_cost_usd_micros_all_attempts": self._manifest_total_cost_all_attempts(
                            manifest_entries
                        ),
                    }

        for spec in plan:
            if self.allow_resume and self._outcome_key_from_spec(spec) in existing_keys:
                continue

            start_attempt = 0
            used_attempts: list[int] = []
            used_arm_ids: list[str] = []
            attempt_records: list[dict[str, Any]] = []
            if self.allow_resume:
                max_att = self.max_infra_reruns
                expected_ksha_loop: str | None = (
                    _kernel_handle_prop(self.kernel_handle, "binary_sha256")
                    if self.kernel_handle is not None
                    else None
                )
                for att in range(max_att + 1):
                    aid = dispatch_ledger.derive_arm_run_id(
                        registration_id=self.registration_id,
                        cluster_id=spec.cluster_id,
                        arm=spec.arm,
                        candidate_id=spec.candidate_id if self.level == "l1" else None,
                        run_index=spec.run_index,
                        attempt_no=att,
                    )
                    if (
                        os.path.lexists(runs_parent / aid)
                        or os.path.lexists(instances_parent / aid)
                        or aid in existing_exposure_ids
                        or aid in existing_ledger_ids
                    ):
                        used_attempts.append(att)
                        used_arm_ids.append(aid)
                        prior_m = self._ledger_metrics_for_exhausted_attempts([aid])
                        prior_att_rec: dict[str, Any] = {
                            "attempt_no": att,
                            "arm_run_id": aid,
                            "status": "prior_used_attempt",
                            "cost_usd_micros": int(prior_m["cost_usd_micros"]),
                            "input_tokens": int(prior_m["input_tokens"]),
                            "output_tokens": int(prior_m["output_tokens"]),
                            "usage_incomplete_requests": int(
                                prior_m["usage_incomplete_requests"]
                            ),
                            "over_reserve_requests": 0,
                            "unclassified_usage_requests": 0,
                            "latency_ms": None,
                        }
                        if expected_ksha_loop is not None:
                            prior_ksha_disk = verified_prior_attempt_digests.get(aid)
                            if prior_ksha_disk is None:
                                prior_ksha_disk = self._verify_prior_used_attempt_kernel_digest(
                                    aid=aid,
                                    instances_parent=instances_parent,
                                    expected_ksha=expected_ksha_loop,
                                    has_dispatch=(aid in dispatch_recorded_ids),
                                    has_exposure_or_outcome=(
                                        aid in existing_exposure_ids
                                        or aid in existing_outcome_aids
                                    ),
                                )
                            prior_att_rec["kernel_binary_sha256"] = prior_ksha_disk
                            prior_att_rec["backend_pid"] = None
                        attempt_records.append(prior_att_rec)
                start_attempt = (max(used_attempts) + 1) if used_attempts else 0

            if start_attempt > self.max_infra_reruns:
                last_aid = used_arm_ids[-1]
                exhausted_ksha = (
                    attempt_records[-1]["kernel_binary_sha256"]
                    if self.kernel_handle is not None
                    else None
                )
                final_row = self._build_outcome_row(
                    spec,
                    arm_run_id=last_aid,
                    y=None,
                    truncation_reason="none",
                    invalid_reason="infra_failure",
                    moved_paths=(),
                    latency_ms=None,
                    subtasks=None,
                    metrics=self._ledger_metrics_for_exhausted_attempts(used_arm_ids),
                    kernel_binary_sha256=exhausted_ksha,
                    backend_pid=None,
                    endpoint_class=(
                        "loopback"
                        if getattr(self.proxy_factory, "upstream_is_loopback", None) is True
                        else None
                    ),
                )
                self._append_outcome_row(final_row)
                outcomes.append(final_row)
                manifest_entries.append(
                    {
                        "arm_run_id": final_row["arm_run_id"],
                        "cluster_id": spec.cluster_id,
                        "arm": spec.arm,
                        "run_index": spec.run_index,
                        "subtasks": [],
                        "attempts": attempt_records,
                        "total_attempts_cost_usd_micros": sum(
                            int(a["cost_usd_micros"]) for a in attempt_records
                        ),
                    }
                )
                self._write_transcript_manifest(manifest_entries)
                if self.on_arm_complete is not None and not self.on_arm_complete(final_row):
                    stopped_reason = "callback_stop"
                    break
                continue

            final_row = None
            final_hashes: list[dict[str, Any]] = []
            budget_stopped = False
            cleanup_halted = False
            auth_halted = False

            for attempt_no in range(start_attempt, self.max_infra_reruns + 1):
                # Re-verify online budget authorization before EVERY attempt including reruns (plan2:D-79, plan2:D-105).
                auth_fail_reason = self._run_per_arm_auth_check()
                if auth_fail_reason is not None:
                    attempt_aid = dispatch_ledger.derive_arm_run_id(
                        registration_id=self.registration_id,
                        cluster_id=spec.cluster_id,
                        arm=spec.arm,
                        candidate_id=spec.candidate_id if self.level == "l1" else None,
                        run_index=spec.run_index,
                        attempt_no=attempt_no,
                    )
                    self._write_halt_marker(
                        reason=auth_fail_reason,
                        result="invalid_budget_stopped",
                        arm_run_id=attempt_aid,
                    )
                    stopped_reason = auth_fail_reason
                    result_label = "invalid_budget_stopped"
                    auth_halted = True
                    break
                try:
                    row, hashes, budget_stopped = self._run_one_attempt(
                        spec,
                        attempt_no=attempt_no,
                        plan_has_test_command=plan_has_test_command,
                        preflight_planned_ids=(
                            None if first_proxy_ledger_checked else planned_arm_run_ids
                        ),
                    )
                    first_proxy_ledger_checked = True
                    attempt_status = (
                        "budget_stopped"
                        if budget_stopped
                        else (
                            row["invalid_reason"]
                            or (
                                row["truncation_reason"]
                                if row["truncation_reason"] != "none"
                                else "completed"
                            )
                        )
                    )
                    att_rec: dict[str, Any] = {
                        "attempt_no": attempt_no,
                        "arm_run_id": row["arm_run_id"],
                        "status": attempt_status,
                        "cost_usd_micros": int(row["cost_usd_micros"]),
                        "input_tokens": int(row["input_tokens"]),
                        "output_tokens": int(row["output_tokens"]),
                        "usage_incomplete_requests": int(
                            row["usage_incomplete_requests"]
                        ),
                        "over_reserve_requests": int(row["over_reserve_requests"]),
                        "unclassified_usage_requests": int(
                            row["unclassified_usage_requests"]
                        ),
                        "latency_ms": row["latency_ms"],
                    }
                    if "kernel_binary_sha256" in row:
                        att_rec["kernel_binary_sha256"] = row["kernel_binary_sha256"]
                    if "backend_pid" in row:
                        att_rec["backend_pid"] = row["backend_pid"]
                    attempt_records.append(att_rec)
                    final_row = row
                    final_hashes = hashes
                    break
                except CleanupHaltError as exc:
                    first_proxy_ledger_checked = True
                    arm_run_id = dispatch_ledger.derive_arm_run_id(
                        registration_id=self.registration_id,
                        cluster_id=spec.cluster_id,
                        arm=spec.arm,
                        candidate_id=spec.candidate_id if self.level == "l1" else None,
                        run_index=spec.run_index,
                        attempt_no=attempt_no,
                    )
                    settled_m = getattr(exc, "_settled_metrics", None)
                    m_dict = settled_m if isinstance(settled_m, Mapping) else {}
                    exc_ksha = getattr(
                        exc,
                        "_kernel_binary_sha256",
                        (
                            _kernel_handle_prop(self.kernel_handle, "binary_sha256")
                            if self.kernel_handle is not None
                            else None
                        ),
                    )
                    exc_bpid = getattr(exc, "_backend_pid", None)
                    cl_rec: dict[str, Any] = {
                        "attempt_no": attempt_no,
                        "arm_run_id": arm_run_id,
                        "status": "cleanup_unconfirmed",
                        "cost_usd_micros": int(m_dict.get("cost_usd_micros", 0) or 0),
                        "input_tokens": int(m_dict.get("input_tokens", 0) or 0),
                        "output_tokens": int(m_dict.get("output_tokens", 0) or 0),
                        "usage_incomplete_requests": int(
                            m_dict.get("usage_incomplete_requests", 0) or 0
                        ),
                        "over_reserve_requests": int(
                            m_dict.get("over_reserve_requests", 0) or 0
                        ),
                        "unclassified_usage_requests": int(
                            m_dict.get("unclassified_usage_requests", 0) or 0
                        ),
                        "latency_ms": getattr(exc, "_latency_ms", None),
                    }
                    if self.kernel_handle is not None or exc_ksha is not None:
                        cl_rec["kernel_binary_sha256"] = exc_ksha
                        cl_rec["backend_pid"] = exc_bpid
                    attempt_records.append(cl_rec)
                    final_row = self._build_outcome_row(
                        spec,
                        arm_run_id=arm_run_id,
                        y=None,
                        truncation_reason="none",
                        invalid_reason="infra_failure",
                        moved_paths=getattr(exc, "_moved_paths", ()),
                        latency_ms=getattr(exc, "_latency_ms", None),
                        subtasks=None,
                        metrics=settled_m,
                        kernel_binary_sha256=exc_ksha,
                        backend_pid=exc_bpid,
                        endpoint_class=getattr(
                            exc,
                            "_endpoint_class",
                            (
                                "loopback"
                                if getattr(self.proxy_factory, "upstream_is_loopback", None) is True
                                else None
                            ),
                        ),
                    )
                    final_hashes = []
                    cleanup_halted = True
                    break
                except InfraFailureError as exc:
                    first_proxy_ledger_checked = True
                    arm_run_id = dispatch_ledger.derive_arm_run_id(
                        registration_id=self.registration_id,
                        cluster_id=spec.cluster_id,
                        arm=spec.arm,
                        candidate_id=spec.candidate_id if self.level == "l1" else None,
                        run_index=spec.run_index,
                        attempt_no=attempt_no,
                    )
                    settled_m = getattr(exc, "_settled_metrics", None)
                    m_dict = settled_m if isinstance(settled_m, Mapping) else {}
                    exc_ksha = getattr(
                        exc,
                        "_kernel_binary_sha256",
                        (
                            _kernel_handle_prop(self.kernel_handle, "binary_sha256")
                            if self.kernel_handle is not None
                            else None
                        ),
                    )
                    exc_bpid = getattr(exc, "_backend_pid", None)
                    inf_rec: dict[str, Any] = {
                        "attempt_no": attempt_no,
                        "arm_run_id": arm_run_id,
                        "status": "infra_failure",
                        "cost_usd_micros": int(m_dict.get("cost_usd_micros", 0) or 0),
                        "input_tokens": int(m_dict.get("input_tokens", 0) or 0),
                        "output_tokens": int(m_dict.get("output_tokens", 0) or 0),
                        "usage_incomplete_requests": int(
                            m_dict.get("usage_incomplete_requests", 0) or 0
                        ),
                        "over_reserve_requests": int(
                            m_dict.get("over_reserve_requests", 0) or 0
                        ),
                        "unclassified_usage_requests": int(
                            m_dict.get("unclassified_usage_requests", 0) or 0
                        ),
                        "latency_ms": getattr(exc, "_latency_ms", None),
                    }
                    if self.kernel_handle is not None or exc_ksha is not None:
                        inf_rec["kernel_binary_sha256"] = exc_ksha
                        inf_rec["backend_pid"] = exc_bpid
                    attempt_records.append(inf_rec)
                    if attempt_no >= self.max_infra_reruns:
                        final_row = self._build_outcome_row(
                            spec,
                            arm_run_id=arm_run_id,
                            y=None,
                            truncation_reason="none",
                            invalid_reason="infra_failure",
                            moved_paths=getattr(exc, "_moved_paths", ()),
                            latency_ms=getattr(exc, "_latency_ms", None),
                            subtasks=None,
                            metrics=settled_m,
                            kernel_binary_sha256=exc_ksha,
                            backend_pid=exc_bpid,
                            endpoint_class=getattr(
                                exc,
                                "_endpoint_class",
                                (
                                    "loopback"
                                    if getattr(self.proxy_factory, "upstream_is_loopback", None) is True
                                    else None
                                ),
                            ),
                        )
                        final_hashes = []
                        break

            if auth_halted:
                break

            assert final_row is not None
            if cleanup_halted:
                self._write_halt_marker(
                    reason="cleanup_unconfirmed",
                    result="invalid",
                    arm_run_id=final_row["arm_run_id"],
                )
            elif budget_stopped:
                self._write_halt_marker(
                    reason="budget_stopped",
                    result="invalid_budget_stopped",
                    arm_run_id=final_row["arm_run_id"],
                )

            self._append_outcome_row(final_row)
            outcomes.append(final_row)
            manifest_entries.append(
                {
                    "arm_run_id": final_row["arm_run_id"],
                    "cluster_id": spec.cluster_id,
                    "arm": spec.arm,
                    "run_index": spec.run_index,
                    "subtasks": final_hashes,
                    "attempts": attempt_records,
                    "total_attempts_cost_usd_micros": sum(
                        int(a["cost_usd_micros"]) for a in attempt_records
                    ),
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

        summary_out: dict[str, Any] = {
            "registration_id": self.registration_id,
            "level": self.level,
            "outcomes": outcomes,
            "stopped_reason": stopped_reason,
            "result": result_label,
            "halted_unconfirmed_cleanup": halted_unconfirmed_cleanup,
            "bwrap_env_record": self.bwrap_env_record,
            "interim_result": self._snapshot_interim_result(),
            "total_cost_usd_micros_all_attempts": self._manifest_total_cost_all_attempts(
                manifest_entries
            ),
        }
        if self.kernel_handle is not None:
            rb_sum = _active_rsia_backend()
            if type(self.kernel_handle) is not rb_sum.VerifiedKernelHandle:
                raise PreDispatchCheckError(
                    "paid evaluation refused: exact VerifiedKernelHandle instance is required "
                    f"(got {type(self.kernel_handle).__name__})"
                )
            rb_sum.VerifiedKernelHandle.finalize_summary_identity(
                self.kernel_handle,
                summary_out,
                outcomes=outcomes,
                all_arms_completed=(stopped_reason is None),
                expected_outcome_count=len(plan),
            )
        if (
            getattr(self.proxy_factory, "upstream_is_loopback", None) is True
            or any(r.get("endpoint_class") == "loopback" for r in outcomes)
        ):
            summary_out["endpoint_class"] = "loopback"
        return summary_out


def reconcile_manifest_spend_with_ledger(
    manifest_path: Path,
    dispatches_path: Path,
) -> dict[str, int]:
    """Verify per-attempt spend in transcript_manifest.json reconciles 1:1 with dispatches.jsonl."""
    m_path = Path(manifest_path)
    d_path = Path(dispatches_path)
    try:
        doc = json.loads(m_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise RunnerError(f"failed to load manifest {m_path}: {exc}") from exc
    if (
        not isinstance(doc, Mapping)
        or doc.get("schema") != "rsia.transcript_manifest.v1"
        or not isinstance(doc.get("entries"), list)
    ):
        raise RunnerError(f"invalid transcript manifest schema in {m_path}")

    manifest_by_aid: dict[str, int] = {}
    for idx, entry in enumerate(doc["entries"]):
        if not isinstance(entry, Mapping):
            raise RunnerError(f"manifest entry[{idx}] is not a mapping")
        attempts = entry.get("attempts")
        if not isinstance(attempts, list) or not attempts:
            raise RunnerError(f"manifest entry[{idx}] missing non-empty attempts breakdown")
        entry_sum = 0
        for a_idx, att in enumerate(attempts):
            if not isinstance(att, Mapping):
                raise RunnerError(f"manifest entry[{idx}].attempts[{a_idx}] is not a mapping")
            aid = att.get("arm_run_id")
            cost = att.get("cost_usd_micros")
            if type(aid) is not str or not aid:
                raise RunnerError(f"manifest entry[{idx}].attempts[{a_idx}] missing arm_run_id")
            if not _is_nonneg_int(cost):
                raise RunnerError(
                    f"manifest entry[{idx}].attempts[{a_idx}] has invalid cost_usd_micros: {cost!r}"
                )
            if aid in manifest_by_aid:
                raise RunnerError(f"duplicate arm_run_id {aid!r} in manifest attempts")
            manifest_by_aid[aid] = cost
            entry_sum += cost
        if entry.get("total_attempts_cost_usd_micros") != entry_sum:
            raise RunnerError(
                f"manifest entry[{idx}] total_attempts_cost_usd_micros "
                f"({entry.get('total_attempts_cost_usd_micros')!r}) != sum(attempts) ({entry_sum})"
            )

    manifest_total = sum(manifest_by_aid.values())
    if doc.get("total_cost_usd_micros_all_attempts") != manifest_total:
        raise RunnerError(
            f"manifest total_cost_usd_micros_all_attempts "
            f"({doc.get('total_cost_usd_micros_all_attempts')!r}) != {manifest_total}"
        )

    ledger_by_aid: dict[str, int] = {}
    if d_path.exists():
        for line_no, raw_line in enumerate(d_path.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except ValueError as exc:
                raise RunnerError(f"corrupt dispatches.jsonl line {line_no}: {exc}") from exc
            if not isinstance(row, Mapping):
                raise RunnerError(f"non-object dispatches.jsonl line {line_no}")
            aid = row.get("arm_run_id")
            if type(aid) is not str or not aid or aid.startswith("cu-"):
                continue
            settled = row.get("settled_usd_micros")
            if not _is_nonneg_int(settled):
                raise RunnerError(
                    f"dispatches.jsonl line {line_no} has invalid settled_usd_micros: {settled!r}"
                )
            ledger_by_aid[aid] = ledger_by_aid.get(aid, 0) + settled

    for aid in sorted(ledger_by_aid):
        if aid not in manifest_by_aid:
            raise RunnerError(
                f"ledger arm_run_id {aid!r} (settled={ledger_by_aid[aid]} micros) is missing from manifest attempts"
            )
    for aid in sorted(set(manifest_by_aid) | set(ledger_by_aid)):
        m_cost = manifest_by_aid[aid]
        l_cost = ledger_by_aid.get(aid, 0)
        if m_cost != l_cost:
            raise RunnerError(
                f"spend mismatch for arm_run_id {aid!r}: manifest={m_cost} vs ledger={l_cost}"
            )

    ledger_total = sum(ledger_by_aid.values())
    if manifest_total != ledger_total:
        raise RunnerError(
            f"total spend mismatch: manifest={manifest_total} vs ledger={ledger_total}"
        )
    return {
        "manifest_total_usd_micros": manifest_total,
        "ledger_total_usd_micros": ledger_total,
        "attempts_reconciled": len(manifest_by_aid),
    }
