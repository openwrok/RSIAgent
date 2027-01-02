#!/usr/bin/env python3
"""Sole production evaluation runner entrypoint (plan2:P0-5, plan2:D-79, plan2:D-85, plan2:D-105, plan2:D-121).

Routes every evaluation run exclusively through
``runner.make_verified_bound_proxy_factory`` (with online ``--verify-git-commit``
and per-arm authorization re-verification) and enforces full Linux ``bwrap``
isolation for both the agent session and grader ``test_command`` execution on
every non-loopback model endpoint.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import errno
import importlib
import importlib.util
import inspect
import json
import os
from pathlib import Path
import sys
from typing import Any, Callable, Mapping, Sequence


def _load_sibling(name: str, filename: str) -> Any:
    path = (Path(__file__).resolve().parent / filename).resolve()
    existing = sys.modules.get(name)
    if existing is not None:
        ef = getattr(existing, "__file__", None)
        if ef and os.path.realpath(ef) == os.path.realpath(str(path)):
            return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    prev, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = prev
    return mod


def _load_rsia_backend() -> Any:
    """Load eval/memmin/rsia_backend.py, reusing any existing canonical module instance."""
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


def _active_rsia_backend() -> Any:
    """Return the active canonical eval.memmin.rsia_backend module."""
    candidate = sys.modules.get("eval.memmin.rsia_backend")
    if candidate is not None:
        return candidate
    return rsia_backend_mod


runner_mod = _load_sibling("rsia_two_arm_runner", "runner.py")
gate0_report_mod = _load_sibling("rsia_gate0_report", "gate0_report.py")
rsia_backend_mod = _load_rsia_backend()
metering_proxy = runner_mod.metering_proxy
dispatch_ledger = runner_mod.dispatch_ledger
grader_mod = runner_mod.grader_mod
bwrap_mod = runner_mod.bwrap_mod
main_dispatch_verify_mod = runner_mod.main_dispatch_verify_mod

# Fixed evaluation root (plan2:P0-5, plan2:D-79). Run configs, CLI flags, and
# environment variables MUST NOT override this root or any ledger path derived
# from dispatch_ledger fixed roots, so changing directories or config files
# cannot reset prior spend.
FIXED_EVAL_ROOT: Path = Path("/var/tmp/rsia-eval-root")

_FORBIDDEN_CONFIG_PATH_KEYS = frozenset(
    {"eval_root", "ledger_root", "dispatches_path", "inflight_log_path"}
)
_FORBIDDEN_KERNEL_CONFIG_KEYS = frozenset(
    {"backend_binary_info", "in_process_tag_build", "build_v1_0_1_kernel_from_tag"}
)
_ALLOWED_LEDGER_CONFIG_KEYS = frozenset(
    {
        "budget_line",
        "registration_id",
        "authorization_seq",
        "limit_total_usd_micros",
        "part_limits_usd_micros",
        "smoke_per_call_ceiling_usd_micros",
        "golden_trace_unit_ceiling_usd_micros",
        "prior_authorizations",
    }
)
_ALLOWED_PRIOR_AUTH_KEYS = frozenset({"authorization_seq", "registration_id"})


def _strict_json_object_pairs_hook(pairs: Sequence[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise runner_mod.PreDispatchCheckError(
                f"duplicate key in run configuration JSON: {k!r}"
            )
        obj[k] = v
    return obj


def _load_run_config_json(config_path: Path) -> dict[str, Any]:
    try:
        raw = config_path.read_text(encoding="utf-8")
        parsed = json.loads(raw, object_pairs_hook=_strict_json_object_pairs_hook)
    except runner_mod.PreDispatchCheckError:
        raise
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise runner_mod.PreDispatchCheckError(
            f"failed to parse run configuration {config_path}: {exc}"
        ) from exc
    if not isinstance(parsed, dict):
        raise runner_mod.PreDispatchCheckError("run configuration must be a JSON object")
    return parsed


def _require_no_symlink_components(base: Path, rel: Path) -> None:
    cur = base
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise runner_mod.PreDispatchCheckError(
                f"symlink forbidden in derived ledger path: {cur}"
            )


def _is_loopback_model_endpoint(model_endpoint: Any) -> bool:
    if type(model_endpoint) is not str or not model_endpoint:
        raise runner_mod.PreDispatchCheckError(
            "run configuration requires a non-empty string 'model_endpoint'"
        )
    try:
        _scheme, host, _port, _path = metering_proxy._parse_http_url(model_endpoint)
    except ValueError as exc:
        raise runner_mod.PreDispatchCheckError(
            f"invalid model_endpoint {model_endpoint!r}: {exc}"
        ) from exc
    return metering_proxy._is_loopback_ip_literal(host)


def _require_canonical_root_path(label: str, root: Path) -> None:
    suffix = (
        f"; {dispatch_ledger._fixed_root_setup_hint()}"
        if label in ("FIXED_LEDGER_ROOT", "FIXED_LEDGER_INIT_ROOT")
        else ""
    )
    if (
        not isinstance(root, Path)
        or not root.is_absolute()
        or root == Path("/")
        or ".." in root.parts
    ):
        raise runner_mod.PreDispatchCheckError(
            f"{label} must be a canonical non-root absolute Path: {root!r}{suffix}"
        )
    if root.is_symlink():
        raise runner_mod.PreDispatchCheckError(f"{label} must not be a symlink: {root}{suffix}")


def _paths_overlap(a: Path, b: Path) -> bool:
    return a == b or b in a.parents or a in b.parents


def derive_fixed_ledger_paths(
    budget_line: str,
    registration_id: str | None,
    *,
    is_loopback: bool = False,
) -> tuple[Path, Path, Path, Path]:
    """Derive (eval_root, ledger_root, dispatches_path, inflight_log_path) from fixed roots.

    Non-loopback runs derive from ``(FIXED_EVAL_ROOT, dispatch_ledger.FIXED_LEDGER_ROOT)``.
    Loopback runs derive from ``(dispatch_ledger.LOOPBACK_EVAL_ROOT, dispatch_ledger.LOOPBACK_LEDGER_ROOT)``.
    """
    if is_loopback:
        eval_root_base = dispatch_ledger.LOOPBACK_EVAL_ROOT
        ledger_root_base = dispatch_ledger.LOOPBACK_LEDGER_ROOT
        _require_canonical_root_path("LOOPBACK_EVAL_ROOT", eval_root_base)
        _require_canonical_root_path("LOOPBACK_LEDGER_ROOT", ledger_root_base)
    else:
        eval_root_base = FIXED_EVAL_ROOT
        ledger_root_base = dispatch_ledger.FIXED_LEDGER_ROOT
        _require_canonical_root_path("FIXED_EVAL_ROOT", eval_root_base)
        _require_canonical_root_path("FIXED_LEDGER_ROOT", ledger_root_base)
    try:
        rel_dir = dispatch_ledger.expected_dispatch_relative_dir(budget_line, registration_id)
    except ValueError as exc:
        raise runner_mod.PreDispatchCheckError(str(exc)) from exc

    try:
        resolved_eval_root = eval_root_base.resolve()
        ledger_root = ledger_root_base.resolve()
        if ledger_root.is_symlink() or ledger_root.resolve() != ledger_root:
            raise runner_mod.PreDispatchCheckError(
                f"symlink forbidden at fixed ledger_root: {ledger_root}"
            )
        _require_no_symlink_components(ledger_root, rel_dir)
        series_dir = ledger_root / rel_dir
        if series_dir.is_symlink() or series_dir.resolve() != series_dir:
            raise runner_mod.PreDispatchCheckError(
                f"symlink forbidden in derived ledger directory: {series_dir}"
            )
    except runner_mod.PreDispatchCheckError:
        raise
    except (OSError, RuntimeError) as exc:
        raise runner_mod.PreDispatchCheckError(
            f"cannot resolve fixed evaluation root paths: {exc}"
        ) from exc

    dispatches_path = series_dir / "dispatches.jsonl"
    inflight_log_path = series_dir / "inflight.jsonl"
    if dispatches_path.is_symlink() or inflight_log_path.is_symlink():
        raise runner_mod.PreDispatchCheckError(
            f"symlink forbidden at derived ledger file under {series_dir}"
        )
    return resolved_eval_root, ledger_root, dispatches_path, inflight_log_path


def derive_fixed_init_marker_path(budget_line: str, registration_id: str | None) -> Path:
    """Derive the persistent init marker path under dispatch_ledger.FIXED_LEDGER_INIT_ROOT."""
    init_root_base = dispatch_ledger.FIXED_LEDGER_INIT_ROOT
    _require_canonical_root_path("FIXED_LEDGER_INIT_ROOT", init_root_base)
    try:
        rel_dir = dispatch_ledger.expected_dispatch_relative_dir(budget_line, registration_id)
    except ValueError as exc:
        raise runner_mod.PreDispatchCheckError(str(exc)) from exc
    try:
        resolved_init_root = init_root_base.resolve()
        _require_no_symlink_components(resolved_init_root, rel_dir)
        marker_dir = resolved_init_root / rel_dir
        if marker_dir.is_symlink() or marker_dir.resolve() != marker_dir:
            raise runner_mod.PreDispatchCheckError(
                f"symlink forbidden in derived init marker directory: {marker_dir}"
            )
    except runner_mod.PreDispatchCheckError:
        raise
    except (OSError, RuntimeError) as exc:
        raise runner_mod.PreDispatchCheckError(
            f"cannot resolve fixed init marker path: {exc}"
        ) from exc
    return marker_dir / dispatch_ledger.LEDGER_INIT_MARKER_NAME


def _write_init_marker_atomic(
    marker_path: Path,
    ledger_cfg: Any,
    *,
    ledger_instance_id: str,
    authorization_seq: int | None = None,
    limit_digest: str | None = None,
) -> bool:
    """Atomically create ledger-init.json beneath FIXED_LEDGER_INIT_ROOT without creating the root."""
    init_root = dispatch_ledger.FIXED_LEDGER_INIT_ROOT
    dispatch_ledger.verify_fixed_root_ownership(init_root)
    rel_dir = dispatch_ledger.expected_dispatch_relative_dir(
        ledger_cfg.budget_line, ledger_cfg.registration_id
    )
    cur = init_root
    for part in rel_dir.parts:
        nxt = cur / part
        if nxt.is_symlink():
            raise runner_mod.PreDispatchCheckError(
                f"symlink forbidden in init marker directory: {nxt}"
            )
        if not nxt.exists():
            os.mkdir(nxt, 0o700)
            dispatch_ledger._fsync_dir(cur)
        elif not nxt.is_dir():
            raise runner_mod.PreDispatchCheckError(
                f"non-directory path blocks init marker directory: {nxt}"
            )
        cur = nxt
    try:
        payload_obj = dispatch_ledger.build_ledger_init_marker_payload(
            ledger_cfg,
            ledger_instance_id=ledger_instance_id,
            authorization_seq=authorization_seq,
            limit_digest=limit_digest,
        )
    except ValueError as exc:
        raise runner_mod.PreDispatchCheckError(str(exc)) from exc
    payload = dispatch_ledger.canonical_jcs_bytes(payload_obj) + b"\n"
    return dispatch_ledger._publish_marker_exclusive_atomic(
        marker_path,
        payload,
        hook=None,
        hook_prefix="ledger_init_marker",
    )


def build_hard_stop_config_from_run_config(
    cfg: Mapping[str, Any],
    *,
    require_fresh_origin_main: bool = False,
) -> tuple[Path, Any]:
    """Validate run config and build (fixed_eval_root, HardStopConfig) strictly from FIXED_EVAL_ROOT.

    Rejects startup fail-closed if run config attempts to supply eval_root,
    ledger_root, dispatches_path, or inflight_log_path anywhere in top-level,
    ledger, or prior_authorizations objects.
    """
    if not isinstance(cfg, Mapping):
        raise runner_mod.PreDispatchCheckError("run configuration must be a JSON object")

    for forbidden in sorted(_FORBIDDEN_CONFIG_PATH_KEYS):
        if forbidden in cfg:
            raise runner_mod.PreDispatchCheckError(
                f"run configuration must not specify {forbidden!r}; "
                "evaluation root and ledger paths are fixed and derived internally"
            )
    for forbidden_kernel_key in sorted(_FORBIDDEN_KERNEL_CONFIG_KEYS):
        if forbidden_kernel_key in cfg:
            raise runner_mod.PreDispatchCheckError(
                f"run configuration must not specify {forbidden_kernel_key!r}; "
                "paid evaluation verifies registered kernel binary identity live on disk and via /v1/health"
            )

    ledger_cfg_raw = cfg.get("ledger")
    if not isinstance(ledger_cfg_raw, Mapping):
        raise runner_mod.PreDispatchCheckError("run configuration requires a 'ledger' object")

    for forbidden in sorted(_FORBIDDEN_CONFIG_PATH_KEYS):
        if forbidden in ledger_cfg_raw:
            raise runner_mod.PreDispatchCheckError(
                f"run configuration 'ledger' must not specify {forbidden!r}; "
                "ledger paths are derived from FIXED_EVAL_ROOT"
            )

    unknown_ledger_keys = sorted(set(ledger_cfg_raw.keys()) - _ALLOWED_LEDGER_CONFIG_KEYS)
    if unknown_ledger_keys:
        raise runner_mod.PreDispatchCheckError(
            f"run configuration 'ledger' contains unknown key(s): {unknown_ledger_keys}"
        )

    budget_line = ledger_cfg_raw.get("budget_line")
    if type(budget_line) is not str or not budget_line:
        raise runner_mod.PreDispatchCheckError("ledger.budget_line must be a non-empty string")
    if "budget_line" in cfg and cfg["budget_line"] != budget_line:
        raise runner_mod.PreDispatchCheckError(
            f"run configuration budget_line ({cfg['budget_line']!r}) does not match "
            f"ledger.budget_line ({budget_line!r})"
        )

    registration_id = ledger_cfg_raw.get("registration_id")
    if registration_id is not None and type(registration_id) is not str:
        raise runner_mod.PreDispatchCheckError(
            "ledger.registration_id must be a string or null"
        )
    if budget_line in dispatch_ledger.BUDGET_LINES_REQUIRING_REGISTRATION_ID:
        if "registration_id" in cfg and cfg["registration_id"] != registration_id:
            raise runner_mod.PreDispatchCheckError(
                f"run configuration registration_id ({cfg['registration_id']!r}) does not match "
                f"ledger.registration_id ({registration_id!r})"
            )

    authorization_seq = ledger_cfg_raw.get("authorization_seq")
    if type(authorization_seq) is not int or authorization_seq < 1:
        raise runner_mod.PreDispatchCheckError(
            "ledger.authorization_seq must be a positive integer"
        )

    limit_total_usd_micros = ledger_cfg_raw.get("limit_total_usd_micros")
    if type(limit_total_usd_micros) is not int or limit_total_usd_micros < 1:
        raise runner_mod.PreDispatchCheckError(
            "ledger.limit_total_usd_micros must be a positive integer"
        )

    raw_parts = ledger_cfg_raw.get("part_limits_usd_micros")
    if not isinstance(raw_parts, Mapping):
        raise runner_mod.PreDispatchCheckError(
            "ledger.part_limits_usd_micros must be an object"
        )
    part_limits_usd_micros: dict[str, int] = {}
    for pk, pv in raw_parts.items():
        if type(pk) is not str or type(pv) is not int or pv < 0:
            raise runner_mod.PreDispatchCheckError(
                f"invalid ledger.part_limits_usd_micros entry: {pk!r}: {pv!r}"
            )
        part_limits_usd_micros[pk] = pv

    smoke_ceiling = ledger_cfg_raw.get(
        "smoke_per_call_ceiling_usd_micros",
        dispatch_ledger.SMOKE_PER_CALL_CEILING_MAX_MICROS,
    )
    if type(smoke_ceiling) is not int or smoke_ceiling < 1:
        raise runner_mod.PreDispatchCheckError(
            "ledger.smoke_per_call_ceiling_usd_micros must be a positive integer"
        )

    golden_ceiling = ledger_cfg_raw.get(
        "golden_trace_unit_ceiling_usd_micros",
        dispatch_ledger.GOLDEN_TRACE_UNIT_CEILING_MAX_MICROS,
    )
    if type(golden_ceiling) is not int or golden_ceiling < 1:
        raise runner_mod.PreDispatchCheckError(
            "ledger.golden_trace_unit_ceiling_usd_micros must be a positive integer"
        )

    is_loopback = _is_loopback_model_endpoint(cfg.get("model_endpoint"))
    if (not is_loopback) and ("arm_loopback_port" in cfg):
        raise runner_mod.PreDispatchCheckError(
            "non-loopback run configuration must not specify 'arm_loopback_port'; "
            "kernel backend and surrogate ports are managed internally by VerifiedKernelHandle"
        )
    fixed_eval_root, ledger_root, dispatches_path, inflight_log_path = (
        derive_fixed_ledger_paths(budget_line, registration_id, is_loopback=is_loopback)
    )

    if "repo_root" in cfg and type(cfg["repo_root"]) is str and cfg["repo_root"]:
        try:
            resolved_repo = Path(cfg["repo_root"]).resolve()
        except (OSError, RuntimeError) as exc:
            raise runner_mod.PreDispatchCheckError(
                f"cannot resolve repo_root {cfg['repo_root']!r}: {exc}"
            ) from exc
        checked_roots: list[tuple[str, Path]] = [
            ("eval_root", fixed_eval_root),
            ("ledger_root", ledger_root),
        ]
        if not is_loopback:
            checked_roots.append(
                ("FIXED_LEDGER_INIT_ROOT", dispatch_ledger.FIXED_LEDGER_INIT_ROOT.resolve())
            )
        for root_label, root_path in checked_roots:
            if _paths_overlap(root_path, resolved_repo):
                raise runner_mod.PreDispatchCheckError(
                    f"{root_label} ({root_path}) must be outside repo_root ({resolved_repo})"
                )

    prior_specs: list[Any] = []
    raw_priors = ledger_cfg_raw.get("prior_authorizations")
    if raw_priors is not None:
        if not isinstance(raw_priors, list):
            raise runner_mod.PreDispatchCheckError(
                "ledger.prior_authorizations must be a list"
            )
        parsed_prior_meta: list[tuple[int, str | None, str | None, Path, Path]] = []
        for idx, item in enumerate(raw_priors):
            if not isinstance(item, Mapping):
                raise runner_mod.PreDispatchCheckError(
                    f"ledger.prior_authorizations[{idx}] must be an object"
                )
            for forbidden in sorted(_FORBIDDEN_CONFIG_PATH_KEYS):
                if forbidden in item:
                    raise runner_mod.PreDispatchCheckError(
                        f"ledger.prior_authorizations[{idx}] must not specify {forbidden!r}; "
                        "prior ledger paths are derived from FIXED_EVAL_ROOT"
                    )
            if "part_names" in item:
                raise runner_mod.PreDispatchCheckError(
                    f"ledger.prior_authorizations[{idx}] must not specify 'part_names'; "
                    "prior part_names are derived exclusively from authorization files on refs/remotes/origin/main"
                )
            unknown_prior = sorted(set(item.keys()) - _ALLOWED_PRIOR_AUTH_KEYS)
            if unknown_prior:
                raise runner_mod.PreDispatchCheckError(
                    f"ledger.prior_authorizations[{idx}] contains unknown key(s): {unknown_prior}"
                )
            p_seq = item.get("authorization_seq")
            if type(p_seq) is not int or p_seq < 1:
                raise runner_mod.PreDispatchCheckError(
                    f"ledger.prior_authorizations[{idx}].authorization_seq must be a positive integer"
                )
            p_reg = item.get("registration_id")
            if p_reg is not None and type(p_reg) is not str:
                raise runner_mod.PreDispatchCheckError(
                    f"ledger.prior_authorizations[{idx}].registration_id must be a string or null"
                )
            eff_prior_reg = (
                p_reg
                if p_reg is not None
                else (
                    registration_id
                    if budget_line in dispatch_ledger.BUDGET_LINES_REQUIRING_REGISTRATION_ID
                    else None
                )
            )
            _, _, p_dispatches, p_inflight = derive_fixed_ledger_paths(
                budget_line, eff_prior_reg, is_loopback=is_loopback
            )
            parsed_prior_meta.append((p_seq, p_reg, eff_prior_reg, p_dispatches, p_inflight))

        if parsed_prior_meta:
            raw_repo_root = cfg.get("repo_root")
            if type(raw_repo_root) is not str or not raw_repo_root:
                raise runner_mod.PreDispatchCheckError(
                    "run configuration requires 'repo_root' to load prior part_names from refs/remotes/origin/main"
                )
            if require_fresh_origin_main and not is_loopback:
                try:
                    main_dispatch_verify_mod.verify_repo_not_shallow_and_origin_main_fresh(
                        Path(raw_repo_root)
                    )
                except main_dispatch_verify_mod.MainDispatchVerifyError as exc:
                    raise runner_mod.PreDispatchCheckError(str(exc)) from exc
            try:
                main_parts_by_seq, _ = main_dispatch_verify_mod.load_prior_part_names_from_main(
                    repo_root=Path(raw_repo_root),
                    budget_line=budget_line,
                    registration_id=registration_id,
                    authorization_seq=authorization_seq,
                    authorization_file=cfg.get("authorization_file"),
                    prior_entries=[
                        (p_seq, eff_prior_reg)
                        for p_seq, _p_reg, eff_prior_reg, _pd, _pi in parsed_prior_meta
                    ],
                )
            except main_dispatch_verify_mod.MainDispatchVerifyError as exc:
                raise runner_mod.PreDispatchCheckError(
                    f"failed to load prior part_names from refs/remotes/origin/main: {exc}"
                ) from exc
            for p_seq, p_reg, _eff_prior_reg, p_dispatches, p_inflight in parsed_prior_meta:
                try:
                    prior_specs.append(
                        dispatch_ledger.PriorAuthorizationSpec(
                            authorization_seq=p_seq,
                            dispatches_path=p_dispatches,
                            inflight_log_path=p_inflight,
                            part_names=main_parts_by_seq[p_seq],
                            registration_id=p_reg,
                        )
                    )
                except ValueError as exc:
                    raise runner_mod.PreDispatchCheckError(str(exc)) from exc

    ledger_cfg = dispatch_ledger.HardStopConfig(
        budget_line=budget_line,
        registration_id=registration_id,
        authorization_seq=authorization_seq,
        limit_total_usd_micros=limit_total_usd_micros,
        part_limits_usd_micros=part_limits_usd_micros,
        dispatches_path=dispatches_path,
        inflight_log_path=inflight_log_path,
        ledger_root=ledger_root,
        smoke_per_call_ceiling_usd_micros=smoke_ceiling,
        golden_trace_unit_ceiling_usd_micros=golden_ceiling,
        prior_authorizations=tuple(prior_specs),
    )
    return fixed_eval_root, ledger_cfg


def _validate_eval_root_for_endpoint(
    *,
    eval_root: Path | str,
    is_loopback: bool,
) -> None:
    """Enforce FIXED_EVAL_ROOT equality for non-loopback runs and disjointness for loopback runs."""
    _require_canonical_root_path("FIXED_EVAL_ROOT", FIXED_EVAL_ROOT)
    expected_eval_root = FIXED_EVAL_ROOT.resolve()
    eval_root_p = Path(eval_root)
    if not eval_root_p.is_absolute():
        raise runner_mod.PreDispatchCheckError(
            f"eval_root must be an absolute Path: {eval_root_p!r}"
        )
    if not is_loopback:
        if eval_root_p.is_symlink() or eval_root_p.resolve() != expected_eval_root:
            raise runner_mod.PreDispatchCheckError(
                f"non-loopback production runs require eval_root={expected_eval_root}, "
                f"got {eval_root_p!r}"
            )
    else:
        eval_resolved = eval_root_p.resolve()
        if _paths_overlap(eval_resolved, expected_eval_root):
            raise runner_mod.PreDispatchCheckError(
                f"loopback runs must not use or overlap FIXED_EVAL_ROOT ({FIXED_EVAL_ROOT}): "
                f"got {eval_root_p!r}"
            )


def _resolve_gate0_main_arms(
    plan: Sequence[Any],
    *,
    treatment_arm: str | None,
    control_arm: str | None,
) -> tuple[str, str]:
    if treatment_arm is not None or control_arm is not None:
        if (
            type(treatment_arm) is not str
            or not treatment_arm.strip()
            or type(control_arm) is not str
            or not control_arm.strip()
            or treatment_arm == control_arm
        ):
            raise runner_mod.PreDispatchCheckError(
                "gate0 main requires distinct non-empty treatment_arm and control_arm"
            )
        return treatment_arm, control_arm
    plan_arms = {str(spec.arm) for spec in plan}
    if plan_arms <= {"Mem-Min", "No-Mem-Matched"}:
        return "Mem-Min", "No-Mem-Matched"
    if plan_arms <= {"mem_min", "no_mem_matched"}:
        return "mem_min", "no_mem_matched"
    raise runner_mod.PreDispatchCheckError(
        "gate0 main requires explicit treatment_arm and control_arm for non-canonical arm names"
    )


def grader_bwrap_isolation_supported() -> bool:
    """Return True iff eval/runner/grader.py::grade_worktree_copy supports use_bwrap isolation."""
    fn = getattr(grader_mod, "grade_worktree_copy", None)
    if not callable(fn):
        return False
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    return "use_bwrap" in sig.parameters


def run_production_evaluation(
    *,
    ledger: Any,
    repo_root: Path,
    authorization_file: Path | str,
    model_endpoint: str,
    network_allowlist: Sequence[str],
    prices: Mapping[str, Any],
    profile_max_output_tokens: int,
    expected_model_version: str,
    allowed_request_body_keys: Sequence[str] | frozenset[str],
    allowed_request_headers: Sequence[str] | frozenset[str],
    registration_id: str,
    level: str,
    eval_root: Path,
    outcomes_path: Path,
    transcript_manifest_path: Path,
    registration_commit: str,
    shared_host_config_dir: Path,
    expected_hook_config_sha256: str,
    agent_token_source: Path,
    budget_line: str,
    part: str | None,
    c_cap_usd_micros: int | None,
    plan: Sequence[Any],
    arm_loopback_port: int | None = None,
    allowed_tool_types: Sequence[str] | frozenset[str] = (),
    credential_file: Path | None = None,
    credential_header: str = "x-api-key",
    credential_prefix: str = "",
    wall_clock_limit_ms: int = runner_mod.DEFAULT_WALL_CLOCK_LIMIT_MS,
    cap_in: int | None = None,
    cap_out: int | None = None,
    pilot_cap_in: int = runner_mod.DEFAULT_PILOT_INPUT_CAP,
    pilot_cap_out: int = runner_mod.DEFAULT_PILOT_OUTPUT_CAP,
    exposure_ledger_path: Path | None = None,
    forbidden_arm_names: Sequence[str] = (),
    bait_credential: str | None = None,
    on_arm_complete: Callable[[dict[str, Any]], bool] | None = None,
    expected_runs_per_arm: int | None = None,
    interim_seed: int | None = None,
    interim_valid_clusters: int = gate0_report_mod.DEFAULT_INTERIM_VALID_CLUSTERS,
    treatment_arm: str | None = None,
    control_arm: str | None = None,
    allow_resume: bool = True,
    require_bwrap_isolation: bool = True,
    require_grader_bwrap_isolation: bool = True,
    bwrap_path: Path = bwrap_mod.DEFAULT_BWRAP_PATH,
    bwrap_env_record_path: Path | None = None,
    bwrap_forbidden_paths: Sequence[Path] = (),
    bwrap_extra_ro_paths: Sequence[Path] = (),
    bwrap_executor_argv: Sequence[str] | None = None,
    executor_fn: Callable[[Any], Any] | None = None,
    validator_script: Path | None = None,
    main_ref: str = main_dispatch_verify_mod.MAIN_REF,
    validator_timeout_secs: float = 120.0,
    rsia_binary: Path | str | None = None,
    rsia_binary_sha256: str | None = None,
    backend_binary_info: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify budget authorization online and run a full serial evaluation through TwoArmRunner.

    Enforces fail-closed non-loopback gates prior to any proxy or sandbox creation:
      - ``validator_script`` must be ``None`` and ``main_ref`` must equal default
        ``refs/remotes/origin/main``;
      - ``require_bwrap_isolation`` and ``require_grader_bwrap_isolation`` must
        both be ``True``, ``grader_bwrap_isolation_supported()`` must be ``True``,
        ``executor_fn`` must be ``None``, and ``bwrap_executor_argv`` must be
        provided;
      - kernel binary identity must verify as ``backend_identity == "registered_digest"``
        via ``rsia_backend.verify_registered_kernel_binary_for_paid_entry``
        (refusing empty ``REGISTERED_KERNEL_BINARY_SHA256``, ``built_from_tag``,
        ``unverified``, or mismatched on-disk/health digests);
      - constructs the proxy factory exclusively via
        ``make_verified_bound_proxy_factory`` and wires per-arm online
        authorization re-verification before every arm launch.
    """
    try:
        _scheme, host, _port, _path = metering_proxy._parse_http_url(model_endpoint)
    except ValueError as exc:
        raise runner_mod.PreDispatchCheckError(
            f"invalid model_endpoint {model_endpoint!r}: {exc}"
        ) from exc
    is_loopback = metering_proxy._is_loopback_ip_literal(host)

    if not is_loopback:
        if validator_script is not None:
            raise runner_mod.PreDispatchCheckError(
                "validator_script override is forbidden for non-loopback production runs"
            )
        if main_ref != main_dispatch_verify_mod.MAIN_REF:
            raise runner_mod.PreDispatchCheckError(
                f"main_ref override ({main_ref!r}) is forbidden for non-loopback production runs"
            )
        if not require_bwrap_isolation:
            raise runner_mod.PreDispatchCheckError(
                "non-loopback production runs require require_bwrap_isolation=True"
            )
        if not require_grader_bwrap_isolation:
            raise runner_mod.PreDispatchCheckError(
                "non-loopback production runs require require_grader_bwrap_isolation=True"
            )
        if not grader_bwrap_isolation_supported():
            raise runner_mod.PreDispatchCheckError(
                "non-loopback production runs require grader bwrap isolation support"
            )
        if executor_fn is not None:
            raise runner_mod.PreDispatchCheckError(
                "non-loopback production runs forbid external executor_fn"
            )
        if not bwrap_executor_argv:
            raise runner_mod.PreDispatchCheckError(
                "non-loopback production runs require pinned bwrap_executor_argv"
            )
        if arm_loopback_port is not None:
            raise runner_mod.PreDispatchCheckError(
                "non-loopback production runs must not specify arm_loopback_port"
            )
    _validate_eval_root_for_endpoint(eval_root=eval_root, is_loopback=is_loopback)

    rb_mod = _active_rsia_backend()
    kernel_handle: Any | None = None
    with rb_mod.install_kernel_handle_signal_cleanup():
        try:
            if not is_loopback:
                stage_forbidden_roots: list[Path] = [
                    Path(eval_root),
                    Path(shared_host_config_dir),
                    Path(repo_root),
                    *(Path(p) for p in bwrap_extra_ro_paths),
                ]
                if bwrap_executor_argv:
                    stage_forbidden_roots.append(Path(bwrap_executor_argv[0]))
                try:
                    kernel_handle = rb_mod.verify_registered_kernel_binary_for_paid_entry(
                        rsia_binary=rsia_binary,
                        expected_binary_sha256=rsia_binary_sha256,
                        backend_binary_info=backend_binary_info,
                        forbidden_roots=tuple(stage_forbidden_roots),
                    )
                except rb_mod.PaidKernelIdentityError as exc:
                    raise runner_mod.PreDispatchCheckError(str(exc)) from exc

            effective_on_arm_complete = on_arm_complete
            if level == "gate0" and part == "main":
                if on_arm_complete is not None:
                    raise runner_mod.PreDispatchCheckError(
                        "gate0 main automatically wires InterimStopMonitor; external on_arm_complete is forbidden"
                    )
                if type(expected_runs_per_arm) is not int or expected_runs_per_arm < 1:
                    raise runner_mod.PreDispatchCheckError(
                        "gate0 main requires integer expected_runs_per_arm >= 1"
                    )
                if type(interim_seed) is not int:
                    raise runner_mod.PreDispatchCheckError(
                        "gate0 main requires integer interim_seed"
                    )
                if type(interim_valid_clusters) is not int or interim_valid_clusters < 1:
                    raise runner_mod.PreDispatchCheckError(
                        "gate0 main requires integer interim_valid_clusters >= 1"
                    )
                cluster_order: list[str] = []
                seen_clusters: set[str] = set()
                for spec in plan:
                    cid = str(spec.cluster_id)
                    if cid not in seen_clusters:
                        seen_clusters.add(cid)
                        cluster_order.append(cid)
                if not cluster_order:
                    raise runner_mod.PreDispatchCheckError("gate0 main requires a non-empty plan")
                eff_treat, eff_ctrl = _resolve_gate0_main_arms(
                    plan, treatment_arm=treatment_arm, control_arm=control_arm
                )
                effective_on_arm_complete = gate0_report_mod.InterimStopMonitor(
                    cluster_order=cluster_order,
                    treatment_arm=eff_treat,
                    control_arm=eff_ctrl,
                    expected_runs_per_arm=expected_runs_per_arm,
                    interim_valid_clusters=interim_valid_clusters,
                    seed=interim_seed,
                )

            factory, verified_main_commit = runner_mod.make_verified_bound_proxy_factory(
                ledger=ledger,
                repo_root=Path(repo_root),
                authorization_file=authorization_file,
                model_endpoint=model_endpoint,
                network_allowlist=network_allowlist,
                prices=prices,
                profile_max_output_tokens=profile_max_output_tokens,
                expected_model_version=expected_model_version,
                allowed_request_body_keys=allowed_request_body_keys,
                allowed_request_headers=allowed_request_headers,
                allowed_tool_types=allowed_tool_types,
                credential_file=credential_file,
                credential_header=credential_header,
                credential_prefix=credential_prefix,
                wall_clock_limit_ms=wall_clock_limit_ms,
                main_cap_in=cap_in,
                main_cap_out=cap_out,
                pilot_cap_in=pilot_cap_in,
                pilot_cap_out=pilot_cap_out,
                validator_script=validator_script,
                main_ref=main_ref,
                validator_timeout_secs=validator_timeout_secs,
                kernel_handle=kernel_handle,
            )

            runner = runner_mod.TwoArmRunner(
                registration_id=registration_id,
                level=level,
                eval_root=Path(eval_root),
                outcomes_path=Path(outcomes_path),
                transcript_manifest_path=Path(transcript_manifest_path),
                registration_repo_root=Path(repo_root),
                registration_commit=registration_commit,
                shared_host_config_dir=Path(shared_host_config_dir),
                expected_hook_config_sha256=expected_hook_config_sha256,
                proxy_factory=factory,
                arm_loopback_port=arm_loopback_port,
                kernel_handle=kernel_handle,
                agent_token_source=Path(agent_token_source),
                budget_line=budget_line,
                part=part,
                c_cap_usd_micros=c_cap_usd_micros,
                price_snapshot=prices,
                expected_model_version=expected_model_version,
                executor_fn=executor_fn,
                exposure_ledger_path=exposure_ledger_path,
                forbidden_arm_names=forbidden_arm_names,
                bait_credential=bait_credential,
                cap_in=cap_in,
                cap_out=cap_out,
                pilot_cap_in=pilot_cap_in,
                pilot_cap_out=pilot_cap_out,
                wall_clock_limit_ms=wall_clock_limit_ms,
                per_arm_auth_check=factory.reverify_authorization,
                on_arm_complete=effective_on_arm_complete,
                allow_resume=bool(allow_resume),
                require_bwrap_isolation=bool(require_bwrap_isolation),
                require_grader_bwrap_isolation=bool(require_grader_bwrap_isolation),
                bwrap_path=Path(bwrap_path),
                bwrap_env_record_path=bwrap_env_record_path,
                bwrap_forbidden_paths=bwrap_forbidden_paths,
                bwrap_extra_ro_paths=bwrap_extra_ro_paths,
                bwrap_executor_argv=bwrap_executor_argv,
            )
            summary = runner.run_all(plan)
            summary["verified_main_commit"] = verified_main_commit
            return summary
        finally:
            if kernel_handle is not None and type(kernel_handle) is rb_mod.VerifiedKernelHandle:
                rb_mod.VerifiedKernelHandle.close(kernel_handle)


def _build_plan_from_config(raw_plan: Sequence[Mapping[str, Any]]) -> list[Any]:
    specs: list[Any] = []
    for item in raw_plan:
        subtasks = tuple(
            runner_mod.SubtaskSpec(
                subtask_id=str(st["subtask_id"]),
                prompt=str(st["prompt"]),
                test_command=st.get("test_command"),
                hidden_test_file=(
                    Path(st["hidden_test_file"]) if st.get("hidden_test_file") else None
                ),
                hidden_tests_dir=(
                    Path(st["hidden_tests_dir"]) if st.get("hidden_tests_dir") else None
                ),
                answer_file=Path(st["answer_file"]) if st.get("answer_file") else None,
                expected_answer_path=(
                    Path(st["expected_answer_path"])
                    if st.get("expected_answer_path")
                    else None
                ),
                grader_timeout_secs=float(st.get("grader_timeout_secs", 600.0)),
            )
            for st in item["subtasks"]
        )
        specs.append(
            runner_mod.ArmRunSpec(
                repo=str(item["repo"]),
                cluster_id=str(item["cluster_id"]),
                arm=str(item["arm"]),
                run_index=int(item["run_index"]),
                repo_source=Path(item["repo_source"]),
                base_commit=str(item["base_commit"]),
                subtasks=subtasks,
                candidate_id=item.get("candidate_id"),
            )
        )
    return specs


def _path_exists_strict_lstat(path: Path, *, label: str) -> bool:
    """Return True if path exists via lstat, False ONLY on ENOENT; fail closed on other OSError."""
    try:
        os.lstat(path)
        return True
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return False
        raise runner_mod.PreDispatchCheckError(
            f"cannot inspect {label} at {path}: {exc}"
        ) from exc


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="RSIAgent sole production two-arm evaluation runner entrypoint."
    )
    parser.add_argument(
        "--config",
        type=Path,
        required=True,
        help="Path to JSON run configuration file.",
    )
    parser.add_argument(
        "--init-ledger",
        action="store_true",
        help=(
            "Explicitly initialize a non-loopback dispatch ledger under FIXED_LEDGER_ROOT "
            "and write ledger-init.json under FIXED_LEDGER_INIT_ROOT, then exit without dispatching."
        ),
    )
    args = parser.parse_args(argv)
    cfg = _load_run_config_json(args.config)
    fixed_eval_root, ledger_cfg = build_hard_stop_config_from_run_config(
        cfg,
        require_fresh_origin_main=bool(args.init_ledger),
    )
    is_loopback = _is_loopback_model_endpoint(cfg["model_endpoint"])

    if is_loopback:
        if args.init_ledger:
            raise runner_mod.PreDispatchCheckError(
                "--init-ledger is forbidden for loopback model_endpoint; loopback runs auto-initialize under LOOPBACK_LEDGER_ROOT"
            )
        if (
            _path_exists_strict_lstat(ledger_cfg.dispatches_path, label="dispatches.jsonl")
            or _path_exists_strict_lstat(ledger_cfg.inflight_log_path, label="inflight.jsonl")
        ):
            ledger_ctx = dispatch_ledger.HardStopDispatchLedger(ledger_cfg)
            ledger_ctx.recover()
        else:
            ledger_ctx = dispatch_ledger.HardStopDispatchLedger.initialize_new(ledger_cfg)
        backfill_marker_path: Path | None = None
    else:
        dispatch_ledger.verify_fixed_root_ownership(dispatch_ledger.FIXED_LEDGER_ROOT)
        dispatch_ledger.verify_fixed_root_ownership(dispatch_ledger.FIXED_LEDGER_INIT_ROOT)
        try:
            dispatch_ledger._validate_config_ledger_paths(ledger_cfg)
        except ValueError as exc:
            raise runner_mod.PreDispatchCheckError(str(exc)) from exc

        marker_path = derive_fixed_init_marker_path(
            ledger_cfg.budget_line, ledger_cfg.registration_id
        )
        sentinel_path = ledger_cfg.dispatches_path.parent / dispatch_ledger.INIT_SENTINEL_NAME
        d_exists = _path_exists_strict_lstat(ledger_cfg.dispatches_path, label="dispatches.jsonl")
        i_exists = _path_exists_strict_lstat(ledger_cfg.inflight_log_path, label="inflight.jsonl")
        both_present = d_exists and i_exists
        neither_present = (not d_exists) and (not i_exists)
        marker_exists = _path_exists_strict_lstat(marker_path, label="init marker")
        sentinel_exists = _path_exists_strict_lstat(sentinel_path, label="init sentinel")
        traces = dispatch_ledger.HardStopDispatchLedger._has_ledger_traces(ledger_cfg)

        if neither_present and marker_exists:
            raise runner_mod.PreDispatchCheckError(
                f"ledger lost for ({ledger_cfg.budget_line}, {ledger_cfg.registration_id!r}): "
                f"init marker exists at {marker_path} but dispatches.jsonl and inflight.jsonl "
                f"are missing under {ledger_cfg.dispatches_path.parent}; "
                "stop dispatch under this authorization and escalate for ruling"
            )

        if args.init_ledger:
            raw_repo_root = cfg.get("repo_root")
            raw_auth_file = cfg.get("authorization_file")
            if type(raw_repo_root) is not str or not raw_repo_root:
                raise runner_mod.PreDispatchCheckError(
                    "--init-ledger requires 'repo_root' to verify origin/main authorization series"
                )
            if type(raw_auth_file) is not str or not raw_auth_file:
                raise runner_mod.PreDispatchCheckError(
                    "--init-ledger requires 'authorization_file' to verify origin/main authorization series"
                )
            repo_root_p = Path(raw_repo_root)
            main_marker_rel = dispatch_ledger.expected_ledger_init_marker_rel_path(
                ledger_cfg.budget_line, ledger_cfg.registration_id
            )

            def _check_main_series_for_init(
                *,
                require_marker_absent: bool,
                existing_inst: str | None = None,
                existing_hdr_seq: int | None = None,
                existing_hdr_limit: str | None = None,
            ) -> None:
                try:
                    main_dispatch_verify_mod.verify_main_authorization_series_for_init(
                        repo_root=repo_root_p,
                        config=ledger_cfg,
                        authorization_file=raw_auth_file,
                        require_marker_absent_on_main=require_marker_absent,
                        existing_ledger_instance_id=existing_inst,
                        existing_wal_header_seq=existing_hdr_seq,
                        existing_wal_header_limit_sha256=existing_hdr_limit,
                    )
                except main_dispatch_verify_mod.MainDispatchVerifyError as exc:
                    raise runner_mod.PreDispatchCheckError(str(exc)) from exc

            if both_present and marker_exists and not sentinel_exists:
                try:
                    wal_hdr = dispatch_ledger.read_wal_header_from_disk(
                        ledger_cfg.inflight_log_path,
                        expected_budget_line=ledger_cfg.budget_line,
                    )
                    raw_local_marker = dispatch_ledger._read_regular_bytes(marker_path)
                    local_marker_doc = dispatch_ledger._strict_json_loads(
                        raw_local_marker.decode("utf-8")
                    )
                    dispatch_ledger.validate_ledger_init_marker_doc(
                        local_marker_doc,
                        expected_budget_line=ledger_cfg.budget_line,
                        expected_registration_id=ledger_cfg.registration_id,
                        expected_max_seq=ledger_cfg.authorization_seq,
                        expected_wal_header_seq=wal_hdr["authorization_seq"],
                        expected_wal_header_limit_sha256=wal_hdr["limit_sha256"],
                        expected_ledger_instance_id=wal_hdr["ledger_instance_id"],
                        source_label=str(marker_path),
                    )
                except (
                    OSError,
                    UnicodeDecodeError,
                    ValueError,
                    dispatch_ledger.LedgerError,
                ) as exc:
                    raise runner_mod.PreDispatchCheckError(
                        f"cannot confirm already-initialized ledger: {exc}"
                    ) from exc
                _check_main_series_for_init(
                    require_marker_absent=False,
                    existing_inst=str(wal_hdr["ledger_instance_id"]),
                    existing_hdr_seq=int(wal_hdr["authorization_seq"]),
                    existing_hdr_limit=str(wal_hdr["limit_sha256"]),
                )
                print(
                    json.dumps(
                        {
                            "action": "init_ledger",
                            "status": "already_initialized",
                            "budget_line": ledger_cfg.budget_line,
                            "registration_id": ledger_cfg.registration_id,
                            "authorization_seq": ledger_cfg.authorization_seq,
                            "ledger_instance_id": wal_hdr["ledger_instance_id"],
                            "main_init_marker_rel_path": main_marker_rel,
                            "dispatches_path": str(ledger_cfg.dispatches_path),
                            "inflight_log_path": str(ledger_cfg.inflight_log_path),
                            "init_marker_path": str(marker_path),
                        },
                        sort_keys=True,
                    )
                )
                return 0
            if both_present and not marker_exists and not sentinel_exists:
                with dispatch_ledger.HardStopDispatchLedger(ledger_cfg) as ledger_ctx:
                    ledger_ctx.recover()
                    inst_id = ledger_ctx.ledger_instance_id
                    assert isinstance(inst_id, str)
                    _check_main_series_for_init(
                        require_marker_absent=False,
                        existing_inst=inst_id,
                        existing_hdr_seq=ledger_ctx.wal_header_authorization_seq,
                        existing_hdr_limit=ledger_ctx.wal_header_limit_sha256,
                    )
                    _write_init_marker_atomic(
                        marker_path,
                        ledger_cfg,
                        ledger_instance_id=inst_id,
                        authorization_seq=ledger_ctx.wal_header_authorization_seq,
                        limit_digest=ledger_ctx.wal_header_limit_sha256,
                    )
                print(
                    json.dumps(
                        {
                            "action": "init_ledger",
                            "status": "marker_backfilled",
                            "budget_line": ledger_cfg.budget_line,
                            "registration_id": ledger_cfg.registration_id,
                            "authorization_seq": ledger_cfg.authorization_seq,
                            "ledger_instance_id": inst_id,
                            "main_init_marker_rel_path": main_marker_rel,
                            "dispatches_path": str(ledger_cfg.dispatches_path),
                            "inflight_log_path": str(ledger_cfg.inflight_log_path),
                            "init_marker_path": str(marker_path),
                        },
                        sort_keys=True,
                    )
                )
                return 0
            if neither_present and not traces:
                _check_main_series_for_init(require_marker_absent=True)
                with dispatch_ledger.HardStopDispatchLedger.initialize_new(ledger_cfg) as ledger_ctx:
                    inst_id = ledger_ctx.ledger_instance_id
                    assert isinstance(inst_id, str)
                    _write_init_marker_atomic(
                        marker_path,
                        ledger_cfg,
                        ledger_instance_id=inst_id,
                        authorization_seq=ledger_ctx.wal_header_authorization_seq,
                        limit_digest=ledger_ctx.wal_header_limit_sha256,
                    )
                print(
                    json.dumps(
                        {
                            "action": "init_ledger",
                            "status": "initialized",
                            "budget_line": ledger_cfg.budget_line,
                            "registration_id": ledger_cfg.registration_id,
                            "authorization_seq": ledger_cfg.authorization_seq,
                            "ledger_instance_id": inst_id,
                            "main_init_marker_rel_path": main_marker_rel,
                            "dispatches_path": str(ledger_cfg.dispatches_path),
                            "inflight_log_path": str(ledger_cfg.inflight_log_path),
                            "init_marker_path": str(marker_path),
                        },
                        sort_keys=True,
                    )
                )
                return 0
            # Partial files or traces present: resume ONLY if provably zero-spend interrupted init.
            if marker_exists:
                raise runner_mod.PreDispatchCheckError(
                    f"ledger damaged for ({ledger_cfg.budget_line}, {ledger_cfg.registration_id!r}): "
                    f"init marker exists at {marker_path} with incomplete ledger files; "
                    "stop dispatch under this authorization and escalate for ruling"
                )
            provable, why, _ = (
                dispatch_ledger.HardStopDispatchLedger._can_prove_interrupted_zero_spend_init(
                    ledger_cfg
                )
            )
            if not provable:
                raise runner_mod.PreDispatchCheckError(
                    f"cannot resume interrupted ledger initialization ({why}); manual remediation required"
                )
            _check_main_series_for_init(require_marker_absent=True)
            with dispatch_ledger.HardStopDispatchLedger.resume_interrupted_init(ledger_cfg) as ledger_ctx:
                inst_id = ledger_ctx.ledger_instance_id
                assert isinstance(inst_id, str)
                _write_init_marker_atomic(
                    marker_path,
                    ledger_cfg,
                    ledger_instance_id=inst_id,
                    authorization_seq=ledger_ctx.wal_header_authorization_seq,
                    limit_digest=ledger_ctx.wal_header_limit_sha256,
                )
            print(
                json.dumps(
                    {
                        "action": "init_ledger",
                        "status": "resumed_initialized",
                        "budget_line": ledger_cfg.budget_line,
                        "registration_id": ledger_cfg.registration_id,
                        "authorization_seq": ledger_cfg.authorization_seq,
                        "ledger_instance_id": inst_id,
                        "main_init_marker_rel_path": main_marker_rel,
                        "dispatches_path": str(ledger_cfg.dispatches_path),
                        "inflight_log_path": str(ledger_cfg.inflight_log_path),
                        "init_marker_path": str(marker_path),
                    },
                    sort_keys=True,
                )
            )
            return 0

        # Normal non-loopback run: NEVER call initialize_new or resume_interrupted_init.
        if neither_present and not traces:
            raise runner_mod.PreDispatchCheckError(
                f"ledger not initialized for ({ledger_cfg.budget_line}, {ledger_cfg.registration_id!r}); "
                "run eval/runner/run_eval.py --config <path> --init-ledger first"
            )
        ledger_ctx = dispatch_ledger.HardStopDispatchLedger(ledger_cfg)
        try:
            ledger_ctx.recover()
        except BaseException:
            ledger_ctx.close()
            raise
        backfill_marker_path = marker_path if (both_present and not marker_exists) else None

    with ledger_ctx as ledger:
        if backfill_marker_path is not None:
            inst_id = ledger.ledger_instance_id
            assert isinstance(inst_id, str)
            _write_init_marker_atomic(
                backfill_marker_path,
                ledger_cfg,
                ledger_instance_id=inst_id,
                authorization_seq=ledger.wal_header_authorization_seq,
                limit_digest=ledger.wal_header_limit_sha256,
            )
        summary = run_production_evaluation(
            ledger=ledger,
            repo_root=Path(cfg["repo_root"]),
            authorization_file=cfg["authorization_file"],
            model_endpoint=str(cfg["model_endpoint"]),
            network_allowlist=tuple(cfg["network_allowlist"]),
            prices=cfg["prices"],
            profile_max_output_tokens=int(cfg["profile_max_output_tokens"]),
            expected_model_version=str(cfg["expected_model_version"]),
            allowed_request_body_keys=tuple(cfg["allowed_request_body_keys"]),
            allowed_request_headers=tuple(cfg["allowed_request_headers"]),
            allowed_tool_types=tuple(cfg.get("allowed_tool_types", ())),
            credential_file=Path(cfg["credential_file"]) if cfg.get("credential_file") else None,
            credential_header=str(cfg.get("credential_header", "x-api-key")),
            credential_prefix=str(cfg.get("credential_prefix", "")),
            registration_id=str(cfg["registration_id"]),
            level=str(cfg["level"]),
            eval_root=fixed_eval_root,
            outcomes_path=Path(cfg["outcomes_path"]),
            transcript_manifest_path=Path(cfg["transcript_manifest_path"]),
            registration_commit=str(cfg["registration_commit"]),
            shared_host_config_dir=Path(cfg["shared_host_config_dir"]),
            expected_hook_config_sha256=str(cfg["expected_hook_config_sha256"]),
            arm_loopback_port=(
                int(cfg["arm_loopback_port"])
                if cfg.get("arm_loopback_port") is not None
                else None
            ),
            agent_token_source=Path(cfg["agent_token_source"]),
            budget_line=str(cfg["budget_line"]),
            part=cfg.get("part"),
            c_cap_usd_micros=cfg.get("c_cap_usd_micros"),
            plan=_build_plan_from_config(cfg["plan"]),
            exposure_ledger_path=(
                Path(cfg["exposure_ledger_path"]) if cfg.get("exposure_ledger_path") else None
            ),
            expected_runs_per_arm=cfg.get("expected_runs_per_arm"),
            interim_seed=cfg.get("interim_seed"),
            interim_valid_clusters=int(
                cfg.get("interim_valid_clusters", gate0_report_mod.DEFAULT_INTERIM_VALID_CLUSTERS)
            ),
            treatment_arm=cfg.get("treatment_arm"),
            control_arm=cfg.get("control_arm"),
            allow_resume=bool(cfg.get("allow_resume", True)),
            require_bwrap_isolation=bool(cfg.get("require_bwrap_isolation", True)),
            require_grader_bwrap_isolation=bool(cfg.get("require_grader_bwrap_isolation", True)),
            bwrap_path=Path(cfg.get("bwrap_path", str(bwrap_mod.DEFAULT_BWRAP_PATH))),
            bwrap_env_record_path=(
                Path(cfg["bwrap_env_record_path"]) if cfg.get("bwrap_env_record_path") else None
            ),
            bwrap_forbidden_paths=tuple(Path(p) for p in cfg.get("bwrap_forbidden_paths", ())),
            bwrap_extra_ro_paths=tuple(Path(p) for p in cfg.get("bwrap_extra_ro_paths", ())),
            bwrap_executor_argv=(
                tuple(cfg["bwrap_executor_argv"]) if cfg.get("bwrap_executor_argv") else None
            ),
            rsia_binary=(
                Path(cfg["rsia_binary"])
                if isinstance(cfg.get("rsia_binary"), str) and cfg.get("rsia_binary")
                else cfg.get("rsia_binary")
            ),
            rsia_binary_sha256=cfg.get("rsia_binary_sha256"),
        )
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
