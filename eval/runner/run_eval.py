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


runner_mod = _load_sibling("rsia_two_arm_runner", "runner.py")
gate0_report_mod = _load_sibling("rsia_gate0_report", "gate0_report.py")
metering_proxy = runner_mod.metering_proxy
dispatch_ledger = runner_mod.dispatch_ledger
grader_mod = runner_mod.grader_mod
bwrap_mod = runner_mod.bwrap_mod
main_dispatch_verify_mod = runner_mod.main_dispatch_verify_mod

# Fixed evaluation root (plan2:P0-5, plan2:D-79). Run configs, CLI flags, and
# environment variables MUST NOT override this root or any ledger path derived
# beneath it, so changing directories or config files cannot reset prior spend.
FIXED_EVAL_ROOT: Path = Path("/var/tmp/rsia-eval-root")
LEDGER_ROOT_SUBDIR = "ledger"

_FORBIDDEN_CONFIG_PATH_KEYS = frozenset(
    {"eval_root", "ledger_root", "dispatches_path", "inflight_log_path"}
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
_ALLOWED_PRIOR_AUTH_KEYS = frozenset({"authorization_seq", "part_names", "registration_id"})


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


def derive_fixed_ledger_paths(
    budget_line: str, registration_id: str | None
) -> tuple[Path, Path, Path, Path]:
    """Derive (eval_root, ledger_root, dispatches_path, inflight_log_path) from FIXED_EVAL_ROOT."""
    if (
        not isinstance(FIXED_EVAL_ROOT, Path)
        or not FIXED_EVAL_ROOT.is_absolute()
        or FIXED_EVAL_ROOT == Path("/")
        or ".." in FIXED_EVAL_ROOT.parts
    ):
        raise runner_mod.PreDispatchCheckError(
            f"FIXED_EVAL_ROOT must be a canonical non-root absolute Path: {FIXED_EVAL_ROOT!r}"
        )
    if FIXED_EVAL_ROOT.is_symlink():
        raise runner_mod.PreDispatchCheckError(
            f"FIXED_EVAL_ROOT must not be a symlink: {FIXED_EVAL_ROOT}"
        )
    if registration_id == LEDGER_ROOT_SUBDIR:
        raise runner_mod.PreDispatchCheckError(
            f"registration_id {registration_id!r} collides with reserved ledger subdirectory"
        )
    try:
        rel_dir = dispatch_ledger.expected_dispatch_relative_dir(budget_line, registration_id)
    except ValueError as exc:
        raise runner_mod.PreDispatchCheckError(str(exc)) from exc

    try:
        resolved_eval_root = FIXED_EVAL_ROOT.resolve()
        ledger_root = resolved_eval_root / LEDGER_ROOT_SUBDIR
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


def build_hard_stop_config_from_run_config(
    cfg: Mapping[str, Any],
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

    fixed_eval_root, ledger_root, dispatches_path, inflight_log_path = (
        derive_fixed_ledger_paths(budget_line, registration_id)
    )

    if "repo_root" in cfg and type(cfg["repo_root"]) is str and cfg["repo_root"]:
        try:
            resolved_repo = Path(cfg["repo_root"]).resolve()
        except (OSError, RuntimeError) as exc:
            raise runner_mod.PreDispatchCheckError(
                f"cannot resolve repo_root {cfg['repo_root']!r}: {exc}"
            ) from exc
        if (
            fixed_eval_root == resolved_repo
            or resolved_repo in fixed_eval_root.parents
            or fixed_eval_root in resolved_repo.parents
        ):
            raise runner_mod.PreDispatchCheckError(
                f"FIXED_EVAL_ROOT ({fixed_eval_root}) must be outside repo_root ({resolved_repo})"
            )

    prior_specs: list[Any] = []
    raw_priors = ledger_cfg_raw.get("prior_authorizations")
    if raw_priors is not None:
        if not isinstance(raw_priors, list):
            raise runner_mod.PreDispatchCheckError(
                "ledger.prior_authorizations must be a list"
            )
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
                budget_line, eff_prior_reg
            )
            raw_p_parts = item.get("part_names", ())
            if not isinstance(raw_p_parts, (list, tuple)) or any(
                type(x) is not str for x in raw_p_parts
            ):
                raise runner_mod.PreDispatchCheckError(
                    f"ledger.prior_authorizations[{idx}].part_names must be a list of strings"
                )
            try:
                prior_specs.append(
                    dispatch_ledger.PriorAuthorizationSpec(
                        authorization_seq=p_seq,
                        dispatches_path=p_dispatches,
                        inflight_log_path=p_inflight,
                        part_names=tuple(raw_p_parts),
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


def _validate_non_loopback_fixed_eval_and_ledger(
    *,
    eval_root: Path | str,
    ledger: Any,
    budget_line: str,
    registration_id: str,
) -> None:
    """Enforce FIXED_EVAL_ROOT and derived ledger paths even on direct Python calls."""
    expected_reg_id = (
        registration_id
        if budget_line in dispatch_ledger.BUDGET_LINES_REQUIRING_REGISTRATION_ID
        else None
    )
    expected_eval_root, expected_ledger_root, expected_dispatches, expected_inflight = (
        derive_fixed_ledger_paths(budget_line, expected_reg_id)
    )
    eval_root_p = Path(eval_root)
    if (
        not eval_root_p.is_absolute()
        or eval_root_p.is_symlink()
        or eval_root_p.resolve() != expected_eval_root
    ):
        raise runner_mod.PreDispatchCheckError(
            f"non-loopback production runs require eval_root={expected_eval_root}, "
            f"got {eval_root_p!r}"
        )
    lcfg = getattr(ledger, "config", None)
    if lcfg is None:
        raise runner_mod.PreDispatchCheckError(
            "non-loopback production runs require a HardStopDispatchLedger with fixed config"
        )
    if getattr(lcfg, "budget_line", None) != budget_line:
        raise runner_mod.PreDispatchCheckError(
            f"ledger budget_line ({getattr(lcfg, 'budget_line', None)!r}) does not match "
            f"run budget_line ({budget_line!r})"
        )
    if getattr(lcfg, "registration_id", None) != expected_reg_id:
        raise runner_mod.PreDispatchCheckError(
            f"ledger registration_id ({getattr(lcfg, 'registration_id', None)!r}) does not match "
            f"expected ({expected_reg_id!r})"
        )
    for label, actual, expected in (
        ("ledger_root", getattr(lcfg, "ledger_root", None), expected_ledger_root),
        ("dispatches_path", getattr(lcfg, "dispatches_path", None), expected_dispatches),
        ("inflight_log_path", getattr(lcfg, "inflight_log_path", None), expected_inflight),
    ):
        if (
            not isinstance(actual, Path)
            or not actual.is_absolute()
            or actual.is_symlink()
            or actual.resolve() != expected
        ):
            raise runner_mod.PreDispatchCheckError(
                f"non-loopback production runs require ledger {label}={expected}, got {actual!r}"
            )
    for idx, prior in enumerate(getattr(lcfg, "prior_authorizations", ())):
        eff_prior_reg = (
            prior.registration_id
            if prior.registration_id is not None
            else expected_reg_id
        )
        _, _, exp_p_disp, exp_p_infl = derive_fixed_ledger_paths(budget_line, eff_prior_reg)
        act_p_disp = prior.dispatches_path
        act_p_infl = prior.effective_inflight_log_path()
        if (
            act_p_disp.is_symlink()
            or act_p_infl.is_symlink()
            or act_p_disp.resolve() != exp_p_disp
            or act_p_infl.resolve() != exp_p_infl
        ):
            raise runner_mod.PreDispatchCheckError(
                f"non-loopback prior_authorizations[{idx}] paths must derive from FIXED_EVAL_ROOT"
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
    arm_loopback_port: int,
    agent_token_source: Path,
    budget_line: str,
    part: str | None,
    c_cap_usd_micros: int | None,
    plan: Sequence[Any],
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
) -> dict[str, Any]:
    """Verify budget authorization online and run a full serial evaluation through TwoArmRunner.

    Enforces fail-closed non-loopback gates prior to any proxy or sandbox creation:
      - ``validator_script`` must be ``None`` and ``main_ref`` must equal default
        ``refs/remotes/origin/main``;
      - ``require_bwrap_isolation`` and ``require_grader_bwrap_isolation`` must
        both be ``True``, ``grader_bwrap_isolation_supported()`` must be ``True``,
        ``executor_fn`` must be ``None``, and ``bwrap_executor_argv`` must be
        provided;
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
        _validate_non_loopback_fixed_eval_and_ledger(
            eval_root=eval_root,
            ledger=ledger,
            budget_line=budget_line,
            registration_id=registration_id,
        )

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
    args = parser.parse_args(argv)
    cfg = _load_run_config_json(args.config)
    fixed_eval_root, ledger_cfg = build_hard_stop_config_from_run_config(cfg)
    if (
        ledger_cfg.dispatches_path.exists()
        or ledger_cfg.dispatches_path.is_symlink()
        or ledger_cfg.inflight_log_path.exists()
        or ledger_cfg.inflight_log_path.is_symlink()
    ):
        ledger_ctx = dispatch_ledger.HardStopDispatchLedger(ledger_cfg)
        ledger_ctx.recover()
    else:
        ledger_ctx = dispatch_ledger.HardStopDispatchLedger.initialize_new(ledger_cfg)
    with ledger_ctx as ledger:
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
            arm_loopback_port=int(cfg["arm_loopback_port"]),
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
        )
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
