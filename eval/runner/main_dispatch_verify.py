"""Pre-first-dispatch verification of prior dispatch records against Git main.

Before the first paid dispatch under an authorization (authorization_seq = k),
all records with authorization_seq < k in both the local dispatches.jsonl and
the proxy-persisted dispatches.jsonl MUST match the corresponding file(s) on
`main` line-for-line (exact order and exact bytes per line). Any missing line,
modified line, reordered line, extra prior line, future authorization_seq row,
already-committed seq>=k row on `main`, symlink/FIFO/corrupt file, or unreadable
`main` reference refuses dispatch fail-closed with zero upstream calls.

Python 3.12 standard library only. Covers plan2:P0-5, plan2:D-79, plan2:D-117,
and plan2:D-121.
"""

from __future__ import annotations

from dataclasses import dataclass
import importlib.util
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys
import threading
from typing import Any, Callable, Sequence


def _load_sibling(module_name: str, filename: str) -> Any:
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    path = Path(__file__).resolve().parent / filename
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


dispatch_ledger = _load_sibling("rsia_dispatch_ledger", "dispatch_ledger.py")
metering_proxy = _load_sibling("rsia_metering_proxy", "metering_proxy.py")


class MainDispatchVerifyError(Exception):
    """Base error refusing dispatch before any paid call."""


class MainDispatchUnreadableError(MainDispatchVerifyError):
    """Raised fail-closed when Git main or a required prior dispatch file cannot be read."""


class MainDispatchMismatchError(MainDispatchVerifyError):
    """Raised when local or proxy prior dispatch lines diverge from Git main."""


@dataclass(frozen=True)
class DispatchVerificationTarget:
    """One dispatch file triple to check before first dispatch under authorization_seq."""

    main_rel_path: str
    local_path: Path
    proxy_path: Path
    required_on_main: bool = True
    allow_current_seq_rows: bool = True

    def __post_init__(self) -> None:
        if type(self.main_rel_path) is not str:
            raise ValueError("main_rel_path must be a string")
        if not isinstance(self.local_path, Path) or not self.local_path.is_absolute():
            raise ValueError(f"local_path must be an absolute Path: {self.local_path!r}")
        if not isinstance(self.proxy_path, Path) or not self.proxy_path.is_absolute():
            raise ValueError(f"proxy_path must be an absolute Path: {self.proxy_path!r}")
        if type(self.required_on_main) is not bool:
            raise ValueError("required_on_main must be a bool")
        if type(self.allow_current_seq_rows) is not bool:
            raise ValueError("allow_current_seq_rows must be a bool")


def _safe_git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_TERMINAL_PROMPT="0",
        GIT_NO_LAZY_FETCH="1",
        GIT_ALLOW_PROTOCOL="none",
    )
    return env


def _validate_rel_path(rel_path: str) -> str:
    if (
        type(rel_path) is not str
        or not rel_path
        or "\x00" in rel_path
        or "\\" in rel_path
        or rel_path.startswith("/")
        or rel_path.endswith("/")
    ):
        raise MainDispatchUnreadableError(f"invalid repository-relative path: {rel_path!r}")
    p = PurePosixPath(rel_path)
    if (
        p.is_absolute()
        or any(part in ("", ".", "..") for part in p.parts)
        or p.as_posix() != rel_path
    ):
        raise MainDispatchUnreadableError(f"unsafe or non-canonical repository-relative path: {rel_path!r}")
    return rel_path


def _read_regular_file_bytes(path: Path, *, label: str) -> bytes:
    try:
        fd = os.open(
            os.fsencode(str(path)),
            os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0),
        )
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise MainDispatchUnreadableError(f"{label} is not a regular file: {path}")
            chunks: list[bytes] = []
            while True:
                buf = os.read(fd, 65536)
                if not buf:
                    break
                chunks.append(buf)
            return b"".join(chunks)
        finally:
            os.close(fd)
    except MainDispatchUnreadableError:
        raise
    except OSError as exc:
        raise MainDispatchUnreadableError(f"cannot read {label} {path}: {exc}") from exc


def _run_git_readonly(
    repo_root: Path, args: Sequence[str], *, text: bool = False
) -> subprocess.CompletedProcess[Any]:
    try:
        return subprocess.run(
            [
                "git",
                "-C",
                str(repo_root),
                "-c",
                "core.hooksPath=" + os.devnull,
                "-c",
                "core.fsmonitor=false",
                *args,
            ],
            env=_safe_git_env(),
            capture_output=True,
            text=text,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise MainDispatchUnreadableError(f"git command failed: {exc}") from exc


def _resolve_main_commit(repo_root: Path, main_ref: str) -> str:
    if type(main_ref) is not str or not main_ref or "\x00" in main_ref or main_ref.startswith("-"):
        raise MainDispatchUnreadableError(f"invalid main_ref: {main_ref!r}")
    if not repo_root.is_dir():
        raise MainDispatchUnreadableError(f"repo_root does not exist or is not a directory: {repo_root}")
    res = _run_git_readonly(repo_root, ("rev-parse", "--verify", f"{main_ref}^{{commit}}"), text=True)
    if res.returncode != 0 or not res.stdout.strip():
        raise MainDispatchUnreadableError(f"cannot resolve main_ref {main_ref!r}")
    commit = res.stdout.strip()
    if len(commit) != 40 or any(ch not in "0123456789abcdef" for ch in commit):
        raise MainDispatchUnreadableError(f"unexpected commit SHA from git rev-parse: {commit!r}")
    return commit


def _read_blob_from_main(
    repo_root: Path, main_commit: str, rel_path: str, *, required: bool
) -> bytes | None:
    # Inspect the Git tree entry directly so Git symlinks (120000) and submodules (160000)
    # are rejected fail-closed rather than misread as regular file blobs.
    ls_res = _run_git_readonly(repo_root, ("ls-tree", "-z", main_commit, "--", rel_path), text=False)
    if ls_res.returncode != 0:
        raise MainDispatchUnreadableError(
            f"failed to inspect main tree ({main_commit[:12]}) for {rel_path}"
        )
    entries = [e for e in ls_res.stdout.split(b"\x00") if e]
    if not entries:
        if required:
            raise MainDispatchUnreadableError(
                f"required prior dispatch file missing on main ({main_commit[:12]}): {rel_path}"
            )
        return None
    if len(entries) != 1 or b"\t" not in entries[0]:
        raise MainDispatchUnreadableError(
            f"unexpected ls-tree output for {rel_path} on main ({main_commit[:12]})"
        )
    meta_b, path_b = entries[0].split(b"\t", 1)
    meta_parts = meta_b.decode("ascii", errors="replace").split()
    if len(meta_parts) != 3 or path_b.decode("utf-8", errors="replace") != rel_path:
        raise MainDispatchUnreadableError(
            f"malformed tree entry for {rel_path} on main ({main_commit[:12]})"
        )
    mode, obj_type, obj_sha = meta_parts
    if obj_type != "blob" or mode not in ("100644", "100755"):
        raise MainDispatchUnreadableError(
            f"main entry is not a regular file blob (mode={mode}, type={obj_type}): {rel_path}"
        )
    show_res = _run_git_readonly(repo_root, ("cat-file", "blob", obj_sha), text=False)
    if show_res.returncode != 0:
        raise MainDispatchUnreadableError(f"failed to read blob {rel_path} from main")
    return show_res.stdout


def _extract_prior_lines(
    raw: bytes,
    *,
    authorization_seq: int,
    label: str,
    allow_current_seq_rows: bool = True,
) -> list[bytes]:
    """Validate every JSONL dispatch line strictly and return raw lines with seq < authorization_seq."""
    if not raw:
        return []
    if not raw.endswith(b"\n"):
        raise MainDispatchMismatchError(f"{label}: truncated trailing line without newline")
    raw_lines = raw.split(b"\n")[:-1]
    prior_lines: list[bytes] = []
    seen_current = False

    for line_no, raw_line in enumerate(raw_lines, 1):
        if b"\r" in raw_line:
            raise MainDispatchMismatchError(f"{label}:{line_no}: carriage return forbidden in JSONL")
        if not raw_line:
            raise MainDispatchMismatchError(f"{label}:{line_no}: empty line forbidden in JSONL")
        try:
            text = raw_line.decode("utf-8")
            obj = dispatch_ledger._strict_json_loads(text)
        except (UnicodeDecodeError, ValueError) as exc:
            raise MainDispatchMismatchError(f"{label}:{line_no}: malformed JSON: {exc}") from exc
        if not isinstance(obj, dict):
            raise MainDispatchMismatchError(f"{label}:{line_no}: expected JSON object")
        try:
            dispatch_ledger.validate_dispatch_row(obj)
        except ValueError as exc:
            raise MainDispatchMismatchError(
                f"{label}:{line_no}: invalid dispatch row: {exc}"
            ) from exc

        row_seq = obj["authorization_seq"]
        if row_seq > authorization_seq:
            raise MainDispatchMismatchError(
                f"{label}:{line_no}: row authorization_seq={row_seq} exceeds current authorization_seq={authorization_seq}"
            )
        if row_seq == authorization_seq:
            if not allow_current_seq_rows:
                raise MainDispatchMismatchError(
                    f"{label}:{line_no}: file must not contain current authorization_seq={row_seq}"
                )
            seen_current = True
        else:
            if seen_current:
                raise MainDispatchMismatchError(
                    f"{label}:{line_no}: prior authorization_seq={row_seq} appears after seq={authorization_seq}"
                )
            prior_lines.append(raw_line)

    return prior_lines


def _compare_lines_strict(
    expected: Sequence[bytes],
    actual: Sequence[bytes],
    *,
    source_label: str,
    rel_path: str,
) -> None:
    for idx, (exp_line, act_line) in enumerate(zip(expected, actual), 1):
        if exp_line != act_line:
            raise MainDispatchMismatchError(
                f"{rel_path}: {source_label} diverges from main at prior line {idx}"
            )
    if len(actual) < len(expected):
        raise MainDispatchMismatchError(
            f"{rel_path}: {source_label} is missing {len(expected) - len(actual)} prior line(s) present on main"
        )
    if len(actual) > len(expected):
        raise MainDispatchMismatchError(
            f"{rel_path}: {source_label} has {len(actual) - len(expected)} extra prior line(s) absent from main"
        )


def _validate_verify_args(
    *,
    repo_root: Path,
    authorization_seq: int,
    targets: Sequence[DispatchVerificationTarget],
    expected_main_commit: str | None,
) -> None:
    if not isinstance(repo_root, Path) or not repo_root.is_absolute():
        raise ValueError(f"repo_root must be an absolute Path: {repo_root!r}")
    if type(authorization_seq) is not int or authorization_seq < 1:
        raise ValueError("authorization_seq must be an integer >= 1")
    if not targets:
        raise ValueError("at least one dispatch verification target is required")
    for target in targets:
        if not isinstance(target, DispatchVerificationTarget):
            raise ValueError("targets must contain DispatchVerificationTarget instances")
    if authorization_seq >= 2 and not any(t.required_on_main for t in targets):
        raise ValueError(
            "authorization_seq >= 2 requires at least one target with required_on_main=True"
        )
    if expected_main_commit is not None:
        if (
            type(expected_main_commit) is not str
            or len(expected_main_commit) != 40
            or any(ch not in "0123456789abcdef" for ch in expected_main_commit)
        ):
            raise ValueError("expected_main_commit must be a 40-char lowercase hex SHA")


def targets_from_ledger_config(
    config: Any,
    *,
    repo_root: Path,
    local_mirror_root: Path | None = None,
) -> tuple[DispatchVerificationTarget, ...]:
    """Derive canonical DispatchVerificationTarget entries from a HardStopConfig.

    Validates all canonical paths and prior authorization sequence coverage so
    callers cannot omit a prior directory or supply a non-canonical path.
    """
    if not isinstance(config, dispatch_ledger.HardStopConfig):
        raise ValueError("config must be a dispatch_ledger.HardStopConfig instance")
    if not isinstance(repo_root, Path) or not repo_root.is_absolute():
        raise ValueError(f"repo_root must be an absolute Path: {repo_root!r}")
    if local_mirror_root is not None and (
        not isinstance(local_mirror_root, Path) or not local_mirror_root.is_absolute()
    ):
        raise ValueError(f"local_mirror_root must be an absolute Path: {local_mirror_root!r}")
    if type(config.authorization_seq) is not int or config.authorization_seq < 1:
        raise ValueError("config.authorization_seq must be an integer >= 1")

    expected_prior_seqs = set(range(1, config.authorization_seq))
    seen_prior_seqs: set[int] = set()
    for spec in config.prior_authorizations:
        if not isinstance(spec, dispatch_ledger.PriorAuthorizationSpec):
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
        raise ValueError(f"missing prior authorization specs for authorization_seq {missing}")

    dispatch_ledger._validate_config_ledger_paths(config)

    local_base = repo_root if local_mirror_root is None else local_mirror_root
    # main_rel_path -> [proxy_path, is_prior, is_current]
    entries: dict[str, list[Any]] = {}

    for spec in sorted(config.prior_authorizations, key=lambda s: s.authorization_seq):
        prior_reg = (
            spec.registration_id
            if spec.registration_id is not None
            else (
                config.registration_id
                if config.budget_line in dispatch_ledger.BUDGET_LINES_REQUIRING_REGISTRATION_ID
                else None
            )
        )
        prior_rel = (
            dispatch_ledger.expected_dispatch_relative_dir(config.budget_line, prior_reg)
            / "dispatches.jsonl"
        ).as_posix()
        if prior_rel in entries:
            if entries[prior_rel][0].resolve() != spec.dispatches_path.resolve():
                raise ValueError(
                    f"conflicting proxy_path for prior target {prior_rel!r}: "
                    f"{entries[prior_rel][0]} vs {spec.dispatches_path}"
                )
        else:
            entries[prior_rel] = [spec.dispatches_path, True, False]

    cur_rel = (
        dispatch_ledger.expected_dispatch_relative_dir(config.budget_line, config.registration_id)
        / "dispatches.jsonl"
    ).as_posix()
    if cur_rel in entries:
        if entries[cur_rel][0].resolve() != config.dispatches_path.resolve():
            raise ValueError(
                f"conflicting proxy_path for renewal target {cur_rel!r}: "
                f"{entries[cur_rel][0]} vs {config.dispatches_path}"
            )
        entries[cur_rel][2] = True
    else:
        entries[cur_rel] = [config.dispatches_path, False, True]

    result: list[DispatchVerificationTarget] = []
    for rel_path in sorted(entries):
        proxy_path, is_prior, is_current = entries[rel_path]
        result.append(
            DispatchVerificationTarget(
                main_rel_path=rel_path,
                local_path=local_base / rel_path,
                proxy_path=proxy_path,
                required_on_main=bool(is_prior),
                allow_current_seq_rows=bool(is_current),
            )
        )
    return tuple(result)


def verify_prior_dispatches_against_main(
    *,
    repo_root: Path,
    authorization_seq: int,
    targets: Sequence[DispatchVerificationTarget],
    main_ref: str = "refs/remotes/origin/main",
    expected_main_commit: str | None = None,
) -> dict[str, Any]:
    """Verify local and proxy dispatches.jsonl prior rows (< authorization_seq) match main line-for-line."""
    _validate_verify_args(
        repo_root=repo_root,
        authorization_seq=authorization_seq,
        targets=targets,
        expected_main_commit=expected_main_commit,
    )

    main_commit = _resolve_main_commit(repo_root, main_ref)
    if expected_main_commit is not None and main_commit != expected_main_commit:
        raise MainDispatchMismatchError(
            f"main_ref {main_ref!r} resolved to {main_commit}, expected {expected_main_commit}"
        )
    total_checked = 0
    file_results: list[dict[str, Any]] = []
    seen_rel_paths: set[str] = set()

    for target in targets:
        rel_path = _validate_rel_path(target.main_rel_path)
        if rel_path in seen_rel_paths:
            raise ValueError(f"duplicate verification target main_rel_path: {rel_path!r}")
        seen_rel_paths.add(rel_path)
        main_blob = _read_blob_from_main(
            repo_root,
            main_commit,
            rel_path,
            required=(authorization_seq >= 2 and target.required_on_main),
        )
        main_prior = (
            _extract_prior_lines(
                main_blob,
                authorization_seq=authorization_seq,
                label=f"main:{rel_path}",
                allow_current_seq_rows=False,
            )
            if main_blob is not None
            else []
        )

        local_bytes = _read_regular_file_bytes(target.local_path, label="local dispatches")
        proxy_bytes = _read_regular_file_bytes(target.proxy_path, label="proxy dispatches")

        local_prior = _extract_prior_lines(
            local_bytes,
            authorization_seq=authorization_seq,
            label=f"local:{target.local_path.name}",
            allow_current_seq_rows=target.allow_current_seq_rows,
        )
        proxy_prior = _extract_prior_lines(
            proxy_bytes,
            authorization_seq=authorization_seq,
            label=f"proxy:{target.proxy_path.name}",
            allow_current_seq_rows=target.allow_current_seq_rows,
        )

        _compare_lines_strict(
            main_prior, local_prior, source_label="local dispatches", rel_path=rel_path
        )
        _compare_lines_strict(
            main_prior, proxy_prior, source_label="proxy dispatches", rel_path=rel_path
        )

        total_checked += len(main_prior)
        file_results.append(
            {
                "main_rel_path": rel_path,
                "prior_lines": len(main_prior),
            }
        )

    return {
        "ok": True,
        "main_commit": main_commit,
        "authorization_seq": authorization_seq,
        "checked_prior_lines": total_checked,
        "files": file_results,
    }


def make_pre_first_dispatch_guard(
    *,
    repo_root: Path,
    authorization_seq: int,
    targets: Sequence[DispatchVerificationTarget],
    main_ref: str = "refs/remotes/origin/main",
    expected_main_commit: str | None = None,
) -> Callable[[], dict[str, Any]]:
    """Build a zero-argument pre-first-dispatch verification hook."""
    _validate_verify_args(
        repo_root=repo_root,
        authorization_seq=authorization_seq,
        targets=targets,
        expected_main_commit=expected_main_commit,
    )
    frozen_targets = tuple(targets)

    def _guard() -> dict[str, Any]:
        return verify_prior_dispatches_against_main(
            repo_root=repo_root,
            authorization_seq=authorization_seq,
            targets=frozen_targets,
            main_ref=main_ref,
            expected_main_commit=expected_main_commit,
        )

    return _guard


class GuardedDispatchGate:
    """Thread-safe DispatchGate wrapper enforcing main dispatch verification before the first call.

    Wraps a HardStopDispatchLedger (or compatible DispatchGate) inside MeteringProxyServer.
    Before forwarding the first request under authorization_seq, verifies all prior dispatch
    lines in both local and proxy files match Git `main` line-for-line. Any failure latches
    this gate permanently closed so zero upstream calls or ledger writes occur.
    """

    def __init__(
        self,
        inner_gate: Any,
        *,
        repo_root: Path,
        authorization_seq: int,
        targets: Sequence[DispatchVerificationTarget],
        main_ref: str = "refs/remotes/origin/main",
        expected_main_commit: str | None = None,
    ) -> None:
        if (
            inner_gate is None
            or not callable(getattr(inner_gate, "before_forward", None))
            or not callable(getattr(inner_gate, "after_settle", None))
            or type(getattr(inner_gate, "budget_line", None)) is not str
        ):
            raise ValueError("inner_gate must implement DispatchGate")
        _validate_verify_args(
            repo_root=repo_root,
            authorization_seq=authorization_seq,
            targets=targets,
            expected_main_commit=expected_main_commit,
        )
        inner_cfg = getattr(inner_gate, "config", None)
        if isinstance(inner_cfg, dispatch_ledger.HardStopConfig):
            if inner_cfg.authorization_seq != authorization_seq:
                raise ValueError(
                    f"authorization_seq ({authorization_seq}) does not match inner ledger "
                    f"authorization_seq ({inner_cfg.authorization_seq})"
                )

        self._inner_gate = inner_gate
        self._repo_root = repo_root
        self._authorization_seq = authorization_seq
        self._targets = tuple(targets)
        self._main_ref = main_ref
        self._expected_main_commit = expected_main_commit
        self._guard_lock = threading.Lock()
        self._verified = False
        self._refusal_error: Exception | None = None
        self._refusal_reason: str = ""
        self._refusal_status: int = 403
        self._verification_report: dict[str, Any] | None = None

    @property
    def budget_line(self) -> str:
        return self._inner_gate.budget_line

    @property
    def verified(self) -> bool:
        with self._guard_lock:
            return self._verified

    @property
    def refusal_error(self) -> Exception | None:
        with self._guard_lock:
            return self._refusal_error

    @property
    def verification_report(self) -> dict[str, Any] | None:
        with self._guard_lock:
            return self._verification_report

    def register_proxy(self, proxy_id: str) -> None:
        reg_fn = getattr(self._inner_gate, "register_proxy", None)
        if callable(reg_fn):
            reg_fn(proxy_id)

    def unregister_proxy(self, proxy_id: str) -> None:
        unreg_fn = getattr(self._inner_gate, "unregister_proxy", None)
        if callable(unreg_fn):
            unreg_fn(proxy_id)

    def before_forward(self, ctx: Any) -> Any:
        with self._guard_lock:
            if not self._verified:
                if self._refusal_error is not None:
                    return metering_proxy.PreForwardDecision(
                        allowed=False,
                        http_status=self._refusal_status,
                        reason=self._refusal_reason,
                    )
                try:
                    report = verify_prior_dispatches_against_main(
                        repo_root=self._repo_root,
                        authorization_seq=self._authorization_seq,
                        targets=self._targets,
                        main_ref=self._main_ref,
                        expected_main_commit=self._expected_main_commit,
                    )
                except MainDispatchUnreadableError as exc:
                    self._refusal_error = exc
                    self._refusal_reason = "main_dispatch_unreadable"
                    self._refusal_status = 403
                    return metering_proxy.PreForwardDecision(
                        allowed=False,
                        http_status=403,
                        reason=self._refusal_reason,
                    )
                except MainDispatchVerifyError as exc:
                    self._refusal_error = exc
                    self._refusal_reason = "main_dispatch_mismatch"
                    self._refusal_status = 403
                    return metering_proxy.PreForwardDecision(
                        allowed=False,
                        http_status=403,
                        reason=self._refusal_reason,
                    )
                except Exception as exc:
                    self._refusal_error = exc
                    self._refusal_reason = "main_dispatch_verify_error"
                    self._refusal_status = 503
                    return metering_proxy.PreForwardDecision(
                        allowed=False,
                        http_status=503,
                        reason=self._refusal_reason,
                    )
                self._verification_report = report
                self._verified = True
        return self._inner_gate.before_forward(ctx)

    def after_settle(
        self,
        ctx: Any,
        token: Any,
        *,
        settled_usd_micros: int,
        settled_by: str,
        terminal_reason: str,
    ) -> None:
        self._inner_gate.after_settle(
            ctx,
            token,
            settled_usd_micros=settled_usd_micros,
            settled_by=settled_by,
            terminal_reason=terminal_reason,
        )
