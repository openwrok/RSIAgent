"""Pre-first-dispatch verification of dispatch records against Git origin/main.

Before the first paid dispatch under an authorization (authorization_seq = k),
every canonical dispatch file derived from HardStopDispatchLedger.config is
verified against `refs/remotes/origin/main` (pinned to a mandatory
`expected_main_commit` obtained from GitHub):

  - The full bytes on `refs/remotes/origin/main` MUST be an exact byte-for-byte
    prefix of both the local working-tree file and the proxy-persisted file.
  - Rows with `authorization_seq == k` are permitted ONLY in the current
    authorization's dispatch file (allowing safe resume after interruption).
  - Rows with `authorization_seq > k` are refused everywhere (main, local, or
    proxy), preventing superseded authorizations from ever dispatching again.
  - Rows with `authorization_seq < k` MUST match identically in count, order,
    and raw bytes across `refs/remotes/origin/main`, local, and proxy.
  - The verified proxy rows on disk MUST match the inner HardStopDispatchLedger
    in-memory rows loaded at open/recover time.

Git queries run read-only with scrubbed `GIT_*` environment, disabled global
and system configs, `GIT_NO_REPLACE_OBJECTS=1`, `core.fsmonitor=false`,
`core.hooksPath=/dev/null`, and fail-closed refusal of repositories with
`info/grafts` or `objects/info/alternates`.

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
from typing import Any, Sequence

MAIN_REF = "refs/remotes/origin/main"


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


dispatch_ledger = _load_sibling("rsia_dispatch_ledger", "dispatch_ledger.py")
metering_proxy = _load_sibling("rsia_metering_proxy", "metering_proxy.py")


class MainDispatchVerifyError(Exception):
    """Base error refusing dispatch before any paid call."""


class MainDispatchUnreadableError(MainDispatchVerifyError):
    """Raised fail-closed when Git origin/main or a required dispatch file cannot be read safely."""


class MainDispatchMismatchError(MainDispatchVerifyError):
    """Raised when local, proxy, or in-memory dispatch records diverge from Git origin/main."""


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
        GIT_NO_REPLACE_OBJECTS="1",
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
        raise MainDispatchUnreadableError(
            f"unsafe or non-canonical repository-relative path: {rel_path!r}"
        )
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


def _check_git_metadata_dir(git_dir: Path) -> None:
    if git_dir.is_symlink() or not git_dir.is_dir():
        raise MainDispatchUnreadableError(f"git metadata directory is invalid or symlink: {git_dir}")
    for sub in (git_dir / "info", git_dir / "objects", git_dir / "objects" / "info"):
        if sub.is_symlink():
            raise MainDispatchUnreadableError(f"git metadata subdirectory is a symlink: {sub}")
    for forbidden in (
        git_dir / "info" / "grafts",
        git_dir / "objects" / "info" / "alternates",
        git_dir / "objects" / "info" / "http-alternates",
    ):
        try:
            os.lstat(forbidden)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise MainDispatchUnreadableError(
                f"cannot inspect git metadata path {forbidden}: {exc}"
            ) from exc
        raise MainDispatchUnreadableError(
            f"repository contains forbidden git override file: {forbidden}"
        )


def _verify_git_repo_integrity(repo_root: Path) -> None:
    if not repo_root.is_dir():
        raise MainDispatchUnreadableError(
            f"repo_root does not exist or is not a directory: {repo_root}"
        )
    res = _run_git_readonly(
        repo_root,
        ("rev-parse", "--show-toplevel", "--git-dir", "--git-common-dir"),
        text=True,
    )
    lines = res.stdout.splitlines() if res.returncode == 0 else []
    if res.returncode != 0 or len(lines) != 3 or any(not ln.strip() for ln in lines):
        raise MainDispatchUnreadableError(f"cannot inspect git repository metadata at {repo_root}")
    toplevel_raw, git_dir_raw, common_dir_raw = lines
    try:
        if Path(toplevel_raw).resolve() != repo_root.resolve():
            raise MainDispatchUnreadableError(
                f"repo_root {repo_root} is not the git repository toplevel ({toplevel_raw})"
            )
    except OSError as exc:
        raise MainDispatchUnreadableError(f"cannot resolve repo_root {repo_root}: {exc}") from exc

    checked: set[Path] = set()
    for raw_dir in (git_dir_raw, common_dir_raw):
        d = Path(raw_dir)
        if not d.is_absolute():
            d = repo_root / d
        if d in checked:
            continue
        checked.add(d)
        _check_git_metadata_dir(d)


def _resolve_main_commit(repo_root: Path) -> str:
    _verify_git_repo_integrity(repo_root)
    res = _run_git_readonly(
        repo_root,
        ("rev-parse", "--verify", f"{MAIN_REF}^{{commit}}"),
        text=True,
    )
    if res.returncode != 0 or not res.stdout.strip():
        raise MainDispatchUnreadableError(f"cannot resolve {MAIN_REF!r}")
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


def _parse_dispatch_lines(
    raw: bytes,
    *,
    authorization_seq: int,
    label: str,
    allow_current_seq_rows: bool,
) -> tuple[list[bytes], list[dict[str, Any]]]:
    """Validate every JSONL dispatch line strictly and return (prior_raw_lines, all_rows)."""
    if not raw:
        return [], []
    if not raw.endswith(b"\n"):
        raise MainDispatchMismatchError(f"{label}: truncated trailing line without newline")
    raw_lines = raw.split(b"\n")[:-1]
    prior_lines: list[bytes] = []
    all_rows: list[dict[str, Any]] = []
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
        all_rows.append(obj)

    return prior_lines, all_rows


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
    expected_main_commit: str,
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
) -> tuple[DispatchVerificationTarget, ...]:
    """Derive canonical DispatchVerificationTarget entries from a HardStopConfig.

    Validates canonical paths, zero symlinks, and complete 1..k-1 prior sequence
    coverage so callers cannot omit a prior directory or substitute non-canonical paths.
    """
    if not isinstance(config, dispatch_ledger.HardStopConfig):
        raise ValueError("config must be a dispatch_ledger.HardStopConfig instance")
    if not isinstance(repo_root, Path) or not repo_root.is_absolute():
        raise ValueError(f"repo_root must be an absolute Path: {repo_root!r}")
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
    if config.dispatches_path.is_symlink():
        raise ValueError(f"dispatches_path must not be a symlink: {config.dispatches_path}")

    # main_rel_path -> [proxy_path, is_prior, is_current]
    entries: dict[str, list[Any]] = {}

    for spec in sorted(config.prior_authorizations, key=lambda s: s.authorization_seq):
        if spec.dispatches_path.is_symlink():
            raise ValueError(
                f"prior authorization_seq {spec.authorization_seq} dispatches_path must not be a symlink"
            )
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
        if prior_rel not in entries:
            entries[prior_rel] = [spec.dispatches_path, True, False]

    cur_rel = (
        dispatch_ledger.expected_dispatch_relative_dir(config.budget_line, config.registration_id)
        / "dispatches.jsonl"
    ).as_posix()
    if cur_rel in entries:
        entries[cur_rel][2] = True
    else:
        entries[cur_rel] = [config.dispatches_path, False, True]

    result: list[DispatchVerificationTarget] = []
    for rel_path in sorted(entries):
        proxy_path, is_prior, is_current = entries[rel_path]
        result.append(
            DispatchVerificationTarget(
                main_rel_path=rel_path,
                local_path=repo_root / rel_path,
                proxy_path=proxy_path,
                required_on_main=bool(is_prior),
                allow_current_seq_rows=bool(is_current),
            )
        )
    return tuple(result)


def _verify_targets_against_main(
    *,
    repo_root: Path,
    authorization_seq: int,
    targets: Sequence[DispatchVerificationTarget],
    expected_main_commit: str,
) -> tuple[dict[str, Any], dict[Path, list[dict[str, Any]]]]:
    _validate_verify_args(
        repo_root=repo_root,
        authorization_seq=authorization_seq,
        targets=targets,
        expected_main_commit=expected_main_commit,
    )

    main_commit = _resolve_main_commit(repo_root)
    if main_commit != expected_main_commit:
        raise MainDispatchMismatchError(
            f"{MAIN_REF!r} resolved to {main_commit}, expected {expected_main_commit}"
        )
    total_checked = 0
    file_results: list[dict[str, Any]] = []
    seen_rel_paths: set[str] = set()
    proxy_rows_by_resolved: dict[Path, list[dict[str, Any]]] = {}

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
        main_bytes = b"" if main_blob is None else main_blob
        main_prior, _main_rows = _parse_dispatch_lines(
            main_bytes,
            authorization_seq=authorization_seq,
            label=f"main:{rel_path}",
            allow_current_seq_rows=target.allow_current_seq_rows,
        )

        local_bytes = _read_regular_file_bytes(target.local_path, label="local dispatches")
        proxy_bytes = _read_regular_file_bytes(target.proxy_path, label="proxy dispatches")

        local_prior, _local_rows = _parse_dispatch_lines(
            local_bytes,
            authorization_seq=authorization_seq,
            label=f"local:{target.local_path.name}",
            allow_current_seq_rows=target.allow_current_seq_rows,
        )
        proxy_prior, proxy_rows = _parse_dispatch_lines(
            proxy_bytes,
            authorization_seq=authorization_seq,
            label=f"proxy:{target.proxy_path.name}",
            allow_current_seq_rows=target.allow_current_seq_rows,
        )

        if not local_bytes.startswith(main_bytes):
            raise MainDispatchMismatchError(
                f"{rel_path}: local dispatches does not start with exact {MAIN_REF} bytes"
            )
        if not proxy_bytes.startswith(main_bytes):
            raise MainDispatchMismatchError(
                f"{rel_path}: proxy dispatches does not start with exact {MAIN_REF} bytes"
            )

        _compare_lines_strict(
            main_prior, local_prior, source_label="local dispatches", rel_path=rel_path
        )
        _compare_lines_strict(
            main_prior, proxy_prior, source_label="proxy dispatches", rel_path=rel_path
        )

        proxy_rows_by_resolved[target.proxy_path.resolve()] = proxy_rows
        total_checked += len(main_prior)
        file_results.append(
            {
                "main_rel_path": rel_path,
                "prior_lines": len(main_prior),
            }
        )

    report = {
        "ok": True,
        "main_commit": main_commit,
        "authorization_seq": authorization_seq,
        "checked_prior_lines": total_checked,
        "files": file_results,
    }
    return report, proxy_rows_by_resolved


def verify_prior_dispatches_against_main(
    *,
    repo_root: Path,
    authorization_seq: int,
    targets: Sequence[DispatchVerificationTarget],
    expected_main_commit: str,
) -> dict[str, Any]:
    """Low-level comparator verifying explicit targets against refs/remotes/origin/main.

    NOTE: This function is NOT a dispatch gate because it accepts caller-supplied
    `targets` and `authorization_seq`. Production dispatch enforcement MUST use
    `GuardedDispatchGate` wrapping a `HardStopDispatchLedger`, which derives
    canonical targets and `authorization_seq` solely from `inner.config` and
    cross-checks the ledger's in-memory rows against disk.
    """
    report, _ = _verify_targets_against_main(
        repo_root=repo_root,
        authorization_seq=authorization_seq,
        targets=targets,
        expected_main_commit=expected_main_commit,
    )
    return report


class GuardedDispatchGate:
    """Thread-safe DispatchGate enforcing origin/main verification before the first call.

    Accepts ONLY a `dispatch_ledger.HardStopDispatchLedger` instance and derives
    `authorization_seq` and all canonical verification targets exclusively from
    `inner_gate.config`. Before forwarding the first request, verifies that:

      1. `refs/remotes/origin/main` in `repo_root` equals `expected_main_commit`
         (with `GIT_NO_REPLACE_OBJECTS=1` and zero `grafts`/`alternates`),
      2. every canonical target obeys the byte-prefix and `authorization_seq`
         rules across `refs/remotes/origin/main`, local working tree, and proxy,
      3. the verified proxy files on disk match `inner_gate`'s in-memory rows.

    Any failure latches the gate permanently closed with zero upstream calls or
    ledger writes.
    """

    def __init__(
        self,
        inner_gate: Any,
        *,
        repo_root: Path,
        expected_main_commit: str,
    ) -> None:
        if not isinstance(inner_gate, dispatch_ledger.HardStopDispatchLedger):
            raise TypeError(
                "inner_gate must be a dispatch_ledger.HardStopDispatchLedger instance"
            )
        targets = targets_from_ledger_config(inner_gate.config, repo_root=repo_root)
        _validate_verify_args(
            repo_root=repo_root,
            authorization_seq=inner_gate.config.authorization_seq,
            targets=targets,
            expected_main_commit=expected_main_commit,
        )

        self._inner_gate = inner_gate
        self._repo_root = repo_root
        self._authorization_seq = inner_gate.config.authorization_seq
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
        self._inner_gate.register_proxy(proxy_id)

    def unregister_proxy(self, proxy_id: str) -> None:
        self._inner_gate.unregister_proxy(proxy_id)

    def _verify_inner_ledger_matches_disk(
        self, proxy_rows_by_resolved: dict[Path, list[dict[str, Any]]]
    ) -> None:
        inner = self._inner_gate
        with inner._lock:
            if inner.damaged or not inner.backfill_done:
                raise MainDispatchUnreadableError(
                    "inner HardStopDispatchLedger is damaged or has not completed recover()"
                )
            try:
                inner._verify_pinned_locked(inner._pinned_dispatches, "dispatches.jsonl")
            except dispatch_ledger.LedgerError as exc:
                raise MainDispatchMismatchError(
                    f"inner ledger pinned dispatches.jsonl changed on disk: {exc}"
                ) from exc

            current_resolved = inner.config.dispatches_path.resolve()
            disk_current_rows = proxy_rows_by_resolved.get(current_resolved)
            if disk_current_rows is None:
                raise MainDispatchUnreadableError(
                    "verified target set missing current ledger dispatches.jsonl"
                )
            disk_external_rows: list[dict[str, Any]] = []
            for resolved_path in sorted(
                p for p in proxy_rows_by_resolved if p != current_resolved
            ):
                disk_external_rows.extend(proxy_rows_by_resolved[resolved_path])

            disk_cur_canon = [
                dispatch_ledger.canonical_jcs_bytes(r) for r in disk_current_rows
            ]
            mem_cur_canon = [dispatch_ledger.canonical_jcs_bytes(r) for r in inner._rows]
            if disk_cur_canon != mem_cur_canon:
                raise MainDispatchMismatchError(
                    "current dispatches.jsonl on disk diverges from inner ledger in-memory rows"
                )

            disk_ext_canon = [
                dispatch_ledger.canonical_jcs_bytes(r) for r in disk_external_rows
            ]
            mem_ext_canon = [
                dispatch_ledger.canonical_jcs_bytes(r) for r in inner._prior_external_rows
            ]
            if disk_ext_canon != mem_ext_canon:
                raise MainDispatchMismatchError(
                    "prior dispatches.jsonl on disk diverges from inner ledger in-memory prior rows"
                )

            expected_cur_total = sum(
                r["settled_usd_micros"]
                for r in disk_current_rows
                if r["authorization_seq"] == self._authorization_seq
            )
            if inner._settled_total_current != expected_cur_total:
                raise MainDispatchMismatchError(
                    "inner ledger in-memory current total diverges from verified disk rows"
                )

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
                    targets = targets_from_ledger_config(
                        self._inner_gate.config, repo_root=self._repo_root
                    )
                    report, proxy_rows_by_resolved = _verify_targets_against_main(
                        repo_root=self._repo_root,
                        authorization_seq=self._authorization_seq,
                        targets=targets,
                        expected_main_commit=self._expected_main_commit,
                    )
                    self._verify_inner_ledger_matches_disk(proxy_rows_by_resolved)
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
