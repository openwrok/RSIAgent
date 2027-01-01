"""Pre-first-dispatch verification of dispatch records against Git origin/main.

Any MeteringProxyServer configured with `GuardedDispatchGate` as its
`dispatch_gate` refuses to forward the first call under `authorization_seq = k`
until canonical dispatch files derived from `HardStopDispatchLedger.config` and
all series authorization files on `refs/remotes/origin/main` (pinned to a
mandatory `expected_main_commit` obtained from GitHub) pass verification.
This module alone does not force runners to attach `GuardedDispatchGate`;
mandatory wiring belongs to the runner integration layer.

Rules enforced before forwarding:

  1. Prefix chain (`main <= local <= proxy`, byte-for-byte):
     - The full bytes on `refs/remotes/origin/main` MUST be an exact prefix of
       the local working-tree file, AND the local working-tree file MUST be an
       exact prefix of the proxy-persisted file.
     - If the file is absent on `refs/remotes/origin/main`, a missing local
       working-tree file (`FileNotFoundError`, never a symlink) is treated as
       empty `b""`; if present on `main`, a missing local file is refused.
  2. Within the series' dispatch files:
     - Rows with `authorization_seq == k` are permitted ONLY in the current
       authorization's dispatch file (allowing safe resume after interruption).
     - Rows with `authorization_seq > k` are refused within the series'
       dispatch files.
     - Rows with `authorization_seq < k` MUST match identically in count,
       order, and raw bytes across `main`, local, and proxy.
  3. Series authorization rule on pinned `expected_main_commit`:
     - All authorization JSON files under `eval/budget/` and `eval/gate0/`
       (`budget-auth-*.json`) are read and strictly parsed; any unreadable,
       symlinked, or malformed file refuses fail-closed.
     - Exactly one current authorization file `(budget_line, registration_id,
       authorization_seq)` MUST exist on `main`, its `limit_usd_micros` and
       `parts` MUST match `HardStopConfig`, every prior `1..k-1` of the same
       series MUST exist with matching `registration_id`, and ANY successor
       file (`authorization_seq > k`) in the same series is refused.
  4. In-memory ledger consistency:
     - Verified proxy rows on disk MUST match the inner `HardStopDispatchLedger`
       pinned handle, `backfill_done`/`damaged` state, `_rows`,
       `_prior_external_rows`, and `_settled_total_current`.

Git queries run read-only with scrubbed `GIT_*` environment, disabled global
and system configs, `GIT_NO_REPLACE_OBJECTS=1`, `GIT_NO_LAZY_FETCH=1`,
`GIT_ALLOW_PROTOCOL=none`, `core.fsmonitor=false`, `core.hooksPath=/dev/null`,
and fail-closed refusal of repositories with `info/grafts`,
`objects/info/alternates`, or `objects/info/http-alternates`.

Python 3.12 standard library only. Covers plan2:P0-5, plan2:D-79, plan2:D-117,
and plan2:D-121.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import importlib.util
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys
import threading
import time
from typing import Any, Mapping, Sequence
import zlib

MAIN_REF = "refs/remotes/origin/main"
MAX_GIT_OBJECT_BYTES = 64 * 1024 * 1024
_GIT_COMMAND_TIMEOUT_SECS = 30.0
_HEX_LOWER = frozenset("0123456789abcdef")
_TREE_MODE_NORMALIZE: Mapping[str, str] = {
    "40000": "040000",
    "100644": "100644",
    "100755": "100755",
    "120000": "120000",
    "160000": "160000",
}


def _is_hex_sha1(value: Any) -> bool:
    return type(value) is str and len(value) == 40 and all(ch in _HEX_LOWER for ch in value)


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


def _active_metering_proxy() -> Any:
    """Return the active sibling metering_proxy module if reloaded in sys.modules."""
    candidate = sys.modules.get("rsia_metering_proxy")
    if candidate is not None and candidate is not metering_proxy:
        cand_file = getattr(candidate, "__file__", None)
        if cand_file:
            try:
                if Path(cand_file).resolve() == (Path(__file__).resolve().parent / "metering_proxy.py").resolve():
                    return candidate
            except OSError:
                pass
    return metering_proxy


def _dispatch_ledger_classes(attr_name: str) -> tuple[type, ...]:
    """Return all loaded classes named attr_name from sibling dispatch_ledger.py."""
    target = (Path(__file__).resolve().parent / "dispatch_ledger.py").resolve()
    classes: list[type] = []
    base_cls = getattr(dispatch_ledger, attr_name, None)
    if isinstance(base_cls, type):
        classes.append(base_cls)
    for mod in list(sys.modules.values()):
        mod_file = getattr(mod, "__file__", None)
        if not mod_file:
            continue
        try:
            if Path(mod_file).resolve() == target:
                cls = getattr(mod, attr_name, None)
                if isinstance(cls, type) and cls not in classes:
                    classes.append(cls)
        except OSError:
            continue
    return tuple(classes)


class MainDispatchVerifyError(Exception):
    """Base error refusing dispatch before any paid call."""


class MainDispatchUnreadableError(MainDispatchVerifyError):
    """Raised fail-closed when Git origin/main or a required file cannot be read safely."""


class MainDispatchMismatchError(MainDispatchVerifyError):
    """Raised when dispatch records, series authorizations, or ledger memory diverge from origin/main."""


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


_FORBIDDEN_REMOTE_GIT_CONFIG_KEYS = frozenset(
    {
        "core.hookspath",
        "core.fsmonitor",
        "core.sshcommand",
        "core.attributesfile",
        "core.askpass",
        "http.sslverify",
        "http.proxy",
        "http.extraheader",
        "http.cookiefile",
        "remote.origin.uploadpack",
        "remote.origin.receivepack",
        "remote.origin.proxy",
    }
)
_FORBIDDEN_REMOTE_GIT_CONFIG_PREFIXES = (
    "filter.",
    "replace.",
    "protocol.",
    "url.",
    "uploadpack.",
)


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


def _safe_git_ls_remote_env() -> dict[str, str]:
    env = _safe_git_env()
    env["GIT_ALLOW_PROTOCOL"] = "https:ssh:file"
    return env


def _verify_repo_not_shallow(repo_root: Path) -> None:
    """Refuse shallow clones fail-closed before ledger initialization."""
    res = _run_git_readonly(
        repo_root,
        ("rev-parse", "--git-dir", "--git-common-dir", "--is-shallow-repository"),
        text=True,
    )
    lines = res.stdout.splitlines() if res.returncode == 0 else []
    if res.returncode != 0 or len(lines) != 3 or any(not ln.strip() for ln in lines):
        raise MainDispatchUnreadableError(
            f"cannot verify repository shallow status at {repo_root}; "
            "ensure a full clone and run 'git fetch --unshallow origin main' first"
        )
    git_dir_raw, common_dir_raw, is_shallow_raw = lines
    seen: set[Path] = set()
    for raw_dir in (git_dir_raw, common_dir_raw):
        d = Path(raw_dir)
        if not d.is_absolute():
            d = repo_root / d
        if d in seen:
            continue
        seen.add(d)
        shallow_marker = d / "shallow"
        try:
            os.lstat(shallow_marker)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise MainDispatchUnreadableError(
                f"cannot inspect git shallow marker {shallow_marker}: {exc}; "
                "run 'git fetch --unshallow origin main' first"
            ) from exc
        raise MainDispatchUnreadableError(
            f"repository is a shallow clone ({shallow_marker} present); "
            "run 'git fetch --unshallow origin main' first"
        )
    if is_shallow_raw.strip() != "false":
        raise MainDispatchUnreadableError(
            f"repository is a shallow clone (is-shallow-repository={is_shallow_raw.strip()!r}); "
            "run 'git fetch --unshallow origin main' first"
        )


def _validate_origin_url(origin_url: str, *, repo_root: Path) -> None:
    if (
        not origin_url
        or "\x00" in origin_url
        or "\n" in origin_url
        or "\r" in origin_url
        or origin_url.startswith("-")
        or "::" in origin_url
    ):
        raise MainDispatchUnreadableError(
            f"unsafe or unsupported remote 'origin' URL {origin_url!r}; "
            "configure origin cleanly and run 'git fetch origin main' first"
        )
    lower = origin_url.lower()
    if lower.startswith(("https://", "ssh://", "file://")):
        return
    if "://" in origin_url:
        raise MainDispatchUnreadableError(
            f"unsupported protocol in remote 'origin' URL {origin_url!r}; "
            "only https://, ssh://, file://, SCP-style SSH, or local paths are permitted"
        )
    if ":" in origin_url:
        host_part, _, path_part = origin_url.partition(":")
        if (
            host_part
            and path_part
            and "/" not in host_part
            and not any(ch.isspace() for ch in origin_url)
        ):
            return
        raise MainDispatchUnreadableError(
            f"unsafe or unsupported remote 'origin' URL {origin_url!r}; "
            "configure origin cleanly and run 'git fetch origin main' first"
        )
    cand = Path(origin_url)
    if not cand.is_absolute():
        cand = repo_root / cand
    if not cand.exists():
        raise MainDispatchUnreadableError(
            f"local remote 'origin' path does not exist: {origin_url!r}; "
            "configure origin and run 'git fetch origin main' first"
        )


def _verify_origin_git_config_safe(repo_root: Path) -> str:
    """Reject dangerous local git config overrides and return the sole remote.origin.url."""
    cfg_res = _run_git_readonly(
        repo_root, ("config", "--show-scope", "--list", "--null"), text=False
    )
    if cfg_res.returncode != 0:
        raise MainDispatchUnreadableError(
            f"cannot inspect local git configuration at {repo_root}"
        )
    tokens = cfg_res.stdout.split(b"\x00")
    if tokens and tokens[-1] == b"":
        tokens = tokens[:-1]
    if len(tokens) % 2 != 0:
        raise MainDispatchUnreadableError(
            f"malformed git config output at {repo_root}"
        )
    origin_urls: list[str] = []
    for idx in range(0, len(tokens), 2):
        raw_scope = tokens[idx]
        entry = tokens[idx + 1]
        nl = entry.find(b"\n")
        raw_key = entry if nl < 0 else entry[:nl]
        raw_val = b"" if nl < 0 else entry[nl + 1 :]
        try:
            scope = raw_scope.decode("utf-8")
            key = raw_key.decode("utf-8")
            val = raw_val.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MainDispatchUnreadableError(
                f"non-UTF-8 entry in local git configuration at {repo_root}: {exc}"
            ) from exc
        if scope == "command":
            continue
        key_l = key.lower()
        if key_l in _FORBIDDEN_REMOTE_GIT_CONFIG_KEYS or any(
            key_l.startswith(pfx) for pfx in _FORBIDDEN_REMOTE_GIT_CONFIG_PREFIXES
        ):
            raise MainDispatchUnreadableError(
                f"repository contains forbidden local git config override {key!r}"
            )
        if key_l == "remote.origin.url":
            origin_urls.append(val)
    if len(origin_urls) != 1 or not origin_urls[0]:
        raise MainDispatchUnreadableError(
            f"remote 'origin' URL is missing or ambiguous ({len(origin_urls)} entries); "
            "configure origin and run 'git fetch origin main' first"
        )
    origin_url = origin_urls[0]
    _validate_origin_url(origin_url, repo_root=repo_root)
    return origin_url


def _verify_origin_main_fresh(repo_root: Path, main_commit: str) -> None:
    """Verify local refs/remotes/origin/main matches remote origin's live refs/heads/main."""
    _verify_origin_git_config_safe(repo_root)
    cmd = [
        "git",
        "-C",
        str(repo_root),
        "-c",
        "core.hooksPath=" + os.devnull,
        "-c",
        "core.fsmonitor=false",
        "ls-remote",
        "--refs",
        "origin",
        "refs/heads/main",
    ]
    try:
        res = subprocess.run(
            cmd,
            env=_safe_git_ls_remote_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=float(_GIT_COMMAND_TIMEOUT_SECS),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise MainDispatchUnreadableError(
            f"cannot verify {MAIN_REF} freshness against remote 'origin': {exc}; "
            "run 'git fetch origin main' first"
        ) from exc
    if res.returncode != 0:
        detail = (res.stderr or "").strip() or f"exit {res.returncode}"
        raise MainDispatchUnreadableError(
            f"cannot verify {MAIN_REF} freshness against remote 'origin' ({detail}); "
            "run 'git fetch origin main' first"
        )
    lines = [ln for ln in res.stdout.splitlines() if ln.strip()]
    if len(lines) != 1:
        raise MainDispatchUnreadableError(
            f"remote 'origin' did not return a unique refs/heads/main commit (got {len(lines)} lines); "
            "run 'git fetch origin main' first"
        )
    parts = lines[0].split("\t")
    if len(parts) != 2 or not _is_hex_sha1(parts[0]) or parts[1] != "refs/heads/main":
        raise MainDispatchUnreadableError(
            f"unexpected git ls-remote output for origin refs/heads/main: {lines[0]!r}; "
            "run 'git fetch origin main' first"
        )
    remote_sha = parts[0]
    if remote_sha != main_commit:
        raise MainDispatchMismatchError(
            f"{MAIN_REF} is stale (local {main_commit}, remote origin refs/heads/main is {remote_sha}); "
            "run 'git fetch origin main' first"
        )


def verify_repo_not_shallow_and_origin_main_fresh(repo_root: Path) -> str:
    """Verify repo integrity, non-shallow history, and live origin/main freshness."""
    repo_p = Path(repo_root)
    _verify_git_repo_integrity(repo_p)
    _verify_repo_not_shallow(repo_p)
    main_commit = _resolve_main_commit(repo_p)
    _verify_origin_main_fresh(repo_p, main_commit)
    return main_commit


def _is_authorization_path(rel: str) -> bool:
    """Repository paths that contain budget authorization JSON files."""
    name = rel.rsplit("/", 1)[-1]
    if not name.endswith(".json"):
        return False
    return rel.startswith("eval/budget/") or (
        rel.startswith("eval/gate0/") and name.startswith("budget-auth-")
    )


def _series_key(doc: Mapping[str, Any]) -> tuple[str, int | None]:
    """Series key (budget_line, attempt-if-Gate0-else-None) matching budget validator."""
    line = doc.get("budget_line")
    attempt = doc.get("attempt")
    return (
        line if type(line) is str else "",
        attempt
        if type(line) is str
        and line in dispatch_ledger.GATE0_BUDGET_LINES
        and type(attempt) is int
        else None,
    )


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


def _read_regular_file_bytes(
    path: Path, *, label: str, allow_missing: bool = False
) -> bytes:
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
    except FileNotFoundError as exc:
        if allow_missing and not path.is_symlink():
            return b""
        raise MainDispatchUnreadableError(f"cannot read {label} {path}: {exc}") from exc
    except OSError as exc:
        raise MainDispatchUnreadableError(f"cannot read {label} {path}: {exc}") from exc


def _run_git_readonly(
    repo_root: Path, args: Sequence[str], *, text: bool = False
) -> subprocess.CompletedProcess[Any]:
    cmd = [
        "git",
        "-C",
        str(repo_root),
        "-c",
        "core.hooksPath=" + os.devnull,
        "-c",
        "core.fsmonitor=false",
        *args,
    ]
    if not text and len(args) == 3 and args[0] == "cat-file" and args[1] in ("blob", "tree", "commit"):
        timeout_secs = float(_GIT_COMMAND_TIMEOUT_SECS)
        deadline = time.monotonic() + timeout_secs
        timed_out = threading.Event()
        chunks: list[bytes] = []
        total = 0
        proc: subprocess.Popen[bytes] | None = None
        timer: threading.Timer | None = None
        try:
            proc = subprocess.Popen(
                cmd,
                env=_safe_git_env(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

            def _kill_on_timeout() -> None:
                timed_out.set()
                try:
                    proc.kill()
                except OSError:
                    pass

            timer = threading.Timer(timeout_secs, _kill_on_timeout)
            timer.daemon = True
            timer.start()
            assert proc.stdout is not None and proc.stderr is not None
            while True:
                if timed_out.is_set() or time.monotonic() > deadline:
                    proc.kill()
                    raise MainDispatchUnreadableError(
                        f"git {args[1]} object {args[2]} read timed out"
                    )
                buf = proc.stdout.read(65536)
                if not buf:
                    break
                total += len(buf)
                if total > MAX_GIT_OBJECT_BYTES:
                    proc.kill()
                    raise MainDispatchUnreadableError(
                        f"git {args[1]} object {args[2]} exceeds size limit"
                    )
                chunks.append(buf)
            err_bytes = proc.stderr.read(65536)
            rc = proc.wait()
            if timed_out.is_set() or time.monotonic() > deadline:
                raise MainDispatchUnreadableError(
                    f"git {args[1]} object {args[2]} read timed out"
                )
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=rc,
                stdout=b"".join(chunks),
                stderr=err_bytes,
            )
        except MainDispatchUnreadableError:
            raise
        except OSError as exc:
            if proc is not None and proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
            raise MainDispatchUnreadableError(f"git command failed: {exc}") from exc
        finally:
            if timer is not None:
                timer.cancel()
                timer.join(timeout=1.0)
            if proc is not None:
                if proc.stdout is not None:
                    try:
                        proc.stdout.close()
                    except OSError:
                        pass
                if proc.stderr is not None:
                    try:
                        proc.stderr.close()
                    except OSError:
                        pass
                if proc.poll() is None:
                    proc.kill()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
    try:
        return subprocess.run(
            cmd,
            env=_safe_git_env(),
            capture_output=True,
            text=text,
            check=False,
            timeout=float(_GIT_COMMAND_TIMEOUT_SECS),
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


def _verify_git_repo_integrity(repo_root: Path) -> tuple[Path, ...]:
    if not repo_root.is_dir():
        raise MainDispatchUnreadableError(
            f"repo_root does not exist or is not a directory: {repo_root}"
        )
    res = _run_git_readonly(
        repo_root,
        ("rev-parse", "--show-toplevel", "--git-dir", "--git-common-dir", "--show-object-format"),
        text=True,
    )
    lines = res.stdout.splitlines() if res.returncode == 0 else []
    if res.returncode != 0 or len(lines) != 4 or any(not ln.strip() for ln in lines):
        raise MainDispatchUnreadableError(f"cannot inspect git repository metadata at {repo_root}")
    toplevel_raw, git_dir_raw, common_dir_raw, obj_format = lines
    if obj_format.strip() != "sha1":
        raise MainDispatchUnreadableError(
            f"unsupported git object format {obj_format!r} (expected 'sha1')"
        )
    try:
        if Path(toplevel_raw).resolve() != repo_root.resolve():
            raise MainDispatchUnreadableError(
                f"repo_root {repo_root} is not the git repository toplevel ({toplevel_raw})"
            )
    except OSError as exc:
        raise MainDispatchUnreadableError(f"cannot resolve repo_root {repo_root}: {exc}") from exc

    checked: set[Path] = set()
    object_dirs: list[Path] = []
    for raw_dir in (git_dir_raw, common_dir_raw):
        d = Path(raw_dir)
        if not d.is_absolute():
            d = repo_root / d
        if d in checked:
            continue
        checked.add(d)
        _check_git_metadata_dir(d)
        obj_dir = (d / "objects").resolve()
        if obj_dir not in object_dirs:
            object_dirs.append(obj_dir)
    return tuple(object_dirs)


def _read_loose_git_object(
    objects_dir: Path, expected_oid: str, expected_type: str
) -> bytes | None:
    """Read, decompress, and SHA-1-verify a loose Git object if present on disk."""
    fanout_dir = objects_dir / expected_oid[:2]
    try:
        st_dir = os.lstat(fanout_dir)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise MainDispatchUnreadableError(
            f"cannot inspect git loose object directory {fanout_dir}: {exc}"
        ) from exc
    if stat.S_ISLNK(st_dir.st_mode) or not stat.S_ISDIR(st_dir.st_mode):
        raise MainDispatchUnreadableError(
            f"git loose object fanout directory is invalid or symlink: {fanout_dir}"
        )

    loose_path = fanout_dir / expected_oid[2:]
    try:
        fd = os.open(
            os.fsencode(str(loose_path)),
            os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0),
        )
    except FileNotFoundError:
        if loose_path.is_symlink():
            raise MainDispatchUnreadableError(
                f"git loose object path is a symlink: {loose_path}"
            )
        return None
    except OSError as exc:
        raise MainDispatchUnreadableError(
            f"cannot open git loose object {loose_path}: {exc}"
        ) from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise MainDispatchUnreadableError(
                f"git loose object is not a regular file: {loose_path}"
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > MAX_GIT_OBJECT_BYTES:
                raise MainDispatchUnreadableError(
                    f"git loose object exceeds size limit: {loose_path}"
                )
            chunks.append(buf)
        compressed = b"".join(chunks)
    finally:
        os.close(fd)

    try:
        dobj = zlib.decompressobj()
        raw = dobj.decompress(compressed, MAX_GIT_OBJECT_BYTES + 1)
        if len(raw) > MAX_GIT_OBJECT_BYTES:
            raise MainDispatchUnreadableError(
                f"decompressed git loose object exceeds size limit: {loose_path}"
            )
        tail = dobj.flush()
    except zlib.error as exc:
        raise MainDispatchMismatchError(
            f"corrupt zlib stream in loose git object {expected_oid}: {exc}"
        ) from exc

    if not dobj.eof or dobj.unconsumed_tail or dobj.unused_data or tail:
        raise MainDispatchMismatchError(
            f"incomplete or trailing data in loose git object {expected_oid}"
        )

    actual_oid = hashlib.sha1(raw).hexdigest()
    if actual_oid != expected_oid:
        raise MainDispatchMismatchError(
            f"loose git object {expected_oid} content hash mismatch (computed {actual_oid})"
        )

    nul_idx = raw.find(b"\x00")
    if nul_idx <= 0:
        raise MainDispatchMismatchError(
            f"malformed header in loose git object {expected_oid}"
        )
    try:
        header_text = raw[:nul_idx].decode("ascii")
    except UnicodeDecodeError as exc:
        raise MainDispatchMismatchError(
            f"non-ASCII header in loose git object {expected_oid}"
        ) from exc
    parts = header_text.split(" ")
    payload = raw[nul_idx + 1 :]
    if len(parts) != 2:
        raise MainDispatchMismatchError(
            f"malformed header fields in loose git object {expected_oid}"
        )
    obj_type, size_str = parts
    if obj_type != expected_type:
        raise MainDispatchMismatchError(
            f"loose git object {expected_oid} type mismatch: expected {expected_type}, got {obj_type}"
        )
    if (
        not size_str.isdigit()
        or (len(size_str) > 1 and size_str.startswith("0"))
        or int(size_str) != len(payload)
    ):
        raise MainDispatchMismatchError(
            f"loose git object {expected_oid} size header mismatch"
        )
    return payload


def _read_verified_git_object(
    repo_root: Path,
    object_dirs: Sequence[Path],
    expected_type: str,
    expected_oid: str,
) -> bytes:
    """Read a Git object and cryptographically verify its SHA-1 (loose file and cat-file)."""
    if not _is_hex_sha1(expected_oid):
        raise MainDispatchUnreadableError(f"invalid git object SHA-1: {expected_oid!r}")

    loose_payload: bytes | None = None
    for objects_dir in object_dirs:
        cand = _read_loose_git_object(objects_dir, expected_oid, expected_type)
        if cand is not None:
            if loose_payload is not None and loose_payload != cand:
                raise MainDispatchMismatchError(
                    f"conflicting loose git object copies for {expected_oid}"
                )
            loose_payload = cand

    size_res = _run_git_readonly(repo_root, ("cat-file", "-s", expected_oid), text=True)
    size_text = size_res.stdout.strip() if size_res.returncode == 0 else ""
    if size_res.returncode != 0 or not size_text.isdigit():
        raise MainDispatchUnreadableError(
            f"failed to inspect git {expected_type} object size {expected_oid}"
        )
    if int(size_text) > MAX_GIT_OBJECT_BYTES:
        raise MainDispatchUnreadableError(
            f"git {expected_type} object {expected_oid} exceeds size limit"
        )

    cat_res = _run_git_readonly(
        repo_root, ("cat-file", expected_type, expected_oid), text=False
    )
    if cat_res.returncode != 0:
        raise MainDispatchUnreadableError(
            f"failed to read git {expected_type} object {expected_oid}"
        )
    payload = cat_res.stdout
    if len(payload) > MAX_GIT_OBJECT_BYTES:
        raise MainDispatchUnreadableError(
            f"git {expected_type} object {expected_oid} exceeds size limit"
        )
    header = f"{expected_type} {len(payload)}\x00".encode("ascii")
    computed_oid = hashlib.sha1(header + payload).hexdigest()
    if computed_oid != expected_oid:
        raise MainDispatchMismatchError(
            f"git {expected_type} object {expected_oid} content hash mismatch (computed {computed_oid})"
        )
    if loose_payload is not None and loose_payload != payload:
        raise MainDispatchMismatchError(
            f"git {expected_type} object {expected_oid} diverges between loose store and cat-file"
        )
    return payload


def _parse_git_tree_entries(tree_payload: bytes) -> dict[str, tuple[str, str]]:
    """Parse raw binary Git tree payload into {name: (normalized_mode, oid_hex)}."""
    entries: dict[str, tuple[str, str]] = {}
    pos = 0
    total = len(tree_payload)
    while pos < total:
        sp = tree_payload.find(b" ", pos)
        if sp <= pos:
            raise MainDispatchMismatchError("malformed git tree entry: missing mode separator")
        nul = tree_payload.find(b"\x00", sp + 1)
        if nul <= sp + 1 or nul + 21 > total:
            raise MainDispatchMismatchError("malformed git tree entry: truncated name or SHA-1")
        try:
            raw_mode = tree_payload[pos:sp].decode("ascii")
            name = tree_payload[sp + 1 : nul].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MainDispatchMismatchError(f"malformed git tree entry encoding: {exc}") from exc
        norm_mode = _TREE_MODE_NORMALIZE.get(raw_mode)
        if norm_mode is None:
            raise MainDispatchMismatchError(f"unexpected git tree entry mode: {raw_mode!r}")
        if not name or "/" in name or "\x00" in name or name in (".", ".."):
            raise MainDispatchMismatchError(f"unsafe git tree entry name: {name!r}")
        if name in entries:
            raise MainDispatchMismatchError(f"duplicate git tree entry name: {name!r}")
        oid = tree_payload[nul + 1 : nul + 21].hex()
        entries[name] = (norm_mode, oid)
        pos = nul + 21
    return entries


def _load_verified_tree(
    repo_root: Path,
    object_dirs: Sequence[Path],
    tree_oid: str,
    tree_cache: dict[str, dict[str, tuple[str, str]]],
) -> dict[str, tuple[str, str]]:
    cached = tree_cache.get(tree_oid)
    if cached is not None:
        return cached
    payload = _read_verified_git_object(repo_root, object_dirs, "tree", tree_oid)
    parsed = _parse_git_tree_entries(payload)
    tree_cache[tree_oid] = parsed
    return parsed


def _extract_verified_root_tree(
    repo_root: Path,
    object_dirs: Sequence[Path],
    main_commit: str,
    tree_cache: dict[str, dict[str, tuple[str, str]]],
) -> str:
    """Verify the pinned commit object SHA-1 and return its verified root tree OID."""
    commit_payload = _read_verified_git_object(repo_root, object_dirs, "commit", main_commit)
    header_block = commit_payload.split(b"\n\n", 1)[0]
    header_lines = header_block.split(b"\n")
    if not header_lines or not header_lines[0].startswith(b"tree "):
        raise MainDispatchMismatchError(
            f"verified commit {main_commit} missing leading tree header"
        )
    tree_lines = [ln for ln in header_lines if ln.startswith(b"tree ")]
    if len(tree_lines) != 1:
        raise MainDispatchMismatchError(
            f"verified commit {main_commit} has multiple tree headers"
        )
    try:
        root_tree_oid = tree_lines[0][5:].decode("ascii")
    except UnicodeDecodeError as exc:
        raise MainDispatchMismatchError(
            f"verified commit {main_commit} has non-ASCII tree OID"
        ) from exc
    if not _is_hex_sha1(root_tree_oid):
        raise MainDispatchMismatchError(
            f"verified commit {main_commit} has invalid root tree OID: {root_tree_oid!r}"
        )
    _load_verified_tree(repo_root, object_dirs, root_tree_oid, tree_cache)
    return root_tree_oid


def _lookup_verified_tree_entry(
    repo_root: Path,
    object_dirs: Sequence[Path],
    root_tree_oid: str,
    rel_path: str,
    tree_cache: dict[str, dict[str, tuple[str, str]]],
) -> tuple[str, str] | None:
    """Walk rel_path through hash-verified Git trees, returning (mode, oid) or None."""
    parts = rel_path.split("/")
    cur_tree_oid = root_tree_oid
    for idx, part in enumerate(parts):
        entries = _load_verified_tree(repo_root, object_dirs, cur_tree_oid, tree_cache)
        item = entries.get(part)
        if item is None:
            return None
        mode, oid = item
        if idx < len(parts) - 1:
            if mode != "040000":
                if mode in ("120000", "160000"):
                    raise MainDispatchUnreadableError(
                        f"intermediate main path component {part!r} in {rel_path} is not a directory (mode={mode})"
                    )
                return None
            cur_tree_oid = oid
        else:
            return mode, oid
    return None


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
    if not _is_hex_sha1(commit):
        raise MainDispatchUnreadableError(f"unexpected commit SHA from git rev-parse: {commit!r}")
    return commit


def _read_blob_from_main(
    repo_root: Path,
    main_commit: str,
    rel_path: str,
    *,
    required: bool,
    object_dirs: Sequence[Path] | None = None,
    root_tree_oid: str | None = None,
    tree_cache: dict[str, dict[str, tuple[str, str]]] | None = None,
) -> bytes | None:
    # Inspect the Git tree entry directly AND cross-check against the hash-verified
    # Merkle chain (commit -> trees -> blob) so tampered loose/packed objects,
    # Git symlinks (120000), and submodules (160000) are rejected fail-closed.
    if object_dirs is None:
        object_dirs = _verify_git_repo_integrity(repo_root)
    if tree_cache is None:
        tree_cache = {}
    if root_tree_oid is None:
        root_tree_oid = _extract_verified_root_tree(
            repo_root, object_dirs, main_commit, tree_cache
        )

    ls_res = _run_git_readonly(repo_root, ("ls-tree", "-z", main_commit, "--", rel_path), text=False)
    if ls_res.returncode != 0:
        raise MainDispatchUnreadableError(
            f"failed to inspect main tree ({main_commit[:12]}) for {rel_path}"
        )
    merkle_entry = _lookup_verified_tree_entry(
        repo_root, object_dirs, root_tree_oid, rel_path, tree_cache
    )
    entries = [e for e in ls_res.stdout.split(b"\x00") if e]
    if not entries:
        if merkle_entry is not None:
            raise MainDispatchMismatchError(
                f"ls-tree omitted entry present in verified tree for {rel_path}"
            )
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
    if merkle_entry is None or merkle_entry != (mode, obj_sha):
        raise MainDispatchMismatchError(
            f"ls-tree entry for {rel_path} diverges from hash-verified tree"
        )
    if obj_type != "blob" or mode not in ("100644", "100755"):
        raise MainDispatchUnreadableError(
            f"main entry is not a regular file blob (mode={mode}, type={obj_type}): {rel_path}"
        )
    return _read_verified_git_object(repo_root, object_dirs, "blob", obj_sha)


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


def _prior_registration_id(config: Any, spec: Any) -> str | None:
    if spec.registration_id is not None:
        return str(spec.registration_id)
    if config.budget_line in dispatch_ledger.BUDGET_LINES_REQUIRING_REGISTRATION_ID:
        return config.registration_id
    return None


def targets_from_ledger_config(
    config: Any,
    *,
    repo_root: Path,
) -> tuple[DispatchVerificationTarget, ...]:
    """Derive canonical DispatchVerificationTarget entries from a HardStopConfig.

    Validates canonical paths, zero symlinks, and complete 1..k-1 prior sequence
    coverage so callers cannot omit a prior directory or substitute non-canonical paths.
    """
    if not isinstance(config, _dispatch_ledger_classes("HardStopConfig")):
        raise ValueError("config must be a dispatch_ledger.HardStopConfig instance")
    if not isinstance(repo_root, Path) or not repo_root.is_absolute():
        raise ValueError(f"repo_root must be an absolute Path: {repo_root!r}")
    if type(config.authorization_seq) is not int or config.authorization_seq < 1:
        raise ValueError("config.authorization_seq must be an integer >= 1")

    expected_prior_seqs = set(range(1, config.authorization_seq))
    seen_prior_seqs: set[int] = set()
    for spec in config.prior_authorizations:
        if not isinstance(spec, _dispatch_ledger_classes("PriorAuthorizationSpec")):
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
        prior_reg = _prior_registration_id(config, spec)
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


def _collect_verified_subtree_leaves(
    repo_root: Path,
    object_dirs: Sequence[Path],
    tree_oid: str,
    prefix: str,
    tree_cache: dict[str, dict[str, tuple[str, str]]],
    out: dict[str, tuple[str, str, str]],
) -> None:
    entries = _load_verified_tree(repo_root, object_dirs, tree_oid, tree_cache)
    for name, (mode, oid) in entries.items():
        rel = f"{prefix}/{name}"
        if mode == "040000":
            _collect_verified_subtree_leaves(
                repo_root, object_dirs, oid, rel, tree_cache, out
            )
        else:
            obj_type = "commit" if mode == "160000" else "blob"
            out[rel] = (mode, obj_type, oid)


def _read_and_parse_main_authorizations(
    repo_root: Path,
    main_commit: str,
    *,
    object_dirs: Sequence[Path] | None = None,
    root_tree_oid: str | None = None,
    tree_cache: dict[str, dict[str, tuple[str, str]]] | None = None,
) -> list[tuple[str, dict[str, Any]]]:
    """Read and strictly validate all authorization files under eval/budget and eval/gate0 on main_commit."""
    if object_dirs is None:
        object_dirs = _verify_git_repo_integrity(repo_root)
    if tree_cache is None:
        tree_cache = {}
    if root_tree_oid is None:
        root_tree_oid = _extract_verified_root_tree(
            repo_root, object_dirs, main_commit, tree_cache
        )

    merkle_leaves: dict[str, tuple[str, str, str]] = {}
    eval_entry = _lookup_verified_tree_entry(
        repo_root, object_dirs, root_tree_oid, "eval", tree_cache
    )
    if eval_entry is not None:
        eval_mode, eval_oid = eval_entry
        if eval_mode != "040000":
            raise MainDispatchUnreadableError(
                f"authorization ancestor 'eval' is not a directory on main (mode={eval_mode})"
            )
        eval_tree = _load_verified_tree(repo_root, object_dirs, eval_oid, tree_cache)
        for sub_name in ("budget", "gate0"):
            sub_item = eval_tree.get(sub_name)
            if sub_item is None:
                continue
            sub_mode, sub_oid = sub_item
            sub_rel = f"eval/{sub_name}"
            if sub_mode != "040000":
                raise MainDispatchUnreadableError(
                    f"authorization root {sub_rel!r} is not a directory on main (mode={sub_mode})"
                )
            _collect_verified_subtree_leaves(
                repo_root, object_dirs, sub_oid, sub_rel, tree_cache, merkle_leaves
            )

    ls_res = _run_git_readonly(
        repo_root,
        ("ls-tree", "-r", "-z", main_commit, "--", "eval/budget", "eval/gate0"),
        text=False,
    )
    if ls_res.returncode != 0:
        raise MainDispatchUnreadableError(
            f"failed to list authorization files on main ({main_commit[:12]})"
        )

    entries = [e for e in ls_res.stdout.split(b"\x00") if e]
    ls_leaves: dict[str, tuple[str, str, str]] = {}
    parsed: list[tuple[str, dict[str, Any]]] = []
    for entry in entries:
        if b"\t" not in entry:
            raise MainDispatchUnreadableError(
                f"malformed ls-tree entry while scanning authorizations on main ({main_commit[:12]})"
            )
        meta_b, path_b = entry.split(b"\t", 1)
        meta_parts = meta_b.decode("ascii", errors="replace").split()
        if len(meta_parts) != 3:
            raise MainDispatchUnreadableError(
                f"malformed ls-tree metadata while scanning authorizations on main ({main_commit[:12]})"
            )
        mode, obj_type, obj_sha = meta_parts
        rel = path_b.decode("utf-8", errors="replace")
        if rel in ("eval/budget", "eval/gate0"):
            raise MainDispatchUnreadableError(
                f"authorization root {rel!r} is not a directory on main (mode={mode}, type={obj_type})"
            )
        ls_leaves[rel] = (mode, obj_type, obj_sha)
        if not _is_authorization_path(rel):
            continue
        if obj_type != "blob" or mode not in ("100644", "100755"):
            raise MainDispatchUnreadableError(
                f"authorization entry is not a regular file blob (mode={mode}, type={obj_type}): {rel}"
            )
        blob_bytes = _read_verified_git_object(repo_root, object_dirs, "blob", obj_sha)
        try:
            doc = dispatch_ledger._strict_json_loads(blob_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise MainDispatchMismatchError(
                f"main:{rel}: invalid strict JSON in authorization file: {exc}"
            ) from exc
        if not isinstance(doc, dict):
            raise MainDispatchMismatchError(
                f"main:{rel}: authorization file must be a JSON object"
            )

        # Every authorization file MUST expose the 4 classification keys cleanly so
        # no successor for this series can hide behind a malformed file.
        for key in ("budget_line", "attempt", "registration_id", "authorization_seq"):
            if key not in doc:
                raise MainDispatchMismatchError(
                    f"main:{rel}: authorization file missing required key {key!r}"
                )
        line = doc["budget_line"]
        attempt = doc["attempt"]
        reg_id = doc["registration_id"]
        seq = doc["authorization_seq"]
        if type(line) is not str or not line:
            raise MainDispatchMismatchError(f"main:{rel}: invalid budget_line {line!r}")
        if line in dispatch_ledger.GATE0_BUDGET_LINES:
            if type(attempt) is not int or attempt < 1:
                raise MainDispatchMismatchError(
                    f"main:{rel}: Gate 0 authorization requires positive integer attempt, got {attempt!r}"
                )
        else:
            if attempt is not None:
                raise MainDispatchMismatchError(
                    f"main:{rel}: non-Gate0 authorization requires attempt=null, got {attempt!r}"
                )
        if reg_id is not None and (type(reg_id) is not str or not reg_id):
            raise MainDispatchMismatchError(f"main:{rel}: invalid registration_id {reg_id!r}")
        if type(seq) is not int or seq < 1:
            raise MainDispatchMismatchError(f"main:{rel}: invalid authorization_seq {seq!r}")

        parsed.append((rel, doc))
    if ls_leaves != merkle_leaves:
        raise MainDispatchMismatchError(
            "ls-tree authorization listing diverges from hash-verified Git tree"
        )
    return parsed


def _parse_authorization_parts(doc: Mapping[str, Any], *, rel: str) -> dict[str, int]:
    if "parts" not in doc or not isinstance(doc["parts"], list):
        raise MainDispatchMismatchError(f"main:{rel}: authorization file missing list 'parts'")
    parsed_parts: dict[str, int] = {}
    for idx, item in enumerate(doc["parts"]):
        if not isinstance(item, dict) or set(item.keys()) != {"part", "limit_usd_micros"}:
            raise MainDispatchMismatchError(
                f"main:{rel}: malformed parts[{idx}] entry in authorization file"
            )
        part_name = item["part"]
        part_limit = item["limit_usd_micros"]
        if type(part_name) is not str or not part_name:
            raise MainDispatchMismatchError(f"main:{rel}: invalid parts[{idx}].part")
        if type(part_limit) is not int or part_limit < 0:
            raise MainDispatchMismatchError(
                f"main:{rel}: invalid parts[{idx}].limit_usd_micros"
            )
        if part_name in parsed_parts:
            raise MainDispatchMismatchError(
                f"main:{rel}: duplicate part {part_name!r} in authorization file"
            )
        parsed_parts[part_name] = part_limit
    return parsed_parts


def _verify_series_authorizations_on_main(
    *,
    repo_root: Path,
    main_commit: str,
    config: Any,
) -> dict[str, Any]:
    """Verify current, prior, successor, and amount invariants across authorization files on main."""
    auth_docs = _read_and_parse_main_authorizations(repo_root, main_commit)

    # Step 2: Current authorization file MUST exist uniquely on main.
    current_matches = [
        (rel, doc)
        for rel, doc in auth_docs
        if doc["budget_line"] == config.budget_line
        and doc["registration_id"] == config.registration_id
        and doc["authorization_seq"] == config.authorization_seq
    ]
    if len(current_matches) != 1:
        raise MainDispatchMismatchError(
            f"expected exactly 1 authorization file on {MAIN_REF} for "
            f"({config.budget_line}, {config.registration_id!r}, seq={config.authorization_seq}), "
            f"found {len(current_matches)}"
        )
    current_rel, current_doc = current_matches[0]
    series = _series_key(current_doc)

    # Step 3: Refuse if ANY successor (authorization_seq > k) exists in the same series on main.
    for rel, doc in auth_docs:
        if _series_key(doc) == series and doc["authorization_seq"] > config.authorization_seq:
            raise MainDispatchMismatchError(
                f"series {series!r} already has successor authorization seq={doc['authorization_seq']} "
                f"on {MAIN_REF} ({rel}); refusing dispatch under superseded seq={config.authorization_seq}"
            )

    # Step 4: Every prior j in 1..k-1 of the same series MUST exist uniquely and match config registration_id and part_names.
    prior_reg_by_seq = {
        spec.authorization_seq: _prior_registration_id(config, spec)
        for spec in config.prior_authorizations
    }
    prior_spec_by_seq = {
        spec.authorization_seq: spec for spec in config.prior_authorizations
    }
    for prior_seq in range(1, config.authorization_seq):
        prior_matches = [
            (rel, doc)
            for rel, doc in auth_docs
            if _series_key(doc) == series and doc["authorization_seq"] == prior_seq
        ]
        if len(prior_matches) != 1:
            raise MainDispatchMismatchError(
                f"series {series!r} expected exactly 1 prior authorization file for seq={prior_seq} "
                f"on {MAIN_REF}, found {len(prior_matches)}"
            )
        prior_rel, prior_doc = prior_matches[0]
        expected_reg = prior_reg_by_seq.get(prior_seq)
        if prior_doc["registration_id"] != expected_reg:
            raise MainDispatchMismatchError(
                f"series {series!r} prior seq={prior_seq} authorization on {MAIN_REF} ({prior_rel}) "
                f"has registration_id={prior_doc['registration_id']!r}, expected {expected_reg!r}"
            )
        prior_parts = _parse_authorization_parts(prior_doc, rel=prior_rel)
        prior_spec = prior_spec_by_seq.get(prior_seq)
        if prior_spec is None:
            raise MainDispatchMismatchError(
                f"missing prior authorization spec for seq={prior_seq}"
            )
        if len(prior_spec.part_names) != len(set(prior_spec.part_names)) or set(
            prior_spec.part_names
        ) != set(prior_parts.keys()):
            raise MainDispatchMismatchError(
                f"series {series!r} prior seq={prior_seq} part_names {prior_spec.part_names!r} "
                f"do not match authorization on {MAIN_REF} ({prior_rel}): "
                f"{sorted(prior_parts.keys())!r}"
            )

    # Step 5: Current authorization file total limit and parts MUST match HardStopConfig exactly.
    auth_limit = current_doc.get("limit_usd_micros")
    if type(auth_limit) is not int or auth_limit < 1 or auth_limit != config.limit_total_usd_micros:
        raise MainDispatchMismatchError(
            f"main:{current_rel}: limit_usd_micros={auth_limit!r} does not match "
            f"ledger config limit_total_usd_micros={config.limit_total_usd_micros}"
        )
    auth_parts = _parse_authorization_parts(current_doc, rel=current_rel)
    if auth_parts != dict(config.part_limits_usd_micros):
        raise MainDispatchMismatchError(
            f"main:{current_rel}: authorization parts {auth_parts!r} do not match "
            f"ledger config part_limits_usd_micros {dict(config.part_limits_usd_micros)!r}"
        )

    return {
        "series": series,
        "current_authorization_path": current_rel,
        "checked_authorization_files": len(auth_docs),
    }


def _normalize_repo_rel_auth_path(repo_root: Path, authorization_file: Path | str) -> str:
    repo_root_resolved = Path(repo_root).resolve()
    raw = Path(authorization_file)
    if raw.is_absolute():
        try:
            rel = raw.resolve().relative_to(repo_root_resolved).as_posix()
        except ValueError as exc:
            raise MainDispatchUnreadableError(
                f"authorization_file {authorization_file!r} is outside repo_root {repo_root_resolved}"
            ) from exc
    else:
        rel = raw.as_posix().lstrip("./")
    return _validate_rel_path(rel)


def _read_local_authorization_doc(repo_root: Path, auth_rel: str) -> dict[str, Any]:
    local_path = Path(repo_root).resolve() / auth_rel
    raw = _read_regular_file_bytes(local_path, label="local authorization file")
    try:
        doc = dispatch_ledger._strict_json_loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise MainDispatchMismatchError(
            f"local:{auth_rel}: invalid strict JSON in authorization file: {exc}"
        ) from exc
    if not isinstance(doc, dict):
        raise MainDispatchMismatchError(
            f"local:{auth_rel}: authorization file must be a JSON object"
        )
    for key in ("budget_line", "attempt", "registration_id", "authorization_seq"):
        if key not in doc:
            raise MainDispatchMismatchError(
                f"local:{auth_rel}: authorization file missing required key {key!r}"
            )
    line = doc["budget_line"]
    attempt = doc["attempt"]
    reg_id = doc["registration_id"]
    seq = doc["authorization_seq"]
    if type(line) is not str or not line:
        raise MainDispatchMismatchError(f"local:{auth_rel}: invalid budget_line {line!r}")
    if line in dispatch_ledger.GATE0_BUDGET_LINES:
        if type(attempt) is not int or attempt < 1:
            raise MainDispatchMismatchError(
                f"local:{auth_rel}: Gate 0 authorization requires positive integer attempt, got {attempt!r}"
            )
    else:
        if attempt is not None:
            raise MainDispatchMismatchError(
                f"local:{auth_rel}: non-Gate0 authorization requires attempt=null, got {attempt!r}"
            )
    if reg_id is not None and (type(reg_id) is not str or not reg_id):
        raise MainDispatchMismatchError(f"local:{auth_rel}: invalid registration_id {reg_id!r}")
    if type(seq) is not int or seq < 1:
        raise MainDispatchMismatchError(f"local:{auth_rel}: invalid authorization_seq {seq!r}")
    return doc


def _resolve_series_for_auth(
    *,
    repo_root: Path,
    auth_docs: Sequence[tuple[str, dict[str, Any]]],
    budget_line: str,
    registration_id: str | None,
    authorization_seq: int,
    authorization_file: Path | str | None,
) -> tuple[tuple[str, int | None], tuple[str, dict[str, Any]] | None]:
    main_matches = [
        (rel, doc)
        for rel, doc in auth_docs
        if doc["budget_line"] == budget_line
        and doc["registration_id"] == registration_id
        and doc["authorization_seq"] == authorization_seq
    ]
    if len(main_matches) > 1:
        raise MainDispatchMismatchError(
            f"multiple authorization files on {MAIN_REF} for "
            f"({budget_line}, {registration_id!r}, seq={authorization_seq}): {len(main_matches)}"
        )
    if len(main_matches) == 1:
        return _series_key(main_matches[0][1]), main_matches[0]
    if budget_line not in dispatch_ledger.GATE0_BUDGET_LINES:
        return (budget_line, None), None
    if authorization_file is None:
        raise MainDispatchUnreadableError(
            f"authorization_file is required to resolve Gate 0 series attempt for "
            f"({budget_line}, {registration_id!r}, seq={authorization_seq})"
        )
    auth_rel = _normalize_repo_rel_auth_path(repo_root, authorization_file)
    local_doc = _read_local_authorization_doc(repo_root, auth_rel)
    if (
        local_doc["budget_line"] != budget_line
        or local_doc["registration_id"] != registration_id
        or local_doc["authorization_seq"] != authorization_seq
    ):
        raise MainDispatchMismatchError(
            f"local:{auth_rel}: authorization identity does not match "
            f"({budget_line}, {registration_id!r}, seq={authorization_seq})"
        )
    return _series_key(local_doc), None


def load_prior_part_names_from_main(
    *,
    repo_root: Path,
    budget_line: str,
    registration_id: str | None,
    authorization_seq: int,
    authorization_file: Path | str | None,
    prior_entries: Sequence[tuple[int, str | None]],
) -> tuple[dict[int, tuple[str, ...]], str]:
    """Derive prior authorization part_names exclusively from authorization files on origin/main."""
    repo_p = Path(repo_root)
    object_dirs = _verify_git_repo_integrity(repo_p)
    main_commit = _resolve_main_commit(repo_p)
    tree_cache: dict[str, dict[str, tuple[str, str]]] = {}
    root_tree_oid = _extract_verified_root_tree(repo_p, object_dirs, main_commit, tree_cache)
    auth_docs = _read_and_parse_main_authorizations(
        repo_p,
        main_commit,
        object_dirs=object_dirs,
        root_tree_oid=root_tree_oid,
        tree_cache=tree_cache,
    )
    series, _main_cur = _resolve_series_for_auth(
        repo_root=repo_p,
        auth_docs=auth_docs,
        budget_line=budget_line,
        registration_id=registration_id,
        authorization_seq=authorization_seq,
        authorization_file=authorization_file,
    )
    parts_by_seq: dict[int, tuple[str, ...]] = {}
    for prior_seq, expected_prior_reg in prior_entries:
        prior_matches = [
            (rel, doc)
            for rel, doc in auth_docs
            if _series_key(doc) == series and doc["authorization_seq"] == prior_seq
        ]
        if len(prior_matches) != 1:
            raise MainDispatchMismatchError(
                f"series {series!r} expected exactly 1 prior authorization file for seq={prior_seq} "
                f"on {MAIN_REF}, found {len(prior_matches)}"
            )
        prior_rel, prior_doc = prior_matches[0]
        if prior_doc["registration_id"] != expected_prior_reg:
            raise MainDispatchMismatchError(
                f"series {series!r} prior seq={prior_seq} authorization on {MAIN_REF} ({prior_rel}) "
                f"has registration_id={prior_doc['registration_id']!r}, expected {expected_prior_reg!r}"
            )
        prior_parts = _parse_authorization_parts(prior_doc, rel=prior_rel)
        parts_by_seq[prior_seq] = tuple(sorted(prior_parts.keys()))
    return parts_by_seq, main_commit


def verify_main_authorization_series_for_init(
    *,
    repo_root: Path,
    config: Any,
    authorization_file: Path | str,
    require_marker_absent_on_main: bool,
    existing_ledger_instance_id: str | None = None,
    existing_wal_header_seq: int | None = None,
    existing_wal_header_limit_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify origin/main freshness, non-shallow history, authorization series, and marker state BEFORE ledger init."""
    repo_p = Path(repo_root)
    object_dirs = _verify_git_repo_integrity(repo_p)
    _verify_repo_not_shallow(repo_p)
    main_commit = _resolve_main_commit(repo_p)
    _verify_origin_main_fresh(repo_p, main_commit)
    tree_cache: dict[str, dict[str, tuple[str, str]]] = {}
    root_tree_oid = _extract_verified_root_tree(repo_p, object_dirs, main_commit, tree_cache)
    auth_docs = _read_and_parse_main_authorizations(
        repo_p,
        main_commit,
        object_dirs=object_dirs,
        root_tree_oid=root_tree_oid,
        tree_cache=tree_cache,
    )
    auth_rel = _normalize_repo_rel_auth_path(repo_p, authorization_file)
    main_matches = [
        (rel, doc)
        for rel, doc in auth_docs
        if doc["budget_line"] == config.budget_line
        and doc["registration_id"] == config.registration_id
        and doc["authorization_seq"] == config.authorization_seq
    ]
    if len(main_matches) > 1:
        raise MainDispatchMismatchError(
            f"expected at most 1 authorization file on {MAIN_REF} for "
            f"({config.budget_line}, {config.registration_id!r}, seq={config.authorization_seq}), "
            f"found {len(main_matches)}"
        )

    if len(main_matches) == 1:
        current_rel, current_doc = main_matches[0]
        if current_rel != auth_rel:
            raise MainDispatchMismatchError(
                f"authorization_file {auth_rel!r} does not match {MAIN_REF} authorization path {current_rel!r}"
            )
        series = _series_key(current_doc)
        auth_src_label = f"main:{current_rel}"
    else:
        current_doc = _read_local_authorization_doc(repo_p, auth_rel)
        if (
            current_doc["budget_line"] != config.budget_line
            or current_doc["registration_id"] != config.registration_id
            or current_doc["authorization_seq"] != config.authorization_seq
        ):
            raise MainDispatchMismatchError(
                f"local:{auth_rel}: authorization identity does not match ledger config "
                f"({config.budget_line}, {config.registration_id!r}, seq={config.authorization_seq})"
            )
        series = _series_key(current_doc)
        auth_src_label = f"local:{auth_rel}"
        for rel, doc in auth_docs:
            if _series_key(doc) == series and doc["authorization_seq"] == config.authorization_seq:
                raise MainDispatchMismatchError(
                    f"series {series!r} already has authorization seq={config.authorization_seq} "
                    f"on {MAIN_REF} ({rel}, registration_id={doc['registration_id']!r}); refusing init"
                )

    auth_limit = current_doc.get("limit_usd_micros")
    if type(auth_limit) is not int or auth_limit < 1 or auth_limit != config.limit_total_usd_micros:
        raise MainDispatchMismatchError(
            f"{auth_src_label}: limit_usd_micros={auth_limit!r} does not match "
            f"ledger config limit_total_usd_micros={config.limit_total_usd_micros}"
        )
    auth_parts = _parse_authorization_parts(current_doc, rel=auth_src_label)
    if auth_parts != dict(config.part_limits_usd_micros):
        raise MainDispatchMismatchError(
            f"{auth_src_label}: authorization parts {auth_parts!r} do not match "
            f"ledger config part_limits_usd_micros {dict(config.part_limits_usd_micros)!r}"
        )

    # Refuse if ANY successor (> k) already exists in this series on origin/main.
    for rel, doc in auth_docs:
        if _series_key(doc) == series and doc["authorization_seq"] > config.authorization_seq:
            raise MainDispatchMismatchError(
                f"series {series!r} already has successor authorization seq={doc['authorization_seq']} "
                f"on {MAIN_REF} ({rel}); refusing init for superseded seq={config.authorization_seq}"
            )

    # Require every prior 1..k-1 in this series to exist uniquely on origin/main with matching reg & parts.
    prior_reg_by_seq = {
        spec.authorization_seq: _prior_registration_id(config, spec)
        for spec in config.prior_authorizations
    }
    prior_spec_by_seq = {
        spec.authorization_seq: spec for spec in config.prior_authorizations
    }
    for prior_seq in range(1, config.authorization_seq):
        prior_matches = [
            (rel, doc)
            for rel, doc in auth_docs
            if _series_key(doc) == series and doc["authorization_seq"] == prior_seq
        ]
        if len(prior_matches) != 1:
            raise MainDispatchMismatchError(
                f"series {series!r} expected exactly 1 prior authorization file for seq={prior_seq} "
                f"on {MAIN_REF} before init, found {len(prior_matches)}"
            )
        prior_rel, prior_doc = prior_matches[0]
        expected_reg = prior_reg_by_seq.get(prior_seq)
        if prior_doc["registration_id"] != expected_reg:
            raise MainDispatchMismatchError(
                f"series {series!r} prior seq={prior_seq} on {MAIN_REF} ({prior_rel}) "
                f"has registration_id={prior_doc['registration_id']!r}, expected {expected_reg!r}"
            )
        prior_parts = _parse_authorization_parts(prior_doc, rel=prior_rel)
        prior_spec = prior_spec_by_seq.get(prior_seq)
        if prior_spec is None or set(prior_spec.part_names) != set(prior_parts.keys()):
            raise MainDispatchMismatchError(
                f"series {series!r} prior seq={prior_seq} part_names do not match {MAIN_REF} ({prior_rel})"
            )

    # Check ledger-init.json and dispatches.jsonl on origin/main.
    marker_rel = dispatch_ledger.expected_ledger_init_marker_rel_path(
        config.budget_line, config.registration_id
    )
    main_marker_blob = _read_blob_from_main(
        repo_p,
        main_commit,
        marker_rel,
        required=False,
        object_dirs=object_dirs,
        root_tree_oid=root_tree_oid,
        tree_cache=tree_cache,
    )
    if require_marker_absent_on_main:
        if main_marker_blob is not None:
            raise MainDispatchMismatchError(
                f"ledger lost: {marker_rel} is already registered on {MAIN_REF}; "
                "refusing to initialize a fresh ledger instance; "
                "stop dispatch under this authorization and escalate for ruling"
            )
        disp_rel = (
            dispatch_ledger.expected_dispatch_relative_dir(
                config.budget_line, config.registration_id
            )
            / "dispatches.jsonl"
        ).as_posix()
        main_disp_blob = _read_blob_from_main(
            repo_p,
            main_commit,
            disp_rel,
            required=False,
            object_dirs=object_dirs,
            root_tree_oid=root_tree_oid,
            tree_cache=tree_cache,
        )
        if main_disp_blob is not None:
            _prior, main_rows = _parse_dispatch_lines(
                main_disp_blob,
                authorization_seq=config.authorization_seq,
                label=f"main:{disp_rel}",
                allow_current_seq_rows=True,
            )
            if any(r["authorization_seq"] >= config.authorization_seq for r in main_rows):
                raise MainDispatchMismatchError(
                    f"ledger lost: {MAIN_REF}:{disp_rel} already contains spend for "
                    f"authorization_seq >= {config.authorization_seq}; "
                    "stop dispatch under this authorization and escalate for ruling"
                )
    elif main_marker_blob is not None and existing_ledger_instance_id is not None:
        try:
            marker_doc = dispatch_ledger._strict_json_loads(main_marker_blob.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise MainDispatchMismatchError(
                f"main:{marker_rel}: invalid strict JSON in init marker: {exc}"
            ) from exc
        try:
            dispatch_ledger.validate_ledger_init_marker_doc(
                marker_doc,
                expected_budget_line=config.budget_line,
                expected_registration_id=config.registration_id,
                expected_max_seq=config.authorization_seq,
                expected_wal_header_seq=existing_wal_header_seq,
                expected_wal_header_limit_sha256=existing_wal_header_limit_sha256,
                expected_ledger_instance_id=existing_ledger_instance_id,
                source_label=f"main:{marker_rel}",
            )
        except _dispatch_ledger_classes("LedgerError") as exc:
            raise MainDispatchMismatchError(str(exc)) from exc

    return {
        "main_commit": main_commit,
        "series": series,
        "authorization_on_main": len(main_matches) == 1,
        "marker_on_main": main_marker_blob is not None,
        "marker_rel_path": marker_rel,
    }


def _verify_ledger_instance_on_main(
    *,
    repo_root: Path,
    main_commit: str,
    inner_ledger: Any,
    object_dirs: Sequence[Path],
    root_tree_oid: str,
    tree_cache: dict[str, dict[str, tuple[str, str]]],
) -> dict[str, Any]:
    """Verify local WAL header ledger_instance_id matches committed ledger-init.json on origin/main."""
    cfg = inner_ledger.config
    with inner_ledger._lock:
        if inner_ledger.damaged or not inner_ledger.backfill_done:
            raise MainDispatchUnreadableError(
                "inner HardStopDispatchLedger is damaged or has not completed recover()"
            )
        try:
            inner_ledger._verify_pinned_locked(inner_ledger._pinned_inflight, "inflight.jsonl")
        except _dispatch_ledger_classes("LedgerError") as exc:
            raise MainDispatchMismatchError(
                f"inner ledger pinned inflight.jsonl changed on disk: {exc}"
            ) from exc
        mem_instance_id = inner_ledger._ledger_instance_id
        mem_hdr_seq = inner_ledger._wal_header_authorization_seq
        mem_hdr_limit = inner_ledger._wal_header_limit_sha256

    if not dispatch_ledger.is_valid_ledger_instance_id(mem_instance_id):
        raise MainDispatchMismatchError(
            "inner ledger missing valid in-memory WAL ledger_instance_id"
        )
    assert isinstance(mem_instance_id, str)
    try:
        disk_hdr = dispatch_ledger.read_wal_header_from_disk(
            cfg.inflight_log_path, expected_budget_line=cfg.budget_line
        )
    except _dispatch_ledger_classes("LedgerError") as exc:
        raise MainDispatchMismatchError(f"local WAL header unreadable/invalid: {exc}") from exc

    if (
        not hmac.compare_digest(disk_hdr["ledger_instance_id"], mem_instance_id)
        or disk_hdr["authorization_seq"] != mem_hdr_seq
        or not hmac.compare_digest(disk_hdr["limit_sha256"], str(mem_hdr_limit))
    ):
        raise MainDispatchMismatchError(
            "on-disk WAL header ledger_instance_id diverges from inner ledger memory"
        )

    marker_rel = dispatch_ledger.expected_ledger_init_marker_rel_path(
        cfg.budget_line, cfg.registration_id
    )
    marker_blob = _read_blob_from_main(
        repo_root,
        main_commit,
        marker_rel,
        required=False,
        object_dirs=object_dirs,
        root_tree_oid=root_tree_oid,
        tree_cache=tree_cache,
    )
    if marker_blob is None:
        raise MainDispatchMismatchError(
            f"missing committed ledger-init.json on {MAIN_REF} ({main_commit[:12]}): {marker_rel}"
        )
    try:
        marker_doc = dispatch_ledger._strict_json_loads(marker_blob.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise MainDispatchMismatchError(
            f"main:{marker_rel}: invalid strict JSON in committed init marker: {exc}"
        ) from exc
    try:
        dispatch_ledger.validate_ledger_init_marker_doc(
            marker_doc,
            expected_budget_line=cfg.budget_line,
            expected_registration_id=cfg.registration_id,
            expected_max_seq=cfg.authorization_seq,
            expected_wal_header_seq=disk_hdr["authorization_seq"],
            expected_wal_header_limit_sha256=disk_hdr["limit_sha256"],
            expected_ledger_instance_id=disk_hdr["ledger_instance_id"],
            source_label=f"main:{marker_rel}",
        )
    except _dispatch_ledger_classes("LedgerError") as exc:
        raise MainDispatchMismatchError(str(exc)) from exc

    # Also verify external prior directories' committed ledger-init.json against their WAL headers.
    current_dir_resolved = cfg.dispatches_path.parent.resolve()
    checked_prior_markers: set[str] = set()
    for spec in sorted(cfg.prior_authorizations, key=lambda s: s.authorization_seq):
        if spec.dispatches_path.parent.resolve() == current_dir_resolved:
            continue
        prior_reg = _prior_registration_id(cfg, spec)
        prior_marker_rel = dispatch_ledger.expected_ledger_init_marker_rel_path(
            cfg.budget_line, prior_reg
        )
        if prior_marker_rel in checked_prior_markers:
            continue
        prior_blob = _read_blob_from_main(
            repo_root,
            main_commit,
            prior_marker_rel,
            required=False,
            object_dirs=object_dirs,
            root_tree_oid=root_tree_oid,
            tree_cache=tree_cache,
        )
        if prior_blob is None:
            raise MainDispatchMismatchError(
                f"missing committed prior ledger-init.json on {MAIN_REF}: {prior_marker_rel}"
            )
        try:
            prior_marker_doc = dispatch_ledger._strict_json_loads(prior_blob.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise MainDispatchMismatchError(
                f"main:{prior_marker_rel}: invalid strict JSON in prior init marker: {exc}"
            ) from exc
        try:
            prior_wal_hdr = dispatch_ledger.read_wal_header_from_disk(
                spec.resolved_inflight_path, expected_budget_line=cfg.budget_line
            )
            dispatch_ledger.validate_ledger_init_marker_doc(
                prior_marker_doc,
                expected_budget_line=cfg.budget_line,
                expected_registration_id=prior_reg,
                expected_max_seq=spec.authorization_seq,
                expected_wal_header_seq=prior_wal_hdr["authorization_seq"],
                expected_wal_header_limit_sha256=prior_wal_hdr["limit_sha256"],
                expected_ledger_instance_id=prior_wal_hdr["ledger_instance_id"],
                source_label=f"main:{prior_marker_rel}",
            )
        except _dispatch_ledger_classes("LedgerError") as exc:
            raise MainDispatchMismatchError(str(exc)) from exc
        checked_prior_markers.add(prior_marker_rel)

    return {
        "marker_path": marker_rel,
        "ledger_instance_id": disk_hdr["ledger_instance_id"],
        "wal_header_authorization_seq": disk_hdr["authorization_seq"],
        "checked_prior_markers": sorted(checked_prior_markers),
    }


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

    object_dirs = _verify_git_repo_integrity(repo_root)
    main_commit = _resolve_main_commit(repo_root)
    if main_commit != expected_main_commit:
        raise MainDispatchMismatchError(
            f"{MAIN_REF!r} resolved to {main_commit}, expected {expected_main_commit}"
        )
    tree_cache: dict[str, dict[str, tuple[str, str]]] = {}
    root_tree_oid = _extract_verified_root_tree(
        repo_root, object_dirs, main_commit, tree_cache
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
            object_dirs=object_dirs,
            root_tree_oid=root_tree_oid,
            tree_cache=tree_cache,
        )
        main_bytes = b"" if main_blob is None else main_blob
        main_prior, _main_rows = _parse_dispatch_lines(
            main_bytes,
            authorization_seq=authorization_seq,
            label=f"main:{rel_path}",
            allow_current_seq_rows=target.allow_current_seq_rows,
        )

        # Read local BEFORE proxy: when local_path and proxy_path are the same file
        # (ledger_root == repo_root) and an already-verified gate appends concurrently,
        # reading proxy second preserves the monotonic proxy_bytes.startswith(local_bytes)
        # invariant. Missing local file is treated as empty ONLY when main_blob is None
        # (never for symlinks, non-regular files, or permission errors).
        local_bytes = _read_regular_file_bytes(
            target.local_path,
            label="local dispatches",
            allow_missing=(main_blob is None),
        )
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
        if not proxy_bytes.startswith(local_bytes):
            if local_bytes.startswith(proxy_bytes):
                raise MainDispatchMismatchError(
                    f"{rel_path}: local dispatches contains rows missing from proxy ledger "
                    "(proxy storage may be a fresh disk or restored stale backup; stop dispatch "
                    "under this authorization and escalate for ruling; do not overwrite local with proxy)"
                )
            local_lines = local_bytes.split(b"\n")[:-1]
            proxy_lines = proxy_bytes.split(b"\n")[:-1]
            diverge_line = min(len(local_lines), len(proxy_lines)) + 1
            for idx, (loc_ln, prx_ln) in enumerate(zip(local_lines, proxy_lines), 1):
                if loc_ln != prx_ln:
                    diverge_line = idx
                    break
            raise MainDispatchMismatchError(
                f"{rel_path}: local and proxy dispatches diverge at line {diverge_line} "
                "(if uncommitted on main, re-copy local from proxy as authoritative upper bound; "
                "if already committed on main, escalate for ruling)"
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
    `targets` and `authorization_seq` and does not check series authorization
    files or ledger memory. Production proxies SHOULD attach `GuardedDispatchGate`
    wrapping a `HardStopDispatchLedger`, which derives targets from `inner.config`,
    enforces the series authorization rule, and cross-checks ledger memory.
    """
    report, _ = _verify_targets_against_main(
        repo_root=repo_root,
        authorization_seq=authorization_seq,
        targets=targets,
        expected_main_commit=expected_main_commit,
    )
    return report


class GuardedDispatchGate:
    """Thread-safe DispatchGate wrapper enforcing origin/main verification before first call.

    Accepts ONLY a `dispatch_ledger.HardStopDispatchLedger` instance and derives
    `authorization_seq` and all canonical verification targets exclusively from
    `inner_gate.config`. A proxy using this gate as its `dispatch_gate` refuses
    to forward the first request unless:

      1. `refs/remotes/origin/main` in `repo_root` equals `expected_main_commit`
         (with `GIT_NO_REPLACE_OBJECTS=1` and zero `grafts`/`alternates`),
      2. every canonical target obeys the byte-prefix chain (`main <= local <= proxy`)
         and within-series `authorization_seq` rules,
      3. all authorization files on `expected_main_commit` satisfy the series rule
         (current file present and amount-matched, complete matching priors `1..k-1`,
         and zero successor files `> k` in the same series), and
      4. the verified proxy files on disk match `inner_gate`'s pinned handle and
         in-memory rows/totals.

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
        if not isinstance(inner_gate, _dispatch_ledger_classes("HardStopDispatchLedger")):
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

    def ledger_stop_snapshot(self) -> tuple[bool, str | None]:
        """Read (stopped, stop_reason) atomically under the inner ledger lock."""
        inner = self._inner_gate
        with inner._lock:
            return bool(inner.stopped), inner.stop_reason

    def recorded_arm_run_ids(self) -> frozenset[str]:
        """Return all arm_run_id values recorded in ledger rows or inflight entries."""
        inner = self._inner_gate
        with inner._lock:
            ids: set[str] = set()
            for row in inner._rows:
                val = row.get("arm_run_id")
                if isinstance(val, str) and val:
                    ids.add(val)
            for row in inner._prior_external_rows:
                val = row.get("arm_run_id")
                if isinstance(val, str) and val:
                    ids.add(val)
            for entry in inner._inflight.values():
                val = getattr(entry, "arm_run_id", None)
                if isinstance(val, str) and val:
                    ids.add(val)
            return frozenset(ids)

    def arm_spend_summary(self, arm_run_ids: Sequence[str]) -> dict[str, int]:
        """Sum settled spend and request counts for matching arm_run_id values under the ledger lock."""
        target = {str(x) for x in arm_run_ids if isinstance(x, str) and x}
        inner = self._inner_gate
        cost_usd_micros = 0
        row_count = 0
        usage_incomplete = 0
        with inner._lock:
            for row in (*inner._rows, *inner._prior_external_rows):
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
            except _dispatch_ledger_classes("LedgerError") as exc:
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
                    return _active_metering_proxy().PreForwardDecision(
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
                    series_info = _verify_series_authorizations_on_main(
                        repo_root=self._repo_root,
                        main_commit=report["main_commit"],
                        config=self._inner_gate.config,
                    )
                    report["series_authorization"] = series_info
                    obj_dirs = _verify_git_repo_integrity(self._repo_root)
                    t_cache: dict[str, dict[str, tuple[str, str]]] = {}
                    r_tree = _extract_verified_root_tree(
                        self._repo_root, obj_dirs, report["main_commit"], t_cache
                    )
                    ledger_inst_info = _verify_ledger_instance_on_main(
                        repo_root=self._repo_root,
                        main_commit=report["main_commit"],
                        inner_ledger=self._inner_gate,
                        object_dirs=obj_dirs,
                        root_tree_oid=r_tree,
                        tree_cache=t_cache,
                    )
                    report["ledger_instance"] = ledger_inst_info
                    self._verify_inner_ledger_matches_disk(proxy_rows_by_resolved)
                except MainDispatchUnreadableError as exc:
                    self._refusal_error = exc
                    self._refusal_reason = "main_dispatch_unreadable"
                    self._refusal_status = 403
                    return _active_metering_proxy().PreForwardDecision(
                        allowed=False,
                        http_status=403,
                        reason=self._refusal_reason,
                    )
                except MainDispatchVerifyError as exc:
                    self._refusal_error = exc
                    self._refusal_reason = "main_dispatch_mismatch"
                    self._refusal_status = 403
                    return _active_metering_proxy().PreForwardDecision(
                        allowed=False,
                        http_status=403,
                        reason=self._refusal_reason,
                    )
                except Exception as exc:
                    self._refusal_error = exc
                    self._refusal_reason = "main_dispatch_verify_error"
                    self._refusal_status = 503
                    return _active_metering_proxy().PreForwardDecision(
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
