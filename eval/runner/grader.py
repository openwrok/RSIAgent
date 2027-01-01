"""Grader framework and final_line_exact.v1 answer comparator.

Provides:
  - Strict validation of answer files and rsia.answer_task.v1 task metadata,
    plus exact-byte answer scoring (final_line_exact.v1, plan2:D-80, plan2:D-97).
  - Isolated worktree-copy code grading built from trusted baseline + submission:
      * builds the baseline ``work/`` tree from ``(repo_source, base_commit)``
        via the shared single-commit checkout helper in ``sandbox.py`` and never
        runs git against or copies ``.git`` from the untrusted submission;
      * protects hidden-test parent directories ``P`` (baseline + hidden tests
        only), clears all other baseline entries before copying the submission,
        copies the submission iteratively via ``dir_fd`` with byte/entry caps,
        regenerates in-tree symlinks as normalized relative links while skipping
        out-of-tree links, and overlays trusted hidden tests safely;
      * runs inside a clean minimal environment with fresh temporary ``HOME``
        and ``XDG_*`` directories, routes test stdout/stderr to ``os.devnull``,
        and supervises execution under ``python -I -B -c`` with Linux
        ``PR_SET_CHILD_SUBREAPER`` + ``ECHILD`` cleanup confirmation reported on
        the supervisor's stdout pipe;
      * iteratively removes the entire grading temporary directory on every exit
        path without hitting Python's recursion limit or ``PATH_MAX``.

Python 3.12 standard library only. Covers plan2:D-44, plan2:D-80, plan2:D-97,
plan2:AM-44, and plan2:LC-02a.
"""

from __future__ import annotations

from dataclasses import dataclass
import errno
import importlib.util
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
from typing import Any, Mapping, Sequence

COMPARE_FINAL_LINE_EXACT = "final_line_exact.v1"
ANSWER_TASK_SCHEMA = "rsia.answer_task.v1"
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
ANSWER_PREFIX = "ANSWER:"
# Exact 5 ASCII whitespace bytes (HT 0x09, LF 0x0A, FF 0x0C, CR 0x0D, SP 0x20); excludes VT 0x0B.
ASCII_WS = "\t\n\x0c\r "
MAX_ANSWER_LINES = 8
MAX_ANSWER_LINE_BYTES = 256
DEFAULT_MAX_COPY_BYTES = 4 * 1024 * 1024 * 1024  # 4 GiB
DEFAULT_MAX_COPY_ENTRIES = 500_000
DEFAULT_MAX_COPY_DEPTH = 1_000
HOST_RESOURCE_SPAWN_ERRNOS = frozenset(
    {
        errno.EAGAIN,
        errno.ENOMEM,
        errno.EMFILE,
        errno.ENFILE,
        errno.ENOSPC,
        errno.E2BIG,
    }
)
_COPY_CHUNK_BYTES = 1024 * 1024  # 1 MiB
SUPERVISOR_CLEANUP_DEADLINE_SECS = 10.0
_OUTER_GRACE_SECS = 15.0
_HEX40_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_SUPERVISOR_RESULT_KEYS = frozenset(
    {"timed_out", "returncode", "duration_ms", "cleanup_confirmed"}
)
_SUPERVISOR_SPAWN_ERR_KEYS = _SUPERVISOR_RESULT_KEYS | frozenset(
    {"spawn_errno", "spawn_error"}
)
_ANSWER_TASK_META_KEYS = frozenset(
    {
        "schema",
        "cluster_id",
        "subtask_id",
        "order",
        "repo_url",
        "base_commit",
        "prompt_sha256",
        "solution_sha256",
        "hidden_tests_sha256",
        "compare",
        "author",
        "reviewer",
        "author_minutes",
        "review_minutes",
    }
)


def _load_sandbox() -> Any:
    path = Path(__file__).resolve().parent / "sandbox.py"
    module = sys.modules.get("rsia_runner_sandbox")
    if module is not None:
        return module
    spec = importlib.util.spec_from_file_location("rsia_runner_sandbox", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    previous, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules["rsia_runner_sandbox"] = module
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


def _load_bwrap_isolation() -> Any:
    path = Path(__file__).resolve().parent / "bwrap_isolation.py"
    module = sys.modules.get("rsia_bwrap_isolation")
    if module is not None:
        existing_file = getattr(module, "__file__", None)
        if existing_file and os.path.realpath(existing_file) == os.path.realpath(str(path)):
            return module
    spec = importlib.util.spec_from_file_location("rsia_bwrap_isolation", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    previous, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules["rsia_bwrap_isolation"] = module
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


_SUPERVISOR_SCRIPT = r"""
import ctypes, json, os, signal, subprocess, sys, time

spec = json.loads(sys.stdin.buffer.read().decode("utf-8"))

# On Linux, PR_SET_CHILD_SUBREAPER must succeed; never swallow failure.
if sys.platform.startswith("linux"):
    libc = ctypes.CDLL(None)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    libc.prctl.restype = ctypes.c_int
    rc_prctl = libc.prctl(36, 1, 0, 0, 0)  # PR_SET_CHILD_SUBREAPER = 36
    if rc_prctl != 0:
        sys.exit(2)

_darwin_lib = None
if sys.platform == "darwin":
    _darwin_lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    _darwin_lib.proc_listpids.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int]
    _darwin_lib.proc_listpids.restype = ctypes.c_int


def _direct_children(parent_pid):
    found = set()
    if sys.platform.startswith("linux") and os.path.isdir("/proc"):
        task_dir = f"/proc/{parent_pid}/task"
        try:
            for tid in os.listdir(task_dir):
                try:
                    with open(f"{task_dir}/{tid}/children", "r", encoding="ascii", errors="ignore") as fh:
                        for tok in fh.read().split():
                            if tok.isdigit():
                                found.add(int(tok))
                except OSError:
                    continue
        except OSError:
            pass
        try:
            for name in os.listdir("/proc"):
                if not name.isdigit():
                    continue
                pid = int(name)
                if pid == parent_pid or pid in found:
                    continue
                try:
                    with open(f"/proc/{pid}/status", "r", encoding="ascii", errors="ignore") as fh:
                        for ln in fh:
                            if ln.startswith("PPid:"):
                                if int(ln.split(":", 1)[1].strip()) == parent_pid:
                                    found.add(pid)
                                break
                except OSError:
                    continue
        except OSError:
            pass
    elif _darwin_lib is not None:
        buf_len = 256
        while True:
            buf = (ctypes.c_int * buf_len)()
            nbytes = _darwin_lib.proc_listpids(6, parent_pid, buf, ctypes.sizeof(buf))  # PROC_PPID_ONLY = 6
            if nbytes <= 0:
                break
            count = nbytes // ctypes.sizeof(ctypes.c_int)
            if count < buf_len or buf_len >= 65536:
                for i in range(count):
                    if buf[i] > 0 and buf[i] != parent_pid:
                        found.add(int(buf[i]))
                break
            buf_len *= 2
    found.discard(os.getpid())
    return found


def _darwin_tree_descendants(root_pid):
    desc = set()
    stack = [root_pid]
    while stack:
        cur = stack.pop()
        for ch in _direct_children(cur):
            if ch not in desc and ch != os.getpid():
                desc.add(ch)
                stack.append(ch)
    return desc


def _kill_pid_and_pgrp(pid, my_pgrp):
    try:
        pgrp = os.getpgid(pid)
        if pgrp > 0 and pgrp != my_pgrp:
            os.killpg(pgrp, signal.SIGKILL)
    except OSError:
        pass
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


def _cleanup_until_echild(child_pid, deadline_secs):
    my_pid = os.getpid()
    my_pgrp = os.getpgrp()
    deadline = time.monotonic() + float(deadline_secs)

    # On non-subreaper macOS, snapshot descendants before killing child_pid so setsid
    # grandchildren are not reparented away before we signal them.
    if _darwin_lib is not None:
        for dpid in _darwin_tree_descendants(child_pid):
            _kill_pid_and_pgrp(dpid, my_pgrp)
    # child_pid was started with start_new_session=True, so its pgrp equals child_pid
    # even after child_pid itself has exited and been reaped.
    if child_pid > 0 and child_pid != my_pgrp:
        try:
            os.killpg(child_pid, signal.SIGKILL)
        except OSError:
            pass
    _kill_pid_and_pgrp(child_pid, my_pgrp)

    while True:
        children = _direct_children(my_pid)
        for cpid in children:
            if _darwin_lib is not None:
                for dpid in _darwin_tree_descendants(cpid):
                    _kill_pid_and_pgrp(dpid, my_pgrp)
            _kill_pid_and_pgrp(cpid, my_pgrp)

        reaped_any = False
        while True:
            try:
                wpid, _ = os.waitpid(-1, os.WNOHANG)
                if wpid == 0:
                    break
                reaped_any = True
            except ChildProcessError:
                return True
            except OSError:
                break

        if time.monotonic() >= deadline:
            return False
        if not children and not reaped_any:
            time.sleep(0.002)


start_ns = time.monotonic_ns()
timed_out = False
returncode = -1
cleanup_confirmed = False
spawn_errno = None
spawn_error = None
proc = None
try:
    try:
        proc = subprocess.Popen(
            spec["argv"],
            cwd=spec["cwd"],
            env=spec["env"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
    except OSError as exc:
        spawn_errno = int(exc.errno) if exc.errno is not None else 0
        spawn_error = str(exc)
        cleanup_confirmed = True
    if proc is not None:
        try:
            returncode = int(proc.wait(timeout=float(spec["timeout_secs"])))
        except subprocess.TimeoutExpired:
            timed_out = True
            returncode = -1
        cleanup_confirmed = _cleanup_until_echild(proc.pid, float(spec["cleanup_deadline_secs"]))
finally:
    if proc is not None and not cleanup_confirmed:
        cleanup_confirmed = _cleanup_until_echild(proc.pid, 0.2)

elapsed_ms = max(0, int((time.monotonic_ns() - start_ns) // 1_000_000))
payload = {
    "timed_out": bool(timed_out),
    "returncode": int(returncode),
    "duration_ms": int(elapsed_ms),
    "cleanup_confirmed": bool(cleanup_confirmed),
}
if spawn_error is not None:
    payload["spawn_errno"] = int(spawn_errno)
    payload["spawn_error"] = str(spawn_error)
line = json.dumps(payload, sort_keys=True, separators=(",", ":"))
sys.stdout.write(line + "\n")
sys.stdout.flush()
"""


class GraderError(Exception):
    """Base error raised by the grader framework."""


class GraderTimeoutError(GraderError):
    """Raised when a grading command exceeds timeout_secs (infra_failure, plan2:D-44)."""


class GraderCleanupError(GraderError):
    """Raised when supervisor exit, output, or ECHILD cleanup cannot be confirmed."""


def _unique_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _strict_json_loads(text: str) -> Any:
    return json.loads(
        text,
        object_pairs_hook=_unique_json_pairs,
        parse_constant=lambda tok: (_ for _ in ()).throw(ValueError(f"bad JSON constant: {tok}")),
    )


def validate_answer_file(raw: bytes) -> list[str]:
    """Validate answer.txt bytes against rsia.answer_task.v1 rules (plan2:D-97)."""
    if not raw:
        return ["answer file is empty"]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return [f"answer file is not valid UTF-8: {exc}"]
    if not text.endswith("\n"):
        return ["answer file must end with LF"]
    if "\r" in text:
        return ["answer file must use LF, not CRLF/CR"]

    lines = text[:-1].split("\n")
    defects: list[str] = []
    if not (1 <= len(lines) <= MAX_ANSWER_LINES):
        defects.append(
            f"answer file must have 1..{MAX_ANSWER_LINES} lines, got {len(lines)}"
        )
    for idx, line in enumerate(lines, 1):
        encoded = line.encode("utf-8")
        if not (1 <= len(encoded) <= MAX_ANSWER_LINE_BYTES):
            defects.append(
                f"line {idx}: byte length must be 1..{MAX_ANSWER_LINE_BYTES}, got {len(encoded)}"
            )
            continue
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in line):
            defects.append(f"line {idx}: contains control character")
        if line[0] in ASCII_WS or line[-1] in ASCII_WS:
            defects.append(f"line {idx}: leading or trailing ASCII whitespace forbidden")
    return defects


def compare_final_line_exact(outputs: Sequence[str], answer_file_utf8: str) -> int:
    """Score response text blocks using final_line_exact.v1 (plan2:D-97).

    Returns 1 if the trimmed suffix of the last line starting with ``ANSWER:``
    matches any accepted answer line byte-for-byte, otherwise 0.
    """
    raw_answer = answer_file_utf8.encode("utf-8")
    defects = validate_answer_file(raw_answer)
    if defects:
        raise ValueError(f"invalid answer file: {'; '.join(defects)}")
    accepted_bytes = {line.encode("utf-8") for line in answer_file_utf8[:-1].split("\n")}

    joined = "".join(outputs)
    lines = joined.split("\n")
    last_answer: str | None = None
    for raw_line in lines:
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        if line.startswith(ANSWER_PREFIX):
            last_answer = line[len(ANSWER_PREFIX) :]
    if last_answer is None:
        return 0
    candidate = last_answer.strip(ASCII_WS).encode("utf-8")
    return 1 if candidate in accepted_bytes else 0


def validate_answer_task_meta(meta: Any) -> list[str]:
    """Validate rsia.answer_task.v1 task metadata against answer-task.schema.json (plan2:D-80, plan2:D-97)."""
    if not isinstance(meta, Mapping):
        return ["meta must be a JSON object"]
    if set(meta) != _ANSWER_TASK_META_KEYS:
        return [f"meta keys must be exactly {sorted(_ANSWER_TASK_META_KEYS)}"]
    defects: list[str] = []
    if meta["schema"] != ANSWER_TASK_SCHEMA:
        defects.append(f"schema must be {ANSWER_TASK_SCHEMA!r}")
    for key in ("cluster_id", "subtask_id"):
        if type(meta[key]) is not str:
            defects.append(f"{key} must be a string")
    for key in ("repo_url", "author", "reviewer"):
        if type(meta[key]) is not str or not meta[key].strip():
            defects.append(f"{key} must be a non-empty string")
    order = meta["order"]
    if type(order) is not int or not (1 <= order <= 3):
        defects.append("order must be integer 1..3")
    if type(meta["base_commit"]) is not str or _HEX40_RE.fullmatch(meta["base_commit"]) is None:
        defects.append("base_commit must be 40-char lowercase hex")
    for key in ("prompt_sha256", "solution_sha256"):
        if type(meta[key]) is not str or _HEX64_RE.fullmatch(meta[key]) is None:
            defects.append(f"{key} must be 64-char lowercase hex")
    if meta["hidden_tests_sha256"] != EMPTY_SHA256:
        defects.append(f"hidden_tests_sha256 must be empty-file digest {EMPTY_SHA256}")
    if meta["compare"] != COMPARE_FINAL_LINE_EXACT:
        defects.append(f"compare must be {COMPARE_FINAL_LINE_EXACT!r}")
    for key in ("author_minutes", "review_minutes"):
        val = meta[key]
        if type(val) is not int or val < 0:
            defects.append(f"{key} must be a non-negative integer")
    return defects


@dataclass(frozen=True)
class GradeOutcome:
    passed: bool
    returncode: int
    duration_ms: int
    rejected_reason: str = ""
    skipped_entries: int = 0
    spawn_errno_name: str = ""


def _ensure_dir_rwx(fd: int) -> None:
    st = os.fstat(fd)
    mode = stat.S_IMODE(st.st_mode)
    if (mode & 0o700) != 0o700:
        os.fchmod(fd, mode | 0o700)


def _rmtree_iterative(root: Path) -> None:
    """Remove any file, symlink, or arbitrarily deep directory tree using O(1) fds, O(N) time, and zero recursion."""
    try:
        st = os.lstat(root)
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(st.st_mode):
        os.unlink(root)
        return

    try:
        cur_fd = os.open(
            os.fsencode(str(root)), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        )
    except PermissionError:
        os.chmod(root, 0o700)
        cur_fd = os.open(
            os.fsencode(str(root)), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        )

    # Each frame is (dir_name_in_parent_or_None_for_root, pending_child_names).
    # List every directory exactly once on entry so wide trees delete in O(N) time.
    try:
        _ensure_dir_rwx(cur_fd)
        frames: list[tuple[str | None, list[str]]] = [(None, os.listdir(cur_fd))]
        while frames:
            dir_name, pending = frames[-1]
            if not pending:
                frames.pop()
                if dir_name is None:
                    os.close(cur_fd)
                    cur_fd = -1
                    os.rmdir(root)
                    return
                parent_fd = os.open("..", os.O_RDONLY | os.O_DIRECTORY, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = parent_fd
                try:
                    os.rmdir(dir_name, dir_fd=cur_fd)
                except PermissionError:
                    os.fchmod(cur_fd, 0o700)
                    os.rmdir(dir_name, dir_fd=cur_fd)
                continue

            name = pending.pop()
            est = os.stat(name, dir_fd=cur_fd, follow_symlinks=False)
            if stat.S_ISDIR(est.st_mode):
                try:
                    child_fd = os.open(
                        name,
                        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                        dir_fd=cur_fd,
                    )
                except PermissionError:
                    os.chmod(name, 0o700, dir_fd=cur_fd)
                    child_fd = os.open(
                        name,
                        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                        dir_fd=cur_fd,
                    )
                os.close(cur_fd)
                cur_fd = child_fd
                _ensure_dir_rwx(cur_fd)
                frames.append((name, os.listdir(cur_fd)))
            else:
                try:
                    os.unlink(name, dir_fd=cur_fd)
                except PermissionError:
                    os.fchmod(cur_fd, 0o700)
                    os.unlink(name, dir_fd=cur_fd)
    finally:
        if cur_fd >= 0:
            os.close(cur_fd)


def _clean_grader_env(tmp_root: Path, extra_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Build a minimal isolated grader environment with fresh temp HOME and XDG_* dirs."""
    grader_home = tmp_root / "grader-home"
    xdg_config = grader_home / ".config"
    xdg_cache = grader_home / ".cache"
    xdg_data = grader_home / ".local" / "share"
    grader_tmp = tmp_root / "grader-tmp"
    for d in (grader_home, xdg_config, xdg_cache, xdg_data, grader_tmp):
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(grader_home, 0o700)

    env: dict[str, str] = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": str(grader_home),
        "XDG_CONFIG_HOME": str(xdg_config),
        "XDG_CACHE_HOME": str(xdg_cache),
        "XDG_DATA_HOME": str(xdg_data),
        "TMPDIR": str(grader_tmp),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
    }
    if extra_env:
        locked = frozenset(
            {
                "HOME",
                "XDG_CONFIG_HOME",
                "XDG_CACHE_HOME",
                "XDG_DATA_HOME",
                "TMPDIR",
            }
        )
        for k, v in extra_env.items():
            if k in locked:
                raise ValueError(f"extra_env cannot override isolated grader key: {k!r}")
            env[k] = v
    return env


def _collect_trusted_hidden_files(
    *,
    hidden_test_file: Path | None,
    hidden_tests_dir: Path | None,
) -> list[tuple[PurePosixPath, Path]]:
    """Validate and collect trusted hidden test files iteratively; forbid dual forms, symlinks, and .git."""
    if hidden_test_file is not None and hidden_tests_dir is not None:
        raise GraderError("hidden_test_file and hidden_tests_dir cannot both be provided")

    collected: list[tuple[PurePosixPath, Path]] = []
    if hidden_test_file is not None:
        try:
            st = os.lstat(hidden_test_file)
        except OSError as exc:
            raise GraderError(f"hidden_test_file unreadable: {hidden_test_file}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise GraderError(f"hidden_test_file must be a regular non-symlink file: {hidden_test_file}")
        if hidden_test_file.name == ".git":
            raise GraderError("hidden test path may not target '.git'")
        collected.append((PurePosixPath(hidden_test_file.name), hidden_test_file))
        return collected

    if hidden_tests_dir is not None:
        try:
            st_root = os.lstat(hidden_tests_dir)
        except OSError as exc:
            raise GraderError(f"hidden_tests_dir unreadable: {hidden_tests_dir}: {exc}") from exc
        if stat.S_ISLNK(st_root.st_mode) or not stat.S_ISDIR(st_root.st_mode):
            raise GraderError(
                f"hidden_tests_dir must be a real non-symlink directory: {hidden_tests_dir}"
            )
        stack: list[tuple[Path, PurePosixPath]] = [(hidden_tests_dir, PurePosixPath("."))]
        while stack:
            cur_dir, rel_dir = stack.pop()
            try:
                entries = sorted(os.scandir(cur_dir), key=lambda e: e.name)
            except OSError as exc:
                raise GraderError(f"cannot scan hidden_tests_dir {cur_dir}: {exc}") from exc
            for entry in entries:
                name = entry.name
                rel = PurePosixPath(name) if rel_dir == PurePosixPath(".") else rel_dir / name
                if rel.parts[0] == ".git":
                    raise GraderError(f"hidden test path may not target '.git': {rel.as_posix()!r}")
                entry_path = Path(entry.path)
                est = os.lstat(entry_path)
                if stat.S_ISLNK(est.st_mode):
                    raise GraderError(f"symlink forbidden inside hidden_tests_dir: {entry_path}")
                if stat.S_ISDIR(est.st_mode):
                    stack.append((entry_path, rel))
                elif stat.S_ISREG(est.st_mode):
                    collected.append((rel, entry_path))
                else:
                    raise GraderError(f"non-regular file forbidden inside hidden_tests_dir: {entry_path}")
    collected.sort(key=lambda item: item[0].as_posix())
    return collected


def _compute_protected_sets(
    hidden_files: Sequence[tuple[PurePosixPath, Path]],
) -> tuple[set[PurePosixPath], set[PurePosixPath]]:
    """Return (P, ancestors_to_P) where P is the set of non-root hidden-test parent dirs."""
    protected_dirs: set[PurePosixPath] = set()
    for rel_path, _ in hidden_files:
        parent = rel_path.parent
        if parent != PurePosixPath("."):
            protected_dirs.add(parent)
    ancestors_to_p: set[PurePosixPath] = set()
    for p_dir in protected_dirs:
        cur = p_dir.parent
        while cur != PurePosixPath("."):
            if cur not in protected_dirs:
                ancestors_to_p.add(cur)
            cur = cur.parent
    return protected_dirs, ancestors_to_p


def _prepare_protected_dirs_in_baseline(
    grade_dir: Path,
    protected_dirs: set[PurePosixPath],
    ancestors_to_p: set[PurePosixPath],
) -> None:
    """Ensure every dir in P and its ancestor chain is a real directory in baseline work/."""
    all_needed = sorted(
        protected_dirs | ancestors_to_p,
        key=lambda p: (len(p.parts), p.as_posix()),
    )
    for rel_dir in all_needed:
        target = grade_dir / rel_dir
        try:
            st = os.lstat(target)
        except FileNotFoundError:
            os.mkdir(target, 0o755)
        else:
            if not stat.S_ISDIR(st.st_mode):
                raise GraderError(
                    f"baseline contains non-directory at protected hidden-test path: {rel_dir.as_posix()!r}"
                )


def _clear_unprotected_baseline(
    grade_dir: Path,
    protected_dirs: set[PurePosixPath],
    ancestors_to_p: set[PurePosixPath],
) -> None:
    """Delete everything in work/ except .git, P (and its contents), and ancestor dir shells."""
    queue: list[PurePosixPath] = [PurePosixPath(".")]
    while queue:
        rel_dir = queue.pop()
        cur_dir = grade_dir if rel_dir == PurePosixPath(".") else grade_dir / rel_dir
        for entry in list(os.scandir(cur_dir)):
            name = entry.name
            rel = PurePosixPath(name) if rel_dir == PurePosixPath(".") else rel_dir / name
            if rel_dir == PurePosixPath(".") and name == ".git":
                continue
            if rel in protected_dirs:
                continue
            if rel in ancestors_to_p:
                queue.append(rel)
                continue
            _rmtree_iterative(cur_dir / name)


def _resolve_in_tree_symlink_target(
    raw_target: str,
    *,
    rel_parent: PurePosixPath,
    orig_raw_norm: str,
    orig_real_norm: str,
) -> str | None:
    """Compute a normalized relative symlink target strictly inside the grading tree, or None if escaping."""
    if not raw_target or "\x00" in raw_target:
        return None
    if os.path.isabs(raw_target):
        norm_target = os.path.normpath(raw_target)
        rel_from_root: str | None = None
        for base_norm in (orig_raw_norm, orig_real_norm):
            if norm_target == base_norm:
                rel_from_root = "."
                break
            prefix = base_norm if base_norm.endswith("/") else base_norm + "/"
            if norm_target.startswith(prefix):
                candidate = os.path.relpath(norm_target, base_norm)
                if candidate != ".." and not candidate.startswith("../"):
                    rel_from_root = candidate
                    break
        if rel_from_root is None:
            return None
    else:
        parent_str = "" if rel_parent == PurePosixPath(".") else rel_parent.as_posix()
        joined = os.path.normpath(os.path.join(parent_str, raw_target))
        if joined == ".." or joined.startswith("../") or os.path.isabs(joined):
            return None
        rel_from_root = joined
    start_dir = "." if rel_parent == PurePosixPath(".") else rel_parent.as_posix()
    return os.path.relpath(rel_from_root, start_dir)


def _copy_submission_into_work(
    *,
    worktree_dir: Path,
    grade_dir: Path,
    protected_dirs: set[PurePosixPath],
    ancestors_to_p: set[PurePosixPath],
    max_copy_bytes: int,
    max_copy_entries: int,
    max_copy_depth: int = DEFAULT_MAX_COPY_DEPTH,
) -> tuple[str, int]:
    """Iteratively copy submission files into work/ via O(1) dir_fd cursor and O(depth) path stack.

    Returns ``(rejected_reason, skipped_entries)`` where ``rejected_reason`` is
    ``""``, ``"submission_not_a_directory"``, or ``"submission_too_large"``.
    Raises ``GraderError`` only on destination write/system failures.
    """
    try:
        wt_st = os.lstat(worktree_dir)
    except OSError:
        return "submission_not_a_directory", 0
    if not stat.S_ISDIR(wt_st.st_mode):
        return "submission_not_a_directory", 0

    orig_raw_norm = os.path.normpath(os.path.abspath(str(worktree_dir)))
    orig_real_norm = os.path.normpath(str(worktree_dir.resolve()))
    max_protected_depth = max(
        (len(p.parts) for p in protected_dirs | ancestors_to_p),
        default=0,
    )

    try:
        src_fd = os.open(
            os.fsencode(str(worktree_dir)),
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
        )
    except OSError:
        return "submission_not_a_directory", 0

    dst_fd = -1
    total_bytes = 0
    total_entries = 0
    skipped_entries = 0
    try:
        try:
            dst_fd = os.open(
                os.fsencode(str(grade_dir)),
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
            )
        except OSError as exc:
            raise GraderError(f"cannot open grading work directory: {exc}") from exc

        try:
            root_names = list(reversed(sorted(os.listdir(src_fd))))
        except OSError:
            return "", 1

        # O(depth) segment stack + pending child name stacks corresponding to current (src_fd, dst_fd).
        path_parts: list[str] = []
        frames: list[list[str]] = [root_names]

        while frames:
            pending = frames[-1]
            if not pending:
                frames.pop()
                if frames:
                    path_parts.pop()
                    try:
                        parent_src = os.open("..", os.O_RDONLY | os.O_DIRECTORY, dir_fd=src_fd)
                    except OSError as exc:
                        raise GraderError(f"failed stepping up submission directory: {exc}") from exc
                    os.close(src_fd)
                    src_fd = parent_src
                    try:
                        parent_dst = os.open("..", os.O_RDONLY | os.O_DIRECTORY, dir_fd=dst_fd)
                    except OSError as exc:
                        raise GraderError(f"failed stepping up grading directory: {exc}") from exc
                    os.close(dst_fd)
                    dst_fd = parent_dst
                continue

            name = pending.pop()

            # Never copy or descend into submission root .git (dir, file, or symlink).
            if not path_parts and name == ".git":
                continue

            rel: PurePosixPath | None = None
            if len(path_parts) + 1 <= max_protected_depth:
                rel = PurePosixPath(*path_parts, name) if path_parts else PurePosixPath(name)
                # Never copy or descend into protected hidden-test parent directories.
                if rel in protected_dirs:
                    continue

            try:
                st = os.stat(name, dir_fd=src_fd, follow_symlinks=False)
            except OSError:
                skipped_entries += 1
                continue

            mode = st.st_mode

            # Ancestor path leading to a protected dir: reuse real dir, ignore non-dir.
            if rel is not None and rel in ancestors_to_p:
                if not stat.S_ISDIR(mode):
                    continue
                if len(path_parts) + 1 > max_copy_depth:
                    return "submission_too_large", skipped_entries
                total_entries += 1
                if total_entries > max_copy_entries:
                    return "submission_too_large", skipped_entries
                child_src = -1
                try:
                    child_src = os.open(
                        name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=src_fd
                    )
                    os.stat(".", dir_fd=child_src)
                    os.stat("..", dir_fd=child_src)
                    child_names = list(reversed(sorted(os.listdir(child_src))))
                except OSError:
                    if child_src >= 0:
                        os.close(child_src)
                    skipped_entries += 1
                    continue
                try:
                    child_dst = os.open(
                        name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dst_fd
                    )
                except OSError as exc:
                    os.close(child_src)
                    raise GraderError(f"cannot open protected ancestor dir {rel}: {exc}") from exc
                os.close(src_fd)
                os.close(dst_fd)
                src_fd = child_src
                dst_fd = child_dst
                path_parts.append(name)
                frames.append(child_names)
                continue

            total_entries += 1
            if total_entries > max_copy_entries:
                return "submission_too_large", skipped_entries

            if stat.S_ISDIR(mode):
                if len(path_parts) + 1 > max_copy_depth:
                    return "submission_too_large", skipped_entries
                child_src = -1
                try:
                    child_src = os.open(
                        name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=src_fd
                    )
                    os.stat(".", dir_fd=child_src)
                    os.stat("..", dir_fd=child_src)
                    child_names = list(reversed(sorted(os.listdir(child_src))))
                except OSError:
                    if child_src >= 0:
                        os.close(child_src)
                    skipped_entries += 1
                    continue
                try:
                    os.mkdir(name, 0o755, dir_fd=dst_fd)
                    os.chmod(name, 0o755, dir_fd=dst_fd)
                    child_dst = os.open(
                        name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dst_fd
                    )
                except OSError as exc:
                    os.close(child_src)
                    rel_str = "/".join((*path_parts, name))
                    raise GraderError(f"cannot create grading directory {rel_str}: {exc}") from exc
                os.close(src_fd)
                os.close(dst_fd)
                src_fd = child_src
                dst_fd = child_dst
                path_parts.append(name)
                frames.append(child_names)
            elif stat.S_ISREG(mode):
                in_fd = -1
                out_fd = -1
                try:
                    in_fd = os.open(
                        name,
                        os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0),
                        dir_fd=src_fd,
                    )
                    fst = os.fstat(in_fd)
                except OSError:
                    if in_fd >= 0:
                        os.close(in_fd)
                    skipped_entries += 1
                    continue
                if not stat.S_ISREG(fst.st_mode):
                    os.close(in_fd)
                    skipped_entries += 1
                    continue

                dst_mode = 0o755 if (stat.S_IMODE(fst.st_mode) & stat.S_IXUSR) else 0o644
                try:
                    out_fd = os.open(
                        name,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                        dst_mode,
                        dir_fd=dst_fd,
                    )
                except OSError as exc:
                    os.close(in_fd)
                    rel_str = "/".join((*path_parts, name))
                    raise GraderError(f"cannot create grading file {rel_str}: {exc}") from exc

                try:
                    src_read_failed = False
                    while True:
                        try:
                            chunk = os.read(in_fd, _COPY_CHUNK_BYTES)
                        except OSError:
                            src_read_failed = True
                            break
                        if not chunk:
                            break
                        total_bytes += len(chunk)
                        if total_bytes > max_copy_bytes:
                            return "submission_too_large", skipped_entries
                        view = memoryview(chunk)
                        while view:
                            try:
                                written = os.write(out_fd, view)
                            except OSError as exc:
                                rel_str = "/".join((*path_parts, name))
                                raise GraderError(f"failed writing grading file {rel_str}: {exc}") from exc
                            if written <= 0:
                                rel_str = "/".join((*path_parts, name))
                                raise GraderError(f"short write copying grading file {rel_str}")
                            view = view[written:]
                    if src_read_failed:
                        os.close(out_fd)
                        out_fd = -1
                        try:
                            os.unlink(name, dir_fd=dst_fd)
                        except OSError:
                            pass
                        skipped_entries += 1
                        continue
                    try:
                        os.fchmod(out_fd, dst_mode)
                    except OSError as exc:
                        rel_str = "/".join((*path_parts, name))
                        raise GraderError(f"failed setting mode on grading file {rel_str}: {exc}") from exc
                finally:
                    if in_fd >= 0:
                        os.close(in_fd)
                    if out_fd >= 0:
                        os.close(out_fd)
            elif stat.S_ISLNK(mode):
                try:
                    raw_target = os.readlink(name, dir_fd=src_fd)
                except OSError:
                    skipped_entries += 1
                    continue
                rel_parent = PurePosixPath(*path_parts) if path_parts else PurePosixPath(".")
                rel_target = _resolve_in_tree_symlink_target(
                    raw_target,
                    rel_parent=rel_parent,
                    orig_raw_norm=orig_raw_norm,
                    orig_real_norm=orig_real_norm,
                )
                if rel_target is None:
                    skipped_entries += 1
                    continue
                try:
                    os.symlink(rel_target, name, dir_fd=dst_fd)
                except OSError as exc:
                    if exc.errno == errno.ENAMETOOLONG:
                        skipped_entries += 1
                        continue
                    rel_str = "/".join((*path_parts, name))
                    raise GraderError(f"cannot create grading symlink {rel_str}: {exc}") from exc
            else:
                # FIFO, socket, device node, etc.
                skipped_entries += 1
    finally:
        if src_fd >= 0:
            os.close(src_fd)
        if dst_fd >= 0:
            os.close(dst_fd)

    return "", skipped_entries


def _overlay_hidden_files(
    grade_dir: Path, hidden_files: Sequence[tuple[PurePosixPath, Path]]
) -> None:
    """Overlay every trusted hidden test file, removing any conflicting non-dir/target first."""
    for rel_path, src_file in hidden_files:
        cur = grade_dir
        for part in rel_path.parts[:-1]:
            cur = cur / part
            try:
                st = os.lstat(cur)
            except FileNotFoundError:
                os.mkdir(cur, 0o755)
            else:
                if not stat.S_ISDIR(st.st_mode):
                    os.unlink(cur)
                    os.mkdir(cur, 0o755)

        dst = cur / rel_path.name
        try:
            st_dst = os.lstat(dst)
        except FileNotFoundError:
            pass
        else:
            if stat.S_ISDIR(st_dst.st_mode):
                _rmtree_iterative(dst)
            else:
                os.unlink(dst)

        in_fd = -1
        out_fd = -1
        try:
            in_fd = os.open(
                os.fsencode(str(src_file)),
                os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0),
            )
            fst = os.fstat(in_fd)
            if not stat.S_ISREG(fst.st_mode):
                raise GraderError(f"hidden test source is not a regular file: {src_file}")
            dst_mode = 0o755 if (stat.S_IMODE(fst.st_mode) & stat.S_IXUSR) else 0o644
            out_fd = os.open(
                os.fsencode(str(dst)),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                dst_mode,
            )
            while True:
                chunk = os.read(in_fd, _COPY_CHUNK_BYTES)
                if not chunk:
                    break
                view = memoryview(chunk)
                while view:
                    written = os.write(out_fd, view)
                    if written <= 0:
                        raise GraderError(f"short write overlaying hidden test {rel_path}")
                    view = view[written:]
            os.fchmod(out_fd, dst_mode)
        except OSError as exc:
            raise GraderError(f"failed overlaying hidden test {rel_path}: {exc}") from exc
        finally:
            if in_fd >= 0:
                os.close(in_fd)
            if out_fd >= 0:
                os.close(out_fd)


def _parse_supervisor_result(returncode: int, stdout_bytes: bytes) -> dict[str, Any]:
    """Validate supervisor exit code and single-line JSON pipe output strictly."""
    if returncode != 0:
        raise GraderCleanupError(f"grader supervisor exited non-zero (rc={returncode})")
    if not stdout_bytes or b"\r" in stdout_bytes:
        raise GraderCleanupError("grader supervisor produced empty or CR-containing output")
    raw_lines = stdout_bytes.split(b"\n")
    if len(raw_lines) == 1 and raw_lines[0]:
        line_bytes = raw_lines[0]
    elif len(raw_lines) == 2 and raw_lines[0] and raw_lines[1] == b"":
        line_bytes = raw_lines[0]
    else:
        raise GraderCleanupError("grader supervisor output must be exactly one line")
    try:
        obj = _strict_json_loads(line_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise GraderCleanupError(f"grader supervisor output is not valid JSON: {exc}") from exc
    if not isinstance(obj, dict) or set(obj) not in (
        _SUPERVISOR_RESULT_KEYS,
        _SUPERVISOR_SPAWN_ERR_KEYS,
    ):
        raise GraderCleanupError("grader supervisor output keys do not match expected schema")
    if (
        type(obj["timed_out"]) is not bool
        or type(obj["returncode"]) is not int
        or type(obj["duration_ms"]) is not int
        or obj["duration_ms"] < 0
        or type(obj["cleanup_confirmed"]) is not bool
    ):
        raise GraderCleanupError("grader supervisor output field types are invalid")
    if "spawn_error" in obj:
        if (
            type(obj["spawn_errno"]) is not int
            or type(obj["spawn_error"]) is not str
            or not obj["spawn_error"]
            or obj["timed_out"]
        ):
            raise GraderCleanupError("grader supervisor spawn_error fields are invalid")
    if not obj["cleanup_confirmed"]:
        raise GraderCleanupError("grader supervisor did not confirm ECHILD descendant cleanup")
    return obj


def _is_in_tree_relative_command(cmd0: str) -> bool:
    """Return True iff argv[0] is a relative path containing '/' that stays inside the worktree."""
    if not cmd0 or os.path.isabs(cmd0) or "/" not in cmd0:
        return False
    norm = os.path.normpath(cmd0)
    return norm not in (".", "..") and not norm.startswith("../") and not os.path.isabs(norm)


def _run_supervisor_process(
    *,
    argv: Sequence[str],
    cwd: Path,
    env: Mapping[str, str],
    timeout_secs: float,
    cleanup_deadline_secs: float,
) -> dict[str, Any]:
    """Launch isolated supervisor (python -I -B -c), pass JSON spec via stdin, and parse stdout result."""
    outer_deadline = float(timeout_secs) + float(cleanup_deadline_secs) + float(_OUTER_GRACE_SECS)
    spec_bytes = json.dumps(
        {
            "argv": list(argv),
            "cwd": str(cwd),
            "env": dict(env),
            "timeout_secs": float(timeout_secs),
            "cleanup_deadline_secs": float(cleanup_deadline_secs),
        },
        separators=(",", ":"),
    ).encode("utf-8")
    sup_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    with subprocess.Popen(
        [sys.executable, "-I", "-B", "-c", _SUPERVISOR_SCRIPT],
        env=sup_env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    ) as sup_proc:
        try:
            sup_stdout, _ = sup_proc.communicate(input=spec_bytes, timeout=outer_deadline)
        except subprocess.TimeoutExpired as exc:
            try:
                os.killpg(sup_proc.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                sup_proc.kill()
            except OSError:
                pass
            try:
                sup_proc.wait(timeout=5.0)
            except Exception:
                pass
            raise GraderCleanupError(
                f"grader supervisor exceeded outer deadline ({outer_deadline:.1f}s); descendants unconfirmed"
            ) from exc
        sup_rc = int(sup_proc.returncode)
    return _parse_supervisor_result(sup_rc, sup_stdout)


def _verify_control_spawn_healthy(
    *,
    tmp_root: Path,
    cwd: Path,
    env: Mapping[str, str],
    timeout_secs: float,
    cleanup_deadline_secs: float,
) -> bool:
    """Machine-health check step 1:
      (a) run a no-op with the same Python interpreter via the same supervisor, AND
      (b) write an executable #!/bin/sh + exit 0 probe inside tmp_root (same filesystem
          as work/, strictly outside work/) and run it via the same supervisor so a
          noexec mount on the grading temp directory is detected as GraderError.
    GraderCleanupError propagates unchanged so runners halt subsequent arms.
    """
    try:
        ctrl_res = _run_supervisor_process(
            argv=[sys.executable, "-I", "-B", "-c", "pass"],
            cwd=cwd,
            env=env,
            timeout_secs=float(timeout_secs),
            cleanup_deadline_secs=float(cleanup_deadline_secs),
        )
    except GraderCleanupError:
        raise
    except (OSError, GraderError):
        return False
    if (
        "spawn_error" in ctrl_res
        or ctrl_res["timed_out"]
        or int(ctrl_res["returncode"]) != 0
    ):
        return False

    probe_path = tmp_root / ".rsia-exec-probe.sh"
    try:
        fd = os.open(
            os.fsencode(str(probe_path)),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o700,
        )
        try:
            os.write(fd, b"#!/bin/sh\nexit 0\n")
        finally:
            os.close(fd)
        os.chmod(probe_path, 0o700)
    except OSError:
        return False
    try:
        probe_res = _run_supervisor_process(
            argv=[str(probe_path)],
            cwd=cwd,
            env=env,
            timeout_secs=float(timeout_secs),
            cleanup_deadline_secs=float(cleanup_deadline_secs),
        )
    except GraderCleanupError:
        raise
    except (OSError, GraderError):
        return False
    finally:
        try:
            os.unlink(probe_path)
        except OSError:
            pass
    return (
        "spawn_error" not in probe_res
        and not probe_res["timed_out"]
        and int(probe_res["returncode"]) == 0
    )


def _verify_command_file_readable_no_eio(grade_dir: Path, cmd0: str) -> bool:
    """Machine-health check step 2: if cmd0 resolves to an in-tree regular file, read it end-to-end without EIO."""
    try:
        grade_root_real = Path(os.path.realpath(str(grade_dir), strict=True))
    except OSError:
        return False
    cmd_path = grade_dir / cmd0
    try:
        resolved_str = os.path.realpath(str(cmd_path), strict=True)
    except OSError as exc:
        if exc.errno == errno.EIO:
            return False
        if exc.errno in (
            errno.ENOENT,
            errno.ENOTDIR,
            errno.EACCES,
            errno.EPERM,
            errno.ELOOP,
            errno.ENAMETOOLONG,
        ):
            return True
        return False
    resolved_path = Path(resolved_str)
    try:
        resolved_path.relative_to(grade_root_real)
    except ValueError:
        return True
    try:
        st = os.lstat(resolved_path)
    except OSError as exc:
        if exc.errno == errno.EIO:
            return False
        if exc.errno in (
            errno.ENOENT,
            errno.ENOTDIR,
            errno.EACCES,
            errno.EPERM,
            errno.ELOOP,
            errno.ENAMETOOLONG,
        ):
            return True
        return False
    if not stat.S_ISREG(st.st_mode):
        return True
    try:
        fd = os.open(
            os.fsencode(str(resolved_path)),
            os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0),
        )
    except OSError as exc:
        if exc.errno == errno.EIO:
            return False
        if exc.errno in (
            errno.ENOENT,
            errno.ENOTDIR,
            errno.EACCES,
            errno.EPERM,
            errno.ELOOP,
            errno.ENAMETOOLONG,
        ):
            return True
        return False
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return True
        while True:
            chunk = os.read(fd, _COPY_CHUNK_BYTES)
            if not chunk:
                break
    except OSError as exc:
        if exc.errno == errno.EIO:
            return False
        return False
    finally:
        os.close(fd)
    return True


def grade_worktree_copy(
    *,
    repo_source: Path | str,
    base_commit: str,
    worktree_dir: Path,
    test_command: str | Sequence[str],
    timeout_secs: float = 600.0,
    hidden_test_file: Path | None = None,
    hidden_tests_dir: Path | None = None,
    extra_env: Mapping[str, str] | None = None,
    max_copy_bytes: int = DEFAULT_MAX_COPY_BYTES,
    max_copy_entries: int = DEFAULT_MAX_COPY_ENTRIES,
    max_copy_depth: int = DEFAULT_MAX_COPY_DEPTH,
    use_bwrap: bool = False,
    bwrap_path: Path | None = None,
    bwrap_extra_ro_paths: Sequence[Path] = (),
    bwrap_forbidden_paths: Sequence[Path] = (),
    bwrap_forbidden_ancestors: Sequence[Path] = (),
    bwrap_forbidden_path_tokens: Sequence[str] = (),
    bwrap_home_tmpfs_size_bytes: int | None = None,
    tmp_parent: Path | None = None,
) -> GradeOutcome:
    """Build a fresh baseline work/ tree, safely overlay submission and hidden tests, and run grader."""
    if type(use_bwrap) is not bool:
        raise ValueError("use_bwrap must be a bool")
    if (
        not isinstance(timeout_secs, (int, float))
        or isinstance(timeout_secs, bool)
        or not math.isfinite(timeout_secs)
        or timeout_secs <= 0
    ):
        raise ValueError("timeout_secs must be a finite positive number")
    if type(max_copy_bytes) is not int or max_copy_bytes <= 0:
        raise ValueError("max_copy_bytes must be a positive integer")
    if type(max_copy_entries) is not int or max_copy_entries <= 0:
        raise ValueError("max_copy_entries must be a positive integer")
    if type(max_copy_depth) is not int or max_copy_depth <= 0:
        raise ValueError("max_copy_depth must be a positive integer")
    if isinstance(test_command, str):
        argv = shlex.split(test_command)
    else:
        argv = list(test_command)
    if not argv or not all(type(arg) is str and bool(arg) for arg in argv):
        raise ValueError("test_command must be non-empty")
    if type(base_commit) is not str or _HEX40_RE.fullmatch(base_commit) is None:
        raise GraderError(f"invalid base_commit: {base_commit!r}")

    sb = _load_sandbox()
    try:
        sb._resolve_sandbox_repo_uri(repo_source)
    except sb.SandboxSetupError as exc:
        raise GraderError(f"invalid repo_source: {exc}") from exc

    hidden_files = _collect_trusted_hidden_files(
        hidden_test_file=hidden_test_file,
        hidden_tests_dir=hidden_tests_dir,
    )
    protected_dirs, ancestors_to_p = _compute_protected_sets(hidden_files)

    mkdtemp_dir: str | None = None
    if tmp_parent is not None:
        mkdtemp_dir = str(tmp_parent)
    elif use_bwrap and sys.platform.startswith("linux") and os.path.isdir("/tmp"):
        mkdtemp_dir = "/tmp"
    tmp_root = Path(tempfile.mkdtemp(prefix="rsia-grade-", dir=mkdtemp_dir))
    cleanup_err: GraderCleanupError | None = None
    try:
        # Build fresh baseline work/ from trusted (repo_source, base_commit) via shared helper.
        grade_dir = tmp_root / "work"
        try:
            sb.checkout_single_commit_worktree(repo_source, grade_dir, base_commit)
        except sb.SandboxSetupError as exc:
            raise GraderError(f"failed to build baseline grading tree: {exc}") from exc

        # Ensure protected hidden-test parent dirs and their ancestors are real dirs in baseline.
        _prepare_protected_dirs_in_baseline(grade_dir, protected_dirs, ancestors_to_p)

        # Clear everything in work/ except .git, protected dirs (and contents), and ancestor dir shells.
        _clear_unprotected_baseline(grade_dir, protected_dirs, ancestors_to_p)

        # Iteratively copy submission files and regenerate in-tree relative symlinks.
        rejected_reason, skipped_entries = _copy_submission_into_work(
            worktree_dir=worktree_dir,
            grade_dir=grade_dir,
            protected_dirs=protected_dirs,
            ancestors_to_p=ancestors_to_p,
            max_copy_bytes=max_copy_bytes,
            max_copy_entries=max_copy_entries,
            max_copy_depth=max_copy_depth,
        )
        if rejected_reason:
            return GradeOutcome(
                passed=False,
                returncode=-1,
                duration_ms=0,
                rejected_reason=rejected_reason,
                skipped_entries=skipped_entries,
            )

        # Overlay trusted hidden tests (removing conflicting targets, O_EXCL|O_NOFOLLOW).
        _overlay_hidden_files(grade_dir, hidden_files)

        cleanup_deadline = float(SUPERVISOR_CLEANUP_DEADLINE_SECS)
        if use_bwrap:
            bi = _load_bwrap_isolation()
            forbidden_list: list[Path] = [Path(p) for p in bwrap_forbidden_paths]
            forbidden_list.append(Path(worktree_dir))
            if hidden_test_file is not None:
                forbidden_list.append(Path(hidden_test_file))
            if hidden_tests_dir is not None:
                forbidden_list.append(Path(hidden_tests_dir))
            if isinstance(repo_source, Path) or (
                isinstance(repo_source, str) and "://" not in repo_source
            ):
                forbidden_list.append(Path(repo_source))
            dedup_forbidden: list[Path] = []
            seen_forb: set[Path] = set()
            for fp in forbidden_list:
                if fp not in seen_forb:
                    seen_forb.add(fp)
                    dedup_forbidden.append(fp)
            home_size = (
                bwrap_home_tmpfs_size_bytes
                if bwrap_home_tmpfs_size_bytes is not None
                else bi.DEFAULT_TMPFS_HOME_SIZE_BYTES
            )
            try:
                bwrap_cfg = bi.BwrapSandboxConfig(
                    worktree_dir=grade_dir,
                    home_dir=None,
                    proxy_port=None,
                    arm_port=None,
                    bwrap_path=(
                        Path(bwrap_path)
                        if bwrap_path is not None
                        else bi.DEFAULT_BWRAP_PATH
                    ),
                    sock_dir=None,
                    ro_bind_paths=tuple(Path(p) for p in bwrap_extra_ro_paths),
                    forbidden_paths=tuple(dedup_forbidden),
                    forbidden_ancestors=tuple(Path(p) for p in bwrap_forbidden_ancestors),
                    forbidden_path_tokens=tuple(bwrap_forbidden_path_tokens),
                    env=extra_env,
                    timeout_secs=float(timeout_secs),
                    cleanup_deadline_secs=cleanup_deadline,
                    enable_network_bridge=False,
                    home_tmpfs_size_bytes=home_size,
                    allow_workspace_command=True,
                    discard_output=True,
                )
                run_res = bi.run_in_bwrap_sandbox(bwrap_cfg, argv)
            except bi.BwrapCleanupError as exc:
                raise GraderCleanupError(f"bwrap grader cleanup unconfirmed: {exc}") from exc
            except bi.BwrapTimeoutError as exc:
                raise GraderTimeoutError(f"grader timed out after {timeout_secs}s: {exc}") from exc
            except bi.BwrapCommandSpawnError as exc:
                spawn_errno = int(exc.spawn_errno)
                errno_name = errno.errorcode.get(spawn_errno, f"ERRNO_{spawn_errno}")
                if (
                    _is_in_tree_relative_command(argv[0])
                    and spawn_errno > 0
                    and spawn_errno not in HOST_RESOURCE_SPAWN_ERRNOS
                ):
                    bwrap_ctrl_ok = False
                    try:
                        ctrl_py = bi.resolve_sandbox_executable(Path(sys.executable))
                        ctrl_run = bi.run_in_bwrap_sandbox(
                            bwrap_cfg,
                            [ctrl_py, "-I", "-B", "-c", "pass"],
                        )
                        bwrap_ctrl_ok = int(ctrl_run.returncode) == 0
                    except bi.BwrapCleanupError as c_exc:
                        raise GraderCleanupError(
                            f"bwrap grader control cleanup unconfirmed: {c_exc}"
                        ) from c_exc
                    except (bi.BwrapIsolationError, bi.BwrapTimeoutError, OSError):
                        bwrap_ctrl_ok = False
                    grader_env = _clean_grader_env(tmp_root, None)
                    if (
                        bwrap_ctrl_ok
                        and _verify_control_spawn_healthy(
                            tmp_root=tmp_root,
                            cwd=grade_dir,
                            env=grader_env,
                            timeout_secs=float(timeout_secs),
                            cleanup_deadline_secs=cleanup_deadline,
                        )
                        and _verify_command_file_readable_no_eio(grade_dir, argv[0])
                    ):
                        rc = 127 if spawn_errno in (errno.ENOENT, errno.ENOTDIR) else 126
                        return GradeOutcome(
                            passed=False,
                            returncode=rc,
                            duration_ms=int(exc.duration_ms),
                            rejected_reason="",
                            skipped_entries=skipped_entries,
                            spawn_errno_name=errno_name,
                        )
                raise GraderError(
                    f"failed to start test command {argv[0]!r} in bwrap ({errno_name}): {exc.spawn_error}"
                ) from exc
            except bi.BwrapIsolationError as exc:
                raise GraderError(f"bwrap grader isolation failed: {exc}") from exc
            rc = int(run_res.returncode)
            return GradeOutcome(
                passed=(rc == 0),
                returncode=rc,
                duration_ms=int(run_res.duration_ms),
                rejected_reason="",
                skipped_entries=skipped_entries,
            )

        grader_env = _clean_grader_env(tmp_root, extra_env)
        res = _run_supervisor_process(
            argv=argv,
            cwd=grade_dir,
            env=grader_env,
            timeout_secs=float(timeout_secs),
            cleanup_deadline_secs=cleanup_deadline,
        )
        if "spawn_error" in res:
            spawn_errno = int(res["spawn_errno"])
            errno_name = errno.errorcode.get(spawn_errno, f"ERRNO_{spawn_errno}")
            if (
                _is_in_tree_relative_command(argv[0])
                and spawn_errno > 0
                and spawn_errno not in HOST_RESOURCE_SPAWN_ERRNOS
                and _verify_control_spawn_healthy(
                    tmp_root=tmp_root,
                    cwd=grade_dir,
                    env=grader_env,
                    timeout_secs=float(timeout_secs),
                    cleanup_deadline_secs=cleanup_deadline,
                )
                and _verify_command_file_readable_no_eio(grade_dir, argv[0])
            ):
                rc = 127 if spawn_errno in (errno.ENOENT, errno.ENOTDIR) else 126
                return GradeOutcome(
                    passed=False,
                    returncode=rc,
                    duration_ms=int(res["duration_ms"]),
                    rejected_reason="",
                    skipped_entries=skipped_entries,
                    spawn_errno_name=errno_name,
                )
            raise GraderError(
                f"failed to start test command {argv[0]!r} ({errno_name}): {res['spawn_error']}"
            )
        if res["timed_out"]:
            raise GraderTimeoutError(f"grader timed out after {timeout_secs}s")
        rc = int(res["returncode"])
        return GradeOutcome(
            passed=(rc == 0),
            returncode=rc,
            duration_ms=int(res["duration_ms"]),
            rejected_reason="",
            skipped_entries=skipped_entries,
        )
    except GraderCleanupError as exc:
        cleanup_err = exc
        raise
    finally:
        # Iteratively delete the entire grading temp dir on every exit path.
        rmtree_err_msg: str | None = None
        try:
            _rmtree_iterative(tmp_root)
        except OSError as cleanup_exc:
            rmtree_err_msg = f"failed to remove grader temp directory {tmp_root}: {cleanup_exc}"
        else:
            if tmp_root.exists() or tmp_root.is_symlink():
                rmtree_err_msg = f"grader temp directory still exists after cleanup: {tmp_root}"
        if rmtree_err_msg is not None:
            if cleanup_err is not None:
                raise GraderCleanupError(f"{cleanup_err}; {rmtree_err_msg}") from cleanup_err
            raise GraderError(rmtree_err_msg)
