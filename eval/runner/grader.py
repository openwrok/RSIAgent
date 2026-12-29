"""Grader framework and final_line_exact.v1 answer comparator.

Provides:
  - Strict validation of answer files and rsia.answer_task.v1 task metadata,
    plus exact-byte answer scoring (final_line_exact.v1, plan2:D-80, plan2:D-97).
  - Isolated worktree-copy code grading that:
      * rewrites internal absolute symlinks into the copy and never follows or
        writes through symlinks targeting outside the worktree;
      * restores every directory containing hidden tests back to base_commit
        before overlaying hidden tests (unlinking any symlink targets);
      * runs inside a clean minimal environment with fresh temporary HOME and
        XDG_* directories (no inherited host environment);
      * supervises execution with bounded output files (never unbounded pipes)
        and full descendant termination (PR_SET_CHILD_SUBREAPER on Linux plus
        process-group/descendant SIGKILL on both timeout and normal exit),
        raising only GraderTimeoutError on timeout (infra_failure, plan2:D-44).

Python 3.12 standard library only. Covers plan2:D-44, plan2:D-80, plan2:D-97,
plan2:AM-44, and plan2:LC-02a.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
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
MAX_OUTPUT_FILE_BYTES = 8 * 1024 * 1024
_HEX40_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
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

_SUPERVISOR_SCRIPT = r"""
import ctypes, json, os, pathlib, resource, signal, subprocess, sys, time

spec_path = pathlib.Path(sys.argv[1])
result_path = pathlib.Path(sys.argv[2])
spec = json.loads(spec_path.read_text(encoding="utf-8"))

# Become a child subreaper on Linux so setsid() / double-fork orphans reparent to us!
if sys.platform.startswith("linux"):
    try:
        libc = ctypes.CDLL(None)
        libc.prctl(36, 1, 0, 0, 0)  # PR_SET_CHILD_SUBREAPER = 36
    except Exception:
        pass

def _list_descendants(root_pids):
    children = {}
    if sys.platform.startswith("linux") and os.path.isdir("/proc"):
        for name in os.listdir("/proc"):
            if not name.isdigit():
                continue
            pid = int(name)
            try:
                with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="ignore") as fh:
                    for ln in fh:
                        if ln.startswith("PPid:"):
                            ppid = int(ln.split(":", 1)[1].strip())
                            children.setdefault(ppid, []).append(pid)
                            break
            except OSError:
                continue
    else:
        try:
            ps_proc = subprocess.Popen(
                ["ps", "-eo", "pid=,ppid="],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            ps_pid = ps_proc.pid
            out, _ = ps_proc.communicate(timeout=5)
            for ln in out.splitlines():
                parts = ln.split()
                if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                    pid_v, ppid_v = int(parts[0]), int(parts[1])
                    if pid_v != ps_pid:
                        children.setdefault(ppid_v, []).append(pid_v)
        except Exception:
            pass
    found = set()
    stack = list(root_pids)
    while stack:
        cur = stack.pop()
        for ch in children.get(cur, ()):
            if ch not in found and ch != os.getpid():
                found.add(ch)
                stack.append(ch)
    return found

def _reap_nonblocking():
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
            if pid <= 0:
                break
        except ChildProcessError:
            break
        except OSError:
            break

def _kill_all_descendants(child_pid):
    my_pid = os.getpid()
    for _ in range(25):
        # 1) Enumerate descendants BEFORE killing child_pid so non-subreaper OSes
        #    cannot reparent grandchildren to pid 1 before we discover them.
        desc = _list_descendants([my_pid, child_pid])
        # 2) Freeze parent and descendants so none can fork while we kill.
        for pid in (child_pid, *desc):
            try:
                os.killpg(pid, signal.SIGSTOP)
            except OSError:
                pass
            try:
                os.kill(pid, signal.SIGSTOP)
            except OSError:
                pass
        desc |= _list_descendants([my_pid, child_pid, *desc])
        # 3) Kill all descendants (both their pgrp and pid) BEFORE child_pid.
        for dpid in desc:
            try:
                os.killpg(dpid, signal.SIGKILL)
            except OSError:
                pass
            try:
                os.kill(dpid, signal.SIGKILL)
            except OSError:
                pass
        try:
            os.killpg(child_pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            os.kill(child_pid, signal.SIGKILL)
        except OSError:
            pass
        _reap_nonblocking()
        if not desc:
            break
        time.sleep(0.02)

def _preexec_child():
    os.setsid()
    cap = int(spec["max_output_bytes"])
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
        if hard == resource.RLIM_INFINITY or hard > cap:
            resource.setrlimit(resource.RLIMIT_FSIZE, (cap, cap if hard == resource.RLIM_INFINITY else min(cap, hard)))
    except Exception:
        pass

start_ns = time.monotonic_ns()
timed_out = False
returncode = -1
cleaned = False
out_fd = os.open(spec["stdout_path"], os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
err_fd = os.open(spec["stderr_path"], os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
proc = None
try:
    proc = subprocess.Popen(
        spec["argv"],
        cwd=spec["cwd"],
        env=spec["env"],
        stdin=subprocess.DEVNULL,
        stdout=out_fd,
        stderr=err_fd,
        preexec_fn=_preexec_child,
    )
    os.close(out_fd)
    os.close(err_fd)
    out_fd = err_fd = -1
    try:
        returncode = int(proc.wait(timeout=float(spec["timeout_secs"])))
    except subprocess.TimeoutExpired:
        timed_out = True
    _kill_all_descendants(proc.pid)
    try:
        proc.wait(timeout=5)
    except Exception:
        pass
    cleaned = True
finally:
    if out_fd >= 0:
        os.close(out_fd)
    if err_fd >= 0:
        os.close(err_fd)
    if proc is not None and not cleaned:
        _kill_all_descendants(proc.pid)

elapsed_ms = (time.monotonic_ns() - start_ns) // 1_000_000
result_path.write_text(
    json.dumps({"timed_out": timed_out, "returncode": returncode, "duration_ms": int(elapsed_ms)}),
    encoding="utf-8",
)
"""


class GraderError(Exception):
    """Base error raised by the grader framework."""


class GraderTimeoutError(GraderError):
    """Raised when a grading command exceeds timeout_secs (infra_failure, plan2:D-44)."""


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


def _safe_git_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": "none",
        "GIT_NO_LAZY_FETCH": "1",
    }


def _rewrite_symlink_target(
    raw_target: str, *, orig_raw: Path, orig_resolved: Path, copy_resolved: Path
) -> str:
    """Rewrite absolute symlinks pointing inside worktree_dir into copy_resolved; never follow externals."""
    if not os.path.isabs(raw_target):
        return raw_target
    norm_target = Path(os.path.normpath(raw_target))
    for base in (orig_resolved, orig_raw):
        base_norm = Path(os.path.normpath(str(base)))
        try:
            rel = norm_target.relative_to(base_norm)
            return str(copy_resolved / rel)
        except ValueError:
            continue
    # Points outside original worktree: preserve verbatim as non-followed symlink (never read/write).
    return raw_target


def _copy_worktree_safely(worktree_dir: Path, grade_dir: Path) -> None:
    """Copy worktree_dir without following symlinks, rewriting internal absolute symlinks into copy."""
    orig_raw = worktree_dir
    orig_resolved = worktree_dir.resolve()
    grade_dir.mkdir(parents=False, exist_ok=False)
    copy_resolved = grade_dir.resolve()

    def _walk(src_dir: Path, dst_dir: Path) -> None:
        with os.scandir(src_dir) as it:
            for entry in it:
                src_path = Path(entry.path)
                dst_path = dst_dir / entry.name
                if entry.is_symlink():
                    raw_target = os.readlink(src_path)
                    new_target = _rewrite_symlink_target(
                        raw_target,
                        orig_raw=orig_raw,
                        orig_resolved=orig_resolved,
                        copy_resolved=copy_resolved,
                    )
                    os.symlink(new_target, dst_path)
                elif entry.is_dir(follow_symlinks=False):
                    dst_path.mkdir(parents=False, exist_ok=False)
                    _walk(src_path, dst_path)
                elif entry.is_file(follow_symlinks=False):
                    st = entry.stat(follow_symlinks=False)
                    in_fd = os.open(
                        os.fsencode(str(src_path)),
                        os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0),
                    )
                    try:
                        with os.fdopen(in_fd, "rb") as src_f:
                            in_fd = -1
                            data = src_f.read()
                    finally:
                        if in_fd >= 0:
                            os.close(in_fd)
                    mode = stat.S_IMODE(st.st_mode) & 0o777
                    out_fd = os.open(
                        os.fsencode(str(dst_path)),
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                        mode or 0o600,
                    )
                    try:
                        view = memoryview(data)
                        while view:
                            written = os.write(out_fd, view)
                            if written <= 0:
                                raise OSError("short write copying worktree file")
                            view = view[written:]
                    finally:
                        os.close(out_fd)
                    os.chmod(dst_path, mode or 0o600)

    _walk(worktree_dir, grade_dir)


def _reset_hidden_test_subdirs_to_base(
    grade_dir: Path,
    *,
    hidden_tests_dir: Path | None,
    base_commit: str | None,
) -> None:
    """Restore every directory receiving hidden tests back to base_commit (removing planted files)."""
    if hidden_tests_dir is None:
        return
    if hidden_tests_dir.is_symlink() or not hidden_tests_dir.is_dir():
        raise GraderError(f"hidden_tests_dir missing or not a directory: {hidden_tests_dir}")

    # Collect the exact non-root relative directories containing hidden test files (collapsed so
    # an ancestor dir covers its descendants without touching sibling production code directories).
    raw_dirs: set[Path] = set()
    for entry in hidden_tests_dir.rglob("*"):
        if entry.is_symlink():
            raise GraderError(f"symlink forbidden inside hidden_tests_dir: {entry}")
        if entry.is_file():
            rel_parent = entry.parent.relative_to(hidden_tests_dir)
            if rel_parent != Path("."):
                raw_dirs.add(rel_parent)
    if not raw_dirs:
        return
    collapsed_dirs: list[Path] = []
    for rel_dir in sorted(raw_dirs, key=lambda p: (len(p.parts), p.as_posix())):
        if not any(anc in rel_dir.parents for anc in collapsed_dirs):
            collapsed_dirs.append(rel_dir)
    top_subdirs = [d.as_posix() for d in collapsed_dirs]

    git_present = (grade_dir / ".git").exists()
    resolved_commit = base_commit
    if resolved_commit is not None:
        if type(resolved_commit) is not str or _HEX40_RE.fullmatch(resolved_commit) is None:
            raise GraderError(f"invalid base_commit for hidden-test directory reset: {resolved_commit!r}")
        if not git_present:
            raise GraderError("base_commit provided but worktree_dir has no .git directory")
    elif git_present:
        head_res = subprocess.run(
            ["git", "-C", str(grade_dir), "-c", "core.hooksPath=" + os.devnull, "rev-parse", "HEAD"],
            env=_safe_git_env(),
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        if head_res.returncode == 0 and _HEX40_RE.fullmatch(head_res.stdout.strip()):
            resolved_commit = head_res.stdout.strip()

    for sub in top_subdirs:
        target = grade_dir / sub
        if target.is_symlink() or target.is_file():
            target.unlink()
        elif target.is_dir():
            shutil.rmtree(target)
        if resolved_commit is not None:
            ls_res = subprocess.run(
                [
                    "git",
                    "-C",
                    str(grade_dir),
                    "-c",
                    "core.hooksPath=" + os.devnull,
                    "-c",
                    "core.fsmonitor=false",
                    "ls-tree",
                    "-z",
                    resolved_commit,
                    "--",
                    sub,
                ],
                env=_safe_git_env(),
                capture_output=True,
                check=False,
                timeout=30,
            )
            if ls_res.returncode != 0:
                raise GraderError(f"failed to inspect base_commit {resolved_commit} for {sub!r}")
            if ls_res.stdout.strip(b"\x00"):
                co_res = subprocess.run(
                    [
                        "git",
                        "-C",
                        str(grade_dir),
                        "-c",
                        "core.hooksPath=" + os.devnull,
                        "-c",
                        "core.fsmonitor=false",
                        "checkout",
                        resolved_commit,
                        "--",
                        sub,
                    ],
                    env=_safe_git_env(),
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=60,
                )
                if co_res.returncode != 0:
                    raise GraderError(
                        f"failed to restore hidden-test directory {sub!r} to {resolved_commit}: {co_res.stderr.strip()}"
                    )


def _safe_overlay_file(src: Path, dst: Path) -> None:
    if src.is_symlink() or not src.is_file():
        raise GraderError(f"hidden test source is not a regular file: {src}")
    if dst.is_symlink() or dst.is_file():
        dst.unlink()
    elif dst.is_dir():
        shutil.rmtree(dst)
    data = src.read_bytes()
    fd = os.open(
        os.fsencode(str(dst)),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write copying hidden test")
            view = view[written:]
    finally:
        os.close(fd)


def _safe_overlay_dir(src_dir: Path, dst_dir: Path) -> None:
    if src_dir.is_symlink() or not src_dir.is_dir():
        raise GraderError(f"hidden tests directory is not a real directory: {src_dir}")
    if dst_dir.is_symlink() or dst_dir.is_file():
        dst_dir.unlink()
    dst_dir.mkdir(parents=True, exist_ok=True)
    for entry in src_dir.iterdir():
        if entry.is_symlink():
            raise GraderError(f"symlink forbidden inside hidden_tests_dir: {entry}")
        target = dst_dir / entry.name
        if entry.is_dir():
            _safe_overlay_dir(entry, target)
        elif entry.is_file():
            _safe_overlay_file(entry, target)


def _copy_hidden_tests(
    dest_dir: Path,
    *,
    hidden_test_file: Path | None = None,
    hidden_tests_dir: Path | None = None,
) -> None:
    if hidden_test_file is not None:
        if hidden_test_file.is_symlink() or not hidden_test_file.is_file():
            raise GraderError(f"hidden_test_file missing or not regular: {hidden_test_file}")
        _safe_overlay_file(hidden_test_file, dest_dir / hidden_test_file.name)
    if hidden_tests_dir is not None:
        if hidden_tests_dir.is_symlink() or not hidden_tests_dir.is_dir():
            raise GraderError(f"hidden_tests_dir missing or not a directory: {hidden_tests_dir}")
        for entry in hidden_tests_dir.iterdir():
            if entry.is_symlink():
                raise GraderError(f"symlink forbidden inside hidden_tests_dir: {entry}")
            target = dest_dir / entry.name
            if entry.is_dir():
                _safe_overlay_dir(entry, target)
            elif entry.is_file():
                _safe_overlay_file(entry, target)


def grade_worktree_copy(
    *,
    worktree_dir: Path,
    test_command: str | Sequence[str],
    timeout_secs: float = 600.0,
    hidden_test_file: Path | None = None,
    hidden_tests_dir: Path | None = None,
    base_commit: str | None = None,
    extra_env: Mapping[str, str] | None = None,
) -> GradeOutcome:
    """Copy worktree_dir safely, reset hidden-test dirs to base_commit, overlay hidden tests, and run grader."""
    if not worktree_dir.is_dir():
        raise GraderError(f"worktree_dir does not exist: {worktree_dir}")
    if (
        not isinstance(timeout_secs, (int, float))
        or isinstance(timeout_secs, bool)
        or not math.isfinite(timeout_secs)
        or timeout_secs <= 0
    ):
        raise ValueError("timeout_secs must be a finite positive number")
    if isinstance(test_command, str):
        argv = shlex.split(test_command)
    else:
        argv = list(test_command)
    if not argv:
        raise ValueError("test_command must be non-empty")

    with tempfile.TemporaryDirectory(prefix="rsia-grade-") as tmp:
        tmp_root = Path(tmp)
        grade_dir = tmp_root / "work"
        _copy_worktree_safely(worktree_dir, grade_dir)
        _reset_hidden_test_subdirs_to_base(
            grade_dir,
            hidden_tests_dir=hidden_tests_dir,
            base_commit=base_commit,
        )
        _copy_hidden_tests(
            grade_dir,
            hidden_test_file=hidden_test_file,
            hidden_tests_dir=hidden_tests_dir,
        )

        grader_env = _clean_grader_env(tmp_root, extra_env)
        spec_path = tmp_root / "supervisor-spec.json"
        result_path = tmp_root / "supervisor-result.json"
        stdout_path = tmp_root / "grader.stdout"
        stderr_path = tmp_root / "grader.stderr"
        spec_path.write_text(
            json.dumps(
                {
                    "argv": argv,
                    "cwd": str(grade_dir),
                    "env": grader_env,
                    "timeout_secs": float(timeout_secs),
                    "stdout_path": str(stdout_path),
                    "stderr_path": str(stderr_path),
                    "max_output_bytes": MAX_OUTPUT_FILE_BYTES,
                }
            ),
            encoding="utf-8",
        )
        # Supervisor runs with bounded file outputs (no pipes!) and PR_SET_CHILD_SUBREAPER on Linux.
        sup_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        try:
            sup = subprocess.run(
                [sys.executable, "-B", "-c", _SUPERVISOR_SCRIPT, str(spec_path), str(result_path)],
                env=sup_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=float(timeout_secs) + 15.0,
            )
        except subprocess.TimeoutExpired as exc:
            raise GraderTimeoutError(f"grader timed out after {timeout_secs}s") from exc

        if not result_path.is_file():
            raise GraderError(f"grader supervisor exited without result (rc={sup.returncode})")
        res = json.loads(result_path.read_text(encoding="utf-8"))
        if res.get("timed_out"):
            raise GraderTimeoutError(f"grader timed out after {timeout_secs}s")
        rc = int(res["returncode"])
        return GradeOutcome(
            passed=(rc == 0),
            returncode=rc,
            duration_ms=int(res["duration_ms"]),
        )
