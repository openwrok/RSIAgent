"""Grader framework and final_line_exact.v1 answer comparator.

Provides:
  - Strict validation of answer files (rsia.answer_task.v1) and exact-byte
    answer scoring (final_line_exact.v1, plan2:D-80, plan2:D-97).
  - Isolated worktree-copy code grading with process-group timeout enforcement
    (GraderTimeoutError -> infra_failure, plan2:D-44) so grading never mutates
    the arm's worktree or leaks results back to the executor or memory module.

Python 3.12 standard library only. Covers plan2:D-44, plan2:D-80, plan2:D-97,
plan2:AM-44, and plan2:LC-02a.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import tempfile
import time
from typing import Any, Mapping, Sequence

COMPARE_FINAL_LINE_EXACT = "final_line_exact.v1"
ANSWER_TASK_SCHEMA = "rsia.answer_task.v1"
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
ANSWER_PREFIX = "ANSWER:"
# Exact 5 ASCII whitespace bytes (HT 0x09, LF 0x0A, FF 0x0C, CR 0x0D, SP 0x20); excludes VT 0x0B.
ASCII_WS = "\t\n\x0c\r "
MAX_ANSWER_LINES = 8
MAX_ANSWER_LINE_BYTES = 256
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
_SAFE_GRADER_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TERM")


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
        if type(meta[key]) is not str or not meta[key]:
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


def _clean_grader_env(extra_env: Mapping[str, str] | None = None) -> dict[str, str]:
    env: dict[str, str] = {}
    for key in _SAFE_GRADER_ENV_KEYS:
        if key in os.environ:
            env[key] = os.environ[key]
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra_env:
        env.update(extra_env)
    return env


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
    extra_env: Mapping[str, str] | None = None,
) -> GradeOutcome:
    """Copy worktree_dir to an isolated temp dir, overlay hidden tests, and run grader."""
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
        grade_dir = Path(tmp) / "work"
        shutil.copytree(worktree_dir, grade_dir, symlinks=True)
        _copy_hidden_tests(
            grade_dir,
            hidden_test_file=hidden_test_file,
            hidden_tests_dir=hidden_tests_dir,
        )
        start_ns = time.monotonic_ns()
        with subprocess.Popen(
            argv,
            cwd=grade_dir,
            env=_clean_grader_env(extra_env),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        ) as proc:
            try:
                proc.communicate(timeout=timeout_secs)
            except subprocess.TimeoutExpired as exc:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.communicate(timeout=10)
                raise GraderTimeoutError(
                    f"grader timed out after {timeout_secs}s"
                ) from exc
            elapsed_ms = (time.monotonic_ns() - start_ns) // 1_000_000
            return GradeOutcome(
                passed=(proc.returncode == 0),
                returncode=int(proc.returncode),
                duration_ms=int(elapsed_ms),
            )
