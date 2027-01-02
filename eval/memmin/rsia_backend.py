"""Real `rsia serve` and `rsia mcp` subprocess helpers for LC-02a backend verification.

Python 3.12 standard library only. Spawns the real compiled `rsia` binary with
strictly isolated data directories, single-identity empty SQLite databases,
loopback-only bindings, strict environment whitelisting, `rsia-v1.0.1-kernel`
build verification, SQLite run-ID persistence verification, no-env-proxy health
probes, and deterministic teardown.
"""
from __future__ import annotations

import atexit
import contextlib
import ctypes
import errno
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from dataclasses import dataclass
from typing import Any, Callable, Iterator, Mapping, Sequence
import urllib.error
import urllib.request
import zlib

_NO_ENV_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

# Strict whitelist of host environment variables permitted into child RSIA processes.
# Never inherit host HOME, USER, RSIA_*, proxy variables, or provider credentials.
ALLOWED_HOST_ENV_KEYS: frozenset[str] = frozenset(
    {
        "PATH",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TZ",
        "TMPDIR",
    }
)
DEFAULT_SAFE_PATH = "/usr/bin:/bin"

REQUIRED_KERNEL_TAG = "rsia-v1.0.1-kernel"
REQUIRED_KERNEL_COMMIT_SHA = "e96a11bf66333f7a8c9c839571ef38033e375813"
REQUIRED_KERNEL_CARGO_LOCK_SHA256 = (
    "471156a099a85f87b828a6bdd5dad4532c6be24ab05df576626d47561668195d"
)
REQUIRED_KERNEL_TOOLCHAIN_CHANNEL = "1.98.1"
REQUIRED_KERNEL_SCHEMA_MIGRATIONS: frozenset[str] = frozenset(
    {
        "0001_runtime.sql",
        "0002_revoke_graph.sql",
        "0004_replay_worlds.sql",
        "0005_root_budget.sql",
        "0006_revoke_cleanup.sql",
        "0007_formal_parent_kind.sql",
        "0008_root_stage_plan.sql",
    }
)
# SHA-256 of canonical sorted JSON mapping the 7 frozen rsia-v1.0.1-kernel
# migration filenames to their exact lowercase SHA-256 file digests.
REQUIRED_KERNEL_SCHEMA_BUNDLE_SHA256 = (
    "bbf9136bb07b3b524ddcd60bdd5455b8996f4671660d8181a4411ebcbcd2b6f0"
)
# Registered SHA-256 of the authoritative rsia-v1.0.1-kernel release binary.
# Intentionally left empty until a host binary digest is formally registered
# prior to first paid dispatch; while empty, paid entry MUST refuse.
REGISTERED_KERNEL_BINARY_SHA256 = ""
BACKEND_IDENTITY_REGISTERED_DIGEST = "registered_digest"
BACKEND_IDENTITY_BUILT_FROM_TAG = "built_from_tag"
BACKEND_IDENTITY_UNVERIFIED = "unverified"
_LOWER_HEX_CHARS = frozenset("0123456789abcdef")

# Per-process secret used to bind in-process TagBuildResult instances so no
# externally supplied proof file, CLI flag, or serialized payload is accepted
# for `built_from_tag`.
_PROCESS_TAG_BUILD_SECRET = secrets.token_bytes(32)
# Per-process secret used to bind live VerifiedKernelHandle instances minted
# exclusively by verify_registered_kernel_binary_for_paid_entry.
_PROCESS_KERNEL_HANDLE_SECRET = secrets.token_bytes(32)
_ELF_MAGIC = b"\x7fELF"
KERNEL_ATTEMPT_RECORD_NAME = "kernel_attempt.json"
KERNEL_ATTEMPT_RECORD_SCHEMA = "rsia.kernel_attempt_record.v1"
KERNEL_STAGE_DIR_PREFIX = "rsia-verified-kernel-"
_KERNEL_STAGE_INIT_PREFIX = "rsia-stage-init-"
_STAGE_OWNER_LOCK_NAME = ".owner.lock"
_PR_SET_PDEATHSIG = 1
_SOCKET_INODE_RE = re.compile(r"\Asocket:\[(\d+)\]\Z")
_RLOCK_TYPE = type(threading.RLock())
_ACTIVE_HANDLES_LOCK = threading.RLock()
_ACTIVE_KERNEL_HANDLES: set[Any] = set()
_ACTIVE_PREFLIGHT_RESOURCES: set[Any] = set()
_SIGNAL_CLEANUP_LOCK = threading.RLock()
_SIGNAL_CLEANUP_IN_PROGRESS = False
_LIBC_PRCTL_CACHE: Any = None
_LIBC_PRCTL_LOADED = False


class _ActivePreflightResource:
    """In-flight preflight staging/serve resources tracked for deterministic signal cleanup."""

    __slots__ = ("stage_dir", "staged_fd", "stage_lock_fd", "serve_proc", "tmp_dir")

    def __init__(
        self,
        *,
        stage_dir: Path | None = None,
        staged_fd: int | None = None,
        stage_lock_fd: int | None = None,
        serve_proc: Any | None = None,
        tmp_dir: Path | None = None,
    ) -> None:
        self.stage_dir = stage_dir
        self.staged_fd = staged_fd
        self.stage_lock_fd = stage_lock_fd
        self.serve_proc = serve_proc
        self.tmp_dir = tmp_dir

# Strictly allowlisted host keys passed to `cargo build` when compiling the
# pinned rsia-v1.0.1-kernel tag in a clean detached worktree. Never inherit
# RSIA_* (including RSIA_GIT_SHA), GIT_*, RUSTFLAGS, RUSTC_WRAPPER, proxies,
# or API keys.
_ALLOWED_TAG_BUILD_ENV_KEYS: frozenset[str] = frozenset(
    {
        "PATH",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TZ",
        "TMPDIR",
        "HOME",
        "USER",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "SDKROOT",
        "MACOSX_DEPLOYMENT_TARGET",
    }
)
_MAX_GIT_OBJECT_BYTES = 64 * 1024 * 1024
_MAX_GIT_BATCH_TOTAL_BYTES = 256 * 1024 * 1024
_TREE_MODE_NORMALIZE: Mapping[str, str] = {
    "40000": "040000",
    "100644": "100644",
    "100755": "100755",
    "120000": "120000",
    "160000": "160000",
}
_GIT_FILTER_ATTR_RE = re.compile(r"(?:^|\s)filter=([^\s]+)")


class TagBuildVerificationError(RuntimeError):
    """Raised when checking out, verifying, or building rsia-v1.0.1-kernel fails."""


class PaidKernelIdentityError(ValueError):
    """Raised when a paid evaluation entry receives a non-registered backend identity."""


class ManagedBackendExitedError(PaidKernelIdentityError):
    """Raised when a verified managed kernel backend exits or stops responding mid-attempt."""


@dataclass(frozen=True)
class TagBuildResult:
    """In-process HMAC-bound build result produced exclusively by build_verified_v1_0_1_kernel_from_tag (never accepted from external proof files)."""

    binary_path: Path
    binary_sha256: str
    tag: str
    commit_sha: str
    cargo_lock_sha256: str
    toolchain_channel: str
    rustc_version: str
    schema_bundle_sha256: str
    build_duration_secs: float
    total_duration_secs: float
    _process_token: bytes

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "binary_path": str(self.binary_path),
            "binary_sha256": self.binary_sha256,
            "tag": self.tag,
            "commit_sha": self.commit_sha,
            "cargo_lock_sha256": self.cargo_lock_sha256,
            "toolchain_channel": self.toolchain_channel,
            "rustc_version": self.rustc_version,
            "schema_bundle_sha256": self.schema_bundle_sha256,
            "build_duration_secs": round(self.build_duration_secs, 3),
            "total_duration_secs": round(self.total_duration_secs, 3),
        }


def _compute_tag_build_hmac(
    *,
    binary_path: Path,
    binary_sha256: str,
    tag: str,
    commit_sha: str,
    cargo_lock_sha256: str,
    toolchain_channel: str,
    rustc_version: str,
    schema_bundle_sha256: str,
) -> bytes:
    payload = json.dumps(
        {
            "binary_path": str(Path(binary_path).resolve()),
            "binary_sha256": binary_sha256,
            "tag": tag,
            "commit_sha": commit_sha,
            "cargo_lock_sha256": cargo_lock_sha256,
            "toolchain_channel": toolchain_channel,
            "rustc_version": rustc_version,
            "schema_bundle_sha256": schema_bundle_sha256,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(_PROCESS_TAG_BUILD_SECRET, payload, hashlib.sha256).digest()


def _verify_in_process_tag_build(
    tag_build: Any,
    *,
    binary_path: Path,
    binary_sha256: str,
) -> bool:
    """Return True iff `tag_build` is an untampered in-process proof matching the on-disk binary."""
    if not isinstance(tag_build, TagBuildResult):
        return False
    if not isinstance(tag_build._process_token, (bytes, bytearray)):
        return False
    if tag_build.tag != REQUIRED_KERNEL_TAG:
        return False
    if tag_build.commit_sha != REQUIRED_KERNEL_COMMIT_SHA:
        return False
    if tag_build.cargo_lock_sha256 != REQUIRED_KERNEL_CARGO_LOCK_SHA256:
        return False
    if tag_build.toolchain_channel != REQUIRED_KERNEL_TOOLCHAIN_CHANNEL:
        return False
    if tag_build.schema_bundle_sha256 != REQUIRED_KERNEL_SCHEMA_BUNDLE_SHA256:
        return False
    if not _is_sha256_hex(tag_build.binary_sha256):
        return False
    if str(Path(tag_build.binary_path).resolve()) != str(Path(binary_path).resolve()):
        return False
    if not hmac.compare_digest(tag_build.binary_sha256, binary_sha256):
        return False
    expected_token = _compute_tag_build_hmac(
        binary_path=Path(binary_path).resolve(),
        binary_sha256=binary_sha256,
        tag=tag_build.tag,
        commit_sha=tag_build.commit_sha,
        cargo_lock_sha256=tag_build.cargo_lock_sha256,
        toolchain_channel=tag_build.toolchain_channel,
        rustc_version=tag_build.rustc_version,
        schema_bundle_sha256=tag_build.schema_bundle_sha256,
    )
    return hmac.compare_digest(bytes(tag_build._process_token), expected_token)


def _is_executable_file(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return (not stat.S_ISLNK(st.st_mode)) and stat.S_ISREG(st.st_mode) and os.access(path, os.X_OK)


def _expected_rustup_host_triples() -> tuple[str, ...]:
    """Return exact rustup host target triple(s) for the current OS and CPU architecture."""
    mach = platform.machine().lower()
    if sys.platform == "darwin":
        if mach in ("arm64", "aarch64"):
            return ("aarch64-apple-darwin",)
        if mach in ("x86_64", "amd64"):
            return ("x86_64-apple-darwin",)
    elif sys.platform.startswith("linux"):
        if mach in ("x86_64", "amd64"):
            return ("x86_64-unknown-linux-gnu", "x86_64-unknown-linux-musl")
        if mach in ("aarch64", "arm64"):
            return ("aarch64-unknown-linux-gnu", "aarch64-unknown-linux-musl")
    return ()


def _exact_toolchain_dir_names(preferred_channel: str) -> tuple[str, ...]:
    """Return exact official rustup host-triple toolchain directory names only."""
    return tuple(f"{preferred_channel}-{triple}" for triple in _expected_rustup_host_triples())


def _find_cargo_and_rustc(
    *,
    cargo_bin: str | None = None,
    preferred_channel: str = REQUIRED_KERNEL_TOOLCHAIN_CHANNEL,
) -> tuple[str, str]:
    """Locate cargo and rustc binaries using exact toolchain channel name matching."""
    if cargo_bin is not None:
        cpath = Path(cargo_bin)
        if not cpath.is_file() or not os.access(cpath, os.X_OK):
            raise TagBuildVerificationError(f"explicit cargo binary not executable: {cargo_bin}")
        sibling_rustc = cpath.parent / "rustc"
        if sibling_rustc.is_file() and os.access(sibling_rustc, os.X_OK):
            return str(cpath), str(sibling_rustc)
        found_rustc = shutil.which("rustc")
        if not found_rustc:
            raise TagBuildVerificationError("rustc binary not found alongside explicit cargo")
        return str(cpath), found_rustc

    rustup_home_raw = os.environ.get("RUSTUP_HOME", "").strip()
    toolchains_dir = (
        Path(rustup_home_raw) / "toolchains"
        if rustup_home_raw
        else Path.home() / ".rustup" / "toolchains"
    )
    if toolchains_dir.is_dir():
        for tc_name in _exact_toolchain_dir_names(preferred_channel):
            tc = toolchains_dir / tc_name
            try:
                st = os.lstat(tc)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                continue
            cc = tc / "bin" / "cargo"
            rc = tc / "bin" / "rustc"
            if cc.is_file() and os.access(cc, os.X_OK) and rc.is_file() and os.access(rc, os.X_OK):
                return str(cc), str(rc)

    found_cargo = shutil.which("cargo")
    found_rustc = shutil.which("rustc")
    if found_cargo and found_rustc:
        return found_cargo, found_rustc

    direct_cargo = Path.home() / ".cargo" / "bin" / "cargo"
    direct_rustc = Path.home() / ".cargo" / "bin" / "rustc"
    if (
        direct_cargo.is_file()
        and os.access(direct_cargo, os.X_OK)
        and direct_rustc.is_file()
        and os.access(direct_rustc, os.X_OK)
    ):
        return str(direct_cargo), str(direct_rustc)

    raise TagBuildVerificationError(
        f"cannot locate cargo/rustc for required toolchain channel {preferred_channel!r}"
    )


def _clean_tag_build_env(
    *,
    cargo_exe: str,
    rustc_exe: str,
    target_dir: Path,
    source_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Construct a clean allowlisted environment for building rsia-v1.0.1-kernel."""
    src = os.environ if source_env is None else source_env
    env: dict[str, str] = {}
    for key in _ALLOWED_TAG_BUILD_ENV_KEYS:
        val = src.get(key)
        if isinstance(val, str):
            env[key] = val
    tool_dirs: list[str] = []
    for exe in (cargo_exe, rustc_exe):
        parent = str(Path(exe).resolve().parent)
        if parent not in tool_dirs:
            tool_dirs.append(parent)
    base_path = env.get("PATH") or DEFAULT_SAFE_PATH
    env["PATH"] = os.pathsep.join([*tool_dirs, base_path])
    env["CARGO_TARGET_DIR"] = str(Path(target_dir).resolve())
    env["RUSTC"] = str(Path(rustc_exe).resolve())
    # Explicitly guarantee zero RSIA_* or ambient git/proxy variables leak into build.rs.
    for forbidden in list(env.keys()):
        if (
            forbidden.startswith("RSIA_")
            or forbidden.startswith("GIT_")
            or forbidden.lower().endswith("_proxy")
        ):
            env.pop(forbidden, None)
    return env


def _clean_git_env(source_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Build a hardened git environment ignoring replace refs and global/system configs."""
    src = os.environ if source_env is None else source_env
    env: dict[str, str] = {}
    for key in ALLOWED_HOST_ENV_KEYS:
        val = src.get(key)
        if isinstance(val, str):
            env[key] = val
    if not env.get("PATH"):
        env["PATH"] = DEFAULT_SAFE_PATH
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _git_cmd(repo_or_wt: Path, *args: str) -> list[str]:
    """Construct a git command with hooks, fsmonitor, and CRLF rewriting disabled."""
    return [
        "git",
        "-C",
        str(repo_or_wt),
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.autocrlf=false",
        "-c",
        "core.eol=lf",
        *args,
    ]


def _check_path_absent_strict(path: Path, *, label: str) -> None:
    """Fail closed if `path` exists (regular, dir, symlink, etc.) or cannot be lstat'd (non-ENOENT)."""
    try:
        os.lstat(path)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR):
            return
        raise TagBuildVerificationError(f"cannot inspect {label} at {path}: {exc}") from exc
    raise TagBuildVerificationError(f"forbidden {label} present at {path}")


def _is_hex_sha1(value: Any) -> bool:
    return (
        type(value) is str
        and len(value) == 40
        and all(ch in _LOWER_HEX_CHARS for ch in value)
    )


def _collect_git_object_dirs(
    repo_or_wt: Path,
    *,
    git_env: Mapping[str, str],
) -> tuple[Path, ...]:
    """Validate git metadata directories (no symlinks/grafts/alternates, sha1 format) and return object dirs."""
    gdir_proc = subprocess.run(
        _git_cmd(
            repo_or_wt,
            "rev-parse",
            "--git-dir",
            "--git-common-dir",
            "--show-object-format",
        ),
        capture_output=True,
        text=True,
        env=dict(git_env),
        timeout=30,
        check=False,
    )
    if gdir_proc.returncode != 0:
        raise TagBuildVerificationError(
            f"git rev-parse --git-dir failed in {repo_or_wt}: {gdir_proc.stderr.strip()}"
        )
    lines = [ln.strip() for ln in gdir_proc.stdout.splitlines() if ln.strip()]
    if len(lines) != 3:
        raise TagBuildVerificationError(
            f"unexpected git-dir output for {repo_or_wt}: {gdir_proc.stdout!r}"
        )
    git_dir_raw, common_dir_raw, obj_fmt = lines
    if obj_fmt != "sha1":
        raise TagBuildVerificationError(
            f"unsupported git object format {obj_fmt!r} in {repo_or_wt} (expected 'sha1')"
        )
    git_dirs: list[Path] = []
    for raw_d in (git_dir_raw, common_dir_raw):
        p = Path(raw_d)
        if not p.is_absolute():
            p = (repo_or_wt / p).resolve()
        if p not in git_dirs:
            git_dirs.append(p)

    object_dirs: list[Path] = []
    for gd in git_dirs:
        if gd.is_symlink() or not gd.is_dir():
            raise TagBuildVerificationError(f"git metadata directory invalid or symlink: {gd}")
        for sub in (gd / "info", gd / "objects", gd / "objects" / "info"):
            if sub.is_symlink():
                raise TagBuildVerificationError(f"git metadata subdirectory is a symlink: {sub}")
        _check_path_absent_strict(gd / "info" / "grafts", label="git grafts file")
        _check_path_absent_strict(
            gd / "objects" / "info" / "alternates", label="git alternates file"
        )
        _check_path_absent_strict(
            gd / "objects" / "info" / "http-alternates", label="git http-alternates file"
        )
        obj_dir = (gd / "objects").resolve()
        if obj_dir not in object_dirs:
            object_dirs.append(obj_dir)
    return tuple(object_dirs)


def _verify_git_repo_integrity_for_tag_build(
    repo: Path,
    *,
    git_env: Mapping[str, str],
) -> tuple[Path, ...]:
    """Reject git grafts, alternates, include/includeIf directives, and dangerous local/worktree config keys."""
    object_dirs = _collect_git_object_dirs(repo, git_env=git_env)

    # Check BOTH --no-includes (catches conditional includeIf directives even when inactive in repo)
    # and --includes (catches any keys expanded from included files).
    for inc_flag in ("--no-includes", "--includes"):
        cfg_proc = subprocess.run(
            _git_cmd(repo, "config", inc_flag, "--show-scope", "--list", "--null"),
            capture_output=True,
            env=dict(git_env),
            timeout=30,
            check=False,
        )
        if cfg_proc.returncode != 0:
            raise TagBuildVerificationError(
                f"git config {inc_flag} --list failed in {repo}: "
                f"{cfg_proc.stderr.decode('utf-8', errors='replace').strip()}"
            )
        raw_cfg = cfg_proc.stdout
        if not raw_cfg:
            continue
        parts = raw_cfg.split(b"\x00")
        if parts and parts[-1] == b"":
            parts = parts[:-1]
        if len(parts) % 2 != 0:
            raise TagBuildVerificationError(
                "malformed git config --show-scope --list --null output"
            )
        for idx in range(0, len(parts), 2):
            scope = parts[idx].decode("utf-8", errors="replace").strip().lower()
            entry = parts[idx + 1].decode("utf-8", errors="replace")
            key = entry.split("\n", 1)[0].strip().lower()
            if scope == "command":
                continue
            if scope in ("global", "system"):
                raise TagBuildVerificationError(
                    f"global/system git config unexpectedly active ({scope}): {key}"
                )
            if key.startswith("include.") or key.startswith("includeif."):
                raise TagBuildVerificationError(
                    f"git include/includeIf config forbidden in {scope} config ({key}); "
                    "remove include/includeIf directives before building from tag"
                )
            if key.startswith("filter."):
                raise TagBuildVerificationError(
                    f"git filter config forbidden in {scope} config ({key}); "
                    "remove smudge/clean/process filters before building from tag"
                )
            if key.startswith("replace.") or key in (
                "core.hookspath",
                "core.fsmonitor",
                "core.attributesfile",
                "core.sshcommand",
            ):
                raise TagBuildVerificationError(
                    f"git config key forbidden in {scope} config: {key}"
                )
    return object_dirs


def _verify_no_ambient_cargo_config(
    checkout_dir: Path,
    *,
    build_env: Mapping[str, str],
) -> None:
    """Refuse if any cargo config or config.toml exists in checkout_dir, any ancestor up to /, or CARGO_HOME."""
    candidate_dirs: list[Path] = []
    for base in (Path(checkout_dir), Path(checkout_dir).resolve()):
        for anc in (base, *base.parents):
            if anc not in candidate_dirs:
                candidate_dirs.append(anc)

    for anc in candidate_dirs:
        dot_cargo = anc / ".cargo"
        try:
            st = os.lstat(dot_cargo)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR):
                continue
            raise TagBuildVerificationError(
                f"cannot inspect cargo config directory at {dot_cargo}: {exc}"
            ) from exc
        if stat.S_ISLNK(st.st_mode) or stat.S_ISDIR(st.st_mode):
            for cfg_name in ("config", "config.toml"):
                _check_path_absent_strict(
                    dot_cargo / cfg_name, label="cargo config file"
                )

    cargo_home_raw = build_env.get("CARGO_HOME", "").strip()
    cargo_home_dirs: list[Path] = []
    if cargo_home_raw:
        ch_raw = Path(cargo_home_raw)
        cargo_home_dirs.append(ch_raw)
        try:
            ch_res = ch_raw.resolve()
            if ch_res not in cargo_home_dirs:
                cargo_home_dirs.append(ch_res)
        except OSError:
            pass
    else:
        home_raw = build_env.get("HOME", "").strip()
        base_home = Path(home_raw) if home_raw else Path.home()
        ch_default = base_home / ".cargo"
        cargo_home_dirs.append(ch_default)
        try:
            ch_res = ch_default.resolve()
            if ch_res not in cargo_home_dirs:
                cargo_home_dirs.append(ch_res)
        except OSError:
            pass

    for ch_dir in cargo_home_dirs:
        for cfg_name in ("config", "config.toml"):
            _check_path_absent_strict(
                ch_dir / cfg_name, label="CARGO_HOME config file"
            )


def _git_blob_sha1_bytes(data: bytes) -> str:
    h = hashlib.sha1()
    h.update(f"blob {len(data)}\x00".encode("ascii"))
    h.update(data)
    return h.hexdigest()


def _read_loose_git_object_strict(
    objects_dir: Path,
    expected_oid: str,
    expected_type: str,
) -> bytes | None:
    """Read, decompress, and SHA-1-verify a loose Git object on disk if present."""
    fanout_dir = objects_dir / expected_oid[:2]
    try:
        st_dir = os.lstat(fanout_dir)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise TagBuildVerificationError(
            f"cannot inspect git loose object directory {fanout_dir}: {exc}"
        ) from exc
    if stat.S_ISLNK(st_dir.st_mode) or not stat.S_ISDIR(st_dir.st_mode):
        raise TagBuildVerificationError(
            f"git loose object fanout directory invalid or symlink: {fanout_dir}"
        )

    loose_path = fanout_dir / expected_oid[2:]
    try:
        fd = os.open(
            os.fsencode(str(loose_path)),
            os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0),
        )
    except FileNotFoundError:
        if loose_path.is_symlink():
            raise TagBuildVerificationError(f"git loose object path is a symlink: {loose_path}")
        return None
    except OSError as exc:
        raise TagBuildVerificationError(
            f"cannot open git loose object {loose_path}: {exc}"
        ) from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise TagBuildVerificationError(f"git loose object is not a regular file: {loose_path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > _MAX_GIT_OBJECT_BYTES:
                raise TagBuildVerificationError(
                    f"git loose object exceeds size limit: {loose_path}"
                )
            chunks.append(buf)
        compressed = b"".join(chunks)
    finally:
        os.close(fd)

    try:
        dobj = zlib.decompressobj()
        raw = dobj.decompress(compressed, _MAX_GIT_OBJECT_BYTES + 1)
        if len(raw) > _MAX_GIT_OBJECT_BYTES:
            raise TagBuildVerificationError(
                f"decompressed git loose object exceeds size limit: {loose_path}"
            )
        tail = dobj.flush()
    except zlib.error as exc:
        raise TagBuildVerificationError(
            f"corrupt zlib stream in loose git {expected_type} object {expected_oid}: {exc}"
        ) from exc

    if not dobj.eof or dobj.unconsumed_tail or dobj.unused_data or tail:
        raise TagBuildVerificationError(
            f"incomplete or trailing data in loose git {expected_type} object {expected_oid}"
        )

    actual_oid = hashlib.sha1(raw).hexdigest()
    if not hmac.compare_digest(actual_oid, expected_oid):
        raise TagBuildVerificationError(
            f"loose git {expected_type} object {expected_oid} SHA-1 mismatch "
            f"(computed {actual_oid})"
        )

    nul_idx = raw.find(b"\x00")
    if nul_idx <= 0:
        raise TagBuildVerificationError(
            f"malformed header in loose git {expected_type} object {expected_oid}"
        )
    try:
        header_text = raw[:nul_idx].decode("ascii")
    except UnicodeDecodeError as exc:
        raise TagBuildVerificationError(
            f"non-ASCII header in loose git {expected_type} object {expected_oid}"
        ) from exc
    parts = header_text.split(" ")
    payload = raw[nul_idx + 1 :]
    if len(parts) != 2:
        raise TagBuildVerificationError(
            f"malformed header fields in loose git {expected_type} object {expected_oid}"
        )
    obj_type, size_str = parts
    if obj_type != expected_type:
        raise TagBuildVerificationError(
            f"loose git object {expected_oid} type mismatch: "
            f"expected {expected_type}, got {obj_type}"
        )
    if (
        not size_str.isdigit()
        or (len(size_str) > 1 and size_str.startswith("0"))
        or int(size_str) != len(payload)
    ):
        raise TagBuildVerificationError(
            f"loose git {expected_type} object {expected_oid} size header mismatch"
        )
    return payload


def _batch_read_verified_git_objects(
    repo_or_wt: Path,
    object_dirs: Sequence[Path],
    expected_type: str,
    oids: Sequence[str],
    *,
    git_env: Mapping[str, str],
) -> dict[str, bytes]:
    """Read and cryptographically SHA-1-verify a batch of Git commit/tree/blob objects."""
    if not oids:
        return {}
    unique_oids = list(dict.fromkeys(oids))
    for oid in unique_oids:
        if not _is_hex_sha1(oid):
            raise TagBuildVerificationError(f"invalid git {expected_type} OID: {oid!r}")

    # 1. Verify every loose object present on disk FIRST so swapped loose objects fail immediately.
    loose_by_oid: dict[str, bytes] = {}
    for oid in unique_oids:
        loose_payload: bytes | None = None
        for obj_dir in object_dirs:
            cand = _read_loose_git_object_strict(obj_dir, oid, expected_type)
            if cand is not None:
                if loose_payload is not None and loose_payload != cand:
                    raise TagBuildVerificationError(
                        f"conflicting loose git {expected_type} object copies for {oid}"
                    )
                loose_payload = cand
        if loose_payload is not None:
            loose_by_oid[oid] = loose_payload

    # 2. Check object type and size bounds via cat-file --batch-check before reading payloads.
    batch_stdin = ("\n".join(unique_oids) + "\n").encode("ascii")
    chk_proc = subprocess.run(
        _git_cmd(repo_or_wt, "cat-file", "--batch-check"),
        input=batch_stdin,
        capture_output=True,
        env=dict(git_env),
        timeout=60,
        check=False,
    )
    if chk_proc.returncode != 0:
        raise TagBuildVerificationError(
            f"git cat-file --batch-check failed: "
            f"{chk_proc.stderr.decode('utf-8', errors='replace').strip()}"
        )
    chk_lines = chk_proc.stdout.decode("ascii", errors="replace").splitlines()
    if len(chk_lines) != len(unique_oids):
        raise TagBuildVerificationError(
            f"unexpected git cat-file --batch-check line count: "
            f"got {len(chk_lines)}, expected {len(unique_oids)}"
        )
    total_batch_bytes = 0
    for expected_oid, line in zip(unique_oids, chk_lines):
        fields = line.split(" ")
        if len(fields) != 3:
            raise TagBuildVerificationError(
                f"git {expected_type} object {expected_oid} missing or unreadable: {line!r}"
            )
        got_oid, got_type, size_s = fields
        if got_oid != expected_oid or got_type != expected_type or not size_s.isdigit():
            raise TagBuildVerificationError(
                f"git {expected_type} object {expected_oid} metadata mismatch: {line!r}"
            )
        sz = int(size_s)
        if sz > _MAX_GIT_OBJECT_BYTES:
            raise TagBuildVerificationError(
                f"git {expected_type} object {expected_oid} exceeds size limit ({sz})"
            )
        total_batch_bytes += sz
        if total_batch_bytes > _MAX_GIT_BATCH_TOTAL_BYTES:
            raise TagBuildVerificationError(
                f"git {expected_type} object batch exceeds total size limit"
            )

    # 3. Read raw payloads via cat-file --batch and recompute SHA-1 over "<type> <len>\0<payload>".
    cat_proc = subprocess.run(
        _git_cmd(repo_or_wt, "cat-file", "--batch"),
        input=batch_stdin,
        capture_output=True,
        env=dict(git_env),
        timeout=60,
        check=False,
    )
    if cat_proc.returncode != 0:
        raise TagBuildVerificationError(
            f"git cat-file --batch failed: "
            f"{cat_proc.stderr.decode('utf-8', errors='replace').strip()}"
        )
    raw = cat_proc.stdout
    pos = 0
    results: dict[str, bytes] = {}
    for expected_oid in unique_oids:
        nl = raw.find(b"\n", pos)
        if nl < 0:
            raise TagBuildVerificationError(
                f"truncated git cat-file --batch header for {expected_type} {expected_oid}"
            )
        hdr = raw[pos:nl].decode("ascii", errors="replace")
        fields = hdr.split(" ")
        if len(fields) != 3:
            raise TagBuildVerificationError(
                f"malformed git cat-file --batch header for {expected_oid}: {hdr!r}"
            )
        got_oid, got_type, size_s = fields
        if got_oid != expected_oid or got_type != expected_type or not size_s.isdigit():
            raise TagBuildVerificationError(
                f"git cat-file --batch mismatch for {expected_type} {expected_oid}: {hdr!r}"
            )
        sz = int(size_s)
        if sz > _MAX_GIT_OBJECT_BYTES:
            raise TagBuildVerificationError(
                f"git {expected_type} object {expected_oid} exceeds size limit"
            )
        start = nl + 1
        end = start + sz
        if end + 1 > len(raw) or raw[end : end + 1] != b"\n":
            raise TagBuildVerificationError(
                f"truncated git cat-file --batch payload for {expected_type} {expected_oid}"
            )
        payload = raw[start:end]
        pos = end + 1

        computed_oid = hashlib.sha1(
            f"{expected_type} {len(payload)}\x00".encode("ascii") + payload
        ).hexdigest()
        if not hmac.compare_digest(computed_oid, expected_oid):
            raise TagBuildVerificationError(
                f"git {expected_type} object {expected_oid} SHA-1 mismatch "
                f"(computed {computed_oid})"
            )
        loose_payload = loose_by_oid.get(expected_oid)
        if loose_payload is not None and loose_payload != payload:
            raise TagBuildVerificationError(
                f"git {expected_type} object {expected_oid} diverges between loose store and cat-file"
            )
        results[expected_oid] = payload

    if pos != len(raw):
        raise TagBuildVerificationError(
            "unexpected trailing bytes in git cat-file --batch output"
        )
    return results


def _parse_git_tree_payload(tree_payload: bytes) -> dict[str, tuple[str, str]]:
    """Parse raw binary Git tree payload into {name: (normalized_mode, oid_hex)}."""
    entries: dict[str, tuple[str, str]] = {}
    pos = 0
    total = len(tree_payload)
    while pos < total:
        sp = tree_payload.find(b" ", pos)
        if sp <= pos:
            raise TagBuildVerificationError("malformed git tree entry: missing mode separator")
        nul = tree_payload.find(b"\x00", sp + 1)
        if nul <= sp + 1 or nul + 21 > total:
            raise TagBuildVerificationError(
                "malformed git tree entry: truncated name or SHA-1"
            )
        try:
            raw_mode = tree_payload[pos:sp].decode("ascii")
            name = tree_payload[sp + 1 : nul].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise TagBuildVerificationError(
                f"malformed git tree entry encoding: {exc}"
            ) from exc
        norm_mode = _TREE_MODE_NORMALIZE.get(raw_mode)
        if norm_mode is None:
            raise TagBuildVerificationError(f"unexpected git tree entry mode: {raw_mode!r}")
        if not name or "/" in name or "\x00" in name or name in (".", ".."):
            raise TagBuildVerificationError(f"unsafe git tree entry name: {name!r}")
        if name in entries:
            raise TagBuildVerificationError(f"duplicate git tree entry name: {name!r}")
        oid = tree_payload[nul + 1 : nul + 21].hex()
        entries[name] = (norm_mode, oid)
        pos = nul + 21
    return entries


def _extract_filter_names_from_attributes_bytes(raw: bytes) -> set[str]:
    """Extract any Git attribute `filter=<name>` identifiers declared in a .gitattributes file."""
    names: set[str] = set()
    for line in raw.decode("utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for match in _GIT_FILTER_ATTR_RE.finditer(stripped):
            fname = match.group(1).strip()
            if fname and fname != "!":
                names.add(fname)
    return names


def _collect_verified_commit_tree_blobs(
    repo_or_wt: Path,
    *,
    commit_sha: str,
    git_env: Mapping[str, str],
) -> tuple[dict[str, tuple[str, str]], frozenset[str]]:
    """Cryptographically SHA-1-verify commit and every nested tree object, returning (blobs, filter_names)."""
    object_dirs = _collect_git_object_dirs(repo_or_wt, git_env=git_env)

    # 1. Verify the commit object itself and parse its unique root tree header.
    commit_payload = _batch_read_verified_git_objects(
        repo_or_wt, object_dirs, "commit", [commit_sha], git_env=git_env
    )[commit_sha]
    header_block = commit_payload.split(b"\n\n", 1)[0]
    header_lines = header_block.split(b"\n")
    if not header_lines or not header_lines[0].startswith(b"tree "):
        raise TagBuildVerificationError(
            f"verified commit {commit_sha} missing leading tree header"
        )
    tree_lines = [ln for ln in header_lines if ln.startswith(b"tree ")]
    if len(tree_lines) != 1:
        raise TagBuildVerificationError(
            f"verified commit {commit_sha} has multiple tree headers"
        )
    try:
        root_tree_oid = tree_lines[0][5:].decode("ascii")
    except UnicodeDecodeError as exc:
        raise TagBuildVerificationError(
            f"verified commit {commit_sha} has non-ASCII root tree OID"
        ) from exc
    if not _is_hex_sha1(root_tree_oid):
        raise TagBuildVerificationError(
            f"verified commit {commit_sha} has invalid root tree OID: {root_tree_oid!r}"
        )

    # 2. Walk every reachable tree object level-by-level, verifying each tree object's SHA-1.
    expected_blobs: dict[str, tuple[str, str]] = {}
    gitattributes_oids: list[str] = []
    parsed_trees: dict[str, dict[str, tuple[str, str]]] = {}
    frontier: list[tuple[str, str, frozenset[str]]] = [("", root_tree_oid, frozenset({root_tree_oid}))]
    while frontier:
        unseen_tree_oids = [
            t_oid for _prefix, t_oid, _anc in frontier if t_oid not in parsed_trees
        ]
        if unseen_tree_oids:
            tree_payloads = _batch_read_verified_git_objects(
                repo_or_wt, object_dirs, "tree", unseen_tree_oids, git_env=git_env
            )
            for t_oid, t_payload in tree_payloads.items():
                parsed_trees[t_oid] = _parse_git_tree_payload(t_payload)

        next_frontier: list[tuple[str, str, frozenset[str]]] = []
        for prefix, t_oid, ancestors in frontier:
            entries = parsed_trees[t_oid]
            for name, (mode, oid) in entries.items():
                rel_path = f"{prefix}/{name}" if prefix else name
                if mode == "040000":
                    if oid in ancestors:
                        raise TagBuildVerificationError(
                            f"cyclic git tree detected at {rel_path!r} ({oid})"
                        )
                    next_frontier.append((rel_path, oid, ancestors | {oid}))
                elif mode in ("100644", "100755", "120000"):
                    expected_blobs[rel_path] = (mode, oid)
                    if name == ".gitattributes" and mode in ("100644", "100755"):
                        gitattributes_oids.append(oid)
                else:
                    raise TagBuildVerificationError(
                        f"unsupported non-blob git tree entry mode {mode!r} in {commit_sha}: {rel_path!r}"
                    )
        frontier = next_frontier

    # 3. Cross-check verified Merkle leaves against git ls-tree so any divergence fails closed.
    ls_proc = subprocess.run(
        _git_cmd(repo_or_wt, "ls-tree", "-r", "-z", commit_sha),
        capture_output=True,
        env=dict(git_env),
        timeout=60,
        check=False,
    )
    if ls_proc.returncode != 0:
        raise TagBuildVerificationError(
            f"git ls-tree failed for {commit_sha}: "
            f"{ls_proc.stderr.decode('utf-8', errors='replace').strip()}"
        )
    ls_blobs: dict[str, tuple[str, str]] = {}
    for rec in ls_proc.stdout.split(b"\x00"):
        if not rec:
            continue
        meta_b, rel_b = rec.split(b"\t", 1)
        meta_parts = meta_b.decode("ascii").split(" ")
        if len(meta_parts) != 3:
            raise TagBuildVerificationError(f"unexpected git ls-tree record: {meta_b!r}")
        mode, obj_type, oid = meta_parts
        if obj_type != "blob":
            raise TagBuildVerificationError(
                f"unexpected non-blob tree entry ({obj_type}) in {commit_sha}: {rel_b!r}"
            )
        ls_blobs[rel_b.decode("utf-8")] = (mode, oid.lower())
    if ls_blobs != expected_blobs:
        raise TagBuildVerificationError(
            f"git ls-tree output for {commit_sha} diverges from hash-verified commit/tree objects"
        )

    filter_names: set[str] = set()
    if gitattributes_oids:
        attr_blobs = _batch_read_verified_git_objects(
            repo_or_wt, object_dirs, "blob", gitattributes_oids, git_env=git_env
        )
        for blob_bytes in attr_blobs.values():
            filter_names.update(_extract_filter_names_from_attributes_bytes(blob_bytes))
    for obj_dir in object_dirs:
        info_attrs = obj_dir.parent / "info" / "attributes"
        try:
            st_attr = os.lstat(info_attrs)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise TagBuildVerificationError(
                f"cannot inspect git info/attributes at {info_attrs}: {exc}"
            ) from exc
        if stat.S_ISLNK(st_attr.st_mode) or not stat.S_ISREG(st_attr.st_mode):
            raise TagBuildVerificationError(
                f"git info/attributes must be a regular non-symlink file: {info_attrs}"
            )
        filter_names.update(_extract_filter_names_from_attributes_bytes(info_attrs.read_bytes()))

    return expected_blobs, frozenset(filter_names)


def _checkout_worktree_no_filters(
    repo: Path,
    checkout_dir: Path,
    *,
    commit_sha: str,
    git_env: Mapping[str, str],
    filter_names: Sequence[str] | frozenset[str] = (),
    verify_worktree_config: bool = True,
) -> None:
    """Create a detached worktree with --no-checkout, re-verify config, and checkout with all filters disabled."""
    wt_add = subprocess.run(
        _git_cmd(repo, "worktree", "add", "--no-checkout", "--detach", str(checkout_dir), commit_sha),
        capture_output=True,
        text=True,
        env=dict(git_env),
        timeout=120,
        check=False,
    )
    if wt_add.returncode != 0:
        raise TagBuildVerificationError(
            f"git worktree add failed for {REQUIRED_KERNEL_TAG}: {wt_add.stderr.strip()}"
        )

    if verify_worktree_config:
        # Re-run config inspection inside the newly created worktree where any worktree-scoped
        # gitdir includeIf would become active, BEFORE checking out any working-tree files.
        _verify_git_repo_integrity_for_tag_build(checkout_dir, git_env=git_env)

    # Suppress all smudge/clean/process filters and external attributes files during checkout.
    filter_override_args: list[str] = ["-c", "core.attributesFile=/dev/null"]
    for fname in sorted(set(filter_names)):
        filter_override_args.extend(
            [
                "-c",
                f"filter.{fname}.smudge=",
                "-c",
                f"filter.{fname}.clean=",
                "-c",
                f"filter.{fname}.process=",
                "-c",
                f"filter.{fname}.required=false",
            ]
        )
    co_proc = subprocess.run(
        _git_cmd(checkout_dir, *filter_override_args, "checkout", "--force", commit_sha),
        capture_output=True,
        text=True,
        env=dict(git_env),
        timeout=120,
        check=False,
    )
    if co_proc.returncode != 0:
        raise TagBuildVerificationError(
            f"git checkout failed in detached worktree for {REQUIRED_KERNEL_TAG}: {co_proc.stderr.strip()}"
        )


def _verify_worktree_matches_commit_tree(
    worktree_dir: Path,
    *,
    commit_sha: str,
    git_env: Mapping[str, str],
) -> None:
    """Verify commit SHA-1, every tree object SHA-1, and every tracked worktree file's blob SHA-1."""
    wt = Path(worktree_dir).resolve()
    expected_blobs, _filter_names = _collect_verified_commit_tree_blobs(
        wt, commit_sha=commit_sha, git_env=git_env
    )

    seen_rel: set[str] = set()
    for rel_path, (mode, expected_oid) in expected_blobs.items():
        fpath = wt / rel_path
        try:
            st = os.lstat(fpath)
        except OSError as exc:
            raise TagBuildVerificationError(
                f"worktree file missing for {rel_path}: {exc}"
            ) from exc
        if mode == "120000":
            if not stat.S_ISLNK(st.st_mode):
                raise TagBuildVerificationError(f"worktree entry {rel_path} must be a symlink")
            raw = os.fsencode(os.readlink(fpath))
        elif mode in ("100644", "100755"):
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise TagBuildVerificationError(
                    f"worktree entry {rel_path} must be a regular non-symlink file"
                )
            raw = fpath.read_bytes()
        else:
            raise TagBuildVerificationError(f"unsupported tree mode {mode} for {rel_path}")
        actual_oid = _git_blob_sha1_bytes(raw)
        if not hmac.compare_digest(actual_oid, expected_oid):
            raise TagBuildVerificationError(
                f"worktree file {rel_path!r} blob SHA-1 mismatch "
                f"(got {actual_oid}, expected {expected_oid}); checkout may have been modified by a filter or hook"
            )
        seen_rel.add(rel_path)

    for dirpath, dirnames, filenames in os.walk(wt):
        rel_dir = Path(dirpath).relative_to(wt)
        if rel_dir == Path(".") and ".git" in dirnames:
            dirnames.remove(".git")
        for fname in filenames:
            if rel_dir == Path(".") and fname == ".git":
                continue
            rel_posix = (rel_dir / fname).as_posix() if rel_dir != Path(".") else fname
            if rel_posix not in seen_rel:
                raise TagBuildVerificationError(
                    f"unexpected extra file in checked-out worktree: {rel_posix!r}"
                )


def _verify_worktree_source_invariants(
    worktree_dir: Path,
    *,
    rustc_exe: str,
    build_env: Mapping[str, str],
    git_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Verify commit, clean worktree, Cargo.lock, toolchain channel/rustc, 7 migrations, and tree blob parity."""
    wt = Path(worktree_dir).resolve()
    eff_git_env = _clean_git_env() if git_env is None else dict(git_env)

    rev_proc = subprocess.run(
        _git_cmd(wt, "rev-parse", "HEAD"),
        capture_output=True,
        text=True,
        env=eff_git_env,
        timeout=30,
        check=False,
    )
    if rev_proc.returncode != 0:
        raise TagBuildVerificationError(
            f"git rev-parse HEAD failed in worktree: {rev_proc.stderr.strip()}"
        )
    commit_sha = rev_proc.stdout.strip().lower()
    if commit_sha != REQUIRED_KERNEL_COMMIT_SHA:
        raise TagBuildVerificationError(
            f"worktree HEAD {commit_sha!r} != required {REQUIRED_KERNEL_COMMIT_SHA!r}"
        )

    status_proc = subprocess.run(
        _git_cmd(wt, "status", "--porcelain", "--untracked-files=all"),
        capture_output=True,
        text=True,
        env=eff_git_env,
        timeout=30,
        check=False,
    )
    if status_proc.returncode != 0:
        raise TagBuildVerificationError(
            f"git status failed in worktree: {status_proc.stderr.strip()}"
        )
    if status_proc.stdout.strip():
        raise TagBuildVerificationError(
            f"rsia-v1.0.1-kernel worktree is not clean: {status_proc.stdout.strip()[:200]}"
        )

    lock_path = wt / "Cargo.lock"
    try:
        lock_st = os.lstat(lock_path)
    except OSError as exc:
        raise TagBuildVerificationError(f"Cargo.lock missing in worktree: {exc}") from exc
    if stat.S_ISLNK(lock_st.st_mode) or not stat.S_ISREG(lock_st.st_mode):
        raise TagBuildVerificationError("Cargo.lock in worktree must be a regular non-symlink file")
    cargo_lock_sha256 = sha256_file(lock_path)
    if not hmac.compare_digest(cargo_lock_sha256, REQUIRED_KERNEL_CARGO_LOCK_SHA256):
        raise TagBuildVerificationError(
            f"Cargo.lock SHA-256 mismatch: got {cargo_lock_sha256}, "
            f"expected {REQUIRED_KERNEL_CARGO_LOCK_SHA256}"
        )

    tc_path = wt / "rust-toolchain.toml"
    try:
        tc_st = os.lstat(tc_path)
    except OSError as exc:
        raise TagBuildVerificationError(f"rust-toolchain.toml missing in worktree: {exc}") from exc
    if stat.S_ISLNK(tc_st.st_mode) or not stat.S_ISREG(tc_st.st_mode):
        raise TagBuildVerificationError("rust-toolchain.toml must be a regular non-symlink file")
    try:
        tc_doc = tomllib.loads(tc_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise TagBuildVerificationError(f"invalid rust-toolchain.toml: {exc}") from exc
    channel = tc_doc.get("toolchain", {}).get("channel")
    if channel != REQUIRED_KERNEL_TOOLCHAIN_CHANNEL:
        raise TagBuildVerificationError(
            f"rust-toolchain.toml channel {channel!r} != required {REQUIRED_KERNEL_TOOLCHAIN_CHANNEL!r}"
        )

    rustc_proc = subprocess.run(
        [rustc_exe, "--version"],
        cwd=str(wt),
        capture_output=True,
        text=True,
        env=dict(build_env),
        timeout=30,
        check=False,
    )
    if rustc_proc.returncode != 0:
        raise TagBuildVerificationError(
            f"rustc --version failed ({rustc_proc.returncode}): {rustc_proc.stderr.strip()}"
        )
    rustc_version = rustc_proc.stdout.strip()
    if not re.match(
        rf"\Arustc\s+{re.escape(REQUIRED_KERNEL_TOOLCHAIN_CHANNEL)}(?:\s|\Z)",
        rustc_version,
    ):
        raise TagBuildVerificationError(
            f"rustc version {rustc_version!r} does not match required toolchain "
            f"{REQUIRED_KERNEL_TOOLCHAIN_CHANNEL!r}"
        )

    mig_dir = wt / "crates" / "evo-storage" / "migrations"
    try:
        mig_st = os.lstat(mig_dir)
    except OSError as exc:
        raise TagBuildVerificationError(f"migrations dir missing in worktree: {exc}") from exc
    if stat.S_ISLNK(mig_st.st_mode) or not stat.S_ISDIR(mig_st.st_mode):
        raise TagBuildVerificationError("migrations dir must be a real non-symlink directory")

    found_sql: dict[str, str] = {}
    for entry in sorted(mig_dir.iterdir(), key=lambda p: p.name):
        if not entry.name.endswith(".sql"):
            continue
        est = os.lstat(entry)
        if stat.S_ISLNK(est.st_mode) or not stat.S_ISREG(est.st_mode):
            raise TagBuildVerificationError(
                f"migration file must be a regular non-symlink file: {entry.name}"
            )
        found_sql[entry.name] = sha256_file(entry)

    bundle_sha = compute_schema_digests_bundle_sha256(found_sql)
    if bundle_sha != REQUIRED_KERNEL_SCHEMA_BUNDLE_SHA256:
        raise TagBuildVerificationError(
            f"worktree migration bundle SHA-256 mismatch: got {bundle_sha!r} "
            f"(files={sorted(found_sql.keys())}), expected {REQUIRED_KERNEL_SCHEMA_BUNDLE_SHA256!r}"
        )

    _verify_worktree_matches_commit_tree(
        wt, commit_sha=commit_sha, git_env=eff_git_env
    )

    return {
        "commit_sha": commit_sha,
        "cargo_lock_sha256": cargo_lock_sha256,
        "toolchain_channel": channel,
        "rustc_version": rustc_version,
        "schema_bundle_sha256": bundle_sha,
    }


def _atomic_copy_executable(src: Path, dst: Path) -> str:
    """Copy `src` to `dst` atomically with mode 0755 and return recomputed SHA-256."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dst.name}.tmp-", dir=str(dst.parent))
    tmp_path = Path(tmp_name)
    h = hashlib.sha256()
    try:
        try:
            os.fchmod(fd, 0o755)
            with Path(src).open("rb") as fh:
                while True:
                    chunk = fh.read(1 << 20)
                    if not chunk:
                        break
                    os.write(fd, chunk)
                    h.update(chunk)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(str(tmp_path), str(dst))
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return h.hexdigest()


def build_verified_v1_0_1_kernel_from_tag(
    repo_root: Path,
    *,
    work_root: Path,
    cargo_bin: str | None = None,
    timeout_secs: float = 900.0,
) -> TagBuildResult:
    """Check out `rsia-v1.0.1-kernel`, verify all source/git/cargo invariants, compile fresh, and return an in-process TagBuildResult.

    All steps execute inside the current process; no externally supplied proof
    file, CLI flag, or build cache is accepted.
    """
    t_start = time.monotonic()
    repo = Path(repo_root).resolve()
    wroot = Path(work_root).resolve()
    wroot.mkdir(parents=True, exist_ok=True)

    # 1. Verify git repo integrity (no grafts/alternates/filters/hooks/global/system config)
    #    and resolve the pinned tag commit with GIT_NO_REPLACE_OBJECTS=1.
    git_env = _clean_git_env()
    _verify_git_repo_integrity_for_tag_build(repo, git_env=git_env)

    tag_proc = subprocess.run(
        _git_cmd(repo, "rev-parse", "--verify", f"refs/tags/{REQUIRED_KERNEL_TAG}^{{commit}}"),
        capture_output=True,
        text=True,
        env=git_env,
        timeout=30,
        check=False,
    )
    if tag_proc.returncode != 0:
        raise TagBuildVerificationError(
            f"required tag {REQUIRED_KERNEL_TAG!r} not found in {repo}: {tag_proc.stderr.strip()}"
        )
    tag_commit = tag_proc.stdout.strip().lower()
    if tag_commit != REQUIRED_KERNEL_COMMIT_SHA:
        raise TagBuildVerificationError(
            f"tag {REQUIRED_KERNEL_TAG!r} points to {tag_commit!r}, "
            f"expected {REQUIRED_KERNEL_COMMIT_SHA!r}"
        )

    # Verify commit and every nested tree object SHA-1 BEFORE creating any worktree,
    # and collect any filter names referenced by .gitattributes so checkout disables them.
    _pre_blobs, attr_filter_names = _collect_verified_commit_tree_blobs(
        repo, commit_sha=tag_commit, git_env=git_env
    )

    cargo_exe, rustc_exe = _find_cargo_and_rustc(
        cargo_bin=cargo_bin,
        preferred_channel=REQUIRED_KERNEL_TOOLCHAIN_CHANNEL,
    )
    target_dir = Path(tempfile.mkdtemp(prefix="rsia-v101-target-", dir=str(wroot)))
    build_env = _clean_tag_build_env(
        cargo_exe=cargo_exe,
        rustc_exe=rustc_exe,
        target_dir=target_dir,
    )

    checkout_dir = Path(tempfile.mkdtemp(prefix="rsia-v101-wt-", dir=str(wroot)))
    # git worktree add requires a non-existent directory path.
    checkout_dir.rmdir()
    staged_binary = wroot / "staged-bin" / "rsia"
    worktree_added = False
    try:
        # Check ambient cargo configs on ancestors and CARGO_HOME before checkout/build.
        _verify_no_ambient_cargo_config(checkout_dir, build_env=build_env)

        worktree_added = True
        _checkout_worktree_no_filters(
            repo,
            checkout_dir,
            commit_sha=tag_commit,
            git_env=git_env,
            filter_names=attr_filter_names,
            verify_worktree_config=True,
        )

        # Re-check cargo configs including inside the newly checked-out worktree.
        _verify_no_ambient_cargo_config(checkout_dir, build_env=build_env)

        # 2. Always verify all source invariants and exact tree blob parity on the worktree.
        inv = _verify_worktree_source_invariants(
            checkout_dir,
            rustc_exe=rustc_exe,
            build_env=build_env,
            git_env=git_env,
        )

        # 3. Compile fresh every time (no build cache accepted).
        t_build = time.monotonic()
        build_proc = subprocess.run(
            [cargo_exe, "build", "--locked", "-p", "rsia", "--bin", "rsia"],
            cwd=str(checkout_dir),
            capture_output=True,
            text=True,
            env=build_env,
            timeout=float(timeout_secs),
            check=False,
        )
        build_duration_secs = time.monotonic() - t_build
        if build_proc.returncode != 0:
            tail = (build_proc.stderr or build_proc.stdout)[-1200:]
            raise TagBuildVerificationError(
                f"cargo build --locked -p rsia --bin rsia failed ({build_proc.returncode}): {tail}"
            )
        built_bin = target_dir / "debug" / "rsia"
        if not _is_executable_file(built_bin):
            raise TagBuildVerificationError(
                f"built rsia binary missing or not executable at {built_bin}"
            )
        binary_sha256 = _atomic_copy_executable(built_bin, staged_binary)
    finally:
        if worktree_added:
            subprocess.run(
                _git_cmd(repo, "worktree", "remove", "--force", str(checkout_dir)),
                capture_output=True,
                text=True,
                env=git_env,
                timeout=60,
                check=False,
            )
        if checkout_dir.exists():
            shutil.rmtree(checkout_dir, ignore_errors=True)
        if target_dir.exists():
            shutil.rmtree(target_dir, ignore_errors=True)

    resolved_staged = staged_binary.resolve()
    final_sha = sha256_file(resolved_staged)
    if not hmac.compare_digest(final_sha, binary_sha256):
        raise TagBuildVerificationError(
            f"staged binary digest changed before sealing result: {final_sha} != {binary_sha256}"
        )
    token = _compute_tag_build_hmac(
        binary_path=resolved_staged,
        binary_sha256=final_sha,
        tag=REQUIRED_KERNEL_TAG,
        commit_sha=inv["commit_sha"],
        cargo_lock_sha256=inv["cargo_lock_sha256"],
        toolchain_channel=inv["toolchain_channel"],
        rustc_version=inv["rustc_version"],
        schema_bundle_sha256=inv["schema_bundle_sha256"],
    )
    return TagBuildResult(
        binary_path=resolved_staged,
        binary_sha256=final_sha,
        tag=REQUIRED_KERNEL_TAG,
        commit_sha=inv["commit_sha"],
        cargo_lock_sha256=inv["cargo_lock_sha256"],
        toolchain_channel=inv["toolchain_channel"],
        rustc_version=inv["rustc_version"],
        schema_bundle_sha256=inv["schema_bundle_sha256"],
        build_duration_secs=build_duration_secs,
        total_duration_secs=time.monotonic() - t_start,
        _process_token=token,
    )


def _is_sha256_hex(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in _LOWER_HEX_CHARS for ch in value)
    )


def compute_schema_digests_bundle_sha256(
    schema_digests: Mapping[str, Any],
) -> str | None:
    """Compute canonical SHA-256 over the exact required kernel migration digest mapping."""
    if set(schema_digests.keys()) != set(REQUIRED_KERNEL_SCHEMA_MIGRATIONS):
        return None
    normalized: dict[str, str] = {}
    for name in sorted(REQUIRED_KERNEL_SCHEMA_MIGRATIONS):
        raw = schema_digests.get(name)
        if not isinstance(raw, str):
            return None
        digest = raw.strip().lower()
        if not _is_sha256_hex(digest):
            return None
        normalized[name] = digest
    canonical = json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _pick_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _clean_env(
    extra: Mapping[str, str] | None = None,
    *,
    source_env: Mapping[str, str] | None = None,
    home_dir: Path | None = None,
) -> dict[str, str]:
    """Construct a strict allowlist-only subprocess environment.

    Only keys explicitly listed in `ALLOWED_HOST_ENV_KEYS` are copied from
    `source_env` (default `os.environ`). All ambient `RSIA_*` variables
    (including `RSIA_AGENT_IDENTITIES_FILE`, `RSIA_ADMIN_TOKEN_SHA256`,
    `RSIA_HTTP_TOKEN`, etc.), provider API keys, proxies, and host `HOME`
    are excluded.
    """
    src = os.environ if source_env is None else source_env
    env: dict[str, str] = {}
    for key in ALLOWED_HOST_ENV_KEYS:
        val = src.get(key)
        if isinstance(val, str):
            env[key] = val
    if not env.get("PATH"):
        env["PATH"] = DEFAULT_SAFE_PATH
    if home_dir is not None:
        resolved_home = Path(home_dir).resolve()
        resolved_home.mkdir(parents=True, exist_ok=True)
        os.chmod(resolved_home, 0o700)
        env["HOME"] = str(resolved_home)
        env["XDG_CONFIG_HOME"] = str(resolved_home / ".config")
        env["XDG_DATA_HOME"] = str(resolved_home / ".local" / "share")
        env["XDG_CACHE_HOME"] = str(resolved_home / ".cache")
    if extra:
        for k, v in extra.items():
            env[str(k)] = str(v)
    return env


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file's raw bytes."""
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _hash_open_fd(fd: int) -> str:
    """Compute SHA-256 of an open regular file descriptor from offset 0 without mutating fd offset."""
    h = hashlib.sha256()
    offset = 0
    while True:
        chunk = os.pread(fd, 65536, offset)
        if not chunk:
            break
        h.update(chunk)
        offset += len(chunk)
    return h.hexdigest()


def _require_linux_for_paid_kernel() -> None:
    """Enforce Linux platform for paid verified kernel execution (/proc/self/fd and /proc/pid/exe)."""
    if not sys.platform.startswith("linux"):
        raise PaidKernelIdentityError(
            "paid evaluation refused: verified kernel execution requires Linux "
            f"(got platform {sys.platform!r})"
        )


def _fsync_dir(path: Path) -> None:
    """Best-effort strict fsync on a directory file descriptor."""
    dir_fd = os.open(os.fsencode(str(path)), os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _strict_json_loads_no_dup(raw: str) -> Any:
    def _pairs_hook(pairs: Sequence[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    return json.loads(raw, object_pairs_hook=_pairs_hook)


def persist_kernel_attempt_record(
    instance_dir: Path,
    *,
    arm_run_id: str,
    kernel_binary_sha256: str,
    ledger_instance_id: str | None = None,
    attempt_nonce: str | None = None,
) -> Path:
    """Atomically persist `kernel_attempt.json` via temp file + fsync + os.replace BEFORE spawning backend."""
    if type(arm_run_id) is not str or not arm_run_id:
        raise PaidKernelIdentityError("kernel attempt record requires non-empty arm_run_id")
    if not _is_sha256_hex(kernel_binary_sha256):
        raise PaidKernelIdentityError(
            "kernel attempt record requires 64-hex lowercase kernel_binary_sha256"
        )
    if (ledger_instance_id is None) != (attempt_nonce is None):
        raise PaidKernelIdentityError(
            "kernel attempt record requires both ledger_instance_id and attempt_nonce together"
        )
    if ledger_instance_id is not None:
        if not _is_sha256_hex(ledger_instance_id):
            raise PaidKernelIdentityError(
                "kernel attempt record requires 64-hex lowercase ledger_instance_id"
            )
        if not _is_sha256_hex(attempt_nonce):
            raise PaidKernelIdentityError(
                "kernel attempt record requires 64-hex lowercase attempt_nonce"
            )
    inst_dir = Path(instance_dir)
    try:
        dir_st = os.lstat(inst_dir)
    except OSError as exc:
        raise PaidKernelIdentityError(
            f"kernel attempt record instance_dir missing or unreadable: {inst_dir}: {exc}"
        ) from exc
    if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
        raise PaidKernelIdentityError(
            f"kernel attempt record instance_dir is not a real directory: {inst_dir}"
        )
    rec_path = inst_dir / KERNEL_ATTEMPT_RECORD_NAME
    if os.path.lexists(rec_path):
        raise PaidKernelIdentityError(
            f"kernel attempt record already exists at {rec_path}; refusing to overwrite"
        )
    doc: dict[str, str] = {
        "schema": KERNEL_ATTEMPT_RECORD_SCHEMA,
        "arm_run_id": arm_run_id,
        "kernel_binary_sha256": kernel_binary_sha256,
    }
    if ledger_instance_id is not None and attempt_nonce is not None:
        doc["ledger_instance_id"] = ledger_instance_id
        doc["attempt_nonce"] = attempt_nonce
    payload = (
        json.dumps(
            doc,
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("utf-8")
    tmp_path = inst_dir / f".{KERNEL_ATTEMPT_RECORD_NAME}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    created_tmp = False
    try:
        fd = os.open(
            os.fsencode(str(tmp_path)),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        created_tmp = True
        try:
            view = memoryview(payload)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("short write while persisting kernel_attempt.json")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)
        if os.path.lexists(rec_path):
            raise PaidKernelIdentityError(
                f"kernel attempt record already exists at {rec_path}; refusing to overwrite"
            )
        os.replace(tmp_path, rec_path)
        created_tmp = False
        _fsync_dir(inst_dir)
        _fsync_dir(inst_dir.parent)
    except PaidKernelIdentityError:
        if created_tmp:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise
    except OSError as exc:
        if created_tmp:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise PaidKernelIdentityError(
            f"failed to persist durable kernel attempt record at {rec_path}: {exc}"
        ) from exc
    return rec_path


def read_kernel_attempt_record_strict(
    instance_dir: Path,
    *,
    expected_arm_run_id: str,
    expected_ledger_instance_id: str | None = None,
    expected_attempt_nonce: str | None = None,
    require_ledger_binding: bool = False,
) -> str:
    """Strictly read and validate `<instance_dir>/kernel_attempt.json`, returning 64-hex digest."""
    if type(expected_arm_run_id) is not str or not expected_arm_run_id:
        raise PaidKernelIdentityError("expected_arm_run_id must be a non-empty string")
    enforce_binding = bool(
        require_ledger_binding
        or expected_ledger_instance_id is not None
        or expected_attempt_nonce is not None
    )
    if enforce_binding:
        if not _is_sha256_hex(expected_ledger_instance_id):
            raise PaidKernelIdentityError(
                "expected_ledger_instance_id must be a 64-hex lowercase string when ledger binding is verified"
            )
        if not _is_sha256_hex(expected_attempt_nonce):
            raise PaidKernelIdentityError(
                "expected_attempt_nonce must be a 64-hex lowercase string when ledger binding is verified"
            )
    inst_dir = Path(instance_dir)
    try:
        dir_st = os.lstat(inst_dir)
    except OSError as exc:
        raise PaidKernelIdentityError(
            f"prior attempt instance directory missing or unreadable ({inst_dir}): {exc}"
        ) from exc
    if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
        raise PaidKernelIdentityError(
            f"prior attempt instance directory is not a real directory: {inst_dir}"
        )
    rec_path = inst_dir / KERNEL_ATTEMPT_RECORD_NAME
    try:
        fd = os.open(
            os.fsencode(str(rec_path)),
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
        )
    except OSError as exc:
        raise PaidKernelIdentityError(
            f"prior attempt kernel digest record missing or unreadable ({rec_path}): {exc}"
        ) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > 4096:
            raise PaidKernelIdentityError(
                f"prior attempt kernel digest record is not a valid regular file: {rec_path}"
            )
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(4097)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > 4096:
        raise PaidKernelIdentityError(
            f"prior attempt kernel digest record exceeds size cap: {rec_path}"
        )
    try:
        doc = _strict_json_loads_no_dup(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise PaidKernelIdentityError(
            f"corrupt prior attempt kernel digest record ({rec_path}): {exc}"
        ) from exc
    if not isinstance(doc, dict):
        raise PaidKernelIdentityError(
            f"prior attempt kernel digest record must be a JSON object: {rec_path}"
        )
    if doc.get("schema") != KERNEL_ATTEMPT_RECORD_SCHEMA:
        raise PaidKernelIdentityError(
            f"prior attempt kernel digest record has invalid schema ({doc.get('schema')!r}): {rec_path}"
        )
    if doc.get("arm_run_id") != expected_arm_run_id:
        raise PaidKernelIdentityError(
            f"prior attempt kernel digest record arm_run_id ({doc.get('arm_run_id')!r}) "
            f"does not match expected {expected_arm_run_id!r}"
        )
    digest = doc.get("kernel_binary_sha256")
    if not _is_sha256_hex(digest):
        raise PaidKernelIdentityError(
            f"prior attempt kernel digest record has invalid kernel_binary_sha256: {digest!r}"
        )
    rec_led_id = doc.get("ledger_instance_id")
    rec_nonce = doc.get("attempt_nonce")
    if ("ledger_instance_id" in doc) != ("attempt_nonce" in doc):
        raise PaidKernelIdentityError(
            f"prior attempt kernel digest record has incomplete ledger binding fields: {rec_path}"
        )
    if "ledger_instance_id" in doc:
        if not _is_sha256_hex(rec_led_id) or not _is_sha256_hex(rec_nonce):
            raise PaidKernelIdentityError(
                f"prior attempt kernel digest record has malformed ledger_instance_id or attempt_nonce: {rec_path}"
            )
    if enforce_binding:
        assert expected_ledger_instance_id is not None and expected_attempt_nonce is not None
        if not _is_sha256_hex(rec_led_id) or not hmac.compare_digest(
            rec_led_id, expected_ledger_instance_id
        ):
            raise PaidKernelIdentityError(
                f"prior attempt kernel digest record ledger_instance_id ({rec_led_id!r}) "
                f"does not match dispatch ledger ({expected_ledger_instance_id!r})"
            )
        if not _is_sha256_hex(rec_nonce) or not hmac.compare_digest(
            rec_nonce, expected_attempt_nonce
        ):
            raise PaidKernelIdentityError(
                f"prior attempt kernel digest record attempt_nonce ({rec_nonce!r}) "
                "does not match dispatch ledger binding"
            )
    return digest


def _verify_elf_executable_header(fd: int) -> None:
    """Verify open binary fd starts with the 4-byte ELF magic header before any execution."""
    try:
        magic = os.pread(fd, 4, 0)
    except OSError as exc:
        raise PaidKernelIdentityError(
            f"paid evaluation refused: cannot read executable header from binary fd: {exc}"
        ) from exc
    if magic != _ELF_MAGIC:
        raise PaidKernelIdentityError(
            "paid evaluation refused: staged binary is not a native ELF executable "
            f"(header={magic!r})"
        )


def _parse_proc_net_tcp_listen_inodes(
    proc_net_tcp_text: str,
    *,
    port: int,
    host: str = "127.0.0.1",
) -> frozenset[str]:
    """Extract socket inode strings in TCP_LISTEN (0A) state on `<host>:<port>` from /proc/net/tcp text."""
    port_i = int(port)
    if not (1 <= port_i <= 65535):
        raise ValueError(f"invalid TCP port: {port!r}")
    packed_ip = struct.unpack("=I", socket.inet_aton(host))[0]
    expected_local = f"{packed_ip:08X}:{port_i:04X}"
    inodes: set[str] = set()
    for line_idx, raw_line in enumerate(proc_net_tcp_text.splitlines()):
        if line_idx == 0:
            continue
        parts = raw_line.split()
        if len(parts) < 10:
            continue
        if parts[1].upper() != expected_local:
            continue
        if parts[3].upper() != "0A":
            continue
        inode_str = parts[9]
        if inode_str.isdigit() and int(inode_str) > 0:
            inodes.add(inode_str)
    return frozenset(inodes)


def _read_proc_pid_socket_inodes(pid: int) -> frozenset[str]:
    """Return all `socket:[<inode>]` inodes held open in `/proc/<pid>/fd` on Linux."""
    inodes: set[str] = set()
    fd_dir = f"/proc/{int(pid)}/fd"
    with os.scandir(fd_dir) as entries:
        for entry in entries:
            try:
                target = os.readlink(entry.path)
            except (FileNotFoundError, ProcessLookupError):
                continue
            m = _SOCKET_INODE_RE.match(target)
            if m is not None:
                inodes.add(m.group(1))
    return frozenset(inodes)


def _verify_listening_socket_owned_by_pid(
    pid: int,
    port: int,
    *,
    proc_net_tcp_path: Path = Path("/proc/net/tcp"),
) -> None:
    """Verify the loopback listening TCP socket on `127.0.0.1:<port>` belongs exclusively to `pid`."""
    _require_linux_for_paid_kernel()
    try:
        tcp_text = Path(proc_net_tcp_path).read_text(encoding="ascii", errors="strict")
    except (OSError, UnicodeDecodeError) as exc:
        raise PaidKernelIdentityError(
            f"paid evaluation refused: cannot read {proc_net_tcp_path}: {exc}"
        ) from exc
    listen_inodes = _parse_proc_net_tcp_listen_inodes(tcp_text, port=int(port), host="127.0.0.1")
    if not listen_inodes:
        raise PaidKernelIdentityError(
            f"paid evaluation refused: no TCP_LISTEN socket for 127.0.0.1:{int(port)} "
            f"in {proc_net_tcp_path}"
        )
    try:
        pid_inodes = _read_proc_pid_socket_inodes(int(pid))
    except (FileNotFoundError, ProcessLookupError) as exc:
        raise ManagedBackendExitedError(
            f"managed kernel backend process (pid={int(pid)}) exited during socket ownership check"
        ) from exc
    except OSError as exc:
        raise PaidKernelIdentityError(
            f"paid evaluation refused: cannot inspect /proc/{int(pid)}/fd for socket ownership: {exc}"
        ) from exc
    if not listen_inodes.issubset(pid_inodes):
        raise PaidKernelIdentityError(
            f"paid evaluation refused: listening socket on 127.0.0.1:{int(port)} "
            f"(inodes={sorted(listen_inodes)}) is not exclusively owned by backend pid={int(pid)}"
        )


def _get_libc_prctl() -> Any:
    """Load libc `prctl` symbol once on Linux before forking child processes."""
    global _LIBC_PRCTL_CACHE, _LIBC_PRCTL_LOADED
    if _LIBC_PRCTL_LOADED:
        return _LIBC_PRCTL_CACHE
    _LIBC_PRCTL_LOADED = True
    if platform.system() != "Linux":
        _LIBC_PRCTL_CACHE = None
        return None
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    prctl_fn = libc.prctl
    prctl_fn.argtypes = [
        ctypes.c_int,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    prctl_fn.restype = ctypes.c_int
    _LIBC_PRCTL_CACHE = prctl_fn
    return _LIBC_PRCTL_CACHE


def _make_pdeathsig_preexec_fn(parent_pid: int) -> Callable[[], None] | None:
    """Build a Linux `preexec_fn` setting PR_SET_PDEATHSIG(SIGTERM) with ppid race guard."""
    if platform.system() != "Linux":
        return None
    prctl_fn = _get_libc_prctl()
    if prctl_fn is None:
        return None
    expected_ppid = int(parent_pid)
    term_sig = int(signal.SIGTERM)

    def _set_pdeathsig() -> None:
        rc = prctl_fn(_PR_SET_PDEATHSIG, term_sig, 0, 0, 0)
        if rc != 0:
            os._exit(127)
        if os.getppid() != expected_ppid:
            os._exit(127)

    return _set_pdeathsig


def _stat_proc_pid_exe(pid: int) -> tuple[int, int]:
    """Return (st_dev, st_ino) of /proc/<pid>/exe on Linux."""
    st = os.stat(f"/proc/{int(pid)}/exe")
    return int(st.st_dev), int(st.st_ino)


def _spawn_from_exec_fd(
    exec_fd: int,
    argv_tail: Sequence[str],
    *,
    env: Mapping[str, str],
    stdin: Any = subprocess.DEVNULL,
    stdout: Any = None,
    stderr: Any = None,
) -> subprocess.Popen[bytes]:
    """Spawn a child process strictly via /proc/self/fd/<N> from a verified open read-only ELF fd."""
    _require_linux_for_paid_kernel()
    fd_st = os.fstat(exec_fd)
    if not stat.S_ISREG(fd_st.st_mode) or fd_st.st_uid != os.geteuid():
        raise PaidKernelIdentityError(
            "paid evaluation refused: verified binary fd is not an owned regular file"
        )
    if stat.S_IMODE(fd_st.st_mode) != 0o500:
        raise PaidKernelIdentityError(
            f"paid evaluation refused: verified binary fd mode must be 0500 (got {oct(stat.S_IMODE(fd_st.st_mode))})"
        )
    _verify_elf_executable_header(exec_fd)
    preexec_fn = _make_pdeathsig_preexec_fn(os.getpid())
    dup_fd = os.dup(exec_fd)
    try:
        fd_path = f"/proc/self/fd/{dup_fd}"
        return subprocess.Popen(
            ["rsia", *argv_tail],
            executable=fd_path,
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
            env=dict(env),
            pass_fds=(dup_fd,),
            preexec_fn=preexec_fn,
        )
    finally:
        os.close(dup_fd)


def _run_from_exec_fd(
    exec_fd: int,
    argv_tail: Sequence[str],
    *,
    env: Mapping[str, str],
    input_bytes: bytes | None = None,
    timeout_secs: float = 30.0,
) -> tuple[int, bytes, bytes]:
    """Run a short-lived command strictly from verified exec_fd and return (returncode, stdout, stderr)."""
    proc = _spawn_from_exec_fd(
        exec_fd,
        argv_tail,
        env=env,
        stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        out, err = proc.communicate(input=input_bytes, timeout=timeout_secs)
    except BaseException:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=5.0)
        except Exception:
            pass
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        raise
    return int(proc.returncode), out, err


def read_rsia_cli_version(
    rsia_binary: Path,
    *,
    timeout_secs: float = 10.0,
    exec_fd: int | None = None,
) -> str:
    """Run `<rsia_binary> --version` under a strict whitelisted environment (via exec_fd when supplied)."""
    with tempfile.TemporaryDirectory(prefix="rsia-ver-home-") as td:
        clean_env = _clean_env(home_dir=Path(td))
        if exec_fd is not None:
            rc, out, err = _run_from_exec_fd(
                exec_fd, ["--version"], env=clean_env, timeout_secs=timeout_secs
            )
        else:
            binary = Path(rsia_binary)
            if not binary.is_file() or not os.access(binary, os.X_OK):
                raise FileNotFoundError(f"rsia binary not found or not executable: {binary}")
            proc = subprocess.run(
                [str(binary), "--version"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                env=clean_env,
                timeout=timeout_secs,
                check=False,
            )
            rc, out, err = int(proc.returncode), proc.stdout, proc.stderr
    if rc != 0:
        raise RuntimeError(
            f"rsia --version exited {rc}: {err.decode('utf-8', errors='replace')}"
        )
    return out.decode("utf-8", errors="replace").strip()


def inspect_rsia_binary(
    rsia_binary: Path,
    *,
    health_v1: Mapping[str, Any] | None = None,
    expected_binary_sha256: str | None = None,
    registered_binary_sha256: str | None = None,
    in_process_tag_build: TagBuildResult | None = None,
    exec_fd: int | None = None,
) -> dict[str, Any]:
    """Record binary SHA-256, CLI/health version, git SHA, migration digests, and `rsia-v1.0.1-kernel` identity.

    Two strictly separate verified identities are recognized:
      - `backend_identity == "registered_digest"`:
          1. `/v1/health` `git_sha` equals `REQUIRED_KERNEL_COMMIT_SHA`;
          2. `/v1/health` `schema_digests` contains the exact 7 kernel migrations with
             exact SHA-256 digest values matching `REQUIRED_KERNEL_SCHEMA_BUNDLE_SHA256`;
          3. `registered_binary_sha256` (default `REGISTERED_KERNEL_BINARY_SHA256`) is a
             non-empty registered 64-hex SHA-256 digest;
          4. `expected_binary_sha256` is explicitly supplied as a 64-hex SHA-256 digest
             and equals BOTH on-disk `binary_sha256` AND the registered digest.
      - `backend_identity == "built_from_tag"`:
          1. `/v1/health` `git_sha` equals `REQUIRED_KERNEL_COMMIT_SHA`;
          2. `/v1/health` `schema_digests` bundle equals `REQUIRED_KERNEL_SCHEMA_BUNDLE_SHA256`;
          3. `in_process_tag_build` is an untampered in-process `TagBuildResult` minted
             by `build_verified_v1_0_1_kernel_from_tag` in this exact process and matches
             both `binary_path` and on-disk `binary_sha256` (never accepted from an
             external proof file or CLI flag).
      - Otherwise `backend_identity == "unverified"`.

    `lc02a_complete` accepts either `"registered_digest"` or `"built_from_tag"`.
    Paid evaluation entry accepts ONLY `"registered_digest"` (see
    `require_registered_kernel_binary_for_paid_entry`).
    """
    if in_process_tag_build is not None and not isinstance(in_process_tag_build, TagBuildResult):
        raise TypeError(
            "in_process_tag_build must be an in-process TagBuildResult from "
            "build_verified_v1_0_1_kernel_from_tag; external provenance files/dicts are forbidden"
        )
    binary = Path(rsia_binary).resolve()
    binary_sha256 = _hash_open_fd(exec_fd) if exec_fd is not None else sha256_file(binary)
    cli_version = read_rsia_cli_version(binary, exec_fd=exec_fd)

    health_version: str | None = None
    git_sha: str | None = None
    schema_migrations: list[str] = []
    schema_bundle_sha256: str | None = None
    guarantee_tier: str | None = None
    bank_epoch_id: Any = None
    if isinstance(health_v1, Mapping):
        raw_ver = health_v1.get("version")
        health_version = str(raw_ver) if isinstance(raw_ver, str) and raw_ver else None
        raw_sha = health_v1.get("git_sha")
        git_sha = str(raw_sha).strip().lower() if isinstance(raw_sha, str) and raw_sha.strip() else None
        raw_digests = health_v1.get("schema_digests")
        if isinstance(raw_digests, Mapping):
            schema_migrations = sorted(str(k) for k in raw_digests.keys())
            schema_bundle_sha256 = compute_schema_digests_bundle_sha256(raw_digests)
        raw_tier = health_v1.get("guarantee_tier")
        guarantee_tier = str(raw_tier) if isinstance(raw_tier, str) else None
        bank_epoch_id = health_v1.get("bank_epoch_id")

    reg_raw = (
        REGISTERED_KERNEL_BINARY_SHA256
        if registered_binary_sha256 is None
        else registered_binary_sha256
    )
    reg_norm = reg_raw.strip().lower() if isinstance(reg_raw, str) else ""
    registered_set = _is_sha256_hex(reg_norm)

    exp_norm = (
        expected_binary_sha256.strip().lower()
        if isinstance(expected_binary_sha256, str)
        else ""
    )
    expected_provided = _is_sha256_hex(exp_norm)

    git_sha_matches = bool(git_sha == REQUIRED_KERNEL_COMMIT_SHA)
    schema_digests_match = bool(
        schema_bundle_sha256 == REQUIRED_KERNEL_SCHEMA_BUNDLE_SHA256
    )
    binary_matches_expected = bool(expected_provided and binary_sha256 == exp_norm)
    binary_matches_registered = bool(
        registered_set and binary_matches_expected and binary_sha256 == reg_norm
    )
    built_from_tag_verified = _verify_in_process_tag_build(
        in_process_tag_build,
        binary_path=binary,
        binary_sha256=binary_sha256,
    )

    if git_sha_matches and schema_digests_match and binary_matches_registered:
        backend_identity = BACKEND_IDENTITY_REGISTERED_DIGEST
    elif git_sha_matches and schema_digests_match and built_from_tag_verified:
        backend_identity = BACKEND_IDENTITY_BUILT_FROM_TAG
    else:
        backend_identity = BACKEND_IDENTITY_UNVERIFIED

    matches_tag = backend_identity in (
        BACKEND_IDENTITY_REGISTERED_DIGEST,
        BACKEND_IDENTITY_BUILT_FROM_TAG,
    )
    paid_entry_eligible = backend_identity == BACKEND_IDENTITY_REGISTERED_DIGEST
    return {
        "binary_path": str(binary),
        "binary_sha256": binary_sha256,
        "binary_cli_version": cli_version,
        "binary_health_version": health_version,
        "binary_git_sha": git_sha,
        "schema_migrations": schema_migrations,
        "schema_bundle_sha256": schema_bundle_sha256,
        "required_schema_bundle_sha256": REQUIRED_KERNEL_SCHEMA_BUNDLE_SHA256,
        "git_sha_matches": git_sha_matches,
        "schema_digests_match": schema_digests_match,
        "expected_binary_sha256_provided": expected_provided,
        "binary_sha256_matches_expected": binary_matches_expected,
        "registered_binary_sha256_set": registered_set,
        "binary_sha256_matches_registered": binary_matches_registered,
        "built_from_tag_verified": built_from_tag_verified,
        "backend_identity": backend_identity,
        "paid_entry_eligible": paid_entry_eligible,
        "guarantee_tier": guarantee_tier,
        "bank_epoch_id": bank_epoch_id,
        "required_kernel_tag": REQUIRED_KERNEL_TAG,
        "required_kernel_commit_sha": REQUIRED_KERNEL_COMMIT_SHA,
        "matches_v1_0_1_kernel_tag": matches_tag,
    }


def _load_memmin_surrogate_classes() -> tuple[type, type]:
    """Lazily load MemMinSurrogateServer and MemMinStore without circular imports."""
    import importlib

    repo_root = str(Path(__file__).resolve().parents[2])
    added = False
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
        added = True
    prev, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        srv_mod = importlib.import_module("eval.memmin.server")
        store_mod = importlib.import_module("eval.memmin.store")
        return srv_mod.MemMinSurrogateServer, store_mod.MemMinStore
    finally:
        sys.dont_write_bytecode = prev
        if added and repo_root in sys.path:
            sys.path.remove(repo_root)


def _paths_overlap_strict(a: Path, b: Path) -> bool:
    ra = Path(os.path.realpath(str(a)))
    rb = Path(os.path.realpath(str(b)))
    return ra == rb or rb in ra.parents or ra in rb.parents


def _authoritative_registered_digest() -> str:
    """Read the authoritative module constant REGISTERED_KERNEL_BINARY_SHA256 (no caller override)."""
    reg_raw = REGISTERED_KERNEL_BINARY_SHA256
    reg_norm = reg_raw.strip().lower() if isinstance(reg_raw, str) else ""
    if not _is_sha256_hex(reg_norm):
        raise PaidKernelIdentityError(
            "paid evaluation refused: REGISTERED_KERNEL_BINARY_SHA256 is empty or invalid; "
            "register the authoritative host binary digest before paid dispatch"
        )
    return reg_norm


def require_registered_kernel_binary_for_paid_entry(
    backend_binary_info: Mapping[str, Any] | None,
) -> str:
    """Enforce that paid evaluation dispatch accepts ONLY `registered_digest` matching the module constant.

    Always reads `REGISTERED_KERNEL_BINARY_SHA256` directly from this module;
    callers cannot supply an override digest. Raises `PaidKernelIdentityError`
    whenever `REGISTERED_KERNEL_BINARY_SHA256` is empty/invalid or
    `backend_binary_info` does not satisfy full registered digest verification.
    """
    reg_norm = _authoritative_registered_digest()
    if not isinstance(backend_binary_info, Mapping):
        raise PaidKernelIdentityError(
            "paid evaluation refused: backend_binary_info is missing"
        )
    identity = backend_binary_info.get("backend_identity")
    if identity != BACKEND_IDENTITY_REGISTERED_DIGEST:
        raise PaidKernelIdentityError(
            "paid evaluation refused: requires backend_identity='registered_digest', "
            f"got {identity!r} (built_from_tag is accepted for LC-02a smoke only)"
        )
    if backend_binary_info.get("paid_entry_eligible") is not True:
        raise PaidKernelIdentityError(
            "paid evaluation refused: backend_binary_info.paid_entry_eligible is not True"
        )
    if backend_binary_info.get("git_sha_matches") is not True:
        raise PaidKernelIdentityError(
            "paid evaluation refused: backend /v1/health git_sha does not match rsia-v1.0.1-kernel"
        )
    if backend_binary_info.get("schema_digests_match") is not True:
        raise PaidKernelIdentityError(
            "paid evaluation refused: backend /v1/health schema_digests do not match rsia-v1.0.1-kernel"
        )
    if backend_binary_info.get("binary_sha256_matches_registered") is not True:
        raise PaidKernelIdentityError(
            "paid evaluation refused: binary_sha256_matches_registered is not True"
        )
    bin_sha = backend_binary_info.get("binary_sha256")
    if not _is_sha256_hex(bin_sha) or not hmac.compare_digest(bin_sha, reg_norm):
        raise PaidKernelIdentityError(
            "paid evaluation refused: binary_sha256 does not equal REGISTERED_KERNEL_BINARY_SHA256"
        )
    return bin_sha


def _unlock_and_remove_stage_dir(stage_dir: Path | None) -> None:
    """Restore write permission on a private staging directory and delete it cleanly."""
    if stage_dir is None or not os.path.lexists(stage_dir):
        return
    try:
        os.chmod(stage_dir, 0o700)
    except OSError:
        pass
    try:
        for child in stage_dir.iterdir():
            try:
                if not child.is_symlink():
                    os.chmod(child, 0o700)
            except OSError:
                pass
    except OSError:
        pass
    shutil.rmtree(stage_dir, ignore_errors=True)


_COPY_CHUNK_BYTES = 65536


def cleanup_stale_kernel_stage_dirs(parent_dir: Path | None = None) -> list[Path]:
    """Safely remove orphaned private staging dirs from dead processes (e.g. after SIGKILL).

    Never follows symlinks, never touches other users' directories, and never
    removes a staging directory held by any live process (verified both via
    in-process active registries and non-blocking exclusive `fcntl.flock` on
    `.owner.lock`).
    """
    base = Path(tempfile.gettempdir()) if parent_dir is None else Path(parent_dir)
    try:
        base_resolved = base.resolve()
        entries = list(base_resolved.iterdir())
    except OSError:
        return []

    active_realpaths: set[str] = set()
    with _ACTIVE_HANDLES_LOCK:
        for h in _ACTIVE_KERNEL_HANDLES:
            try:
                if type(h) is VerifiedKernelHandle:
                    sd = object.__getattribute__(h, "_stage_dir")
                    if isinstance(sd, Path):
                        active_realpaths.add(os.path.realpath(str(sd)))
            except Exception:
                pass
        for pr in _ACTIVE_PREFLIGHT_RESOURCES:
            try:
                sd = pr.stage_dir
                if isinstance(sd, Path):
                    active_realpaths.add(os.path.realpath(str(sd)))
            except Exception:
                pass

    my_euid = os.geteuid()
    removed: list[Path] = []
    for cand in entries:
        if not cand.name.startswith(KERNEL_STAGE_DIR_PREFIX):
            continue
        try:
            st = os.lstat(cand)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != my_euid:
            continue
        if os.path.realpath(str(cand)) in active_realpaths:
            continue
        lock_path = cand / _STAGE_OWNER_LOCK_NAME
        lock_fd = -1
        try:
            lock_fd = os.open(
                os.fsencode(str(lock_path)),
                os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
            )
            lst = os.fstat(lock_fd)
            if not stat.S_ISREG(lst.st_mode) or lst.st_uid != my_euid:
                continue
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                continue
            # Re-verify directory identity while holding exclusive flock.
            st2 = os.lstat(cand)
            if (
                stat.S_ISLNK(st2.st_mode)
                or not stat.S_ISDIR(st2.st_mode)
                or st2.st_uid != my_euid
                or int(st2.st_dev) != int(st.st_dev)
                or int(st2.st_ino) != int(st.st_ino)
            ):
                continue
            _unlock_and_remove_stage_dir(cand)
            if not os.path.lexists(cand):
                removed.append(cand)
        except OSError:
            continue
        finally:
            if lock_fd >= 0:
                try:
                    os.close(lock_fd)
                except OSError:
                    pass
    return removed


def _copy_and_hash_binary_from_single_fd(
    binary_path: Path,
    *,
    forbidden_roots: Sequence[Path] = (),
    preflight_res: _ActivePreflightResource | None = None,
) -> tuple[Path, Path, int, str, int, int, int]:
    """Open `binary_path` once (O_NOFOLLOW), lock a private temp dir BEFORE renaming to `KERNEL_STAGE_DIR_PREFIX`, copy/hash binary, and keep open fds.

    Uses a non-matching init prefix (`_KERNEL_STAGE_INIT_PREFIX`) until
    `.owner.lock` is created and locked with non-blocking exclusive `flock`,
    then atomically renames to `KERNEL_STAGE_DIR_PREFIX` BEFORE copying binary
    bytes so concurrent `cleanup_stale_kernel_stage_dirs()` can never observe
    an unlocked staging directory. When `preflight_res` is provided, registers
    the staging directory and descriptors immediately upon creation so a
    `SIGTERM`/`SIGINT` before or during the copy cleans up deterministically.
    """
    try:
        src_fd = os.open(
            os.fsencode(str(binary_path)),
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
        )
    except OSError as exc:
        raise PaidKernelIdentityError(
            f"paid evaluation refused: cannot open regular non-symlink rsia_binary {binary_path}: {exc}"
        ) from exc

    stage_dir: Path | None = None
    staged_fd: int | None = None
    stage_lock_fd: int | None = None
    try:
        before_st = os.fstat(src_fd)
        if not stat.S_ISREG(before_st.st_mode):
            raise PaidKernelIdentityError(
                f"paid evaluation refused: rsia_binary is not a regular file: {binary_path}"
            )
        if (before_st.st_mode & 0o111) == 0:
            raise PaidKernelIdentityError(
                f"paid evaluation refused: rsia_binary is not executable: {binary_path}"
            )
        if before_st.st_size <= 0:
            raise PaidKernelIdentityError(
                f"paid evaluation refused: rsia_binary is empty: {binary_path}"
            )

        # Create under non-matching init prefix so concurrent stale-dir sweeps never race before flock.
        init_dir = Path(tempfile.mkdtemp(prefix=_KERNEL_STAGE_INIT_PREFIX)).resolve()
        stage_dir = init_dir
        if preflight_res is not None:
            with _ACTIVE_HANDLES_LOCK:
                preflight_res.stage_dir = init_dir
        os.chmod(init_dir, 0o700)
        dir_st = os.lstat(init_dir)
        if (
            stat.S_ISLNK(dir_st.st_mode)
            or not stat.S_ISDIR(dir_st.st_mode)
            or dir_st.st_uid != os.geteuid()
            or stat.S_IMODE(dir_st.st_mode) != 0o700
        ):
            raise PaidKernelIdentityError(
                f"paid evaluation refused: private staging directory ownership/mode invalid: {init_dir}"
            )
        for forb in forbidden_roots:
            if _paths_overlap_strict(init_dir, Path(forb)):
                raise PaidKernelIdentityError(
                    f"paid evaluation refused: private staging directory ({init_dir}) "
                    f"overlaps forbidden root ({forb})"
                )

        lock_path = init_dir / _STAGE_OWNER_LOCK_NAME
        stage_lock_fd = os.open(
            os.fsencode(str(lock_path)),
            os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        if preflight_res is not None:
            with _ACTIVE_HANDLES_LOCK:
                preflight_res.stage_lock_fd = stage_lock_fd
        fcntl.flock(stage_lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.write(stage_lock_fd, f"{os.getpid()}\n".encode("ascii"))
        os.fsync(stage_lock_fd)

        # Now that exclusive flock is held, atomically rename to the formal KERNEL_STAGE_DIR_PREFIX.
        final_stage_dir: Path | None = None
        for _ in range(16):
            cand = init_dir.parent / f"{KERNEL_STAGE_DIR_PREFIX}{secrets.token_hex(8)}"
            if os.path.lexists(cand):
                continue
            for forb in forbidden_roots:
                if _paths_overlap_strict(cand, Path(forb)):
                    raise PaidKernelIdentityError(
                        f"paid evaluation refused: private staging directory ({cand}) "
                        f"overlaps forbidden root ({forb})"
                    )
            try:
                os.rename(init_dir, cand)
                final_stage_dir = cand
                break
            except FileExistsError:
                continue
        if final_stage_dir is None:
            raise PaidKernelIdentityError(
                "paid evaluation refused: unable to rename private staging directory atomically"
            )
        stage_dir = final_stage_dir
        if preflight_res is not None:
            with _ACTIVE_HANDLES_LOCK:
                preflight_res.stage_dir = final_stage_dir

        staged_bin = stage_dir / "rsia"
        dst_fd = os.open(
            os.fsencode(str(staged_bin)),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o700,
        )
        h = hashlib.sha256()
        total_read = 0
        try:
            while True:
                chunk = os.read(src_fd, _COPY_CHUNK_BYTES)
                if not chunk:
                    break
                total_read += len(chunk)
                h.update(chunk)
                view = memoryview(chunk)
                written = 0
                while written < len(view):
                    n = os.write(dst_fd, view[written:])
                    if n <= 0:
                        raise OSError("short write while staging verified kernel binary")
                    written += n
            after_st = os.fstat(src_fd)
            copied_sha256 = h.hexdigest()
            after_src_sha256 = _hash_open_fd(src_fd)
            if (
                total_read != before_st.st_size
                or after_st.st_size != before_st.st_size
                or after_st.st_mtime_ns != before_st.st_mtime_ns
                or after_st.st_ctime_ns != before_st.st_ctime_ns
                or after_st.st_dev != before_st.st_dev
                or after_st.st_ino != before_st.st_ino
                or not hmac.compare_digest(after_src_sha256, copied_sha256)
            ):
                raise PaidKernelIdentityError(
                    "paid evaluation refused: rsia_binary changed while copying from source file descriptor"
                )
            os.fsync(dst_fd)
            os.fchmod(dst_fd, 0o500)
            dst_st = os.fstat(dst_fd)
        finally:
            os.close(dst_fd)

        if (
            not stat.S_ISREG(dst_st.st_mode)
            or dst_st.st_uid != os.geteuid()
            or stat.S_IMODE(dst_st.st_mode) != 0o500
        ):
            raise PaidKernelIdentityError(
                "paid evaluation refused: staged binary ownership/mode verification failed"
            )
        staged_fd = os.open(
            os.fsencode(str(staged_bin)),
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
        )
        if preflight_res is not None:
            with _ACTIVE_HANDLES_LOCK:
                preflight_res.staged_fd = staged_fd
        fd_st = os.fstat(staged_fd)
        if (
            not stat.S_ISREG(fd_st.st_mode)
            or fd_st.st_uid != os.geteuid()
            or stat.S_IMODE(fd_st.st_mode) != 0o500
            or int(fd_st.st_dev) != int(dst_st.st_dev)
            or int(fd_st.st_ino) != int(dst_st.st_ino)
        ):
            raise PaidKernelIdentityError(
                "paid evaluation refused: reopened staged binary fd does not match copied inode/mode"
            )
        # Pre-execution ELF magic check: refuse scripts (#!) and non-ELF files before launching anything.
        _verify_elf_executable_header(staged_fd)
        return (
            stage_dir,
            staged_bin,
            staged_fd,
            copied_sha256,
            int(dst_st.st_dev),
            int(dst_st.st_ino),
            stage_lock_fd,
        )
    except PaidKernelIdentityError:
        if preflight_res is None:
            if staged_fd is not None:
                try:
                    os.close(staged_fd)
                except OSError:
                    pass
            _unlock_and_remove_stage_dir(stage_dir)
            if stage_lock_fd is not None:
                try:
                    os.close(stage_lock_fd)
                except OSError:
                    pass
        raise
    except OSError as exc:
        if preflight_res is None:
            if staged_fd is not None:
                try:
                    os.close(staged_fd)
                except OSError:
                    pass
            _unlock_and_remove_stage_dir(stage_dir)
            if stage_lock_fd is not None:
                try:
                    os.close(stage_lock_fd)
                except OSError:
                    pass
        raise PaidKernelIdentityError(
            f"paid evaluation refused: failed to stage verified kernel binary: {exc}"
        ) from exc
    finally:
        os.close(src_fd)


def _probe_wrong_token_rejected(
    base_url: str,
    *,
    valid_token: str,
    timeout_secs: float = 5.0,
) -> None:
    """Confirm /v1/health rejects a mismatched bearer token with 401/403 (defeats open-auth spoofing)."""
    wrong_token = secrets.token_hex(24)
    if hmac.compare_digest(wrong_token, valid_token):
        wrong_token = wrong_token + "x"
    req = urllib.request.Request(
        f"{base_url}/v1/health",
        headers={
            "Authorization": f"Bearer {wrong_token}",
            "Accept": "application/json",
        },
        method="GET",
    )
    try:
        with _NO_ENV_PROXY_OPENER.open(req, timeout=timeout_secs) as resp:
            status = int(resp.status)
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        try:
            exc.close()
        except Exception:
            pass
        if code in (401, 403):
            return
        raise PaidKernelIdentityError(
            f"paid evaluation refused: unexpected HTTP {code} on wrong-token /v1/health probe"
        ) from exc
    except Exception as exc:
        raise ManagedBackendExitedError(
            f"wrong-token /v1/health probe failed: {exc}"
        ) from exc
    raise PaidKernelIdentityError(
        f"paid evaluation refused: /v1/health accepted invalid bearer token (HTTP {status})"
    )


def _verify_health_payload_matches_kernel(health_v1: Mapping[str, Any]) -> tuple[str, str]:
    """Validate /v1/health git_sha and 7-migration bundle SHA-256 against rsia-v1.0.1-kernel."""
    raw_sha = health_v1.get("git_sha")
    git_sha = str(raw_sha).strip().lower() if isinstance(raw_sha, str) and raw_sha.strip() else ""
    if git_sha != REQUIRED_KERNEL_COMMIT_SHA:
        raise PaidKernelIdentityError(
            f"paid evaluation refused: live /v1/health git_sha ({git_sha!r}) != {REQUIRED_KERNEL_COMMIT_SHA!r}"
        )
    raw_digests = health_v1.get("schema_digests")
    bundle = (
        compute_schema_digests_bundle_sha256(raw_digests)
        if isinstance(raw_digests, Mapping)
        else None
    )
    if bundle != REQUIRED_KERNEL_SCHEMA_BUNDLE_SHA256:
        raise PaidKernelIdentityError(
            "paid evaluation refused: live /v1/health schema_digests do not match rsia-v1.0.1-kernel"
        )
    return git_sha, bundle


def _verify_staged_fd_and_dir(
    stage_dir: Path,
    staged_binary_path: Path,
    staged_fd: int,
    *,
    expected_sha256: str,
    expected_dev: int,
    expected_ino: int,
) -> None:
    """Verify private 0700 stage_dir, 0500 staged_bin, and open fd ownership, (dev, ino), and SHA-256."""
    try:
        dir_st = os.lstat(stage_dir)
    except OSError as exc:
        raise PaidKernelIdentityError(
            f"paid evaluation refused: private staging directory missing or unreadable: {exc}"
        ) from exc
    if (
        stat.S_ISLNK(dir_st.st_mode)
        or not stat.S_ISDIR(dir_st.st_mode)
        or dir_st.st_uid != os.geteuid()
        or stat.S_IMODE(dir_st.st_mode) != 0o700
    ):
        raise PaidKernelIdentityError(
            "paid evaluation refused: private staging directory ownership or mode changed"
        )
    try:
        fd_st = os.fstat(staged_fd)
    except OSError as exc:
        raise PaidKernelIdentityError(
            f"paid evaluation refused: staged kernel binary fd unreadable: {exc}"
        ) from exc
    if (
        not stat.S_ISREG(fd_st.st_mode)
        or fd_st.st_uid != os.geteuid()
        or stat.S_IMODE(fd_st.st_mode) != 0o500
    ):
        raise PaidKernelIdentityError(
            "paid evaluation refused: staged kernel binary fd ownership or mode changed"
        )
    if int(fd_st.st_dev) != expected_dev or int(fd_st.st_ino) != expected_ino:
        raise PaidKernelIdentityError(
            "paid evaluation refused: staged kernel binary fd inode changed unexpectedly"
        )
    try:
        path_st = os.lstat(staged_binary_path)
    except OSError as exc:
        raise PaidKernelIdentityError(
            f"paid evaluation refused: staged kernel binary path missing or unreadable: {exc}"
        ) from exc
    if (
        stat.S_ISLNK(path_st.st_mode)
        or not stat.S_ISREG(path_st.st_mode)
        or int(path_st.st_dev) != expected_dev
        or int(path_st.st_ino) != expected_ino
        or path_st.st_uid != os.geteuid()
        or stat.S_IMODE(path_st.st_mode) != 0o500
    ):
        raise PaidKernelIdentityError(
            "paid evaluation refused: staged kernel binary path inode/mode/owner diverged from fd"
        )
    try:
        actual_sha = _hash_open_fd(staged_fd)
    except OSError as exc:
        raise PaidKernelIdentityError(
            f"paid evaluation refused: cannot re-hash staged kernel binary fd: {exc}"
        ) from exc
    if not hmac.compare_digest(actual_sha, expected_sha256):
        raise PaidKernelIdentityError(
            "paid evaluation refused: staged kernel binary digest changed after staging"
        )


def _verify_running_process_matches_fd(
    proc: subprocess.Popen[bytes],
    *,
    exec_fd: int,
    expected_sha256: str,
    expected_dev: int,
    expected_ino: int,
) -> None:
    """Re-hash the open binary fd AND verify /proc/<pid>/exe (st_dev, st_ino) equals the fd."""
    _require_linux_for_paid_kernel()
    if proc.poll() is not None:
        raise ManagedBackendExitedError(
            f"managed kernel backend process (pid={proc.pid}) exited before /proc verification"
        )
    try:
        fd_st = os.fstat(exec_fd)
    except OSError as exc:
        raise PaidKernelIdentityError(
            f"paid evaluation refused: cannot fstat verified kernel fd: {exc}"
        ) from exc
    if (
        not stat.S_ISREG(fd_st.st_mode)
        or fd_st.st_uid != os.geteuid()
        or stat.S_IMODE(fd_st.st_mode) != 0o500
        or int(fd_st.st_dev) != expected_dev
        or int(fd_st.st_ino) != expected_ino
    ):
        raise PaidKernelIdentityError(
            "paid evaluation refused: verified kernel fd metadata diverged after launch"
        )
    actual_sha = _hash_open_fd(exec_fd)
    if not hmac.compare_digest(actual_sha, expected_sha256):
        raise PaidKernelIdentityError(
            "paid evaluation refused: post-start fd digest re-check mismatch"
        )
    try:
        exe_dev, exe_ino = _stat_proc_pid_exe(int(proc.pid))
    except OSError as exc:
        if proc.poll() is None:
            try:
                proc.wait(timeout=0.05)
            except subprocess.TimeoutExpired:
                pass
        if proc.poll() is not None:
            raise ManagedBackendExitedError(
                f"managed kernel backend process (pid={proc.pid}) exited during /proc/pid/exe check"
            ) from exc
        raise PaidKernelIdentityError(
            f"paid evaluation refused: cannot stat /proc/{proc.pid}/exe: {exc}"
        ) from exc
    if (exe_dev, exe_ino) != (expected_dev, expected_ino):
        raise PaidKernelIdentityError(
            f"paid evaluation refused: /proc/{proc.pid}/exe (dev={exe_dev}, ino={exe_ino}) "
            f"does not match verified binary fd (dev={expected_dev}, ino={expected_ino})"
        )
    if proc.poll() is not None:
        raise ManagedBackendExitedError(
            f"managed kernel backend process (pid={proc.pid}) exited immediately after /proc verification"
        )


def _compute_kernel_handle_hmac(
    *,
    handle_id: str,
    stage_dir: Path,
    staged_binary_path: Path,
    binary_sha256: str,
    staged_dev: int,
    staged_ino: int,
    registered_sha256: str,
    git_sha: str,
    schema_bundle_sha256: str,
) -> bytes:
    payload = json.dumps(
        {
            "handle_id": handle_id,
            "stage_dir": str(Path(stage_dir).resolve()),
            "staged_binary_path": str(Path(staged_binary_path).resolve()),
            "binary_sha256": binary_sha256,
            "staged_dev": int(staged_dev),
            "staged_ino": int(staged_ino),
            "registered_sha256": registered_sha256,
            "git_sha": git_sha,
            "schema_bundle_sha256": schema_bundle_sha256,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(_PROCESS_KERNEL_HANDLE_SECRET, payload, hashlib.sha256).digest()


def _surrogate_mode_for_arm(arm: str) -> str | None:
    if arm in ("Mem-Min", "mem_min"):
        return "mem_min"
    if arm in ("No-Mem-Matched", "no_mem_matched"):
        return "no_mem_matched"
    return None


def _require_exact_verified_handle(handle: Any) -> "VerifiedKernelHandle":
    """Require exact `VerifiedKernelHandle` class (refuse subclasses and duck objects)."""
    if type(handle) is not VerifiedKernelHandle:
        raise PaidKernelIdentityError(
            "paid evaluation refused: exact VerifiedKernelHandle instance is required "
            f"(got {type(handle).__name__})"
        )
    return handle


def _get_handle_lock(handle: Any) -> Any:
    _require_exact_verified_handle(handle)
    try:
        lock = object.__getattribute__(handle, "_lock")
    except AttributeError as exc:
        raise PaidKernelIdentityError(
            "paid evaluation refused: uninitialized or forged VerifiedKernelHandle"
        ) from exc
    if type(lock) is not _RLOCK_TYPE:
        raise PaidKernelIdentityError(
            "paid evaluation refused: forged or tampered VerifiedKernelHandle lock"
        )
    return lock


def cleanup_all_active_kernel_handles() -> None:
    """Stop every live managed/preflight backend and remove every active private staging directory."""
    with _ACTIVE_HANDLES_LOCK:
        handles = list(_ACTIVE_KERNEL_HANDLES)
        preflights = list(_ACTIVE_PREFLIGHT_RESOURCES)
        _ACTIVE_PREFLIGHT_RESOURCES.clear()
    for pr in preflights:
        srv = pr.serve_proc
        pr.serve_proc = None
        if srv is not None:
            try:
                srv.close()
            except Exception:
                pass
        fd = pr.staged_fd
        pr.staged_fd = None
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        sd = pr.stage_dir
        pr.stage_dir = None
        if sd is not None:
            try:
                _unlock_and_remove_stage_dir(sd)
            except Exception:
                pass
        td = pr.tmp_dir
        pr.tmp_dir = None
        if td is not None:
            try:
                shutil.rmtree(td, ignore_errors=True)
            except Exception:
                pass
        lfd = pr.stage_lock_fd
        pr.stage_lock_fd = None
        if lfd is not None:
            try:
                os.close(lfd)
            except OSError:
                pass
    for h in handles:
        try:
            if type(h) is VerifiedKernelHandle:
                VerifiedKernelHandle.close(h)
        except Exception:
            pass


atexit.register(cleanup_all_active_kernel_handles)


@contextlib.contextmanager
def install_kernel_handle_signal_cleanup() -> Iterator[None]:
    """Install main-thread SIGTERM/SIGINT handlers that clean up active/preflight resources and chain prior handlers."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    prev_handlers: dict[int, Any] = {}

    def _handle_termination_signal(signum: int, frame: Any) -> None:
        global _SIGNAL_CLEANUP_IN_PROGRESS
        with _SIGNAL_CLEANUP_LOCK:
            if _SIGNAL_CLEANUP_IN_PROGRESS:
                return
            _SIGNAL_CLEANUP_IN_PROGRESS = True
        try:
            cleanup_all_active_kernel_handles()
        finally:
            with _SIGNAL_CLEANUP_LOCK:
                _SIGNAL_CLEANUP_IN_PROGRESS = False
        prev = prev_handlers.get(int(signum))
        if callable(prev):
            prev(signum, frame)
            return
        raise SystemExit(128 + int(signum))

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            prev = signal.getsignal(sig)
            if prev == signal.SIG_IGN:
                continue
            prev_handlers[int(sig)] = prev
            signal.signal(sig, _handle_termination_signal)
        except (OSError, ValueError):
            pass
    try:
        yield
    finally:
        for sig_num, prev in prev_handlers.items():
            try:
                if signal.getsignal(sig_num) is _handle_termination_signal:
                    signal.signal(sig_num, prev)
            except (OSError, ValueError):
                pass


class VerifiedKernelHandle:
    """Process-bound handle owning a private staged verified `rsia` fd and per-attempt backend/surrogate lifecycle.

    Minted exclusively by `verify_registered_kernel_binary_for_paid_entry`.
    Uses strict `__slots__` (no `__dict__`), exact-type checks (`type(h) is
    VerifiedKernelHandle`), and unbound class-method verification so subclasses
    and `__class__`-spoofed duck objects are refused even when
    `REGISTERED_KERNEL_BINARY_SHA256` is empty. External callers cannot forge a
    valid handle, registered digest is read exclusively from the module constant
    `REGISTERED_KERNEL_BINARY_SHA256`, each attempt durably persists
    `kernel_attempt.json` before launching a fresh isolated `rsia serve`
    strictly via `/proc/self/fd/<N>` against a brand-new empty DB under
    `<eval_root>/<registration_id>/instances/<arm_run_id>/` (plus a fresh
    `MemMinSurrogateServer` for Gate 0 arms), verifies listening socket PID
    ownership before probing `/v1/health` or handing out tokens, and never
    reuses or restarts an instance in place.
    """

    __slots__ = (
        "_lock",
        "_handle_id",
        "_stage_dir",
        "_staged_binary_path",
        "_staged_fd",
        "_stage_lock_fd",
        "_source_binary_path",
        "_binary_sha256",
        "_staged_dev",
        "_staged_ino",
        "_registered_sha256",
        "_verified_info",
        "_canonical_tools_list_bytes",
        "_process_token",
        "_closed",
        "_active_arm_run_id",
        "_active_serve",
        "_active_surrogate",
        "_active_pid",
        "_active_backend_port",
        "_active_backend_token",
        "_active_port",
        "_active_http_token",
        "_managed_launches",
        "_used_arm_run_ids",
        "_attempt_history",
    )

    def __init__(
        self,
        *,
        handle_id: str,
        stage_dir: Path,
        staged_binary_path: Path,
        staged_fd: int,
        stage_lock_fd: int | None = None,
        source_binary_path: Path,
        binary_sha256: str,
        staged_dev: int,
        staged_ino: int,
        registered_sha256: str,
        verified_info: Mapping[str, Any],
        canonical_tools_list_bytes: bytes,
        _process_token: bytes,
    ) -> None:
        self._lock = threading.RLock()
        self._handle_id = str(handle_id)
        self._stage_dir = Path(stage_dir).resolve()
        self._staged_binary_path = Path(staged_binary_path).resolve()
        self._staged_fd: int | None = int(staged_fd)
        self._stage_lock_fd: int | None = int(stage_lock_fd) if stage_lock_fd is not None else None
        self._source_binary_path = Path(source_binary_path)
        self._binary_sha256 = str(binary_sha256)
        self._staged_dev = int(staged_dev)
        self._staged_ino = int(staged_ino)
        self._registered_sha256 = str(registered_sha256)
        self._verified_info = dict(verified_info)
        self._canonical_tools_list_bytes = bytes(canonical_tools_list_bytes)
        self._process_token = bytes(_process_token)
        self._closed = False
        self._active_arm_run_id: str | None = None
        self._active_serve: RsiaServeProcess | None = None
        self._active_surrogate: Any | None = None
        self._active_pid: int | None = None
        self._active_backend_port: int | None = None
        self._active_backend_token: str | None = None
        self._active_port: int | None = None
        self._active_http_token: str | None = None
        self._managed_launches = 0
        self._used_arm_run_ids: set[str] = set()
        self._attempt_history: list[dict[str, Any]] = []
        with _ACTIVE_HANDLES_LOCK:
            _ACTIVE_KERNEL_HANDLES.add(self)

    @property
    def handle_id(self) -> str:
        return self._handle_id

    @property
    def stage_dir(self) -> Path:
        return self._stage_dir

    @property
    def staged_binary_path(self) -> Path:
        return self._staged_binary_path

    @property
    def source_binary_path(self) -> Path:
        return self._source_binary_path

    @property
    def binary_sha256(self) -> str:
        return self._binary_sha256

    @property
    def backend_identity(self) -> str:
        return str(self._verified_info.get("backend_identity", BACKEND_IDENTITY_UNVERIFIED))

    @property
    def verified_info(self) -> dict[str, Any]:
        return dict(self._verified_info)

    @property
    def is_closed(self) -> bool:
        with self._lock:
            return self._closed

    @property
    def active_arm_run_id(self) -> str | None:
        with self._lock:
            return self._active_arm_run_id

    @property
    def active_port(self) -> int | None:
        with self._lock:
            return self._active_port

    @property
    def active_backend_port(self) -> int | None:
        with self._lock:
            return self._active_backend_port

    @property
    def active_pid(self) -> int | None:
        with self._lock:
            return self._active_pid

    @property
    def active_http_token(self) -> str | None:
        with self._lock:
            return self._active_http_token

    @property
    def managed_launches(self) -> int:
        with self._lock:
            return self._managed_launches

    @property
    def attempt_history(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(item) for item in self._attempt_history]

    def verify_handle_integrity(self) -> None:
        """Fail closed unless exact class, Linux, unclosed, HMAC-authentic, matching module constant, and staged fd intact."""
        lock = _get_handle_lock(self)
        with lock:
            _require_linux_for_paid_kernel()
            try:
                closed = object.__getattribute__(self, "_closed")
                staged_fd = object.__getattribute__(self, "_staged_fd")
                registered_sha256 = object.__getattribute__(self, "_registered_sha256")
                binary_sha256 = object.__getattribute__(self, "_binary_sha256")
                verified_info = object.__getattribute__(self, "_verified_info")
                handle_id = object.__getattribute__(self, "_handle_id")
                stage_dir = object.__getattribute__(self, "_stage_dir")
                staged_binary_path = object.__getattribute__(self, "_staged_binary_path")
                staged_dev = object.__getattribute__(self, "_staged_dev")
                staged_ino = object.__getattribute__(self, "_staged_ino")
                process_token = object.__getattribute__(self, "_process_token")
            except AttributeError as exc:
                raise PaidKernelIdentityError(
                    "paid evaluation refused: forged or uninitialized VerifiedKernelHandle"
                ) from exc
            if closed is not False or type(staged_fd) is not int or staged_fd < 0:
                raise PaidKernelIdentityError(
                    "paid evaluation refused: VerifiedKernelHandle has been closed"
                )
            reg_norm = _authoritative_registered_digest()
            if (
                type(registered_sha256) is not str
                or type(binary_sha256) is not str
                or not hmac.compare_digest(registered_sha256, reg_norm)
                or not hmac.compare_digest(binary_sha256, reg_norm)
            ):
                raise PaidKernelIdentityError(
                    "paid evaluation refused: VerifiedKernelHandle digest does not match REGISTERED_KERNEL_BINARY_SHA256"
                )
            require_registered_kernel_binary_for_paid_entry(verified_info)
            if (
                type(handle_id) is not str
                or not isinstance(stage_dir, Path)
                or not isinstance(staged_binary_path, Path)
                or type(staged_dev) is not int
                or type(staged_ino) is not int
                or not isinstance(verified_info, Mapping)
            ):
                raise PaidKernelIdentityError(
                    "paid evaluation refused: forged or malformed VerifiedKernelHandle fields"
                )
            expected_token = _compute_kernel_handle_hmac(
                handle_id=handle_id,
                stage_dir=stage_dir,
                staged_binary_path=staged_binary_path,
                binary_sha256=binary_sha256,
                staged_dev=staged_dev,
                staged_ino=staged_ino,
                registered_sha256=registered_sha256,
                git_sha=str(verified_info.get("binary_git_sha", "")),
                schema_bundle_sha256=str(verified_info.get("schema_bundle_sha256", "")),
            )
            if not isinstance(process_token, (bytes, bytearray)) or not hmac.compare_digest(
                bytes(process_token), expected_token
            ):
                raise PaidKernelIdentityError(
                    "paid evaluation refused: forged or tampered VerifiedKernelHandle"
                )
            _verify_staged_fd_and_dir(
                stage_dir,
                staged_binary_path,
                staged_fd,
                expected_sha256=binary_sha256,
                expected_dev=staged_dev,
                expected_ino=staged_ino,
            )

    def start_arm_attempt(
        self,
        *,
        arm_run_id: str,
        instance_dir: Path,
        arm: str,
        namespace: str,
        actor: str,
        startup_timeout_secs: float = 20.0,
        forbidden_ports: Sequence[int] = (),
        ledger_instance_id: str | None = None,
        attempt_nonce: str | None = None,
    ) -> tuple[int, str, int]:
        """Start a fresh per-attempt backend (and surrogate for Gate 0 arms) strictly from verified exec_fd.

        Atomically persists `kernel_attempt.json` (temp + fsync + os.replace,
        bound to `(ledger_instance_id, attempt_nonce)` when supplied) BEFORE
        spawning any backend process, verifies `/proc/<pid>/exe` and listening
        socket PID ownership BEFORE probing `/v1/health` or handing out tokens,
        and refuses to reuse any previous `arm_run_id` or existing
        `instance_dir`. Returns `(sandbox_arm_port, sandbox_agent_token,
        backend_pid)`.
        """
        lock = _get_handle_lock(self)
        with lock:
            VerifiedKernelHandle.verify_handle_integrity(self)
            assert self._staged_fd is not None
            if not isinstance(arm_run_id, str) or not arm_run_id:
                raise PaidKernelIdentityError("paid evaluation refused: arm_run_id is required")
            if arm_run_id in self._used_arm_run_ids:
                raise PaidKernelIdentityError(
                    f"paid evaluation refused: refusing to reuse or restart arm_run_id {arm_run_id!r}"
                )
            VerifiedKernelHandle.stop_arm_attempt(self)

            inst_dir = Path(instance_dir).resolve()
            if os.path.lexists(inst_dir):
                raise PaidKernelIdentityError(
                    f"paid evaluation refused: instance directory already exists for {arm_run_id!r}: {inst_dir}"
                )
            inst_dir.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.mkdir(inst_dir, 0o700)
            persist_kernel_attempt_record(
                inst_dir,
                arm_run_id=arm_run_id,
                kernel_binary_sha256=self._binary_sha256,
                ledger_instance_id=ledger_instance_id,
                attempt_nonce=attempt_nonce,
            )
            db_path = inst_dir / "rsia.sqlite3"
            forb = {int(p) for p in forbidden_ports if p is not None}

            last_err: Exception | None = None
            for _bind_try in range(5):
                backend_port = _pick_free_loopback_port()
                while backend_port in forb:
                    backend_port = _pick_free_loopback_port()
                backend_token = secrets.token_hex(32)
                srv = RsiaServeProcess(
                    rsia_binary=self._staged_binary_path,
                    db_path=db_path,
                    http_token=backend_token,
                    namespace=namespace,
                    actor=actor,
                    bind_port=backend_port,
                    startup_timeout_secs=startup_timeout_secs,
                    require_empty_db=True,
                    exec_fd=self._staged_fd,
                )
                surrogate: Any | None = None
                try:
                    srv.start()
                    proc = srv._proc
                    if proc is None:
                        raise PaidKernelIdentityError(
                            "managed kernel backend process missing after start"
                        )
                    _verify_running_process_matches_fd(
                        proc,
                        exec_fd=self._staged_fd,
                        expected_sha256=self._binary_sha256,
                        expected_dev=self._staged_dev,
                        expected_ino=self._staged_ino,
                    )
                    _verify_listening_socket_owned_by_pid(int(proc.pid), int(srv.port))
                    health_v1 = srv.fetch_v1_health(timeout_secs=min(10.0, startup_timeout_secs))
                    _verify_health_payload_matches_kernel(health_v1)
                    _probe_wrong_token_rejected(
                        srv.base_url,
                        valid_token=backend_token,
                        timeout_secs=min(5.0, startup_timeout_secs),
                    )
                    if proc.poll() is not None:
                        raise PaidKernelIdentityError(
                            "managed kernel backend process exited during startup identity check"
                        )

                    surrogate_mode = _surrogate_mode_for_arm(arm)
                    if surrogate_mode is not None:
                        SurrogateCls, StoreCls = _load_memmin_surrogate_classes()
                        store = (
                            StoreCls(inst_dir / "memmin.jsonl")
                            if surrogate_mode == "mem_min"
                            else None
                        )
                        agent_token = secrets.token_hex(32)
                        surrogate = SurrogateCls(
                            mode=surrogate_mode,
                            backend_url=srv.base_url,
                            backend_token=backend_token,
                            agent_token=agent_token,
                            store=store,
                            canonical_tools_list_bytes=self._canonical_tools_list_bytes,
                            bind_host="127.0.0.1",
                            bind_port=0,
                        )
                        surrogate.start()
                        # Probe surrogate /v1/health with agent_token and wrong token before handing to sandbox.
                        s_req = urllib.request.Request(
                            f"{surrogate.base_url}/v1/health",
                            headers={
                                "Authorization": f"Bearer {agent_token}",
                                "Accept": "application/json",
                            },
                            method="GET",
                        )
                        with _NO_ENV_PROXY_OPENER.open(
                            s_req, timeout=min(10.0, startup_timeout_secs)
                        ) as s_resp:
                            if int(s_resp.status) != 200:
                                raise PaidKernelIdentityError(
                                    f"surrogate /v1/health returned HTTP {s_resp.status}"
                                )
                            s_doc = json.loads(s_resp.read().decode("utf-8"))
                        _verify_health_payload_matches_kernel(s_doc)
                        _probe_wrong_token_rejected(
                            surrogate.base_url,
                            valid_token=agent_token,
                            timeout_secs=min(5.0, startup_timeout_secs),
                        )
                        sandbox_port = int(surrogate.port)
                        sandbox_token = agent_token
                    else:
                        sandbox_port = int(srv.port)
                        sandbox_token = backend_token

                    self._active_arm_run_id = arm_run_id
                    self._active_serve = srv
                    self._active_surrogate = surrogate
                    self._active_pid = int(proc.pid)
                    self._active_backend_port = int(srv.port)
                    self._active_backend_token = backend_token
                    self._active_port = sandbox_port
                    self._active_http_token = sandbox_token
                    self._managed_launches += 1
                    self._used_arm_run_ids.add(arm_run_id)
                    self._attempt_history.append(
                        {
                            "arm_run_id": arm_run_id,
                            "arm": arm,
                            "instance_dir": str(inst_dir),
                            "db_path": str(db_path),
                            "backend_pid": int(proc.pid),
                            "backend_port": int(srv.port),
                            "sandbox_port": sandbox_port,
                            "surrogate_mode": surrogate_mode,
                            "kernel_binary_sha256": self._binary_sha256,
                        }
                    )
                    return sandbox_port, sandbox_token, int(proc.pid)
                except PaidKernelIdentityError:
                    if surrogate is not None:
                        surrogate.close()
                    srv.close()
                    raise
                except Exception as exc:
                    if surrogate is not None:
                        surrogate.close()
                    srv.close()
                    last_err = exc
                    for suffix in ("", "-wal", "-shm"):
                        cand = Path(str(db_path) + suffix)
                        try:
                            cand.unlink(missing_ok=True)
                        except OSError:
                            pass
            raise PaidKernelIdentityError(
                f"paid evaluation refused: unable to start managed kernel backend: {last_err}"
            )

    def ingest_session_transcript(
        self, arm_run_id: str, subtask_id: str, transcript: str
    ) -> int:
        """Forward completed session transcript to the active arm surrogate (no-op when absent)."""
        lock = _get_handle_lock(self)
        with lock:
            surr = self._active_surrogate
            if surr is None:
                return 0
            return int(surr.ingest_session_transcript(arm_run_id, subtask_id, transcript))

    def assert_backend_alive(self, *, timeout_secs: float = 5.0) -> None:
        """Verify managed backend process is alive, matches verified fd via /proc/pid/exe, owns its listening socket, and answers /v1/health.

        Raises `ManagedBackendExitedError` when the child exited or lost
        connectivity mid-attempt (eligible for infra_failure rerun), and raises
        `PaidKernelIdentityError` on handle tampering, constant mismatch, socket
        hijack, or `/proc/<pid>/exe` mismatch (immediate fail-closed refusal).
        """
        lock = _get_handle_lock(self)
        with lock:
            VerifiedKernelHandle.verify_handle_integrity(self)
            assert self._staged_fd is not None
            srv = self._active_serve
            proc = None if srv is None else srv._proc
            if (
                srv is None
                or proc is None
                or self._active_pid is None
                or self._active_port is None
                or self._active_backend_token is None
                or self._active_http_token is None
            ):
                raise ManagedBackendExitedError(
                    "managed kernel backend is not running"
                )
            try:
                if int(proc.pid) != self._active_pid or proc.poll() is not None:
                    raise ManagedBackendExitedError(
                        f"managed kernel backend process (pid={self._active_pid}) exited"
                    )
                _verify_running_process_matches_fd(
                    proc,
                    exec_fd=self._staged_fd,
                    expected_sha256=self._binary_sha256,
                    expected_dev=self._staged_dev,
                    expected_ino=self._staged_ino,
                )
                _verify_listening_socket_owned_by_pid(int(proc.pid), int(srv.port))
                try:
                    health_v1 = srv.fetch_v1_health(timeout_secs=timeout_secs)
                except Exception as exc:
                    raise ManagedBackendExitedError(
                        f"managed kernel backend /v1/health failed: {exc}"
                    ) from exc
                _verify_health_payload_matches_kernel(health_v1)
                _probe_wrong_token_rejected(
                    srv.base_url,
                    valid_token=self._active_backend_token,
                    timeout_secs=timeout_secs,
                )
                if self._active_surrogate is not None:
                    s_req = urllib.request.Request(
                        f"{self._active_surrogate.base_url}/v1/health",
                        headers={
                            "Authorization": f"Bearer {self._active_http_token}",
                            "Accept": "application/json",
                        },
                        method="GET",
                    )
                    try:
                        with _NO_ENV_PROXY_OPENER.open(s_req, timeout=timeout_secs) as s_resp:
                            if int(s_resp.status) != 200:
                                raise ManagedBackendExitedError(
                                    f"managed surrogate /v1/health returned HTTP {s_resp.status}"
                                )
                            s_doc = json.loads(s_resp.read().decode("utf-8"))
                    except ManagedBackendExitedError:
                        raise
                    except Exception as exc:
                        raise ManagedBackendExitedError(
                            f"managed surrogate /v1/health failed: {exc}"
                        ) from exc
                    _verify_health_payload_matches_kernel(s_doc)
                if proc.poll() is not None:
                    raise ManagedBackendExitedError(
                        f"managed kernel backend process (pid={self._active_pid}) exited during health check"
                    )
            except ManagedBackendExitedError:
                VerifiedKernelHandle.stop_arm_attempt(self)
                raise
            except PaidKernelIdentityError:
                VerifiedKernelHandle.stop_arm_attempt(self)
                raise
            except Exception as exc:
                VerifiedKernelHandle.stop_arm_attempt(self)
                raise ManagedBackendExitedError(
                    f"managed kernel backend liveness check failed: {exc}"
                ) from exc

    def stop_arm_attempt(self) -> None:
        """Stop both the active surrogate server and managed `rsia serve` process if running."""
        lock = _get_handle_lock(self)
        with lock:
            surr = self._active_surrogate
            srv = self._active_serve
            self._active_arm_run_id = None
            self._active_surrogate = None
            self._active_serve = None
            self._active_pid = None
            self._active_backend_port = None
            self._active_backend_token = None
            self._active_port = None
            self._active_http_token = None
            if surr is not None:
                try:
                    surr.close()
                except Exception:
                    pass
            if srv is not None:
                try:
                    srv.close()
                except Exception:
                    pass

    def stop_backend(self) -> None:
        """Alias for `stop_arm_attempt`."""
        VerifiedKernelHandle.stop_arm_attempt(self)

    def finalize_summary_identity(
        self,
        summary: dict[str, Any],
        *,
        outcomes: Sequence[Mapping[str, Any]],
        all_arms_completed: bool = True,
        expected_outcome_count: int | None = None,
    ) -> dict[str, Any]:
        """Stamp `backend_identity` onto a completed runner summary exclusively from this handle.

        Requires handle integrity, all planned arms completed, non-empty
        outcomes matching `expected_outcome_count` (when supplied), and every
        outcome row carrying matching `kernel_binary_sha256` and positive
        `backend_pid`.
        """
        lock = _get_handle_lock(self)
        with lock:
            VerifiedKernelHandle.verify_handle_integrity(self)
            if not all_arms_completed or not outcomes:
                return summary
            if expected_outcome_count is not None and len(outcomes) != int(expected_outcome_count):
                return summary
            for row in outcomes:
                row_sha = row.get("kernel_binary_sha256")
                row_pid = row.get("backend_pid")
                if (
                    type(row_sha) is not str
                    or not hmac.compare_digest(row_sha, self._binary_sha256)
                    or type(row_pid) is not int
                    or row_pid <= 0
                ):
                    return summary
            summary["backend_identity"] = VerifiedKernelHandle.backend_identity.fget(self)
            summary["verified_kernel_binary_sha256"] = self._binary_sha256
            summary["managed_kernel_launches"] = self._managed_launches
            return summary

    def close(self) -> None:
        """Stop any active backend/surrogate, close staged fd, invalidate handle, delete stage_dir, and release owner lock."""
        lock = _get_handle_lock(self)
        with _ACTIVE_HANDLES_LOCK:
            _ACTIVE_KERNEL_HANDLES.discard(self)
        with lock:
            VerifiedKernelHandle.stop_arm_attempt(self)
            self._closed = True
            fd = self._staged_fd
            self._staged_fd = None
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            _unlock_and_remove_stage_dir(self._stage_dir)
            lfd = self._stage_lock_fd
            self._stage_lock_fd = None
            if lfd is not None:
                try:
                    os.close(lfd)
                except OSError:
                    pass

    def __enter__(self) -> "VerifiedKernelHandle":
        _require_exact_verified_handle(self)
        return self

    def __exit__(self, _exc_type: Any, _exc_val: Any, _exc_tb: Any) -> None:
        VerifiedKernelHandle.close(self)

    def __del__(self) -> None:
        try:
            if type(self) is VerifiedKernelHandle:
                VerifiedKernelHandle.close(self)
        except Exception:
            pass


def verify_registered_kernel_handle(handle: Any) -> VerifiedKernelHandle:
    """Validate that `handle` is an exact, untampered, unclosed, registered-digest `VerifiedKernelHandle`."""
    exact = _require_exact_verified_handle(handle)
    VerifiedKernelHandle.verify_handle_integrity(exact)
    return exact


def verify_registered_kernel_binary_for_paid_entry(
    *,
    rsia_binary: Path | str | None = None,
    expected_binary_sha256: str | None = None,
    backend_binary_info: Mapping[str, Any] | None = None,
    forbidden_roots: Sequence[Path] = (),
    startup_timeout_secs: float = 20.0,
) -> VerifiedKernelHandle:
    """Fail-closed Linux-only live verification returning a process-bound `VerifiedKernelHandle`.

    Reads `REGISTERED_KERNEL_BINARY_SHA256` exclusively from this module (no
    caller override parameter), refuses non-Linux hosts and any supplied
    `backend_binary_info` that does not satisfy `registered_digest`, opens
    `rsia_binary` once (`O_NOFOLLOW`), copies from that exact fd into a private
    `0700` directory / `0500` file owned by `euid` while streaming SHA-256 and
    rejecting mid-copy file mutations, verifies digest pre-execution, launches
    preflight `rsia serve` and `rsia mcp` strictly from `/proc/self/fd/<N>`,
    re-hashes the same fd post-start and compares `/proc/<pid>/exe` `(st_dev,
    st_ino)` against the fd, probes authenticated + wrong-token `/v1/health`,
    re-verifies staged dir/file/fd integrity, and mints `VerifiedKernelHandle`.
    """
    _require_linux_for_paid_kernel()
    cleanup_stale_kernel_stage_dirs()
    reg_norm = _authoritative_registered_digest()

    info_path: Path | None = None
    info_sha: str | None = None
    if backend_binary_info is not None:
        info_sha = require_registered_kernel_binary_for_paid_entry(backend_binary_info)
        raw_info_path = backend_binary_info.get("binary_path")
        if type(raw_info_path) is not str or not raw_info_path:
            raise PaidKernelIdentityError(
                "paid evaluation refused: backend_binary_info is missing valid binary_path"
            )
        info_path = Path(raw_info_path)

    if rsia_binary is not None:
        if not isinstance(rsia_binary, (Path, str)) or not str(rsia_binary):
            raise PaidKernelIdentityError(
                "paid evaluation refused: rsia_binary must be a non-empty Path or string"
            )
        binary_path = Path(rsia_binary)
        if info_path is not None:
            try:
                if binary_path.resolve() != info_path.resolve():
                    raise PaidKernelIdentityError(
                        "paid evaluation refused: rsia_binary path does not match backend_binary_info.binary_path"
                    )
            except OSError as exc:
                raise PaidKernelIdentityError(
                    f"paid evaluation refused: cannot resolve rsia_binary path: {exc}"
                ) from exc
    elif info_path is not None:
        binary_path = info_path
    else:
        raise PaidKernelIdentityError(
            "paid evaluation refused: rsia_binary path is required for non-loopback evaluation"
        )

    if not binary_path.is_absolute():
        raise PaidKernelIdentityError(
            f"paid evaluation refused: rsia_binary must be an absolute path: {binary_path!r}"
        )

    exp_norm: str | None = None
    if expected_binary_sha256 is not None:
        if type(expected_binary_sha256) is not str:
            raise PaidKernelIdentityError(
                "paid evaluation refused: rsia_binary_sha256 must be a 64-hex SHA-256 string"
            )
        exp_norm = expected_binary_sha256.strip().lower()
        if info_sha is not None and not hmac.compare_digest(exp_norm, info_sha):
            raise PaidKernelIdentityError(
                "paid evaluation refused: rsia_binary_sha256 does not match backend_binary_info.binary_sha256"
            )
    elif info_sha is not None:
        exp_norm = info_sha

    if not _is_sha256_hex(exp_norm) or not hmac.compare_digest(exp_norm, reg_norm):
        raise PaidKernelIdentityError(
            "paid evaluation refused: rsia_binary_sha256 is missing or does not equal REGISTERED_KERNEL_BINARY_SHA256"
        )

    preflight_res = _ActivePreflightResource()
    with _ACTIVE_HANDLES_LOCK:
        _ACTIVE_PREFLIGHT_RESOURCES.add(preflight_res)
    ownership_transferred = False
    try:
        stage_dir, staged_bin, staged_fd, staged_sha256, staged_dev, staged_ino, stage_lock_fd = (
            _copy_and_hash_binary_from_single_fd(
                binary_path,
                forbidden_roots=forbidden_roots,
                preflight_res=preflight_res,
            )
        )
        # Pre-execution digest check: NEVER spawn or execute a binary whose copied bytes
        # do not match REGISTERED_KERNEL_BINARY_SHA256.
        if not hmac.compare_digest(staged_sha256, reg_norm):
            raise PaidKernelIdentityError(
                f"paid evaluation refused: staged rsia_binary SHA-256 ({staged_sha256}) "
                "does not equal REGISTERED_KERNEL_BINARY_SHA256"
            )

        with tempfile.TemporaryDirectory(prefix="rsia-paid-kernel-verify-") as tmp_dir:
            tmp_p = Path(tmp_dir)
            preflight_res.tmp_dir = tmp_p
            probe_token = secrets.token_hex(24)
            srv = RsiaServeProcess(
                rsia_binary=staged_bin,
                db_path=tmp_p / "preflight.sqlite3",
                http_token=probe_token,
                namespace="rsia-paid-preflight",
                actor="paid-preflight",
                startup_timeout_secs=startup_timeout_secs,
                require_empty_db=True,
                exec_fd=staged_fd,
            )
            preflight_res.serve_proc = srv
            srv.start()
            try:
                if srv._proc is None:
                    raise PaidKernelIdentityError(
                        "paid evaluation refused: staged kernel binary process missing"
                    )
                _verify_running_process_matches_fd(
                    srv._proc,
                    exec_fd=staged_fd,
                    expected_sha256=staged_sha256,
                    expected_dev=staged_dev,
                    expected_ino=staged_ino,
                )
                _verify_listening_socket_owned_by_pid(int(srv._proc.pid), int(srv.port))
                health_v1 = srv.fetch_v1_health()
                _verify_health_payload_matches_kernel(health_v1)
                _probe_wrong_token_rejected(srv.base_url, valid_token=probe_token)
                _verify_running_process_matches_fd(
                    srv._proc,
                    exec_fd=staged_fd,
                    expected_sha256=staged_sha256,
                    expected_dev=staged_dev,
                    expected_ino=staged_ino,
                )
                _verify_listening_socket_owned_by_pid(int(srv._proc.pid), int(srv.port))
            finally:
                try:
                    srv.close()
                finally:
                    preflight_res.serve_proc = None

            canonical_tools_bytes, _tools_sha = capture_rsia_mcp_tools_list(
                staged_bin,
                tmp_p / "mcp-preflight.sqlite3",
                namespace="rsia-paid-preflight",
                actor="paid-preflight-mcp",
                exec_fd=staged_fd,
            )
            preflight_res.tmp_dir = None

        live_info = inspect_rsia_binary(
            staged_bin,
            health_v1=health_v1,
            expected_binary_sha256=exp_norm,
            exec_fd=staged_fd,
        )
        # Post-probe staged copy/fd integrity check (0700 dir, 0500 file, owner, inode, SHA-256).
        _verify_staged_fd_and_dir(
            stage_dir,
            staged_bin,
            staged_fd,
            expected_sha256=staged_sha256,
            expected_dev=staged_dev,
            expected_ino=staged_ino,
        )
        require_registered_kernel_binary_for_paid_entry(live_info)
        git_sha, schema_bundle = _verify_health_payload_matches_kernel(health_v1)
        handle_id = secrets.token_hex(16)
        token = _compute_kernel_handle_hmac(
            handle_id=handle_id,
            stage_dir=stage_dir,
            staged_binary_path=staged_bin,
            binary_sha256=staged_sha256,
            staged_dev=staged_dev,
            staged_ino=staged_ino,
            registered_sha256=reg_norm,
            git_sha=git_sha,
            schema_bundle_sha256=schema_bundle,
        )
        handle = VerifiedKernelHandle(
            handle_id=handle_id,
            stage_dir=stage_dir,
            staged_binary_path=staged_bin,
            staged_fd=staged_fd,
            stage_lock_fd=stage_lock_fd,
            source_binary_path=binary_path,
            binary_sha256=staged_sha256,
            staged_dev=staged_dev,
            staged_ino=staged_ino,
            registered_sha256=reg_norm,
            verified_info=live_info,
            canonical_tools_list_bytes=canonical_tools_bytes,
            _process_token=token,
        )
        with _ACTIVE_HANDLES_LOCK:
            _ACTIVE_PREFLIGHT_RESOURCES.discard(preflight_res)
            preflight_res.stage_dir = None
            preflight_res.staged_fd = None
            preflight_res.stage_lock_fd = None
        ownership_transferred = True
        return handle
    except PaidKernelIdentityError:
        raise
    except (OSError, RuntimeError, ValueError, TypeError) as exc:
        raise PaidKernelIdentityError(
            f"paid evaluation refused: live kernel binary verification failed: {exc}"
        ) from exc
    finally:
        with _ACTIVE_HANDLES_LOCK:
            _ACTIVE_PREFLIGHT_RESOURCES.discard(preflight_res)
        if not ownership_transferred:
            srv_left = preflight_res.serve_proc
            preflight_res.serve_proc = None
            if srv_left is not None:
                try:
                    srv_left.close()
                except Exception:
                    pass
            fd_left = preflight_res.staged_fd
            preflight_res.staged_fd = None
            if fd_left is not None:
                try:
                    os.close(fd_left)
                except OSError:
                    pass
            sd_left = preflight_res.stage_dir
            preflight_res.stage_dir = None
            if sd_left is not None:
                _unlock_and_remove_stage_dir(sd_left)
            lfd_left = preflight_res.stage_lock_fd
            preflight_res.stage_lock_fd = None
            if lfd_left is not None:
                try:
                    os.close(lfd_left)
                except OSError:
                    pass


def verify_run_ids_in_sqlite(
    db_path: Path,
    *,
    namespace: str,
    expected_run_ids: Sequence[str],
    actor: str | None = None,
) -> dict[str, Any]:
    """Verify every reported run ID exists in both `objects` and `idempotency` of the SQLite DB."""
    db = Path(db_path).resolve()
    expected = [str(r) for r in expected_run_ids if isinstance(r, str) and r]
    unique_expected = sorted(set(expected))
    if not db.is_file():
        return {
            "verified": False,
            "reason": "sqlite_db_missing",
            "db_path": str(db),
            "expected_count": len(expected),
            "unique_expected_count": len(unique_expected),
            "objects_run_count": 0,
            "idempotency_prepare_count": 0,
            "missing_in_objects": unique_expected,
            "missing_in_idempotency": unique_expected,
        }
    # Open with PRAGMA query_only = ON rather than URI `?mode=ro` so WAL-mode
    # databases created by `rsia serve` remain readable even after `-shm` cleanup
    # while preserving strict read-only semantics.
    conn = sqlite3.connect(str(db))
    try:
        conn.execute("PRAGMA query_only = ON")
        cur = conn.cursor()
        obj_rows = cur.execute(
            "SELECT id FROM objects WHERE namespace = ? AND kind IN ('artifact', 'run') AND id LIKE 'run-%'",
            (namespace,),
        ).fetchall()
        objects_run_ids = {str(row[0]) for row in obj_rows if row and isinstance(row[0], str)}
        if actor is not None:
            idem_rows = cur.execute(
                "SELECT subject_id FROM idempotency WHERE namespace = ? AND actor = ? AND operation = 'service.prepare'",
                (namespace, actor),
            ).fetchall()
        else:
            idem_rows = cur.execute(
                "SELECT subject_id FROM idempotency WHERE namespace = ? AND operation = 'service.prepare'",
                (namespace,),
            ).fetchall()
        idempotency_run_ids = {str(row[0]) for row in idem_rows if row and isinstance(row[0], str)}
    finally:
        conn.close()

    missing_in_objects = sorted(set(unique_expected) - objects_run_ids)
    missing_in_idempotency = sorted(set(unique_expected) - idempotency_run_ids)
    verified = bool(unique_expected) and not missing_in_objects and not missing_in_idempotency
    return {
        "verified": verified,
        "db_path": str(db),
        "expected_count": len(expected),
        "unique_expected_count": len(unique_expected),
        "objects_run_count": len(objects_run_ids),
        "idempotency_prepare_count": len(idempotency_run_ids),
        "missing_in_objects": missing_in_objects,
        "missing_in_idempotency": missing_in_idempotency,
    }


def capture_rsia_mcp_tools_list(
    rsia_binary: Path,
    db_path: Path,
    *,
    namespace: str = "lc02a-eval",
    actor: str = "stdio-agent",
    timeout_secs: float = 30.0,
    exec_fd: int | None = None,
) -> tuple[bytes, str]:
    """Run real `rsia mcp` initialize + tools/list (via exec_fd when supplied) and return (canonical_bytes, sha256)."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(db_path.parent, 0o700)
    wire = "\n".join(
        json.dumps(obj, separators=(",", ":"))
        for obj in (
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "rsia-lc02a-mcp-baseline", "version": "1.0.0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
    ) + "\n"
    argv_tail = [
        "mcp",
        "--data",
        str(db_path),
        "--namespace",
        namespace,
        "--actor",
        actor,
    ]
    clean_env = _clean_env(home_dir=db_path.parent / "home")
    if exec_fd is not None:
        rc, out, err = _run_from_exec_fd(
            exec_fd,
            argv_tail,
            env=clean_env,
            input_bytes=wire.encode("utf-8"),
            timeout_secs=timeout_secs,
        )
    else:
        binary = Path(rsia_binary)
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise FileNotFoundError(f"rsia binary not found or not executable: {binary}")
        proc = subprocess.run(
            [str(binary), *argv_tail],
            input=wire.encode("utf-8"),
            capture_output=True,
            env=clean_env,
            timeout=timeout_secs,
            check=False,
        )
        rc, out, err = int(proc.returncode), proc.stdout, proc.stderr
    if rc != 0:
        raise RuntimeError(
            f"rsia mcp exited {rc}: {err.decode('utf-8', errors='replace')}"
        )
    responses = [
        json.loads(line)
        for line in out.decode("utf-8").splitlines()
        if line.strip()
    ]
    tools_resp = next((r for r in responses if r.get("id") == 2), None)
    if tools_resp is None or "result" not in tools_resp:
        raise RuntimeError(f"rsia mcp missing tools/list response: {responses!r}")
    canonical = json.dumps(
        tools_resp["result"], ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    return canonical, hashlib.sha256(canonical).hexdigest()


class RsiaServeProcess:
    """Managed real `rsia serve` loopback subprocess (single-identity, empty DB) with deterministic cleanup."""

    def __init__(
        self,
        *,
        rsia_binary: Path,
        db_path: Path,
        http_token: str,
        namespace: str = "lc02a-eval",
        actor: str = "http-agent",
        bind_port: int | None = None,
        startup_timeout_secs: float = 20.0,
        require_empty_db: bool = True,
        exec_fd: int | None = None,
    ) -> None:
        binary = Path(rsia_binary)
        if exec_fd is None and (not binary.is_file() or not os.access(binary, os.X_OK)):
            raise FileNotFoundError(f"rsia binary not found or not executable: {binary}")
        if len(http_token) < 16:
            raise ValueError("RSIA_HTTP_TOKEN must be at least 16 characters")
        self.binary = binary.resolve()
        self._exec_fd = int(exec_fd) if exec_fd is not None else None
        self.db_path = Path(db_path).resolve()
        if require_empty_db and os.path.lexists(self.db_path):
            raise ValueError(f"rsia serve requires an empty initial DB path: {self.db_path}")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(self.db_path.parent, 0o700)
        self.http_token = http_token
        self.namespace = namespace
        self.actor = actor
        self.port = _pick_free_loopback_port() if bind_port is None else int(bind_port)
        self.startup_timeout_secs = float(startup_timeout_secs)
        self._proc: subprocess.Popen[bytes] | None = None
        self._stderr_file: Any = None
        self._stdout_file: Any = None

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> None:
        self._stdout_file = tempfile.TemporaryFile(mode="w+b")
        self._stderr_file = tempfile.TemporaryFile(mode="w+b")
        try:
            argv_tail = [
                "serve",
                "--bind",
                f"127.0.0.1:{self.port}",
                "--data",
                str(self.db_path),
                "--namespace",
                self.namespace,
                "--actor",
                self.actor,
            ]
            clean_env = _clean_env(
                {"RSIA_HTTP_TOKEN": self.http_token},
                home_dir=self.db_path.parent / "home",
            )
            if self._exec_fd is not None:
                self._proc = _spawn_from_exec_fd(
                    self._exec_fd,
                    argv_tail,
                    env=clean_env,
                    stdin=subprocess.DEVNULL,
                    stdout=self._stdout_file,
                    stderr=self._stderr_file,
                )
            else:
                self._proc = subprocess.Popen(
                    [str(self.binary), *argv_tail],
                    stdin=subprocess.DEVNULL,
                    stdout=self._stdout_file,
                    stderr=self._stderr_file,
                    env=clean_env,
                    preexec_fn=_make_pdeathsig_preexec_fn(os.getpid()),
                )
            deadline = time.monotonic() + self.startup_timeout_secs
            last_err = ""
            while time.monotonic() < deadline:
                if self._proc.poll() is not None:
                    self._stderr_file.seek(0)
                    diag = self._stderr_file.read().decode("utf-8", errors="replace")
                    raise RuntimeError(
                        f"rsia serve exited prematurely ({self._proc.returncode}): {diag}"
                    )
                req = urllib.request.Request(f"{self.base_url}/healthz", method="GET")
                try:
                    with _NO_ENV_PROXY_OPENER.open(req, timeout=2) as resp:
                        if int(resp.status) == 200:
                            return
                except Exception as exc:
                    last_err = str(exc)
                time.sleep(0.05)
            raise RuntimeError(f"rsia serve did not become healthy within timeout: {last_err}")
        except BaseException:
            self.close()
            raise

    def fetch_v1_health(self, *, timeout_secs: float = 10.0) -> dict[str, Any]:
        """Query authenticated GET /v1/health on the running rsia serve instance."""
        req = urllib.request.Request(
            f"{self.base_url}/v1/health",
            headers={
                "Authorization": f"Bearer {self.http_token}",
                "Accept": "application/json",
            },
            method="GET",
        )
        with _NO_ENV_PROXY_OPENER.open(req, timeout=timeout_secs) as resp:
            if int(resp.status) != 200:
                raise RuntimeError(f"GET /v1/health returned HTTP {resp.status}")
            doc = json.loads(resp.read().decode("utf-8"))
        if not isinstance(doc, dict):
            raise RuntimeError(f"GET /v1/health returned non-object JSON: {doc!r}")
        return doc

    def close(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5.0)
            finally:
                pass
        for fh in (self._stdout_file, self._stderr_file):
            if fh is not None:
                try:
                    fh.close()
                except Exception:
                    pass
        self._stdout_file = None
        self._stderr_file = None
