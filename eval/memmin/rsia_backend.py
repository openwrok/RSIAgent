"""Real `rsia serve` and `rsia mcp` subprocess helpers for LC-02a backend verification.

Python 3.12 standard library only. Spawns the real compiled `rsia` binary with
strictly isolated data directories, single-identity empty SQLite databases,
loopback-only bindings, strict environment whitelisting, `rsia-v1.0.1-kernel`
build verification, SQLite run-ID persistence verification, no-env-proxy health
probes, and deterministic teardown.
"""
from __future__ import annotations

import errno
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import sqlite3
import stat
import subprocess
import tempfile
import time
import tomllib
from dataclasses import dataclass
from typing import Any, Mapping, Sequence
import urllib.error
import urllib.request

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
        "CC",
        "CXX",
        "AR",
        "SDKROOT",
        "MACOSX_DEPLOYMENT_TARGET",
    }
)


class TagBuildVerificationError(RuntimeError):
    """Raised when checking out, verifying, or building rsia-v1.0.1-kernel fails."""


class PaidKernelIdentityError(ValueError):
    """Raised when a paid evaluation entry receives a non-registered backend identity."""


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


def _find_cargo_and_rustc(
    *,
    cargo_bin: str | None = None,
    preferred_channel: str = REQUIRED_KERNEL_TOOLCHAIN_CHANNEL,
) -> tuple[str, str]:
    """Locate cargo and rustc binaries preferring the pinned toolchain channel."""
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

    toolchains_dir = Path.home() / ".rustup" / "toolchains"
    if toolchains_dir.is_dir():
        for tc in sorted(toolchains_dir.iterdir(), key=lambda p: p.name):
            if tc.name.startswith(preferred_channel):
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


def _verify_git_repo_integrity_for_tag_build(
    repo: Path,
    *,
    git_env: Mapping[str, str],
) -> None:
    """Reject git grafts, alternates, and dangerous local/worktree config keys (filters, hooks, attributes)."""
    gdir_proc = subprocess.run(
        _git_cmd(repo, "rev-parse", "--git-dir", "--git-common-dir"),
        capture_output=True,
        text=True,
        env=dict(git_env),
        timeout=30,
        check=False,
    )
    if gdir_proc.returncode != 0:
        raise TagBuildVerificationError(
            f"git rev-parse --git-dir failed in {repo}: {gdir_proc.stderr.strip()}"
        )
    lines = [ln.strip() for ln in gdir_proc.stdout.splitlines() if ln.strip()]
    if len(lines) != 2:
        raise TagBuildVerificationError(
            f"unexpected git-dir output for {repo}: {gdir_proc.stdout!r}"
        )
    git_dirs: list[Path] = []
    for raw_d in lines:
        p = Path(raw_d)
        if not p.is_absolute():
            p = (repo / p).resolve()
        if p not in git_dirs:
            git_dirs.append(p)

    for gd in git_dirs:
        _check_path_absent_strict(gd / "info" / "grafts", label="git grafts file")
        _check_path_absent_strict(
            gd / "objects" / "info" / "alternates", label="git alternates file"
        )

    cfg_proc = subprocess.run(
        _git_cmd(repo, "config", "--show-scope", "--list", "--null"),
        capture_output=True,
        env=dict(git_env),
        timeout=30,
        check=False,
    )
    if cfg_proc.returncode != 0:
        raise TagBuildVerificationError(
            f"git config --list failed in {repo}: "
            f"{cfg_proc.stderr.decode('utf-8', errors='replace').strip()}"
        )
    raw_cfg = cfg_proc.stdout
    if raw_cfg:
        parts = raw_cfg.split(b"\x00")
        if parts and parts[-1] == b"":
            parts = parts[:-1]
        if len(parts) % 2 != 0:
            raise TagBuildVerificationError("malformed git config --show-scope --list --null output")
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


def _verify_worktree_matches_commit_tree(
    worktree_dir: Path,
    *,
    commit_sha: str,
    git_env: Mapping[str, str],
) -> None:
    """Verify every tracked file in worktree_dir matches its raw git blob SHA-1 in commit_sha."""
    wt = Path(worktree_dir).resolve()
    ls_proc = subprocess.run(
        _git_cmd(wt, "ls-tree", "-r", "-z", commit_sha),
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
    expected_blobs: dict[str, tuple[str, str]] = {}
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
        rel_path = rel_b.decode("utf-8")
        expected_blobs[rel_path] = (mode, oid.lower())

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

        wt_add = subprocess.run(
            _git_cmd(repo, "worktree", "add", "--detach", str(checkout_dir), tag_commit),
            capture_output=True,
            text=True,
            env=git_env,
            timeout=120,
            check=False,
        )
        if wt_add.returncode != 0:
            raise TagBuildVerificationError(
                f"git worktree add failed for {REQUIRED_KERNEL_TAG}: {wt_add.stderr.strip()}"
            )
        worktree_added = True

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


def read_rsia_cli_version(rsia_binary: Path, *, timeout_secs: float = 10.0) -> str:
    """Run `<rsia_binary> --version` under a strict whitelisted environment."""
    binary = Path(rsia_binary)
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise FileNotFoundError(f"rsia binary not found or not executable: {binary}")
    with tempfile.TemporaryDirectory(prefix="rsia-ver-home-") as td:
        proc = subprocess.run(
            [str(binary), "--version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=_clean_env(home_dir=Path(td)),
            timeout=timeout_secs,
            check=False,
        )
    if proc.returncode != 0:
        raise RuntimeError(
            f"rsia --version exited {proc.returncode}: {proc.stderr.decode('utf-8', errors='replace')}"
        )
    return proc.stdout.decode("utf-8", errors="replace").strip()


def inspect_rsia_binary(
    rsia_binary: Path,
    *,
    health_v1: Mapping[str, Any] | None = None,
    expected_binary_sha256: str | None = None,
    registered_binary_sha256: str | None = None,
    in_process_tag_build: TagBuildResult | None = None,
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
    binary_sha256 = sha256_file(binary)
    cli_version = read_rsia_cli_version(binary)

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


def require_registered_kernel_binary_for_paid_entry(
    backend_binary_info: Mapping[str, Any] | None,
    *,
    registered_binary_sha256: str | None = None,
) -> str:
    """Enforce that paid evaluation dispatch accepts ONLY `registered_digest` (never `built_from_tag`).

    Raises `PaidKernelIdentityError` whenever `REGISTERED_KERNEL_BINARY_SHA256`
    is empty/invalid or `backend_binary_info` does not satisfy full registered
    digest verification. Returns the verified 64-hex binary SHA-256 on success.
    """
    reg_raw = (
        REGISTERED_KERNEL_BINARY_SHA256
        if registered_binary_sha256 is None
        else registered_binary_sha256
    )
    reg_norm = reg_raw.strip().lower() if isinstance(reg_raw, str) else ""
    if not _is_sha256_hex(reg_norm):
        raise PaidKernelIdentityError(
            "paid evaluation refused: REGISTERED_KERNEL_BINARY_SHA256 is empty or invalid; "
            "register the authoritative host binary digest before paid dispatch"
        )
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
) -> tuple[bytes, str]:
    """Run real `rsia mcp` initialize + tools/list and return (canonical_bytes, sha256)."""
    binary = Path(rsia_binary)
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise FileNotFoundError(f"rsia binary not found or not executable: {binary}")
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
    proc = subprocess.run(
        [
            str(binary),
            "mcp",
            "--data",
            str(db_path),
            "--namespace",
            namespace,
            "--actor",
            actor,
        ],
        input=wire.encode("utf-8"),
        capture_output=True,
        env=_clean_env(home_dir=db_path.parent / "home"),
        timeout=timeout_secs,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"rsia mcp exited {proc.returncode}: {proc.stderr.decode('utf-8', errors='replace')}"
        )
    responses = [
        json.loads(line)
        for line in proc.stdout.decode("utf-8").splitlines()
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
    ) -> None:
        binary = Path(rsia_binary)
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise FileNotFoundError(f"rsia binary not found or not executable: {binary}")
        if len(http_token) < 16:
            raise ValueError("RSIA_HTTP_TOKEN must be at least 16 characters")
        self.binary = binary.resolve()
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
            self._proc = subprocess.Popen(
                [
                    str(self.binary),
                    "serve",
                    "--bind",
                    f"127.0.0.1:{self.port}",
                    "--data",
                    str(self.db_path),
                    "--namespace",
                    self.namespace,
                    "--actor",
                    self.actor,
                ],
                stdin=subprocess.DEVNULL,
                stdout=self._stdout_file,
                stderr=self._stderr_file,
                env=_clean_env(
                    {"RSIA_HTTP_TOKEN": self.http_token},
                    home_dir=self.db_path.parent / "home",
                ),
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
