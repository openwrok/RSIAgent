"""Task sandbox setup and host-config removal for evaluation arm runs.

Creates an isolated per-arm-run sandbox under
`<eval_root>/<registration_id>/runs/<arm_run_id>/`, fetches ONLY the single
pinned `base_commit` (depth 1, no tags, no remotes, no reflogs, no alternates)
with Git hooks and fsmonitor disabled, reads `governance/host-config-paths.txt`
from the registration commit in Git, moves every existing listed path outside
the sandbox and re-verifies `moved-paths.json`, verifies the shared executor
configuration directory digest against `harness.hook_config_sha256`, and builds
a credential-free executor environment routed through the loopback metering
proxy with an explicit allowlist for `extra_env`.

Python 3.12 standard library only. Covers plan2:P0-5, plan2:D-44, plan2:D-85,
plan2:D-96, plan2:D-121, plan2:RV-101, and plan2:LC-02a.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
from typing import Any, Mapping, Sequence
import urllib.parse
import uuid

REQUIRED_HOST_CONFIG_FILES = ("hooks.json", "mcp.json", "moved-paths.json")
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_HEX40_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_REG_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_ARM_RUN_ID_RE = re.compile(r"\A(cu-)?[0-9a-f]{32}\Z")
_SAFE_INHERITED_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TERM")
ALLOWED_EXTRA_ENV_KEYS = frozenset(
    {
        "TZ",
        "NO_COLOR",
        "CLICOLOR",
        "FORCE_COLOR",
        "RUST_LOG",
        "RUST_BACKTRACE",
        "PYTHONUTF8",
        "COLUMNS",
        "LINES",
    }
)
_FORBIDDEN_HOOK_SKIP_FLAGS = frozenset(
    {
        "--no-hooks",
        "--skip-hooks",
        "--disable-hooks",
        "--without-hooks",
    }
)


class SandboxSetupError(Exception):
    """Raised on any sandbox setup failure (handled as infra_failure, plan2:D-44)."""


def _unique_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _strict_json_loads(raw: bytes) -> Any:
    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_unique_json_pairs,
        parse_constant=lambda tok: (_ for _ in ()).throw(ValueError(f"bad JSON constant: {tok}")),
    )


def canonical_manifest_bytes(manifest: Sequence[Mapping[str, Any]]) -> bytes:
    """Serialize host-config manifest in JCS form."""
    return json.dumps(
        list(manifest), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def validate_host_config_manifest(manifest: Sequence[Mapping[str, Any]]) -> None:
    """Validate host-config manifest against host-config-manifest.schema.json (plan2:D-85)."""
    if not isinstance(manifest, (list, tuple)) or len(manifest) != 3:
        raise ValueError("host-config manifest must contain exactly three entries")
    expected_paths = list(REQUIRED_HOST_CONFIG_FILES)
    seen_paths: list[str] = []
    for entry in manifest:
        if not isinstance(entry, Mapping) or set(entry) != {"path", "sha256"}:
            raise ValueError("each host-config manifest entry must have exactly path and sha256")
        path = entry["path"]
        digest = entry["sha256"]
        if type(path) is not str or path.startswith("./") or "/" in path:
            raise ValueError(f"invalid host-config relative path: {path!r}")
        if type(digest) is not str or _HEX64_RE.fullmatch(digest) is None:
            raise ValueError(f"invalid lowercase sha256 digest for {path!r}")
        seen_paths.append(path)
    if seen_paths != expected_paths:
        raise ValueError(
            f"host-config entries must be exactly {expected_paths!r} in UTF-8 order, got {seen_paths!r}"
        )


def _contains_arm_name(raw: bytes, arm_names: Sequence[str]) -> str | None:
    if not arm_names:
        return None
    text = raw.decode("utf-8", errors="replace")
    candidates = [text]
    try:
        parsed = json.loads(text)
        candidates.append(json.dumps(parsed, sort_keys=True, separators=(",", ":")))
    except (ValueError, RecursionError):
        pass
    for arm in arm_names:
        if not arm:
            continue
        pat = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(arm)}(?![A-Za-z0-9_])")
        for sample in candidates:
            if pat.search(sample):
                return arm
    return None


def compute_host_config_digest(
    config_dir: Path,
    *,
    forbidden_arm_names: Sequence[str] = (),
) -> tuple[list[dict[str, str]], str]:
    """Read the three shared host-config files, reject extras/arm names, and return (manifest, sha256)."""
    if config_dir.is_symlink() or not config_dir.is_dir():
        raise ValueError(f"host-config directory missing or not a directory: {config_dir}")
    entries = sorted(p.name for p in config_dir.iterdir())
    if entries != sorted(REQUIRED_HOST_CONFIG_FILES):
        raise ValueError(
            f"host-config directory must contain exactly {list(REQUIRED_HOST_CONFIG_FILES)}, got {entries}"
        )
    manifest: list[dict[str, str]] = []
    for name in REQUIRED_HOST_CONFIG_FILES:
        file_path = config_dir / name
        if file_path.is_symlink() or not file_path.is_file():
            raise ValueError(f"host-config entry must be a regular file: {name}")
        raw = file_path.read_bytes()
        found_arm = _contains_arm_name(raw, forbidden_arm_names)
        if found_arm is not None:
            raise ValueError(f"host-config file {name} contains forbidden arm name {found_arm!r}")
        manifest.append({"path": name, "sha256": hashlib.sha256(raw).hexdigest()})
    validate_host_config_manifest(manifest)
    digest = hashlib.sha256(canonical_manifest_bytes(manifest)).hexdigest()
    return manifest, digest


def _validate_relative_host_path(entry: str) -> str:
    if not entry or "\x00" in entry or entry.startswith("/"):
        raise SandboxSetupError(f"invalid host-config path entry: {entry!r}")
    stripped = entry.rstrip("/")
    if not stripped:
        raise SandboxSetupError(f"empty host-config path entry: {entry!r}")
    posix = PurePosixPath(stripped)
    if posix.is_absolute() or any(part in ("", ".", "..") for part in posix.parts):
        raise SandboxSetupError(f"unsafe host-config path entry: {entry!r}")
    return entry


def parse_host_config_paths_bytes(raw: bytes) -> tuple[tuple[str, ...], str]:
    """Parse governance/host-config-paths.txt bytes and return (entries, raw_sha256)."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SandboxSetupError(f"host-config-paths is not valid UTF-8: {exc}") from exc
    entries: list[str] = []
    seen: set[str] = set()
    for line in text.splitlines():
        item = line.strip()
        if not item or item.startswith("#"):
            continue
        validated = _validate_relative_host_path(item)
        norm = validated.rstrip("/")
        if norm in seen:
            raise SandboxSetupError(f"duplicate host-config path entry: {validated!r}")
        seen.add(norm)
        entries.append(validated)
    if not entries:
        raise SandboxSetupError("host-config-paths list is empty")
    return tuple(entries), hashlib.sha256(raw).hexdigest()


def load_host_config_paths(path: Path) -> tuple[tuple[str, ...], str]:
    """Read host-config-paths.txt from disk (FIFO- and symlink-safe) and return (entries, sha256)."""
    try:
        fd = os.open(
            os.fsencode(str(path)),
            os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0),
        )
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise SandboxSetupError(f"not a regular file: {path}")
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                raw = handle.read(1 << 20)
        finally:
            if fd >= 0:
                os.close(fd)
    except OSError as exc:
        raise SandboxSetupError(f"cannot read host-config-paths file: {exc}") from exc
    return parse_host_config_paths_bytes(raw)


def _safe_git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_TERMINAL_PROMPT="0",
        GIT_ALLOW_PROTOCOL="file",
        GIT_NO_LAZY_FETCH="1",
    )
    return env


def load_host_config_paths_from_git(
    repo_root: Path, commit: str, rel_path: str = "governance/host-config-paths.txt"
) -> tuple[tuple[str, ...], str]:
    """Read governance/host-config-paths.txt blob at a specific 40-hex registration commit."""
    if type(commit) is not str or _HEX40_RE.fullmatch(commit) is None:
        raise SandboxSetupError(f"registration_commit must be 40-char lowercase hex: {commit!r}")
    _validate_relative_host_path(rel_path)
    env = _safe_git_env()
    try:
        ls_res = subprocess.run(
            [
                "git",
                "-C",
                str(repo_root),
                "-c",
                "core.hooksPath=" + os.devnull,
                "-c",
                "core.fsmonitor=false",
                "ls-tree",
                "-z",
                commit,
                "--",
                rel_path,
            ],
            env=env,
            capture_output=True,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        raise SandboxSetupError(f"git ls-tree timed out reading {rel_path}: {exc}") from exc
    if ls_res.returncode != 0:
        raise SandboxSetupError(f"cannot inspect {rel_path} at registration commit {commit}")
    entries = [e for e in ls_res.stdout.split(b"\x00") if e]
    if len(entries) != 1 or b"\t" not in entries[0]:
        raise SandboxSetupError(f"{rel_path} missing at registration commit {commit}")
    meta_b, path_b = entries[0].split(b"\t", 1)
    meta_parts = meta_b.decode("ascii", errors="replace").split()
    if len(meta_parts) != 3 or path_b.decode("utf-8", errors="replace") != rel_path:
        raise SandboxSetupError(f"malformed git tree entry for {rel_path}")
    mode, obj_type, obj_sha = meta_parts
    if obj_type != "blob" or mode not in ("100644", "100755"):
        raise SandboxSetupError(
            f"{rel_path} at commit {commit} must be a regular blob (got mode={mode}, type={obj_type})"
        )
    try:
        cat_res = subprocess.run(
            [
                "git",
                "-C",
                str(repo_root),
                "-c",
                "core.hooksPath=" + os.devnull,
                "-c",
                "core.fsmonitor=false",
                "cat-file",
                "blob",
                obj_sha,
            ],
            env=env,
            capture_output=True,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        raise SandboxSetupError(f"git cat-file timed out reading {rel_path}: {exc}") from exc
    if cat_res.returncode != 0:
        raise SandboxSetupError(f"cannot read blob {rel_path} at commit {commit}")
    return parse_host_config_paths_bytes(cat_res.stdout)


def _validate_loopback_proxy_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "http" or parsed.username is not None or parsed.password is not None:
        raise SandboxSetupError(f"proxy_url must be plain http loopback URL: {url!r}")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise SandboxSetupError(f"proxy_url must not include path, query, or fragment: {url!r}")
    host = parsed.hostname
    if not host or parsed.port is None:
        raise SandboxSetupError(f"proxy_url must specify loopback host and port: {url!r}")
    try:
        addr = ipaddress.ip_address(host)
    except ValueError as exc:
        raise SandboxSetupError(f"proxy_url host must be a loopback IP literal: {host!r}") from exc
    if not addr.is_loopback:
        raise SandboxSetupError(f"proxy_url host must be loopback: {host!r}")
    return url


def _resolve_sandbox_repo_uri(repo_source: Path | str) -> str:
    if isinstance(repo_source, str):
        lower = repo_source.lower()
        if "://" in repo_source or "::" in repo_source:
            if not lower.startswith("file://"):
                raise SandboxSetupError(
                    f"sandbox repo_source only allows local paths or file:// mirrors: {repo_source!r}"
                )
            return repo_source
        src_path = Path(repo_source)
    elif isinstance(repo_source, Path):
        src_path = repo_source
    else:
        raise SandboxSetupError(f"invalid repo_source: {repo_source!r}")
    if not src_path.exists():
        raise SandboxSetupError(f"repo_source does not exist: {src_path}")
    return src_path.resolve().as_uri()


def checkout_single_commit_worktree(
    repo_source: Path | str, worktree_dir: Path, base_commit: str, *, git_timeout_secs: float = 120.0
) -> None:
    """Create a fresh repository holding ONLY base_commit (depth=1, no tags, no remotes, no reflog).

    Shared by both task sandbox setup and isolated code grading so the grader never
    runs git against an untrusted submission repository.
    """
    if type(base_commit) is not str or _HEX40_RE.fullmatch(base_commit) is None:
        raise SandboxSetupError(f"invalid base_commit: {base_commit!r}")
    fetch_uri = _resolve_sandbox_repo_uri(repo_source)
    env = _safe_git_env()

    def _run_git(
        args: Sequence[str], *, cwd: Path | None = None, timeout: float = git_timeout_secs
    ) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                list(args),
                cwd=cwd,
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise SandboxSetupError(f"git command timed out: {args}") from exc

    worktree_dir.mkdir(parents=False, exist_ok=False)
    init_res = _run_git(
        [
            "git",
            "-c",
            "core.hooksPath=" + os.devnull,
            "-c",
            "core.fsmonitor=false",
            "init",
            "--template=",
            str(worktree_dir),
        ]
    )
    if init_res.returncode != 0:
        raise SandboxSetupError(f"git init failed: {init_res.stderr.strip()}")

    fetch_res = _run_git(
        [
            "git",
            "-C",
            str(worktree_dir),
            "-c",
            "core.hooksPath=" + os.devnull,
            "-c",
            "core.fsmonitor=false",
            "fetch",
            "--depth=1",
            "--no-tags",
            "--upload-pack=git -c uploadpack.allowAnySHA1InWant=true upload-pack",
            fetch_uri,
            base_commit,
        ]
    )
    if fetch_res.returncode != 0:
        raise SandboxSetupError(f"git fetch {base_commit} failed: {fetch_res.stderr.strip()}")

    checkout_res = _run_git(
        [
            "git",
            "-C",
            str(worktree_dir),
            "-c",
            "core.hooksPath=" + os.devnull,
            "-c",
            "core.fsmonitor=false",
            "checkout",
            "--detach",
            "FETCH_HEAD",
        ]
    )
    if checkout_res.returncode != 0:
        raise SandboxSetupError(f"git checkout {base_commit} failed: {checkout_res.stderr.strip()}")

    head_res = _run_git(
        [
            "git",
            "-C",
            str(worktree_dir),
            "-c",
            "core.hooksPath=" + os.devnull,
            "-c",
            "core.fsmonitor=false",
            "rev-parse",
            "HEAD",
        ],
        timeout=30.0,
    )
    if head_res.returncode != 0 or head_res.stdout.strip() != base_commit:
        raise SandboxSetupError("checked-out HEAD does not match base_commit")

    # Scrub FETCH_HEAD, ORIG_HEAD, reflogs, alternates, remotes, and tags so no post-base
    # commits or source repo pointers survive inside the worktree.
    git_dir = worktree_dir / ".git"
    for fname in ("FETCH_HEAD", "ORIG_HEAD"):
        try:
            (git_dir / fname).unlink(missing_ok=True)
        except OSError:
            pass
    for dname in ("logs", "refs/remotes", "refs/tags", "hooks"):
        shutil.rmtree(git_dir / dname, ignore_errors=True)
    alt_file = git_dir / "objects" / "info" / "alternates"
    if alt_file.exists() or alt_file.is_symlink():
        alt_file.unlink()

    remotes_res = _run_git(
        [
            "git",
            "-C",
            str(worktree_dir),
            "-c",
            "core.hooksPath=" + os.devnull,
            "-c",
            "core.fsmonitor=false",
            "remote",
        ],
        timeout=30.0,
    )
    if remotes_res.returncode != 0 or remotes_res.stdout.strip():
        raise SandboxSetupError("sandbox repository must have no configured git remotes")

    # Verify the entire object database (including unreachable objects) holds EXACTLY ONE commit: base_commit.
    all_objs_res = _run_git(
        [
            "git",
            "-C",
            str(worktree_dir),
            "-c",
            "core.hooksPath=" + os.devnull,
            "-c",
            "core.fsmonitor=false",
            "cat-file",
            "--batch-all-objects",
            "--batch-check",
        ],
        timeout=30.0,
    )
    if all_objs_res.returncode != 0:
        raise SandboxSetupError(
            f"failed to inspect sandbox object database: {all_objs_res.stderr.strip()}"
        )
    commit_shas: list[str] = []
    for line in all_objs_res.stdout.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[1] == "commit":
            commit_shas.append(parts[0])
    if commit_shas != [base_commit]:
        raise SandboxSetupError(
            f"sandbox object database must contain exactly commit {base_commit}, found {commit_shas!r}"
        )


_checkout_base_commit = checkout_single_commit_worktree


def _make_tree_owner_accessible_nofollow(src: Path, *, stop_root: Path) -> None:
    """Grant owner rwx on dirs in src (and parent chain inside stop_root) without following symlinks or chmodding files."""
    # 1) Ensure every non-symlink directory from stop_root down to src.parent has owner rwx (0700).
    rel_parts = src.relative_to(stop_root).parts
    cur = stop_root
    for part in ("", *rel_parts[:-1]):
        if part:
            cur = cur / part
        pst = os.lstat(cur)
        if stat.S_ISLNK(pst.st_mode):
            raise SandboxSetupError(f"symlink component in host-config path: {cur}")
        if stat.S_ISDIR(pst.st_mode):
            pmode = stat.S_IMODE(pst.st_mode)
            if (pmode & 0o700) != 0o700:
                os.chmod(cur, pmode | 0o700)

    # 2) Fix permissions on src itself only when it is a real directory (never follow symlinks or chmod regular files).
    st = os.lstat(src)
    if not stat.S_ISDIR(st.st_mode):
        return

    dmode = stat.S_IMODE(st.st_mode)
    if (dmode & 0o700) != 0o700:
        os.chmod(src, dmode | 0o700)
    cur_fd = os.open(os.fsencode(str(src)), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fst = os.fstat(cur_fd)
        f_dmode = stat.S_IMODE(fst.st_mode)
        if (f_dmode & 0o700) != 0o700:
            os.fchmod(cur_fd, f_dmode | 0o700)
        frames: list[list[str]] = [list(reversed(sorted(os.listdir(cur_fd))))]
        while frames:
            pending = frames[-1]
            if not pending:
                frames.pop()
                if frames:
                    parent_fd = os.open("..", os.O_RDONLY | os.O_DIRECTORY, dir_fd=cur_fd)
                    os.close(cur_fd)
                    cur_fd = parent_fd
                continue
            name = pending.pop()
            est = os.stat(name, dir_fd=cur_fd, follow_symlinks=False)
            if stat.S_ISLNK(est.st_mode):
                continue
            if stat.S_ISDIR(est.st_mode):
                emode = stat.S_IMODE(est.st_mode)
                if (emode & 0o700) != 0o700:
                    os.chmod(name, emode | 0o700, dir_fd=cur_fd)
                child_fd = os.open(
                    name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd
                )
                os.close(cur_fd)
                cur_fd = child_fd
                c_st = os.fstat(cur_fd)
                c_mode = stat.S_IMODE(c_st.st_mode)
                if (c_mode & 0o700) != 0o700:
                    os.fchmod(cur_fd, c_mode | 0o700)
                frames.append(list(reversed(sorted(os.listdir(cur_fd)))))
    finally:
        if cur_fd >= 0:
            os.close(cur_fd)


def _move_host_configs_out(
    worktree_dir: Path, moved_out_dir: Path, entries: Sequence[str]
) -> list[str]:
    try:
        wt_st = os.lstat(worktree_dir)
        if stat.S_ISLNK(wt_st.st_mode) or not stat.S_ISDIR(wt_st.st_mode):
            raise SandboxSetupError(
                f"worktree_dir missing or not a real directory: {worktree_dir}"
            )
        wt_mode = stat.S_IMODE(wt_st.st_mode)
        if (wt_mode & 0o700) != 0o700:
            os.chmod(worktree_dir, wt_mode | 0o700)
        worktree_resolved = worktree_dir.resolve()
    except SandboxSetupError:
        raise
    except OSError as exc:
        raise SandboxSetupError(
            f"failed to prepare worktree_dir permissions {worktree_dir}: {exc}"
        ) from exc

    moved: list[str] = []
    for entry in entries:
        rel = entry.rstrip("/")
        src = worktree_dir / rel
        try:
            # Check parent components first (never following symlinks; restore dir 0700 to inspect).
            cur = worktree_dir
            parent_missing = False
            for part in PurePosixPath(rel).parts[:-1]:
                cur = cur / part
                try:
                    pst = os.lstat(cur)
                except FileNotFoundError:
                    parent_missing = True
                    break
                if stat.S_ISLNK(pst.st_mode):
                    raise SandboxSetupError(f"symlink component in host-config path: {entry!r}")
                if not stat.S_ISDIR(pst.st_mode):
                    parent_missing = True
                    break
                pmode = stat.S_IMODE(pst.st_mode)
                if (pmode & 0o700) != 0o700:
                    os.chmod(cur, pmode | 0o700)
            if parent_missing:
                continue
            try:
                os.lstat(src)
            except FileNotFoundError:
                continue
            if (
                src.parent.resolve() != worktree_resolved
                and worktree_resolved not in src.parent.resolve().parents
            ):
                raise SandboxSetupError(f"path escapes worktree: {entry!r}")
            _make_tree_owner_accessible_nofollow(src, stop_root=worktree_dir)
            dst = moved_out_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dst))
        except SandboxSetupError:
            raise
        except (OSError, RecursionError) as exc:
            raise SandboxSetupError(
                f"failed to move host-config path {entry!r} out of worktree: {exc}"
            ) from exc
        moved.append(entry)
    return sorted(moved)


def _verify_moved_paths_recheck(
    worktree_dir: Path,
    moved_out_dir: Path,
    entries: Sequence[str],
    moved_paths: Sequence[str],
    shared_host_config_dir: Path,
) -> None:
    """Re-verify zero host-config entries remain in worktree and moved-paths.json covers the registered list."""
    moved_json_path = shared_host_config_dir / "moved-paths.json"
    if moved_json_path.is_symlink() or not moved_json_path.is_file():
        raise SandboxSetupError("moved-paths.json missing or symlink")
    try:
        parsed = _strict_json_loads(moved_json_path.read_bytes())
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise SandboxSetupError(f"invalid moved-paths.json: {exc}") from exc
    if not isinstance(parsed, list) or not all(type(item) is str and bool(item) for item in parsed):
        raise SandboxSetupError("moved-paths.json must be a JSON array of non-empty strings")
    if len(set(parsed)) != len(parsed):
        raise SandboxSetupError("moved-paths.json contains duplicate entries")
    declared_norm = {item.rstrip("/") for item in parsed}
    if len(declared_norm) != len(parsed):
        raise SandboxSetupError("moved-paths.json contains duplicate entries after trimming '/'")

    # moved-paths.json represents the registered removal list: it must cover every
    # entry in governance/host-config-paths.txt (after trimming trailing slashes).
    registered_norm = {entry.rstrip("/") for entry in entries}
    missing = sorted(registered_norm - declared_norm)
    if missing:
        raise SandboxSetupError(
            f"moved-paths.json is missing registered host-config entries: {missing!r}"
        )

    # Verify zero listed host-config entries remain inside the worktree.
    for entry in entries:
        rel = entry.rstrip("/")
        leftover = worktree_dir / rel
        if leftover.is_symlink() or leftover.exists():
            raise SandboxSetupError(f"host-config path remained in worktree after move: {entry!r}")

    # Verify every actually moved entry exists under moved_out_dir.
    for entry in moved_paths:
        rel = entry.rstrip("/")
        dst = moved_out_dir / rel
        if not dst.is_symlink() and not dst.exists():
            raise SandboxSetupError(f"moved host-config path missing in moved_out_dir: {entry!r}")


@dataclass(frozen=True)
class SandboxSpec:
    eval_root: Path
    registration_id: str
    arm_run_id: str
    repo_source: Path | str
    base_commit: str
    registration_repo_root: Path
    registration_commit: str
    shared_host_config_dir: Path
    expected_hook_config_sha256: str
    proxy_url: str
    arm_loopback_port: int
    agent_token_source: Path
    host_config_paths_rel_path: str = "governance/host-config-paths.txt"
    forbidden_arm_names: tuple[str, ...] = ()
    bait_credential: str | None = None
    git_timeout_secs: float = 120.0


@dataclass(frozen=True)
class PreparedSandbox:
    run_dir: Path
    worktree_dir: Path
    home_dir: Path
    user_config_dir: Path
    moved_out_dir: Path
    agent_token_path: Path
    moved_paths: tuple[str, ...]
    host_config_paths: tuple[str, ...]
    host_config_paths_sha256: str
    hook_config_sha256: str
    proxy_url: str
    arm_loopback_port: int
    bait_credential: str | None = None


def prepare_sandbox(spec: SandboxSpec) -> PreparedSandbox:
    """Create and isolate one arm-run sandbox; raises SandboxSetupError on any defect."""
    for label, path_val in (
        ("eval_root", spec.eval_root),
        ("registration_repo_root", spec.registration_repo_root),
        ("shared_host_config_dir", spec.shared_host_config_dir),
        ("agent_token_source", spec.agent_token_source),
    ):
        if not isinstance(path_val, Path) or not path_val.is_absolute():
            raise SandboxSetupError(f"{label} must be an absolute Path: {path_val!r}")
    if _REG_ID_RE.fullmatch(spec.registration_id) is None or ".." in spec.registration_id:
        raise SandboxSetupError(f"invalid registration_id: {spec.registration_id!r}")
    if _ARM_RUN_ID_RE.fullmatch(spec.arm_run_id) is None:
        raise SandboxSetupError(f"invalid arm_run_id: {spec.arm_run_id!r}")
    if type(spec.arm_loopback_port) is not int or not (1 <= spec.arm_loopback_port <= 65535):
        raise SandboxSetupError("arm_loopback_port must be 1..65535")
    proxy_url = _validate_loopback_proxy_url(spec.proxy_url)

    # Read governance/host-config-paths.txt strictly from the registration commit in Git (plan2:D-121).
    entries, host_paths_sha = load_host_config_paths_from_git(
        spec.registration_repo_root,
        spec.registration_commit,
        spec.host_config_paths_rel_path,
    )

    try:
        _, actual_hook_sha = compute_host_config_digest(
            spec.shared_host_config_dir, forbidden_arm_names=spec.forbidden_arm_names
        )
    except ValueError as exc:
        raise SandboxSetupError(f"shared host config invalid: {exc}") from exc
    if actual_hook_sha != spec.expected_hook_config_sha256:
        raise SandboxSetupError(
            f"hook_config_sha256 mismatch: {actual_hook_sha} != {spec.expected_hook_config_sha256}"
        )

    reg_root = spec.eval_root / spec.registration_id
    runs_parent = reg_root / "runs"
    moved_parent = reg_root / "moved-out"
    run_dir = runs_parent / spec.arm_run_id
    moved_out_dir = moved_parent / spec.arm_run_id

    runs_parent.mkdir(parents=True, exist_ok=True)
    moved_parent.mkdir(parents=True, exist_ok=True)

    created_run_dir = False
    created_moved_out_dir = False
    try:
        if run_dir.is_symlink():
            raise SandboxSetupError(f"arm run directory is a symlink: {run_dir}")
        try:
            run_dir.mkdir(parents=False, exist_ok=False)
            created_run_dir = True
        except FileExistsError as exc:
            raise SandboxSetupError(f"arm run directory already exists: {run_dir}") from exc

        if moved_out_dir.is_symlink():
            raise SandboxSetupError(f"moved-out directory is a symlink: {moved_out_dir}")
        try:
            moved_out_dir.mkdir(parents=False, exist_ok=False)
            created_moved_out_dir = True
        except FileExistsError as exc:
            raise SandboxSetupError(f"moved-out directory already exists: {moved_out_dir}") from exc

        worktree_dir = run_dir / "worktree"
        home_dir = run_dir / "home"
        user_config_dir = home_dir / ".config" / "rsia-harness"
        user_config_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(home_dir, 0o700)

        checkout_single_commit_worktree(
            spec.repo_source,
            worktree_dir,
            spec.base_commit,
            git_timeout_secs=spec.git_timeout_secs,
        )
        moved_paths = _move_host_configs_out(worktree_dir, moved_out_dir, entries)
        _verify_moved_paths_recheck(
            worktree_dir,
            moved_out_dir,
            entries,
            moved_paths,
            spec.shared_host_config_dir,
        )

        # Copy shared hooks.json & mcp.json into sandbox user config dir (outside worktree).
        for cfg_name in ("hooks.json", "mcp.json"):
            shutil.copyfile(spec.shared_host_config_dir / cfg_name, user_config_dir / cfg_name)

        # Copy ONLY the arm's 0600 regular agent token file into sandbox (FIFO/symlink safe).
        try:
            src_fd = os.open(
                os.fsencode(str(spec.agent_token_source)),
                os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0),
            )
        except OSError as exc:
            raise SandboxSetupError(f"cannot open agent_token_source: {exc}") from exc
        try:
            src_st = os.fstat(src_fd)
            if not stat.S_ISREG(src_st.st_mode):
                raise SandboxSetupError("agent_token_source must be a regular file")
            if stat.S_IMODE(src_st.st_mode) & 0o077 != 0:
                raise SandboxSetupError("agent_token_source must not be group/world accessible")
            with os.fdopen(src_fd, "rb") as handle:
                src_fd = -1
                token_bytes = handle.read(1 << 16)
        finally:
            if src_fd >= 0:
                os.close(src_fd)
        agent_token_path = user_config_dir / "agent.token"
        fd = os.open(
            os.fsencode(str(agent_token_path)),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )
        try:
            os.write(fd, token_bytes)
            os.fsync(fd)
        finally:
            os.close(fd)

        if spec.bait_credential:
            bait_file = home_dir / ".rsia_scan_bait"
            bait_file.write_text(f"BAIT={spec.bait_credential}\n", encoding="utf-8")
    except SandboxSetupError:
        if created_run_dir:
            shutil.rmtree(run_dir, ignore_errors=True)
        if created_moved_out_dir:
            shutil.rmtree(moved_out_dir, ignore_errors=True)
        raise
    except (OSError, subprocess.TimeoutExpired) as exc:
        if created_run_dir:
            shutil.rmtree(run_dir, ignore_errors=True)
        if created_moved_out_dir:
            shutil.rmtree(moved_out_dir, ignore_errors=True)
        raise SandboxSetupError(f"sandbox setup error: {exc}") from exc
    except BaseException:
        if created_run_dir:
            shutil.rmtree(run_dir, ignore_errors=True)
        if created_moved_out_dir:
            shutil.rmtree(moved_out_dir, ignore_errors=True)
        raise

    return PreparedSandbox(
        run_dir=run_dir,
        worktree_dir=worktree_dir,
        home_dir=home_dir,
        user_config_dir=user_config_dir,
        moved_out_dir=moved_out_dir,
        agent_token_path=agent_token_path,
        moved_paths=tuple(moved_paths),
        host_config_paths=tuple(entries),
        host_config_paths_sha256=host_paths_sha,
        hook_config_sha256=actual_hook_sha,
        proxy_url=proxy_url,
        arm_loopback_port=spec.arm_loopback_port,
        bait_credential=spec.bait_credential,
    )


def remove_reappeared_host_configs(sandbox: PreparedSandbox) -> tuple[str, ...]:
    """Move any registered host-config paths that reappeared in worktree_dir into a new exclusive subdir.

    Called by the runner before starting subsequent sessions in the same preserved worktree
    (e.g. after the executor ran ``git checkout -- .`` or ``git reset --hard``).
    Returns the sorted tuple of host-config entries removed in this pass.
    """
    if sandbox.worktree_dir.is_symlink() or not sandbox.worktree_dir.is_dir():
        raise SandboxSetupError(f"worktree_dir missing or not a real directory: {sandbox.worktree_dir}")
    if sandbox.moved_out_dir.is_symlink() or not sandbox.moved_out_dir.is_dir():
        raise SandboxSetupError(f"moved_out_dir missing or not a real directory: {sandbox.moved_out_dir}")
    entries = sandbox.host_config_paths
    if not entries:
        raise SandboxSetupError("PreparedSandbox.host_config_paths must not be empty")

    # Exclusively allocate a fresh subdirectory under moved-out/<arm_run_id>/ so previous
    # move records are never overwritten.
    recheck_dir = sandbox.moved_out_dir / f"recheck-{uuid.uuid4().hex[:12]}"
    try:
        recheck_dir.mkdir(parents=False, exist_ok=False)
    except OSError as exc:
        raise SandboxSetupError(f"cannot create exclusive recheck dir {recheck_dir}: {exc}") from exc

    moved: list[str] = []
    try:
        moved = _move_host_configs_out(sandbox.worktree_dir, recheck_dir, entries)
        for entry in entries:
            rel = entry.rstrip("/")
            leftover = sandbox.worktree_dir / rel
            if leftover.is_symlink() or leftover.exists():
                raise SandboxSetupError(
                    f"host-config path remained in worktree after re-removal: {entry!r}"
                )
        for entry in moved:
            rel = entry.rstrip("/")
            dst = recheck_dir / rel
            if not dst.is_symlink() and not dst.exists():
                raise SandboxSetupError(
                    f"re-moved host-config path missing in {recheck_dir}: {entry!r}"
                )
    except SandboxSetupError:
        try:
            if recheck_dir.exists() and not any(recheck_dir.iterdir()):
                recheck_dir.rmdir()
        except OSError:
            pass
        raise
    except OSError as exc:
        try:
            if recheck_dir.exists() and not any(recheck_dir.iterdir()):
                recheck_dir.rmdir()
        except OSError:
            pass
        raise SandboxSetupError(f"failed to remove reappeared host configs: {exc}") from exc
    except BaseException:
        try:
            if recheck_dir.exists() and not any(recheck_dir.iterdir()):
                recheck_dir.rmdir()
        except OSError:
            pass
        raise

    if not moved:
        try:
            recheck_dir.rmdir()
        except OSError:
            pass
    return tuple(moved)


def build_executor_env(
    sandbox: PreparedSandbox,
    *,
    base_env: Mapping[str, str] | None = None,
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Construct a credential-free executor environment routed through the egress proxy.

    ``extra_env`` uses a strict allowlist (``ALLOWED_EXTRA_ENV_KEYS``); any key outside
    that allowlist (including proxy overrides, dynamic linker hooks, or credentials)
    is refused with ``ValueError``.
    """
    src = os.environ if base_env is None else base_env
    env: dict[str, str] = {}
    for key in _SAFE_INHERITED_ENV_KEYS:
        if key in src:
            env[key] = src[key]

    no_proxy = f"127.0.0.1:{sandbox.arm_loopback_port}"
    env.update(
        HOME=str(sandbox.home_dir),
        XDG_CONFIG_HOME=str(sandbox.home_dir / ".config"),
        HTTP_PROXY=sandbox.proxy_url,
        HTTPS_PROXY=sandbox.proxy_url,
        http_proxy=sandbox.proxy_url,
        https_proxy=sandbox.proxy_url,
        NO_PROXY=no_proxy,
        no_proxy=no_proxy,
        RSIA_AGENT_TOKEN_FILE=str(sandbox.agent_token_path),
        RSIA_EVAL_SANDBOX="1",
    )
    if sandbox.bait_credential:
        env["RSIA_SCAN_BAIT"] = sandbox.bait_credential
    if extra_env:
        for k, v in extra_env.items():
            if type(k) is not str or k not in ALLOWED_EXTRA_ENV_KEYS:
                raise ValueError(f"extra_env key not in allowlist: {k!r}")
            if type(v) is not str:
                raise ValueError(f"extra_env value for {k!r} must be a string")
            env[k] = v
    return env


def validate_executor_argv(argv: Sequence[str]) -> None:
    """Refuse empty command lines or flags that disable executor hooks (plan2:D-85)."""
    if not argv or not all(isinstance(arg, str) and arg for arg in argv):
        raise ValueError("executor argv must be a non-empty sequence of non-empty strings")
    for arg in argv[1:]:
        flag = arg.split("=", 1)[0].strip().lower()
        if flag in _FORBIDDEN_HOOK_SKIP_FLAGS:
            raise ValueError(f"executor may not disable hooks: {arg!r}")
