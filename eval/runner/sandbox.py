"""Task sandbox setup and host-config removal for evaluation arm runs.

Creates an isolated per-arm-run sandbox under
`<eval_root>/<registration_id>/runs/<arm_run_id>/`, checks out the pinned
`base_commit` with Git hooks disabled, moves every existing path listed in
`governance/host-config-paths.txt` outside the sandbox, verifies the shared
executor configuration directory digest against `harness.hook_config_sha256`,
and builds a credential-free executor environment routed exclusively through
the loopback metering proxy.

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

REQUIRED_HOST_CONFIG_FILES = ("hooks.json", "mcp.json", "moved-paths.json")
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_HEX40_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_REG_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_ARM_RUN_ID_RE = re.compile(r"\A(cu-)?[0-9a-f]{32}\Z")
_SAFE_INHERITED_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TERM")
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


def load_host_config_paths_from_git(
    repo_root: Path, commit: str, rel_path: str = "governance/host-config-paths.txt"
) -> tuple[tuple[str, ...], str]:
    """Read governance/host-config-paths.txt at a specific registration commit."""
    res = subprocess.run(
        ["git", "-C", str(repo_root), "show", f"{commit}:{rel_path}"],
        capture_output=True,
        check=False,
        timeout=30,
    )
    if res.returncode != 0:
        raise SandboxSetupError(f"cannot read {rel_path} at commit {commit}")
    return parse_host_config_paths_bytes(res.stdout)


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


def _checkout_base_commit(repo_source: Path, worktree_dir: Path, base_commit: str) -> None:
    if _HEX40_RE.fullmatch(base_commit) is None:
        raise SandboxSetupError(f"invalid base_commit: {base_commit!r}")
    if not repo_source.exists():
        raise SandboxSetupError(f"repo_source does not exist: {repo_source}")
    env = _safe_git_env()
    clone = subprocess.run(
        [
            "git",
            "-c",
            "core.hooksPath=" + os.devnull,
            "-c",
            "core.fsmonitor=false",
            "clone",
            "--no-checkout",
            "--no-hardlinks",
            str(repo_source),
            str(worktree_dir),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    if clone.returncode != 0:
        raise SandboxSetupError(f"git clone failed: {clone.stderr.strip()}")
    checkout = subprocess.run(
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
            base_commit,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    if checkout.returncode != 0:
        raise SandboxSetupError(f"git checkout {base_commit} failed: {checkout.stderr.strip()}")
    head = subprocess.run(
        ["git", "-C", str(worktree_dir), "rev-parse", "HEAD"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if head.returncode != 0 or head.stdout.strip() != base_commit:
        raise SandboxSetupError("checked-out HEAD does not match base_commit")


def _move_host_configs_out(
    worktree_dir: Path, moved_out_dir: Path, entries: Sequence[str]
) -> list[str]:
    moved: list[str] = []
    worktree_resolved = worktree_dir.resolve()
    moved_out_dir.mkdir(parents=True, exist_ok=True)
    for entry in entries:
        rel = entry.rstrip("/")
        src = worktree_dir / rel
        if not src.exists() and not src.is_symlink():
            continue
        # Ensure parent components stay within worktree_dir without escaping via symlink.
        cur = worktree_dir
        for part in PurePosixPath(rel).parts[:-1]:
            cur = cur / part
            if cur.is_symlink():
                raise SandboxSetupError(f"symlink component in host-config path: {entry!r}")
        if src.parent.resolve() != worktree_resolved and worktree_resolved not in src.parent.resolve().parents:
            raise SandboxSetupError(f"path escapes worktree: {entry!r}")
        dst = moved_out_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dst))
        moved.append(entry)
    return sorted(moved)


@dataclass(frozen=True)
class SandboxSpec:
    eval_root: Path
    registration_id: str
    arm_run_id: str
    repo_source: Path
    base_commit: str
    host_config_paths_file: Path
    shared_host_config_dir: Path
    expected_hook_config_sha256: str
    proxy_url: str
    arm_loopback_port: int
    agent_token_source: Path
    forbidden_arm_names: tuple[str, ...] = ()
    bait_credential: str | None = None


@dataclass(frozen=True)
class PreparedSandbox:
    run_dir: Path
    worktree_dir: Path
    home_dir: Path
    user_config_dir: Path
    moved_out_dir: Path
    agent_token_path: Path
    moved_paths: tuple[str, ...]
    host_config_paths_sha256: str
    hook_config_sha256: str
    proxy_url: str
    arm_loopback_port: int
    bait_credential: str | None = None


def prepare_sandbox(spec: SandboxSpec) -> PreparedSandbox:
    """Create and isolate one arm-run sandbox; raises SandboxSetupError on any defect."""
    if _REG_ID_RE.fullmatch(spec.registration_id) is None or ".." in spec.registration_id:
        raise SandboxSetupError(f"invalid registration_id: {spec.registration_id!r}")
    if _ARM_RUN_ID_RE.fullmatch(spec.arm_run_id) is None:
        raise SandboxSetupError(f"invalid arm_run_id: {spec.arm_run_id!r}")
    if type(spec.arm_loopback_port) is not int or not (1 <= spec.arm_loopback_port <= 65535):
        raise SandboxSetupError("arm_loopback_port must be 1..65535")
    proxy_url = _validate_loopback_proxy_url(spec.proxy_url)

    entries, host_paths_sha = load_host_config_paths(spec.host_config_paths_file)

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
    run_dir = reg_root / "runs" / spec.arm_run_id
    moved_out_dir = reg_root / "moved-out" / spec.arm_run_id
    if run_dir.exists() or run_dir.is_symlink():
        raise SandboxSetupError(f"arm run directory already exists: {run_dir}")
    if moved_out_dir.exists() or moved_out_dir.is_symlink():
        raise SandboxSetupError(f"moved-out directory already exists: {moved_out_dir}")

    try:
        run_dir.mkdir(parents=True, exist_ok=False)
        worktree_dir = run_dir / "worktree"
        home_dir = run_dir / "home"
        user_config_dir = home_dir / ".config" / "rsia-harness"
        user_config_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(home_dir, 0o700)

        _checkout_base_commit(spec.repo_source, worktree_dir, spec.base_commit)
        moved_paths = _move_host_configs_out(worktree_dir, moved_out_dir, entries)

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
        shutil.rmtree(run_dir, ignore_errors=True)
        shutil.rmtree(moved_out_dir, ignore_errors=True)
        raise
    except OSError as exc:
        shutil.rmtree(run_dir, ignore_errors=True)
        shutil.rmtree(moved_out_dir, ignore_errors=True)
        raise SandboxSetupError(f"sandbox filesystem error: {exc}") from exc

    return PreparedSandbox(
        run_dir=run_dir,
        worktree_dir=worktree_dir,
        home_dir=home_dir,
        user_config_dir=user_config_dir,
        moved_out_dir=moved_out_dir,
        agent_token_path=agent_token_path,
        moved_paths=tuple(moved_paths),
        host_config_paths_sha256=host_paths_sha,
        hook_config_sha256=actual_hook_sha,
        proxy_url=proxy_url,
        arm_loopback_port=spec.arm_loopback_port,
        bait_credential=spec.bait_credential,
    )


def build_executor_env(
    sandbox: PreparedSandbox,
    *,
    base_env: Mapping[str, str] | None = None,
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Construct a credential-free executor environment routed exclusively to the egress proxy."""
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
        locked_keys = frozenset(
            {
                "HOME",
                "XDG_CONFIG_HOME",
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "NO_PROXY",
                "RSIA_AGENT_TOKEN_FILE",
                "RSIA_EVAL_SANDBOX",
            }
        )
        for k, v in extra_env.items():
            upper = k.upper()
            if upper in locked_keys:
                raise ValueError(f"extra_env cannot override sandbox key: {k!r}")
            if any(
                tok in upper
                for tok in (
                    "API_KEY",
                    "SECRET",
                    "TOKEN",
                    "CREDENTIAL",
                    "PASSWORD",
                    "AUTH",
                )
            ):
                raise ValueError(f"forbidden credential-like environment key: {k!r}")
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
