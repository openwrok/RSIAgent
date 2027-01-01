"""Real `rsia serve` and `rsia mcp` subprocess helpers for LC-02a backend verification.

Python 3.12 standard library only. Spawns the real compiled `rsia` binary with
strictly isolated data directories, single-identity empty SQLite databases,
loopback-only bindings, strict environment whitelisting, `rsia-v1.0.1-kernel`
build verification, SQLite run-ID persistence verification, no-env-proxy health
probes, and deterministic teardown.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import tempfile
import time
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
# Intentionally left empty until a release binary digest is formally registered;
# while empty, matches_v1_0_1_kernel_tag and lc02a_complete MUST remain False.
REGISTERED_KERNEL_BINARY_SHA256 = ""
_LOWER_HEX_CHARS = frozenset("0123456789abcdef")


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
) -> dict[str, Any]:
    """Record binary SHA-256, CLI/health version, git SHA, migration digests, and `rsia-v1.0.1-kernel` match status.

    Matching `rsia-v1.0.1-kernel` requires ALL of:
      1. `/v1/health` `git_sha` equals `REQUIRED_KERNEL_COMMIT_SHA`;
      2. `/v1/health` `schema_digests` contains the exact 7 kernel migrations with
         exact SHA-256 digest values matching `REQUIRED_KERNEL_SCHEMA_BUNDLE_SHA256`;
      3. `registered_binary_sha256` (default `REGISTERED_KERNEL_BINARY_SHA256`) is a
         non-empty registered 64-hex SHA-256 digest;
      4. `expected_binary_sha256` is explicitly supplied by the caller as a 64-hex
         SHA-256 digest and equals BOTH the on-disk `binary_sha256` AND the registered digest.
    """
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
    matches_tag = bool(
        git_sha_matches and schema_digests_match and binary_matches_registered
    )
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
        "guarantee_tier": guarantee_tier,
        "bank_epoch_id": bank_epoch_id,
        "required_kernel_tag": REQUIRED_KERNEL_TAG,
        "required_kernel_commit_sha": REQUIRED_KERNEL_COMMIT_SHA,
        "matches_v1_0_1_kernel_tag": matches_tag,
    }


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
