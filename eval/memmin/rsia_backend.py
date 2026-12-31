"""Real `rsia serve` and `rsia mcp` subprocess helpers for LC-02a backend verification.

Python 3.12 standard library only. Spawns the real compiled `rsia` binary with
strictly isolated data directories, loopback-only bindings, clean credential
handling, no-env-proxy health probes, and deterministic teardown.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from typing import Any
import urllib.error
import urllib.request

_NO_ENV_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_TOKEN_ENV_KEYS = (
    "RSIA_HTTP_TOKEN",
    "RSIA_HOST_TOKEN",
    "RSIA_ADMIN_TOKEN",
    "RSIA_EVALUATOR_TOKEN",
    "RSIA_MANAGEMENT_TOKEN",
    "RSIA_IDENTITIES_FILE",
)


def _pick_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _TOKEN_ENV_KEYS}
    if extra:
        env.update(extra)
    return env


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
        env=_clean_env(),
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
    """Managed real `rsia serve` loopback subprocess with deterministic cleanup."""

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
    ) -> None:
        binary = Path(rsia_binary)
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise FileNotFoundError(f"rsia binary not found or not executable: {binary}")
        if len(http_token) < 16:
            raise ValueError("RSIA_HTTP_TOKEN must be at least 16 characters")
        self.binary = binary.resolve()
        self.db_path = Path(db_path).resolve()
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
                env=_clean_env({"RSIA_HTTP_TOKEN": self.http_token}),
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
