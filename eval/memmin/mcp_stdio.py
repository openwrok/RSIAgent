#!/usr/bin/env python3
"""Shared MCP stdio proxy installed identically for both Gate 0 arms (plan2:D-85, plan2:LC-02a).

Speaks newline-delimited JSON-RPC 2.0 over stdin/stdout, serving the exact
canonical `tools/list` captured from in-process `rsia mcp` and forwarding
`evo_prepare`, `evo_feedback`, `evo_propose`, and `evo_inspect` to the arm's
loopback surrogate HTTP server (which forwards to the real `rsia serve` backend).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any
import urllib.error
import urllib.request

_NO_ENV_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_ALLOWED_MCP_SUBPROCESS_ENV_KEYS = frozenset(
    {"PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR"}
)

INITIALIZE_RESULT = {
    "protocolVersion": "2025-06-18",
    "capabilities": {"tools": {}},
    "serverInfo": {"name": "rsia", "version": "0.2.0"},
    "instructions": (
        "Four bounded RSIA model tools. Identity is fixed by trusted startup configuration."
    ),
}

_TOOL_ROUTES = {
    "evo_prepare": "/v1/tools/prepare",
    "evo_feedback": "/v1/tools/feedback",
    "evo_propose": "/v1/tools/propose",
    "evo_inspect": "/v1/tools/inspect",
}


def _http_call(
    method: str,
    url: str,
    token: str,
    body: bytes | None = None,
) -> tuple[int, bytes]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with _NO_ENV_PROXY_OPENER.open(req, timeout=30) as resp:
            return int(resp.status), resp.read()
    except urllib.error.HTTPError as err:
        try:
            raw = err.read()
        finally:
            err.close()
        return int(err.code), raw


def _write_message(msg: dict[str, Any]) -> None:
    line = json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n"
    sys.stdout.write(line)
    sys.stdout.flush()


def _clean_mcp_subprocess_env(
    source_env: dict[str, str] | os._Environ[str] | None = None,
) -> dict[str, str]:
    """Build a strict allowlist-only environment for spawning mcp_stdio.py."""
    src = os.environ if source_env is None else source_env
    safe_env = {
        k: v
        for k, v in src.items()
        if k in _ALLOWED_MCP_SUBPROCESS_ENV_KEYS and isinstance(v, str)
    }
    if not safe_env.get("PATH"):
        safe_env["PATH"] = "/usr/bin:/bin"
    safe_env["PYTHONDONTWRITEBYTECODE"] = "1"
    safe_env["PYTHONNOUSERSITE"] = "1"
    return safe_env


def verify_surrogate_tools_list_sha256(
    *,
    endpoint: str,
    token_file: Path,
    expected_sha256: str,
    python_executable: str | None = None,
) -> str:
    """Spawn mcp_stdio.py, execute initialize + tools/list, and assert byte-exact SHA-256."""
    py = python_executable or sys.executable
    script = str(Path(__file__).resolve())
    requests_lines = "\n".join(
        json.dumps(obj, separators=(",", ":"))
        for obj in (
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "rsia-lc02a-check", "version": "1.0.0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
    ) + "\n"
    safe_env = _clean_mcp_subprocess_env()
    proc = subprocess.run(
        [py, "-I", "-B", script, "--endpoint", endpoint, "--token-file", str(token_file)],
        input=requests_lines.encode("utf-8"),
        capture_output=True,
        env=safe_env,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"mcp_stdio exited {proc.returncode}: {proc.stderr.decode('utf-8', errors='replace')}"
        )
    responses = [
        json.loads(line)
        for line in proc.stdout.decode("utf-8").splitlines()
        if line.strip()
    ]
    tools_resp = next((r for r in responses if r.get("id") == 2), None)
    if tools_resp is None or "result" not in tools_resp:
        raise RuntimeError(f"mcp_stdio missing tools/list response: {responses!r}")
    canonical = json.dumps(
        tools_resp["result"], ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    actual_sha = hashlib.sha256(canonical).hexdigest()
    if actual_sha != expected_sha256:
        raise RuntimeError(
            f"mcp_stdio tools/list SHA-256 mismatch ({actual_sha} != {expected_sha256})"
        )
    return actual_sha


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Gate 0 shared MCP stdio proxy for Mem-Min / No-Mem-Matched (plan2:D-85)."
    )
    parser.add_argument("--endpoint", required=True, help="Loopback arm surrogate base URL.")
    parser.add_argument("--token-file", type=Path, required=True, help="0600 Agent token file.")
    args = parser.parse_args(argv)

    token = args.token_file.read_text(encoding="utf-8").strip()
    if not token:
        print("mcp_stdio: empty agent token", file=sys.stderr)
        return 1
    base = args.endpoint.rstrip("/")

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            _write_message(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "parse error"},
                }
            )
            continue
        if not isinstance(msg, dict):
            continue
        method = msg.get("method")
        req_id = msg.get("id")
        if method == "notifications/initialized":
            continue
        if method == "initialize":
            _write_message({"jsonrpc": "2.0", "id": req_id, "result": INITIALIZE_RESULT})
            continue
        if method == "tools/list":
            code, raw = _http_call("GET", f"{base}/v1/mcp/tools_list", token)
            if code != 200:
                _write_message(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32000, "message": f"tools/list HTTP {code}"},
                    }
                )
                continue
            result_obj = json.loads(raw.decode("utf-8"))
            _write_message({"jsonrpc": "2.0", "id": req_id, "result": result_obj})
            continue
        if method == "tools/call":
            params = msg.get("params") or {}
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            route = _TOOL_ROUTES.get(str(tool_name))
            if route is None:
                _write_message(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32601, "message": f"unknown tool: {tool_name!r}"},
                    }
                )
                continue
            code, raw = _http_call(
                "POST",
                f"{base}{route}",
                token,
                json.dumps(arguments, ensure_ascii=False).encode("utf-8"),
            )
            if raw:
                try:
                    parsed: Any = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    parsed = {"error": "non_json_backend_body", "raw": raw.decode("utf-8", errors="replace")}
            else:
                parsed = {}
            _write_message(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(parsed, ensure_ascii=False, separators=(",", ":")),
                            }
                        ],
                        "structuredContent": parsed,
                        "isError": code != 200,
                    },
                }
            )
            continue
        if req_id is not None:
            _write_message(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"unsupported method: {method!r}"},
                }
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
