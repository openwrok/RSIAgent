"""Loopback HTTP surrogate service bridging shared arm hooks/MCP to a real RSIA backend.

Python 3.12 standard library only. Covers plan2:D-32, plan2:D-66, plan2:D-85,
plan2:AM-32, and plan2:LC-02a:
  - Runs strictly OUTSIDE the agent sandbox on a loopback bind port.
  - Both `no_mem_matched` (Arm A) and `mem_min` (Arm B) forward `prepare`,
    `feedback`, `propose`, `inspect`, and health probes to their own real
    `rsia serve` backend over loopback HTTP (preserving identical Arm A RSIA
    backend in both arms).
  - `no_mem_matched` ALWAYS returns `memory_context: null` and discards
    post-session transcripts.
  - `mem_min` preserves backend `run`, `skills`, and `limitations` verbatim and
    populates `memory_context` from an external `MemMinStore` JSONL database.
  - All backend HTTP calls use an opener with empty `ProxyHandler({})` so
    ambient `HTTP_PROXY`/`HTTPS_PROXY` variables cannot hijack loopback traffic.
"""
from __future__ import annotations

import hmac
import http.server
import json
import socketserver
import threading
from typing import Any
import urllib.error
import urllib.request

from eval.memmin.store import MemMinStore

_NO_ENV_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_VALID_MODES = frozenset({"no_mem_matched", "mem_min"})


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class MemMinSurrogateServer:
    """Loopback surrogate server shared by Arm A (`no_mem_matched`) and Arm B (`mem_min`)."""

    def __init__(
        self,
        *,
        mode: str,
        backend_url: str,
        backend_token: str,
        agent_token: str,
        store: MemMinStore | None,
        canonical_tools_list_bytes: bytes,
        bind_host: str = "127.0.0.1",
        bind_port: int = 0,
    ) -> None:
        if mode not in _VALID_MODES:
            raise ValueError(f"unsupported surrogate mode: {mode!r}")
        if mode == "mem_min" and store is None:
            raise ValueError("mem_min mode requires a MemMinStore instance")
        if mode == "no_mem_matched" and store is not None:
            raise ValueError("no_mem_matched mode must not attach a MemMinStore")
        if not backend_token or not agent_token:
            raise ValueError("backend_token and agent_token must be non-empty")

        self.mode = mode
        self.backend_url = backend_url.rstrip("/")
        self._backend_token = backend_token.strip()
        self._agent_token = agent_token.strip()
        self.store = store
        self._canonical_tools_list_bytes = bytes(canonical_tools_list_bytes)
        self.bind_host = bind_host
        self._requested_port = int(bind_port)

        self._lock = threading.Lock()
        self._backend_prepare_calls = 0
        self._backend_run_ids: list[str] = []
        self._backend_other_tool_calls = 0
        self._server: _ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def base_url(self) -> str:
        return f"http://{self.bind_host}:{self.port}"

    @property
    def backend_prepare_calls(self) -> int:
        with self._lock:
            return self._backend_prepare_calls

    @property
    def backend_run_ids(self) -> list[str]:
        with self._lock:
            return list(self._backend_run_ids)

    @property
    def backend_other_tool_calls(self) -> int:
        with self._lock:
            return self._backend_other_tool_calls

    def _authorized(self, auth_header: str | None) -> bool:
        if not auth_header or not auth_header.startswith("Bearer "):
            return False
        supplied = auth_header[len("Bearer ") :].strip()
        return hmac.compare_digest(supplied.encode("utf-8"), self._agent_token.encode("utf-8"))

    def _forward_backend(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        *,
        authenticated: bool = True,
    ) -> tuple[int, bytes]:
        headers: dict[str, str] = {"Accept": "application/json"}
        if authenticated:
            headers["Authorization"] = f"Bearer {self._backend_token}"
        if body is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(
            f"{self.backend_url}{path}",
            data=body,
            headers=headers,
            method=method,
        )
        try:
            with _NO_ENV_PROXY_OPENER.open(req, timeout=30) as resp:
                return int(resp.status), resp.read()
        except urllib.error.HTTPError as err:
            try:
                raw = err.read()
            finally:
                err.close()
            return int(err.code), raw

    def ingest_session_transcript(
        self, arm_run_id: str, subtask_id: str, transcript: str
    ) -> int:
        """Ingest one completed session transcript outside the sandbox.

        Arm A (`no_mem_matched`) discards all transcripts (returns 0).
        """
        if self.mode != "mem_min" or self.store is None:
            return 0
        return self.store.ingest_transcript(arm_run_id, subtask_id, transcript)

    def start(self) -> None:
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_raw(self, code: int, payload: bytes) -> None:
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def _send_json(self, code: int, obj: Any) -> None:
                self._send_raw(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"))

            def do_GET(self) -> None:
                if self.path == "/healthz":
                    code, raw = parent._forward_backend("GET", "/healthz", authenticated=False)
                    self._send_raw(code, raw)
                    return
                if not parent._authorized(self.headers.get("Authorization")):
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if self.path == "/v1/mcp/tools_list":
                    self._send_raw(200, parent._canonical_tools_list_bytes)
                    return
                if self.path == "/v1/health":
                    code, raw = parent._forward_backend("GET", "/v1/health", authenticated=True)
                    self._send_raw(code, raw)
                    return
                if self.path == "/v2/health":
                    code, raw = parent._forward_backend("GET", "/v2/health", authenticated=True)
                    if code == 200 and parent.mode == "mem_min":
                        try:
                            doc = json.loads(raw.decode("utf-8"))
                            if isinstance(doc, dict):
                                doc["memory_banks"] = [
                                    {
                                        "bank_id": "memmin-surrogate-bank",
                                        "bank_epoch_id": "memmin-epoch-1",
                                        "status": "active",
                                    }
                                ]
                                self._send_json(200, doc)
                                return
                        except ValueError:
                            pass
                    self._send_raw(code, raw)
                    return
                self._send_json(404, {"error": "not_found"})

            def do_POST(self) -> None:
                if not parent._authorized(self.headers.get("Authorization")):
                    self._send_json(401, {"error": "unauthorized"})
                    return
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length) if length else b"{}"
                if self.path == "/v1/tools/prepare":
                    try:
                        req_obj = json.loads(raw_body.decode("utf-8"))
                    except (UnicodeDecodeError, ValueError):
                        self._send_json(400, {"error": "invalid_json"})
                        return
                    if not isinstance(req_obj, dict):
                        self._send_json(400, {"error": "invalid_json"})
                        return
                    v1_payload = {
                        "request_key": req_obj.get("request_key", ""),
                        "goal": req_obj.get("goal", ""),
                        "capabilities": req_obj.get("capabilities", []),
                    }
                    code, backend_raw = parent._forward_backend(
                        "POST",
                        "/v1/tools/prepare",
                        json.dumps(v1_payload, ensure_ascii=False).encode("utf-8"),
                        authenticated=True,
                    )
                    if code != 200:
                        self._send_raw(code, backend_raw)
                        return
                    backend_doc = json.loads(backend_raw.decode("utf-8"))
                    run_obj = backend_doc.get("run")
                    run_id = (
                        str(run_obj.get("id"))
                        if isinstance(run_obj, dict) and run_obj.get("id")
                        else ""
                    )
                    with parent._lock:
                        parent._backend_prepare_calls += 1
                        if run_id:
                            parent._backend_run_ids.append(run_id)

                    memory_ctx = None
                    if parent.mode == "mem_min" and parent.store is not None:
                        memory_ctx = parent.store.recall(str(req_obj.get("goal") or ""))

                    merged: dict[str, Any] = {
                        "run": backend_doc.get("run"),
                        "skills": backend_doc.get("skills", []),
                        "limitations": backend_doc.get("limitations", []),
                        "memory_context": memory_ctx,
                    }
                    if "request_digest" in backend_doc:
                        merged["request_digest"] = backend_doc["request_digest"]
                    if "replayed" in backend_doc:
                        merged["replayed"] = backend_doc["replayed"]
                    self._send_json(200, merged)
                    return

                if self.path in (
                    "/v1/tools/feedback",
                    "/v1/tools/propose",
                    "/v1/tools/inspect",
                ):
                    code, backend_raw = parent._forward_backend(
                        "POST", self.path, raw_body, authenticated=True
                    )
                    if code == 200:
                        with parent._lock:
                            parent._backend_other_tool_calls += 1
                    self._send_raw(code, backend_raw)
                    return

                self._send_json(404, {"error": "not_found"})

        self._server = _ThreadingHTTPServer((self.bind_host, self._requested_port), Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
