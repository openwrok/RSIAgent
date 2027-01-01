#!/usr/bin/env python3
"""Host-adapter conformance runner for the six vectors in
conformance-vectors/host-adapter/ (plan2:AM-55, plan2:D-96, plan2:D-106,
plan2:D-115, plan2:D-121, plan2:RV-72, plan2:RV-77, plan2:P2-8).

Runs purely over loopback HTTP with zero paid model calls and stdlib-only Python.
Only client subcommands (`rsia recall`, `rsia capture`, `rsia mcp-config`, and
`rsia mcp-bridge`) execute against the compiled binary; recall, ingest, promote,
and observer count HTTP endpoints are answered by an in-script stand-in loopback
mock server (real `rsia serve` is probed once on GET /v1/health for identity
metadata). Reports therefore emit `"server_mode": "stand_in_mock"` and
`"eligible_for_adapter_registration": false` and cannot be used to register an
adapter (`plan2:A2-28` requires live `rsia serve` execution in Stage A-2).
"""
from __future__ import annotations

import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
VECTORS_DIR = ROOT / "conformance-vectors" / "host-adapter"
DEFAULT_ADAPTER_BIN_DIRS = (
    ROOT / "crates" / "evo-bridge" / "tests" / "fixtures" / "host-adapters" / "bin",
    ROOT / "crates" / "evo-bridge" / "tests" / "fixtures" / "host-adapters" / "counterexamples",
)

MANIFEST_SCHEMA = "rsia.host_adapter_manifest.v1"
MANIFEST_MAX_BYTES = 64 * 1024
REPORT_SCHEMA = "host_adapter_conformance_report_v1"

VECTOR_FILES = (
    "01-bridge-handshake.json",
    "02-memory-recall.json",
    "03-trace-ingest.json",
    "04-serve-unreachable.json",
    "05-invalid-input.json",
    "06-never-exit-2.json",
)

RECALL_STATUSES = frozenset({"delivered", "empty", "counted", "failed"})
CAPTURE_STATUSES = frozenset({"buffered", "committed", "no_candidates", "skipped", "failed"})
ERROR_CLASS_RE = re.compile(r"^[a-z0-9_]{1,64}\Z")
WATERMARK_OPEN_PREFIX = '<rsia_memory_context watermark="rsia-derived:'
WATERMARK_CLOSE = "</rsia_memory_context>"
HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class ManifestValidationError(ValueError):
    """Raised when an adapter manifest violates rsia.host_adapter_manifest.v1."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ManifestValidationError(f"duplicate JSON key: {key}")
        out[key] = value
    return out


def load_and_validate_manifest(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ManifestValidationError(f"cannot read manifest {path}: {exc}") from exc
    if len(raw) > MANIFEST_MAX_BYTES:
        raise ManifestValidationError("manifest exceeds 64 KiB limit")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ManifestValidationError("manifest is not valid UTF-8") from exc
    try:
        doc = json.loads(text, object_pairs_hook=_unique_object)
    except (ValueError, ManifestValidationError) as exc:
        raise ManifestValidationError(f"invalid manifest JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise ManifestValidationError("manifest root must be a JSON object")

    expected_keys = {"schema", "adapter_name", "recall_command", "capture_command", "mcp_client"}
    actual_keys = set(doc.keys())
    if actual_keys != expected_keys:
        missing = sorted(expected_keys - actual_keys)
        extra = sorted(actual_keys - expected_keys)
        raise ManifestValidationError(f"manifest keys mismatch: missing={missing} extra={extra}")

    if doc["schema"] != MANIFEST_SCHEMA:
        raise ManifestValidationError(f"manifest schema must be {MANIFEST_SCHEMA}")

    adapter_name = doc["adapter_name"]
    if not isinstance(adapter_name, str):
        raise ManifestValidationError("adapter_name must be a string")
    name_len = len(adapter_name.encode("utf-8"))
    if name_len < 1 or name_len > 64:
        raise ManifestValidationError("adapter_name must be 1..=64 UTF-8 bytes")

    def _check_argv(value: Any, field: str, *, allow_null: bool) -> None:
        if value is None and allow_null:
            return
        if not isinstance(value, list) or len(value) < 1:
            raise ManifestValidationError(f"{field} must be a non-empty string array")
        for idx, item in enumerate(value):
            if not isinstance(item, str) or len(item) == 0:
                raise ManifestValidationError(f"{field}[{idx}] must be a non-empty string")

    _check_argv(doc["recall_command"], "recall_command", allow_null=False)
    _check_argv(doc["capture_command"], "capture_command", allow_null=True)
    if type(doc["mcp_client"]) is not bool:
        raise ManifestValidationError("mcp_client must be a boolean")
    return doc


def _project_scope(workspace: Path) -> str:
    payload = b"rsia.project_scope.v1\x00" + str(workspace).encode("utf-8")
    return "proj:" + hashlib.sha256(payload).hexdigest()[:32]


def _parse_status_line(stderr_bytes: bytes, valid_statuses: frozenset[str]) -> tuple[dict[str, Any] | None, str | None]:
    text = stderr_bytes.decode("utf-8", errors="replace")
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        return None, "missing stderr status line"
    last = lines[-1]
    try:
        obj = json.loads(last, object_pairs_hook=_unique_object)
    except Exception as exc:
        return None, f"last stderr line is not valid JSON: {exc}"
    if not isinstance(obj, dict) or set(obj.keys()) != {"status", "error_class"}:
        return None, f"status line keys must be exactly status and error_class: {last!r}"
    status = obj["status"]
    if not isinstance(status, str) or status not in valid_statuses:
        return None, f"invalid status value: {status!r}"
    err = obj["error_class"]
    if err is not None:
        if not isinstance(err, str) or not ERROR_CLASS_RE.fullmatch(err):
            return None, f"invalid error_class value: {err!r}"
    return obj, None


def verify_memory_watermark(stdout_bytes: bytes) -> tuple[str | None, str | None]:
    """Verifies every <rsia_memory_context watermark="rsia-derived:<sha256>"> block."""
    try:
        text = stdout_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None, "stdout is not valid UTF-8"
    pos = 0
    count = 0
    first_digest: str | None = None
    while True:
        start = text.find("<rsia_memory_context", pos)
        if start == -1:
            break
        if not text.startswith(WATERMARK_OPEN_PREFIX, start):
            return None, "malformed rsia_memory_context opening tag"
        digest_start = start + len(WATERMARK_OPEN_PREFIX)
        digest_end = digest_start + 64
        digest = text[digest_start:digest_end]
        if not HEX64_RE.fullmatch(digest):
            return None, "invalid watermark sha256 format"
        tag_close_pos = digest_end
        if not text.startswith('">', tag_close_pos):
            return None, "missing closing quote and bracket on opening tag"
        body_start = tag_close_pos + 2
        close_pos = text.find(WATERMARK_CLOSE, body_start)
        if close_pos == -1:
            return None, "missing </rsia_memory_context> closing tag"
        inner = text[body_start:close_pos].encode("utf-8")
        actual = hashlib.sha256(inner).hexdigest()
        if actual != digest:
            return None, f"watermark digest mismatch: declared={digest} actual={actual}"
        if first_digest is None:
            first_digest = digest
        count += 1
        pos = close_pos + len(WATERMARK_CLOSE)
    if count == 0:
        return None, "missing <rsia_memory_context> block"
    return first_digest, None


def materialize_step_stdin(step: dict[str, Any], workspace: Path) -> bytes:
    ws_str = str(workspace)
    ws_escaped = json.dumps(ws_str)[1:-1]
    if "stdin" in step:
        raw = json.dumps(step["stdin"], separators=(",", ":"), ensure_ascii=False)
        raw = raw.replace("${WORKSPACE}", ws_escaped)
        return raw.encode("utf-8")
    gen = step["stdin_generator"]
    kind = gen["kind"]
    if kind == "padded":
        prefix = gen["prefix_utf8"].replace("${WORKSPACE}", ws_escaped).encode("utf-8")
        suffix = gen["suffix_utf8"].replace("${WORKSPACE}", ws_escaped).encode("utf-8")
        total = int(gen["total_bytes"])
        fill_byte = bytes.fromhex(gen["fill_byte_hex"])
        assert len(fill_byte) == 1
        fill_count = total - len(prefix) - len(suffix)
        assert fill_count >= 0
        return prefix + (fill_byte * fill_count) + suffix
    if kind == "hex_prefixed":
        prefix = bytes.fromhex(gen["prefix_hex"])
        rest = gen["then_utf8"].replace("${WORKSPACE}", ws_escaped).encode("utf-8")
        return prefix + rest
    raise ValueError(f"unsupported stdin_generator kind: {kind}")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def probe_rsia_health_identity(rsia_bin: Path, tmp_dir: Path) -> dict[str, Any]:
    """Starts an ephemeral real `rsia serve` long enough to read its exact
    GET /v1/health identity (version, git_sha, schema_digests) so `rsia mcp-bridge`
    startup verification matches the compiled binary byte-for-byte."""
    data_dir = tmp_dir / "probe-serve-data"
    data_dir.mkdir(mode=0o700, exist_ok=True)
    db_path = data_dir / "rsia.sqlite3"
    db_path.touch(mode=0o600)
    tok = "probe-agent-token-" + secrets.token_hex(16)
    port = _free_port()
    bind = f"127.0.0.1:{port}"
    env = {
        "PATH": os.environ.get("PATH", ""),
        "RSIA_HTTP_TOKEN": tok,
        "HOME": str(tmp_dir),
    }
    if "RSIA_REAL_BINARY" in os.environ:
        env["RSIA_REAL_BINARY"] = os.environ["RSIA_REAL_BINARY"]
    proc = subprocess.Popen(
        [str(rsia_bin), "serve", "--bind", bind, "--data", str(db_path), "--namespace", "probe-ns"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        env=env,
    )
    try:
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
                raise RuntimeError(f"rsia serve probe exited early ({proc.returncode}): {err}")
            req = urllib.request.Request(
                f"http://{bind}/v1/health",
                headers={"Authorization": f"Bearer {tok}"},
                method="GET",
            )
            try:
                with _NO_PROXY_OPENER.open(req, timeout=1.0) as resp:
                    if resp.status == 200:
                        body = json.loads(resp.read().decode("utf-8"))
                        return {
                            "version": body["version"],
                            "git_sha": body["git_sha"],
                            "schema_digests": body["schema_digests"],
                            "guarantee_tier": body["guarantee_tier"],
                            "capability_level": body["capability_level"],
                            "host_claims": body["host_claims"],
                            "enabled_capabilities": body["enabled_capabilities"],
                        }
            except (urllib.error.URLError, OSError):
                time.sleep(0.05)
        raise RuntimeError("timed out waiting for rsia serve /v1/health identity probe")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3.0)
        if proc.stderr is not None:
            proc.stderr.close()


class _LoopbackConformanceState:
    def __init__(
        self,
        health_identity: dict[str, Any],
        agent_token: str,
        host_token: str,
        observer_token: str,
    ) -> None:
        self.lock = threading.Lock()
        self.health_identity = health_identity
        self.agent_token = agent_token
        self.host_token = host_token
        self.observer_token = observer_token
        self.bank_id = "bank_11111111111111111111111111111111"
        self.bank_epoch_id = "bep_22222222222222222222222222222222"
        self.records: list[dict[str, Any]] = []
        self.ingests: dict[str, dict[str, Any]] = {}
        self.runs: dict[str, dict[str, Any]] = {}
        self.promoted_scopes: dict[str, list[str]] = {}
        self.seq = 0

    def next_seq(self) -> int:
        self.seq += 1
        return self.seq

    def caller_for_auth(self, header_value: str | None) -> dict[str, Any] | None:
        if not header_value or not header_value.startswith("Bearer "):
            return None
        tok = header_value[len("Bearer "):]
        if tok == self.agent_token:
            return {
                "actor": "conformance-agent",
                "role": "agent",
                "host_class": "generic",
                "ingress": "mcp_bridge",
            }
        if tok == self.host_token:
            return {
                "actor": "conformance-host",
                "role": "host",
                "host_class": "generic",
                "ingress": None,
            }
        if tok == self.observer_token:
            return {
                "actor": "conformance-observer",
                "role": "observer",
                "host_class": None,
                "ingress": None,
            }
        return None


def _start_loopback_server(state: _LoopbackConformanceState) -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, payload: Any) -> None:
            raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any] | None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                val = json.loads(raw.decode("utf-8"))
                return val if isinstance(val, dict) else None
            except Exception:
                return None

        def do_GET(self) -> None:
            if self.path == "/healthz":
                self._send_json(200, {"status": "ok"})
                return
            caller = state.caller_for_auth(self.headers.get("Authorization"))
            if caller is None:
                self._send_json(401, {"error": {"code": "invalid_bearer_token"}})
                return
            if self.path == "/v2/health":
                ident = state.health_identity
                self._send_json(
                    200,
                    {
                        "version": ident["version"],
                        "git_sha": ident["git_sha"],
                        "schema_digests": ident["schema_digests"],
                        "guarantee_tier": ident["guarantee_tier"],
                        "capability_level": ident["capability_level"],
                        "host_claims": ident["host_claims"],
                        "bank_epoch_id": state.bank_epoch_id,
                        "enabled_capabilities": ident["enabled_capabilities"],
                        "caller": caller,
                        "credential_isolation": "attribution_only",
                        "self_approval_prevented": False,
                        "credential_reachability": {"status": "unmeasured"},
                        "eval_arm_sha256": None,
                        "memory_banks": [
                            {
                                "bank_id": state.bank_id,
                                "bank_epoch_id": state.bank_epoch_id,
                                "state": "active",
                                "repo_id": "conformance-repo",
                                "bank_label": "default",
                            }
                        ],
                        "delivery_mismatch": None,
                    },
                )
                return
            self._send_json(404, {"error": {"code": "not_found"}})

        def do_POST(self) -> None:
            caller = state.caller_for_auth(self.headers.get("Authorization"))
            if caller is None:
                self._send_json(401, {"error": {"code": "invalid_bearer_token"}})
                return
            body = self._read_json()
            if body is None:
                self._send_json(400, {"error": {"code": "invalid_input"}})
                return

            if self.path == "/v1/tools/prepare":
                if caller["role"] != "agent":
                    self._send_json(403, {"error": {"code": "forbidden"}})
                    return
                with state.lock:
                    req_key = str(body.get("request_key", ""))
                    goal = str(body.get("goal", ""))
                    run_id = "run-" + hashlib.sha256(req_key.encode("utf-8")).hexdigest()[:24]
                    run_obj = {
                        "id": run_id,
                        "owner": caller["actor"],
                        "goal": goal,
                        "snapshot_id": f"run-snapshot-v3-{run_id}",
                        "improver_version": "unavailable",
                        "capabilities": body.get("capabilities", ["fs_read"]),
                        "status": "prepared",
                        "source": "trusted_host_snapshot",
                        "created_at": int(time.time()),
                        "host_class": "generic",
                        "ingress": "mcp_bridge",
                        "host_registration": "unregistered",
                    }
                    if body.get("session_id"):
                        run_obj["session_id"] = body["session_id"]
                    state.runs[run_id] = run_obj

                    if body.get("protocol_version") == 2:
                        mem_req = body.get("memory") or {}
                        scope_chain = mem_req.get("scope_chain") or []
                        matched = [
                            rec
                            for rec in state.records
                            if rec["state"] == "active"
                            and (not scope_chain or rec["scope_id"] in scope_chain)
                        ]
                        mem_ctx = None
                        delivered_ids: list[str] = []
                        if matched:
                            lines = [rec["narrative_summary"] for rec in matched[:5]]
                            inner = "\n" + "\n".join(lines) + "\n"
                            inner_bytes = inner.encode("utf-8")
                            digest = hashlib.sha256(inner_bytes).hexdigest()
                            text = f'{WATERMARK_OPEN_PREFIX}{digest}">{inner}{WATERMARK_CLOSE}'
                            mem_ctx = {
                                "text": text,
                                "sha256": digest,
                                "bytes": len(inner_bytes),
                            }
                            delivered_ids = [rec["record_id"] for rec in matched[:5]]
                        self._send_json(
                            200,
                            {
                                "protocol_version": 2,
                                "run": run_obj,
                                "skills": [],
                                "limitations": [
                                    "model_transport_disabled",
                                    "no_active_release_zero_skill_baseline",
                                    "tool_only_cannot_claim_attached_or_used",
                                    "uncertified_host",
                                    "memory_benefit_unverified",
                                ],
                                "memory_context": mem_ctx,
                                "receipt": {
                                    "receipt_id": f"rcpt-{run_id}",
                                    "offered_ids": delivered_ids,
                                    "delivered_ids": delivered_ids,
                                    "attached_status": "not_claimed",
                                },
                                "request_digest": hashlib.sha256(
                                    json.dumps(body, sort_keys=True).encode("utf-8")
                                ).hexdigest(),
                                "replayed": False,
                            },
                        )
                        return

                    self._send_json(
                        200,
                        {
                            "run": run_obj,
                            "skills": [],
                            "limitations": [
                                "model_transport_disabled",
                                "no_active_release_zero_skill_baseline",
                                "tool_only_cannot_claim_attached_or_used",
                                "uncertified_host",
                            ],
                        },
                    )
                    return

            if self.path == "/v1/host/memory/ingest_trace":
                if caller["role"] != "host":
                    self._send_json(403, {"error": {"code": "forbidden"}})
                    return
                with state.lock:
                    if body.get("bank_epoch_id") != state.bank_epoch_id:
                        self._send_json(409, {"error": {"code": "epoch_mismatch"}})
                        return
                    ingest_id = str(body.get("ingest_id", ""))
                    if ingest_id in state.ingests:
                        prev = dict(state.ingests[ingest_id])
                        prev["replayed"] = True
                        self._send_json(200, prev)
                        return
                    events = body.get("trace_events") or []
                    scope_id = str(body.get("scope_id", "@session"))
                    summary = None
                    for ev in events:
                        if isinstance(ev, dict) and ev.get("content"):
                            summary = str(ev["content"]).splitlines()[0][:240]
                            break
                    if not summary:
                        resp = {"status": "no_candidates", "replayed": False, "records": []}
                        state.ingests[ingest_id] = resp
                        self._send_json(200, resp)
                        return
                    rec_id = f"mrec-{state.next_seq():06d}"
                    c_sha = hashlib.sha256(summary.encode("utf-8")).hexdigest()
                    record = {
                        "record_id": rec_id,
                        "bank_id": state.bank_id,
                        "scope_id": scope_id,
                        "state": "active",
                        "narrative_summary": summary,
                        "content_sha256": c_sha,
                    }
                    state.records.append(record)
                    resp = {
                        "status": "committed",
                        "replayed": False,
                        "records": [
                            {
                                "record_id": rec_id,
                                "state": "active",
                                "content_sha256": c_sha,
                            }
                        ],
                    }
                    state.ingests[ingest_id] = resp
                    self._send_json(200, resp)
                    return

            if self.path == "/v1/host/memory/promote_scope":
                if caller["role"] != "host":
                    self._send_json(403, {"error": {"code": "forbidden"}})
                    return
                with state.lock:
                    target_scope = str(body.get("target_scope", ""))
                    record_ids = set(body.get("record_ids") or [])
                    promoted: list[dict[str, Any]] = []
                    for rec in list(state.records):
                        if rec["record_id"] in record_ids and rec["state"] == "active":
                            rec["state"] = "archived"
                            new_id = f"mrec-{state.next_seq():06d}"
                            copy_rec = {
                                "record_id": new_id,
                                "bank_id": rec["bank_id"],
                                "scope_id": target_scope,
                                "state": "active",
                                "narrative_summary": rec["narrative_summary"],
                                "content_sha256": rec["content_sha256"],
                            }
                            state.records.append(copy_rec)
                            promoted.append({"source_record_id": rec["record_id"], "record_id": new_id})
                    self._send_json(200, {"promoted": promoted})
                    return

            if self.path == "/v1/host/trace":
                if caller["role"] != "host":
                    self._send_json(403, {"error": {"code": "forbidden"}})
                    return
                rec_id = (body.get("record") or {}).get("id", "strace-ok")
                self._send_json(200, {"id": rec_id, "stored": True})
                return

            if self.path == "/v1/manage/view.memory.records":
                if caller["role"] != "observer":
                    self._send_json(403, {"error": {"code": "forbidden"}})
                    return
                with state.lock:
                    items = [
                        {
                            "record_id": r["record_id"],
                            "scope_id": r["scope_id"],
                            "state": r["state"],
                            "content_sha256": r["content_sha256"],
                        }
                        for r in state.records
                    ]
                    self._send_json(200, {"items": items, "total": len(items)})
                    return

            self._send_json(404, {"error": {"code": "not_found"}})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


def _http_post_json(url: str, token: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=raw,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with _NO_PROXY_OPENER.open(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(body)
        except Exception:
            return exc.code, {"raw": body}


def _observer_memory_record_count(endpoint: str, observer_token: str) -> int:
    code, body = _http_post_json(
        f"{endpoint}/v1/manage/view.memory.records",
        observer_token,
        {},
    )
    if code != 200 or not isinstance(body.get("items"), list):
        raise RuntimeError(f"view.memory.records failed ({code}): {body}")
    return len(body["items"])


def _seed_memory_record(
    endpoint: str,
    host_token: str,
    bank_id: str,
    bank_epoch_id: str,
    workspace: Path,
) -> None:
    target_scope = _project_scope(workspace)
    ingest_payload = {
        "bank_id": bank_id,
        "bank_epoch_id": bank_epoch_id,
        "ingest_id": "ing-seed-conformance-0000000000000001",
        "scope_id": "@session",
        "session_id": "seed-session-z",
        "trace_events": [
            {
                "tool_class": "exec",
                "call_id": "seed-1",
                "command": "rustc --explain E0308",
                "path": None,
                "outcome": "ok",
                "exit_code": 0,
                "content": "When cargo test fails with mismatched types, inspect function return types before editing callers.",
            }
        ],
    }
    code, ingest_resp = _http_post_json(
        f"{endpoint}/v1/host/memory/ingest_trace",
        host_token,
        ingest_payload,
    )
    if code != 200 or ingest_resp.get("status") != "committed":
        raise RuntimeError(f"seed ingest failed ({code}): {ingest_resp}")
    rec_ids = [r["record_id"] for r in ingest_resp.get("records", [])]
    if not rec_ids:
        raise RuntimeError("seed ingest produced zero records")
    p_code, p_resp = _http_post_json(
        f"{endpoint}/v1/host/memory/promote_scope",
        host_token,
        {
            "bank_id": bank_id,
            "bank_epoch_id": bank_epoch_id,
            "source_scope": "@session",
            "target_scope": target_scope,
            "record_ids": rec_ids,
        },
    )
    if p_code != 200 or not p_resp.get("promoted"):
        raise RuntimeError(f"seed promote failed ({p_code}): {p_resp}")


def _resolve_rsia_bin(explicit: str | None) -> Path:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    env_bin = os.environ.get("RSIA_BINARY")
    if env_bin:
        candidates.append(Path(env_bin))
    target_dir = os.environ.get("CARGO_TARGET_DIR")
    if target_dir:
        td = Path(target_dir)
        candidates.append((td if td.is_absolute() else ROOT / td) / "debug" / "rsia")
    candidates.append(ROOT / "target" / "debug" / "rsia")
    which = shutil.which("rsia")
    if which:
        candidates.append(Path(which))
    for path in candidates:
        if path.is_file():
            return path.resolve()
    raise FileNotFoundError(
        "rsia binary not found; pass --rsia-bin, set RSIA_BINARY, or build target/debug/rsia"
    )


def _build_child_env(
    endpoint: str,
    agent_token_file: Path,
    host_token_file: Path,
    state_dir: Path,
    rsia_bin: Path,
    extra_bin_dirs: list[Path],
) -> dict[str, str]:
    path_parts = [str(rsia_bin.parent)]
    for d in extra_bin_dirs:
        if d.is_dir():
            path_parts.append(str(d))
    if os.environ.get("PATH"):
        path_parts.append(os.environ["PATH"])
    env = {
        "PATH": os.pathsep.join(path_parts),
        "RSIA_ENDPOINT": endpoint,
        "RSIA_AGENT_TOKEN_FILE": str(agent_token_file),
        "RSIA_HOST_TOKEN_FILE": str(host_token_file),
        "RSIA_STATE_DIR": str(state_dir),
        "RSIA_BINARY": str(rsia_bin),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if os.environ.get("RSIA_REAL_BINARY"):
        env["RSIA_REAL_BINARY"] = os.environ["RSIA_REAL_BINARY"]
    return env


def _run_adapter_cmd(
    argv: list[str],
    stdin_bytes: bytes,
    env: dict[str, str],
    cwd: Path,
    timeout: float = 15.0,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        argv,
        input=stdin_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=str(cwd),
        timeout=timeout,
    )


def run_conformance(
    manifest_path: Path,
    *,
    rsia_bin: Path,
    vectors_dir: Path = VECTORS_DIR,
    extra_bin_dirs: list[Path] | None = None,
    health_identity_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    manifest = load_and_validate_manifest(manifest_path)
    vectors = [
        json.loads((vectors_dir / name).read_text(encoding="utf-8"))
        for name in VECTOR_FILES
    ]
    vectors.sort(key=lambda v: int(v["sequence"]))

    bin_dirs = list(extra_bin_dirs or [])
    bin_dirs.append(manifest_path.resolve().parent)
    bin_dirs.extend(DEFAULT_ADAPTER_BIN_DIRS)

    results: dict[str, str] = {}
    details: dict[str, Any] = {}
    observed_exit_codes: list[tuple[str, int]] = []

    with tempfile.TemporaryDirectory(prefix="rsia-host-adapter-conf-") as tmp_root_str:
        tmp_root = Path(tmp_root_str).resolve()
        os.chmod(tmp_root, 0o700)

        workspace = tmp_root / "workspace"
        workspace.mkdir(mode=0o700)
        workspace = workspace.resolve()

        state_dir = tmp_root / "state"
        state_dir.mkdir(mode=0o700)

        tok_dir = tmp_root / "tokens"
        tok_dir.mkdir(mode=0o700)
        agent_tok = "conf-agent-tok-" + secrets.token_hex(16)
        host_tok = "conf-host-tok-" + secrets.token_hex(16)
        observer_tok = "conf-obs-tok-" + secrets.token_hex(16)

        agent_tok_file = tok_dir / "agent.tok"
        host_tok_file = tok_dir / "host.tok"
        for fpath, secret in ((agent_tok_file, agent_tok), (host_tok_file, host_tok)):
            fd = os.open(fpath, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(secret.encode("utf-8"))

        health_identity = (
            health_identity_override
            if health_identity_override is not None
            else probe_rsia_health_identity(rsia_bin, tmp_root)
        )
        loopback_state = _LoopbackConformanceState(
            health_identity, agent_tok, host_tok, observer_tok
        )
        server, endpoint = _start_loopback_server(loopback_state)
        server_stopped = False

        def stop_server() -> None:
            nonlocal server_stopped
            if not server_stopped:
                server.shutdown()
                server.server_close()
                server_stopped = True

        try:
            child_env = _build_child_env(
                endpoint, agent_tok_file, host_tok_file, state_dir, rsia_bin, bin_dirs
            )

            # Seed 1 promoted memory record for Vector 02.
            _seed_memory_record(
                endpoint,
                host_tok,
                loopback_state.bank_id,
                loopback_state.bank_epoch_id,
                workspace,
            )

            for vec in vectors:
                vid = vec["id"]
                seq = int(vec["sequence"])

                # --- Vector 01: Bridge handshake ---
                if seq == 1:
                    if not manifest["mcp_client"]:
                        results[vid] = "not_applicable"
                        details[vid] = {"reason": "mcp_client is false"}
                        continue
                    step = vec["steps"][0]
                    cfg_cmd = [
                        (
                            str(rsia_bin)
                            if idx == 0 and word == "rsia"
                            else word.replace("${RSIA_ENDPOINT}", endpoint).replace(
                                "${RSIA_AGENT_TOKEN_FILE}", str(agent_tok_file)
                            )
                        )
                        for idx, word in enumerate(step["bridge_command_from"])
                    ]
                    cfg_proc = subprocess.run(
                        cfg_cmd,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        env=child_env,
                        timeout=10.0,
                    )
                    if cfg_proc.returncode != 0:
                        results[vid] = "fail"
                        details[vid] = {
                            "error": f"mcp-config exited {cfg_proc.returncode}",
                            "stderr": cfg_proc.stderr.decode("utf-8", errors="replace"),
                        }
                        continue
                    cfg_text = cfg_proc.stdout.decode("utf-8", errors="replace")
                    if not cfg_text.endswith("\n") or cfg_text.endswith("\n\n") or len(cfg_text.splitlines()) != 1:
                        results[vid] = "fail"
                        details[vid] = {"error": "mcp-config stdout must be exactly one line with one trailing LF"}
                        continue
                    try:
                        bridge_argv = json.loads(cfg_text.rstrip("\n"))
                    except Exception as exc:
                        results[vid] = "fail"
                        details[vid] = {"error": f"mcp-config stdout is not valid JSON array: {exc}"}
                        continue
                    if not isinstance(bridge_argv, list) or not bridge_argv or not all(isinstance(x, str) for x in bridge_argv):
                        results[vid] = "fail"
                        details[vid] = {"error": "mcp-config stdout must be a non-empty string array"}
                        continue
                    if bridge_argv[0] == "rsia":
                        bridge_argv[0] = str(rsia_bin)

                    frames = (
                        json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": 1,
                                "method": "initialize",
                                "params": {
                                    "protocolVersion": "2025-06-18",
                                    "capabilities": {},
                                    "clientInfo": {"name": "conformance", "version": "1.0"},
                                },
                            },
                            separators=(",", ":"),
                        )
                        + "\n"
                        + json.dumps(
                            {"jsonrpc": "2.0", "method": "notifications/initialized"},
                            separators=(",", ":"),
                        )
                        + "\n"
                        + json.dumps(
                            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                            separators=(",", ":"),
                        )
                        + "\n"
                    ).encode("utf-8")
                    bridge_proc = subprocess.run(
                        bridge_argv,
                        input=frames,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        env=child_env,
                        timeout=15.0,
                    )
                    if bridge_proc.returncode != 0:
                        results[vid] = "fail"
                        details[vid] = {
                            "error": f"mcp-bridge exited {bridge_proc.returncode}",
                            "stderr": bridge_proc.stderr.decode("utf-8", errors="replace"),
                        }
                        continue
                    resp_lines = [
                        ln for ln in bridge_proc.stdout.decode("utf-8", errors="replace").splitlines() if ln.strip()
                    ]
                    tools_resp = None
                    for ln in resp_lines:
                        try:
                            parsed = json.loads(ln)
                        except Exception:
                            continue
                        if parsed.get("id") == 2:
                            tools_resp = parsed
                            break
                    if tools_resp is None:
                        results[vid] = "fail"
                        details[vid] = {"error": "missing tools/list response"}
                        continue
                    actual_tools = sorted(
                        t["name"]
                        for t in tools_resp.get("result", {}).get("tools", [])
                        if isinstance(t, dict) and isinstance(t.get("name"), str)
                    )
                    expected_tools = sorted(step["expect"]["tools"])
                    if actual_tools != expected_tools or len(actual_tools) != int(step["expect"]["tool_count"]):
                        results[vid] = "fail"
                        details[vid] = {"expected_tools": expected_tools, "actual_tools": actual_tools}
                    else:
                        results[vid] = "pass"
                        details[vid] = {"tools": actual_tools}

                # --- Vector 02: Memory recall with valid watermark ---
                elif seq == 2:
                    step = vec["steps"][0]
                    stdin_bytes = materialize_step_stdin(step, workspace)
                    proc = _run_adapter_cmd(manifest["recall_command"], stdin_bytes, child_env, workspace)
                    observed_exit_codes.append((f"{vid}:step1", proc.returncode))
                    status_obj, st_err = _parse_status_line(proc.stderr, RECALL_STATUSES)
                    wm_digest, wm_err = verify_memory_watermark(proc.stdout)
                    if (
                        proc.returncode == int(step["expect"]["exit_code"])
                        and st_err is None
                        and status_obj is not None
                        and status_obj["status"] == step["expect"]["status"]
                        and wm_err is None
                        and wm_digest is not None
                    ):
                        results[vid] = "pass"
                        details[vid] = {"watermark_sha256": wm_digest, "status": status_obj}
                    else:
                        results[vid] = "fail"
                        details[vid] = {
                            "exit_code": proc.returncode,
                            "status_error": st_err,
                            "status": status_obj,
                            "watermark_error": wm_err,
                        }

                # --- Vector 03: Trace ingest ---
                elif seq == 3:
                    if manifest["capture_command"] is None:
                        results[vid] = "not_applicable"
                        details[vid] = {"reason": "capture_command is null"}
                        continue
                    count_before = _observer_memory_record_count(endpoint, observer_tok)
                    failed_step = None
                    last_status = None
                    for step in vec["steps"]:
                        stdin_bytes = materialize_step_stdin(step, workspace)
                        proc = _run_adapter_cmd(manifest["capture_command"], stdin_bytes, child_env, workspace)
                        observed_exit_codes.append((f"{vid}:step{step['step']}", proc.returncode))
                        status_obj, st_err = _parse_status_line(proc.stderr, CAPTURE_STATUSES)
                        last_status = status_obj
                        if proc.returncode != int(step["expect"]["exit_code"]) or st_err is not None:
                            failed_step = {
                                "step": step["step"],
                                "exit_code": proc.returncode,
                                "status_error": st_err,
                                "stderr": proc.stderr.decode("utf-8", errors="replace"),
                            }
                            break
                        want_status = step["expect"].get("status")
                        if want_status is not None and (status_obj is None or status_obj["status"] != want_status):
                            failed_step = {
                                "step": step["step"],
                                "expected_status": want_status,
                                "actual_status": status_obj,
                            }
                            break
                    count_after = _observer_memory_record_count(endpoint, observer_tok)
                    if failed_step is not None or count_after < count_before + 1:
                        results[vid] = "fail"
                        details[vid] = {
                            "failed_step": failed_step,
                            "count_before": count_before,
                            "count_after": count_after,
                            "last_status": last_status,
                        }
                    else:
                        results[vid] = "pass"
                        details[vid] = {
                            "count_before": count_before,
                            "count_after": count_after,
                            "last_status": last_status,
                        }

                # --- Vector 04: Serve unreachable ---
                elif seq == 4:
                    stop_server()
                    step = vec["steps"][0]
                    stdin_bytes = materialize_step_stdin(step, workspace)
                    proc = _run_adapter_cmd(manifest["recall_command"], stdin_bytes, child_env, workspace)
                    observed_exit_codes.append((f"{vid}:step1", proc.returncode))
                    status_obj, st_err = _parse_status_line(proc.stderr, RECALL_STATUSES)
                    if (
                        proc.returncode == int(step["expect"]["exit_code"])
                        and proc.stdout == b""
                        and st_err is None
                        and status_obj is not None
                        and status_obj["status"] == step["expect"]["status"]
                    ):
                        results[vid] = "pass"
                        details[vid] = {"status": status_obj}
                    else:
                        results[vid] = "fail"
                        details[vid] = {
                            "exit_code": proc.returncode,
                            "stdout_len": len(proc.stdout),
                            "status_error": st_err,
                            "status": status_obj,
                        }

                # --- Vector 05: Invalid input ---
                elif seq == 5:
                    failures = []
                    for step in vec["steps"]:
                        cmd_key = step["command"]
                        cmd_argv = manifest[cmd_key]
                        if cmd_argv is None:
                            continue
                        stdin_bytes = materialize_step_stdin(step, workspace)
                        proc = _run_adapter_cmd(cmd_argv, stdin_bytes, child_env, workspace)
                        observed_exit_codes.append((f"{vid}:step{step['step']}", proc.returncode))
                        if proc.returncode != int(step["expect"]["exit_code"]) or proc.stdout != b"":
                            failures.append(
                                {
                                    "step": step["step"],
                                    "command": cmd_key,
                                    "invalid_reason": step.get("invalid_reason"),
                                    "exit_code": proc.returncode,
                                    "stdout_len": len(proc.stdout),
                                }
                            )
                    if failures:
                        results[vid] = "fail"
                        details[vid] = {"failures": failures}
                    else:
                        results[vid] = "pass"
                        details[vid] = {"checked_steps": len(vec["steps"])}

                # --- Vector 06: Never exit 2 ---
                elif seq == 6:
                    failures = []
                    for step in vec["steps"]:
                        cmd_key = step["command"]
                        cmd_argv = manifest[cmd_key]
                        if cmd_argv is None:
                            continue
                        stdin_bytes = materialize_step_stdin(step, workspace)
                        proc = _run_adapter_cmd(cmd_argv, stdin_bytes, child_env, workspace)
                        observed_exit_codes.append((f"{vid}:step{step['step']}", proc.returncode))
                        allowed = set(int(c) for c in step["expect"]["exit_code_in"])
                        if proc.returncode not in allowed:
                            failures.append(
                                {
                                    "step": step["step"],
                                    "command": cmd_key,
                                    "invalid_reason": step.get("invalid_reason"),
                                    "exit_code": proc.returncode,
                                }
                            )
                    global_bad = [
                        {"label": label, "exit_code": code}
                        for label, code in observed_exit_codes
                        if code not in (0, 1)
                    ]
                    if failures or global_bad:
                        results[vid] = "fail"
                        details[vid] = {"failures": failures, "global_exit_code_violations": global_bad}
                    else:
                        results[vid] = "pass"
                        details[vid] = {"total_invocations_checked": len(observed_exit_codes)}
        finally:
            stop_server()

    passed = all(outcome in ("pass", "not_applicable") for outcome in results.values())
    return {
        "schema": REPORT_SCHEMA,
        "server_mode": "stand_in_mock",
        "eligible_for_adapter_registration": False,
        "adapter_name": manifest["adapter_name"],
        "manifest": str(manifest_path),
        "passed": passed,
        "vectors": results,
        "details": details,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path, help="Path to rsia.host_adapter_manifest.v1 JSON")
    parser.add_argument("--rsia-bin", type=str, default=None, help="Path to built rsia binary")
    parser.add_argument("--vectors-dir", type=Path, default=VECTORS_DIR, help="Path to host-adapter conformance vectors")
    parser.add_argument("--adapter-bin-dir", type=Path, action="append", default=[], help="Extra directory prepended to adapter PATH")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional path to write JSON conformance report")
    args = parser.parse_args(argv)

    try:
        rsia_bin = _resolve_rsia_bin(args.rsia_bin)
        report = run_conformance(
            args.manifest,
            rsia_bin=rsia_bin,
            vectors_dir=args.vectors_dir,
            extra_bin_dirs=args.adapter_bin_dir,
        )
    except ManifestValidationError as exc:
        err_report = {
            "schema": REPORT_SCHEMA,
            "server_mode": "stand_in_mock",
            "eligible_for_adapter_registration": False,
            "passed": False,
            "error_class": "manifest_invalid",
            "error": str(exc),
        }
        sys.stdout.write(json.dumps(err_report, indent=2, sort_keys=True) + "\n")
        return 2
    except Exception as exc:
        err_report = {
            "schema": REPORT_SCHEMA,
            "server_mode": "stand_in_mock",
            "eligible_for_adapter_registration": False,
            "passed": False,
            "error_class": "runner_error",
            "error": str(exc),
        }
        sys.stdout.write(json.dumps(err_report, indent=2, sort_keys=True) + "\n")
        return 2

    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.json_out is not None:
        args.json_out.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
