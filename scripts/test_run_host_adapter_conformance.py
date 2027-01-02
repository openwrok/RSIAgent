#!/usr/bin/env python3
"""Unit and integration tests for scripts/run_host_adapter_conformance.py (plan2:P2-8)."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import run_host_adapter_conformance as runner  # noqa: E402

MANIFESTS_DIR = ROOT / "conformance-vectors" / "host-adapter" / "manifests"
COUNTEREXAMPLES_DIR = (
    ROOT / "crates" / "evo-bridge" / "tests" / "fixtures" / "host-adapters" / "counterexamples"
)

MOCK_HEALTH_IDENTITY = {
    "version": "0.2.0",
    "git_sha": "0" * 40,
    "schema_digests": {"0001_init.sql": "a" * 64},
    "guarantee_tier": "default_local_single_tenant",
    "capability_level": "tool_only",
    "host_claims": "none",
    "enabled_capabilities": ["host_surface_v3", "management_dispatch", "v1_tools"],
}

# Pure-Python minimal `rsia` CLI stand-in used ONLY when no compiled Rust `rsia`
# binary exists (e.g. in the Non-Rust delivery CI job where Cargo is absent).
_PYTHON_RSIA_SHIM = r'''#!/usr/bin/env python3
import hashlib, json, os, pathlib, sys, urllib.error, urllib.request

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
VALID_RECALL_EVENTS = {"session_start", "user_prompt", "post_compact"}
VALID_CAPTURE_EVENTS = {"session_start", "tool_result", "assistant_turn", "pre_compact", "session_end"}

def _flag(argv, name):
    if name in argv:
        idx = argv.index(name)
        return argv[idx + 1] if idx + 1 < len(argv) else ""
    return ""

def _scope(cwd):
    return "proj:" + hashlib.sha256(b"rsia.project_scope.v1\x00" + cwd.encode("utf-8")).hexdigest()[:32]

def _http(method, url, token, body=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Authorization": f"Bearer {token}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with OPENER.open(req, timeout=3.0) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))

def _strict_json(raw):
    if len(raw) > 1024 * 1024:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    def _uniq(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise ValueError("dup")
            d[k] = v
        return d
    try:
        val = json.loads(text, object_pairs_hook=_uniq)
    except Exception:
        return None
    return val if isinstance(val, dict) else None

def cmd_mcp_config(argv):
    ep = _flag(argv, "--endpoint")
    tf = _flag(argv, "--token-file")
    out = ["rsia", "mcp-bridge", "--tool", "generic", "--endpoint", ep, "--token-file", tf]
    sys.stdout.write(json.dumps(out, separators=(",", ":")) + "\n")
    return 0

def cmd_mcp_bridge(argv):
    ep = _flag(argv, "--endpoint")
    tf = _flag(argv, "--token-file")
    tok = pathlib.Path(tf).read_text(encoding="utf-8").strip()
    code, health = _http("GET", f"{ep}/v2/health", tok)
    if code != 200 or (health.get("caller") or {}).get("ingress") != "mcp_bridge":
        return 6
    for raw in sys.stdin:
        if not raw.strip():
            continue
        msg = json.loads(raw)
        method = msg.get("method")
        if "id" not in msg:
            continue
        if method == "initialize":
            resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}}}
        elif method == "tools/list":
            resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": [{"name": n} for n in ("evo_prepare", "evo_feedback", "evo_propose", "evo_inspect")]}}
        else:
            resp = {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": "not found"}}
        sys.stdout.write(json.dumps(resp, separators=(",", ":")) + "\n")
        sys.stdout.flush()
    return 0

def cmd_recall(argv):
    ep = _flag(argv, "--endpoint")
    tf = _flag(argv, "--token-file")
    sd = pathlib.Path(_flag(argv, "--state-dir")) / "generic"
    sd.mkdir(parents=True, exist_ok=True)
    doc = _strict_json(sys.stdin.buffer.read())
    req_keys = {"schema", "session_id", "prompt", "event", "cwd", "host_model", "host_version"}
    if not doc or set(doc.keys()) != req_keys or doc["schema"] != "rsia.hook_input.v1" or doc["event"] not in VALID_RECALL_EVENTS:
        sys.stderr.write(json.dumps({"status": "failed", "error_class": "invalid_input"}) + "\n")
        return 1
    tok = pathlib.Path(tf).read_text(encoding="utf-8").strip()
    try:
        _, health = _http("GET", f"{ep}/v2/health", tok)
        bank = (health.get("memory_banks") or [])[0]
        _, prep = _http("POST", f"{ep}/v1/tools/prepare", tok, {
            "protocol_version": 2,
            "request_key": "rc:" + doc["session_id"] + ":1",
            "goal": doc["prompt"],
            "capabilities": ["fs_read"],
            "session_id": doc["session_id"],
            "memory": {"bank_id": bank["bank_id"], "bank_epoch_id": bank["bank_epoch_id"], "scope_chain": [_scope(doc["cwd"])], "mode": "relevance"},
        })
    except Exception:
        sys.stderr.write(json.dumps({"status": "failed", "error_class": "serve_unreachable"}) + "\n")
        return 0
    (sd / f"{doc['session_id']}.recall.json").write_text(json.dumps({"run_id": prep["run"]["id"]}), encoding="utf-8")
    mc = prep.get("memory_context")
    if mc and mc.get("text"):
        sys.stdout.write(mc["text"])
        sys.stderr.write(json.dumps({"status": "delivered", "error_class": None}) + "\n")
    else:
        sys.stderr.write(json.dumps({"status": "empty", "error_class": None}) + "\n")
    return 0

def cmd_capture(argv):
    ep = _flag(argv, "--endpoint")
    tf = _flag(argv, "--host-token-file")
    sd = pathlib.Path(_flag(argv, "--state-dir")) / "generic"
    sd.mkdir(parents=True, exist_ok=True)
    doc = _strict_json(sys.stdin.buffer.read())
    if not doc or doc.get("schema") != "rsia.hook_event.v1" or doc.get("event") not in VALID_CAPTURE_EVENTS:
        sys.stderr.write(json.dumps({"status": "failed", "error_class": "invalid_input"}) + "\n")
        return 1
    allowed = {"schema", "session_id", "event", "cwd", "payload"}
    if not set(doc.keys()).issubset(allowed) or not {"schema", "session_id", "event", "cwd"}.issubset(doc.keys()):
        sys.stderr.write(json.dumps({"status": "failed", "error_class": "invalid_input"}) + "\n")
        return 1
    ev = doc["event"]
    buf = sd / f"{doc['session_id']}.events.jsonl"
    if ev == "tool_result":
        if not isinstance(doc.get("payload"), dict):
            sys.stderr.write(json.dumps({"status": "failed", "error_class": "invalid_input"}) + "\n")
            return 1
        with buf.open("a", encoding="utf-8") as f:
            f.write(json.dumps(doc["payload"]) + "\n")
        sys.stderr.write(json.dumps({"status": "buffered", "error_class": None}) + "\n")
        return 0
    if ev in ("session_start", "pre_compact", "assistant_turn"):
        sys.stderr.write(json.dumps({"status": "buffered", "error_class": None}) + "\n")
        return 0
    # session_end
    events = [json.loads(ln) for ln in buf.read_text(encoding="utf-8").splitlines() if ln.strip()] if buf.is_file() else []
    if not events:
        sys.stderr.write(json.dumps({"status": "skipped", "error_class": None}) + "\n")
        return 0
    tok = pathlib.Path(tf).read_text(encoding="utf-8").strip()
    _, health = _http("GET", f"{ep}/v2/health", tok)
    bank = (health.get("memory_banks") or [])[0]
    _, resp = _http("POST", f"{ep}/v1/host/memory/ingest_trace", tok, {
        "bank_id": bank["bank_id"],
        "bank_epoch_id": bank["bank_epoch_id"],
        "ingest_id": "ing-" + hashlib.sha256(doc["session_id"].encode("utf-8")).hexdigest()[:32],
        "scope_id": "@session",
        "session_id": doc["session_id"],
        "trace_events": events,
    })
    sys.stderr.write(json.dumps({"status": resp.get("status", "failed"), "error_class": None}) + "\n")
    return 0

def main(argv):
    sub = argv[1] if len(argv) > 1 else ""
    if sub == "mcp-config":
        return cmd_mcp_config(argv)
    if sub == "mcp-bridge":
        return cmd_mcp_bridge(argv)
    if sub == "recall":
        return cmd_recall(argv)
    if sub == "capture":
        return cmd_capture(argv)
    return 2

if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
'''


class HostAdapterConformanceRunnerTests(unittest.TestCase):
    def _make_shim_rsia(self, tmp: Path) -> Path:
        shim = tmp / "rsia"
        shim.write_text(_PYTHON_RSIA_SHIM, encoding="utf-8")
        shim.chmod(0o755)
        return shim

    def _optional_real_rsia(self) -> Path | None:
        env_bin = os.environ.get("RSIA_BINARY")
        if env_bin and Path(env_bin).is_file():
            return Path(env_bin).resolve()
        candidate = ROOT / "target" / "debug" / "rsia"
        if candidate.is_file():
            return candidate.resolve()
        return None

    def test_manifest_validation_rejects_malformed_manifests(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            cases = {
                "extra_key": json.dumps({
                    "schema": runner.MANIFEST_SCHEMA,
                    "adapter_name": "ok",
                    "recall_command": ["a"],
                    "capture_command": None,
                    "mcp_client": False,
                    "extra": 1,
                }).encode("utf-8"),
                "missing_capture": json.dumps({
                    "schema": runner.MANIFEST_SCHEMA,
                    "adapter_name": "ok",
                    "recall_command": ["a"],
                    "mcp_client": False,
                }).encode("utf-8"),
                "duplicate_key": (
                    b'{"schema":"rsia.host_adapter_manifest.v1","adapter_name":"a","adapter_name":"b",'
                    b'"recall_command":["x"],"capture_command":null,"mcp_client":false}'
                ),
                "bad_schema": json.dumps({
                    "schema": "rsia.host_adapter_manifest.v99",
                    "adapter_name": "ok",
                    "recall_command": ["a"],
                    "capture_command": None,
                    "mcp_client": False,
                }).encode("utf-8"),
                "name_too_long": json.dumps({
                    "schema": runner.MANIFEST_SCHEMA,
                    "adapter_name": "a" * 65,
                    "recall_command": ["a"],
                    "capture_command": None,
                    "mcp_client": False,
                }).encode("utf-8"),
                "empty_recall": json.dumps({
                    "schema": runner.MANIFEST_SCHEMA,
                    "adapter_name": "ok",
                    "recall_command": [],
                    "capture_command": None,
                    "mcp_client": False,
                }).encode("utf-8"),
                "mcp_client_int": json.dumps({
                    "schema": runner.MANIFEST_SCHEMA,
                    "adapter_name": "ok",
                    "recall_command": ["a"],
                    "capture_command": None,
                    "mcp_client": 1,
                }).encode("utf-8"),
                "oversize": b" " * (65 * 1024),
            }
            for label, payload in cases.items():
                with self.subTest(label=label):
                    p = tdir / f"{label}.json"
                    p.write_bytes(payload)
                    with self.assertRaises(runner.ManifestValidationError):
                        runner.load_and_validate_manifest(p)

            # CLI exit code 2 on invalid manifest (must include stand-in mock server_mode).
            bad_path = tdir / "extra_key.json"
            shim = self._make_shim_rsia(tdir)
            proc = subprocess.run(
                [sys.executable, str(SCRIPTS / "run_host_adapter_conformance.py"), "--manifest", str(bad_path), "--rsia-bin", str(shim)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            bad_report = json.loads(proc.stdout)
            self.assertEqual(bad_report["server_mode"], "stand_in_mock", bad_report)
            self.assertFalse(bad_report["eligible_for_adapter_registration"], bad_report)
            self.assertFalse(bad_report["passed"], bad_report)
            self.assertEqual(bad_report["error_class"], "manifest_invalid", bad_report)

            # CLI exit code 2 on runner error (missing vectors dir; must include stand-in mock server_mode).
            expected_doc = json.loads((MANIFESTS_DIR / "expected-results.json").read_text(encoding="utf-8"))
            valid_manifest = MANIFESTS_DIR / expected_doc["results"][0]["manifest"]
            missing_vectors = tdir / "missing-vectors-dir"
            err_proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS / "run_host_adapter_conformance.py"),
                    "--manifest",
                    str(valid_manifest),
                    "--rsia-bin",
                    str(shim),
                    "--vectors-dir",
                    str(missing_vectors),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(err_proc.returncode, 2, err_proc.stdout + err_proc.stderr)
            err_report = json.loads(err_proc.stdout)
            self.assertEqual(err_report["server_mode"], "stand_in_mock", err_report)
            self.assertFalse(err_report["eligible_for_adapter_registration"], err_report)
            self.assertFalse(err_report["passed"], err_report)
            self.assertEqual(err_report["error_class"], "runner_error", err_report)

    def _assert_sample_and_counterexamples(
        self,
        rsia_bin: Path,
        *,
        health_override: dict | None,
    ) -> None:
        expected_doc = json.loads((MANIFESTS_DIR / "expected-results.json").read_text(encoding="utf-8"))
        for entry in expected_doc["results"]:
            manifest_path = MANIFESTS_DIR / entry["manifest"]
            report = runner.run_conformance(
                manifest_path,
                rsia_bin=rsia_bin,
                health_identity_override=health_override,
            )
            self.assertTrue(report["passed"], f"{entry['manifest']}: {report}")
            self.assertEqual(report["server_mode"], "stand_in_mock", entry["manifest"])
            self.assertFalse(report["eligible_for_adapter_registration"], entry["manifest"])
            self.assertEqual(report["vectors"], entry["vectors"], entry["manifest"])

        # Counterexample 01: bridge handshake returns only 3 tools -> fails ONLY vector 01.
        old_real = os.environ.get("RSIA_REAL_BINARY")
        os.environ["RSIA_REAL_BINARY"] = str(rsia_bin)
        try:
            ce01_report = runner.run_conformance(
                COUNTEREXAMPLES_DIR / "manifest-ce-01-bridge-handshake.json",
                rsia_bin=COUNTEREXAMPLES_DIR / "ce-01-bad-rsia-bin",
                health_identity_override=health_override,
            )
        finally:
            if old_real is None:
                os.environ.pop("RSIA_REAL_BINARY", None)
            else:
                os.environ["RSIA_REAL_BINARY"] = old_real
        self.assertFalse(ce01_report["passed"], ce01_report)
        self.assertEqual(ce01_report["server_mode"], "stand_in_mock", ce01_report)
        self.assertFalse(ce01_report["eligible_for_adapter_registration"], ce01_report)
        self.assertEqual(ce01_report["vectors"]["host-adapter-01-bridge-handshake"], "fail")
        for other in (
            "host-adapter-02-memory-recall",
            "host-adapter-03-trace-ingest",
            "host-adapter-04-serve-unreachable",
            "host-adapter-05-invalid-input",
            "host-adapter-06-never-exit-2",
        ):
            self.assertEqual(ce01_report["vectors"][other], "pass", f"ce01 {other}: {ce01_report}")

        # Counterexamples 02..06 (including isolated record-count and empty-stdout
        # predicates for 03 and 04): each fails specifically its targeted vector.
        ce_cases = [
            ("manifest-ce-02-tampered-watermark.json", "host-adapter-02-memory-recall"),
            ("manifest-ce-03-drop-capture.json", "host-adapter-03-trace-ingest"),
            ("manifest-ce-03b-fake-committed.json", "host-adapter-03-trace-ingest"),
            ("manifest-ce-04-unreachable-exit1.json", "host-adapter-04-serve-unreachable"),
            ("manifest-ce-04b-unreachable-stdout.json", "host-adapter-04-serve-unreachable"),
            ("manifest-ce-05-accepts-unknown-key.json", "host-adapter-05-invalid-input"),
            ("manifest-ce-06-exits-2.json", "host-adapter-06-never-exit-2"),
        ]
        for manifest_name, target_vid in ce_cases:
            with self.subTest(counterexample=manifest_name):
                rep = runner.run_conformance(
                    COUNTEREXAMPLES_DIR / manifest_name,
                    rsia_bin=rsia_bin,
                    health_identity_override=health_override,
                )
                self.assertFalse(rep["passed"], f"{manifest_name} must fail")
                self.assertEqual(rep["server_mode"], "stand_in_mock", manifest_name)
                self.assertFalse(rep["eligible_for_adapter_registration"], manifest_name)
                self.assertEqual(rep["vectors"][target_vid], "fail", f"{manifest_name}: {rep}")
                for vid, outcome in rep["vectors"].items():
                    if vid != target_vid:
                        self.assertEqual(outcome, "pass", f"{manifest_name} unexpected fail on {vid}: {rep}")

    def test_runner_with_stdlib_shim_always_verifies_2_samples_and_6_counterexamples(self):
        with tempfile.TemporaryDirectory() as tmp:
            shim = self._make_shim_rsia(Path(tmp))
            self._assert_sample_and_counterexamples(shim, health_override=MOCK_HEALTH_IDENTITY)

    def test_runner_with_real_rsia_binary_when_available(self):
        real_rsia = self._optional_real_rsia()
        if real_rsia is None:
            self.skipTest("target/debug/rsia / RSIA_BINARY not built in this non-Rust job")
        self._assert_sample_and_counterexamples(real_rsia, health_override=None)


if __name__ == "__main__":
    unittest.main()
