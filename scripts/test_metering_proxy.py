"""Tests for eval/runner/metering_proxy.py forwarding and metering.

Consumes docs/phase2/norms/n9-evidence-interfaces/vectors/metering.json and
exercises credential isolation, exact model-endpoint matching, runner-bound
immutable dispatch contexts, auth-header stripping, compression defenses,
SSE streaming usage extraction, framing hardening, canary checks, wall-clock
truncation, token caps, and DispatchGate hooks over local loopback fake
servers only (zero paid calls).

Covers plan2:P0-5, plan2:D-66, plan2:D-105, plan2:D-116, plan2:D-121,
plan2:AS-06, plan2:RV-98, plan2:RV-99, plan2:RV-104, and plan2:LC-02a.
"""

from __future__ import annotations

import gzip
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PROXY_PATH = ROOT / "eval" / "runner" / "metering_proxy.py"
_TEST_BODY_KEYS = (
    "model",
    "max_tokens",
    "max_completion_tokens",
    "max_output_tokens",
    "messages",
    "prompt",
    "stream",
    "tools",
    "cache_control",
    "payload",
    "text",
)
_TEST_REQ_HEADERS = ("content-type", "accept", "user-agent", "x-api-version", "x-custom-test")
METERING_VECTORS_PATH = (
    ROOT / "docs" / "phase2" / "norms" / "n9-evidence-interfaces" / "vectors" / "metering.json"
)


def _load_proxy() -> Any:
    existing = sys.modules.get("rsia_metering_proxy")
    if existing is not None:
        return existing
    if not PROXY_PATH.is_file():
        raise FileNotFoundError(f"metering proxy module missing: {PROXY_PATH}")
    spec = importlib.util.spec_from_file_location("rsia_metering_proxy", PROXY_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    previous, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules["rsia_metering_proxy"] = module
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


def _fake_secret(tag: str) -> str:
    return "rsia-loopback-placeholder-" + hashlib.sha256(tag.encode("utf-8")).hexdigest()[:32]


def _default_registration_prices() -> dict[str, Any]:
    return {
        "input_micros_per_mtok": 2_000_000,
        "output_micros_per_mtok": 10_000_000,
        "usage_fields": {
            "input": "input_tokens",
            "output": "output_tokens",
        },
        "other_categories": [
            {
                "usage_field": "cache_creation.ephemeral_5m_input_tokens",
                "kind": "input",
                "category": "cache_write_5m",
                "micros_per_mtok": 2_500_000,
            },
            {
                "usage_field": "cache_creation.ephemeral_1h_input_tokens",
                "kind": "input",
                "category": "cache_write_1h",
                "micros_per_mtok": 4_000_000,
            },
            {
                "usage_field": "cache_read_input_tokens",
                "kind": "input",
                "category": "cache_read",
                "micros_per_mtok": 100_000,
            },
        ],
        "subset_fields": [
            "cache_creation_input_tokens",
            "output_tokens_details.thinking_tokens",
        ],
    }


def _arm_context(
    mp: Any,
    *,
    budget_line: str = "B-01",
    registration_id: str = "reg-g0-01",
    cluster_id: str = "c-001",
    arm: str = "Mem-Min",
    candidate_id: str | None = None,
    run_index: int = 0,
    attempt_no: int = 0,
    part: str | None = "main",
    c_cap_usd_micros: int | None = 1_000_000,
) -> Any:
    return mp.BoundDispatchContext(
        budget_line=budget_line,
        registration_id=registration_id,
        preimage=mp.ArmRunPreimage(
            registration_id=registration_id,
            cluster_id=cluster_id,
            arm=arm,
            candidate_id=candidate_id,
            run_index=run_index,
            attempt_no=attempt_no,
        ),
        part=part,
        attempt_no=attempt_no,
        c_cap_usd_micros=c_cap_usd_micros,
    )


def _call_unit_context(
    mp: Any,
    *,
    budget_line: str = "B-01",
    registration_id: str | None = "reg-g0-01",
    kind: str = "canary",
    name: str = "cp1:p0:r0",
    part: str | None = "canary",
    attempt_no: int = 0,
) -> Any:
    return mp.BoundDispatchContext(
        budget_line=budget_line,
        registration_id=registration_id,
        preimage=mp.CallUnitPreimage(
            budget_line=budget_line,
            registration_id=registration_id,
            kind=kind,
            name=name,
            attempt_no=attempt_no,
        ),
        part=part,
        attempt_no=attempt_no,
        c_cap_usd_micros=None,
    )


class _FakeUpstream:
    """Local loopback HTTP server recording every received request."""

    def __init__(self, handler_fn: Any) -> None:
        self.requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._handler_fn = handler_fn

        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _dispatch(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else b""
                record = {
                    "method": self.command,
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": body,
                }
                with outer._lock:
                    outer.requests.append(record)
                outer._handler_fn(self, record)

            def do_POST(self) -> None:  # noqa: N802
                self._dispatch()

            def do_GET(self) -> None:  # noqa: N802
                self._dispatch()

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.host, self.port = self._server.server_address
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self._thread.start()

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


def _send_json_response(
    handler: BaseHTTPRequestHandler, status: int, payload: dict[str, Any]
) -> None:
    raw = json.dumps(payload).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(raw)))
    handler.end_headers()
    handler.wfile.write(raw)


class _SpyGate:
    """Thread-safe spy DispatchGate recording before_forward and after_settle."""

    def __init__(self, decision_fn: Any = None, *, budget_line: str = "B-01") -> None:
        self.budget_line = budget_line
        self._lock = threading.Lock()
        self._decision_fn = decision_fn
        self.before_calls: list[Any] = []
        self.after_calls: list[dict[str, Any]] = []

    def before_forward(self, ctx: Any) -> Any:
        with self._lock:
            self.before_calls.append(ctx)
            idx = len(self.before_calls)
        if self._decision_fn is not None:
            return self._decision_fn(ctx, idx)
        mp = _load_proxy()
        return mp.PreForwardDecision(allowed=True, token=f"tok-{idx}")

    def after_settle(
        self,
        ctx: Any,
        token: Any,
        *,
        settled_usd_micros: int,
        settled_by: str,
        terminal_reason: str,
    ) -> None:
        with self._lock:
            self.after_calls.append(
                {
                    "arm_run_id": ctx.arm_run_id,
                    "token": token,
                    "settled_usd_micros": settled_usd_micros,
                    "settled_by": settled_by,
                    "terminal_reason": terminal_reason,
                }
            )


class MeteringVectorsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mp = _load_proxy()
        cls.vectors = json.loads(METERING_VECTORS_PATH.read_text(encoding="utf-8"))

    def test_reserve_vectors(self) -> None:
        for case in self.vectors["reserve"]:
            with self.subTest(name=case["name"]):
                inp = case["input"]
                prices = self.mp.PriceSnapshot.from_dict(inp["prices"])
                actual = self.mp.compute_general_reserve(
                    prices,
                    body_bytes=inp["body_bytes"],
                    declared_max_out=inp["declared_max_out"],
                    profile_max_out=inp["profile_max_out"],
                    margin_bytes=inp["margin_bytes"],
                )
                self.assertEqual(actual, case["expected"])

    def test_settlement_vectors(self) -> None:
        for case in self.vectors["settlement"]:
            with self.subTest(name=case["name"]):
                inp = case["input"]
                prices = self.mp.PriceSnapshot.from_dict(inp["prices"])
                result = self.mp.settle_response(
                    prices,
                    status=inp["status"],
                    usage=inp["usage"],
                    reserve_u=inp["reserve"],
                    broken_before_message_delta=inp.get(
                        "broken_before_message_delta", False
                    ),
                )
                exp = case["expected"]
                self.assertEqual(result.usage_incomplete, exp["usage_incomplete"])
                self.assertEqual(result.settled, exp["settled"])
                self.assertEqual(result.counts_layer3, exp["counts_layer3"])
                self.assertEqual(
                    list(result.unpriced_token_fields), exp["unpriced_token_fields"]
                )

    def test_wall_clock_vectors(self) -> None:
        for case in self.vectors["wall_clock"]:
            with self.subTest(name=case["name"]):
                inp = case["input"]
                actual = self.mp.evaluate_wall_clock(
                    [tuple(pair) for pair in inp["sessions_ms"]],
                    limit_ms=inp["limit_ms"],
                )
                self.assertEqual(actual, case["expected"])

    def test_canary_vectors(self) -> None:
        for case in self.vectors["canary"]:
            with self.subTest(name=case["name"]):
                inp = case["input"]
                prices = self.mp.PriceSnapshot.from_dict(inp["prices"])
                decision = self.mp.evaluate_canary_request(
                    prices,
                    body_bytes=inp["body_bytes"],
                    body_bytes_max=inp["body_bytes_max"],
                    probe_in_tokens=inp["probe_in_tokens"],
                    probe_out_tokens=inp["probe_out_tokens"],
                )
                exp = case["expected"]
                self.assertEqual(decision.dispatch, exp["dispatch"])
                self.assertEqual(decision.mark, exp["mark"])
                if exp["reserve_exact"] is None:
                    self.assertIsNone(decision.reserve_micros)
                    self.assertIsNone(decision.num_micro_times_1e6)
                else:
                    self.assertEqual(
                        decision.num_micro_times_1e6,
                        exp["reserve_exact"]["num_micro_times_1e6"],
                    )
                    self.assertEqual(
                        decision.reserve_micros,
                        exp["reserve_exact"]["exact_micros"],
                    )

    def test_arm_token_totals_vectors(self) -> None:
        for case in self.vectors["arm_token_totals"]:
            with self.subTest(name=case["name"]):
                inp = case["input"]
                prices = self.mp.PriceSnapshot.from_dict(inp["prices"])
                actual = self.mp.sum_arm_token_totals(prices, inp["usages"])
                self.assertEqual(actual, case["expected"])

    def test_canary_reserve_vectors(self) -> None:
        for case in self.vectors["canary_reserve"]:
            with self.subTest(name=case["name"]):
                inp = case["input"]
                actual = self.mp.compute_canary_reserve(
                    p_in=inp["p_in"],
                    p_out=inp["p_out"],
                    probe_in_tokens=inp["probe_in_tokens"],
                    probe_out_tokens=inp["probe_out_tokens"],
                )
                self.assertEqual(actual, case["expected"])

    def test_declared_max_out_uses_max_not_min(self) -> None:
        raw = json.dumps(
            {"max_tokens": 500, "max_output_tokens": 2_000, "max_completion_tokens": 900}
        ).encode("utf-8")
        self.assertEqual(self.mp.extract_declared_max_out(raw), 2_000)

    def test_rejects_invalid_prices_and_negative_inputs(self) -> None:
        bad_prices = [
            {**_default_registration_prices(), "input_micros_per_mtok": 0},
            {**_default_registration_prices(), "output_micros_per_mtok": -1},
            {**_default_registration_prices(), "input_micros_per_mtok": True},
        ]
        for bad in bad_prices:
            with self.subTest(bad=bad["input_micros_per_mtok"]):
                with self.assertRaises(ValueError):
                    self.mp.PriceSnapshot.from_dict(bad)

        prices = self.mp.PriceSnapshot.from_dict(_default_registration_prices())
        with self.assertRaises(ValueError):
            self.mp.compute_general_reserve(prices, -1, 100, 100)
        with self.assertRaises(ValueError):
            self.mp.evaluate_wall_clock([(500, 400)], limit_ms=1000)
        with self.assertRaises(ValueError):
            self.mp.evaluate_wall_clock([(0, 100)], limit_ms=0)

    def test_zero_unpriced_token_field_allowed_and_negative_other_marks_incomplete(
        self,
    ) -> None:
        prices = self.mp.PriceSnapshot.from_dict(_default_registration_prices())
        ok = self.mp.settle_response(
            prices,
            200,
            {"input_tokens": 10, "output_tokens": 5, "novel_zero_tokens": 0},
            reserve_u=100,
        )
        self.assertFalse(ok.usage_incomplete)
        self.assertEqual(ok.unpriced_token_fields, ())

        bad_other = self.mp.settle_response(
            prices,
            200,
            {"input_tokens": 10, "output_tokens": 5, "cache_read_input_tokens": -3},
            reserve_u=100,
        )
        self.assertTrue(bad_other.usage_incomplete)
        self.assertEqual(bad_other.settled, 100)
        self.assertEqual(bad_other.counts_layer3, 0)

    def test_sse_output_from_delta_input_from_start_and_stream_completeness_enforced(
        self,
    ) -> None:
        prices = self.mp.PriceSnapshot.from_dict(_default_registration_prices())
        # Output missing from message_delta must NOT fall back to message_start.
        sse_missing_out = (
            b"event: message_start\n"
            b'data: {"type":"message_start","message":{"usage":{"input_tokens":50,"output_tokens":5}}}\n\n'
            b"event: message_delta\n"
            b'data: {"type":"message_delta","usage":{}}\n\n'
        )
        parsed = self.mp.parse_sse_usage(sse_missing_out, prices, stream_complete=True)
        self.assertFalse(parsed.broken_before_message_delta)
        settlement = self.mp.settle_response(
            prices, 200, parsed.usage, reserve_u=77, broken_before_message_delta=False
        )
        self.assertTrue(settlement.usage_incomplete)
        self.assertEqual(settlement.settled, 77)
        self.assertEqual(settlement.counts_layer3, 0)

        # Input in message_delta MUST NOT overwrite message_start input; mismatch is reported!
        sse_conflicting_in = (
            b"event: message_start\n"
            b'data: {"type":"message_start","message":{"usage":{"input_tokens":1000,"cache_read_input_tokens":200,"output_tokens":1}}}\n\n'
            b"event: message_delta\n"
            b'data: {"type":"message_delta","usage":{"input_tokens":0,"output_tokens":120}}\n\n'
        )
        parsed_conflict = self.mp.parse_sse_usage(
            sse_conflicting_in, prices, stream_complete=True
        )
        self.assertFalse(parsed_conflict.broken_before_message_delta)
        self.assertEqual(parsed_conflict.usage["input_tokens"], 1000)
        self.assertEqual(parsed_conflict.usage["cache_read_input_tokens"], 200)
        self.assertEqual(parsed_conflict.usage["output_tokens"], 120)
        self.assertIn("input_tokens", parsed_conflict.input_mismatch_fields)

        # stream_complete=False MUST mark broken even if events were seen!
        parsed_incomplete = self.mp.parse_sse_usage(
            sse_conflicting_in, prices, stream_complete=False
        )
        self.assertTrue(parsed_incomplete.broken_before_message_delta)
        self.assertIsNone(parsed_incomplete.usage)


class CredentialAndBindGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mp = _load_proxy()

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_credential_file_0600_owner_symlink_and_fifo_guards(self) -> None:
        secret = _fake_secret("cred-perm")
        cred_path = self.root / "cred.key"
        cred_path.write_text(secret + "\n", encoding="utf-8")
        os.chmod(cred_path, 0o600)
        self.assertEqual(self.mp.load_credential_file(cred_path), secret)

        # Owner mismatch MUST be rejected.
        st_uid = os.stat(cred_path).st_uid
        with mock.patch.object(os, "geteuid", return_value=st_uid + 1):
            with self.assertRaises(ValueError):
                self.mp.load_credential_file(cred_path)

        for bad_mode in (0o644, 0o640, 0o660, 0o666):
            with self.subTest(mode=oct(bad_mode)):
                os.chmod(cred_path, bad_mode)
                with self.assertRaises(ValueError) as ctx:
                    self.mp.load_credential_file(cred_path)
                self.assertNotIn(secret, str(ctx.exception))

        os.chmod(cred_path, 0o600)
        link = self.root / "cred.link"
        os.symlink(cred_path, link)
        with self.assertRaises(OSError):
            self.mp.load_credential_file(link)

        # FIFO must fail immediately without blocking (O_NONBLOCK + S_ISREG).
        fifo_path = self.root / "cred.fifo"
        os.mkfifo(fifo_path, 0o600)
        t0 = time.monotonic()
        with self.assertRaises((ValueError, OSError)):
            self.mp.load_credential_file(fifo_path)
        self.assertLess(time.monotonic() - t0, 2.0)

        empty = self.root / "empty.key"
        empty.write_text("\n", encoding="utf-8")
        os.chmod(empty, 0o600)
        with self.assertRaises(ValueError):
            self.mp.load_credential_file(empty)

    def test_refuses_non_loopback_bind_plaintext_remote_http_and_bad_bound_context(self) -> None:
        prices = self.mp.PriceSnapshot.from_dict(_default_registration_prices())
        ctx = _arm_context(self.mp)

        for bad_host in ("0.0.0.0", "192.0.2.1", "example.com"):
            with self.subTest(bind_host=bad_host):
                with self.assertRaises(ValueError):
                    self.mp.MeteringProxyServer(
                        self.mp.MeteringProxyConfig(
                            model_endpoint="http://127.0.0.1:19999/v1/messages",
                            network_allowlist=("127.0.0.1:19999",),
                            prices=prices,
                            profile_max_output_tokens=32_000,
                            bound_context=ctx,
                            dispatch_gate=_SpyGate(budget_line=ctx.budget_line),
                            expected_model_version="example-model-v1",
                            allowed_request_body_keys=_TEST_BODY_KEYS,
                            allowed_request_headers=_TEST_REQ_HEADERS,
                            bind_host=bad_host,
                        )
                    )

        # Non-loopback plaintext http:// model_endpoint MUST refuse startup.
        with self.assertRaises(ValueError):
            self.mp.MeteringProxyServer(
                self.mp.MeteringProxyConfig(
                    model_endpoint="http://api.example.invalid/v1/messages",
                    network_allowlist=("api.example.invalid",),
                    prices=prices,
                    profile_max_output_tokens=32_000,
                    bound_context=ctx,
                    dispatch_gate=_SpyGate(budget_line=ctx.budget_line),
                    expected_model_version="example-model-v1",
                    allowed_request_body_keys=_TEST_BODY_KEYS,
                    allowed_request_headers=_TEST_REQ_HEADERS,
                )
            )
        # Non-loopback https:// model_endpoint MUST refuse unguarded dispatch_gate...
        with self.assertRaisesRegex(ValueError, "GuardedDispatchGate"):
            self.mp.MeteringProxyServer(
                self.mp.MeteringProxyConfig(
                    model_endpoint="https://api.example.invalid/v1/messages",
                    network_allowlist=("api.example.invalid",),
                    prices=prices,
                    profile_max_output_tokens=32_000,
                    bound_context=ctx,
                    dispatch_gate=_SpyGate(budget_line=ctx.budget_line),
                    expected_model_version="example-model-v1",
                    allowed_request_body_keys=_TEST_BODY_KEYS,
                    allowed_request_headers=_TEST_REQ_HEADERS,
                )
            )
        # ...and is allowed to construct when wrapped in GuardedDispatchGate.
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            dl_path = ROOT / "eval" / "runner" / "dispatch_ledger.py"
            mdv_path = ROOT / "eval" / "runner" / "main_dispatch_verify.py"
            dl_spec = importlib.util.spec_from_file_location("rsia_dispatch_ledger", dl_path)
            assert dl_spec is not None and dl_spec.loader is not None
            dl_mod = sys.modules.get("rsia_dispatch_ledger")
            if dl_mod is None:
                dl_mod = importlib.util.module_from_spec(dl_spec)
                sys.modules["rsia_dispatch_ledger"] = dl_mod
                dl_spec.loader.exec_module(dl_mod)
            mdv_spec = importlib.util.spec_from_file_location("rsia_main_dispatch_verify", mdv_path)
            assert mdv_spec is not None and mdv_spec.loader is not None
            mdv_mod = sys.modules.get("rsia_main_dispatch_verify")
            if mdv_mod is None:
                mdv_mod = importlib.util.module_from_spec(mdv_spec)
                sys.modules["rsia_main_dispatch_verify"] = mdv_mod
                mdv_spec.loader.exec_module(mdv_mod)
            ledger_dir = tmp_path / "reports" / "gate0" / ctx.registration_id
            ledger = dl_mod.HardStopDispatchLedger.initialize_new(
                dl_mod.HardStopConfig(
                    budget_line=ctx.budget_line,
                    registration_id=ctx.registration_id,
                    authorization_seq=1,
                    limit_total_usd_micros=1_000_000,
                    part_limits_usd_micros={"main": 1_000_000},
                    dispatches_path=ledger_dir / "dispatches.jsonl",
                    inflight_log_path=ledger_dir / "inflight.jsonl",
                    ledger_root=tmp_path,
                )
            )
            try:
                guarded = mdv_mod.GuardedDispatchGate(
                    ledger,
                    repo_root=tmp_path,
                    expected_main_commit="a" * 40,
                )
                https_proxy = self.mp.MeteringProxyServer(
                    self.mp.MeteringProxyConfig(
                        model_endpoint="https://api.example.invalid/v1/messages",
                        network_allowlist=("api.example.invalid",),
                        prices=prices,
                        profile_max_output_tokens=32_000,
                        bound_context=ctx,
                        dispatch_gate=guarded,
                        expected_model_version="example-model-v1",
                        allowed_request_body_keys=_TEST_BODY_KEYS,
                        allowed_request_headers=_TEST_REQ_HEADERS,
                    )
                )
                self.assertEqual(https_proxy.bound_context, ctx)
            finally:
                ledger.close()

        # BoundDispatchContext validation: missing part, missing c_cap, bad kind, unhashable budget_line.
        with self.assertRaises(ValueError):
            _arm_context(self.mp, budget_line="B-01", part=None)
        with self.assertRaises(ValueError):
            _arm_context(self.mp, budget_line="B-01", part="main", c_cap_usd_micros=None)
        with self.assertRaises(ValueError):
            _call_unit_context(self.mp, kind="unknown")
        with self.assertRaises(ValueError):
            self.mp.BoundDispatchContext(
                budget_line=["B-01"],  # type: ignore[arg-type]
                registration_id="reg-1",
                preimage=ctx.preimage,
                part="main",
                attempt_no=0,
                c_cap_usd_micros=100,
            )

    def test_refuses_model_endpoint_outside_allowlist(self) -> None:
        prices = self.mp.PriceSnapshot.from_dict(_default_registration_prices())
        ctx = _arm_context(self.mp)
        with self.assertRaises(ValueError):
            self.mp.MeteringProxyServer(
                self.mp.MeteringProxyConfig(
                    model_endpoint="http://127.0.0.1:19999/v1/messages",
                    network_allowlist=("127.0.0.1:18888",),
                    prices=prices,
                    profile_max_output_tokens=32_000,
                    bound_context=ctx,
                    dispatch_gate=_SpyGate(budget_line=ctx.budget_line),
                    expected_model_version="example-model-v1",
                    allowed_request_body_keys=_TEST_BODY_KEYS,
                    allowed_request_headers=_TEST_REQ_HEADERS,
                )
            )


class LoopbackMeteringProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mp = _load_proxy()

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.secret = _fake_secret("model-key")
        self.cred_path = self.root / "model.key"
        self.cred_path.write_text(self.secret + "\n", encoding="utf-8")
        os.chmod(self.cred_path, 0o600)
        self.prices = self.mp.PriceSnapshot.from_dict(_default_registration_prices())

    def _start_proxy(
        self,
        model_upstream: _FakeUpstream,
        *,
        bound_context: Any = None,
        extra_allowlist: tuple[str, ...] = (),
        credential_file: Path | None = None,
        wall_clock_limit_ms: int = 3_600_000,
        main_cap_in: int | None = None,
        main_cap_out: int | None = None,
        pilot_cap_in: int = 3_000_000,
        pilot_cap_out: int = 80_000,
        margin_bytes: int = 4_096,
        max_request_body_bytes: int | None = None,
        max_response_body_bytes: int = 32 * 1024 * 1024,
        dispatch_gate: Any = None,
        expected_model_version: str = "example-model-v1",
        clock_ms: Any = None,
        model_endpoint_override: str | None = None,
    ) -> Any:
        allowlist = (f"127.0.0.1:{model_upstream.port}", *extra_allowlist)
        kwargs: dict[str, Any] = {}
        if clock_ms is not None:
            kwargs["clock_ms"] = clock_ms
        ctx = bound_context if bound_context is not None else _arm_context(self.mp)
        gate = dispatch_gate if dispatch_gate is not None else _SpyGate(budget_line=ctx.budget_line)
        cfg = self.mp.MeteringProxyConfig(
            model_endpoint=model_endpoint_override or f"{model_upstream.base_url}/v1/messages",
            network_allowlist=allowlist,
            prices=self.prices,
            profile_max_output_tokens=32_000,
            bound_context=ctx,
            dispatch_gate=gate,
            expected_model_version=expected_model_version,
            allowed_request_body_keys=_TEST_BODY_KEYS,
            allowed_request_headers=_TEST_REQ_HEADERS,
            credential_file=self.cred_path if credential_file is None else credential_file,
            credential_header="x-api-key",
            wall_clock_limit_ms=wall_clock_limit_ms,
            main_cap_in=main_cap_in,
            main_cap_out=main_cap_out,
            pilot_cap_in=pilot_cap_in,
            pilot_cap_out=pilot_cap_out,
            margin_bytes=margin_bytes,
            max_request_body_bytes=(
                self.mp.MAX_REQUEST_BODY_BYTES
                if max_request_body_bytes is None
                else max_request_body_bytes
            ),
            max_response_body_bytes=max_response_body_bytes,
            **kwargs,
        )
        proxy = self.mp.MeteringProxyServer(cfg)
        proxy.start()
        self.addCleanup(proxy.close)
        return proxy

    def _post(
        self,
        proxy: Any,
        path: str,
        raw_body: bytes,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection(proxy.bind_host, proxy.port, timeout=10)
        try:
            req_headers = {"Content-Type": "application/json", **(headers or {})}
            conn.request("POST", path, body=raw_body, headers=req_headers)
            resp = conn.getresponse()
            data = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, data
        finally:
            conn.close()

    def test_json_forwarding_injects_credential_only_to_model_and_strips_all_client_auth_headers(
        self,
    ) -> None:
        def model_handler(handler: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            _send_json_response(
                handler,
                200,
                {
                    "id": "msg_1",
                    "model": "example-model-v1",
                    "usage": {
                        "input_tokens": 1_000,
                        "output_tokens": 100,
                        "cache_read_input_tokens": 500,
                        "cache_creation_input_tokens": 200,
                        "cache_creation": {
                            "ephemeral_5m_input_tokens": 150,
                            "ephemeral_1h_input_tokens": 50,
                        },
                        "output_tokens_details": {"thinking_tokens": 10},
                    },
                },
            )

        def pkg_handler(handler: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            _send_json_response(handler, 200, {"pkg": "ok"})

        model_up = _FakeUpstream(model_handler)
        self.addCleanup(model_up.close)
        pkg_up = _FakeUpstream(pkg_handler)
        self.addCleanup(pkg_up.close)

        proxy = self._start_proxy(
            model_up, extra_allowlist=(f"127.0.0.1:{pkg_up.port}",)
        )
        raw_body = b'{ "model": "example-model-v1", "max_tokens" : 1000,  "messages": [ { "role": "user", "content": "hi" } ] }'
        status, resp_headers, resp_bytes = self._post(
            proxy,
            "/v1/messages",
            raw_body,
            headers={
                "Authorization": "Bearer rogue-account-token",
                "api-key": "rogue-api-key",
                "x-goog-api-key": "rogue-goog-key",
                "Accept-Encoding": "gzip, deflate, br",
            },
        )
        self.assertEqual(status, 200)
        self.assertNotIn(self.secret.encode("utf-8"), resp_bytes)
        self.assertNotIn(self.secret, json.dumps(resp_headers))

        self.assertEqual(len(model_up.requests), 1)
        sent = model_up.requests[0]
        self.assertEqual(sent["body"], raw_body)
        # Only configured credential injected; ALL client auth headers stripped; Accept-Encoding forced identity!
        self.assertEqual(sent["headers"].get("x-api-key"), self.secret)
        self.assertNotIn("authorization", sent["headers"])
        self.assertNotIn("api-key", sent["headers"])
        self.assertNotIn("x-goog-api-key", sent["headers"])
        self.assertEqual(sent["headers"].get("accept-encoding"), "identity")

        arm = proxy.arm_state()
        self.assertEqual(arm.cost_usd_micros, 3_625)
        self.assertEqual(arm.input_tokens, 1_700)
        self.assertEqual(arm.output_tokens, 100)
        self.assertEqual(
            arm.usage_by_category,
            {
                "input": 1_000,
                "output": 100,
                "cache_write_5m": 150,
                "cache_write_1h": 50,
                "cache_read": 500,
            },
        )
        self.assertEqual(arm.models_seen, ["example-model-v1"])

        # Allowlisted non-model host receives ZERO credentials and ALL auth headers stripped.
        conn = http.client.HTTPConnection(proxy.bind_host, proxy.port, timeout=10)
        try:
            conn.request(
                "GET",
                f"{pkg_up.base_url}/index.json",
                headers={
                    "x-api-key": "client-supplied-should-strip",
                    "Authorization": "Bearer strip-me",
                    "api-key": "strip-me-2",
                },
            )
            pkg_resp = conn.getresponse()
            self.assertEqual(pkg_resp.status, 200)
            pkg_resp.read()
        finally:
            conn.close()
        self.assertEqual(len(pkg_up.requests), 1)
        for bad_hdr in ("x-api-key", "authorization", "api-key"):
            self.assertNotIn(bad_hdr, pkg_up.requests[0]["headers"])
        self.assertEqual(proxy.disallowed_egress_attempts, 0)

    def test_compressed_model_response_settles_usage_incomplete_and_escalates(self) -> None:
        def gzip_handler(handler: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            raw = gzip.compress(
                json.dumps({"usage": {"input_tokens": 500, "output_tokens": 100}}).encode("utf-8")
            )
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Encoding", "gzip")
            handler.send_header("Content-Length", str(len(raw)))
            handler.end_headers()
            handler.wfile.write(raw)

        model_up = _FakeUpstream(gzip_handler)
        self.addCleanup(model_up.close)
        spy = _SpyGate()
        proxy = self._start_proxy(model_up, dispatch_gate=spy)

        req_body = b'{"model":"example-model-v1","max_tokens":100}'
        expected_u = self.mp.compute_general_reserve(
            self.prices, len(req_body), 100, 32_000, margin_bytes=4_096
        )
        st, _, _ = self._post(proxy, "/v1/messages", req_body)
        self.assertEqual(st, 200)
        arm = proxy.arm_state()
        self.assertEqual(arm.compressed_response_requests, 1)
        self.assertEqual(arm.usage_incomplete_requests, 1)
        self.assertEqual(arm.reserve_settled_usd_micros, expected_u)
        self.assertEqual(arm.cost_usd_micros, 0)
        self.assertTrue(
            any(e.get("reason") == "compressed_model_response" for e in arm.escalations)
        )
        self.assertEqual(spy.after_calls[0]["settled_usd_micros"], expected_u)
        self.assertEqual(spy.after_calls[0]["terminal_reason"], "usage_incomplete")

    def test_blocks_non_exact_model_paths_methods_schemes_uppercase_hosts_and_x_rsia_headers(
        self,
    ) -> None:
        model_up = _FakeUpstream(lambda h, r: _send_json_response(h, 200, {}))
        self.addCleanup(model_up.close)
        forbidden_up = _FakeUpstream(lambda h, r: _send_json_response(h, 200, {}))
        self.addCleanup(forbidden_up.close)

        proxy = self._start_proxy(model_up)

        # 1) Non-exact paths on model host -> 403, ZERO outbound.
        for bad_path in ("/v1/messages/batches", "/v1/files", "/admin/keys", "/v1/messages?extra=1"):
            with self.subTest(bad_path=bad_path):
                st, _, _ = self._post(proxy, bad_path, b'{"max_tokens":10}')
                self.assertEqual(st, 403)

        # 2) Non-POST method on exact model path -> 403, ZERO outbound.
        conn = http.client.HTTPConnection(proxy.bind_host, proxy.port, timeout=10)
        try:
            conn.request("GET", "/v1/messages")
            r = conn.getresponse()
            r.read()
            self.assertEqual(r.status, 403)
        finally:
            conn.close()

        # 3) Uppercase HTTP:// non-allowlisted host -> 403, ZERO outbound.
        conn = http.client.HTTPConnection(proxy.bind_host, proxy.port, timeout=10)
        try:
            conn.request("POST", f"HTTP://{forbidden_up.host}:{forbidden_up.port}/x", body=b"{}")
            r = conn.getresponse()
            r.read()
            self.assertEqual(r.status, 403)
        finally:
            conn.close()

        # 4) Wrong scheme on model host (https requested against http endpoint) -> 403, ZERO outbound.
        conn = http.client.HTTPConnection(proxy.bind_host, proxy.port, timeout=10)
        try:
            conn.request(
                "POST",
                f"https://{model_up.host}:{model_up.port}/v1/messages",
                body=b'{"max_tokens":10}',
            )
            r = conn.getresponse()
            r.read()
            self.assertEqual(r.status, 403)
        finally:
            conn.close()

        # 5) HTTPS-configured model endpoint receiving http:// request -> 403, ZERO outbound.
        https_proxy = self._start_proxy(
            model_up,
            model_endpoint_override=f"https://127.0.0.1:{model_up.port}/v1/messages",
        )
        conn = http.client.HTTPConnection(https_proxy.bind_host, https_proxy.port, timeout=10)
        try:
            conn.request(
                "POST",
                f"http://127.0.0.1:{model_up.port}/v1/messages",
                body=b'{"max_tokens":10}',
            )
            r = conn.getresponse()
            r.read()
            self.assertEqual(r.status, 403)
        finally:
            conn.close()

        # 6) Any client-supplied X-RSIA-* header -> 400, ZERO outbound.
        for bad_hdr in (
            {"X-RSIA-Target-Url": f"{model_up.base_url}/admin/keys"},
            {"X-RSIA-Arm-Run-Id": "f" * 32},
            {"X-RSIA-Part": ""},
            {"X-RSIA-Attempt-No": "2"},
        ):
            with self.subTest(bad_hdr=bad_hdr):
                st, _, _ = self._post(proxy, "/v1/messages", b'{"max_tokens":10}', headers=bad_hdr)
                self.assertEqual(st, 400)

        self.assertEqual(len(model_up.requests), 0)
        self.assertEqual(len(forbidden_up.requests), 0)

    def test_streaming_sse_extracts_message_start_and_last_message_delta_and_flags_mismatch(
        self,
    ) -> None:
        sse_chunks = [
            (
                b"event: message_start\n"
                b'data: {"type":"message_start","message":{"model":"stream-model-1","usage":{'
                b'"input_tokens":500,"cache_read_input_tokens":1000,'
                b'"cache_creation":{"ephemeral_5m_input_tokens":100,"ephemeral_1h_input_tokens":0},'
                b'"cache_creation_input_tokens":100,"output_tokens":1}}}\n\n'
            ),
            (
                b"event: content_block_delta\n"
                b'data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"hello"}}\n\n'
            ),
            (
                b"event: message_delta\n"
                b'data: {"type":"message_delta","usage":{"output_tokens":10}}\n\n'
            ),
            (
                b"event: message_delta\n"
                b'data: {"type":"message_delta","usage":{"input_tokens":0,"output_tokens":250}}\n\n'
            ),
            b'event: message_stop\ndata: {"type":"message_stop"}\n\n',
        ]

        def sse_handler(handler: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            payload = b"".join(sse_chunks)
            handler.send_response(200)
            handler.send_header("Content-Type", "text/event-stream")
            handler.send_header("Content-Length", str(len(payload)))
            handler.end_headers()
            handler.wfile.write(payload)

        model_up = _FakeUpstream(sse_handler)
        self.addCleanup(model_up.close)
        proxy = self._start_proxy(model_up)

        status, _, body = self._post(
            proxy, "/v1/messages", b'{"model":"example-model-v1","stream":true,"max_tokens":1000}'
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, b"".join(sse_chunks))
        arm = proxy.arm_state()
        self.assertEqual(arm.usage_incomplete_requests, 0)
        # message_delta's input_tokens=0 MUST NOT overwrite message_start's 500!
        self.assertEqual(arm.input_tokens, 1600)
        self.assertEqual(arm.output_tokens, 250)
        self.assertEqual(arm.cost_usd_micros, 3850)
        self.assertEqual(arm.sse_input_mismatch_requests, 1)
        self.assertTrue(
            any(e.get("reason") == "sse_input_usage_mismatch" for e in arm.escalations)
        )

    def test_broken_sse_and_truncated_json_settle_reserve_without_voiding_arm(self) -> None:
        responses = [
            (
                "text/event-stream",
                b"event: message_start\n"
                b'data: {"type":"message_start","message":{"usage":{"input_tokens":50}}}\n\n',
            ),
            ("application/json", b'{"usage":{"input_tokens":10'),
            (
                "application/json",
                json.dumps(
                    {"model": "m1", "usage": {"input_tokens": 10, "output_tokens": 20}}
                ).encode("utf-8"),
            ),
        ]

        def seq_handler(handler: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            ctype, body = responses.pop(0)
            handler.send_response(200)
            handler.send_header("Content-Type", ctype)
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)

        model_up = _FakeUpstream(seq_handler)
        self.addCleanup(model_up.close)
        proxy = self._start_proxy(model_up)

        req_body = b'{"model":"example-model-v1","stream":true,"max_tokens":100}'
        expected_u = self.mp.compute_general_reserve(
            self.prices, len(req_body), 100, 32_000, margin_bytes=4_096
        )
        self.assertEqual(self._post(proxy, "/v1/messages", req_body)[0], 200)
        self.assertEqual(self._post(proxy, "/v1/messages", req_body)[0], 200)
        arm = proxy.arm_state()
        self.assertEqual(arm.usage_incomplete_requests, 2)
        self.assertEqual(arm.cost_usd_micros, 0)
        self.assertEqual(arm.reserve_settled_usd_micros, 2 * expected_u)

        # Third request completes normally.
        self.assertEqual(
            self._post(proxy, "/v1/messages", b'{"model":"example-model-v1","max_tokens":100}')[0],
            200,
        )
        arm = proxy.arm_state()
        self.assertEqual(arm.usage_incomplete_requests, 2)
        self.assertGreater(arm.cost_usd_micros, 0)

    def test_no_response_bills_reserve_u_and_calls_gate_after_settle_with_reserve(self) -> None:
        # Allocate a closed loopback port so upstream connection fails with no_response.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            dead_port = s.getsockname()[1]

        spy = _SpyGate()
        cfg = self.mp.MeteringProxyConfig(
            model_endpoint=f"http://127.0.0.1:{dead_port}/v1/messages",
            network_allowlist=(f"127.0.0.1:{dead_port}",),
            prices=self.prices,
            profile_max_output_tokens=32_000,
            bound_context=_arm_context(self.mp),
            dispatch_gate=spy,
            expected_model_version="example-model-v1",
            allowed_request_body_keys=_TEST_BODY_KEYS,
            allowed_request_headers=_TEST_REQ_HEADERS,
            credential_file=self.cred_path,
            upstream_timeout_secs=2.0,
        )
        proxy = self.mp.MeteringProxyServer(cfg)
        proxy.start()
        self.addCleanup(proxy.close)

        req_body = b'{"model":"example-model-v1","max_tokens":100}'
        expected_u = self.mp.compute_general_reserve(
            self.prices, len(req_body), 100, 32_000, margin_bytes=4_096
        )
        self.assertGreater(expected_u, 0)
        st, _, _ = self._post(proxy, "/v1/messages", req_body)
        self.assertEqual(st, 502)
        # MUST record reserve_u (NOT 0) both in proxy state and in gate.after_settle!
        self.assertEqual(proxy.arm_state().reserve_settled_usd_micros, expected_u)
        self.assertEqual(len(spy.after_calls), 1)
        self.assertEqual(spy.after_calls[0]["settled_usd_micros"], expected_u)
        self.assertEqual(spy.after_calls[0]["settled_by"], "reserve")
        self.assertEqual(spy.after_calls[0]["terminal_reason"], "no_response")
        self.assertEqual(spy.after_calls[0]["token"], "tok-1")

    def test_gate_refusal_layer3_marker_and_after_settle_contract(self) -> None:
        model_up = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"model": "m1", "usage": {"input_tokens": 100, "output_tokens": 50}}
            )
        )
        self.addCleanup(model_up.close)

        # First call allowed, second call refused by Layer 3.
        def decide(_ctx: Any, idx: int) -> Any:
            if idx == 1:
                return self.mp.PreForwardDecision(allowed=True, token="tok-ok")
            return self.mp.PreForwardDecision(
                allowed=False,
                http_status=429,
                reason="arm_run_cost_cap_exceeded",
                layers_hit=(3,),
            )

        spy = _SpyGate(decision_fn=decide)
        proxy = self._start_proxy(model_up, dispatch_gate=spy)

        s1, _, _ = self._post(proxy, "/v1/messages", b'{"model":"example-model-v1","max_tokens":100}')
        self.assertEqual(s1, 200)
        self.assertEqual(len(spy.after_calls), 1)
        self.assertEqual(spy.after_calls[0]["token"], "tok-ok")
        self.assertEqual(spy.after_calls[0]["settled_by"], "usage")
        self.assertEqual(spy.after_calls[0]["terminal_reason"], "completed")

        s2, _, b2 = self._post(proxy, "/v1/messages", b'{"model":"example-model-v1","max_tokens":100}')
        self.assertEqual(s2, 429)
        self.assertIn(b"arm_run_cost_cap_exceeded", b2)
        self.assertEqual(len(model_up.requests), 1)  # Zero upstream dispatch on refusal!
        arm = proxy.arm_state()
        self.assertEqual(arm.truncation_reason, "truncated_cost_cap")
        self.assertEqual(arm.y_forced, 0)

    def test_non_2xx_over_reserve_and_unclassified_usage_are_recorded(self) -> None:
        responses = [
            (529, {"error": "overloaded"}),
            (
                200,
                {
                    "usage": {
                        "input_tokens": 500_000,
                        "output_tokens": 50_000,
                        "extra": {"mystery_tokens": 7},
                    }
                },
            ),
        ]

        def seq_handler(handler: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            status, payload = responses.pop(0)
            _send_json_response(handler, status, payload)

        model_up = _FakeUpstream(seq_handler)
        self.addCleanup(model_up.close)
        proxy = self._start_proxy(model_up, margin_bytes=16)

        self.assertEqual(
            self._post(proxy, "/v1/messages", b'{"model":"example-model-v1","max_tokens":10}')[0],
            529,
        )
        arm = proxy.arm_state()
        self.assertEqual(arm.cost_usd_micros, 0)
        self.assertEqual(arm.reserve_settled_usd_micros, 0)

        self.assertEqual(
            self._post(proxy, "/v1/messages", b'{"model":"example-model-v1","max_tokens":10}')[0],
            200,
        )
        arm = proxy.arm_state()
        self.assertEqual(arm.over_reserve_requests, 1)
        self.assertEqual(arm.unclassified_usage_requests, 1)

    def test_canary_oversize_refused_before_dispatch_and_post_response_input_over_limit(
        self,
    ) -> None:
        def canary_handler(handler: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            _send_json_response(
                handler,
                200,
                {"model": "m1", "usage": {"input_tokens": 4_001, "output_tokens": 10}},
            )

        model_up = _FakeUpstream(canary_handler)
        self.addCleanup(model_up.close)

        p1 = self._start_proxy(model_up, bound_context=_call_unit_context(self.mp, name="c1"))
        oversize = json.dumps({"max_tokens": 2000, "prompt": "x" * 4000}).encode("utf-8")
        s1, _, b1 = self._post(p1, "/v1/messages", oversize)
        self.assertEqual(s1, 400)
        self.assertIn(b"canary_oversize", b1)
        self.assertEqual(len(model_up.requests), 0)
        self.assertTrue(p1.arm_state().canary_oversize)

        p2 = self._start_proxy(model_up, bound_context=_call_unit_context(self.mp, name="c2"))
        cached = json.dumps(
            {"max_tokens": 2000, "cache_control": {"type": "ephemeral"}}
        ).encode("utf-8")
        s2, _, b2 = self._post(p2, "/v1/messages", cached)
        self.assertEqual(s2, 400)
        self.assertIn(b"canary_oversize", b2)
        self.assertEqual(len(model_up.requests), 0)

        p3 = self._start_proxy(model_up, bound_context=_call_unit_context(self.mp, name="c3"))
        good_probe = json.dumps(
            {"model": "example-model-v1", "max_tokens": 2000, "prompt": "ok"}
        ).encode("utf-8")
        s3, _, _ = self._post(p3, "/v1/messages", good_probe)
        self.assertEqual(s3, 200)
        self.assertEqual(len(model_up.requests), 1)
        self.assertTrue(p3.arm_state().canary_oversize)

    def test_wall_clock_2s_and_live_session_truncation(self) -> None:
        now = [1_000]
        model_up = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"usage": {"input_tokens": 10, "output_tokens": 5}}
            )
        )
        self.addCleanup(model_up.close)
        proxy = self._start_proxy(
            model_up, wall_clock_limit_ms=2_000, clock_ms=lambda: now[0]
        )

        # Two completed sessions: 900 + 900 = 1800ms (< 2000ms), 50s gap excluded.
        proxy.record_session(None, 0, 900)
        proxy.record_session(None, 50_000, 50_900)
        self.assertEqual(
            self._post(proxy, "/v1/messages", b'{"model":"example-model-v1","max_tokens":10}')[0],
            200,
        )
        self.assertEqual(proxy.arm_state().truncation_reason, "none")

        # Live session pushes elapsed to 2000ms -> truncated_wall_clock.
        proxy.start_session()
        now[0] = 1_200
        s2, _, b2 = self._post(
            proxy, "/v1/messages", b'{"model":"example-model-v1","max_tokens":10}'
        )
        self.assertEqual(s2, 429)
        self.assertIn(b"truncated_wall_clock", b2)
        self.assertEqual(proxy.arm_state().y_forced, 0)
        self.assertEqual(len(model_up.requests), 1)

    def test_pilot_and_main_cap_exact_equality_boundaries(self) -> None:
        usages = [
            {"input_tokens": 999, "output_tokens": 10},  # pilot: 999 < 1000 -> NOT truncated
            {"input_tokens": 1, "output_tokens": 0},  # pilot: 1000 == 1000 -> TRUNCATED!
            {"input_tokens": 1_000, "output_tokens": 500},  # main: == cap -> NOT exceeded
            {"input_tokens": 1, "output_tokens": 0},  # main: 1001 > 1000 -> exceeded, NOT truncated
        ]

        def seq_handler(handler: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            _send_json_response(handler, 200, {"usage": usages.pop(0)})

        model_up = _FakeUpstream(seq_handler)
        self.addCleanup(model_up.close)

        # Pilot equality check: input == pilot_cap_in triggers truncation; pilot_cap_in - 1 does not.
        pilot_ctx = _arm_context(
            self.mp, cluster_id="c-pilot", part="pilot", c_cap_usd_micros=None
        )
        p_pilot = self._start_proxy(
            model_up, bound_context=pilot_ctx, pilot_cap_in=1_000, pilot_cap_out=500
        )
        m_body = b'{"model":"example-model-v1","max_tokens":10}'
        self.assertEqual(self._post(p_pilot, "/v1/messages", m_body)[0], 200)
        self.assertEqual(p_pilot.arm_state().truncation_reason, "none")
        self.assertEqual(self._post(p_pilot, "/v1/messages", m_body)[0], 200)
        self.assertEqual(p_pilot.arm_state().truncation_reason, "truncated_pilot")
        self.assertEqual(p_pilot.arm_state().y_forced, 0)
        self.assertEqual(self._post(p_pilot, "/v1/messages", m_body)[0], 429)

        # Main equality check: == main_cap_in/out is NOT exceeded; +1 IS exceeded without truncation!
        main_ctx = _arm_context(
            self.mp, cluster_id="c-main", part="main", c_cap_usd_micros=5_000_000
        )
        p_main = self._start_proxy(
            model_up, bound_context=main_ctx, main_cap_in=1_000, main_cap_out=500
        )
        self.assertEqual(self._post(p_main, "/v1/messages", m_body)[0], 200)
        self.assertFalse(p_main.arm_state().token_cap_exceeded)
        self.assertEqual(self._post(p_main, "/v1/messages", m_body)[0], 200)
        self.assertTrue(p_main.arm_state().token_cap_exceeded)
        self.assertEqual(p_main.arm_state().truncation_reason, "none")
        self.assertIsNone(p_main.arm_state().y_forced)

    def test_framing_hardening_size_caps_and_client_disconnect_without_traceback(self) -> None:
        release_upstream = threading.Event()
        upstream_started = threading.Event()

        def slow_handler(handler: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            upstream_started.set()
            release_upstream.wait(timeout=3)
            _send_json_response(
                handler, 200, {"usage": {"input_tokens": 100, "output_tokens": 50}}
            )

        model_up = _FakeUpstream(slow_handler)
        self.addCleanup(model_up.close)
        spy = _SpyGate()
        proxy = self._start_proxy(
            model_up,
            max_request_body_bytes=128,
            max_response_body_bytes=512,
            dispatch_gate=spy,
        )

        # 1) Content-Length shorter than declared body (EOF early) -> 400 + close, ZERO outbound!
        with socket.create_connection((proxy.bind_host, proxy.port), timeout=5) as sock:
            sock.sendall(
                b"POST /v1/messages HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Length: 50\r\n\r\n"
                b'{"short":1}'
            )
            sock.shutdown(socket.SHUT_WR)
            resp_raw = sock.recv(4096)
        self.assertIn(b"400", resp_raw.splitlines()[0])
        self.assertEqual(len(model_up.requests), 0)

        # 2) Both Content-Length and Transfer-Encoding -> 400 + close, ZERO outbound!
        with socket.create_connection((proxy.bind_host, proxy.port), timeout=5) as sock:
            sock.sendall(
                b"POST /v1/messages HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Length: 2\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n"
                b"0\r\n\r\n"
            )
            resp_raw = sock.recv(4096)
        self.assertIn(b"400", resp_raw.splitlines()[0])
        self.assertEqual(len(model_up.requests), 0)

        # 3) Oversize request body -> 413 + close, ZERO outbound!
        st_big, _, _ = self._post(proxy, "/v1/messages", b'{"p":"' + b"x" * 200 + b'"}')
        self.assertEqual(st_big, 413)
        self.assertEqual(len(model_up.requests), 0)

        # 4) Client disconnects while upstream is answering -> NO traceback, accounting still settles!
        err_buf = io.StringIO()
        with mock.patch.object(sys, "stderr", err_buf):
            sock = socket.create_connection((proxy.bind_host, proxy.port), timeout=5)
            body = b'{"model":"example-model-v1","max_tokens":50}'
            sock.sendall(
                (
                    f"POST /v1/messages HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{proxy.port}\r\n"
                    f"Content-Length: {len(body)}\r\n\r\n"
                ).encode("ascii")
                + body
            )
            self.assertTrue(upstream_started.wait(timeout=3))
            sock.close()
            release_upstream.set()
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and len(spy.after_calls) == 0:
                time.sleep(0.02)
        self.assertEqual(len(spy.after_calls), 1)
        self.assertEqual(proxy.arm_state().input_tokens, 100)
        self.assertEqual(proxy.arm_state().output_tokens, 50)
        self.assertNotIn("Traceback", err_buf.getvalue())

        # 5) Oversize response body -> 502 + settled at reserve_u + escalation!
        big_up = _FakeUpstream(
            lambda h, r: _send_json_response(h, 200, {"pad": "x" * 2_000})
        )
        self.addCleanup(big_up.close)
        p_small_resp = self._start_proxy(big_up, max_response_body_bytes=128)
        st_r, _, _ = self._post(
            p_small_resp, "/v1/messages", b'{"model":"example-model-v1","max_tokens":50}'
        )
        self.assertEqual(st_r, 502)
        self.assertEqual(p_small_resp.arm_state().usage_incomplete_requests, 1)
        self.assertTrue(
            any(
                e.get("reason") == "response_body_too_large"
                for e in p_small_resp.arm_state().escalations
            )
        )

    def test_per_arm_serialization_prevents_concurrent_truncation_bypass_and_races(self) -> None:
        in_flight = 0
        max_concurrent = 0
        lock = threading.Lock()

        def delayed_handler(handler: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            nonlocal in_flight, max_concurrent
            with lock:
                in_flight += 1
                max_concurrent = max(max_concurrent, in_flight)
            time.sleep(0.05)
            with lock:
                in_flight -= 1
            _send_json_response(
                handler, 200, {"usage": {"input_tokens": 1_000, "output_tokens": 100}}
            )

        model_up = _FakeUpstream(delayed_handler)
        self.addCleanup(model_up.close)
        # Pilot cap = 1_000: FIRST request trips pilot truncation; concurrent 2nd MUST wait & get 429!
        pilot_ctx = _arm_context(
            self.mp, cluster_id="c-race", part="pilot", c_cap_usd_micros=None
        )
        proxy = self._start_proxy(model_up, bound_context=pilot_ctx, pilot_cap_in=1_000)

        statuses: list[int] = []
        barrier = threading.Barrier(2)

        def worker() -> None:
            barrier.wait()
            st, _, _ = self._post(
                proxy, "/v1/messages", b'{"model":"example-model-v1","max_tokens":100}'
            )
            statuses.append(st)

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        self.assertEqual(sorted(statuses), [200, 429])
        self.assertEqual(max_concurrent, 1)
        self.assertEqual(len(model_up.requests), 1)
        self.assertEqual(proxy.arm_state().input_tokens, 1_000)

        # 10 concurrent non-truncating requests on main arm sum exact totals without lost updates.
        fast_up = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"usage": {"input_tokens": 100, "output_tokens": 10}}
            )
        )
        self.addCleanup(fast_up.close)
        p_main = self._start_proxy(fast_up)
        b10 = threading.Barrier(10)
        res10: list[int] = []

        def w10() -> None:
            b10.wait()
            res10.append(
                self._post(
                    p_main, "/v1/messages", b'{"model":"example-model-v1","max_tokens":50}'
                )[0]
            )

        ts = [threading.Thread(target=w10) for _ in range(10)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(timeout=10)
        self.assertEqual(res10, [200] * 10)
        self.assertEqual(p_main.arm_state().input_tokens, 1_000)
        self.assertEqual(p_main.arm_state().output_tokens, 100)

        # Verify _record_settlement acquires proxy._lock (catches removing lock in settlement).
        done = threading.Event()
        fake_settlement = self.mp.SettlementResult(
            usage_incomplete=False,
            settled=10,
            counts_layer3=10,
            settled_by="usage",
            terminal_reason="completed",
            unpriced_token_fields=(),
            over_reserve=False,
            input_tokens=1,
            output_tokens=1,
            usage_by_category={"input": 1, "output": 1},
        )
        with p_main._lock:
            t_lock = threading.Thread(
                target=lambda: (
                    p_main._record_settlement(
                        arm_run_id=p_main.bound_context.unit_id,
                        part="main",
                        is_canary=False,
                        model_seen="m1",
                        settlement=fake_settlement,
                        reserve_u=100,
                    ),
                    done.set(),
                )
            )
            t_lock.start()
            self.assertFalse(done.wait(timeout=0.1))
        self.assertTrue(done.wait(timeout=2.0))
        t_lock.join(timeout=2.0)

    def test_chunked_request_body_forwarded_verbatim(self) -> None:
        model_up = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"usage": {"input_tokens": 20, "output_tokens": 10}}
            )
        )
        self.addCleanup(model_up.close)
        proxy = self._start_proxy(model_up)

        payload = b'{"model":"example-model-v1","max_tokens":50,"messages":[{"role":"user","content":"chunked"}]}'
        chunked = (
            f"{len(payload[:20]):x}\r\n".encode("ascii")
            + payload[:20]
            + b"\r\n"
            + f"{len(payload[20:]):x}\r\n".encode("ascii")
            + payload[20:]
            + b"\r\n0\r\n\r\n"
        )
        conn = http.client.HTTPConnection(proxy.bind_host, proxy.port, timeout=10)
        try:
            conn.putrequest("POST", "/v1/messages")
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Transfer-Encoding", "chunked")
            conn.endheaders()
            conn.send(chunked)
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 200)
        finally:
            conn.close()
        self.assertEqual(len(model_up.requests), 1)
        self.assertEqual(model_up.requests[0]["body"], payload)


class Round2AdversarialFixTests(unittest.TestCase):
    """Red-first tests covering every round-2 PR #124 review item and missing mutation check."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.mp = _load_proxy()

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.secret = _fake_secret("r2-model-key")
        self.cred_path = self.root / "model.key"
        self.cred_path.write_text(self.secret + "\n", encoding="utf-8")
        os.chmod(self.cred_path, 0o600)
        self.prices = self.mp.PriceSnapshot.from_dict(_default_registration_prices())
        self.reg_model = "syn-model-v1"

    def _make_gate(
        self,
        *,
        budget_line: str = "B-01",
        decision_fn: Any = None,
    ) -> Any:
        gate = _SpyGate(decision_fn=decision_fn)
        gate.budget_line = budget_line
        return gate

    def _start_r2_proxy(
        self,
        upstream: _FakeUpstream,
        *,
        gate: Any = None,
        bound_context: Any = None,
        expected_model_version: str | None = None,
    ) -> Any:
        ctx = bound_context if bound_context is not None else _arm_context(self.mp)
        resolved_gate = gate if gate is not None else self._make_gate(budget_line=ctx.budget_line)
        cfg = self.mp.MeteringProxyConfig(
            model_endpoint=f"{upstream.base_url}/v1/messages",
            network_allowlist=(f"127.0.0.1:{upstream.port}",),
            prices=self.prices,
            profile_max_output_tokens=32_000,
            bound_context=ctx,
            dispatch_gate=resolved_gate,
            expected_model_version=(
                self.reg_model if expected_model_version is None else expected_model_version
            ),
            allowed_request_body_keys=_TEST_BODY_KEYS,
            allowed_request_headers=_TEST_REQ_HEADERS,
            credential_file=self.cred_path,
        )
        proxy = self.mp.MeteringProxyServer(cfg)
        proxy.start()
        self.addCleanup(proxy.close)
        return proxy

    def _post(self, proxy: Any, body: bytes) -> tuple[int, bytes]:
        conn = http.client.HTTPConnection(proxy.bind_host, proxy.port, timeout=10)
        try:
            conn.request(
                "POST",
                "/v1/messages",
                body=body,
                headers={"Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def test_124_1_dispatch_gate_mandatory_budget_line_checked_and_exception_refuses_zero_outbound(
        self,
    ) -> None:
        up = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"model": self.reg_model, "usage": {"input_tokens": 10, "output_tokens": 5}}
            )
        )
        self.addCleanup(up.close)

        # Omitting dispatch_gate MUST fail (no None default).
        with self.assertRaises((TypeError, ValueError)):
            cfg_omit = self.mp.MeteringProxyConfig(
                model_endpoint=f"{up.base_url}/v1/messages",
                network_allowlist=(f"127.0.0.1:{up.port}",),
                prices=self.prices,
                profile_max_output_tokens=32_000,
                bound_context=_arm_context(self.mp),
                credential_file=self.cred_path,
            )
            self.mp.MeteringProxyServer(cfg_omit)

        # Explicit dispatch_gate=None MUST be refused.
        with self.assertRaises(ValueError):
            self.mp.MeteringProxyServer(
                self.mp.MeteringProxyConfig(
                    model_endpoint=f"{up.base_url}/v1/messages",
                    network_allowlist=(f"127.0.0.1:{up.port}",),
                    prices=self.prices,
                    profile_max_output_tokens=32_000,
                    bound_context=_arm_context(self.mp),
                    dispatch_gate=None,
                    expected_model_version=self.reg_model,
                    allowed_request_body_keys=_TEST_BODY_KEYS,
                    allowed_request_headers=_TEST_REQ_HEADERS,
                    credential_file=self.cred_path,
                )
            )

        # Budget-line mismatch between gate and bound_context MUST be refused at startup.
        wrong_gate = self._make_gate(budget_line="B-06")
        with self.assertRaises(ValueError):
            self._start_r2_proxy(up, gate=wrong_gate, bound_context=_arm_context(self.mp, budget_line="B-01"))

        # Gate raising an exception MUST refuse dispatch with zero upstream calls.
        def exploding(_ctx: Any, _idx: int) -> Any:
            raise RuntimeError("ledger crashed")

        proxy = self._start_r2_proxy(up, gate=self._make_gate(decision_fn=exploding))
        st, _ = self._post(
            proxy, json.dumps({"model": self.reg_model, "max_tokens": 100}).encode("utf-8")
        )
        self.assertGreaterEqual(st, 500)
        self.assertEqual(len(up.requests), 0)

    def test_124_2_request_model_must_match_registered_version_byte_for_byte(self) -> None:
        up = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"model": self.reg_model, "usage": {"input_tokens": 10, "output_tokens": 5}}
            )
        )
        self.addCleanup(up.close)
        proxy = self._start_r2_proxy(up)

        # Reject wrong model, whitespace-padded model, missing model, and non-string model (zero outbound).
        bad_bodies = [
            json.dumps({"model": "expensive-model-v9", "max_tokens": 100}).encode("utf-8"),
            json.dumps({"model": f" {self.reg_model}", "max_tokens": 100}).encode("utf-8"),
            json.dumps({"max_tokens": 100}).encode("utf-8"),
            json.dumps({"model": 123, "max_tokens": 100}).encode("utf-8"),
        ]
        for body in bad_bodies:
            st, _ = self._post(proxy, body)
            self.assertTrue(400 <= st < 500, f"expected 4xx for {body!r}, got {st}")
        self.assertEqual(len(up.requests), 0)
        self.assertEqual(proxy.arm_state().request_model_mismatch_requests, len(bad_bodies))

        # Exact byte-for-byte match is forwarded.
        st_ok, _ = self._post(
            proxy, json.dumps({"model": self.reg_model, "max_tokens": 100}).encode("utf-8")
        )
        self.assertEqual(st_ok, 200)
        self.assertEqual(len(up.requests), 1)

    def test_124_3_sse_message_delta_without_message_stop_settles_complete_and_escalates(
        self,
    ) -> None:
        stream = (
            b"event: message_start\n"
            b'data: {"type":"message_start","message":{"model":"syn-model-v1","usage":'
            b'{"input_tokens":1000,"output_tokens":1}}}\n\n'
            b"event: message_delta\n"
            b'data: {"type":"message_delta","usage":{"output_tokens":200}}\n\n'
        )

        def sse_no_stop(handler: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            handler.send_response(200)
            handler.send_header("Content-Type", "text/event-stream")
            handler.send_header("Content-Length", str(len(stream)))
            handler.end_headers()
            handler.wfile.write(stream)

        up = _FakeUpstream(sse_no_stop)
        self.addCleanup(up.close)
        gate = self._make_gate()
        proxy = self._start_r2_proxy(up, gate=gate)
        st, _ = self._post(
            proxy, json.dumps({"model": self.reg_model, "stream": True, "max_tokens": 500}).encode("utf-8")
        )
        self.assertEqual(st, 200)
        arm = proxy.arm_state()
        self.assertEqual(arm.usage_incomplete_requests, 0)
        self.assertEqual(arm.input_tokens, 1000)
        self.assertEqual(arm.output_tokens, 200)
        self.assertEqual(arm.cost_usd_micros, 4000)
        self.assertEqual(gate.after_calls[-1]["settled_by"], "usage")
        self.assertEqual(gate.after_calls[-1]["terminal_reason"], "completed")
        self.assertEqual(arm.sse_missing_message_stop_requests, 1)
        self.assertTrue(
            any(e.get("reason") == "sse_missing_message_stop" for e in arm.escalations)
        )

    def test_124_4_bare_cache_creation_input_tokens_billed_at_max_member_price_and_flagged_unclassified(
        self,
    ) -> None:
        # 1) Direct settlement: bare cache_creation_input_tokens = 1_000_000 (no 5m/1h breakdown).
        # Max member price is 4_000_000 micros/MTok (cache_write_1h).
        res_bare = self.mp.settle_response(
            self.prices,
            status=200,
            usage={
                "input_tokens": 0,
                "output_tokens": 0,
                "cache_creation_input_tokens": 1_000_000,
            },
            reserve_u=10_000_000,
        )
        self.assertFalse(res_bare.usage_incomplete)
        self.assertEqual(res_bare.settled_by, "usage")
        self.assertEqual(res_bare.settled, 4_000_000)
        self.assertEqual(res_bare.counts_layer3, 4_000_000)
        self.assertIn("cache_creation_input_tokens", res_bare.unpriced_token_fields)

        # 1b) Direct PriceSnapshot(...) construction (without from_dict) gets the same default inclusion!
        direct_prices = self.mp.PriceSnapshot(
            p_in=2_000_000,
            p_out=10_000_000,
            other=(
                self.mp.PriceCategory("cache_creation.ephemeral_5m_input_tokens", "input", 2_500_000, "cache_write_5m"),
                self.mp.PriceCategory("cache_creation.ephemeral_1h_input_tokens", "input", 4_000_000, "cache_write_1h"),
            ),
        )
        res_direct = self.mp.settle_response(
            direct_prices,
            status=200,
            usage={"input_tokens": 0, "output_tokens": 0, "cache_creation_input_tokens": 1_000_000},
            reserve_u=10_000_000,
        )
        self.assertEqual(res_direct.settled, 4_000_000)
        self.assertIn("cache_creation_input_tokens", res_direct.unpriced_token_fields)

        # 2) Partial breakdown: 1_000_000 total, 400_000 @ 5m (2.5M) -> residual 600_000 @ max 4M.
        # Expected: 400k*2.5 + 600k*4.0 = 1_000_000 + 2_400_000 = 3_400_000 micros.
        res_partial = self.mp.settle_response(
            self.prices,
            status=200,
            usage={
                "input_tokens": 0,
                "output_tokens": 0,
                "cache_creation_input_tokens": 1_000_000,
                "cache_creation": {"ephemeral_5m_input_tokens": 400_000},
            },
            reserve_u=10_000_000,
        )
        self.assertEqual(res_partial.settled, 3_400_000)
        self.assertIn("cache_creation_input_tokens", res_partial.unpriced_token_fields)

        # 3) SSE with bare cache_creation_input_tokens behaves identically to JSON!
        sse_bare = (
            b"event: message_start\n"
            b'data: {"type":"message_start","message":{"model":"syn-model-v1","usage":'
            b'{"input_tokens":0,"cache_creation_input_tokens":1000000}}}\n\n'
            b"event: message_delta\n"
            b'data: {"type":"message_delta","usage":{"output_tokens":0}}\n\n'
            b'event: message_stop\ndata: {"type":"message_stop"}\n\n'
        )

        def sse_handler(handler: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            handler.send_response(200)
            handler.send_header("Content-Type", "text/event-stream")
            handler.send_header("Content-Length", str(len(sse_bare)))
            handler.end_headers()
            handler.wfile.write(sse_bare)

        up = _FakeUpstream(sse_handler)
        self.addCleanup(up.close)
        proxy = self._start_r2_proxy(up)
        st, _ = self._post(
            proxy, json.dumps({"model": self.reg_model, "stream": True, "max_tokens": 100}).encode("utf-8")
        )
        self.assertEqual(st, 200)
        arm = proxy.arm_state()
        self.assertEqual(arm.cost_usd_micros, 4_000_000)
        self.assertEqual(arm.unclassified_usage_requests, 1)

    def test_124_5_sse_monotonic_max_anomaly_counting_and_5000_digit_number_recovery(
        self,
    ) -> None:
        big_num = "9" * 5_000
        # 1) Second message_start smaller, decreasing message_delta, delta after stop, larger input in delta!
        tricky_sse = (
            b"event: message_start\n"
            b'data: {"type":"message_start","message":{"model":"syn-model-v1","usage":'
            b'{"input_tokens":1000,"output_tokens":1}}}\n\n'
            b"event: message_start\n"
            b'data: {"type":"message_start","message":{"model":"syn-model-v1","usage":'
            b'{"input_tokens":100,"output_tokens":1}}}\n\n'
            b"event: message_delta\n"
            b'data: {"type":"message_delta","usage":{"input_tokens":2000,"output_tokens":500}}\n\n'
            b"event: message_delta\n"
            b'data: {"type":"message_delta","usage":{"output_tokens":100}}\n\n'
            b'event: message_stop\ndata: {"type":"message_stop"}\n\n'
            b"event: message_delta\n"
            b'data: {"type":"message_delta","usage":{"output_tokens":800}}\n\n'
        )
        # 2) Corrupted JSON in a usage-bearing event after an earlier small delta -> MUST be usage_incomplete!
        corrupt_sse = (
            b"event: message_start\n"
            b'data: {"type":"message_start","message":{"model":"syn-model-v1","usage":'
            b'{"input_tokens":100}}}\n\n'
            b"event: message_delta\n"
            b'data: {"type":"message_delta","usage":{"output_tokens":10}}\n\n'
            b"event: message_delta\n"
            b'data: {"type":"message_delta","usage":{"output_tokens":BROKEN\n\n'
            b'event: message_stop\ndata: {"type":"message_stop"}\n\n'
        )
        # 3) 5,000-digit integer in SSE event -> MUST NOT throw; settles usage_incomplete; next request succeeds!
        giant_sse = (
            b"event: message_start\n"
            + f'data: {{"type":"message_start","message":{{"model":"syn-model-v1","usage":{{"input_tokens":{big_num}}}}}}}\n\n'.encode("ascii")
            + b"event: message_delta\n"
            b'data: {"type":"message_delta","usage":{"output_tokens":10}}\n\n'
            b'event: message_stop\ndata: {"type":"message_stop"}\n\n'
        )
        # 4) Normal JSON response right after the 5,000-digit response MUST still work!
        ok_json = json.dumps(
            {"model": self.reg_model, "usage": {"input_tokens": 50, "output_tokens": 25}}
        ).encode("utf-8")

        seq = [
            ("text/event-stream", tricky_sse),
            ("text/event-stream", corrupt_sse),
            ("text/event-stream", giant_sse),
            ("application/json", ok_json),
        ]

        def seq_handler(handler: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            ctype, payload = seq.pop(0)
            handler.send_response(200)
            handler.send_header("Content-Type", ctype)
            handler.send_header("Content-Length", str(len(payload)))
            handler.end_headers()
            handler.wfile.write(payload)

        up = _FakeUpstream(seq_handler)
        self.addCleanup(up.close)
        proxy = self._start_r2_proxy(up)
        req_body = json.dumps({"model": self.reg_model, "max_tokens": 100}).encode("utf-8")

        # Req 1: max per field -> input=2000, output=800; all anomaly counters & escalations recorded!
        self.assertEqual(self._post(proxy, req_body)[0], 200)
        arm = proxy.arm_state()
        self.assertEqual(arm.input_tokens, 2000)
        self.assertEqual(arm.output_tokens, 800)
        self.assertEqual(arm.usage_incomplete_requests, 0)
        reasons = {e.get("reason") for e in arm.escalations}
        self.assertIn("sse_duplicate_message_start", reasons)
        self.assertIn("sse_decreasing_usage", reasons)
        self.assertIn("sse_delta_after_stop", reasons)
        self.assertIn("sse_input_usage_mismatch", reasons)

        # Req 2: corrupt usage event -> usage_incomplete (NOT small earlier 10 output_tokens!).
        self.assertEqual(self._post(proxy, req_body)[0], 200)
        self.assertEqual(proxy.arm_state().usage_incomplete_requests, 1)
        self.assertEqual(proxy.arm_state().output_tokens, 800)

        # Req 3: 5,000-digit integer -> no crash, settled usage_incomplete.
        self.assertEqual(self._post(proxy, req_body)[0], 200)
        self.assertEqual(proxy.arm_state().usage_incomplete_requests, 2)

        # Req 4: next request after 5,000-digit number succeeds normally!
        self.assertEqual(self._post(proxy, req_body)[0], 200)
        self.assertEqual(proxy.arm_state().input_tokens, 2050)
        self.assertEqual(proxy.arm_state().output_tokens, 825)

    def test_124_6_non_tokens_positive_unpriced_usage_fields_counted_unclassified(self) -> None:
        res = self.mp.settle_response(
            self.prices,
            status=200,
            usage={
                "input_tokens": 100,
                "output_tokens": 50,
                "server_tool_use": {"web_search_requests": 2, "zero_counter": 0},
            },
            reserve_u=100_000,
        )
        self.assertIn("server_tool_use.web_search_requests", res.unpriced_token_fields)
        self.assertNotIn("server_tool_use.zero_counter", res.unpriced_token_fields)

    def test_124_7_response_model_mismatch_counted_and_escalated(self) -> None:
        up = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"model": "wrong-upstream-model", "usage": {"input_tokens": 10, "output_tokens": 5}}
            )
        )
        self.addCleanup(up.close)
        proxy = self._start_r2_proxy(up)
        st, _ = self._post(
            proxy, json.dumps({"model": self.reg_model, "max_tokens": 100}).encode("utf-8")
        )
        self.assertEqual(st, 200)
        arm = proxy.arm_state()
        self.assertEqual(arm.response_model_mismatch_requests, 1)
        self.assertTrue(
            any(e.get("reason") == "response_model_mismatch" for e in arm.escalations)
        )

    def test_124_missing_truncated_valid_json_with_short_content_length_settles_reserve(
        self,
    ) -> None:
        # Upstream sends a COMPLETE parseable JSON body, but declares Content-Length: 500
        # and closes early so stream_complete=False. Kills mutating `elif stream_complete:`!
        valid_json = json.dumps(
            {"model": self.reg_model, "usage": {"input_tokens": 100, "output_tokens": 50}}
        ).encode("utf-8")

        def short_json_handler(handler: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(valid_json) + 400))
            handler.end_headers()
            handler.wfile.write(valid_json)
            handler.wfile.flush()
            handler.close_connection = True

        up = _FakeUpstream(short_json_handler)
        self.addCleanup(up.close)
        gate = self._make_gate()
        proxy = self._start_r2_proxy(up, gate=gate)
        req_body = json.dumps({"model": self.reg_model, "max_tokens": 100}).encode("utf-8")
        expected_u = self.mp.compute_general_reserve(
            self.prices, len(req_body), 100, 32_000, margin_bytes=4_096
        )
        self._post(proxy, req_body)
        arm = proxy.arm_state()
        self.assertEqual(arm.usage_incomplete_requests, 1)
        self.assertEqual(arm.cost_usd_micros, 0)
        self.assertEqual(arm.reserve_settled_usd_micros, expected_u)
        self.assertEqual(gate.after_calls[-1]["settled_by"], "reserve")
        self.assertEqual(gate.after_calls[-1]["terminal_reason"], "usage_incomplete")


class FollowUpHardeningProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mp = _load_proxy()
        cls.prices = cls.mp.PriceSnapshot.from_dict(_default_registration_prices())
        cls.reg_model = "syn-model-v1"
        cls.default_body_keys = ("model", "max_tokens", "messages", "stream", "tools")
        cls.default_req_headers = ("content-type", "accept", "user-agent", "x-api-version")

    def _make_gate(self, *, budget_line: str = "B-01", before_fn: Any = None) -> Any:
        mp = self.mp

        class _Gate:
            def __init__(self) -> None:
                self.budget_line = budget_line
                self.before_calls: list[Any] = []
                self.after_calls: list[dict[str, Any]] = []

            def before_forward(self, ctx: Any) -> Any:
                self.before_calls.append(ctx)
                if before_fn is not None:
                    return before_fn(ctx)
                return mp.PreForwardDecision(allowed=True, token=f"tok-{len(self.before_calls)}")

            def after_settle(self, ctx: Any, token: Any, **kwargs: Any) -> None:
                self.after_calls.append({"ctx": ctx, "token": token, **kwargs})

        return _Gate()

    def _bound_ctx(self) -> Any:
        return self.mp.BoundDispatchContext(
            budget_line="B-01",
            registration_id="reg-g0-01",
            preimage=self.mp.ArmRunPreimage("reg-g0-01", "c-h", "Mem-Min", None, 0, 0),
            part="main",
            attempt_no=0,
            c_cap_usd_micros=5_000_000,
        )

    def _start_h_proxy(
        self,
        upstream: _FakeUpstream,
        *,
        gate: Any = None,
        bound_ctx: Any = None,
        allowed_body_keys: Any = None,
        allowed_req_headers: Any = None,
        allowed_tool_types: tuple[str, ...] = (),
        expected_model_version: str | None = None,
        prices: Any = None,
    ) -> Any:
        if gate is None:
            gate = self._make_gate()
        if bound_ctx is None:
            bound_ctx = self._bound_ctx()
        cfg = self.mp.MeteringProxyConfig(
            model_endpoint=f"http://{upstream.host}:{upstream.port}/v1/messages",
            network_allowlist=(f"{upstream.host}:{upstream.port}",),
            prices=prices or self.prices,
            profile_max_output_tokens=32_000,
            bound_context=bound_ctx,
            dispatch_gate=gate,
            expected_model_version=(
                self.reg_model if expected_model_version is None else expected_model_version
            ),
            allowed_request_body_keys=(
                self.default_body_keys if allowed_body_keys is None else allowed_body_keys
            ),
            allowed_request_headers=(
                self.default_req_headers if allowed_req_headers is None else allowed_req_headers
            ),
            allowed_tool_types=allowed_tool_types,
            bind_host="127.0.0.1",
            bind_port=0,
        )
        proxy = self.mp.MeteringProxyServer(cfg)
        proxy.start()
        self.addCleanup(proxy.close)
        return proxy

    def _raw_post(
        self,
        proxy: Any,
        body: bytes,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=5)
        try:
            headers = {"Content-Type": "application/json", "Accept": "application/json"}
            if extra_headers:
                headers.update(extra_headers)
            conn.request("POST", "/v1/messages", body=body, headers=headers)
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def test_h_allowlist_request_body_keys_mandatory_and_enforced_normal_and_canary(self) -> None:
        up = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"model": self.reg_model, "usage": {"input_tokens": 10, "output_tokens": 5}}
            )
        )
        self.addCleanup(up.close)
        gate = self._make_gate()

        # 1) Missing allowed_request_body_keys -> TypeError!
        with self.assertRaises(TypeError):
            self.mp.MeteringProxyConfig(
                model_endpoint=f"http://{up.host}:{up.port}/v1/messages",
                network_allowlist=(f"{up.host}:{up.port}",),
                prices=self.prices,
                profile_max_output_tokens=32_000,
                bound_context=self._bound_ctx(),
                dispatch_gate=gate,
                expected_model_version=self.reg_model,
                allowed_request_headers=self.default_req_headers,
            )

        # 2) Omitting model or max_tokens from allowed_request_body_keys -> ValueError!
        for bad_keys in (("model",), ("max_tokens",), ()):
            with self.assertRaises(ValueError):
                self._start_h_proxy(up, gate=gate, allowed_body_keys=bad_keys)

        # 3) Normal path: disallowed pricing-tier key refused 400, 0 outbound, 0 gate calls, counted!
        proxy = self._start_h_proxy(up, gate=gate)
        bad_body = json.dumps(
            {"model": self.reg_model, "max_tokens": 100, "service_tier": "priority"}
        ).encode("utf-8")
        st, _ = self._raw_post(proxy, bad_body)
        self.assertEqual(st, 400)
        self.assertEqual(len(up.requests), 0)
        self.assertEqual(len(gate.before_calls), 0)
        self.assertEqual(proxy.arm_state().disallowed_request_key_requests, 1)
        self.assertTrue(
            any(e.get("reason") == "request_disallowed_body_key" for e in proxy.arm_state().escalations)
        )

        # 4) Allowed body forwarded BYTE-FOR-BYTE untouched (preserving custom spacing)!
        raw_ok = b'{  "model" : "syn-model-v1" ,  "max_tokens" : 64  }'
        st_ok, _ = self._raw_post(proxy, raw_ok)
        self.assertEqual(st_ok, 200)
        self.assertEqual(len(up.requests), 1)
        self.assertEqual(up.requests[0]["body"], raw_ok)

        # 5) Canary path ALSO enforces allowed_request_body_keys BEFORE gate with 0 outbound!
        canary_gate = self._make_gate()
        canary_ctx = self.mp.BoundDispatchContext(
            budget_line="B-01",
            registration_id="reg-g0-01",
            preimage=self.mp.CallUnitPreimage("B-01", "reg-g0-01", "canary", "c-allow-01", 0),
            part="canary",
            attempt_no=0,
        )
        canary_proxy = self._start_h_proxy(up, gate=canary_gate, bound_ctx=canary_ctx)
        canary_bad_body = json.dumps(
            {"model": self.reg_model, "max_tokens": 2000, "service_tier": "priority"}
        ).encode("utf-8")
        st_c_bad, _ = self._raw_post(canary_proxy, canary_bad_body)
        self.assertEqual(st_c_bad, 400)
        self.assertEqual(len(up.requests), 1)
        self.assertEqual(len(canary_gate.before_calls), 0)
        self.assertEqual(canary_proxy.arm_state().disallowed_request_key_requests, 1)

    def test_h_allowlist_tools_types_custom_default_and_explicit_extra(self) -> None:
        up = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"model": self.reg_model, "usage": {"input_tokens": 10, "output_tokens": 5}}
            )
        )
        self.addCleanup(up.close)
        gate = self._make_gate()
        proxy = self._start_h_proxy(up, gate=gate)

        # Tools with omitted type or type=="custom" are allowed.
        ok_tools = json.dumps(
            {
                "model": self.reg_model,
                "max_tokens": 50,
                "tools": [{"name": "fn1"}, {"name": "fn2", "type": "custom"}],
            }
        ).encode("utf-8")
        self.assertEqual(self._raw_post(proxy, ok_tools)[0], 200)
        self.assertEqual(len(up.requests), 1)

        # Non-custom tool type refused 400 with 0 outbound and 0 gate calls unless explicitly listed!
        bad_tool = json.dumps(
            {
                "model": self.reg_model,
                "max_tokens": 50,
                "tools": [{"name": "search", "type": "web_search_v1"}],
            }
        ).encode("utf-8")
        self.assertEqual(self._raw_post(proxy, bad_tool)[0], 400)
        self.assertEqual(len(up.requests), 1)
        self.assertEqual(len(gate.before_calls), 1)
        self.assertEqual(proxy.arm_state().disallowed_tool_type_requests, 1)

        # Explicitly listing that tool type allows it cleanly!
        proxy_extra = self._start_h_proxy(
            up, gate=self._make_gate(), allowed_tool_types=("web_search_v1",)
        )
        self.assertEqual(self._raw_post(proxy_extra, bad_tool)[0], 200)
        self.assertEqual(len(up.requests), 2)

    def test_h_allowlist_request_headers_mandatory_and_blocks_disallowed_headers(self) -> None:
        up = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"model": self.reg_model, "usage": {"input_tokens": 10, "output_tokens": 5}}
            )
        )
        self.addCleanup(up.close)
        gate = self._make_gate()

        # Missing allowed_request_headers -> TypeError!
        with self.assertRaises(TypeError):
            self.mp.MeteringProxyConfig(
                model_endpoint=f"http://{up.host}:{up.port}/v1/messages",
                network_allowlist=(f"{up.host}:{up.port}",),
                prices=self.prices,
                profile_max_output_tokens=32_000,
                bound_context=self._bound_ctx(),
                dispatch_gate=gate,
                expected_model_version=self.reg_model,
                allowed_request_body_keys=self.default_body_keys,
            )

        # Putting auth or reserved headers in allowed_request_headers -> ValueError!
        for bad_hdrs in (("authorization",), ("x-api-key",), ("x-rsia-arm-run-id",)):
            with self.assertRaises(ValueError):
                self._start_h_proxy(up, gate=gate, allowed_req_headers=bad_hdrs)

        proxy = self._start_h_proxy(up, gate=gate)
        req_body = json.dumps({"model": self.reg_model, "max_tokens": 50}).encode("utf-8")

        # Disallowed pricing-beta header -> 400, 0 outbound, 0 gate calls, counted & escalated!
        st_bad, _ = self._raw_post(proxy, req_body, extra_headers={"X-Pricing-Beta": "fast-mode"})
        self.assertEqual(st_bad, 400)
        self.assertEqual(len(up.requests), 0)
        self.assertEqual(len(gate.before_calls), 0)
        self.assertEqual(proxy.arm_state().disallowed_request_header_requests, 1)
        self.assertTrue(
            any(e.get("reason") == "request_disallowed_header" for e in proxy.arm_state().escalations)
        )

        # Canary path ALSO blocks disallowed header BEFORE gate (valid canary payload max_tokens=2000)!
        canary_gate = self._make_gate()
        canary_ctx = self.mp.BoundDispatchContext(
            budget_line="B-01",
            registration_id="reg-g0-01",
            preimage=self.mp.CallUnitPreimage("B-01", "reg-g0-01", "canary", "c-hdr-01", 0),
            part="canary",
            attempt_no=0,
        )
        canary_proxy = self._start_h_proxy(up, gate=canary_gate, bound_ctx=canary_ctx)
        canary_req_body = json.dumps({"model": self.reg_model, "max_tokens": 2000}).encode("utf-8")
        st_ch, body_ch = self._raw_post(
            canary_proxy, canary_req_body, extra_headers={"X-Pricing-Beta": "fast-mode"}
        )
        self.assertEqual(st_ch, 400)
        self.assertIn(b"request_disallowed_header", body_ch)
        self.assertEqual(len(up.requests), 0)
        self.assertEqual(len(canary_gate.before_calls), 0)
        self.assertFalse(canary_proxy.arm_state().canary_oversize)
        self.assertEqual(canary_proxy.arm_state().disallowed_request_header_requests, 1)
        self.assertTrue(
            any(
                e.get("reason") == "request_disallowed_header"
                for e in canary_proxy.arm_state().escalations
            )
        )

        # Explicitly allowed header forwarded cleanly, and Accept-Encoding is ALWAYS forced to identity!
        st_ok, _ = self._raw_post(
            proxy,
            req_body,
            extra_headers={"X-Api-Version": "2025-01-01", "Accept-Encoding": "gzip, br"},
        )
        self.assertEqual(st_ok, 200)
        self.assertEqual(up.requests[0]["headers"].get("x-api-version"), "2025-01-01")
        self.assertEqual(up.requests[0]["headers"].get("accept-encoding"), "identity")
        # Direct check on _forward_headers so Accept-Encoding: identity is explicitly injected
        # by the proxy itself rather than relying on http.client defaults!
        fake_h = type(
            "_H",
            (),
            {"headers": {"Content-Type": "application/json", "Accept-Encoding": "gzip, br"}},
        )()
        fwd_h = proxy._forward_headers(fake_h, inject_credential=True)
        self.assertEqual(fwd_h.get("Accept-Encoding"), "identity")

        # Constructor MUST refuse accept-encoding in allowed_request_headers!
        with self.assertRaises(ValueError):
            self._start_h_proxy(up, allowed_req_headers=("content-type", "accept-encoding"))
        with self.assertRaises(ValueError):
            self._start_h_proxy(up, allowed_req_headers=("content-type", "Accept-Encoding"))

    def test_h_item4_post_gate_5000_digit_content_length_and_exception_settle_no_response(
        self,
    ) -> None:
        # Upstream returns a 5,000-digit Content-Length header on call 1, then normal JSON on call 2!
        giant_cl = "9" * 5_000
        call_n = [0]

        def handler(h: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            call_n[0] += 1
            if call_n[0] == 1:
                raw = (
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {giant_cl}\r\nConnection: close\r\n\r\n{{}}"
                ).encode("ascii")
                h.wfile.write(raw)
                h.wfile.flush()
                h.close_connection = True
                return
            _send_json_response(
                h, 200, {"model": self.reg_model, "usage": {"input_tokens": 40, "output_tokens": 20}}
            )

        up = _FakeUpstream(handler)
        self.addCleanup(up.close)
        gate = self._make_gate()
        proxy = self._start_h_proxy(up, gate=gate)
        req_body = json.dumps({"model": self.reg_model, "max_tokens": 100}).encode("utf-8")

        # Call 1 MUST handle 5,000-digit Content-Length safely across Python 3.12.x security
        # patch levels (200 usage_incomplete or 502 no_response): settled exactly once at full
        # reserve_u, arm never wedged in 409, and subsequent requests succeed!
        st1, _ = self._raw_post(proxy, req_body)
        self.assertIn(st1, (200, 502))
        self.assertEqual(len(gate.after_calls), 1)
        self.assertEqual(gate.after_calls[0]["settled_by"], "reserve")
        self.assertEqual(gate.after_calls[0]["settled_usd_micros"], gate.before_calls[0].reserve_u)
        self.assertIn(gate.after_calls[0]["terminal_reason"], ("usage_incomplete", "no_response"))

        # Call 2 succeeds normally (arm is NOT wedged in 409)!
        st2, _ = self._raw_post(proxy, req_body)
        self.assertEqual(st2, 200)
        self.assertEqual(len(gate.after_calls), 2)
        self.assertEqual(gate.after_calls[1]["settled_by"], "usage")

        # Unexpected exception after gate.before_forward also falls back to reserve/no_response!
        gate2 = self._make_gate()
        proxy2 = self._start_h_proxy(up, gate=gate2)
        with mock.patch.object(proxy2, "_open_connection", side_effect=RuntimeError("boom")):
            st3, _ = self._raw_post(proxy2, req_body)
        self.assertEqual(st3, 502)
        self.assertEqual(len(gate2.after_calls), 1)
        self.assertEqual(gate2.after_calls[0]["settled_by"], "reserve")
        self.assertEqual(gate2.after_calls[0]["terminal_reason"], "no_response")

    def test_h_item8_aggregate_subsets_merges_on_top_of_defaults_unless_explicitly_excluded(
        self,
    ) -> None:
        # 1) Explicit aggregate_subsets=() STILL keeps default cache_creation_input_tokens!
        d_empty = _default_registration_prices()
        d_empty["aggregate_subsets"] = {}
        p_empty = self.mp.PriceSnapshot.from_dict(d_empty)
        res = self.mp.settle_response(
            p_empty,
            status=200,
            usage={"input_tokens": 0, "output_tokens": 0, "cache_creation_input_tokens": 1_000_000},
            reserve_u=10_000_000,
        )
        self.assertEqual(res.settled, 4_000_000)
        self.assertIn("cache_creation_input_tokens", res.unpriced_token_fields)

        # 2) Direct PriceSnapshot(..., aggregate_subsets=...) merges on top of defaults!
        p_custom = self.mp.PriceSnapshot(
            p_in=2_000_000,
            p_out=10_000_000,
            other=(
                self.mp.PriceCategory("cache_creation.ephemeral_5m_input_tokens", "input", 2_500_000, "cache_write_5m"),
                self.mp.PriceCategory("cache_creation.ephemeral_1h_input_tokens", "input", 4_000_000, "cache_write_1h"),
                self.mp.PriceCategory("cache_read_input_tokens", "input", 200_000, "cache_read"),
            ),
            aggregate_subsets=(("custom_read_total", ("cache_read_input_tokens",)),),
        )
        res2 = self.mp.settle_response(
            p_custom,
            status=200,
            usage={
                "input_tokens": 0,
                "output_tokens": 0,
                "cache_creation_input_tokens": 1_000_000,
                "custom_read_total": 1_000_000,
            },
            reserve_u=10_000_000,
        )
        self.assertEqual(res2.settled, 4_200_000)

        # 3) Explicit exclude_default_aggregates removes the default aggregate cleanly!
        p_excl = self.mp.PriceSnapshot(
            p_in=2_000_000,
            p_out=10_000_000,
            other=(
                self.mp.PriceCategory("cache_creation.ephemeral_5m_input_tokens", "input", 2_500_000, "cache_write_5m"),
                self.mp.PriceCategory("cache_creation.ephemeral_1h_input_tokens", "input", 4_000_000, "cache_write_1h"),
            ),
            exclude_default_aggregates=("cache_creation_input_tokens",),
        )
        self.assertEqual(p_excl.aggregate_subsets, ())

    def test_h_proxy_7_missing_mutation_killers(self) -> None:
        up = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"model": self.reg_model, "usage": {"input_tokens": 10, "output_tokens": 5}}
            )
        )
        self.addCleanup(up.close)
        ok_req = json.dumps({"model": self.reg_model, "max_tokens": 50}).encode("utf-8")

        # 1) Gate returning invalid non-PreForwardDecision value -> 503, 0 outbound, AND escalated!
        bad_gate = self._make_gate(before_fn=lambda _ctx: "invalid-decision")
        p_bad_gate = self._start_h_proxy(up, gate=bad_gate)
        st_bg, _ = self._raw_post(p_bad_gate, ok_req)
        self.assertEqual(st_bg, 503)
        self.assertEqual(len(up.requests), 0)
        self.assertTrue(
            any(
                e.get("reason") == "dispatch_gate_invalid_decision"
                for e in p_bad_gate.arm_state().escalations
            )
        )

        # 2) Canary path checks model version strictly (wrong model -> 400, 0 outbound)!
        canary_ctx = self.mp.BoundDispatchContext(
            budget_line="B-01",
            registration_id="reg-g0-01",
            preimage=self.mp.CallUnitPreimage("B-01", "reg-g0-01", "canary", "c-model-01", 0),
            part="canary",
            attempt_no=0,
        )
        p_canary = self._start_h_proxy(up, bound_ctx=canary_ctx)
        wrong_model_req = json.dumps(
            {"model": "wrong-expensive-model", "max_tokens": 2000}
        ).encode("utf-8")
        st_cm, _ = self._raw_post(p_canary, wrong_model_req)
        self.assertEqual(st_cm, 400)
        self.assertEqual(len(up.requests), 0)
        self.assertEqual(p_canary.arm_state().request_model_mismatch_requests, 1)

        # 3) Duplicate keys in request body -> 400 invalid_request_body, 0 outbound!
        # Put the valid model SECOND so a broken parser using dict() would falsely accept 200!
        p_dup = self._start_h_proxy(up)
        dup_body = b'{"model":"evil-model","model":"syn-model-v1","max_tokens":50}'
        st_dup, body_dup = self._raw_post(p_dup, dup_body)
        self.assertEqual(st_dup, 400)
        self.assertIn(b"invalid_request_body", body_dup)
        self.assertEqual(len(up.requests), 0)

        # 4) Decreasing SSE usage increments arm.sse_decreasing_usage_requests explicitly!
        dec_sse = (
            b'event: message_start\ndata: {"type":"message_start","message":{"model":"syn-model-v1","usage":{"input_tokens":100}}}\n\n'
            b'event: message_delta\ndata: {"type":"message_delta","usage":{"output_tokens":50}}\n\n'
            b'event: message_delta\ndata: {"type":"message_delta","usage":{"output_tokens":10}}\n\n'
            b'event: message_stop\ndata: {"type":"message_stop"}\n\n'
        )
        # 6) Trailing unterminated usage SSE fragment (no trailing \n\n) -> usage_incomplete!
        trailing_sse = (
            b'event: message_start\ndata: {"type":"message_start","message":{"model":"syn-model-v1","usage":{"input_tokens":100}}}\n\n'
            b'event: message_delta\ndata: {"type":"message_delta","usage":{"output_tokens":50}}\n\n'
            b'event: message_delta\ndata: {"type":"message_delta","usage":{"output_tokens":99'
        )
        sse_payloads = [dec_sse, trailing_sse]

        def sse_h(h: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            raw = sse_payloads.pop(0)
            h.send_response(200)
            h.send_header("Content-Type", "text/event-stream")
            h.send_header("Content-Length", str(len(raw)))
            h.end_headers()
            h.wfile.write(raw)

        up_sse = _FakeUpstream(sse_h)
        self.addCleanup(up_sse.close)
        p_sse = self._start_h_proxy(up_sse)
        self.assertEqual(self._raw_post(p_sse, ok_req)[0], 200)
        self.assertEqual(p_sse.arm_state().sse_decreasing_usage_requests, 1)
        self.assertEqual(p_sse.arm_state().output_tokens, 50)

        self.assertEqual(self._raw_post(p_sse, ok_req)[0], 200)
        self.assertEqual(p_sse.arm_state().usage_incomplete_requests, 1)
        self.assertEqual(p_sse.arm_state().sse_malformed_usage_requests, 1)

        # 5) Non-integer token counts (float/string/bool) settle usage_incomplete (NEVER ignored)!
        for bad_usage in (
            {"input_tokens": 12.5, "output_tokens": 5},
            {"input_tokens": 10, "output_tokens": "5"},
            {"input_tokens": 10, "output_tokens": 5, "cache_read_input_tokens": 1.5},
            {"input_tokens": True, "output_tokens": 5},
        ):
            r_bad = self.mp.settle_response(
                self.prices, status=200, usage=bad_usage, reserve_u=999_999
            )
            self.assertTrue(r_bad.usage_incomplete, f"expected usage_incomplete for {bad_usage!r}")
            self.assertEqual(r_bad.settled, 999_999)
        bad_sse_nonint = self.mp.parse_sse_usage(
            b'event: message_start\ndata: {"type":"message_start","message":{"model":"syn-model-v1","usage":{"input_tokens":10.5}}}\n\n'
            b'event: message_delta\ndata: {"type":"message_delta","usage":{"output_tokens":5}}\n\n'
            b'event: message_stop\ndata: {"type":"message_stop"}\n\n',
            self.prices,
        )
        self.assertTrue(bad_sse_nonint.malformed_usage_event)
        self.assertTrue(bad_sse_nonint.broken_before_message_delta)

        # 7) Empty expected_model_version rejected at construction!
        with self.assertRaises(ValueError):
            self._start_h_proxy(up, expected_model_version="")

    def test_h_r1_1_close_blocks_post_close_body_and_drains_inflight_dispatch(self) -> None:
        import socket

        class _ObservableLock:
            """Synchronization helper detecting when a waiter queues on _dispatch_serial_lock."""

            def __init__(self) -> None:
                self._inner = threading.Lock()
                self.waiter_queued = threading.Event()

            def __enter__(self) -> _ObservableLock:
                if not self._inner.acquire(blocking=False):
                    self.waiter_queued.set()
                    self._inner.acquire()
                return self

            def __exit__(self, *_exc: Any) -> None:
                self._inner.release()

        up = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"model": self.reg_model, "usage": {"input_tokens": 10, "output_tokens": 5}}
            )
        )
        self.addCleanup(up.close)

        # 1) Normal AND canary paths: send ONLY headers, synchronize via _read_request_body event
        #    (no fixed sleep!), close(), then send body -> 503 proxy_closing, 0 outbound, 0 gate calls!
        for is_canary in (False, True):
            with self.subTest(is_canary=is_canary):
                gate = self._make_gate()
                ctx = (
                    self.mp.BoundDispatchContext(
                        budget_line="B-01",
                        registration_id="reg-g0-01",
                        preimage=self.mp.CallUnitPreimage("B-01", "reg-g0-01", "canary", "c-close", 0),
                        part="canary",
                        attempt_no=0,
                    )
                    if is_canary
                    else None
                )
                proxy = self._start_h_proxy(up, gate=gate, bound_ctx=ctx)
                reading_body = threading.Event()
                orig_read = proxy._read_request_body

                def _obs_read(*args: Any, _orig: Any = orig_read, _ev: Any = reading_body, **kwargs: Any) -> bytes:
                    _ev.set()
                    return _orig(*args, **kwargs)

                proxy._read_request_body = _obs_read  # type: ignore[method-assign]
                body = json.dumps(
                    {"model": self.reg_model, "max_tokens": 2000 if is_canary else 50}
                ).encode("utf-8")
                sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
                try:
                    hdrs = (
                        f"POST http://{up.host}:{up.port}/v1/messages HTTP/1.1\r\n"
                        f"Host: {up.host}:{up.port}\r\n"
                        f"Content-Type: application/json\r\n"
                        f"Content-Length: {len(body)}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii")
                    sock.sendall(hdrs)
                    self.assertTrue(reading_body.wait(timeout=5))
                    proxy.close()
                    sock.sendall(body)
                    raw_resp = b""
                    while True:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        raw_resp += chunk
                finally:
                    sock.close()
                self.assertIn(b" 503 ", raw_resp)
                self.assertIn(b"proxy_closing", raw_resp)
                self.assertEqual(len(up.requests), 0)
                self.assertEqual(len(gate.before_calls), 0)

        # 2) close() MUST drain an already in-flight dispatch BEFORE unregistering from gate
        #    (event-synchronized via _ObservableLock, zero fixed sleep!).
        entered = threading.Event()
        release = threading.Event()

        def slow_handler(h: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            entered.set()
            release.wait(timeout=5)
            _send_json_response(
                h, 200, {"model": self.reg_model, "usage": {"input_tokens": 20, "output_tokens": 10}}
            )

        slow_up = _FakeUpstream(slow_handler)
        self.addCleanup(slow_up.close)
        events: list[str] = []

        class _TrackingGate:
            budget_line = "B-01"

            def register_proxy(self, pid: str) -> None:
                events.append(f"register:{pid}")

            def unregister_proxy(self, pid: str) -> None:
                events.append(f"unregister:{pid}")

            def before_forward(self, ctx: Any) -> Any:
                events.append("before")
                return self.mp.PreForwardDecision(allowed=True, token="t-1")

            def after_settle(self, ctx: Any, token: Any, **kwargs: Any) -> None:
                events.append("after")

        tgate = _TrackingGate()
        tgate.mp = self.mp
        p_drain = self._start_h_proxy(slow_up, gate=tgate)
        obs_drain = _ObservableLock()
        p_drain._dispatch_serial_lock = obs_drain  # type: ignore[assignment]
        req_body = json.dumps({"model": self.reg_model, "max_tokens": 50}).encode("utf-8")
        req_status: list[int] = []

        def _send() -> None:
            st, _ = self._raw_post(p_drain, req_body)
            req_status.append(st)

        t_req = threading.Thread(target=_send, daemon=True)
        t_req.start()
        self.assertTrue(entered.wait(timeout=5))

        close_done = threading.Event()

        def _do_close() -> None:
            p_drain.close()
            close_done.set()

        t_close = threading.Thread(target=_do_close, daemon=True)
        t_close.start()
        # Wait until close() actually blocks on _dispatch_serial_lock behind in-flight request 1!
        self.assertTrue(obs_drain.waiter_queued.wait(timeout=5))
        self.assertFalse(close_done.is_set())
        self.assertFalse(any(e.startswith("unregister:") for e in events))

        release.set()
        self.assertTrue(close_done.wait(timeout=5))
        t_req.join(timeout=5)
        self.assertEqual(req_status, [200])
        self.assertLess(events.index("after"), next(i for i, e in enumerate(events) if e.startswith("unregister:")))

    def test_h_r2_closing_check_inside_serial_lock_and_flag_set_at_start_of_close(self) -> None:
        import socket

        class _ObservableLock:
            def __init__(self) -> None:
                self._inner = threading.Lock()
                self.waiter_queued = threading.Event()

            def __enter__(self) -> _ObservableLock:
                if not self._inner.acquire(blocking=False):
                    self.waiter_queued.set()
                    self._inner.acquire()
                return self

            def __exit__(self, *_exc: Any) -> None:
                self._inner.release()

        # 1) Closing check MUST be INSIDE _dispatch_serial_lock:
        #    req 1 holds lock in upstream; req 2 arrives and queues on _dispatch_serial_lock;
        #    another thread calls close(); release req 1 -> req 2 MUST get 503 proxy_closing,
        #    upstream receives only 1 call, gate.before_forward called only 1 time!
        req1_in_up = threading.Event()
        release_req1 = threading.Event()

        def _up_fn(h: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            if not req1_in_up.is_set():
                req1_in_up.set()
                release_req1.wait(timeout=5)
            _send_json_response(
                h, 200, {"model": self.reg_model, "usage": {"input_tokens": 10, "output_tokens": 5}}
            )

        up1 = _FakeUpstream(_up_fn)
        self.addCleanup(up1.close)
        gate1 = self._make_gate()
        p1 = self._start_h_proxy(up1, gate=gate1)
        obs_lock = _ObservableLock()
        p1._dispatch_serial_lock = obs_lock  # type: ignore[assignment]
        req_body = json.dumps({"model": self.reg_model, "max_tokens": 50}).encode("utf-8")

        res1: list[tuple[int, bytes]] = []
        res2: list[tuple[int, bytes]] = []
        t1 = threading.Thread(target=lambda: res1.append(self._raw_post(p1, req_body)), daemon=True)
        t1.start()
        self.assertTrue(req1_in_up.wait(timeout=5))

        t2 = threading.Thread(target=lambda: res2.append(self._raw_post(p1, req_body)), daemon=True)
        t2.start()
        # Wait deterministically until req 2 is parked waiting on _dispatch_serial_lock!
        self.assertTrue(obs_lock.waiter_queued.wait(timeout=5))

        close_done = threading.Event()
        t_close = threading.Thread(target=lambda: (p1.close(), close_done.set()), daemon=True)
        t_close.start()
        # Deadline poll until close() sets _closing = True (and shuts down server accept loop).
        deadline = time.monotonic() + 5.0
        while not p1._closing and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertTrue(p1._closing)

        release_req1.set()
        self.assertTrue(close_done.wait(timeout=5))
        t1.join(timeout=5)
        t2.join(timeout=5)
        self.assertEqual(res1[0][0], 200)
        self.assertEqual(res2[0][0], 503)
        self.assertIn(b"proxy_closing", res2[0][1])
        self.assertEqual(len(up1.requests), 1)
        self.assertEqual(len(gate1.before_calls), 1)

        # 2) _closing flag MUST be set at the START of close() (BEFORE unregister_proxy returns!):
        #    Gate stub blocks inside unregister_proxy with an event; client that already sent
        #    headers sends its body while close() is blocked in unregister_proxy -> MUST get
        #    503 proxy_closing, 0 outbound, 0 before_forward calls!
        up2 = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"model": self.reg_model, "usage": {"input_tokens": 10, "output_tokens": 5}}
            )
        )
        self.addCleanup(up2.close)
        in_unreg = threading.Event()
        release_unreg = threading.Event()
        before_calls_2: list[Any] = []

        class _BlockingUnregGate:
            budget_line = "B-01"

            def register_proxy(self, _pid: str) -> None:
                return

            def unregister_proxy(self, _pid: str) -> None:
                in_unreg.set()
                release_unreg.wait(timeout=5)

            def before_forward(self, ctx: Any) -> Any:
                before_calls_2.append(ctx)
                return self.mp.PreForwardDecision(allowed=True, token="t-unreg")

            def after_settle(self, _ctx: Any, _tok: Any, **_kw: Any) -> None:
                return

        g2 = _BlockingUnregGate()
        g2.mp = self.mp
        p2 = self._start_h_proxy(up2, gate=g2)
        reading_body_2 = threading.Event()
        orig_read_2 = p2._read_request_body

        def _obs_read_2(*args: Any, **kwargs: Any) -> bytes:
            reading_body_2.set()
            return orig_read_2(*args, **kwargs)

        p2._read_request_body = _obs_read_2  # type: ignore[method-assign]

        sock = socket.create_connection(("127.0.0.1", p2.port), timeout=5)
        try:
            hdrs = (
                f"POST http://{up2.host}:{up2.port}/v1/messages HTTP/1.1\r\n"
                f"Host: {up2.host}:{up2.port}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(req_body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            sock.sendall(hdrs)
            self.assertTrue(reading_body_2.wait(timeout=5))

            close2_done = threading.Event()
            t_close2 = threading.Thread(target=lambda: (p2.close(), close2_done.set()), daemon=True)
            t_close2.start()
            # Wait deterministically until close() is blocked inside unregister_proxy!
            self.assertTrue(in_unreg.wait(timeout=5))

            # Now deliver the request body BEFORE close() finishes unregister_proxy!
            sock.sendall(req_body)
            raw_resp_2 = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                raw_resp_2 += chunk
        finally:
            sock.close()
            release_unreg.set()
            t_close2.join(timeout=5)

        self.assertIn(b" 503 ", raw_resp_2)
        self.assertIn(b"proxy_closing", raw_resp_2)
        self.assertEqual(len(up2.requests), 0)
        self.assertEqual(len(before_calls_2), 0)

    def test_h_r1_5_6_lone_surrogate_model_folded_headers_and_malformed_tools(self) -> None:
        import socket

        # 1) Response model containing lone surrogate "\ud800" with actual cost > reserve_u:
        #    MUST NOT raise, MUST settle by usage at higher actual cost, and MUST report mismatch!
        def surrogate_resp_handler(h: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            raw = b'{"model":"\\ud800","usage":{"input_tokens":1000000,"output_tokens":500000}}'
            h.send_response(200)
            h.send_header("Content-Type", "application/json")
            h.send_header("Content-Length", str(len(raw)))
            h.end_headers()
            h.wfile.write(raw)

        up_surr = _FakeUpstream(surrogate_resp_handler)
        self.addCleanup(up_surr.close)
        gate_surr = self._make_gate()
        p_surr = self._start_h_proxy(up_surr, gate=gate_surr)

        # Request side: lone surrogate "\ud800" -> 400, 0 outbound, counted & escalated (no crash)!
        st_req_surr, body_req_surr = self._raw_post(
            p_surr, b'{"model":"\\ud800","max_tokens":50}'
        )
        self.assertEqual(st_req_surr, 400)
        self.assertIn(b"request_model_mismatch", body_req_surr)
        self.assertEqual(len(up_surr.requests), 0)
        self.assertEqual(p_surr.arm_state().request_model_mismatch_requests, 1)

        # Response side: valid request -> upstream returns lone surrogate model with actual > reserve!
        ok_req = json.dumps({"model": self.reg_model, "max_tokens": 50}).encode("utf-8")
        st_resp_surr, _ = self._raw_post(p_surr, ok_req)
        self.assertEqual(st_resp_surr, 200)
        expected_actual = 1_000_000 * 2 + 500_000 * 10  # 2_000_000 + 5_000_000 = 7_000_000 micros
        self.assertGreater(expected_actual, gate_surr.before_calls[0].reserve_u)
        self.assertEqual(len(gate_surr.after_calls), 1)
        self.assertEqual(gate_surr.after_calls[0]["settled_by"], "usage")
        self.assertEqual(gate_surr.after_calls[0]["settled_usd_micros"], expected_actual)
        self.assertEqual(p_surr.arm_state().cost_usd_micros, expected_actual)
        self.assertEqual(p_surr.arm_state().response_model_mismatch_requests, 1)
        self.assertTrue(
            any(e.get("reason") == "response_model_mismatch" for e in p_surr.arm_state().escalations)
        )

        # 2) Folded headers and control characters in header values -> 400, 0 outbound, 0 gate calls!
        up_ok = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"model": self.reg_model, "usage": {"input_tokens": 10, "output_tokens": 5}}
            )
        )
        self.addCleanup(up_ok.close)
        gate_fold = self._make_gate()
        p_fold = self._start_h_proxy(up_ok, gate=gate_fold)

        for raw_hdr_line in (
            b"Content-Type: application/json\r\n X-Pricing-Beta: x\r\n",
            b"Content-Type: application/json\x07\r\n",
            b"Content-Type: application/json\x7f\r\n",
        ):
            with self.subTest(raw_hdr_line=raw_hdr_line):
                sock = socket.create_connection(("127.0.0.1", p_fold.port), timeout=5)
                try:
                    raw_req = (
                        f"POST http://{up_ok.host}:{up_ok.port}/v1/messages HTTP/1.1\r\n"
                        f"Host: {up_ok.host}:{up_ok.port}\r\n"
                    ).encode("ascii") + raw_hdr_line + (
                        f"Content-Length: {len(ok_req)}\r\nConnection: close\r\n\r\n"
                    ).encode("ascii") + ok_req
                    sock.sendall(raw_req)
                    raw_resp = b""
                    while True:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        raw_resp += chunk
                finally:
                    sock.close()
                self.assertIn(b" 400 ", raw_resp)
                self.assertEqual(len(up_ok.requests), 0)
                self.assertEqual(len(gate_fold.before_calls), 0)

        # 3) Malformed tools shapes: tools not a list, tools containing non-object, tool with type=null!
        gate_tools = self._make_gate()
        p_tools = self._start_h_proxy(
            up_ok,
            gate=gate_tools,
            allowed_body_keys=("model", "max_tokens", "tools"),
        )
        for bad_tools in (
            {},
            {"name": "not-a-list"},
            ["not-an-object"],
            [{"name": "t1", "type": None}],
        ):
            with self.subTest(bad_tools=bad_tools):
                body_t = json.dumps(
                    {"model": self.reg_model, "max_tokens": 50, "tools": bad_tools}
                ).encode("utf-8")
                st_t, resp_t = self._raw_post(p_tools, body_t)
                self.assertEqual(st_t, 400)
                self.assertIn(b"request_disallowed_tool_type", resp_t)
                self.assertEqual(len(up_ok.requests), 0)
                self.assertEqual(len(gate_tools.before_calls), 0)
        self.assertEqual(p_tools.arm_state().disallowed_tool_type_requests, 4)

    def test_concurrent_close_serialized_no_attribute_error_single_unregister(self) -> None:
        """Concurrent proxy.close() calls serialize cleanly, drain in-flight dispatch, and unregister once."""
        in_upstream = threading.Event()
        release_upstream = threading.Event()

        def slow_handler(h: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            in_upstream.set()
            release_upstream.wait(timeout=5)
            _send_json_response(
                h, 200, {"model": self.reg_model, "usage": {"input_tokens": 10, "output_tokens": 5}}
            )

        up = _FakeUpstream(slow_handler)
        self.addCleanup(up.close)

        unreg_count = 0
        unreg_lock = threading.Lock()
        unreg_done = threading.Event()

        class _CountingGate:
            budget_line = "B-01"

            def __init__(self) -> None:
                self.before_calls: list[Any] = []
                self.after_calls: list[dict[str, Any]] = []

            def register_proxy(self, _proxy_id: str) -> None:
                return None

            def unregister_proxy(self, _proxy_id: str) -> None:
                nonlocal unreg_count
                with unreg_lock:
                    unreg_count += 1
                unreg_done.set()

            def before_forward(self, ctx: Any) -> Any:
                self.before_calls.append(ctx)
                return self.mp_ref.PreForwardDecision(
                    allowed=True, token=f"tok-{len(self.before_calls)}"
                )

            def after_settle(self, ctx: Any, token: str, **kwargs: Any) -> None:
                self.after_calls.append({"token": token, **kwargs})

        gate = _CountingGate()
        gate.mp_ref = self.mp  # type: ignore[attr-defined]
        proxy = self._start_h_proxy(up, gate=gate)

        class _ObsLock:
            def __init__(self) -> None:
                self._inner = threading.Lock()
                self.waiter_queued = threading.Event()

            def __enter__(self) -> _ObsLock:
                if not self._inner.acquire(blocking=False):
                    self.waiter_queued.set()
                    self._inner.acquire()
                return self

            def __exit__(self, *_exc: Any) -> None:
                self._inner.release()

        obs_serial = _ObsLock()
        proxy._dispatch_serial_lock = obs_serial  # type: ignore[assignment]

        req_body = json.dumps({"model": self.reg_model, "max_tokens": 50}).encode("utf-8")
        req_result: dict[str, Any] = {}

        def _do_req() -> None:
            req_result["resp"] = self._raw_post(proxy, req_body)

        t_req = threading.Thread(target=_do_req, daemon=True)
        t_req.start()
        self.assertTrue(in_upstream.wait(timeout=5))

        n_closers = 8
        barrier = threading.Barrier(n_closers)
        close_errors: list[BaseException] = []
        close_returned_early: list[bool] = []
        err_lock = threading.Lock()

        def _do_close() -> None:
            barrier.wait(timeout=5)
            try:
                proxy.close()
                if not unreg_done.is_set():
                    with err_lock:
                        close_returned_early.append(True)
            except BaseException as exc:  # pragma: no cover
                with err_lock:
                    close_errors.append(exc)

        closers = [threading.Thread(target=_do_close, daemon=True) for _ in range(n_closers)]
        for t in closers:
            t.start()
        # Wait deterministically until the lock holder hits _dispatch_serial_lock behind in-flight request!
        self.assertTrue(obs_serial.waiter_queued.wait(timeout=5))
        self.assertTrue(all(t.is_alive() for t in closers))
        release_upstream.set()
        t_req.join(timeout=5)
        for t in closers:
            t.join(timeout=5)
            self.assertFalse(t.is_alive())

        self.assertEqual(close_errors, [])
        self.assertEqual(close_returned_early, [])
        self.assertEqual(unreg_count, 1)
        self.assertEqual(req_result["resp"][0], 200)
        self.assertEqual(len(gate.after_calls), 1)

        # Rapid 20-round barrier stress to deterministically catch unlocked concurrent close() races.
        for _ in range(20):
            up_r = _FakeUpstream(
                lambda h, r: _send_json_response(
                    h, 200, {"model": self.reg_model, "usage": {"input_tokens": 1, "output_tokens": 1}}
                )
            )
            self.addCleanup(up_r.close)
            unreg_r = 0

            class _SimpleCountGate:
                budget_line = "B-01"

                def register_proxy(self, _pid: str) -> None:
                    return None

                def unregister_proxy(self, _pid: str) -> None:
                    nonlocal unreg_r
                    unreg_r += 1

                def before_forward(self, ctx: Any) -> Any:
                    return self.mp_ref.PreForwardDecision(allowed=True, token="tok")

                def after_settle(self, ctx: Any, token: str, **kwargs: Any) -> None:
                    return None

            g_r = _SimpleCountGate()
            g_r.mp_ref = self.mp  # type: ignore[attr-defined]
            p_r = self._start_h_proxy(up_r, gate=g_r)
            b_r = threading.Barrier(8)
            errs_r: list[BaseException] = []

            def _close_r(p_obj: Any = p_r, bar: Any = b_r, bag: list[BaseException] = errs_r) -> None:
                bar.wait(timeout=5)
                try:
                    p_obj.close()
                except BaseException as exc:  # pragma: no cover
                    bag.append(exc)

            threads_r = [threading.Thread(target=_close_r, daemon=True) for _ in range(8)]
            for t in threads_r:
                t.start()
            for t in threads_r:
                t.join(timeout=5)
            self.assertEqual(errs_r, [])
            self.assertEqual(unreg_r, 1)

    def test_non_model_path_refuses_503_when_closing_and_rejects_surrogate_expected_model(self) -> None:
        """Non-model path checks _closing (503, 0 outbound) and expected_model_version rejects surrogates."""
        import socket

        # 1) expected_model_version with lone surrogate must raise ValueError (not UnicodeEncodeError).
        up_m = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"model": self.reg_model, "usage": {"input_tokens": 1, "output_tokens": 1}}
            )
        )
        self.addCleanup(up_m.close)
        cfg_surr = self.mp.MeteringProxyConfig(
            model_endpoint=f"http://{up_m.host}:{up_m.port}/v1/messages",
            network_allowlist=(f"{up_m.host}:{up_m.port}",),
            prices=self.prices,
            profile_max_output_tokens=200,
            wall_clock_limit_ms=60_000,
            bound_context=self._bound_ctx(),
            dispatch_gate=self._make_gate(),
            expected_model_version="\ud800",
            allowed_request_body_keys=("model", "max_tokens"),
            allowed_request_headers=("content-type",),
        )
        with self.assertRaises(ValueError) as cm_surr:
            self.mp.MeteringProxyServer(cfg_surr)
        self.assertNotIsInstance(cm_surr.exception, UnicodeEncodeError)

        # 2) Non-model allowlisted host:port succeeds when open, refuses 503 with 0 outbound when _closing=True.
        non_model_up = _FakeUpstream(
            lambda h, r: _send_json_response(h, 200, {"mirror": "ok"})
        )
        self.addCleanup(non_model_up.close)

        in_unreg = threading.Event()
        release_unreg = threading.Event()

        class _HoldUnregGate:
            budget_line = "B-01"

            def register_proxy(self, _pid: str) -> None:
                return None

            def unregister_proxy(self, _pid: str) -> None:
                in_unreg.set()
                release_unreg.wait(timeout=5)

            def before_forward(self, ctx: Any) -> Any:
                return self.mp_ref.PreForwardDecision(allowed=True, token="tok")

            def after_settle(self, ctx: Any, token: str, **kwargs: Any) -> None:
                return None

        gate_nm = _HoldUnregGate()
        gate_nm.mp_ref = self.mp  # type: ignore[attr-defined]
        cfg_nm = self.mp.MeteringProxyConfig(
            model_endpoint=f"http://{up_m.host}:{up_m.port}/v1/messages",
            network_allowlist=(
                f"{up_m.host}:{up_m.port}",
                f"{non_model_up.host}:{non_model_up.port}",
            ),
            prices=self.prices,
            profile_max_output_tokens=200,
            wall_clock_limit_ms=60_000,
            bound_context=self._bound_ctx(),
            dispatch_gate=gate_nm,
            expected_model_version=self.reg_model,
            allowed_request_body_keys=("model", "max_tokens"),
            allowed_request_headers=("content-type",),
        )
        p_nm = self.mp.MeteringProxyServer(cfg_nm)
        p_nm.start()
        self.addCleanup(p_nm.close)

        # Positive control: non-model GET succeeds while open.
        conn_ok = http.client.HTTPConnection("127.0.0.1", p_nm.port, timeout=5)
        try:
            conn_ok.request("GET", f"http://{non_model_up.host}:{non_model_up.port}/pkg/index.json")
            r_ok = conn_ok.getresponse()
            r_ok.read()
            self.assertEqual(r_ok.status, 200)
        finally:
            conn_ok.close()
        self.assertEqual(len(non_model_up.requests), 1)

        # Now deterministically pause inside _read_request_body on a non-model request,
        # invoke close() so _closing=True while socket is still open, then deliver body -> 503, 0 new outbound!
        reading_body = threading.Event()
        orig_read_body = p_nm._read_request_body

        def _wrapped_read_body(*args: Any, **kwargs: Any) -> bytes:
            reading_body.set()
            return orig_read_body(*args, **kwargs)

        p_nm._read_request_body = _wrapped_read_body  # type: ignore[method-assign]
        nm_body = b"ping=1"
        sock = socket.create_connection(("127.0.0.1", p_nm.port), timeout=5)
        t_close: threading.Thread | None = None
        try:
            hdrs = (
                f"POST http://{non_model_up.host}:{non_model_up.port}/pkg/upload HTTP/1.1\r\n"
                f"Host: {non_model_up.host}:{non_model_up.port}\r\n"
                f"Content-Length: {len(nm_body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            sock.sendall(hdrs)
            self.assertTrue(reading_body.wait(timeout=5))

            t_close = threading.Thread(target=p_nm.close, daemon=True)
            t_close.start()
            self.assertTrue(in_unreg.wait(timeout=5))

            sock.sendall(nm_body)
            raw_resp = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                raw_resp += chunk
        finally:
            sock.close()
            release_unreg.set()
            if t_close is not None:
                t_close.join(timeout=5)

        self.assertIn(b" 503 ", raw_resp)
        self.assertIn(b"proxy_closing", raw_resp)
        self.assertEqual(len(non_model_up.requests), 1)

    def test_close_keyboard_interrupt_retry_reentrant_callback_and_eight_thread_lock_required(
        self,
    ) -> None:
        """close() finishes-then-clears for retry after KeyboardInterrupt, returns on same-thread re-entry, and requires _close_lock under 8 threads."""
        import socket

        up = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"model": self.reg_model, "usage": {"input_tokens": 1, "output_tokens": 1}}
            )
        )
        self.addCleanup(up.close)

        # 1) shutdown() raises KeyboardInterrupt on first call -> retry close() closes listening port & unregisters exactly once!
        unreg_ki = 0

        class _CountGate:
            budget_line = "B-01"

            def register_proxy(self, _pid: str) -> None:
                return None

            def unregister_proxy(self, _pid: str) -> None:
                nonlocal unreg_ki
                unreg_ki += 1

            def before_forward(self, ctx: Any) -> Any:
                return self.mp_ref.PreForwardDecision(allowed=True, token="tok")

            def after_settle(self, ctx: Any, token: str, **kwargs: Any) -> None:
                return None

        g_ki = _CountGate()
        g_ki.mp_ref = self.mp  # type: ignore[attr-defined]
        p_ki = self._start_h_proxy(up, gate=g_ki)
        port_ki = p_ki.port
        assert p_ki._server is not None
        orig_shutdown = p_ki._server.shutdown
        ki_calls = 0

        def _flaky_shutdown() -> None:
            nonlocal ki_calls
            ki_calls += 1
            if ki_calls == 1:
                raise KeyboardInterrupt("simulated interrupt during shutdown")
            orig_shutdown()

        p_ki._server.shutdown = _flaky_shutdown  # type: ignore[method-assign]
        with self.assertRaises(KeyboardInterrupt):
            p_ki.close()
        self.assertTrue(p_ki._closing)
        self.assertEqual(unreg_ki, 0)

        # Second close() must finish shutting down & closing the listening socket and unregister exactly once.
        p_ki.close()
        self.assertEqual(unreg_ki, 1)
        self.assertIsNone(p_ki._server)
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", port_ki), timeout=1.0).close()

        # 2) Same-thread re-entrant close() inside unregister_proxy callback returns within 2s (no deadlock!).
        unreg_re = 0
        reentered = threading.Event()
        p_re_holder: list[Any] = []

        class _ReentrantGate:
            budget_line = "B-01"

            def register_proxy(self, _pid: str) -> None:
                return None

            def unregister_proxy(self, _pid: str) -> None:
                nonlocal unreg_re
                unreg_re += 1
                if unreg_re == 1:
                    p_re_holder[0].close()
                    reentered.set()

            def before_forward(self, ctx: Any) -> Any:
                return self.mp_ref.PreForwardDecision(allowed=True, token="tok")

            def after_settle(self, ctx: Any, token: str, **kwargs: Any) -> None:
                return None

        g_re = _ReentrantGate()
        g_re.mp_ref = self.mp  # type: ignore[attr-defined]
        p_re = self._start_h_proxy(up, gate=g_re)
        p_re_holder.append(p_re)

        done_re = threading.Event()
        re_err: list[BaseException] = []

        def _run_re_close() -> None:
            try:
                p_re.close()
            except BaseException as exc:  # pragma: no cover
                re_err.append(exc)
            finally:
                done_re.set()

        t_re = threading.Thread(target=_run_re_close, daemon=True)
        t_re.start()
        self.assertTrue(done_re.wait(timeout=2.0), "re-entrant close() deadlocked (>2s)")
        t_re.join(timeout=1.0)
        self.assertEqual(re_err, [])
        self.assertTrue(reentered.is_set())
        self.assertEqual(unreg_re, 1)

        # 3) 8-thread concurrent close() with slow unregister/shutdown: requires _close_lock
        #    (dropping _close_lock causes duplicate unregister_proxy calls and/or AttributeError!).
        for _round in range(3):
            unreg_8 = 0
            unreg_8_lock = threading.Lock()

            class _SlowUnregGate:
                budget_line = "B-01"

                def register_proxy(self, _pid: str) -> None:
                    return None

                def unregister_proxy(self, _pid: str) -> None:
                    nonlocal unreg_8
                    time.sleep(0.02)
                    with unreg_8_lock:
                        unreg_8 += 1

                def before_forward(self, ctx: Any) -> Any:
                    return self.mp_ref.PreForwardDecision(allowed=True, token="tok")

                def after_settle(self, ctx: Any, token: str, **kwargs: Any) -> None:
                    return None

            g8 = _SlowUnregGate()
            g8.mp_ref = self.mp  # type: ignore[attr-defined]
            p8 = self._start_h_proxy(up, gate=g8)
            assert p8._server is not None
            real_sh8 = p8._server.shutdown

            def _slow_sh8(fn: Any = real_sh8) -> None:
                time.sleep(0.01)
                fn()

            p8._server.shutdown = _slow_sh8  # type: ignore[method-assign]
            bar8 = threading.Barrier(8)
            errs8: list[BaseException] = []

            def _worker8(p_obj: Any = p8, bar: Any = bar8, bag: list[BaseException] = errs8) -> None:
                bar.wait(timeout=5)
                try:
                    p_obj.close()
                except BaseException as exc:  # pragma: no cover
                    bag.append(exc)

            th8 = [threading.Thread(target=_worker8, daemon=True) for _ in range(8)]
            for t in th8:
                t.start()
            for t in th8:
                t.join(timeout=5)
            self.assertEqual(errs8, [])
            self.assertEqual(unreg_8, 1)

        # 4) unregister_proxy runs BEFORE clearing _registered_with_gate:
        #    if unregister_proxy is interrupted on first close(), the listening socket is already
        #    closed AND a subsequent close() retries unregister_proxy.
        unreg_retry = 0

        class _FlakyUnregGate:
            budget_line = "B-01"

            def register_proxy(self, _pid: str) -> None:
                return None

            def unregister_proxy(self, _pid: str) -> None:
                nonlocal unreg_retry
                unreg_retry += 1
                if unreg_retry == 1:
                    raise KeyboardInterrupt("simulated interrupt during unregister_proxy")

            def before_forward(self, ctx: Any) -> Any:
                return self.mp_ref.PreForwardDecision(allowed=True, token="tok")

            def after_settle(self, ctx: Any, token: str, **kwargs: Any) -> None:
                return None

        g_ur = _FlakyUnregGate()
        g_ur.mp_ref = self.mp  # type: ignore[attr-defined]
        p_ur = self._start_h_proxy(up, gate=g_ur)
        port_ur = p_ur.port
        with self.assertRaises(KeyboardInterrupt):
            p_ur.close()
        self.assertEqual(unreg_retry, 1)
        self.assertIsNone(p_ur._server)
        self.assertTrue(p_ur._registered_with_gate)
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", port_ur), timeout=1.0).close()

        # Retry close() must call unregister_proxy again and then clear _registered_with_gate.
        p_ur.close()
        self.assertEqual(unreg_retry, 2)
        self.assertFalse(p_ur._registered_with_gate)
        # Third close() must not unregister again.
        p_ur.close()
        self.assertEqual(unreg_retry, 2)

        # 5) _thread.join() runs BEFORE clearing _thread:
        #    if join() is interrupted on first close(), _thread remains set and unregister_proxy
        #    has not run yet; a subsequent close() retries join(), clears _thread, and unregisters once.
        unreg_join = 0

        class _JoinGate:
            budget_line = "B-01"

            def register_proxy(self, _pid: str) -> None:
                return None

            def unregister_proxy(self, _pid: str) -> None:
                nonlocal unreg_join
                unreg_join += 1

            def before_forward(self, ctx: Any) -> Any:
                return self.mp_ref.PreForwardDecision(allowed=True, token="tok")

            def after_settle(self, ctx: Any, token: str, **kwargs: Any) -> None:
                return None

        g_jn = _JoinGate()
        g_jn.mp_ref = self.mp  # type: ignore[attr-defined]
        p_jn = self._start_h_proxy(up, gate=g_jn)
        assert p_jn._thread is not None
        real_join = p_jn._thread.join
        join_calls = 0

        def _flaky_join(timeout: float | None = None) -> None:
            nonlocal join_calls
            join_calls += 1
            if join_calls == 1:
                raise KeyboardInterrupt("simulated interrupt during thread.join")
            real_join(timeout=timeout)

        p_jn._thread.join = _flaky_join  # type: ignore[method-assign]
        with self.assertRaises(KeyboardInterrupt):
            p_jn.close()
        self.assertEqual(join_calls, 1)
        self.assertIsNotNone(p_jn._thread)
        self.assertEqual(unreg_join, 0)

        p_jn.close()
        self.assertEqual(join_calls, 2)
        self.assertIsNone(p_jn._thread)
        self.assertEqual(unreg_join, 1)

    def test_declared_output_cap_and_two_mib_default_rejected_pre_gate(self) -> None:
        """Declared output cap > profile_max_output_tokens (400) and >2 MiB body (413) reject pre-gate."""
        self.assertEqual(self.mp.MAX_REQUEST_BODY_BYTES, 2 * 1024 * 1024)
        up = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"model": self.reg_model, "usage": {"input_tokens": 10, "output_tokens": 5}}
            )
        )
        self.addCleanup(up.close)
        gate = _SpyGate(budget_line="B-01")
        cfg = self.mp.MeteringProxyConfig(
            model_endpoint=f"{up.base_url}/v1/messages",
            network_allowlist=(f"127.0.0.1:{up.port}",),
            prices=self.prices,
            profile_max_output_tokens=2_000,
            bound_context=_arm_context(self.mp),
            dispatch_gate=gate,
            expected_model_version=self.reg_model,
            allowed_request_body_keys=_TEST_BODY_KEYS,
            allowed_request_headers=_TEST_REQ_HEADERS,
        )
        proxy = self.mp.MeteringProxyServer(cfg)
        proxy.start()
        self.addCleanup(proxy.close)

        def _post_raw(raw: bytes) -> tuple[int, bytes]:
            conn = http.client.HTTPConnection(proxy.bind_host, proxy.port, timeout=10)
            try:
                conn.request(
                    "POST",
                    "/v1/messages",
                    body=raw,
                    headers={"Host": f"127.0.0.1:{up.port}", "Content-Type": "application/json"},
                )
                resp = conn.getresponse()
                return resp.status, resp.read()
            finally:
                conn.close()

        for key in ("max_tokens", "max_output_tokens", "max_completion_tokens"):
            payload = {"model": self.reg_model, "max_tokens": 100, key: 2_001}
            st, body = _post_raw(json.dumps(payload).encode("utf-8"))
            self.assertEqual(st, 400, f"{key} should return 400")
            self.assertEqual(json.loads(body.decode("utf-8"))["error"], "declared_output_exceeds_profile")

        conn413 = http.client.HTTPConnection(proxy.bind_host, proxy.port, timeout=10)
        try:
            conn413.putrequest("POST", "/v1/messages")
            conn413.putheader("Host", f"127.0.0.1:{up.port}")
            conn413.putheader("Content-Type", "application/json")
            conn413.putheader("Content-Length", str(2 * 1024 * 1024 + 1))
            conn413.endheaders()
            r413 = conn413.getresponse()
            body_413 = r413.read()
            self.assertEqual(r413.status, 413)
            self.assertEqual(json.loads(body_413.decode("utf-8"))["error"], "payload_too_large")
        finally:
            conn413.close()

        # Zero gate calls, zero gate_refusals, zero upstream requests so far!
        self.assertEqual(gate.before_calls, [])
        self.assertEqual(proxy.dispatch_stop_status()["gate_refusals"], [])
        self.assertEqual(len(up.requests), 0)

        # Exact-boundary normal requests (declared == 2000 AND exact 2 MiB body) succeed!
        prefix = (
            f'{{"model":"{self.reg_model}","max_tokens":2000,"messages":[{{"role":"user","content":"'
        ).encode("utf-8")
        suffix = b'"}]}'
        exact_2mib = prefix + (b"y" * (2 * 1024 * 1024 - len(prefix) - len(suffix))) + suffix
        self.assertEqual(len(exact_2mib), 2 * 1024 * 1024)
        st_ok, _ = _post_raw(exact_2mib)
        self.assertEqual(st_ok, 200)
        self.assertEqual(len(gate.before_calls), 1)
        self.assertEqual(len(up.requests), 1)

    def test_close_interrupted_at_every_stage_preserves_spend_allows_retry_and_blocks_silent_start(
        self,
    ) -> None:
        """Interrupting close() at any step preserves spend, allows retry close(), and forbids silent start()."""
        import socket

        dl = sys.modules.get("rsia_dispatch_ledger")
        if dl is None:
            dl_path = (
                Path(__file__).resolve().parent.parent / "eval" / "runner" / "dispatch_ledger.py"
            )
            spec = importlib.util.spec_from_file_location("rsia_dispatch_ledger", dl_path)
            assert spec is not None and spec.loader is not None
            dl = importlib.util.module_from_spec(spec)
            prev_bc, sys.dont_write_bytecode = sys.dont_write_bytecode, True
            try:
                sys.modules["rsia_dispatch_ledger"] = dl
                spec.loader.exec_module(dl)
            finally:
                sys.dont_write_bytecode = prev_bc

        def _make_ledger_and_proxy(
            root_dir: Path,
            upstream: _FakeUpstream,
            *,
            reg_id: str,
            gate_wrapper: Any = None,
        ) -> tuple[Any, Any, Any]:
            ledger_dir = root_dir / "reports" / "gate0" / reg_id
            cfg_l = dl.HardStopConfig(
                ledger_root=root_dir,
                budget_line="B-01",
                authorization_seq=1,
                registration_id=reg_id,
                dispatches_path=ledger_dir / "dispatches.jsonl",
                inflight_log_path=ledger_dir / "inflight.jsonl",
                limit_total_usd_micros=5_000_000,
                part_limits_usd_micros={
                    "smoke": 500_000,
                    "pilot": 1_500_000,
                    "canary": 500_000,
                    "main": 2_500_000,
                },
            )
            ledger = dl.HardStopDispatchLedger.initialize_new(cfg_l)
            self.addCleanup(ledger.close)
            gate = gate_wrapper(ledger) if gate_wrapper is not None else ledger
            bound = self.mp.BoundDispatchContext(
                budget_line="B-01",
                registration_id=reg_id,
                preimage=self.mp.ArmRunPreimage(
                    registration_id=reg_id,
                    cluster_id="c-01",
                    arm="mem_min",
                    candidate_id=None,
                    run_index=0,
                    attempt_no=0,
                ),
                part="main",
                attempt_no=0,
                c_cap_usd_micros=1_000_000,
            )
            pcfg = self.mp.MeteringProxyConfig(
                model_endpoint=f"{upstream.base_url}/v1/messages",
                network_allowlist=(f"127.0.0.1:{upstream.port}",),
                prices=self.prices,
                profile_max_output_tokens=2_000,
                bound_context=bound,
                dispatch_gate=gate,
                expected_model_version=self.reg_model,
                allowed_request_body_keys=_TEST_BODY_KEYS,
                allowed_request_headers=_TEST_REQ_HEADERS,
            )
            proxy = self.mp.MeteringProxyServer(pcfg)
            proxy.start()
            self.addCleanup(proxy.close)
            return ledger, proxy, bound

        def _do_one_paid_call(proxy: Any, upstream: _FakeUpstream) -> int:
            body = json.dumps({"model": self.reg_model, "max_tokens": 100}).encode("utf-8")
            conn = http.client.HTTPConnection(proxy.bind_host, proxy.port, timeout=10)
            try:
                conn.request(
                    "POST",
                    "/v1/messages",
                    body=body,
                    headers={"Host": f"127.0.0.1:{upstream.port}", "Content-Type": "application/json"},
                )
                resp = conn.getresponse()
                raw = resp.read()
                self.assertEqual(resp.status, 200, raw.decode("utf-8", errors="replace"))
            finally:
                conn.close()
            return proxy.arm_state().cost_usd_micros

        up_fast = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"model": self.reg_model, "usage": {"input_tokens": 1000, "output_tokens": 500}}
            )
        )
        self.addCleanup(up_fast.close)

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()

            # Stage 1: interrupt inside server.shutdown() -> start() must raise (not silent no-op),
            # spend is preserved, retry close() completes cleanly, start() after close() still raises.
            l1, p1, b1 = _make_ledger_and_proxy(tmp / "s1", up_fast, reg_id="reg-s1")
            spend1 = _do_one_paid_call(p1, up_fast)
            self.assertGreater(spend1, 0)
            assert p1._server is not None
            orig_sh1 = p1._server.shutdown
            sh1_calls = 0

            def _ki_sh1() -> None:
                nonlocal sh1_calls
                sh1_calls += 1
                if sh1_calls == 1:
                    raise KeyboardInterrupt("interrupt in shutdown")
                orig_sh1()

            p1._server.shutdown = _ki_sh1  # type: ignore[method-assign]
            with self.assertRaises(KeyboardInterrupt):
                p1.close()
            self.assertEqual(p1.arm_state().cost_usd_micros, spend1)
            self.assertEqual(p1.arm_spend_summary([b1.unit_id])["cost_usd_micros"], spend1)
            self.assertEqual(l1.settled_total_current, spend1)
            with self.assertRaises(RuntimeError):
                p1.start()
            port1 = p1.port
            p1.close()
            self.assertEqual(sh1_calls, 2)
            self.assertEqual(p1.arm_state().cost_usd_micros, spend1)
            self.assertEqual(l1.settled_total_current, spend1)
            l1.stop_dispatch(reason="stage1_check")
            self.assertEqual(l1.prior_sum()["prior_settled_usd_micros"], spend1)
            with self.assertRaises(OSError):
                socket.create_connection(("127.0.0.1", port1), timeout=1.0).close()
            with self.assertRaises(RuntimeError):
                p1.start()

            # Stage 2: shutdown() succeeds, then server_close() raises KeyboardInterrupt ->
            # retry close() MUST NOT call shutdown() a second time, closes socket, preserves spend,
            # and start() during interrupt raises RuntimeError (never silent no-op).
            l2, p2, b2 = _make_ledger_and_proxy(tmp / "s2", up_fast, reg_id="reg-s2")
            spend2 = _do_one_paid_call(p2, up_fast)
            assert p2._server is not None
            orig_sh2 = p2._server.shutdown
            orig_sc2 = p2._server.server_close
            sh2_calls = 0
            sc2_calls = 0

            def _count_sh2() -> None:
                nonlocal sh2_calls
                sh2_calls += 1
                orig_sh2()

            def _ki_sc2() -> None:
                nonlocal sc2_calls
                sc2_calls += 1
                if sc2_calls == 1:
                    raise KeyboardInterrupt("interrupt in server_close")
                orig_sc2()

            p2._server.shutdown = _count_sh2  # type: ignore[method-assign]
            p2._server.server_close = _ki_sc2  # type: ignore[method-assign]
            port2 = p2.port
            with self.assertRaises(KeyboardInterrupt):
                p2.close()
            self.assertEqual(sh2_calls, 1)
            self.assertEqual(sc2_calls, 1)
            self.assertEqual(p2.arm_state().cost_usd_micros, spend2)
            with self.assertRaises(RuntimeError):
                p2.start()
            p2.close()
            self.assertEqual(sh2_calls, 1)
            self.assertEqual(sc2_calls, 2)
            self.assertIsNone(p2._server)
            self.assertEqual(p2.arm_state().cost_usd_micros, spend2)
            l2.stop_dispatch(reason="stage2_check")
            self.assertEqual(l2.prior_sum()["prior_settled_usd_micros"], spend2)
            with self.assertRaises(OSError):
                socket.create_connection(("127.0.0.1", port2), timeout=1.0).close()

            # Stage 3: thread.join() interrupted (KeyboardInterrupt) AND timed-out alive thread ->
            # start() raises RuntimeError, thread is NOT cleared while alive, retry close() succeeds.
            l3, p3, b3 = _make_ledger_and_proxy(tmp / "s3", up_fast, reg_id="reg-s3")
            spend3 = _do_one_paid_call(p3, up_fast)
            assert p3._thread is not None
            orig_join3 = p3._thread.join
            orig_alive3 = p3._thread.is_alive
            join3_calls = 0

            def _flaky_join3(timeout: float | None = None) -> None:
                nonlocal join3_calls
                join3_calls += 1
                if join3_calls == 1:
                    raise KeyboardInterrupt("interrupt in thread.join")
                if join3_calls == 2:
                    return None
                orig_join3(timeout=timeout)

            def _flaky_alive3() -> bool:
                if join3_calls == 2:
                    return True
                return orig_alive3()

            p3._thread.join = _flaky_join3  # type: ignore[method-assign]
            p3._thread.is_alive = _flaky_alive3  # type: ignore[method-assign]
            with self.assertRaises(KeyboardInterrupt):
                p3.close()
            with self.assertRaises(RuntimeError):
                p3.start()
            with self.assertRaises(RuntimeError):
                p3.close()
            self.assertIsNotNone(p3._thread)
            self.assertTrue(p3._registered_with_gate)
            p3.close()
            self.assertEqual(join3_calls, 3)
            self.assertIsNone(p3._thread)
            self.assertEqual(p3.arm_state().cost_usd_micros, spend3)
            l3.stop_dispatch(reason="stage3_check")
            self.assertEqual(l3.prior_sum()["prior_settled_usd_micros"], spend3)

            # Stage 4: interrupt while draining _dispatch_serial_lock with an in-flight model call ->
            # BOTH pre-close spend AND in-flight spend are preserved; start() raises; retry close() drains & unregisters.
            in_up4 = threading.Event()
            rel_up4 = threading.Event()
            call_idx4 = 0

            def _slow_second_handler(h: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
                nonlocal call_idx4
                call_idx4 += 1
                if call_idx4 == 2:
                    in_up4.set()
                    rel_up4.wait(timeout=5)
                _send_json_response(
                    h, 200, {"model": self.reg_model, "usage": {"input_tokens": 1000, "output_tokens": 500}}
                )

            up4 = _FakeUpstream(_slow_second_handler)
            self.addCleanup(up4.close)
            l4, p4, b4 = _make_ledger_and_proxy(tmp / "s4", up4, reg_id="reg-s4")
            first_spend4 = _do_one_paid_call(p4, up4)

            class _InterruptDrainLock:
                def __init__(self) -> None:
                    self._inner = threading.Lock()
                    self.drain_interrupted = False

                def __enter__(self) -> _InterruptDrainLock:
                    if p4._closing and not self.drain_interrupted:
                        self.drain_interrupted = True
                        raise KeyboardInterrupt("interrupt while draining serial lock")
                    self._inner.acquire()
                    return self

                def __exit__(self, *_exc: Any) -> None:
                    self._inner.release()

            p4._dispatch_serial_lock = _InterruptDrainLock()  # type: ignore[assignment]
            inflight_done = threading.Event()
            inflight_err: list[BaseException] = []

            def _call2() -> None:
                try:
                    _do_one_paid_call(p4, up4)
                except BaseException as exc:  # pragma: no cover
                    inflight_err.append(exc)
                finally:
                    inflight_done.set()

            t4 = threading.Thread(target=_call2, daemon=True)
            t4.start()
            self.assertTrue(in_up4.wait(timeout=5))
            with self.assertRaises(KeyboardInterrupt):
                p4.close()
            # Proxy is half-closed; start() must raise, never silently restart!
            with self.assertRaises(RuntimeError):
                p4.start()
            self.assertTrue(p4._registered_with_gate)
            rel_up4.set()
            self.assertTrue(inflight_done.wait(timeout=5))
            t4.join(timeout=5)
            self.assertEqual(inflight_err, [])

            expected_total4 = first_spend4 * 2
            self.assertEqual(p4.arm_state().cost_usd_micros, expected_total4)
            self.assertEqual(p4.arm_spend_summary([b4.unit_id])["cost_usd_micros"], expected_total4)
            p4.close()
            self.assertFalse(p4._registered_with_gate)
            l4.stop_dispatch(reason="stage4_check")
            self.assertEqual(l4.prior_sum()["prior_settled_usd_micros"], expected_total4)

            # Stage 5: unregister_proxy() raises regular RuntimeError on first close() ->
            # MUST NOT swallow and clear _registered_with_gate; retry close() retries and unregisters cleanly!
            unreg5_calls = 0

            class _FlakyUnregWrapper:
                def __init__(self, inner: Any) -> None:
                    self._inner = inner
                    self.budget_line = inner.budget_line

                def register_proxy(self, pid: str) -> None:
                    self._inner.register_proxy(pid)

                def unregister_proxy(self, pid: str) -> None:
                    nonlocal unreg5_calls
                    unreg5_calls += 1
                    if unreg5_calls == 1:
                        raise RuntimeError("transient unregister failure")
                    self._inner.unregister_proxy(pid)

                def before_forward(self, ctx: Any) -> Any:
                    return self._inner.before_forward(ctx)

                def after_settle(self, ctx: Any, token: Any, **kwargs: Any) -> None:
                    return self._inner.after_settle(ctx, token, **kwargs)

            l5, p5, b5 = _make_ledger_and_proxy(
                tmp / "s5", up_fast, reg_id="reg-s5", gate_wrapper=_FlakyUnregWrapper
            )
            spend5 = _do_one_paid_call(p5, up_fast)
            with self.assertRaisesRegex(RuntimeError, "transient unregister failure"):
                p5.close()
            self.assertEqual(unreg5_calls, 1)
            self.assertTrue(p5._registered_with_gate)
            self.assertEqual(p5.arm_state().cost_usd_micros, spend5)
            with self.assertRaises(RuntimeError):
                p5.start()
            l5.stop_dispatch(reason="stage5_check")
            with self.assertRaisesRegex(dl.LedgerStateError, "proxy_still_running"):
                l5.prior_sum()
            p5.close()
            self.assertEqual(unreg5_calls, 2)
            self.assertFalse(p5._registered_with_gate)
            self.assertEqual(l5.prior_sum()["prior_settled_usd_micros"], spend5)

            # Stage 6: interrupt right after self._closing = True before entering _close_lock ->
            # start() raises RuntimeError, new request returns 503 proxy_closing, retry close() succeeds.
            l6, p6, b6 = _make_ledger_and_proxy(tmp / "s6", up_fast, reg_id="reg-s6")
            spend6 = _do_one_paid_call(p6, up_fast)
            real_close_lock6 = p6._close_lock

            class _PreLockInterrupt:
                def __init__(self) -> None:
                    self.tripped = False

                def __enter__(self) -> _PreLockInterrupt:
                    if not self.tripped:
                        self.tripped = True
                        raise KeyboardInterrupt("interrupt before acquiring _close_lock")
                    real_close_lock6.acquire()
                    return self

                def __exit__(self, *_exc: Any) -> None:
                    real_close_lock6.release()

            p6._close_lock = _PreLockInterrupt()  # type: ignore[assignment]
            with self.assertRaises(KeyboardInterrupt):
                p6.close()
            self.assertTrue(p6._closing)
            self.assertIsNotNone(p6._server)
            with self.assertRaises(RuntimeError):
                p6.start()
            body6 = json.dumps({"model": self.reg_model, "max_tokens": 50}).encode("utf-8")
            conn6 = http.client.HTTPConnection(p6.bind_host, p6.port, timeout=5)
            try:
                conn6.request(
                    "POST",
                    "/v1/messages",
                    body=body6,
                    headers={"Host": f"127.0.0.1:{up_fast.port}", "Content-Type": "application/json"},
                )
                resp6 = conn6.getresponse()
                raw6 = resp6.read()
                self.assertEqual(resp6.status, 503)
                self.assertIn(b"proxy_closing", raw6)
            finally:
                conn6.close()
            p6.close()
            self.assertEqual(p6.arm_state().cost_usd_micros, spend6)
            l6.stop_dispatch(reason="stage6_check")
            self.assertEqual(l6.prior_sum()["prior_settled_usd_micros"], spend6)

    def test_start_interrupted_rolls_back_and_never_deadlocks_close_or_silently_restarts(
        self,
    ) -> None:
        """Interrupted start() cleans up socket/gate, blocks silent restart, and never deadlocks close()."""
        import socket

        up = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"model": self.reg_model, "usage": {"input_tokens": 10, "output_tokens": 5}}
            )
        )
        self.addCleanup(up.close)

        # 1) register_proxy raises KeyboardInterrupt -> socket closed, start() raises RuntimeError, close() completes fast.
        class _FailRegGate:
            budget_line = "B-01"

            def __init__(self) -> None:
                self.reg_calls = 0
                self.unreg_calls = 0

            def register_proxy(self, _pid: str) -> None:
                self.reg_calls += 1
                raise KeyboardInterrupt("interrupt in register_proxy")

            def unregister_proxy(self, _pid: str) -> None:
                self.unreg_calls += 1

            def before_forward(self, ctx: Any) -> Any:
                return self.mp_ref.PreForwardDecision(allowed=True, token="tok")

            def after_settle(self, ctx: Any, token: str, **kwargs: Any) -> None:
                return None

        g1 = _FailRegGate()
        g1.mp_ref = self.mp  # type: ignore[attr-defined]
        p1 = self.mp.MeteringProxyServer(
            self.mp.MeteringProxyConfig(
                model_endpoint=f"{up.base_url}/v1/messages",
                network_allowlist=(f"127.0.0.1:{up.port}",),
                prices=self.prices,
                profile_max_output_tokens=2_000,
                bound_context=_arm_context(self.mp),
                dispatch_gate=g1,
                expected_model_version=self.reg_model,
                allowed_request_body_keys=_TEST_BODY_KEYS,
                allowed_request_headers=_TEST_REQ_HEADERS,
            )
        )
        with self.assertRaises(KeyboardInterrupt):
            p1.start()
        self.assertEqual(g1.unreg_calls, 1)
        self.assertIsNone(p1._server)
        with self.assertRaises(RuntimeError):
            p1.start()
        done1 = threading.Event()
        err1: list[BaseException] = []

        def _c1() -> None:
            try:
                p1.close()
            except BaseException as exc:  # pragma: no cover
                err1.append(exc)
            finally:
                done1.set()

        t1 = threading.Thread(target=_c1, daemon=True)
        t1.start()
        self.assertTrue(done1.wait(timeout=2.0), "close() deadlocked after interrupted start()")
        t1.join(timeout=1.0)
        self.assertEqual(err1, [])

        # 2) thread.start() raises RuntimeError -> socket closed, gate unregistered, start() raises, close() completes fast.
        class _TrackGate:
            budget_line = "B-01"

            def __init__(self) -> None:
                self.reg = 0
                self.unreg = 0

            def register_proxy(self, _pid: str) -> None:
                self.reg += 1

            def unregister_proxy(self, _pid: str) -> None:
                self.unreg += 1

            def before_forward(self, ctx: Any) -> Any:
                return self.mp_ref.PreForwardDecision(allowed=True, token="tok")

            def after_settle(self, ctx: Any, token: str, **kwargs: Any) -> None:
                return None

        g2 = _TrackGate()
        g2.mp_ref = self.mp  # type: ignore[attr-defined]
        p2 = self.mp.MeteringProxyServer(
            self.mp.MeteringProxyConfig(
                model_endpoint=f"{up.base_url}/v1/messages",
                network_allowlist=(f"127.0.0.1:{up.port}",),
                prices=self.prices,
                profile_max_output_tokens=2_000,
                bound_context=_arm_context(self.mp),
                dispatch_gate=g2,
                expected_model_version=self.reg_model,
                allowed_request_body_keys=_TEST_BODY_KEYS,
                allowed_request_headers=_TEST_REQ_HEADERS,
            )
        )
        orig_thread_cls = self.mp.threading.Thread

        class _BoomThread(orig_thread_cls):
            def start(self) -> None:
                raise RuntimeError("thread start failed")

        with mock.patch.object(self.mp.threading, "Thread", _BoomThread):
            with self.assertRaisesRegex(RuntimeError, "thread start failed"):
                p2.start()
        self.assertEqual(g2.reg, 1)
        self.assertEqual(g2.unreg, 1)
        self.assertIsNone(p2._server)
        with self.assertRaises(RuntimeError):
            p2.start()
        done2 = threading.Event()
        t2 = threading.Thread(target=lambda: (p2.close(), done2.set()), daemon=True)
        t2.start()
        self.assertTrue(done2.wait(timeout=2.0), "close() deadlocked after thread.start failure")
        t2.join(timeout=1.0)
        self.assertEqual(g2.unreg, 1)

        # 3) Double start() on a healthy running proxy remains idempotent and serves requests normally.
        g3 = _TrackGate()
        g3.mp_ref = self.mp  # type: ignore[attr-defined]
        p3 = self._start_h_proxy(up, gate=g3)
        port3 = p3.port
        p3.start()
        self.assertEqual(p3.port, port3)
        self.assertEqual(g3.reg, 1)
        conn3 = http.client.HTTPConnection(p3.bind_host, p3.port, timeout=5)
        try:
            conn3.request(
                "POST",
                "/v1/messages",
                body=json.dumps({"model": self.reg_model, "max_tokens": 50}).encode("utf-8"),
                headers={"Host": f"127.0.0.1:{up.port}", "Content-Type": "application/json"},
            )
            r3 = conn3.getresponse()
            _ = r3.read()
            self.assertEqual(r3.status, 200)
        finally:
            conn3.close()
        p3.close()
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", port3), timeout=1.0).close()

        # 4) Even if start() is interrupted right after setting _start_attempted (before _server
        #    is bound and before rollback can set _closing), a subsequent start() MUST still raise!
        p4 = self.mp.MeteringProxyServer(
            self.mp.MeteringProxyConfig(
                model_endpoint=f"{up.base_url}/v1/messages",
                network_allowlist=(f"127.0.0.1:{up.port}",),
                prices=self.prices,
                profile_max_output_tokens=2_000,
                bound_context=_arm_context(self.mp),
                dispatch_gate=g3,
                expected_model_version=self.reg_model,
                allowed_request_body_keys=_TEST_BODY_KEYS,
                allowed_request_headers=_TEST_REQ_HEADERS,
            )
        )
        p4._start_attempted = True
        with self.assertRaises(RuntimeError):
            p4.start()
        p4.close()

    def test_settrace_every_line_interrupt_in_start_and_close_cleans_up_and_preserves_spend(
        self,
    ) -> None:
        """Injecting KeyboardInterrupt on every executed line of start/rollback/close/finally cleans up fully."""
        import inspect
        import socket
        import sys

        dl_path = Path(__file__).resolve().parent.parent / "eval" / "runner" / "dispatch_ledger.py"
        spec = importlib.util.spec_from_file_location("rsia_dispatch_ledger", dl_path)
        assert spec is not None and spec.loader is not None
        dl = importlib.util.module_from_spec(spec)
        sys.modules["rsia_dispatch_ledger"] = dl
        spec.loader.exec_module(dl)

        up_fast = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"model": self.reg_model, "usage": {"input_tokens": 1000, "output_tokens": 500}}
            )
        )
        self.addCleanup(up_fast.close)

        def _make_ledger(base_dir: Path, reg_id: str) -> Any:
            ledger_dir = base_dir / "reports" / "gate0" / reg_id
            cfg_l = dl.HardStopConfig(
                ledger_root=base_dir,
                budget_line="B-01",
                registration_id=reg_id,
                authorization_seq=1,
                limit_total_usd_micros=5_000_000,
                dispatches_path=ledger_dir / "dispatches.jsonl",
                inflight_log_path=ledger_dir / "inflight.jsonl",
                part_limits_usd_micros={
                    "smoke": 500_000,
                    "pilot": 1_500_000,
                    "canary": 500_000,
                    "main": 2_500_000,
                },
            )
            ledger = dl.HardStopDispatchLedger.initialize_new(cfg_l)
            self.addCleanup(ledger.close)
            return ledger

        def _make_proxy(ledger: Any, reg_id: str, run_index: int) -> Any:
            bound = self.mp.BoundDispatchContext(
                budget_line="B-01",
                registration_id=reg_id,
                preimage=self.mp.ArmRunPreimage(
                    registration_id=reg_id,
                    cluster_id="c-01",
                    arm="mem_min",
                    candidate_id=None,
                    run_index=run_index,
                    attempt_no=0,
                ),
                part="main",
                attempt_no=0,
                c_cap_usd_micros=1_000_000,
            )
            pcfg = self.mp.MeteringProxyConfig(
                model_endpoint=f"{up_fast.base_url}/v1/messages",
                network_allowlist=(f"127.0.0.1:{up_fast.port}",),
                prices=self.prices,
                profile_max_output_tokens=2_000,
                bound_context=bound,
                dispatch_gate=ledger,
                expected_model_version=self.reg_model,
                allowed_request_body_keys=_TEST_BODY_KEYS,
                allowed_request_headers=_TEST_REQ_HEADERS,
            )
            return self.mp.MeteringProxyServer(pcfg)

        def _do_one_paid_call(proxy: Any) -> int:
            body = json.dumps({"model": self.reg_model, "max_tokens": 100}).encode("utf-8")
            conn = http.client.HTTPConnection(proxy.bind_host, proxy.port, timeout=10)
            try:
                conn.request(
                    "POST",
                    "/v1/messages",
                    body=body,
                    headers={"Host": f"127.0.0.1:{up_fast.port}", "Content-Type": "application/json"},
                )
                resp = conn.getresponse()
                raw = resp.read()
                self.assertEqual(resp.status, 200, raw.decode("utf-8", errors="replace"))
            finally:
                conn.close()
            return proxy.arm_state().cost_usd_micros

        def _seed_ledger_with_spend(base_dir: Path, reg_id: str) -> tuple[Any, int]:
            ledger = _make_ledger(base_dir, reg_id)
            p_seed = _make_proxy(ledger, reg_id, run_index=0)
            p_seed.start()
            try:
                spend = _do_one_paid_call(p_seed)
            finally:
                p_seed.close()
            self.assertGreater(spend, 0)
            return ledger, spend

        def _assert_four_invariants(
            proxy: Any,
            ledger: Any,
            obs_port: int,
            obs_thread: Any,
            expected_spend: int,
            label: str,
        ) -> None:
            # 1) Port is no longer listening and server ref is cleared.
            if obs_port:
                with self.assertRaises(OSError, msg=f"{label}: port {obs_port} still listening"):
                    socket.create_connection(("127.0.0.1", obs_port), timeout=1.0).close()
            self.assertIsNone(proxy._server, f"{label}: _server not cleared")
            self.assertEqual(proxy.port, 0, f"{label}: port not reset to 0")
            # 2) Thread has exited and thread ref is cleared.
            if obs_thread is not None:
                self.assertFalse(obs_thread.is_alive(), f"{label}: server thread still alive")
            self.assertIsNone(proxy._thread, f"{label}: _thread not cleared")
            # 3) Registration is cleared from gate active_proxies and proxy flag.
            self.assertNotIn(
                proxy._proxy_id,
                ledger._active_proxies,
                f"{label}: proxy_id still registered in ledger",
            )
            self.assertFalse(proxy._registered_with_gate, f"{label}: _registered_with_gate still True")
            # 4) Ledger is queryable and settled spend matches pre-interrupt amount.
            ledger.stop_dispatch(reason=f"verify_{label}")
            summary = ledger.prior_sum()
            self.assertEqual(
                summary["prior_settled_usd_micros"],
                expected_spend,
                f"{label}: settled spend changed across interrupt",
            )

        cls = self.mp.MeteringProxyServer
        srv_cls = self.mp._QuietThreadingHTTPServer
        target_funcs = [
            cls.start,
            cls.close,
            srv_cls.mark_stop_requested,
            srv_cls.shutdown,
        ]
        for helper_name in (
            "_start_locked",
            "_run_cleanup_locked",
            "_drain_dispatch_serial_lock",
            "_unregister_from_gate",
            "_gate_has_proxy_registered",
        ):
            helper = getattr(cls, helper_name, None)
            if helper is not None:
                target_funcs.append(helper)
        target_codes = {fn.__code__ for fn in target_funcs}
        code_names = {fn.__code__: fn.__name__ for fn in target_funcs}

        def _retry_close_on_other_thread(
            proxy: Any, ledger: Any, label: str, timeout: float = 5.0
        ) -> None:
            done = threading.Event()
            err: list[BaseException] = []

            def _worker() -> None:
                try:
                    proxy.close()
                    ledger.stop_dispatch(reason=f"verify_{label}")
                    _ = ledger.prior_sum()
                except BaseException as exc:  # pragma: no cover
                    err.append(exc)
                finally:
                    done.set()

            th = threading.Thread(target=_worker, daemon=True)
            th.start()
            self.assertTrue(
                done.wait(timeout=timeout),
                f"{label}: cross-thread retry close()/prior_sum() hung (>{timeout}s; possible leaked lock)",
            )
            th.join(timeout=2.0)
            if err:
                raise err[0]

        def _with_exit_offsets(funcs: Sequence[Any]) -> set[tuple[Any, int]]:
            """Return (code, bytecode_offset) pairs for CPython with-exit trace events.

            CPython emits a synthetic line event at the `with` header line when calling
            `__exit__(None, None, None)` outside the `with` exception table. Real OS/Python
            signals (`_thread.interrupt_main` / SIGINT) cannot fire between the end of a `with`
            body and C `Lock`/`RLock.__exit__`, whereas `sys.settrace` can raise there and
            artificially skip `__exit__`. Real-signal lock safety is verified directly by
            `test_real_signal_interrupt_main_releases_locks_for_third_thread`.
            """
            import dis

            exempt: set[tuple[Any, int]] = set()
            for fn in funcs:
                src_lines, start_ln = inspect.getsourcelines(fn)
                with_lines = {
                    start_ln + off
                    for off, txt in enumerate(src_lines)
                    if txt.lstrip().startswith("with ")
                }
                if not with_lines:
                    continue
                first_off: dict[int, int] = {}
                cur_ln: int | None = None
                for ins in dis.get_instructions(fn.__code__):
                    if ins.starts_line is not None:
                        cur_ln = ins.starts_line
                    if cur_ln in with_lines:
                        if cur_ln not in first_off:
                            first_off[cur_ln] = ins.offset
                        elif ins.offset > first_off[cur_ln]:
                            exempt.add((fn.__code__, ins.offset))
            return exempt

        with_exit_exempt = _with_exit_offsets(target_funcs)

        def _record_line_events(fn: Any) -> list[tuple[Any, int, int]]:
            counts: dict[tuple[Any, int], int] = {}
            events: list[tuple[Any, int, int]] = []

            def _tracer(frame: Any, event: str, _arg: Any) -> Any:
                if frame.f_code in target_codes:
                    if event == "line":
                        key = (frame.f_code, frame.f_lineno)
                        occ = counts.get(key, 0) + 1
                        counts[key] = occ
                        if (frame.f_code, frame.f_lasti) not in with_exit_exempt:
                            events.append((frame.f_code, frame.f_lineno, occ))
                    return _tracer
                return None

            sys.settrace(_tracer)
            try:
                fn()
            finally:
                sys.settrace(None)
            return events

        def _run_with_interrupt_at(
            fn: Any,
            triggers: list[tuple[Any, int, int]],
            fired_out: list[int],
        ) -> None:
            counts: dict[tuple[Any, int], int] = {}
            trig_set = set(triggers)

            def _tracer(frame: Any, event: str, _arg: Any) -> Any:
                if frame.f_code in target_codes:
                    if event == "line":
                        key = (frame.f_code, frame.f_lineno)
                        occ = counts.get(key, 0) + 1
                        counts[key] = occ
                        if (frame.f_code, frame.f_lineno, occ) in trig_set:
                            fired_out[0] += 1
                            raise KeyboardInterrupt(
                                f"settrace interrupt {code_names[frame.f_code]}:{frame.f_lineno}#{occ}"
                            )
                    return _tracer
                return None

            sys.settrace(_tracer)
            try:
                fn()
            finally:
                sys.settrace(None)

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()

            # Dry-run 1: auto-enumerate every executed line in start() and close() (incl. finally).
            l_dry, _ = _seed_ledger_with_spend(tmp / "dry", "reg-dry")
            p_dry = _make_proxy(l_dry, "reg-dry", run_index=1)
            start_events = _record_line_events(p_dry.start)
            _do_one_paid_call(p_dry)
            close_events = _record_line_events(p_dry.close)
            self.assertGreaterEqual(len(start_events), 10)
            self.assertGreaterEqual(len(close_events), 10)

            # Verify finally block line(s) in close/cleanup are genuinely represented in close_events.
            finally_lines: set[tuple[Any, int]] = set()
            for fn in (cls.close, getattr(cls, "_run_cleanup_locked", None)):
                if fn is None:
                    continue
                src_lines, start_ln = inspect.getsourcelines(fn)
                in_finally = False
                finally_indent = 0
                for offset, text in enumerate(src_lines):
                    stripped = text.strip()
                    if not stripped or stripped.startswith("#"):
                        continue
                    indent = len(text) - len(text.lstrip(" "))
                    if stripped.startswith("finally:"):
                        in_finally = True
                        finally_indent = indent
                        continue
                    if in_finally:
                        if indent <= finally_indent:
                            in_finally = False
                        else:
                            finally_lines.add((fn.__code__, start_ln + offset))
            traced_close_pairs = {(c, ln) for c, ln, _ in close_events}
            self.assertTrue(
                finally_lines and finally_lines.issubset(traced_close_pairs),
                f"expected finally lines {finally_lines} inside traced close lines {traced_close_pairs}",
            )

            # Pass 1: inject KeyboardInterrupt at every executed line of start().
            for idx, ev in enumerate(start_events):
                label = f"start_{idx}_{code_names[ev[0]]}_{ev[1]}_{ev[2]}"
                ledger, spend = _seed_ledger_with_spend(tmp / label, f"reg-{label}")
                proxy = _make_proxy(ledger, f"reg-{label}", run_index=1)
                fired = [0]
                with self.assertRaises(KeyboardInterrupt, msg=f"{label}: expected KeyboardInterrupt"):
                    _run_with_interrupt_at(proxy.start, [ev], fired)
                self.assertEqual(fired[0], 1, f"{label}: settrace hook did not fire")
                obs_port = proxy.port or (
                    int(proxy._server.server_address[1]) if proxy._server is not None else 0
                )
                obs_thread = proxy._thread
                if (ev[0], ev[1]) not in finally_lines:
                    self.assertEqual(
                        proxy._close_depth,
                        0,
                        f"{label}: single interrupt left stale _close_depth={proxy._close_depth}",
                    )
                _retry_close_on_other_thread(proxy, ledger, label)
                _assert_four_invariants(proxy, ledger, obs_port, obs_thread, spend, label)

            # Dry-run 2: trigger start() rollback with ALL 3 resources live (bound socket,
            # registered gate, live server thread) via a Thread subclass that raises right after
            # super().start(), keeping sys.settrace active through except BaseException + cleanup!
            orig_thread_cls = self.mp.threading.Thread

            class _InterruptAfterStartThread(orig_thread_cls):
                def start(self) -> None:
                    super().start()
                    raise KeyboardInterrupt("interrupt right after thread.start()")

            l_rb_dry, _ = _seed_ledger_with_spend(tmp / "rb_dry", "reg-rb-dry")
            p_rb_dry = _make_proxy(l_rb_dry, "reg-rb-dry", run_index=1)
            rb_counts: dict[tuple[Any, int], int] = {}
            all_rb_dry_events: list[tuple[Any, int, int]] = []

            def _rb_record_tracer(frame: Any, event: str, _arg: Any) -> Any:
                if frame.f_code in target_codes:
                    if event == "line":
                        key = (frame.f_code, frame.f_lineno)
                        occ = rb_counts.get(key, 0) + 1
                        rb_counts[key] = occ
                        if (frame.f_code, frame.f_lasti) not in with_exit_exempt:
                            all_rb_dry_events.append((frame.f_code, frame.f_lineno, occ))
                    return _rb_record_tracer
                return None

            with mock.patch.object(self.mp.threading, "Thread", _InterruptAfterStartThread):
                sys.settrace(_rb_record_tracer)
                try:
                    with self.assertRaises(KeyboardInterrupt):
                        p_rb_dry.start()
                finally:
                    sys.settrace(None)
            p_rb_dry.close()

            # Select every event that occurs in the rollback (lines not in normal start_events
            # or executing inside _run_cleanup_locked / except BaseException).
            normal_start_set = set(start_events)
            rb_events = [ev for ev in all_rb_dry_events if ev not in normal_start_set]
            self.assertGreaterEqual(len(rb_events), 10, "expected rollback and cleanup lines to execute")

            # Pass 2: inject a second KeyboardInterrupt at every executed rollback line of start().
            for idx, rb_ev in enumerate(rb_events):
                label = f"start_rb_{idx}_{code_names[rb_ev[0]]}_{rb_ev[1]}_{rb_ev[2]}"
                ledger, spend = _seed_ledger_with_spend(tmp / label, f"reg-{label}")
                proxy = _make_proxy(ledger, f"reg-{label}", run_index=1)
                fired = [0]
                with mock.patch.object(self.mp.threading, "Thread", _InterruptAfterStartThread):
                    with self.assertRaises(KeyboardInterrupt, msg=f"{label}: expected KeyboardInterrupt"):
                        _run_with_interrupt_at(proxy.start, [rb_ev], fired)
                self.assertEqual(fired[0], 1, f"{label}: rollback settrace hook did not fire")
                obs_port = proxy.port or (
                    int(proxy._server.server_address[1]) if proxy._server is not None else 0
                )
                obs_thread = proxy._thread
                if (rb_ev[0], rb_ev[1]) not in finally_lines:
                    self.assertEqual(
                        proxy._close_depth,
                        0,
                        f"{label}: rollback interrupt left stale _close_depth={proxy._close_depth}",
                    )
                _retry_close_on_other_thread(proxy, ledger, label)
                _assert_four_invariants(proxy, ledger, obs_port, obs_thread, spend, label)

            # Pass 3: inject KeyboardInterrupt at every executed line of close() (including finally).
            for idx, ev in enumerate(close_events):
                label = f"close_{idx}_{code_names[ev[0]]}_{ev[1]}_{ev[2]}"
                ledger = _make_ledger(tmp / label, f"reg-{label}")
                proxy = _make_proxy(ledger, f"reg-{label}", run_index=0)
                proxy.start()
                spend = _do_one_paid_call(proxy)
                self.assertGreater(spend, 0)
                obs_port = proxy.port
                obs_thread = proxy._thread
                self.assertIsNotNone(obs_thread)
                self.assertTrue(obs_thread.is_alive())
                self.assertIn(proxy._proxy_id, ledger._active_proxies)
                fired = [0]
                with self.assertRaises(KeyboardInterrupt, msg=f"{label}: expected KeyboardInterrupt"):
                    _run_with_interrupt_at(proxy.close, [ev], fired)
                self.assertEqual(fired[0], 1, f"{label}: close settrace hook did not fire")
                if (ev[0], ev[1]) not in finally_lines:
                    self.assertEqual(
                        proxy._close_depth,
                        0,
                        f"{label}: close interrupt left stale _close_depth={proxy._close_depth}",
                    )
                # Retry close() and ledger.prior_sum() on a DIFFERENT thread with timeout!
                _retry_close_on_other_thread(proxy, ledger, label)
                _assert_four_invariants(proxy, ledger, obs_port, obs_thread, spend, label)
                self.assertEqual(proxy.arm_state().cost_usd_micros, spend)
                with self.assertRaises(RuntimeError):
                    proxy.start()

            # Pass 4: double-fault -- body fails mid-close (socket & gate still dirty) AND
            # KeyboardInterrupt fires inside finally before _close_depth -= 1 -> retry close()
            # MUST heal stale _close_depth and actually finish closing socket & unregistering gate!
            for idx, (fin_code, fin_ln) in enumerate(sorted(finally_lines, key=lambda x: x[1])):
                label = f"double_fault_finally_{idx}_{code_names[fin_code]}_{fin_ln}"
                ledger = _make_ledger(tmp / label, f"reg-{label}")
                proxy = _make_proxy(ledger, f"reg-{label}", run_index=0)
                proxy.start()
                spend = _do_one_paid_call(proxy)
                obs_port = proxy.port
                obs_thread = proxy._thread
                assert proxy._server is not None
                orig_sc = proxy._server.server_close
                sc_calls = [0]

                def _fail_once_sc(orig: Any = orig_sc, cnt: list[int] = sc_calls) -> None:
                    cnt[0] += 1
                    if cnt[0] == 1:
                        raise RuntimeError("mid-close server_close failure")
                    orig()

                proxy._server.server_close = _fail_once_sc  # type: ignore[method-assign]
                fired = [0]
                with self.assertRaises(KeyboardInterrupt, msg=f"{label}: expected KeyboardInterrupt in finally"):
                    _run_with_interrupt_at(proxy.close, [(fin_code, fin_ln, 1)], fired)
                self.assertEqual(fired[0], 1, f"{label}: finally settrace hook did not fire")
                self.assertGreater(proxy._close_depth, 0, f"{label}: expected stale _close_depth > 0")
                self.assertIsNotNone(proxy._server, f"{label}: server should still be unclosed")
                self.assertIn(proxy._proxy_id, ledger._active_proxies, f"{label}: gate still registered")
                # Retry close() MUST heal stale _close_depth and finish closing everything!
                _retry_close_on_other_thread(proxy, ledger, label)
                self.assertEqual(proxy._close_depth, 0)
                _assert_four_invariants(proxy, ledger, obs_port, obs_thread, spend, label)
                self.assertEqual(proxy.arm_state().cost_usd_micros, spend)

    def test_followup_dispatch_thread_reentry_actual_state_cleanup_and_stop_before_serve(
        self,
    ) -> None:
        """Covers dispatch-thread close() re-entry, actual-state gate cleanup, silent-noop unregister, and pre-stopped serve_forever."""
        import socket
        import sys

        dl_path = Path(__file__).resolve().parent.parent / "eval" / "runner" / "dispatch_ledger.py"
        spec = importlib.util.spec_from_file_location("rsia_dispatch_ledger", dl_path)
        assert spec is not None and spec.loader is not None
        dl = importlib.util.module_from_spec(spec)
        sys.modules["rsia_dispatch_ledger"] = dl
        spec.loader.exec_module(dl)

        up = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"model": self.reg_model, "usage": {"input_tokens": 1000, "output_tokens": 500}}
            )
        )
        self.addCleanup(up.close)

        def _make_ledger(base_dir: Path, reg_id: str) -> Any:
            ledger_dir = base_dir / "reports" / "gate0" / reg_id
            cfg_l = dl.HardStopConfig(
                ledger_root=base_dir,
                budget_line="B-01",
                registration_id=reg_id,
                authorization_seq=1,
                limit_total_usd_micros=5_000_000,
                dispatches_path=ledger_dir / "dispatches.jsonl",
                inflight_log_path=ledger_dir / "inflight.jsonl",
                part_limits_usd_micros={
                    "smoke": 500_000,
                    "pilot": 1_500_000,
                    "canary": 500_000,
                    "main": 2_500_000,
                },
            )
            ledger = dl.HardStopDispatchLedger.initialize_new(cfg_l)
            self.addCleanup(ledger.close)
            return ledger

        def _make_proxy(gate: Any, reg_id: str) -> Any:
            bound = self.mp.BoundDispatchContext(
                budget_line="B-01",
                registration_id=reg_id,
                preimage=self.mp.ArmRunPreimage(
                    registration_id=reg_id,
                    cluster_id="c-01",
                    arm="mem_min",
                    candidate_id=None,
                    run_index=0,
                    attempt_no=0,
                ),
                part="main",
                attempt_no=0,
                c_cap_usd_micros=1_000_000,
            )
            pcfg = self.mp.MeteringProxyConfig(
                model_endpoint=f"{up.base_url}/v1/messages",
                network_allowlist=(f"127.0.0.1:{up.port}",),
                prices=self.prices,
                profile_max_output_tokens=2_000,
                bound_context=bound,
                dispatch_gate=gate,
                expected_model_version=self.reg_model,
                allowed_request_body_keys=_TEST_BODY_KEYS,
                allowed_request_headers=_TEST_REQ_HEADERS,
            )
            return self.mp.MeteringProxyServer(pcfg)

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()

            # 1) Dispatch handler thread re-entering proxy.close() inside after_settle MUST NOT
            #    release the outer handler's _dispatch_serial_lock (rc stays >= 1 until handler exits).
            holder_p1: list[Any] = []
            rc_after_reentrant_close: list[int | None] = []
            reentrant_err: list[BaseException] = []

            class _CloseInAfterSettleGate:
                def __init__(self, inner: Any) -> None:
                    self._inner_gate = inner
                    self.budget_line = inner.budget_line

                def register_proxy(self, pid: str) -> None:
                    self._inner_gate.register_proxy(pid)

                def unregister_proxy(self, pid: str) -> None:
                    self._inner_gate.unregister_proxy(pid)

                def before_forward(self, ctx: Any) -> Any:
                    return self._inner_gate.before_forward(ctx)

                def after_settle(self, ctx: Any, token: Any, **kwargs: Any) -> None:
                    self._inner_gate.after_settle(ctx, token, **kwargs)
                    p = holder_p1[0]
                    try:
                        p.close()
                        rc_after_reentrant_close.append(
                            p._lock_recursion_count(p._dispatch_serial_lock)
                        )
                    except BaseException as exc:  # pragma: no cover
                        reentrant_err.append(exc)

            l1 = _make_ledger(tmp / "d1", "reg-d1")
            g1 = _CloseInAfterSettleGate(l1)
            p1 = _make_proxy(g1, "reg-d1")
            holder_p1.append(p1)
            p1.start()
            self.addCleanup(p1.close)

            body1 = json.dumps({"model": self.reg_model, "max_tokens": 100}).encode("utf-8")
            conn1 = http.client.HTTPConnection(p1.bind_host, p1.port, timeout=10)
            try:
                conn1.request(
                    "POST",
                    "/v1/messages",
                    body=body1,
                    headers={"Host": f"127.0.0.1:{up.port}", "Content-Type": "application/json"},
                )
                resp1 = conn1.getresponse()
                _ = resp1.read()
                self.assertEqual(resp1.status, 200)
            finally:
                conn1.close()
            self.assertEqual(reentrant_err, [])
            self.assertEqual(rc_after_reentrant_close, [1], "outer _dispatch_serial_lock must stay held")
            # After handler finishes, another thread must be able to acquire _dispatch_serial_lock immediately!
            acquired_other = threading.Event()

            def _check_serial_unlocked() -> None:
                if p1._dispatch_serial_lock.acquire(timeout=2.0):
                    p1._dispatch_serial_lock.release()
                    acquired_other.set()

            t_chk = threading.Thread(target=_check_serial_unlocked, daemon=True)
            t_chk.start()
            self.assertTrue(acquired_other.wait(timeout=3.0), "_dispatch_serial_lock remained locked")
            t_chk.join(timeout=1.0)
            p1.close()
            l1.stop_dispatch(reason="reentry_check")
            self.assertGreater(l1.prior_sum()["prior_settled_usd_micros"], 0)

            # 1b) Dispatch handler thread re-entering proxy.close() with KeyboardInterrupt inside
            #     _drain_dispatch_serial_lock MUST preserve the outer handler's _dispatch_serial_lock
            #     (rc stays 1, never drained to 0, so outer with-exit does not raise RuntimeError).
            holder_p1b: list[Any] = []
            rc_after_ki_close: list[int | None] = []
            ki_observed: list[bool] = []
            reentrant_ki_err: list[BaseException] = []
            drain_code = self.mp.MeteringProxyServer._drain_dispatch_serial_lock.__code__

            class _InterruptedCloseInAfterSettleGate:
                def __init__(self, inner: Any) -> None:
                    self._inner_gate = inner
                    self.budget_line = inner.budget_line

                def register_proxy(self, pid: str) -> None:
                    self._inner_gate.register_proxy(pid)

                def unregister_proxy(self, pid: str) -> None:
                    self._inner_gate.unregister_proxy(pid)

                def before_forward(self, ctx: Any) -> Any:
                    return self._inner_gate.before_forward(ctx)

                def after_settle(self, ctx: Any, token: Any, **kwargs: Any) -> None:
                    self._inner_gate.after_settle(ctx, token, **kwargs)
                    p = holder_p1b[0]
                    fired = [False]

                    def _tracer(frame: Any, event: str, _arg: Any) -> Any:
                        if frame.f_code is drain_code:
                            if event == "line" and not fired[0]:
                                # Fire right after the inner lock is acquired (rc == 2).
                                if (p._lock_recursion_count(p._dispatch_serial_lock) or 0) >= 2:
                                    fired[0] = True
                                    raise KeyboardInterrupt("dispatch thread close interrupt")
                            return _tracer
                        return None

                    sys.settrace(_tracer)
                    try:
                        p.close()
                    except KeyboardInterrupt:
                        ki_observed.append(True)
                    except BaseException as exc:  # pragma: no cover
                        reentrant_ki_err.append(exc)
                    finally:
                        sys.settrace(None)
                    rc_after_ki_close.append(
                        p._lock_recursion_count(p._dispatch_serial_lock)
                    )

            l1b = _make_ledger(tmp / "d1b", "reg-d1b")
            g1b = _InterruptedCloseInAfterSettleGate(l1b)
            p1b = _make_proxy(g1b, "reg-d1b")
            holder_p1b.append(p1b)
            p1b.start()
            self.addCleanup(p1b.close)

            conn1b = http.client.HTTPConnection(p1b.bind_host, p1b.port, timeout=10)
            try:
                conn1b.request(
                    "POST",
                    "/v1/messages",
                    body=body1,
                    headers={"Host": f"127.0.0.1:{up.port}", "Content-Type": "application/json"},
                )
                resp1b = conn1b.getresponse()
                _ = resp1b.read()
                self.assertEqual(resp1b.status, 200)
            finally:
                conn1b.close()
            self.assertEqual(reentrant_ki_err, [])
            self.assertEqual(ki_observed, [True], "expected KeyboardInterrupt inside _drain_dispatch_serial_lock")
            self.assertEqual(
                rc_after_ki_close,
                [1],
                "interrupted re-entrant close() must preserve outer _dispatch_serial_lock rc=1",
            )
            p1b.close()
            l1b.stop_dispatch(reason="reentry_ki_check")
            self.assertGreater(l1b.prior_sum()["prior_settled_usd_micros"], 0)

            # 2) Cleanup inspects ACTUAL gate registry state even if _registered_with_gate flag is False.
            l2 = _make_ledger(tmp / "d2", "reg-d2")
            p2 = _make_proxy(l2, "reg-d2")
            p2.start()
            self.addCleanup(p2.close)
            self.assertIn(p2._proxy_id, l2._active_proxies)
            p2._registered_with_gate = False
            p2.close()
            self.assertNotIn(p2._proxy_id, l2._active_proxies)
            l2.stop_dispatch(reason="actual_state_check")
            self.assertEqual(l2.prior_sum()["prior_settled_usd_micros"], 0)

            # 3) If unregister_proxy silently returns without removing proxy_id from gate registry,
            #    close() MUST raise RuntimeError (never silent success) and retry succeeds once fixed.
            class _NoopThenRealUnregGate:
                def __init__(self, inner: Any) -> None:
                    self._inner_gate = inner
                    self.budget_line = inner.budget_line
                    self.drop_unreg = True

                def register_proxy(self, pid: str) -> None:
                    self._inner_gate.register_proxy(pid)

                def unregister_proxy(self, pid: str) -> None:
                    if self.drop_unreg:
                        return None
                    self._inner_gate.unregister_proxy(pid)

                def before_forward(self, ctx: Any) -> Any:
                    return self._inner_gate.before_forward(ctx)

                def after_settle(self, ctx: Any, token: Any, **kwargs: Any) -> None:
                    return self._inner_gate.after_settle(ctx, token, **kwargs)

            l3 = _make_ledger(tmp / "d3", "reg-d3")
            g3 = _NoopThenRealUnregGate(l3)
            p3 = _make_proxy(g3, "reg-d3")
            p3.start()
            self.addCleanup(lambda: (setattr(g3, "drop_unreg", False), p3.close()))
            with self.assertRaisesRegex(RuntimeError, "remained registered"):
                p3.close()
            self.assertTrue(p3._registered_with_gate)
            self.assertIn(p3._proxy_id, l3._active_proxies)
            g3.drop_unreg = False
            p3.close()
            self.assertFalse(p3._registered_with_gate)
            self.assertNotIn(p3._proxy_id, l3._active_proxies)
            l3.stop_dispatch(reason="post_unreg_verify")
            self.assertEqual(l3.prior_sum()["prior_settled_usd_micros"], 0)

        # 4) _QuietThreadingHTTPServer.serve_forever() MUST immediately exit if stop was already requested
        #    before serve_forever() entered its loop (preventing spin/hang on startup rollback).
        srv = self.mp._QuietThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
        port_s = int(srv.server_address[1])

        def _cleanup_srv() -> None:
            try:
                if srv._serving:
                    self.mp.ThreadingHTTPServer.shutdown(srv)
            finally:
                srv.server_close()

        self.addCleanup(_cleanup_srv)
        self.assertFalse(srv.mark_stop_requested())
        t_srv = threading.Thread(
            target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        t_srv.start()
        t_srv.join(timeout=1.0)
        self.assertFalse(
            t_srv.is_alive(),
            f"serve_forever ignored prior stop request on port {port_s}",
        )
        srv.server_close()
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", port_s), timeout=1.0).close()

        # 4b) Interrupting every non-with-exit line of mark_stop_requested() MUST NOT leak _serve_lock
        #     (real-signal safety across with-exit is covered by the _thread.interrupt_main() test).
        import dis
        import inspect

        srv_trace = self.mp._QuietThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
        self.addCleanup(srv_trace.server_close)
        msr_fn = self.mp._QuietThreadingHTTPServer.mark_stop_requested
        msr_code = msr_fn.__code__
        msr_src, msr_start_ln = inspect.getsourcelines(msr_fn)
        msr_with_lines = {
            msr_start_ln + off
            for off, txt in enumerate(msr_src)
            if txt.lstrip().startswith("with ")
        }
        msr_first_off: dict[int, int] = {}
        msr_exit_offs: set[int] = set()
        msr_cur_ln: int | None = None
        for ins in dis.get_instructions(msr_code):
            if ins.starts_line is not None:
                msr_cur_ln = ins.starts_line
            if msr_cur_ln in msr_with_lines:
                if msr_cur_ln not in msr_first_off:
                    msr_first_off[msr_cur_ln] = ins.offset
                elif ins.offset > msr_first_off[msr_cur_ln]:
                    msr_exit_offs.add(ins.offset)

        msr_events: list[tuple[int, int]] = []
        msr_counts: dict[int, int] = {}

        def _rec_msr(frame: Any, event: str, _arg: Any) -> Any:
            if frame.f_code is msr_code:
                if event == "line":
                    occ = msr_counts.get(frame.f_lineno, 0) + 1
                    msr_counts[frame.f_lineno] = occ
                    if frame.f_lasti not in msr_exit_offs:
                        msr_events.append((frame.f_lineno, occ))
                return _rec_msr
            return None

        sys.settrace(_rec_msr)
        try:
            srv_trace.mark_stop_requested()
        finally:
            sys.settrace(None)
        self.assertGreaterEqual(len(msr_events), 3)

        for ln, occ in msr_events:
            srv_i = self.mp._QuietThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
            self.addCleanup(srv_i.server_close)
            seen: dict[int, int] = {}
            fired_msr = [0]

            def _inj_msr(
                frame: Any,
                event: str,
                _arg: Any,
                target_ln: int = ln,
                target_occ: int = occ,
                seen_map: dict[int, int] = seen,
                fired_box: list[int] = fired_msr,
            ) -> Any:
                if frame.f_code is msr_code:
                    if event == "line":
                        c = seen_map.get(frame.f_lineno, 0) + 1
                        seen_map[frame.f_lineno] = c
                        if frame.f_lineno == target_ln and c == target_occ:
                            fired_box[0] += 1
                            raise KeyboardInterrupt(f"msr:{target_ln}#{target_occ}")
                    return _inj_msr
                return None

            with self.assertRaises(KeyboardInterrupt):
                sys.settrace(_inj_msr)
                try:
                    srv_i.mark_stop_requested()
                finally:
                    sys.settrace(None)
            self.assertEqual(fired_msr[0], 1)
            other_done = threading.Event()

            def _other_call(s: Any = srv_i, ev: threading.Event = other_done) -> None:
                s.mark_stop_requested()
                s.shutdown()
                ev.set()

            t_other = threading.Thread(target=_other_call, daemon=True)
            t_other.start()
            self.assertTrue(
                other_done.wait(timeout=2.0),
                f"mark_stop_requested:{ln}#{occ} leaked _serve_lock to other thread",
            )
            t_other.join(timeout=1.0)
            srv_i.server_close()

    def test_real_signal_interrupt_main_releases_locks_for_third_thread(self) -> None:
        """Real _thread.interrupt_main() while waiting on locks must never leak locks to a third thread."""
        import _thread
        import signal
        import socket
        import sys
        import time

        # Earlier tests in the same unittest-discover process (e.g. kernel fixture generator)
        # can replace the process-wide SIGINT handler with sys.exit(130); restore Python's
        # default KeyboardInterrupt handler for this test and put the prior handler back on exit.
        prev_sigint = signal.signal(signal.SIGINT, signal.default_int_handler)
        self.addCleanup(signal.signal, signal.SIGINT, prev_sigint)

        dl_path = Path(__file__).resolve().parent.parent / "eval" / "runner" / "dispatch_ledger.py"
        spec = importlib.util.spec_from_file_location("rsia_dispatch_ledger", dl_path)
        assert spec is not None and spec.loader is not None
        dl = importlib.util.module_from_spec(spec)
        sys.modules["rsia_dispatch_ledger"] = dl
        spec.loader.exec_module(dl)

        up = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"model": self.reg_model, "usage": {"input_tokens": 1000, "output_tokens": 500}}
            )
        )
        self.addCleanup(up.close)

        def _make_ledger(base_dir: Path, reg_id: str) -> Any:
            ledger_dir = base_dir / "reports" / "gate0" / reg_id
            cfg_l = dl.HardStopConfig(
                ledger_root=base_dir,
                budget_line="B-01",
                registration_id=reg_id,
                authorization_seq=1,
                limit_total_usd_micros=5_000_000,
                dispatches_path=ledger_dir / "dispatches.jsonl",
                inflight_log_path=ledger_dir / "inflight.jsonl",
                part_limits_usd_micros={
                    "smoke": 500_000,
                    "pilot": 1_500_000,
                    "canary": 500_000,
                    "main": 2_500_000,
                },
            )
            ledger = dl.HardStopDispatchLedger.initialize_new(cfg_l)
            self.addCleanup(ledger.close)
            return ledger

        def _make_proxy(gate: Any, reg_id: str, run_index: int = 0) -> Any:
            bound = self.mp.BoundDispatchContext(
                budget_line="B-01",
                registration_id=reg_id,
                preimage=self.mp.ArmRunPreimage(
                    registration_id=reg_id,
                    cluster_id="c-01",
                    arm="mem_min",
                    candidate_id=None,
                    run_index=run_index,
                    attempt_no=0,
                ),
                part="main",
                attempt_no=0,
                c_cap_usd_micros=1_000_000,
            )
            pcfg = self.mp.MeteringProxyConfig(
                model_endpoint=f"{up.base_url}/v1/messages",
                network_allowlist=(f"127.0.0.1:{up.port}",),
                prices=self.prices,
                profile_max_output_tokens=2_000,
                bound_context=bound,
                dispatch_gate=gate,
                expected_model_version=self.reg_model,
                allowed_request_body_keys=_TEST_BODY_KEYS,
                allowed_request_headers=_TEST_REQ_HEADERS,
            )
            return self.mp.MeteringProxyServer(pcfg)

        def _do_one_call(proxy: Any) -> int:
            body = json.dumps({"model": self.reg_model, "max_tokens": 100}).encode("utf-8")
            conn = http.client.HTTPConnection(proxy.bind_host, proxy.port, timeout=10)
            try:
                conn.request(
                    "POST",
                    "/v1/messages",
                    body=body,
                    headers={"Host": f"127.0.0.1:{up.port}", "Content-Type": "application/json"},
                )
                resp = conn.getresponse()
                _ = resp.read()
                self.assertEqual(resp.status, 200)
            finally:
                conn.close()
            return proxy.arm_state().cost_usd_micros

        def _assert_third_thread_completes(fn: Any, label: str, timeout: float = 2.0) -> None:
            done = threading.Event()
            err: list[BaseException] = []

            def _t3() -> None:
                try:
                    fn()
                except BaseException as exc:  # pragma: no cover
                    err.append(exc)
                finally:
                    done.set()

            th3 = threading.Thread(target=_t3, daemon=True)
            th3.start()
            self.assertTrue(
                done.wait(timeout=timeout),
                f"{label}: third thread hung (>{timeout}s) after real _thread.interrupt_main()",
            )
            th3.join(timeout=1.0)
            if err:
                raise err[0]

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()

            # 1) _gate_has_proxy_registered under real _thread.interrupt_main():
            #    Thread 1 holds ledger._lock, waits for main to enter assertRaises, interrupts main,
            #    releases; Thread 3 must get ledger._lock and call stop_dispatch()/prior_sum().
            for trial in range(5):
                l1 = _make_ledger(tmp / f"sig_gate_{trial}", f"reg-sg-{trial}")
                p1 = _make_proxy(l1, f"reg-sg-{trial}")
                p1.start()
                self.addCleanup(p1.close)
                held = threading.Event()
                ready = threading.Event()

                def _t1_gate(
                    lock: Any = l1._lock,
                    ev_h: threading.Event = held,
                    ev_r: threading.Event = ready,
                ) -> None:
                    with lock:
                        ev_h.set()
                        ev_r.wait(timeout=5.0)
                        time.sleep(0.05)
                        _thread.interrupt_main()

                th1 = threading.Thread(target=_t1_gate, daemon=True)
                th1.start()
                self.assertTrue(held.wait(timeout=5.0))
                with self.assertRaises(KeyboardInterrupt):
                    ready.set()
                    p1._gate_has_proxy_registered(l1, p1._proxy_id)
                th1.join(timeout=5.0)

                def _t3_gate(p: Any = p1, l: Any = l1) -> None:
                    p.close()
                    l.stop_dispatch(reason="sig_gate_verify")
                    _ = l.prior_sum()

                _assert_third_thread_completes(_t3_gate, f"gate_has_proxy_registered#{trial}")
                self.assertNotIn(p1._proxy_id, l1._active_proxies)

            # 2) start() under real _thread.interrupt_main():
            for trial in range(3):
                l2 = _make_ledger(tmp / f"sig_start_{trial}", f"reg-ss-{trial}")
                p2 = _make_proxy(l2, f"reg-ss-{trial}")
                self.addCleanup(p2.close)
                held = threading.Event()
                ready = threading.Event()

                def _t1_start(
                    lock: Any = p2._close_lock,
                    ev_h: threading.Event = held,
                    ev_r: threading.Event = ready,
                ) -> None:
                    with lock:
                        ev_h.set()
                        ev_r.wait(timeout=5.0)
                        time.sleep(0.05)
                        _thread.interrupt_main()

                th1 = threading.Thread(target=_t1_start, daemon=True)
                th1.start()
                self.assertTrue(held.wait(timeout=5.0))
                with self.assertRaises(KeyboardInterrupt):
                    ready.set()
                    p2.start()
                th1.join(timeout=5.0)

                def _t3_start(p: Any = p2, l: Any = l2) -> None:
                    p.close()
                    l.stop_dispatch(reason="sig_start_verify")
                    _ = l.prior_sum()

                _assert_third_thread_completes(_t3_start, f"start#{trial}")
                self.assertIsNone(p2._server)
                self.assertNotIn(p2._proxy_id, l2._active_proxies)

            # 3) close() under real _thread.interrupt_main():
            for trial in range(3):
                l3 = _make_ledger(tmp / f"sig_close_{trial}", f"reg-sc-{trial}")
                p3 = _make_proxy(l3, f"reg-sc-{trial}")
                p3.start()
                self.addCleanup(p3.close)
                spend3 = _do_one_call(p3)
                port3 = p3.port
                held = threading.Event()
                ready = threading.Event()

                def _t1_close(
                    lock: Any = p3._close_lock,
                    ev_h: threading.Event = held,
                    ev_r: threading.Event = ready,
                ) -> None:
                    with lock:
                        ev_h.set()
                        ev_r.wait(timeout=5.0)
                        time.sleep(0.05)
                        _thread.interrupt_main()

                th1 = threading.Thread(target=_t1_close, daemon=True)
                th1.start()
                self.assertTrue(held.wait(timeout=5.0))
                with self.assertRaises(KeyboardInterrupt):
                    ready.set()
                    p3.close()
                th1.join(timeout=5.0)

                def _t3_close(p: Any = p3, l: Any = l3, expected: int = spend3) -> None:
                    p.close()
                    l.stop_dispatch(reason="sig_close_verify")
                    self.assertEqual(l.prior_sum()["prior_settled_usd_micros"], expected)

                _assert_third_thread_completes(_t3_close, f"close#{trial}")
                with self.assertRaises(OSError):
                    socket.create_connection(("127.0.0.1", port3), timeout=1.0).close()
                self.assertNotIn(p3._proxy_id, l3._active_proxies)

            # 4) _drain_dispatch_serial_lock() via close() under real _thread.interrupt_main():
            for trial in range(3):
                l4 = _make_ledger(tmp / f"sig_drain_{trial}", f"reg-sd-{trial}")
                p4 = _make_proxy(l4, f"reg-sd-{trial}")
                p4.start()
                self.addCleanup(p4.close)
                spend4 = _do_one_call(p4)
                port4 = p4.port
                held = threading.Event()
                ready = threading.Event()

                def _t1_drain(
                    p: Any = p4,
                    ev_h: threading.Event = held,
                    ev_r: threading.Event = ready,
                ) -> None:
                    with p._dispatch_serial_lock:
                        ev_h.set()
                        ev_r.wait(timeout=5.0)
                        # Wait until close() has closed the server and reached _drain_dispatch_serial_lock().
                        t_end = time.monotonic() + 2.0
                        while p._server is not None and time.monotonic() < t_end:
                            time.sleep(0.005)
                        time.sleep(0.04)
                        _thread.interrupt_main()

                th1 = threading.Thread(target=_t1_drain, daemon=True)
                th1.start()
                self.assertTrue(held.wait(timeout=5.0))
                with self.assertRaises(KeyboardInterrupt):
                    ready.set()
                    p4.close()
                th1.join(timeout=5.0)

                def _t3_drain(p: Any = p4, l: Any = l4, expected: int = spend4) -> None:
                    with p._dispatch_serial_lock:
                        pass
                    p.close()
                    l.stop_dispatch(reason="sig_drain_verify")
                    self.assertEqual(l.prior_sum()["prior_settled_usd_micros"], expected)

                _assert_third_thread_completes(_t3_drain, f"drain_dispatch_serial_lock#{trial}")
                with self.assertRaises(OSError):
                    socket.create_connection(("127.0.0.1", port4), timeout=1.0).close()
                self.assertNotIn(p4._proxy_id, l4._active_proxies)

        # 5) _QuietThreadingHTTPServer.mark_stop_requested() and shutdown() under real _thread.interrupt_main():
        for op_name in ("mark_stop_requested", "shutdown"):
            srv = self.mp._QuietThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
            self.addCleanup(srv.server_close)
            held = threading.Event()
            ready = threading.Event()

            def _t1_srv(
                lock: Any = srv._serve_lock,
                ev_h: threading.Event = held,
                ev_r: threading.Event = ready,
            ) -> None:
                with lock:
                    ev_h.set()
                    ev_r.wait(timeout=5.0)
                    time.sleep(0.05)
                    _thread.interrupt_main()

            th1 = threading.Thread(target=_t1_srv, daemon=True)
            th1.start()
            self.assertTrue(held.wait(timeout=5.0))
            with self.assertRaises(KeyboardInterrupt):
                ready.set()
                getattr(srv, op_name)()
            th1.join(timeout=5.0)
            _assert_third_thread_completes(
                lambda s=srv: (s.mark_stop_requested(), s.shutdown()),
                f"http_server.{op_name}",
            )
            srv.server_close()

    def test_loopback_upstream_refuses_non_placeholder_credential_with_zero_requests(self) -> None:
        """Loopback model_endpoint accepts only omitted credential or rsia-loopback-placeholder-*; real-looking keys refuse at construction with 0 requests (plan2:P0-5, plan2:LC-02a)."""
        self.assertEqual(
            self.mp.LOOPBACK_CREDENTIAL_PLACEHOLDER_PREFIX,
            "rsia-loopback-placeholder-",
        )
        upstream_hits: list[dict[str, str]] = []

        class _LoopbackSink(BaseHTTPRequestHandler):
            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                if n > 0:
                    self.rfile.read(n)
                upstream_hits.append({k.lower(): v for k, v in self.headers.items()})
                body = json.dumps(
                    {
                        "id": "msg-loop-guard",
                        "model": "example-model-v1",
                        "content": [{"type": "text", "text": "ok"}],
                        "usage": {"input_tokens": 10, "output_tokens": 5},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _LoopbackSink)
        port = int(srv.server_address[1])
        thr = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thr.start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close(), thr.join(timeout=2.0)))

        class _AllowGate:
            budget_line = "B-01"

            def before_forward(self, _ctx: Any) -> Any:
                return self.mp.PreForwardDecision(allowed=True)

            def after_settle(self, *_args: Any, **_kwargs: Any) -> None:
                return None

        gate = _AllowGate()
        gate.mp = self.mp  # type: ignore[attr-defined]
        prices = self.mp.PriceSnapshot.from_dict(_default_registration_prices())

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            # 1) Loopback + real-looking / non-placeholder keys -> refused at construction, 0 requests!
            for label, bad_key in (
                ("provider_a_like", "sk-ant-api03-0123456789abcdef0123456789abcdef"),
                ("provider_b_like", "sk-proj-0123456789abcdef0123456789abcdef"),
                ("generic_test_prefix", "zz-test-0123456789abcdef"),
                ("wrong_case_prefix", "RSIA-LOOPBACK-PLACEHOLDER-0123456789"),
                ("leading_space_prefix", " rsia-loopback-placeholder-0123456789"),
            ):
                with self.subTest(bad_loopback_key=label):
                    kpath = base / f"{label}.key"
                    kpath.write_text(bad_key + "\n", encoding="utf-8")
                    os.chmod(kpath, 0o600)
                    cfg = self.mp.MeteringProxyConfig(
                        model_endpoint=f"http://127.0.0.1:{port}/v1/messages",
                        network_allowlist=("127.0.0.1",),
                        prices=prices,
                        profile_max_output_tokens=2000,
                        bound_context=_arm_context(self.mp),
                        dispatch_gate=gate,
                        expected_model_version="example-model-v1",
                        allowed_request_body_keys=_TEST_BODY_KEYS,
                        allowed_request_headers=_TEST_REQ_HEADERS,
                        credential_file=kpath,
                    )
                    with self.assertRaisesRegex(ValueError, "rsia-loopback-placeholder-"):
                        self.mp.MeteringProxyServer(cfg)
            self.assertEqual(upstream_hits, [], "loopback fixture must receive 0 requests on refused keys")

            # 2) Loopback + omitted credential_file (None) -> allowed and injects no credential header.
            cfg_none = self.mp.MeteringProxyConfig(
                model_endpoint=f"http://127.0.0.1:{port}/v1/messages",
                network_allowlist=("127.0.0.1",),
                prices=prices,
                profile_max_output_tokens=2000,
                bound_context=_arm_context(self.mp),
                dispatch_gate=gate,
                expected_model_version="example-model-v1",
                allowed_request_body_keys=_TEST_BODY_KEYS,
                allowed_request_headers=_TEST_REQ_HEADERS,
                credential_file=None,
            )
            p_none = self.mp.MeteringProxyServer(cfg_none)
            p_none.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", p_none.port, timeout=10)
                try:
                    payload = json.dumps({"model": "example-model-v1", "max_tokens": 128}).encode("utf-8")
                    conn.putrequest("POST", "/v1/messages", skip_host=True, skip_accept_encoding=True)
                    conn.putheader("Host", f"127.0.0.1:{port}")
                    conn.putheader("Content-Type", "application/json")
                    conn.putheader("Content-Length", str(len(payload)))
                    conn.endheaders(payload)
                    resp = conn.getresponse()
                    resp.read()
                    self.assertEqual(resp.status, 200)
                finally:
                    conn.close()
            finally:
                p_none.close()
            self.assertEqual(len(upstream_hits), 1)
            self.assertNotIn("x-api-key", upstream_hits[0])

            # 3) Loopback + rsia-loopback-placeholder-* -> allowed and injects the placeholder header.
            ph_val = "rsia-loopback-placeholder-ci-fixture-0001"
            ph_path = base / "placeholder.key"
            ph_path.write_text(ph_val + "\n", encoding="utf-8")
            os.chmod(ph_path, 0o600)
            cfg_ph = self.mp.MeteringProxyConfig(
                model_endpoint=f"http://127.0.0.1:{port}/v1/messages",
                network_allowlist=("127.0.0.1",),
                prices=prices,
                profile_max_output_tokens=2000,
                bound_context=_arm_context(self.mp),
                dispatch_gate=gate,
                expected_model_version="example-model-v1",
                allowed_request_body_keys=_TEST_BODY_KEYS,
                allowed_request_headers=_TEST_REQ_HEADERS,
                credential_file=ph_path,
                credential_header="x-api-key",
            )
            p_ph = self.mp.MeteringProxyServer(cfg_ph)
            p_ph.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", p_ph.port, timeout=10)
                try:
                    payload = json.dumps({"model": "example-model-v1", "max_tokens": 128}).encode("utf-8")
                    conn.putrequest("POST", "/v1/messages", skip_host=True, skip_accept_encoding=True)
                    conn.putheader("Host", f"127.0.0.1:{port}")
                    conn.putheader("Content-Type", "application/json")
                    conn.putheader("Content-Length", str(len(payload)))
                    conn.endheaders(payload)
                    resp = conn.getresponse()
                    resp.read()
                    self.assertEqual(resp.status, 200)
                finally:
                    conn.close()
            finally:
                p_ph.close()
            self.assertEqual(len(upstream_hits), 2)
            self.assertEqual(upstream_hits[1].get("x-api-key"), ph_val)


if __name__ == "__main__":
    unittest.main()
