"""Tests for eval/runner/metering_proxy.py forwarding and metering.

Consumes docs/phase2/norms/n9-evidence-interfaces/vectors/metering.json and
exercises credential isolation, allowlist enforcement, SSE streaming usage
extraction, canary checks, wall-clock truncation, and token caps over local
loopback fake servers only (zero paid calls).

Covers plan2:P0-5, plan2:D-66, plan2:D-105, plan2:D-116, plan2:D-121,
plan2:AS-06, plan2:RV-98, plan2:RV-99, plan2:RV-104, and plan2:LC-02a.
"""

from __future__ import annotations

import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PROXY_PATH = ROOT / "eval" / "runner" / "metering_proxy.py"
METERING_VECTORS_PATH = (
    ROOT / "docs" / "phase2" / "norms" / "n9-evidence-interfaces" / "vectors" / "metering.json"
)


def _load_proxy() -> Any:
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
    return "zz-test-" + hashlib.sha256(tag.encode("utf-8")).hexdigest()[:32]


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

    def test_sse_output_must_come_from_message_delta_not_message_start(self) -> None:
        prices = self.mp.PriceSnapshot.from_dict(_default_registration_prices())
        sse_stream = (
            b"event: message_start\n"
            b'data: {"type":"message_start","message":{"usage":{"input_tokens":50,"output_tokens":5}}}\n\n'
            b"event: message_delta\n"
            b'data: {"type":"message_delta","usage":{}}\n\n'
        )
        parsed = self.mp.parse_sse_usage(sse_stream, prices, stream_complete=True)
        self.assertFalse(parsed.broken_before_message_delta)
        settlement = self.mp.settle_response(
            prices, 200, parsed.usage, reserve_u=77, broken_before_message_delta=False
        )
        self.assertTrue(settlement.usage_incomplete)
        self.assertEqual(settlement.settled, 77)
        self.assertEqual(settlement.counts_layer3, 0)


class CredentialAndBindGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mp = _load_proxy()

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_credential_file_0600_accepted_and_wider_modes_rejected(self) -> None:
        secret = _fake_secret("cred-perm")
        cred_path = self.root / "cred.key"
        cred_path.write_text(secret + "\n", encoding="utf-8")
        os.chmod(cred_path, 0o600)
        self.assertEqual(self.mp.load_credential_file(cred_path), secret)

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

        empty = self.root / "empty.key"
        empty.write_text("\n", encoding="utf-8")
        os.chmod(empty, 0o600)
        with self.assertRaises(ValueError):
            self.mp.load_credential_file(empty)

    def test_refuses_non_loopback_bind_host(self) -> None:
        prices = self.mp.PriceSnapshot.from_dict(_default_registration_prices())
        for bad_host in ("0.0.0.0", "192.0.2.1", "example.com"):
            with self.subTest(bind_host=bad_host):
                with self.assertRaises(ValueError):
                    self.mp.MeteringProxyServer(
                        self.mp.MeteringProxyConfig(
                            model_endpoint="http://127.0.0.1:19999/v1/messages",
                            network_allowlist=("127.0.0.1:19999",),
                            prices=prices,
                            profile_max_output_tokens=32_000,
                            bind_host=bad_host,
                        )
                    )

    def test_refuses_model_endpoint_outside_allowlist(self) -> None:
        prices = self.mp.PriceSnapshot.from_dict(_default_registration_prices())
        with self.assertRaises(ValueError):
            self.mp.MeteringProxyServer(
                self.mp.MeteringProxyConfig(
                    model_endpoint="http://127.0.0.1:19999/v1/messages",
                    network_allowlist=("127.0.0.1:18888",),
                    prices=prices,
                    profile_max_output_tokens=32_000,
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
        extra_allowlist: tuple[str, ...] = (),
        credential_file: Path | None = None,
        wall_clock_limit_ms: int = 3_600_000,
        main_cap_in: int | None = None,
        main_cap_out: int | None = None,
        pilot_cap_in: int = 3_000_000,
        pilot_cap_out: int = 80_000,
        margin_bytes: int = 4_096,
        clock_ms: Any = None,
    ) -> Any:
        allowlist = (f"127.0.0.1:{model_upstream.port}", *extra_allowlist)
        kwargs: dict[str, Any] = {}
        if clock_ms is not None:
            kwargs["clock_ms"] = clock_ms
        cfg = self.mp.MeteringProxyConfig(
            model_endpoint=f"{model_upstream.base_url}/v1/messages",
            network_allowlist=allowlist,
            prices=self.prices,
            profile_max_output_tokens=32_000,
            credential_file=self.cred_path if credential_file is None else credential_file,
            credential_header="x-api-key",
            wall_clock_limit_ms=wall_clock_limit_ms,
            main_cap_in=main_cap_in,
            main_cap_out=main_cap_out,
            pilot_cap_in=pilot_cap_in,
            pilot_cap_out=pilot_cap_out,
            margin_bytes=margin_bytes,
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

    def test_json_forwarding_injects_credential_only_to_model_and_meters_usage(self) -> None:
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
        # Preserve raw spacing and key order byte for byte.
        raw_body = b'{ "max_tokens" : 1000,  "messages": [ { "role": "user", "content": "hi" } ] }'
        status, resp_headers, resp_bytes = self._post(
            proxy,
            "/v1/messages",
            raw_body,
            headers={
                "X-RSIA-Arm-Run-Id": "a" * 32,
                "X-RSIA-Part": "main",
            },
        )
        self.assertEqual(status, 200)
        self.assertNotIn(self.secret.encode("utf-8"), resp_bytes)
        self.assertNotIn(self.secret, json.dumps(resp_headers))

        self.assertEqual(len(model_up.requests), 1)
        sent = model_up.requests[0]
        self.assertEqual(sent["body"], raw_body)
        self.assertEqual(sent["headers"].get("x-api-key"), self.secret)
        self.assertNotIn("x-rsia-arm-run-id", sent["headers"])

        # Expected actual cost:
        # 1_000*2_000_000 + 100*10_000_000 + 500*100_000
        # + 150*2_500_000 + 50*4_000_000
        # = 2e9 + 1e9 + 5e7 + 3.75e8 + 2e8 = 3_625_000_000 / 1e6 = 3_625
        arm = proxy.arm_state("a" * 32)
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
        self.assertEqual(arm.usage_incomplete_requests, 0)
        self.assertEqual(arm.over_reserve_requests, 0)
        self.assertEqual(arm.unclassified_usage_requests, 0)
        self.assertEqual(arm.models_seen, ["example-model-v1"])

        # Allowlisted non-model host receives ZERO credentials.
        conn = http.client.HTTPConnection(proxy.bind_host, proxy.port, timeout=10)
        try:
            conn.request(
                "GET",
                f"{pkg_up.base_url}/index.json",
                headers={"x-api-key": "client-supplied-should-strip"},
            )
            pkg_resp = conn.getresponse()
            self.assertEqual(pkg_resp.status, 200)
            pkg_resp.read()
        finally:
            conn.close()
        self.assertEqual(len(pkg_up.requests), 1)
        self.assertNotIn("x-api-key", pkg_up.requests[0]["headers"])
        self.assertNotIn("authorization", pkg_up.requests[0]["headers"])
        self.assertEqual(proxy.disallowed_egress_attempts, 0)

    def test_blocks_non_allowlisted_host_with_403_and_zero_outbound(self) -> None:
        model_up = _FakeUpstream(lambda h, r: _send_json_response(h, 200, {}))
        self.addCleanup(model_up.close)
        forbidden_up = _FakeUpstream(lambda h, r: _send_json_response(h, 200, {}))
        self.addCleanup(forbidden_up.close)

        proxy = self._start_proxy(model_up)
        conn = http.client.HTTPConnection(proxy.bind_host, proxy.port, timeout=10)
        try:
            conn.request("GET", f"{forbidden_up.base_url}/secret")
            resp = conn.getresponse()
            body = resp.read()
            self.assertEqual(resp.status, 403)
            self.assertNotIn(self.secret.encode("utf-8"), body)
        finally:
            conn.close()

        self.assertEqual(len(forbidden_up.requests), 0)
        self.assertEqual(proxy.disallowed_egress_attempts, 1)

    def test_streaming_sse_extracts_message_start_and_last_message_delta(self) -> None:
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
                b'data: {"type":"message_delta","usage":{"output_tokens":250}}\n\n'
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
            proxy,
            "/v1/messages",
            b'{"stream":true,"max_tokens":1000}',
            headers={"X-RSIA-Arm-Run-Id": "b" * 32, "X-RSIA-Part": "main"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, b"".join(sse_chunks))
        arm = proxy.arm_state("b" * 32)
        self.assertEqual(arm.usage_incomplete_requests, 0)
        self.assertEqual(arm.input_tokens, 1600)
        # Takes LAST message_delta (250), not first (10) or message_start (1).
        self.assertEqual(arm.output_tokens, 250)
        self.assertEqual(arm.models_seen, ["stream-model-1"])
        # Cost = ceil((500*2e6 + 1000*1e5 + 100*2.5e6 + 250*10e6) / 1e6)
        # = ceil((1e9 + 1e8 + 2.5e8 + 2.5e9) / 1e6) = ceil(3850) = 3850
        self.assertEqual(arm.cost_usd_micros, 3850)

    def test_broken_sse_before_message_delta_marks_usage_incomplete_and_does_not_void_arm(
        self,
    ) -> None:
        call_count = 0

        def flaky_handler(handler: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                # Stream closes after message_start with no message_delta.
                partial = (
                    b"event: message_start\n"
                    b'data: {"type":"message_start","message":{"usage":{"input_tokens":50}}}\n\n'
                )
                handler.send_response(200)
                handler.send_header("Content-Type", "text/event-stream")
                handler.send_header("Content-Length", str(len(partial)))
                handler.end_headers()
                handler.wfile.write(partial)
            else:
                _send_json_response(
                    handler,
                    200,
                    {"model": "m1", "usage": {"input_tokens": 10, "output_tokens": 20}},
                )

        model_up = _FakeUpstream(flaky_handler)
        self.addCleanup(model_up.close)
        proxy = self._start_proxy(model_up)

        req_body = b'{"stream":true,"max_tokens":100}'
        expected_u = self.mp.compute_general_reserve(
            self.prices, len(req_body), 100, 32_000, margin_bytes=4_096
        )
        s1, _, _ = self._post(
            proxy,
            "/v1/messages",
            req_body,
            headers={"X-RSIA-Arm-Run-Id": "c" * 32, "X-RSIA-Part": "main"},
        )
        self.assertEqual(s1, 200)
        arm = proxy.arm_state("c" * 32)
        self.assertEqual(arm.usage_incomplete_requests, 1)
        # Reserve-settled usage_incomplete does NOT count into Layer 3 usage cost!
        self.assertEqual(arm.cost_usd_micros, 0)
        self.assertEqual(arm.reserve_settled_usd_micros, expected_u)

        # Arm run is not voided; a second call still completes and bills actual usage.
        s2, _, _ = self._post(
            proxy,
            "/v1/messages",
            b'{"max_tokens":100}',
            headers={"X-RSIA-Arm-Run-Id": "c" * 32, "X-RSIA-Part": "main"},
        )
        self.assertEqual(s2, 200)
        arm = proxy.arm_state("c" * 32)
        self.assertEqual(arm.usage_incomplete_requests, 1)
        self.assertGreater(arm.cost_usd_micros, 0)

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
        # Tiny margin so 500k input tokens exceeds reserve u -> triggers over_reserve!
        proxy = self._start_proxy(model_up, margin_bytes=16)

        s1, _, _ = self._post(
            proxy,
            "/v1/messages",
            b'{"max_tokens":10}',
            headers={"X-RSIA-Arm-Run-Id": "d" * 32, "X-RSIA-Part": "main"},
        )
        self.assertEqual(s1, 529)
        arm = proxy.arm_state("d" * 32)
        self.assertEqual(arm.cost_usd_micros, 0)
        self.assertEqual(arm.reserve_settled_usd_micros, 0)
        self.assertEqual(arm.usage_incomplete_requests, 0)

        s2, _, _ = self._post(
            proxy,
            "/v1/messages",
            b'{"max_tokens":10}',
            headers={"X-RSIA-Arm-Run-Id": "d" * 32, "X-RSIA-Part": "main"},
        )
        self.assertEqual(s2, 200)
        arm = proxy.arm_state("d" * 32)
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
        proxy = self._start_proxy(model_up)

        oversize = json.dumps(
            {"max_tokens": 2000, "prompt": "x" * 4000}
        ).encode("utf-8")
        s1, _, b1 = self._post(
            proxy,
            "/v1/messages",
            oversize,
            headers={"X-RSIA-Arm-Run-Id": "cu-" + "1" * 32, "X-RSIA-Part": "canary"},
        )
        self.assertEqual(s1, 400)
        self.assertIn(b"canary_oversize", b1)
        self.assertEqual(len(model_up.requests), 0)
        self.assertTrue(proxy.arm_state("cu-" + "1" * 32).canary_oversize)

        # Valid canary probe with cache marker is also refused before dispatch.
        cached = json.dumps(
            {"max_tokens": 2000, "cache_control": {"type": "ephemeral"}}
        ).encode("utf-8")
        s2, _, b2 = self._post(
            proxy,
            "/v1/messages",
            cached,
            headers={"X-RSIA-Arm-Run-Id": "cu-" + "2" * 32, "X-RSIA-Part": "canary"},
        )
        self.assertEqual(s2, 400)
        self.assertIn(b"canary_oversize", b2)
        self.assertEqual(len(model_up.requests), 0)

        # Valid canary probe dispatches; upstream returning input_tokens=4001 marks canary_oversize.
        good_probe = json.dumps({"max_tokens": 2000, "prompt": "ok"}).encode("utf-8")
        s3, _, _ = self._post(
            proxy,
            "/v1/messages",
            good_probe,
            headers={"X-RSIA-Arm-Run-Id": "cu-" + "3" * 32, "X-RSIA-Part": "canary"},
        )
        self.assertEqual(s3, 200)
        self.assertEqual(len(model_up.requests), 1)
        self.assertTrue(proxy.arm_state("cu-" + "3" * 32).canary_oversize)

    def test_wall_clock_2s_truncates_arm_and_excludes_inter_session_gaps(self) -> None:
        model_up = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"usage": {"input_tokens": 10, "output_tokens": 5}}
            )
        )
        self.addCleanup(model_up.close)
        proxy = self._start_proxy(model_up, wall_clock_limit_ms=2_000)
        arm_id = "e" * 32

        # Two completed sessions: 900ms + 900ms = 1800ms (< 2000ms), with 50s gap excluded.
        proxy.record_session(arm_id, 0, 900)
        proxy.record_session(arm_id, 50_000, 50_900)
        s1, _, _ = self._post(
            proxy,
            "/v1/messages",
            b'{"max_tokens":10}',
            headers={"X-RSIA-Arm-Run-Id": arm_id, "X-RSIA-Part": "main"},
        )
        self.assertEqual(s1, 200)
        self.assertEqual(proxy.arm_state(arm_id).truncation_reason, "none")

        # Third session pushes cumulative wall clock to 2000ms -> truncated_wall_clock.
        proxy.record_session(arm_id, 90_000, 90_200)
        s2, _, b2 = self._post(
            proxy,
            "/v1/messages",
            b'{"max_tokens":10}',
            headers={"X-RSIA-Arm-Run-Id": arm_id, "X-RSIA-Part": "main"},
        )
        self.assertEqual(s2, 429)
        self.assertIn(b"truncated_wall_clock", b2)
        arm = proxy.arm_state(arm_id)
        self.assertEqual(arm.truncation_reason, "truncated_wall_clock")
        self.assertEqual(arm.y_forced, 0)
        self.assertEqual(len(model_up.requests), 1)

    def test_main_token_cap_exceeded_marks_without_truncating_and_pilot_cap_truncates(
        self,
    ) -> None:
        model_up = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"usage": {"input_tokens": 1_000, "output_tokens": 50}}
            )
        )
        self.addCleanup(model_up.close)
        proxy = self._start_proxy(
            model_up,
            main_cap_in=1_500,
            main_cap_out=500,
            pilot_cap_in=1_500,
            pilot_cap_out=500,
        )

        # Main stage: exceeds cap_in after 2nd call -> token_cap_exceeded=True, NO truncation.
        main_arm = "f" * 32
        for _ in range(3):
            st, _, _ = self._post(
                proxy,
                "/v1/messages",
                b'{"max_tokens":100}',
                headers={"X-RSIA-Arm-Run-Id": main_arm, "X-RSIA-Part": "main"},
            )
            self.assertEqual(st, 200)
        m_state = proxy.arm_state(main_arm)
        self.assertTrue(m_state.token_cap_exceeded)
        self.assertEqual(m_state.truncation_reason, "none")
        self.assertIsNone(m_state.y_forced)

        # Pilot stage: reaching pilot_cap_in after 2nd call -> truncated_pilot, 3rd refused.
        pilot_arm = "0" * 32
        self.assertEqual(
            self._post(
                proxy,
                "/v1/messages",
                b'{"max_tokens":100}',
                headers={"X-RSIA-Arm-Run-Id": pilot_arm, "X-RSIA-Part": "pilot"},
            )[0],
            200,
        )
        self.assertEqual(
            self._post(
                proxy,
                "/v1/messages",
                b'{"max_tokens":100}',
                headers={"X-RSIA-Arm-Run-Id": pilot_arm, "X-RSIA-Part": "pilot"},
            )[0],
            200,
        )
        p_state = proxy.arm_state(pilot_arm)
        self.assertEqual(p_state.truncation_reason, "truncated_pilot")
        self.assertEqual(p_state.y_forced, 0)
        s3, _, b3 = self._post(
            proxy,
            "/v1/messages",
            b'{"max_tokens":100}',
            headers={"X-RSIA-Arm-Run-Id": pilot_arm, "X-RSIA-Part": "pilot"},
        )
        self.assertEqual(s3, 429)
        self.assertIn(b"truncated_pilot", b3)

    def test_live_session_wall_clock_truncates_mid_session(self) -> None:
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
        arm_id = "1" * 32
        proxy.start_session(arm_id)
        now[0] = 2_500  # 1_500ms elapsed (< 2_000ms)
        self.assertEqual(
            self._post(
                proxy,
                "/v1/messages",
                b'{"max_tokens":10}',
                headers={"X-RSIA-Arm-Run-Id": arm_id, "X-RSIA-Part": "main"},
            )[0],
            200,
        )
        now[0] = 3_000  # 2_000ms elapsed (>= 2_000ms)
        st, _, body = self._post(
            proxy,
            "/v1/messages",
            b'{"max_tokens":10}',
            headers={"X-RSIA-Arm-Run-Id": arm_id, "X-RSIA-Part": "main"},
        )
        self.assertEqual(st, 429)
        self.assertIn(b"truncated_wall_clock", body)
        self.assertEqual(len(model_up.requests), 1)

    def test_rejects_bad_context_headers_connect_and_truncated_tcp_stream(self) -> None:
        def trunc_handler(handler: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            partial = (
                b"event: message_start\n"
                b'data: {"type":"message_start","message":{"usage":{"input_tokens":5}}}\n\n'
            )
            handler.send_response(200)
            handler.send_header("Content-Type", "text/event-stream")
            handler.send_header("Content-Length", str(len(partial) + 500))
            handler.end_headers()
            handler.wfile.write(partial)
            handler.wfile.flush()
            handler.close_connection = True

        model_up = _FakeUpstream(trunc_handler)
        self.addCleanup(model_up.close)
        proxy = self._start_proxy(model_up)

        # Bad part and negative attempt refused before upstream dispatch.
        s_part, _, _ = self._post(
            proxy, "/v1/messages", b"{}", headers={"X-RSIA-Part": "not_a_part"}
        )
        self.assertEqual(s_part, 400)
        s_att, _, _ = self._post(
            proxy, "/v1/messages", b"{}", headers={"X-RSIA-Attempt-No": "-1"}
        )
        self.assertEqual(s_att, 400)
        s_json, _, _ = self._post(proxy, "/v1/messages", b"not-json")
        self.assertEqual(s_json, 400)
        self.assertEqual(len(model_up.requests), 0)

        # CONNECT tunnel forbidden and counted if non-allowlisted.
        conn = http.client.HTTPConnection(proxy.bind_host, proxy.port, timeout=10)
        try:
            conn.request("CONNECT", "evil.example:443")
            c_resp = conn.getresponse()
            c_resp.read()
            self.assertEqual(c_resp.status, 403)
        finally:
            conn.close()
        self.assertEqual(proxy.disallowed_egress_attempts, 1)

        # Mid-body TCP truncation triggers usage_incomplete and settles reserve_u.
        arm_id = "2" * 32
        req_body = b'{"stream":true}'
        expected_u = self.mp.compute_general_reserve(
            self.prices, len(req_body), None, 32_000, margin_bytes=4_096
        )
        st, _, _ = self._post(
            proxy,
            "/v1/messages",
            req_body,
            headers={"X-RSIA-Arm-Run-Id": arm_id, "X-RSIA-Part": "main"},
        )
        self.assertEqual(st, 200)
        arm = proxy.arm_state(arm_id)
        self.assertEqual(arm.usage_incomplete_requests, 1)
        self.assertEqual(arm.cost_usd_micros, 0)
        self.assertEqual(arm.reserve_settled_usd_micros, expected_u)

    def test_chunked_request_body_forwarded_verbatim(self) -> None:
        model_up = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"usage": {"input_tokens": 20, "output_tokens": 10}}
            )
        )
        self.addCleanup(model_up.close)
        proxy = self._start_proxy(model_up)

        payload = b'{"max_tokens":50,"messages":[{"role":"user","content":"chunked"}]}'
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
            conn.putheader("X-RSIA-Arm-Run-Id", "3" * 32)
            conn.putheader("X-RSIA-Part", "main")
            conn.endheaders()
            conn.send(chunked)
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 200)
        finally:
            conn.close()
        self.assertEqual(len(model_up.requests), 1)
        self.assertEqual(model_up.requests[0]["body"], payload)


if __name__ == "__main__":
    unittest.main()
