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

    def __init__(self, decision_fn: Any = None) -> None:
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
                )
            )
        # Non-loopback https:// model_endpoint is allowed to construct.
        https_proxy = self.mp.MeteringProxyServer(
            self.mp.MeteringProxyConfig(
                model_endpoint="https://api.example.invalid/v1/messages",
                network_allowlist=("api.example.invalid",),
                prices=prices,
                profile_max_output_tokens=32_000,
                bound_context=ctx,
            )
        )
        self.assertEqual(https_proxy.bound_context, ctx)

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
        with self.assertRaises(ValueError):
            self.mp.MeteringProxyServer(
                self.mp.MeteringProxyConfig(
                    model_endpoint="http://127.0.0.1:19999/v1/messages",
                    network_allowlist=("127.0.0.1:18888",),
                    prices=prices,
                    profile_max_output_tokens=32_000,
                    bound_context=_arm_context(self.mp),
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
        max_request_body_bytes: int = 16 * 1024 * 1024,
        max_response_body_bytes: int = 32 * 1024 * 1024,
        dispatch_gate: Any = None,
        clock_ms: Any = None,
        model_endpoint_override: str | None = None,
    ) -> Any:
        allowlist = (f"127.0.0.1:{model_upstream.port}", *extra_allowlist)
        kwargs: dict[str, Any] = {}
        if clock_ms is not None:
            kwargs["clock_ms"] = clock_ms
        ctx = bound_context if bound_context is not None else _arm_context(self.mp)
        cfg = self.mp.MeteringProxyConfig(
            model_endpoint=model_endpoint_override or f"{model_upstream.base_url}/v1/messages",
            network_allowlist=allowlist,
            prices=self.prices,
            profile_max_output_tokens=32_000,
            bound_context=ctx,
            credential_file=self.cred_path if credential_file is None else credential_file,
            credential_header="x-api-key",
            wall_clock_limit_ms=wall_clock_limit_ms,
            main_cap_in=main_cap_in,
            main_cap_out=main_cap_out,
            pilot_cap_in=pilot_cap_in,
            pilot_cap_out=pilot_cap_out,
            margin_bytes=margin_bytes,
            max_request_body_bytes=max_request_body_bytes,
            max_response_body_bytes=max_response_body_bytes,
            dispatch_gate=dispatch_gate,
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
        raw_body = b'{ "max_tokens" : 1000,  "messages": [ { "role": "user", "content": "hi" } ] }'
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

        req_body = b'{"max_tokens":100}'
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

        status, _, body = self._post(proxy, "/v1/messages", b'{"stream":true,"max_tokens":1000}')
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

        req_body = b'{"stream":true,"max_tokens":100}'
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
        self.assertEqual(self._post(proxy, "/v1/messages", b'{"max_tokens":100}')[0], 200)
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
            credential_file=self.cred_path,
            dispatch_gate=spy,
            upstream_timeout_secs=2.0,
        )
        proxy = self.mp.MeteringProxyServer(cfg)
        proxy.start()
        self.addCleanup(proxy.close)

        req_body = b'{"max_tokens":100}'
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

        s1, _, _ = self._post(proxy, "/v1/messages", b'{"max_tokens":100}')
        self.assertEqual(s1, 200)
        self.assertEqual(len(spy.after_calls), 1)
        self.assertEqual(spy.after_calls[0]["token"], "tok-ok")
        self.assertEqual(spy.after_calls[0]["settled_by"], "usage")
        self.assertEqual(spy.after_calls[0]["terminal_reason"], "completed")

        s2, _, b2 = self._post(proxy, "/v1/messages", b'{"max_tokens":100}')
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

        self.assertEqual(self._post(proxy, "/v1/messages", b'{"max_tokens":10}')[0], 529)
        arm = proxy.arm_state()
        self.assertEqual(arm.cost_usd_micros, 0)
        self.assertEqual(arm.reserve_settled_usd_micros, 0)

        self.assertEqual(self._post(proxy, "/v1/messages", b'{"max_tokens":10}')[0], 200)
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
        good_probe = json.dumps({"max_tokens": 2000, "prompt": "ok"}).encode("utf-8")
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
        self.assertEqual(self._post(proxy, "/v1/messages", b'{"max_tokens":10}')[0], 200)
        self.assertEqual(proxy.arm_state().truncation_reason, "none")

        # Live session pushes elapsed to 2000ms -> truncated_wall_clock.
        proxy.start_session()
        now[0] = 1_200
        s2, _, b2 = self._post(proxy, "/v1/messages", b'{"max_tokens":10}')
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
        self.assertEqual(self._post(p_pilot, "/v1/messages", b'{"max_tokens":10}')[0], 200)
        self.assertEqual(p_pilot.arm_state().truncation_reason, "none")
        self.assertEqual(self._post(p_pilot, "/v1/messages", b'{"max_tokens":10}')[0], 200)
        self.assertEqual(p_pilot.arm_state().truncation_reason, "truncated_pilot")
        self.assertEqual(p_pilot.arm_state().y_forced, 0)
        self.assertEqual(self._post(p_pilot, "/v1/messages", b'{"max_tokens":10}')[0], 429)

        # Main equality check: == main_cap_in/out is NOT exceeded; +1 IS exceeded without truncation!
        main_ctx = _arm_context(
            self.mp, cluster_id="c-main", part="main", c_cap_usd_micros=5_000_000
        )
        p_main = self._start_proxy(
            model_up, bound_context=main_ctx, main_cap_in=1_000, main_cap_out=500
        )
        self.assertEqual(self._post(p_main, "/v1/messages", b'{"max_tokens":10}')[0], 200)
        self.assertFalse(p_main.arm_state().token_cap_exceeded)
        self.assertEqual(self._post(p_main, "/v1/messages", b'{"max_tokens":10}')[0], 200)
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
            body = b'{"max_tokens":50}'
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
        st_r, _, _ = self._post(p_small_resp, "/v1/messages", b'{"max_tokens":50}')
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
            st, _, _ = self._post(proxy, "/v1/messages", b'{"max_tokens":100}')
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
            res10.append(self._post(p_main, "/v1/messages", b'{"max_tokens":50}')[0])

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
