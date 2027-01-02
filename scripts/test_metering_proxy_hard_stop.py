"""Tests for three-tier spend hard stops and crash-safe dispatch persistence.

Consumes n9 conformance vectors:
  - vectors/metering.json (hard_stop)
  - vectors/arm-run-id.json
  - vectors/call-unit-id.json
  - vectors/call-unit-outcome.json
  - vectors/dispatch-prior.json (cases and integrity_cases)

Exercises live loopback MeteringProxyServer with HardStopDispatchLedger over
local fake servers only (zero paid calls), including cross-process exclusive
directory locking, explicit storage initialization with dir fsync, pinned
open-fd dev/inode/size verification, torn-tail backup/repair, persistent stop
markers, B-05 $1.20 per-call-unit cap, unweakable $5 smoke ceiling, crash
kills between every write and fsync, and exact prior_sum() parity with
scripts/validate_budget_authorization.py.

Covers plan2:P0-5, plan2:B-01, plan2:B-05, plan2:G0-03, plan2:D-79,
plan2:D-105, plan2:D-116, plan2:D-121, plan2:RV-101, and plan2:LC-02a.
"""

from __future__ import annotations

import dataclasses
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
NORMS = ROOT / "docs" / "phase2" / "norms" / "n9-evidence-interfaces"
LEDGER_PATH = ROOT / "eval" / "runner" / "dispatch_ledger.py"
PROXY_PATH = ROOT / "eval" / "runner" / "metering_proxy.py"


def _load_module(name: str, path: Path) -> Any:
    if not path.is_file():
        raise FileNotFoundError(f"module missing: {path}")
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    previous, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules[name] = module
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


def _default_prices(mp: Any) -> Any:
    return mp.PriceSnapshot.from_dict(
        {
            "input_micros_per_mtok": 2_000_000,
            "output_micros_per_mtok": 10_000_000,
            "usage_fields": {"input": "input_tokens", "output": "output_tokens"},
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
    )


def _arm_ctx(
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


def _cu_ctx(
    mp: Any,
    *,
    budget_line: str = "B-01",
    registration_id: str | None = "reg-g0-01",
    kind: str = "smoke",
    name: str = "smoke-1",
    part: str | None = "smoke",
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
    def __init__(self, handler_fn: Any) -> None:
        self.requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._handler_fn = handler_fn
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else b""
                rec = {
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": body,
                }
                with outer._lock:
                    outer.requests.append(rec)
                outer._handler_fn(self, rec)

        class Server(ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True
            request_queue_size = 128

        self._server = Server(("127.0.0.1", 0), Handler)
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


def _send_json(handler: BaseHTTPRequestHandler, status: int, payload: dict[str, Any]) -> None:
    raw = json.dumps(payload).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(raw)))
    handler.end_headers()
    handler.wfile.write(raw)


class ConformanceVectorHardStopTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.dl = _load_module("rsia_dispatch_ledger", LEDGER_PATH)

    def test_hard_stop_vectors(self) -> None:
        vectors = json.loads((NORMS / "vectors" / "metering.json").read_text(encoding="utf-8"))
        for case in vectors["hard_stop"]:
            with self.subTest(name=case["name"]):
                inp = case["input"]
                decision = self.dl.check_hard_stops(
                    settled_total=inp["settled_total"],
                    inflight_total=inp["inflight_total"],
                    u=inp["u"],
                    limit_total=inp["limit_total"],
                    settled_part=inp["settled_part"],
                    inflight_part=inp["inflight_part"],
                    limit_part=inp["limit_part"],
                    usage_reported_settled_arm=inp["usage_reported_settled_arm"],
                    c_cap=inp["c_cap"],
                    unit_kind="arm_run",
                )
                self.assertEqual(decision.refused, case["expected"]["refused"])
                self.assertEqual(list(decision.layers_hit), case["expected"]["layers_hit"])

    def test_arm_run_id_vectors(self) -> None:
        vectors = json.loads((NORMS / "vectors" / "arm-run-id.json").read_text(encoding="utf-8"))
        for case in vectors["cases"]:
            with self.subTest(name=case["name"]):
                inp = case["input"]
                preimage = self.dl.canonical_jcs_bytes(inp)
                self.assertEqual(preimage.decode("utf-8"), case["canonical_utf8"])
                self.assertEqual(preimage.hex(), case["canonical_hex"])
                self.assertEqual(hashlib.sha256(preimage).hexdigest(), case["sha256"])
                derived = self.dl.derive_arm_run_id(
                    registration_id=inp["registration_id"],
                    cluster_id=inp["cluster_id"],
                    arm=inp["arm"],
                    candidate_id=inp["candidate_id"],
                    run_index=inp["run_index"],
                    attempt_no=inp["attempt_no"],
                )
                self.assertEqual(derived, case["expected"])

    def test_call_unit_id_vectors_and_unhashable_budget_line_raises_value_error(self) -> None:
        vectors = json.loads((NORMS / "vectors" / "call-unit-id.json").read_text(encoding="utf-8"))
        for case in vectors["cases"]:
            with self.subTest(name=case["name"]):
                inp = case["input"]
                preimage = self.dl.canonical_jcs_bytes(inp)
                self.assertEqual(preimage.decode("utf-8"), case["canonical_utf8"])
                derived = self.dl.derive_call_unit_id(
                    budget_line=inp["budget_line"],
                    registration_id=inp["registration_id"],
                    kind=inp["kind"],
                    name=inp["name"],
                    attempt_no=inp["attempt_no"],
                )
                self.assertEqual(derived, case["expected"])

        for bad_line in (["B-01"], {"budget_line": "B-01"}, 123):
            with self.subTest(bad_line=bad_line):
                with self.assertRaises(ValueError):
                    self.dl.derive_call_unit_id(bad_line, None, "smoke", "s1", 0)

    def test_call_unit_outcome_vectors(self) -> None:
        vectors = json.loads(
            (NORMS / "vectors" / "call-unit-outcome.json").read_text(encoding="utf-8")
        )
        for case in vectors["cases"]:
            with self.subTest(name=case["name"]):
                defects = self.dl.validate_call_unit_outcome_keys(case["input"])
                self.assertEqual(len(defects) == 0, case["valid"], defects)

    def test_dispatch_prior_cases_and_integrity_vectors(self) -> None:
        vectors = json.loads(
            (NORMS / "vectors" / "dispatch-prior.json").read_text(encoding="utf-8")
        )
        for group in ("cases", "integrity_cases"):
            for case in vectors[group]:
                with self.subTest(group=group, name=case["name"]):
                    inp = case["input"]
                    parts_by_seq = {int(k): tuple(v) for k, v in inp["parts_by_seq"].items()}
                    res = self.dl.verify_prior_dispatches(
                        target_seq=inp["target_seq"],
                        declared_settled=inp["declared_settled"],
                        declared_open_reserve=inp["declared_open_reserve"],
                        previous_file_settled=inp["previous_file_settled"],
                        parts_by_seq=parts_by_seq,
                        prior_dispatches=inp["prior_dispatches"],
                        same_series=inp["same_series"],
                    )
                    self.assertEqual(res.accepted, case["expected"]["accepted"], res)
                    self.assertEqual(res.failed_check, case["expected"]["failed_check"], res)

    def test_smoke_and_b05_ceilings_exact_boundaries_and_unweakable(self) -> None:
        # Smoke: u == 5_000_000 allowed; u == 5_000_001 refused!
        ok_eq = self.dl.check_hard_stops(
            settled_total=0,
            inflight_total=0,
            u=5_000_000,
            limit_total=15_000_000,
            unit_kind="smoke",
        )
        self.assertFalse(ok_eq.refused)
        over_1 = self.dl.check_hard_stops(
            settled_total=0,
            inflight_total=0,
            u=5_000_001,
            limit_total=15_000_000,
            unit_kind="smoke",
        )
        self.assertTrue(over_1.refused)
        self.assertEqual(over_1.reason, "smoke_per_call_ceiling")

        # Default ceiling cannot be relaxed or disabled.
        self.assertEqual(self.dl.DEFAULT_SMOKE_PER_CALL_CEILING_MICROS, 5_000_000)
        for bad_ceil in (None, -1, 0, True, False, 5e6, 5_000_001, 10**30):
            with self.subTest(bad_smoke_ceiling=bad_ceil):
                with self.assertRaises(ValueError):
                    self.dl.check_hard_stops(
                        settled_total=0,
                        inflight_total=0,
                        u=10,
                        limit_total=10_000,
                        unit_kind="smoke",
                        smoke_per_call_ceiling=bad_ceil,
                    )

        # B-05 golden_trace: cumulative 1_200_000 allowed; 1_200_001 refused!
        ok_b05 = self.dl.check_hard_stops(
            settled_total=1_000_000,
            inflight_total=0,
            u=200_000,
            limit_total=120_000_000,
            unit_kind="golden_trace",
            settled_call_unit=1_000_000,
            inflight_call_unit=0,
        )
        self.assertFalse(ok_b05.refused)
        over_b05 = self.dl.check_hard_stops(
            settled_total=1_000_000,
            inflight_total=0,
            u=200_001,
            limit_total=120_000_000,
            unit_kind="golden_trace",
            settled_call_unit=1_000_000,
            inflight_call_unit=0,
        )
        self.assertTrue(over_b05.refused)
        self.assertEqual(over_b05.reason, "golden_trace_unit_ceiling")

        for bad_g in (None, -1, True, 1.2e6, 1_200_001):
            with self.subTest(bad_golden_ceiling=bad_g):
                with self.assertRaises(ValueError):
                    self.dl.check_hard_stops(
                        settled_total=0,
                        inflight_total=0,
                        u=10,
                        limit_total=10_000,
                        unit_kind="golden_trace",
                        golden_trace_unit_ceiling=bad_g,
                    )


class HardStopProxyIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mp = _load_module("rsia_metering_proxy", PROXY_PATH)
        cls.dl = _load_module("rsia_dispatch_ledger", LEDGER_PATH)

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.prices = _default_prices(self.mp)

    def _post(self, proxy: Any, raw_body: bytes) -> tuple[int, dict[str, Any]]:
        conn = http.client.HTTPConnection(proxy.bind_host, proxy.port, timeout=10)
        try:
            conn.request(
                "POST",
                "/v1/messages",
                body=raw_body,
                headers={"Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8"))
        finally:
            conn.close()

    def _make_config(
        self,
        *,
        budget_line: str = "B-01",
        registration_id: str | None = None,
        authorization_seq: int = 1,
        limit_total: int = 10_000_000,
        part_limits: dict[str, int] | None = None,
        smoke_per_call_ceiling: int = 5_000_000,
        golden_trace_unit_ceiling: int = 1_200_000,
        dispatches_path: Path | None = None,
        inflight_path: Path | None = None,
        ledger_root: Path | None = None,
        prior_authorizations: tuple[Any, ...] = (),
        sub_dir: str = "run1",
    ) -> Any:
        if registration_id is None and budget_line in self.dl.BUDGET_LINES_REQUIRING_REGISTRATION_ID:
            registration_id = "reg-g0-01"
        base_root = ledger_root if ledger_root is not None else (self.root / sub_dir)
        rel_dir = self.dl.expected_dispatch_relative_dir(budget_line, registration_id)
        default_dir = base_root / rel_dir
        d_path = dispatches_path or (default_dir / "dispatches.jsonl")
        i_path = inflight_path or (default_dir / "inflight.jsonl")
        if part_limits is None:
            resolved_parts = (
                {"smoke": 0, "pilot": 0, "canary": 0, "main": limit_total}
                if budget_line in ("B-01", "B-12")
                else {}
            )
        else:
            resolved_parts = part_limits
        return self.dl.HardStopConfig(
            budget_line=budget_line,
            registration_id=registration_id,
            authorization_seq=authorization_seq,
            limit_total_usd_micros=limit_total,
            part_limits_usd_micros=resolved_parts,
            dispatches_path=d_path,
            inflight_log_path=i_path,
            ledger_root=base_root,
            smoke_per_call_ceiling_usd_micros=smoke_per_call_ceiling,
            golden_trace_unit_ceiling_usd_micros=golden_trace_unit_ceiling,
            prior_authorizations=prior_authorizations,
        )

    def _init_ledger(self, cfg: Any, *, write_hook: Any = None) -> Any:
        ledger = self.dl.HardStopDispatchLedger.initialize_new(cfg, _write_hook=write_hook)
        self.addCleanup(ledger.close)
        return ledger

    def _start_proxy(
        self,
        upstream: _FakeUpstream,
        ledger: Any,
        bound_context: Any,
        *,
        margin_bytes: int = 0,
        profile_max_output_tokens: int = 1_000,
    ) -> Any:
        cfg = self.mp.MeteringProxyConfig(
            model_endpoint=f"{upstream.base_url}/v1/messages",
            network_allowlist=(f"127.0.0.1:{upstream.port}",),
            prices=self.prices,
            profile_max_output_tokens=profile_max_output_tokens,
            bound_context=bound_context,
            dispatch_gate=ledger,
            expected_model_version="syn-model-v1",
            allowed_request_body_keys=("model", "max_tokens", "prompt", "messages", "stream"),
            allowed_request_headers=("content-type", "accept", "user-agent"),
            margin_bytes=margin_bytes,
        )
        proxy = self.mp.MeteringProxyServer(cfg)
        proxy.start()
        self.addCleanup(proxy.close)
        return proxy

    def test_layer3_arm_cap_excludes_reserve_and_other_arm_proxy_continues(self) -> None:
        calls = 0

        def handler(h: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                _send_json(h, 200, {"usage": {"input_tokens": 5}})
            else:
                _send_json(h, 200, {"usage": {"input_tokens": 5_000, "output_tokens": 0}})

        up = _FakeUpstream(handler)
        self.addCleanup(up.close)
        ledger = self._init_ledger(
            self._make_config(limit_total=5_000_000, part_limits={"main": 5_000_000})
        )
        ctx_a = _arm_ctx(self.mp, cluster_id="c-a", part="main", c_cap_usd_micros=10_000)
        ctx_b = _arm_ctx(self.mp, cluster_id="c-b", part="main", c_cap_usd_micros=10_000)
        proxy_a = self._start_proxy(
            up, ledger, ctx_a, margin_bytes=100, profile_max_output_tokens=2_000
        )
        proxy_b = self._start_proxy(
            up, ledger, ctx_b, margin_bytes=100, profile_max_output_tokens=2_000
        )

        body = b'{"model":"syn-model-v1","max_tokens":2000}'
        self.assertEqual(self._post(proxy_a, body)[0], 200)
        self.assertEqual(ledger.usage_reported_settled_for_arm(ctx_a.unit_id), 0)

        self.assertEqual(self._post(proxy_a, body)[0], 200)
        self.assertEqual(ledger.usage_reported_settled_for_arm(ctx_a.unit_id), 10_000)

        s3, b3 = self._post(proxy_a, body)
        self.assertEqual(s3, 429)
        self.assertEqual(b3["layers_hit"], [3])
        self.assertEqual(proxy_a.arm_state().truncation_reason, "truncated_cost_cap")
        self.assertEqual(proxy_a.arm_state().y_forced, 0)

        # Arm B on its own port still succeeds (Layer 3 does not halt whole authorization).
        self.assertEqual(self._post(proxy_b, body)[0], 200)
        self.assertEqual(len(up.requests), 3)

    def test_layer1_and_layer2_refusal_permanently_halts_even_smaller_requests_and_persists(
        self,
    ) -> None:
        up = _FakeUpstream(
            lambda h, r: _send_json(h, 200, {"usage": {"input_tokens": 500, "output_tokens": 0}})
        )
        self.addCleanup(up.close)
        cfg = self._make_config(
            limit_total=5_000,
            part_limits={"pilot": 1_100, "main": 3_900},
            sub_dir="stop-l2",
        )
        ledger = self._init_ledger(cfg)
        ctx_pilot = _arm_ctx(self.mp, cluster_id="c1", part="pilot", c_cap_usd_micros=None)
        ctx_main = _arm_ctx(self.mp, cluster_id="c2", part="main", c_cap_usd_micros=10_000)
        proxy_pilot = self._start_proxy(up, ledger, ctx_pilot, margin_bytes=0)
        proxy_main = self._start_proxy(up, ledger, ctx_main, margin_bytes=0)

        # Call 1 on pilot settles 1000. Call 2 on pilot exceeds 1100 -> Layer 2 refuses & STOPS!
        self.assertEqual(self._post(proxy_pilot, b'{"model":"syn-model-v1","max_tokens":10}')[0], 200)
        s2, b2 = self._post(proxy_pilot, b'{"model":"syn-model-v1","max_tokens":10}')
        self.assertEqual(s2, 429)
        self.assertEqual(b2["layers_hit"], [2])
        self.assertTrue(ledger.stopped)
        self.assertEqual(ledger.stop_reason, "part_limit_exceeded")

        # Subsequent smaller request on main MUST ALSO be refused (authorization is now stopped)!
        s3, b3 = self._post(proxy_main, b'{"model":"syn-model-v1","max_tokens":1}')
        self.assertEqual(s3, 429)
        self.assertEqual(b3["error"], "authorization_stopped")
        self.assertEqual(len(up.requests), 1)

        # Restart ledger: stop marker persists across restart!
        ledger.close()
        restarted = self.dl.HardStopDispatchLedger(cfg)
        self.addCleanup(restarted.close)
        restarted.recover()
        self.assertTrue(restarted.stopped)
        self.assertEqual(restarted.stop_reason, "part_limit_exceeded")
        dec = restarted.before_forward(self.mp.PreForwardContext(bound_context=ctx_main, reserve_u=1))
        self.assertFalse(dec.allowed)
        self.assertEqual(dec.reason, "authorization_stopped")

    def test_smoke_five_dollar_cap_and_b05_one_twenty_per_call_unit_cap(self) -> None:
        up = _FakeUpstream(
            lambda h, r: _send_json(h, 200, {"usage": {"input_tokens": 350_000, "output_tokens": 0}})
        )
        self.addCleanup(up.close)

        # Smoke $5 ceiling on B-01 smoke call unit.
        smoke_ledger = self._init_ledger(
            self._make_config(
                limit_total=15_000_000,
                part_limits={"smoke": 15_000_000},
                sub_dir="smoke-cap",
            )
        )
        smoke_ctx = _cu_ctx(self.mp, budget_line="B-01", kind="smoke", name="s1", part="smoke")
        p_smoke = self._start_proxy(
            up, smoke_ledger, smoke_ctx, margin_bytes=0, profile_max_output_tokens=600_000
        )
        s_over, b_over = self._post(p_smoke, b'{"model":"syn-model-v1","max_tokens":500001}')
        self.assertEqual(s_over, 429)
        self.assertEqual(b_over["error"], "smoke_per_call_ceiling")
        self.assertEqual(len(up.requests), 0)
        self.assertEqual(self._post(p_smoke, b'{"model":"syn-model-v1","max_tokens":10}')[0], 200)

        # B-05 $1.20 cumulative per-call-unit cap (actual 700_000 micros per call).
        # Call 1 (u < 1.2M) -> settles 700_000. Call 2 with max_tokens=50_001 -> u > 500_000 -> 700k + u > 1.2M -> REFUSED!
        # Different call unit (gt-2) still succeeds!
        b05_ledger = self._init_ledger(
            self._make_config(
                budget_line="B-05",
                limit_total=120_000_000,
                part_limits={},
                sub_dir="b05-cap",
            )
        )
        gt1 = _cu_ctx(
            self.mp, budget_line="B-05", registration_id=None, kind="golden_trace", name="gt-1", part=None
        )
        gt2 = _cu_ctx(
            self.mp, budget_line="B-05", registration_id=None, kind="golden_trace", name="gt-2", part=None
        )
        p_gt1 = self._start_proxy(
            up, b05_ledger, gt1, margin_bytes=0, profile_max_output_tokens=100_000
        )
        p_gt2 = self._start_proxy(
            up, b05_ledger, gt2, margin_bytes=0, profile_max_output_tokens=100_000
        )
        self.assertEqual(self._post(p_gt1, b'{"model":"syn-model-v1","max_tokens":10}')[0], 200)
        s_gt_over, b_gt_over = self._post(p_gt1, b'{"model":"syn-model-v1","max_tokens":50001}')
        self.assertEqual(s_gt_over, 429)
        self.assertEqual(b_gt_over["error"], "golden_trace_unit_ceiling")
        # Another call unit still has its own $1.20 allowance.
        self.assertEqual(self._post(p_gt2, b'{"model":"syn-model-v1","max_tokens":10}')[0], 200)

    def test_concurrent_different_arms_share_ledger_safely(self) -> None:
        entered = threading.Event()
        release = threading.Event()

        def slow_handler(h: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            entered.set()
            release.wait(timeout=5)
            _send_json(h, 200, {"usage": {"input_tokens": 10, "output_tokens": 0}})

        up = _FakeUpstream(slow_handler)
        self.addCleanup(up.close)
        # u for '{"max_tokens":100}' = 1_072 micros. Limit 1_500 -> concurrent 2nd arm blocked by inflight_total!
        ledger = self._init_ledger(
            self._make_config(limit_total=1_500, part_limits={"main": 1_500}, sub_dir="conc")
        )
        ctx_a = _arm_ctx(self.mp, cluster_id="ca", part="main", c_cap_usd_micros=5_000)
        ctx_b = _arm_ctx(self.mp, cluster_id="cb", part="main", c_cap_usd_micros=5_000)
        proxy_a = self._start_proxy(up, ledger, ctx_a, margin_bytes=0)
        proxy_b = self._start_proxy(up, ledger, ctx_b, margin_bytes=0)

        res_a: list[int] = []
        conc_body = b'{"model":"syn-model-v1","max_tokens":100}'
        t = threading.Thread(target=lambda: res_a.append(self._post(proxy_a, conc_body)[0]))
        t.start()
        self.assertTrue(entered.wait(timeout=5))

        # While arm A is inflight, recover() MUST raise LedgerStateError!
        with self.assertRaises(self.dl.LedgerStateError):
            ledger.recover()

        # Arm B hits Layer 1+2 because of arm A's inflight u!
        s_b, b_b = self._post(proxy_b, conc_body)
        self.assertEqual(s_b, 429)
        self.assertEqual(b_b["layers_hit"], [1, 2])
        with self.assertRaises(self.dl.LedgerStateError):
            ledger.prior_sum()

        release.set()
        t.join(timeout=5)
        self.assertEqual(res_a, [200])
        proxy_a.close()
        proxy_b.close()
        self.assertEqual(
            ledger.prior_sum(),
            {"prior_settled_usd_micros": 20, "prior_open_reserve_usd_micros": 0},
        )

    def test_cross_process_exclusive_directory_lock_blocks_second_process(self) -> None:
        cfg = self._make_config(limit_total=1_000, part_limits={"main": 1_000}, sub_dir="proclock")
        ledger = self._init_ledger(cfg)

        probe_code = (
            "import importlib.util, pathlib, sys\n"
            f"spec = importlib.util.spec_from_file_location('dl', {str(LEDGER_PATH)!r})\n"
            "dl = importlib.util.module_from_spec(spec)\n"
            "sys.modules['dl'] = dl\n"
            "spec.loader.exec_module(dl)\n"
            "cfg = dl.HardStopConfig(\n"
            "  budget_line='B-01', registration_id='reg-g0-01', authorization_seq=1, limit_total_usd_micros=1000,\n"
            "  part_limits_usd_micros={'main': 1000},\n"
            f"  dispatches_path=pathlib.Path({str(cfg.dispatches_path)!r}),\n"
            f"  inflight_log_path=pathlib.Path({str(cfg.inflight_log_path)!r}),\n"
            f"  ledger_root=pathlib.Path({str(cfg.ledger_root)!r}),\n"
            ")\n"
            "try:\n"
            "  l = dl.HardStopDispatchLedger(cfg)\n"
            "  l.recover()\n"
            "  l.close()\n"
            "  sys.exit(0)\n"
            "except dl.LedgerLockError:\n"
            "  sys.exit(42)\n"
        )
        # While parent holds lock, child process MUST exit 42 (LedgerLockError)!
        res_locked = subprocess.run([sys.executable, "-c", probe_code], check=False, timeout=10)
        self.assertEqual(res_locked.returncode, 42)

        # Also same-process second instance MUST raise LedgerLockError!
        with self.assertRaises(self.dl.LedgerLockError):
            self.dl.HardStopDispatchLedger(cfg)

        # Once parent closes, child acquires lock cleanly!
        ledger.close()
        res_free = subprocess.run([sys.executable, "-c", probe_code], check=False, timeout=10)
        self.assertEqual(res_free.returncode, 0)

    def test_stop_dispatch_write_failure_retains_inflight_marks_damaged_and_breaks_prior_sum(
        self,
    ) -> None:
        cfg = self._make_config(limit_total=10_000, part_limits={"main": 10_000}, sub_dir="stopfail")
        ledger = self._init_ledger(cfg)
        ctx1 = _arm_ctx(self.mp, cluster_id="c1", part="main", c_cap_usd_micros=5_000)
        ctx2 = _arm_ctx(self.mp, cluster_id="c2", part="main", c_cap_usd_micros=5_000)
        d1 = ledger.before_forward(self.mp.PreForwardContext(ctx1, 1_000))
        d2 = ledger.before_forward(self.mp.PreForwardContext(ctx2, 2_000))
        self.assertTrue(d1.allowed and d2.allowed)

        # Fail the 2nd dispatch row write during stop_dispatch!
        dispatch_writes = [0]

        def fail_second_dispatch(stage: str) -> None:
            if stage == "after_write:dispatch_row":
                dispatch_writes[0] += 1
                if dispatch_writes[0] == 2:
                    raise OSError("simulated disk full")

        ledger._write_hook = fail_second_dispatch
        with self.assertRaises(self.dl.LedgerDamagedError):
            ledger.stop_dispatch()

        self.assertTrue(ledger.damaged)
        self.assertTrue(ledger.stopped)
        # Entry 1 succeeded and was removed; entry 2 failed and MUST remain in _inflight!
        self.assertEqual(len(ledger._inflight), 1)
        # prior_sum MUST refuse on damaged ledger!
        with self.assertRaises(self.dl.LedgerDamagedError):
            ledger.prior_sum()

    def test_missing_files_external_replace_symlinks_wal_and_dispatch_write_failures(self) -> None:
        # 1) Normal startup without initialize_new MUST fail if either file is missing (even seq=1)!
        cfg_missing = self._make_config(sub_dir="missing-init")
        l_miss = self.dl.HardStopDispatchLedger(cfg_missing)
        self.addCleanup(l_miss.close)
        with self.assertRaises(self.dl.LedgerDamagedError):
            l_miss.recover()

        # 2) Missing inflight.jsonl alone fails recover() even when dispatches.jsonl exists!
        cfg_no_wal = self._make_config(sub_dir="missing-wal")
        cfg_no_wal.dispatches_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_no_wal.dispatches_path.write_text("", encoding="utf-8")
        l_nowal = self.dl.HardStopDispatchLedger(cfg_no_wal)
        self.addCleanup(l_nowal.close)
        with self.assertRaises(self.dl.LedgerDamagedError):
            l_nowal.recover()

        # 3) External unlink + replace during runtime detected by pinned (dev, ino, size) check!
        cfg_swap = self._make_config(sub_dir="swap")
        l_swap = self._init_ledger(cfg_swap)
        cfg_swap.inflight_log_path.unlink()
        cfg_swap.inflight_log_path.write_text("", encoding="utf-8")
        ctx = _arm_ctx(self.mp, part="main", c_cap_usd_micros=5_000)
        dec = l_swap.before_forward(self.mp.PreForwardContext(ctx, 100))
        self.assertFalse(dec.allowed)
        self.assertEqual(dec.http_status, 503)
        self.assertTrue(l_swap.damaged)
        self.assertTrue(l_swap.stopped)

        # 4) WAL write failure locks ledger permanently; subsequent calls still refused even if disk recovers!
        cfg_wf = self._make_config(sub_dir="wal-fail")
        fail_wal = [True]
        l_wf = self._init_ledger(cfg_wf)

        def hook_wf(stage: str) -> None:
            if stage == "after_write:wal_begin" and fail_wal[0]:
                raise OSError("wal io error")

        l_wf._write_hook = hook_wf
        r1 = l_wf.before_forward(self.mp.PreForwardContext(ctx, 50))
        self.assertFalse(r1.allowed)
        self.assertTrue(l_wf.damaged)
        fail_wal[0] = False
        r2 = l_wf.before_forward(self.mp.PreForwardContext(ctx, 1))
        self.assertFalse(r2.allowed)
        self.assertEqual(r2.reason, "dispatch_record_damaged")

        # 5) Dispatch write failure marks damaged and refuses prior_sum!
        cfg_df = self._make_config(sub_dir="disp-fail")
        l_df = self._init_ledger(cfg_df)
        ok_d = l_df.before_forward(self.mp.PreForwardContext(ctx, 50))
        self.assertTrue(ok_d.allowed)
        l_df._write_hook = lambda st: (_ for _ in ()).throw(OSError("disp io error")) if st == "after_write:dispatch_row" else None
        with self.assertRaises(self.dl.LedgerDamagedError):
            l_df.after_settle(
                self.mp.PreForwardContext(ctx, 50),
                ok_d.token,
                settled_usd_micros=10,
                settled_by="usage",
                terminal_reason="completed",
            )
        self.assertTrue(l_df.damaged)
        with self.assertRaises(self.dl.LedgerDamagedError):
            l_df.prior_sum()

        # 6) Symlinks rejected on dispatches.jsonl, inflight.jsonl, and stop marker (O_NOFOLLOW check)!
        cfg_sym = self._make_config(sub_dir="symlink")
        real_f = self.root / "symlink" / "real.jsonl"
        real_f.parent.mkdir(parents=True, exist_ok=True)
        real_f.write_text("", encoding="utf-8")
        cfg_sym.dispatches_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_sym.inflight_log_path.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(real_f, cfg_sym.dispatches_path)
        cfg_sym.inflight_log_path.write_text("", encoding="utf-8")
        l_sym = self.dl.HardStopDispatchLedger(cfg_sym)
        self.addCleanup(l_sym.close)
        with self.assertRaises(self.dl.LedgerDamagedError):
            l_sym.recover()

    def test_fsync_is_invoked_on_init_wal_dispatch_and_stop_marker(self) -> None:
        fsync_calls: list[int] = []
        real_fsync = os.fsync

        def spy_fsync(fd: int) -> None:
            fsync_calls.append(fd)
            real_fsync(fd)

        cfg = self._make_config(sub_dir="fsync-spy")
        with mock.patch.object(os, "fsync", side_effect=spy_fsync):
            ledger = self._init_ledger(cfg)
            # initialize_new MUST fsync lock file + lock dir + dispatches + dir + inflight + dir (>= 4)!
            self.assertGreaterEqual(len(fsync_calls), 4)
            after_init = len(fsync_calls)

            ctx = _arm_ctx(self.mp, part="main", c_cap_usd_micros=5_000)
            dec = ledger.before_forward(self.mp.PreForwardContext(ctx, 100))
            self.assertTrue(dec.allowed)
            self.assertGreater(len(fsync_calls), after_init)
            after_wal = len(fsync_calls)

            ledger.after_settle(
                self.mp.PreForwardContext(ctx, 100),
                dec.token,
                settled_usd_micros=50,
                settled_by="usage",
                terminal_reason="completed",
            )
            # Both dispatches.jsonl and wal settled must be fsynced (>= 2 calls).
            self.assertGreaterEqual(len(fsync_calls) - after_wal, 2)
            after_settle = len(fsync_calls)

            ledger.stop_dispatch()
            # Stop marker file + directory must be fsynced (>= 2 calls).
            self.assertGreaterEqual(len(fsync_calls) - after_settle, 2)

    def test_torn_tail_repair_vs_midfile_corruption_and_post_backfill_layer3_reserve_exclusion(
        self,
    ) -> None:
        # 1) Strict load_dispatch_rows MUST refuse a tail line lacking trailing newline!
        no_nl = self.root / "nonl.jsonl"
        ctx = _arm_ctx(self.mp, part="main", c_cap_usd_micros=500)
        good_row = {
            "arm_run_id": ctx.unit_id,
            "attempt_no": 0,
            "request_seq": 0,
            "authorization_seq": 1,
            "part": "main",
            "settled_usd_micros": 100,
            "settled_by": "usage",
            "terminal_reason": "completed",
        }
        no_nl.write_text(json.dumps(good_row, sort_keys=True), encoding="utf-8")
        with self.assertRaises(self.dl.LedgerDamagedError):
            self.dl.load_dispatch_rows(no_nl)

        # 2) Torn tail in inflight.jsonl -> backed up, truncated, escalated, recovered cleanly!
        cfg_w = self._make_config(limit_total=5_000, part_limits={"main": 5_000}, sub_dir="torn-wal")
        l1 = self._init_ledger(cfg_w)
        l1.close()
        with cfg_w.inflight_log_path.open("a", encoding="utf-8") as fh:
            fh.write('{"op":"begin","request_id":"half')
        l2 = self.dl.HardStopDispatchLedger(cfg_w)
        self.addCleanup(l2.close)
        self.assertEqual(l2.recover(), [])
        self.assertTrue(any(e.get("reason") == "torn_tail_repaired" for e in l2.escalations))
        self.assertTrue(list(cfg_w.inflight_log_path.parent.glob("inflight.jsonl.torn.*.bak")))
        l2.close()

        # 3) Torn tail in dispatches.jsonl with matching WAL begin -> backed up, truncated, backfilled as reserve u!
        #    AND after restart, backfilled reserve (1000 >= c_cap 500) MUST NOT trigger Layer 3!
        cfg_d = self._make_config(limit_total=5_000, part_limits={"main": 5_000}, sub_dir="torn-disp")
        ld1 = self._init_ledger(cfg_d)
        dec = ld1.before_forward(self.mp.PreForwardContext(ctx, 1_000))
        self.assertTrue(dec.allowed)
        ld1.close()
        # Simulate torn half-row in dispatches.jsonl.
        cfg_d.dispatches_path.write_text('{"arm_run_id":"' + ctx.unit_id + '","settled', encoding="utf-8")
        ld2 = self.dl.HardStopDispatchLedger(cfg_d)
        self.addCleanup(ld2.close)
        backfilled = ld2.recover()
        self.assertEqual(len(backfilled), 1)
        self.assertEqual(backfilled[0]["settled_by"], "reserve")
        self.assertEqual(backfilled[0]["settled_usd_micros"], 1_000)
        self.assertTrue(list(cfg_d.dispatches_path.parent.glob("dispatches.jsonl.torn.*.bak")))
        # Layer 3 MUST NOT count backfilled reserve (1000 >= c_cap 500), so next call still passes Layer 3!
        self.assertEqual(ld2.usage_reported_settled_for_arm(ctx.unit_id), 0)
        dec2 = ld2.before_forward(self.mp.PreForwardContext(ctx, 200))
        self.assertTrue(dec2.allowed)
        ld2.close()

        # 4) Mid-file corruption MUST ALWAYS fail closed (never repaired)!
        cfg_mid = self._make_config(sub_dir="mid-corrupt")
        lm1 = self._init_ledger(cfg_mid)
        lm1.close()
        cfg_mid.dispatches_path.write_text(
            '{"broken":\n' + json.dumps(good_row, sort_keys=True) + "\n", encoding="utf-8"
        )
        lm2 = self.dl.HardStopDispatchLedger(cfg_mid)
        self.addCleanup(lm2.close)
        with self.assertRaises(self.dl.LedgerDamagedError):
            lm2.recover()

    def test_crash_between_every_write_and_fsync_never_undercounts_or_duplicates(self) -> None:
        # Spawn real child processes killed via os._exit(137) at each write/fsync boundary!
        ctx = _arm_ctx(self.mp, cluster_id="c-crash", part="main", c_cap_usd_micros=50_000)
        stages = (
            "after_write:wal_begin",
            "after_fsync:wal_begin",
            "after_write:dispatch_row",
            "after_fsync:dispatch_row",
            "after_write:wal_settled",
            "after_write:stop_marker",
        )
        for idx, kill_stage in enumerate(stages):
            with self.subTest(kill_stage=kill_stage):
                sub = self.root / f"crash-{idx}" / "reports" / "gate0" / "reg-g0-01"
                d_path = sub / "dispatches.jsonl"
                i_path = sub / "inflight.jsonl"
                cfg = self._make_config(
                    limit_total=20_000,
                    part_limits={"main": 20_000},
                    dispatches_path=d_path,
                    inflight_path=i_path,
                    ledger_root=self.root / f"crash-{idx}",
                )
                init_l = self._init_ledger(cfg)
                init_l.close()

                child_script = (
                    "import importlib.util, os, pathlib, sys\n"
                    f"s1 = importlib.util.spec_from_file_location('rsia_metering_proxy', {str(PROXY_PATH)!r})\n"
                    "mp = importlib.util.module_from_spec(s1); sys.modules['rsia_metering_proxy'] = mp; s1.loader.exec_module(mp)\n"
                    f"s2 = importlib.util.spec_from_file_location('dl', {str(LEDGER_PATH)!r})\n"
                    "dl = importlib.util.module_from_spec(s2); sys.modules['dl'] = dl; s2.loader.exec_module(dl)\n"
                    f"kill_stage = {kill_stage!r}\n"
                    "def hook(st):\n"
                    "  if st == kill_stage:\n"
                    "    os._exit(137)\n"
                    "cfg = dl.HardStopConfig(\n"
                    "  budget_line='B-01', registration_id='reg-g0-01', authorization_seq=1, limit_total_usd_micros=20000,\n"
                    "  part_limits_usd_micros={'main': 20000},\n"
                    f"  dispatches_path=pathlib.Path({str(d_path)!r}),\n"
                    f"  inflight_log_path=pathlib.Path({str(i_path)!r}),\n"
                    f"  ledger_root=pathlib.Path({str(cfg.ledger_root)!r}),\n"
                    ")\n"
                    "l = dl.HardStopDispatchLedger(cfg, _write_hook=hook)\n"
                    "l.recover()\n"
                    "ctx = mp.BoundDispatchContext(\n"
                    "  budget_line='B-01', registration_id='reg-g0-01',\n"
                    "  preimage=mp.ArmRunPreimage('reg-g0-01', 'c-crash', 'Mem-Min', None, 0, 0),\n"
                    "  part='main', attempt_no=0, c_cap_usd_micros=50000,\n"
                    ")\n"
                    "pctx = mp.PreForwardContext(ctx, 1000)\n"
                    "dec = l.before_forward(pctx)\n"
                    "if kill_stage == 'after_write:stop_marker':\n"
                    "  l.stop_dispatch()\n"
                    "else:\n"
                    "  l.after_settle(pctx, dec.token, settled_usd_micros=400, settled_by='usage', terminal_reason='completed')\n"
                    "l.close()\n"
                )
                proc = subprocess.run([sys.executable, "-c", child_script], check=False, timeout=15)
                self.assertEqual(proc.returncode, 137)

                # Restart fresh ledger, recover, and verify ZERO undercounting & ZERO duplicates!
                recovered = self.dl.HardStopDispatchLedger(cfg)
                self.addCleanup(recovered.close)
                recovered.recover()
                rows = self.dl.load_dispatch_rows(d_path)
                keys = [(r["arm_run_id"], r["request_seq"]) for r in rows]
                self.assertEqual(len(keys), len(set(keys)), "duplicate dispatch key after crash")
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["arm_run_id"], ctx.unit_id)
                self.assertEqual(rows[0]["request_seq"], 0)
                if kill_stage in ("after_write:wal_begin", "after_fsync:wal_begin", "after_write:stop_marker"):
                    # Unsettled at crash -> backfilled at full reserve u (1000 >= 400, zero undercount!).
                    self.assertEqual(rows[0]["settled_usd_micros"], 1_000)
                    self.assertEqual(rows[0]["settled_by"], "reserve")
                else:
                    # Settled row already hit disk -> preserved without duplicate!
                    self.assertEqual(rows[0]["settled_usd_micros"], 400)
                    self.assertEqual(rows[0]["settled_by"], "usage")
                recovered.close()

    def test_prior_series_multi_directory_reregistration_matches_budget_validator_exactly(
        self,
    ) -> None:
        vba = _load_module(
            "rsia_budget_validator_ro",
            ROOT / "scripts" / "validate_budget_authorization.py",
        )
        # Missing prior_authorizations for seq=2 MUST refuse construction!
        missing_prior_cfg = self._make_config(
            authorization_seq=2,
            part_limits={"main": 5_000},
            prior_authorizations=(),
            sub_dir="missing-prior-spec",
        )
        with self.assertRaises(ValueError):
            self.dl.HardStopDispatchLedger(missing_prior_cfg)

        # Seq 1 in reg-1 dir (parts: smoke, pilot, canary, main); seq 2 in NEW reg-2 dir (parts: main only).
        series_root = self.root / "series"
        d1 = series_root / "reports" / "gate0" / "reg-1" / "dispatches.jsonl"
        i1 = series_root / "reports" / "gate0" / "reg-1" / "inflight.jsonl"
        cfg1 = self._make_config(
            registration_id="reg-1",
            authorization_seq=1,
            limit_total=20_000,
            part_limits={"smoke": 5_000, "pilot": 5_000, "canary": 5_000, "main": 5_000},
            dispatches_path=d1,
            inflight_path=i1,
            ledger_root=series_root,
        )
        l1 = self._init_ledger(cfg1)
        c_pilot = _arm_ctx(self.mp, registration_id="reg-1", part="pilot", c_cap_usd_micros=None)
        c_smoke = _cu_ctx(self.mp, registration_id="reg-1", kind="smoke", name="s1", part="smoke")
        dec_p = l1.before_forward(self.mp.PreForwardContext(c_pilot, 1_500))
        l1.after_settle(
            self.mp.PreForwardContext(c_pilot, 1_500),
            dec_p.token,
            settled_usd_micros=900,
            settled_by="usage",
            terminal_reason="completed",
        )
        dec_s = l1.before_forward(self.mp.PreForwardContext(c_smoke, 1_200))
        self.assertTrue(dec_s.allowed)
        l1.stop_dispatch()  # settles smoke inflight as reserve 1_200
        l1.close()

        # Seq 2 starts in reg-2 dir referencing reg-1's dispatches.jsonl & exact part names.
        d2 = series_root / "reports" / "gate0" / "reg-2" / "dispatches.jsonl"
        i2 = series_root / "reports" / "gate0" / "reg-2" / "inflight.jsonl"
        prior_spec = self.dl.PriorAuthorizationSpec(
            authorization_seq=1,
            dispatches_path=d1,
            part_names=("smoke", "pilot", "canary", "main"),
            registration_id="reg-1",
        )
        cfg2 = self._make_config(
            registration_id="reg-2",
            authorization_seq=2,
            limit_total=10_000,
            part_limits={"main": 10_000},
            dispatches_path=d2,
            inflight_path=i2,
            ledger_root=series_root,
            prior_authorizations=(prior_spec,),
        )
        l2 = self._init_ledger(cfg2)
        c_main2 = _arm_ctx(self.mp, registration_id="reg-2", part="main", c_cap_usd_micros=5_000)
        dec_m = l2.before_forward(self.mp.PreForwardContext(c_main2, 800))
        l2.after_settle(
            self.mp.PreForwardContext(c_main2, 800),
            dec_m.token,
            settled_usd_micros=350,
            settled_by="usage",
            terminal_reason="completed",
        )
        l2.stop_dispatch()

        # Check prior_sum() for seq 3 (all seq < 3 across BOTH reg1 and reg2 directories!).
        sums = l2.prior_sum(target_seq=3)
        self.assertEqual(
            sums,
            {
                "prior_settled_usd_micros": 900 + 350,
                "prior_open_reserve_usd_micros": 1_200,
            },
        )
        # Cross-check against scripts/validate_budget_authorization.py on the EXACT same rows!
        all_rows = self.dl.load_dispatch_rows(d1) + self.dl.load_dispatch_rows(d2)
        vba_failures = vba.prior_dispatch_failures(
            target_seq=3,
            declared_settled=sums["prior_settled_usd_micros"],
            declared_open_reserve=sums["prior_open_reserve_usd_micros"],
            previous_file_settled=900,
            parts_by_seq={1: ("smoke", "pilot", "canary", "main"), 2: ("main",)},
            rows=all_rows,
            same_series=True,
        )
        self.assertEqual(vba_failures, [])

        # Missing prior file for seq=2 MUST fail recover()!
        d3 = series_root / "reports" / "gate0" / "reg-3" / "dispatches.jsonl"
        i3 = series_root / "reports" / "gate0" / "reg-3" / "inflight.jsonl"
        bad_prior = self.dl.PriorAuthorizationSpec(
            authorization_seq=1,
            dispatches_path=series_root / "reports" / "gate0" / "reg-missing" / "dispatches.jsonl",
            part_names=("main",),
            registration_id="reg-missing",
        )
        cfg3 = self._make_config(
            registration_id="reg-3",
            authorization_seq=2,
            limit_total=5_000,
            part_limits={"main": 5_000},
            dispatches_path=d3,
            inflight_path=i3,
            ledger_root=series_root,
            prior_authorizations=(bad_prior,),
        )
        with self.assertRaises(self.dl.LedgerDamagedError):
            self._init_ledger(cfg3)

    def test_http_error_and_upstream_disconnect_write_exact_terminal_rows(self) -> None:
        calls = 0

        def handler(h: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                _send_json(h, 529, {"error": "overloaded"})
            else:
                h.close_connection = True
                h.connection.close()

        up = _FakeUpstream(handler)
        self.addCleanup(up.close)
        ledger = self._init_ledger(
            self._make_config(limit_total=50_000, part_limits={"main": 50_000}, sub_dir="http-err")
        )
        ctx = _arm_ctx(self.mp, cluster_id="c-err", part="main", c_cap_usd_micros=100)
        proxy = self._start_proxy(up, ledger, ctx, margin_bytes=10)
        body = b'{"model":"syn-model-v1","max_tokens":50}'
        expected_u = self.mp.compute_general_reserve(self.prices, len(body), 50, 1_000, margin_bytes=10)

        self.assertEqual(self._post(proxy, body)[0], 529)
        self.assertEqual(self._post(proxy, body)[0], 502)

        rows = self.dl.load_dispatch_rows(ledger.config.dispatches_path)
        self.assertEqual(
            [
                (r["request_seq"], r["settled_usd_micros"], r["settled_by"], r["terminal_reason"])
                for r in rows
            ],
            [
                (0, 0, "usage", "http_error"),
                (1, expected_u, "reserve", "no_response"),
            ],
        )
        self.assertEqual(ledger.usage_reported_settled_for_arm(ctx.unit_id), 0)

    def test_unpartitioned_b06_writes_null_part_and_recovers(self) -> None:
        up = _FakeUpstream(
            lambda h, r: _send_json(h, 200, {"usage": {"input_tokens": 25, "output_tokens": 5}})
        )
        self.addCleanup(up.close)
        cfg = self._make_config(budget_line="B-06", limit_total=10_000, part_limits={}, sub_dir="b06")
        ledger = self._init_ledger(cfg)
        ctx = _arm_ctx(
            self.mp,
            budget_line="B-06",
            cluster_id="c-l1",
            candidate_id="cand-1",
            part=None,
            c_cap_usd_micros=5_000,
        )
        proxy = self._start_proxy(up, ledger, ctx, margin_bytes=0)
        self.assertEqual(self._post(proxy, b'{"model":"syn-model-v1","max_tokens":10}')[0], 200)
        rows = self.dl.load_dispatch_rows(cfg.dispatches_path)
        self.assertEqual(len(rows), 1)
        self.assertIn("part", rows[0])
        self.assertIsNone(rows[0]["part"])
        ledger.close()

        reloaded = self.dl.HardStopDispatchLedger(cfg)
        self.addCleanup(reloaded.close)
        self.assertEqual(reloaded.recover(), [])

    def test_stop_dispatch_ignores_late_after_settle_and_persists_across_restart(self) -> None:
        cfg = self._make_config(limit_total=10_000, part_limits={"main": 10_000}, sub_dir="late-stop")
        ledger = self._init_ledger(cfg)
        ctx = _arm_ctx(self.mp, cluster_id="c-late", part="main", c_cap_usd_micros=5_000)
        pctx = self.mp.PreForwardContext(ctx, 777)
        dec = ledger.before_forward(pctx)
        self.assertTrue(dec.allowed)

        settled_rows = ledger.stop_dispatch(reason="renewal_cutoff")
        self.assertEqual(len(settled_rows), 1)
        self.assertEqual(settled_rows[0]["settled_usd_micros"], 777)
        self.assertEqual(settled_rows[0]["settled_by"], "reserve")

        # Late response after stop_dispatch MUST be ignored (no duplicate row).
        ledger.after_settle(
            pctx, dec.token, settled_usd_micros=12, settled_by="usage", terminal_reason="completed"
        )
        rows = self.dl.load_dispatch_rows(cfg.dispatches_path)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["settled_usd_micros"], 777)
        self.assertEqual(
            ledger.prior_sum(),
            {"prior_settled_usd_micros": 0, "prior_open_reserve_usd_micros": 777},
        )
        ledger.close()

        # After restart, stop marker keeps dispatch permanently halted!
        restarted = self.dl.HardStopDispatchLedger(cfg)
        self.addCleanup(restarted.close)
        restarted.recover()
        self.assertTrue(restarted.stopped)
        self.assertEqual(restarted.stop_reason, "renewal_cutoff")
        self.assertFalse(restarted.before_forward(pctx).allowed)

    def test_same_dir_renewal_seq2_counts_only_seq2_for_layers_1_2_all_for_layer3_and_no_double_count(
        self,
    ) -> None:
        vba = _load_module(
            "rsia_budget_validator_ro",
            ROOT / "scripts" / "validate_budget_authorization.py",
        )
        renew_root = self.root / "renew"
        d_path = renew_root / "reports" / "gate0" / "reg-g0-01" / "dispatches.jsonl"
        i_path = renew_root / "reports" / "gate0" / "reg-g0-01" / "inflight.jsonl"
        cfg1 = self._make_config(
            registration_id="reg-g0-01",
            authorization_seq=1,
            limit_total=1_000,
            part_limits={"main": 1_000},
            dispatches_path=d_path,
            inflight_path=i_path,
            ledger_root=renew_root,
        )
        l1 = self._init_ledger(cfg1)
        ctx = _arm_ctx(self.mp, cluster_id="c-ren", part="main", c_cap_usd_micros=600)
        d1 = l1.before_forward(self.mp.PreForwardContext(ctx, 500))
        l1.after_settle(
            self.mp.PreForwardContext(ctx, 500),
            d1.token,
            settled_usd_micros=500,
            settled_by="usage",
            terminal_reason="completed",
        )
        l1.stop_dispatch()
        l1.close()

        # Seq 2 renews in the SAME directory (limit 400, c_cap 600).
        cfg2 = self._make_config(
            registration_id="reg-g0-01",
            authorization_seq=2,
            limit_total=400,
            part_limits={"main": 400},
            dispatches_path=d_path,
            inflight_path=i_path,
            ledger_root=renew_root,
            prior_authorizations=(
                self.dl.PriorAuthorizationSpec(
                    authorization_seq=1,
                    dispatches_path=d_path,
                    part_names=("main",),
                    registration_id="reg-g0-01",
                ),
            ),
        )
        l2 = self.dl.HardStopDispatchLedger(cfg2)
        self.addCleanup(l2.close)
        l2.recover()
        # Layer 1/2 only count seq 2, so u=300 <= 400 fits; Layer 3 has 500 < 600 so fits once!
        d2 = l2.before_forward(self.mp.PreForwardContext(ctx, 300))
        self.assertTrue(d2.allowed)
        l2.after_settle(
            self.mp.PreForwardContext(ctx, 300),
            d2.token,
            settled_usd_micros=100,
            settled_by="usage",
            terminal_reason="completed",
        )
        # Next call on same arm hits Layer 3 (500 + 100 == 600 >= 600)!
        d3 = l2.before_forward(self.mp.PreForwardContext(ctx, 50))
        self.assertFalse(d3.allowed)
        self.assertEqual(d3.layers_hit, (3,))

        l2.stop_dispatch()
        # prior_sum must NOT double-count shared file rows (500 + 100 = 600)!
        sums = l2.prior_sum(target_seq=3)
        self.assertEqual(
            sums, {"prior_settled_usd_micros": 600, "prior_open_reserve_usd_micros": 0}
        )
        rows = self.dl.load_dispatch_rows(d_path)
        self.assertEqual(
            vba.prior_dispatch_failures(
                target_seq=3,
                declared_settled=sums["prior_settled_usd_micros"],
                declared_open_reserve=sums["prior_open_reserve_usd_micros"],
                previous_file_settled=500,
                parts_by_seq={1: ("main",), 2: ("main",)},
                rows=rows,
                same_series=True,
            ),
            [],
        )


class Round2HardStopAdversarialTests(unittest.TestCase):
    """Red-first tests covering every PR #126 round-2 review item and 9 missing mutation killers."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.mp = _load_module("rsia_metering_proxy", PROXY_PATH)
        cls.dl = _load_module("rsia_dispatch_ledger", LEDGER_PATH)
        cls.vba = _load_module(
            "rsia_budget_validator_ro",
            ROOT / "scripts" / "validate_budget_authorization.py",
        )

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def _cfg(
        self,
        sub: str,
        *,
        registration_id: str | None = None,
        authorization_seq: int = 1,
        limit_total: int = 10_000,
        part_limits: dict[str, int] | None = None,
        prior_authorizations: tuple[Any, ...] = (),
        budget_line: str = "B-01",
    ) -> Any:
        if registration_id is None and budget_line in self.dl.BUDGET_LINES_REQUIRING_REGISTRATION_ID:
            registration_id = "reg-g0-01"
        base_root = self.root / sub
        d = base_root / self.dl.expected_dispatch_relative_dir(budget_line, registration_id)
        return self.dl.HardStopConfig(
            budget_line=budget_line,
            registration_id=registration_id,
            authorization_seq=authorization_seq,
            limit_total_usd_micros=limit_total,
            part_limits_usd_micros={"main": limit_total} if part_limits is None else part_limits,
            dispatches_path=d / "dispatches.jsonl",
            inflight_log_path=d / "inflight.jsonl",
            ledger_root=base_root,
            prior_authorizations=prior_authorizations,
        )

    def test_126_1_prior_authorization_handoff_locks_stop_marker_inflight_strict_and_no_older_seq_recover(
        self,
    ) -> None:
        # 1) Prior crashed with 900 inflight (unsettled WAL, no stop marker) -> seq 2 MUST refuse!
        cfg1 = self._cfg("handoff", registration_id="reg-g0-01", authorization_seq=1, limit_total=5_000)
        l1 = self.dl.HardStopDispatchLedger.initialize_new(cfg1)
        ctx = _arm_ctx(self.mp, cluster_id="c-h1", part="main", c_cap_usd_micros=5_000)
        pctx = self.mp.PreForwardContext(ctx, 900)
        self.assertTrue(l1.before_forward(pctx).allowed)

        prior_spec = self.dl.PriorAuthorizationSpec(
            authorization_seq=1,
            dispatches_path=cfg1.dispatches_path,
            part_names=("main",),
            registration_id="reg-g0-01",
        )

        # 1a) Prior still running (holding dir lock) -> multi-dir seq 2 MUST refuse with LedgerLockError!
        cfg2_running = self._cfg(
            "handoff",
            registration_id="reg-g0-02",
            authorization_seq=2,
            limit_total=5_000,
            prior_authorizations=(prior_spec,),
        )
        with self.assertRaises(self.dl.LedgerLockError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg2_running)

        # Simulate prior crash (release lock without stop_dispatch / settling 900 inflight).
        l1.close()

        # 1b) Prior has unsettled inflight (900) and no stop marker -> seq 2 MUST refuse!
        cfg2_unsettled = self._cfg(
            "handoff",
            registration_id="reg-g0-02b",
            authorization_seq=2,
            limit_total=5_000,
            prior_authorizations=(prior_spec,),
        )
        with self.assertRaises(self.dl.LedgerError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg2_unsettled)

        # 1c) Prior recovers (backfills 900 as reserve) and closes WITHOUT stop_dispatch -> seq 2 STILL refuses!
        l1_rec = self.dl.HardStopDispatchLedger(cfg1)
        self.assertEqual(len(l1_rec.recover()), 1)
        l1_rec.close()
        cfg2_nostop = self._cfg(
            "handoff",
            registration_id="reg-g0-02c",
            authorization_seq=2,
            limit_total=5_000,
            prior_authorizations=(prior_spec,),
        )
        with self.assertRaises(self.dl.LedgerError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg2_nostop)

        # 1d) Prior with torn tail in dispatches.jsonl -> seq 2 refuses STRICTLY without repairing prior file!
        l1_stop = self.dl.HardStopDispatchLedger(cfg1)
        l1_stop.recover()
        l1_stop.stop_dispatch(reason="handoff")
        l1_stop.close()
        orig_prior_bytes = cfg1.dispatches_path.read_bytes()
        torn_prior_bytes = orig_prior_bytes + b'{"torn":'
        cfg1.dispatches_path.write_bytes(torn_prior_bytes)
        cfg2_torn = self._cfg(
            "handoff",
            registration_id="reg-g0-02d",
            authorization_seq=2,
            limit_total=5_000,
            prior_authorizations=(prior_spec,),
        )
        with self.assertRaises(self.dl.LedgerDamagedError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg2_torn)
        self.assertEqual(cfg1.dispatches_path.read_bytes(), torn_prior_bytes)
        cfg1.dispatches_path.write_bytes(orig_prior_bytes)

        # 1e) Normal handoff (recover -> stop_dispatch -> close -> seq 2 start) succeeds cleanly,
        #     even when reusing the exact directory whose earlier attempt failed while prior was running!
        l2 = self.dl.HardStopDispatchLedger.initialize_new(cfg2_running)
        self.addCleanup(l2.close)
        l2.stop_dispatch(reason="done")
        self.assertEqual(
            l2.prior_sum(target_seq=3),
            {"prior_settled_usd_micros": 0, "prior_open_reserve_usd_micros": 900},
        )
        l2.close()

        # 1e2) Same-dir handoff when prior left a torn tail in inflight.jsonl -> refuses WITHOUT mutating!
        cfg_sd1 = self._cfg("handoff-samedir", registration_id="reg-g0-sd", authorization_seq=1, limit_total=5_000)
        l_sd1 = self.dl.HardStopDispatchLedger.initialize_new(cfg_sd1)
        l_sd1.stop_dispatch(reason="handoff")
        l_sd1.close()
        prior_sd1 = self.dl.PriorAuthorizationSpec(
            authorization_seq=1,
            dispatches_path=cfg_sd1.dispatches_path,
            part_names=("main",),
            registration_id="reg-g0-sd",
        )
        orig_wal_bytes = cfg_sd1.inflight_log_path.read_bytes()
        torn_wal_bytes = orig_wal_bytes + b'{"op":"begin","half'
        cfg_sd1.inflight_log_path.write_bytes(torn_wal_bytes)
        cfg_same_s2 = self._cfg(
            "handoff-samedir",
            registration_id="reg-g0-sd",
            authorization_seq=2,
            limit_total=5_000,
            prior_authorizations=(prior_sd1,),
        )
        l_same_torn = self.dl.HardStopDispatchLedger(cfg_same_s2)
        try:
            with self.assertRaises(self.dl.LedgerDamagedError):
                l_same_torn.recover()
        finally:
            l_same_torn.close()
        self.assertEqual(cfg_sd1.inflight_log_path.read_bytes(), torn_wal_bytes)
        cfg_sd1.inflight_log_path.write_bytes(orig_wal_bytes)

        # 1f) Same-dir renewal: once seq 2 has started in dir, older seq 1 CANNOT recover() again!
        l_same_2 = self.dl.HardStopDispatchLedger(cfg_same_s2)
        l_same_2.recover()
        l_same_2.close()

        l_old_1 = self.dl.HardStopDispatchLedger(cfg_sd1)
        self.addCleanup(l_old_1.close)
        with self.assertRaises(self.dl.LedgerError):
            l_old_1.recover()

    def test_126_2_prior_sum_requires_persisted_stop_marker_and_blocks_dispatch_forever(
        self,
    ) -> None:
        cfg = self._cfg("prior-sum-stop")
        ledger = self.dl.HardStopDispatchLedger.initialize_new(cfg)
        self.addCleanup(ledger.close)
        ctx = _arm_ctx(self.mp, cluster_id="c-ps", part="main", c_cap_usd_micros=5_000)
        pctx = self.mp.PreForwardContext(ctx, 500)
        dec = ledger.before_forward(pctx)
        self.assertTrue(dec.allowed)
        ledger.after_settle(
            pctx, dec.token, settled_usd_micros=200, settled_by="usage", terminal_reason="completed"
        )

        # BEFORE stop_dispatch -> prior_sum MUST refuse!
        with self.assertRaises(self.dl.LedgerStateError):
            ledger.prior_sum()

        # After stop_dispatch -> prior_sum succeeds and dispatch is permanently refused!
        ledger.stop_dispatch(reason="renewal_cutoff")
        self.assertEqual(
            ledger.prior_sum(),
            {"prior_settled_usd_micros": 200, "prior_open_reserve_usd_micros": 0},
        )
        self.assertFalse(ledger.before_forward(pctx).allowed)
        ledger.close()

        # Restarted ledger remains permanently stopped!
        restarted = self.dl.HardStopDispatchLedger(cfg)
        self.addCleanup(restarted.close)
        restarted.recover()
        self.assertFalse(restarted.before_forward(pctx).allowed)

    def test_126_3_torn_tail_decides_before_truncating_and_two_recovers_fail_without_mutating_file(
        self,
    ) -> None:
        # Case A: complete final dispatch row WITHOUT trailing newline and NO WAL begin ->
        # 1st and 2nd recover() MUST BOTH refuse and file bytes MUST remain untouched!
        cfg = self._cfg("torn-no-mutate")
        l1 = self.dl.HardStopDispatchLedger.initialize_new(cfg)
        ctx = _arm_ctx(self.mp, cluster_id="c-t1", part="main", c_cap_usd_micros=5_000)
        ctx_other = _arm_ctx(self.mp, cluster_id="c-t-other", part="main", c_cap_usd_micros=5_000)
        # Plant an UNRELATED unsettled WAL begin (must NOT justify truncating an unrelated no-NL row!).
        self.assertTrue(l1.before_forward(self.mp.PreForwardContext(ctx_other, 100)).allowed)
        l1.close()

        rogue_row = json.dumps(
            {
                "arm_run_id": ctx.unit_id,
                "attempt_no": 0,
                "request_seq": 0,
                "authorization_seq": 1,
                "part": "main",
                "settled_usd_micros": 300,
                "settled_by": "usage",
                "terminal_reason": "completed",
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")  # Deliberately NO trailing newline!
        cfg.dispatches_path.write_bytes(rogue_row)

        for _ in range(2):
            rec = self.dl.HardStopDispatchLedger(cfg)
            try:
                with self.assertRaises(self.dl.LedgerDamagedError):
                    rec.recover()
            finally:
                rec.close()
            self.assertEqual(cfg.dispatches_path.read_bytes(), rogue_row)

        # Case B: unparseable tail with ZERO unsettled WAL entries -> two recovers refuse, untouched!
        cfg_b = self._cfg("torn-unparseable-no-wal")
        lb = self.dl.HardStopDispatchLedger.initialize_new(cfg_b)
        lb.close()
        broken_bytes = b'{"arm_run_id":"broken'
        cfg_b.dispatches_path.write_bytes(broken_bytes)
        for _ in range(2):
            rec_b = self.dl.HardStopDispatchLedger(cfg_b)
            try:
                with self.assertRaises(self.dl.LedgerDamagedError):
                    rec_b.recover()
            finally:
                rec_b.close()
            self.assertEqual(cfg_b.dispatches_path.read_bytes(), broken_bytes)

    def test_126_4_initialize_new_refuses_any_ledger_trace_or_same_dir_prior_path(
        self,
    ) -> None:
        # Delete dispatches.jsonl & inflight.jsonl while leaving .dispatch-ledger.lock -> MUST refuse!
        cfg = self._cfg("reinit-lock-trace")
        l1 = self.dl.HardStopDispatchLedger.initialize_new(cfg)
        l1.close()
        cfg.dispatches_path.unlink()
        cfg.inflight_log_path.unlink()
        self.assertTrue((cfg.dispatches_path.parent / ".dispatch-ledger.lock").exists())
        with self.assertRaises(self.dl.LedgerStateError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg)

        # Stop marker trace alone -> MUST refuse!
        cfg_sm = self._cfg("reinit-stop-trace")
        cfg_sm.dispatches_path.parent.mkdir(parents=True, exist_ok=True)
        (cfg_sm.dispatches_path.parent / ".dispatch-stopped-s1.json").write_text("{}", encoding="utf-8")
        with self.assertRaises(self.dl.LedgerStateError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg_sm)

        # Same-dir prior_authorizations -> initialize_new MUST refuse (must use recover())!
        cfg_same = self._cfg(
            "reinit-same-dir",
            authorization_seq=2,
            prior_authorizations=(
                self.dl.PriorAuthorizationSpec(
                    authorization_seq=1,
                    dispatches_path=self.root
                    / "reinit-same-dir"
                    / "reports"
                    / "gate0"
                    / "reg-g0-01"
                    / "dispatches.jsonl",
                    part_names=("main",),
                    registration_id="reg-g0-01",
                ),
            ),
        )
        with self.assertRaises(self.dl.LedgerStateError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg_same)

    def test_126_5_ledger_itself_refuses_concurrent_requests_for_same_arm_without_stopping_or_truncating(
        self,
    ) -> None:
        cfg = self._cfg("same-arm-inflight", limit_total=100_000)
        ledger = self.dl.HardStopDispatchLedger.initialize_new(cfg)
        self.addCleanup(ledger.close)
        ctx_a = _arm_ctx(self.mp, cluster_id="c-a", part="main", c_cap_usd_micros=1_000)
        ctx_b = _arm_ctx(self.mp, cluster_id="c-b", part="main", c_cap_usd_micros=1_000)

        pctx_a = self.mp.PreForwardContext(ctx_a, 500)
        d1 = ledger.before_forward(pctx_a)
        self.assertTrue(d1.allowed)

        # Concurrent 2nd request for SAME arm directly on ledger MUST be refused with distinct reason!
        d2 = ledger.before_forward(pctx_a)
        self.assertFalse(d2.allowed)
        self.assertEqual(d2.reason, "arm_run_inflight_conflict")
        self.assertEqual(d2.layers_hit, ())
        self.assertFalse(ledger.stopped)

        # Different arm B is STILL allowed concurrently!
        d_b = ledger.before_forward(self.mp.PreForwardContext(ctx_b, 500))
        self.assertTrue(d_b.allowed)

        # After arm A settles at 1_200 >= c_cap (1_000), next call on arm A hits Layer 3!
        ledger.after_settle(
            pctx_a, d1.token, settled_usd_micros=1_200, settled_by="usage", terminal_reason="completed"
        )
        d3 = ledger.before_forward(pctx_a)
        self.assertFalse(d3.allowed)
        self.assertEqual(d3.layers_hit, (3,))

    def test_126_6_wal_header_required_and_every_dispatch_row_must_have_matching_wal_begin(
        self,
    ) -> None:
        # 1) Truncating inflight.jsonl to 0 bytes -> recover() MUST fail closed!
        cfg = self._cfg("wal-empty-fail")
        l1 = self.dl.HardStopDispatchLedger.initialize_new(cfg)
        self.assertGreater(cfg.inflight_log_path.stat().st_size, 0)
        l1.close()
        cfg.inflight_log_path.write_bytes(b"")
        l_bad = self.dl.HardStopDispatchLedger(cfg)
        self.addCleanup(l_bad.close)
        with self.assertRaises(self.dl.LedgerDamagedError):
            l_bad.recover()

        # 2) Dispatch row with NO matching WAL begin entry -> recover() MUST fail closed!
        cfg2 = self._cfg("dispatch-no-wal-begin")
        l2 = self.dl.HardStopDispatchLedger.initialize_new(cfg2)
        l2.close()
        ctx = _arm_ctx(self.mp, cluster_id="c-unlogged", part="main", c_cap_usd_micros=5_000)
        cfg2.dispatches_path.write_text(
            json.dumps(
                {
                    "arm_run_id": ctx.unit_id,
                    "attempt_no": 0,
                    "request_seq": 0,
                    "authorization_seq": 1,
                    "part": "main",
                    "settled_usd_micros": 100,
                    "settled_by": "usage",
                    "terminal_reason": "completed",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        l2_bad = self.dl.HardStopDispatchLedger(cfg2)
        self.addCleanup(l2_bad.close)
        with self.assertRaises(self.dl.LedgerDamagedError):
            l2_bad.recover()

    def test_126_7_forked_child_close_must_not_release_parent_exclusive_lock(self) -> None:
        cfg = self._cfg("fork-lock-guard")
        parent_ledger = self.dl.HardStopDispatchLedger.initialize_new(cfg)
        self.addCleanup(parent_ledger.close)

        pid = os.fork()
        if pid == 0:
            try:
                parent_ledger.close()
            finally:
                os._exit(0)
        _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 0)

        # External process MUST STILL be blocked because parent still holds the lock!
        probe_script = (
            "import importlib.util, pathlib, sys\n"
            f"spec = importlib.util.spec_from_file_location('dl', {str(LEDGER_PATH)!r})\n"
            "dl = importlib.util.module_from_spec(spec)\n"
            "sys.modules['dl'] = dl\n"
            "spec.loader.exec_module(dl)\n"
            "cfg = dl.HardStopConfig(\n"
            "  budget_line='B-01', registration_id='reg-g0-01', authorization_seq=1, limit_total_usd_micros=10000,\n"
            "  part_limits_usd_micros={'main': 10000},\n"
            f"  dispatches_path=pathlib.Path({str(cfg.dispatches_path)!r}),\n"
            f"  inflight_log_path=pathlib.Path({str(cfg.inflight_log_path)!r}),\n"
            f"  ledger_root=pathlib.Path({str(cfg.ledger_root)!r}),\n"
            ")\n"
            "try:\n"
            "  l = dl.HardStopDispatchLedger(cfg)\n"
            "  l.close()\n"
            "  sys.exit(2)\n"
            "except dl.LedgerLockError:\n"
            "  sys.exit(0)\n"
        )
        res = subprocess.run([sys.executable, "-c", probe_script], check=False, timeout=15)
        self.assertEqual(res.returncode, 0, "forked child close() released parent's flock!")

    def test_126_8_wal_records_stop_so_stop_survives_marker_write_failure_or_deletion(
        self,
    ) -> None:
        cfg = self._cfg("wal-stop-durable")
        l1 = self.dl.HardStopDispatchLedger.initialize_new(cfg)
        l1.stop_dispatch(reason="operator_stop")
        l1.close()

        # Delete the separate stop marker file; WAL stop entry MUST keep ledger stopped on restart!
        marker = cfg.dispatches_path.parent / ".dispatch-stopped-s1.json"
        self.assertTrue(marker.exists())
        marker.unlink()

        l2 = self.dl.HardStopDispatchLedger(cfg)
        self.addCleanup(l2.close)
        l2.recover()
        self.assertTrue(l2.stopped)
        ctx = _arm_ctx(self.mp, cluster_id="c-ws", part="main", c_cap_usd_micros=5_000)
        self.assertFalse(l2.before_forward(self.mp.PreForwardContext(ctx, 100)).allowed)

        # Also verify stop-marker write failure still records WAL stop and keeps stopped both live & on restart!
        cfg_fail = self._cfg("wal-stop-marker-fail")
        l_f1 = self.dl.HardStopDispatchLedger.initialize_new(cfg_fail)
        self.addCleanup(l_f1.close)
        with mock.patch.object(os, "replace", side_effect=OSError("marker replace failed")):
            with self.assertRaises(self.dl.LedgerDamagedError):
                l_f1.stop_dispatch(reason="operator_stop_fail")
        self.assertTrue(l_f1.stopped)
        self.assertTrue(l_f1.damaged)
        self.assertFalse(l_f1.before_forward(self.mp.PreForwardContext(ctx, 100)).allowed)
        l_f1.close()

        l_f2 = self.dl.HardStopDispatchLedger(cfg_fail)
        self.addCleanup(l_f2.close)
        l_f2.recover()
        self.assertTrue(l_f2.stopped)
        self.assertFalse(l_f2.before_forward(self.mp.PreForwardContext(ctx, 100)).allowed)

    def test_126_9_before_forward_verifies_both_pinned_files_so_deleted_dispatches_blocks_immediately(
        self,
    ) -> None:
        cfg = self._cfg("del-dispatches-live")
        ledger = self.dl.HardStopDispatchLedger.initialize_new(cfg)
        self.addCleanup(ledger.close)
        cfg.dispatches_path.unlink()

        ctx = _arm_ctx(self.mp, cluster_id="c-del", part="main", c_cap_usd_micros=5_000)
        dec = ledger.before_forward(self.mp.PreForwardContext(ctx, 100))
        self.assertFalse(dec.allowed)
        self.assertEqual(dec.http_status, 503)
        self.assertTrue(ledger.damaged)
        self.assertTrue(ledger.stopped)

    def test_126_10_late_after_settle_above_reserve_writes_delta_correction_row_and_escalates(
        self,
    ) -> None:
        cfg = self._cfg("late-over-reserve")
        ledger = self.dl.HardStopDispatchLedger.initialize_new(cfg)
        self.addCleanup(ledger.close)
        ctx = _arm_ctx(self.mp, cluster_id="c-lo", part="main", c_cap_usd_micros=5_000)
        pctx = self.mp.PreForwardContext(ctx, 500)
        dec = ledger.before_forward(pctx)
        self.assertTrue(dec.allowed)

        ledger.stop_dispatch(reason="renewal_cutoff")
        # Late response arrives with actual cost 850 > reserve 500 -> delta 350 correction row + escalation!
        ledger.after_settle(
            pctx, dec.token, settled_usd_micros=850, settled_by="usage", terminal_reason="completed"
        )
        rows = self.dl.load_dispatch_rows(cfg.dispatches_path)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["settled_usd_micros"], 500)
        self.assertEqual(rows[1]["corrects_request_seq"], 0)
        self.assertEqual(rows[1]["settled_usd_micros"], 350)
        self.assertTrue(
            any(e.get("reason") == "late_actual_gt_reserve" for e in ledger.escalations)
        )
        sums = ledger.prior_sum()
        self.assertEqual(sums["prior_open_reserve_usd_micros"], 850)
        # Cross-check against scripts/validate_budget_authorization.py!
        self.assertEqual(
            self.vba.prior_dispatch_failures(
                target_seq=2,
                declared_settled=sums["prior_settled_usd_micros"],
                declared_open_reserve=sums["prior_open_reserve_usd_micros"],
                previous_file_settled=None,
                parts_by_seq={1: ("main",)},
                rows=rows,
                same_series=True,
            ),
            [],
        )

    def test_126_11_lock_dir_and_stop_marker_path_config_fields_removed(self) -> None:
        d = self.root / "fixed-paths"
        with self.assertRaises(TypeError):
            self.dl.HardStopConfig(
                budget_line="B-01",
                authorization_seq=1,
                limit_total_usd_micros=1_000,
                part_limits_usd_micros={"main": 1_000},
                dispatches_path=d / "dispatches.jsonl",
                inflight_log_path=d / "inflight.jsonl",
                lock_dir=self.root / "other",
            )
        with self.assertRaises(TypeError):
            self.dl.HardStopConfig(
                budget_line="B-01",
                authorization_seq=1,
                limit_total_usd_micros=1_000,
                part_limits_usd_micros={"main": 1_000},
                dispatches_path=d / "dispatches.jsonl",
                inflight_log_path=d / "inflight.jsonl",
                stop_marker_path=self.root / "other.json",
            )

    def test_126_missing_9_mutation_killers(self) -> None:
        # 1) O_NOFOLLOW enforced on open (even via direct load_dispatch_rows + os.open flag check).
        real_f = self.root / "real_d.jsonl"
        real_f.write_text("", encoding="utf-8")
        sym_f = self.root / "sym_d.jsonl"
        sym_f.symlink_to(real_f)
        with self.assertRaises(self.dl.LedgerDamagedError):
            self.dl.load_dispatch_rows(sym_f)

        seen_open_flags: list[tuple[str, int]] = []
        real_open = os.open
        cfg_nf = self._cfg("nofollow-spy")
        nf_dir_str = str(cfg_nf.dispatches_path.parent)

        def spy_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            p_str = os.fsdecode(path)
            if p_str.startswith(nf_dir_str) and p_str != nf_dir_str:
                seen_open_flags.append((p_str, flags))
            return real_open(path, flags, *args, **kwargs)

        with mock.patch.object(os, "open", side_effect=spy_open):
            l_nf = self.dl.HardStopDispatchLedger.initialize_new(cfg_nf)
            l_nf.stop_dispatch(reason="nofollow_check")
            l_nf.close()
            l_nf2 = self.dl.HardStopDispatchLedger(cfg_nf)
            l_nf2.recover()
            l_nf2.close()
        self.assertGreaterEqual(len(seen_open_flags), 5)
        self.assertTrue(
            all(f & os.O_NOFOLLOW for _, f in seen_open_flags),
            f"missing O_NOFOLLOW in {seen_open_flags!r}",
        )

        # 2) Post-open file length verification on SAME inode catches external append on both files!
        cfg_len = self._cfg("len-check")
        l_len = self.dl.HardStopDispatchLedger.initialize_new(cfg_len)
        self.addCleanup(l_len.close)
        with cfg_len.dispatches_path.open("ab") as fh:
            fh.write(b" ")
        ctx = _arm_ctx(self.mp, cluster_id="c-len", part="main", c_cap_usd_micros=5_000)
        dec = l_len.before_forward(self.mp.PreForwardContext(ctx, 100))
        self.assertFalse(dec.allowed)
        self.assertTrue(l_len.damaged)

        cfg_len_w = self._cfg("len-check-wal")
        l_len_w = self.dl.HardStopDispatchLedger.initialize_new(cfg_len_w)
        self.addCleanup(l_len_w.close)
        with cfg_len_w.inflight_log_path.open("ab") as fh:
            fh.write(b" ")
        dec_w = l_len_w.before_forward(self.mp.PreForwardContext(ctx, 100))
        self.assertFalse(dec_w.allowed)
        self.assertTrue(l_len_w.damaged)

        # 3) Trailing line without newline rejected by strict load_dispatch_rows.
        no_nl = self.root / "no_nl.jsonl"
        no_nl.write_bytes(
            json.dumps(
                {
                    "arm_run_id": ctx.unit_id,
                    "attempt_no": 0,
                    "request_seq": 0,
                    "authorization_seq": 1,
                    "part": "main",
                    "settled_usd_micros": 10,
                    "settled_by": "usage",
                    "terminal_reason": "completed",
                }
            ).encode("utf-8")
        )
        with self.assertRaises(self.dl.LedgerDamagedError):
            self.dl.load_dispatch_rows(no_nl)

        # 4) Stop marker authorization_seq mismatch rejected on recover().
        cfg_sm = self._cfg("stop-seq-mismatch", authorization_seq=1)
        l_sm = self.dl.HardStopDispatchLedger.initialize_new(cfg_sm)
        l_sm.close()
        (cfg_sm.dispatches_path.parent / ".dispatch-stopped-s1.json").write_text(
            json.dumps(
                {
                    "schema": self.dl.STOP_MARKER_SCHEMA,
                    "budget_line": "B-01",
                    "authorization_seq": 99,
                    "reason": "bogus",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        l_sm_bad = self.dl.HardStopDispatchLedger(cfg_sm)
        self.addCleanup(l_sm_bad.close)
        with self.assertRaises(self.dl.LedgerDamagedError):
            l_sm_bad.recover()

        # 5) initialize_new refuses existing files without overwriting their bytes.
        cfg_ex = self._cfg("init-exists")
        cfg_ex.dispatches_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_ex.dispatches_path.write_bytes(b"KEEP_ME\n")
        with self.assertRaises(self.dl.LedgerStateError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg_ex)
        self.assertEqual(cfg_ex.dispatches_path.read_bytes(), b"KEEP_ME\n")

        # 6) B-05 golden_trace ceiling counts inflight_call_unit!
        d_b05_inf = self.dl.check_hard_stops(
            settled_total=0,
            inflight_total=700_000,
            u=600_000,
            limit_total=50_000_000,
            unit_kind="golden_trace",
            settled_call_unit=0,
            inflight_call_unit=700_000,
        )
        self.assertTrue(d_b05_inf.refused)
        self.assertEqual(d_b05_inf.reason, "golden_trace_unit_ceiling")
        d_b05_ok = self.dl.check_hard_stops(
            settled_total=0,
            inflight_total=0,
            u=600_000,
            limit_total=50_000_000,
            unit_kind="golden_trace",
            settled_call_unit=0,
            inflight_call_unit=0,
        )
        self.assertFalse(d_b05_ok.refused)

        # 7) In-process lock blocks same-process double open even if fcntl.flock is a no-op!
        cfg_inproc = self._cfg("inproc-lock")
        l_ip1 = self.dl.HardStopDispatchLedger.initialize_new(cfg_inproc)
        self.addCleanup(l_ip1.close)
        with mock.patch.object(self.dl.fcntl, "flock", lambda *_a, **_kw: None):
            with self.assertRaises(self.dl.LedgerLockError):
                self.dl.HardStopDispatchLedger(cfg_inproc)

        # 8) pilot arm context refuses non-None c_cap_usd_micros!
        with self.assertRaises(ValueError):
            _arm_ctx(self.mp, cluster_id="c-p-bad", part="pilot", c_cap_usd_micros=500_000)

        # 9) after_settle write failure retains inflight entry (never pops before write) & marks damaged!
        cfg_as = self._cfg("after-settle-retain")
        l_as = self.dl.HardStopDispatchLedger.initialize_new(cfg_as)
        self.addCleanup(l_as.close)
        pctx_as = self.mp.PreForwardContext(ctx, 250)
        dec_as = l_as.before_forward(pctx_as)
        self.assertTrue(dec_as.allowed)
        with mock.patch.object(os, "write", side_effect=OSError("disk full")):
            with self.assertRaises(self.dl.LedgerDamagedError):
                l_as.after_settle(
                    pctx_as,
                    dec_as.token,
                    settled_usd_micros=100,
                    settled_by="usage",
                    terminal_reason="completed",
                )
        self.assertTrue(l_as.damaged)
        self.assertEqual(len(l_as._inflight), 1)


class FollowUpHardeningLedgerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mp = _load_module("rsia_metering_proxy", PROXY_PATH)
        cls.dl = _load_module("rsia_dispatch_ledger", LEDGER_PATH)
        cls.prices = _default_prices(cls.mp)

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def _cfg(
        self,
        *,
        root_sub: str = "r",
        budget_line: str = "B-01",
        registration_id: str | None = "reg-g0-01",
        authorization_seq: int = 1,
        limit_total: int = 10_000,
        part_limits: dict[str, int] | None = None,
        prior_authorizations: tuple[Any, ...] = (),
        override_dir: Path | None = None,
    ) -> Any:
        base_root = self.root / root_sub
        if override_dir is not None:
            d = override_dir
        else:
            d = base_root / self.dl.expected_dispatch_relative_dir(budget_line, registration_id)
        if part_limits is None:
            part_limits = {"main": limit_total} if budget_line in self.mp.BUDGET_LINE_PARTS else {}
        return self.dl.HardStopConfig(
            budget_line=budget_line,
            registration_id=registration_id,
            authorization_seq=authorization_seq,
            limit_total_usd_micros=limit_total,
            part_limits_usd_micros=part_limits,
            dispatches_path=d / "dispatches.jsonl",
            inflight_log_path=d / "inflight.jsonl",
            ledger_root=base_root,
            prior_authorizations=prior_authorizations,
        )

    def test_h_item1_complete_no_nl_row_with_already_settled_wal_refuses_without_mutating(
        self,
    ) -> None:
        cfg = self._cfg(root_sub="item1")
        l1 = self.dl.HardStopDispatchLedger.initialize_new(cfg)
        ctx = _arm_ctx(self.mp, cluster_id="c-i1", part="main", c_cap_usd_micros=10_000)
        pctx = self.mp.PreForwardContext(ctx, 1_000)
        dec = l1.before_forward(pctx)
        self.assertTrue(dec.allowed)
        # Actual settled > reserve u (2_000 > 1_000), WAL now has BOTH begin AND settled!
        l1.after_settle(
            pctx, dec.token, settled_usd_micros=2_000, settled_by="usage", terminal_reason="completed"
        )
        l1.close()

        # Strip ONLY the trailing newline from dispatches.jsonl!
        orig = cfg.dispatches_path.read_bytes()
        self.assertTrue(orig.endswith(b"\n"))
        stripped = orig[:-1]
        cfg.dispatches_path.write_bytes(stripped)

        # Two consecutive recovers MUST BOTH refuse without mutating dispatches.jsonl or making .bak!
        for _ in range(2):
            rec = self.dl.HardStopDispatchLedger(cfg)
            try:
                with self.assertRaises(self.dl.LedgerDamagedError):
                    rec.recover()
            finally:
                rec.close()
            self.assertEqual(cfg.dispatches_path.read_bytes(), stripped)
            self.assertEqual(list(cfg.dispatches_path.parent.glob("*.bak")), [])

    def test_h_item2_stop_dispatch_before_recover_refused_and_never_writes_orphan_marker(
        self,
    ) -> None:
        cfg = self._cfg(root_sub="item2")
        l1 = self.dl.HardStopDispatchLedger.initialize_new(cfg)
        l1.close()

        l2 = self.dl.HardStopDispatchLedger(cfg)
        self.addCleanup(l2.close)
        with self.assertRaises(self.dl.LedgerStateError):
            l2.stop_dispatch(reason="before_recover")
        marker = cfg.dispatches_path.parent / ".dispatch-stopped-s1.json"
        self.assertFalse(marker.exists())

    def test_h_item3_crash_between_wal_correction_and_dispatch_correction_recovered_on_restart(
        self,
    ) -> None:
        cfg = self._cfg(root_sub="item3")
        l1 = self.dl.HardStopDispatchLedger.initialize_new(cfg)
        l1.close()

        # Real child process crashes right AFTER WAL correction fsync and BEFORE dispatch correction write!
        child_script = (
            "import importlib.util, os, pathlib, sys\n"
            f"s1 = importlib.util.spec_from_file_location('rsia_metering_proxy', {str(PROXY_PATH)!r})\n"
            "mp = importlib.util.module_from_spec(s1); sys.modules['rsia_metering_proxy'] = mp; s1.loader.exec_module(mp)\n"
            f"s2 = importlib.util.spec_from_file_location('dl', {str(LEDGER_PATH)!r})\n"
            "dl = importlib.util.module_from_spec(s2); sys.modules['dl'] = dl; s2.loader.exec_module(dl)\n"
            "def hook(st):\n"
            "  if st == 'after_fsync:wal_correction':\n"
            "    os._exit(137)\n"
            "cfg = dl.HardStopConfig(\n"
            "  budget_line='B-01', registration_id='reg-g0-01', authorization_seq=1,\n"
            "  limit_total_usd_micros=10000, part_limits_usd_micros={'main': 10000},\n"
            f"  dispatches_path=pathlib.Path({str(cfg.dispatches_path)!r}),\n"
            f"  inflight_log_path=pathlib.Path({str(cfg.inflight_log_path)!r}),\n"
            f"  ledger_root=pathlib.Path({str(cfg.ledger_root)!r}),\n"
            ")\n"
            "l = dl.HardStopDispatchLedger(cfg, _write_hook=hook)\n"
            "l.recover()\n"
            "ctx = mp.BoundDispatchContext(\n"
            "  budget_line='B-01', registration_id='reg-g0-01',\n"
            "  preimage=mp.ArmRunPreimage('reg-g0-01', 'c-corr-crash', 'Mem-Min', None, 0, 0),\n"
            "  part='main', attempt_no=0, c_cap_usd_micros=10000,\n"
            ")\n"
            "pctx = mp.PreForwardContext(ctx, 1000)\n"
            "dec = l.before_forward(pctx)\n"
            "l.stop_dispatch(reason='cutoff')\n"
            "l.after_settle(pctx, dec.token, settled_usd_micros=1650, settled_by='usage', terminal_reason='completed')\n"
            "l.close()\n"
        )
        proc = subprocess.run([sys.executable, "-c", child_script], check=False, timeout=15)
        self.assertEqual(proc.returncode, 137)

        # Before recover: only the 1_000 reserve row hit dispatches.jsonl; WAL has the 650 correction!
        rows_before = self.dl.load_dispatch_rows(cfg.dispatches_path)
        self.assertEqual(len(rows_before), 1)

        # After recover: missing 650 correction row is backfilled cleanly!
        rec = self.dl.HardStopDispatchLedger(cfg)
        self.addCleanup(rec.close)
        backfilled = rec.recover()
        self.assertEqual(len(backfilled), 1)
        self.assertEqual(backfilled[0]["settled_usd_micros"], 650)
        self.assertEqual(backfilled[0]["corrects_request_seq"], 0)
        self.assertEqual(
            rec.prior_sum(),
            {"prior_settled_usd_micros": 0, "prior_open_reserve_usd_micros": 1_650},
        )
        rows_after = self.dl.load_dispatch_rows(cfg.dispatches_path)
        self.assertEqual(len(rows_after), 2)
        vba = _load_module("rsia_vba_corr_crash", ROOT / "scripts" / "validate_budget_authorization.py")
        self.assertEqual(
            vba.prior_dispatch_failures(
                target_seq=2,
                declared_settled=0,
                declared_open_reserve=1_650,
                previous_file_settled=None,
                parts_by_seq={1: ("main",)},
                rows=rows_after,
                same_series=True,
            ),
            [],
        )

    def test_h_item5_interrupted_initialize_new_provable_zero_spend_vs_unprovable(self) -> None:
        # 1) Kill initialize_new at each init stage -> both initialize_new and recover refuse;
        #    resume_interrupted_init proves zero spend and finishes cleanly!
        for idx, stage in enumerate(
            ("after_fsync_dir:init_sentinel", "after_fsync:init_dispatches", "after_fsync:init_inflight")
        ):
            with self.subTest(stage=stage):
                cfg = self._cfg(root_sub=f"item5-{idx}")
                child = (
                    "import importlib.util, os, pathlib, sys\n"
                    f"s1 = importlib.util.spec_from_file_location('rsia_metering_proxy', {str(PROXY_PATH)!r})\n"
                    "mp = importlib.util.module_from_spec(s1); sys.modules['rsia_metering_proxy'] = mp; s1.loader.exec_module(mp)\n"
                    f"s2 = importlib.util.spec_from_file_location('dl', {str(LEDGER_PATH)!r})\n"
                    "dl = importlib.util.module_from_spec(s2); sys.modules['dl'] = dl; s2.loader.exec_module(dl)\n"
                    f"stage = {stage!r}\n"
                    "def hook(st):\n"
                    "  if st == stage:\n"
                    "    os._exit(137)\n"
                    "cfg = dl.HardStopConfig(\n"
                    "  budget_line='B-01', registration_id='reg-g0-01', authorization_seq=1,\n"
                    "  limit_total_usd_micros=10000, part_limits_usd_micros={'main': 10000},\n"
                    f"  dispatches_path=pathlib.Path({str(cfg.dispatches_path)!r}),\n"
                    f"  inflight_log_path=pathlib.Path({str(cfg.inflight_log_path)!r}),\n"
                    f"  ledger_root=pathlib.Path({str(cfg.ledger_root)!r}),\n"
                    ")\n"
                    "dl.HardStopDispatchLedger.initialize_new(cfg, _write_hook=hook)\n"
                )
                proc = subprocess.run([sys.executable, "-c", child], check=False, timeout=15)
                self.assertEqual(proc.returncode, 137)

                # Both initialize_new and recover refuse while sentinel exists.
                with self.assertRaises(self.dl.LedgerStateError) as cm:
                    self.dl.HardStopDispatchLedger.initialize_new(cfg)
                self.assertIn("resume_interrupted_init", str(cm.exception))

                l_rec = self.dl.HardStopDispatchLedger(cfg)
                try:
                    with self.assertRaises(self.dl.LedgerError):
                        l_rec.recover()
                finally:
                    l_rec.close()

                # resume_interrupted_init proves zero spend and activates cleanly!
                resumed = self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg)
                self.addCleanup(resumed.close)
                ctx = _arm_ctx(self.mp, cluster_id=f"c-res-{idx}", part="main", c_cap_usd_micros=5_000)
                self.assertTrue(resumed.before_forward(self.mp.PreForwardContext(ctx, 100)).allowed)
                resumed.close()

        # 2) Lock-only directory (and lock + atomic-publish .tmp trash file!) ARE provably zero-spend ->
        #    initialize_new points to resume_interrupted_init, and resume_interrupted_init cleans .tmp and SUCCEEDS!
        for case_name, write_tmp_trash in (("lock_only", False), ("lock_and_tmp_trash", True)):
            with self.subTest(case_name=case_name):
                cfg_lo = self._cfg(root_sub=f"item5-{case_name}")
                cfg_lo.dispatches_path.parent.mkdir(parents=True, exist_ok=True)
                (cfg_lo.dispatches_path.parent / ".dispatch-ledger.lock").write_bytes(b"")
                if write_tmp_trash:
                    (
                        cfg_lo.dispatches_path.parent / ".dispatch-init-in-progress.json.deadbeef.tmp"
                    ).write_bytes(b'{"schema":"rsia.dispatch_init.v1","bud')
                with self.assertRaises(self.dl.LedgerStateError) as cm_lo:
                    self.dl.HardStopDispatchLedger.initialize_new(cfg_lo)
                self.assertIn("resume_interrupted_init", str(cm_lo.exception))
                resumed_lo = self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg_lo)
                self.addCleanup(resumed_lo.close)
                self.assertFalse(
                    (cfg_lo.dispatches_path.parent / ".dispatch-init-in-progress.json.deadbeef.tmp").exists()
                )
                resumed_lo.close()

        # 3) Lock + ANY extra file (even empty stray file, or stop marker, or successor marker) ->
        #    cannot prove zero spend, ALL entrypoints refuse with manual remediation guidance!
        cfg_extra = self._cfg(root_sub="item5-extra-file")
        cfg_extra.dispatches_path.parent.mkdir(parents=True, exist_ok=True)
        (cfg_extra.dispatches_path.parent / ".dispatch-ledger.lock").write_bytes(b"")
        (cfg_extra.dispatches_path.parent / "unexpected.dat").write_bytes(b"x")
        with self.assertRaises(self.dl.LedgerDamagedError) as cm_ex:
            self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg_extra)
        self.assertIn("manual", str(cm_ex.exception).lower())

        # 4) Budget line WITHOUT registration_id (B-02): manual remediation message MUST NOT
        #    instruct operator to re-register under a new registration_id!
        cfg_b02 = self._cfg(
            root_sub="item5-b02-noreg",
            budget_line="B-02",
            registration_id=None,
            part_limits={"a0b": 5_000, "m2": 5_000},
        )
        cfg_b02.dispatches_path.parent.mkdir(parents=True, exist_ok=True)
        (cfg_b02.dispatches_path.parent / ".dispatch-ledger.lock").write_bytes(b"")
        (cfg_b02.dispatches_path.parent / ".dispatch-stopped-s1.json").write_text("{}", encoding="utf-8")
        with self.assertRaises(self.dl.LedgerStateError) as cm_b02_init:
            self.dl.HardStopDispatchLedger.initialize_new(cfg_b02)
        self.assertNotIn("re-register under a new registration_id", str(cm_b02_init.exception))
        self.assertIn("no registration_id", str(cm_b02_init.exception))
        with self.assertRaises(self.dl.LedgerDamagedError) as cm_b02_res:
            self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg_b02)
        self.assertNotIn("re-register under a new registration_id", str(cm_b02_res.exception))
        self.assertIn("no registration_id", str(cm_b02_res.exception))

        # 5) Explicit refusal tests for all 4 resume_interrupted_init refusal conditions + before_forward sentinel check!
        def _make_sentinel_bytes(c: Any, **overrides: Any) -> bytes:
            obj = json.loads(self.dl.HardStopDispatchLedger._build_init_sentinel_bytes(c).decode("utf-8"))
            obj.update(overrides)
            return (json.dumps(obj, sort_keys=True) + "\n").encode("utf-8")

        # 5a) Non-empty dispatches.jsonl -> refused BEFORE removing init sentinel or overwriting inflight!
        c_5a = self._cfg(root_sub="item5-refuse-d")
        c_5a.dispatches_path.parent.mkdir(parents=True, exist_ok=True)
        (c_5a.dispatches_path.parent / self.dl.INIT_SENTINEL_NAME).write_bytes(_make_sentinel_bytes(c_5a))
        c_5a.dispatches_path.write_bytes(b'{"x":1}\n')
        with self.assertRaises(self.dl.LedgerDamagedError):
            self.dl.HardStopDispatchLedger.resume_interrupted_init(c_5a)
        self.assertTrue((c_5a.dispatches_path.parent / self.dl.INIT_SENTINEL_NAME).exists())

        # 5b) inflight.jsonl with >1 line
        c_5b = self._cfg(root_sub="item5-refuse-i")
        c_5b.dispatches_path.parent.mkdir(parents=True, exist_ok=True)
        (c_5b.dispatches_path.parent / self.dl.INIT_SENTINEL_NAME).write_bytes(_make_sentinel_bytes(c_5b))
        c_5b.dispatches_path.write_bytes(b"")
        c_5b.inflight_log_path.write_bytes(
            self.dl.HardStopDispatchLedger._wal_header_bytes(c_5b)
            + b'{"op":"open_seq","budget_line":"B-01","authorization_seq":1}\n'
        )
        with self.assertRaises(self.dl.LedgerDamagedError):
            self.dl.HardStopDispatchLedger.resume_interrupted_init(c_5b)

        # 5c) Sentinel metadata mismatch (wrong registration_id / authorization_seq)
        c_5c = self._cfg(root_sub="item5-refuse-meta")
        c_5c.dispatches_path.parent.mkdir(parents=True, exist_ok=True)
        (c_5c.dispatches_path.parent / self.dl.INIT_SENTINEL_NAME).write_bytes(
            _make_sentinel_bytes(c_5c, registration_id="reg-g0-WRONG")
        )
        with self.assertRaises(self.dl.LedgerDamagedError):
            self.dl.HardStopDispatchLedger.resume_interrupted_init(c_5c)

        # 5d) Residual trace (.dispatch-stopped-s1.json / .bak) present alongside valid sentinel
        c_5d = self._cfg(root_sub="item5-refuse-trace")
        c_5d.dispatches_path.parent.mkdir(parents=True, exist_ok=True)
        (c_5d.dispatches_path.parent / self.dl.INIT_SENTINEL_NAME).write_bytes(_make_sentinel_bytes(c_5d))
        (c_5d.dispatches_path.parent / "dispatches.jsonl.torn.1.bak").write_bytes(b"")
        with self.assertRaises(self.dl.LedgerDamagedError):
            self.dl.HardStopDispatchLedger.resume_interrupted_init(c_5d)

        # 5e) before_forward refuses if init sentinel appears on disk!
        c_bf = self._cfg(root_sub="item5-bf-sentinel")
        l_bf = self.dl.HardStopDispatchLedger.initialize_new(c_bf)
        self.addCleanup(l_bf.close)
        (c_bf.dispatches_path.parent / self.dl.INIT_SENTINEL_NAME).write_bytes(_make_sentinel_bytes(c_bf))
        ctx_bf = _arm_ctx(self.mp, cluster_id="c-bf-s", part="main", c_cap_usd_micros=5_000)
        dec_bf = l_bf.before_forward(self.mp.PreForwardContext(ctx_bf, 100))
        self.assertFalse(dec_bf.allowed)
        self.assertEqual(dec_bf.reason, "initialization_incomplete")

    def test_h_item6_directory_derived_from_budget_line_and_registration_id_blocks_split_renewal(
        self,
    ) -> None:
        # Canonical path derivation matches validate_budget_authorization.py!
        vba = _load_module("rsia_vba_dirs", ROOT / "scripts" / "validate_budget_authorization.py")
        for line, reg in (
            ("B-01", "reg-g0-01"),
            ("B-12", "reg-g0-retry"),
            ("B-06", "reg-a2-l1"),
            ("B-07", "reg-a2-l2"),
            ("B-08", "reg-a3-l1"),
            ("B-09", "reg-a3-l2"),
            ("B-02", None),
            ("B-05", None),
        ):
            self.assertEqual(
                self.dl.expected_dispatch_relative_dir(line, reg).as_posix(),
                vba.dispatch_directory(line, reg),
            )

        # Wrong directory for (B-01, reg-g0-01) -> ValueError!
        cfg_wrong = self._cfg(
            root_sub="item6-wrong",
            budget_line="B-01",
            registration_id="reg-g0-01",
            override_dir=self.root / "item6-wrong" / "reports" / "gate0" / "other-dir",
        )
        with self.assertRaises(ValueError):
            self.dl.HardStopDispatchLedger(cfg_wrong)

        # Same registration_id renewal seq=2 forced into canonical dir; placing in another dir refuses!
        cfg1 = self._cfg(root_sub="item6-split", budget_line="B-01", registration_id="reg-g0-01", authorization_seq=1)
        l1 = self.dl.HardStopDispatchLedger.initialize_new(cfg1)
        l1.stop_dispatch(reason="handoff")
        l1.close()

        prior_spec = self.dl.PriorAuthorizationSpec(
            authorization_seq=1,
            dispatches_path=cfg1.dispatches_path,
            part_names=("main",),
            registration_id="reg-g0-01",
        )
        cfg2_split = self._cfg(
            root_sub="item6-split-other",
            budget_line="B-01",
            registration_id="reg-g0-01",
            authorization_seq=2,
            prior_authorizations=(prior_spec,),
        )
        with self.assertRaises(ValueError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg2_split)

        # Bound context with wrong registration_id refused in before_forward!
        cfg_b = self._cfg(root_sub="item6-bound", budget_line="B-01", registration_id="reg-g0-01")
        lb = self.dl.HardStopDispatchLedger.initialize_new(cfg_b)
        self.addCleanup(lb.close)
        bad_ctx = _arm_ctx(self.mp, registration_id="reg-g0-OTHER", cluster_id="c-1", part="main", c_cap_usd_micros=5_000)
        self.assertFalse(lb.before_forward(self.mp.PreForwardContext(bad_ctx, 100)).allowed)

    def test_h_item7_prior_sum_requires_proxy_closed_and_late_delta_after_prior_sum_escalated_separately(
        self,
    ) -> None:
        up = _FakeUpstream(
            lambda h, r: _send_json_response(
                h, 200, {"model": "syn-model-v1", "usage": {"input_tokens": 10, "output_tokens": 5}}
            )
        )
        self.addCleanup(up.close)
        cfg = self._cfg(root_sub="item7")
        ledger = self.dl.HardStopDispatchLedger.initialize_new(cfg)
        self.addCleanup(ledger.close)
        ctx = _arm_ctx(self.mp, cluster_id="c-i7", part="main", c_cap_usd_micros=5_000)
        proxy = self.mp.MeteringProxyServer(
            self.mp.MeteringProxyConfig(
                model_endpoint=f"http://{up.host}:{up.port}/v1/messages",
                network_allowlist=(f"{up.host}:{up.port}",),
                prices=self.prices,
                profile_max_output_tokens=32_000,
                bound_context=ctx,
                dispatch_gate=ledger,
                expected_model_version="syn-model-v1",
                allowed_request_body_keys=("model", "max_tokens"),
                allowed_request_headers=("content-type", "accept"),
                bind_host="127.0.0.1",
                bind_port=0,
            )
        )
        proxy.start()
        self.addCleanup(proxy.close)

        pctx = self.mp.PreForwardContext(ctx, 1_000)
        dec = ledger.before_forward(pctx)
        self.assertTrue(dec.allowed)
        ledger.stop_dispatch(reason="cutoff")

        # Proxy STILL open -> prior_sum MUST refuse!
        with self.assertRaises(self.dl.LedgerStateError):
            ledger.prior_sum()

        # Close proxy -> prior_sum succeeds and returns 1_000!
        proxy.close()
        ps1 = ledger.prior_sum()
        self.assertEqual(ps1, {"prior_settled_usd_micros": 0, "prior_open_reserve_usd_micros": 1_000})

        # Late delta arriving AFTER prior_sum MUST persist & fsync to disk BEFORE escalating,
        # MUST NOT mutate prior_sum(), and after restart MUST appear in ledger total AND escalations!
        ledger.after_settle(
            pctx, dec.token, settled_usd_micros=1_900, settled_by="usage", terminal_reason="completed"
        )
        self.assertEqual(ledger.prior_sum(), ps1)
        self.assertEqual(ledger.settled_total_current, 1_900)
        self.assertTrue(
            any(e.get("reason") == "late_delta_after_prior_sum" for e in ledger.escalations)
        )
        rows_after_late = self.dl.load_dispatch_rows(cfg.dispatches_path)
        self.assertEqual(len(rows_after_late), 2)
        self.assertEqual(rows_after_late[1]["settled_usd_micros"], 900)
        self.assertEqual(rows_after_late[1]["corrects_request_seq"], 0)
        ledger.close()

        # Reopen after restart: _prior_sum_taken restored, ledger total includes late delta,
        # AND late_delta_after_prior_sum escalation is still visible!
        reopened = self.dl.HardStopDispatchLedger(cfg)
        self.addCleanup(reopened.close)
        reopened.recover()
        self.assertTrue(reopened._prior_sum_taken)
        self.assertEqual(reopened.settled_total_current, 1_900)
        self.assertEqual(reopened.prior_sum(), ps1)
        self.assertTrue(
            any(e.get("reason") == "late_delta_after_prior_sum" for e in reopened.escalations)
        )
        # Calling prior_sum() again after restart does not append duplicate WAL prior_sum_taken records!
        wal_lines = [
            json.loads(ln)
            for ln in cfg.inflight_log_path.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        self.assertEqual(sum(1 for e in wal_lines if e.get("op") == "prior_sum_taken"), 1)

    def test_h_item9_forked_child_cannot_use_ledger_methods(self) -> None:
        cfg = self._cfg(root_sub="item9")
        ledger = self.dl.HardStopDispatchLedger.initialize_new(cfg)
        self.addCleanup(ledger.close)
        ctx = _arm_ctx(self.mp, cluster_id="c-fork-use", part="main", c_cap_usd_micros=5_000)
        pctx = self.mp.PreForwardContext(ctx, 100)

        pid = os.fork()
        if pid == 0:
            code = 0
            try:
                for fn in (
                    lambda: ledger.before_forward(pctx),
                    lambda: ledger.after_settle(pctx, "t", settled_usd_micros=10, settled_by="usage", terminal_reason="completed"),
                    lambda: ledger.recover(),
                    lambda: ledger.stop_dispatch(),
                    lambda: ledger.prior_sum(),
                ):
                    try:
                        fn()
                        code = 1
                    except self.dl.LedgerLockError:
                        pass
                    except Exception:
                        code = 2
            finally:
                os._exit(code)
        _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 0)
        # Parent still works normally!
        self.assertTrue(ledger.before_forward(pctx).allowed)

    def test_h_ledger_7_missing_mutation_killers(self) -> None:
        ctx = _arm_ctx(self.mp, cluster_id="c-m7", part="main", c_cap_usd_micros=5_000)

        # 1) Same-byte-length inode replacement (same st_size, different st_ino) MUST be caught!
        cfg_ino = self._cfg(root_sub="m7-ino")
        l_ino = self.dl.HardStopDispatchLedger.initialize_new(cfg_ino)
        self.addCleanup(l_ino.close)
        pctx = self.mp.PreForwardContext(ctx, 100)
        dec = l_ino.before_forward(pctx)
        l_ino.after_settle(pctx, dec.token, settled_usd_micros=50, settled_by="usage", terminal_reason="completed")
        orig_d = cfg_ino.dispatches_path.read_bytes()
        tmp_same_len = cfg_ino.dispatches_path.with_name("swap_d.tmp")
        tmp_same_len.write_bytes(orig_d)
        os.replace(tmp_same_len, cfg_ino.dispatches_path)
        self.assertFalse(l_ino.before_forward(pctx).allowed)
        self.assertTrue(l_ino.damaged)

        # 2) recover() MUST NOT treat a complete trailing no-NL row as clean!
        cfg_nl = self._cfg(root_sub="m7-nonl-rec")
        l_nl = self.dl.HardStopDispatchLedger.initialize_new(cfg_nl)
        dec_nl = l_nl.before_forward(self.mp.PreForwardContext(ctx, 400))
        self.assertTrue(dec_nl.allowed)
        l_nl.close()
        # Write a complete valid usage row (50 micros) WITHOUT trailing newline while WAL is unsettled!
        no_nl_row = json.dumps(
            {
                "arm_run_id": ctx.unit_id,
                "attempt_no": 0,
                "request_seq": 0,
                "authorization_seq": 1,
                "part": "main",
                "settled_usd_micros": 50,
                "settled_by": "usage",
                "terminal_reason": "completed",
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        cfg_nl.dispatches_path.write_bytes(no_nl_row)
        l_nl2 = self.dl.HardStopDispatchLedger(cfg_nl)
        self.addCleanup(l_nl2.close)
        bf = l_nl2.recover()
        # Must repair + backfill at reserve u=400 (NOT accept the no-NL 50 usage row as clean!).
        self.assertEqual(len(bf), 1)
        self.assertEqual(bf[0]["settled_usd_micros"], 400)
        self.assertEqual(bf[0]["settled_by"], "reserve")
        l_nl2.close()

        # 3) Stop marker with matching authorization_seq=1 but WRONG budget_line -> LedgerDamagedError!
        cfg_bl = self._cfg(root_sub="m7-marker-bl")
        l_bl = self.dl.HardStopDispatchLedger.initialize_new(cfg_bl)
        l_bl.close()
        (cfg_bl.dispatches_path.parent / ".dispatch-stopped-s1.json").write_text(
            json.dumps(
                {
                    "schema": self.dl.STOP_MARKER_SCHEMA,
                    "budget_line": "B-06",
                    "authorization_seq": 1,
                    "reason": "wrong_line",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        l_bl2 = self.dl.HardStopDispatchLedger(cfg_bl)
        self.addCleanup(l_bl2.close)
        with self.assertRaises(self.dl.LedgerDamagedError):
            l_bl2.recover()

        # 4) Prior dir has VALID stop marker AND still has an unsettled WAL begin -> seq 2 refuses!
        cfg_p1 = self._cfg(root_sub="m7-prior", registration_id="reg-g0-p1", authorization_seq=1)
        l_p1 = self.dl.HardStopDispatchLedger.initialize_new(cfg_p1)
        ctx_p1 = _arm_ctx(self.mp, registration_id="reg-g0-p1", cluster_id="c-p1", part="main", c_cap_usd_micros=5_000)
        self.assertTrue(l_p1.before_forward(self.mp.PreForwardContext(ctx_p1, 500)).allowed)
        l_p1.close()
        (cfg_p1.dispatches_path.parent / ".dispatch-stopped-s1.json").write_text(
            json.dumps(
                {
                    "schema": self.dl.STOP_MARKER_SCHEMA,
                    "budget_line": "B-01",
                    "authorization_seq": 1,
                    "reason": "manual_stop",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        cfg_p2 = self._cfg(
            root_sub="m7-prior",
            registration_id="reg-g0-p2",
            authorization_seq=2,
            prior_authorizations=(
                self.dl.PriorAuthorizationSpec(
                    authorization_seq=1,
                    dispatches_path=cfg_p1.dispatches_path,
                    part_names=("main",),
                    registration_id="reg-g0-p1",
                ),
            ),
        )
        with self.assertRaises(self.dl.LedgerDamagedError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg_p2)

        # 5a) Newer-seq trace sub-check A: ONLY .dispatch-stopped-s2.json exists -> seq 1 recover refuses!
        cfg_ns1 = self._cfg(root_sub="m7-ns-marker", authorization_seq=1)
        l_ns1 = self.dl.HardStopDispatchLedger.initialize_new(cfg_ns1)
        l_ns1.close()
        (cfg_ns1.dispatches_path.parent / ".dispatch-stopped-s2.json").write_text(
            json.dumps(
                {
                    "schema": self.dl.STOP_MARKER_SCHEMA,
                    "budget_line": "B-01",
                    "authorization_seq": 2,
                    "reason": "newer_marker",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        l_ns1_b = self.dl.HardStopDispatchLedger(cfg_ns1)
        self.addCleanup(l_ns1_b.close)
        with self.assertRaises(self.dl.LedgerStateError):
            l_ns1_b.recover()

        # 5b) Newer-seq trace sub-check B: NO s2 marker, ONLY WAL open_seq:2 -> seq 1 recover refuses!
        cfg_ns2 = self._cfg(root_sub="m7-ns-wal", authorization_seq=1)
        l_ns2 = self.dl.HardStopDispatchLedger.initialize_new(cfg_ns2)
        l_ns2.close()
        with cfg_ns2.inflight_log_path.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps(
                    {
                        "op": "open_seq",
                        "budget_line": "B-01",
                        "authorization_seq": 2,
                        "limit_sha256": "0" * 64,
                    }
                )
                + "\n"
            )
        l_ns2_b = self.dl.HardStopDispatchLedger(cfg_ns2)
        self.addCleanup(l_ns2_b.close)
        with self.assertRaises(self.dl.LedgerStateError):
            l_ns2_b.recover()

        # 5c) Newer-seq trace sub-check C: NO s2 marker, NO WAL seq 2, ONLY dispatches.jsonl row seq 2 -> LedgerStateError!
        cfg_ns3 = self._cfg(root_sub="m7-ns-disp", authorization_seq=1)
        l_ns3 = self.dl.HardStopDispatchLedger.initialize_new(cfg_ns3)
        dec_ns3 = l_ns3.before_forward(self.mp.PreForwardContext(ctx, 200))
        l_ns3.after_settle(
            self.mp.PreForwardContext(ctx, 200),
            dec_ns3.token,
            settled_usd_micros=100,
            settled_by="usage",
            terminal_reason="completed",
        )
        l_ns3.close()
        ns3_row = self.dl.load_dispatch_rows(cfg_ns3.dispatches_path)[0]
        ns3_row["authorization_seq"] = 2
        cfg_ns3.dispatches_path.write_text(json.dumps(ns3_row, sort_keys=True) + "\n", encoding="utf-8")
        l_ns3_b = self.dl.HardStopDispatchLedger(cfg_ns3)
        self.addCleanup(l_ns3_b.close)
        with self.assertRaises(self.dl.LedgerStateError):
            l_ns3_b.recover()

        # 6) prior_sum() re-reads stop marker from disk (deleting marker after stop_dispatch breaks prior_sum)!
        cfg_reread = self._cfg(root_sub="m7-reread")
        l_rr = self.dl.HardStopDispatchLedger.initialize_new(cfg_reread)
        self.addCleanup(l_rr.close)
        l_rr.stop_dispatch(reason="done")
        (cfg_reread.dispatches_path.parent / ".dispatch-stopped-s1.json").unlink()
        with self.assertRaises(self.dl.LedgerStateError):
            l_rr.prior_sum()

        # 7) Dispatch row metadata (part/attempt_no/authorization_seq) disagrees with WAL begin -> LedgerDamagedError!
        # Authorize BOTH "main" and "smoke" so ONLY WAL-vs-row metadata comparison catches the swap!
        cfg_meta = self._cfg(root_sub="m7-meta", part_limits={"main": 5_000, "smoke": 5_000})
        l_meta = self.dl.HardStopDispatchLedger.initialize_new(cfg_meta)
        dec_m = l_meta.before_forward(self.mp.PreForwardContext(ctx, 200))
        l_meta.after_settle(
            self.mp.PreForwardContext(ctx, 200),
            dec_m.token,
            settled_usd_micros=100,
            settled_by="usage",
            terminal_reason="completed",
        )
        l_meta.close()
        orig_row = self.dl.load_dispatch_rows(cfg_meta.dispatches_path)[0]
        for field_name, bad_val in (("part", "smoke"), ("attempt_no", 1)):
            tampered = dict(orig_row)
            tampered[field_name] = bad_val
            cfg_meta.dispatches_path.write_text(
                json.dumps(tampered, sort_keys=True) + "\n", encoding="utf-8"
            )
            l_meta2 = self.dl.HardStopDispatchLedger(cfg_meta)
            try:
                with self.assertRaises(self.dl.LedgerDamagedError):
                    l_meta2.recover()
            finally:
                l_meta2.close()

    def test_h_r1_2_3_ledger_root_required_exclusive_successor_and_three_step_chain(
        self,
    ) -> None:
        # 1) HardStopConfig MUST require ledger_root (no None default), and reject None or wrong root!
        d_req = self.root / "r1-req" / "reports" / "gate0" / "reg-g0-01"
        with self.assertRaises(TypeError):
            self.dl.HardStopConfig(
                budget_line="B-01",
                registration_id="reg-g0-01",
                authorization_seq=1,
                limit_total_usd_micros=1_000,
                part_limits_usd_micros={"main": 1_000},
                dispatches_path=d_req / "dispatches.jsonl",
                inflight_log_path=d_req / "inflight.jsonl",
            )
        with self.assertRaises(ValueError):
            self.dl.HardStopDispatchLedger(
                self.dl.HardStopConfig(
                    budget_line="B-01",
                    registration_id="reg-g0-01",
                    authorization_seq=1,
                    limit_total_usd_micros=1_000,
                    part_limits_usd_micros={"main": 1_000},
                    dispatches_path=d_req / "dispatches.jsonl",
                    inflight_log_path=d_req / "inflight.jsonl",
                    ledger_root=None,
                )
            )
        with self.assertRaises(ValueError):
            self.dl.HardStopDispatchLedger(
                self.dl.HardStopConfig(
                    budget_line="B-01",
                    registration_id="reg-g0-01",
                    authorization_seq=1,
                    limit_total_usd_micros=1_000,
                    part_limits_usd_micros={"main": 1_000},
                    dispatches_path=d_req / "dispatches.jsonl",
                    inflight_log_path=d_req / "inflight.jsonl",
                    ledger_root=self.root / "different-root",
                )
            )

        # 2) Exclusive successor marker: reg-a stops -> reg-b claims reg-a -> reg-c MUST be refused!
        cfg_a = self._cfg(root_sub="r1-chain", registration_id="reg-a", authorization_seq=1, limit_total=1_000)
        la = self.dl.HardStopDispatchLedger.initialize_new(cfg_a)
        ctx_a = _arm_ctx(self.mp, registration_id="reg-a", cluster_id="c-a", part="main", c_cap_usd_micros=1_000)
        da = la.before_forward(self.mp.PreForwardContext(ctx_a, 900))
        self.assertTrue(da.allowed)
        la.after_settle(
            self.mp.PreForwardContext(ctx_a, 900),
            da.token,
            settled_usd_micros=900,
            settled_by="usage",
            terminal_reason="completed",
        )
        la.stop_dispatch(reason="handoff_a")
        la.close()

        prior_a = self.dl.PriorAuthorizationSpec(
            authorization_seq=1,
            dispatches_path=cfg_a.dispatches_path,
            part_names=("main",),
            registration_id="reg-a",
        )
        cfg_b = self._cfg(
            root_sub="r1-chain",
            registration_id="reg-b",
            authorization_seq=2,
            limit_total=1_000,
            prior_authorizations=(prior_a,),
        )
        lb = self.dl.HardStopDispatchLedger.initialize_new(cfg_b)
        self.assertTrue((cfg_a.dispatches_path.parent / ".dispatch-successor-s1.json").is_file())
        ctx_b = _arm_ctx(self.mp, registration_id="reg-b", cluster_id="c-b", part="main", c_cap_usd_micros=1_000)
        db = lb.before_forward(self.mp.PreForwardContext(ctx_b, 900))
        self.assertTrue(db.allowed)
        lb.after_settle(
            self.mp.PreForwardContext(ctx_b, 900),
            db.token,
            settled_usd_micros=900,
            settled_by="usage",
            terminal_reason="completed",
        )
        lb.stop_dispatch(reason="handoff_b")
        lb.close()

        # Second competing successor reg-c trying to attach to reg-a -> REFUSED!
        cfg_c = self._cfg(
            root_sub="r1-chain",
            registration_id="reg-c",
            authorization_seq=2,
            limit_total=1_000,
            prior_authorizations=(prior_a,),
        )
        with self.assertRaises(self.dl.LedgerStateError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg_c)

        # 3) Normal 3rd authorization reg-d listing BOTH reg-a (seq 1) and reg-b (seq 2) -> ALLOWED!
        prior_b = self.dl.PriorAuthorizationSpec(
            authorization_seq=2,
            dispatches_path=cfg_b.dispatches_path,
            part_names=("main",),
            registration_id="reg-b",
        )
        cfg_d = self._cfg(
            root_sub="r1-chain",
            registration_id="reg-d",
            authorization_seq=3,
            limit_total=1_000,
            prior_authorizations=(prior_a, prior_b),
        )
        ld = self.dl.HardStopDispatchLedger.initialize_new(cfg_d)
        self.addCleanup(ld.close)
        self.assertTrue((cfg_b.dispatches_path.parent / ".dispatch-successor-s2.json").is_file())
        ctx_d = _arm_ctx(self.mp, registration_id="reg-d", cluster_id="c-d", part="main", c_cap_usd_micros=1_000)
        self.assertTrue(ld.before_forward(self.mp.PreForwardContext(ctx_d, 500)).allowed)
        ld.close()

        # Competing 3rd successor reg-e listing [reg-a, reg-b] -> REFUSED (reg-b already claimed by reg-d)!
        cfg_e = self._cfg(
            root_sub="r1-chain",
            registration_id="reg-e",
            authorization_seq=3,
            limit_total=1_000,
            prior_authorizations=(prior_a, prior_b),
        )
        with self.assertRaises(self.dl.LedgerStateError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg_e)

        # 4) Atomic marker crash (after_link before unlink tmp) -> reg-s2 refused, reg-s1 resumes and cleans .tmp!
        cfg_p = self._cfg(root_sub="r1-half", registration_id="reg-p", authorization_seq=1, limit_total=1_000)
        lp = self.dl.HardStopDispatchLedger.initialize_new(cfg_p)
        lp.stop_dispatch(reason="done")
        lp.close()
        prior_p = self.dl.PriorAuthorizationSpec(
            authorization_seq=1,
            dispatches_path=cfg_p.dispatches_path,
            part_names=("main",),
            registration_id="reg-p",
        )
        cfg_s1 = self._cfg(
            root_sub="r1-half",
            registration_id="reg-s1",
            authorization_seq=2,
            limit_total=1_000,
            prior_authorizations=(prior_p,),
        )
        child_half = (
            "import importlib.util, os, pathlib, sys\n"
            f"s1 = importlib.util.spec_from_file_location('rsia_metering_proxy', {str(PROXY_PATH)!r})\n"
            "mp = importlib.util.module_from_spec(s1); sys.modules['rsia_metering_proxy'] = mp; s1.loader.exec_module(mp)\n"
            f"s2 = importlib.util.spec_from_file_location('dl', {str(LEDGER_PATH)!r})\n"
            "dl = importlib.util.module_from_spec(s2); sys.modules['dl'] = dl; s2.loader.exec_module(dl)\n"
            "def hook(st):\n"
            "  if st == 'after_link:successor_marker:s1':\n"
            "    os._exit(137)\n"
            "prior = dl.PriorAuthorizationSpec(\n"
            f"  authorization_seq=1, dispatches_path=pathlib.Path({str(cfg_p.dispatches_path)!r}),\n"
            "  part_names=('main',), registration_id='reg-p',\n"
            ")\n"
            "cfg = dl.HardStopConfig(\n"
            "  budget_line='B-01', registration_id='reg-s1', authorization_seq=2,\n"
            "  limit_total_usd_micros=1000, part_limits_usd_micros={'main': 1000},\n"
            f"  dispatches_path=pathlib.Path({str(cfg_s1.dispatches_path)!r}),\n"
            f"  inflight_log_path=pathlib.Path({str(cfg_s1.inflight_log_path)!r}),\n"
            f"  ledger_root=pathlib.Path({str(cfg_s1.ledger_root)!r}),\n"
            "  prior_authorizations=(prior,),\n"
            ")\n"
            "dl.HardStopDispatchLedger.initialize_new(cfg, _write_hook=hook)\n"
        )
        proc = subprocess.run([sys.executable, "-c", child_half], check=False, timeout=15)
        self.assertEqual(proc.returncode, 137)

        # Competing successor reg-s2 MUST be refused because formal successor marker is already atomically linked!
        cfg_s2 = self._cfg(
            root_sub="r1-half",
            registration_id="reg-s2",
            authorization_seq=2,
            limit_total=1_000,
            prior_authorizations=(prior_p,),
        )
        with self.assertRaises(self.dl.LedgerStateError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg_s2)
        with self.assertRaises(self.dl.LedgerStateError):
            self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg_s2)

        # Same successor reg-s1 CAN resume via resume_interrupted_init and cleans up leftover .tmp!
        resumed_s1 = self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg_s1)
        self.addCleanup(resumed_s1.close)
        ctx_s1 = _arm_ctx(self.mp, registration_id="reg-s1", cluster_id="c-s1", part="main", c_cap_usd_micros=1_000)
        self.assertTrue(resumed_s1.before_forward(self.mp.PreForwardContext(ctx_s1, 200)).allowed)
        resumed_s1.close()

    def test_h_r1_unflushed_prior_corrections_and_correction_row_field_by_field_wal_check(
        self,
    ) -> None:
        # 1a) External prior dir has un-flushed WAL correction (not in dispatches.jsonl) -> seq 2 refuses!
        cfg_ep1 = self._cfg(root_sub="r1-ep-corr", registration_id="reg-ep1", authorization_seq=1)
        lep1 = self.dl.HardStopDispatchLedger.initialize_new(cfg_ep1)
        ctx_ep1 = _arm_ctx(self.mp, registration_id="reg-ep1", cluster_id="c-ep1", part="main", c_cap_usd_micros=5_000)
        pctx_ep1 = self.mp.PreForwardContext(ctx_ep1, 400)
        dec_ep1 = lep1.before_forward(pctx_ep1)
        lep1.stop_dispatch(reason="done")
        lep1.close()
        with cfg_ep1.inflight_log_path.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps(
                    {
                        "op": "correction",
                        "arm_run_id": ctx_ep1.unit_id,
                        "attempt_no": 0,
                        "request_seq": 1,
                        "corrects_request_seq": 0,
                        "authorization_seq": 1,
                        "part": "main",
                        "settled_usd_micros": 250,
                    },
                    sort_keys=True,
                )
                + "\n"
            )
        cfg_ep2 = self._cfg(
            root_sub="r1-ep-corr",
            registration_id="reg-ep2",
            authorization_seq=2,
            prior_authorizations=(
                self.dl.PriorAuthorizationSpec(
                    authorization_seq=1,
                    dispatches_path=cfg_ep1.dispatches_path,
                    part_names=("main",),
                    registration_id="reg-ep1",
                ),
            ),
        )
        with self.assertRaises(self.dl.LedgerDamagedError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg_ep2)

        # 1b) Same-dir prior (B-02 seq 1 -> seq 2) has un-flushed WAL correction -> seq 2 recover refuses!
        cfg_sd1 = self._cfg(
            root_sub="r1-sd-corr",
            budget_line="B-02",
            registration_id=None,
            authorization_seq=1,
            part_limits={"a0b": 5_000, "m2": 5_000},
        )
        lsd1 = self.dl.HardStopDispatchLedger.initialize_new(cfg_sd1)
        ctx_sd1 = self.mp.BoundDispatchContext(
            budget_line="B-02",
            registration_id=None,
            preimage=self.mp.CallUnitPreimage("B-02", None, "smoke", "s-sd1", 0),
            part="a0b",
            attempt_no=0,
        )
        lsd1.before_forward(self.mp.PreForwardContext(ctx_sd1, 400))
        lsd1.stop_dispatch(reason="done")
        lsd1.close()
        with cfg_sd1.inflight_log_path.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps(
                    {
                        "op": "correction",
                        "arm_run_id": ctx_sd1.unit_id,
                        "attempt_no": 0,
                        "request_seq": 1,
                        "corrects_request_seq": 0,
                        "authorization_seq": 1,
                        "part": "a0b",
                        "settled_usd_micros": 250,
                    },
                    sort_keys=True,
                )
                + "\n"
            )
        cfg_sd2 = self._cfg(
            root_sub="r1-sd-corr",
            budget_line="B-02",
            registration_id=None,
            authorization_seq=2,
            part_limits={"a0b": 5_000, "m2": 5_000},
            prior_authorizations=(
                self.dl.PriorAuthorizationSpec(
                    authorization_seq=1,
                    dispatches_path=cfg_sd1.dispatches_path,
                    part_names=("a0b", "m2"),
                    registration_id=None,
                ),
            ),
        )
        lsd2 = self.dl.HardStopDispatchLedger(cfg_sd2)
        self.addCleanup(lsd2.close)
        with self.assertRaises(self.dl.LedgerDamagedError):
            lsd2.recover()
        lsd2.close()

        # 2) Correction row EVERY field compared against WAL correction (part, settled_usd_micros,
        #    attempt_no, corrects_request_seq, authorization_seq)!
        cfg_cf = self._cfg(root_sub="r1-corr-fields", part_limits={"main": 5_000, "smoke": 5_000})
        lcf = self.dl.HardStopDispatchLedger.initialize_new(cfg_cf)
        ctx_cf = _arm_ctx(self.mp, cluster_id="c-cf", part="main", c_cap_usd_micros=5_000)
        pctx_cf = self.mp.PreForwardContext(ctx_cf, 500)
        dec_cf = lcf.before_forward(pctx_cf)
        # Add a second begin/row so corrects_request_seq can point to a different real begin if tampered!
        pctx_cf2 = self.mp.PreForwardContext(ctx_cf, 500)
        lcf.after_settle(pctx_cf, dec_cf.token, settled_usd_micros=200, settled_by="usage", terminal_reason="completed")
        dec_cf2 = lcf.before_forward(pctx_cf2)
        lcf.stop_dispatch(reason="done")
        lcf.after_settle(pctx_cf2, dec_cf2.token, settled_usd_micros=900, settled_by="usage", terminal_reason="completed")
        lcf.close()

        orig_rows = self.dl.load_dispatch_rows(cfg_cf.dispatches_path)
        self.assertEqual(len(orig_rows), 3)
        self.assertEqual(orig_rows[2]["corrects_request_seq"], 1)
        self.assertEqual(orig_rows[2]["settled_usd_micros"], 400)

        for field_name, bad_val in (
            ("part", "smoke"),
            ("settled_usd_micros", 1),
            ("attempt_no", 1),
            ("corrects_request_seq", 0),
        ):
            with self.subTest(tampered_correction_field=field_name):
                tampered_rows = [dict(r) for r in orig_rows]
                tampered_rows[2][field_name] = bad_val
                cfg_cf.dispatches_path.write_text(
                    "".join(json.dumps(r, sort_keys=True) + "\n" for r in tampered_rows),
                    encoding="utf-8",
                )
                lcf2 = self.dl.HardStopDispatchLedger(cfg_cf)
                try:
                    with self.assertRaises(self.dl.LedgerDamagedError) as cm_cf:
                        lcf2.recover()
                    self.assertIn("fields disagree with WAL correction", str(cm_cf.exception))
                finally:
                    lcf2.close()

    def test_h_r2_5_recover_claims_prior_successor_both_directions(self) -> None:
        # Direction A: same-dir renewal (reg-a, 2) recovers FIRST -> claims .dispatch-successor-s1.json ->
        # new-dir (reg-b, 2) referencing (reg-a, 1) MUST be refused!
        cfg_a1 = self._cfg(root_sub="r2-5a", registration_id="reg-a", authorization_seq=1, limit_total=1_000)
        la1 = self.dl.HardStopDispatchLedger.initialize_new(cfg_a1)
        la1.stop_dispatch(reason="handoff")
        la1.close()

        prior_a1 = self.dl.PriorAuthorizationSpec(
            authorization_seq=1,
            dispatches_path=cfg_a1.dispatches_path,
            part_names=("main",),
            registration_id="reg-a",
        )
        cfg_a2 = self._cfg(
            root_sub="r2-5a",
            registration_id="reg-a",
            authorization_seq=2,
            limit_total=1_000,
            prior_authorizations=(prior_a1,),
        )
        la2 = self.dl.HardStopDispatchLedger(cfg_a2)
        la2.recover()
        self.assertTrue((cfg_a1.dispatches_path.parent / ".dispatch-successor-s1.json").is_file())
        la2.close()

        cfg_b2 = self._cfg(
            root_sub="r2-5a",
            registration_id="reg-b",
            authorization_seq=2,
            limit_total=1_000,
            prior_authorizations=(prior_a1,),
        )
        with self.assertRaises(self.dl.LedgerStateError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg_b2)

        # Direction B: new-dir (reg-b, 2) claims (reg-a, 1) FIRST -> same-dir (reg-a, 2) recover()
        # MUST be refused AND inflight.jsonl bytes MUST remain 100% unchanged (no open_seq written)!
        cfg_x1 = self._cfg(root_sub="r2-5b", registration_id="reg-a", authorization_seq=1, limit_total=1_000)
        lx1 = self.dl.HardStopDispatchLedger.initialize_new(cfg_x1)
        lx1.stop_dispatch(reason="handoff")
        lx1.close()

        prior_x1 = self.dl.PriorAuthorizationSpec(
            authorization_seq=1,
            dispatches_path=cfg_x1.dispatches_path,
            part_names=("main",),
            registration_id="reg-a",
        )
        cfg_xb2 = self._cfg(
            root_sub="r2-5b",
            registration_id="reg-b",
            authorization_seq=2,
            limit_total=1_000,
            prior_authorizations=(prior_x1,),
        )
        lxb2 = self.dl.HardStopDispatchLedger.initialize_new(cfg_xb2)
        lxb2.close()

        wal_bytes_before = cfg_x1.inflight_log_path.read_bytes()
        cfg_xa2 = self._cfg(
            root_sub="r2-5b",
            registration_id="reg-a",
            authorization_seq=2,
            limit_total=1_000,
            prior_authorizations=(prior_x1,),
        )
        lxa2 = self.dl.HardStopDispatchLedger(cfg_xa2)
        try:
            with self.assertRaises(self.dl.LedgerStateError):
                lxa2.recover()
        finally:
            lxa2.close()
        self.assertEqual(cfg_x1.inflight_log_path.read_bytes(), wal_bytes_before)

    def test_h_r2_6_m1_crash_matrix_kill_and_oserror_every_hook_stage(self) -> None:
        import shutil

        def _snapshot_tree(src_root: Path) -> dict[str, bytes]:
            snap: dict[str, bytes] = {}
            if src_root.exists():
                for p in sorted(src_root.rglob("*")):
                    if p.is_file():
                        snap[p.relative_to(src_root).as_posix()] = p.read_bytes()
            return snap

        def _restore_tree(dst_root: Path, snap: dict[str, bytes]) -> None:
            if dst_root.exists():
                shutil.rmtree(dst_root)
            dst_root.mkdir(parents=True, exist_ok=True)
            for rel, raw in snap.items():
                target = dst_root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)

        def _setup_flow(flow_name: str, sub: str) -> tuple[Any, str, Any | None]:
            """Return (cfg, entrypoint_name, rival_cfg_or_None) for each of the 4 flows."""
            if flow_name == "init_seq1":
                cfg = self._cfg(root_sub=sub, registration_id="reg-a", authorization_seq=1, limit_total=1_000)
                return cfg, "initialize_new", None

            # Prepare stopped prior seq=1 for flows with a prior!
            cfg_p = self._cfg(root_sub=sub, registration_id="reg-a", authorization_seq=1, limit_total=1_000)
            lp = self.dl.HardStopDispatchLedger.initialize_new(cfg_p)
            ctx_p = _arm_ctx(self.mp, registration_id="reg-a", cluster_id="c-p", part="main", c_cap_usd_micros=1_000)
            dp = lp.before_forward(self.mp.PreForwardContext(ctx_p, 300))
            self.assertTrue(dp.allowed)
            lp.after_settle(
                self.mp.PreForwardContext(ctx_p, 300),
                dp.token,
                settled_usd_micros=300,
                settled_by="usage",
                terminal_reason="completed",
            )
            lp.stop_dispatch(reason="handoff")
            lp.close()
            prior_spec = self.dl.PriorAuthorizationSpec(
                authorization_seq=1,
                dispatches_path=cfg_p.dispatches_path,
                part_names=("main",),
                registration_id="reg-a",
            )
            rival_cfg = self._cfg(
                root_sub=sub,
                registration_id="reg-rival",
                authorization_seq=2,
                limit_total=1_000,
                prior_authorizations=(prior_spec,),
            )
            if flow_name == "same_dir_recover":
                cfg_sd = self._cfg(
                    root_sub=sub,
                    registration_id="reg-a",
                    authorization_seq=2,
                    limit_total=1_000,
                    prior_authorizations=(prior_spec,),
                )
                return cfg_sd, "recover", rival_cfg

            cfg_succ = self._cfg(
                root_sub=sub,
                registration_id="reg-b",
                authorization_seq=2,
                limit_total=1_000,
                prior_authorizations=(prior_spec,),
            )
            if flow_name == "resume_from_lock":
                cfg_succ.dispatches_path.parent.mkdir(parents=True, exist_ok=True)
                (cfg_succ.dispatches_path.parent / ".dispatch-ledger.lock").write_bytes(b"")
                return cfg_succ, "resume_interrupted_init", rival_cfg

            assert flow_name == "new_dir_successor"
            return cfg_succ, "initialize_new", rival_cfg

        def _invoke_entry(cfg: Any, entry: str, hook: Any = None) -> Any:
            if entry == "initialize_new":
                return self.dl.HardStopDispatchLedger.initialize_new(cfg, _write_hook=hook)
            if entry == "resume_interrupted_init":
                return self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg, _write_hook=hook)
            assert entry == "recover"
            inst = self.dl.HardStopDispatchLedger(cfg, _write_hook=hook)
            try:
                inst.recover()
                return inst
            except BaseException:
                inst.close()
                raise

        def _run_kill_subprocess(cfg: Any, entry: str, target_stage: str) -> None:
            prior_code = ""
            prior_tuple = "()"
            if cfg.prior_authorizations:
                sp = cfg.prior_authorizations[0]
                prior_code = (
                    "prior = dl.PriorAuthorizationSpec(\n"
                    f"  authorization_seq={sp.authorization_seq},\n"
                    f"  dispatches_path=pathlib.Path({str(sp.dispatches_path)!r}),\n"
                    f"  part_names={tuple(sp.part_names)!r},\n"
                    f"  registration_id={sp.registration_id!r},\n"
                    ")\n"
                )
                prior_tuple = "(prior,)"
            if entry == "initialize_new":
                call_stmt = "dl.HardStopDispatchLedger.initialize_new(cfg, _write_hook=hook)\n"
            elif entry == "resume_interrupted_init":
                call_stmt = "dl.HardStopDispatchLedger.resume_interrupted_init(cfg, _write_hook=hook)\n"
            else:
                call_stmt = "l = dl.HardStopDispatchLedger(cfg, _write_hook=hook); l.recover()\n"
            child_src = (
                "import importlib.util, os, pathlib, sys\n"
                f"s1 = importlib.util.spec_from_file_location('rsia_metering_proxy', {str(PROXY_PATH)!r})\n"
                "mp = importlib.util.module_from_spec(s1); sys.modules['rsia_metering_proxy'] = mp; s1.loader.exec_module(mp)\n"
                f"s2 = importlib.util.spec_from_file_location('dl', {str(LEDGER_PATH)!r})\n"
                "dl = importlib.util.module_from_spec(s2); sys.modules['dl'] = dl; s2.loader.exec_module(dl)\n"
                f"target = {target_stage!r}\n"
                "def hook(st):\n"
                "  if st == target:\n"
                "    os._exit(137)\n"
                + prior_code
                + "cfg = dl.HardStopConfig(\n"
                f"  budget_line={cfg.budget_line!r}, registration_id={cfg.registration_id!r},\n"
                f"  authorization_seq={cfg.authorization_seq}, limit_total_usd_micros={cfg.limit_total_usd_micros},\n"
                f"  part_limits_usd_micros={dict(cfg.part_limits_usd_micros)!r},\n"
                f"  dispatches_path=pathlib.Path({str(cfg.dispatches_path)!r}),\n"
                f"  inflight_log_path=pathlib.Path({str(cfg.inflight_log_path)!r}),\n"
                f"  ledger_root=pathlib.Path({str(cfg.ledger_root)!r}),\n"
                f"  prior_authorizations={prior_tuple},\n"
                ")\n"
                + call_stmt
            )
            proc = subprocess.run([sys.executable, "-c", child_src], check=False, timeout=15)
            self.assertEqual(proc.returncode, 137, f"expected child kill at {target_stage!r}")

        saw_same_dir_partial_succ_kill = False
        saw_resume_init_sentinel_tmp_kill = False

        for flow_name in ("init_seq1", "resume_from_lock", "same_dir_recover", "new_dir_successor"):
            # Discover EVERY write hook stage reached by this flow!
            probe_cfg, entry_name, _ = _setup_flow(flow_name, f"r2-6-probe-{flow_name}")
            stages: list[str] = []
            l_probe = _invoke_entry(probe_cfg, entry_name, hook=stages.append)
            l_probe.close()
            self.assertTrue(stages, f"flow {flow_name} recorded zero hook stages")

            for s_idx, stage in enumerate(stages):
                for mode in ("kill", "oserror"):
                    with self.subTest(flow=flow_name, stage=stage, mode=mode):
                        sub = f"r2-6-{flow_name}-{s_idx}-{mode}"
                        cfg, entry, rival_cfg = _setup_flow(flow_name, sub)
                        if mode == "kill":
                            _run_kill_subprocess(cfg, entry, stage)
                        else:
                            def _fail_hook(st: str, _target: str = stage) -> None:
                                if st == _target:
                                    raise OSError(f"injected io error at {_target}")

                            with self.assertRaises(BaseException):
                                _invoke_entry(cfg, entry, hook=_fail_hook)

                        # Explicitly confirm the two mandatory scenarios happened with expected .tmp artifacts!
                        if flow_name == "same_dir_recover" and stage == "partial_write:successor_marker:s1" and mode == "kill":
                            tmp_hits = [
                                p.name
                                for p in cfg.dispatches_path.parent.iterdir()
                                if self.dl._DISPATCH_TMP_NAME_RE.fullmatch(p.name)
                            ]
                            self.assertTrue(tmp_hits, "expected leftover .tmp on kill at partial_write:successor_marker:s1")
                            self.assertFalse((cfg.dispatches_path.parent / ".dispatch-successor-s1.json").exists())
                            saw_same_dir_partial_succ_kill = True
                        if flow_name == "resume_from_lock" and stage == "partial_write:init_sentinel" and mode == "kill":
                            tmp_hits = [
                                p.name
                                for p in cfg.dispatches_path.parent.iterdir()
                                if self.dl._DISPATCH_TMP_NAME_RE.fullmatch(p.name)
                            ]
                            self.assertTrue(tmp_hits, "expected leftover .tmp on kill at partial_write:init_sentinel")
                            self.assertFalse((cfg.dispatches_path.parent / self.dl.INIT_SENTINEL_NAME).exists())
                            saw_resume_init_sentinel_tmp_kill = True

                        # Probe ALL THREE entrypoints on the exact byte-for-byte crashed tree -> EXACTLY ONE succeeds!
                        crashed_snap = _snapshot_tree(cfg.ledger_root)
                        winners: list[str] = []
                        for cand in ("initialize_new", "resume_interrupted_init", "recover"):
                            _restore_tree(cfg.ledger_root, crashed_snap)
                            try:
                                inst = _invoke_entry(cfg, cand)
                                inst.close()
                                winners.append(cand)
                            except (self.dl.LedgerError, OSError):
                                pass
                        self.assertEqual(
                            len(winners),
                            1,
                            f"{flow_name}@{stage}({mode}): expected exactly 1 succeeding entrypoint, got {winners}",
                        )

                        # Restore crashed state, run the single winning entrypoint, verify spend limit + rival refused!
                        _restore_tree(cfg.ledger_root, crashed_snap)
                        win_ledger = _invoke_entry(cfg, winners[0])
                        try:
                            ctx_w = _arm_ctx(
                                self.mp,
                                registration_id=cfg.registration_id,
                                cluster_id="c-win",
                                part="main",
                                c_cap_usd_micros=1_000,
                            )
                            d1 = win_ledger.before_forward(self.mp.PreForwardContext(ctx_w, 600))
                            self.assertTrue(d1.allowed)
                            win_ledger.after_settle(
                                self.mp.PreForwardContext(ctx_w, 600),
                                d1.token,
                                settled_usd_micros=600,
                                settled_by="usage",
                                terminal_reason="completed",
                            )
                            # Exceeding limit_total=1000 MUST be refused!
                            d2 = win_ledger.before_forward(self.mp.PreForwardContext(ctx_w, 401))
                            self.assertFalse(d2.allowed)
                            self.assertEqual(d2.http_status, 429)
                        finally:
                            win_ledger.close()

                        if rival_cfg is not None:
                            with self.assertRaises(self.dl.LedgerStateError):
                                self.dl.HardStopDispatchLedger.initialize_new(rival_cfg)

        self.assertTrue(saw_same_dir_partial_succ_kill)
        self.assertTrue(saw_resume_init_sentinel_tmp_kill)

    def test_h_r2_7_two_successors_race_between_verify_and_publish(self) -> None:
        cfg_p = self._cfg(root_sub="r2-7", registration_id="reg-p", authorization_seq=1, limit_total=1_000)
        lp = self.dl.HardStopDispatchLedger.initialize_new(cfg_p)
        lp.stop_dispatch(reason="handoff")
        lp.close()
        prior_p = self.dl.PriorAuthorizationSpec(
            authorization_seq=1,
            dispatches_path=cfg_p.dispatches_path,
            part_names=("main",),
            registration_id="reg-p",
        )
        cfg_late = self._cfg(
            root_sub="r2-7",
            registration_id="reg-late",
            authorization_seq=2,
            limit_total=1_000,
            prior_authorizations=(prior_p,),
        )
        rival_marker = cfg_p.dispatches_path.parent / ".dispatch-successor-s1.json"
        rival_payload = (
            json.dumps(
                {
                    "schema": self.dl.SUCCESSOR_MARKER_SCHEMA,
                    "budget_line": "B-01",
                    "registration_id": "reg-winner",
                    "authorization_seq": 2,
                    "prior_authorization_seq": 1,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")

        # Hook fires AFTER read-only _verify_priors_claimable_locked passed and RIGHT BEFORE os.link!
        def _race_hook(stage: str) -> None:
            if stage == "after_fsync_tmp:successor_marker:s1":
                rival_marker.write_bytes(rival_payload)

        with self.assertRaises(self.dl.LedgerStateError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg_late, _write_hook=_race_hook)
        # Latecomer MUST NOT have created dispatches.jsonl or inflight.jsonl in its own directory!
        self.assertFalse(cfg_late.dispatches_path.exists())
        self.assertFalse(cfg_late.inflight_log_path.exists())
        # Subsequent resume_interrupted_init on latecomer MUST also be refused!
        with self.assertRaises(self.dl.LedgerStateError):
            self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg_late)
        self.assertFalse(cfg_late.dispatches_path.exists())
        self.assertFalse(cfg_late.inflight_log_path.exists())

    def test_h_r2_8_corrupt_formal_init_or_successor_marker_refused_bytes_unchanged(self) -> None:
        # 1) Corrupt formal .dispatch-init-in-progress.json -> all 3 entrypoints refuse, disk bytes unchanged!
        cfg_ci = self._cfg(root_sub="r2-8-init", registration_id="reg-ci", authorization_seq=1)
        cfg_ci.dispatches_path.parent.mkdir(parents=True, exist_ok=True)
        (cfg_ci.dispatches_path.parent / ".dispatch-ledger.lock").write_bytes(b"")
        corrupt_init_bytes = b'{"schema":"rsia.dispatch_init.v1","truncated'
        sentinel_p = cfg_ci.dispatches_path.parent / self.dl.INIT_SENTINEL_NAME
        sentinel_p.write_bytes(corrupt_init_bytes)

        with self.assertRaises(self.dl.LedgerStateError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg_ci)
        with self.assertRaises(self.dl.LedgerDamagedError):
            self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg_ci)
        l_ci = self.dl.HardStopDispatchLedger(cfg_ci)
        try:
            with self.assertRaises(self.dl.LedgerDamagedError):
                l_ci.recover()
        finally:
            l_ci.close()
        self.assertEqual(sentinel_p.read_bytes(), corrupt_init_bytes)
        self.assertEqual(
            sorted(p.name for p in cfg_ci.dispatches_path.parent.iterdir()),
            [self.dl.INIT_SENTINEL_NAME, ".dispatch-ledger.lock"],
        )

        # 2) Corrupt formal .dispatch-successor-s1.json -> all 3 entrypoints refuse, disk bytes unchanged!
        cfg_p = self._cfg(root_sub="r2-8-succ", registration_id="reg-p", authorization_seq=1)
        lp = self.dl.HardStopDispatchLedger.initialize_new(cfg_p)
        lp.stop_dispatch(reason="done")
        lp.close()
        corrupt_succ_bytes = b'{"schema":"rsia.dispatch_successor.v1","half'
        succ_p = cfg_p.dispatches_path.parent / ".dispatch-successor-s1.json"
        succ_p.write_bytes(corrupt_succ_bytes)

        prior_d_before = cfg_p.dispatches_path.read_bytes()
        prior_i_before = cfg_p.inflight_log_path.read_bytes()
        prior_spec = self.dl.PriorAuthorizationSpec(
            authorization_seq=1,
            dispatches_path=cfg_p.dispatches_path,
            part_names=("main",),
            registration_id="reg-p",
        )

        # (a) initialize_new for new-dir reg-b
        cfg_b = self._cfg(
            root_sub="r2-8-succ",
            registration_id="reg-b",
            authorization_seq=2,
            prior_authorizations=(prior_spec,),
        )
        with self.assertRaises(self.dl.LedgerDamagedError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg_b)
        # (b) resume_interrupted_init for lock-only reg-b
        cfg_b.dispatches_path.parent.mkdir(parents=True, exist_ok=True)
        (cfg_b.dispatches_path.parent / ".dispatch-ledger.lock").write_bytes(b"")
        with self.assertRaises(self.dl.LedgerDamagedError):
            self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg_b)
        # (c) recover() for same-dir renewal (reg-p, 2)
        cfg_p2 = self._cfg(
            root_sub="r2-8-succ",
            registration_id="reg-p",
            authorization_seq=2,
            prior_authorizations=(prior_spec,),
        )
        lp2 = self.dl.HardStopDispatchLedger(cfg_p2)
        try:
            with self.assertRaises(self.dl.LedgerDamagedError):
                lp2.recover()
        finally:
            lp2.close()

        self.assertEqual(succ_p.read_bytes(), corrupt_succ_bytes)
        self.assertEqual(cfg_p.dispatches_path.read_bytes(), prior_d_before)
        self.assertEqual(cfg_p.inflight_log_path.read_bytes(), prior_i_before)

    def test_h_r2_9_m2_prior_sum_rejects_non_next_seq_without_wal_write(self) -> None:
        cfg = self._cfg(root_sub="r2-9", authorization_seq=1, limit_total=10_000)
        ledger = self.dl.HardStopDispatchLedger.initialize_new(cfg)
        self.addCleanup(ledger.close)
        ctx = _arm_ctx(self.mp, cluster_id="c-m2", part="main", c_cap_usd_micros=5_000)
        pctx = self.mp.PreForwardContext(ctx, 700)
        dec = ledger.before_forward(pctx)
        self.assertTrue(dec.allowed)
        ledger.after_settle(
            pctx, dec.token, settled_usd_micros=700, settled_by="usage", terminal_reason="completed"
        )
        ledger.stop_dispatch(reason="done")

        wal_before = cfg.inflight_log_path.read_bytes()
        for bad_cutoff in (1, 99, 0, -1, True):
            with self.subTest(bad_cutoff=bad_cutoff):
                with self.assertRaises(ValueError):
                    ledger.prior_sum(bad_cutoff)
                self.assertEqual(cfg.inflight_log_path.read_bytes(), wal_before)

        # Default prior_sum() and explicit prior_sum(authorization_seq + 1) return exact row sum (700).
        rows = self.dl.load_dispatch_rows(cfg.dispatches_path)
        expected_settled = sum(r["settled_usd_micros"] for r in rows if r["settled_by"] == "usage")
        self.assertEqual(expected_settled, 700)
        ps = ledger.prior_sum()
        self.assertEqual(ps, {"prior_settled_usd_micros": 700, "prior_open_reserve_usd_micros": 0})
        self.assertEqual(ledger.prior_sum(2), ps)
        ledger.close()

        # Reopen after restart -> identical snapshot!
        reopened = self.dl.HardStopDispatchLedger(cfg)
        self.addCleanup(reopened.close)
        reopened.recover()
        self.assertEqual(reopened.prior_sum(), ps)
        reopened.close()

    def test_h_r2_10_m3_recover_refused_with_pending_late_settle_and_unknown_token_escalated(
        self,
    ) -> None:
        cfg = self._cfg(root_sub="r2-10", authorization_seq=1, limit_total=10_000)
        ledger = self.dl.HardStopDispatchLedger.initialize_new(cfg)
        self.addCleanup(ledger.close)
        ctx = _arm_ctx(self.mp, cluster_id="c-m3", part="main", c_cap_usd_micros=5_000)
        pctx = self.mp.PreForwardContext(ctx, 100)
        dec = ledger.before_forward(pctx)
        self.assertTrue(dec.allowed)
        ledger.stop_dispatch(reason="cutoff")

        # N2: calling recover() while late settlements are still pending MUST raise LedgerStateError
        # WITHOUT reading disk or clearing _stopped_settled_entries!
        with self.assertRaises(self.dl.LedgerStateError):
            ledger.recover()

        # Late actual=400 arrives -> correction (+300) written to disk, total becomes 400, escalated!
        ledger.after_settle(
            pctx, dec.token, settled_usd_micros=400, settled_by="usage", terminal_reason="completed"
        )
        self.assertEqual(ledger.settled_total_current, 400)
        rows = self.dl.load_dispatch_rows(cfg.dispatches_path)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1]["settled_usd_micros"], 300)
        self.assertTrue(
            any(e.get("reason") == "late_actual_gt_reserve" for e in ledger.escalations)
        )

        # N4 (unknown token + duplicate settlement of already-settled token):
        # MUST NOT change total, MUST record settle_unknown_token escalation and return normally!
        esc_before = len(ledger.escalations)
        ledger.after_settle(
            pctx,
            "completely-unknown-token",
            settled_usd_micros=5_000,
            settled_by="usage",
            terminal_reason="completed",
        )
        self.assertEqual(ledger.settled_total_current, 400)
        self.assertEqual(len(ledger.escalations), esc_before + 1)
        self.assertEqual(
            ledger.escalations[-1],
            {
                "reason": "settle_unknown_token",
                "settled_usd_micros": 5_000,
                "settled_by": "usage",
            },
        )

        # Duplicate settlement of dec.token (already popped!) -> same escalation, total unchanged!
        ledger.after_settle(
            pctx,
            dec.token,
            settled_usd_micros=5_000,
            settled_by="reserve",
            terminal_reason="no_response",
        )
        self.assertEqual(ledger.settled_total_current, 400)
        self.assertEqual(len(ledger.escalations), esc_before + 2)
        self.assertEqual(
            ledger.escalations[-1],
            {
                "reason": "settle_unknown_token",
                "settled_usd_micros": 5_000,
                "settled_by": "reserve",
            },
        )

    def test_h_r2_11_m4_m5_absolute_paths_and_zero_symlinks_below_root(self) -> None:
        # 1) Relative ledger_root whose .resolve() matches the absolute dispatches_path ->
        #    ONLY ledger_root.is_absolute() catches it; zero files created!
        rel_root_target = self.root / "r2-11-rel-root"
        rel_root = Path(os.path.relpath(rel_root_target, Path.cwd()))
        self.assertFalse(rel_root.is_absolute())
        abs_matching_dir = (rel_root_target / "reports" / "gate0" / "reg-a").resolve()
        with self.assertRaises(ValueError):
            self.dl.HardStopDispatchLedger(
                self.dl.HardStopConfig(
                    budget_line="B-01",
                    registration_id="reg-a",
                    authorization_seq=1,
                    limit_total_usd_micros=1_000,
                    part_limits_usd_micros={"main": 1_000},
                    dispatches_path=abs_matching_dir / "dispatches.jsonl",
                    inflight_log_path=abs_matching_dir / "inflight.jsonl",
                    ledger_root=rel_root,
                )
            )
        self.assertFalse(rel_root_target.exists())

        # 2) Relative dispatches_path whose .resolve() matches absolute ledger_root ->
        #    ONLY dispatches_path.is_absolute() catches it; zero files created!
        base_rel = self.root / "r2-11-rel-path"
        base_rel.mkdir(parents=True)
        rel_d = Path(
            os.path.relpath(base_rel / "reports" / "gate0" / "reg-a" / "dispatches.jsonl", Path.cwd())
        )
        self.assertFalse(rel_d.is_absolute())
        abs_i = (base_rel / "reports" / "gate0" / "reg-a" / "inflight.jsonl").resolve()
        with self.assertRaises(ValueError):
            self.dl.HardStopDispatchLedger(
                self.dl.HardStopConfig(
                    budget_line="B-01",
                    registration_id="reg-a",
                    authorization_seq=1,
                    limit_total_usd_micros=1_000,
                    part_limits_usd_micros={"main": 1_000},
                    dispatches_path=rel_d,
                    inflight_log_path=abs_i,
                    ledger_root=base_rel,
                )
            )
        self.assertFalse((base_rel / "reports").exists())

        # 3) Ledger directory itself is a symlink -> ValueError, zero files created in target!
        base_sym_d = self.root / "r2-11-sym-dir"
        outside_d = self.root / "r2-11-outside-d"
        outside_d.mkdir(parents=True)
        (base_sym_d / "reports" / "gate0").mkdir(parents=True)
        sym_d = base_sym_d / "reports" / "gate0" / "reg-a"
        sym_d.symlink_to(outside_d)
        with self.assertRaises(ValueError):
            self.dl.HardStopDispatchLedger.initialize_new(
                self.dl.HardStopConfig(
                    budget_line="B-01",
                    registration_id="reg-a",
                    authorization_seq=1,
                    limit_total_usd_micros=1_000,
                    part_limits_usd_micros={"main": 1_000},
                    dispatches_path=sym_d / "dispatches.jsonl",
                    inflight_log_path=sym_d / "inflight.jsonl",
                    ledger_root=base_sym_d,
                )
            )
        self.assertEqual(list(outside_d.iterdir()), [])

        # 4) Intermediate directory below ledger_root is a symlink -> ValueError, zero files created!
        base_sym_mid = self.root / "r2-11-sym-mid"
        outside_mid = self.root / "r2-11-outside-mid"
        outside_mid.mkdir(parents=True)
        (base_sym_mid / "reports").mkdir(parents=True)
        (base_sym_mid / "reports" / "gate0").symlink_to(outside_mid)
        mid_target = base_sym_mid / "reports" / "gate0" / "reg-a"
        with self.assertRaises(ValueError):
            self.dl.HardStopDispatchLedger.initialize_new(
                self.dl.HardStopConfig(
                    budget_line="B-01",
                    registration_id="reg-a",
                    authorization_seq=1,
                    limit_total_usd_micros=1_000,
                    part_limits_usd_micros={"main": 1_000},
                    dispatches_path=mid_target / "dispatches.jsonl",
                    inflight_log_path=mid_target / "inflight.jsonl",
                    ledger_root=base_sym_mid,
                )
            )
        self.assertEqual(list(outside_mid.iterdir()), [])

        # 5a) Prior ledger directory itself is a symlink -> ValueError, zero files created!
        base_sym_p = self.root / "r2-11-sym-prior"
        outside_p = self.root / "r2-11-outside-p"
        outside_p.mkdir(parents=True)
        (base_sym_p / "reports" / "gate0").mkdir(parents=True)
        sym_p = base_sym_p / "reports" / "gate0" / "reg-p"
        sym_p.symlink_to(outside_p)
        succ_dir = base_sym_p / "reports" / "gate0" / "reg-b"
        with self.assertRaises(ValueError):
            self.dl.HardStopDispatchLedger.initialize_new(
                self.dl.HardStopConfig(
                    budget_line="B-01",
                    registration_id="reg-b",
                    authorization_seq=2,
                    limit_total_usd_micros=1_000,
                    part_limits_usd_micros={"main": 1_000},
                    dispatches_path=succ_dir / "dispatches.jsonl",
                    inflight_log_path=succ_dir / "inflight.jsonl",
                    ledger_root=base_sym_p,
                    prior_authorizations=(
                        self.dl.PriorAuthorizationSpec(
                            authorization_seq=1,
                            dispatches_path=sym_p / "dispatches.jsonl",
                            part_names=("main",),
                            registration_id="reg-p",
                        ),
                    ),
                )
            )
        self.assertFalse(succ_dir.exists())

        # 5b) Prior directory has a real leaf under a symlinked intermediate dir (while current is clean)!
        #     Use B-06 (reports/experiments/<reg>) for current? No, same budget_line: make prior dir
        #     valid-looking via resolved target, testing expected_prior_dir.resolve() != expected_prior_dir
        #     when spec.dispatches_path uses a symlinked parent segment not at the leaf!
        base_sym_p2 = self.root / "r2-11-sym-prior-real-leaf"
        outside_p2 = self.root / "r2-11-outside-p2"
        (outside_p2 / "reg-p").mkdir(parents=True)
        (base_sym_p2 / "reports" / "gate0").mkdir(parents=True)
        (base_sym_p2 / "reports" / "gate0" / "reg-p").symlink_to(outside_p2 / "reg-p")
        succ_dir2 = base_sym_p2 / "reports" / "gate0" / "reg-b"
        with self.assertRaises(ValueError):
            self.dl.HardStopDispatchLedger.initialize_new(
                self.dl.HardStopConfig(
                    budget_line="B-01",
                    registration_id="reg-b",
                    authorization_seq=2,
                    limit_total_usd_micros=1_000,
                    part_limits_usd_micros={"main": 1_000},
                    dispatches_path=succ_dir2 / "dispatches.jsonl",
                    inflight_log_path=succ_dir2 / "inflight.jsonl",
                    ledger_root=base_sym_p2,
                    prior_authorizations=(
                        self.dl.PriorAuthorizationSpec(
                            authorization_seq=1,
                            # Pass the RESOLVED non-symlink target path so ONLY expected_prior_dir.resolve() != expected_prior_dir catches it!
                            dispatches_path=(outside_p2 / "reg-p" / "dispatches.jsonl").resolve(),
                            part_names=("main",),
                            registration_id="reg-p",
                        ),
                    ),
                )
            )
        self.assertFalse(succ_dir2.exists())

        # 6) Positive case: ledger_root ITSELF is a symlink (resolved once), no symlinks below it -> PASSES!
        real_root = self.root / "r2-11-real-root"
        real_root.mkdir(parents=True)
        link_root = self.root / "r2-11-link-root"
        link_root.symlink_to(real_root)
        ok_dir = link_root / "reports" / "gate0" / "reg-ok"
        cfg_ok = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="reg-ok",
            authorization_seq=1,
            limit_total_usd_micros=1_000,
            part_limits_usd_micros={"main": 1_000},
            dispatches_path=ok_dir / "dispatches.jsonl",
            inflight_log_path=ok_dir / "inflight.jsonl",
            ledger_root=link_root,
        )
        lok = self.dl.HardStopDispatchLedger.initialize_new(cfg_ok)
        self.addCleanup(lok.close)
        ctx_ok = _arm_ctx(self.mp, registration_id="reg-ok", cluster_id="c-ok", part="main", c_cap_usd_micros=1_000)
        self.assertTrue(lok.before_forward(self.mp.PreForwardContext(ctx_ok, 250)).allowed)
        lok.close()
        lok2 = self.dl.HardStopDispatchLedger(cfg_ok)
        self.addCleanup(lok2.close)
        lok2.recover()
        self.assertEqual(lok2.settled_total_current, 250)
        lok2.close()

    def test_deleted_successor_ledger_refused_all_entrypoints_vs_valid_cases(self) -> None:
        """Deleting successor ledger files cannot re-spend from zero under any entrypoint."""
        # Setup prior reg-a (seq 1, spent 400, stopped) and successor reg-b (seq 2, limit 1000).
        base = self.root / "f2-del-succ"
        dir_a = base / "reports" / "gate0" / "reg-a"
        dir_b = base / "reports" / "gate0" / "reg-b"
        cfg_a = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="reg-a",
            authorization_seq=1,
            limit_total_usd_micros=1_000,
            part_limits_usd_micros={"main": 1_000},
            dispatches_path=dir_a / "dispatches.jsonl",
            inflight_log_path=dir_a / "inflight.jsonl",
            ledger_root=base,
        )
        la = self.dl.HardStopDispatchLedger.initialize_new(cfg_a)
        ctx_a = _arm_ctx(self.mp, registration_id="reg-a", cluster_id="c-a", part="main", c_cap_usd_micros=1_000)
        dec_a = la.before_forward(self.mp.PreForwardContext(ctx_a, 400))
        self.assertTrue(dec_a.allowed)
        la.after_settle(
            self.mp.PreForwardContext(ctx_a, 400),
            dec_a.token,
            settled_usd_micros=400,
            settled_by="usage",
            terminal_reason="completed",
        )
        la.stop_dispatch(reason="completed")
        la.close()

        prior_spec_a = self.dl.PriorAuthorizationSpec(
            authorization_seq=1,
            dispatches_path=cfg_a.dispatches_path,
            part_names=("main",),
            registration_id="reg-a",
        )
        cfg_b = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="reg-b",
            authorization_seq=2,
            limit_total_usd_micros=1_000,
            part_limits_usd_micros={"main": 1_000},
            dispatches_path=dir_b / "dispatches.jsonl",
            inflight_log_path=dir_b / "inflight.jsonl",
            ledger_root=base,
            prior_authorizations=(prior_spec_a,),
        )
        lb = self.dl.HardStopDispatchLedger.initialize_new(cfg_b)
        ctx_b = _arm_ctx(self.mp, registration_id="reg-b", cluster_id="c-b", part="main", c_cap_usd_micros=1_000)
        dec_b = lb.before_forward(self.mp.PreForwardContext(ctx_b, 300))
        self.assertTrue(dec_b.allowed)
        lb.after_settle(
            self.mp.PreForwardContext(ctx_b, 300),
            dec_b.token,
            settled_usd_micros=300,
            settled_by="usage",
            terminal_reason="completed",
        )
        lb.close()

        # Positive contrast 1: intact successor ledger reopens cleanly via recover() and retains seq-2 spend (300/1000).
        lb_ok = self.dl.HardStopDispatchLedger(cfg_b)
        self.addCleanup(lb_ok.close)
        lb_ok.recover()
        self.assertEqual(lb_ok.settled_total_current, 300)
        ctx_b_chk = _arm_ctx(self.mp, registration_id="reg-b", cluster_id="c-b2", part="main", c_cap_usd_micros=1_000)
        self.assertFalse(lb_ok.before_forward(self.mp.PreForwardContext(ctx_b_chk, 701)).allowed)
        lb_ok.close()

        # Case A: Delete EVERYTHING in reg-b/ (empty dir), while reg-a/.dispatch-successor-s1.json STILL claims reg-b!
        for item in list(dir_b.iterdir()):
            item.unlink()
        self.assertEqual(list(dir_b.iterdir()), [])

        with self.assertRaises(self.dl.LedgerDamagedError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg_b)
        # No init sentinel or ledger files left behind on refusal!
        self.assertFalse((dir_b / self.dl.INIT_SENTINEL_NAME).exists())
        self.assertFalse(cfg_b.dispatches_path.exists())
        self.assertFalse(cfg_b.inflight_log_path.exists())

        with self.assertRaises(self.dl.LedgerStateError):
            self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg_b)
        lb_rec = self.dl.HardStopDispatchLedger(cfg_b)
        self.addCleanup(lb_rec.close)
        with self.assertRaises(self.dl.LedgerDamagedError):
            lb_rec.recover()
        lb_rec.close()

        # Case B: Lock-only dir (no init sentinel, no ledger files) after deletion -> ALL 3 entrypoints refuse!
        (dir_b / ".dispatch-ledger.lock").write_bytes(b"")
        with self.assertRaises(self.dl.LedgerStateError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg_b)
        with self.assertRaises(self.dl.LedgerDamagedError):
            self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg_b)
        self.assertFalse((dir_b / self.dl.INIT_SENTINEL_NAME).exists())
        self.assertFalse(cfg_b.dispatches_path.exists())
        self.assertFalse(cfg_b.inflight_log_path.exists())
        lb_rec2 = self.dl.HardStopDispatchLedger(cfg_b)
        self.addCleanup(lb_rec2.close)
        with self.assertRaises(self.dl.LedgerDamagedError):
            lb_rec2.recover()
        lb_rec2.close()

        # Case C: Genuine interrupted init (crashed right AFTER claiming prior, WITH complete init sentinel on disk)
        # -> resume_interrupted_init SUCCEEDS and preserves prior spend!
        base_c = self.root / "f2-valid-interrupted-init"
        dir_c1 = base_c / "reports" / "gate0" / "reg-c1"
        dir_c2 = base_c / "reports" / "gate0" / "reg-c2"
        cfg_c1 = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="reg-c1",
            authorization_seq=1,
            limit_total_usd_micros=1_000,
            part_limits_usd_micros={"main": 1_000},
            dispatches_path=dir_c1 / "dispatches.jsonl",
            inflight_log_path=dir_c1 / "inflight.jsonl",
            ledger_root=base_c,
        )
        lc1 = self.dl.HardStopDispatchLedger.initialize_new(cfg_c1)
        ctx_c1 = _arm_ctx(self.mp, registration_id="reg-c1", cluster_id="c-1", part="main", c_cap_usd_micros=1_000)
        dec_c1 = lc1.before_forward(self.mp.PreForwardContext(ctx_c1, 600))
        lc1.after_settle(
            self.mp.PreForwardContext(ctx_c1, 600),
            dec_c1.token,
            settled_usd_micros=600,
            settled_by="usage",
            terminal_reason="completed",
        )
        lc1.stop_dispatch(reason="completed")
        lc1.close()

        cfg_c2 = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="reg-c2",
            authorization_seq=2,
            limit_total_usd_micros=1_000,
            part_limits_usd_micros={"main": 1_000},
            dispatches_path=dir_c2 / "dispatches.jsonl",
            inflight_log_path=dir_c2 / "inflight.jsonl",
            ledger_root=base_c,
            prior_authorizations=(
                self.dl.PriorAuthorizationSpec(
                    authorization_seq=1,
                    dispatches_path=cfg_c1.dispatches_path,
                    part_names=("main",),
                    registration_id="reg-c1",
                ),
            ),
        )

        class _CrashAfterClaim(RuntimeError):
            pass

        def _hook_crash(stage: str) -> None:
            if stage == "after_unlink_tmp:successor_marker:s1":
                raise _CrashAfterClaim("boom after claim")

        with self.assertRaises(_CrashAfterClaim):
            self.dl.HardStopDispatchLedger.initialize_new(cfg_c2, _write_hook=_hook_crash)
        self.assertTrue((dir_c2 / self.dl.INIT_SENTINEL_NAME).exists())
        self.assertTrue((dir_c1 / ".dispatch-successor-s1.json").exists())

        lc2 = self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg_c2)
        self.addCleanup(lc2.close)
        self.assertEqual(lc2.settled_total_current, 0)
        ctx_c2 = _arm_ctx(self.mp, registration_id="reg-c2", cluster_id="c-2", part="main", c_cap_usd_micros=1_000)
        dec_c2 = lc2.before_forward(self.mp.PreForwardContext(ctx_c2, 200))
        self.assertTrue(dec_c2.allowed)
        lc2.after_settle(
            self.mp.PreForwardContext(ctx_c2, 200),
            dec_c2.token,
            settled_usd_micros=200,
            settled_by="usage",
            terminal_reason="completed",
        )
        lc2.stop_dispatch(reason="completed")
        ps_c2 = lc2.prior_sum()
        self.assertEqual(ps_c2["prior_settled_usd_micros"], 800)
        lc2.close()

        # Case D: Verify _claim_prior_successors_locked(allow_self_claim=False) itself refuses a raced self-claim
        # even if prior marker did not exist yet during _verify_priors_claimable_locked!
        base_d = self.root / "f2-race-self-claim"
        dir_d1 = base_d / "reports" / "gate0" / "reg-d1"
        dir_d2 = base_d / "reports" / "gate0" / "reg-d2"
        cfg_d1 = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="reg-d1",
            authorization_seq=1,
            limit_total_usd_micros=1_000,
            part_limits_usd_micros={"main": 1_000},
            dispatches_path=dir_d1 / "dispatches.jsonl",
            inflight_log_path=dir_d1 / "inflight.jsonl",
            ledger_root=base_d,
        )
        ld1 = self.dl.HardStopDispatchLedger.initialize_new(cfg_d1)
        ld1.stop_dispatch(reason="completed")
        ld1.close()
        cfg_d2 = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="reg-d2",
            authorization_seq=2,
            limit_total_usd_micros=1_000,
            part_limits_usd_micros={"main": 1_000},
            dispatches_path=dir_d2 / "dispatches.jsonl",
            inflight_log_path=dir_d2 / "inflight.jsonl",
            ledger_root=base_d,
            prior_authorizations=(
                self.dl.PriorAuthorizationSpec(
                    authorization_seq=1,
                    dispatches_path=cfg_d1.dispatches_path,
                    part_names=("main",),
                    registration_id="reg-d1",
                ),
            ),
        )

        def _plant_self_claim(stage: str) -> None:
            if stage == "after_unlink_tmp:init_sentinel":
                (dir_d1 / ".dispatch-successor-s1.json").write_text(
                    json.dumps(
                        {
                            "schema": self.dl.SUCCESSOR_MARKER_SCHEMA,
                            "budget_line": "B-01",
                            "registration_id": "reg-d2",
                            "authorization_seq": 2,
                            "prior_authorization_seq": 1,
                        },
                        sort_keys=True,
                    )
                    + "\n",
                    encoding="utf-8",
                )

        with self.assertRaises(self.dl.LedgerDamagedError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg_d2, _write_hook=_plant_self_claim)
        self.assertFalse(cfg_d2.dispatches_path.exists())
        self.assertFalse(cfg_d2.inflight_log_path.exists())

    def test_wal_limit_digest_blocks_reopen_with_altered_limits(self) -> None:
        """WAL header and open_seq record limit_sha256; reopening with altered limits is refused."""
        # Case A: seq 1 WAL header limit_sha256 verified on reopen.
        cfg1 = self._cfg(
            root_sub="f4-seq1",
            authorization_seq=1,
            limit_total=1_000,
            part_limits={"main": 1_000},
        )
        l1 = self.dl.HardStopDispatchLedger.initialize_new(cfg1)
        ctx1 = _arm_ctx(self.mp, cluster_id="c-f4", part="main", c_cap_usd_micros=1_000)
        dec1 = l1.before_forward(self.mp.PreForwardContext(ctx1, 300))
        l1.after_settle(
            self.mp.PreForwardContext(ctx1, 300),
            dec1.token,
            settled_usd_micros=300,
            settled_by="usage",
            terminal_reason="completed",
        )
        l1.close()

        # Identical limits pass.
        l1_ok = self.dl.HardStopDispatchLedger(cfg1)
        self.addCleanup(l1_ok.close)
        l1_ok.recover()
        self.assertEqual(l1_ok.settled_total_current, 300)
        l1_ok.close()

        # Every budget limit/ceiling change individually refused!
        altered_variants = [
            ("higher_total", dataclasses.replace(cfg1, limit_total_usd_micros=2_000)),
            ("lower_total", dataclasses.replace(cfg1, limit_total_usd_micros=900)),
            ("altered_part_limit", dataclasses.replace(cfg1, part_limits_usd_micros={"main": 900})),
            ("added_part_limit", dataclasses.replace(cfg1, part_limits_usd_micros={"main": 1_000, "pilot": 500})),
            (
                "altered_smoke_ceiling",
                dataclasses.replace(cfg1, smoke_per_call_ceiling_usd_micros=4_000_000),
            ),
            (
                "altered_golden_ceiling",
                dataclasses.replace(cfg1, golden_trace_unit_ceiling_usd_micros=1_000_000),
            ),
        ]
        for label, bad_cfg in altered_variants:
            with self.subTest(case="seq1_header", label=label):
                l_bad = self.dl.HardStopDispatchLedger(bad_cfg)
                self.addCleanup(l_bad.close)
                with self.assertRaises(self.dl.LedgerDamagedError):
                    l_bad.recover()
                l_bad.close()

        # Case B: Same-dir renewal seq 2 WAL open_seq limit_sha256 verified on reopen!
        l1_stop = self.dl.HardStopDispatchLedger(cfg1)
        self.addCleanup(l1_stop.close)
        l1_stop.recover()
        l1_stop.stop_dispatch(reason="completed")
        l1_stop.close()

        cfg2 = dataclasses.replace(
            cfg1,
            authorization_seq=2,
            limit_total_usd_micros=2_000,
            part_limits_usd_micros={"main": 2_000},
            prior_authorizations=(
                self.dl.PriorAuthorizationSpec(
                    authorization_seq=1,
                    dispatches_path=cfg1.dispatches_path,
                    part_names=("main",),
                    registration_id=cfg1.registration_id,
                ),
            ),
        )
        l2 = self.dl.HardStopDispatchLedger(cfg2)
        self.addCleanup(l2.close)
        l2.recover()
        l2.close()

        # Identical seq 2 limits reopen cleanly.
        l2_ok = self.dl.HardStopDispatchLedger(cfg2)
        self.addCleanup(l2_ok.close)
        l2_ok.recover()
        l2_ok.close()

        # Altered seq 2 limit_total or part_limits refused!
        for label, bad_cfg2 in (
            ("seq2_higher_total", dataclasses.replace(cfg2, limit_total_usd_micros=3_000)),
            ("seq2_altered_part", dataclasses.replace(cfg2, part_limits_usd_micros={"main": 1_800})),
            (
                "seq2_altered_smoke_ceiling",
                dataclasses.replace(cfg2, smoke_per_call_ceiling_usd_micros=3_500_000),
            ),
            (
                "seq2_altered_golden_ceiling",
                dataclasses.replace(cfg2, golden_trace_unit_ceiling_usd_micros=900_000),
            ),
        ):
            with self.subTest(case="seq2_open_seq", label=label):
                l2_bad = self.dl.HardStopDispatchLedger(bad_cfg2)
                self.addCleanup(l2_bad.close)
                with self.assertRaises(self.dl.LedgerDamagedError):
                    l2_bad.recover()
                l2_bad.close()

        # Conflicting duplicate open_seq limit_sha256 in WAL refused!
        raw_inflight_orig = cfg2.inflight_log_path.read_bytes()
        with cfg2.inflight_log_path.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps(
                    {
                        "op": "open_seq",
                        "budget_line": "B-01",
                        "authorization_seq": 2,
                        "limit_sha256": "f" * 64,
                    },
                    sort_keys=True,
                )
                + "\n"
            )
        l2_conf = self.dl.HardStopDispatchLedger(cfg2)
        self.addCleanup(l2_conf.close)
        with self.assertRaises(self.dl.LedgerDamagedError):
            l2_conf.recover()
        l2_conf.close()

        # Missing limit_sha256 in WAL open_seq refused!
        cfg2.inflight_log_path.write_bytes(raw_inflight_orig)
        lines = cfg2.inflight_log_path.read_text(encoding="utf-8").splitlines()
        open_obj = json.loads(lines[-1])
        del open_obj["limit_sha256"]
        cfg2.inflight_log_path.write_text(
            "\n".join([*lines[:-1], json.dumps(open_obj, sort_keys=True)]) + "\n",
            encoding="utf-8",
        )
        l2_no_sha = self.dl.HardStopDispatchLedger(cfg2)
        self.addCleanup(l2_no_sha.close)
        with self.assertRaises(self.dl.LedgerDamagedError):
            l2_no_sha.recover()
        l2_no_sha.close()

        # seq 2 traces present in WAL WITHOUT open_seq refused!
        cfg2.inflight_log_path.write_text(
            "\n".join(
                [
                    *lines[:-1],
                    json.dumps(
                        {
                            "op": "stopped",
                            "budget_line": "B-01",
                            "authorization_seq": 2,
                            "reason": "forged_stop_without_open_seq",
                        },
                        sort_keys=True,
                    ),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        l2_forged = self.dl.HardStopDispatchLedger(cfg2)
        self.addCleanup(l2_forged.close)
        with self.assertRaisesRegex(self.dl.LedgerDamagedError, r"without a recorded WAL limit_sha256"):
            l2_forged.recover()
        l2_forged.close()

        # Missing limit_sha256 in WAL header refused!
        cfg_hdr = self._cfg(root_sub="f4-no-hdr-sha", authorization_seq=1, limit_total=1_000)
        lh = self.dl.HardStopDispatchLedger.initialize_new(cfg_hdr)
        lh.close()
        hdr_obj = json.loads(cfg_hdr.inflight_log_path.read_text(encoding="utf-8").strip())
        del hdr_obj["limit_sha256"]
        cfg_hdr.inflight_log_path.write_text(json.dumps(hdr_obj, sort_keys=True) + "\n", encoding="utf-8")
        lh_bad = self.dl.HardStopDispatchLedger(cfg_hdr)
        self.addCleanup(lh_bad.close)
        with self.assertRaises(self.dl.LedgerDamagedError):
            lh_bad.recover()
        lh_bad.close()

        # Case C: Interrupted init after inflight.jsonl header written -> resume with altered limit refused!
        cfg_res = self._cfg(root_sub="f4-resume-limit", authorization_seq=1, limit_total=1_000)

        class _CrashAfterHdr(RuntimeError):
            pass

        with self.assertRaises(_CrashAfterHdr):
            self.dl.HardStopDispatchLedger.initialize_new(
                cfg_res,
                _write_hook=lambda st: (_ for _ in ()).throw(_CrashAfterHdr(st))
                if st == "after_fsync:init_inflight"
                else None,
            )
        with self.assertRaises(self.dl.LedgerDamagedError):
            self.dl.HardStopDispatchLedger.resume_interrupted_init(
                dataclasses.replace(cfg_res, limit_total_usd_micros=5_000)
            )
        l_res_ok = self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg_res)
        self.addCleanup(l_res_ok.close)
        l_res_ok.close()

    def test_correction_crosscheck_torn_tail_amount_and_after_prior_sum_type(self) -> None:
        """WAL correction vs begin cross-check, torn-tail correction amount check, and after_prior_sum bool check."""
        # 1) Build a ledger with a real request (request_seq=0) + late correction (request_seq=1).
        def _make_ledger_with_correction(sub: str) -> tuple[Any, dict[str, Any], dict[str, Any]]:
            cfg = self._cfg(
                root_sub=sub,
                authorization_seq=1,
                limit_total=5_000,
                part_limits={"main": 5_000, "pilot": 5_000},
            )
            lg = self.dl.HardStopDispatchLedger.initialize_new(cfg)
            ctx = _arm_ctx(self.mp, cluster_id="c-corr", part="main", c_cap_usd_micros=5_000)
            dec = lg.before_forward(self.mp.PreForwardContext(ctx, 100))
            lg.stop_dispatch(reason="budget_stop")
            # Late actual=400 > reserve 100 -> writes WAL correction + dispatch correction row (delta 300).
            lg.after_settle(
                self.mp.PreForwardContext(ctx, 100),
                dec.token,
                settled_usd_micros=400,
                settled_by="usage",
                terminal_reason="completed",
            )
            lg.close()
            d_rows = [json.loads(ln) for ln in cfg.dispatches_path.read_text(encoding="utf-8").splitlines()]
            w_rows = [json.loads(ln) for ln in cfg.inflight_log_path.read_text(encoding="utf-8").splitlines()]
            corr_d = [r for r in d_rows if "corrects_request_seq" in r][0]
            corr_w = [r for r in w_rows if r.get("op") == "correction"][0]
            return cfg, corr_d, corr_w

        # 1a) Cross-check WAL correction vs WAL begin (attempt_no, authorization_seq, part):
        #     Mutate BOTH WAL correction AND dispatch correction row identically so only the
        #     WAL-correction vs WAL-begin cross-check catches the discrepancy!
        for field, bad_val in (
            ("attempt_no", 2),
            ("part", "pilot"),
            ("authorization_seq", 2),
        ):
            with self.subTest(crosscheck_field=field):
                cfg, _cd, _cw = _make_ledger_with_correction(f"f3-corr-xcheck-{field}")
                d_lines = [json.loads(ln) for ln in cfg.dispatches_path.read_text(encoding="utf-8").splitlines()]
                w_lines = [json.loads(ln) for ln in cfg.inflight_log_path.read_text(encoding="utf-8").splitlines()]
                if field == "authorization_seq":
                    # Open seq 2 cleanly in same dir first so authorization_seq=2 is a valid known seq!
                    cfg2 = dataclasses.replace(
                        cfg,
                        authorization_seq=2,
                        prior_authorizations=(
                            self.dl.PriorAuthorizationSpec(
                                authorization_seq=1,
                                dispatches_path=cfg.dispatches_path,
                                part_names=("main", "pilot"),
                                registration_id=cfg.registration_id,
                            ),
                        ),
                    )
                    lg2 = self.dl.HardStopDispatchLedger(cfg2)
                    lg2.recover()
                    lg2.close()
                    cfg = cfg2
                    d_lines = [json.loads(ln) for ln in cfg.dispatches_path.read_text(encoding="utf-8").splitlines()]
                    w_lines = [json.loads(ln) for ln in cfg.inflight_log_path.read_text(encoding="utf-8").splitlines()]
                for r in d_lines:
                    if "corrects_request_seq" in r:
                        r[field] = bad_val
                for w in w_lines:
                    if w.get("op") == "correction":
                        w[field] = bad_val
                cfg.dispatches_path.write_text(
                    "\n".join(json.dumps(r, sort_keys=True) for r in d_lines) + "\n",
                    encoding="utf-8",
                )
                cfg.inflight_log_path.write_text(
                    "\n".join(json.dumps(w, sort_keys=True) for w in w_lines) + "\n",
                    encoding="utf-8",
                )
                lg_bad = self.dl.HardStopDispatchLedger(cfg)
                self.addCleanup(lg_bad.close)
                with self.assertRaisesRegex(self.dl.LedgerDamagedError, r"disagrees with WAL begin"):
                    lg_bad.recover()
                lg_bad.close()

        # 2) Complete no-newline torn-tail correction row whose settled_usd_micros disagrees with WAL correction
        #    MUST refuse with LedgerDamagedError AND leave file bytes untouched!
        cfg_tt, corr_d, _corr_w = _make_ledger_with_correction("f3-corr-torn-amt")
        d_lines_tt = [json.loads(ln) for ln in cfg_tt.dispatches_path.read_text(encoding="utf-8").splitlines()]
        base_d_lines = [r for r in d_lines_tt if "corrects_request_seq" not in r]
        wrong_corr_d = dict(corr_d, settled_usd_micros=corr_d["settled_usd_micros"] - 1)
        bad_bytes = (
            "\n".join(json.dumps(r, sort_keys=True) for r in base_d_lines)
            + "\n"
            + json.dumps(wrong_corr_d, sort_keys=True)
        ).encode("utf-8")
        cfg_tt.dispatches_path.write_bytes(bad_bytes)
        lg_tt_bad = self.dl.HardStopDispatchLedger(cfg_tt)
        self.addCleanup(lg_tt_bad.close)
        with self.assertRaises(self.dl.LedgerDamagedError):
            lg_tt_bad.recover()
        lg_tt_bad.close()
        self.assertEqual(cfg_tt.dispatches_path.read_bytes(), bad_bytes)

        # Positive contrast: exact matching settled_usd_micros (no newline) repairs and recovers!
        good_bytes = (
            "\n".join(json.dumps(r, sort_keys=True) for r in base_d_lines)
            + "\n"
            + json.dumps(corr_d, sort_keys=True)
        ).encode("utf-8")
        cfg_tt.dispatches_path.write_bytes(good_bytes)
        lg_tt_ok = self.dl.HardStopDispatchLedger(cfg_tt)
        self.addCleanup(lg_tt_ok.close)
        lg_tt_ok.recover()
        self.assertEqual(lg_tt_ok.settled_total_current, 400)
        lg_tt_ok.close()

        # 3) WAL correction with non-bool after_prior_sum ("true", 1) -> LedgerDamagedError!
        for bad_aps in ("true", 1, None):
            with self.subTest(bad_after_prior_sum=bad_aps):
                cfg_aps, _cd2, _cw2 = _make_ledger_with_correction(f"f3-aps-{type(bad_aps).__name__}")
                w_lines_aps = [
                    json.loads(ln) for ln in cfg_aps.inflight_log_path.read_text(encoding="utf-8").splitlines()
                ]
                for w in w_lines_aps:
                    if w.get("op") == "correction":
                        w["after_prior_sum"] = bad_aps
                cfg_aps.inflight_log_path.write_text(
                    "\n".join(json.dumps(w, sort_keys=True) for w in w_lines_aps) + "\n",
                    encoding="utf-8",
                )
                lg_aps = self.dl.HardStopDispatchLedger(cfg_aps)
                self.addCleanup(lg_aps.close)
                with self.assertRaises(self.dl.LedgerDamagedError):
                    lg_aps.recover()
                lg_aps.close()

    def test_marker_symlinks_resume_dir_symlink_and_pre_sentinel_prior_check(self) -> None:
        """Symlinks on markers/resume dir are refused, and initialize_new pre-sentinel check leaves no sentinel."""
        outside = self.root / "f3-sym-outside"
        outside.mkdir(parents=True)

        # 1) Symlink .dispatch-init-in-progress.json -> all 3 entrypoints refuse!
        cfg_isym = self._cfg(root_sub="f3-init-sentinel-sym", authorization_seq=1)
        cfg_isym.dispatches_path.parent.mkdir(parents=True, exist_ok=True)
        real_sentinel = outside / "real-init.json"
        real_sentinel.write_bytes(self.dl.HardStopDispatchLedger._build_init_sentinel_bytes(cfg_isym))
        (cfg_isym.dispatches_path.parent / ".dispatch-ledger.lock").write_bytes(b"")
        sentinel_sym = cfg_isym.dispatches_path.parent / self.dl.INIT_SENTINEL_NAME
        sentinel_sym.symlink_to(real_sentinel)
        with self.assertRaisesRegex(self.dl.LedgerDamagedError, r"symlink or non-regular"):
            self.dl.HardStopDispatchLedger._parse_and_validate_init_sentinel(sentinel_sym, cfg_isym)
        with self.assertRaises(self.dl.LedgerStateError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg_isym)
        with self.assertRaisesRegex(self.dl.LedgerDamagedError, r"symlink present in ledger directory"):
            self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg_isym)
        l_isym = self.dl.HardStopDispatchLedger(cfg_isym)
        self.addCleanup(l_isym.close)
        with self.assertRaises(self.dl.LedgerDamagedError):
            l_isym.recover()
        l_isym.close()

        # 2) Symlink lock file (allowed name!) inside interrupted-init dir -> resume_interrupted_init refuses!
        cfg_dsym = self._cfg(root_sub="f3-resume-dir-sym", authorization_seq=1)
        cfg_dsym.dispatches_path.parent.mkdir(parents=True, exist_ok=True)
        real_lock = outside / "real-lock"
        real_lock.write_bytes(b"")
        (cfg_dsym.dispatches_path.parent / ".dispatch-ledger.lock").symlink_to(real_lock)
        (cfg_dsym.dispatches_path.parent / self.dl.INIT_SENTINEL_NAME).write_bytes(
            self.dl.HardStopDispatchLedger._build_init_sentinel_bytes(cfg_dsym)
        )
        with self.assertRaisesRegex(self.dl.LedgerDamagedError, r"symlink present in ledger directory"):
            self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg_dsym)

        # 3) Symlink .dispatch-stopped-s1.json -> own recover() and successor initialize_new() refuse!
        base_st = self.root / "f3-stop-marker-sym"
        dir_st1 = base_st / "reports" / "gate0" / "reg-st1"
        dir_st2 = base_st / "reports" / "gate0" / "reg-st2"
        cfg_st1 = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="reg-st1",
            authorization_seq=1,
            limit_total_usd_micros=1_000,
            part_limits_usd_micros={"main": 1_000},
            dispatches_path=dir_st1 / "dispatches.jsonl",
            inflight_log_path=dir_st1 / "inflight.jsonl",
            ledger_root=base_st,
        )
        lst1 = self.dl.HardStopDispatchLedger.initialize_new(cfg_st1)
        lst1.stop_dispatch(reason="completed")
        lst1.close()
        stop_marker = dir_st1 / ".dispatch-stopped-s1.json"
        real_stop = outside / "real-stop.json"
        real_stop.write_bytes(stop_marker.read_bytes())
        stop_marker.unlink()
        stop_marker.symlink_to(real_stop)

        lst1_b = self.dl.HardStopDispatchLedger(cfg_st1)
        self.addCleanup(lst1_b.close)
        with self.assertRaises(self.dl.LedgerDamagedError):
            lst1_b.recover()
        lst1_b.close()

        cfg_st2 = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="reg-st2",
            authorization_seq=2,
            limit_total_usd_micros=1_000,
            part_limits_usd_micros={"main": 1_000},
            dispatches_path=dir_st2 / "dispatches.jsonl",
            inflight_log_path=dir_st2 / "inflight.jsonl",
            ledger_root=base_st,
            prior_authorizations=(
                self.dl.PriorAuthorizationSpec(
                    authorization_seq=1,
                    dispatches_path=cfg_st1.dispatches_path,
                    part_names=("main",),
                    registration_id="reg-st1",
                ),
            ),
        )
        with self.assertRaises(self.dl.LedgerDamagedError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg_st2)

        # 4) Symlink .dispatch-successor-s1.json -> successor initialize_new() refuses!
        stop_marker.unlink()
        stop_marker.write_bytes(real_stop.read_bytes())
        real_succ = outside / "real-succ.json"
        real_succ.write_text(
            json.dumps(
                {
                    "schema": self.dl.SUCCESSOR_MARKER_SCHEMA,
                    "budget_line": "B-01",
                    "registration_id": "reg-st2",
                    "authorization_seq": 2,
                    "prior_authorization_seq": 1,
                },
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        (dir_st1 / ".dispatch-successor-s1.json").symlink_to(real_succ)
        with self.assertRaisesRegex(self.dl.LedgerDamagedError, r"is a symlink"):
            self.dl.HardStopDispatchLedger.initialize_new(cfg_st2)

        # 5) initialize_new pre-sentinel _verify_priors_claimable_locked:
        #    when prior is ALREADY claimed by rival reg-rival, competitor reg-comp MUST fail
        #    AND leave ZERO .dispatch-init-in-progress.json (and zero ledger/lock files)!
        base_pre = self.root / "f3-pre-sentinel-prior"
        dir_p = base_pre / "reports" / "gate0" / "reg-p"
        dir_rival = base_pre / "reports" / "gate0" / "reg-rival"
        dir_comp = base_pre / "reports" / "gate0" / "reg-comp"
        cfg_p = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="reg-p",
            authorization_seq=1,
            limit_total_usd_micros=1_000,
            part_limits_usd_micros={"main": 1_000},
            dispatches_path=dir_p / "dispatches.jsonl",
            inflight_log_path=dir_p / "inflight.jsonl",
            ledger_root=base_pre,
        )
        lp = self.dl.HardStopDispatchLedger.initialize_new(cfg_p)
        lp.stop_dispatch(reason="completed")
        lp.close()
        prior_p = self.dl.PriorAuthorizationSpec(
            authorization_seq=1,
            dispatches_path=cfg_p.dispatches_path,
            part_names=("main",),
            registration_id="reg-p",
        )
        cfg_rival = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="reg-rival",
            authorization_seq=2,
            limit_total_usd_micros=1_000,
            part_limits_usd_micros={"main": 1_000},
            dispatches_path=dir_rival / "dispatches.jsonl",
            inflight_log_path=dir_rival / "inflight.jsonl",
            ledger_root=base_pre,
            prior_authorizations=(prior_p,),
        )
        lr = self.dl.HardStopDispatchLedger.initialize_new(cfg_rival)
        lr.close()

        cfg_comp = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="reg-comp",
            authorization_seq=2,
            limit_total_usd_micros=1_000,
            part_limits_usd_micros={"main": 1_000},
            dispatches_path=dir_comp / "dispatches.jsonl",
            inflight_log_path=dir_comp / "inflight.jsonl",
            ledger_root=base_pre,
            prior_authorizations=(prior_p,),
        )
        with self.assertRaises(self.dl.LedgerStateError):
            self.dl.HardStopDispatchLedger.initialize_new(cfg_comp)
        self.assertFalse((dir_comp / self.dl.INIT_SENTINEL_NAME).exists())
        self.assertFalse((dir_comp / ".dispatch-ledger.lock").exists())
        self.assertFalse(cfg_comp.dispatches_path.exists())
        self.assertFalse(cfg_comp.inflight_log_path.exists())

    def test_init_sentinel_every_field_mismatch_refused_all_three_entrypoints(self) -> None:
        """Complete init sentinel with any single field mismatched refuses all 3 entrypoints."""
        base = self.root / "f3-sentinel-fields"
        dir_p = base / "reports" / "gate0" / "reg-p"
        cfg_p = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="reg-p",
            authorization_seq=1,
            limit_total_usd_micros=1_000,
            part_limits_usd_micros={"main": 1_000},
            dispatches_path=dir_p / "dispatches.jsonl",
            inflight_log_path=dir_p / "inflight.jsonl",
            ledger_root=base,
        )
        lp = self.dl.HardStopDispatchLedger.initialize_new(cfg_p)
        lp.stop_dispatch(reason="completed")
        lp.close()
        prior_p = self.dl.PriorAuthorizationSpec(
            authorization_seq=1,
            dispatches_path=cfg_p.dispatches_path,
            part_names=("main",),
            registration_id="reg-p",
        )

        mismatches = [
            ("schema", "rsia.dispatch_init.v999"),
            ("budget_line", "B-12"),
            ("registration_id", "reg-wrong"),
            ("authorization_seq", 99),
            ("prior_targets", []),
            ("ledger_instance_id", "not-64-hex"),
        ]
        for field, bad_val in mismatches:
            with self.subTest(sentinel_field=field):
                reg_name = f"reg-m-{field}"
                dir_m = base / "reports" / "gate0" / reg_name
                dir_m.mkdir(parents=True, exist_ok=True)
                cfg_m = self.dl.HardStopConfig(
                    budget_line="B-01",
                    registration_id=reg_name,
                    authorization_seq=2,
                    limit_total_usd_micros=1_000,
                    part_limits_usd_micros={"main": 1_000},
                    dispatches_path=dir_m / "dispatches.jsonl",
                    inflight_log_path=dir_m / "inflight.jsonl",
                    ledger_root=base,
                    prior_authorizations=(prior_p,),
                )
                valid_obj = json.loads(
                    self.dl.HardStopDispatchLedger._build_init_sentinel_bytes(cfg_m).decode("utf-8")
                )
                valid_obj[field] = bad_val
                raw_bad = (json.dumps(valid_obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
                sentinel_p = dir_m / self.dl.INIT_SENTINEL_NAME
                sentinel_p.write_bytes(raw_bad)
                (dir_m / ".dispatch-ledger.lock").write_bytes(b"")

                with self.assertRaises(self.dl.LedgerStateError):
                    self.dl.HardStopDispatchLedger.initialize_new(cfg_m)
                self.assertEqual(sentinel_p.read_bytes(), raw_bad)

                with self.assertRaises(self.dl.LedgerDamagedError):
                    self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg_m)
                self.assertEqual(sentinel_p.read_bytes(), raw_bad)

                lm = self.dl.HardStopDispatchLedger(cfg_m)
                self.addCleanup(lm.close)
                with self.assertRaises(self.dl.LedgerDamagedError):
                    lm.recover()
                lm.close()
                self.assertEqual(sentinel_p.read_bytes(), raw_bad)

    def test_wal_header_ledger_instance_id_persistence_uniqueness_and_missing_refusal(self) -> None:
        """WAL header always persists a unique 64-hex ledger_instance_id across recover/resume and refuses missing/invalid IDs."""
        base = (self.root / "wal-instance-id").resolve()
        dir_a = base / "reports" / "gate0" / "reg-inst-a"
        dir_b = base / "reports" / "gate0" / "reg-inst-b"
        cfg_a = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="reg-inst-a",
            authorization_seq=1,
            limit_total_usd_micros=10_000,
            part_limits_usd_micros={"main": 10_000},
            dispatches_path=dir_a / "dispatches.jsonl",
            inflight_log_path=dir_a / "inflight.jsonl",
            ledger_root=base,
        )
        cfg_b = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="reg-inst-b",
            authorization_seq=1,
            limit_total_usd_micros=10_000,
            part_limits_usd_micros={"main": 10_000},
            dispatches_path=dir_b / "dispatches.jsonl",
            inflight_log_path=dir_b / "inflight.jsonl",
            ledger_root=base,
        )
        with self.dl.HardStopDispatchLedger.initialize_new(cfg_a) as la:
            inst_a = la.ledger_instance_id
            self.assertTrue(self.dl.is_valid_ledger_instance_id(inst_a))
        with self.dl.HardStopDispatchLedger.initialize_new(cfg_b) as lb:
            inst_b = lb.ledger_instance_id
            self.assertTrue(self.dl.is_valid_ledger_instance_id(inst_b))
            self.assertNotEqual(inst_a, inst_b)
        # Reopen via recover() preserves exact ledger_instance_id.
        with self.dl.HardStopDispatchLedger(cfg_a) as la2:
            la2.recover()
            self.assertEqual(la2.ledger_instance_id, inst_a)
        # Removing ledger_instance_id from WAL header MUST fail closed as LedgerDamagedError!
        wal_path = dir_a / "inflight.jsonl"
        hdr = json.loads(wal_path.read_text(encoding="utf-8").splitlines()[0])
        hdr.pop("ledger_instance_id")
        wal_path.write_text(json.dumps(hdr, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
        with self.dl.HardStopDispatchLedger(cfg_a) as la3:
            with self.assertRaisesRegex(self.dl.LedgerDamagedError, "ledger_instance_id"):
                la3.recover()

    def test_isolated_relative_inflight_and_prior_paths_refused(self) -> None:
        """Relative inflight_log_path, prior dispatches_path, and prior inflight_log_path are each individually refused."""
        base = (self.root / "f3-iso-rel").resolve()
        dir_p = base / "reports" / "gate0" / "reg-p"
        dir_b = base / "reports" / "gate0" / "reg-b"
        cfg_p = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="reg-p",
            authorization_seq=1,
            limit_total_usd_micros=1_000,
            part_limits_usd_micros={"main": 1_000},
            dispatches_path=dir_p / "dispatches.jsonl",
            inflight_log_path=dir_p / "inflight.jsonl",
            ledger_root=base,
        )
        lp = self.dl.HardStopDispatchLedger.initialize_new(cfg_p)
        lp.stop_dispatch(reason="completed")
        lp.close()

        # 1) ONLY own inflight_log_path is relative (pointing to the exact same derived dir).
        rel_own_inflight = Path(os.path.relpath(dir_b / "inflight.jsonl", Path.cwd()))
        self.assertFalse(rel_own_inflight.is_absolute())
        with self.assertRaises(ValueError):
            self.dl.HardStopDispatchLedger.initialize_new(
                self.dl.HardStopConfig(
                    budget_line="B-01",
                    registration_id="reg-b",
                    authorization_seq=1,
                    limit_total_usd_micros=1_000,
                    part_limits_usd_micros={"main": 1_000},
                    dispatches_path=dir_b / "dispatches.jsonl",
                    inflight_log_path=rel_own_inflight,
                    ledger_root=base,
                )
            )
        self.assertFalse(dir_b.exists())

        # 2) ONLY prior dispatches_path is relative (prior inflight_log_path is explicit & absolute!).
        rel_prior_d = Path(os.path.relpath(cfg_p.dispatches_path, Path.cwd()))
        self.assertFalse(rel_prior_d.is_absolute())
        with self.assertRaises(ValueError):
            self.dl.HardStopDispatchLedger.initialize_new(
                self.dl.HardStopConfig(
                    budget_line="B-01",
                    registration_id="reg-b",
                    authorization_seq=2,
                    limit_total_usd_micros=1_000,
                    part_limits_usd_micros={"main": 1_000},
                    dispatches_path=dir_b / "dispatches.jsonl",
                    inflight_log_path=dir_b / "inflight.jsonl",
                    ledger_root=base,
                    prior_authorizations=(
                        self.dl.PriorAuthorizationSpec(
                            authorization_seq=1,
                            dispatches_path=rel_prior_d,
                            inflight_log_path=cfg_p.inflight_log_path,
                            part_names=("main",),
                            registration_id="reg-p",
                        ),
                    ),
                )
            )
        self.assertFalse(dir_b.exists())

        # 3) ONLY prior inflight_log_path is relative (prior dispatches_path is absolute!).
        rel_prior_i = Path(os.path.relpath(cfg_p.inflight_log_path, Path.cwd()))
        self.assertFalse(rel_prior_i.is_absolute())
        with self.assertRaises(ValueError):
            self.dl.HardStopDispatchLedger.initialize_new(
                self.dl.HardStopConfig(
                    budget_line="B-01",
                    registration_id="reg-b",
                    authorization_seq=2,
                    limit_total_usd_micros=1_000,
                    part_limits_usd_micros={"main": 1_000},
                    dispatches_path=dir_b / "dispatches.jsonl",
                    inflight_log_path=dir_b / "inflight.jsonl",
                    ledger_root=base,
                    prior_authorizations=(
                        self.dl.PriorAuthorizationSpec(
                            authorization_seq=1,
                            dispatches_path=cfg_p.dispatches_path,
                            inflight_log_path=rel_prior_i,
                            part_names=("main",),
                            registration_id="reg-p",
                        ),
                    ),
                )
            )
        self.assertFalse(dir_b.exists())

    @staticmethod
    def _snapshot_tree(root: Path) -> dict[str, bytes]:
        snap: dict[str, bytes] = {}
        if not root.exists():
            return snap
        for p in sorted(root.rglob("*")):
            if p.is_symlink():
                snap[str(p.relative_to(root))] = f"SYMLINK:{os.readlink(p)}".encode("utf-8")
            elif p.is_file():
                snap[str(p.relative_to(root))] = p.read_bytes()
        return snap

    def test_same_dir_renewal_torn_open_seq_all_prefixes_recover_and_half_begin_refused(self) -> None:
        """Same-dir renewal recovers ONLY open_seq prefixes >= head (seq 2 and seq 12), refuses shorter prefixes, torn late correction, and extra trailing bytes unchanged."""
        import shutil

        def _build_stopped_same_dir_template(root_sub: str, last_seq: int) -> tuple[Any, Path]:
            cfg1 = self._cfg(
                root_sub=root_sub,
                authorization_seq=1,
                limit_total=1_000,
                part_limits={"main": 1_000},
            )
            l1 = self.dl.HardStopDispatchLedger.initialize_new(cfg1)
            ctx1 = _arm_ctx(self.mp, cluster_id=f"c-tos-{last_seq}-1", part="main", c_cap_usd_micros=5_000)
            dec1 = l1.before_forward(self.mp.PreForwardContext(ctx1, 100))
            self.assertTrue(dec1.allowed)
            l1.after_settle(
                self.mp.PreForwardContext(ctx1, 100),
                dec1.token,
                settled_usd_micros=100,
                settled_by="usage",
                terminal_reason="completed",
            )
            l1.stop_dispatch(reason="renewal_handoff")
            l1.close()

            priors: list[Any] = [
                self.dl.PriorAuthorizationSpec(
                    authorization_seq=1,
                    dispatches_path=cfg1.dispatches_path,
                    inflight_log_path=cfg1.inflight_log_path,
                    part_names=("main",),
                    registration_id=cfg1.registration_id,
                )
            ]
            for seq in range(2, last_seq + 1):
                cfg_s = dataclasses.replace(
                    cfg1,
                    authorization_seq=seq,
                    limit_total_usd_micros=1_000,
                    part_limits_usd_micros={"main": 1_000},
                    prior_authorizations=tuple(priors),
                )
                ls = self.dl.HardStopDispatchLedger(cfg_s)
                ls.recover()
                ls.stop_dispatch(reason=f"handoff_s{seq}")
                ls.close()
                priors.append(
                    self.dl.PriorAuthorizationSpec(
                        authorization_seq=seq,
                        dispatches_path=cfg1.dispatches_path,
                        inflight_log_path=cfg1.inflight_log_path,
                        part_names=("main",),
                        registration_id=cfg1.registration_id,
                    )
                )
            return cfg1, cfg1.dispatches_path.parent

        # 1) Exhaustive prefix boundary check for BOTH authorization_seq = 2 (len(head)=23)
        #    AND authorization_seq = 12 (len(head)=24):
        #    - Every proper prefix 1..len(head)-1 -> LedgerDamagedError, ledger_root unchanged, zero .torn. backups
        #    - Every prefix len(head)..len(expected_open_seq_body) (including full line missing '\n')
        #      -> recovers cleanly, ends with exact 1 complete open_seq, creates 1 .torn. backup,
        #         can spend 900 and refuses the 901st micro.
        for target_seq in (2, 12):
            template_cfg1, template_dir = _build_stopped_same_dir_template(
                f"torn-open-seq-template-s{target_seq}", last_seq=target_seq - 1
            )
            sample_priors = tuple(
                self.dl.PriorAuthorizationSpec(
                    authorization_seq=s,
                    dispatches_path=template_cfg1.dispatches_path,
                    inflight_log_path=template_cfg1.inflight_log_path,
                    part_names=("main",),
                    registration_id=template_cfg1.registration_id,
                )
                for s in range(1, target_seq)
            )
            sample_cfg_next = dataclasses.replace(
                template_cfg1,
                authorization_seq=target_seq,
                limit_total_usd_micros=900,
                part_limits_usd_micros={"main": 900},
                prior_authorizations=sample_priors,
            )
            expected_open_seq_body = json.dumps(
                {
                    "op": "open_seq",
                    "budget_line": sample_cfg_next.budget_line,
                    "authorization_seq": target_seq,
                    "limit_sha256": self.dl._compute_limit_digest(sample_cfg_next),
                },
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
            head = b'{"authorization_seq":%d,' % target_seq
            self.assertTrue(expected_open_seq_body.startswith(head))

            for cut in range(1, len(expected_open_seq_body) + 1):
                with self.subTest(target_seq=target_seq, prefix_len=cut):
                    cfg_case1 = self._cfg(
                        root_sub=f"torn-open-seq-s{target_seq}-k{cut}",
                        authorization_seq=1,
                        limit_total=1_000,
                        part_limits={"main": 1_000},
                    )
                    case_dir = cfg_case1.dispatches_path.parent
                    shutil.copytree(template_dir, case_dir)
                    orig_wal = cfg_case1.inflight_log_path.read_bytes()
                    cfg_case1.inflight_log_path.write_bytes(orig_wal + expected_open_seq_body[:cut])

                    case_priors = tuple(
                        self.dl.PriorAuthorizationSpec(
                            authorization_seq=s,
                            dispatches_path=cfg_case1.dispatches_path,
                            inflight_log_path=cfg_case1.inflight_log_path,
                            part_names=("main",),
                            registration_id=cfg_case1.registration_id,
                        )
                        for s in range(1, target_seq)
                    )
                    cfg_case_next = dataclasses.replace(
                        cfg_case1,
                        authorization_seq=target_seq,
                        limit_total_usd_micros=900,
                        part_limits_usd_micros={"main": 900},
                        prior_authorizations=case_priors,
                    )
                    if cut < len(head):
                        snap_before = self._snapshot_tree(cfg_case1.ledger_root)
                        l_short = self.dl.HardStopDispatchLedger(cfg_case_next)
                        try:
                            with self.assertRaises(self.dl.LedgerDamagedError) as cm_short:
                                l_short.recover()
                            msg_short = str(cm_short.exception).lower()
                            self.assertIn("too short", msg_short)
                            self.assertIn("prior spend", msg_short)
                        finally:
                            l_short.close()
                        self.assertEqual(self._snapshot_tree(cfg_case1.ledger_root), snap_before)
                        self.assertEqual(list(case_dir.glob("*.torn.*")), [])
                    else:
                        l_next = self.dl.HardStopDispatchLedger(cfg_case_next)
                        try:
                            l_next.recover()
                            wal_after = cfg_case_next.inflight_log_path.read_bytes()
                            self.assertTrue(wal_after.endswith(expected_open_seq_body + b"\n"))
                            wal_objs = [json.loads(ln) for ln in wal_after.decode("utf-8").splitlines()]
                            seq_opens = [
                                o
                                for o in wal_objs
                                if o.get("op") == "open_seq" and o.get("authorization_seq") == target_seq
                            ]
                            self.assertEqual(len(seq_opens), 1)
                            torn_baks = list(case_dir.glob("inflight.jsonl.torn.*.bak"))
                            self.assertEqual(len(torn_baks), 1)

                            ctx_n = _arm_ctx(
                                self.mp,
                                cluster_id=f"c-tos-s{target_seq}-{cut}",
                                part="main",
                                c_cap_usd_micros=5_000,
                            )
                            d_ok = l_next.before_forward(self.mp.PreForwardContext(ctx_n, 900))
                            self.assertTrue(d_ok.allowed)
                            l_next.after_settle(
                                self.mp.PreForwardContext(ctx_n, 900),
                                d_ok.token,
                                settled_usd_micros=900,
                                settled_by="usage",
                                terminal_reason="completed",
                            )
                            d_ref = l_next.before_forward(self.mp.PreForwardContext(ctx_n, 1))
                            self.assertFalse(d_ref.allowed)
                            self.assertEqual(d_ref.reason, "budget_stopped")
                        finally:
                            l_next.close()

        # 2) Torn late over-reserve correction scenario:
        #    seq 1 has an inflight call (reserve 100), stop_dispatch() is called, late settle is 160
        #    (requires 60 over-reserve correction), power loss leaves only the first 3 bytes '{"a'
        #    of that WAL correction line on disk. Same-dir renewal to seq 2 MUST be refused with
        #    zero disk changes and zero .torn. backups (cannot drop the 60-micro correction!).
        cfg_lc_1 = self._cfg(
            root_sub="torn-late-corr-3b",
            authorization_seq=1,
            limit_total=1_000,
            part_limits={"main": 1_000},
        )
        llc_1 = self.dl.HardStopDispatchLedger.initialize_new(cfg_lc_1)
        ctx_lc = _arm_ctx(self.mp, cluster_id="c-late-corr", part="main", c_cap_usd_micros=5_000)
        dec_lc = llc_1.before_forward(self.mp.PreForwardContext(ctx_lc, 100))
        self.assertTrue(dec_lc.allowed)
        llc_1.stop_dispatch(reason="seq1_stop_with_inflight")
        # Snapshot the exact WAL bytes right before late over-reserve correction is appended.
        wal_before_corr = cfg_lc_1.inflight_log_path.read_bytes()
        disp_before_corr = cfg_lc_1.dispatches_path.read_bytes()
        llc_1.after_settle(
            self.mp.PreForwardContext(ctx_lc, 100),
            dec_lc.token,
            settled_usd_micros=160,
            settled_by="usage",
            terminal_reason="completed",
        )
        wal_after_corr = cfg_lc_1.inflight_log_path.read_bytes()
        llc_1.close()
        # Extract the real WAL correction line written after stop_dispatch() and verify its first 3 bytes are b'{"a'.
        appended_lines = wal_after_corr[len(wal_before_corr) :].splitlines()
        corr_wal_line = next(ln for ln in appended_lines if b'"op":"correction"' in ln)
        self.assertEqual(corr_wal_line[:3], b'{"a')
        # Plant power loss: dispatches.jsonl has only the reserve-100 row, inflight.jsonl ends with b'{"a'!
        d_rows_after = cfg_lc_1.dispatches_path.read_bytes().splitlines(keepends=True)
        d_rows_without_corr = b"".join(ln for ln in d_rows_after if b"corrects_request_seq" not in ln)
        self.assertEqual(d_rows_without_corr, disp_before_corr)
        self.assertIn(b'"settled_usd_micros":100', d_rows_without_corr)
        self.assertNotEqual(cfg_lc_1.dispatches_path.read_bytes(), disp_before_corr)
        cfg_lc_1.dispatches_path.write_bytes(d_rows_without_corr)
        wal_lines_between = [ln for ln in appended_lines if b'"op":"correction"' not in ln]
        wal_with_3b_torn_corr = (
            wal_before_corr
            + b"".join(ln + b"\n" for ln in wal_lines_between)
            + corr_wal_line[:3]
        )
        cfg_lc_1.inflight_log_path.write_bytes(wal_with_3b_torn_corr)
        snap_lc = self._snapshot_tree(cfg_lc_1.ledger_root)

        cfg_lc_2 = dataclasses.replace(
            cfg_lc_1,
            authorization_seq=2,
            limit_total_usd_micros=900,
            part_limits_usd_micros={"main": 900},
            prior_authorizations=(
                self.dl.PriorAuthorizationSpec(
                    authorization_seq=1,
                    dispatches_path=cfg_lc_1.dispatches_path,
                    inflight_log_path=cfg_lc_1.inflight_log_path,
                    part_names=("main",),
                    registration_id=cfg_lc_1.registration_id,
                ),
            ),
        )
        llc_2 = self.dl.HardStopDispatchLedger(cfg_lc_2)
        try:
            with self.assertRaises(self.dl.LedgerDamagedError):
                llc_2.recover()
        finally:
            llc_2.close()
        self.assertEqual(self._snapshot_tree(cfg_lc_1.ledger_root), snap_lc)
        self.assertEqual(list(cfg_lc_1.dispatches_path.parent.glob("*.torn.*")), [])

        # 3) Non-open_seq torn tails AND extra bytes past the full open_seq line
        #    MUST still raise LedgerDamagedError and leave ledger_root unchanged (zero .torn. backups).
        template_s2_cfg1, template_s2_dir = _build_stopped_same_dir_template(
            "torn-open-seq-bad-template", last_seq=1
        )
        sample_bad_cfg2 = dataclasses.replace(
            template_s2_cfg1,
            authorization_seq=2,
            limit_total_usd_micros=900,
            part_limits_usd_micros={"main": 900},
            prior_authorizations=(
                self.dl.PriorAuthorizationSpec(
                    authorization_seq=1,
                    dispatches_path=template_s2_cfg1.dispatches_path,
                    inflight_log_path=template_s2_cfg1.inflight_log_path,
                    part_names=("main",),
                    registration_id=template_s2_cfg1.registration_id,
                ),
            ),
        )
        expected_s2_body = json.dumps(
            {
                "op": "open_seq",
                "budget_line": sample_bad_cfg2.budget_line,
                "authorization_seq": 2,
                "limit_sha256": self.dl._compute_limit_digest(sample_bad_cfg2),
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")

        bad_tails = [
            ("half_begin", b'{"arm_run_id":"' + (b"a" * 32) + b'","attempt_no":0,"op":"beg'),
            ("seq1_stopped_prefix", b'{"authorization_seq":1,"budget_line":"B-01","op":"stop'),
            ("newline_terminated_partial", expected_s2_body[:24] + b"\n"),
            (
                "wrong_digest_open_seq",
                expected_s2_body.replace(
                    self.dl._compute_limit_digest(sample_bad_cfg2).encode("ascii"), b"f" * 64
                )[:90],
            ),
            ("extra_1_byte_past_full_open_seq", expected_s2_body + b"x"),
            (
                "extra_half_record_past_full_open_seq",
                expected_s2_body + b'{"arm_run_id":"' + (b"b" * 16),
            ),
        ]
        for label, bad_tail in bad_tails:
            with self.subTest(bad_tail=label):
                cfg_bad1 = self._cfg(
                    root_sub=f"torn-open-seq-bad-{label}",
                    authorization_seq=1,
                    limit_total=1_000,
                    part_limits={"main": 1_000},
                )
                bad_dir = cfg_bad1.dispatches_path.parent
                shutil.copytree(template_s2_dir, bad_dir)
                planted_wal = cfg_bad1.inflight_log_path.read_bytes() + bad_tail
                cfg_bad1.inflight_log_path.write_bytes(planted_wal)
                snap_before = self._snapshot_tree(cfg_bad1.ledger_root)

                cfg_bad2 = dataclasses.replace(
                    cfg_bad1,
                    authorization_seq=2,
                    limit_total_usd_micros=900,
                    part_limits_usd_micros={"main": 900},
                    prior_authorizations=(
                        self.dl.PriorAuthorizationSpec(
                            authorization_seq=1,
                            dispatches_path=cfg_bad1.dispatches_path,
                            inflight_log_path=cfg_bad1.inflight_log_path,
                            part_names=("main",),
                            registration_id=cfg_bad1.registration_id,
                        ),
                    ),
                )
                lb = self.dl.HardStopDispatchLedger(cfg_bad2)
                try:
                    with self.assertRaises(self.dl.LedgerDamagedError):
                        lb.recover()
                finally:
                    lb.close()
                self.assertEqual(self._snapshot_tree(cfg_bad1.ledger_root), snap_before)
                self.assertEqual(list(bad_dir.glob("*.torn.*")), [])

    def test_limit_mismatch_root_unchanged_conflicting_open_seq_bad_header_digest_and_missing_seq_header(
        self,
    ) -> None:
        """Limit mismatch leaves entire ledger_root unchanged; conflicting open_seq, malformed header digest, and dispatch-row-only traces all fail closed."""
        # 1) Three limit-mismatch cases (seq 1 raised, seq 1 lowered, seq 2 raised) -> refused & entire ledger_root unchanged!
        cfg1 = self._cfg(
            root_sub="limit-immutable-root",
            authorization_seq=1,
            limit_total=1_000,
            part_limits={"main": 1_000},
        )
        l1 = self.dl.HardStopDispatchLedger.initialize_new(cfg1)
        l1.close()

        for label, bad_total, bad_part in (
            ("seq1_raised", 2_000, {"main": 2_000}),
            ("seq1_lowered", 500, {"main": 500}),
        ):
            with self.subTest(case=label):
                snap_before = self._snapshot_tree(cfg1.ledger_root)
                bad_cfg = dataclasses.replace(
                    cfg1, limit_total_usd_micros=bad_total, part_limits_usd_micros=bad_part
                )
                lg = self.dl.HardStopDispatchLedger(bad_cfg)
                try:
                    with self.assertRaises(self.dl.LedgerDamagedError):
                        lg.recover()
                finally:
                    lg.close()
                self.assertEqual(self._snapshot_tree(cfg1.ledger_root), snap_before)

        # Open seq 2 cleanly in same dir, then try raising (and lowering) seq 2 limit -> refused & entire ledger_root unchanged!
        l1_s = self.dl.HardStopDispatchLedger(cfg1)
        l1_s.recover()
        l1_s.stop_dispatch(reason="seq1_done")
        l1_s.close()

        cfg2 = dataclasses.replace(
            cfg1,
            authorization_seq=2,
            limit_total_usd_micros=1_000,
            part_limits_usd_micros={"main": 1_000},
            prior_authorizations=(
                self.dl.PriorAuthorizationSpec(
                    authorization_seq=1,
                    dispatches_path=cfg1.dispatches_path,
                    inflight_log_path=cfg1.inflight_log_path,
                    part_names=("main",),
                    registration_id=cfg1.registration_id,
                ),
            ),
        )
        l2 = self.dl.HardStopDispatchLedger(cfg2)
        l2.recover()
        l2.close()

        for label, bad_total, bad_part in (
            ("seq2_raised", 2_500, {"main": 2_500}),
            ("seq2_lowered", 400, {"main": 400}),
        ):
            with self.subTest(case=label):
                snap_before = self._snapshot_tree(cfg2.ledger_root)
                bad_cfg2 = dataclasses.replace(
                    cfg2, limit_total_usd_micros=bad_total, part_limits_usd_micros=bad_part
                )
                lg2 = self.dl.HardStopDispatchLedger(bad_cfg2)
                try:
                    with self.assertRaises(self.dl.LedgerDamagedError):
                        lg2.recover()
                finally:
                    lg2.close()
                self.assertEqual(self._snapshot_tree(cfg2.ledger_root), snap_before)

        # 2) Two open_seq lines for the same seq with different digests, where the SECOND matches config!
        #    If duplicate-conflict check is dropped, the second would overwrite the first and recover() would pass.
        cfg_dup1 = self._cfg(root_sub="dup-open-seq", authorization_seq=1, limit_total=1_000)
        ld1 = self.dl.HardStopDispatchLedger.initialize_new(cfg_dup1)
        ld1.stop_dispatch(reason="done")
        ld1.close()
        cfg_dup2 = dataclasses.replace(
            cfg_dup1,
            authorization_seq=2,
            limit_total_usd_micros=1_000,
            part_limits_usd_micros={"main": 1_000},
            prior_authorizations=(
                self.dl.PriorAuthorizationSpec(
                    authorization_seq=1,
                    dispatches_path=cfg_dup1.dispatches_path,
                    inflight_log_path=cfg_dup1.inflight_log_path,
                    part_names=("main",),
                    registration_id=cfg_dup1.registration_id,
                ),
            ),
        )
        open_wrong = json.dumps(
            {"op": "open_seq", "budget_line": "B-01", "authorization_seq": 2, "limit_sha256": "f" * 64},
            sort_keys=True,
            separators=(",", ":"),
        )
        open_right = json.dumps(
            {
                "op": "open_seq",
                "budget_line": "B-01",
                "authorization_seq": 2,
                "limit_sha256": self.dl._compute_limit_digest(cfg_dup2),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        cfg_dup2.inflight_log_path.write_text(
            cfg_dup2.inflight_log_path.read_text(encoding="utf-8") + open_wrong + "\n" + open_right + "\n",
            encoding="utf-8",
        )
        snap_dup = self._snapshot_tree(cfg_dup2.ledger_root)
        ld2 = self.dl.HardStopDispatchLedger(cfg_dup2)
        try:
            with self.assertRaisesRegex(self.dl.LedgerDamagedError, r"conflicting WAL limit_sha256"):
                ld2.recover()
        finally:
            ld2.close()
        self.assertEqual(self._snapshot_tree(cfg_dup2.ledger_root), snap_dup)

        # 3) Malformed header limit_sha256 (63-char hex, uppercase hex, non-hex) refused BOTH on direct recover
        #    AND on external prior seq 1 verified by seq 2 (where _validate_wal_entry is the sole check!).
        for label, bad_digest in (
            ("len63", "a" * 63),
            ("uppercase", "A" * 64),
            ("non_hex", "g" * 64),
        ):
            with self.subTest(bad_header_digest=label):
                cfg_p = self._cfg(
                    root_sub=f"bad-hdr-{label}",
                    registration_id="reg-p1",
                    authorization_seq=1,
                    limit_total=1_000,
                )
                lp = self.dl.HardStopDispatchLedger.initialize_new(cfg_p)
                lp.stop_dispatch(reason="done")
                lp.close()

                # Rewrite line 1 header with malformed limit_sha256.
                w_lines = cfg_p.inflight_log_path.read_text(encoding="utf-8").splitlines()
                hdr = json.loads(w_lines[0])
                hdr["limit_sha256"] = bad_digest
                w_lines[0] = json.dumps(hdr, sort_keys=True, separators=(",", ":"))
                cfg_p.inflight_log_path.write_text("\n".join(w_lines) + "\n", encoding="utf-8")

                # Direct recover on seq 1 refuses (and NOT with the legacy message!).
                lp_bad = self.dl.HardStopDispatchLedger(cfg_p)
                try:
                    with self.assertRaises(self.dl.LedgerDamagedError) as cm_dir:
                        lp_bad.recover()
                    self.assertNotIn("older version", str(cm_dir.exception).lower())
                finally:
                    lp_bad.close()

                # External prior seq 1 read by seq 2 in a fresh reg-p2 dir MUST also refuse via _validate_wal_entry!
                cfg_s2 = self._cfg(
                    root_sub=f"bad-hdr-{label}",
                    registration_id="reg-p2",
                    authorization_seq=2,
                    limit_total=2_000,
                    prior_authorizations=(
                        self.dl.PriorAuthorizationSpec(
                            authorization_seq=1,
                            dispatches_path=cfg_p.dispatches_path,
                            inflight_log_path=cfg_p.inflight_log_path,
                            part_names=("main",),
                            registration_id="reg-p1",
                        ),
                    ),
                )
                with self.assertRaisesRegex(self.dl.LedgerDamagedError, r"invalid limit_sha256 in WAL header"):
                    self.dl.HardStopDispatchLedger.initialize_new(cfg_s2)

        # 4) Dispatch row exists for authorization_seq=2 with NO header and NO open_seq (and NO WAL begin for seq 2):
        #    MUST refuse specifically via the dispatch-row branch of seq_has_traces ("without a recorded WAL limit_sha256")!
        cfg_donly1 = self._cfg(root_sub="dispatch-only-seq2", authorization_seq=1, limit_total=1_000)
        ldo1 = self.dl.HardStopDispatchLedger.initialize_new(cfg_donly1)
        ldo1.stop_dispatch(reason="done")
        ldo1.close()
        cfg_donly2 = dataclasses.replace(
            cfg_donly1,
            authorization_seq=2,
            limit_total_usd_micros=1_000,
            part_limits_usd_micros={"main": 1_000},
            prior_authorizations=(
                self.dl.PriorAuthorizationSpec(
                    authorization_seq=1,
                    dispatches_path=cfg_donly1.dispatches_path,
                    inflight_log_path=cfg_donly1.inflight_log_path,
                    part_names=("main",),
                    registration_id=cfg_donly1.registration_id,
                ),
            ),
        )
        forged_row = {
            "arm_run_id": "a" * 32,
            "attempt_no": 0,
            "request_seq": 0,
            "authorization_seq": 2,
            "part": "main",
            "settled_usd_micros": 100,
            "settled_by": "usage",
            "terminal_reason": "completed",
        }
        cfg_donly2.dispatches_path.write_text(
            json.dumps(forged_row, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        snap_donly = self._snapshot_tree(cfg_donly2.ledger_root)
        ldo2 = self.dl.HardStopDispatchLedger(cfg_donly2)
        try:
            with self.assertRaisesRegex(self.dl.LedgerDamagedError, r"without a recorded WAL limit_sha256"):
                ldo2.recover()
        finally:
            ldo2.close()
        self.assertEqual(self._snapshot_tree(cfg_donly2.ledger_root), snap_donly)

    def test_legacy_ledger_without_limit_sha256_clear_non_corruption_message_and_bytes_unchanged(
        self,
    ) -> None:
        """Whole-file pre-digest WALs report older-version + remediation hint (never new-reg-dir); mixed or malformed WALs report corruption without older-version, across all 3 entrypoints with zero byte changes."""

        def _assert_legacy_message(msg: str, cfg: Any) -> None:
            low = msg.lower()
            self.assertIn("older version", low)
            self.assertIn("not corrupted", low)
            self.assertIn("no in-place migration is provided", low)
            self.assertIn("this version cannot open it", low)
            self.assertIn("spend recorded in it still counts against its authorization", low)
            self.assertIn(self.dl._manual_remediation_hint(cfg), msg)
            self.assertNotIn("new registration directory", low)
            self.assertNotIn("mid-file corruption", low)

        def _assert_corrupted_not_legacy(msg: str) -> None:
            low = msg.lower()
            self.assertNotIn("older version", low)
            self.assertNotIn("not corrupted", low)
            self.assertNotIn("new registration directory", low)

        # 1) Single-line header-only whole-file legacy ledger (B-01 with registration_id):
        #    recover, resume_interrupted_init, and initialize_new all report older version + remediation hint.
        cfg_single = self._cfg(root_sub="legacy-single-hdr", authorization_seq=1, limit_total=1_000)
        ls = self.dl.HardStopDispatchLedger.initialize_new(cfg_single)
        ls.close()
        hdr_s = json.loads(cfg_single.inflight_log_path.read_text(encoding="utf-8").strip())
        del hdr_s["limit_sha256"]
        cfg_single.inflight_log_path.write_text(
            json.dumps(hdr_s, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8"
        )
        snap_single = self._snapshot_tree(cfg_single.ledger_root)

        lg_rec = self.dl.HardStopDispatchLedger(cfg_single)
        try:
            with self.assertRaises(self.dl.LedgerDamagedError) as cm_rec:
                lg_rec.recover()
            _assert_legacy_message(str(cm_rec.exception), cfg_single)
        finally:
            lg_rec.close()
        self.assertEqual(self._snapshot_tree(cfg_single.ledger_root), snap_single)

        with self.assertRaises(self.dl.LedgerDamagedError) as cm_res:
            self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg_single)
        _assert_legacy_message(str(cm_res.exception), cfg_single)
        self.assertEqual(self._snapshot_tree(cfg_single.ledger_root), snap_single)

        with self.assertRaises(self.dl.LedgerStateError) as cm_init:
            self.dl.HardStopDispatchLedger.initialize_new(cfg_single)
        _assert_legacy_message(str(cm_init.exception), cfg_single)
        self.assertEqual(self._snapshot_tree(cfg_single.ledger_root), snap_single)

        # 2) Multi-line, multi-seq whole-file legacy ledger: BOTH header AND seq-2 open_seq lack limit_sha256
        #    (with real spend in seq 1 and seq 2) -> all 3 entrypoints report older version + remediation hint.
        cfg_all1 = self._cfg(root_sub="legacy-all-multi-seq", authorization_seq=1, limit_total=1_000)
        la1 = self.dl.HardStopDispatchLedger.initialize_new(cfg_all1)
        ctx_a1 = _arm_ctx(self.mp, cluster_id="c-leg-a1", part="main", c_cap_usd_micros=5_000)
        da1 = la1.before_forward(self.mp.PreForwardContext(ctx_a1, 100))
        la1.after_settle(
            self.mp.PreForwardContext(ctx_a1, 100),
            da1.token,
            settled_usd_micros=100,
            settled_by="usage",
            terminal_reason="completed",
        )
        la1.stop_dispatch(reason="seq1_done")
        la1.close()
        cfg_all2 = dataclasses.replace(
            cfg_all1,
            authorization_seq=2,
            limit_total_usd_micros=1_000,
            part_limits_usd_micros={"main": 1_000},
            prior_authorizations=(
                self.dl.PriorAuthorizationSpec(
                    authorization_seq=1,
                    dispatches_path=cfg_all1.dispatches_path,
                    inflight_log_path=cfg_all1.inflight_log_path,
                    part_names=("main",),
                    registration_id=cfg_all1.registration_id,
                ),
            ),
        )
        la2 = self.dl.HardStopDispatchLedger(cfg_all2)
        la2.recover()
        ctx_a2 = _arm_ctx(self.mp, cluster_id="c-leg-a2", part="main", c_cap_usd_micros=5_000)
        da2 = la2.before_forward(self.mp.PreForwardContext(ctx_a2, 300))
        la2.after_settle(
            self.mp.PreForwardContext(ctx_a2, 300),
            da2.token,
            settled_usd_micros=300,
            settled_by="usage",
            terminal_reason="completed",
        )
        la2.close()
        orig_two_seq_lines = cfg_all2.inflight_log_path.read_text(encoding="utf-8").splitlines()
        all_legacy_lines = []
        for raw_ln in orig_two_seq_lines:
            obj = json.loads(raw_ln)
            if obj.get("op") in ("header", "open_seq"):
                obj.pop("limit_sha256", None)
            all_legacy_lines.append(json.dumps(obj, sort_keys=True, separators=(",", ":")))
        cfg_all2.inflight_log_path.write_text("\n".join(all_legacy_lines) + "\n", encoding="utf-8")
        snap_all2 = self._snapshot_tree(cfg_all2.ledger_root)

        la2_rec = self.dl.HardStopDispatchLedger(cfg_all2)
        try:
            with self.assertRaises(self.dl.LedgerDamagedError) as cm_a2:
                la2_rec.recover()
            _assert_legacy_message(str(cm_a2.exception), cfg_all2)
        finally:
            la2_rec.close()
        self.assertEqual(self._snapshot_tree(cfg_all2.ledger_root), snap_all2)

        with self.assertRaises(self.dl.LedgerDamagedError) as cm_a2_res:
            self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg_all1)
        _assert_legacy_message(str(cm_a2_res.exception), cfg_all1)
        with self.assertRaises(self.dl.LedgerStateError) as cm_a2_init:
            self.dl.HardStopDispatchLedger.initialize_new(cfg_all1)
        _assert_legacy_message(str(cm_a2_init.exception), cfg_all1)
        self.assertEqual(self._snapshot_tree(cfg_all2.ledger_root), snap_all2)

        # 3) Non-registration budget line (B-02, registration_id=None) whole-file legacy ledger:
        #    remediation hint must NOT tell operator to use a new registration directory and MUST include
        #    the B-02 no-registration_id hint across all 3 entrypoints.
        b02_root = self.root / "legacy-b02-no-reg"
        b02_dir = b02_root / "reports" / "budget" / "B-02"
        cfg_b02 = self.dl.HardStopConfig(
            budget_line="B-02",
            registration_id=None,
            authorization_seq=1,
            limit_total_usd_micros=1_000,
            part_limits_usd_micros={"a0b": 1_000},
            dispatches_path=b02_dir / "dispatches.jsonl",
            inflight_log_path=b02_dir / "inflight.jsonl",
            ledger_root=b02_root,
        )
        lb02 = self.dl.HardStopDispatchLedger.initialize_new(cfg_b02)
        lb02.close()
        hdr_b02 = json.loads(cfg_b02.inflight_log_path.read_text(encoding="utf-8").strip())
        del hdr_b02["limit_sha256"]
        cfg_b02.inflight_log_path.write_text(
            json.dumps(hdr_b02, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8"
        )
        snap_b02 = self._snapshot_tree(b02_root)

        lb02_rec = self.dl.HardStopDispatchLedger(cfg_b02)
        try:
            with self.assertRaises(self.dl.LedgerDamagedError) as cm_b02:
                lb02_rec.recover()
            _assert_legacy_message(str(cm_b02.exception), cfg_b02)
            self.assertIn("no registration_id", str(cm_b02.exception))
        finally:
            lb02_rec.close()
        with self.assertRaises(self.dl.LedgerDamagedError) as cm_b02_res:
            self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg_b02)
        _assert_legacy_message(str(cm_b02_res.exception), cfg_b02)
        with self.assertRaises(self.dl.LedgerStateError) as cm_b02_init:
            self.dl.HardStopDispatchLedger.initialize_new(cfg_b02)
        _assert_legacy_message(str(cm_b02_init.exception), cfg_b02)
        self.assertEqual(self._snapshot_tree(b02_root), snap_b02)

        # 4) Mixed case A: header HAS limit_sha256 (seq 1 spent 100, seq 2 spent 300),
        #    ONLY seq-2 open_seq lacks limit_sha256 -> MUST report CORRUPTED naming the missing line,
        #    NEVER "older version", across recover, resume_interrupted_init, and initialize_new!
        mixed_a_lines = []
        open_seq_line_no = -1
        for idx, raw_ln in enumerate(orig_two_seq_lines, 1):
            obj = json.loads(raw_ln)
            if obj.get("op") == "open_seq":
                obj.pop("limit_sha256", None)
                open_seq_line_no = idx
            mixed_a_lines.append(json.dumps(obj, sort_keys=True, separators=(",", ":")))
        self.assertGreater(open_seq_line_no, 1)
        cfg_all2.inflight_log_path.write_text("\n".join(mixed_a_lines) + "\n", encoding="utf-8")
        snap_ma = self._snapshot_tree(cfg_all2.ledger_root)

        lma_rec = self.dl.HardStopDispatchLedger(cfg_all2)
        try:
            with self.assertRaises(self.dl.LedgerDamagedError) as cm_ma:
                lma_rec.recover()
            _assert_corrupted_not_legacy(str(cm_ma.exception))
            self.assertIn(f"inflight.jsonl:{open_seq_line_no}", str(cm_ma.exception))
            self.assertIn("missing limit_sha256", str(cm_ma.exception))
        finally:
            lma_rec.close()
        with self.assertRaises(self.dl.LedgerDamagedError) as cm_ma_res:
            self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg_all1)
        _assert_corrupted_not_legacy(str(cm_ma_res.exception))
        with self.assertRaises(self.dl.LedgerStateError) as cm_ma_init:
            self.dl.HardStopDispatchLedger.initialize_new(cfg_all1)
        _assert_corrupted_not_legacy(str(cm_ma_init.exception))
        self.assertEqual(self._snapshot_tree(cfg_all2.ledger_root), snap_ma)

        # 5) Mixed case B (reverse): header LACKS limit_sha256, seq-2 open_seq HAS limit_sha256 ->
        #    whole-file scan MUST NOT stop at line 1; MUST report CORRUPTED naming line 1,
        #    NEVER "older version", across all 3 entrypoints!
        mixed_b_lines = []
        for idx, raw_ln in enumerate(orig_two_seq_lines, 1):
            obj = json.loads(raw_ln)
            if obj.get("op") == "header":
                obj.pop("limit_sha256", None)
            mixed_b_lines.append(json.dumps(obj, sort_keys=True, separators=(",", ":")))
        cfg_all2.inflight_log_path.write_text("\n".join(mixed_b_lines) + "\n", encoding="utf-8")
        snap_mb = self._snapshot_tree(cfg_all2.ledger_root)

        lmb_rec = self.dl.HardStopDispatchLedger(cfg_all2)
        try:
            with self.assertRaises(self.dl.LedgerDamagedError) as cm_mb:
                lmb_rec.recover()
            _assert_corrupted_not_legacy(str(cm_mb.exception))
            self.assertIn("inflight.jsonl:1", str(cm_mb.exception))
            self.assertIn("missing limit_sha256", str(cm_mb.exception))
        finally:
            lmb_rec.close()
        with self.assertRaises(self.dl.LedgerDamagedError) as cm_mb_res:
            self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg_all1)
        _assert_corrupted_not_legacy(str(cm_mb_res.exception))
        with self.assertRaises(self.dl.LedgerStateError) as cm_mb_init:
            self.dl.HardStopDispatchLedger.initialize_new(cfg_all1)
        _assert_corrupted_not_legacy(str(cm_mb_init.exception))
        self.assertEqual(self._snapshot_tree(cfg_all2.ledger_root), snap_mb)

        # 6) Malformed limit_sha256 value (NOT missing key) on open_seq -> CORRUPTED, NEVER "older version",
        #    even when header lacks limit_sha256!
        for case_label, strip_hdr in (("header_valid_open_seq_malformed", False), ("header_missing_open_seq_malformed", True)):
            with self.subTest(malformed_case=case_label):
                bad_val_lines = []
                for raw_ln in orig_two_seq_lines:
                    obj = json.loads(raw_ln)
                    if obj.get("op") == "header" and strip_hdr:
                        obj.pop("limit_sha256", None)
                    if obj.get("op") == "open_seq":
                        obj["limit_sha256"] = "z" * 64
                    bad_val_lines.append(json.dumps(obj, sort_keys=True, separators=(",", ":")))
                cfg_all2.inflight_log_path.write_text("\n".join(bad_val_lines) + "\n", encoding="utf-8")
                snap_bv = self._snapshot_tree(cfg_all2.ledger_root)
                lbv = self.dl.HardStopDispatchLedger(cfg_all2)
                try:
                    with self.assertRaises(self.dl.LedgerDamagedError) as cm_bv:
                        lbv.recover()
                    _assert_corrupted_not_legacy(str(cm_bv.exception))
                    self.assertIn("invalid limit_sha256", str(cm_bv.exception))
                finally:
                    lbv.close()
                with self.assertRaises(self.dl.LedgerDamagedError) as cm_bv_res:
                    self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg_all1)
                _assert_corrupted_not_legacy(str(cm_bv_res.exception))
                with self.assertRaises(self.dl.LedgerStateError) as cm_bv_init:
                    self.dl.HardStopDispatchLedger.initialize_new(cfg_all1)
                _assert_corrupted_not_legacy(str(cm_bv_init.exception))
                self.assertEqual(self._snapshot_tree(cfg_all2.ledger_root), snap_bv)

        # 7) Legacy detection MUST scan past line 1:
        #    line 1 is an intact non-header WAL entry (stopped), line 2 is an open_seq lacking limit_sha256 ->
        #    every header/open_seq in the file lacks limit_sha256, so all 3 entrypoints detect legacy past line 1.
        cfg_past1 = self._cfg(root_sub="legacy-scan-past-line1", authorization_seq=1, limit_total=1_000)
        lp1 = self.dl.HardStopDispatchLedger.initialize_new(cfg_past1)
        lp1.close()
        line1_intact = json.dumps(
            {"op": "stopped", "budget_line": "B-01", "authorization_seq": 1, "reason": "done"},
            sort_keys=True,
            separators=(",", ":"),
        )
        line2_legacy_open = json.dumps(
            {"op": "open_seq", "budget_line": "B-01", "authorization_seq": 2},
            sort_keys=True,
            separators=(",", ":"),
        )
        cfg_past1.inflight_log_path.write_text(
            line1_intact + "\n" + line2_legacy_open + "\n", encoding="utf-8"
        )
        snap_p1 = self._snapshot_tree(cfg_past1.ledger_root)

        lp1_rec = self.dl.HardStopDispatchLedger(cfg_past1)
        try:
            with self.assertRaises(self.dl.LedgerDamagedError) as cm_p1:
                lp1_rec.recover()
            _assert_legacy_message(str(cm_p1.exception), cfg_past1)
        finally:
            lp1_rec.close()
        with self.assertRaises(self.dl.LedgerDamagedError) as cm_p1_res:
            self.dl.HardStopDispatchLedger.resume_interrupted_init(cfg_past1)
        _assert_legacy_message(str(cm_p1_res.exception), cfg_past1)
        with self.assertRaises(self.dl.LedgerStateError) as cm_p1_init:
            self.dl.HardStopDispatchLedger.initialize_new(cfg_past1)
        _assert_legacy_message(str(cm_p1_init.exception), cfg_past1)
        self.assertEqual(self._snapshot_tree(cfg_past1.ledger_root), snap_p1)


if __name__ == "__main__":
    unittest.main()
