"""Tests for three-tier spend hard stops and crash-safe dispatch persistence.

Consumes n9 conformance vectors:
  - vectors/metering.json (hard_stop)
  - vectors/arm-run-id.json
  - vectors/call-unit-id.json
  - vectors/call-unit-outcome.json
  - vectors/dispatch-prior.json (cases and integrity_cases)

Exercises live loopback MeteringProxyServer with HardStopDispatchLedger over
local fake servers only (zero paid calls), including concurrent inflight
reservation, crash recovery backfill, stop_dispatch inflight settlement,
corrupted/missing record fail-closed behavior, and smoke per-call ceiling.

Covers plan2:P0-5, plan2:B-01, plan2:G0-03, plan2:D-79, plan2:D-105,
plan2:D-116, plan2:D-121, plan2:RV-101, and plan2:LC-02a.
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

    def test_call_unit_id_vectors(self) -> None:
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

    def _post(
        self,
        proxy: Any,
        raw_body: bytes,
        *,
        arm_run_id: str,
        part: str | None = "main",
        attempt_no: int = 0,
    ) -> tuple[int, dict[str, Any]]:
        conn = http.client.HTTPConnection(proxy.bind_host, proxy.port, timeout=10)
        try:
            headers = {
                "Content-Type": "application/json",
                "X-RSIA-Arm-Run-Id": arm_run_id,
                "X-RSIA-Attempt-No": str(attempt_no),
            }
            if part is not None:
                headers["X-RSIA-Part"] = part
            conn.request("POST", "/v1/messages", body=raw_body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8"))
        finally:
            conn.close()

    def _make_ledger(
        self,
        *,
        limit_total: int = 10_000_000,
        part_limits: dict[str, int] | None = None,
        c_cap: int | None = None,
        authorization_seq: int = 1,
        smoke_per_call_ceiling: int = 5_000_000,
        dispatches_path: Path | None = None,
        inflight_path: Path | None = None,
        auto_recover: bool = True,
    ) -> Any:
        d_path = dispatches_path or (self.root / "reports" / "dispatches.jsonl")
        i_path = inflight_path or (self.root / "state" / "inflight.jsonl")
        cfg = self.dl.HardStopConfig(
            authorization_seq=authorization_seq,
            limit_total_usd_micros=limit_total,
            part_limits_usd_micros=part_limits if part_limits is not None else {"main": limit_total},
            c_cap_usd_micros=c_cap,
            smoke_per_call_ceiling_usd_micros=smoke_per_call_ceiling,
            dispatches_path=d_path,
            inflight_log_path=i_path,
        )
        ledger = self.dl.HardStopDispatchLedger(cfg)
        if auto_recover:
            ledger.recover()
        return ledger

    def _start_proxy(self, upstream: _FakeUpstream, ledger: Any, *, margin_bytes: int = 0) -> Any:
        cfg = self.mp.MeteringProxyConfig(
            model_endpoint=f"{upstream.base_url}/v1/messages",
            network_allowlist=(f"127.0.0.1:{upstream.port}",),
            prices=self.prices,
            profile_max_output_tokens=1_000,
            margin_bytes=margin_bytes,
            dispatch_gate=ledger,
        )
        proxy = self.mp.MeteringProxyServer(cfg)
        proxy.start()
        self.addCleanup(proxy.close)
        return proxy

    def test_layer3_arm_cap_stops_at_c_cap_excludes_reserve_and_other_arm_continues(
        self,
    ) -> None:
        # First call on arm A returns usage_incomplete (settled by reserve -> 0 layer3 credit).
        # Second call returns actual cost == c_cap (10_000 micros).
        # Third call on arm A must be refused with 429 truncated_cost_cap and write NO row.
        # Arm B still dispatches normally.
        calls = 0

        def handler(h: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                _send_json(h, 200, {"usage": {"input_tokens": 5}})  # missing output_tokens
            else:
                # 5_000 input * 2e6 / 1e6 = 10_000 micros
                _send_json(h, 200, {"usage": {"input_tokens": 5_000, "output_tokens": 0}})

        up = _FakeUpstream(handler)
        self.addCleanup(up.close)
        ledger = self._make_ledger(limit_total=5_000_000, part_limits={"main": 5_000_000}, c_cap=10_000)
        proxy = self._start_proxy(up, ledger, margin_bytes=100)

        arm_a = "a" * 32
        arm_b = "b" * 32
        # Body with max_tokens=2000 -> u = ceil((19+100)*4e6 + 2000*10e6) / 1e6 = 20_476 > c_cap (10_000)!
        # Even though u > c_cap, Layer 3 never includes u or reserve, so call 1 and call 2 both pass!
        body = b'{"max_tokens":2000}'
        s1, _ = self._post(proxy, body, arm_run_id=arm_a, part="main")
        self.assertEqual(s1, 200)
        self.assertEqual(ledger.usage_reported_settled_for_arm(arm_a), 0)

        s2, _ = self._post(proxy, body, arm_run_id=arm_a, part="main")
        self.assertEqual(s2, 200)
        self.assertEqual(ledger.usage_reported_settled_for_arm(arm_a), 10_000)

        # Call 3 on arm_a: usage_reported_settled == c_cap (10_000) -> Layer 3 429, NO row written.
        s3, b3 = self._post(proxy, body, arm_run_id=arm_a, part="main")
        self.assertEqual(s3, 429)
        self.assertEqual(b3["layers_hit"], [3])
        self.assertEqual(proxy.arm_state(arm_a).truncation_reason, "truncated_cost_cap")
        self.assertEqual(proxy.arm_state(arm_a).y_forced, 0)

        # Arm B still proceeds (Layer 3 is per-arm; runner continues next arm run).
        s4, _ = self._post(proxy, body, arm_run_id=arm_b, part="main")
        self.assertEqual(s4, 200)

        self.assertEqual(len(up.requests), 3)
        rows = self.dl.load_dispatch_rows(ledger.config.dispatches_path)
        self.assertEqual(len(rows), 3)
        self.assertEqual(
            [(r["arm_run_id"], r["request_seq"], r["settled_by"], r["terminal_reason"]) for r in rows],
            [
                (arm_a, 0, "reserve", "usage_incomplete"),
                (arm_a, 1, "usage", "completed"),
                (arm_b, 0, "usage", "completed"),
            ],
        )

    def test_layer1_and_layer2_hard_stops_refuse_429_and_write_no_row(self) -> None:
        up = _FakeUpstream(
            lambda h, r: _send_json(h, 200, {"usage": {"input_tokens": 500, "output_tokens": 0}})
        )
        self.addCleanup(up.close)
        # u for '{"max_tokens":10}' (17 bytes, margin 0) = ceil((17*4e6 + 10*10e6)/1e6) = 168 micros
        # actual = 500 * 2e6 / 1e6 = 1000 micros
        # Part pilot limit = 1_100 -> 1st call fits (168 <= 1100), settles at 1000.
        # 2nd call on pilot: 1000 + 168 = 1168 > 1100 -> Layer 2 refuses!
        ledger = self._make_ledger(
            limit_total=2_150,
            part_limits={"pilot": 1_100, "main": 2_000},
        )
        proxy = self._start_proxy(up, ledger, margin_bytes=0)

        arm1 = "1" * 32
        self.assertEqual(self._post(proxy, b'{"max_tokens":10}', arm_run_id=arm1, part="pilot")[0], 200)
        s2, b2 = self._post(proxy, b'{"max_tokens":10}', arm_run_id=arm1, part="pilot")
        self.assertEqual(s2, 429)
        self.assertEqual(b2["layers_hit"], [2])
        self.assertEqual(b2["error"], "budget_stopped")

        # Main part still has room for 1 call: total 1000 + 168 = 1168 <= 2150 -> settles at 1000 (total 2000).
        arm2 = "2" * 32
        self.assertEqual(self._post(proxy, b'{"max_tokens":10}', arm_run_id=arm2, part="main")[0], 200)
        # Next main call: total 2000 + 168 = 2168 > 2150 -> Layer 1 refuses!
        s4, b4 = self._post(proxy, b'{"max_tokens":10}', arm_run_id=arm2, part="main")
        self.assertEqual(s4, 429)
        self.assertEqual(b4["layers_hit"], [1])
        self.assertEqual(b4["error"], "budget_stopped")

        # Only the 2 dispatched calls wrote rows; neither 429 wrote a row or consumed request_seq.
        rows = self.dl.load_dispatch_rows(ledger.config.dispatches_path)
        self.assertEqual(len(rows), 2)
        self.assertEqual([r["request_seq"] for r in rows], [0, 0])

    def test_smoke_per_call_ceiling_refuses_above_five_dollars_and_call_unit_bypasses_layer3(
        self,
    ) -> None:
        up = _FakeUpstream(
            lambda h, r: _send_json(h, 200, {"usage": {"input_tokens": 100_000, "output_tokens": 0}})
        )
        self.addCleanup(up.close)
        ledger = self._make_ledger(
            limit_total=15_000_000,
            part_limits={"smoke": 15_000_000},
            c_cap=1,  # tiny c_cap must NOT block cu- call units!
            smoke_per_call_ceiling=5_000_000,
        )
        proxy = self._start_proxy(up, ledger, margin_bytes=0)

        cu_id = self.dl.derive_call_unit_id("B-01", "g0-test", "smoke", "smoke-1", 0)
        # max_tokens=500_001 -> u > 5_000_000 micros ($5) -> refused 429!
        s_over, b_over = self._post(
            proxy, b'{"max_tokens":500001}', arm_run_id=cu_id, part="smoke"
        )
        self.assertEqual(s_over, 429)
        self.assertEqual(b_over["error"], "smoke_per_call_ceiling")
        self.assertEqual(len(up.requests), 0)

        # Two calls under $5 on cu_id both succeed even though actual (200_000) >= c_cap (1)!
        self.assertEqual(
            self._post(proxy, b'{"max_tokens":10}', arm_run_id=cu_id, part="smoke")[0], 200
        )
        self.assertEqual(
            self._post(proxy, b'{"max_tokens":10}', arm_run_id=cu_id, part="smoke")[0], 200
        )
        rows = self.dl.load_dispatch_rows(ledger.config.dispatches_path)
        self.assertEqual([r["request_seq"] for r in rows], [0, 1])

    def test_concurrent_inflight_reservation_blocks_second_call_until_settled(self) -> None:
        entered = threading.Event()
        release = threading.Event()

        def slow_handler(h: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            entered.set()
            release.wait(timeout=5)
            _send_json(h, 200, {"usage": {"input_tokens": 10, "output_tokens": 0}})

        up = _FakeUpstream(slow_handler)
        self.addCleanup(up.close)
        # Body '{"max_tokens":100}' (18B, margin 0) -> u = ceil((18*4e6 + 100*10e6)/1e6) = 1_072 micros.
        # Limit = 1_500 -> 1st inflight reserves 1_072; 2nd concurrent call needs 1_072+1_072 = 2_144 > 1_500 -> 429!
        ledger = self._make_ledger(limit_total=1_500, part_limits={"main": 1_500})
        proxy = self._start_proxy(up, ledger, margin_bytes=0)

        arm_a = "c" * 32
        arm_b = "d" * 32
        first_result: list[int] = []

        def run_first() -> None:
            st, _ = self._post(proxy, b'{"max_tokens":100}', arm_run_id=arm_a, part="main")
            first_result.append(st)

        t = threading.Thread(target=run_first)
        t.start()
        self.assertTrue(entered.wait(timeout=5))

        # While request 1 is inflight, request 2 exceeds limit via inflight_u!
        s2, b2 = self._post(proxy, b'{"max_tokens":100}', arm_run_id=arm_b, part="main")
        self.assertEqual(s2, 429)
        self.assertEqual(b2["layers_hit"], [1, 2])

        # Also cannot call prior_sum while inflight requests exist.
        with self.assertRaises(self.dl.LedgerStateError):
            ledger.prior_sum()

        release.set()
        t.join(timeout=5)
        self.assertEqual(first_result, [200])

        # Stop dispatch, then prior_sum succeeds and matches settled usage (20 micros).
        ledger.stop_dispatch()
        self.assertEqual(
            ledger.prior_sum(),
            {"prior_settled_usd_micros": 20, "prior_open_reserve_usd_micros": 0},
        )

    def test_crash_recovery_backfills_unsettled_wal_as_reserve_and_blocks_before_recover(
        self,
    ) -> None:
        d_path = self.root / "reports" / "dispatches.jsonl"
        i_path = self.root / "state" / "inflight.jsonl"

        # Phase 1: simulate a crash right after pre-forward WAL persistence, before settlement.
        ledger1 = self._make_ledger(
            limit_total=10_000,
            part_limits={"main": 10_000},
            dispatches_path=d_path,
            inflight_path=i_path,
        )
        ctx = self.mp.PreForwardContext(
            arm_run_id="e" * 32, attempt_no=0, part="main", reserve_u=4_321, is_canary=False
        )
        dec = ledger1.before_forward(ctx)
        self.assertTrue(dec.allowed)
        # Crash happens here: ledger1 never calls after_settle!

        # Phase 2: restart a fresh ledger on the same files without calling recover().
        ledger2 = self._make_ledger(
            limit_total=10_000,
            part_limits={"main": 10_000},
            dispatches_path=d_path,
            inflight_path=i_path,
            auto_recover=False,
        )
        # Before backfill_done: dispatch refused AND prior_sum refused!
        refused = ledger2.before_forward(ctx)
        self.assertFalse(refused.allowed)
        self.assertEqual(refused.reason, "backfill_incomplete")
        with self.assertRaises(self.dl.LedgerStateError):
            ledger2.prior_sum()

        # Run recovery: orphaned WAL entry is backfilled as reserve / no_response!
        backfilled = ledger2.recover()
        self.assertEqual(len(backfilled), 1)
        self.assertEqual(backfilled[0]["settled_usd_micros"], 4_321)
        self.assertEqual(backfilled[0]["settled_by"], "reserve")
        self.assertEqual(backfilled[0]["terminal_reason"], "no_response")
        self.assertEqual(backfilled[0]["request_seq"], 0)

        # Remaining budget is now 10_000 - 4_321 = 5_679, so a 5_680 request is refused!
        over = ledger2.before_forward(
            self.mp.PreForwardContext(
                arm_run_id="e" * 32, attempt_no=0, part="main", reserve_u=5_680, is_canary=False
            )
        )
        self.assertFalse(over.allowed)
        self.assertEqual(over.layers_hit, (1, 2))

        # A 5_679 request gets request_seq=1 (contiguous after backfilled seq=0).
        ok = ledger2.before_forward(
            self.mp.PreForwardContext(
                arm_run_id="e" * 32, attempt_no=0, part="main", reserve_u=5_679, is_canary=False
            )
        )
        self.assertTrue(ok.allowed)
        ledger2.after_settle(
            self.mp.PreForwardContext(
                arm_run_id="e" * 32, attempt_no=0, part="main", reserve_u=5_679, is_canary=False
            ),
            ok.token,
            settled_usd_micros=100,
            settled_by="usage",
            terminal_reason="completed",
        )
        ledger2.stop_dispatch()
        self.assertEqual(
            ledger2.prior_sum(),
            {"prior_settled_usd_micros": 100, "prior_open_reserve_usd_micros": 4_321},
        )
        # Re-recovering a third time is idempotent and writes zero duplicate rows.
        ledger3 = self._make_ledger(
            limit_total=10_000,
            part_limits={"main": 10_000},
            dispatches_path=d_path,
            inflight_path=i_path,
            auto_recover=False,
        )
        self.assertEqual(ledger3.recover(), [])
        self.assertEqual(len(self.dl.load_dispatch_rows(d_path)), 2)

    def test_stop_dispatch_settles_inflight_as_reserve_and_ignores_late_response(self) -> None:
        ledger = self._make_ledger(limit_total=10_000, part_limits={"main": 10_000})
        ctx = self.mp.PreForwardContext(
            arm_run_id="f" * 32, attempt_no=0, part="main", reserve_u=777, is_canary=False
        )
        dec = ledger.before_forward(ctx)
        self.assertTrue(dec.allowed)

        # Stop while request is inflight -> immediately settled as reserve/no_response.
        settled_rows = ledger.stop_dispatch()
        self.assertEqual(len(settled_rows), 1)
        self.assertEqual(settled_rows[0]["settled_by"], "reserve")
        self.assertEqual(settled_rows[0]["terminal_reason"], "no_response")
        self.assertEqual(settled_rows[0]["settled_usd_micros"], 777)

        # Late response arriving after stop_dispatch must NOT duplicate or overwrite row.
        ledger.after_settle(
            ctx,
            dec.token,
            settled_usd_micros=12,
            settled_by="usage",
            terminal_reason="completed",
        )
        rows = self.dl.load_dispatch_rows(ledger.config.dispatches_path)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["settled_usd_micros"], 777)

        # Further dispatches are refused after stop_dispatch.
        after = ledger.before_forward(ctx)
        self.assertFalse(after.allowed)
        self.assertEqual(after.http_status, 429)
        self.assertEqual(
            ledger.prior_sum(),
            {"prior_settled_usd_micros": 0, "prior_open_reserve_usd_micros": 777},
        )

    def test_damaged_or_missing_dispatch_records_fail_closed_and_stop_authorization(
        self,
    ) -> None:
        d_path = self.root / "reports" / "dispatches.jsonl"
        i_path = self.root / "state" / "inflight.jsonl"
        d_path.parent.mkdir(parents=True, exist_ok=True)
        d_path.write_text('{"arm_run_id":"broken"\n', encoding="utf-8")

        ledger = self._make_ledger(
            limit_total=10_000,
            part_limits={"main": 10_000},
            dispatches_path=d_path,
            inflight_path=i_path,
            auto_recover=False,
        )
        with self.assertRaises(self.dl.LedgerDamagedError):
            ledger.recover()
        self.assertTrue(ledger.damaged)
        self.assertTrue(ledger.stopped)
        ctx = self.mp.PreForwardContext(
            arm_run_id="9" * 32, attempt_no=0, part="main", reserve_u=1, is_canary=False
        )
        self.assertFalse(ledger.before_forward(ctx).allowed)
        with self.assertRaises(self.dl.LedgerStateError):
            ledger.prior_sum()

        # Missing dispatches.jsonl when inflight WAL already exists -> fail closed!
        d_path2 = self.root / "reports2" / "dispatches.jsonl"
        i_path2 = self.root / "state2" / "inflight.jsonl"
        i_path2.parent.mkdir(parents=True, exist_ok=True)
        i_path2.write_text(
            json.dumps(
                {
                    "op": "begin",
                    "request_id": "req-1",
                    "arm_run_id": "9" * 32,
                    "attempt_no": 0,
                    "request_seq": 0,
                    "authorization_seq": 1,
                    "part": "main",
                    "u": 100,
                }
            )
            + "\n",
            encoding="utf-8",
        )
        ledger2 = self._make_ledger(
            limit_total=10_000,
            part_limits={"main": 10_000},
            dispatches_path=d_path2,
            inflight_path=i_path2,
            auto_recover=False,
        )
        with self.assertRaises(self.dl.LedgerDamagedError):
            ledger2.recover()
        self.assertTrue(ledger2.damaged)

    def test_rejects_bad_arm_id_part_mismatch_and_attempt_no_change(self) -> None:
        ledger = self._make_ledger(limit_total=10_000, part_limits={"pilot": 10_000})
        # Bad arm_run_id
        d1 = ledger.before_forward(
            self.mp.PreForwardContext("not-hex", 0, "pilot", 10, False)
        )
        self.assertFalse(d1.allowed)
        self.assertEqual(d1.http_status, 400)

        # Part not in authorization
        d2 = ledger.before_forward(
            self.mp.PreForwardContext("a" * 32, 0, "main", 10, False)
        )
        self.assertFalse(d2.allowed)
        self.assertEqual(d2.http_status, 400)

        # Null part on partitioned authorization
        d3 = ledger.before_forward(
            self.mp.PreForwardContext("a" * 32, 0, None, 10, False)
        )
        self.assertFalse(d3.allowed)
        self.assertEqual(d3.http_status, 400)

        # Establish attempt_no=0 for arm, then reject attempt_no=1 on same arm_run_id.
        ok = ledger.before_forward(
            self.mp.PreForwardContext("a" * 32, 0, "pilot", 10, False)
        )
        self.assertTrue(ok.allowed)
        ledger.after_settle(
            self.mp.PreForwardContext("a" * 32, 0, "pilot", 10, False),
            ok.token,
            settled_usd_micros=5,
            settled_by="usage",
            terminal_reason="completed",
        )
        bad_att = ledger.before_forward(
            self.mp.PreForwardContext("a" * 32, 1, "pilot", 10, False)
        )
        self.assertFalse(bad_att.allowed)
        self.assertEqual(bad_att.http_status, 400)

    def test_reauthorization_seq2_counts_only_seq2_for_layers_1_2_and_all_seqs_for_layer3(
        self,
    ) -> None:
        d_path = self.root / "reports" / "dispatches.jsonl"
        i_path = self.root / "state" / "inflight.jsonl"
        d_path.parent.mkdir(parents=True, exist_ok=True)
        arm = "7" * 32
        # Seq 1 already spent 500 usage on arm (part main).
        prior_row = {
            "arm_run_id": arm,
            "attempt_no": 0,
            "request_seq": 0,
            "authorization_seq": 1,
            "part": "main",
            "settled_usd_micros": 500,
            "settled_by": "usage",
            "terminal_reason": "completed",
        }
        d_path.write_text(json.dumps(prior_row, sort_keys=True) + "\n", encoding="utf-8")

        # Seq 2 has remaining limit 400, c_cap = 600.
        # Because Layer 1/2 count only seq 2, a 300-micro reserve fits (300 <= 400).
        # Because Layer 3 counts all usage for `arm`, 500 < 600 fits once, then settling 100 hits 600 -> next refused!
        ledger = self._make_ledger(
            authorization_seq=2,
            limit_total=400,
            part_limits={"main": 400},
            c_cap=600,
            dispatches_path=d_path,
            inflight_path=i_path,
        )
        ctx = self.mp.PreForwardContext(arm, 0, "main", 300, False)
        dec = ledger.before_forward(ctx)
        self.assertTrue(dec.allowed)
        ledger.after_settle(
            ctx, dec.token, settled_usd_micros=100, settled_by="usage", terminal_reason="completed"
        )

        # Next request on same arm hits Layer 3 (500 + 100 == 600 >= c_cap).
        dec2 = ledger.before_forward(self.mp.PreForwardContext(arm, 0, "main", 50, False))
        self.assertFalse(dec2.allowed)
        self.assertEqual(dec2.layers_hit, (3,))

        rows = self.dl.load_dispatch_rows(d_path)
        self.assertEqual([r["request_seq"] for r in rows], [0, 1])
        self.assertEqual([r["authorization_seq"] for r in rows], [1, 2])

    def test_http_error_and_upstream_disconnect_write_exact_terminal_rows(self) -> None:
        calls = 0

        def handler(h: BaseHTTPRequestHandler, _rec: dict[str, Any]) -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                _send_json(h, 529, {"error": "overloaded"})
            else:
                # Drop connection before sending any HTTP status line.
                h.close_connection = True
                h.connection.close()

        up = _FakeUpstream(handler)
        self.addCleanup(up.close)
        ledger = self._make_ledger(limit_total=50_000, part_limits={"main": 50_000}, c_cap=100)
        proxy = self._start_proxy(up, ledger, margin_bytes=10)
        arm = "8" * 32
        body = b'{"max_tokens":50}'
        expected_u = self.mp.compute_general_reserve(self.prices, len(body), 50, 1_000, margin_bytes=10)

        s1, _ = self._post(proxy, body, arm_run_id=arm, part="main")
        self.assertEqual(s1, 529)
        s2, _ = self._post(proxy, body, arm_run_id=arm, part="main")
        self.assertEqual(s2, 502)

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
        # Neither http_error nor reserve-settled no_response adds to Layer 3 usage!
        self.assertEqual(ledger.usage_reported_settled_for_arm(arm), 0)

    def test_unpartitioned_authorization_writes_null_part_and_refuses_named_part(self) -> None:
        up = _FakeUpstream(
            lambda h, r: _send_json(h, 200, {"usage": {"input_tokens": 25, "output_tokens": 5}})
        )
        self.addCleanup(up.close)
        ledger = self._make_ledger(limit_total=10_000, part_limits={})
        proxy = self._start_proxy(up, ledger, margin_bytes=0)

        arm = "6" * 32
        self.assertEqual(
            self._post(proxy, b'{"max_tokens":10}', arm_run_id=arm, part="main")[0], 400
        )
        self.assertEqual(
            self._post(proxy, b'{"max_tokens":10}', arm_run_id=arm, part=None)[0], 200
        )
        rows = self.dl.load_dispatch_rows(ledger.config.dispatches_path)
        self.assertEqual(len(rows), 1)
        self.assertIn("part", rows[0])
        self.assertIsNone(rows[0]["part"])

        # Re-open and recover on unpartitioned ledger succeeds.
        reloaded = self._make_ledger(
            limit_total=10_000,
            part_limits={},
            dispatches_path=ledger.config.dispatches_path,
            inflight_path=ledger.config.inflight_log_path,
            auto_recover=False,
        )
        self.assertEqual(reloaded.recover(), [])

    def test_symlink_truncated_wal_and_duplicate_wal_begin_fail_closed(self) -> None:
        # Symlink dispatches.jsonl refused.
        real_d = self.root / "real_dispatches.jsonl"
        real_d.write_text("", encoding="utf-8")
        link_d = self.root / "link_dispatches.jsonl"
        os.symlink(real_d, link_d)
        ledger = self._make_ledger(
            limit_total=10_000,
            part_limits={"main": 10_000},
            dispatches_path=link_d,
            inflight_path=self.root / "s1" / "inflight.jsonl",
            auto_recover=False,
        )
        with self.assertRaises(self.dl.LedgerDamagedError):
            ledger.recover()

        # Truncated WAL without trailing newline refused.
        d2 = self.root / "d2" / "dispatches.jsonl"
        i2 = self.root / "d2" / "inflight.jsonl"
        d2.parent.mkdir(parents=True, exist_ok=True)
        d2.write_text("", encoding="utf-8")
        i2.write_text('{"op":"begin","request_id":"r1"}', encoding="utf-8")
        ledger2 = self._make_ledger(
            limit_total=10_000,
            part_limits={"main": 10_000},
            dispatches_path=d2,
            inflight_path=i2,
            auto_recover=False,
        )
        with self.assertRaises(self.dl.LedgerDamagedError):
            ledger2.recover()

        # Duplicate request_id in WAL refused without mutating dispatches.jsonl.
        d3 = self.root / "d3" / "dispatches.jsonl"
        i3 = self.root / "d3" / "inflight.jsonl"
        d3.parent.mkdir(parents=True, exist_ok=True)
        d3.write_text("", encoding="utf-8")
        dup_entry = {
            "op": "begin",
            "request_id": "dup-id",
            "arm_run_id": "5" * 32,
            "attempt_no": 0,
            "request_seq": 0,
            "authorization_seq": 1,
            "part": "main",
            "u": 10,
        }
        i3.write_text(json.dumps(dup_entry) + "\n" + json.dumps(dup_entry) + "\n", encoding="utf-8")
        ledger3 = self._make_ledger(
            limit_total=10_000,
            part_limits={"main": 10_000},
            dispatches_path=d3,
            inflight_path=i3,
            auto_recover=False,
        )
        with self.assertRaises(self.dl.LedgerDamagedError):
            ledger3.recover()
        self.assertEqual(d3.read_bytes(), b"")

    def test_persisted_dispatches_pass_budget_validator_row_and_integrity_checks(self) -> None:
        vba = _load_module(
            "rsia_budget_validator_ro",
            ROOT / "scripts" / "validate_budget_authorization.py",
        )
        up = _FakeUpstream(
            lambda h, r: _send_json(h, 200, {"usage": {"input_tokens": 50, "output_tokens": 20}})
        )
        self.addCleanup(up.close)
        ledger = self._make_ledger(
            limit_total=50_000, part_limits={"pilot": 25_000, "main": 25_000}
        )
        proxy = self._start_proxy(up, ledger, margin_bytes=16)

        arm = self.dl.derive_arm_run_id(
            registration_id="g0-syn",
            cluster_id="syn-c1",
            arm="mem_min",
            candidate_id=None,
            run_index=0,
            attempt_no=0,
        )
        self.assertEqual(self._post(proxy, b'{"max_tokens":50}', arm_run_id=arm, part="pilot")[0], 200)
        self.assertEqual(self._post(proxy, b'{"max_tokens":50}', arm_run_id=arm, part="main")[0], 200)
        ledger.stop_dispatch()

        rows = self.dl.load_dispatch_rows(ledger.config.dispatches_path)
        for row in rows:
            vba._check_dispatch_record(row)
        self.assertEqual(vba.dispatch_integrity_failures(rows, {1}), [])


if __name__ == "__main__":
    unittest.main()
