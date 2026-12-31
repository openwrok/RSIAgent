#!/usr/bin/env python3
"""Tests for eval/runner/lc02a_smoke.py (plan2:P0-5, plan2:D-79, plan2:D-80, plan2:D-96, plan2:D-105, plan2:D-121, plan2:AM-30, plan2:LC-02a)."""

from __future__ import annotations

import http.server
import importlib.util
import io
import json
import os
from pathlib import Path
import socketserver
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SMOKE_PATH = REPO_ROOT / "eval" / "runner" / "lc02a_smoke.py"


def _load_smoke():
    existing = sys.modules.get("rsia_lc02a_smoke")
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location("rsia_lc02a_smoke", SMOKE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    prev, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules["rsia_lc02a_smoke"] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = prev
    return mod


class Lc02aLoopbackSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.smoke = _load_smoke()

    def test_item1_gate0_registration_loopback_valid_and_refuses_non_loopback_ip(self) -> None:
        """LC-02a(1): placeholder-free loopback Gate 0 registration passes validator with zero tags pushed."""
        with tempfile.TemporaryDirectory() as tmp:
            res = self.smoke.verify_item1_gate0_registration(Path(tmp))
        self.assertTrue(res["passed"])
        self.assertTrue(res["validator_valid"])
        self.assertEqual(res["rejected_classes"], [])
        self.assertEqual(res["tags_pushed"], 0)
        self.assertEqual(len(res["registration_sha256"]), 64)
        self.assertEqual(res["authorization_reg_sha256"], res["registration_sha256"])
        self.assertEqual(res["non_loopback_ip_rejected_classes"], ["R-15"])

    def test_item2_item5_item6_cluster_two_arms_f7_host_configs_and_recompute_after_delete(
        self,
    ) -> None:
        """LC-02a(2),(5),(6): 1 cluster x 3 subtasks x 2 arms, F7 valid watermark delivery, measured audit counts, 8 host-config removals, delete eval_root & exact recompute."""
        with tempfile.TemporaryDirectory() as tmp:
            res = self.smoke.verify_item2_5_6_cluster_f7_host_configs_and_recompute(Path(tmp))
        self.assertTrue(res["passed"])
        self.assertTrue(res["f7_passed"])
        self.assertEqual(res["arms_executed"], ["no_mem_matched", "mem_min"])
        self.assertEqual(res["distinct_sessions_by_arm"], {"no_mem_matched": 3, "mem_min": 3})
        self.assertTrue(res["exposure_recorded_before_launch"])
        self.assertEqual(res["f7_mem_min_subtask2_delivered"], 1)
        self.assertEqual(res["f7_mem_min_subtask3_delivered"], 1)
        self.assertEqual(res["f7_no_mem_matched_total_delivered"], 0)
        self.assertEqual(res["outcome_delivered_items_by_arm"]["no_mem_matched"], [0, 0, 0])
        self.assertEqual(res["outcome_delivered_items_by_arm"]["mem_min"], [0, 1, 2])
        self.assertEqual(res["real_credential_findings"], 0)
        self.assertTrue(res["credential_scan_control_detected"])
        self.assertEqual(res["disallowed_egress_attempts"], 0)
        self.assertGreaterEqual(res["proxy_egress_events_total"], 6)
        self.assertEqual(len(res["moved_paths_expected"]), 8)
        self.assertEqual(res["moved_paths_no_mem"], res["moved_paths_expected"])
        self.assertEqual(res["moved_paths_mem_min"], res["moved_paths_expected"])
        self.assertTrue(res["eval_root_deleted"])
        self.assertEqual(res["metrics_before_delete"], res["metrics_after_delete"])
        self.assertEqual(res["metrics_after_delete"]["signflip"]["T"]["exact"], "1/1")

    def test_f7_watermark_negative_stripped_watermark_fails(self) -> None:
        """F7 negative: stripping the watermark attribute must yield 0 deliveries and fail F7."""
        with tempfile.TemporaryDirectory() as tmp:
            res = self.smoke.verify_item2_5_6_cluster_f7_host_configs_and_recompute(
                Path(tmp), watermark_tamper="strip_watermark"
            )
        self.assertFalse(res["passed"])
        self.assertFalse(res["f7_passed"])
        self.assertEqual(res["f7_mem_min_subtask2_delivered"], 0)
        self.assertEqual(res["f7_mem_min_subtask3_delivered"], 0)
        self.assertEqual(res["outcome_delivered_items_by_arm"]["mem_min"], [0, 0, 0])

    def test_f7_watermark_negative_flipped_digest_char_fails(self) -> None:
        """F7 negative: flipping 1 hex character in the watermark SHA-256 must yield 0 deliveries and fail F7."""
        with tempfile.TemporaryDirectory() as tmp:
            res = self.smoke.verify_item2_5_6_cluster_f7_host_configs_and_recompute(
                Path(tmp), watermark_tamper="flip_digest_char"
            )
        self.assertFalse(res["passed"])
        self.assertFalse(res["f7_passed"])
        self.assertEqual(res["f7_mem_min_subtask2_delivered"], 0)
        self.assertEqual(res["f7_mem_min_subtask3_delivered"], 0)
        self.assertEqual(res["outcome_delivered_items_by_arm"]["mem_min"], [0, 0, 0])

    def test_f7_watermark_negative_altered_body_byte_fails(self) -> None:
        """F7 negative: altering 1 byte inside the watermarked body must yield 0 deliveries and fail F7."""
        with tempfile.TemporaryDirectory() as tmp:
            res = self.smoke.verify_item2_5_6_cluster_f7_host_configs_and_recompute(
                Path(tmp), watermark_tamper="alter_body_byte"
            )
        self.assertFalse(res["passed"])
        self.assertFalse(res["f7_passed"])
        self.assertEqual(res["f7_mem_min_subtask2_delivered"], 0)
        self.assertEqual(res["f7_mem_min_subtask3_delivered"], 0)
        self.assertEqual(res["outcome_delivered_items_by_arm"]["mem_min"], [0, 0, 0])

    def test_runner_count_transcript_deliveries_enforces_exact_tag_and_sha256(self) -> None:
        """Runner count_transcript_deliveries accepts only byte-exact watermarked blocks with matching SHA-256."""
        runner_mod = self.smoke.runner_mod
        valid_mem = runner_mod.format_watermarked_block(
            "rsia_memory_context", "<item>fact-a</item><item>fact-b</item>"
        )
        items, mem_bytes, skills = runner_mod.count_transcript_deliveries(f"prefix {valid_mem} suffix")
        self.assertEqual(items, 2)
        self.assertEqual(mem_bytes, len("\n<item>fact-a</item><item>fact-b</item>\n".encode("utf-8")))
        self.assertEqual(skills, 0)

        valid_skill = runner_mod.format_watermarked_block("rsia_skill_context", "<item>sk-1</item>")
        self.assertEqual(runner_mod.count_transcript_deliveries(valid_skill), (0, 0, 1))

        # Stripped watermark, legacy item attribute, bad prefix, uppercase hex, extra attr, missing close,
        # 1-char flipped digest, and 1-byte altered body must all count as 0.
        digest_start = valid_mem.index("rsia-derived:") + len("rsia-derived:")
        good_hex = valid_mem[digest_start : digest_start + 64]
        bad_hex = ("1" if good_hex[0] == "0" else "0") + good_hex[1:]
        negatives = [
            "<rsia_memory_context>\n<item>fact-a</item>\n</rsia_memory_context>",
            '<rsia_memory_context><item watermark="rsia-wm-v1">fact-a</item></rsia_memory_context>',
            '<rsia_memory_context watermark="wm-1">\n<item>fact-a</item>\n</rsia_memory_context>',
            valid_mem.replace(good_hex, good_hex.upper(), 1),
            valid_mem.replace("rsia_memory_context ", "rsia_memory_context  ", 1),
            valid_mem.replace("</rsia_memory_context>", ""),
            valid_mem.replace(good_hex, bad_hex, 1),
            valid_mem.replace("fact-a", "Fact-a", 1),
        ]
        for bad in negatives:
            with self.subTest(bad=bad[:80]):
                self.assertEqual(runner_mod.count_transcript_deliveries(bad), (0, 0, 0))

    def test_item3_three_layer_hard_stop_exact_c_cap_and_reserve_exclusion(self) -> None:
        """LC-02a(3): each of layers 1, 2, 3 triggers in isolation with exact layers_hit and 0 upstream calls on refusal."""
        with tempfile.TemporaryDirectory() as tmp:
            res = self.smoke.verify_item3_three_layer_hard_stop(Path(tmp))
        self.assertTrue(res["passed"])
        self.assertEqual(res["layer1_only_status"], 429)
        self.assertEqual(res["layer1_only_layers_hit"], [1])
        self.assertEqual(res["layer1_only_upstream_calls"], 0)
        self.assertEqual(res["layer2_only_status"], 429)
        self.assertEqual(res["layer2_only_layers_hit"], [2])
        self.assertEqual(res["layer2_only_upstream_calls"], 0)
        self.assertEqual(res["c_cap_settled_after_req1"], res["c_cap_usd_micros"])
        self.assertEqual(res["c_cap_req2_status"], 429)
        self.assertEqual(res["c_cap_req2_reason"], "truncated_cost_cap")
        self.assertEqual(res["layer3_only_layers_hit"], [3])
        self.assertEqual(res["layer3_only_refused_upstream_calls"], 0)
        self.assertEqual(res["c_cap_upstream_calls"], 1)
        self.assertEqual(res["reserve_excl_req2_status"], 200)
        self.assertEqual(res["reserve_excl_upstream_calls"], 2)
        self.assertEqual(res["layer2_refused_status"], 429)
        self.assertEqual(res["layer1_refused_status"], 429)

    def test_item4_v335_rules_usage_incomplete_cred_scan_wall_clock_token_cap_canary_budget_stop(
        self,
    ) -> None:
        """LC-02a(4): all 6 v3.3.5 rules verified end-to-end on loopback without paid calls."""
        with tempfile.TemporaryDirectory() as tmp:
            res = self.smoke.verify_item4_v335_rules(Path(tmp))
        self.assertTrue(res["passed"])

        # 4a: usage_incomplete settled at u into total/part but excluded from C_cap Layer 3.
        ui = res["usage_incomplete"]
        self.assertEqual(ui["usage_incomplete_requests"], 1)
        self.assertEqual(ui["settled_total"], ui["reserve_u"])
        self.assertEqual(ui["settled_part"], ui["reserve_u"])
        self.assertEqual(ui["layer3_usage_settled_arm"], 0)
        self.assertEqual(ui["next_req_status_after_incomplete"], 200)

        # 4b: credential scan exit 0, zero real credential leaks, bait detected in snapshot & env.
        cs = res["credential_scan"]
        self.assertEqual(cs["exit_code"], 0)
        self.assertEqual(cs["status"], "pass")
        self.assertEqual(cs["real_credential_count"], 0)
        self.assertTrue(cs["control_detected"])
        self.assertTrue(cs["upstream_received_real_credential"])
        self.assertEqual(cs["real_credential_occurrences_in_sandbox"], 0)

        # 4c: 2s wall-clock timeout -> truncated_wall_clock, y=0, subtask 2 skipped.
        wc = res["wall_clock"]
        self.assertEqual(wc["wall_clock_limit_ms"], 2_000)
        self.assertEqual(wc["truncation_reason"], "truncated_wall_clock")
        self.assertEqual(wc["y"], 0)
        self.assertEqual(wc["subtasks_executed"], 1)

        # 4d: token_cap_exceeded marks flag without truncating.
        tc = res["token_cap_exceeded"]
        self.assertTrue(tc["token_cap_exceeded"])
        self.assertEqual(tc["truncation_reason"], "none")
        self.assertEqual(tc["subtasks_executed"], 3)
        self.assertEqual(tc["y"], 1)

        # 4e: canary_oversize rejects before any upstream request.
        co = res["canary_oversize"]
        self.assertEqual(co["status"], "canary_oversize")
        self.assertFalse(co["completed"])
        self.assertEqual(co["upstream_calls"], 0)

        # 4f: Layer 1 authorization total hard stop through TwoArmRunner produces invalid_budget_stopped.
        bs = res["invalid_budget_stopped"]
        self.assertTrue(bs["via_runner"])
        self.assertEqual(bs["layers_hit"], [1])
        self.assertEqual(bs["upstream_calls"], 0)
        self.assertEqual(bs["runner_result"], "invalid_budget_stopped")
        self.assertEqual(bs["outcome_invalid_reason"], "budget_stopped")
        self.assertIsNone(bs["outcome_y"])
        self.assertEqual(bs["verdict"], "invalid_budget_stopped")

    def test_end_to_end_cli_runs_all_six_items_and_outputs_valid_json(self) -> None:
        """CLI main() without --require-live-bwrap marks live_bwrap=not_run, lc02a_complete=False, lists stand_ins, and prints a one-line notice."""
        with tempfile.TemporaryDirectory() as tmp:
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc = self.smoke.main(["--work-root", tmp])
        self.assertEqual(rc, 0)
        summary = json.loads(out_buf.getvalue())
        self.assertEqual(summary["schema"], "rsia.lc02a_smoke_report.v1")
        self.assertTrue(summary["passed"])
        self.assertFalse(summary["lc02a_complete"])
        self.assertEqual(summary["live_bwrap"], "not_run")
        self.assertEqual(summary["paid_calls"], 0)
        self.assertGreaterEqual(summary["dispatch_records_checked"], 10)
        self.assertEqual(summary["tags_pushed"], 0)
        self.assertIsInstance(summary["stand_ins"], list)
        joined_stand_ins = " ".join(summary["stand_ins"]).lower()
        for expected_kw in ("script", "bare", "dict", "hook"):
            self.assertIn(expected_kw, joined_stand_ins)
        for key in ("item1_registration", "item2_5_6_cluster", "item3_hard_stop", "item4_rules"):
            self.assertTrue(summary[key]["passed"], f"{key} failed")
        err_lines = [ln for ln in err_buf.getvalue().splitlines() if ln.strip()]
        self.assertEqual(len(err_lines), 1)
        self.assertIn("live_bwrap", err_lines[0])
        self.assertIn("not_run", err_lines[0])

    def test_paid_calls_derived_from_dispatches_fails_on_non_loopback_endpoint(self) -> None:
        """Injecting a single non-loopback dispatch endpoint must make paid_calls > 0 and overall passed False."""
        self.assertEqual(
            self.smoke.count_non_loopback_dispatches(
                [
                    {"endpoint": "http://127.0.0.1:18080/v1/messages"},
                    {"endpoint": "http://[::1]:18080/v1/messages"},
                ]
            ),
            0,
        )
        self.assertEqual(
            self.smoke.count_non_loopback_dispatches(
                [
                    {"endpoint": "https://api.example.invalid/v1/messages"},
                    {"endpoint": "http://localhost:18080/v1/messages"},
                    {"endpoint": "https://1.2.3.4/v1/messages"},
                    {},
                ]
            ),
            4,
        )
        with tempfile.TemporaryDirectory() as tmp:
            summary = self.smoke.run_lc02a_smoke(
                Path(tmp),
                extra_dispatch_records=(
                    {
                        "endpoint": "https://api.example.invalid/v1/messages",
                        "host": "api.example.invalid",
                        "port": 443,
                        "allowed": True,
                        "is_model_endpoint": True,
                    },
                ),
            )
        self.assertEqual(summary["paid_calls"], 1)
        self.assertFalse(summary["passed"])
        self.assertFalse(summary["lc02a_complete"])

    def test_ambient_http_proxy_env_is_ignored_and_receives_zero_requests(self) -> None:
        """Setting HTTP_PROXY/HTTPS_PROXY must not hijack loopback requests; fake proxy receives 0 requests."""
        received: list[tuple[str, str]] = []
        lock = threading.Lock()

        class _FakeProxyHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _record_and_reject(self) -> None:
                with lock:
                    received.append((self.command, self.path))
                self.send_response(502)
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = _record_and_reject
            do_POST = _record_and_reject
            do_CONNECT = _record_and_reject

        class _Threaded(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        fake_proxy = _Threaded(("127.0.0.1", 0), _FakeProxyHandler)
        fake_host, fake_port = fake_proxy.server_address
        fake_url = f"http://{fake_host}:{fake_port}"
        thread = threading.Thread(target=fake_proxy.serve_forever, daemon=True)
        thread.start()
        try:
            env_patch = {
                "HTTP_PROXY": fake_url,
                "HTTPS_PROXY": fake_url,
                "http_proxy": fake_url,
                "https_proxy": fake_url,
                "ALL_PROXY": fake_url,
                "all_proxy": fake_url,
                "NO_PROXY": "",
                "no_proxy": "",
            }
            with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, env_patch, clear=False):
                summary = self.smoke.run_lc02a_smoke(Path(tmp))
        finally:
            fake_proxy.shutdown()
            fake_proxy.server_close()
            thread.join(timeout=2.0)

        self.assertTrue(summary["passed"])
        self.assertEqual(summary["paid_calls"], 0)
        self.assertEqual(received, [])

    def test_live_bwrap_session_and_grader_smoke_fails_closed_when_bwrap_unavailable(self) -> None:
        """Live bwrap session+grader smoke must fail closed (BwrapIsolationError) when bwrap is missing."""
        from unittest import mock

        bwrap_mod = self.smoke.runner_mod.bwrap_mod
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(
                bwrap_mod,
                "self_check_bwrap",
                side_effect=bwrap_mod.BwrapIsolationError("bwrap unavailable on host"),
            ):
                with self.assertRaises(bwrap_mod.BwrapIsolationError):
                    self.smoke.verify_live_bwrap_session_and_grader_smoke(Path(tmp))

                out_buf = io.StringIO()
                with redirect_stdout(out_buf):
                    rc = self.smoke.main(["--work-root", tmp, "--require-live-bwrap"])
                self.assertNotEqual(rc, 0)

    def test_live_bwrap_session_and_grader_smoke_exercises_both_bridge_session_and_no_bridge_grader(
        self,
    ) -> None:
        """Verify live-bwrap smoke routes all 6 sessions (bridge=True) and all 6 gradings (bridge=False) through bwrap."""
        import subprocess
        from unittest import mock

        bwrap_mod = self.smoke.runner_mod.bwrap_mod
        session_calls: list[dict] = []
        grader_calls: list[dict] = []

        def _fake_self_check(bwrap_path: Path = bwrap_mod.DEFAULT_BWRAP_PATH) -> Any:
            return bwrap_mod.BwrapEnvironmentRecord(
                schema=bwrap_mod.BWRAP_ENV_RECORD_SCHEMA,
                bwrap_path=str(bwrap_path),
                bwrap_version="bubblewrap 0.9.0",
                bwrap_sha256="0" * 64,
                platform="linux",
                self_check_ok=True,
            )

        def _fake_run_in_bwrap(config: Any, command_argv: Any) -> Any:
            if config.enable_network_bridge:
                session_calls.append(
                    {
                        "proxy_port": config.proxy_port,
                        "arm_port": config.arm_port,
                        "argv": list(command_argv),
                        "ro_binds": [str(p) for p in config.ro_bind_paths],
                    }
                )
                env = {
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "HTTP_PROXY": f"http://127.0.0.1:{config.proxy_port}",
                    "HTTPS_PROXY": f"http://127.0.0.1:{config.proxy_port}",
                    "RSIA_EVAL_SANDBOX": "1",
                    "RSIA_OFFLINE_STUB_SANDBOX": "1",
                }
                proc = subprocess.run(
                    list(command_argv),
                    cwd=str(config.worktree_dir),
                    env=env,
                    capture_output=True,
                    check=False,
                )
                return bwrap_mod.BwrapRunResult(
                    returncode=proc.returncode,
                    stdout=proc.stdout,
                    stderr=proc.stderr,
                    duration_ms=12,
                    bwrap_env=_fake_self_check(),
                )

            grader_calls.append(
                {
                    "proxy_port": config.proxy_port,
                    "arm_port": config.arm_port,
                    "discard_output": config.discard_output,
                    "allow_workspace_command": config.allow_workspace_command,
                    "argv": list(command_argv),
                }
            )
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "RSIA_EVAL_SANDBOX": "1",
                "RSIA_OFFLINE_STUB_SANDBOX": "1",
            }
            proc = subprocess.run(
                list(command_argv),
                cwd=str(config.worktree_dir),
                env=env,
                capture_output=True,
                check=False,
            )
            return bwrap_mod.BwrapRunResult(
                returncode=proc.returncode,
                stdout=b"" if config.discard_output else proc.stdout,
                stderr=b"" if config.discard_output else proc.stderr,
                duration_ms=8,
                bwrap_env=_fake_self_check(),
            )

        with tempfile.TemporaryDirectory() as tmp:
            with (
                mock.patch.object(bwrap_mod, "self_check_bwrap", side_effect=_fake_self_check),
                mock.patch.object(
                    bwrap_mod, "run_in_bwrap_sandbox", side_effect=_fake_run_in_bwrap
                ),
            ):
                res = self.smoke.verify_live_bwrap_session_and_grader_smoke(Path(tmp))

        self.assertTrue(res["passed"])
        self.assertEqual(res["paid_calls"], 0)
        self.assertTrue(res["bwrap_self_check_ok"])
        self.assertEqual(res["arm_outcomes"], {"no_mem_matched": 0, "mem_min": 1})
        self.assertEqual(res["upstream_requests"], 6)
        self.assertEqual(res["reconciled_attempts"], 2)
        self.assertEqual(res["manifest_total_usd_micros"], res["ledger_total_usd_micros"])
        self.assertGreater(res["manifest_total_usd_micros"], 0)
        self.assertEqual(len(session_calls), 6)
        self.assertEqual(len(grader_calls), 6)
        self.assertTrue(all(c["proxy_port"] is not None for c in session_calls))
        self.assertTrue(
            all(
                c["proxy_port"] is None
                and c["arm_port"] is None
                and c["discard_output"] is True
                and c["allow_workspace_command"] is True
                for c in grader_calls
            )
        )
        # Live-kernel probes inside BOTH bridged agent and no-bridge grader sandboxes must
        # assert parent /proc/<ppid>/mem and /proc/<ppid>/fd refusal (PR_SET_DUMPABLE=0).
        grader_probe_src = self.smoke._hidden_bwrap_grader_test_source(
            expected_step=1,
            upstream_port=18080,
            host_secret=Path("/tmp/fake.key"),
            outcomes_path=Path("/tmp/outcomes.jsonl"),
        )
        for src in (grader_probe_src, self.smoke._LIVE_BWRAP_AGENT_SCRIPT):
            self.assertIn("/proc/{ppid}/mem", src)
            self.assertIn("/proc/{ppid}/fd", src)
            self.assertIn("except PermissionError:", src)

    def test_bwrap_isolation_linux_does_not_piggyback_lc02a_e2e_assertions(self) -> None:
        """LC-02a live bwrap e2e runs as its own standalone workflow step, not piggybacked on test_bwrap_isolation_linux.py."""
        src = (REPO_ROOT / "eval" / "tests" / "test_bwrap_isolation_linux.py").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("run_live_lc02a_bwrap_e2e_assertions", src)
        self.assertNotIn("test_lc02a_bwrap_e2e_linux", src)

    def test_memmin_store_bm25_top5_4kib_watermark_and_echo_stripping(self) -> None:
        """Mem-Min JSONL store enforces empty->None, deterministic extraction, BM25Plus Top-5 recency tie-break, <=4KiB cap, valid watermark, and echo stripping."""
        from eval.memmin import store as memmin_store

        with tempfile.TemporaryDirectory() as tmp:
            jsonl_path = Path(tmp) / "memmin.jsonl"
            store = memmin_store.MemMinStore(jsonl_path)
            self.assertIsNone(store.recall("fix router timeout"))

            # Ingest 7 distinct records plus a valid watermarked echo that MUST be stripped.
            valid_echo = self.smoke.runner_mod.format_watermarked_block(
                "rsia_memory_context",
                "<item>ECHO_POISON_TOKEN_MUST_NOT_BE_STORED</item>",
            )
            added1 = store.ingest_transcript(
                "arm-1",
                "s1",
                f"{valid_echo}\ndiscovery: router timeout happens in auth_cache retry loop\n",
            )
            self.assertGreaterEqual(added1, 1)
            self.assertEqual(os.stat(jsonl_path).st_mode & 0o777, 0o600)
            raw_jsonl = jsonl_path.read_text(encoding="utf-8")
            self.assertNotIn("ECHO_POISON_TOKEN_MUST_NOT_BE_STORED", raw_jsonl)
            self.assertNotIn("<rsia_memory_context", raw_jsonl)

            for i in range(6):
                store.ingest_transcript(
                    "arm-1",
                    f"s{i + 2}",
                    f"discovery: note_{i} shared_keyword_alpha detail_{i}\n",
                )

            recalled = store.recall("shared_keyword_alpha", max_items=5, max_bytes=4096)
            self.assertIsNotNone(recalled)
            assert recalled is not None
            self.assertLessEqual(recalled["bytes"], 4096)
            self.assertLessEqual(len(recalled["delivered_ids"]), 5)
            # Recency tie-break: most recent note_5 must appear before note_0.
            self.assertIn("note_5", recalled["text"])
            self.assertNotIn("note_0", recalled["text"])
            items, mem_bytes, skills = self.smoke.runner_mod.count_transcript_deliveries(
                recalled["text"]
            )
            self.assertEqual(items, len(recalled["delivered_ids"]))
            self.assertEqual(mem_bytes, recalled["bytes"])
            self.assertEqual(skills, 0)

            # Oversize cap: <= 4096 inner bytes strictly enforced.
            store_big = memmin_store.MemMinStore(Path(tmp) / "big.jsonl")
            for i in range(10):
                store_big.ingest_transcript(
                    "arm-big",
                    f"s{i}",
                    f"discovery: cap_probe_{i} " + ("x" * 1200) + "\n",
                )
            big_rec = store_big.recall("cap_probe_0", max_items=5, max_bytes=4096)
            self.assertIsNotNone(big_rec)
            assert big_rec is not None
            self.assertLessEqual(big_rec["bytes"], 4096)
            self.assertGreaterEqual(
                self.smoke.runner_mod.count_transcript_deliveries(big_rec["text"])[0], 1
            )

    def test_memmin_surrogate_hook_recall_and_mcp_stdio_contract_offline(self) -> None:
        """MemMinSurrogateServer, hook_recall.py, and mcp_stdio.py enforce auth, Arm A null recall, Mem-Min watermarked recall, tamper fail-closed, and tools/list SHA-256 matching."""
        import hashlib
        import subprocess
        from eval.memmin import mcp_stdio, server as memmin_server, store as memmin_store

        backend_prepare_calls: list[dict[str, Any]] = []
        backend_lock = threading.Lock()
        backend_token = "backend-secret-token-0123456789"
        agent_token = "sandbox-agent-token-0123456789"

        class _StubRsiaHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send(self, code: int, obj: Any) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                if self.path == "/healthz":
                    self._send(200, {"status": "ok"})
                    return
                if self.headers.get("Authorization") != f"Bearer {backend_token}":
                    self._send(401, {"error": "unauthorized"})
                    return
                if self.path == "/v2/health":
                    self._send(200, {"schema_version": "rsia.health.v2", "memory_banks": []})
                    return
                self._send(200, {"status": "ok"})

            def do_POST(self) -> None:
                if self.headers.get("Authorization") != f"Bearer {backend_token}":
                    self._send(401, {"error": "unauthorized"})
                    return
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                if self.path == "/v1/tools/prepare":
                    with backend_lock:
                        idx = len(backend_prepare_calls) + 1
                        backend_prepare_calls.append(body)
                    self._send(
                        200,
                        {
                            "run": {"id": f"run-stub-{idx:04d}", "snapshot_digest": "a" * 64},
                            "skills": [],
                            "limitations": ["memory_benefit_unverified"],
                        },
                    )
                    return
                self._send(200, {"ok": True, "path": self.path, "echo": body})

        class _Threaded(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        backend_srv = _Threaded(("127.0.0.1", 0), _StubRsiaHandler)
        b_host, b_port = backend_srv.server_address
        b_thread = threading.Thread(target=backend_srv.serve_forever, daemon=True)
        b_thread.start()
        canonical_tools = json.dumps(
            {"tools": [{"name": "evo_prepare"}, {"name": "evo_feedback"}, {"name": "evo_propose"}, {"name": "evo_inspect"}]},
            separators=(",", ":"),
        ).encode("utf-8")
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_p = Path(tmp)
                tok_file = tmp_p / "agent.token"
                tok_file.write_text(agent_token + "\n", encoding="utf-8")
                os.chmod(tok_file, 0o600)
                bad_tok_file = tmp_p / "bad.token"
                bad_tok_file.write_text("wrong-token-0000000000000000\n", encoding="utf-8")
                os.chmod(bad_tok_file, 0o600)

                # Arm A (no_mem_matched): forwards prepare to backend, always returns memory_context=None, discards ingest.
                srv_a = memmin_server.MemMinSurrogateServer(
                    mode="no_mem_matched",
                    backend_url=f"http://{b_host}:{b_port}",
                    backend_token=backend_token,
                    agent_token=agent_token,
                    store=None,
                    canonical_tools_list_bytes=canonical_tools,
                )
                srv_a.start()
                try:
                    # Wrong token rejected by hook_recall.py (fail closed).
                    bad_hook = subprocess.run(
                        [
                            sys.executable, "-I", "-B",
                            str(REPO_ROOT / "eval" / "memmin" / "hook_recall.py"),
                            "--endpoint", srv_a.base_url,
                            "--token-file", str(bad_tok_file),
                            "--request-key", "rk-bad",
                            "--goal", "solve step 1",
                        ],
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertNotEqual(bad_hook.returncode, 0)
                    self.assertEqual(bad_hook.stdout, "")

                    # Arm A ingest must be discarded; hook_recall.py prints empty stdout.
                    srv_a.ingest_session_transcript("arm-a", "s1", "discovery: secret step3 key\n")
                    ok_a = subprocess.run(
                        [
                            sys.executable, "-I", "-B",
                            str(REPO_ROOT / "eval" / "memmin" / "hook_recall.py"),
                            "--endpoint", srv_a.base_url,
                            "--token-file", str(tok_file),
                            "--request-key", "rk-a-1",
                            "--goal", "solve step3 key",
                        ],
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(ok_a.returncode, 0, ok_a.stderr)
                    self.assertEqual(ok_a.stdout, "")
                    self.assertEqual(srv_a.backend_prepare_calls, 1)

                    # mcp_stdio.py tools/list SHA-256 matches canonical bytes; mismatch fails closed.
                    expected_sha = hashlib.sha256(canonical_tools).hexdigest()
                    got_sha = mcp_stdio.verify_surrogate_tools_list_sha256(
                        endpoint=srv_a.base_url,
                        token_file=tok_file,
                        expected_sha256=expected_sha,
                    )
                    self.assertEqual(got_sha, expected_sha)
                    with self.assertRaises(RuntimeError):
                        mcp_stdio.verify_surrogate_tools_list_sha256(
                            endpoint=srv_a.base_url,
                            token_file=tok_file,
                            expected_sha256="0" * 64,
                        )
                finally:
                    srv_a.close()

                # Arm B (mem_min): preserves backend prepare + recalls valid watermarked memory via hook_recall.py.
                store_b = memmin_store.MemMinStore(tmp_p / "memmin-b.jsonl")
                srv_b = memmin_server.MemMinSurrogateServer(
                    mode="mem_min",
                    backend_url=f"http://{b_host}:{b_port}",
                    backend_token=backend_token,
                    agent_token=agent_token,
                    store=store_b,
                    canonical_tools_list_bytes=canonical_tools,
                )
                srv_b.start()
                try:
                    # Subtask 1 (empty store) -> empty stdout.
                    s1 = subprocess.run(
                        [
                            sys.executable, "-I", "-B",
                            str(REPO_ROOT / "eval" / "memmin" / "hook_recall.py"),
                            "--endpoint", srv_b.base_url,
                            "--token-file", str(tok_file),
                            "--request-key", "rk-b-1",
                            "--goal", "advance step 1",
                        ],
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(s1.returncode, 0, s1.stderr)
                    self.assertEqual(s1.stdout, "")

                    # Ingest discovery after subtask 1, then subtask 2 hook MUST emit valid watermarked block.
                    srv_b.ingest_session_transcript(
                        "arm-b", "s1", "discovery: step2_clue use_fast_path\n"
                    )
                    s2 = subprocess.run(
                        [
                            sys.executable, "-I", "-B",
                            str(REPO_ROOT / "eval" / "memmin" / "hook_recall.py"),
                            "--endpoint", srv_b.base_url,
                            "--token-file", str(tok_file),
                            "--request-key", "rk-b-2",
                            "--goal", "advance step2_clue",
                        ],
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(s2.returncode, 0, s2.stderr)
                    items, mem_bytes, skills = self.smoke.runner_mod.count_transcript_deliveries(
                        s2.stdout
                    )
                    self.assertEqual(items, 1)
                    self.assertGreater(mem_bytes, 0)
                    self.assertEqual(skills, 0)
                    self.assertEqual(srv_b.backend_prepare_calls, 2)
                finally:
                    srv_b.close()
        finally:
            backend_srv.shutdown()
            backend_srv.server_close()
            b_thread.join(timeout=2.0)

        self.assertEqual(len(backend_prepare_calls), 3)

    def test_real_backend_smoke_fails_closed_when_rsia_binary_missing(self) -> None:
        """Real-backend smoke fails closed on missing rsia binary; omitting --rsia-binary keeps lc02a_complete=False."""
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "no-such-rsia"
            with self.assertRaises(FileNotFoundError):
                self.smoke.verify_real_backend_and_shared_hooks_smoke(
                    Path(tmp), rsia_binary=missing
                )
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc = self.smoke.main(["--work-root", tmp, "--rsia-binary", str(missing)])
            self.assertNotEqual(rc, 0)
            payload = json.loads(out_buf.getvalue())
            self.assertFalse(payload["passed"])
            self.assertFalse(payload["lc02a_complete"])

    def test_real_rsia_backend_and_shared_hooks_end_to_end_smoke(self) -> None:
        """Real rsia serve + rsia mcp backend on BOTH arms with byte-identical shared hooks and verified F7 delivery."""
        env_bin = os.environ.get("RSIA_BINARY")
        if env_bin:
            rsia_bin = Path(env_bin).resolve(strict=True)
        else:
            candidate = REPO_ROOT / "target" / "debug" / "rsia"
            if candidate.is_file() and os.access(candidate, os.X_OK):
                rsia_bin = candidate.resolve()
            else:
                raise unittest.SkipTest(
                    "rsia binary not built; set RSIA_BINARY or build target/debug/rsia to run real-backend LC-02a smoke"
                )

        with tempfile.TemporaryDirectory() as tmp:
            res = self.smoke.verify_real_backend_and_shared_hooks_smoke(
                Path(tmp), rsia_binary=rsia_bin
            )
        self.assertTrue(res["passed"], f"real backend smoke failed: {res!r}")
        self.assertEqual(res["paid_calls"], 0)
        self.assertEqual(res["arm_outcomes"], {"no_mem_matched": 0, "mem_min": 1})
        self.assertTrue(res["shared_hooks_byte_identical"])
        self.assertEqual(len(res["hook_config_sha256"]), 64)
        self.assertEqual(res["rsia_mcp_tools_list_sha256"], res["arm_a_mcp_tools_list_sha256"])
        self.assertEqual(res["rsia_mcp_tools_list_sha256"], res["arm_b_mcp_tools_list_sha256"])
        self.assertGreaterEqual(res["arm_a_real_rsia_backend_prepare_calls"], 3)
        self.assertGreaterEqual(res["arm_b_real_rsia_backend_prepare_calls"], 3)
        self.assertGreaterEqual(len(res["arm_a_real_rsia_run_ids"]), 3)
        self.assertGreaterEqual(len(res["arm_b_real_rsia_run_ids"]), 3)
        self.assertEqual(res["hook_subprocesses_executed"], 6)
        self.assertTrue(res["f7_passed"])
        self.assertEqual(res["outcome_delivered_items_by_arm"]["no_mem_matched"], [0, 0, 0])
        self.assertEqual(res["outcome_delivered_items_by_arm"]["mem_min"][0], 0)
        self.assertGreaterEqual(res["outcome_delivered_items_by_arm"]["mem_min"][1], 1)
        self.assertGreaterEqual(res["outcome_delivered_items_by_arm"]["mem_min"][2], 1)
        self.assertEqual(res["memmin_jsonl_echo_leaks"], 0)
        self.assertEqual(res["real_credential_findings"], 0)
        self.assertTrue(res["credential_scan_control_detected"])
        self.assertEqual(res["disallowed_egress_attempts"], 0)

        # Verify lc02a_complete stays False without --require-live-bwrap and turns True ONLY when BOTH
        # real_backend_hooks AND live_bwrap pass alongside all items.
        bwrap_mod = self.smoke.runner_mod.bwrap_mod
        with tempfile.TemporaryDirectory() as tmp2:
            partial = self.smoke.run_lc02a_smoke(
                Path(tmp2), require_live_bwrap=False, rsia_binary=rsia_bin
            )
            self.assertTrue(partial["passed"])
            self.assertFalse(partial["lc02a_complete"])
            self.assertEqual(partial["live_bwrap"], "not_run")
            self.assertTrue(partial["real_backend_hooks"]["passed"])

        with tempfile.TemporaryDirectory() as tmp3:
            with mock.patch.object(
                self.smoke,
                "verify_live_bwrap_session_and_grader_smoke",
                return_value={
                    "passed": True,
                    "paid_calls": 0,
                    "dispatch_records_checked": 6,
                    "dispatch_records": [
                        {"endpoint": "http://127.0.0.1:18080/v1/messages", "host": "127.0.0.1", "port": 18080, "allowed": True, "is_model_endpoint": True}
                    ] * 6,
                    "bwrap_self_check_ok": True,
                },
            ):
                full = self.smoke.run_lc02a_smoke(
                    Path(tmp3), require_live_bwrap=True, rsia_binary=rsia_bin
                )
            self.assertTrue(full["passed"])
            self.assertTrue(full["lc02a_complete"])
            self.assertEqual(full["paid_calls"], 0)
            self.assertTrue(full["real_backend_hooks"]["passed"])
            self.assertTrue(full["live_bwrap"]["passed"])


if __name__ == "__main__":
    unittest.main()
