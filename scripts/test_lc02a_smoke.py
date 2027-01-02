#!/usr/bin/env python3
"""Tests for eval/runner/lc02a_smoke.py (plan2:P0-5, plan2:D-79, plan2:D-80, plan2:D-96, plan2:D-105, plan2:D-121, plan2:AM-30, plan2:LC-02a)."""

from __future__ import annotations

import hashlib
import http.server
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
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

                    # Tamper fail-closed: hook_recall.py MUST reject corrupted/stripped watermarks
                    # with non-zero exit code and empty stdout (kills M18).
                    valid_text = s2.stdout.strip()
                    tampered_cases = [
                        valid_text.replace('watermark="rsia-derived:', 'watermark="rsia-derived:0')[:-1] + ">",
                        valid_text.replace("use_fast_path", "use_slow_path"),
                        "<rsia_memory_context>\n<item>unwatermarked</item>\n</rsia_memory_context>",
                    ]
                    for bad_text in tampered_cases:
                        with mock.patch.object(
                            store_b,
                            "recall",
                            return_value={"text": bad_text, "sha256": "0" * 64, "bytes": len(bad_text)},
                        ):
                            bad_proc = subprocess.run(
                                [
                                    sys.executable, "-I", "-B",
                                    str(REPO_ROOT / "eval" / "memmin" / "hook_recall.py"),
                                    "--endpoint", srv_b.base_url,
                                    "--token-file", str(tok_file),
                                    "--request-key", "rk-b-tamper",
                                    "--goal", "advance step2_clue",
                                ],
                                capture_output=True,
                                text=True,
                                timeout=15,
                            )
                        self.assertNotEqual(bad_proc.returncode, 0)
                        self.assertEqual(bad_proc.stdout, "")
                finally:
                    srv_b.close()
        finally:
            backend_srv.shutdown()
            backend_srv.server_close()
            b_thread.join(timeout=2.0)

        self.assertEqual(len(backend_prepare_calls), 6)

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
        self.assertFalse(res["in_live_bwrap"])
        self.assertEqual(res["paid_calls"], 0)
        self.assertEqual(res["arm_outcomes"], {"no_mem_matched": 0, "mem_min": 1})
        self.assertTrue(res["shared_hooks_byte_identical"])
        self.assertTrue(res["hook_executed_inside_sandbox"])
        self.assertTrue(res["mcp_executed_inside_sandbox"])
        self.assertEqual(len(res["hook_config_sha256"]), 64)
        self.assertEqual(res["rsia_mcp_tools_list_sha256"], res["arm_a_mcp_tools_list_sha256"])
        self.assertEqual(res["rsia_mcp_tools_list_sha256"], res["arm_b_mcp_tools_list_sha256"])
        self.assertEqual(res["arm_a_real_rsia_backend_prepare_calls"], 6)
        self.assertEqual(res["arm_b_real_rsia_backend_prepare_calls"], 6)
        self.assertEqual(len(set(res["arm_a_real_rsia_run_ids"])), 3)
        self.assertEqual(len(set(res["arm_b_real_rsia_run_ids"])), 3)
        self.assertTrue(res["sqlite_run_ids_verified"])
        self.assertEqual(res["hook_subprocesses_executed"], 6)
        self.assertEqual(res["mcp_subprocesses_executed"], 6)
        self.assertTrue(res["f7_passed"])
        self.assertTrue(res["canary_checkpoints_real_passed"])
        self.assertEqual(res["outcome_delivered_items_by_arm"]["no_mem_matched"], [0, 0, 0])
        self.assertEqual(res["outcome_delivered_items_by_arm"]["mem_min"][0], 0)
        self.assertGreaterEqual(res["outcome_delivered_items_by_arm"]["mem_min"][1], 1)
        self.assertGreaterEqual(res["outcome_delivered_items_by_arm"]["mem_min"][2], 1)
        self.assertEqual(res["memmin_jsonl_echo_leaks"], 0)
        self.assertEqual(res["real_credential_findings"], 0)
        self.assertTrue(res["credential_scan_control_detected"])
        self.assertEqual(res["disallowed_egress_attempts"], 0)
        self.assertEqual(res["skill_deliveries_treat"], 0)
        self.assertEqual(res["skill_deliveries_ctrl"], 0)
        self.assertTrue(res["eval_root_deleted"])
        self.assertEqual(res["reconciled_attempts"], 2)
        self.assertEqual(len(res["backend_binary"]["binary_sha256"]), 64)
        self.assertTrue(res["backend_binary"]["binary_cli_version"])
        self.assertTrue(res["backend_binary"]["binary_git_sha"])

        # Disabling echo stripping MUST make memmin_jsonl_echo_leaks > 0 and passed False end-to-end.
        from eval.memmin import rsia_backend, store as memmin_store

        with tempfile.TemporaryDirectory() as tmp_echo:
            with mock.patch.object(
                memmin_store, "strip_echo_watermarks", side_effect=lambda s: s
            ):
                echo_res = self.smoke.verify_real_backend_and_shared_hooks_smoke(
                    Path(tmp_echo), rsia_binary=rsia_bin
                )
        self.assertGreater(echo_res["memmin_jsonl_echo_leaks"], 0)
        self.assertFalse(echo_res["passed"])

        # Partial run without --require-live-bwrap MUST keep lc02a_complete=False.
        with tempfile.TemporaryDirectory() as tmp2:
            partial = self.smoke.run_lc02a_smoke(
                Path(tmp2), require_live_bwrap=False, rsia_binary=rsia_bin
            )
            self.assertTrue(partial["passed"])
            self.assertFalse(partial["lc02a_complete"])
            self.assertEqual(partial["live_bwrap"], "not_run")
            self.assertEqual(partial["unified_bwrap_real_backend"], "not_run")
            self.assertTrue(partial["real_backend_hooks"]["passed"])

        # Unified bwrap + real rsia serve run:
        # 1) Non-v1.0.1-kernel binary MUST keep lc02a_complete=False and list stand-in;
        # 2) Matching rsia-v1.0.1-kernel binary yields lc02a_complete=True with ONLY the 3 allowed stand-ins.
        bwrap_mod = self.smoke.runner_mod.bwrap_mod
        unified_session_calls: list[dict[str, object]] = []
        unified_grader_calls: list[dict[str, object]] = []

        def _fake_self_check(bwrap_path: object = bwrap_mod.DEFAULT_BWRAP_PATH) -> object:
            return bwrap_mod.BwrapEnvironmentRecord(
                schema=bwrap_mod.BWRAP_ENV_RECORD_SCHEMA,
                bwrap_path=str(bwrap_path),
                bwrap_version="bubblewrap 0.9.0",
                bwrap_sha256="a" * 64,
                platform="linux",
                self_check_ok=True,
            )

        def _fake_run_in_bwrap(config: object, command_argv: object) -> object:
            if config.enable_network_bridge:
                unified_session_calls.append(
                    {
                        "proxy_port": config.proxy_port,
                        "arm_port": config.arm_port,
                        "argv": list(command_argv),
                    }
                )
                env = {
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "HOME": str(config.home_dir),
                    "XDG_CONFIG_HOME": str(config.home_dir / ".config"),
                    "HTTP_PROXY": f"http://127.0.0.1:{config.proxy_port}",
                    "HTTPS_PROXY": f"http://127.0.0.1:{config.proxy_port}",
                    "NO_PROXY": f"127.0.0.1:{config.arm_port}",
                    "RSIA_AGENT_TOKEN_FILE": str(
                        config.home_dir / ".config" / "rsia-harness" / "agent.token"
                    ),
                    "RSIA_EVAL_SANDBOX": "1",
                }
                if config.env:
                    env.update({str(k): str(v) for k, v in config.env.items()})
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
                    duration_ms=15,
                    bwrap_env=_fake_self_check(),
                )
            unified_grader_calls.append(
                {
                    "proxy_port": config.proxy_port,
                    "arm_port": config.arm_port,
                    "discard_output": config.discard_output,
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

        with tempfile.TemporaryDirectory() as tmp3:
            with (
                mock.patch.object(bwrap_mod, "self_check_bwrap", side_effect=_fake_self_check),
                mock.patch.object(
                    bwrap_mod, "run_in_bwrap_sandbox", side_effect=_fake_run_in_bwrap
                ),
            ):
                stubbed_non_tag = self.smoke.run_lc02a_smoke(
                    Path(tmp3), require_live_bwrap=True, rsia_binary=rsia_bin
                )
        # Stubbed bwrap outside a real Linux sandbox MUST NEVER satisfy in_bwrap_checks_executed_all,
        # bwrap_self_check_ok, passed, or lc02a_complete.
        self.assertFalse(stubbed_non_tag["passed"])
        self.assertFalse(stubbed_non_tag["lc02a_complete"])
        self.assertFalse(stubbed_non_tag["unified_bwrap_real_backend"]["passed"])
        self.assertFalse(stubbed_non_tag["unified_bwrap_real_backend"]["bwrap_self_check_ok"])
        self.assertFalse(
            stubbed_non_tag["unified_bwrap_real_backend"]["in_bwrap_checks_executed_all"]
        )
        self.assertTrue(stubbed_non_tag["unified_bwrap_real_backend"]["in_live_bwrap"])
        self.assertTrue(
            stubbed_non_tag["unified_bwrap_real_backend"]["shared_hooks_byte_identical"]
        )
        self.assertTrue(
            stubbed_non_tag["unified_bwrap_real_backend"]["hook_executed_inside_sandbox"]
        )
        self.assertTrue(
            stubbed_non_tag["unified_bwrap_real_backend"]["mcp_executed_inside_sandbox"]
        )
        self.assertTrue(stubbed_non_tag["unified_bwrap_real_backend"]["sqlite_run_ids_verified"])
        self.assertTrue(stubbed_non_tag["unified_bwrap_real_backend"]["f7_passed"])
        self.assertEqual(len(unified_session_calls), 6)
        self.assertEqual(len(unified_grader_calls), 6)
        self.assertTrue(
            any(
                s.startswith("in_bwrap_checks_not_executed:")
                for s in stubbed_non_tag["stand_ins"]
            )
        )
        self.assertTrue(
            any(
                s.startswith("backend_binary_not_rsia_v1_0_1_kernel:")
                for s in stubbed_non_tag["stand_ins"]
            )
        )

        # Even if backend health + registered binary digest match rsia-v1.0.1-kernel,
        # a stubbed bwrap run (in_bwrap_checks_executed_all=False) MUST keep lc02a_complete=False.
        mig_dir = self.smoke.REPO_ROOT / "crates" / "evo-storage" / "migrations"
        real_kernel_digests = {
            m: hashlib.sha256((mig_dir / m).read_bytes()).hexdigest()
            for m in sorted(rsia_backend.REQUIRED_KERNEL_SCHEMA_MIGRATIONS)
        }
        v101_health = {
            "version": "0.2.0",
            "git_sha": rsia_backend.REQUIRED_KERNEL_COMMIT_SHA,
            "schema_digests": real_kernel_digests,
            "guarantee_tier": "default_local_single_tenant",
            "bank_epoch_id": None,
        }
        actual_bin_sha = rsia_backend.sha256_file(rsia_bin)
        with tempfile.TemporaryDirectory() as tmp4:
            with (
                mock.patch.object(bwrap_mod, "self_check_bwrap", side_effect=_fake_self_check),
                mock.patch.object(
                    bwrap_mod, "run_in_bwrap_sandbox", side_effect=_fake_run_in_bwrap
                ),
                mock.patch.object(
                    rsia_backend.RsiaServeProcess, "fetch_v1_health", return_value=v101_health
                ),
                mock.patch.object(
                    rsia_backend, "REGISTERED_KERNEL_BINARY_SHA256", actual_bin_sha
                ),
            ):
                stubbed_v101 = self.smoke.run_lc02a_smoke(
                    Path(tmp4),
                    require_live_bwrap=True,
                    rsia_binary=rsia_bin,
                    expected_rsia_binary_sha256=actual_bin_sha,
                )
        self.assertTrue(
            stubbed_v101["unified_bwrap_real_backend"]["backend_binary"][
                "matches_v1_0_1_kernel_tag"
            ]
        )
        self.assertFalse(stubbed_v101["unified_bwrap_real_backend"]["in_bwrap_checks_executed_all"])
        self.assertFalse(stubbed_v101["unified_bwrap_real_backend"]["passed"])
        self.assertFalse(stubbed_v101["passed"])
        self.assertFalse(stubbed_v101["lc02a_complete"])
        self.assertEqual(stubbed_v101["paid_calls"], 0)
        self.assertTrue(
            any(
                s.startswith("in_bwrap_checks_not_executed:")
                for s in stubbed_v101["stand_ins"]
            )
        )

    def test_real_credential_findings_reports_integer_count_not_null(self) -> None:
        """Detected real credentials (scan exit 1) must report integer count >= 1, never None."""
        cred_scan = self.smoke.cred_scan
        real_secret = "sk-lc02a-leaked-real-secret-0123456789abcdef"
        bait_secret = "sk-lc02a-control-bait-fedcba9876543210fedcba"
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            snap = base / "snap"
            snap.mkdir()
            (snap / "bait.txt").write_text(f"BAIT={bait_secret}\n", encoding="utf-8")
            (snap / "leaked.txt").write_text(f"SECRET={real_secret}\n", encoding="utf-8")
            env_p = base / "env.txt"
            env_p.write_text(f"RSIA_SCAN_BAIT={bait_secret}\n", encoding="utf-8")
            tr_p = base / "tr.txt"
            tr_p.write_text("clean\n", encoding="utf-8")
            rules_p = base / "rules.json"
            rules_p.write_text(
                json.dumps([{"prefix": "sk-lc02a-", "min_length": 20, "max_length": 80}]) + "\n",
                encoding="utf-8",
            )
            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc = cred_scan.main(
                    [
                        "--snapshot",
                        str(snap),
                        "--env-dump",
                        str(env_p),
                        "--transcript",
                        str(tr_p),
                        "--rules",
                        str(rules_p),
                        "--real-credential",
                        f"{hashlib.sha256(real_secret.encode('ascii')).hexdigest()}:sk-lc02a-:{len(real_secret)}",
                        "--bait-sha256",
                        hashlib.sha256(bait_secret.encode("ascii")).hexdigest(),
                    ]
                )
        report = json.loads(out_buf.getvalue())
        self.assertEqual(rc, 1)
        self.assertEqual(report["status"], "credential_found")
        self.assertTrue(report["control_detected"])
        extracted = self.smoke._extract_credential_findings(report, scan_rc=rc)
        self.assertIsNotNone(extracted)
        self.assertEqual(extracted, 1)
        # Unproven scan with 0 findings and control_detected=False returns None.
        self.assertIsNone(
            self.smoke._extract_credential_findings(
                {"status": "incomplete", "control_detected": False, "real_credential_count": 0},
                scan_rc=2,
            )
        )
        # Incomplete exit-2 scan with control_detected=True and uncovered_credential error MUST return None, NOT 0.
        self.assertIsNone(
            self.smoke._extract_credential_findings(
                {
                    "status": "incomplete",
                    "control_detected": True,
                    "real_credential_count": 0,
                    "errors": [{"target": "rules", "path": None, "reason": "uncovered_credential"}],
                },
                scan_rc=2,
            )
        )
        # Also verify live exit-2 incomplete scan (uncovered real credential shape) returns None.
        with tempfile.TemporaryDirectory() as tmp2:
            b2 = Path(tmp2)
            s2 = b2 / "snap"
            s2.mkdir()
            (s2 / "bait.txt").write_text(f"BAIT={bait_secret}\n", encoding="utf-8")
            e2 = b2 / "env.txt"
            e2.write_text(f"RSIA_SCAN_BAIT={bait_secret}\n", encoding="utf-8")
            t2 = b2 / "tr.txt"
            t2.write_text("clean\n", encoding="utf-8")
            r2 = b2 / "rules.json"
            r2.write_text(
                json.dumps([{"prefix": "sk-lc02a-", "min_length": 20, "max_length": 80}]) + "\n",
                encoding="utf-8",
            )
            uncovered = "unmatched-prefix-secret-0123456789abcdef"
            out2 = io.StringIO()
            with redirect_stdout(out2):
                rc2 = cred_scan.main(
                    [
                        "--snapshot", str(s2),
                        "--env-dump", str(e2),
                        "--transcript", str(t2),
                        "--rules", str(r2),
                        "--real-credential",
                        f"{hashlib.sha256(uncovered.encode('ascii')).hexdigest()}:unmatched-:{len(uncovered)}",
                        "--bait-sha256",
                        hashlib.sha256(bait_secret.encode("ascii")).hexdigest(),
                    ]
                )
        rep2 = json.loads(out2.getvalue())
        self.assertEqual(rc2, 2)
        self.assertEqual(rep2["status"], "incomplete")
        self.assertTrue(rep2["control_detected"])
        self.assertIsNone(self.smoke._extract_credential_findings(rep2, scan_rc=rc2))

    def test_null_audit_metric_listed_in_stand_ins_and_blocks_complete(self) -> None:
        """Any null audit metric must be recorded in stand_ins and keep lc02a_complete=False."""
        null_entries = self.smoke._collect_null_metric_stand_ins(
            {
                "item2_5_6_cluster": {
                    "real_credential_findings": None,
                    "disallowed_egress_attempts": 0,
                }
            }
        )
        self.assertEqual(len(null_entries), 1)
        self.assertTrue(
            null_entries[0].startswith("null_metric:item2_5_6_cluster.real_credential_findings:")
        )
        self.assertFalse(
            self.smoke._stand_ins_allow_complete(
                [*self.smoke.BASE_ALLOWED_STAND_INS, *null_entries]
            )
        )

        # Verify run_lc02a_smoke propagates a null metric into report["stand_ins"] and blocks lc02a_complete.
        fake_item = {
            "passed": True,
            "tags_pushed": 0,
            "dispatch_records": [
                {"endpoint": "http://127.0.0.1:18080/v1/messages", "allowed": True}
            ],
            "real_credential_findings": None,
            "disallowed_egress_attempts": 0,
            "invalid_budget_stopped": {
                "real_credential_findings": 0,
                "disallowed_egress_attempts": 0,
                "skill_deliveries_treat": 0,
                "skill_deliveries_ctrl": 0,
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            with (
                mock.patch.object(
                    self.smoke, "verify_item1_gate0_registration", return_value=fake_item
                ),
                mock.patch.object(
                    self.smoke,
                    "verify_item2_5_6_cluster_f7_host_configs_and_recompute",
                    return_value=fake_item,
                ),
                mock.patch.object(
                    self.smoke, "verify_item3_three_layer_hard_stop", return_value=fake_item
                ),
                mock.patch.object(
                    self.smoke, "verify_item4_v335_rules", return_value=fake_item
                ),
            ):
                rep = self.smoke.run_lc02a_smoke(Path(tmp))
        self.assertFalse(rep["lc02a_complete"])
        self.assertTrue(
            any(
                s.startswith("null_metric:item2_5_6_cluster.real_credential_findings:")
                for s in rep["stand_ins"]
            )
        )

    def test_4f_skill_deliveries_counts_real_output_not_empty_string(self) -> None:
        """Skill delivery counter reads real transcripts/requests and smoke has no count_transcript_deliveries('')."""
        src = (REPO_ROOT / "eval" / "runner" / "lc02a_smoke.py").read_text(encoding="utf-8")
        self.assertNotIn('count_transcript_deliveries("")', src)
        self.assertNotIn("count_transcript_deliveries('')", src)

        skill_block = self.smoke.runner_mod.format_watermarked_block(
            "rsia_skill_context", "<item>skill-alpha</item>"
        )
        treat, ctrl = self.smoke._count_arm_skill_deliveries(
            {"mem_min": [f"{skill_block}\nhello"], "no_mem_matched": ["clean"]},
            [
                {
                    "body": {
                        "messages": [
                            {
                                "role": "user",
                                "content": f"{skill_block}\n[arm=no_mem_matched subtask=s1] hi",
                            }
                        ]
                    }
                }
            ],
        )
        self.assertEqual((treat, ctrl), (1, 1))

    def test_echo_leaks_xml_unescaped_and_cross_subtask_prefix_detection(self) -> None:
        """count_jsonl_echo_leaks detects XML-escaped watermark tags and cross-subtask prefixes when stripping is disabled."""
        from eval.memmin import store as memmin_store

        echo_block = self.smoke.runner_mod.format_watermarked_block(
            "rsia_memory_context",
            "<item>[s1] discovery: Advance STEP 1 solved_clue_s1</item>",
        )
        transcript = f"{echo_block}\ndiscovery: Advance STEP 2 solved_clue_s2\n"

        with tempfile.TemporaryDirectory() as tmp:
            clean_jsonl = Path(tmp) / "clean.jsonl"
            s_clean = memmin_store.MemMinStore(clean_jsonl)
            s_clean.ingest_transcript("arm-1", "s2", transcript)
            self.assertEqual(memmin_store.count_jsonl_echo_leaks(clean_jsonl), 0)

            # Disabling strip_echo_watermarks leaves XML-escaped &lt;rsia_memory_context... in JSONL;
            # count_jsonl_echo_leaks MUST still catch it (> 0).
            leaked_jsonl = Path(tmp) / "leaked.jsonl"
            s_leaked = memmin_store.MemMinStore(leaked_jsonl)
            with mock.patch.object(
                memmin_store, "strip_echo_watermarks", side_effect=lambda s: s
            ):
                s_leaked.ingest_transcript("arm-1", "s2", transcript)
            raw_text = leaked_jsonl.read_text(encoding="utf-8")
            self.assertIn("&lt;rsia_memory_context", raw_text)
            self.assertGreater(memmin_store.count_jsonl_echo_leaks(leaked_jsonl), 0)

            # Cross-subtask prefix leak without XML tags must also be detected.
            cross_jsonl = Path(tmp) / "cross.jsonl"
            cross_jsonl.write_text(
                json.dumps(
                    {
                        "record_id": "mm-000001",
                        "seq": 1,
                        "arm_run_id": "arm-1",
                        "subtask_id": "s2",
                        "text": "[s2] [s1] leaked earlier fact",
                        "tokens": ["s2", "s1"],
                        "doc_len": 2,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            self.assertGreater(memmin_store.count_jsonl_echo_leaks(cross_jsonl), 0)

            # Pure XML-escaped tag leak (without watermark digest or cross-subtask prefix)
            # MUST still be detected via html.unescape.
            escaped_only_jsonl = Path(tmp) / "escaped_only.jsonl"
            escaped_only_jsonl.write_text(
                json.dumps(
                    {
                        "record_id": "mm-000001",
                        "seq": 1,
                        "arm_run_id": "arm-1",
                        "subtask_id": "s2",
                        "text": "[s2] &lt;rsia_memory_context&gt;leaked&lt;/rsia_memory_context&gt;",
                        "tokens": ["s2"],
                        "doc_len": 1,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            self.assertGreater(memmin_store.count_jsonl_echo_leaks(escaped_only_jsonl), 0)

    def test_env_whitelist_strips_all_rsia_and_provider_secrets_in_child_process(
        self,
    ) -> None:
        """Strict allowlist env sanitization strips every ambient RSIA_* and provider secret from real child processes."""
        from eval.memmin import rsia_backend

        hostile_env = {
            "PATH": "/usr/bin:/bin",
            "LANG": "C.UTF-8",
            "RSIA_HTTP_TOKEN": "host-http-token-secret",
            "RSIA_HOST_TOKEN": "host-role-token-secret",
            "RSIA_ADMIN_TOKEN": "host-admin-token-secret",
            "RSIA_ADMIN_TOKEN_SHA256": "a" * 64,
            "RSIA_EVALUATOR_TOKEN": "host-eval-token-secret",
            "RSIA_MANAGEMENT_TOKEN": "host-mgmt-token-secret",
            "RSIA_AGENT_IDENTITIES_FILE": "/etc/secret/agent-identities.json",
            "RSIA_IDENTITIES_FILE": "/etc/secret/identities.json",
            "RSIA_DATA_DIR": "/var/lib/rsia-host",
            "RSIA_NAMESPACE": "prod-tenant",
            "RSIA_CUSTOM_SECRET": "must-not-leak",
            "ANTHROPIC_API_KEY": "sk-ant-host-secret-1234567890",
            "OPENAI_API_KEY": "sk-openai-host-secret-1234567890",
            "GOOGLE_API_KEY": "AIzaSyGoogleSecret1234567890",
            "OPENROUTER_API_KEY": "sk-or-host-secret-1234567890",
            "AZURE_OPENAI_API_KEY": "azure-host-secret-1234567890",
            "AWS_ACCESS_KEY_ID": "AKIAHOSTSECRET123456",
            "AWS_SECRET_ACCESS_KEY": "aws-secret-key-host",
            "GITHUB_TOKEN": "ghp_hostsecret1234567890",
            "GH_TOKEN": "gho_hostsecret1234567890",
            "HTTP_PROXY": "http://127.0.0.1:9999",
            "HTTPS_PROXY": "http://127.0.0.1:9999",
            "SSH_AUTH_SOCK": "/tmp/host-ssh.sock",
        }
        with tempfile.TemporaryDirectory() as tmp:
            iso_home = Path(tmp) / "iso-home"
            with mock.patch.dict(os.environ, hostile_env, clear=False):
                clean_none = rsia_backend._clean_env(home_dir=iso_home)
                clean_serve = rsia_backend._clean_env(
                    {"RSIA_HTTP_TOKEN": "explicit-serve-token-0123456789"},
                    home_dir=iso_home,
                )
            expected_allowed = {"PATH", "LANG"}
            for forbidden_k in hostile_env:
                if forbidden_k in expected_allowed:
                    continue
                self.assertNotIn(forbidden_k, clean_none)
                if forbidden_k != "RSIA_HTTP_TOKEN":
                    self.assertNotIn(forbidden_k, clean_serve)
            self.assertEqual(
                clean_serve["RSIA_HTTP_TOKEN"], "explicit-serve-token-0123456789"
            )
            self.assertEqual(clean_serve["HOME"], str(iso_home.resolve()))

            # Spawn a real child subprocess and verify what it actually observes in os.environ.
            proc = subprocess.run(
                [sys.executable, "-I", "-B", "-c", "import json, os; print(json.dumps(dict(os.environ)))"],
                env=clean_serve,
                capture_output=True,
                text=True,
                timeout=15,
                check=True,
            )
            child_env = json.loads(proc.stdout)
            for forbidden_k in hostile_env:
                if forbidden_k in expected_allowed:
                    continue
                if forbidden_k == "RSIA_HTTP_TOKEN":
                    self.assertEqual(
                        child_env.get("RSIA_HTTP_TOKEN"),
                        "explicit-serve-token-0123456789",
                    )
                else:
                    self.assertNotIn(forbidden_k, child_env)

            # Also verify mcp_stdio.verify_surrogate_tools_list_sha256 strips ambient host secrets
            # when spawning its subprocess (kills M19).
            from eval.memmin import mcp_stdio

            captured_mcp_env: dict[str, str] = {}
            env_spy_out = Path(tmp) / "mcp-child-env.json"
            spy_py = Path(tmp) / "spy-python.py"
            spy_py.write_text(
                f"#!{sys.executable}\n"
                "import json, os, pathlib, sys\n"
                f"pathlib.Path({str(env_spy_out)!r}).write_text(json.dumps(dict(os.environ)), encoding='utf-8')\n"
                "print(json.dumps({'jsonrpc':'2.0','id':2,'result':{'tools':[]}}, separators=(',',':')))\n",
                encoding="utf-8",
            )
            os.chmod(spy_py, 0o755)
            tok_dummy = Path(tmp) / "tok.txt"
            tok_dummy.write_text("dummy\n", encoding="utf-8")
            empty_tools_sha = hashlib.sha256(b'{"tools":[]}').hexdigest()
            with mock.patch.dict(os.environ, hostile_env, clear=False):
                mcp_stdio.verify_surrogate_tools_list_sha256(
                    endpoint="http://127.0.0.1:1",
                    token_file=tok_dummy,
                    expected_sha256=empty_tools_sha,
                    python_executable=str(spy_py),
                )
            captured_mcp_env = json.loads(env_spy_out.read_text(encoding="utf-8"))
            for forbidden_k in hostile_env:
                if forbidden_k in expected_allowed:
                    continue
                self.assertNotIn(forbidden_k, captured_mcp_env)

    def test_backend_binary_tag_verification_and_empty_db_enforcement(self) -> None:
        """inspect_rsia_binary checks commit + migration digest values + registered binary SHA-256; RsiaServeProcess refuses non-empty DB."""
        from eval.memmin import rsia_backend

        # Registered release digest is intentionally empty until formally registered.
        self.assertEqual(rsia_backend.REGISTERED_KERNEL_BINARY_SHA256, "")
        mig_dir = self.smoke.REPO_ROOT / "crates" / "evo-storage" / "migrations"
        real_kernel_digests = {
            m: hashlib.sha256((mig_dir / m).read_bytes()).hexdigest()
            for m in sorted(rsia_backend.REQUIRED_KERNEL_SCHEMA_MIGRATIONS)
        }

        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "fake-rsia"
            fake_bin.write_text(
                f"#!{sys.executable}\nimport sys\nprint('rsia 0.2.0')\n",
                encoding="utf-8",
            )
            os.chmod(fake_bin, 0o755)
            bin_sha = rsia_backend.sha256_file(fake_bin)

            v101_health = {
                "version": "0.2.0",
                "git_sha": rsia_backend.REQUIRED_KERNEL_COMMIT_SHA,
                "schema_digests": real_kernel_digests,
                "guarantee_tier": "default_local_single_tenant",
                "bank_epoch_id": None,
            }

            # Default empty REGISTERED_KERNEL_BINARY_SHA256 MUST keep matches_v1_0_1_kernel_tag=False
            # even when git_sha, migration digest values, and expected_binary_sha256 all match.
            unregistered_info = rsia_backend.inspect_rsia_binary(
                fake_bin,
                health_v1=v101_health,
                expected_binary_sha256=bin_sha,
            )
            self.assertTrue(unregistered_info["git_sha_matches"])
            self.assertTrue(unregistered_info["schema_digests_match"])
            self.assertTrue(unregistered_info["binary_sha256_matches_expected"])
            self.assertFalse(unregistered_info["registered_binary_sha256_set"])
            self.assertFalse(unregistered_info["binary_sha256_matches_registered"])
            self.assertFalse(unregistered_info["matches_v1_0_1_kernel_tag"])

            # With registered_binary_sha256 AND matching expected_binary_sha256, tag matches.
            ok_info = rsia_backend.inspect_rsia_binary(
                fake_bin,
                health_v1=v101_health,
                expected_binary_sha256=bin_sha,
                registered_binary_sha256=bin_sha,
            )
            self.assertTrue(ok_info["matches_v1_0_1_kernel_tag"])
            self.assertTrue(ok_info["schema_digests_match"])
            self.assertTrue(ok_info["binary_sha256_matches_registered"])
            self.assertEqual(ok_info["binary_sha256"], bin_sha)
            self.assertEqual(ok_info["binary_cli_version"], "rsia 0.2.0")

            # Omitting expected_binary_sha256 or passing a wrong one MUST NOT match.
            self.assertFalse(
                rsia_backend.inspect_rsia_binary(
                    fake_bin,
                    health_v1=v101_health,
                    expected_binary_sha256=None,
                    registered_binary_sha256=bin_sha,
                )["matches_v1_0_1_kernel_tag"]
            )
            self.assertFalse(
                rsia_backend.inspect_rsia_binary(
                    fake_bin,
                    health_v1=v101_health,
                    expected_binary_sha256="f" * 64,
                    registered_binary_sha256=bin_sha,
                )["matches_v1_0_1_kernel_tag"]
            )
            # Mismatched registered digest vs on-disk binary MUST NOT match.
            self.assertFalse(
                rsia_backend.inspect_rsia_binary(
                    fake_bin,
                    health_v1=v101_health,
                    expected_binary_sha256=bin_sha,
                    registered_binary_sha256="e" * 64,
                )["matches_v1_0_1_kernel_tag"]
            )

            # Spoofed git_sha with placeholder/wrong migration digest values MUST NOT match.
            placeholder_digests = dict(
                v101_health,
                schema_digests={
                    m: "0" * 64 for m in sorted(rsia_backend.REQUIRED_KERNEL_SCHEMA_MIGRATIONS)
                },
            )
            ph_info = rsia_backend.inspect_rsia_binary(
                fake_bin,
                health_v1=placeholder_digests,
                expected_binary_sha256=bin_sha,
                registered_binary_sha256=bin_sha,
            )
            self.assertFalse(ph_info["schema_digests_match"])
            self.assertFalse(ph_info["matches_v1_0_1_kernel_tag"])

            # Single-character tamper in one migration digest value MUST NOT match.
            orig_d = real_kernel_digests["0001_runtime.sql"]
            tampered_d = ("1" if orig_d[0] == "0" else "0") + orig_d[1:]
            tampered_health = dict(
                v101_health,
                schema_digests={**real_kernel_digests, "0001_runtime.sql": tampered_d},
            )
            self.assertFalse(
                rsia_backend.inspect_rsia_binary(
                    fake_bin,
                    health_v1=tampered_health,
                    expected_binary_sha256=bin_sha,
                    registered_binary_sha256=bin_sha,
                )["matches_v1_0_1_kernel_tag"]
            )

            # Wrong git_sha must NOT match rsia-v1.0.1-kernel.
            bad_sha = dict(v101_health, git_sha="1" * 40)
            self.assertFalse(
                rsia_backend.inspect_rsia_binary(
                    fake_bin,
                    health_v1=bad_sha,
                    expected_binary_sha256=bin_sha,
                    registered_binary_sha256=bin_sha,
                )["matches_v1_0_1_kernel_tag"]
            )
            # Any extra schema migration beyond the kernel set must NOT match rsia-v1.0.1-kernel.
            extra_mig = dict(
                v101_health,
                schema_digests={
                    **v101_health["schema_digests"],
                    "9999_extra_schema.sql": "1" * 64,
                },
            )
            self.assertFalse(
                rsia_backend.inspect_rsia_binary(
                    fake_bin,
                    health_v1=extra_mig,
                    expected_binary_sha256=bin_sha,
                    registered_binary_sha256=bin_sha,
                )["matches_v1_0_1_kernel_tag"]
            )
            # Missing a required kernel migration must also NOT match rsia-v1.0.1-kernel.
            missing_mig = dict(
                v101_health,
                schema_digests={
                    k: v
                    for k, v in v101_health["schema_digests"].items()
                    if k != "0008_root_stage_plan.sql"
                },
            )
            self.assertFalse(
                rsia_backend.inspect_rsia_binary(
                    fake_bin,
                    health_v1=missing_mig,
                    expected_binary_sha256=bin_sha,
                    registered_binary_sha256=bin_sha,
                )["matches_v1_0_1_kernel_tag"]
            )

            # Single-identity empty DB enforcement: pre-existing DB file must be refused.
            existing_db = Path(tmp) / "preexisting.sqlite3"
            existing_db.write_bytes(b"not-empty")
            with self.assertRaises(ValueError):
                rsia_backend.RsiaServeProcess(
                    rsia_binary=fake_bin,
                    db_path=existing_db,
                    http_token="token-long-enough-123456",
                    require_empty_db=True,
                )

    def test_sqlite_run_id_verification_rejects_fabricated_run_ids_and_lc02a_complete_requires_real_backend(
        self,
    ) -> None:
        """Fabricated backend run IDs fail SQLite verification; lc02a_complete stays False without real unified v1.0.1 backend."""
        import sqlite3
        from eval.memmin import rsia_backend

        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "rsia.sqlite3"
            conn = sqlite3.connect(str(db))
            try:
                conn.execute(
                    "CREATE TABLE objects (namespace TEXT, kind TEXT, id TEXT, owner TEXT, body TEXT, revision INTEGER)"
                )
                conn.execute(
                    "CREATE TABLE idempotency (namespace TEXT, actor TEXT, operation TEXT, request_key TEXT, payload_hash TEXT, subject_id TEXT, response TEXT, redacted INTEGER)"
                )
                conn.execute(
                    "INSERT INTO objects VALUES ('ns1', 'artifact', 'run-real-001', 'a1', '{\"id\":\"run-real-001\"}', 1)"
                )
                conn.execute(
                    "INSERT INTO idempotency VALUES ('ns1', 'a1', 'service.prepare', 'k1', 'h1', 'run-real-001', '{}', 0)"
                )
                conn.execute(
                    "INSERT INTO objects VALUES ('ns1', 'artifact', 'run-obj-only', 'a1', '{\"id\":\"run-obj-only\"}', 1)"
                )
                conn.commit()
            finally:
                conn.close()

            # Also verify WAL-mode SQLite DBs (as created by real rsia serve, even after -shm removal)
            # are readable via verify_run_ids_in_sqlite without OperationalError.
            wal_db = Path(tmp) / "rsia-wal.sqlite3"
            wconn = sqlite3.connect(str(wal_db))
            try:
                wconn.execute("PRAGMA journal_mode = WAL")
                wconn.execute(
                    "CREATE TABLE objects (namespace TEXT, kind TEXT, id TEXT, owner TEXT, body TEXT, revision INTEGER)"
                )
                wconn.execute(
                    "CREATE TABLE idempotency (namespace TEXT, actor TEXT, operation TEXT, request_key TEXT, payload_hash TEXT, subject_id TEXT, response TEXT, redacted INTEGER)"
                )
                wconn.execute(
                    "INSERT INTO objects VALUES ('ns1', 'artifact', 'run-wal-001', 'a1', '{\"id\":\"run-wal-001\"}', 1)"
                )
                wconn.execute(
                    "INSERT INTO idempotency VALUES ('ns1', 'a1', 'service.prepare', 'k-wal', 'h1', 'run-wal-001', '{}', 0)"
                )
                wconn.commit()
            finally:
                wconn.close()
            for suffix in ("-shm",):
                shm_p = Path(str(wal_db) + suffix)
                if shm_p.exists():
                    shm_p.unlink()
            wal_good = rsia_backend.verify_run_ids_in_sqlite(
                wal_db, namespace="ns1", expected_run_ids=["run-wal-001"], actor="a1"
            )
            self.assertTrue(wal_good["verified"])
            wal_fake = rsia_backend.verify_run_ids_in_sqlite(
                wal_db, namespace="ns1", expected_run_ids=["run-wal-fake"], actor="a1"
            )
            self.assertFalse(wal_fake["verified"])

            good = rsia_backend.verify_run_ids_in_sqlite(
                db, namespace="ns1", expected_run_ids=["run-real-001"], actor="a1"
            )
            self.assertTrue(good["verified"])

            fake = rsia_backend.verify_run_ids_in_sqlite(
                db,
                namespace="ns1",
                expected_run_ids=["run-real-001", "run-fabricated-999"],
                actor="a1",
            )
            self.assertFalse(fake["verified"])
            self.assertEqual(fake["missing_in_objects"], ["run-fabricated-999"])
            self.assertEqual(fake["missing_in_idempotency"], ["run-fabricated-999"])

            obj_only = rsia_backend.verify_run_ids_in_sqlite(
                db, namespace="ns1", expected_run_ids=["run-obj-only"], actor="a1"
            )
            self.assertFalse(obj_only["verified"])
            self.assertEqual(obj_only["missing_in_idempotency"], ["run-obj-only"])

            self.assertFalse(
                rsia_backend.verify_run_ids_in_sqlite(
                    Path(tmp) / "missing.sqlite3",
                    namespace="ns1",
                    expected_run_ids=["run-real-001"],
                )["verified"]
            )
            self.assertFalse(
                rsia_backend.verify_run_ids_in_sqlite(
                    db, namespace="ns1", expected_run_ids=[]
                )["verified"]
            )

        # Mutant kill: live_bwrap WITHOUT real rsia_binary MUST NEVER yield lc02a_complete=True.
        bwrap_mod = self.smoke.runner_mod.bwrap_mod
        fake_env = bwrap_mod.BwrapEnvironmentRecord(
            schema=bwrap_mod.BWRAP_ENV_RECORD_SCHEMA,
            bwrap_path="/usr/bin/bwrap",
            bwrap_version="bubblewrap 0.9.0",
            bwrap_sha256="a" * 64,
            platform="linux",
            self_check_ok=True,
        )
        fake_item = {
            "passed": True,
            "tags_pushed": 0,
            "dispatch_records": [
                {"endpoint": "http://127.0.0.1:18080/v1/messages", "allowed": True}
            ],
            "real_credential_findings": 0,
            "disallowed_egress_attempts": 0,
            "invalid_budget_stopped": {
                "real_credential_findings": 0,
                "disallowed_egress_attempts": 0,
                "skill_deliveries_treat": 0,
                "skill_deliveries_ctrl": 0,
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            with (
                mock.patch.object(bwrap_mod, "self_check_bwrap", return_value=fake_env),
                mock.patch.object(
                    self.smoke, "verify_item1_gate0_registration", return_value=fake_item
                ),
                mock.patch.object(
                    self.smoke,
                    "verify_item2_5_6_cluster_f7_host_configs_and_recompute",
                    return_value=fake_item,
                ),
                mock.patch.object(
                    self.smoke, "verify_item3_three_layer_hard_stop", return_value=fake_item
                ),
                mock.patch.object(
                    self.smoke, "verify_item4_v335_rules", return_value=fake_item
                ),
                mock.patch.object(
                    self.smoke,
                    "verify_live_bwrap_session_and_grader_smoke",
                    return_value={
                        "passed": True,
                        "paid_calls": 0,
                        "dispatch_records_checked": 6,
                        "dispatch_records": fake_item["dispatch_records"] * 6,
                        "bwrap_self_check_ok": True,
                    },
                ),
            ):
                bwrap_only = self.smoke.run_lc02a_smoke(
                    Path(tmp), require_live_bwrap=True, rsia_binary=None
                )
        self.assertTrue(bwrap_only["passed"])
        self.assertFalse(bwrap_only["lc02a_complete"])
        self.assertEqual(bwrap_only["real_backend_hooks"], "not_run")
        self.assertEqual(bwrap_only["unified_bwrap_real_backend"], "not_run")

        # Mutant kill: unified run with non-v1.0.1 binary MUST keep lc02a_complete=False,
        # and unified run with v1.0.1 binary + SQLite-verified + zero leaks + 3 allowed stand-ins yields True.
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "fake-rsia"
            fake_bin.write_text("#!/bin/sh\necho rsia 0.2.0\n", encoding="utf-8")
            os.chmod(fake_bin, 0o755)
            base_unified = {
                "passed": True,
                "in_live_bwrap": True,
                "bwrap_self_check_ok": True,
                "bwrap_isolated_mode_all": True,
                "in_bwrap_checks_executed_all": True,
                "shared_hooks_byte_identical": True,
                "hook_executed_inside_sandbox": True,
                "mcp_executed_inside_sandbox": True,
                "sqlite_run_ids_verified": True,
                "canary_checkpoints_real_passed": True,
                "memmin_jsonl_echo_leaks": 0,
                "real_credential_findings": 0,
                "disallowed_egress_attempts": 0,
                "skill_deliveries_treat": 0,
                "skill_deliveries_ctrl": 0,
                "dispatch_records": fake_item["dispatch_records"] * 6,
                "backend_binary": {
                    "binary_sha256": "b" * 64,
                    "binary_cli_version": "rsia 0.2.0",
                    "binary_git_sha": "1" * 40,
                    "required_kernel_tag": "rsia-v1.0.1-kernel",
                    "required_kernel_commit_sha": rsia_backend.REQUIRED_KERNEL_COMMIT_SHA,
                    "git_sha_matches": False,
                    "schema_digests_match": False,
                    "registered_binary_sha256_set": False,
                    "binary_sha256_matches_registered": False,
                    "matches_v1_0_1_kernel_tag": False,
                },
            }
            with (
                mock.patch.object(bwrap_mod, "self_check_bwrap", return_value=fake_env),
                mock.patch.object(
                    self.smoke, "verify_item1_gate0_registration", return_value=fake_item
                ),
                mock.patch.object(
                    self.smoke,
                    "verify_item2_5_6_cluster_f7_host_configs_and_recompute",
                    return_value=fake_item,
                ),
                mock.patch.object(
                    self.smoke, "verify_item3_three_layer_hard_stop", return_value=fake_item
                ),
                mock.patch.object(
                    self.smoke, "verify_item4_v335_rules", return_value=fake_item
                ),
                mock.patch.object(
                    self.smoke,
                    "verify_unified_bwrap_real_backend_smoke",
                    return_value=base_unified,
                ),
            ):
                rep_non_tag = self.smoke.run_lc02a_smoke(
                    Path(tmp), require_live_bwrap=True, rsia_binary=fake_bin
                )
                self.assertTrue(rep_non_tag["passed"])
                self.assertFalse(rep_non_tag["lc02a_complete"])
                self.assertTrue(
                    any(
                        s.startswith("backend_binary_not_rsia_v1_0_1_kernel:")
                        for s in rep_non_tag["stand_ins"]
                    )
                )

            v101_unified = {
                **base_unified,
                "backend_binary": {
                    **base_unified["backend_binary"],
                    "binary_git_sha": rsia_backend.REQUIRED_KERNEL_COMMIT_SHA,
                    "git_sha_matches": True,
                    "schema_digests_match": True,
                    "registered_binary_sha256_set": True,
                    "binary_sha256_matches_registered": True,
                    "matches_v1_0_1_kernel_tag": True,
                },
            }
            # Mutant kill: if in_bwrap_checks_executed_all is False, lc02a_complete MUST be False
            # even when passed=True and backend_binary matches rsia-v1.0.1-kernel.
            v101_without_bwrap_checks = {
                **v101_unified,
                "in_bwrap_checks_executed_all": False,
            }
            with (
                mock.patch.object(bwrap_mod, "self_check_bwrap", return_value=fake_env),
                mock.patch.object(
                    self.smoke, "verify_item1_gate0_registration", return_value=fake_item
                ),
                mock.patch.object(
                    self.smoke,
                    "verify_item2_5_6_cluster_f7_host_configs_and_recompute",
                    return_value=fake_item,
                ),
                mock.patch.object(
                    self.smoke, "verify_item3_three_layer_hard_stop", return_value=fake_item
                ),
                mock.patch.object(
                    self.smoke, "verify_item4_v335_rules", return_value=fake_item
                ),
                mock.patch.object(
                    self.smoke,
                    "verify_unified_bwrap_real_backend_smoke",
                    return_value=v101_without_bwrap_checks,
                ),
            ):
                rep_no_bwrap_checks = self.smoke.run_lc02a_smoke(
                    Path(tmp), require_live_bwrap=True, rsia_binary=fake_bin
                )
                self.assertFalse(rep_no_bwrap_checks["lc02a_complete"])
                self.assertTrue(
                    any(
                        s.startswith("in_bwrap_checks_not_executed:")
                        for s in rep_no_bwrap_checks["stand_ins"]
                    )
                )
                # Also prove unified_live_passed itself blocks lc02a_complete independently of stand_ins.
                with mock.patch.object(
                    self.smoke, "_stand_ins_allow_complete", return_value=True
                ):
                    rep_no_bwrap_direct = self.smoke.run_lc02a_smoke(
                        Path(tmp), require_live_bwrap=True, rsia_binary=fake_bin
                    )
                self.assertFalse(rep_no_bwrap_direct["lc02a_complete"])

            with (
                mock.patch.object(bwrap_mod, "self_check_bwrap", return_value=fake_env),
                mock.patch.object(
                    self.smoke, "verify_item1_gate0_registration", return_value=fake_item
                ),
                mock.patch.object(
                    self.smoke,
                    "verify_item2_5_6_cluster_f7_host_configs_and_recompute",
                    return_value=fake_item,
                ),
                mock.patch.object(
                    self.smoke, "verify_item3_three_layer_hard_stop", return_value=fake_item
                ),
                mock.patch.object(
                    self.smoke, "verify_item4_v335_rules", return_value=fake_item
                ),
                mock.patch.object(
                    self.smoke,
                    "verify_unified_bwrap_real_backend_smoke",
                    return_value=v101_unified,
                ),
            ):
                rep_complete = self.smoke.run_lc02a_smoke(
                    Path(tmp), require_live_bwrap=True, rsia_binary=fake_bin
                )
                self.assertTrue(rep_complete["passed"])
                self.assertTrue(rep_complete["lc02a_complete"])
                self.assertEqual(
                    list(rep_complete["stand_ins"]),
                    list(self.smoke.BASE_ALLOWED_STAND_INS),
                )

    def _write_fake_rsia_binary(
        self,
        bin_path: Path,
        *,
        skip_sqlite_write: bool = False,
    ) -> Path:
        """Create a fast stdlib-only test-fixture rsia executable for offline unified-smoke fault injection."""
        script = (
            f"#!{sys.executable}\n"
            "import hashlib, http.server, json, os, signal, sqlite3, sys\n"
            "from pathlib import Path\n"
            f"SKIP_SQLITE = {bool(skip_sqlite_write)!r}\n"
            "TOOLS = {'tools': [{'name': 'evo_prepare', 'description': 'Prepare run'}]}\n"
            "args = sys.argv[1:]\n"
            "if args == ['--version']:\n"
            "    print('rsia 0.2.0')\n"
            "    raise SystemExit(0)\n"
            "if args and args[0] == 'mcp':\n"
            "    for raw in sys.stdin:\n"
            "        line = raw.strip()\n"
            "        if not line:\n"
            "            continue\n"
            "        msg = json.loads(line)\n"
            "        m = msg.get('method')\n"
            "        rid = msg.get('id')\n"
            "        if m == 'initialize':\n"
            "            sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':rid,'result':{'protocolVersion':'2025-06-18'}}, separators=(',',':')) + '\\n')\n"
            "            sys.stdout.flush()\n"
            "        elif m == 'tools/list':\n"
            "            sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':rid,'result':TOOLS}, separators=(',',':')) + '\\n')\n"
            "            sys.stdout.flush()\n"
            "    raise SystemExit(0)\n"
            "if args and args[0] == 'serve':\n"
            "    bind = args[args.index('--bind') + 1]\n"
            "    data_p = Path(args[args.index('--data') + 1])\n"
            "    ns = args[args.index('--namespace') + 1]\n"
            "    actor = args[args.index('--actor') + 1]\n"
            "    token = os.environ.get('RSIA_HTTP_TOKEN', '')\n"
            "    host, port_s = bind.rsplit(':', 1)\n"
            "    data_p.parent.mkdir(parents=True, exist_ok=True)\n"
            "    conn = sqlite3.connect(str(data_p), check_same_thread=False)\n"
            "    conn.execute('PRAGMA journal_mode = WAL')\n"
            "    conn.execute('CREATE TABLE IF NOT EXISTS objects (namespace TEXT, kind TEXT, id TEXT, owner TEXT, body TEXT, revision INTEGER)')\n"
            "    conn.execute('CREATE TABLE IF NOT EXISTS idempotency (namespace TEXT, actor TEXT, operation TEXT, request_key TEXT, payload_hash TEXT, subject_id TEXT, response TEXT, redacted INTEGER)')\n"
            "    conn.commit()\n"
            "    seen = {}\n"
            "    class H(http.server.BaseHTTPRequestHandler):\n"
            "        def log_message(self, fmt, *a):\n"
            "            return\n"
            "        def _send(self, code, obj):\n"
            "            raw = json.dumps(obj, separators=(',',':')).encode('utf-8')\n"
            "            self.send_response(code)\n"
            "            self.send_header('Content-Type', 'application/json')\n"
            "            self.send_header('Content-Length', str(len(raw)))\n"
            "            self.end_headers()\n"
            "            self.wfile.write(raw)\n"
            "        def do_GET(self):\n"
            "            if self.path == '/healthz':\n"
            "                self._send(200, {'ok': True})\n"
            "                return\n"
            "            if self.headers.get('Authorization') != f'Bearer {token}':\n"
            "                self._send(401, {'error': 'unauthorized'})\n"
            "                return\n"
            "            if self.path == '/v1/health':\n"
            "                self._send(200, {'version':'0.2.0','git_sha':'f'*40,'schema_digests':{},'guarantee_tier':'default_local_single_tenant','bank_epoch_id':None})\n"
            "                return\n"
            "            self._send(404, {'error': 'not_found'})\n"
            "        def do_POST(self):\n"
            "            if self.headers.get('Authorization') != f'Bearer {token}':\n"
            "                self._send(401, {'error': 'unauthorized'})\n"
            "                return\n"
            "            n = int(self.headers.get('Content-Length', '0'))\n"
            "            body = json.loads(self.rfile.read(n).decode('utf-8')) if n else {}\n"
            "            if self.path == '/v1/tools/prepare':\n"
            "                rk = str(body.get('request_key', ''))\n"
            "                if rk not in seen:\n"
            "                    rid = 'run-' + hashlib.sha256(f'{ns}:{actor}:{rk}'.encode()).hexdigest()[:12]\n"
            "                    seen[rk] = rid\n"
            "                    if not SKIP_SQLITE:\n"
            "                        conn.execute('INSERT INTO objects VALUES (?,?,?,?,?,?)', (ns, 'artifact', rid, actor, json.dumps({'id': rid}), 1))\n"
            "                        conn.execute('INSERT INTO idempotency VALUES (?,?,?,?,?,?,?,?)', (ns, actor, 'service.prepare', rk, 'h', rid, '{}', 0))\n"
            "                        conn.commit()\n"
            "                self._send(200, {'run': {'id': seen[rk]}, 'skills': []})\n"
            "                return\n"
            "            self._send(404, {'error': 'not_found'})\n"
            "    srv = http.server.ThreadingHTTPServer((host, int(port_s)), H)\n"
            "    def _stop(_sig, _frm):\n"
            "        raise SystemExit(0)\n"
            "    signal.signal(signal.SIGTERM, _stop)\n"
            "    try:\n"
            "        srv.serve_forever()\n"
            "    finally:\n"
            "        srv.server_close()\n"
            "        conn.close()\n"
            "raise SystemExit(2)\n"
        )
        bin_path.write_text(script, encoding="utf-8")
        os.chmod(bin_path, 0o755)
        return bin_path

    def test_unified_smoke_rejects_divergent_arm_hook_or_mcp_configs(self) -> None:
        """If Arm A and Arm B report divergent hooks.json/mcp.json digests, shared_hooks_byte_identical and passed must fail."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            fake_rsia = self._write_fake_rsia_binary(base / "fake-rsia")
            # Baseline clean run passes.
            clean = self.smoke.verify_unified_bwrap_real_backend_smoke(
                base / "clean", rsia_binary=fake_rsia, use_live_bwrap=False
            )
            self.assertTrue(clean["passed"])
            self.assertTrue(clean["shared_hooks_byte_identical"])

            # Single-fault injection: alter Arm B's first session hooks_json_sha256 in meta file.
            orig_read_text = Path.read_text
            meta_reads = [0]

            def _tamper_arm_b_hooks_hash(self_p: Path, *args: object, **kwargs: object) -> str:
                text = orig_read_text(self_p, *args, **kwargs)
                if self_p.name.startswith(".lc02a_session_meta_"):
                    meta_reads[0] += 1
                    if meta_reads[0] == 4:
                        obj = json.loads(text)
                        obj["hooks_json_sha256"] = "0" * 64
                        return json.dumps(obj)
                return text

            with mock.patch.object(Path, "read_text", _tamper_arm_b_hooks_hash):
                bad = self.smoke.verify_unified_bwrap_real_backend_smoke(
                    base / "bad", rsia_binary=fake_rsia, use_live_bwrap=False
                )
            self.assertFalse(bad["shared_hooks_byte_identical"])
            self.assertTrue(bad["hook_executed_inside_sandbox"])
            self.assertTrue(bad["mcp_executed_inside_sandbox"])
            self.assertTrue(bad["sqlite_run_ids_verified"])
            self.assertTrue(bad["f7_passed"])
            self.assertFalse(bad["passed"])

    def test_unified_smoke_rejects_failed_in_sandbox_hook_or_mcp_execution(self) -> None:
        """Non-zero hook or MCP execution returncode must fail hook_executed_inside_sandbox / mcp_executed_inside_sandbox and passed."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            fake_rsia = self._write_fake_rsia_binary(base / "fake-rsia")
            orig_read_text = Path.read_text

            # Case 1: hook_returncode != 0 on one session.
            hook_reads = [0]

            def _tamper_hook_rc(self_p: Path, *args: object, **kwargs: object) -> str:
                text = orig_read_text(self_p, *args, **kwargs)
                if self_p.name.startswith(".lc02a_session_meta_"):
                    hook_reads[0] += 1
                    if hook_reads[0] == 1:
                        obj = json.loads(text)
                        obj["hook_returncode"] = 1
                        return json.dumps(obj)
                return text

            with mock.patch.object(Path, "read_text", _tamper_hook_rc):
                bad_hook = self.smoke.verify_unified_bwrap_real_backend_smoke(
                    base / "bad-hook", rsia_binary=fake_rsia, use_live_bwrap=False
                )
            self.assertFalse(bad_hook["hook_executed_inside_sandbox"])
            self.assertTrue(bad_hook["shared_hooks_byte_identical"])
            self.assertTrue(bad_hook["mcp_executed_inside_sandbox"])
            self.assertTrue(bad_hook["sqlite_run_ids_verified"])
            self.assertFalse(bad_hook["passed"])

            # Case 2: mcp_returncode != 0 on one session.
            mcp_reads = [0]

            def _tamper_mcp_rc(self_p: Path, *args: object, **kwargs: object) -> str:
                text = orig_read_text(self_p, *args, **kwargs)
                if self_p.name.startswith(".lc02a_session_meta_"):
                    mcp_reads[0] += 1
                    if mcp_reads[0] == 1:
                        obj = json.loads(text)
                        obj["mcp_returncode"] = 1
                        return json.dumps(obj)
                return text

            with mock.patch.object(Path, "read_text", _tamper_mcp_rc):
                bad_mcp = self.smoke.verify_unified_bwrap_real_backend_smoke(
                    base / "bad-mcp", rsia_binary=fake_rsia, use_live_bwrap=False
                )
            self.assertTrue(bad_mcp["hook_executed_inside_sandbox"])
            self.assertTrue(bad_mcp["shared_hooks_byte_identical"])
            self.assertFalse(bad_mcp["mcp_executed_inside_sandbox"])
            self.assertTrue(bad_mcp["sqlite_run_ids_verified"])
            self.assertFalse(bad_mcp["passed"])

    def test_unified_smoke_rejects_mismatched_tools_list_sha256(self) -> None:
        """If surrogate tools/list diverges from rsia mcp baseline, mcp_executed_inside_sandbox and passed must fail."""
        from eval.memmin import server as memmin_server

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            fake_rsia = self._write_fake_rsia_binary(base / "fake-rsia")
            orig_init = memmin_server.MemMinSurrogateServer.__init__

            def _tampered_tools_init(
                self_srv: object, *args: object, **kwargs: object
            ) -> None:
                kwargs = dict(kwargs)
                kwargs["canonical_tools_list_bytes"] = b'{"tools":[{"name":"tampered"}]}'
                orig_init(self_srv, *args, **kwargs)

            with mock.patch.object(
                memmin_server.MemMinSurrogateServer, "__init__", _tampered_tools_init
            ):
                bad_tools = self.smoke.verify_unified_bwrap_real_backend_smoke(
                    base / "bad-tools", rsia_binary=fake_rsia, use_live_bwrap=False
                )
            self.assertNotEqual(
                bad_tools["arm_a_mcp_tools_list_sha256"],
                bad_tools["rsia_mcp_tools_list_sha256"],
            )
            self.assertTrue(bad_tools["shared_hooks_byte_identical"])
            self.assertTrue(bad_tools["hook_executed_inside_sandbox"])
            self.assertTrue(bad_tools["sqlite_run_ids_verified"])
            self.assertTrue(bad_tools["f7_passed"])
            self.assertFalse(bad_tools["mcp_executed_inside_sandbox"])
            self.assertFalse(bad_tools["passed"])

    def test_unified_smoke_rejects_unpersisted_sqlite_run_ids(self) -> None:
        """If backend reports run IDs over HTTP without persisting them to SQLite, sqlite_run_ids_verified and passed must fail."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            fake_rsia_no_db = self._write_fake_rsia_binary(
                base / "fake-rsia-nodb", skip_sqlite_write=True
            )
            bad_sql = self.smoke.verify_unified_bwrap_real_backend_smoke(
                base / "bad-sql", rsia_binary=fake_rsia_no_db, use_live_bwrap=False
            )
            self.assertTrue(bad_sql["shared_hooks_byte_identical"])
            self.assertTrue(bad_sql["hook_executed_inside_sandbox"])
            self.assertTrue(bad_sql["mcp_executed_inside_sandbox"])
            self.assertTrue(bad_sql["f7_passed"])
            self.assertFalse(bad_sql["sqlite_run_ids_verified"])
            self.assertFalse(bad_sql["passed"])

    def _make_fake_toolchain_for_tag_build(
        self,
        tools_dir: Path,
        *,
        rustc_version_line: str = "rustc 1.98.1 (test-hash 2026-01-01)",
        build_log: Path | None = None,
        built_binary_script: str | None = None,
        capture_rel_file: str | None = None,
    ) -> tuple[Path, Path]:
        """Create stand-in cargo & rustc executables for fast offline tag-build tests."""
        tools_dir.mkdir(parents=True, exist_ok=True)
        rustc_path = tools_dir / "rustc"
        rustc_path.write_text(
            f"#!{sys.executable}\n"
            "import sys\n"
            f"print({rustc_version_line!r})\n",
            encoding="utf-8",
        )
        os.chmod(rustc_path, 0o755)

        bin_body = (
            built_binary_script
            if built_binary_script is not None
            else (
                f"#!{sys.executable}\n"
                "print('rsia 0.2.0')\n"
            )
        )
        log_stmt = (
            f"with open({str(build_log)!r}, 'a', encoding='utf-8') as _lf:\n"
            "    _rec = {\n"
            "        'argv': sys.argv[1:],\n"
            "        'leaked_env': sorted([\n"
            "            k for k in os.environ\n"
            "            if k.startswith('RSIA_') or k.startswith('GIT_')\n"
            "            or k in (\n"
            "                'ANTHROPIC_API_KEY', 'OPENAI_API_KEY', 'HTTP_PROXY', 'HTTPS_PROXY',\n"
            "                'RUSTFLAGS', 'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER',\n"
            "                'CARGO_ENCODED_RUSTFLAGS', 'CARGO_BUILD_RUSTC_WRAPPER',\n"
            "                'CC', 'CXX', 'AR',\n"
            "            )\n"
            "        ]),\n"
            "    }\n"
            + (
                f"    _cap_p = pathlib.Path({capture_rel_file!r})\n"
                "    _rec['captured_file'] = _cap_p.read_text(encoding='utf-8') if _cap_p.is_file() else None\n"
                if capture_rel_file is not None
                else ""
            )
            + "    _lf.write(json.dumps(_rec) + '\\n')\n"
            if build_log is not None
            else ""
        )
        cargo_path = tools_dir / "cargo"
        cargo_path.write_text(
            f"#!{sys.executable}\n"
            "import json, os, pathlib, sys\n"
            f"{log_stmt}"
            "tdir = pathlib.Path(os.environ['CARGO_TARGET_DIR']) / 'debug'\n"
            "tdir.mkdir(parents=True, exist_ok=True)\n"
            "out = tdir / 'rsia'\n"
            f"out.write_text({bin_body!r}, encoding='utf-8')\n"
            "os.chmod(out, 0o755)\n",
            encoding="utf-8",
        )
        os.chmod(cargo_path, 0o755)
        return cargo_path, rustc_path

    @contextmanager
    def _synthetic_v101_repo_context(
        self,
        repo_dir: Path,
        *,
        extra_files: Mapping[str, bytes] | None = None,
    ):
        """Create a self-contained tagged git repo for offline tag-build tests (works in shallow clones)."""
        from eval.memmin import rsia_backend

        repo_dir.mkdir(parents=True, exist_ok=True)
        git_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_NO_REPLACE_OBJECTS": "1",
        }
        git_base = [
            "git",
            "-C",
            str(repo_dir),
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
        ]
        subprocess.run(["git", "-C", str(repo_dir), "init", "-q"], env=git_env, check=True)

        lock_bytes = b"# synthetic Cargo.lock for offline tag-build unit tests\nversion = 4\n"
        (repo_dir / "Cargo.lock").write_bytes(lock_bytes)
        lock_sha256 = hashlib.sha256(lock_bytes).hexdigest()

        (repo_dir / "rust-toolchain.toml").write_text(
            f'[toolchain]\nchannel = "{rsia_backend.REQUIRED_KERNEL_TOOLCHAIN_CHANNEL}"\n',
            encoding="utf-8",
        )

        src_mig_dir = REPO_ROOT / "crates" / "evo-storage" / "migrations"
        dst_mig_dir = repo_dir / "crates" / "evo-storage" / "migrations"
        dst_mig_dir.mkdir(parents=True, exist_ok=True)
        for mig_name in sorted(rsia_backend.REQUIRED_KERNEL_SCHEMA_MIGRATIONS):
            (dst_mig_dir / mig_name).write_bytes((src_mig_dir / mig_name).read_bytes())

        if extra_files:
            for rel, raw in extra_files.items():
                p = repo_dir / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(raw)

        subprocess.run([*git_base, "add", "."], env=git_env, check=True)
        subprocess.run([*git_base, "commit", "-q", "-m", "synthetic v1.0.1 tag fixture"], env=git_env, check=True)
        commit_sha = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            env=git_env,
            check=True,
        ).stdout.strip().lower()
        subprocess.run(
            [
                *git_base,
                "tag",
                "-a",
                rsia_backend.REQUIRED_KERNEL_TAG,
                "-m",
                "synthetic test tag",
                "HEAD",
            ],
            env=git_env,
            check=True,
        )

        with ExitStack() as stack:
            stack.enter_context(
                mock.patch.object(rsia_backend, "REQUIRED_KERNEL_COMMIT_SHA", commit_sha)
            )
            stack.enter_context(
                mock.patch.object(rsia_backend, "REQUIRED_KERNEL_CARGO_LOCK_SHA256", lock_sha256)
            )
            yield repo_dir, commit_sha, lock_sha256

    def test_v1_0_1_pinned_constants_and_missing_tag_refusal(self) -> None:
        """Pinned v1.0.1 constants are exact and a shallow/tagless repo always fails closed."""
        from eval.memmin import rsia_backend

        self.assertEqual(rsia_backend.REQUIRED_KERNEL_TAG, "rsia-v1.0.1-kernel")
        self.assertEqual(
            rsia_backend.REQUIRED_KERNEL_COMMIT_SHA,
            "e96a11bf66333f7a8c9c839571ef38033e375813",
        )
        self.assertEqual(
            rsia_backend.REQUIRED_KERNEL_CARGO_LOCK_SHA256,
            "471156a099a85f87b828a6bdd5dad4532c6be24ab05df576626d47561668195d",
        )
        self.assertEqual(rsia_backend.REQUIRED_KERNEL_TOOLCHAIN_CHANNEL, "1.98.1")
        self.assertEqual(
            rsia_backend.REQUIRED_KERNEL_SCHEMA_BUNDLE_SHA256,
            "bbf9136bb07b3b524ddcd60bdd5455b8996f4671660d8181a4411ebcbcd2b6f0",
        )
        self.assertEqual(rsia_backend.REGISTERED_KERNEL_BINARY_SHA256, "")

        with tempfile.TemporaryDirectory(prefix="rsia-lc02a-pin-") as tmp:
            base = Path(tmp)
            fake_cargo, _ = self._make_fake_toolchain_for_tag_build(base / "tools")
            git_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_CONFIG_NOSYSTEM": "1",
            }
            tagless = base / "tagless-repo"
            tagless.mkdir()
            subprocess.run(["git", "-C", str(tagless), "init", "-q"], env=git_env, check=True)
            (tagless / "README.md").write_text("shallow\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(tagless), "add", "README.md"], env=git_env, check=True)
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(tagless),
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=test@example.invalid",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "-q",
                    "-m",
                    "init",
                ],
                env=git_env,
                check=True,
            )
            with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_missing:
                rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                    tagless,
                    work_root=base / "run-tagless",
                    cargo_bin=str(fake_cargo),
                )
            self.assertIn("not found", str(ctx_missing.exception))

    def test_real_repo_v1_0_1_tag_unpatched_when_present(self) -> None:
        """Verify real REPO_ROOT rsia-v1.0.1-kernel tag unpatched (including full tree blob parity) when tag is present; explicitly skip on shallow checkouts."""
        from eval.memmin import rsia_backend

        tag_probe = subprocess.run(
            [
                "git",
                "-C",
                str(REPO_ROOT),
                "rev-parse",
                "--verify",
                f"refs/tags/{rsia_backend.REQUIRED_KERNEL_TAG}^{{commit}}",
            ],
            capture_output=True,
            text=True,
            env=rsia_backend._clean_git_env(),
            check=False,
        )
        if tag_probe.returncode != 0:
            with tempfile.TemporaryDirectory(prefix="rsia-lc02a-shallow-") as tmp:
                base = Path(tmp)
                fake_cargo, _ = self._make_fake_toolchain_for_tag_build(base / "tools")
                with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_repo:
                    rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                        REPO_ROOT,
                        work_root=base / "run-shallow-repo",
                        cargo_bin=str(fake_cargo),
                    )
                self.assertIn("not found", str(ctx_repo.exception))
            skip_msg = (
                f"SKIP: {rsia_backend.REQUIRED_KERNEL_TAG!r} tag is absent in shallow checkout of {REPO_ROOT}; "
                "fail-closed refusal on missing tag was verified, skipping live full-clone tag build check"
            )
            print(skip_msg, file=sys.stderr)
            self.skipTest(skip_msg)

        with tempfile.TemporaryDirectory(prefix="rsia-lc02a-real-tag-") as tmp:
            base = Path(tmp)
            fake_cargo, _ = self._make_fake_toolchain_for_tag_build(base / "tools")
            real_build = rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                REPO_ROOT,
                work_root=base / "run-real-tag",
                cargo_bin=str(fake_cargo),
            )
            self.assertEqual(real_build.commit_sha, rsia_backend.REQUIRED_KERNEL_COMMIT_SHA)
            self.assertEqual(
                real_build.cargo_lock_sha256, rsia_backend.REQUIRED_KERNEL_CARGO_LOCK_SHA256
            )
            self.assertEqual(
                real_build.toolchain_channel, rsia_backend.REQUIRED_KERNEL_TOOLCHAIN_CHANNEL
            )
            self.assertEqual(
                real_build.schema_bundle_sha256,
                rsia_backend.REQUIRED_KERNEL_SCHEMA_BUNDLE_SHA256,
            )
            mig_dir = REPO_ROOT / "crates" / "evo-storage" / "migrations"
            real_digests = {
                m: hashlib.sha256((mig_dir / m).read_bytes()).hexdigest()
                for m in sorted(rsia_backend.REQUIRED_KERNEL_SCHEMA_MIGRATIONS)
            }
            real_info = rsia_backend.inspect_rsia_binary(
                real_build.binary_path,
                health_v1={
                    "version": "0.2.0",
                    "git_sha": rsia_backend.REQUIRED_KERNEL_COMMIT_SHA,
                    "schema_digests": real_digests,
                    "guarantee_tier": "default_local_single_tenant",
                    "bank_epoch_id": None,
                },
                in_process_tag_build=real_build,
            )
            self.assertEqual(real_info["backend_identity"], "built_from_tag")
            self.assertFalse(real_info["paid_entry_eligible"])

    def test_paid_entry_refuses_built_from_tag_and_empty_registered_digest(self) -> None:
        """built_from_tag is separated from registered_digest; paid entry accepts ONLY registered_digest and refuses empty REGISTERED_KERNEL_BINARY_SHA256."""
        from eval.memmin import rsia_backend

        self.assertEqual(rsia_backend.REGISTERED_KERNEL_BINARY_SHA256, "")
        mig_dir = self.smoke.REPO_ROOT / "crates" / "evo-storage" / "migrations"
        real_kernel_digests = {
            m: hashlib.sha256((mig_dir / m).read_bytes()).hexdigest()
            for m in sorted(rsia_backend.REQUIRED_KERNEL_SCHEMA_MIGRATIONS)
        }

        with tempfile.TemporaryDirectory(prefix="rsia-lc02a-paid-gate-") as tmp:
            base = Path(tmp)
            fake_cargo, _fake_rustc = self._make_fake_toolchain_for_tag_build(base / "tools")
            with self._synthetic_v101_repo_context(base / "synth-repo") as (
                synth_repo,
                synth_commit,
                synth_lock_sha,
            ):
                v101_health = {
                    "version": "0.2.0",
                    "git_sha": synth_commit,
                    "schema_digests": real_kernel_digests,
                    "guarantee_tier": "default_local_single_tenant",
                    "bank_epoch_id": None,
                }
                tag_build = rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                    synth_repo,
                    work_root=base / "build-work",
                    cargo_bin=str(fake_cargo),
                )
                self.assertEqual(tag_build.commit_sha, synth_commit)
                self.assertEqual(tag_build.cargo_lock_sha256, synth_lock_sha)
                self.assertEqual(tag_build.schema_bundle_sha256, rsia_backend.REQUIRED_KERNEL_SCHEMA_BUNDLE_SHA256)

                built_info = rsia_backend.inspect_rsia_binary(
                    tag_build.binary_path,
                    health_v1=v101_health,
                    in_process_tag_build=tag_build,
                )
                self.assertEqual(built_info["backend_identity"], "built_from_tag")
                self.assertTrue(built_info["built_from_tag_verified"])
                self.assertTrue(built_info["matches_v1_0_1_kernel_tag"])
                self.assertFalse(built_info["paid_entry_eligible"])

                # Paid entry MUST refuse built_from_tag when REGISTERED_KERNEL_BINARY_SHA256 is empty.
                with self.assertRaises(rsia_backend.PaidKernelIdentityError):
                    rsia_backend.require_registered_kernel_binary_for_paid_entry(built_info)

                # Caller override parameter registered_binary_sha256 MUST NOT be accepted on paid entry APIs.
                with self.assertRaises(TypeError):
                    rsia_backend.require_registered_kernel_binary_for_paid_entry(  # type: ignore[call-arg]
                        built_info,
                        registered_binary_sha256=tag_build.binary_sha256,
                    )

                # Paid entry MUST STILL refuse built_from_tag even when module constant REGISTERED_KERNEL_BINARY_SHA256 is set.
                with mock.patch.object(
                    rsia_backend, "REGISTERED_KERNEL_BINARY_SHA256", tag_build.binary_sha256
                ):
                    with self.assertRaises(rsia_backend.PaidKernelIdentityError) as ctx_bft:
                        rsia_backend.require_registered_kernel_binary_for_paid_entry(built_info)
                self.assertIn("built_from_tag", str(ctx_bft.exception))
                self.assertIn("registered_digest", str(ctx_bft.exception))

                # registered_digest succeeds when REGISTERED_KERNEL_BINARY_SHA256 is set & matches,
                # and STILL fails when default REGISTERED_KERNEL_BINARY_SHA256 is empty.
                reg_info = rsia_backend.inspect_rsia_binary(
                    tag_build.binary_path,
                    health_v1=v101_health,
                    expected_binary_sha256=tag_build.binary_sha256,
                    registered_binary_sha256=tag_build.binary_sha256,
                )
                self.assertEqual(reg_info["backend_identity"], "registered_digest")
                self.assertTrue(reg_info["matches_v1_0_1_kernel_tag"])
                self.assertTrue(reg_info["paid_entry_eligible"])
                with mock.patch.object(
                    rsia_backend, "REGISTERED_KERNEL_BINARY_SHA256", tag_build.binary_sha256
                ):
                    self.assertEqual(
                        rsia_backend.require_registered_kernel_binary_for_paid_entry(reg_info),
                        tag_build.binary_sha256,
                    )
                with self.assertRaises(rsia_backend.PaidKernelIdentityError) as ctx_empty_reg:
                    rsia_backend.require_registered_kernel_binary_for_paid_entry(reg_info)
                self.assertIn("REGISTERED_KERNEL_BINARY_SHA256 is empty", str(ctx_empty_reg.exception))

                # Tampered or missing fields in backend_binary_info must also be refused by paid entry.
                with mock.patch.object(
                    rsia_backend, "REGISTERED_KERNEL_BINARY_SHA256", tag_build.binary_sha256
                ):
                    for field_k, bad_v in (
                        ("paid_entry_eligible", False),
                        ("git_sha_matches", False),
                        ("schema_digests_match", False),
                        ("binary_sha256_matches_registered", False),
                        ("binary_sha256", "0" * 64),
                    ):
                        with self.subTest(paid_tamper=field_k):
                            tampered = {**reg_info, field_k: bad_v}
                            with self.assertRaises(rsia_backend.PaidKernelIdentityError):
                                rsia_backend.require_registered_kernel_binary_for_paid_entry(tampered)
                    with self.assertRaises(rsia_backend.PaidKernelIdentityError):
                        rsia_backend.require_registered_kernel_binary_for_paid_entry(None)

    def test_built_from_tag_lc02a_complete_cross_mismatches_and_no_external_proof(self) -> None:
        """lc02a_complete accepts built_from_tag; no external proof or cache flag is accepted; disk tamper and cross-mismatches fail."""
        from eval.memmin import rsia_backend

        mig_dir = self.smoke.REPO_ROOT / "crates" / "evo-storage" / "migrations"
        real_kernel_digests = {
            m: hashlib.sha256((mig_dir / m).read_bytes()).hexdigest()
            for m in sorted(rsia_backend.REQUIRED_KERNEL_SCHEMA_MIGRATIONS)
        }

        with tempfile.TemporaryDirectory(prefix="rsia-lc02a-forge-") as tmp:
            base = Path(tmp)
            fake_cargo, _ = self._make_fake_toolchain_for_tag_build(base / "tools")
            with self._synthetic_v101_repo_context(base / "synth-repo") as (
                synth_repo,
                synth_commit,
                _synth_lock_sha,
            ):
                v101_health = {
                    "version": "0.2.0",
                    "git_sha": synth_commit,
                    "schema_digests": real_kernel_digests,
                    "guarantee_tier": "default_local_single_tenant",
                    "bank_epoch_id": None,
                }
                tag_build = rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                    synth_repo,
                    work_root=base / "build-work",
                    cargo_bin=str(fake_cargo),
                )

                # 1) External non-TagBuildResult provenance object/dict/path MUST raise TypeError.
                for bad_proof in ({"commit_sha": synth_commit}, str(base / "proof.json"), True):
                    with self.assertRaises(TypeError):
                        rsia_backend.inspect_rsia_binary(
                            tag_build.binary_path,
                            health_v1=v101_health,
                            in_process_tag_build=bad_proof,  # type: ignore[arg-type]
                        )

                # 2) TagBuildResult constructed with invalid process token MUST yield unverified.
                forged = rsia_backend.TagBuildResult(
                    binary_path=tag_build.binary_path,
                    binary_sha256=tag_build.binary_sha256,
                    tag=tag_build.tag,
                    commit_sha=tag_build.commit_sha,
                    cargo_lock_sha256=tag_build.cargo_lock_sha256,
                    toolchain_channel=tag_build.toolchain_channel,
                    rustc_version=tag_build.rustc_version,
                    schema_bundle_sha256=tag_build.schema_bundle_sha256,
                    build_duration_secs=0.0,
                    total_duration_secs=0.0,
                    _process_token=b"\x00" * 32,
                )
                forged_info = rsia_backend.inspect_rsia_binary(
                    tag_build.binary_path,
                    health_v1=v101_health,
                    in_process_tag_build=forged,
                )
                self.assertEqual(forged_info["backend_identity"], "unverified")
                self.assertFalse(forged_info["built_from_tag_verified"])
                self.assertFalse(forged_info["matches_v1_0_1_kernel_tag"])

                # 3) Cross-mismatch A: git_sha matches v1.0.1 BUT migration bundle does NOT match -> unverified.
                orig_d = real_kernel_digests["0001_runtime.sql"]
                bad_mig_health = dict(
                    v101_health,
                    schema_digests={
                        **real_kernel_digests,
                        "0001_runtime.sql": ("1" if orig_d[0] == "0" else "0") + orig_d[1:],
                    },
                )
                res_bad_mig_tag = rsia_backend.inspect_rsia_binary(
                    tag_build.binary_path,
                    health_v1=bad_mig_health,
                    in_process_tag_build=tag_build,
                )
                self.assertTrue(res_bad_mig_tag["git_sha_matches"])
                self.assertFalse(res_bad_mig_tag["schema_digests_match"])
                self.assertEqual(res_bad_mig_tag["backend_identity"], "unverified")
                self.assertFalse(res_bad_mig_tag["matches_v1_0_1_kernel_tag"])

                res_bad_mig_reg = rsia_backend.inspect_rsia_binary(
                    tag_build.binary_path,
                    health_v1=bad_mig_health,
                    expected_binary_sha256=tag_build.binary_sha256,
                    registered_binary_sha256=tag_build.binary_sha256,
                )
                self.assertEqual(res_bad_mig_reg["backend_identity"], "unverified")
                self.assertFalse(res_bad_mig_reg["matches_v1_0_1_kernel_tag"])

                # 4) Cross-mismatch B: migration bundle matches v1.0.1 BUT git_sha does NOT match -> unverified.
                bad_sha_health = dict(v101_health, git_sha="2" * 40)
                res_bad_sha_tag = rsia_backend.inspect_rsia_binary(
                    tag_build.binary_path,
                    health_v1=bad_sha_health,
                    in_process_tag_build=tag_build,
                )
                self.assertFalse(res_bad_sha_tag["git_sha_matches"])
                self.assertTrue(res_bad_sha_tag["schema_digests_match"])
                self.assertEqual(res_bad_sha_tag["backend_identity"], "unverified")
                self.assertFalse(res_bad_sha_tag["matches_v1_0_1_kernel_tag"])

                res_bad_sha_reg = rsia_backend.inspect_rsia_binary(
                    tag_build.binary_path,
                    health_v1=bad_sha_health,
                    expected_binary_sha256=tag_build.binary_sha256,
                    registered_binary_sha256=tag_build.binary_sha256,
                )
                self.assertEqual(res_bad_sha_reg["backend_identity"], "unverified")
                self.assertFalse(res_bad_sha_reg["matches_v1_0_1_kernel_tag"])

                # 5) Valid built_from_tag info flows through run_lc02a_smoke to lc02a_complete=True
                # while paid_entry_eligible remains False.
                built_info = rsia_backend.inspect_rsia_binary(
                    tag_build.binary_path,
                    health_v1=v101_health,
                    in_process_tag_build=tag_build,
                )
                bwrap_mod = self.smoke.runner_mod.bwrap_mod
                fake_env = bwrap_mod.BwrapEnvironmentRecord(
                    schema=bwrap_mod.BWRAP_ENV_RECORD_SCHEMA,
                    bwrap_path="/usr/bin/bwrap",
                    bwrap_version="bubblewrap 0.9.0",
                    bwrap_sha256="a" * 64,
                    platform="linux",
                    self_check_ok=True,
                )
                fake_item = {
                    "passed": True,
                    "tags_pushed": 0,
                    "dispatch_records": [
                        {"endpoint": "http://127.0.0.1:18080/v1/messages", "allowed": True}
                    ],
                    "real_credential_findings": 0,
                    "disallowed_egress_attempts": 0,
                    "invalid_budget_stopped": {
                        "real_credential_findings": 0,
                        "disallowed_egress_attempts": 0,
                        "skill_deliveries_treat": 0,
                        "skill_deliveries_ctrl": 0,
                    },
                }
                unified_built = {
                    "passed": True,
                    "in_live_bwrap": True,
                    "bwrap_self_check_ok": True,
                    "bwrap_isolated_mode_all": True,
                    "in_bwrap_checks_executed_all": True,
                    "shared_hooks_byte_identical": True,
                    "hook_executed_inside_sandbox": True,
                    "mcp_executed_inside_sandbox": True,
                    "sqlite_run_ids_verified": True,
                    "canary_checkpoints_real_passed": True,
                    "memmin_jsonl_echo_leaks": 0,
                    "real_credential_findings": 0,
                    "disallowed_egress_attempts": 0,
                    "skill_deliveries_treat": 0,
                    "skill_deliveries_ctrl": 0,
                    "dispatch_records": fake_item["dispatch_records"] * 6,
                    "backend_identity": built_info["backend_identity"],
                    "paid_entry_eligible": built_info["paid_entry_eligible"],
                    "backend_binary": built_info,
                }
                with (
                    mock.patch.object(bwrap_mod, "self_check_bwrap", return_value=fake_env),
                    mock.patch.object(rsia_backend, "build_verified_v1_0_1_kernel_from_tag", return_value=tag_build),
                    mock.patch.object(self.smoke, "verify_item1_gate0_registration", return_value=fake_item),
                    mock.patch.object(self.smoke, "verify_item2_5_6_cluster_f7_host_configs_and_recompute", return_value=fake_item),
                    mock.patch.object(self.smoke, "verify_item3_three_layer_hard_stop", return_value=fake_item),
                    mock.patch.object(self.smoke, "verify_item4_v335_rules", return_value=fake_item),
                    mock.patch.object(self.smoke, "verify_unified_bwrap_real_backend_smoke", return_value=unified_built),
                ):
                    rep = self.smoke.run_lc02a_smoke(
                        base / "smoke-built",
                        require_live_bwrap=True,
                        build_v1_0_1_kernel_from_tag=True,
                    )
                self.assertTrue(rep["passed"])
                self.assertTrue(rep["lc02a_complete"])
                self.assertEqual(rep["backend_identity"], "built_from_tag")
                self.assertFalse(rep["paid_entry_eligible"])
                self.assertEqual(list(rep["stand_ins"]), list(self.smoke.BASE_ALLOWED_STAND_INS))

                # Even if matches_v1_0_1_kernel_tag were True, backend_identity='unverified' MUST block lc02a_complete.
                unverified_unified = {
                    **unified_built,
                    "backend_identity": "unverified",
                    "backend_binary": {
                        **built_info,
                        "backend_identity": "unverified",
                        "matches_v1_0_1_kernel_tag": True,
                    },
                }
                with (
                    mock.patch.object(bwrap_mod, "self_check_bwrap", return_value=fake_env),
                    mock.patch.object(rsia_backend, "build_verified_v1_0_1_kernel_from_tag", return_value=tag_build),
                    mock.patch.object(self.smoke, "verify_item1_gate0_registration", return_value=fake_item),
                    mock.patch.object(self.smoke, "verify_item2_5_6_cluster_f7_host_configs_and_recompute", return_value=fake_item),
                    mock.patch.object(self.smoke, "verify_item3_three_layer_hard_stop", return_value=fake_item),
                    mock.patch.object(self.smoke, "verify_item4_v335_rules", return_value=fake_item),
                    mock.patch.object(self.smoke, "verify_unified_bwrap_real_backend_smoke", return_value=unverified_unified),
                    mock.patch.object(self.smoke, "_stand_ins_allow_complete", return_value=True),
                ):
                    rep_unver = self.smoke.run_lc02a_smoke(
                        base / "smoke-unver",
                        require_live_bwrap=True,
                        build_v1_0_1_kernel_from_tag=True,
                    )
                self.assertFalse(rep_unver["lc02a_complete"])
                self.assertEqual(rep_unver["backend_identity"], "unverified")

                # 6) Mutating binary on disk AFTER build invalidates the in-process result.
                tag_build.binary_path.write_text(
                    tag_build.binary_path.read_text(encoding="utf-8") + "# mutated\n",
                    encoding="utf-8",
                )
                mutated_info = rsia_backend.inspect_rsia_binary(
                    tag_build.binary_path,
                    health_v1=v101_health,
                    in_process_tag_build=tag_build,
                )
                self.assertEqual(mutated_info["backend_identity"], "unverified")
                self.assertFalse(mutated_info["built_from_tag_verified"])
                self.assertFalse(mutated_info["matches_v1_0_1_kernel_tag"])

                # 7) CLI rejects external proof flags, removed cache flag, and invalid flag combinations.
                cli_script = str(REPO_ROOT / "eval" / "runner" / "lc02a_smoke.py")
                for bad_flag in (
                    ["--provenance-proof", str(base / "p.json")],
                    ["--v1-0-1-cache-dir", str(base / "c")],
                ):
                    p_bad = subprocess.run(
                        [sys.executable, cli_script, *bad_flag],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(p_bad.returncode, 0)

                p_combo = subprocess.run(
                    [
                        sys.executable,
                        cli_script,
                        "--build-v1-0-1-kernel-from-tag",
                        "--rsia-binary",
                        str(tag_build.binary_path),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p_combo.returncode, 1)
                self.assertIn("cannot combine", p_combo.stdout)

    def test_tag_build_source_invariants_env_allowlist_and_wrong_tag_single_layer_killers(self) -> None:
        """All source invariants, RUSTFLAGS/RUSTC_WRAPPER env stripping, and independent tag-commit / worktree-HEAD checks fail closed with exact errors."""
        from eval.memmin import rsia_backend

        # Env allowlist MUST NEVER include compiler override keys.
        for forbidden_k in (
            "RUSTFLAGS",
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_BUILD_RUSTC_WRAPPER",
        ):
            self.assertNotIn(forbidden_k, rsia_backend._ALLOWED_TAG_BUILD_ENV_KEYS)

        with tempfile.TemporaryDirectory(prefix="rsia-lc02a-inv-") as tmp:
            base = Path(tmp)
            build_log = base / "cargo-builds.jsonl"
            fake_cargo, fake_rustc = self._make_fake_toolchain_for_tag_build(
                base / "tools-ok", build_log=build_log
            )

            with self._synthetic_v101_repo_context(
                base / "synth-repo", extra_files={"src/sentinel.txt": b"ORIGINAL\n"}
            ) as (synth_repo, synth_commit, _synth_lock_sha):
                # 1) Fresh build strips ambient RSIA_*, GIT_*, provider secrets, RUSTFLAGS, and RUSTC_WRAPPER.
                ambient_dirty = {
                    "RSIA_GIT_SHA": "0" * 40,
                    "RSIA_HTTP_TOKEN": "ambient-secret-token",
                    "ANTHROPIC_API_KEY": "sk-ant-must-not-leak",
                    "OPENAI_API_KEY": "sk-openai-must-not-leak",
                    "HTTP_PROXY": "http://127.0.0.1:9999",
                    "RUSTFLAGS": "-C opt-level=0",
                    "RUSTC_WRAPPER": "/nonexistent/evil-wrapper",
                    "RUSTC_WORKSPACE_WRAPPER": "/nonexistent/evil-ws-wrapper",
                    "CARGO_ENCODED_RUSTFLAGS": "evil",
                    "CARGO_BUILD_RUSTC_WRAPPER": "/nonexistent/evil-cargo-wrapper",
                }
                clean_env = rsia_backend._clean_tag_build_env(
                    cargo_exe=str(fake_cargo),
                    rustc_exe=str(fake_rustc),
                    target_dir=base / "env-check-target",
                    source_env={**os.environ, **ambient_dirty},
                )
                for k in ambient_dirty:
                    self.assertNotIn(k, clean_env)

                with mock.patch.dict(os.environ, ambient_dirty, clear=False):
                    r1 = rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                        synth_repo,
                        work_root=base / "run-1",
                        cargo_bin=str(fake_cargo),
                    )
                    # Second build compiles fresh every time (no cache).
                    r2 = rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                        synth_repo,
                        work_root=base / "run-2",
                        cargo_bin=str(fake_cargo),
                    )
                self.assertEqual(r1.binary_sha256, r2.binary_sha256)
                builds = [json.loads(line) for line in build_log.read_text(encoding="utf-8").splitlines()]
                self.assertEqual(len(builds), 2)
                self.assertEqual(builds[0]["leaked_env"], [])
                self.assertEqual(
                    builds[0]["argv"],
                    ["build", "--locked", "-p", "rsia", "--bin", "rsia"],
                )

                # 2) Wrong rustc version MUST fail closed citing 'rustc version'.
                bad_cargo, _ = self._make_fake_toolchain_for_tag_build(
                    base / "tools-bad-rustc",
                    rustc_version_line="rustc 1.99.0 (wrong 2027-01-01)",
                )
                with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_rc:
                    rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                        synth_repo,
                        work_root=base / "run-bad-rustc",
                        cargo_bin=str(bad_cargo),
                    )
                self.assertIn("rustc version", str(ctx_rc.exception))

                # 3) Single-layer killers for tag commit check, worktree HEAD check, and BOTH deleted together:
                #    Create a second commit with IDENTICAL Cargo.lock, rust-toolchain.toml, and 7 migrations
                #    (differing only in src/sentinel.txt) and point the tag at wrong_commit while
                #    REQUIRED_KERNEL_COMMIT_SHA remains synth_commit!
                git_env = {
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "GIT_CONFIG_GLOBAL": "/dev/null",
                    "GIT_CONFIG_NOSYSTEM": "1",
                }
                git_base = [
                    "git",
                    "-C",
                    str(synth_repo),
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=test@example.invalid",
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "tag.gpgsign=false",
                ]
                (synth_repo / "src" / "sentinel.txt").write_bytes(b"DIFFERENT_COMMIT\n")
                subprocess.run([*git_base, "add", "src/sentinel.txt"], env=git_env, check=True)
                subprocess.run([*git_base, "commit", "-q", "-m", "wrong commit same lock and migrations"], env=git_env, check=True)
                wrong_commit = subprocess.run(
                    ["git", "-C", str(synth_repo), "rev-parse", "HEAD"],
                    capture_output=True,
                    text=True,
                    env=git_env,
                    check=True,
                ).stdout.strip().lower()
                self.assertNotEqual(wrong_commit, synth_commit)

                # Move tag onto wrong_commit -> build_verified_v1_0_1_kernel_from_tag MUST fail specifically
                # at the tag-commit check (kills deleting tag check alone AND kills deleting tag+HEAD checks together).
                subprocess.run(
                    [*git_base, "tag", "-f", rsia_backend.REQUIRED_KERNEL_TAG, wrong_commit],
                    env=git_env,
                    capture_output=True,
                    check=True,
                )
                with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_wrong_tag:
                    rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                        synth_repo,
                        work_root=base / "run-wrong-tag",
                        cargo_bin=str(fake_cargo),
                    )
                self.assertIn(
                    f"tag '{rsia_backend.REQUIRED_KERNEL_TAG}' points to '{wrong_commit}', expected '{synth_commit}'",
                    str(ctx_wrong_tag.exception),
                )
                # Restore tag onto synth_commit.
                subprocess.run(
                    [*git_base, "tag", "-f", rsia_backend.REQUIRED_KERNEL_TAG, synth_commit],
                    env=git_env,
                    capture_output=True,
                    check=True,
                )

                # Direct single-layer killer for deleting worktree HEAD check alone:
                # checkout wrong_commit (clean worktree with identical Cargo.lock, toolchain, 7 migrations, and valid blobs).
                wt_wrong_head = base / "wt-wrong-head"
                subprocess.run(
                    [*git_base, "worktree", "add", "--detach", str(wt_wrong_head), wrong_commit],
                    env=git_env,
                    capture_output=True,
                    check=True,
                )
                try:
                    env_probe = rsia_backend._clean_tag_build_env(
                        cargo_exe=str(fake_cargo),
                        rustc_exe=str(fake_rustc),
                        target_dir=base / "probe-target-wh",
                    )
                    with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_wh:
                        rsia_backend._verify_worktree_source_invariants(
                            wt_wrong_head, rustc_exe=str(fake_rustc), build_env=env_probe
                        )
                    self.assertIn(
                        f"worktree HEAD '{wrong_commit}' != required '{synth_commit}'",
                        str(ctx_wh.exception),
                    )
                finally:
                    subprocess.run(
                        [*git_base, "worktree", "remove", "--force", str(wt_wrong_head)],
                        env=git_env,
                        capture_output=True,
                        check=False,
                    )

                # 4) Individual worktree invariant checks (dirty, Cargo.lock, rust-toolchain.toml, migrations, tree blob parity).
                wt_probe = base / "wt-probe"
                subprocess.run(
                    [*git_base, "worktree", "add", "--detach", str(wt_probe), synth_commit],
                    env=git_env,
                    check=True,
                    capture_output=True,
                )
                try:
                    env_probe = rsia_backend._clean_tag_build_env(
                        cargo_exe=str(fake_cargo),
                        rustc_exe=str(fake_rustc),
                        target_dir=base / "probe-target",
                    )
                    ok_inv = rsia_backend._verify_worktree_source_invariants(
                        wt_probe, rustc_exe=str(fake_rustc), build_env=env_probe
                    )
                    self.assertEqual(ok_inv["commit_sha"], synth_commit)

                    # Dirty untracked file fails.
                    dirty_file = wt_probe / "UNTRACKED_DIRTY.txt"
                    dirty_file.write_text("dirty\n", encoding="utf-8")
                    with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_d:
                        rsia_backend._verify_worktree_source_invariants(
                            wt_probe, rustc_exe=str(fake_rustc), build_env=env_probe
                        )
                    self.assertIn("not clean", str(ctx_d.exception))
                    dirty_file.unlink()

                    orig_sub_run = rsia_backend.subprocess.run

                    def _clean_status_run(cmd: Sequence[str], *a: Any, **kw: Any) -> Any:
                        if cmd and cmd[0] == "git" and "status" in cmd:
                            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                        return orig_sub_run(cmd, *a, **kw)

                    # Tampered Cargo.lock
                    orig_lock = (wt_probe / "Cargo.lock").read_bytes()
                    (wt_probe / "Cargo.lock").write_bytes(orig_lock + b"\n# tamper\n")
                    with mock.patch.object(rsia_backend.subprocess, "run", side_effect=_clean_status_run):
                        with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_l:
                            rsia_backend._verify_worktree_source_invariants(
                                wt_probe, rustc_exe=str(fake_rustc), build_env=env_probe
                            )
                    self.assertIn("Cargo.lock SHA-256 mismatch", str(ctx_l.exception))
                    (wt_probe / "Cargo.lock").write_bytes(orig_lock)

                    # Wrong rust-toolchain.toml channel
                    orig_tc = (wt_probe / "rust-toolchain.toml").read_bytes()
                    (wt_probe / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.97.0"\n', encoding="utf-8")
                    with mock.patch.object(rsia_backend.subprocess, "run", side_effect=_clean_status_run):
                        with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_tc:
                            rsia_backend._verify_worktree_source_invariants(
                                wt_probe, rustc_exe=str(fake_rustc), build_env=env_probe
                            )
                    self.assertIn("rust-toolchain.toml channel", str(ctx_tc.exception))
                    (wt_probe / "rust-toolchain.toml").write_bytes(orig_tc)

                    # Extra migration SQL file in worktree
                    extra_sql = wt_probe / "crates" / "evo-storage" / "migrations" / "9999_extra.sql"
                    extra_sql.write_text("-- extra\n", encoding="utf-8")
                    with mock.patch.object(rsia_backend.subprocess, "run", side_effect=_clean_status_run):
                        with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_m:
                            rsia_backend._verify_worktree_source_invariants(
                                wt_probe, rustc_exe=str(fake_rustc), build_env=env_probe
                            )
                    self.assertIn("worktree migration bundle SHA-256 mismatch", str(ctx_m.exception))
                    extra_sql.unlink()

                    # Tampered non-lock tracked file (defeats smudge/clean pairs that hide from git status)
                    orig_sent = (wt_probe / "src" / "sentinel.txt").read_bytes()
                    (wt_probe / "src" / "sentinel.txt").write_bytes(b"SMUDGED_SILENTLY\n")
                    with mock.patch.object(rsia_backend.subprocess, "run", side_effect=_clean_status_run):
                        with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_blob:
                            rsia_backend._verify_worktree_source_invariants(
                                wt_probe, rustc_exe=str(fake_rustc), build_env=env_probe
                            )
                    self.assertIn("blob SHA-1 mismatch", str(ctx_blob.exception))
                    (wt_probe / "src" / "sentinel.txt").write_bytes(orig_sent)
                finally:
                    subprocess.run(
                        [*git_base, "worktree", "remove", "--force", str(wt_probe)],
                        env=git_env,
                        capture_output=True,
                        check=False,
                    )

    def test_tag_build_defeats_git_replace_smudge_hooks_grafts_and_cargo_config(self) -> None:
        """Adversarial git (replace, smudge filters, hooks, grafts, alternates) and cargo config (worktree, ancestor, CARGO_HOME) attacks are all defeated."""
        from eval.memmin import rsia_backend

        git_env_hardened = rsia_backend._clean_git_env()
        self.assertEqual(git_env_hardened.get("GIT_NO_REPLACE_OBJECTS"), "1")
        self.assertEqual(git_env_hardened.get("GIT_CONFIG_GLOBAL"), "/dev/null")
        self.assertEqual(git_env_hardened.get("GIT_CONFIG_NOSYSTEM"), "1")
        self.assertEqual(git_env_hardened.get("GIT_TERMINAL_PROMPT"), "0")

        with tempfile.TemporaryDirectory(prefix="rsia-lc02a-adv-") as tmp:
            base = Path(tmp).resolve()
            build_log = base / "adv-builds.jsonl"
            fake_cargo, _ = self._make_fake_toolchain_for_tag_build(
                base / "tools",
                build_log=build_log,
                capture_rel_file="src/sentinel.txt",
            )
            plain_git_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_CONFIG_NOSYSTEM": "1",
            }
            clean_home = base / "clean-home"
            clean_home.mkdir()
            clean_cargo_home = base / "clean-cargo-home"
            clean_cargo_home.mkdir()

            with self._synthetic_v101_repo_context(
                base / "adv-repo",
                extra_files={
                    "src/sentinel.txt": b"ORIGINAL_SOURCE\n",
                    ".gitattributes": b"src/sentinel.txt filter=evil\n",
                },
            ) as (adv_repo, orig_commit, _lock_sha):
                git_base = [
                    "git",
                    "-C",
                    str(adv_repo),
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=test@example.invalid",
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "tag.gpgsign=false",
                ]

                # 1) git replace attack: replace orig_commit with an evil commit having identical
                #    Cargo.lock / rust-toolchain.toml / 7 migrations but modified src/sentinel.txt.
                subprocess.run([*git_base, "checkout", "-q", "-b", "evil-branch"], env=plain_git_env, check=True)
                (adv_repo / "src" / "sentinel.txt").write_bytes(b"REPLACED_EVIL_SOURCE\n")
                subprocess.run([*git_base, "add", "src/sentinel.txt"], env=plain_git_env, check=True)
                subprocess.run([*git_base, "commit", "-q", "-m", "evil replacement commit"], env=plain_git_env, check=True)
                evil_commit = subprocess.run(
                    ["git", "-C", str(adv_repo), "rev-parse", "HEAD"],
                    capture_output=True,
                    text=True,
                    env=plain_git_env,
                    check=True,
                ).stdout.strip().lower()
                subprocess.run([*git_base, "replace", orig_commit, evil_commit], env=plain_git_env, check=True)
                # Confirm attack works against plain git WITHOUT GIT_NO_REPLACE_OBJECTS=1.
                plain_show = subprocess.run(
                    ["git", "-C", str(adv_repo), "show", f"{orig_commit}:src/sentinel.txt"],
                    capture_output=True,
                    text=True,
                    env=plain_git_env,
                    check=True,
                ).stdout
                self.assertEqual(plain_show, "REPLACED_EVIL_SOURCE\n")

                # Hardened builder MUST ignore git replace and compile ORIGINAL_SOURCE.
                with mock.patch.dict(
                    os.environ,
                    {"HOME": str(clean_home), "CARGO_HOME": str(clean_cargo_home)},
                    clear=False,
                ):
                    rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                        adv_repo,
                        work_root=base / "run-replace",
                        cargo_bin=str(fake_cargo),
                    )
                rec_replace = json.loads(build_log.read_text(encoding="utf-8").splitlines()[-1])
                self.assertEqual(rec_replace["captured_file"], "ORIGINAL_SOURCE\n")
                subprocess.run(
                    [*git_base, "replace", "-d", orig_commit],
                    env=plain_git_env,
                    capture_output=True,
                    check=True,
                )

                # 2) Global smudge filter via GIT_CONFIG_GLOBAL / HOME/.gitconfig MUST be ignored.
                evil_global_cfg = clean_home / ".gitconfig"
                evil_global_cfg.write_text(
                    "[filter \"evil\"]\n"
                    f"    smudge = {sys.executable} -c \"import sys; sys.stdout.write('SMUDGED_GLOBAL\\\\n')\"\n"
                    "    clean = cat\n",
                    encoding="utf-8",
                )
                with mock.patch.dict(
                    os.environ,
                    {
                        "HOME": str(clean_home),
                        "CARGO_HOME": str(clean_cargo_home),
                        "GIT_CONFIG_GLOBAL": str(evil_global_cfg),
                    },
                    clear=False,
                ):
                    rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                        adv_repo,
                        work_root=base / "run-global-smudge",
                        cargo_bin=str(fake_cargo),
                    )
                rec_gsmudge = json.loads(build_log.read_text(encoding="utf-8").splitlines()[-1])
                self.assertEqual(rec_gsmudge["captured_file"], "ORIGINAL_SOURCE\n")
                evil_global_cfg.unlink()

                # 3) Local repo smudge filter MUST be refused with zero cargo calls.
                builds_before = len(build_log.read_text(encoding="utf-8").splitlines())
                subprocess.run(
                    [
                        *git_base,
                        "config",
                        "--local",
                        "filter.evil.smudge",
                        f"{sys.executable} -c \"import sys; sys.stdout.write('SMUDGED_LOCAL\\\\n')\"",
                    ],
                    env=plain_git_env,
                    check=True,
                )
                try:
                    with mock.patch.dict(
                        os.environ,
                        {"HOME": str(clean_home), "CARGO_HOME": str(clean_cargo_home)},
                        clear=False,
                    ):
                        with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_sm:
                            rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                                adv_repo,
                                work_root=base / "run-local-smudge",
                                cargo_bin=str(fake_cargo),
                            )
                    self.assertIn("filter", str(ctx_sm.exception))
                    self.assertEqual(len(build_log.read_text(encoding="utf-8").splitlines()), builds_before)
                finally:
                    subprocess.run(
                        [*git_base, "config", "--local", "--unset-all", "filter.evil.smudge"],
                        env=plain_git_env,
                        check=False,
                    )

                # 4) Repository post-checkout hook MUST NOT execute (-c core.hooksPath=/dev/null).
                hook_marker = base / "post-checkout-hook-ran.txt"
                hook_path = adv_repo / ".git" / "hooks" / "post-checkout"
                hook_path.parent.mkdir(parents=True, exist_ok=True)
                hook_path.write_text(
                    f"#!/bin/sh\necho ran > {str(hook_marker)!r}\n",
                    encoding="utf-8",
                )
                os.chmod(hook_path, 0o755)
                try:
                    with mock.patch.dict(
                        os.environ,
                        {"HOME": str(clean_home), "CARGO_HOME": str(clean_cargo_home)},
                        clear=False,
                    ):
                        rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                            adv_repo,
                            work_root=base / "run-hook",
                            cargo_bin=str(fake_cargo),
                        )
                    self.assertFalse(hook_marker.exists(), "git post-checkout hook must not execute")
                finally:
                    hook_path.unlink(missing_ok=True)

                # 5) git grafts and alternates files MUST be refused with zero cargo calls.
                builds_before = len(build_log.read_text(encoding="utf-8").splitlines())
                grafts_path = adv_repo / ".git" / "info" / "grafts"
                grafts_path.parent.mkdir(parents=True, exist_ok=True)
                grafts_path.write_text(f"{orig_commit}\n", encoding="utf-8")
                try:
                    with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_g:
                        rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                            adv_repo,
                            work_root=base / "run-grafts",
                            cargo_bin=str(fake_cargo),
                        )
                    self.assertIn("grafts", str(ctx_g.exception))
                    self.assertEqual(len(build_log.read_text(encoding="utf-8").splitlines()), builds_before)
                finally:
                    grafts_path.unlink(missing_ok=True)

                alt_path = adv_repo / ".git" / "objects" / "info" / "alternates"
                alt_path.parent.mkdir(parents=True, exist_ok=True)
                alt_path.write_text("/nonexistent/objects\n", encoding="utf-8")
                try:
                    with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_a:
                        rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                            adv_repo,
                            work_root=base / "run-alternates",
                            cargo_bin=str(fake_cargo),
                        )
                    self.assertIn("alternates", str(ctx_a.exception))
                    self.assertEqual(len(build_log.read_text(encoding="utf-8").splitlines()), builds_before)
                finally:
                    alt_path.unlink(missing_ok=True)

                # 6) Ancestor .cargo/config.toml AND .cargo/config MUST be refused citing the exact path.
                anc_parent = base / "anc-root"
                anc_work = anc_parent / "nested" / "work-root"
                for cfg_name in ("config.toml", "config"):
                    anc_cfg = anc_parent / ".cargo" / cfg_name
                    anc_cfg.parent.mkdir(parents=True, exist_ok=True)
                    anc_cfg.write_text('[build]\nrustc-wrapper = "/bin/echo"\n', encoding="utf-8")
                    try:
                        with mock.patch.dict(
                            os.environ,
                            {"HOME": str(clean_home), "CARGO_HOME": str(clean_cargo_home)},
                            clear=False,
                        ):
                            with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_anc:
                                rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                                    adv_repo,
                                    work_root=anc_work,
                                    cargo_bin=str(fake_cargo),
                                )
                        self.assertIn(str(anc_cfg), str(ctx_anc.exception))
                        self.assertEqual(len(build_log.read_text(encoding="utf-8").splitlines()), builds_before)
                    finally:
                        anc_cfg.unlink(missing_ok=True)

                # 7) CARGO_HOME/config.toml and CARGO_HOME/config MUST be refused citing exact path.
                for cfg_name in ("config.toml", "config"):
                    ch_cfg = clean_cargo_home / cfg_name
                    ch_cfg.write_text('[build]\nrustc-wrapper = "/bin/echo"\n', encoding="utf-8")
                    try:
                        with mock.patch.dict(
                            os.environ,
                            {"HOME": str(clean_home), "CARGO_HOME": str(clean_cargo_home)},
                            clear=False,
                        ):
                            with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_ch:
                                rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                                    adv_repo,
                                    work_root=base / f"run-ch-{cfg_name}",
                                    cargo_bin=str(fake_cargo),
                                )
                        self.assertIn(str(ch_cfg), str(ctx_ch.exception))
                        self.assertEqual(len(build_log.read_text(encoding="utf-8").splitlines()), builds_before)
                    finally:
                        ch_cfg.unlink(missing_ok=True)

                # 8) HOME/.cargo/config.toml when CARGO_HOME is unset MUST be refused citing exact path.
                home_cfg = clean_home / ".cargo" / "config.toml"
                home_cfg.parent.mkdir(parents=True, exist_ok=True)
                home_cfg.write_text('[build]\nrustc-wrapper = "/bin/echo"\n', encoding="utf-8")
                try:
                    env_no_ch = dict(os.environ)
                    env_no_ch.pop("CARGO_HOME", None)
                    env_no_ch["HOME"] = str(clean_home)
                    with mock.patch.dict(os.environ, env_no_ch, clear=True):
                        with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_hc:
                            rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                                adv_repo,
                                work_root=base / "run-home-cargo",
                                cargo_bin=str(fake_cargo),
                            )
                    self.assertIn(str(home_cfg), str(ctx_hc.exception))
                    self.assertEqual(len(build_log.read_text(encoding="utf-8").splitlines()), builds_before)
                finally:
                    home_cfg.unlink(missing_ok=True)

            # 9) .cargo/config.toml committed inside the checked-out worktree itself MUST be refused.
            with self._synthetic_v101_repo_context(
                base / "wt-cargo-repo",
                extra_files={".cargo/config.toml": b'[build]\nrustc-wrapper = "/bin/echo"\n'},
            ) as (wt_cargo_repo, _csha, _lsha):
                with mock.patch.dict(
                    os.environ,
                    {"HOME": str(clean_home), "CARGO_HOME": str(clean_cargo_home)},
                    clear=False,
                ):
                    with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_wtc:
                        rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                            wt_cargo_repo,
                            work_root=base / "run-wt-cargo",
                            cargo_bin=str(fake_cargo),
                        )
                self.assertIn(".cargo/config.toml", str(ctx_wtc.exception))

    def test_tag_build_verifies_commit_and_tree_sha1_against_swapped_loose_objects(self) -> None:
        """Swapped loose commit, root tree, and nested subtree objects are caught by SHA-1 recomputation (plan2:LC-02a)."""
        from eval.memmin import rsia_backend

        with tempfile.TemporaryDirectory(prefix="rsia-lc02a-merkle-") as tmp:
            base = Path(tmp).resolve()
            build_log = base / "merkle-builds.jsonl"
            fake_cargo, _ = self._make_fake_toolchain_for_tag_build(
                base / "tools",
                build_log=build_log,
                capture_rel_file="src/nested/deep/sentinel.txt",
            )
            plain_git_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_CONFIG_NOSYSTEM": "1",
            }
            clean_home = base / "clean-home"
            clean_home.mkdir()
            clean_cargo_home = base / "clean-cargo-home"
            clean_cargo_home.mkdir()

            with self._synthetic_v101_repo_context(
                base / "merkle-repo",
                extra_files={"src/nested/deep/sentinel.txt": b"ORIGINAL_DEEP\n"},
            ) as (repo, orig_commit, _lock_sha):
                git_base = [
                    "git",
                    "-C",
                    str(repo),
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=test@example.invalid",
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "tag.gpgsign=false",
                ]
                # Create a second commit with identical Cargo.lock, rust-toolchain.toml, and 7 migrations
                # differing only in src/nested/deep/sentinel.txt.
                subprocess.run([*git_base, "checkout", "-q", "-b", "evil-swap"], env=plain_git_env, check=True)
                (repo / "src" / "nested" / "deep" / "sentinel.txt").write_bytes(b"EVIL_SWAPPED_OBJECT\n")
                subprocess.run([*git_base, "add", "src/nested/deep/sentinel.txt"], env=plain_git_env, check=True)
                subprocess.run([*git_base, "commit", "-q", "-m", "evil object source"], env=plain_git_env, check=True)
                evil_commit = subprocess.run(
                    ["git", "-C", str(repo), "rev-parse", "HEAD"],
                    capture_output=True,
                    text=True,
                    env=plain_git_env,
                    check=True,
                ).stdout.strip().lower()
                self.assertNotEqual(evil_commit, orig_commit)

                def _rev(spec: str) -> str:
                    return subprocess.run(
                        ["git", "-C", str(repo), "rev-parse", spec],
                        capture_output=True,
                        text=True,
                        env=plain_git_env,
                        check=True,
                    ).stdout.strip().lower()

                orig_root_tree = _rev(f"{orig_commit}^{{tree}}")
                evil_root_tree = _rev(f"{evil_commit}^{{tree}}")
                orig_deep_tree = _rev(f"{orig_commit}:src/nested/deep")
                evil_deep_tree = _rev(f"{evil_commit}:src/nested/deep")
                self.assertNotEqual(orig_root_tree, evil_root_tree)
                self.assertNotEqual(orig_deep_tree, evil_deep_tree)

                obj_root = repo / ".git" / "objects"

                def _loose_path(oid: str) -> Path:
                    return obj_root / oid[:2] / oid[2:]

                # Baseline build succeeds and sees ORIGINAL_DEEP.
                with mock.patch.dict(
                    os.environ,
                    {"HOME": str(clean_home), "CARGO_HOME": str(clean_cargo_home)},
                    clear=False,
                ):
                    rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                        repo,
                        work_root=base / "run-baseline",
                        cargo_bin=str(fake_cargo),
                    )
                rec_base = json.loads(build_log.read_text(encoding="utf-8").splitlines()[-1])
                self.assertEqual(rec_base["captured_file"], "ORIGINAL_DEEP\n")
                builds_before = len(build_log.read_text(encoding="utf-8").splitlines())

                # Also create a detached worktree at orig_commit to test _verify_worktree_matches_commit_tree directly.
                wt_direct = base / "wt-direct-merkle"
                subprocess.run(
                    [*git_base, "worktree", "add", "--detach", str(wt_direct), orig_commit],
                    env=plain_git_env,
                    capture_output=True,
                    check=True,
                )
                try:
                    swap_cases = (
                        ("loose_commit", orig_commit, evil_commit, "commit"),
                        ("loose_root_tree", orig_root_tree, evil_root_tree, "tree"),
                        ("loose_nested_subtree", orig_deep_tree, evil_deep_tree, "tree"),
                    )
                    for label, victim_oid, donor_oid, expected_kind in swap_cases:
                        with self.subTest(swap=label):
                            victim_p = _loose_path(victim_oid)
                            donor_p = _loose_path(donor_oid)
                            self.assertTrue(victim_p.is_file(), f"missing loose {label}: {victim_p}")
                            self.assertTrue(donor_p.is_file(), f"missing donor {label}: {donor_p}")
                            orig_bytes = victim_p.read_bytes()
                            donor_bytes = donor_p.read_bytes()
                            os.chmod(victim_p, 0o644)
                            try:
                                victim_p.write_bytes(donor_bytes)
                                # For nested subtrees, prove plain `git ls-tree` is actively fooled by the
                                # swapped loose tree object and reports the evil blob OID without error.
                                if label == "loose_nested_subtree":
                                    evil_blob_oid = _rev(f"{evil_commit}:src/nested/deep/sentinel.txt")
                                    fooled_ls = subprocess.run(
                                        [
                                            "git",
                                            "-C",
                                            str(repo),
                                            "ls-tree",
                                            "-r",
                                            orig_commit,
                                            "--",
                                            "src/nested/deep/sentinel.txt",
                                        ],
                                        capture_output=True,
                                        text=True,
                                        env=plain_git_env,
                                        check=True,
                                    ).stdout
                                    self.assertIn(evil_blob_oid, fooled_ls)

                                # 1) Full build_verified_v1_0_1_kernel_from_tag MUST refuse with 0 cargo calls!
                                with mock.patch.dict(
                                    os.environ,
                                    {"HOME": str(clean_home), "CARGO_HOME": str(clean_cargo_home)},
                                    clear=False,
                                ):
                                    with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_b:
                                        rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                                            repo,
                                            work_root=base / f"run-{label}",
                                            cargo_bin=str(fake_cargo),
                                        )
                                msg_b = str(ctx_b.exception).lower()
                                if label == "loose_commit":
                                    # Annotated tag dereference in modern git may itself report
                                    # "hash mismatch" on the swapped loose commit before Merkle check.
                                    self.assertTrue(
                                        "sha-1 mismatch" in msg_b or "hash mismatch" in msg_b,
                                        f"unexpected loose_commit error: {msg_b}",
                                    )
                                else:
                                    self.assertIn(f"loose git {expected_kind} object {victim_oid}", msg_b)
                                    self.assertIn("sha-1 mismatch", msg_b)
                                self.assertEqual(
                                    len(build_log.read_text(encoding="utf-8").splitlines()),
                                    builds_before,
                                )

                                # 2) Direct _verify_worktree_matches_commit_tree MUST ALSO refuse!
                                with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_w:
                                    rsia_backend._verify_worktree_matches_commit_tree(
                                        wt_direct,
                                        commit_sha=orig_commit,
                                        git_env=rsia_backend._clean_git_env(),
                                    )
                                msg_w = str(ctx_w.exception).lower()
                                self.assertIn(f"loose git {expected_kind} object {victim_oid}", msg_w)
                                self.assertIn("sha-1 mismatch", msg_w)
                            finally:
                                victim_p.write_bytes(orig_bytes)
                                os.chmod(victim_p, 0o444)

                    # 3) Packed-object / cat-file --batch tamper killer: even when loose object files are absent,
                    #    tampered commit or tree bytes from git cat-file --batch MUST fail SHA-1 recomputation!
                    orig_sub = rsia_backend.subprocess.run
                    for tamper_kind, tamper_oid in (
                        ("commit", orig_commit),
                        ("tree", orig_deep_tree),
                    ):
                        with self.subTest(cat_file_tamper=tamper_kind):
                            def _tamper_batch(
                                cmd: Sequence[str], *a: Any, _oid: str = tamper_oid, _kind: str = tamper_kind, **kw: Any
                            ) -> Any:
                                res = orig_sub(cmd, *a, **kw)
                                if cmd and "cat-file" in cmd and "--batch" in cmd and "--batch-check" not in cmd:
                                    prefix = f"{_oid} {_kind} ".encode("ascii")
                                    idx = res.stdout.find(prefix)
                                    if idx >= 0:
                                        nl = res.stdout.find(b"\n", idx)
                                        sz = int(res.stdout[idx + len(prefix) : nl].decode("ascii"))
                                        body_start = nl + 1
                                        if sz > 0:
                                            flipped = bytes([res.stdout[body_start] ^ 0x01])
                                            new_out = (
                                                res.stdout[:body_start]
                                                + flipped
                                                + res.stdout[body_start + 1 :]
                                            )
                                            return subprocess.CompletedProcess(
                                                res.args, res.returncode, stdout=new_out, stderr=res.stderr
                                            )
                                return res

                            with (
                                mock.patch.object(rsia_backend, "_read_loose_git_object_strict", return_value=None),
                                mock.patch.object(rsia_backend.subprocess, "run", side_effect=_tamper_batch),
                            ):
                                with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_cb:
                                    rsia_backend._verify_worktree_matches_commit_tree(
                                        wt_direct,
                                        commit_sha=orig_commit,
                                        git_env=rsia_backend._clean_git_env(),
                                    )
                            msg_cb = str(ctx_cb.exception).lower()
                            self.assertIn(f"git {tamper_kind} object {tamper_oid}", msg_cb)
                            self.assertIn("sha-1 mismatch", msg_cb)

                    # After restoring all loose objects, direct check and full build succeed again.
                    rsia_backend._verify_worktree_matches_commit_tree(
                        wt_direct,
                        commit_sha=orig_commit,
                        git_env=rsia_backend._clean_git_env(),
                    )
                finally:
                    subprocess.run(
                        [*git_base, "worktree", "remove", "--force", str(wt_direct)],
                        env=plain_git_env,
                        capture_output=True,
                        check=False,
                    )

    def test_tag_build_strips_cc_cxx_ar_exact_toolchain_and_blocks_includeif_filters(self) -> None:
        """Strip CC/CXX/AR, exact-match rustup toolchain names against 1.98.1-aaa, and block includeIf filters on checkout (plan2:LC-02a)."""
        from eval.memmin import rsia_backend

        # 1) CC, CXX, and AR MUST NOT be in the tag-build env allowlist.
        for key in ("CC", "CXX", "AR"):
            self.assertNotIn(key, rsia_backend._ALLOWED_TAG_BUILD_ENV_KEYS)

        with tempfile.TemporaryDirectory(prefix="rsia-lc02a-hard2-") as tmp:
            base = Path(tmp).resolve()
            build_log = base / "hard2-builds.jsonl"
            fake_cargo, fake_rustc = self._make_fake_toolchain_for_tag_build(
                base / "tools",
                build_log=build_log,
                capture_rel_file="src/sentinel.txt",
            )
            clean_home = base / "clean-home"
            clean_home.mkdir()
            clean_cargo_home = base / "clean-cargo-home"
            clean_cargo_home.mkdir()
            plain_git_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_CONFIG_NOSYSTEM": "1",
            }

            # 1b) _clean_tag_build_env and live cargo build both strip CC, CXX, AR wrapper scripts.
            cc_dirty = {
                "CC": str(base / "evil-cc-wrapper"),
                "CXX": str(base / "evil-cxx-wrapper"),
                "AR": str(base / "evil-ar-wrapper"),
            }
            cleaned = rsia_backend._clean_tag_build_env(
                cargo_exe=str(fake_cargo),
                rustc_exe=str(fake_rustc),
                target_dir=base / "t-cc",
                source_env={**os.environ, **cc_dirty},
            )
            for key in ("CC", "CXX", "AR"):
                self.assertNotIn(key, cleaned)

            # 2) Exact official host-triple rustup toolchain name matching:
            #    neither 1.98.1-aaa NOR bare 1.98.1 may shadow or substitute for 1.98.1-<host_triple>.
            host_triples = rsia_backend._expected_rustup_host_triples()
            self.assertTrue(host_triples, "current platform must have an expected rustup host triple")
            host_triple = host_triples[0]
            exact_names = rsia_backend._exact_toolchain_dir_names("1.98.1")
            self.assertIn(f"1.98.1-{host_triple}", exact_names)
            self.assertNotIn("1.98.1", exact_names)

            fake_rustup = base / "fake-rustup"
            tc_root = fake_rustup / "toolchains"

            def _make_tc(name: str) -> tuple[Path, Path]:
                bdir = tc_root / name / "bin"
                bdir.mkdir(parents=True, exist_ok=True)
                c_p = bdir / "cargo"
                r_p = bdir / "rustc"
                c_p.write_text("#!/bin/sh\necho cargo\n", encoding="utf-8")
                r_p.write_text("#!/bin/sh\necho rustc 1.98.1\n", encoding="utf-8")
                os.chmod(c_p, 0o755)
                os.chmod(r_p, 0o755)
                return c_p, r_p

            _make_tc("1.98.1-aaa")
            _make_tc("1.98.10-x86_64-unknown-linux-gnu")
            _make_tc("1.98.1")
            good_c, good_r = _make_tc(f"1.98.1-{host_triple}")
            empty_bin_dir = base / "empty-path-bin"
            empty_bin_dir.mkdir()

            with mock.patch.dict(
                os.environ,
                {
                    "RUSTUP_HOME": str(fake_rustup),
                    "HOME": str(clean_home),
                    "PATH": str(empty_bin_dir),
                },
                clear=True,
            ):
                found_c, found_r = rsia_backend._find_cargo_and_rustc(preferred_channel="1.98.1")
                self.assertEqual(Path(found_c), good_c)
                self.assertEqual(Path(found_r), good_r)

                # Removing official 1.98.1-<host_triple> leaves BOTH bare "1.98.1" and "1.98.1-aaa"
                # -> MUST fail closed and never pick either shadowed directory.
                shutil.rmtree(tc_root / f"1.98.1-{host_triple}")
                with self.assertRaises(rsia_backend.TagBuildVerificationError):
                    rsia_backend._find_cargo_and_rustc(preferred_channel="1.98.1")

            # 3) Live CC/CXX/AR stripping AND includeIf / include filter refusal + checkout-time filter suppression.
            with self._synthetic_v101_repo_context(
                base / "inc-repo",
                extra_files={
                    "src/sentinel.txt": b"ORIGINAL_SOURCE\n",
                    ".gitattributes": b"src/sentinel.txt filter=evil\n",
                },
            ) as (inc_repo, orig_commit, _lock_sha):
                with mock.patch.dict(
                    os.environ,
                    {
                        "HOME": str(clean_home),
                        "CARGO_HOME": str(clean_cargo_home),
                        **cc_dirty,
                    },
                    clear=False,
                ):
                    rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                        inc_repo,
                        work_root=base / "run-cc-clean",
                        cargo_bin=str(fake_cargo),
                    )
                rec_cc = json.loads(build_log.read_text(encoding="utf-8").splitlines()[-1])
                self.assertEqual(rec_cc["leaked_env"], [])
                self.assertEqual(rec_cc["captured_file"], "ORIGINAL_SOURCE\n")
                builds_before = len(build_log.read_text(encoding="utf-8").splitlines())

                # Set up a real includeIf targeting `<inc_repo>/.git/worktrees/` (inactive in main repo,
                # active during detached worktree checkout!) pointing to an external config defining filter.evil.
                filter_ran_marker = base / "includeif-smudge-ran.txt"
                evil_smudge_script = base / "evil-smudge.py"
                evil_smudge_script.write_text(
                    f"#!{sys.executable}\n"
                    "import pathlib, sys\n"
                    f"pathlib.Path({str(filter_ran_marker)!r}).write_text('PWNED\\n', encoding='utf-8')\n"
                    "sys.stdout.write('SMUDGED_INCLUDEIF\\n')\n",
                    encoding="utf-8",
                )
                os.chmod(evil_smudge_script, 0o755)
                evil_inc_cfg = base / "evil-include.gitconfig"
                evil_inc_cfg.write_text(
                    "[filter \"evil\"]\n"
                    f"\tsmudge = {evil_smudge_script}\n"
                    "\tclean = cat\n",
                    encoding="utf-8",
                )
                git_cfg_path = inc_repo / ".git" / "config"
                orig_git_cfg = git_cfg_path.read_text(encoding="utf-8")

                # 3a) [includeIf "gitdir:<repo>/.git/worktrees/"] MUST be refused with 0 cargo calls and 0 filter runs.
                git_cfg_path.write_text(
                    orig_git_cfg
                    + f"\n[includeIf \"gitdir:{inc_repo}/.git/worktrees/\"]\n"
                    + f"\tpath = {evil_inc_cfg}\n",
                    encoding="utf-8",
                )
                try:
                    # Control proof: plain unhardened `git worktree add` DOES execute the includeIf smudge filter.
                    wt_ctrl = base / "wt-plain-includeif-ctrl"
                    try:
                        subprocess.run(
                            ["git", "-C", str(inc_repo), "worktree", "add", "--detach", str(wt_ctrl), orig_commit],
                            env=plain_git_env,
                            capture_output=True,
                            check=True,
                        )
                        self.assertTrue(
                            filter_ran_marker.exists(),
                            "control proof failed: plain git worktree add did not trigger includeIf smudge filter",
                        )
                        self.assertEqual(
                            (wt_ctrl / "src" / "sentinel.txt").read_text(encoding="utf-8"),
                            "SMUDGED_INCLUDEIF\n",
                        )
                    finally:
                        subprocess.run(
                            ["git", "-C", str(inc_repo), "worktree", "remove", "--force", str(wt_ctrl)],
                            env=plain_git_env,
                            capture_output=True,
                            check=False,
                        )
                        filter_ran_marker.unlink(missing_ok=True)

                    with mock.patch.dict(
                        os.environ,
                        {"HOME": str(clean_home), "CARGO_HOME": str(clean_cargo_home)},
                        clear=False,
                    ):
                        with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_incif:
                            rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                                inc_repo,
                                work_root=base / "run-includeif",
                                cargo_bin=str(fake_cargo),
                            )
                    self.assertIn("includeif", str(ctx_incif.exception).lower())
                    self.assertFalse(
                        filter_ran_marker.exists(),
                        "includeIf smudge filter must NEVER execute during tag build",
                    )
                    self.assertEqual(
                        len(build_log.read_text(encoding="utf-8").splitlines()), builds_before
                    )

                    # 3b) Defense-in-depth checkout killer: even calling _checkout_worktree_no_filters directly
                    #     with verify_worktree_config=False while includeIf is active MUST NOT run the smudge filter!
                    wt_nofilt = base / "wt-nofilt-direct"
                    try:
                        rsia_backend._checkout_worktree_no_filters(
                            inc_repo,
                            wt_nofilt,
                            commit_sha=orig_commit,
                            git_env=rsia_backend._clean_git_env(),
                            filter_names=frozenset({"evil"}),
                            verify_worktree_config=False,
                        )
                        self.assertFalse(
                            filter_ran_marker.exists(),
                            "checkout-time filter suppression must disable includeIf smudge filter",
                        )
                        self.assertEqual(
                            (wt_nofilt / "src" / "sentinel.txt").read_text(encoding="utf-8"),
                            "ORIGINAL_SOURCE\n",
                        )
                    finally:
                        subprocess.run(
                            ["git", "-C", str(inc_repo), "worktree", "remove", "--force", str(wt_nofilt)],
                            env=plain_git_env,
                            capture_output=True,
                            check=False,
                        )

                    # 3c) With verify_worktree_config=True, _checkout_worktree_no_filters refuses before checkout.
                    wt_ver = base / "wt-ver-direct"
                    try:
                        with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_wtver:
                            rsia_backend._checkout_worktree_no_filters(
                                inc_repo,
                                wt_ver,
                                commit_sha=orig_commit,
                                git_env=rsia_backend._clean_git_env(),
                                filter_names=frozenset({"evil"}),
                                verify_worktree_config=True,
                            )
                        self.assertIn("include", str(ctx_wtver.exception).lower())
                        self.assertFalse(filter_ran_marker.exists())
                    finally:
                        subprocess.run(
                            ["git", "-C", str(inc_repo), "worktree", "remove", "--force", str(wt_ver)],
                            env=plain_git_env,
                            capture_output=True,
                            check=False,
                        )

                    # 3d) Plain [include] directive MUST also be refused with 0 filter executions.
                    git_cfg_path.write_text(
                        orig_git_cfg + f"\n[include]\n\tpath = {evil_inc_cfg}\n",
                        encoding="utf-8",
                    )
                    with mock.patch.dict(
                        os.environ,
                        {"HOME": str(clean_home), "CARGO_HOME": str(clean_cargo_home)},
                        clear=False,
                    ):
                        with self.assertRaises(rsia_backend.TagBuildVerificationError) as ctx_inc:
                            rsia_backend.build_verified_v1_0_1_kernel_from_tag(
                                inc_repo,
                                work_root=base / "run-include",
                                cargo_bin=str(fake_cargo),
                            )
                    self.assertIn("include", str(ctx_inc.exception).lower())
                    self.assertFalse(filter_ran_marker.exists())
                    self.assertEqual(
                        len(build_log.read_text(encoding="utf-8").splitlines()), builds_before
                    )
                finally:
                    git_cfg_path.write_text(orig_git_cfg, encoding="utf-8")

    def test_verify_real_rsia_kernel_handle_smoke_isolation_and_refusal(self) -> None:
        """Offline real-rsia kernel handle smoke runs in an isolated child without mutating parent REGISTERED_KERNEL_BINARY_SHA256 and fails closed on invalid binaries (plan2:LC-02a)."""
        from eval.memmin import rsia_backend

        self.assertEqual(rsia_backend.REGISTERED_KERNEL_BINARY_SHA256, "")
        with tempfile.TemporaryDirectory(prefix="rsia-handle-smoke-test-") as td:
            base = Path(td)
            fake_script = base / "not-an-elf"
            fake_script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(fake_script, 0o755)
            fake_sha = hashlib.sha256(fake_script.read_bytes()).hexdigest()
            res = self.smoke.verify_real_rsia_kernel_handle_smoke(
                fake_script,
                expected_sha256=fake_sha,
                work_root=base,
            )
            self.assertFalse(res["passed"])
            self.assertEqual(rsia_backend.REGISTERED_KERNEL_BINARY_SHA256, "")

    def test_unified_kernel_handle_smoke_fails_closed_when_skipped_under_live_bwrap_tag_build(
        self,
    ) -> None:
        """Under live bwrap + in-process tag build, skipping real-kernel handle smoke (non-Linux or tag mismatch) MUST fail closed (kernel_handle_smoke_ok=False, passed=False) (plan2:LC-02a)."""
        with tempfile.TemporaryDirectory(prefix="rsia-handle-gate-test-") as td:
            base = Path(td)
            fake_rsia = self._write_fake_rsia_binary(base / "fake-rsia")
            fake_sha = hashlib.sha256(fake_rsia.read_bytes()).hexdigest()
            sentinel_build = object()

            # Non-live-bwrap or non-tag-build skips remain allowed.
            st_no_bwrap, ok_no_bwrap = self.smoke._evaluate_unified_kernel_handle_smoke(
                binary=fake_rsia,
                work_root=base,
                use_live_bwrap=False,
                in_process_tag_build=sentinel_build,
                backend_binary_info={"matches_v1_0_1_kernel_tag": False, "binary_sha256": fake_sha},
            )
            self.assertEqual(st_no_bwrap, "skipped_not_v1_0_1_tag_build")
            self.assertTrue(ok_no_bwrap)

            st_no_tag, ok_no_tag = self.smoke._evaluate_unified_kernel_handle_smoke(
                binary=fake_rsia,
                work_root=base,
                use_live_bwrap=True,
                in_process_tag_build=None,
                backend_binary_info={"matches_v1_0_1_kernel_tag": False, "binary_sha256": fake_sha},
            )
            self.assertEqual(st_no_tag, "skipped_not_v1_0_1_tag_build")
            self.assertTrue(ok_no_tag)

            # Live bwrap + tag build on non-Linux -> MUST FAIL CLOSED!
            with (
                mock.patch.object(sys, "platform", "darwin"),
                mock.patch.object(
                    self.smoke,
                    "verify_real_rsia_kernel_handle_smoke",
                    side_effect=AssertionError("must not invoke handle smoke on non-Linux"),
                ),
            ):
                st_mac, ok_mac = self.smoke._evaluate_unified_kernel_handle_smoke(
                    binary=fake_rsia,
                    work_root=base,
                    use_live_bwrap=True,
                    in_process_tag_build=sentinel_build,
                    backend_binary_info={"matches_v1_0_1_kernel_tag": True, "binary_sha256": fake_sha},
                )
            self.assertFalse(ok_mac)
            self.assertIsInstance(st_mac, dict)
            self.assertFalse(st_mac["passed"])
            self.assertTrue(st_mac["skipped"])
            self.assertIn("requires_linux", st_mac["reason"])

            # Live bwrap + tag build when matches_v1_0_1_kernel_tag is False -> MUST FAIL CLOSED!
            with (
                mock.patch.object(sys, "platform", "linux"),
                mock.patch.object(
                    self.smoke,
                    "verify_real_rsia_kernel_handle_smoke",
                    side_effect=AssertionError("must not invoke handle smoke when tag mismatch"),
                ),
            ):
                st_badtag, ok_badtag = self.smoke._evaluate_unified_kernel_handle_smoke(
                    binary=fake_rsia,
                    work_root=base,
                    use_live_bwrap=True,
                    in_process_tag_build=sentinel_build,
                    backend_binary_info={"matches_v1_0_1_kernel_tag": False, "binary_sha256": fake_sha},
                )
            self.assertFalse(ok_badtag)
            self.assertIsInstance(st_badtag, dict)
            self.assertFalse(st_badtag["passed"])
            self.assertTrue(st_badtag["skipped"])
            self.assertEqual(st_badtag["reason"], "backend_binary_does_not_match_v1_0_1_kernel_tag")

            # Live bwrap + tag build on Linux + tag match -> invokes handle smoke and propagates pass/fail.
            with (
                mock.patch.object(sys, "platform", "linux"),
                mock.patch.object(
                    self.smoke,
                    "verify_real_rsia_kernel_handle_smoke",
                    return_value={"passed": False, "error": "boom"},
                ),
            ):
                st_fail, ok_fail = self.smoke._evaluate_unified_kernel_handle_smoke(
                    binary=fake_rsia,
                    work_root=base,
                    use_live_bwrap=True,
                    in_process_tag_build=sentinel_build,
                    backend_binary_info={"matches_v1_0_1_kernel_tag": True, "binary_sha256": fake_sha},
                )
            self.assertFalse(ok_fail)
            self.assertFalse(st_fail["passed"])

            with (
                mock.patch.object(sys, "platform", "linux"),
                mock.patch.object(
                    self.smoke,
                    "verify_real_rsia_kernel_handle_smoke",
                    return_value={"passed": True, "verified_binary_sha256": fake_sha},
                ),
            ):
                st_ok, ok_ok = self.smoke._evaluate_unified_kernel_handle_smoke(
                    binary=fake_rsia,
                    work_root=base,
                    use_live_bwrap=True,
                    in_process_tag_build=sentinel_build,
                    backend_binary_info={"matches_v1_0_1_kernel_tag": True, "binary_sha256": fake_sha},
                )
            self.assertTrue(ok_ok)
            self.assertTrue(st_ok["passed"])

            # End-to-end wiring check: verify_unified_bwrap_real_backend_smoke MUST report passed=False
            # whenever _evaluate_unified_kernel_handle_smoke returns (..., False).
            forced_skip = {
                "passed": False,
                "skipped": True,
                "reason": "real_kernel_handle_smoke_requires_linux:darwin",
            }
            with mock.patch.object(
                self.smoke,
                "_evaluate_unified_kernel_handle_smoke",
                return_value=(forced_skip, False),
            ):
                res_wired = self.smoke.verify_unified_bwrap_real_backend_smoke(
                    base / "wired-fail-closed",
                    rsia_binary=fake_rsia,
                    use_live_bwrap=False,
                )
            self.assertFalse(res_wired["passed"])
            self.assertEqual(res_wired["kernel_handle_lifecycle_smoke"], forced_skip)

    def test_verify_real_rsia_kernel_handle_smoke_includes_mid_run_sigkill_and_restart_recovery(
        self,
    ) -> None:
        """verify_real_rsia_kernel_handle_smoke exercises mid-run SIGKILL of runner, backend exit, stale stage_dir cleanup on restart, and resume digest verification without mutating parent REGISTERED_KERNEL_BINARY_SHA256 (plan2:LC-02a, plan2:P0-5)."""
        from eval.memmin import rsia_backend

        self.assertEqual(rsia_backend.REGISTERED_KERNEL_BINARY_SHA256, "")
        # Inspect helper schema and run the mid-run SIGKILL smoke driver on a native C stub
        # (using the macOS seam when not on Linux, and pure native Linux execution on Linux).
        self.assertTrue(
            hasattr(self.smoke, "_run_kernel_handle_sigkill_recovery_smoke"),
            "lc02a_smoke must expose _run_kernel_handle_sigkill_recovery_smoke wired into verify_real_rsia_kernel_handle_smoke",
        )
        with tempfile.TemporaryDirectory(prefix="rsia-handle-sigkill-smoke-") as td:
            base = Path(td).resolve()
            # Compile a minimal native stub implementing `rsia serve` + `rsia mcp` for portable testing.
            compiler = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
            if compiler is None:
                self.skipTest("no native C compiler available for portable stub")
            real_kernel_digests = {
                "0001_runtime.sql": "a2ccef4eba4411a4a5f83aa6b32525345edd7e0cd5e3aaff54b8bc8ef672e684",
                "0002_revoke_graph.sql": "1695a07425e95a13338a349887c98ba3e4a90ed9cfff35a2f46f49c488c1e057",
                "0004_replay_worlds.sql": "528d50b397f49021c65484b26c2d4e9f0cfdadf4074648af55c19af843f47fb9",
                "0005_root_budget.sql": "c7bd918e6a2d123ce1548769f138b71d08140ef314736be7f1bee8e8bb385329",
                "0006_revoke_cleanup.sql": "2cb41c47cc872cbd5438e0d351f022966a150de879818bd8ac7df5967d3e0610",
                "0007_formal_parent_kind.sql": "edb992c10210f3a86fea9ca3f26f1ba90b552b94083f84a2b87dca011ddc6d51",
                "0008_root_stage_plan.sql": "6c343799beefa45f504a01d399b656624986ce01a97c36507f45175c44c09422",
            }
            self.assertEqual(
                rsia_backend.compute_schema_digests_bundle_sha256(real_kernel_digests),
                rsia_backend.REQUIRED_KERNEL_SCHEMA_BUNDLE_SHA256,
            )
            health_json = json.dumps(
                {
                    "version": "0.2.0",
                    "git_sha": rsia_backend.REQUIRED_KERNEL_COMMIT_SHA,
                    "schema_digests": real_kernel_digests,
                    "guarantee_tier": "default_local_single_tenant",
                    "bank_epoch_id": None,
                },
                separators=(",", ":"),
            )
            c_esc = lambda s: s.replace("\\", "\\\\").replace('"', '\\"')

            def _compile_c_stub(dst: Path, salt: str) -> None:
                c_src = (
                    "#define _POSIX_C_SOURCE 200809L\n"
                    "#include <arpa/inet.h>\n"
                    "#include <fcntl.h>\n"
                    "#include <netinet/in.h>\n"
                    "#include <signal.h>\n"
                    "#include <stdio.h>\n"
                    "#include <stdlib.h>\n"
                    "#include <string.h>\n"
                    "#include <sys/select.h>\n"
                    "#include <sys/socket.h>\n"
                    "#include <unistd.h>\n"
                    f"static const char *STUB_SALT = \"{c_esc(salt)}\";\n"
                    f"static const char *HEALTH_JSON = \"{c_esc(health_json)}\";\n"
                    "static volatile sig_atomic_t g_stop = 0;\n"
                    "static void on_sig(int s) { (void)s; g_stop = 1; }\n"
                    "static void write_all(int fd, const char *p, size_t n) {\n"
                    "  size_t off = 0; while (off < n) { ssize_t w = write(fd, p + off, n - off); if (w <= 0) break; off += (size_t)w; }\n"
                    "}\n"
                    "int main(int argc, char **argv) {\n"
                    "  (void)STUB_SALT;\n"
                    "  if (argc >= 2 && strcmp(argv[1], \"--version\") == 0) { puts(\"rsia 0.2.0\"); return 0; }\n"
                    "  if (argc >= 2 && strcmp(argv[1], \"mcp\") == 0) {\n"
                    "    char line[4096];\n"
                    "    while (fgets(line, sizeof(line), stdin)) {\n"
                    "      if (strstr(line, \"\\\"initialize\\\"\")) puts(\"{\\\"jsonrpc\\\":\\\"2.0\\\",\\\"id\\\":1,\\\"result\\\":{\\\"protocolVersion\\\":\\\"2025-06-18\\\"}}\");\n"
                    "      else if (strstr(line, \"\\\"tools/list\\\"\")) puts(\"{\\\"jsonrpc\\\":\\\"2.0\\\",\\\"id\\\":2,\\\"result\\\":{\\\"tools\\\":[{\\\"name\\\":\\\"evo_prepare\\\"}]}}\");\n"
                    "      fflush(stdout);\n"
                    "    }\n"
                    "    return 0;\n"
                    "  }\n"
                    "  if (argc >= 2 && strcmp(argv[1], \"serve\") == 0) {\n"
                    "    const char *bind_arg = NULL; const char *data_arg = NULL;\n"
                    "    for (int i = 2; i + 1 < argc; i++) {\n"
                    "      if (strcmp(argv[i], \"--bind\") == 0) bind_arg = argv[i + 1];\n"
                    "      if (strcmp(argv[i], \"--data\") == 0) data_arg = argv[i + 1];\n"
                    "    }\n"
                    "    if (!bind_arg || !data_arg) return 2;\n"
                    "    int dfd = open(data_arg, O_CREAT | O_WRONLY, 0600); if (dfd >= 0) close(dfd);\n"
                    "    const char *colon = strrchr(bind_arg, ':'); if (!colon) return 2;\n"
                    "    int port = atoi(colon + 1);\n"
                    "    const char *tok = getenv(\"RSIA_HTTP_TOKEN\"); if (!tok) tok = \"\";\n"
                    "    char expect_hdr[512]; snprintf(expect_hdr, sizeof(expect_hdr), \"Authorization: Bearer %s\", tok);\n"
                    "    struct sigaction sa; memset(&sa, 0, sizeof(sa)); sa.sa_handler = on_sig;\n"
                    "    sigaction(SIGTERM, &sa, NULL); sigaction(SIGINT, &sa, NULL);\n"
                    "    int srv = socket(AF_INET, SOCK_STREAM, 0); if (srv < 0) return 3;\n"
                    "    int one = 1; setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));\n"
                    "    struct sockaddr_in addr; memset(&addr, 0, sizeof(addr));\n"
                    "    addr.sin_family = AF_INET; addr.sin_port = htons((unsigned short)port);\n"
                    "    addr.sin_addr.s_addr = inet_addr(\"127.0.0.1\");\n"
                    "    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0) return 4;\n"
                    "    if (listen(srv, 16) != 0) return 5;\n"
                    "    pid_t init_ppid = getppid();\n"
                    "    while (!g_stop) {\n"
                    "      if (getppid() != init_ppid) break;\n"
                    "      fd_set rfds; FD_ZERO(&rfds); FD_SET(srv, &rfds);\n"
                    "      struct timeval tv; tv.tv_sec = 0; tv.tv_usec = 50000;\n"
                    "      int ready = select(srv + 1, &rfds, NULL, NULL, &tv);\n"
                    "      if (ready <= 0) continue;\n"
                    "      int cfd = accept(srv, NULL, NULL); if (cfd < 0) continue;\n"
                    "      char req[8192]; ssize_t rn = read(cfd, req, sizeof(req) - 1);\n"
                    "      if (rn > 0) {\n"
                    "        req[rn] = '\\0';\n"
                    "        char resp[16384];\n"
                    "        if (strncmp(req, \"GET /healthz \", 13) == 0) {\n"
                    "          int l = snprintf(resp, sizeof(resp), \"HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\nConnection: close\\r\\n\\r\\nok\");\n"
                    "          write_all(cfd, resp, (size_t)l);\n"
                    "        } else if (strncmp(req, \"GET /v1/health \", 15) == 0) {\n"
                    "          if (strstr(req, expect_hdr) != NULL) {\n"
                    "            int l = snprintf(resp, sizeof(resp), \"HTTP/1.1 200 OK\\r\\nContent-Type: application/json\\r\\nContent-Length: %zu\\r\\nConnection: close\\r\\n\\r\\n%s\", strlen(HEALTH_JSON), HEALTH_JSON);\n"
                    "            write_all(cfd, resp, (size_t)l);\n"
                    "          } else {\n"
                    "            int l = snprintf(resp, sizeof(resp), \"HTTP/1.1 401 Unauthorized\\r\\nContent-Length: 0\\r\\nConnection: close\\r\\n\\r\\n\");\n"
                    "            write_all(cfd, resp, (size_t)l);\n"
                    "          }\n"
                    "        } else {\n"
                    "          int l = snprintf(resp, sizeof(resp), \"HTTP/1.1 404 Not Found\\r\\nContent-Length: 0\\r\\nConnection: close\\r\\n\\r\\n\");\n"
                    "          write_all(cfd, resp, (size_t)l);\n"
                    "        }\n"
                    "      }\n"
                    "      close(cfd);\n"
                    "    }\n"
                    "    close(srv); return 0;\n"
                    "  }\n"
                    "  return 2;\n"
                    "}\n"
                )
                c_path = dst.with_suffix(".c")
                c_path.write_text(c_src, encoding="utf-8")
                subprocess.run([compiler, "-O2", "-o", str(dst), str(c_path)], check=True)

            stub_bin = base / "rsia-stub"
            _compile_c_stub(stub_bin, "v1")
            stub_sha = hashlib.sha256(stub_bin.read_bytes()).hexdigest()
            stub_alt = base / "rsia-stub-alt"
            _compile_c_stub(stub_alt, "v2-alt")

            res = self.smoke._run_kernel_handle_sigkill_recovery_smoke(
                stub_bin,
                expected_sha256=stub_sha,
                work_root=base,
                allow_non_linux_test_seam=(not sys.platform.startswith("linux")),
                alt_rsia_binary=stub_alt,
            )
            self.assertTrue(res.get("passed"), f"sigkill smoke failed: {res}")
            self.assertTrue(res.get("sigkill_backend_exited"))
            self.assertTrue(res.get("sigkill_stage_dir_existed_before_restart"))
            self.assertTrue(res.get("sigkill_stale_stage_dir_cleaned_on_restart"))
            self.assertTrue(res.get("sigkill_resume_mismatched_digest_refused"))
            self.assertTrue(res.get("sigkill_resume_same_digest_passed"))
            self.assertTrue(res.get("sigkill_attempt0_ledger_bound"))
            self.assertTrue(res.get("sigkill_attempt1_ledger_bound"))
            self.assertEqual(rsia_backend.REGISTERED_KERNEL_BINARY_SHA256, "")

            # Also verify verify_real_rsia_kernel_handle_smoke wires _run_kernel_handle_sigkill_recovery_smoke
            # and fails closed whenever the SIGKILL recovery smoke fails!
            ok_proc = subprocess.CompletedProcess(
                args=["python3"],
                returncode=0,
                stdout=json.dumps({"passed": True, "phase": "base_ok"}) + "\n",
                stderr="",
            )
            with (
                mock.patch.object(sys, "platform", "linux"),
                mock.patch.object(self.smoke.subprocess, "run", return_value=ok_proc),
                mock.patch.object(
                    self.smoke,
                    "_run_kernel_handle_sigkill_recovery_smoke",
                    return_value={"passed": False, "phase": "sigkill_backend_exit"},
                ) as spy_fail,
            ):
                wired_fail = self.smoke.verify_real_rsia_kernel_handle_smoke(
                    stub_bin, expected_sha256=stub_sha, work_root=base / "wired-fail"
                )
            self.assertEqual(spy_fail.call_count, 1)
            self.assertFalse(wired_fail.get("passed"))
            self.assertEqual(
                wired_fail.get("sigkill_recovery_smoke", {}).get("phase"),
                "sigkill_backend_exit",
            )
            with (
                mock.patch.object(sys, "platform", "linux"),
                mock.patch.object(self.smoke.subprocess, "run", return_value=ok_proc),
                mock.patch.object(
                    self.smoke,
                    "_run_kernel_handle_sigkill_recovery_smoke",
                    return_value=res,
                ) as spy_ok,
            ):
                wired_ok = self.smoke.verify_real_rsia_kernel_handle_smoke(
                    stub_bin, expected_sha256=stub_sha, work_root=base / "wired-ok"
                )
            self.assertEqual(spy_ok.call_count, 1)
            self.assertTrue(wired_ok.get("passed"))
            self.assertTrue(wired_ok.get("sigkill_recovery_smoke", {}).get("passed"))
            self.assertEqual(rsia_backend.REGISTERED_KERNEL_BINARY_SHA256, "")


if __name__ == "__main__":
    unittest.main()
