"""Live Linux kernel end-to-end loopback smoke covering BOTH bwrap session AND bwrap grader isolation (plan2:LC-02a).

Linux only. Runs eval/runner/lc02a_smoke.py::verify_live_bwrap_session_and_grader_smoke
under a real unprivileged /usr/bin/bwrap sandbox with zero paid calls and zero tag pushes:
  - Agent sessions execute inside bridged bwrap (hostname=sandbox, RO root, no host secrets,
    no direct upstream access; model calls go exclusively over /run/rsia-sock/proxy.sock ->
    MeteringProxyServer -> GuardedDispatchGate -> HardStopDispatchLedger -> loopback fixture).
  - Hidden-test grading executes inside a separate no-bridge bwrap sandbox (zero network,
    no HTTP_PROXY, no /run/rsia-sock, no host secrets, no outcomes.jsonl, and parent
    /proc/<ppid>/mem and /proc/<ppid>/fd refused via PR_SET_DUMPABLE=0).
  - Manifest per-attempt spend reconciles 1:1 against dispatches.jsonl.
"""
from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from eval.runner import lc02a_smoke

BWRAP = Path("/usr/bin/bwrap")


def run_live_lc02a_bwrap_e2e_assertions(tc: unittest.TestCase) -> None:
    """Execute full live-kernel bwrap session + grader loopback smoke assertions."""
    with tempfile.TemporaryDirectory(prefix="rsia-lc02a-e2e-") as td:
        res = lc02a_smoke.verify_live_bwrap_session_and_grader_smoke(
            Path(td), bwrap_path=BWRAP
        )
    tc.assertTrue(res["passed"], f"live bwrap e2e smoke failed: {res!r}")
    tc.assertEqual(res["paid_calls"], 0)
    tc.assertEqual(res["dispatch_records_checked"], 6)
    tc.assertTrue(res["bwrap_self_check_ok"])
    tc.assertEqual(res["arm_outcomes"], {"no_mem_matched": 0, "mem_min": 1})
    tc.assertEqual(res["upstream_requests"], 6)
    tc.assertEqual(res["reconciled_attempts"], 2)
    tc.assertEqual(res["manifest_total_usd_micros"], res["ledger_total_usd_micros"])
    tc.assertGreater(res["manifest_total_usd_micros"], 0)


class LiveLc02aBwrapEndToEndTests(unittest.TestCase):
    def test_live_bwrap_session_and_grader_end_to_end_loopback_smoke(self) -> None:
        run_live_lc02a_bwrap_e2e_assertions(self)


if __name__ == "__main__":
    unittest.main()
