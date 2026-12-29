#!/usr/bin/env python3
"""Tests for eval/runner/main_dispatch_verify.py (plan2:P0-5, plan2:D-79, plan2:D-117, plan2:D-121)."""

from __future__ import annotations

import http.server
import importlib.util
import json
import os
from pathlib import Path
import socketserver
import subprocess
import sys
import tempfile
import threading
from typing import Any
import unittest
from unittest import mock
import urllib.error
import urllib.request

REPO_ROOT = Path(__file__).resolve().parent.parent
RUNNER_DIR = REPO_ROOT / "eval" / "runner"


def _load_module(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    prev, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = prev
    return mod


def _git_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "fixture",
        "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_NAME": "fixture",
        "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
    }


def _make_dispatch_row(
    *,
    arm_run_id: str,
    request_seq: int,
    authorization_seq: int,
    settled_usd_micros: int,
    part: str | None = "pilot",
    settled_by: str = "usage",
    terminal_reason: str = "completed",
) -> str:
    row = {
        "arm_run_id": arm_run_id,
        "attempt_no": 0,
        "request_seq": request_seq,
        "authorization_seq": authorization_seq,
        "part": part,
        "settled_usd_micros": settled_usd_micros,
        "settled_by": settled_by,
        "terminal_reason": terminal_reason,
    }
    return json.dumps(row, sort_keys=True, separators=(",", ":"))


def _init_repo_with_files(repo_dir: Path, files: dict[str, str]) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    env = _git_env()
    subprocess.run(["git", "init", "-b", "main", "-q", str(repo_dir)], env=env, check=True)
    for rel_path, content in files.items():
        target = repo_dir / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "-A"], env=env, check=True)
    subprocess.run(
        ["git", "-C", str(repo_dir), "commit", "-q", "-m", "record dispatches"],
        env=env,
        check=True,
    )
    return subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def _init_repo_with_main_dispatches(
    repo_dir: Path, rel_path: str, lines: list[str]
) -> str:
    content = ("\n".join(lines) + "\n") if lines else ""
    return _init_repo_with_files(repo_dir, {rel_path: content})


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _CountingUpstream:
    def __init__(self) -> None:
        self.count = 0
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                parent.count += 1
                body = json.dumps(
                    {
                        "model": "syn-model-v1",
                        "content": [{"type": "text", "text": "ok"}],
                        "usage": {"input_tokens": 100, "output_tokens": 20},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = _ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.host, self.port = self._server.server_address
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)


class MainDispatchVerifyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_module(
            "rsia_main_dispatch_verify", RUNNER_DIR / "main_dispatch_verify.py"
        )
        cls.mp = _load_module("rsia_metering_proxy", RUNNER_DIR / "metering_proxy.py")
        cls.dl = _load_module("rsia_dispatch_ledger", RUNNER_DIR / "dispatch_ledger.py")

    def _three_prior_lines(self) -> list[str]:
        return [
            _make_dispatch_row(
                arm_run_id="a" * 32, request_seq=0, authorization_seq=1, settled_usd_micros=100_000
            ),
            _make_dispatch_row(
                arm_run_id="a" * 32, request_seq=1, authorization_seq=1, settled_usd_micros=250_000
            ),
            _make_dispatch_row(
                arm_run_id="b" * 32, request_seq=0, authorization_seq=2, settled_usd_micros=300_000
            ),
        ]

    def _make_price_snapshot(self) -> Any:
        return self.mp.PriceSnapshot(
            p_in=2_000_000,
            p_out=10_000_000,
            other=(),
        )

    def _make_bound_ctx(self, registration_id: str, part: str = "main") -> Any:
        preimage = self.mp.ArmRunPreimage(
            registration_id=registration_id,
            cluster_id="c-01",
            arm="mem_min",
            candidate_id=None,
            run_index=0,
            attempt_no=0,
        )
        return self.mp.BoundDispatchContext(
            budget_line="B-01",
            registration_id=registration_id,
            preimage=preimage,
            part=part,
            attempt_no=0,
            c_cap_usd_micros=5_000_000 if part == "main" else None,
        )

    def _open_ledger_with_seq1_row(
        self, ledger_root: Path, registration_id: str, upstream_cost_row_json: str | None = None
    ) -> tuple[Path, list[str]]:
        """Seed a valid closed seq-1 ledger under ledger_root so seq-2 can open cleanly."""
        seq1_dir = ledger_root / "reports" / "gate0" / registration_id
        seq1_cfg = self.dl.HardStopConfig(
            budget_line="B-01",
            authorization_seq=1,
            registration_id=registration_id,
            limit_total_usd_micros=10_000_000,
            part_limits_usd_micros={
                "smoke": 1_000_000,
                "pilot": 2_000_000,
                "canary": 1_000_000,
                "main": 6_000_000,
            },
            dispatches_path=seq1_dir / "dispatches.jsonl",
            inflight_log_path=seq1_dir / "inflight.jsonl",
            ledger_root=ledger_root,
        )
        ledger1 = self.dl.HardStopDispatchLedger.initialize_new(seq1_cfg)
        try:
            ctx = self.mp.PreForwardContext(
                bound_context=self._make_bound_ctx(registration_id, part="pilot"),
                reserve_u=50_000,
            )
            dec = ledger1.before_forward(ctx)
            self.assertTrue(dec.allowed)
            ledger1.after_settle(
                ctx,
                dec.token,
                settled_usd_micros=10_000,
                settled_by="usage",
                terminal_reason="completed",
            )
            ledger1.stop_dispatch(reason="seq1_closed_for_reauth")
            ledger1.prior_sum()
        finally:
            ledger1.close()
        lines = [
            ln
            for ln in (seq1_dir / "dispatches.jsonl").read_text(encoding="utf-8").splitlines()
            if ln
        ]
        self.assertEqual(len(lines), 1)
        return seq1_dir / "dispatches.jsonl", lines

    def test_exact_line_for_line_match_passes_and_allows_seq_k_suffix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            rel = "reports/gate0/reg-01/dispatches.jsonl"
            prior_lines = self._three_prior_lines()
            _init_repo_with_main_dispatches(repo, rel, prior_lines)

            seq3_line = _make_dispatch_row(
                arm_run_id="c" * 32,
                request_seq=0,
                authorization_seq=3,
                settled_usd_micros=50_000,
                part="main",
            )
            local_file = tmp / "local-dispatches.jsonl"
            proxy_file = tmp / "proxy-dispatches.jsonl"
            local_file.write_text("\n".join(prior_lines) + "\n", encoding="utf-8")
            proxy_file.write_text("\n".join(prior_lines + [seq3_line]) + "\n", encoding="utf-8")

            report = self.mod.verify_prior_dispatches_against_main(
                repo_root=repo,
                authorization_seq=3,
                targets=[
                    self.mod.DispatchVerificationTarget(
                        main_rel_path=rel,
                        local_path=local_file,
                        proxy_path=proxy_file,
                    )
                ],
                main_ref="main",
            )
            self.assertTrue(report["ok"])
            self.assertEqual(report["checked_prior_lines"], 3)

    def test_missing_one_line_refuses(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            rel = "reports/gate0/reg-01/dispatches.jsonl"
            prior_lines = self._three_prior_lines()
            _init_repo_with_main_dispatches(repo, rel, prior_lines)

            local_file = tmp / "local.jsonl"
            proxy_file = tmp / "proxy.jsonl"
            local_file.write_text("\n".join([prior_lines[0], prior_lines[2]]) + "\n", encoding="utf-8")
            proxy_file.write_text("\n".join(prior_lines) + "\n", encoding="utf-8")

            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, local_file, proxy_file)],
                    main_ref="main",
                )

    def test_modified_one_line_and_byte_whitespace_tamper_refuse(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            rel = "reports/gate0/reg-01/dispatches.jsonl"
            prior_lines = self._three_prior_lines()
            _init_repo_with_main_dispatches(repo, rel, prior_lines)

            # 1) 1 micro-dollar lower refuses.
            tampered = list(prior_lines)
            tampered[1] = _make_dispatch_row(
                arm_run_id="a" * 32,
                request_seq=1,
                authorization_seq=1,
                settled_usd_micros=249_999,
            )
            local_file = tmp / "local.jsonl"
            proxy_file = tmp / "proxy.jsonl"
            local_file.write_text("\n".join(tampered) + "\n", encoding="utf-8")
            proxy_file.write_text("\n".join(prior_lines) + "\n", encoding="utf-8")

            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, local_file, proxy_file)],
                    main_ref="main",
                )

            # 2) Even semantically equivalent JSON with altered whitespace/key order MUST refuse (byte-exact)!
            reformatted = list(prior_lines)
            reformatted[0] = json.dumps(json.loads(prior_lines[0]), sort_keys=False)
            self.assertNotEqual(reformatted[0], prior_lines[0])
            local_file.write_text("\n".join(prior_lines) + "\n", encoding="utf-8")
            proxy_file.write_text("\n".join(reformatted) + "\n", encoding="utf-8")
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, local_file, proxy_file)],
                    main_ref="main",
                )

    def test_reordered_lines_and_proxy_only_divergence_refuse(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            rel = "reports/gate0/reg-01/dispatches.jsonl"
            prior_lines = self._three_prior_lines()
            _init_repo_with_main_dispatches(repo, rel, prior_lines)

            local_file = tmp / "local.jsonl"
            proxy_file = tmp / "proxy.jsonl"
            local_file.write_text("\n".join(prior_lines) + "\n", encoding="utf-8")
            proxy_file.write_text(
                "\n".join([prior_lines[2], prior_lines[1], prior_lines[0]]) + "\n",
                encoding="utf-8",
            )

            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, local_file, proxy_file)],
                    main_ref="main",
                )

    def test_extra_prior_line_not_on_main_and_unreadable_main_refuse(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            rel = "reports/gate0/reg-01/dispatches.jsonl"
            prior_lines = self._three_prior_lines()
            _init_repo_with_main_dispatches(repo, rel, prior_lines)

            extra = _make_dispatch_row(
                arm_run_id="b" * 32, request_seq=1, authorization_seq=2, settled_usd_micros=10_000
            )
            local_file = tmp / "local.jsonl"
            proxy_file = tmp / "proxy.jsonl"
            local_file.write_text("\n".join(prior_lines + [extra]) + "\n", encoding="utf-8")
            proxy_file.write_text("\n".join(prior_lines + [extra]) + "\n", encoding="utf-8")

            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, local_file, proxy_file)],
                    main_ref="main",
                )

            # Unreadable main ref MUST refuse fail-closed (even for seq 1!).
            local_file.write_text("", encoding="utf-8")
            proxy_file.write_text("", encoding="utf-8")
            with self.assertRaises(self.mod.MainDispatchUnreadableError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=1,
                    targets=[self.mod.DispatchVerificationTarget(rel, local_file, proxy_file)],
                    main_ref="refs/heads/nonexistent-main-ref",
                )

            # Non-existent repo_root or git TimeoutExpired MUST raise MainDispatchUnreadableError.
            with self.assertRaises(self.mod.MainDispatchUnreadableError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=tmp / "missing-repo",
                    authorization_seq=1,
                    targets=[self.mod.DispatchVerificationTarget(rel, local_file, proxy_file)],
                    main_ref="main",
                )
            with mock.patch.object(
                self.mod.subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired(cmd=["git"], timeout=30),
            ):
                with self.assertRaises(self.mod.MainDispatchUnreadableError):
                    self.mod.verify_prior_dispatches_against_main(
                        repo_root=repo,
                        authorization_seq=1,
                        targets=[self.mod.DispatchVerificationTarget(rel, local_file, proxy_file)],
                        main_ref="main",
                    )

            # Missing file on main when seq >= 2 and required_on_main=True MUST refuse fail-closed.
            with self.assertRaises(self.mod.MainDispatchUnreadableError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=2,
                    targets=[
                        self.mod.DispatchVerificationTarget(
                            "reports/gate0/missing/dispatches.jsonl", local_file, proxy_file
                        )
                    ],
                    main_ref="main",
                )

    def test_seq1_passes_when_main_readable_and_no_prior_rows_exist(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            rel = "reports/gate0/reg-new/dispatches.jsonl"
            _init_repo_with_main_dispatches(repo, "README.txt", ["ok"])
            local_file = tmp / "local.jsonl"
            proxy_file = tmp / "proxy.jsonl"
            local_file.write_text("", encoding="utf-8")
            proxy_file.write_text("", encoding="utf-8")

            report = self.mod.verify_prior_dispatches_against_main(
                repo_root=repo,
                authorization_seq=1,
                targets=[
                    self.mod.DispatchVerificationTarget(
                        rel, local_file, proxy_file, required_on_main=False
                    )
                ],
                main_ref="main",
            )
            self.assertTrue(report["ok"])
            self.assertEqual(report["checked_prior_lines"], 0)

    def test_multi_directory_reregistration_and_required_on_main_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            prior_rel = "reports/gate0/reg-01/dispatches.jsonl"
            cur_rel = "reports/gate0/reg-02/dispatches.jsonl"
            seq1_row = _make_dispatch_row(
                arm_run_id="a" * 32, request_seq=0, authorization_seq=1, settled_usd_micros=100_000
            )
            # Only reg-01 exists on main; reg-02 is brand new for authorization_seq=2.
            _init_repo_with_main_dispatches(repo, prior_rel, [seq1_row])

            p_local = tmp / "p_local.jsonl"
            p_proxy = tmp / "p_proxy.jsonl"
            c_local = tmp / "c_local.jsonl"
            c_proxy = tmp / "c_proxy.jsonl"
            p_local.write_text(seq1_row + "\n", encoding="utf-8")
            p_proxy.write_text(seq1_row + "\n", encoding="utf-8")
            c_local.write_text("", encoding="utf-8")
            c_proxy.write_text("", encoding="utf-8")

            # 1) Multi-directory re-registration passes when prior has required_on_main=True
            # and brand-new dir has required_on_main=False (absent on main, zero prior rows).
            report = self.mod.verify_prior_dispatches_against_main(
                repo_root=repo,
                authorization_seq=2,
                targets=[
                    self.mod.DispatchVerificationTarget(
                        prior_rel, p_local, p_proxy, required_on_main=True, allow_current_seq_rows=False
                    ),
                    self.mod.DispatchVerificationTarget(
                        cur_rel, c_local, c_proxy, required_on_main=False, allow_current_seq_rows=True
                    ),
                ],
                main_ref="main",
            )
            self.assertTrue(report["ok"])
            self.assertEqual(report["checked_prior_lines"], 1)

            # 2) Passing required_on_main=False on ALL targets when authorization_seq >= 2 MUST be refused!
            with self.assertRaises(ValueError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=2,
                    targets=[
                        self.mod.DispatchVerificationTarget(
                            cur_rel, c_local, c_proxy, required_on_main=False
                        ),
                    ],
                    main_ref="main",
                )

            # 3) If brand-new dir (required_on_main=False) contains any seq < 2 row, MUST refuse!
            c_proxy.write_text(seq1_row + "\n", encoding="utf-8")
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=2,
                    targets=[
                        self.mod.DispatchVerificationTarget(
                            prior_rel, p_local, p_proxy, required_on_main=True, allow_current_seq_rows=False
                        ),
                        self.mod.DispatchVerificationTarget(
                            cur_rel, c_local, c_proxy, required_on_main=False
                        ),
                    ],
                    main_ref="main",
                )
            c_proxy.write_text("", encoding="utf-8")

            # 4) External prior-only dir (allow_current_seq_rows=False) receiving a seq==2 row MUST refuse!
            seq2_row = _make_dispatch_row(
                arm_run_id="d" * 32, request_seq=0, authorization_seq=2, settled_usd_micros=50_000, part="main"
            )
            p_proxy.write_text(seq1_row + "\n" + seq2_row + "\n", encoding="utf-8")
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=2,
                    targets=[
                        self.mod.DispatchVerificationTarget(
                            prior_rel, p_local, p_proxy, required_on_main=True, allow_current_seq_rows=False
                        ),
                        self.mod.DispatchVerificationTarget(
                            cur_rel, c_local, c_proxy, required_on_main=False
                        ),
                    ],
                    main_ref="main",
                )

    def test_rejects_future_seq_rows_and_current_or_later_rows_already_on_main(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            rel = "reports/gate0/reg-01/dispatches.jsonl"
            seq1 = _make_dispatch_row(
                arm_run_id="a" * 32, request_seq=0, authorization_seq=1, settled_usd_micros=100_000
            )
            seq2 = _make_dispatch_row(
                arm_run_id="b" * 32, request_seq=0, authorization_seq=2, settled_usd_micros=200_000
            )
            seq3 = _make_dispatch_row(
                arm_run_id="c" * 32, request_seq=0, authorization_seq=3, settled_usd_micros=300_000
            )

            # 1) main already contains row with authorization_seq == k (even if local/proxy match it) -> REFUSE!
            repo_used = tmp / "repo-used"
            _init_repo_with_main_dispatches(repo_used, rel, [seq1, seq2])
            f_ok = tmp / "f_ok.jsonl"
            f_ok.write_text(seq1 + "\n", encoding="utf-8")
            f_seq2 = tmp / "f_seq2.jsonl"
            f_seq2.write_text(seq1 + "\n" + seq2 + "\n", encoding="utf-8")
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_used,
                    authorization_seq=2,
                    targets=[self.mod.DispatchVerificationTarget(rel, f_seq2, f_seq2)],
                    main_ref="main",
                )

            # 2) main, local, and proxy ALL contain row with authorization_seq > k -> REFUSE (superseded)!
            repo_superseded = tmp / "repo-superseded"
            _init_repo_with_main_dispatches(repo_superseded, rel, [seq1, seq3])
            f_future = tmp / "f_future.jsonl"
            f_future.write_text(seq1 + "\n" + seq3 + "\n", encoding="utf-8")
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_superseded,
                    authorization_seq=2,
                    targets=[self.mod.DispatchVerificationTarget(rel, f_future, f_future)],
                    main_ref="main",
                )

            # 3) seq == 1 already has a row on main -> REFUSE!
            repo_seq1_used = tmp / "repo-seq1-used"
            _init_repo_with_main_dispatches(repo_seq1_used, rel, [seq1])
            f_empty = tmp / "f_empty.jsonl"
            f_empty.write_text("", encoding="utf-8")
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_seq1_used,
                    authorization_seq=1,
                    targets=[
                        self.mod.DispatchVerificationTarget(
                            rel, f_empty, f_empty, required_on_main=False
                        )
                    ],
                    main_ref="main",
                )

            # 4) local or proxy contains row with authorization_seq > k -> REFUSE fail-closed!
            repo_clean = tmp / "repo-clean"
            _init_repo_with_main_dispatches(repo_clean, rel, [seq1])
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_clean,
                    authorization_seq=2,
                    targets=[self.mod.DispatchVerificationTarget(rel, f_future, f_ok)],
                    main_ref="main",
                )
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_clean,
                    authorization_seq=2,
                    targets=[self.mod.DispatchVerificationTarget(rel, f_ok, f_future)],
                    main_ref="main",
                )

    def test_targets_from_ledger_config_derives_canonical_paths_and_rejects_omissions(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            repo = tmp / "repo"
            repo.mkdir()
            ledger_root = tmp / "ledger-root"
            ledger_root.mkdir()
            mirror_root = tmp / "mirror-root"
            mirror_root.mkdir()

            # 1) seq 1 on B-01 -> single target, required_on_main=False, allow_current_seq_rows=True.
            d1 = ledger_root / "reports" / "gate0" / "reg-01"
            cfg1 = self.dl.HardStopConfig(
                budget_line="B-01",
                authorization_seq=1,
                registration_id="reg-01",
                limit_total_usd_micros=10_000_000,
                part_limits_usd_micros={"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 6_000_000},
                dispatches_path=d1 / "dispatches.jsonl",
                inflight_log_path=d1 / "inflight.jsonl",
                ledger_root=ledger_root,
            )
            t1 = self.mod.targets_from_ledger_config(cfg1, repo_root=repo)
            self.assertEqual(len(t1), 1)
            self.assertEqual(t1[0].main_rel_path, "reports/gate0/reg-01/dispatches.jsonl")
            self.assertEqual(t1[0].local_path, repo / "reports/gate0/reg-01/dispatches.jsonl")
            self.assertEqual(t1[0].proxy_path, d1 / "dispatches.jsonl")
            self.assertFalse(t1[0].required_on_main)
            self.assertTrue(t1[0].allow_current_seq_rows)

            # 2) Same-directory renewal (seq 2, same reg-01) -> merged single target, required_on_main=True!
            cfg2_same = self.dl.HardStopConfig(
                budget_line="B-01",
                authorization_seq=2,
                registration_id="reg-01",
                limit_total_usd_micros=10_000_000,
                part_limits_usd_micros={"smoke": 0, "pilot": 0, "canary": 1_000_000, "main": 9_000_000},
                dispatches_path=d1 / "dispatches.jsonl",
                inflight_log_path=d1 / "inflight.jsonl",
                ledger_root=ledger_root,
                prior_authorizations=(
                    self.dl.PriorAuthorizationSpec(
                        authorization_seq=1,
                        dispatches_path=d1 / "dispatches.jsonl",
                        part_names=("smoke", "pilot", "canary", "main"),
                        registration_id="reg-01",
                    ),
                ),
            )
            t2_same = self.mod.targets_from_ledger_config(
                cfg2_same, repo_root=repo, local_mirror_root=mirror_root
            )
            self.assertEqual(len(t2_same), 1)
            self.assertEqual(t2_same[0].main_rel_path, "reports/gate0/reg-01/dispatches.jsonl")
            self.assertEqual(t2_same[0].local_path, mirror_root / "reports/gate0/reg-01/dispatches.jsonl")
            self.assertTrue(t2_same[0].required_on_main)
            self.assertTrue(t2_same[0].allow_current_seq_rows)

            # 3) Multi-directory re-registration (reg-01 -> reg-02) -> two targets:
            #    reg-01 required_on_main=True & allow_current_seq_rows=False;
            #    reg-02 required_on_main=False & allow_current_seq_rows=True!
            d2 = ledger_root / "reports" / "gate0" / "reg-02"
            cfg2_rereg = self.dl.HardStopConfig(
                budget_line="B-01",
                authorization_seq=2,
                registration_id="reg-02",
                limit_total_usd_micros=10_000_000,
                part_limits_usd_micros={"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 6_000_000},
                dispatches_path=d2 / "dispatches.jsonl",
                inflight_log_path=d2 / "inflight.jsonl",
                ledger_root=ledger_root,
                prior_authorizations=(
                    self.dl.PriorAuthorizationSpec(
                        authorization_seq=1,
                        dispatches_path=d1 / "dispatches.jsonl",
                        part_names=("smoke", "pilot", "canary", "main"),
                        registration_id="reg-01",
                    ),
                ),
            )
            t2_rereg = self.mod.targets_from_ledger_config(cfg2_rereg, repo_root=repo)
            self.assertEqual(len(t2_rereg), 2)
            by_rel = {t.main_rel_path: t for t in t2_rereg}
            self.assertTrue(by_rel["reports/gate0/reg-01/dispatches.jsonl"].required_on_main)
            self.assertFalse(by_rel["reports/gate0/reg-01/dispatches.jsonl"].allow_current_seq_rows)
            self.assertFalse(by_rel["reports/gate0/reg-02/dispatches.jsonl"].required_on_main)
            self.assertTrue(by_rel["reports/gate0/reg-02/dispatches.jsonl"].allow_current_seq_rows)

            # 4) Missing prior authorization spec when seq == 2 MUST raise ValueError!
            cfg2_missing_prior = self.dl.HardStopConfig(
                budget_line="B-01",
                authorization_seq=2,
                registration_id="reg-02",
                limit_total_usd_micros=10_000_000,
                part_limits_usd_micros={"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 6_000_000},
                dispatches_path=d2 / "dispatches.jsonl",
                inflight_log_path=d2 / "inflight.jsonl",
                ledger_root=ledger_root,
                prior_authorizations=(),
            )
            with self.assertRaises(ValueError):
                self.mod.targets_from_ledger_config(cfg2_missing_prior, repo_root=repo)

            # 5) Wrong non-canonical path in config MUST raise ValueError!
            bad_dir = ledger_root / "reports" / "gate0" / "wrong-reg"
            cfg_bad_path = self.dl.HardStopConfig(
                budget_line="B-01",
                authorization_seq=1,
                registration_id="reg-01",
                limit_total_usd_micros=10_000_000,
                part_limits_usd_micros={"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 6_000_000},
                dispatches_path=bad_dir / "dispatches.jsonl",
                inflight_log_path=bad_dir / "inflight.jsonl",
                ledger_root=ledger_root,
            )
            with self.assertRaises(ValueError):
                self.mod.targets_from_ledger_config(cfg_bad_path, repo_root=repo)

    def test_guarded_dispatch_gate_blocks_proxy_with_zero_upstream_calls_and_latches(
        self,
    ) -> None:
        """End-to-end MeteringProxy + HardStopLedger + GuardedDispatchGate: mismatch refuses with 0 upstream calls."""
        upstream = _CountingUpstream()
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td).resolve()
                ledger_root = tmp / "ledger-root"
                ledger_root.mkdir()
                seq1_proxy_path, seq1_lines = self._open_ledger_with_seq1_row(ledger_root, "reg-01")

                repo = tmp / "repo"
                rel1 = "reports/gate0/reg-01/dispatches.jsonl"
                head_sha = _init_repo_with_main_dispatches(repo, rel1, seq1_lines)

                # Local mirror drops the prior row -> MUST refuse!
                mirror_root = tmp / "mirror"
                local_rel1 = mirror_root / rel1
                local_rel1.parent.mkdir(parents=True, exist_ok=True)
                local_rel1.write_text("", encoding="utf-8")

                # Open seq 2 (same-dir renewal) ledger.
                seq2_cfg = self.dl.HardStopConfig(
                    budget_line="B-01",
                    authorization_seq=2,
                    registration_id="reg-01",
                    limit_total_usd_micros=9_000_000,
                    part_limits_usd_micros={"smoke": 0, "pilot": 0, "canary": 1_000_000, "main": 8_000_000},
                    dispatches_path=seq1_proxy_path,
                    inflight_log_path=seq1_proxy_path.parent / "inflight.jsonl",
                    ledger_root=ledger_root,
                    prior_authorizations=(
                        self.dl.PriorAuthorizationSpec(
                            authorization_seq=1,
                            dispatches_path=seq1_proxy_path,
                            part_names=("smoke", "pilot", "canary", "main"),
                            registration_id="reg-01",
                        ),
                    ),
                )
                cred = tmp / "cred.key"
                fd = os.open(os.fsencode(str(cred)), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                os.write(fd, b"sk-test-guard")
                os.close(fd)

                targets = self.mod.targets_from_ledger_config(
                    seq2_cfg, repo_root=repo, local_mirror_root=mirror_root
                )
                ledger2 = self.dl.HardStopDispatchLedger(seq2_cfg)
                try:
                    ledger2.recover()
                    guarded = self.mod.GuardedDispatchGate(
                        ledger2,
                        repo_root=repo,
                        authorization_seq=2,
                        targets=targets,
                        main_ref="main",
                        expected_main_commit=head_sha,
                    )
                    proxy = self.mp.MeteringProxyServer(
                        self.mp.MeteringProxyConfig(
                            model_endpoint=f"http://{upstream.host}:{upstream.port}/v1/messages",
                            network_allowlist=(f"{upstream.host}:{upstream.port}",),
                            prices=self._make_price_snapshot(),
                            profile_max_output_tokens=2_000,
                            bound_context=self._make_bound_ctx("reg-01", part="main"),
                            dispatch_gate=guarded,
                            expected_model_version="syn-model-v1",
                            allowed_request_body_keys=("model", "max_tokens", "messages"),
                            allowed_request_headers=("content-type", "accept", "user-agent"),
                            credential_file=cred,
                        )
                    )
                    proxy.start()
                    try:
                        def _send_one() -> tuple[int, dict[str, Any]]:
                            req = urllib.request.Request(
                                f"http://127.0.0.1:{proxy.port}/v1/messages",
                                data=json.dumps(
                                    {"model": "syn-model-v1", "max_tokens": 100, "messages": []}
                                ).encode("utf-8"),
                                headers={
                                    "Host": f"{upstream.host}:{upstream.port}",
                                    "Content-Type": "application/json",
                                },
                                method="POST",
                            )
                            try:
                                with urllib.request.urlopen(req, timeout=5) as resp:
                                    return resp.status, json.loads(resp.read().decode("utf-8"))
                            except urllib.error.HTTPError as exc:
                                return exc.code, json.loads(exc.read().decode("utf-8"))

                        status1, _ = _send_one()
                        self.assertEqual(status1, 403)
                        self.assertEqual(upstream.count, 0)
                        self.assertFalse(guarded.verified)
                        self.assertIsInstance(guarded.refusal_error, self.mod.MainDispatchMismatchError)

                        # Even if local file is fixed AFTER refusal, the failed gate stays LATCHED closed!
                        local_rel1.write_text("\n".join(seq1_lines) + "\n", encoding="utf-8")
                        status2, _ = _send_one()
                        self.assertEqual(status2, 403)
                        self.assertEqual(upstream.count, 0)
                        # Ledger dispatches.jsonl MUST still have ONLY the original 1 seq-1 row!
                        after_lines = [
                            ln for ln in seq1_proxy_path.read_text(encoding="utf-8").splitlines() if ln
                        ]
                        self.assertEqual(after_lines, seq1_lines)
                    finally:
                        proxy.close()

                    # Fresh GuardedDispatchGate once local matches main line-for-line MUST pass and forward!
                    guarded_ok = self.mod.GuardedDispatchGate(
                        ledger2,
                        repo_root=repo,
                        authorization_seq=2,
                        targets=targets,
                        main_ref="main",
                        expected_main_commit=head_sha,
                    )
                    proxy_ok = self.mp.MeteringProxyServer(
                        self.mp.MeteringProxyConfig(
                            model_endpoint=f"http://{upstream.host}:{upstream.port}/v1/messages",
                            network_allowlist=(f"{upstream.host}:{upstream.port}",),
                            prices=self._make_price_snapshot(),
                            profile_max_output_tokens=2_000,
                            bound_context=self._make_bound_ctx("reg-01", part="main"),
                            dispatch_gate=guarded_ok,
                            expected_model_version="syn-model-v1",
                            allowed_request_body_keys=("model", "max_tokens", "messages"),
                            allowed_request_headers=("content-type", "accept", "user-agent"),
                            credential_file=cred,
                        )
                    )
                    proxy_ok.start()
                    try:
                        for expected_calls in (1, 2):
                            req = urllib.request.Request(
                                f"http://127.0.0.1:{proxy_ok.port}/v1/messages",
                                data=json.dumps(
                                    {"model": "syn-model-v1", "max_tokens": 100, "messages": []}
                                ).encode("utf-8"),
                                headers={
                                    "Host": f"{upstream.host}:{upstream.port}",
                                    "Content-Type": "application/json",
                                },
                                method="POST",
                            )
                            with urllib.request.urlopen(req, timeout=5) as resp:
                                self.assertEqual(resp.status, 200)
                                resp.read()
                            self.assertEqual(upstream.count, expected_calls)
                        self.assertTrue(guarded_ok.verified)
                        self.assertIsNotNone(guarded_ok.verification_report)
                    finally:
                        proxy_ok.close()
                finally:
                    ledger2.close()
        finally:
            upstream.close()

    def test_guarded_gate_unreadable_main_stale_commit_b02_and_seq_mismatch_refuse(
        self,
    ) -> None:
        """GuardedDispatchGate refuses unreadable main, stale commit, mismatched ledger seq, and non-reg B-02."""
        upstream = _CountingUpstream()
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td).resolve()
                ledger_root = tmp / "ledger-root"
                ledger_root.mkdir()
                seq1_proxy_path, seq1_lines = self._open_ledger_with_seq1_row(ledger_root, "reg-01")
                repo = tmp / "repo"
                rel1 = "reports/gate0/reg-01/dispatches.jsonl"
                head_sha = _init_repo_with_main_dispatches(repo, rel1, seq1_lines)

                mirror_root = tmp / "mirror"
                local_rel1 = mirror_root / rel1
                local_rel1.parent.mkdir(parents=True, exist_ok=True)
                local_rel1.write_text("\n".join(seq1_lines) + "\n", encoding="utf-8")

                # Non-registration line (B-02) derives reports/budget/B-02/dispatches.jsonl cleanly.
                b02_dir = ledger_root / "reports" / "budget" / "B-02"
                b02_cfg = self.dl.HardStopConfig(
                    budget_line="B-02",
                    authorization_seq=2,
                    registration_id=None,
                    limit_total_usd_micros=5_000_000,
                    part_limits_usd_micros={"a0b": 3_000_000, "m2": 2_000_000},
                    dispatches_path=b02_dir / "dispatches.jsonl",
                    inflight_log_path=b02_dir / "inflight.jsonl",
                    ledger_root=ledger_root,
                    prior_authorizations=(
                        self.dl.PriorAuthorizationSpec(
                            authorization_seq=1,
                            dispatches_path=b02_dir / "dispatches.jsonl",
                            part_names=("a0b", "m2"),
                            registration_id=None,
                        ),
                    ),
                )
                b02_targets = self.mod.targets_from_ledger_config(b02_cfg, repo_root=repo)
                self.assertEqual(len(b02_targets), 1)
                self.assertEqual(b02_targets[0].main_rel_path, "reports/budget/B-02/dispatches.jsonl")
                self.assertTrue(b02_targets[0].required_on_main)

                # Symlink under ledger_root refused by targets_from_ledger_config!
                sym_root = tmp / "sym-ledger-root"
                (sym_root / "reports" / "budget").mkdir(parents=True)
                real_b02 = tmp / "real-b02"
                real_b02.mkdir()
                (sym_root / "reports" / "budget" / "B-02").symlink_to(real_b02)
                b02_sym_cfg = self.dl.HardStopConfig(
                    budget_line="B-02",
                    authorization_seq=1,
                    registration_id=None,
                    limit_total_usd_micros=5_000_000,
                    part_limits_usd_micros={"a0b": 3_000_000, "m2": 2_000_000},
                    dispatches_path=sym_root / "reports" / "budget" / "B-02" / "dispatches.jsonl",
                    inflight_log_path=sym_root / "reports" / "budget" / "B-02" / "inflight.jsonl",
                    ledger_root=sym_root,
                )
                with self.assertRaises(ValueError):
                    self.mod.targets_from_ledger_config(b02_sym_cfg, repo_root=repo)

                seq2_cfg = self.dl.HardStopConfig(
                    budget_line="B-01",
                    authorization_seq=2,
                    registration_id="reg-01",
                    limit_total_usd_micros=9_000_000,
                    part_limits_usd_micros={"smoke": 0, "pilot": 0, "canary": 1_000_000, "main": 8_000_000},
                    dispatches_path=seq1_proxy_path,
                    inflight_log_path=seq1_proxy_path.parent / "inflight.jsonl",
                    ledger_root=ledger_root,
                    prior_authorizations=(
                        self.dl.PriorAuthorizationSpec(
                            authorization_seq=1,
                            dispatches_path=seq1_proxy_path,
                            part_names=("smoke", "pilot", "canary", "main"),
                            registration_id="reg-01",
                        ),
                    ),
                )
                targets = self.mod.targets_from_ledger_config(
                    seq2_cfg, repo_root=repo, local_mirror_root=mirror_root
                )
                ledger2 = self.dl.HardStopDispatchLedger(seq2_cfg)
                try:
                    ledger2.recover()
                    # Mismatched authorization_seq vs inner ledger MUST be refused at construction!
                    with self.assertRaises(ValueError):
                        self.mod.GuardedDispatchGate(
                            ledger2,
                            repo_root=repo,
                            authorization_seq=3,
                            targets=targets,
                            main_ref="main",
                        )

                    # Unreadable main_ref -> before_forward returns 403 main_dispatch_unreadable (0 upstream).
                    g_unread = self.mod.GuardedDispatchGate(
                        ledger2,
                        repo_root=repo,
                        authorization_seq=2,
                        targets=targets,
                        main_ref="refs/heads/no-such-main",
                    )
                    ctx = self.mp.PreForwardContext(
                        bound_context=self._make_bound_ctx("reg-01", part="main"),
                        reserve_u=50_000,
                    )
                    d_unread = g_unread.before_forward(ctx)
                    self.assertFalse(d_unread.allowed)
                    self.assertEqual(d_unread.http_status, 403)
                    self.assertEqual(d_unread.reason, "main_dispatch_unreadable")

                    # Stale expected_main_commit -> before_forward returns 403 main_dispatch_mismatch.
                    g_stale = self.mod.GuardedDispatchGate(
                        ledger2,
                        repo_root=repo,
                        authorization_seq=2,
                        targets=targets,
                        main_ref="main",
                        expected_main_commit="f" * 40,
                    )
                    d_stale = g_stale.before_forward(ctx)
                    self.assertFalse(d_stale.allowed)
                    self.assertEqual(d_stale.http_status, 403)
                    self.assertEqual(d_stale.reason, "main_dispatch_mismatch")
                    self.assertNotEqual(head_sha, "f" * 40)
                finally:
                    ledger2.close()
        finally:
            upstream.close()

    def test_zero_byte_prior_on_main_and_pre_first_dispatch_guard_helper(self) -> None:
        """Zero-byte committed prior dispatches.jsonl passes for seq>=2; make_pre_first_dispatch_guard enforces pass/fail."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            repo = tmp / "repo"
            rel = "reports/gate0/reg-empty/dispatches.jsonl"
            head_sha = _init_repo_with_main_dispatches(repo, rel, [])

            local_f = tmp / "local.jsonl"
            proxy_f = tmp / "proxy.jsonl"
            local_f.write_text("", encoding="utf-8")
            proxy_f.write_text("", encoding="utf-8")

            guard = self.mod.make_pre_first_dispatch_guard(
                repo_root=repo,
                authorization_seq=2,
                targets=[self.mod.DispatchVerificationTarget(rel, local_f, proxy_f, required_on_main=True)],
                main_ref="main",
                expected_main_commit=head_sha,
            )
            rep = guard()
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["checked_prior_lines"], 0)

            # Adding an uncommitted prior row to proxy causes the guard to refuse!
            proxy_f.write_text(
                _make_dispatch_row(
                    arm_run_id="e" * 32, request_seq=0, authorization_seq=1, settled_usd_micros=100
                )
                + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                guard()

            # Eager argument validation on make_pre_first_dispatch_guard.
            with self.assertRaises(ValueError):
                self.mod.make_pre_first_dispatch_guard(
                    repo_root=repo,
                    authorization_seq=2,
                    targets=[self.mod.DispatchVerificationTarget(rel, local_f, proxy_f, required_on_main=False)],
                    main_ref="main",
                )

    def test_symlink_corrupt_json_and_out_of_order_prior_after_current_refuse(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            rel = "reports/gate0/reg-01/dispatches.jsonl"
            prior_lines = self._three_prior_lines()
            _init_repo_with_main_dispatches(repo, rel, prior_lines)

            real_file = tmp / "real.jsonl"
            real_file.write_text("\n".join(prior_lines) + "\n", encoding="utf-8")
            sym_file = tmp / "sym.jsonl"
            sym_file.symlink_to(real_file)

            with self.assertRaises(self.mod.MainDispatchUnreadableError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, sym_file, real_file)],
                    main_ref="main",
                )

            # Corrupt JSON line in proxy file refuses.
            corrupt_proxy = tmp / "corrupt.jsonl"
            corrupt_proxy.write_text(prior_lines[0] + "\n{not-json\n", encoding="utf-8")
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, real_file, corrupt_proxy)],
                    main_ref="main",
                )

            # Missing trailing newline and CRLF refuse.
            no_nl = tmp / "no_nl.jsonl"
            no_nl.write_bytes(prior_lines[0].encode("utf-8"))
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, no_nl, real_file)],
                    main_ref="main",
                )
            crlf = tmp / "crlf.jsonl"
            crlf.write_bytes((prior_lines[0] + "\r\n").encode("utf-8"))
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, crlf, real_file)],
                    main_ref="main",
                )

            # Prior row appearing after a seq==k row refuses.
            seq3_line = _make_dispatch_row(
                arm_run_id="c" * 32, request_seq=0, authorization_seq=3, settled_usd_micros=10
            )
            interleaved = tmp / "interleaved.jsonl"
            interleaved.write_text(
                "\n".join([prior_lines[0], seq3_line, prior_lines[1], prior_lines[2]]) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, interleaved, real_file)],
                    main_ref="main",
                )

    def test_fifo_git_symlink_on_main_commit_pin_duplicate_and_noncanonical_paths_refuse(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            rel = "reports/gate0/reg-01/dispatches.jsonl"
            prior_lines = self._three_prior_lines()
            head_sha = _init_repo_with_main_dispatches(repo, rel, prior_lines)

            real_file = tmp / "real.jsonl"
            real_file.write_text("\n".join(prior_lines) + "\n", encoding="utf-8")

            # Matching expected_main_commit passes; mismatched commit SHA refuses fail-closed!
            ok = self.mod.verify_prior_dispatches_against_main(
                repo_root=repo,
                authorization_seq=3,
                targets=[self.mod.DispatchVerificationTarget(rel, real_file, real_file)],
                main_ref="main",
                expected_main_commit=head_sha,
            )
            self.assertTrue(ok["ok"])
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, real_file, real_file)],
                    main_ref="main",
                    expected_main_commit="0" * 40,
                )

            # Duplicate targets refuse with ValueError.
            with self.assertRaises(ValueError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[
                        self.mod.DispatchVerificationTarget(rel, real_file, real_file),
                        self.mod.DispatchVerificationTarget(rel, real_file, real_file),
                    ],
                    main_ref="main",
                )

            # Non-canonical rel paths (//, \, trailing /) and relative paths refuse.
            for bad_rel in (
                "reports//gate0/reg-01/dispatches.jsonl",
                "reports\\gate0\\reg-01\\dispatches.jsonl",
                "reports/gate0/reg-01/",
                "../escape",
            ):
                with self.subTest(bad_rel=bad_rel):
                    with self.assertRaisesRegex(
                        self.mod.MainDispatchUnreadableError, "non-canonical|invalid"
                    ):
                        self.mod.verify_prior_dispatches_against_main(
                            repo_root=repo,
                            authorization_seq=3,
                            targets=[self.mod.DispatchVerificationTarget(bad_rel, real_file, real_file)],
                            main_ref="main",
                        )

            with self.assertRaises(ValueError):
                self.mod.DispatchVerificationTarget(rel, Path("relative/local.jsonl"), real_file)

            # FIFO at local_path refuses immediately without hanging!
            fifo_path = tmp / "fifo.jsonl"
            os.mkfifo(fifo_path)
            with self.assertRaises(self.mod.MainDispatchUnreadableError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, fifo_path, real_file)],
                    main_ref="main",
                )

            # Git symlink (mode 120000) committed on main refuses fail-closed!
            sym_rel = "reports/gate0/reg-sym/dispatches.jsonl"
            sym_path = repo / sym_rel
            sym_path.parent.mkdir(parents=True, exist_ok=True)
            sym_path.symlink_to("../reg-01/dispatches.jsonl")
            env = _git_env()
            subprocess.run(["git", "-C", str(repo), "add", sym_rel], env=env, check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "add symlink"], env=env, check=True)
            with self.assertRaises(self.mod.MainDispatchUnreadableError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(sym_rel, real_file, real_file)],
                    main_ref="main",
                )


if __name__ == "__main__":
    unittest.main()
