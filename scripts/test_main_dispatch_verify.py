#!/usr/bin/env python3
"""Tests for eval/runner/main_dispatch_verify.py (plan2:P0-5, plan2:D-79, plan2:D-117, plan2:D-121)."""

from __future__ import annotations

import http.server
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
import unittest
from unittest import mock
import urllib.error
import urllib.request

REPO_ROOT = Path(__file__).resolve().parent.parent
RUNNER_DIR = REPO_ROOT / "eval" / "runner"
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from test_validate_budget_authorization import BudgetGitHub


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


def _make_auth_json(
    *,
    budget_line: str = "B-01",
    registration_id: str | None = "reg-01",
    attempt: int | None = 1,
    authorization_seq: int = 1,
    limit_usd_micros: int = 10_000_000,
    part_limits: dict[str, int] | None = None,
) -> str:
    parts_list = (
        [{"part": k, "limit_usd_micros": v} for k, v in part_limits.items()]
        if part_limits
        else []
    )
    doc = {
        "budget_line": budget_line,
        "registration_id": registration_id,
        "attempt": attempt,
        "authorization_seq": authorization_seq,
        "limit_usd_micros": limit_usd_micros,
        "parts": parts_list,
    }
    return json.dumps(doc, sort_keys=True, indent=2) + "\n"


def _auth_rel_path(
    *,
    budget_line: str = "B-01",
    registration_id: str | None = "reg-01",
    authorization_seq: int = 1,
    same_reg_renewal: bool = False,
) -> str:
    suffix = f"-s{authorization_seq}" if same_reg_renewal and authorization_seq > 1 else ""
    if budget_line in ("B-01", "B-12"):
        assert registration_id is not None
        return f"eval/gate0/{registration_id}/budget-auth-gate0-{registration_id}{suffix}.json"
    tag = budget_line.lower().replace("-", "")
    if registration_id is not None:
        return f"eval/budget/budget-auth-{tag}-{registration_id}{suffix}.json"
    return f"eval/budget/budget-auth-{tag}{suffix}.json"


def _init_repo_with_files(
    repo_dir: Path,
    files: dict[str, str],
    *,
    set_origin_main: bool = True,
) -> str:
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
    sha = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    if set_origin_main:
        subprocess.run(
            ["git", "-C", str(repo_dir), "update-ref", "refs/remotes/origin/main", sha],
            env=env,
            check=True,
        )
    return sha


def _init_repo_with_main_dispatches(
    repo_dir: Path,
    rel_path: str,
    lines: list[str],
    *,
    set_origin_main: bool = True,
    extra_files: dict[str, str] | None = None,
) -> str:
    content = ("\n".join(lines) + "\n") if lines else ""
    files = {rel_path: content}
    if extra_files:
        files.update(extra_files)
    return _init_repo_with_files(repo_dir, files, set_origin_main=set_origin_main)


def _commit_ledger_markers_on_main(
    repo_dir: Path, dl_mod: Any, *items: tuple[Any, Path]
) -> str:
    """Commit rsia.ledger_init.v1 markers derived from on-disk WAL headers onto origin/main."""
    env = _git_env()
    added_rels: list[str] = []
    for cfg, inflight_path in items:
        hdr = dl_mod.read_wal_header_from_disk(
            inflight_path, expected_budget_line=cfg.budget_line
        )
        rel = dl_mod.expected_ledger_init_marker_rel_path(
            cfg.budget_line, cfg.registration_id
        )
        doc = dl_mod.build_ledger_init_marker_payload(
            cfg,
            ledger_instance_id=hdr["ledger_instance_id"],
            authorization_seq=hdr["authorization_seq"],
            limit_digest=hdr["limit_sha256"],
        )
        target = repo_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(dl_mod.canonical_jcs_bytes(doc) + b"\n")
        added_rels.append(rel)
    subprocess.run(["git", "-C", str(repo_dir), "add", "--", *added_rels], env=env, check=True)
    subprocess.run(
        ["git", "-C", str(repo_dir), "commit", "-q", "-m", "commit ledger-init markers"],
        env=env,
        check=True,
    )
    sha = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    subprocess.run(
        ["git", "-C", str(repo_dir), "update-ref", "refs/remotes/origin/main", sha],
        env=env,
        check=True,
    )
    return sha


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
        cls.vba = _load_module(
            "rsia_validate_budget_authorization",
            REPO_ROOT / "scripts" / "validate_budget_authorization.py",
        )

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

    def _make_bound_ctx(
        self,
        registration_id: str | None,
        part: str | None = "main",
        run_index: int = 0,
        budget_line: str = "B-01",
    ) -> Any:
        if registration_id is not None:
            preimage: Any = self.mp.ArmRunPreimage(
                registration_id=registration_id,
                cluster_id="c-01",
                arm="mem_min",
                candidate_id=None,
                run_index=run_index,
                attempt_no=0,
            )
            c_cap = 5_000_000 if part in ("main", "arms") else None
        else:
            preimage = self.mp.CallUnitPreimage(
                budget_line=budget_line,
                registration_id=None,
                kind="smoke" if budget_line == "B-02" else "golden_trace",
                name=f"unit-{run_index}",
                attempt_no=0,
            )
            c_cap = None
        return self.mp.BoundDispatchContext(
            budget_line=budget_line,
            registration_id=registration_id,
            preimage=preimage,
            part=part,
            attempt_no=0,
            c_cap_usd_micros=c_cap,
        )

    def _write_cred_file(self, path: Path) -> Path:
        fd = os.open(os.fsencode(str(path)), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, b"rsia-loopback-placeholder-guard")
        finally:
            os.close(fd)
        return path

    def _auth_files_for_seq2_same_reg(
        self,
        reg: str = "reg-01",
        *,
        limit2: int = 9_000_000,
        parts2: dict[str, int] | None = None,
    ) -> dict[str, str]:
        p2 = parts2 or {"smoke": 0, "pilot": 0, "canary": 1_000_000, "main": 8_000_000}
        return {
            _auth_rel_path(budget_line="B-01", registration_id=reg, authorization_seq=1): _make_auth_json(
                budget_line="B-01",
                registration_id=reg,
                attempt=1,
                authorization_seq=1,
                limit_usd_micros=20_000_000,
                part_limits={"smoke": 1_000_000, "pilot": 10_000_000, "canary": 1_000_000, "main": 8_000_000},
            ),
            _auth_rel_path(
                budget_line="B-01", registration_id=reg, authorization_seq=2, same_reg_renewal=True
            ): _make_auth_json(
                budget_line="B-01",
                registration_id=reg,
                attempt=1,
                authorization_seq=2,
                limit_usd_micros=limit2,
                part_limits=p2,
            ),
        }

    def _auth_files_for_seq2_rereg(
        self,
        reg1: str = "reg-01",
        reg2: str = "reg-02",
        *,
        limit2: int = 9_000_000,
        parts2: dict[str, int] | None = None,
    ) -> dict[str, str]:
        p2 = parts2 or {"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 5_000_000}
        return {
            _auth_rel_path(budget_line="B-01", registration_id=reg1, authorization_seq=1): _make_auth_json(
                budget_line="B-01",
                registration_id=reg1,
                attempt=1,
                authorization_seq=1,
                limit_usd_micros=20_000_000,
                part_limits={"smoke": 1_000_000, "pilot": 10_000_000, "canary": 1_000_000, "main": 8_000_000},
            ),
            _auth_rel_path(budget_line="B-01", registration_id=reg2, authorization_seq=2): _make_auth_json(
                budget_line="B-01",
                registration_id=reg2,
                attempt=1,
                authorization_seq=2,
                limit_usd_micros=limit2,
                part_limits=p2,
            ),
        }

    def _seed_closed_seq1_ledger(
        self,
        ledger_root: Path,
        registration_id: str,
        *,
        settled_usd_micros: int = 10_000,
        extra_rows: int = 0,
    ) -> tuple[Path, list[str]]:
        """Seed a valid closed seq-1 ledger under ledger_root so seq-2 can open cleanly."""
        seq1_dir = ledger_root / "reports" / "gate0" / registration_id
        seq1_cfg = self.dl.HardStopConfig(
            budget_line="B-01",
            authorization_seq=1,
            registration_id=registration_id,
            limit_total_usd_micros=20_000_000,
            part_limits_usd_micros={
                "smoke": 1_000_000,
                "pilot": 10_000_000,
                "canary": 1_000_000,
                "main": 8_000_000,
            },
            dispatches_path=seq1_dir / "dispatches.jsonl",
            inflight_log_path=seq1_dir / "inflight.jsonl",
            ledger_root=ledger_root,
        )
        ledger1 = self.dl.HardStopDispatchLedger.initialize_new(seq1_cfg)
        try:
            for idx in range(1 + extra_rows):
                ctx = self.mp.PreForwardContext(
                    bound_context=self._make_bound_ctx(
                        registration_id, part="pilot", run_index=idx
                    ),
                    reserve_u=max(50_000, settled_usd_micros),
                )
                dec = ledger1.before_forward(ctx)
                self.assertTrue(dec.allowed)
                ledger1.after_settle(
                    ctx,
                    dec.token,
                    settled_usd_micros=settled_usd_micros,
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
        self.assertEqual(len(lines), 1 + extra_rows)
        return seq1_dir / "dispatches.jsonl", lines

    def _send_proxy_post(self, proxy_port: int, upstream: _CountingUpstream) -> tuple[int, dict[str, Any]]:
        req = urllib.request.Request(
            f"http://127.0.0.1:{proxy_port}/v1/messages",
            data=json.dumps({"model": "syn-model-v1", "max_tokens": 100, "messages": []}).encode("utf-8"),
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

    def _make_proxy(
        self,
        upstream: _CountingUpstream,
        *,
        dispatch_gate: Any,
        cred: Path,
        registration_id: str | None = "reg-01",
        part: str | None = "main",
        run_index: int = 0,
        budget_line: str = "B-01",
    ) -> Any:
        return self.mp.MeteringProxyServer(
            self.mp.MeteringProxyConfig(
                model_endpoint=f"http://{upstream.host}:{upstream.port}/v1/messages",
                network_allowlist=(f"{upstream.host}:{upstream.port}",),
                prices=self._make_price_snapshot(),
                profile_max_output_tokens=2_000,
                bound_context=self._make_bound_ctx(
                    registration_id, part=part, run_index=run_index, budget_line=budget_line
                ),
                dispatch_gate=dispatch_gate,
                expected_model_version="syn-model-v1",
                allowed_request_body_keys=("model", "max_tokens", "messages"),
                allowed_request_headers=("content-type", "accept", "user-agent"),
                credential_file=cred,
            )
        )

    # ------------------------------------------------------------------
    # Prefix chain (main <= local <= proxy) and missing local file rules
    # ------------------------------------------------------------------

    def test_prefix_chain_local_ahead_of_proxy_and_divergence_refused_seq1_and_seq2(self) -> None:
        """Proxy must start with local bytes: fresh/stale proxy disk and divergent local rows refuse with 0 calls."""
        upstream = _CountingUpstream()
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td).resolve()
                cred = self._write_cred_file(tmp / "cred.key")
                rel1 = "reports/gate0/reg-p1/dispatches.jsonl"
                s1_parts = {"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 6_000_000}
                auth_s1 = {
                    _auth_rel_path(budget_line="B-01", registration_id="reg-p1", authorization_seq=1): _make_auth_json(
                        budget_line="B-01",
                        registration_id="reg-p1",
                        attempt=1,
                        authorization_seq=1,
                        limit_usd_micros=10_000_000,
                        part_limits=s1_parts,
                    )
                }

                # --- seq=1 Scenario A: fresh empty proxy disk, local has uncommitted 8.999 spend, main lacks file ---
                repo_a = tmp / "repo-a"
                sha_a = _init_repo_with_files(repo_a, auth_s1)
                row_spend = _make_dispatch_row(
                    arm_run_id="a" * 32,
                    request_seq=0,
                    authorization_seq=1,
                    settled_usd_micros=8_999_000,
                    part="main",
                )
                (repo_a / rel1).parent.mkdir(parents=True, exist_ok=True)
                (repo_a / rel1).write_text(row_spend + "\n", encoding="utf-8")

                lr_a = tmp / "lr-a"
                d_a = lr_a / "reports" / "gate0" / "reg-p1"
                cfg_a = self.dl.HardStopConfig(
                    budget_line="B-01",
                    authorization_seq=1,
                    registration_id="reg-p1",
                    limit_total_usd_micros=10_000_000,
                    part_limits_usd_micros=s1_parts,
                    dispatches_path=d_a / "dispatches.jsonl",
                    inflight_log_path=d_a / "inflight.jsonl",
                    ledger_root=lr_a,
                )
                ledger_a = self.dl.HardStopDispatchLedger.initialize_new(cfg_a)
                try:
                    before_bytes = (d_a / "dispatches.jsonl").read_bytes()
                    gate_a = self.mod.GuardedDispatchGate(
                        ledger_a, repo_root=repo_a, expected_main_commit=sha_a
                    )
                    proxy_a = self._make_proxy(upstream, dispatch_gate=gate_a, cred=cred, registration_id="reg-p1")
                    proxy_a.start()
                    try:
                        st1, _ = self._send_proxy_post(proxy_a.port, upstream)
                        self.assertEqual(st1, 403)
                        self.assertEqual(upstream.count, 0)
                        self.assertEqual((d_a / "dispatches.jsonl").read_bytes(), before_bytes)
                        self.assertIsInstance(gate_a.refusal_error, self.mod.MainDispatchMismatchError)
                        msg_a = str(gate_a.refusal_error).lower()
                        self.assertIn("do not overwrite local", msg_a)
                        self.assertIn("escalate", msg_a)
                        # Gate stays latched even if local file is emptied afterward!
                        (repo_a / rel1).write_text("", encoding="utf-8")
                        st2, _ = self._send_proxy_post(proxy_a.port, upstream)
                        self.assertEqual(st2, 403)
                        self.assertEqual(upstream.count, 0)
                    finally:
                        proxy_a.close()
                finally:
                    ledger_a.close()

                # --- seq=1 Scenario B: stale proxy backup (row 1 only), local has rows 1+2 ---
                lr_b = tmp / "lr-b"
                d_b = lr_b / "reports" / "gate0" / "reg-p1"
                cfg_b = self.dl.HardStopConfig(
                    budget_line="B-01",
                    authorization_seq=1,
                    registration_id="reg-p1",
                    limit_total_usd_micros=10_000_000,
                    part_limits_usd_micros=s1_parts,
                    dispatches_path=d_b / "dispatches.jsonl",
                    inflight_log_path=d_b / "inflight.jsonl",
                    ledger_root=lr_b,
                )
                ledger_b = self.dl.HardStopDispatchLedger.initialize_new(cfg_b)
                try:
                    ctx_b0 = self.mp.PreForwardContext(
                        bound_context=self._make_bound_ctx("reg-p1", part="main", run_index=0),
                        reserve_u=2_000_000,
                    )
                    dec_b0 = ledger_b.before_forward(ctx_b0)
                    self.assertTrue(dec_b0.allowed)
                    ledger_b.after_settle(
                        ctx_b0,
                        dec_b0.token,
                        settled_usd_micros=1_000_000,
                        settled_by="usage",
                        terminal_reason="completed",
                    )
                    row1_b = (d_b / "dispatches.jsonl").read_text(encoding="utf-8").strip()
                    row2_local = _make_dispatch_row(
                        arm_run_id="b" * 32,
                        request_seq=0,
                        authorization_seq=1,
                        settled_usd_micros=2_000_000,
                        part="main",
                    )
                    repo_b = tmp / "repo-b"
                    sha_b = _init_repo_with_main_dispatches(
                        repo_b, rel1, [row1_b], extra_files=auth_s1
                    )
                    (repo_b / rel1).write_text(row1_b + "\n" + row2_local + "\n", encoding="utf-8")
                    before_b = (d_b / "dispatches.jsonl").read_bytes()
                    gate_b = self.mod.GuardedDispatchGate(
                        ledger_b, repo_root=repo_b, expected_main_commit=sha_b
                    )
                    proxy_b = self._make_proxy(
                        upstream, dispatch_gate=gate_b, cred=cred, registration_id="reg-p1", run_index=1
                    )
                    proxy_b.start()
                    try:
                        st, _ = self._send_proxy_post(proxy_b.port, upstream)
                        self.assertEqual(st, 403)
                        self.assertEqual(upstream.count, 0)
                        self.assertEqual((d_b / "dispatches.jsonl").read_bytes(), before_b)
                        self.assertIn("do not overwrite local", str(gate_b.refusal_error).lower())
                    finally:
                        proxy_b.close()

                    # --- seq=1 Scenario C: row 2 diverges between local (2_000_001) and proxy (2_000_000) ---
                    ctx_b1 = self.mp.PreForwardContext(
                        bound_context=self._make_bound_ctx("reg-p1", part="main", run_index=1),
                        reserve_u=2_500_000,
                    )
                    dec_b1 = ledger_b.before_forward(ctx_b1)
                    self.assertTrue(dec_b1.allowed)
                    ledger_b.after_settle(
                        ctx_b1,
                        dec_b1.token,
                        settled_usd_micros=2_000_000,
                        settled_by="usage",
                        terminal_reason="completed",
                    )
                    proxy_lines_c = (d_b / "dispatches.jsonl").read_text(encoding="utf-8").splitlines()
                    self.assertEqual(len(proxy_lines_c), 2)
                    div_row2 = dict(json.loads(proxy_lines_c[1]), settled_usd_micros=2_000_001)
                    (repo_b / rel1).write_text(
                        proxy_lines_c[0] + "\n" + json.dumps(div_row2, sort_keys=True, separators=(",", ":")) + "\n",
                        encoding="utf-8",
                    )
                    before_c = (d_b / "dispatches.jsonl").read_bytes()
                    gate_c = self.mod.GuardedDispatchGate(
                        ledger_b, repo_root=repo_b, expected_main_commit=sha_b
                    )
                    proxy_c = self._make_proxy(
                        upstream, dispatch_gate=gate_c, cred=cred, registration_id="reg-p1", run_index=2
                    )
                    proxy_c.start()
                    try:
                        st_c, _ = self._send_proxy_post(proxy_c.port, upstream)
                        self.assertEqual(st_c, 403)
                        self.assertEqual(upstream.count, 0)
                        self.assertEqual((d_b / "dispatches.jsonl").read_bytes(), before_c)
                        msg_c = str(gate_c.refusal_error).lower()
                        self.assertIn("line 2", msg_c)
                        self.assertIn("re-copy local from proxy", msg_c)
                    finally:
                        proxy_c.close()

                    # --- Controls: local behind proxy (main==local<proxy) and all 3 equal MUST PASS! ---
                    sha_b_m = _commit_ledger_markers_on_main(repo_b, self.dl, (cfg_b, cfg_b.inflight_log_path))
                    (repo_b / rel1).write_text(proxy_lines_c[0] + "\n", encoding="utf-8")
                    gate_behind = self.mod.GuardedDispatchGate(
                        ledger_b, repo_root=repo_b, expected_main_commit=sha_b_m
                    )
                    proxy_beh = self._make_proxy(
                        upstream, dispatch_gate=gate_behind, cred=cred, registration_id="reg-p1", run_index=3
                    )
                    proxy_beh.start()
                    try:
                        st_ok1, _ = self._send_proxy_post(proxy_beh.port, upstream)
                        self.assertEqual(st_ok1, 200)
                        self.assertEqual(upstream.count, 1)
                    finally:
                        proxy_beh.close()

                    all_cur = (d_b / "dispatches.jsonl").read_text(encoding="utf-8")
                    (repo_b / rel1).write_text(all_cur, encoding="utf-8")
                    gate_eq = self.mod.GuardedDispatchGate(
                        ledger_b, repo_root=repo_b, expected_main_commit=sha_b_m
                    )
                    proxy_eq = self._make_proxy(
                        upstream, dispatch_gate=gate_eq, cred=cred, registration_id="reg-p1", run_index=4
                    )
                    proxy_eq.start()
                    try:
                        st_ok2, _ = self._send_proxy_post(proxy_eq.port, upstream)
                        self.assertEqual(st_ok2, 200)
                        self.assertEqual(upstream.count, 2)
                    finally:
                        proxy_eq.close()
                finally:
                    ledger_b.close()

                # --- seq=2 same-registration renewal: same 3 refusal cases (ahead empty, stale backup, diverge) ---
                lr2 = tmp / "lr-seq2"
                lr2.mkdir()
                seq1_path, seq1_lines = self._seed_closed_seq1_ledger(lr2, "reg-01")
                rel_r1 = "reports/gate0/reg-01/dispatches.jsonl"
                repo2 = tmp / "repo-seq2"
                sha2 = _init_repo_with_main_dispatches(
                    repo2, rel_r1, seq1_lines, extra_files=self._auth_files_for_seq2_same_reg("reg-01")
                )
                seq2_cfg = self.dl.HardStopConfig(
                    budget_line="B-01",
                    authorization_seq=2,
                    registration_id="reg-01",
                    limit_total_usd_micros=9_000_000,
                    part_limits_usd_micros={"smoke": 0, "pilot": 0, "canary": 1_000_000, "main": 8_000_000},
                    dispatches_path=seq1_path,
                    inflight_log_path=seq1_path.parent / "inflight.jsonl",
                    ledger_root=lr2,
                    prior_authorizations=(
                        self.dl.PriorAuthorizationSpec(
                            authorization_seq=1,
                            dispatches_path=seq1_path,
                            part_names=("smoke", "pilot", "canary", "main"),
                            registration_id="reg-01",
                        ),
                    ),
                )
                ledger2 = self.dl.HardStopDispatchLedger(seq2_cfg)
                try:
                    ledger2.recover()
                    seq2_uncommitted = _make_dispatch_row(
                        arm_run_id="c" * 32,
                        request_seq=0,
                        authorization_seq=2,
                        settled_usd_micros=1_500_000,
                        part="main",
                    )
                    # 1) Proxy has only seq1; local has seq1 + seq2 -> REFUSE!
                    (repo2 / rel_r1).write_text("\n".join([*seq1_lines, seq2_uncommitted]) + "\n", encoding="utf-8")
                    g2_a = self.mod.GuardedDispatchGate(ledger2, repo_root=repo2, expected_main_commit=sha2)
                    p2_a = self._make_proxy(upstream, dispatch_gate=g2_a, cred=cred, registration_id="reg-01")
                    p2_a.start()
                    try:
                        st, _ = self._send_proxy_post(p2_a.port, upstream)
                        self.assertEqual(st, 403)
                        self.assertEqual(upstream.count, 2)
                        self.assertIn("do not overwrite local", str(g2_a.refusal_error).lower())
                    finally:
                        p2_a.close()

                    # Settle 1 seq2 row on proxy; now proxy has [seq1, seq2_r0].
                    ctx2 = self.mp.PreForwardContext(
                        bound_context=self._make_bound_ctx("reg-01", part="main", run_index=10),
                        reserve_u=500_000,
                    )
                    dec2 = ledger2.before_forward(ctx2)
                    self.assertTrue(dec2.allowed)
                    ledger2.after_settle(
                        ctx2,
                        dec2.token,
                        settled_usd_micros=100_000,
                        settled_by="usage",
                        terminal_reason="completed",
                    )
                    p2_lines = seq1_path.read_text(encoding="utf-8").splitlines()
                    self.assertEqual(len(p2_lines), 2)

                    # 2) Stale proxy backup: local has [seq1, seq2_r0, seq2_extra] -> REFUSE!
                    (repo2 / rel_r1).write_text("\n".join([*p2_lines, seq2_uncommitted]) + "\n", encoding="utf-8")
                    g2_b = self.mod.GuardedDispatchGate(ledger2, repo_root=repo2, expected_main_commit=sha2)
                    p2_b = self._make_proxy(upstream, dispatch_gate=g2_b, cred=cred, registration_id="reg-01", run_index=11)
                    p2_b.start()
                    try:
                        st, _ = self._send_proxy_post(p2_b.port, upstream)
                        self.assertEqual(st, 403)
                        self.assertEqual(upstream.count, 2)
                        self.assertIn("do not overwrite local", str(g2_b.refusal_error).lower())
                    finally:
                        p2_b.close()

                    # 3) Divergence at line 2 between local and proxy -> REFUSE citing line 2!
                    div2 = dict(json.loads(p2_lines[1]), settled_usd_micros=100_001)
                    (repo2 / rel_r1).write_text(
                        p2_lines[0] + "\n" + json.dumps(div2, sort_keys=True, separators=(",", ":")) + "\n",
                        encoding="utf-8",
                    )
                    g2_c = self.mod.GuardedDispatchGate(ledger2, repo_root=repo2, expected_main_commit=sha2)
                    p2_c = self._make_proxy(upstream, dispatch_gate=g2_c, cred=cred, registration_id="reg-01", run_index=12)
                    p2_c.start()
                    try:
                        st, _ = self._send_proxy_post(p2_c.port, upstream)
                        self.assertEqual(st, 403)
                        self.assertEqual(upstream.count, 2)
                        self.assertIn("line 2", str(g2_c.refusal_error).lower())
                    finally:
                        p2_c.close()
                finally:
                    ledger2.close()
        finally:
            upstream.close()

    def test_missing_local_file_allowed_only_when_absent_on_main_and_not_symlink(self) -> None:
        """Fresh seq=1 with separate ledger_root and absent local+main file passes; main present or dangling symlink refuses."""
        upstream = _CountingUpstream()
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td).resolve()
                cred = self._write_cred_file(tmp / "cred.key")
                rel = "reports/gate0/reg-fresh/dispatches.jsonl"
                s1_parts = {"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 6_000_000}
                auth_files = {
                    _auth_rel_path(budget_line="B-01", registration_id="reg-fresh", authorization_seq=1): _make_auth_json(
                        budget_line="B-01",
                        registration_id="reg-fresh",
                        attempt=1,
                        authorization_seq=1,
                        limit_usd_micros=10_000_000,
                        part_limits=s1_parts,
                    )
                }
                repo = tmp / "repo-fresh"
                sha = _init_repo_with_files(repo, auth_files)
                # Confirm neither main nor local repo working tree has reports/gate0/reg-fresh/dispatches.jsonl!
                self.assertFalse((repo / rel).exists())

                lr = tmp / "separate-ledger-root"
                d1 = lr / "reports" / "gate0" / "reg-fresh"
                cfg = self.dl.HardStopConfig(
                    budget_line="B-01",
                    authorization_seq=1,
                    registration_id="reg-fresh",
                    limit_total_usd_micros=10_000_000,
                    part_limits_usd_micros=s1_parts,
                    dispatches_path=d1 / "dispatches.jsonl",
                    inflight_log_path=d1 / "inflight.jsonl",
                    ledger_root=lr,
                )
                ledger = self.dl.HardStopDispatchLedger.initialize_new(cfg)
                try:
                    sha = _commit_ledger_markers_on_main(repo, self.dl, (cfg, cfg.inflight_log_path))
                    # 1) Separate ledger_root, main absent, local absent -> MUST PASS and forward 1 request!
                    gate = self.mod.GuardedDispatchGate(ledger, repo_root=repo, expected_main_commit=sha)
                    proxy = self._make_proxy(upstream, dispatch_gate=gate, cred=cred, registration_id="reg-fresh")
                    proxy.start()
                    try:
                        st, _ = self._send_proxy_post(proxy.port, upstream)
                        self.assertEqual(st, 200)
                        self.assertEqual(upstream.count, 1)
                    finally:
                        proxy.close()

                    # 2) Dangling symlink at local_path when main is absent -> MUST REFUSE (never treated as empty)!
                    (repo / rel).parent.mkdir(parents=True, exist_ok=True)
                    (repo / rel).symlink_to(tmp / "nonexistent-target.jsonl")
                    gate_sym = self.mod.GuardedDispatchGate(ledger, repo_root=repo, expected_main_commit=sha)
                    ctx_s = self.mp.PreForwardContext(
                        bound_context=self._make_bound_ctx("reg-fresh", part="main", run_index=1),
                        reserve_u=50_000,
                    )
                    dec_sym = gate_sym.before_forward(ctx_s)
                    self.assertFalse(dec_sym.allowed)
                    self.assertEqual(dec_sym.http_status, 403)
                    self.assertEqual(dec_sym.reason, "main_dispatch_unreadable")
                    (repo / rel).unlink()

                    # 3) File exists on main (even 0-byte!) while local is absent -> MUST REFUSE!
                    repo_on_main = tmp / "repo-on-main"
                    sha_om = _init_repo_with_main_dispatches(
                        repo_on_main, rel, [], extra_files=auth_files
                    )
                    (repo_on_main / rel).unlink()
                    gate_om = self.mod.GuardedDispatchGate(
                        ledger, repo_root=repo_on_main, expected_main_commit=sha_om
                    )
                    dec_om = gate_om.before_forward(ctx_s)
                    self.assertFalse(dec_om.allowed)
                    self.assertEqual(dec_om.http_status, 403)
                    self.assertEqual(dec_om.reason, "main_dispatch_unreadable")
                finally:
                    ledger.close()
        finally:
            upstream.close()

    # ------------------------------------------------------------------
    # Series authorization rule on pinned refs/remotes/origin/main
    # ------------------------------------------------------------------

    def test_authorization_path_and_series_key_parity_with_validator(self) -> None:
        """Module copies of _is_authorization_path and _series_key match validate_budget_authorization.py."""
        sample_paths = [
            "eval/budget/x.json",
            "eval/budget/x-s2.json",
            "eval/budget/sub/y.json",
            "eval/budget/readme.txt",
            "eval/gate0/r/budget-auth-gate0-r.json",
            "eval/gate0/r/budget-auth-gate0-r-s2.json",
            "eval/gate0/r/registration.json",
            "eval/gate0/schema/rsia.gate0_registration.v1.json",
            "eval/gate0/schema/budget-auth-not-json.txt",
            "reports/gate0/r/dispatches.jsonl",
        ]
        for rel in sample_paths:
            with self.subTest(rel=rel):
                self.assertEqual(
                    self.mod._is_authorization_path(rel),
                    self.vba._is_authorization_path(rel),
                )

        sample_docs = [
            {"budget_line": "B-01", "attempt": 1},
            {"budget_line": "B-12", "attempt": 2},
            {"budget_line": "B-12", "attempt": 3},
            {"budget_line": "B-02", "attempt": None},
            {"budget_line": "B-07", "attempt": None},
            {"budget_line": "B-09", "attempt": 2},
            {"budget_line": "B-01", "attempt": None},
            {"budget_line": "B-01", "attempt": True},
            {"budget_line": None, "attempt": 1},
        ]
        for doc in sample_docs:
            with self.subTest(doc=doc):
                self.assertEqual(
                    self.mod._series_key(doc),
                    self.vba._series_key(doc),
                )

    def test_series_authorization_rule_allows_parallel_series_and_refuses_successors_and_mismatches(
        self,
    ) -> None:
        """Series rule covers parallel series allow cases and all refusal cases (successor, missing, prior reg, limits, bad JSON, symlink, ls-tree)."""
        upstream = _CountingUpstream()
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td).resolve()
                cred = self._write_cred_file(tmp / "cred.key")
                b01_parts = {"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 6_000_000}

                # --- Allow 1: B-07 reg-a seq=1 starts while main has B-09 reg-b seq=2 auth & rows ---
                b07_parts = {"canary": 500_000, "arms": 4_500_000}
                repo_b07 = tmp / "repo-b07"
                sha_b07 = _init_repo_with_files(
                    repo_b07,
                    {
                        _auth_rel_path(budget_line="B-07", registration_id="reg-a", authorization_seq=1): _make_auth_json(
                            budget_line="B-07",
                            registration_id="reg-a",
                            attempt=None,
                            authorization_seq=1,
                            limit_usd_micros=5_000_000,
                            part_limits=b07_parts,
                        ),
                        _auth_rel_path(budget_line="B-09", registration_id="reg-b", authorization_seq=2): _make_auth_json(
                            budget_line="B-09",
                            registration_id="reg-b",
                            attempt=None,
                            authorization_seq=2,
                            limit_usd_micros=5_000_000,
                            part_limits=b07_parts,
                        ),
                        "reports/experiments/reg-b/dispatches.jsonl": _make_dispatch_row(
                            arm_run_id="9" * 32,
                            request_seq=0,
                            authorization_seq=2,
                            settled_usd_micros=100_000,
                            part="arms",
                        )
                        + "\n",
                    },
                )
                lr_b07 = tmp / "lr-b07"
                d_b07 = lr_b07 / "reports" / "experiments" / "reg-a"
                cfg_b07 = self.dl.HardStopConfig(
                    budget_line="B-07",
                    authorization_seq=1,
                    registration_id="reg-a",
                    limit_total_usd_micros=5_000_000,
                    part_limits_usd_micros=b07_parts,
                    dispatches_path=d_b07 / "dispatches.jsonl",
                    inflight_log_path=d_b07 / "inflight.jsonl",
                    ledger_root=lr_b07,
                )
                led_b07 = self.dl.HardStopDispatchLedger.initialize_new(cfg_b07)
                try:
                    sha_b07 = _commit_ledger_markers_on_main(repo_b07, self.dl, (cfg_b07, cfg_b07.inflight_log_path))
                    g_b07 = self.mod.GuardedDispatchGate(led_b07, repo_root=repo_b07, expected_main_commit=sha_b07)
                    ctx_b07 = self.mp.PreForwardContext(
                        bound_context=self._make_bound_ctx("reg-a", part="arms", budget_line="B-07"),
                        reserve_u=50_000,
                    )
                    dec_b07 = g_b07.before_forward(ctx_b07)
                    self.assertTrue(dec_b07.allowed)
                    g_b07.after_settle(
                        ctx_b07,
                        dec_b07.token,
                        settled_usd_micros=10_000,
                        settled_by="usage",
                        terminal_reason="completed",
                    )
                finally:
                    led_b07.close()

                # --- Allow 2 (a2.2): B-12 attempt=2 reg-03 seq=1 starts while main has B-01 attempt=1 seq=1 & seq=2 ---
                repo_b12 = tmp / "repo-b12"
                sha_b12 = _init_repo_with_files(
                    repo_b12,
                    {
                        **self._auth_files_for_seq2_rereg("reg-01", "reg-02"),
                        _auth_rel_path(budget_line="B-12", registration_id="reg-03", authorization_seq=1): _make_auth_json(
                            budget_line="B-12",
                            registration_id="reg-03",
                            attempt=2,
                            authorization_seq=1,
                            limit_usd_micros=10_000_000,
                            part_limits=b01_parts,
                        ),
                        "reports/gate0/reg-02/dispatches.jsonl": _make_dispatch_row(
                            arm_run_id="2" * 32,
                            request_seq=0,
                            authorization_seq=2,
                            settled_usd_micros=4_000_000,
                            part="main",
                        )
                        + "\n",
                    },
                )
                lr_b12 = tmp / "lr-b12"
                d_b12 = lr_b12 / "reports" / "gate0" / "reg-03"
                cfg_b12 = self.dl.HardStopConfig(
                    budget_line="B-12",
                    authorization_seq=1,
                    registration_id="reg-03",
                    limit_total_usd_micros=10_000_000,
                    part_limits_usd_micros=b01_parts,
                    dispatches_path=d_b12 / "dispatches.jsonl",
                    inflight_log_path=d_b12 / "inflight.jsonl",
                    ledger_root=lr_b12,
                )
                led_b12 = self.dl.HardStopDispatchLedger.initialize_new(cfg_b12)
                try:
                    sha_b12 = _commit_ledger_markers_on_main(repo_b12, self.dl, (cfg_b12, cfg_b12.inflight_log_path))
                    g_b12 = self.mod.GuardedDispatchGate(led_b12, repo_root=repo_b12, expected_main_commit=sha_b12)
                    p_b12 = self._make_proxy(
                        upstream, dispatch_gate=g_b12, cred=cred, registration_id="reg-03", budget_line="B-12"
                    )
                    p_b12.start()
                    try:
                        st, _ = self._send_proxy_post(p_b12.port, upstream)
                        self.assertEqual(st, 200)
                        self.assertEqual(upstream.count, 1)
                    finally:
                        p_b12.close()
                finally:
                    led_b12.close()

                # --- Allow 3: B-01 rereg seq=2 (reg-02) with reg-01 prior matching main ---
                lr_rr = tmp / "lr-rereg"
                lr_rr.mkdir()
                p1_path, p1_lines = self._seed_closed_seq1_ledger(lr_rr, "reg-01", settled_usd_micros=3_000_000)
                repo_rr = tmp / "repo-rereg"
                sha_rr = _init_repo_with_main_dispatches(
                    repo_rr,
                    "reports/gate0/reg-01/dispatches.jsonl",
                    p1_lines,
                    extra_files=self._auth_files_for_seq2_rereg("reg-01", "reg-02"),
                )
                d2_rr = lr_rr / "reports" / "gate0" / "reg-02"
                cfg_rr = self.dl.HardStopConfig(
                    budget_line="B-01",
                    authorization_seq=2,
                    registration_id="reg-02",
                    limit_total_usd_micros=9_000_000,
                    part_limits_usd_micros={"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 5_000_000},
                    dispatches_path=d2_rr / "dispatches.jsonl",
                    inflight_log_path=d2_rr / "inflight.jsonl",
                    ledger_root=lr_rr,
                    prior_authorizations=(
                        self.dl.PriorAuthorizationSpec(
                            authorization_seq=1,
                            dispatches_path=p1_path,
                            part_names=("smoke", "pilot", "canary", "main"),
                            registration_id="reg-01",
                        ),
                    ),
                )
                led_rr = self.dl.HardStopDispatchLedger.initialize_new(cfg_rr)
                try:
                    cfg_rr_p1 = self.dl.HardStopConfig(
                        budget_line="B-01",
                        authorization_seq=1,
                        registration_id="reg-01",
                        limit_total_usd_micros=10_000_000,
                        part_limits_usd_micros={"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 6_000_000},
                        dispatches_path=p1_path,
                        inflight_log_path=p1_path.parent / "inflight.jsonl",
                        ledger_root=lr_rr,
                    )
                    sha_rr = _commit_ledger_markers_on_main(
                        repo_rr,
                        self.dl,
                        (cfg_rr_p1, p1_path.parent / "inflight.jsonl"),
                        (cfg_rr, cfg_rr.inflight_log_path),
                    )
                    g_rr = self.mod.GuardedDispatchGate(led_rr, repo_root=repo_rr, expected_main_commit=sha_rr)
                    p_rr = self._make_proxy(upstream, dispatch_gate=g_rr, cred=cred, registration_id="reg-02")
                    p_rr.start()
                    try:
                        st, _ = self._send_proxy_post(p_rr.port, upstream)
                        self.assertEqual(st, 200)
                        self.assertEqual(upstream.count, 2)
                    finally:
                        p_rr.close()
                finally:
                    led_rr.close()

                # --- Refuse 1 (a2.1): B-01 attempt=1 reg-01 seq=1 restored from pre-stop backup while reg-02 seq=2 is on main! ---
                # Also verifies successor with 0 dispatch rows still refuses AND seq-1 ledger gets 0 new rows!
                lr_old = tmp / "lr-old-seq1"
                d_old = lr_old / "reports" / "gate0" / "reg-01"
                cfg_old_s1 = self.dl.HardStopConfig(
                    budget_line="B-01",
                    authorization_seq=1,
                    registration_id="reg-01",
                    limit_total_usd_micros=20_000_000,
                    part_limits_usd_micros={"smoke": 1_000_000, "pilot": 10_000_000, "canary": 1_000_000, "main": 8_000_000},
                    dispatches_path=d_old / "dispatches.jsonl",
                    inflight_log_path=d_old / "inflight.jsonl",
                    ledger_root=lr_old,
                )
                led_old = self.dl.HardStopDispatchLedger.initialize_new(cfg_old_s1)
                try:
                    # Seed same $3 row on open seq-1 ledger (simulating pre-stop backup).
                    ctx_s1 = self.mp.PreForwardContext(
                        bound_context=self._make_bound_ctx("reg-01", part="pilot", run_index=0),
                        reserve_u=3_000_000,
                    )
                    dec_s1 = led_old.before_forward(ctx_s1)
                    self.assertTrue(dec_s1.allowed)
                    led_old.after_settle(
                        ctx_s1,
                        dec_s1.token,
                        settled_usd_micros=3_000_000,
                        settled_by="usage",
                        terminal_reason="completed",
                    )
                    before_old_lines = (d_old / "dispatches.jsonl").read_text(encoding="utf-8").splitlines()
                    # repo_rr has B-01 attempt=1 reg-01 seq=1 AND reg-02 seq=2 (even with 0 rows in reg-02)!
                    g_a21 = self.mod.GuardedDispatchGate(led_old, repo_root=repo_rr, expected_main_commit=sha_rr)
                    p_a21 = self._make_proxy(upstream, dispatch_gate=g_a21, cred=cred, registration_id="reg-01", run_index=1)
                    p_a21.start()
                    try:
                        st, _ = self._send_proxy_post(p_a21.port, upstream)
                        self.assertEqual(st, 403)
                        self.assertEqual(upstream.count, 2)
                        self.assertIsInstance(g_a21.refusal_error, self.mod.MainDispatchMismatchError)
                        self.assertEqual(
                            (d_old / "dispatches.jsonl").read_text(encoding="utf-8").splitlines(),
                            before_old_lines,
                        )
                    finally:
                        p_a21.close()

                    # --- Refuse 1b: successor is a same-reg -s2 renewal file -> MUST REFUSE! ---
                    repo_s2_ren = tmp / "repo-s2-ren"
                    sha_s2_ren = _init_repo_with_main_dispatches(
                        repo_s2_ren,
                        "reports/gate0/reg-01/dispatches.jsonl",
                        before_old_lines,
                        extra_files=self._auth_files_for_seq2_same_reg("reg-01"),
                    )
                    g_s2_ren = self.mod.GuardedDispatchGate(led_old, repo_root=repo_s2_ren, expected_main_commit=sha_s2_ren)
                    d_s2_ren = g_s2_ren.before_forward(
                        self.mp.PreForwardContext(
                            bound_context=self._make_bound_ctx("reg-01", part="main", run_index=2),
                            reserve_u=50_000,
                        )
                    )
                    self.assertFalse(d_s2_ren.allowed)
                    self.assertEqual(d_s2_ren.http_status, 403)

                    # --- Refuse 2: current authorization file missing on main (only local) -> REFUSE! ---
                    repo_no_auth = tmp / "repo-no-auth"
                    sha_na = _init_repo_with_main_dispatches(
                        repo_no_auth, "reports/gate0/reg-01/dispatches.jsonl", before_old_lines
                    )
                    g_na = self.mod.GuardedDispatchGate(led_old, repo_root=repo_no_auth, expected_main_commit=sha_na)
                    d_na = g_na.before_forward(
                        self.mp.PreForwardContext(
                            bound_context=self._make_bound_ctx("reg-01", part="main", run_index=3),
                            reserve_u=50_000,
                        )
                    )
                    self.assertFalse(d_na.allowed)
                    self.assertEqual(d_na.http_status, 403)

                    # --- Refuse 5: ANY auth file on main is malformed / not strict JSON -> REFUSE! ---
                    repo_bad_auth = tmp / "repo-bad-auth"
                    sha_ba = _init_repo_with_main_dispatches(
                        repo_bad_auth,
                        "reports/gate0/reg-01/dispatches.jsonl",
                        before_old_lines,
                        extra_files={
                            _auth_rel_path(budget_line="B-01", registration_id="reg-01", authorization_seq=1): _make_auth_json(
                                budget_line="B-01",
                                registration_id="reg-01",
                                attempt=1,
                                authorization_seq=1,
                                limit_usd_micros=20_000_000,
                                part_limits={"smoke": 1_000_000, "pilot": 10_000_000, "canary": 1_000_000, "main": 8_000_000},
                            ),
                            "eval/budget/budget-auth-b05.json": '{"budget_line":"B-05","budget_line":"B-05"}\n',
                        },
                    )
                    g_ba = self.mod.GuardedDispatchGate(led_old, repo_root=repo_bad_auth, expected_main_commit=sha_ba)
                    d_ba = g_ba.before_forward(
                        self.mp.PreForwardContext(
                            bound_context=self._make_bound_ctx("reg-01", part="main", run_index=4),
                            reserve_u=50_000,
                        )
                    )
                    self.assertFalse(d_ba.allowed)
                    self.assertEqual(d_ba.http_status, 403)

                    # --- Refuse: auth file missing one of the 4 keys -> REFUSE! ---
                    repo_miss_key = tmp / "repo-miss-key"
                    sha_mk = _init_repo_with_main_dispatches(
                        repo_miss_key,
                        "reports/gate0/reg-01/dispatches.jsonl",
                        before_old_lines,
                        extra_files={
                            _auth_rel_path(budget_line="B-01", registration_id="reg-01", authorization_seq=1): _make_auth_json(
                                budget_line="B-01",
                                registration_id="reg-01",
                                attempt=1,
                                authorization_seq=1,
                                limit_usd_micros=20_000_000,
                                part_limits={"smoke": 1_000_000, "pilot": 10_000_000, "canary": 1_000_000, "main": 8_000_000},
                            ),
                            "eval/budget/budget-auth-b05.json": '{"budget_line":"B-05","attempt":null,"registration_id":null}\n',
                        },
                    )
                    g_mk = self.mod.GuardedDispatchGate(led_old, repo_root=repo_miss_key, expected_main_commit=sha_mk)
                    d_mk = g_mk.before_forward(
                        self.mp.PreForwardContext(
                            bound_context=self._make_bound_ctx("reg-01", part="main", run_index=5),
                            reserve_u=50_000,
                        )
                    )
                    self.assertFalse(d_mk.allowed)
                    self.assertEqual(d_mk.http_status, 403)

                    # --- Refuse: authorization file is a Git symlink (120000) -> REFUSE! ---
                    repo_sym_auth = tmp / "repo-sym-auth"
                    _init_repo_with_main_dispatches(
                        repo_sym_auth,
                        "reports/gate0/reg-01/dispatches.jsonl",
                        before_old_lines,
                        extra_files={
                            "eval/real_auth.json": _make_auth_json(
                                budget_line="B-01",
                                registration_id="reg-01",
                                attempt=1,
                                authorization_seq=1,
                                limit_usd_micros=20_000_000,
                                part_limits={"smoke": 1_000_000, "pilot": 10_000_000, "canary": 1_000_000, "main": 8_000_000},
                            )
                        },
                    )
                    sym_auth = repo_sym_auth / "eval" / "gate0" / "reg-01" / "budget-auth-gate0-reg-01.json"
                    sym_auth.parent.mkdir(parents=True, exist_ok=True)
                    sym_auth.symlink_to("../../real_auth.json")
                    env = _git_env()
                    subprocess.run(["git", "-C", str(repo_sym_auth), "add", "-A"], env=env, check=True)
                    subprocess.run(["git", "-C", str(repo_sym_auth), "commit", "-q", "-m", "sym auth"], env=env, check=True)
                    sha_sym_a = subprocess.check_output(
                        ["git", "-C", str(repo_sym_auth), "rev-parse", "HEAD"], env=env, text=True
                    ).strip()
                    subprocess.run(
                        ["git", "-C", str(repo_sym_auth), "update-ref", "refs/remotes/origin/main", sha_sym_a],
                        env=env,
                        check=True,
                    )
                    g_sa = self.mod.GuardedDispatchGate(led_old, repo_root=repo_sym_auth, expected_main_commit=sha_sym_a)
                    d_sa = g_sa.before_forward(
                        self.mp.PreForwardContext(
                            bound_context=self._make_bound_ctx("reg-01", part="main", run_index=6),
                            reserve_u=50_000,
                        )
                    )
                    self.assertFalse(d_sa.allowed)
                    self.assertEqual(d_sa.http_status, 403)
                    self.assertEqual(d_sa.reason, "main_dispatch_unreadable")

                    # --- Refuse: ls-tree failure during authorization scan -> REFUSE! ---
                    repo_good_s1 = tmp / "repo-good-s1"
                    sha_gs1 = _init_repo_with_main_dispatches(
                        repo_good_s1,
                        "reports/gate0/reg-01/dispatches.jsonl",
                        before_old_lines,
                        extra_files={
                            _auth_rel_path(budget_line="B-01", registration_id="reg-01", authorization_seq=1): _make_auth_json(
                                budget_line="B-01",
                                registration_id="reg-01",
                                attempt=1,
                                authorization_seq=1,
                                limit_usd_micros=20_000_000,
                                part_limits={"smoke": 1_000_000, "pilot": 10_000_000, "canary": 1_000_000, "main": 8_000_000},
                            )
                        },
                    )
                    real_git = self.mod._run_git_readonly

                    def _fail_auth_ls_tree(r: Path, args: Any, *, text: bool = False) -> Any:
                        if args and args[0] == "ls-tree" and "-r" in args:
                            return subprocess.CompletedProcess(
                                args=["git", *args], returncode=128, stdout=b"", stderr=b"fatal: tree error"
                            )
                        return real_git(r, args, text=text)

                    g_lsf = self.mod.GuardedDispatchGate(led_old, repo_root=repo_good_s1, expected_main_commit=sha_gs1)
                    with mock.patch.object(self.mod, "_run_git_readonly", side_effect=_fail_auth_ls_tree):
                        d_lsf = g_lsf.before_forward(
                            self.mp.PreForwardContext(
                                bound_context=self._make_bound_ctx("reg-01", part="main", run_index=7),
                                reserve_u=50_000,
                            )
                        )
                    self.assertFalse(d_lsf.allowed)
                    self.assertEqual(d_lsf.http_status, 403)
                    self.assertEqual(d_lsf.reason, "main_dispatch_unreadable")
                finally:
                    led_old.close()

                # --- Refuse 3 & 4: Prior registration mismatch / missing prior auth file + b7 amount mismatch! ---
                lr_pchk = tmp / "lr-pchk"
                lr_pchk.mkdir()
                p_chk_path, p_chk_lines = self._seed_closed_seq1_ledger(lr_pchk, "reg-01")
                d2_pchk = lr_pchk / "reports" / "gate0" / "reg-02"
                cfg_pchk = self.dl.HardStopConfig(
                    budget_line="B-01",
                    authorization_seq=2,
                    registration_id="reg-02",
                    limit_total_usd_micros=9_000_000,
                    part_limits_usd_micros={"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 5_000_000},
                    dispatches_path=d2_pchk / "dispatches.jsonl",
                    inflight_log_path=d2_pchk / "inflight.jsonl",
                    ledger_root=lr_pchk,
                    prior_authorizations=(
                        self.dl.PriorAuthorizationSpec(
                            authorization_seq=1,
                            dispatches_path=p_chk_path,
                            part_names=("smoke", "pilot", "canary", "main"),
                            registration_id="reg-01",
                        ),
                    ),
                )
                led_pchk = self.dl.HardStopDispatchLedger.initialize_new(cfg_pchk)
                try:
                    ctx_pchk = self.mp.PreForwardContext(
                        bound_context=self._make_bound_ctx("reg-02", part="main"),
                        reserve_u=50_000,
                    )
                    # Prior auth seq=1 on main has reg-00 instead of config's reg-01 -> REFUSE!
                    repo_wrong_prior = tmp / "repo-wrong-prior"
                    sha_wp = _init_repo_with_main_dispatches(
                        repo_wrong_prior,
                        "reports/gate0/reg-01/dispatches.jsonl",
                        p_chk_lines,
                        extra_files=self._auth_files_for_seq2_rereg("reg-00", "reg-02"),
                    )
                    g_wp = self.mod.GuardedDispatchGate(led_pchk, repo_root=repo_wrong_prior, expected_main_commit=sha_wp)
                    d_wp = g_wp.before_forward(ctx_pchk)
                    self.assertFalse(d_wp.allowed)
                    self.assertEqual(d_wp.http_status, 403)

                    # Prior auth seq=1 missing on main -> REFUSE!
                    repo_miss_prior = tmp / "repo-miss-prior"
                    sha_mp = _init_repo_with_main_dispatches(
                        repo_miss_prior,
                        "reports/gate0/reg-01/dispatches.jsonl",
                        p_chk_lines,
                        extra_files={
                            _auth_rel_path(budget_line="B-01", registration_id="reg-02", authorization_seq=2): _make_auth_json(
                                budget_line="B-01",
                                registration_id="reg-02",
                                attempt=1,
                                authorization_seq=2,
                                limit_usd_micros=9_000_000,
                                part_limits={"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 5_000_000},
                            )
                        },
                    )
                    g_mp = self.mod.GuardedDispatchGate(led_pchk, repo_root=repo_miss_prior, expected_main_commit=sha_mp)
                    d_mp = g_mp.before_forward(ctx_pchk)
                    self.assertFalse(d_mp.allowed)
                    self.assertEqual(d_mp.http_status, 403)

                    # b7: config limit is 9M, auth file limit is 2M (or part limit differs) -> REFUSE!
                    repo_b7 = tmp / "repo-b7"
                    sha_b7 = _init_repo_with_main_dispatches(
                        repo_b7,
                        "reports/gate0/reg-01/dispatches.jsonl",
                        p_chk_lines,
                        extra_files=self._auth_files_for_seq2_rereg("reg-01", "reg-02", limit2=2_000_000),
                    )
                    g_b7 = self.mod.GuardedDispatchGate(led_pchk, repo_root=repo_b7, expected_main_commit=sha_b7)
                    d_b7 = g_b7.before_forward(ctx_pchk)
                    self.assertFalse(d_b7.allowed)
                    self.assertEqual(d_b7.http_status, 403)

                    repo_b7_part = tmp / "repo-b7-part"
                    sha_b7p = _init_repo_with_main_dispatches(
                        repo_b7_part,
                        "reports/gate0/reg-01/dispatches.jsonl",
                        p_chk_lines,
                        extra_files=self._auth_files_for_seq2_rereg(
                            "reg-01",
                            "reg-02",
                            limit2=9_000_000,
                            parts2={"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 4_999_999},
                        ),
                    )
                    g_b7p = self.mod.GuardedDispatchGate(led_pchk, repo_root=repo_b7_part, expected_main_commit=sha_b7p)
                    d_b7p = g_b7p.before_forward(ctx_pchk)
                    self.assertFalse(d_b7p.allowed)
                    self.assertEqual(d_b7p.http_status, 403)
                finally:
                    led_pchk.close()

                # --- B-02 (no registration_id) seq=1: main has B-02 seq=2 -> REFUSE; main only has B-01 seq=2 -> PASS! ---
                b02_parts = {"a0b": 3_000_000, "m2": 2_000_000}
                lr_b02 = tmp / "lr-b02"
                d_b02 = lr_b02 / "reports" / "budget" / "B-02"
                cfg_b02 = self.dl.HardStopConfig(
                    budget_line="B-02",
                    authorization_seq=1,
                    registration_id=None,
                    limit_total_usd_micros=5_000_000,
                    part_limits_usd_micros=b02_parts,
                    dispatches_path=d_b02 / "dispatches.jsonl",
                    inflight_log_path=d_b02 / "inflight.jsonl",
                    ledger_root=lr_b02,
                )
                led_b02 = self.dl.HardStopDispatchLedger.initialize_new(cfg_b02)
                try:
                    b02_auth1 = {
                        _auth_rel_path(budget_line="B-02", registration_id=None, authorization_seq=1): _make_auth_json(
                            budget_line="B-02",
                            registration_id=None,
                            attempt=None,
                            authorization_seq=1,
                            limit_usd_micros=5_000_000,
                            part_limits=b02_parts,
                        )
                    }
                    # Main has B-02 seq=2 -> REFUSE!
                    repo_b02_sup = tmp / "repo-b02-sup"
                    sha_b02_sup = _init_repo_with_files(
                        repo_b02_sup,
                        {
                            **b02_auth1,
                            _auth_rel_path(
                                budget_line="B-02", registration_id=None, authorization_seq=2, same_reg_renewal=True
                            ): _make_auth_json(
                                budget_line="B-02",
                                registration_id=None,
                                attempt=None,
                                authorization_seq=2,
                                limit_usd_micros=5_000_000,
                                part_limits=b02_parts,
                            ),
                        },
                    )
                    ctx_b02 = self.mp.PreForwardContext(
                        bound_context=self._make_bound_ctx(None, part="a0b", budget_line="B-02"),
                        reserve_u=50_000,
                    )
                    g_b02_sup = self.mod.GuardedDispatchGate(led_b02, repo_root=repo_b02_sup, expected_main_commit=sha_b02_sup)
                    d_b02_sup = g_b02_sup.before_forward(ctx_b02)
                    self.assertFalse(d_b02_sup.allowed)
                    self.assertEqual(d_b02_sup.http_status, 403)

                    # Main only has B-01 seq=2 alongside B-02 seq=1 -> PASS!
                    repo_b02_ok = tmp / "repo-b02-ok"
                    sha_b02_ok = _init_repo_with_files(
                        repo_b02_ok,
                        {
                            **b02_auth1,
                            **self._auth_files_for_seq2_same_reg("reg-01"),
                        },
                    )
                    sha_b02_ok = _commit_ledger_markers_on_main(
                        repo_b02_ok, self.dl, (led_b02.config, led_b02.config.inflight_log_path)
                    )
                    g_b02_ok = self.mod.GuardedDispatchGate(led_b02, repo_root=repo_b02_ok, expected_main_commit=sha_b02_ok)
                    d_b02_ok = g_b02_ok.before_forward(ctx_b02)
                    self.assertTrue(d_b02_ok.allowed)
                    g_b02_ok.after_settle(
                        ctx_b02,
                        d_b02_ok.token,
                        settled_usd_micros=10_000,
                        settled_by="usage",
                        terminal_reason="completed",
                    )
                finally:
                    led_b02.close()
        finally:
            upstream.close()

    def test_series_authorization_refuses_duplicate_current_authorization_files_on_main(self) -> None:
        """Duplicate current authorization files for the same (budget_line, registration_id, seq) on main MUST refuse."""
        parts = {"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 5_000_000}
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            lr = tmp / "ledger-root"
            ldir = lr / "reports" / "gate0" / "reg-dup-cur"
            cfg = self.dl.HardStopConfig(
                budget_line="B-01",
                authorization_seq=1,
                registration_id="reg-dup-cur",
                limit_total_usd_micros=9_000_000,
                part_limits_usd_micros=parts,
                dispatches_path=ldir / "dispatches.jsonl",
                inflight_log_path=ldir / "inflight.jsonl",
                ledger_root=lr,
            )
            ledger = self.dl.HardStopDispatchLedger.initialize_new(cfg)
            try:
                auth_json = _make_auth_json(
                    budget_line="B-01",
                    registration_id="reg-dup-cur",
                    attempt=1,
                    authorization_seq=1,
                    limit_usd_micros=9_000_000,
                    part_limits=parts,
                )
                repo = tmp / "repo-dup-cur"
                sha = _init_repo_with_files(
                    repo,
                    {
                        "eval/gate0/reg-dup-cur/budget-auth-gate0-reg-dup-cur.json": auth_json,
                        "eval/gate0/reg-dup-cur/budget-auth-gate0-reg-dup-cur-dup.json": auth_json,
                    },
                )
                before_bytes = (ldir / "dispatches.jsonl").read_bytes()
                gate = self.mod.GuardedDispatchGate(ledger, repo_root=repo, expected_main_commit=sha)
                ctx = self.mp.PreForwardContext(
                    bound_context=self._make_bound_ctx("reg-dup-cur", part="main"),
                    reserve_u=50_000,
                )
                d1 = gate.before_forward(ctx)
                self.assertFalse(d1.allowed)
                self.assertEqual(d1.http_status, 403)
                self.assertIsInstance(gate.refusal_error, self.mod.MainDispatchMismatchError)
                self.assertIn("expected exactly 1 authorization file", str(gate.refusal_error))
                self.assertIn("found 2", str(gate.refusal_error))
                self.assertEqual((ldir / "dispatches.jsonl").read_bytes(), before_bytes)
                # Latched closed on retry.
                d2 = gate.before_forward(ctx)
                self.assertFalse(d2.allowed)
                self.assertEqual(d2.http_status, 403)
            finally:
                ledger.close()

    def test_series_authorization_refuses_duplicate_prior_authorization_files_on_main(self) -> None:
        """Duplicate prior authorization files for the same (series, prior_seq) on main MUST refuse."""
        parts = {"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 5_000_000}
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            lr = tmp / "ledger-root"
            lr.mkdir()
            p1_path, p1_lines = self._seed_closed_seq1_ledger(
                lr, "reg-dup-p1", settled_usd_micros=100_000
            )
            cur_dir = lr / "reports" / "gate0" / "reg-dup-p2"
            cfg = self.dl.HardStopConfig(
                budget_line="B-01",
                authorization_seq=2,
                registration_id="reg-dup-p2",
                limit_total_usd_micros=9_000_000,
                part_limits_usd_micros=parts,
                dispatches_path=cur_dir / "dispatches.jsonl",
                inflight_log_path=cur_dir / "inflight.jsonl",
                ledger_root=lr,
                prior_authorizations=(
                    self.dl.PriorAuthorizationSpec(
                        authorization_seq=1,
                        dispatches_path=p1_path,
                        part_names=("smoke", "pilot", "canary", "main"),
                        registration_id="reg-dup-p1",
                    ),
                ),
            )
            ledger = self.dl.HardStopDispatchLedger.initialize_new(cfg)
            try:
                prior_auth = _make_auth_json(
                    budget_line="B-01",
                    registration_id="reg-dup-p1",
                    attempt=1,
                    authorization_seq=1,
                    limit_usd_micros=9_000_000,
                    part_limits=parts,
                )
                cur_auth = _make_auth_json(
                    budget_line="B-01",
                    registration_id="reg-dup-p2",
                    attempt=1,
                    authorization_seq=2,
                    limit_usd_micros=9_000_000,
                    part_limits=parts,
                )
                repo = tmp / "repo-dup-prior"
                sha = _init_repo_with_main_dispatches(
                    repo,
                    "reports/gate0/reg-dup-p1/dispatches.jsonl",
                    p1_lines,
                    extra_files={
                        "eval/gate0/reg-dup-p1/budget-auth-gate0-reg-dup-p1.json": prior_auth,
                        "eval/gate0/reg-dup-p1/budget-auth-gate0-reg-dup-p1-dup.json": prior_auth,
                        "eval/gate0/reg-dup-p2/budget-auth-gate0-reg-dup-p2.json": cur_auth,
                    },
                )
                before_bytes = (cur_dir / "dispatches.jsonl").read_bytes()
                gate = self.mod.GuardedDispatchGate(ledger, repo_root=repo, expected_main_commit=sha)
                ctx = self.mp.PreForwardContext(
                    bound_context=self._make_bound_ctx("reg-dup-p2", part="main"),
                    reserve_u=50_000,
                )
                d1 = gate.before_forward(ctx)
                self.assertFalse(d1.allowed)
                self.assertEqual(d1.http_status, 403)
                self.assertIsInstance(gate.refusal_error, self.mod.MainDispatchMismatchError)
                self.assertIn("expected exactly 1 prior authorization file for seq=1", str(gate.refusal_error))
                self.assertIn("found 2", str(gate.refusal_error))
                self.assertEqual((cur_dir / "dispatches.jsonl").read_bytes(), before_bytes)
                # Latched closed on retry.
                d2 = gate.before_forward(ctx)
                self.assertFalse(d2.allowed)
                self.assertEqual(d2.http_status, 403)
            finally:
                ledger.close()

    # ------------------------------------------------------------------
    # Trailing-newline, CR, damaged, pinned-inode, settled-total, SHA-format
    # ------------------------------------------------------------------

    def test_trailing_newline_cr_damaged_pinned_inode_settled_total_and_sha_format(self) -> None:
        """Kills missing-newline (main/local/proxy), CR, _settled_total_current, damaged, pinned inode, and commit SHA checks."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            rel = "reports/gate0/reg-01/dispatches.jsonl"
            seq1 = _make_dispatch_row(
                arm_run_id="a" * 32, request_seq=0, authorization_seq=1, settled_usd_micros=100_000
            )
            seq2 = _make_dispatch_row(
                arm_run_id="b" * 32, request_seq=0, authorization_seq=2, settled_usd_micros=200_000, part="main"
            )

            # 1) Missing trailing newline in main (identical across main/local/proxy so dropping check would pass!)
            repo_m_nonl = tmp / "repo-m-nonl"
            sha_m_nonl = _init_repo_with_files(repo_m_nonl, {rel: seq1})
            with self.assertRaisesRegex(self.mod.MainDispatchMismatchError, "without newline"):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_m_nonl,
                    authorization_seq=1,
                    targets=[self.mod.DispatchVerificationTarget(rel, repo_m_nonl / rel, repo_m_nonl / rel, required_on_main=False)],
                    expected_main_commit=sha_m_nonl,
                )

            # 2) Missing trailing newline in local (main=[seq1], local=seq1\n+seq2_no_nl, proxy=seq1\n+seq2\n)
            repo_clean = tmp / "repo-clean-nl"
            sha_clean = _init_repo_with_main_dispatches(repo_clean, rel, [seq1])
            f_loc_nonl = tmp / "loc_nonl.jsonl"
            f_loc_nonl.write_bytes((seq1 + "\n" + seq2).encode("utf-8"))
            f_prx_ok = tmp / "prx_ok.jsonl"
            f_prx_ok.write_bytes((seq1 + "\n" + seq2 + "\n").encode("utf-8"))
            with self.assertRaisesRegex(self.mod.MainDispatchMismatchError, "without newline"):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_clean,
                    authorization_seq=2,
                    targets=[self.mod.DispatchVerificationTarget(rel, f_loc_nonl, f_prx_ok)],
                    expected_main_commit=sha_clean,
                )

            # 3) Missing trailing newline in proxy (main=[seq1], local=[seq1], proxy=seq1\n+seq2_no_nl)
            f_loc_ok = tmp / "loc_ok.jsonl"
            f_loc_ok.write_bytes((seq1 + "\n").encode("utf-8"))
            with self.assertRaisesRegex(self.mod.MainDispatchMismatchError, "without newline"):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_clean,
                    authorization_seq=2,
                    targets=[self.mod.DispatchVerificationTarget(rel, f_loc_ok, f_loc_nonl)],
                    expected_main_commit=sha_clean,
                )

            # 4) Carriage return (\r) identical across main, local, and proxy -> MUST raise carriage return error!
            repo_cr = tmp / "repo-cr"
            sha_cr = _init_repo_with_files(repo_cr, {rel: seq1 + "\r\n"})
            with self.assertRaisesRegex(self.mod.MainDispatchMismatchError, "carriage return"):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_cr,
                    authorization_seq=2,
                    targets=[self.mod.DispatchVerificationTarget(rel, repo_cr / rel, repo_cr / rel)],
                    expected_main_commit=sha_cr,
                )

            # 5) Commit SHA format check in _resolve_main_commit and _validate_verify_args!
            real_git = self.mod._run_git_readonly

            def _bad_sha_git(r: Path, args: Any, *, text: bool = False) -> Any:
                if args and args[0] == "rev-parse" and "--verify" in args:
                    return subprocess.CompletedProcess(
                        args=["git", *args], returncode=0, stdout="NOT-A-VALID-40-HEX-SHA\n", stderr=""
                    )
                return real_git(r, args, text=text)

            with mock.patch.object(self.mod, "_run_git_readonly", side_effect=_bad_sha_git):
                with self.assertRaisesRegex(self.mod.MainDispatchUnreadableError, "unexpected commit SHA"):
                    self.mod.verify_prior_dispatches_against_main(
                        repo_root=repo_clean,
                        authorization_seq=2,
                        targets=[self.mod.DispatchVerificationTarget(rel, f_loc_ok, f_loc_ok)],
                        expected_main_commit=sha_clean,
                    )
            for bad_pin in ("A" * 40, "a" * 39, "g" * 40):
                with self.subTest(bad_pin=bad_pin):
                    with self.assertRaises(ValueError):
                        self.mod.verify_prior_dispatches_against_main(
                            repo_root=repo_clean,
                            authorization_seq=2,
                            targets=[self.mod.DispatchVerificationTarget(rel, f_loc_ok, f_loc_ok)],
                            expected_main_commit=bad_pin,
                        )

            # 6) inner._settled_total_current mismatch, inner.damaged=True, and pinned file inode swap!
            lr = tmp / "lr-mem"
            lr.mkdir()
            seq1_path, seq1_lines = self._seed_closed_seq1_ledger(lr, "reg-01")
            seq2_cfg = self.dl.HardStopConfig(
                budget_line="B-01",
                authorization_seq=2,
                registration_id="reg-01",
                limit_total_usd_micros=9_000_000,
                part_limits_usd_micros={"smoke": 0, "pilot": 0, "canary": 1_000_000, "main": 8_000_000},
                dispatches_path=seq1_path,
                inflight_log_path=seq1_path.parent / "inflight.jsonl",
                ledger_root=lr,
                prior_authorizations=(
                    self.dl.PriorAuthorizationSpec(
                        authorization_seq=1,
                        dispatches_path=seq1_path,
                        part_names=("smoke", "pilot", "canary", "main"),
                        registration_id="reg-01",
                    ),
                ),
            )
            led2 = self.dl.HardStopDispatchLedger(seq2_cfg)
            try:
                led2.recover()
                # Settle one seq-2 row so _settled_total_current == 25_000.
                ctx0 = self.mp.PreForwardContext(
                    bound_context=self._make_bound_ctx("reg-01", part="main", run_index=0),
                    reserve_u=50_000,
                )
                d0 = led2.before_forward(ctx0)
                self.assertTrue(d0.allowed)
                led2.after_settle(
                    ctx0,
                    d0.token,
                    settled_usd_micros=25_000,
                    settled_by="usage",
                    terminal_reason="completed",
                )
                cur_lines = seq1_path.read_text(encoding="utf-8").splitlines()
                repo_m = tmp / "repo-mem"
                sha_m = _init_repo_with_main_dispatches(
                    repo_m, rel, cur_lines, extra_files=self._auth_files_for_seq2_same_reg("reg-01")
                )
                ctx1 = self.mp.PreForwardContext(
                    bound_context=self._make_bound_ctx("reg-01", part="main", run_index=1),
                    reserve_u=50_000,
                )

                # 6a) _settled_total_current corrupted while _rows matches disk!
                saved_total = led2._settled_total_current
                led2._settled_total_current = 0
                try:
                    g_tot = self.mod.GuardedDispatchGate(led2, repo_root=repo_m, expected_main_commit=sha_m)
                    d_tot = g_tot.before_forward(ctx1)
                    self.assertFalse(d_tot.allowed)
                    self.assertEqual(d_tot.http_status, 403)
                    self.assertEqual(d_tot.reason, "main_dispatch_mismatch")
                finally:
                    led2._settled_total_current = saved_total

                # 6b) inner.damaged = True while backfill_done is still True!
                led2.damaged = True
                try:
                    g_dmg = self.mod.GuardedDispatchGate(led2, repo_root=repo_m, expected_main_commit=sha_m)
                    d_dmg = g_dmg.before_forward(ctx1)
                    self.assertFalse(d_dmg.allowed)
                    self.assertEqual(d_dmg.http_status, 403)
                    self.assertEqual(d_dmg.reason, "main_dispatch_unreadable")
                finally:
                    led2.damaged = False

                # 6c) Pinned dispatches.jsonl replaced at same path with identical bytes (new inode)!
                raw_bytes = seq1_path.read_bytes()
                swap_tmp = seq1_path.with_name("swap.tmp")
                swap_tmp.write_bytes(raw_bytes)
                os.replace(swap_tmp, seq1_path)
                g_ino = self.mod.GuardedDispatchGate(led2, repo_root=repo_m, expected_main_commit=sha_m)
                d_ino = g_ino.before_forward(ctx1)
                self.assertFalse(d_ino.allowed)
                self.assertEqual(d_ino.http_status, 403)
                self.assertEqual(d_ino.reason, "main_dispatch_mismatch")
            finally:
                led2.close()

    # ------------------------------------------------------------------
    # Gate enforcement, Git hardening, unified byte-prefix, and memory checks
    # ------------------------------------------------------------------

    def test_gate_derives_targets_from_hard_stop_ledger_and_rejects_non_ledger(self) -> None:
        """Main with extra $4 row refuses; gate derives targets from HardStopDispatchLedger only."""
        self.assertFalse(hasattr(self.mod, "make_pre_first_dispatch_guard"))
        upstream = _CountingUpstream()
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td).resolve()
                ledger_root = tmp / "ledger-root"
                ledger_root.mkdir()
                seq1_proxy_path, seq1_lines = self._seed_closed_seq1_ledger(
                    ledger_root, "reg-01", settled_usd_micros=4_000_000
                )
                repo = tmp / "repo"
                rel1 = "reports/gate0/reg-01/dispatches.jsonl"
                extra_main_row = _make_dispatch_row(
                    arm_run_id="f" * 32,
                    request_seq=0,
                    authorization_seq=1,
                    settled_usd_micros=4_000_000,
                )
                head_sha = _init_repo_with_main_dispatches(
                    repo,
                    rel1,
                    [*seq1_lines, extra_main_row],
                    extra_files=self._auth_files_for_seq2_same_reg("reg-01"),
                )
                (repo / rel1).write_text("\n".join(seq1_lines) + "\n", encoding="utf-8")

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
                ledger2 = self.dl.HardStopDispatchLedger(seq2_cfg)
                try:
                    ledger2.recover()

                    class _FakeGate:
                        budget_line = "B-01"
                        config = seq2_cfg

                        def before_forward(self, ctx: Any) -> Any:
                            return self.mp.PreForwardDecision(allowed=True, token="fake")

                        def after_settle(self, *args: Any, **kwargs: Any) -> None:
                            pass

                    with self.assertRaises(TypeError):
                        self.mod.GuardedDispatchGate(
                            _FakeGate(),
                            repo_root=repo,
                            expected_main_commit=head_sha,
                        )

                    empty_f = tmp / "unrelated.jsonl"
                    empty_f.write_text("", encoding="utf-8")
                    with self.assertRaises(TypeError):
                        self.mod.GuardedDispatchGate(  # type: ignore[call-arg]
                            ledger2,
                            repo_root=repo,
                            expected_main_commit=head_sha,
                            targets=[self.mod.DispatchVerificationTarget(rel1, empty_f, empty_f)],
                        )
                    with self.assertRaises(TypeError):
                        self.mod.GuardedDispatchGate(  # type: ignore[call-arg]
                            ledger2,
                            repo_root=repo,
                            expected_main_commit=head_sha,
                            authorization_seq=1,
                        )

                    guarded = self.mod.GuardedDispatchGate(
                        ledger2,
                        repo_root=repo,
                        expected_main_commit=head_sha,
                    )
                    cred = self._write_cred_file(tmp / "cred.key")
                    proxy = self._make_proxy(upstream, dispatch_gate=guarded, cred=cred, registration_id="reg-01")
                    proxy.start()
                    try:
                        status, _ = self._send_proxy_post(proxy.port, upstream)
                        self.assertEqual(status, 403)
                        self.assertEqual(upstream.count, 0)
                        self.assertIsInstance(guarded.refusal_error, self.mod.MainDispatchMismatchError)
                    finally:
                        proxy.close()
                finally:
                    ledger2.close()
        finally:
            upstream.close()

    def test_git_replace_grafts_and_alternates_refused(self) -> None:
        """git replace on main blob is defeated by GIT_NO_REPLACE_OBJECTS=1; grafts, alternates, and symlinks refuse."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            repo = tmp / "repo"
            rel = "reports/gate0/reg-01/dispatches.jsonl"
            prior_lines = self._three_prior_lines()
            head_sha = _init_repo_with_main_dispatches(repo, rel, prior_lines)

            shorter = "\n".join(prior_lines[:2]) + "\n"
            (repo / rel).write_text(shorter, encoding="utf-8")
            proxy_file = tmp / "proxy.jsonl"
            proxy_file.write_text(shorter, encoding="utf-8")

            env = _git_env()
            orig_blob = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", f"{head_sha}:{rel}"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            fake_blob = subprocess.run(
                ["git", "-C", str(repo), "hash-object", "-w", "--stdin"],
                input=shorter.encode("utf-8"),
                env=env,
                capture_output=True,
                check=True,
            ).stdout.decode("ascii").strip()
            subprocess.run(
                ["git", "-C", str(repo), "replace", orig_blob, fake_blob],
                env=env,
                check=True,
            )

            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, repo / rel, proxy_file)],
                    expected_main_commit=head_sha,
                )

            full = "\n".join(prior_lines) + "\n"
            (repo / rel).write_text(full, encoding="utf-8")
            proxy_file.write_text(full, encoding="utf-8")
            ok = self.mod.verify_prior_dispatches_against_main(
                repo_root=repo,
                authorization_seq=3,
                targets=[self.mod.DispatchVerificationTarget(rel, repo / rel, proxy_file)],
                expected_main_commit=head_sha,
            )
            self.assertTrue(ok["ok"])

            # info/grafts (regular & dangling symlink)
            grafts = repo / ".git" / "info" / "grafts"
            grafts.parent.mkdir(parents=True, exist_ok=True)
            grafts.write_text("", encoding="utf-8")
            with self.assertRaises(self.mod.MainDispatchUnreadableError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, repo / rel, proxy_file)],
                    expected_main_commit=head_sha,
                )
            grafts.unlink()
            grafts.symlink_to(tmp / "nonexistent-graft-target")
            with self.assertRaises(self.mod.MainDispatchUnreadableError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, repo / rel, proxy_file)],
                    expected_main_commit=head_sha,
                )
            grafts.unlink()

            # objects/info/alternates and objects/info/http-alternates
            for alt_name in ("alternates", "http-alternates"):
                alt = repo / ".git" / "objects" / "info" / alt_name
                alt.parent.mkdir(parents=True, exist_ok=True)
                alt.write_text(str(tmp) + "\n", encoding="utf-8")
                with self.assertRaises(self.mod.MainDispatchUnreadableError):
                    self.mod.verify_prior_dispatches_against_main(
                        repo_root=repo,
                        authorization_seq=3,
                        targets=[self.mod.DispatchVerificationTarget(rel, repo / rel, proxy_file)],
                        expected_main_commit=head_sha,
                    )
                alt.unlink()

            # Symlinked .git/objects/info metadata subdirectory -> MUST refuse!
            real_obj_info = tmp / "real-obj-info"
            real_obj_info.mkdir()
            obj_info = repo / ".git" / "objects" / "info"
            orig_obj_info_backup = tmp / "orig-obj-info"
            if obj_info.exists():
                obj_info.rename(orig_obj_info_backup)
            obj_info.symlink_to(real_obj_info)
            try:
                with self.assertRaises(self.mod.MainDispatchUnreadableError):
                    self.mod.verify_prior_dispatches_against_main(
                        repo_root=repo,
                        authorization_seq=3,
                        targets=[self.mod.DispatchVerificationTarget(rel, repo / rel, proxy_file)],
                        expected_main_commit=head_sha,
                    )
            finally:
                obj_info.unlink()
                if orig_obj_info_backup.exists():
                    orig_obj_info_backup.rename(obj_info)

            # Symlinked git_dir itself -> MUST refuse!
            sym_git_dir = tmp / "sym-git-dir"
            sym_git_dir.symlink_to(repo / ".git")
            with self.assertRaises(self.mod.MainDispatchUnreadableError):
                self.mod._check_git_metadata_dir(sym_git_dir)

            # Linked worktree detects objects/info/alternates in common_dir
            wt = tmp / "worktree"
            subprocess.run(
                ["git", "-C", str(repo), "worktree", "add", "-q", "-b", "wt-branch", str(wt)],
                env=env,
                check=True,
            )
            (wt / rel).write_text(full, encoding="utf-8")
            ok_wt = self.mod.verify_prior_dispatches_against_main(
                repo_root=wt,
                authorization_seq=3,
                targets=[self.mod.DispatchVerificationTarget(rel, wt / rel, proxy_file)],
                expected_main_commit=head_sha,
            )
            self.assertTrue(ok_wt["ok"])
            alternates = repo / ".git" / "objects" / "info" / "alternates"
            alternates.parent.mkdir(parents=True, exist_ok=True)
            alternates.write_text(str(tmp) + "\n", encoding="utf-8")
            with self.assertRaises(self.mod.MainDispatchUnreadableError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=wt,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, wt / rel, proxy_file)],
                    expected_main_commit=head_sha,
                )
            alternates.unlink()

            # Subdirectory inside a git repo (not toplevel) MUST refuse even for seq=1 (required_on_main=False)!
            f_empty = tmp / "subdir_empty.jsonl"
            f_empty.write_text("", encoding="utf-8")
            with self.assertRaises(self.mod.MainDispatchUnreadableError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo / "reports",
                    authorization_seq=1,
                    targets=[
                        self.mod.DispatchVerificationTarget(
                            "reports/gate0/nonexistent/dispatches.jsonl",
                            f_empty,
                            f_empty,
                            required_on_main=False,
                        )
                    ],
                    expected_main_commit=head_sha,
                )

    def test_main_ref_pinned_to_origin_main_and_expected_commit_required(self) -> None:
        """Ref is hardcoded to refs/remotes/origin/main; expected_main_commit is mandatory."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            rel = "reports/gate0/reg-01/dispatches.jsonl"
            prior_lines = self._three_prior_lines()

            repo = tmp / "repo"
            commit_a = _init_repo_with_main_dispatches(repo, rel, prior_lines)
            env = _git_env()
            subprocess.run(["git", "-C", str(repo), "checkout", "-q", "-b", "unmerged"], env=env, check=True)
            (repo / rel).write_text("\n".join(prior_lines[:1]) + "\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", rel], env=env, check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "unmerged"], env=env, check=True)
            commit_unmerged = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", "HEAD"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            self.assertNotEqual(commit_a, commit_unmerged)

            local_ok = tmp / "local_ok.jsonl"
            local_ok.write_text("\n".join(prior_lines) + "\n", encoding="utf-8")
            target = self.mod.DispatchVerificationTarget(rel, local_ok, local_ok)

            with self.assertRaises(TypeError):
                self.mod.verify_prior_dispatches_against_main(  # type: ignore[call-arg]
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[target],
                    main_ref="HEAD",
                    expected_main_commit=commit_unmerged,
                )

            with self.assertRaises(TypeError):
                self.mod.verify_prior_dispatches_against_main(  # type: ignore[call-arg]
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[target],
                )
            with self.assertRaises(ValueError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[target],
                    expected_main_commit=None,  # type: ignore[arg-type]
                )

            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[target],
                    expected_main_commit=commit_unmerged,
                )

            ok = self.mod.verify_prior_dispatches_against_main(
                repo_root=repo,
                authorization_seq=3,
                targets=[target],
                expected_main_commit=commit_a,
            )
            self.assertTrue(ok["ok"])
            self.assertEqual(ok["main_commit"], commit_a)

            repo_spoof = tmp / "repo-spoof"
            spoof_sha = _init_repo_with_main_dispatches(
                repo_spoof, rel, prior_lines, set_origin_main=False
            )
            subprocess.run(
                ["git", "-C", str(repo_spoof), "branch", "origin/main", spoof_sha],
                env=env,
                check=True,
            )
            with self.assertRaises(self.mod.MainDispatchUnreadableError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_spoof,
                    authorization_seq=3,
                    targets=[target],
                    expected_main_commit=spoof_sha,
                )

    def test_unified_byte_prefix_rule_for_interrupted_resume_and_superseded_seq(self) -> None:
        """Main bytes must be exact prefix of local & proxy; seq==k allowed in current file; >k refused."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            rel = "reports/gate0/reg-01/dispatches.jsonl"
            seq1 = _make_dispatch_row(
                arm_run_id="a" * 32, request_seq=0, authorization_seq=1, settled_usd_micros=100_000
            )
            seq2_a = _make_dispatch_row(
                arm_run_id="b" * 32, request_seq=0, authorization_seq=2, settled_usd_micros=200_000, part="main"
            )
            seq2_b = _make_dispatch_row(
                arm_run_id="b" * 32, request_seq=1, authorization_seq=2, settled_usd_micros=150_000, part="main"
            )
            seq3 = _make_dispatch_row(
                arm_run_id="c" * 32, request_seq=0, authorization_seq=3, settled_usd_micros=300_000, part="main"
            )

            repo_resume = tmp / "repo-resume"
            sha_resume = _init_repo_with_main_dispatches(repo_resume, rel, [seq1, seq2_a])
            f_local = tmp / "local_resume.jsonl"
            f_proxy = tmp / "proxy_resume.jsonl"
            f_local.write_text("\n".join([seq1, seq2_a]) + "\n", encoding="utf-8")
            f_proxy.write_text("\n".join([seq1, seq2_a, seq2_b]) + "\n", encoding="utf-8")
            rep = self.mod.verify_prior_dispatches_against_main(
                repo_root=repo_resume,
                authorization_seq=2,
                targets=[self.mod.DispatchVerificationTarget(rel, f_local, f_proxy)],
                expected_main_commit=sha_resume,
            )
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["checked_prior_lines"], 1)

            repo_seq1 = tmp / "repo-seq1"
            sha_seq1 = _init_repo_with_main_dispatches(repo_seq1, rel, [seq1])
            seq1_b = _make_dispatch_row(
                arm_run_id="a" * 32, request_seq=1, authorization_seq=1, settled_usd_micros=50_000
            )
            f_s1_local = tmp / "s1_local.jsonl"
            f_s1_proxy = tmp / "s1_proxy.jsonl"
            f_s1_local.write_text(seq1 + "\n", encoding="utf-8")
            f_s1_proxy.write_text(seq1 + "\n" + seq1_b + "\n", encoding="utf-8")
            rep1 = self.mod.verify_prior_dispatches_against_main(
                repo_root=repo_seq1,
                authorization_seq=1,
                targets=[
                    self.mod.DispatchVerificationTarget(rel, f_s1_local, f_s1_proxy, required_on_main=False)
                ],
                expected_main_commit=sha_seq1,
            )
            self.assertTrue(rep1["ok"])

            f_missing_seq2 = tmp / "missing_seq2.jsonl"
            f_missing_seq2.write_text(seq1 + "\n", encoding="utf-8")
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_resume,
                    authorization_seq=2,
                    targets=[self.mod.DispatchVerificationTarget(rel, f_missing_seq2, f_proxy)],
                    expected_main_commit=sha_resume,
                )
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_resume,
                    authorization_seq=2,
                    targets=[self.mod.DispatchVerificationTarget(rel, f_local, f_missing_seq2)],
                    expected_main_commit=sha_resume,
                )

            f_ws_seq2 = tmp / "ws_seq2.jsonl"
            f_ws_seq2.write_text(
                seq1 + "\n" + json.dumps(json.loads(seq2_a), sort_keys=False) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_resume,
                    authorization_seq=2,
                    targets=[self.mod.DispatchVerificationTarget(rel, f_ws_seq2, f_proxy)],
                    expected_main_commit=sha_resume,
                )

            f_empty = tmp / "empty.jsonl"
            f_empty.write_text("", encoding="utf-8")
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_seq1,
                    authorization_seq=1,
                    targets=[
                        self.mod.DispatchVerificationTarget(rel, f_empty, f_s1_proxy, required_on_main=False)
                    ],
                    expected_main_commit=sha_seq1,
                )

            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_resume,
                    authorization_seq=2,
                    targets=[
                        self.mod.DispatchVerificationTarget(
                            rel, f_local, f_proxy, required_on_main=True, allow_current_seq_rows=False
                        )
                    ],
                    expected_main_commit=sha_resume,
                )

            repo_superseded = tmp / "repo-superseded"
            sha_sup = _init_repo_with_main_dispatches(repo_superseded, rel, [seq1, seq3])
            f_future = tmp / "f_future.jsonl"
            f_future.write_text(seq1 + "\n" + seq3 + "\n", encoding="utf-8")
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_superseded,
                    authorization_seq=2,
                    targets=[self.mod.DispatchVerificationTarget(rel, f_future, f_future)],
                    expected_main_commit=sha_sup,
                )
            repo_clean = tmp / "repo-clean"
            sha_clean = _init_repo_with_main_dispatches(repo_clean, rel, [seq1])
            f_ok = tmp / "f_ok.jsonl"
            f_ok.write_text(seq1 + "\n", encoding="utf-8")
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_clean,
                    authorization_seq=2,
                    targets=[self.mod.DispatchVerificationTarget(rel, f_future, f_ok)],
                    expected_main_commit=sha_clean,
                )
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_clean,
                    authorization_seq=2,
                    targets=[self.mod.DispatchVerificationTarget(rel, f_ok, f_future)],
                    expected_main_commit=sha_clean,
                )

            seq1_extra = _make_dispatch_row(
                arm_run_id="e" * 32, request_seq=0, authorization_seq=1, settled_usd_micros=5_000
            )
            f_extra_prior = tmp / "f_extra_prior.jsonl"
            f_extra_prior.write_text(seq1 + "\n" + seq1_extra + "\n", encoding="utf-8")
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_clean,
                    authorization_seq=2,
                    targets=[self.mod.DispatchVerificationTarget(rel, f_extra_prior, f_ok)],
                    expected_main_commit=sha_clean,
                )
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_clean,
                    authorization_seq=2,
                    targets=[self.mod.DispatchVerificationTarget(rel, f_ok, f_extra_prior)],
                    expected_main_commit=sha_clean,
                )

    def test_post_open_prior_file_tamper_and_memory_divergence_refused(self) -> None:
        """Prior file modified after ledger open and before first dispatch is refused in both directions."""
        upstream = _CountingUpstream()
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td).resolve()
                ledger_root = tmp / "ledger-root"
                ledger_root.mkdir()
                seq1_proxy_path, seq1_lines = self._seed_closed_seq1_ledger(
                    ledger_root, "reg-01", settled_usd_micros=1_000_000
                )
                repo = tmp / "repo"
                rel1 = "reports/gate0/reg-01/dispatches.jsonl"
                rel2 = "reports/gate0/reg-02/dispatches.jsonl"
                head_sha = _init_repo_with_main_dispatches(
                    repo, rel1, seq1_lines, extra_files=self._auth_files_for_seq2_rereg("reg-01", "reg-02")
                )
                (repo / rel2).parent.mkdir(parents=True, exist_ok=True)
                (repo / rel2).write_text("", encoding="utf-8")

                d2 = ledger_root / "reports" / "gate0" / "reg-02"
                seq2_cfg = self.dl.HardStopConfig(
                    budget_line="B-01",
                    authorization_seq=2,
                    registration_id="reg-02",
                    limit_total_usd_micros=9_000_000,
                    part_limits_usd_micros={"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 5_000_000},
                    dispatches_path=d2 / "dispatches.jsonl",
                    inflight_log_path=d2 / "inflight.jsonl",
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
                ledger2 = self.dl.HardStopDispatchLedger.initialize_new(seq2_cfg)
                try:
                    guarded = self.mod.GuardedDispatchGate(
                        ledger2, repo_root=repo, expected_main_commit=head_sha
                    )
                    tampered_row = _make_dispatch_row(
                        arm_run_id="a" * 32,
                        request_seq=0,
                        authorization_seq=1,
                        settled_usd_micros=100,
                    )
                    seq1_proxy_path.write_text(tampered_row + "\n", encoding="utf-8")

                    cred = self._write_cred_file(tmp / "cred.key")
                    proxy = self._make_proxy(upstream, dispatch_gate=guarded, cred=cred, registration_id="reg-02")
                    proxy.start()
                    try:
                        status, _ = self._send_proxy_post(proxy.port, upstream)
                        self.assertEqual(status, 403)
                        self.assertEqual(upstream.count, 0)
                        self.assertIsInstance(guarded.refusal_error, self.mod.MainDispatchMismatchError)
                    finally:
                        proxy.close()
                finally:
                    ledger2.close()

            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td).resolve()
                ledger_root = tmp / "ledger-root"
                ledger_root.mkdir()
                seq1_proxy_path, seq1_low_lines = self._seed_closed_seq1_ledger(
                    ledger_root, "reg-01", settled_usd_micros=1_000_000
                )
                alt_root = tmp / "alt-root"
                alt_root.mkdir()
                _, seq1_real_lines = self._seed_closed_seq1_ledger(
                    alt_root, "reg-01", settled_usd_micros=4_000_000
                )
                self.assertNotEqual(seq1_low_lines, seq1_real_lines)

                repo = tmp / "repo"
                rel1 = "reports/gate0/reg-01/dispatches.jsonl"
                rel2 = "reports/gate0/reg-02/dispatches.jsonl"
                head_sha = _init_repo_with_main_dispatches(
                    repo, rel1, seq1_real_lines, extra_files=self._auth_files_for_seq2_rereg("reg-01", "reg-02")
                )
                (repo / rel2).parent.mkdir(parents=True, exist_ok=True)
                (repo / rel2).write_text("", encoding="utf-8")

                d2 = ledger_root / "reports" / "gate0" / "reg-02"
                seq2_cfg = self.dl.HardStopConfig(
                    budget_line="B-01",
                    authorization_seq=2,
                    registration_id="reg-02",
                    limit_total_usd_micros=9_000_000,
                    part_limits_usd_micros={"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 5_000_000},
                    dispatches_path=d2 / "dispatches.jsonl",
                    inflight_log_path=d2 / "inflight.jsonl",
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
                ledger2 = self.dl.HardStopDispatchLedger.initialize_new(seq2_cfg)
                try:
                    guarded = self.mod.GuardedDispatchGate(
                        ledger2, repo_root=repo, expected_main_commit=head_sha
                    )
                    seq1_proxy_path.write_text("\n".join(seq1_real_lines) + "\n", encoding="utf-8")

                    cred = self._write_cred_file(tmp / "cred.key")
                    proxy = self._make_proxy(upstream, dispatch_gate=guarded, cred=cred, registration_id="reg-02")
                    proxy.start()
                    try:
                        status, _ = self._send_proxy_post(proxy.port, upstream)
                        self.assertEqual(status, 403)
                        self.assertEqual(upstream.count, 0)
                        self.assertIsInstance(guarded.refusal_error, self.mod.MainDispatchMismatchError)
                    finally:
                        proxy.close()
                finally:
                    ledger2.close()

            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td).resolve()
                ledger_root = tmp / "ledger-root"
                ledger_root.mkdir()
                seq1_proxy_path, seq1_lines = self._seed_closed_seq1_ledger(
                    ledger_root, "reg-01", settled_usd_micros=1_000_000
                )
                repo = tmp / "repo"
                rel1 = "reports/gate0/reg-01/dispatches.jsonl"
                head_sha = _init_repo_with_main_dispatches(
                    repo, rel1, seq1_lines, extra_files=self._auth_files_for_seq2_same_reg("reg-01")
                )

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
                ledger2 = self.dl.HardStopDispatchLedger(seq2_cfg)
                try:
                    ledger2.recover()
                    ledger2._rows[0] = dict(ledger2._rows[0], settled_usd_micros=1)
                    guarded = self.mod.GuardedDispatchGate(
                        ledger2, repo_root=repo, expected_main_commit=head_sha
                    )
                    ctx = self.mp.PreForwardContext(
                        bound_context=self._make_bound_ctx("reg-01", part="main"),
                        reserve_u=50_000,
                    )
                    dec = guarded.before_forward(ctx)
                    self.assertFalse(dec.allowed)
                    self.assertEqual(dec.http_status, 403)
                    self.assertIsInstance(guarded.refusal_error, self.mod.MainDispatchMismatchError)
                finally:
                    ledger2.close()
        finally:
            upstream.close()

    # ------------------------------------------------------------------
    # Git isolation, concurrency, forwarding, and strict JSONL validation
    # ------------------------------------------------------------------

    def test_git_env_scrubbing_global_config_block_and_fsmonitor_disabled(self) -> None:
        """Scrubs GIT_* env vars, blocks global/system git config, sets no-lazy-fetch/allow-protocol, and forces fsmonitor=false."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            repo = tmp / "repo"
            rel = "reports/gate0/reg-01/dispatches.jsonl"
            prior_lines = self._three_prior_lines()
            head_sha = _init_repo_with_main_dispatches(repo, rel, prior_lines)

            poisoned_home = tmp / "poisoned-home"
            poisoned_home.mkdir()
            (poisoned_home / ".gitconfig").write_text("[broken\n", encoding="utf-8")

            seen_cmds: list[list[str]] = []
            seen_envs: list[dict[str, str]] = []
            real_run = subprocess.run

            def _spy_run(cmd: Any, *args: Any, **kwargs: Any) -> Any:
                seen_cmds.append(list(cmd))
                seen_envs.append(dict(kwargs.get("env") or {}))
                return real_run(cmd, *args, **kwargs)

            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "HOME": str(poisoned_home),
                        "GIT_DIR": str(tmp / "nonexistent-git-dir"),
                        "GIT_OBJECT_DIRECTORY": str(tmp / "nonexistent-objects"),
                        "GIT_CONFIG_COUNT": "1",
                        "GIT_CONFIG_KEY_0": "core.fsmonitor",
                        "GIT_CONFIG_VALUE_0": "true",
                    },
                ),
                mock.patch.object(self.mod.subprocess, "run", side_effect=_spy_run),
            ):
                rep = self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, repo / rel, repo / rel)],
                    expected_main_commit=head_sha,
                )
            self.assertTrue(rep["ok"])
            self.assertGreaterEqual(len(seen_cmds), 3)
            for cmd, env in zip(seen_cmds, seen_envs):
                flag_pairs = [(cmd[i], cmd[i + 1]) for i in range(len(cmd) - 1) if cmd[i] == "-c"]
                self.assertIn(("-c", "core.fsmonitor=false"), flag_pairs)
                self.assertIn(("-c", "core.hooksPath=" + os.devnull), flag_pairs)
                self.assertEqual(env.get("GIT_CONFIG_NOSYSTEM"), "1")
                self.assertEqual(env.get("GIT_CONFIG_GLOBAL"), os.devnull)
                self.assertEqual(env.get("GIT_NO_REPLACE_OBJECTS"), "1")
                self.assertEqual(env.get("GIT_NO_LAZY_FETCH"), "1")
                self.assertEqual(env.get("GIT_ALLOW_PROTOCOL"), "none")
                self.assertNotIn("GIT_DIR", env)
                self.assertNotIn("GIT_OBJECT_DIRECTORY", env)
                self.assertNotIn("GIT_CONFIG_COUNT", env)

    def test_unknown_exception_seq1_gate_check_thread_lock_and_register_proxy_forwarding(self) -> None:
        """Refuses unknown exceptions, checks seq=1, serializes concurrent first dispatches, and forwards register_proxy."""
        upstream = _CountingUpstream()
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td).resolve()
                ledger_root = tmp / "ledger-root"
                ledger_root.mkdir()
                d1 = ledger_root / "reports" / "gate0" / "reg-s1"
                s1_parts = {
                    "smoke": 1_000_000,
                    "pilot": 2_000_000,
                    "canary": 1_000_000,
                    "main": 6_000_000,
                }
                seq1_cfg = self.dl.HardStopConfig(
                    budget_line="B-01",
                    authorization_seq=1,
                    registration_id="reg-s1",
                    limit_total_usd_micros=10_000_000,
                    part_limits_usd_micros=s1_parts,
                    dispatches_path=d1 / "dispatches.jsonl",
                    inflight_log_path=d1 / "inflight.jsonl",
                    ledger_root=ledger_root,
                )
                rel1 = "reports/gate0/reg-s1/dispatches.jsonl"
                auth_s1 = {
                    _auth_rel_path(budget_line="B-01", registration_id="reg-s1", authorization_seq=1): _make_auth_json(
                        budget_line="B-01",
                        registration_id="reg-s1",
                        attempt=1,
                        authorization_seq=1,
                        limit_usd_micros=10_000_000,
                        part_limits=s1_parts,
                    )
                }
                repo = tmp / "repo"
                head_sha = _init_repo_with_files(repo, {"README.txt": "ok\n", **auth_s1})
                (repo / rel1).parent.mkdir(parents=True, exist_ok=True)
                (repo / rel1).write_text("", encoding="utf-8")

                ledger1 = self.dl.HardStopDispatchLedger.initialize_new(seq1_cfg)
                try:
                    ctx0 = self.mp.PreForwardContext(
                        bound_context=self._make_bound_ctx("reg-s1", part="main", run_index=0),
                        reserve_u=50_000,
                    )

                    # seq=1 must not skip verification (wrong expected_main_commit -> 403).
                    g_seq1_bad = self.mod.GuardedDispatchGate(
                        ledger1, repo_root=repo, expected_main_commit="f" * 40
                    )
                    d_bad = g_seq1_bad.before_forward(ctx0)
                    self.assertFalse(d_bad.allowed)
                    self.assertEqual(d_bad.http_status, 403)
                    self.assertEqual(d_bad.reason, "main_dispatch_mismatch")

                    # seq=1 on repo with no refs/remotes/origin/main -> 403.
                    repo_no_ref = tmp / "repo-no-ref"
                    sha_nr = _init_repo_with_files(
                        repo_no_ref, {"README.txt": "ok\n", **auth_s1}, set_origin_main=False
                    )
                    (repo_no_ref / rel1).parent.mkdir(parents=True, exist_ok=True)
                    (repo_no_ref / rel1).write_text("", encoding="utf-8")
                    g_seq1_nr = self.mod.GuardedDispatchGate(
                        ledger1, repo_root=repo_no_ref, expected_main_commit=sha_nr
                    )
                    d_nr = g_seq1_nr.before_forward(ctx0)
                    self.assertFalse(d_nr.allowed)
                    self.assertEqual(d_nr.http_status, 403)
                    self.assertEqual(d_nr.reason, "main_dispatch_unreadable")

                    # Unexpected exception must refuse 503 and stay latched closed.
                    g_exc = self.mod.GuardedDispatchGate(
                        ledger1, repo_root=repo, expected_main_commit=head_sha
                    )
                    with mock.patch.object(
                        self.mod,
                        "_verify_targets_against_main",
                        side_effect=RuntimeError("unexpected_boom"),
                    ):
                        d_exc1 = g_exc.before_forward(ctx0)
                    self.assertFalse(d_exc1.allowed)
                    self.assertEqual(d_exc1.http_status, 503)
                    self.assertEqual(d_exc1.reason, "main_dispatch_verify_error")
                    self.assertFalse(g_exc.verified)
                    self.assertIsInstance(g_exc.refusal_error, RuntimeError)
                    d_exc2 = g_exc.before_forward(ctx0)
                    self.assertFalse(d_exc2.allowed)
                    self.assertEqual(d_exc2.http_status, 503)
                    self.assertEqual(d_exc2.reason, "main_dispatch_verify_error")

                    # Two threads sending first dispatch concurrently must run verification exactly once.
                    head_sha_m = _commit_ledger_markers_on_main(
                        repo, self.dl, (ledger1.config, ledger1.config.inflight_log_path)
                    )
                    g_conc = self.mod.GuardedDispatchGate(
                        ledger1, repo_root=repo, expected_main_commit=head_sha_m
                    )
                    real_verify = self.mod._verify_targets_against_main
                    call_count = 0
                    count_lock = threading.Lock()
                    first_entered = threading.Event()

                    def _slow_verify(*args: Any, **kwargs: Any) -> Any:
                        nonlocal call_count
                        with count_lock:
                            call_count += 1
                            my_num = call_count
                        if my_num == 1:
                            first_entered.set()
                            time.sleep(0.15)
                        return real_verify(*args, **kwargs)

                    results: list[Any] = [None, None]
                    ctx_t1 = self.mp.PreForwardContext(
                        bound_context=self._make_bound_ctx("reg-s1", part="main", run_index=1),
                        reserve_u=50_000,
                    )
                    ctx_t2 = self.mp.PreForwardContext(
                        bound_context=self._make_bound_ctx("reg-s1", part="main", run_index=2),
                        reserve_u=50_000,
                    )

                    def _worker1() -> None:
                        results[0] = g_conc.before_forward(ctx_t1)

                    def _worker2() -> None:
                        assert first_entered.wait(timeout=3.0)
                        results[1] = g_conc.before_forward(ctx_t2)

                    with mock.patch.object(
                        self.mod, "_verify_targets_against_main", side_effect=_slow_verify
                    ):
                        t1 = threading.Thread(target=_worker1)
                        t2 = threading.Thread(target=_worker2)
                        t1.start()
                        t2.start()
                        t1.join(timeout=5.0)
                        t2.join(timeout=5.0)

                    self.assertEqual(call_count, 1)
                    self.assertTrue(results[0].allowed)
                    self.assertTrue(results[1].allowed)
                    g_conc.after_settle(
                        ctx_t1,
                        results[0].token,
                        settled_usd_micros=10_000,
                        settled_by="usage",
                        terminal_reason="completed",
                    )
                    g_conc.after_settle(
                        ctx_t2,
                        results[1].token,
                        settled_usd_micros=10_000,
                        settled_by="usage",
                        terminal_reason="completed",
                    )

                    # GuardedDispatchGate must forward register_proxy and unregister_proxy to inner ledger.
                    cred = self._write_cred_file(tmp / "cred.key")
                    proxy = self._make_proxy(
                        upstream, dispatch_gate=g_conc, cred=cred, registration_id="reg-s1", run_index=3
                    )
                    proxy.start()
                    try:
                        ledger1.stop_dispatch(reason="test_register_proxy_forwarding")
                        with self.assertRaisesRegex(self.dl.LedgerStateError, "proxy_still_running"):
                            ledger1.prior_sum()
                    finally:
                        proxy.close()
                    summary = ledger1.prior_sum()
                    self.assertEqual(summary["prior_settled_usd_micros"], 20_000)
                finally:
                    ledger1.close()
        finally:
            upstream.close()

    def test_ls_tree_failure_strict_json_validate_row_and_blank_line_refused(self) -> None:
        """Allows seq=1 absent on main; refuses ls-tree failure, invalid row schema, duplicate keys, and blank lines."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            rel = "reports/gate0/reg-01/dispatches.jsonl"
            repo = tmp / "repo"
            sha_no_file = _init_repo_with_files(repo, {"README.txt": "ok\n"})
            f_empty = tmp / "empty.jsonl"
            f_empty.write_text("", encoding="utf-8")

            rep_s1 = self.mod.verify_prior_dispatches_against_main(
                repo_root=repo,
                authorization_seq=1,
                targets=[
                    self.mod.DispatchVerificationTarget(rel, f_empty, f_empty, required_on_main=True)
                ],
                expected_main_commit=sha_no_file,
            )
            self.assertTrue(rep_s1["ok"])

            real_git = self.mod._run_git_readonly

            def _fail_ls_tree(repo_root: Path, args: Any, *, text: bool = False) -> Any:
                if args and args[0] == "ls-tree":
                    return subprocess.CompletedProcess(
                        args=["git", *args], returncode=128, stdout=b"", stderr=b"fatal: bad object"
                    )
                return real_git(repo_root, args, text=text)

            with mock.patch.object(self.mod, "_run_git_readonly", side_effect=_fail_ls_tree):
                with self.assertRaises(self.mod.MainDispatchUnreadableError):
                    self.mod.verify_prior_dispatches_against_main(
                        repo_root=repo,
                        authorization_seq=1,
                        targets=[
                            self.mod.DispatchVerificationTarget(
                                rel, f_empty, f_empty, required_on_main=False
                            )
                        ],
                        expected_main_commit=sha_no_file,
                    )

            bad_schema_row = json.dumps(
                {
                    "arm_run_id": "a" * 32,
                    "attempt_no": 0,
                    "request_seq": 0,
                    "authorization_seq": 1,
                    "part": "pilot",
                    "settled_usd_micros": 100,
                    "settled_by": "usage",
                    "terminal_reason": "http_error",
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            repo_bad_row = tmp / "repo-bad-row"
            sha_bad_row = _init_repo_with_main_dispatches(repo_bad_row, rel, [bad_schema_row])
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_bad_row,
                    authorization_seq=2,
                    targets=[
                        self.mod.DispatchVerificationTarget(
                            rel, repo_bad_row / rel, repo_bad_row / rel
                        )
                    ],
                    expected_main_commit=sha_bad_row,
                )

            dup_key_line = (
                '{"arm_run_id":"'
                + "a" * 32
                + '","attempt_no":0,"authorization_seq":1,"part":"pilot","request_seq":0,'
                '"settled_by":"usage","settled_usd_micros":999,"settled_usd_micros":100,'
                '"terminal_reason":"completed"}'
            )
            repo_dup_key = tmp / "repo-dup-key"
            sha_dup_key = _init_repo_with_main_dispatches(repo_dup_key, rel, [dup_key_line])
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_dup_key,
                    authorization_seq=2,
                    targets=[
                        self.mod.DispatchVerificationTarget(
                            rel, repo_dup_key / rel, repo_dup_key / rel
                        )
                    ],
                    expected_main_commit=sha_dup_key,
                )

            good_line = _make_dispatch_row(
                arm_run_id="a" * 32, request_seq=0, authorization_seq=1, settled_usd_micros=100
            )
            repo_blank = tmp / "repo-blank"
            sha_blank = _init_repo_with_files(repo_blank, {rel: good_line + "\n\n"})
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_blank,
                    authorization_seq=2,
                    targets=[
                        self.mod.DispatchVerificationTarget(
                            rel, repo_blank / rel, repo_blank / rel
                        )
                    ],
                    expected_main_commit=sha_blank,
                )

    # ------------------------------------------------------------------
    # Core functional, boundary, and end-to-end tests
    # ------------------------------------------------------------------

    def test_exact_line_for_line_match_passes_and_allows_seq_k_suffix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            repo = tmp / "repo"
            rel = "reports/gate0/reg-01/dispatches.jsonl"
            prior_lines = self._three_prior_lines()
            head_sha = _init_repo_with_main_dispatches(repo, rel, prior_lines)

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
                expected_main_commit=head_sha,
            )
            self.assertTrue(report["ok"])
            self.assertEqual(report["checked_prior_lines"], 3)

    def test_missing_modified_reordered_and_whitespace_tamper_refuse(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            repo = tmp / "repo"
            rel = "reports/gate0/reg-01/dispatches.jsonl"
            prior_lines = self._three_prior_lines()
            head_sha = _init_repo_with_main_dispatches(repo, rel, prior_lines)

            local_file = tmp / "local.jsonl"
            proxy_file = tmp / "proxy.jsonl"

            local_file.write_text("\n".join([prior_lines[0], prior_lines[2]]) + "\n", encoding="utf-8")
            proxy_file.write_text("\n".join(prior_lines) + "\n", encoding="utf-8")
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, local_file, proxy_file)],
                    expected_main_commit=head_sha,
                )

            tampered = list(prior_lines)
            tampered[1] = _make_dispatch_row(
                arm_run_id="a" * 32,
                request_seq=1,
                authorization_seq=1,
                settled_usd_micros=249_999,
            )
            local_file.write_text("\n".join(tampered) + "\n", encoding="utf-8")
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, local_file, proxy_file)],
                    expected_main_commit=head_sha,
                )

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
                    expected_main_commit=head_sha,
                )

            proxy_file.write_text(
                "\n".join([prior_lines[2], prior_lines[1], prior_lines[0]]) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, local_file, proxy_file)],
                    expected_main_commit=head_sha,
                )

    def test_unreadable_main_missing_repo_timeout_and_missing_required_file_refuse(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            repo = tmp / "repo"
            rel = "reports/gate0/reg-01/dispatches.jsonl"
            prior_lines = self._three_prior_lines()
            head_sha = _init_repo_with_main_dispatches(repo, rel, prior_lines)

            local_file = tmp / "local.jsonl"
            proxy_file = tmp / "proxy.jsonl"
            local_file.write_text("", encoding="utf-8")
            proxy_file.write_text("", encoding="utf-8")

            with self.assertRaises(self.mod.MainDispatchUnreadableError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=tmp / "missing-repo",
                    authorization_seq=1,
                    targets=[self.mod.DispatchVerificationTarget(rel, local_file, proxy_file)],
                    expected_main_commit=head_sha,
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
                        expected_main_commit=head_sha,
                    )

            with self.assertRaises(self.mod.MainDispatchUnreadableError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=2,
                    targets=[
                        self.mod.DispatchVerificationTarget(
                            "reports/gate0/missing/dispatches.jsonl", local_file, proxy_file
                        )
                    ],
                    expected_main_commit=head_sha,
                )

    def test_multi_directory_reregistration_and_required_on_main_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            repo = tmp / "repo"
            prior_rel = "reports/gate0/reg-01/dispatches.jsonl"
            cur_rel = "reports/gate0/reg-02/dispatches.jsonl"
            seq1_row = _make_dispatch_row(
                arm_run_id="a" * 32, request_seq=0, authorization_seq=1, settled_usd_micros=100_000
            )
            head_sha = _init_repo_with_main_dispatches(repo, prior_rel, [seq1_row])

            p_local = tmp / "p_local.jsonl"
            p_proxy = tmp / "p_proxy.jsonl"
            c_local = tmp / "c_local.jsonl"
            c_proxy = tmp / "c_proxy.jsonl"
            p_local.write_text(seq1_row + "\n", encoding="utf-8")
            p_proxy.write_text(seq1_row + "\n", encoding="utf-8")
            c_local.write_text("", encoding="utf-8")
            c_proxy.write_text("", encoding="utf-8")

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
                expected_main_commit=head_sha,
            )
            self.assertTrue(report["ok"])
            self.assertEqual(report["checked_prior_lines"], 1)

            with self.assertRaises(ValueError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=2,
                    targets=[
                        self.mod.DispatchVerificationTarget(
                            cur_rel, c_local, c_proxy, required_on_main=False
                        ),
                    ],
                    expected_main_commit=head_sha,
                )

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
                    expected_main_commit=head_sha,
                )
            c_proxy.write_text("", encoding="utf-8")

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
                    expected_main_commit=head_sha,
                )

    def test_targets_from_ledger_config_derives_canonical_paths_and_rejects_conflicts(self) -> None:
        """Covers canonical target derivation, B-02, symlinks, renewal path conflicts, and duplicate prior seq."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            repo = tmp / "repo"
            repo.mkdir()
            ledger_root = tmp / "ledger-root"
            ledger_root.mkdir()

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
            t2_same = self.mod.targets_from_ledger_config(cfg2_same, repo_root=repo)
            self.assertEqual(len(t2_same), 1)
            self.assertEqual(t2_same[0].local_path, repo / "reports/gate0/reg-01/dispatches.jsonl")
            self.assertTrue(t2_same[0].required_on_main)
            self.assertTrue(t2_same[0].allow_current_seq_rows)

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

            cfg2_missing = self.dl.HardStopConfig(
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
                self.mod.targets_from_ledger_config(cfg2_missing, repo_root=repo)

            cfg3_dup = self.dl.HardStopConfig(
                budget_line="B-01",
                authorization_seq=3,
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
                    self.dl.PriorAuthorizationSpec(
                        authorization_seq=1,
                        dispatches_path=d1 / "dispatches.jsonl",
                        part_names=("smoke", "pilot", "canary", "main"),
                        registration_id="reg-01",
                    ),
                    self.dl.PriorAuthorizationSpec(
                        authorization_seq=2,
                        dispatches_path=d1 / "dispatches.jsonl",
                        part_names=("smoke", "pilot", "canary", "main"),
                        registration_id="reg-01",
                    ),
                ),
            )
            with self.assertRaisesRegex(ValueError, "duplicate prior authorization_seq"):
                self.mod.targets_from_ledger_config(cfg3_dup, repo_root=repo)

            d_other = ledger_root / "reports" / "gate0" / "reg-other"
            cfg2_conflict = self.dl.HardStopConfig(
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
                        dispatches_path=d_other / "dispatches.jsonl",
                        part_names=("smoke", "pilot", "canary", "main"),
                        registration_id="reg-01",
                    ),
                ),
            )
            with self.assertRaises(ValueError):
                self.mod.targets_from_ledger_config(cfg2_conflict, repo_root=repo)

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

            sym_file_root = tmp / "sym-file-root"
            sf_dir = sym_file_root / "reports" / "budget" / "B-02"
            sf_dir.mkdir(parents=True)
            real_jsonl = tmp / "outside.jsonl"
            real_jsonl.write_text("", encoding="utf-8")
            (sf_dir / "dispatches.jsonl").symlink_to(real_jsonl)
            sf_cfg = self.dl.HardStopConfig(
                budget_line="B-02",
                authorization_seq=1,
                registration_id=None,
                limit_total_usd_micros=5_000_000,
                part_limits_usd_micros={"a0b": 3_000_000, "m2": 2_000_000},
                dispatches_path=sf_dir / "dispatches.jsonl",
                inflight_log_path=sf_dir / "inflight.jsonl",
                ledger_root=sym_file_root,
            )
            with self.assertRaises(ValueError):
                self.mod.targets_from_ledger_config(sf_cfg, repo_root=repo)

    def test_guarded_dispatch_gate_end_to_end_refusal_latch_and_pass(self) -> None:
        """End-to-end MeteringProxy + HardStopLedger + GuardedDispatchGate: mismatch latches 403; match passes."""
        upstream = _CountingUpstream()
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td).resolve()
                ledger_root = tmp / "ledger-root"
                ledger_root.mkdir()
                seq1_proxy_path, seq1_lines = self._seed_closed_seq1_ledger(ledger_root, "reg-01")

                repo = tmp / "repo"
                rel1 = "reports/gate0/reg-01/dispatches.jsonl"
                head_sha = _init_repo_with_main_dispatches(
                    repo, rel1, seq1_lines, extra_files=self._auth_files_for_seq2_same_reg("reg-01")
                )
                (repo / rel1).write_text("", encoding="utf-8")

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
                cred = self._write_cred_file(tmp / "cred.key")
                ledger2 = self.dl.HardStopDispatchLedger(seq2_cfg)
                try:
                    ledger2.recover()
                    guarded = self.mod.GuardedDispatchGate(
                        ledger2, repo_root=repo, expected_main_commit=head_sha
                    )
                    proxy = self._make_proxy(upstream, dispatch_gate=guarded, cred=cred, registration_id="reg-01")
                    proxy.start()
                    try:
                        status1, _ = self._send_proxy_post(proxy.port, upstream)
                        self.assertEqual(status1, 403)
                        self.assertEqual(upstream.count, 0)
                        self.assertFalse(guarded.verified)
                        self.assertIsInstance(guarded.refusal_error, self.mod.MainDispatchMismatchError)

                        (repo / rel1).write_text("\n".join(seq1_lines) + "\n", encoding="utf-8")
                        status2, _ = self._send_proxy_post(proxy.port, upstream)
                        self.assertEqual(status2, 403)
                        self.assertEqual(upstream.count, 0)
                        after_lines = [
                            ln for ln in seq1_proxy_path.read_text(encoding="utf-8").splitlines() if ln
                        ]
                        self.assertEqual(after_lines, seq1_lines)
                    finally:
                        proxy.close()

                    head_sha = _commit_ledger_markers_on_main(
                        repo, self.dl, (seq2_cfg, seq2_cfg.inflight_log_path)
                    )
                    guarded_ok = self.mod.GuardedDispatchGate(
                        ledger2, repo_root=repo, expected_main_commit=head_sha
                    )
                    proxy_ok = self._make_proxy(upstream, dispatch_gate=guarded_ok, cred=cred, registration_id="reg-01")
                    proxy_ok.start()
                    try:
                        for expected_calls in (1, 2):
                            status, _ = self._send_proxy_post(proxy_ok.port, upstream)
                            self.assertEqual(status, 200)
                            self.assertEqual(upstream.count, expected_calls)
                        self.assertTrue(guarded_ok.verified)
                        self.assertIsNotNone(guarded_ok.verification_report)
                    finally:
                        proxy_ok.close()
                finally:
                    ledger2.close()

                # Interrupted seq==2 resume end-to-end
                resumed_lines = [
                    ln for ln in seq1_proxy_path.read_text(encoding="utf-8").splitlines() if ln
                ]
                self.assertEqual(len(resumed_lines), 3)
                (repo / rel1).write_text("\n".join(resumed_lines) + "\n", encoding="utf-8")
                env = _git_env()
                subprocess.run(["git", "-C", str(repo), "add", rel1], env=env, check=True)
                subprocess.run(
                    ["git", "-C", str(repo), "commit", "-q", "-m", "commit partial seq2"],
                    env=env,
                    check=True,
                )
                resumed_sha = subprocess.run(
                    ["git", "-C", str(repo), "rev-parse", "HEAD"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout.strip()
                subprocess.run(
                    ["git", "-C", str(repo), "update-ref", "refs/remotes/origin/main", resumed_sha],
                    env=env,
                    check=True,
                )
                ledger2_resume = self.dl.HardStopDispatchLedger(seq2_cfg)
                try:
                    g_unrecovered = self.mod.GuardedDispatchGate(
                        ledger2_resume, repo_root=repo, expected_main_commit=resumed_sha
                    )
                    ctx_u = self.mp.PreForwardContext(
                        bound_context=self._make_bound_ctx("reg-01", part="main"),
                        reserve_u=50_000,
                    )
                    d_u = g_unrecovered.before_forward(ctx_u)
                    self.assertFalse(d_u.allowed)
                    self.assertEqual(d_u.http_status, 403)
                    self.assertEqual(d_u.reason, "main_dispatch_unreadable")

                    ledger2_resume.recover()
                    g_resumed = self.mod.GuardedDispatchGate(
                        ledger2_resume, repo_root=repo, expected_main_commit=resumed_sha
                    )
                    proxy_resumed = self._make_proxy(
                        upstream, dispatch_gate=g_resumed, cred=cred, registration_id="reg-01"
                    )
                    proxy_resumed.start()
                    try:
                        st_r, _ = self._send_proxy_post(proxy_resumed.port, upstream)
                        self.assertEqual(st_r, 200)
                        self.assertEqual(upstream.count, 3)
                        self.assertTrue(g_resumed.verified)
                    finally:
                        proxy_resumed.close()
                finally:
                    ledger2_resume.close()
        finally:
            upstream.close()

    def test_zero_byte_prior_on_main_and_symlink_corrupt_fifo_git_symlink_refuse(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            rel = "reports/gate0/reg-01/dispatches.jsonl"

            repo_empty = tmp / "repo-empty"
            sha_empty = _init_repo_with_main_dispatches(repo_empty, rel, [])
            f_empty = tmp / "empty.jsonl"
            f_empty.write_text("", encoding="utf-8")
            rep_e = self.mod.verify_prior_dispatches_against_main(
                repo_root=repo_empty,
                authorization_seq=2,
                targets=[self.mod.DispatchVerificationTarget(rel, f_empty, f_empty, required_on_main=True)],
                expected_main_commit=sha_empty,
            )
            self.assertTrue(rep_e["ok"])
            self.assertEqual(rep_e["checked_prior_lines"], 0)

            repo = tmp / "repo"
            prior_lines = self._three_prior_lines()
            head_sha = _init_repo_with_main_dispatches(repo, rel, prior_lines)

            real_file = tmp / "real.jsonl"
            real_file.write_text("\n".join(prior_lines) + "\n", encoding="utf-8")

            sym_file = tmp / "sym.jsonl"
            sym_file.symlink_to(real_file)
            with self.assertRaises(self.mod.MainDispatchUnreadableError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, sym_file, real_file)],
                    expected_main_commit=head_sha,
                )

            corrupt_proxy = tmp / "corrupt.jsonl"
            corrupt_proxy.write_text(prior_lines[0] + "\n{not-json\n", encoding="utf-8")
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, real_file, corrupt_proxy)],
                    expected_main_commit=head_sha,
                )

            seq3_line = _make_dispatch_row(
                arm_run_id="c" * 32, request_seq=0, authorization_seq=3, settled_usd_micros=10
            )
            repo_interleaved = tmp / "repo-interleaved"
            sha_interleaved = _init_repo_with_main_dispatches(
                repo_interleaved,
                rel,
                [prior_lines[0], seq3_line, prior_lines[1]],
            )
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo_interleaved,
                    authorization_seq=3,
                    targets=[
                        self.mod.DispatchVerificationTarget(
                            rel, repo_interleaved / rel, repo_interleaved / rel
                        )
                    ],
                    expected_main_commit=sha_interleaved,
                )

            with self.assertRaises(ValueError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[
                        self.mod.DispatchVerificationTarget(rel, real_file, real_file),
                        self.mod.DispatchVerificationTarget(rel, real_file, real_file),
                    ],
                    expected_main_commit=head_sha,
                )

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
                            expected_main_commit=head_sha,
                        )

            with self.assertRaises(ValueError):
                self.mod.DispatchVerificationTarget(rel, Path("relative/local.jsonl"), real_file)

            fifo_path = tmp / "fifo.jsonl"
            os.mkfifo(fifo_path)
            with self.assertRaises(self.mod.MainDispatchUnreadableError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, fifo_path, real_file)],
                    expected_main_commit=head_sha,
                )

            sym_rel = "reports/gate0/reg-sym/dispatches.jsonl"
            sym_path = repo / sym_rel
            sym_path.parent.mkdir(parents=True, exist_ok=True)
            sym_path.symlink_to("../reg-01/dispatches.jsonl")
            env = _git_env()
            subprocess.run(["git", "-C", str(repo), "add", sym_rel], env=env, check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "add symlink"], env=env, check=True)
            sym_sha = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", "HEAD"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            subprocess.run(
                ["git", "-C", str(repo), "update-ref", "refs/remotes/origin/main", sym_sha],
                env=env,
                check=True,
            )
            with self.assertRaises(self.mod.MainDispatchUnreadableError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(sym_rel, real_file, real_file)],
                    expected_main_commit=sym_sha,
                )

    def test_loose_object_hash_recomputation_refuses_tampered_blob_tree_commit_and_auth(
        self,
    ) -> None:
        """Recomputing Git object SHA-1 defeats tampered loose blobs, trees, commits, auth files, and corrupt loose files."""
        import zlib

        def _loose_path(repo_dir: Path, oid: str) -> Path:
            return repo_dir / ".git" / "objects" / oid[:2] / oid[2:]

        def _overwrite_loose_object(repo_dir: Path, oid: str, raw_compressed: bytes) -> bytes:
            lp = _loose_path(repo_dir, oid)
            self.assertTrue(lp.is_file(), f"expected loose object {lp}")
            orig = lp.read_bytes()
            lp.chmod(0o644)
            lp.write_bytes(raw_compressed)
            return orig

        def _restore_loose_object(repo_dir: Path, oid: str, orig: bytes) -> None:
            lp = _loose_path(repo_dir, oid)
            if lp.is_symlink():
                lp.unlink()
            lp.write_bytes(orig)

        def _pack_git_obj(obj_type: str, payload: bytes) -> bytes:
            header = f"{obj_type} {len(payload)}\x00".encode("ascii")
            return zlib.compress(header + payload)

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            env = _git_env()
            rel = "reports/gate0/reg-01/dispatches.jsonl"
            auth_rel = "eval/gate0/budget-auth-reg-01-seq1.json"
            prior_lines = self._three_prior_lines()
            full_dispatches = "\n".join(prior_lines) + "\n"
            shorter_dispatches = "\n".join(prior_lines[:2]) + "\n"

            # Build repo with 2 commits so commit 1 has shorter tree (for commit-tamper test) and
            # commit 2 (origin/main) has full 3 rows + authorization JSON.
            auth_doc_1 = {
                "schema": "rsia.budget_authorization.v1",
                "budget_line": "B-01",
                "attempt": 1,
                "registration_id": "reg-01",
                "authorization_seq": 1,
                "limit_usd_micros": 100_000,
                "parts": [
                    {"part": "smoke", "limit_usd_micros": 10_000},
                    {"part": "pilot", "limit_usd_micros": 30_000},
                    {"part": "canary", "limit_usd_micros": 10_000},
                    {"part": "main", "limit_usd_micros": 50_000},
                ],
            }
            repo = tmp / "repo"
            sha_v1 = _init_repo_with_files(
                repo,
                {
                    rel: shorter_dispatches,
                    auth_rel: json.dumps(auth_doc_1, sort_keys=True) + "\n",
                },
            )
            (repo / rel).write_text(full_dispatches, encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", rel], env=env, check=True)
            subprocess.run(
                ["git", "-C", str(repo), "commit", "-q", "-m", "add third dispatch row"],
                env=env,
                check=True,
            )
            sha_v2 = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", "HEAD"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            subprocess.run(
                ["git", "-C", str(repo), "update-ref", "refs/remotes/origin/main", sha_v2],
                env=env,
                check=True,
            )

            proxy_full = tmp / "proxy_full.jsonl"
            proxy_full.write_text(full_dispatches, encoding="utf-8")
            proxy_short = tmp / "proxy_short.jsonl"
            proxy_short.write_text(shorter_dispatches, encoding="utf-8")

            # Baseline passes with intact loose objects.
            ok = self.mod.verify_prior_dispatches_against_main(
                repo_root=repo,
                authorization_seq=3,
                targets=[self.mod.DispatchVerificationTarget(rel, repo / rel, proxy_full)],
                expected_main_commit=sha_v2,
            )
            self.assertTrue(ok["ok"])

            blob_v2 = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", f"{sha_v2}:{rel}"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            blob_v1 = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", f"{sha_v1}:{rel}"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            auth_blob = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", f"{sha_v2}:{auth_rel}"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            leaf_tree_v2 = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", f"{sha_v2}:reports/gate0/reg-01"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            leaf_tree_v1 = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", f"{sha_v1}:reports/gate0/reg-01"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            commit_v1_raw = subprocess.run(
                ["git", "-C", str(repo), "cat-file", "commit", sha_v1],
                env=env,
                capture_output=True,
                check=True,
            ).stdout

            # 1) Probe b9: replace loose dispatch blob with shorter 2-row blob content under same OID.
            (repo / rel).write_text(shorter_dispatches, encoding="utf-8")
            orig_b = _overwrite_loose_object(
                repo, blob_v2, _pack_git_obj("blob", shorter_dispatches.encode("utf-8"))
            )
            try:
                with self.assertRaises(self.mod.MainDispatchMismatchError):
                    self.mod._read_loose_git_object(repo / ".git" / "objects", blob_v2, "blob")
                with self.assertRaises(self.mod.MainDispatchMismatchError):
                    self.mod.verify_prior_dispatches_against_main(
                        repo_root=repo,
                        authorization_seq=3,
                        targets=[self.mod.DispatchVerificationTarget(rel, repo / rel, proxy_short)],
                        expected_main_commit=sha_v2,
                    )
            finally:
                _restore_loose_object(repo, blob_v2, orig_b)
                (repo / rel).write_text(full_dispatches, encoding="utf-8")

            # 2) Copy another valid loose Git blob file (blob_v1) directly onto blob_v2's filename.
            (repo / rel).write_text(shorter_dispatches, encoding="utf-8")
            orig_b2 = _overwrite_loose_object(repo, blob_v2, _loose_path(repo, blob_v1).read_bytes())
            try:
                with self.assertRaises(self.mod.MainDispatchMismatchError):
                    self.mod.verify_prior_dispatches_against_main(
                        repo_root=repo,
                        authorization_seq=3,
                        targets=[self.mod.DispatchVerificationTarget(rel, repo / rel, proxy_short)],
                        expected_main_commit=sha_v2,
                    )
            finally:
                _restore_loose_object(repo, blob_v2, orig_b2)
                (repo / rel).write_text(full_dispatches, encoding="utf-8")

            # 3) Tamper loose authorization JSON blob to inflate limit_usd_micros 100x ->
            #    GuardedDispatchGate.before_forward MUST refuse (403 main_dispatch_mismatch, 0 outbound).
            forged_auth = dict(auth_doc_1)
            forged_auth["limit_usd_micros"] = 10_000_000
            forged_auth["parts"] = [
                {"part": "smoke", "limit_usd_micros": 1_000_000},
                {"part": "pilot", "limit_usd_micros": 3_000_000},
                {"part": "canary", "limit_usd_micros": 1_000_000},
                {"part": "main", "limit_usd_micros": 5_000_000},
            ]
            ledger_root_3 = tmp / "ledger3"
            ldir_3 = ledger_root_3 / "reports" / "gate0" / "reg-01"
            cfg_forged = self.dl.HardStopConfig(
                ledger_root=ledger_root_3,
                budget_line="B-01",
                authorization_seq=1,
                registration_id="reg-01",
                dispatches_path=ldir_3 / "dispatches.jsonl",
                inflight_log_path=ldir_3 / "inflight.jsonl",
                limit_total_usd_micros=10_000_000,
                part_limits_usd_micros={
                    "smoke": 1_000_000,
                    "pilot": 3_000_000,
                    "canary": 1_000_000,
                    "main": 5_000_000,
                },
            )
            # Prepare matching seq=1 repo where dispatches.jsonl has 0 rows so only auth blob tamper could pass!
            repo_auth = tmp / "repo_auth"
            sha_auth = _init_repo_with_files(
                repo_auth, {auth_rel: json.dumps(auth_doc_1, sort_keys=True) + "\n"}
            )
            auth_oid_ra = subprocess.run(
                ["git", "-C", str(repo_auth), "rev-parse", f"{sha_auth}:{auth_rel}"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            ledger3 = self.dl.HardStopDispatchLedger.initialize_new(cfg_forged)
            self.addCleanup(ledger3.close)
            gate3 = self.mod.GuardedDispatchGate(
                ledger3, repo_root=repo_auth, expected_main_commit=sha_auth
            )
            orig_a = _overwrite_loose_object(
                repo_auth,
                auth_oid_ra,
                _pack_git_obj("blob", (json.dumps(forged_auth, sort_keys=True) + "\n").encode("utf-8")),
            )
            try:
                bound3 = self.mp.BoundDispatchContext(
                    budget_line="B-01",
                    registration_id="reg-01",
                    preimage=self.mp.ArmRunPreimage(
                        registration_id="reg-01",
                        cluster_id="c-01",
                        arm="mem_min",
                        candidate_id=None,
                        run_index=0,
                        attempt_no=0,
                    ),
                    part="main",
                    attempt_no=0,
                    c_cap_usd_micros=500_000,
                )
                dec3 = gate3.before_forward(
                    self.mp.PreForwardContext(bound_context=bound3, reserve_u=1_000)
                )
                self.assertFalse(dec3.allowed)
                self.assertEqual(dec3.http_status, 403)
                self.assertEqual(dec3.reason, "main_dispatch_mismatch")
                self.assertIsInstance(gate3.refusal_error, self.mod.MainDispatchMismatchError)
            finally:
                _restore_loose_object(repo_auth, auth_oid_ra, orig_a)

            # 4) Tamper loose subtree object (leaf_tree_v2 replaced with leaf_tree_v1 bytes):
            #    the pointed-to blob_v1 has a valid blob hash, ONLY the loose tree object mismatches its OID!
            (repo / rel).write_text(shorter_dispatches, encoding="utf-8")
            orig_t = _overwrite_loose_object(
                repo, leaf_tree_v2, _loose_path(repo, leaf_tree_v1).read_bytes()
            )
            try:
                with self.assertRaises(self.mod.MainDispatchMismatchError):
                    self.mod.verify_prior_dispatches_against_main(
                        repo_root=repo,
                        authorization_seq=3,
                        targets=[self.mod.DispatchVerificationTarget(rel, repo / rel, proxy_short)],
                        expected_main_commit=sha_v2,
                    )
            finally:
                _restore_loose_object(repo, leaf_tree_v2, orig_t)
                (repo / rel).write_text(full_dispatches, encoding="utf-8")

            # 5) Tamper loose commit object (sha_v2 replaced with commit_v1 payload):
            #    all trees and blobs under commit_v1 are valid, ONLY the commit loose object mismatches sha_v2!
            (repo / rel).write_text(shorter_dispatches, encoding="utf-8")
            orig_c = _overwrite_loose_object(
                repo, sha_v2, _pack_git_obj("commit", commit_v1_raw)
            )
            try:
                with self.assertRaises(self.mod.MainDispatchVerifyError):
                    self.mod.verify_prior_dispatches_against_main(
                        repo_root=repo,
                        authorization_seq=3,
                        targets=[self.mod.DispatchVerificationTarget(rel, repo / rel, proxy_short)],
                        expected_main_commit=sha_v2,
                    )
                # Also verify our own commit-object SHA-1 recomputation directly (independent of git rev-parse).
                with self.assertRaises(self.mod.MainDispatchMismatchError):
                    self.mod._extract_verified_root_tree(
                        repo, (repo / ".git" / "objects",), sha_v2, {}
                    )
            finally:
                _restore_loose_object(repo, sha_v2, orig_c)
                (repo / rel).write_text(full_dispatches, encoding="utf-8")

            # 5b) Tamper loose eval/gate0 subtree object to hide a successor seq=2 authorization file:
            #     all blobs under the forged tree are valid, ONLY the loose subtree mismatches its OID!
            auth_doc_2 = dict(auth_doc_1)
            auth_doc_2["registration_id"] = "reg-02"
            auth_doc_2["authorization_seq"] = 2
            auth_rel_2 = "eval/gate0/budget-auth-reg-02-seq2.json"
            repo_succ = tmp / "repo_succ"
            sha_only_1 = _init_repo_with_files(
                repo_succ, {auth_rel: json.dumps(auth_doc_1, sort_keys=True) + "\n"}
            )
            (repo_succ / auth_rel_2).write_text(
                json.dumps(auth_doc_2, sort_keys=True) + "\n", encoding="utf-8"
            )
            subprocess.run(["git", "-C", str(repo_succ), "add", auth_rel_2], env=env, check=True)
            subprocess.run(
                ["git", "-C", str(repo_succ), "commit", "-q", "-m", "add seq2 successor"],
                env=env,
                check=True,
            )
            sha_with_2 = subprocess.run(
                ["git", "-C", str(repo_succ), "rev-parse", "HEAD"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            subprocess.run(
                ["git", "-C", str(repo_succ), "update-ref", "refs/remotes/origin/main", sha_with_2],
                env=env,
                check=True,
            )
            gate0_tree_1 = subprocess.run(
                ["git", "-C", str(repo_succ), "rev-parse", f"{sha_only_1}:eval/gate0"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            gate0_tree_2 = subprocess.run(
                ["git", "-C", str(repo_succ), "rev-parse", f"{sha_with_2}:eval/gate0"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            ledger_root_5b = tmp / "ledger5b"
            ldir_5b = ledger_root_5b / "reports" / "gate0" / "reg-01"
            cfg_5b = self.dl.HardStopConfig(
                ledger_root=ledger_root_5b,
                budget_line="B-01",
                authorization_seq=1,
                registration_id="reg-01",
                dispatches_path=ldir_5b / "dispatches.jsonl",
                inflight_log_path=ldir_5b / "inflight.jsonl",
                limit_total_usd_micros=100_000,
                part_limits_usd_micros={
                    "smoke": 10_000,
                    "pilot": 30_000,
                    "canary": 10_000,
                    "main": 50_000,
                },
            )
            ledger5b = self.dl.HardStopDispatchLedger.initialize_new(cfg_5b)
            self.addCleanup(ledger5b.close)
            gate5b = self.mod.GuardedDispatchGate(
                ledger5b, repo_root=repo_succ, expected_main_commit=sha_with_2
            )
            orig_gt = _overwrite_loose_object(
                repo_succ, gate0_tree_2, _loose_path(repo_succ, gate0_tree_1).read_bytes()
            )
            try:
                dec5b = gate5b.before_forward(
                    self.mp.PreForwardContext(bound_context=bound3, reserve_u=1_000)
                )
                self.assertFalse(dec5b.allowed)
                self.assertEqual(dec5b.http_status, 403)
                self.assertEqual(dec5b.reason, "main_dispatch_mismatch")
                self.assertIsInstance(gate5b.refusal_error, self.mod.MainDispatchMismatchError)
            finally:
                _restore_loose_object(repo_succ, gate0_tree_2, orig_gt)

            # 6) Corrupt zlib, trailing junk after zlib stream, symlinked loose object file,
            #    and symlinked fanout directory MUST refuse!
            orig_corrupt = _overwrite_loose_object(repo, blob_v2, b"not-valid-zlib")
            try:
                with self.assertRaises(self.mod.MainDispatchVerifyError):
                    self.mod.verify_prior_dispatches_against_main(
                        repo_root=repo,
                        authorization_seq=3,
                        targets=[self.mod.DispatchVerificationTarget(rel, repo / rel, proxy_full)],
                        expected_main_commit=sha_v2,
                    )
            finally:
                _restore_loose_object(repo, blob_v2, orig_corrupt)

            orig_trail = _overwrite_loose_object(repo, blob_v2, orig_corrupt + b"TRAILING")
            try:
                with self.assertRaises(self.mod.MainDispatchVerifyError):
                    self.mod.verify_prior_dispatches_against_main(
                        repo_root=repo,
                        authorization_seq=3,
                        targets=[self.mod.DispatchVerificationTarget(rel, repo / rel, proxy_full)],
                        expected_main_commit=sha_v2,
                    )
            finally:
                _restore_loose_object(repo, blob_v2, orig_trail)

            lp_blob = _loose_path(repo, blob_v2)
            orig_sym = lp_blob.read_bytes()
            external_copy = tmp / "ext_loose_blob"
            external_copy.write_bytes(orig_sym)
            lp_blob.unlink()
            lp_blob.symlink_to(external_copy)
            try:
                with self.assertRaises(self.mod.MainDispatchUnreadableError):
                    self.mod.verify_prior_dispatches_against_main(
                        repo_root=repo,
                        authorization_seq=3,
                        targets=[self.mod.DispatchVerificationTarget(rel, repo / rel, proxy_full)],
                        expected_main_commit=sha_v2,
                    )
            finally:
                _restore_loose_object(repo, blob_v2, orig_sym)

            fanout_dir = lp_blob.parent
            fanout_backup = tmp / "fanout_backup"
            fanout_dir.rename(fanout_backup)
            fanout_dir.symlink_to(fanout_backup)
            try:
                with self.assertRaises(self.mod.MainDispatchUnreadableError):
                    self.mod.verify_prior_dispatches_against_main(
                        repo_root=repo,
                        authorization_seq=3,
                        targets=[self.mod.DispatchVerificationTarget(rel, repo / rel, proxy_full)],
                        expected_main_commit=sha_v2,
                    )
            finally:
                fanout_dir.unlink()
                fanout_backup.rename(fanout_dir)

    def test_packed_objects_verified_and_shadowed_tampered_loose_object_refused(self) -> None:
        """Packed repos pass hash verification; tampered loose shadow, tampered cat-file output, and worktree tamper refuse."""
        import zlib

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            env = _git_env()
            rel = "reports/gate0/reg-01/dispatches.jsonl"
            auth_rel = "eval/gate0/budget-auth-reg-01-seq1.json"
            prior_lines = self._three_prior_lines()
            full_dispatches = "\n".join(prior_lines) + "\n"
            shorter_dispatches = "\n".join(prior_lines[:2]) + "\n"
            auth_doc = {
                "schema": "rsia.budget_authorization.v1",
                "budget_line": "B-01",
                "attempt": 1,
                "registration_id": "reg-01",
                "authorization_seq": 1,
                "limit_usd_micros": 100_000,
                "parts": [
                    {"part": "smoke", "limit_usd_micros": 10_000},
                    {"part": "pilot", "limit_usd_micros": 30_000},
                    {"part": "canary", "limit_usd_micros": 10_000},
                    {"part": "main", "limit_usd_micros": 50_000},
                ],
            }
            repo = tmp / "repo_packed"
            head_sha = _init_repo_with_files(
                repo,
                {
                    rel: full_dispatches,
                    auth_rel: json.dumps(auth_doc, sort_keys=True) + "\n",
                },
            )
            blob_oid = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", f"{head_sha}:{rel}"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()

            # Pack all objects and prune loose files so ZERO loose objects remain!
            subprocess.run(["git", "-C", str(repo), "gc", "--aggressive", "--prune=now"], env=env, check=True)
            loose_files = [
                p
                for d in (repo / ".git" / "objects").iterdir()
                if d.is_dir() and len(d.name) == 2 and all(c in "0123456789abcdef" for c in d.name)
                for p in d.iterdir()
            ]
            self.assertEqual(loose_files, [], "expected zero loose objects after git gc --prune=now")

            proxy_file = tmp / "proxy.jsonl"
            proxy_file.write_text(full_dispatches, encoding="utf-8")

            # 1) Packed repo passes both dispatch verification and series authorization verification!
            ok = self.mod.verify_prior_dispatches_against_main(
                repo_root=repo,
                authorization_seq=3,
                targets=[self.mod.DispatchVerificationTarget(rel, repo / rel, proxy_file)],
                expected_main_commit=head_sha,
            )
            self.assertTrue(ok["ok"])

            # 2) Tampered loose object planted alongside valid packfile (both when local & proxy
            #    match the valid packfile -- isolating direct loose verification -- and when local &
            #    proxy match the tampered 2-row content) MUST BE REFUSED!
            proxy_short = tmp / "proxy_short.jsonl"
            proxy_short.write_text(shorter_dispatches, encoding="utf-8")
            shadow_dir = repo / ".git" / "objects" / blob_oid[:2]
            shadow_dir.mkdir(parents=True, exist_ok=True)
            shadow_file = shadow_dir / blob_oid[2:]
            fake_payload = shorter_dispatches.encode("utf-8")
            shadow_file.write_bytes(
                zlib.compress(f"blob {len(fake_payload)}\x00".encode("ascii") + fake_payload)
            )
            try:
                with self.assertRaises(self.mod.MainDispatchMismatchError):
                    self.mod.verify_prior_dispatches_against_main(
                        repo_root=repo,
                        authorization_seq=3,
                        targets=[self.mod.DispatchVerificationTarget(rel, repo / rel, proxy_file)],
                        expected_main_commit=head_sha,
                    )
                (repo / rel).write_text(shorter_dispatches, encoding="utf-8")
                with self.assertRaises(self.mod.MainDispatchMismatchError):
                    self.mod.verify_prior_dispatches_against_main(
                        repo_root=repo,
                        authorization_seq=3,
                        targets=[self.mod.DispatchVerificationTarget(rel, repo / rel, proxy_short)],
                        expected_main_commit=head_sha,
                    )
            finally:
                shadow_file.unlink()
                (repo / rel).write_text(full_dispatches, encoding="utf-8")

            # 3) Tampered cat-file stdout on a packed object (with local & proxy matching the tampered
            #    2-row content so ONLY SHA-1 recomputation rejects!) MUST BE REFUSED!
            real_git = self.mod._run_git_readonly

            def _tamper_cat_file(repo_root: Path, args: Any, *, text: bool = False) -> Any:
                res = real_git(repo_root, args, text=text)
                if len(args) >= 3 and args[0] == "cat-file" and args[1] == "blob" and args[2] == blob_oid:
                    return subprocess.CompletedProcess(
                        args=res.args,
                        returncode=0,
                        stdout=shorter_dispatches.encode("utf-8"),
                        stderr=b"",
                    )
                return res

            (repo / rel).write_text(shorter_dispatches, encoding="utf-8")
            try:
                with mock.patch.object(self.mod, "_run_git_readonly", side_effect=_tamper_cat_file):
                    with self.assertRaises(self.mod.MainDispatchMismatchError):
                        self.mod.verify_prior_dispatches_against_main(
                            repo_root=repo,
                            authorization_seq=3,
                            targets=[
                                self.mod.DispatchVerificationTarget(rel, repo / rel, proxy_short)
                            ],
                            expected_main_commit=head_sha,
                        )
            finally:
                (repo / rel).write_text(full_dispatches, encoding="utf-8")

            # 4) Linked worktree passes when intact and catches tampered loose object in common_dir!
            wt = tmp / "wt"
            subprocess.run(
                ["git", "-C", str(repo), "worktree", "add", "-q", "-b", "wt-packed", str(wt)],
                env=env,
                check=True,
            )
            ok_wt = self.mod.verify_prior_dispatches_against_main(
                repo_root=wt,
                authorization_seq=3,
                targets=[self.mod.DispatchVerificationTarget(rel, wt / rel, proxy_file)],
                expected_main_commit=head_sha,
            )
            self.assertTrue(ok_wt["ok"])
            (wt / rel).write_text(shorter_dispatches, encoding="utf-8")
            shadow_file.write_bytes(
                zlib.compress(f"blob {len(fake_payload)}\x00".encode("ascii") + fake_payload)
            )
            try:
                with self.assertRaises(self.mod.MainDispatchMismatchError):
                    self.mod.verify_prior_dispatches_against_main(
                        repo_root=wt,
                        authorization_seq=3,
                        targets=[self.mod.DispatchVerificationTarget(rel, wt / rel, proxy_short)],
                        expected_main_commit=head_sha,
                    )
            finally:
                shadow_file.unlink()
                (wt / rel).write_text(full_dispatches, encoding="utf-8")

    def test_packed_size_cap_compression_bomb_and_hash_crosscheck_negatives(self) -> None:
        """Verifies packed size cap, 65 MiB compression bomb, sha1 format, header/eof/dup-tree/ls-tree guards."""
        import hashlib
        import zlib

        env = _git_env()
        rel = "reports/gate0/reg-cap/dispatches.jsonl"
        auth_rel = "eval/gate0/budget-auth-reg-cap-seq1.json"
        dispatches = "\n".join(self._three_prior_lines()) + "\n"
        auth_doc = {
            "schema": "rsia.budget_authorization.v1",
            "budget_line": "B-01",
            "attempt": 1,
            "registration_id": "reg-cap",
            "authorization_seq": 1,
            "limit_usd_micros": 100_000,
            "parts": [
                {"part": "smoke", "limit_usd_micros": 10_000},
                {"part": "pilot", "limit_usd_micros": 30_000},
                {"part": "canary", "limit_usd_micros": 10_000},
                {"part": "main", "limit_usd_micros": 50_000},
            ],
        }
        auth_bytes = (json.dumps(auth_doc, sort_keys=True) + "\n").encode("utf-8")

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()

            # 1) Non-sha1 repository (sha256 object format) MUST be refused fail-closed.
            sha256_repo = tmp / "repo_sha256"
            subprocess.run(
                ["git", "init", "--object-format=sha256", "-q", str(sha256_repo)],
                env=env,
                check=True,
            )
            with self.assertRaisesRegex(self.mod.MainDispatchUnreadableError, "sha1"):
                self.mod._verify_git_repo_integrity(sha256_repo)

            # Build a normal sha1 repo and verify loose-object negative cases before packing.
            repo = tmp / "repo_main"
            head_sha = _init_repo_with_files(
                repo,
                {
                    rel: dispatches,
                    auth_rel: auth_bytes.decode("utf-8"),
                },
            )
            objects_dir = (repo / ".git" / "objects").resolve()
            blob_oid = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", f"{head_sha}:{rel}"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            auth_oid = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", f"{head_sha}:{auth_rel}"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()

            # 2) Loose object type mismatch (valid SHA-1 blob queried as tree) -> MismatchError.
            with self.assertRaisesRegex(self.mod.MainDispatchMismatchError, "type mismatch"):
                self.mod._read_loose_git_object(objects_dir, blob_oid, "tree")

            # 3) Loose object size header mismatch & leading-zero size (with matching SHA-1!) -> MismatchError.
            for bad_raw in (b"blob 999\x00hello", b"blob 05\x00hello"):
                bad_oid = hashlib.sha1(bad_raw).hexdigest()
                bad_path = objects_dir / bad_oid[:2] / bad_oid[2:]
                bad_path.parent.mkdir(parents=True, exist_ok=True)
                bad_path.write_bytes(zlib.compress(bad_raw))
                try:
                    with self.assertRaisesRegex(
                        self.mod.MainDispatchMismatchError, "size header mismatch"
                    ):
                        self.mod._read_loose_git_object(objects_dir, bad_oid, "blob")
                finally:
                    bad_path.unlink()

            # 4) Truncated zlib stream (missing Adler-32 trailer -> dobj.eof is False, bytes/hash valid) -> MismatchError.
            eof_raw = b"blob 5\x00hello"
            eof_oid = hashlib.sha1(eof_raw).hexdigest()
            eof_path = objects_dir / eof_oid[:2] / eof_oid[2:]
            eof_path.parent.mkdir(parents=True, exist_ok=True)
            eof_path.write_bytes(zlib.compress(eof_raw)[:-4])
            try:
                with self.assertRaisesRegex(
                    self.mod.MainDispatchMismatchError, "incomplete or trailing"
                ):
                    self.mod._read_loose_git_object(objects_dir, eof_oid, "blob")
            finally:
                eof_path.unlink()

            # 5) Real 65 MiB compression bomb (~66 KB on disk) against real unpatched 64 MiB limit -> UnreadableError.
            bomb_payload_len = 65 * 1024 * 1024
            bomb_raw = f"blob {bomb_payload_len}\x00".encode("ascii") + (b"\x00" * bomb_payload_len)
            bomb_oid = hashlib.sha1(bomb_raw).hexdigest()
            bomb_compressed = zlib.compress(bomb_raw)
            self.assertLess(len(bomb_compressed), 256 * 1024)
            bomb_path = objects_dir / bomb_oid[:2] / bomb_oid[2:]
            bomb_path.parent.mkdir(parents=True, exist_ok=True)
            bomb_path.write_bytes(bomb_compressed)
            try:
                with self.assertRaisesRegex(
                    self.mod.MainDispatchUnreadableError, "exceeds size limit"
                ):
                    self.mod._read_loose_git_object(objects_dir, bomb_oid, "blob")
            finally:
                bomb_path.unlink()

            # 6) Loose store vs cat-file divergence -> MismatchError.
            with mock.patch.object(
                self.mod, "_read_loose_git_object", return_value=b"divergent-loose-bytes"
            ):
                with self.assertRaisesRegex(
                    self.mod.MainDispatchMismatchError, "diverges between loose store and cat-file"
                ):
                    self.mod._read_verified_git_object(repo, (objects_dir,), "blob", blob_oid)

            # 7) Duplicate git tree entry name -> MismatchError.
            dup_oid_bytes = bytes.fromhex(blob_oid)
            dup_tree = b"100644 dup.json\x00" + dup_oid_bytes + b"100644 dup.json\x00" + dup_oid_bytes
            with self.assertRaisesRegex(
                self.mod.MainDispatchMismatchError, "duplicate git tree entry name"
            ):
                self.mod._parse_git_tree_entries(dup_tree)

            # 8) ls-tree cross-check 1: ls-tree omits entry present in verified Merkle tree -> MismatchError.
            real_git = self.mod._run_git_readonly

            def _omit_blob_ls_tree(repo_root: Path, args: Any, *, text: bool = False) -> Any:
                if args and args[0] == "ls-tree" and rel in args:
                    return subprocess.CompletedProcess(args=args, returncode=0, stdout=b"", stderr=b"")
                return real_git(repo_root, args, text=text)

            with mock.patch.object(self.mod, "_run_git_readonly", side_effect=_omit_blob_ls_tree):
                with self.assertRaisesRegex(
                    self.mod.MainDispatchMismatchError, "omitted entry"
                ):
                    self.mod._read_blob_from_main(repo, head_sha, rel, required=True)

            # 9) ls-tree cross-check 2: ls-tree reports wrong OID vs verified Merkle tree -> MismatchError.
            def _wrong_oid_ls_tree(repo_root: Path, args: Any, *, text: bool = False) -> Any:
                if args and args[0] == "ls-tree" and rel in args:
                    fake = f"100644 blob {auth_oid}\t{rel}\x00".encode("utf-8")
                    return subprocess.CompletedProcess(args=args, returncode=0, stdout=fake, stderr=b"")
                return real_git(repo_root, args, text=text)

            with mock.patch.object(self.mod, "_run_git_readonly", side_effect=_wrong_oid_ls_tree):
                with self.assertRaisesRegex(
                    self.mod.MainDispatchMismatchError, "diverges from hash-verified tree"
                ):
                    self.mod._read_blob_from_main(repo, head_sha, rel, required=True)

            # 10) ls-tree cross-check 3: ls-tree -r authorization listing omits verified auth leaf -> MismatchError.
            def _omit_auth_ls_tree(repo_root: Path, args: Any, *, text: bool = False) -> Any:
                if len(args) >= 2 and args[0] == "ls-tree" and args[1] == "-r":
                    return subprocess.CompletedProcess(args=args, returncode=0, stdout=b"", stderr=b"")
                return real_git(repo_root, args, text=text)

            with mock.patch.object(self.mod, "_run_git_readonly", side_effect=_omit_auth_ls_tree):
                with self.assertRaisesRegex(
                    self.mod.MainDispatchMismatchError, "diverges from hash-verified Git tree"
                ):
                    self.mod._read_and_parse_main_authorizations(repo, head_sha)

            # 11) Packed object size cap: pack repo (0 loose objects), cap MAX_GIT_OBJECT_BYTES below blob size ->
            #     cat-file -s rejects BEFORE spawning cat-file blob!
            subprocess.run(
                ["git", "-C", str(repo), "gc", "-q", "--aggressive", "--prune=now"],
                env=env,
                check=True,
            )
            loose_after_gc = [
                p
                for d in objects_dir.iterdir()
                if d.is_dir() and len(d.name) == 2 and all(c in "0123456789abcdef" for c in d.name)
                for p in d.iterdir()
            ]
            self.assertEqual(loose_after_gc, [])
            cat_blob_calls = [0]

            def _spy_cat_blob(repo_root: Path, args: Any, *, text: bool = False) -> Any:
                if len(args) >= 2 and args[0] == "cat-file" and args[1] == "blob":
                    cat_blob_calls[0] += 1
                return real_git(repo_root, args, text=text)

            with mock.patch.object(self.mod, "MAX_GIT_OBJECT_BYTES", 32):
                with mock.patch.object(self.mod, "_run_git_readonly", side_effect=_spy_cat_blob):
                    with self.assertRaisesRegex(
                        self.mod.MainDispatchUnreadableError, "exceeds size limit"
                    ):
                        self.mod._read_verified_git_object(repo, (objects_dir,), "blob", blob_oid)
            self.assertEqual(
                cat_blob_calls[0], 0, "cat-file -s cap must reject before reading packed blob"
            )

            # 12) Streaming cap defense-in-depth: even if `git cat-file -s` lies with a small size,
            #     bounded Popen stdout reader aborts mid-stream (calling proc.kill) and refuses!
            def _lying_size_git(repo_root: Path, args: Any, *, text: bool = False) -> Any:
                if len(args) >= 3 and args[0] == "cat-file" and args[1] == "-s":
                    return subprocess.CompletedProcess(args=args, returncode=0, stdout="10\n", stderr="")
                return real_git(repo_root, args, text=text)

            orig_popen = self.mod.subprocess.Popen
            kill_calls = [0]

            class _SpyPopen(orig_popen):
                def kill(self) -> None:
                    kill_calls[0] += 1
                    super().kill()

            with mock.patch.object(self.mod, "MAX_GIT_OBJECT_BYTES", 32):
                with mock.patch.object(self.mod.subprocess, "Popen", _SpyPopen):
                    with mock.patch.object(self.mod, "_run_git_readonly", side_effect=_lying_size_git):
                        with self.assertRaisesRegex(
                            self.mod.MainDispatchUnreadableError, "exceeds size limit"
                        ):
                            self.mod._read_verified_git_object(repo, (objects_dir,), "blob", blob_oid)
            self.assertGreaterEqual(
                kill_calls[0], 1, "bounded streaming reader must kill oversized git cat-file process"
            )

    def test_streaming_cat_file_enforces_wall_clock_timeout(self) -> None:
        """Streaming git cat-file enforces cumulative 30s timeout across stall, slow-drip, and post-EOF hang."""
        import sys
        import time

        self.assertEqual(getattr(self.mod, "_GIT_COMMAND_TIMEOUT_SECS", None), 30.0)
        orig_popen = self.mod.subprocess.Popen
        scripts = (
            ("silent_stall", "import time; time.sleep(10)"),
            (
                "slow_drip",
                "import sys, time\n"
                "for _ in range(200):\n"
                "    sys.stdout.buffer.write(b'x')\n"
                "    sys.stdout.buffer.flush()\n"
                "    time.sleep(0.05)\n",
            ),
            (
                "post_eof_hang",
                "import os, time\n"
                "os.close(1)\n"
                "os.close(2)\n"
                "time.sleep(10)\n",
            ),
        )

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td).resolve()
            for label, py_code in scripts:
                kill_calls = [0]

                class _StallingPopen(orig_popen):
                    def __init__(self, _cmd: Any, **kwargs: Any) -> None:
                        super().__init__(
                            [sys.executable, "-c", py_code],
                            stdout=kwargs.get("stdout"),
                            stderr=kwargs.get("stderr"),
                        )

                    def kill(self) -> None:
                        kill_calls[0] += 1
                        super().kill()

                t0 = time.monotonic()
                with mock.patch.object(self.mod, "_GIT_COMMAND_TIMEOUT_SECS", 0.25):
                    with mock.patch.object(self.mod.subprocess, "Popen", _StallingPopen):
                        with self.assertRaisesRegex(
                            self.mod.MainDispatchUnreadableError,
                            "timed out",
                            msg=f"{label}: expected timeout error",
                        ):
                            self.mod._run_git_readonly(
                                repo, ("cat-file", "blob", "a" * 40), text=False
                            )
                elapsed = time.monotonic() - t0
                self.assertLess(
                    elapsed,
                    3.0,
                    f"{label}: streaming cat-file did not enforce timeout ({elapsed:.2f}s)",
                )
                self.assertGreaterEqual(
                    kill_calls[0],
                    1,
                    f"{label}: timed-out git cat-file subprocess must be killed",
                )

            # Continuous-ready pipe past cumulative deadline (loop must kill and abort before reading).
            ready_kills = [0]

            class _ReadyPipePopen(orig_popen):
                def __init__(self, _cmd: Any, **kwargs: Any) -> None:
                    super().__init__(
                        [
                            sys.executable,
                            "-c",
                            "import sys; sys.stdout.buffer.write(b'a' * 16384); sys.stdout.buffer.flush()",
                        ],
                        stdout=kwargs.get("stdout"),
                        stderr=kwargs.get("stderr"),
                    )
                    # Wait for child to finish writing so kernel pipe buffer is 100% readable before read.
                    self.wait(timeout=5.0)

                def kill(self) -> None:
                    ready_kills[0] += 1
                    super().kill()

            ticks = iter([100.0, 101.0, 102.0, 103.0])
            with mock.patch.object(self.mod, "_GIT_COMMAND_TIMEOUT_SECS", 0.5):
                with mock.patch.object(self.mod.time, "monotonic", side_effect=lambda: next(ticks, 200.0)):
                    with mock.patch.object(self.mod.subprocess, "Popen", _ReadyPipePopen):
                        with self.assertRaisesRegex(
                            self.mod.MainDispatchUnreadableError,
                            "timed out",
                            msg="continuous_ready_past_deadline: expected cumulative timeout",
                        ):
                            self.mod._run_git_readonly(
                                repo, ("cat-file", "blob", "a" * 40), text=False
                            )
            self.assertGreaterEqual(
                ready_kills[0], 1, "loop deadline check must kill before draining stdout"
            )

    def test_streaming_cat_file_finally_kills_subprocess_on_interrupt(self) -> None:
        """If interrupted mid-read, streaming git cat-file finally MUST kill and reap the live subprocess."""
        import sys

        orig_popen = self.mod.subprocess.Popen
        spawned: list[Any] = []
        kill_calls = [0]

        class _InterruptOnReadStream:
            def __init__(self, inner: Any) -> None:
                self._inner = inner

            def read(self, _n: int = -1) -> bytes:
                raise KeyboardInterrupt("simulated interrupt mid-read")

            def close(self) -> None:
                self._inner.close()

        class _TrackedStallingPopen(orig_popen):
            def __init__(self, _cmd: Any, **kwargs: Any) -> None:
                super().__init__(
                    [sys.executable, "-c", "import time; time.sleep(10)"],
                    stdout=kwargs.get("stdout"),
                    stderr=kwargs.get("stderr"),
                )
                assert self.stdout is not None
                self.stdout = _InterruptOnReadStream(self.stdout)  # type: ignore[assignment]
                spawned.append(self)

            def kill(self) -> None:
                kill_calls[0] += 1
                super().kill()

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td).resolve()
            try:
                with mock.patch.object(self.mod.subprocess, "Popen", _TrackedStallingPopen):
                    with self.assertRaises(KeyboardInterrupt):
                        self.mod._run_git_readonly(
                            repo, ("cat-file", "blob", "a" * 40), text=False
                        )
                self.assertEqual(len(spawned), 1)
                self.assertGreaterEqual(
                    kill_calls[0],
                    1,
                    "finally block must kill live subprocess after non-timeout interrupt",
                )
                self.assertIsNotNone(
                    spawned[0].poll(),
                    "finally block must kill and reap subprocess before returning",
                )
            finally:
                for p in spawned:
                    if p.poll() is None:
                        p.kill()
                        p.wait(timeout=5)

    def test_ledger_instance_id_on_main_enforced_and_rejects_missing_mismatch_reinit_symlink_and_prior_parts(
        self,
    ) -> None:
        """Layer 2: GuardedDispatchGate enforces WAL ledger_instance_id == main ledger-init.json and prior part_names == main."""
        mp = self.mp
        dl = self.dl

        def _make_marker_json(
            cfg: Any,
            *,
            instance_id: str,
            auth_seq: int | None = None,
            limit_digest: str | None = None,
            budget_line: str | None = None,
            registration_id: Any = ...,
            extra_key: dict[str, Any] | None = None,
        ) -> str:
            doc: dict[str, Any] = {
                "schema": "rsia.ledger_init.v1",
                "budget_line": cfg.budget_line if budget_line is None else budget_line,
                "registration_id": cfg.registration_id if registration_id is ... else registration_id,
                "authorization_seq": cfg.authorization_seq if auth_seq is None else auth_seq,
                "limit_digest": dl._compute_limit_digest(cfg) if limit_digest is None else limit_digest,
                "ledger_instance_id": instance_id,
                "created_at_utc": "2027-01-01T00:00:00Z",
            }
            if extra_key:
                doc.update(extra_key)
            return json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n"

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            lroot = tmp / "ledgers"
            ldir1 = lroot / "reports" / "gate0" / "g0-inst-1"
            cfg1 = dl.HardStopConfig(
                budget_line="B-01",
                registration_id="g0-inst-1",
                authorization_seq=1,
                limit_total_usd_micros=10_000_000,
                part_limits_usd_micros={"smoke": 1_000_000, "main": 9_000_000},
                dispatches_path=ldir1 / "dispatches.jsonl",
                inflight_log_path=ldir1 / "inflight.jsonl",
                ledger_root=lroot,
            )
            ld1 = dl.HardStopDispatchLedger.initialize_new(cfg1)
            self.addCleanup(ld1.close)
            inst1 = ld1.ledger_instance_id
            self.assertIsNotNone(inst1)
            assert isinstance(inst1, str)
            self.assertEqual(len(inst1), 64)
            self.assertTrue(dl.is_valid_ledger_instance_id(inst1))

            # Second fresh ledger gets a distinct random ledger_instance_id.
            ldir1b = lroot / "reports" / "gate0" / "g0-inst-1b"
            cfg1b = dl.HardStopConfig(
                budget_line="B-01",
                registration_id="g0-inst-1b",
                authorization_seq=1,
                limit_total_usd_micros=10_000_000,
                part_limits_usd_micros={"smoke": 1_000_000, "main": 9_000_000},
                dispatches_path=ldir1b / "dispatches.jsonl",
                inflight_log_path=ldir1b / "inflight.jsonl",
                ledger_root=lroot,
            )
            with dl.HardStopDispatchLedger.initialize_new(cfg1b) as ld1b:
                self.assertNotEqual(ld1b.ledger_instance_id, inst1)

            auth1_rel = _auth_rel_path(budget_line="B-01", registration_id="g0-inst-1", authorization_seq=1)
            auth1_json = _make_auth_json(
                budget_line="B-01",
                registration_id="g0-inst-1",
                attempt=1,
                authorization_seq=1,
                limit_usd_micros=10_000_000,
                part_limits={"smoke": 1_000_000, "main": 9_000_000},
            )
            marker1_rel = "reports/gate0/g0-inst-1/ledger-init.json"
            ctx1 = mp.PreForwardContext(
                bound_context=mp.BoundDispatchContext(
                    budget_line="B-01",
                    registration_id="g0-inst-1",
                    preimage=mp.ArmRunPreimage("g0-inst-1", "c1", "Mem-Min", None, 0, 0),
                    part="main",
                    attempt_no=0,
                    c_cap_usd_micros=1_000_000,
                ),
                reserve_u=50_000,
            )

            # 1) Missing ledger-init.json on origin/main MUST refuse.
            repo_missing = tmp / "repo-missing"
            sha_missing = _init_repo_with_files(repo_missing, {auth1_rel: auth1_json})
            g_missing = self.mod.GuardedDispatchGate(ld1, repo_root=repo_missing, expected_main_commit=sha_missing)
            d_missing = g_missing.before_forward(ctx1)
            self.assertFalse(d_missing.allowed)
            self.assertEqual(d_missing.http_status, 403)
            self.assertEqual(d_missing.reason, "main_dispatch_mismatch")

            # 2) Matching ledger-init.json on origin/main MUST allow and record ledger_instance.
            repo_ok = tmp / "repo-ok"
            sha_ok = _init_repo_with_files(
                repo_ok,
                {
                    auth1_rel: auth1_json,
                    marker1_rel: _make_marker_json(cfg1, instance_id=inst1),
                },
            )
            g_ok = self.mod.GuardedDispatchGate(ld1, repo_root=repo_ok, expected_main_commit=sha_ok)
            d_ok = g_ok.before_forward(ctx1)
            self.assertTrue(d_ok.allowed, f"expected allow, got refusal={g_ok.refusal_error!r}")
            assert g_ok.verification_report is not None
            self.assertEqual(g_ok.verification_report["ledger_instance"]["ledger_instance_id"], inst1)
            g_ok.after_settle(ctx1, d_ok.token, settled_usd_micros=100, settled_by="usage", terminal_reason="completed")

            # 3) Machine-replacement attack: fresh initialize_new produces a different ledger_instance_id -> REFUSED!
            lroot_fresh = tmp / "fresh-machine-ledgers"
            ldir_fresh = lroot_fresh / "reports" / "gate0" / "g0-inst-1"
            cfg_fresh = dl.HardStopConfig(
                budget_line="B-01",
                registration_id="g0-inst-1",
                authorization_seq=1,
                limit_total_usd_micros=10_000_000,
                part_limits_usd_micros={"smoke": 1_000_000, "main": 9_000_000},
                dispatches_path=ldir_fresh / "dispatches.jsonl",
                inflight_log_path=ldir_fresh / "inflight.jsonl",
                ledger_root=lroot_fresh,
            )
            with dl.HardStopDispatchLedger.initialize_new(cfg_fresh) as ld_fresh:
                self.assertNotEqual(ld_fresh.ledger_instance_id, inst1)
                g_fresh = self.mod.GuardedDispatchGate(ld_fresh, repo_root=repo_ok, expected_main_commit=sha_ok)
                d_fresh = g_fresh.before_forward(ctx1)
                self.assertFalse(d_fresh.allowed)
                self.assertEqual(d_fresh.http_status, 403)
                self.assertIn("ledger_instance_id", str(g_fresh.refusal_error))

            # 4) Tampered ledger-init.json variants on origin/main MUST all refuse.
            bad_markers = {
                "wrong_instance": _make_marker_json(cfg1, instance_id=("0" if inst1[0] != "0" else "1") + inst1[1:]),
                "wrong_limit_digest": _make_marker_json(cfg1, instance_id=inst1, limit_digest="0" * 64),
                "wrong_seq": _make_marker_json(cfg1, instance_id=inst1, auth_seq=2),
                "wrong_line": _make_marker_json(cfg1, instance_id=inst1, budget_line="B-02"),
                "wrong_reg": _make_marker_json(cfg1, instance_id=inst1, registration_id="g0-other"),
                "extra_key": _make_marker_json(cfg1, instance_id=inst1, extra_key={"extra": 1}),
                "corrupt_json": "{not-json\n",
            }
            for tag, bad_content in bad_markers.items():
                with self.subTest(bad_main_marker=tag):
                    r_bad = tmp / f"repo-bad-{tag}"
                    s_bad = _init_repo_with_files(r_bad, {auth1_rel: auth1_json, marker1_rel: bad_content})
                    g_bad = self.mod.GuardedDispatchGate(ld1, repo_root=r_bad, expected_main_commit=s_bad)
                    dec = g_bad.before_forward(ctx1)
                    self.assertFalse(dec.allowed)
                    self.assertEqual(dec.http_status, 403)

            # 5) Symlinked ledger-init.json on origin/main MUST refuse.
            repo_sym = tmp / "repo-sym-marker"
            env = _git_env()
            repo_sym.mkdir()
            subprocess.run(["git", "init", "-b", "main", "-q", str(repo_sym)], env=env, check=True)
            (repo_sym / auth1_rel).parent.mkdir(parents=True, exist_ok=True)
            (repo_sym / auth1_rel).write_text(auth1_json, encoding="utf-8")
            (repo_sym / "real-marker.json").write_text(_make_marker_json(cfg1, instance_id=inst1), encoding="utf-8")
            sym_m = repo_sym / marker1_rel
            sym_m.parent.mkdir(parents=True, exist_ok=True)
            sym_m.symlink_to("../../../real-marker.json")
            subprocess.run(["git", "-C", str(repo_sym), "add", "-A"], env=env, check=True)
            subprocess.run(["git", "-C", str(repo_sym), "commit", "-q", "-m", "sym marker"], env=env, check=True)
            sha_sym = subprocess.run(
                ["git", "-C", str(repo_sym), "rev-parse", "HEAD"], env=env, capture_output=True, text=True, check=True
            ).stdout.strip()
            subprocess.run(["git", "-C", str(repo_sym), "update-ref", "refs/remotes/origin/main", sha_sym], env=env, check=True)
            g_sym = self.mod.GuardedDispatchGate(ld1, repo_root=repo_sym, expected_main_commit=sha_sym)
            d_sym = g_sym.before_forward(ctx1)
            self.assertFalse(d_sym.allowed)
            self.assertEqual(d_sym.http_status, 403)

            # 6) Prior part_names mismatch against origin/main prior authorization MUST refuse.
            ld1.stop_dispatch(reason="reauth")
            ld1.prior_sum()
            ld1.close()
            ldir2 = lroot / "reports" / "gate0" / "g0-inst-2"
            cfg2_bad_parts = dl.HardStopConfig(
                budget_line="B-01",
                registration_id="g0-inst-2",
                authorization_seq=2,
                limit_total_usd_micros=10_000_000,
                part_limits_usd_micros={"smoke": 1_000_000, "main": 9_000_000},
                dispatches_path=ldir2 / "dispatches.jsonl",
                inflight_log_path=ldir2 / "inflight.jsonl",
                ledger_root=lroot,
                prior_authorizations=(
                    dl.PriorAuthorizationSpec(
                        authorization_seq=1,
                        dispatches_path=ldir1 / "dispatches.jsonl",
                        part_names=("main",),  # Missing "smoke" from main's seq=1 auth!
                        registration_id="g0-inst-1",
                    ),
                ),
            )
            with dl.HardStopDispatchLedger.initialize_new(cfg2_bad_parts) as ld2_bp:
                inst2 = ld2_bp.ledger_instance_id
                assert isinstance(inst2, str)
                auth2_rel = _auth_rel_path(budget_line="B-01", registration_id="g0-inst-2", authorization_seq=2)
                auth2_json = _make_auth_json(
                    budget_line="B-01",
                    registration_id="g0-inst-2",
                    attempt=1,
                    authorization_seq=2,
                    limit_usd_micros=10_000_000,
                    part_limits={"smoke": 1_000_000, "main": 9_000_000},
                )
                repo_s2 = tmp / "repo-s2-parts"
                sha_s2 = _init_repo_with_files(
                    repo_s2,
                    {
                        auth1_rel: auth1_json,
                        auth2_rel: auth2_json,
                        "reports/gate0/g0-inst-1/dispatches.jsonl": (ldir1 / "dispatches.jsonl").read_text(encoding="utf-8"),
                        marker1_rel: _make_marker_json(cfg1, instance_id=inst1),
                        "reports/gate0/g0-inst-2/ledger-init.json": _make_marker_json(cfg2_bad_parts, instance_id=inst2),
                    },
                )
                ctx2 = mp.PreForwardContext(
                    bound_context=mp.BoundDispatchContext(
                        budget_line="B-01",
                        registration_id="g0-inst-2",
                        preimage=mp.ArmRunPreimage("g0-inst-2", "c2", "Mem-Min", None, 0, 0),
                        part="main",
                        attempt_no=0,
                        c_cap_usd_micros=1_000_000,
                    ),
                    reserve_u=50_000,
                )
                g_bp = self.mod.GuardedDispatchGate(ld2_bp, repo_root=repo_s2, expected_main_commit=sha_s2)
                d_bp = g_bp.before_forward(ctx2)
                self.assertFalse(d_bp.allowed)
                self.assertEqual(d_bp.http_status, 403)
                self.assertIn("part_names", str(g_bp.refusal_error))

            # 7) External prior directory with missing or mismatched prior ledger-init.json on origin/main MUST refuse!
            ldir2_ok = lroot / "reports" / "gate0" / "g0-inst-2-ok"
            cfg2_ok = dl.HardStopConfig(
                budget_line="B-01",
                registration_id="g0-inst-2-ok",
                authorization_seq=2,
                limit_total_usd_micros=10_000_000,
                part_limits_usd_micros={"smoke": 1_000_000, "main": 9_000_000},
                dispatches_path=ldir2_ok / "dispatches.jsonl",
                inflight_log_path=ldir2_ok / "inflight.jsonl",
                ledger_root=lroot,
                prior_authorizations=(
                    dl.PriorAuthorizationSpec(
                        authorization_seq=1,
                        dispatches_path=ldir1 / "dispatches.jsonl",
                        part_names=("main", "smoke"),
                        registration_id="g0-inst-1",
                    ),
                ),
            )
            # Clear prior successor marker from step 6 so cfg2_ok can claim g0-inst-1 cleanly.
            for sm in ldir1.glob(".dispatch-successor-*"):
                sm.unlink()
            with dl.HardStopDispatchLedger.initialize_new(cfg2_ok) as ld2_ok:
                inst2_ok = ld2_ok.ledger_instance_id
                assert isinstance(inst2_ok, str)
                auth2_ok_rel = _auth_rel_path(budget_line="B-01", registration_id="g0-inst-2-ok", authorization_seq=2)
                auth2_ok_json = _make_auth_json(
                    budget_line="B-01",
                    registration_id="g0-inst-2-ok",
                    attempt=1,
                    authorization_seq=2,
                    limit_usd_micros=10_000_000,
                    part_limits={"smoke": 1_000_000, "main": 9_000_000},
                )
                repo_no_prior_m = tmp / "repo-s2-no-prior-marker"
                sha_npm = _init_repo_with_files(
                    repo_no_prior_m,
                    {
                        auth1_rel: auth1_json,
                        auth2_ok_rel: auth2_ok_json,
                        "reports/gate0/g0-inst-1/dispatches.jsonl": (ldir1 / "dispatches.jsonl").read_text(encoding="utf-8"),
                        "reports/gate0/g0-inst-2-ok/ledger-init.json": _make_marker_json(cfg2_ok, instance_id=inst2_ok),
                    },
                )
                ctx2_ok = mp.PreForwardContext(
                    bound_context=mp.BoundDispatchContext(
                        budget_line="B-01",
                        registration_id="g0-inst-2-ok",
                        preimage=mp.ArmRunPreimage("g0-inst-2-ok", "c2b", "Mem-Min", None, 0, 0),
                        part="main",
                        attempt_no=0,
                        c_cap_usd_micros=1_000_000,
                    ),
                    reserve_u=50_000,
                )
                g_npm = self.mod.GuardedDispatchGate(ld2_ok, repo_root=repo_no_prior_m, expected_main_commit=sha_npm)
                d_npm = g_npm.before_forward(ctx2_ok)
                self.assertFalse(d_npm.allowed)
                self.assertEqual(d_npm.http_status, 403)
                self.assertIn("prior ledger-init.json", str(g_npm.refusal_error))

    def test_external_prior_rebuilt_ledger_instance_id_refused_on_reregistration_renewal(
        self,
    ) -> None:
        """Re-registration renewal (seq=2 in new dir) MUST refuse when external prior dir is rebuilt with a new ledger_instance_id."""
        mp = self.mp
        dl = self.dl

        def _marker_json(cfg: Any, instance_id: str) -> str:
            doc = dl.build_ledger_init_marker_payload(
                cfg,
                ledger_instance_id=instance_id,
                authorization_seq=cfg.authorization_seq,
                limit_digest=dl._compute_limit_digest(cfg),
            )
            return dl.canonical_jcs_bytes(doc).decode("utf-8") + "\n"

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            lroot = tmp / "ledgers"
            ldir1 = lroot / "reports" / "gate0" / "g0-prior-rb-1"
            cfg1 = dl.HardStopConfig(
                budget_line="B-01",
                registration_id="g0-prior-rb-1",
                authorization_seq=1,
                limit_total_usd_micros=10_000_000,
                part_limits_usd_micros={"smoke": 1_000_000, "main": 9_000_000},
                dispatches_path=ldir1 / "dispatches.jsonl",
                inflight_log_path=ldir1 / "inflight.jsonl",
                ledger_root=lroot,
            )
            ctx1 = mp.PreForwardContext(
                bound_context=mp.BoundDispatchContext(
                    budget_line="B-01",
                    registration_id="g0-prior-rb-1",
                    preimage=mp.ArmRunPreimage("g0-prior-rb-1", "c1", "Mem-Min", None, 0, 0),
                    part="main",
                    attempt_no=0,
                    c_cap_usd_micros=1_000_000,
                ),
                reserve_u=50_000,
            )
            with dl.HardStopDispatchLedger.initialize_new(cfg1) as ld1:
                inst1 = ld1.ledger_instance_id
                assert isinstance(inst1, str)
                dec1 = ld1.before_forward(ctx1)
                self.assertTrue(dec1.allowed)
                ld1.after_settle(
                    ctx1,
                    dec1.token,
                    settled_usd_micros=100,
                    settled_by="usage",
                    terminal_reason="completed",
                )
                ld1.stop_dispatch(reason="reauth")
                ld1.prior_sum()

            orig_disp1_bytes = (ldir1 / "dispatches.jsonl").read_bytes()

            ldir2 = lroot / "reports" / "gate0" / "g0-prior-rb-2"
            cfg2 = dl.HardStopConfig(
                budget_line="B-01",
                registration_id="g0-prior-rb-2",
                authorization_seq=2,
                limit_total_usd_micros=10_000_000,
                part_limits_usd_micros={"smoke": 1_000_000, "main": 9_000_000},
                dispatches_path=ldir2 / "dispatches.jsonl",
                inflight_log_path=ldir2 / "inflight.jsonl",
                ledger_root=lroot,
                prior_authorizations=(
                    dl.PriorAuthorizationSpec(
                        authorization_seq=1,
                        dispatches_path=ldir1 / "dispatches.jsonl",
                        part_names=("main", "smoke"),
                        registration_id="g0-prior-rb-1",
                    ),
                ),
            )
            with dl.HardStopDispatchLedger.initialize_new(cfg2) as ld2_init:
                inst2 = ld2_init.ledger_instance_id
                assert isinstance(inst2, str)

            auth1_rel = _auth_rel_path(budget_line="B-01", registration_id="g0-prior-rb-1", authorization_seq=1)
            auth2_rel = _auth_rel_path(budget_line="B-01", registration_id="g0-prior-rb-2", authorization_seq=2)
            auth1_json = _make_auth_json(
                budget_line="B-01",
                registration_id="g0-prior-rb-1",
                attempt=1,
                authorization_seq=1,
                limit_usd_micros=10_000_000,
                part_limits={"smoke": 1_000_000, "main": 9_000_000},
            )
            auth2_json = _make_auth_json(
                budget_line="B-01",
                registration_id="g0-prior-rb-2",
                attempt=1,
                authorization_seq=2,
                limit_usd_micros=10_000_000,
                part_limits={"smoke": 1_000_000, "main": 9_000_000},
            )
            repo = tmp / "repo-prior-rb"
            sha = _init_repo_with_files(
                repo,
                {
                    auth1_rel: auth1_json,
                    auth2_rel: auth2_json,
                    "reports/gate0/g0-prior-rb-1/dispatches.jsonl": orig_disp1_bytes.decode("utf-8"),
                    "reports/gate0/g0-prior-rb-1/ledger-init.json": _marker_json(cfg1, inst1),
                    "reports/gate0/g0-prior-rb-2/ledger-init.json": _marker_json(cfg2, inst2),
                },
            )
            ctx2 = mp.PreForwardContext(
                bound_context=mp.BoundDispatchContext(
                    budget_line="B-01",
                    registration_id="g0-prior-rb-2",
                    preimage=mp.ArmRunPreimage("g0-prior-rb-2", "c2", "Mem-Min", None, 0, 0),
                    part="main",
                    attempt_no=0,
                    c_cap_usd_micros=1_000_000,
                ),
                reserve_u=50_000,
            )

            # Positive baseline: intact prior WAL with inst1 MUST allow and report checked_prior_markers.
            with dl.HardStopDispatchLedger(cfg2) as ld2_ok:
                ld2_ok.recover()
                g_ok = self.mod.GuardedDispatchGate(ld2_ok, repo_root=repo, expected_main_commit=sha)
                d_ok = g_ok.before_forward(ctx2)
                self.assertTrue(d_ok.allowed, f"expected allow, got refusal={g_ok.refusal_error!r}")
                assert g_ok.verification_report is not None
                self.assertEqual(
                    g_ok.verification_report["ledger_instance"]["checked_prior_markers"],
                    ["reports/gate0/g0-prior-rb-1/ledger-init.json"],
                )
                g_ok.after_settle(
                    ctx2,
                    d_ok.token,
                    settled_usd_micros=0,
                    settled_by="usage",
                    terminal_reason="http_error",
                )

            # Attack: rebuild external prior directory with a fresh WAL header (new ledger_instance_id),
            # reproducing byte-identical dispatches.jsonl, budget_line, registration_id, authorization_seq, and limit_sha256!
            shutil.rmtree(ldir1)
            with dl.HardStopDispatchLedger.initialize_new(cfg1) as ld1_rebuilt:
                inst1_rebuilt = ld1_rebuilt.ledger_instance_id
                assert isinstance(inst1_rebuilt, str)
                self.assertNotEqual(inst1_rebuilt, inst1)
                dec1_rb = ld1_rebuilt.before_forward(ctx1)
                self.assertTrue(dec1_rb.allowed)
                ld1_rebuilt.after_settle(
                    ctx1,
                    dec1_rb.token,
                    settled_usd_micros=100,
                    settled_by="usage",
                    terminal_reason="completed",
                )
                ld1_rebuilt.stop_dispatch(reason="reauth")
                ld1_rebuilt.prior_sum()
            self.assertEqual((ldir1 / "dispatches.jsonl").read_bytes(), orig_disp1_bytes)

            with dl.HardStopDispatchLedger(cfg2) as ld2_attack:
                ld2_attack.recover()
                g_attack = self.mod.GuardedDispatchGate(
                    ld2_attack, repo_root=repo, expected_main_commit=sha
                )
                d_attack = g_attack.before_forward(ctx2)
                self.assertFalse(d_attack.allowed)
                self.assertEqual(d_attack.http_status, 403)
                self.assertEqual(d_attack.reason, "main_dispatch_mismatch")
                err_text = str(g_attack.refusal_error)
                self.assertIn("ledger_instance_id", err_text)
                self.assertIn("reports/gate0/g0-prior-rb-1/ledger-init.json", err_text)

    def test_pre_init_main_series_prior_parts_and_freshness_single_layer_rejections(
        self,
    ) -> None:
        """Single-layer tests for all load_prior_part_names_from_main, verify_main_authorization_series_for_init, shallow, and stale-origin rejections."""
        dl = self.dl
        env = _git_env()

        def _init_repo_with_origin(
            work_dir: Path, bare_dir: Path, files: dict[str, str]
        ) -> str:
            bare_dir.mkdir(parents=True, exist_ok=True)
            work_dir.mkdir(parents=True, exist_ok=True)
            subprocess.run(["git", "init", "--bare", "-b", "main", "-q", str(bare_dir)], env=env, check=True)
            subprocess.run(["git", "init", "-b", "main", "-q", str(work_dir)], env=env, check=True)
            for rel_p, content in files.items():
                fp = work_dir / rel_p
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text(content, encoding="utf-8")
            subprocess.run(["git", "-C", str(work_dir), "add", "-A"], env=env, check=True)
            subprocess.run(["git", "-C", str(work_dir), "commit", "-q", "-m", "init"], env=env, check=True)
            subprocess.run(["git", "-C", str(work_dir), "remote", "add", "origin", str(bare_dir)], env=env, check=True)
            subprocess.run(["git", "-C", str(work_dir), "push", "-q", "origin", "main"], env=env, check=True)
            subprocess.run(["git", "-C", str(work_dir), "fetch", "-q", "origin"], env=env, check=True)
            return subprocess.run(
                ["git", "-C", str(work_dir), "rev-parse", "refs/remotes/origin/main"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()

        def _mk_cfg(
            lroot: Path,
            *,
            budget_line: str = "B-01",
            reg_id: str | None = "g0-s1",
            seq: int = 1,
            limit_total: int = 10_000_000,
            parts: dict[str, int] | None = None,
            priors: tuple[Any, ...] = (),
        ) -> Any:
            p_map = {"smoke": 1_000_000, "main": 9_000_000} if parts is None else parts
            rel_dir = dl.expected_dispatch_relative_dir(budget_line, reg_id)
            ldir = lroot / rel_dir
            return dl.HardStopConfig(
                budget_line=budget_line,
                registration_id=reg_id,
                authorization_seq=seq,
                limit_total_usd_micros=limit_total,
                part_limits_usd_micros=p_map,
                dispatches_path=ldir / "dispatches.jsonl",
                inflight_log_path=ldir / "inflight.jsonl",
                ledger_root=lroot,
                prior_authorizations=priors,
            )

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            lroot = tmp / "ledgers"

            # ---- Part A: load_prior_part_names_from_main (2 checks + positive control) ----
            auth1_rel = _auth_rel_path(budget_line="B-01", registration_id="g0-p1-real", authorization_seq=1)
            auth1_json = _make_auth_json(
                budget_line="B-01",
                registration_id="g0-p1-real",
                attempt=1,
                authorization_seq=1,
                limit_usd_micros=10_000_000,
                part_limits={"smoke": 1_000_000, "main": 9_000_000},
            )
            auth2_rel = _auth_rel_path(budget_line="B-01", registration_id="g0-p2-cur", authorization_seq=2)
            auth2_json = _make_auth_json(
                budget_line="B-01",
                registration_id="g0-p2-cur",
                attempt=1,
                authorization_seq=2,
                limit_usd_micros=10_000_000,
                part_limits={"smoke": 1_000_000, "main": 9_000_000},
            )
            repo_a = tmp / "repo-a"
            _init_repo_with_origin(repo_a, tmp / "bare-a.git", {auth1_rel: auth1_json})
            (repo_a / auth2_rel).parent.mkdir(parents=True, exist_ok=True)
            (repo_a / auth2_rel).write_text(auth2_json, encoding="utf-8")

            # Positive control.
            parts_ok, _ = self.mod.load_prior_part_names_from_main(
                repo_root=repo_a,
                budget_line="B-01",
                registration_id="g0-p2-cur",
                authorization_seq=2,
                authorization_file=auth2_rel,
                prior_entries=[(1, "g0-p1-real")],
            )
            self.assertEqual(parts_ok, {1: ("main", "smoke")})

            # A1a: missing prior seq on origin/main (0 matches).
            with self.assertRaisesRegex(
                self.mod.MainDispatchMismatchError,
                "expected exactly 1 prior authorization file for seq=2.*found 0",
            ):
                self.mod.load_prior_part_names_from_main(
                    repo_root=repo_a,
                    budget_line="B-01",
                    registration_id="g0-p2-cur",
                    authorization_seq=2,
                    authorization_file=auth2_rel,
                    prior_entries=[(2, "g0-p2-cur")],
                )

            # A1b: duplicate prior seq=1 in same series on origin/main (2 matches).
            repo_a_dup = tmp / "repo-a-dup"
            auth1_dup_rel = _auth_rel_path(budget_line="B-01", registration_id="g0-p1-dup", authorization_seq=1)
            auth1_dup_json = _make_auth_json(
                budget_line="B-01",
                registration_id="g0-p1-dup",
                attempt=1,
                authorization_seq=1,
                limit_usd_micros=10_000_000,
                part_limits={"smoke": 1_000_000, "main": 9_000_000},
            )
            _init_repo_with_origin(
                repo_a_dup,
                tmp / "bare-a-dup.git",
                {auth1_rel: auth1_json, auth1_dup_rel: auth1_dup_json},
            )
            (repo_a_dup / auth2_rel).parent.mkdir(parents=True, exist_ok=True)
            (repo_a_dup / auth2_rel).write_text(auth2_json, encoding="utf-8")
            with self.assertRaisesRegex(
                self.mod.MainDispatchMismatchError,
                "expected exactly 1 prior authorization file for seq=1.*found 2",
            ):
                self.mod.load_prior_part_names_from_main(
                    repo_root=repo_a_dup,
                    budget_line="B-01",
                    registration_id="g0-p2-cur",
                    authorization_seq=2,
                    authorization_file=auth2_rel,
                    prior_entries=[(1, "g0-p1-real")],
                )

            # A2: prior registration_id mismatch on origin/main.
            with self.assertRaisesRegex(
                self.mod.MainDispatchMismatchError,
                "has registration_id='g0-p1-real', expected 'g0-p1-wrong'",
            ):
                self.mod.load_prior_part_names_from_main(
                    repo_root=repo_a,
                    budget_line="B-01",
                    registration_id="g0-p2-cur",
                    authorization_seq=2,
                    authorization_file=auth2_rel,
                    prior_entries=[(1, "g0-p1-wrong")],
                )

            # ---- Part B: verify_main_authorization_series_for_init (7 checks + positive control) ----
            vba = self.mod._load_budget_validator_module()
            active_repo: list[Path] = [repo_a]
            github = BudgetGitHub(lambda: active_repo[0])

            prior1_spec_ok = dl.PriorAuthorizationSpec(
                authorization_seq=1,
                dispatches_path=lroot / "reports" / "gate0" / "g0-p1-real" / "dispatches.jsonl",
                part_names=("main", "smoke"),
                registration_id="g0-p1-real",
            )
            cfg2_valid = _mk_cfg(
                lroot, reg_id="g0-p2-cur", seq=2, priors=(prior1_spec_ok,)
            )

            with mock.patch.object(vba.owner_approval, "_run_gh", github):
                res_ok = self.mod.verify_main_authorization_series_for_init(
                    repo_root=repo_a,
                    config=cfg2_valid,
                    authorization_file=auth2_rel,
                    require_marker_absent_on_main=True,
                )
                self.assertFalse(res_ok["authorization_on_main"])
                self.assertFalse(res_ok["marker_on_main"])
                self.assertGreaterEqual(github.head_reads, 1)

                # B1: current_path mismatch when auth IS on origin/main.
                cfg1_on_main = _mk_cfg(lroot, reg_id="g0-p1-real", seq=1)
                with self.assertRaisesRegex(
                    self.mod.MainDispatchMismatchError,
                    "does not match refs/remotes/origin/main authorization path",
                ):
                    self.mod.verify_main_authorization_series_for_init(
                        repo_root=repo_a,
                        config=cfg1_on_main,
                        authorization_file="eval/gate0/g0-p1-real/wrong-file.json",
                        require_marker_absent_on_main=True,
                    )

                # B2: local authorization identity mismatch (budget_line, registration_id, authorization_seq).
                for field_name, bad_kwargs in (
                    ("budget_line", {"budget_line": "B-12", "registration_id": "g0-id-chk", "attempt": 2, "authorization_seq": 1}),
                    ("registration_id", {"budget_line": "B-01", "registration_id": "g0-other", "attempt": 2, "authorization_seq": 1}),
                    ("authorization_seq", {"budget_line": "B-01", "registration_id": "g0-id-chk", "attempt": 2, "authorization_seq": 2}),
                ):
                    with self.subTest(local_identity_mismatch=field_name):
                        bad_rel = f"eval/gate0/g0-id-chk/bad-{field_name}.json"
                        (repo_a / bad_rel).parent.mkdir(parents=True, exist_ok=True)
                        (repo_a / bad_rel).write_text(
                            _make_auth_json(
                                limit_usd_micros=10_000_000,
                                part_limits={"smoke": 1_000_000, "main": 9_000_000},
                                **bad_kwargs,
                            ),
                            encoding="utf-8",
                        )
                        cfg_id = _mk_cfg(lroot, reg_id="g0-id-chk", seq=1)
                        with self.assertRaisesRegex(
                            self.mod.MainDispatchMismatchError,
                            "authorization identity does not match ledger config",
                        ):
                            self.mod.verify_main_authorization_series_for_init(
                                repo_root=repo_a,
                                config=cfg_id,
                                authorization_file=bad_rel,
                                require_marker_absent_on_main=True,
                            )

                # B3: same (series, seq) already occupied on origin/main by a different registration_id.
                occ_rel = _auth_rel_path(budget_line="B-01", registration_id="g0-p1-intruder", authorization_seq=1)
                (repo_a / occ_rel).parent.mkdir(parents=True, exist_ok=True)
                (repo_a / occ_rel).write_text(
                    _make_auth_json(
                        budget_line="B-01",
                        registration_id="g0-p1-intruder",
                        attempt=1,  # Same series (B-01, attempt=1), seq=1 occupied by g0-p1-real on origin/main!
                        authorization_seq=1,
                        limit_usd_micros=10_000_000,
                        part_limits={"smoke": 1_000_000, "main": 9_000_000},
                    ),
                    encoding="utf-8",
                )
                cfg_occ = _mk_cfg(lroot, reg_id="g0-p1-intruder", seq=1)
                with self.assertRaisesRegex(
                    self.mod.MainDispatchMismatchError,
                    "already has authorization seq=1 on refs/remotes/origin/main",
                ):
                    self.mod.verify_main_authorization_series_for_init(
                        repo_root=repo_a,
                        config=cfg_occ,
                        authorization_file=occ_rel,
                        require_marker_absent_on_main=True,
                    )

                # B4: limit_usd_micros mismatch (identity & parts match config exactly).
                lim_rel = _auth_rel_path(budget_line="B-01", registration_id="g0-lim-bad", authorization_seq=1)
                (repo_a / lim_rel).parent.mkdir(parents=True, exist_ok=True)
                (repo_a / lim_rel).write_text(
                    _make_auth_json(
                        budget_line="B-01",
                        registration_id="g0-lim-bad",
                        attempt=3,
                        authorization_seq=1,
                        limit_usd_micros=12_000_000,
                        part_limits={"smoke": 1_000_000, "main": 9_000_000},
                    ),
                    encoding="utf-8",
                )
                cfg_lim = _mk_cfg(lroot, reg_id="g0-lim-bad", seq=1, limit_total=10_000_000)
                with self.assertRaisesRegex(
                    self.mod.MainDispatchMismatchError,
                    "limit_usd_micros=12000000 does not match ledger config limit_total_usd_micros=10000000",
                ):
                    self.mod.verify_main_authorization_series_for_init(
                        repo_root=repo_a,
                        config=cfg_lim,
                        authorization_file=lim_rel,
                        require_marker_absent_on_main=True,
                    )

                # B5: parts mismatch (identity & limit_usd_micros match config exactly).
                parts_rel = _auth_rel_path(budget_line="B-01", registration_id="g0-parts-bad", authorization_seq=1)
                (repo_a / parts_rel).parent.mkdir(parents=True, exist_ok=True)
                (repo_a / parts_rel).write_text(
                    _make_auth_json(
                        budget_line="B-01",
                        registration_id="g0-parts-bad",
                        attempt=4,
                        authorization_seq=1,
                        limit_usd_micros=10_000_000,
                        part_limits={"smoke": 2_000_000, "main": 8_000_000},
                    ),
                    encoding="utf-8",
                )
                cfg_parts = _mk_cfg(
                    lroot,
                    reg_id="g0-parts-bad",
                    seq=1,
                    limit_total=10_000_000,
                    parts={"smoke": 1_000_000, "main": 9_000_000},
                )
                with self.assertRaisesRegex(
                    self.mod.MainDispatchMismatchError,
                    "authorization parts .* do not match ledger config part_limits_usd_micros",
                ):
                    self.mod.verify_main_authorization_series_for_init(
                        repo_root=repo_a,
                        config=cfg_parts,
                        authorization_file=parts_rel,
                        require_marker_absent_on_main=True,
                    )

                # B6: prior registration_id mismatch against origin/main.
                cfg2_wrong_preg = _mk_cfg(
                    lroot,
                    reg_id="g0-p2-cur",
                    seq=2,
                    priors=(
                        dl.PriorAuthorizationSpec(
                            authorization_seq=1,
                            dispatches_path=lroot / "reports" / "gate0" / "g0-p1-wrong" / "dispatches.jsonl",
                            part_names=("main", "smoke"),
                            registration_id="g0-p1-wrong",
                        ),
                    ),
                )
                with self.assertRaisesRegex(
                    self.mod.MainDispatchMismatchError,
                    "has registration_id='g0-p1-real', expected 'g0-p1-wrong'",
                ):
                    self.mod.verify_main_authorization_series_for_init(
                        repo_root=repo_a,
                        config=cfg2_wrong_preg,
                        authorization_file=auth2_rel,
                        require_marker_absent_on_main=True,
                    )

                # B7: prior part_names mismatch against origin/main.
                cfg2_wrong_pparts = _mk_cfg(
                    lroot,
                    reg_id="g0-p2-cur",
                    seq=2,
                    priors=(
                        dl.PriorAuthorizationSpec(
                            authorization_seq=1,
                            dispatches_path=lroot / "reports" / "gate0" / "g0-p1-real" / "dispatches.jsonl",
                            part_names=("main",),
                            registration_id="g0-p1-real",
                        ),
                    ),
                )
                with self.assertRaisesRegex(
                    self.mod.MainDispatchMismatchError,
                    "prior seq=1 part_names do not match",
                ):
                    self.mod.verify_main_authorization_series_for_init(
                        repo_root=repo_a,
                        config=cfg2_wrong_pparts,
                        authorization_file=auth2_rel,
                        require_marker_absent_on_main=True,
                    )

                # ---- Part C: GitHub main freshness (BudgetGitHub, offline) & shallow clone ----
                # C1: GitHub main head differs from local refs/remotes/origin/main -> REFUSED (main_ref_stale)!
                github.head = "f" * 40
                with self.assertRaisesRegex(
                    self.mod.MainDispatchMismatchError,
                    "main_ref_stale.*fetch main",
                ):
                    self.mod.verify_main_authorization_series_for_init(
                        repo_root=repo_a,
                        config=cfg2_valid,
                        authorization_file=auth2_rel,
                        require_marker_absent_on_main=True,
                    )

                # C2: GitHub main head cannot be read -> REFUSED (main_head_unavailable)!
                for label, bad_head in (
                    ("missing_gh", FileNotFoundError("gh not found")),
                    ("gh_nonzero", subprocess.CompletedProcess(["gh"], 1, b"", b"offline")),
                    ("bad_json", b"{not-json"),
                ):
                    with self.subTest(github_unreadable=label):
                        github.head = bad_head
                        with self.assertRaisesRegex(
                            self.mod.MainDispatchUnreadableError,
                            "main_head_unavailable",
                        ):
                            self.mod.verify_main_authorization_series_for_init(
                                repo_root=repo_a,
                                config=cfg2_valid,
                                authorization_file=auth2_rel,
                                require_marker_absent_on_main=True,
                            )

                # C3: origin points to a STALE local bare repo (so local origin/main == bare origin refs/heads/main),
                #     while GitHub main head is at a newer commit -> STILL REFUSED (main_ref_stale)!
                stale_local_bare = tmp / "stale-local-bare.git"
                stale_local_work = tmp / "stale-local-work"
                stale_local_sha = _init_repo_with_origin(
                    stale_local_work, stale_local_bare, {auth1_rel: auth1_json}
                )
                (stale_local_work / auth2_rel).parent.mkdir(parents=True, exist_ok=True)
                (stale_local_work / auth2_rel).write_text(auth2_json, encoding="utf-8")
                # Confirm local bare origin agrees with local refs/remotes/origin/main.
                bare_head = subprocess.run(
                    ["git", "-C", str(stale_local_bare), "rev-parse", "refs/heads/main"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout.strip()
                self.assertEqual(bare_head, stale_local_sha)
                github.head = "e" * 40
                with self.assertRaisesRegex(
                    self.mod.MainDispatchMismatchError,
                    "main_ref_stale.*fetch main",
                ):
                    self.mod.verify_main_authorization_series_for_init(
                        repo_root=stale_local_work,
                        config=cfg2_valid,
                        authorization_file=auth2_rel,
                        require_marker_absent_on_main=True,
                    )

                # C4: Matching GitHub main head -> ALLOWED!
                github.head = stale_local_sha
                reads_before = github.head_reads
                res_match = self.mod.verify_main_authorization_series_for_init(
                    repo_root=stale_local_work,
                    config=cfg2_valid,
                    authorization_file=auth2_rel,
                    require_marker_absent_on_main=True,
                )
                self.assertEqual(res_match["main_commit"], stale_local_sha)
                self.assertEqual(github.head_reads, reads_before + 1)

                # C5: real shallow clone (git clone --depth=1) MUST still be refused even when GitHub head matches!
                shallow_repo = tmp / "shallow-a"
                subprocess.run(
                    ["git", "clone", "--depth=1", "-q", f"file://{tmp / 'bare-a.git'}", str(shallow_repo)],
                    env=env,
                    check=True,
                )
                (shallow_repo / auth2_rel).parent.mkdir(parents=True, exist_ok=True)
                (shallow_repo / auth2_rel).write_text(auth2_json, encoding="utf-8")
                active_repo[0] = shallow_repo
                github.head = None
                with self.assertRaisesRegex(
                    self.mod.MainDispatchUnreadableError,
                    "shallow clone.*git fetch --unshallow",
                ):
                    self.mod.verify_main_authorization_series_for_init(
                        repo_root=shallow_repo,
                        config=cfg2_valid,
                        authorization_file=auth2_rel,
                        require_marker_absent_on_main=True,
                    )


if __name__ == "__main__":
    unittest.main()
