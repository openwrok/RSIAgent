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
import time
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
) -> str:
    content = ("\n".join(lines) + "\n") if lines else ""
    return _init_repo_with_files(repo_dir, {rel_path: content}, set_origin_main=set_origin_main)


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

    def _make_bound_ctx(self, registration_id: str, part: str = "main", run_index: int = 0) -> Any:
        preimage = self.mp.ArmRunPreimage(
            registration_id=registration_id,
            cluster_id="c-01",
            arm="mem_min",
            candidate_id=None,
            run_index=run_index,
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

    def _write_cred_file(self, path: Path) -> Path:
        fd = os.open(os.fsencode(str(path)), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, b"sk-test-guard")
        finally:
            os.close(fd)
        return path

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
                    repo, rel1, [*seq1_lines, extra_main_row]
                )
                # Local repo working copy omits the extra $4 row that is on refs/remotes/origin/main.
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

                    # Non-HardStopDispatchLedger inner gate MUST be refused at construction!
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

                    # Caller CANNOT supply targets or authorization_seq to GuardedDispatchGate!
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

                    # Real GuardedDispatchGate derives canonical targets from ledger2.config and REFUSES!
                    guarded = self.mod.GuardedDispatchGate(
                        ledger2,
                        repo_root=repo,
                        expected_main_commit=head_sha,
                    )
                    cred = self._write_cred_file(tmp / "cred.key")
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
        """git replace on main blob is defeated by GIT_NO_REPLACE_OBJECTS=1; grafts and alternates refuse."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            repo = tmp / "repo"
            rel = "reports/gate0/reg-01/dispatches.jsonl"
            prior_lines = self._three_prior_lines()
            head_sha = _init_repo_with_main_dispatches(repo, rel, prior_lines)

            # Local and proxy drop the last prior row (only 2 rows instead of 3).
            shorter = "\n".join(prior_lines[:2]) + "\n"
            (repo / rel).write_text(shorter, encoding="utf-8")
            proxy_file = tmp / "proxy.jsonl"
            proxy_file.write_text(shorter, encoding="utf-8")

            # Use `git replace` to swap main's 3-line blob with the 2-line blob at the pinned commit!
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

            # Even with pinned head_sha and matching shorter local/proxy, verifier MUST ignore git replace and REFUSE!
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, repo / rel, proxy_file)],
                    expected_main_commit=head_sha,
                )

            # Restore matching 3-line local/proxy so clean check passes without grafts/alternates.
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

            # info/grafts present (even empty or broken symlink) MUST refuse!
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

            # objects/info/alternates present (regular file or symlink) MUST refuse!
            alternates = repo / ".git" / "objects" / "info" / "alternates"
            alternates.parent.mkdir(parents=True, exist_ok=True)
            alternates.write_text(str(tmp) + "\n", encoding="utf-8")
            with self.assertRaises(self.mod.MainDispatchUnreadableError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, repo / rel, proxy_file)],
                    expected_main_commit=head_sha,
                )
            alternates.unlink()

            # Linked worktree MUST also detect objects/info/alternates in common_dir!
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

            # Repo A: HEAD is on an unmerged branch with a newer commit; refs/remotes/origin/main is at commit_A.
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

            # 1) main_ref parameter MUST NOT exist!
            with self.assertRaises(TypeError):
                self.mod.verify_prior_dispatches_against_main(  # type: ignore[call-arg]
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[target],
                    main_ref="HEAD",
                    expected_main_commit=commit_unmerged,
                )

            # 2) Omitting expected_main_commit or passing None MUST fail!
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

            # 3) Passing commit_unmerged (HEAD) when refs/remotes/origin/main is commit_a MUST refuse!
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[target],
                    expected_main_commit=commit_unmerged,
                )

            # 4) Passing commit_a (matching refs/remotes/origin/main) passes even though HEAD is commit_unmerged!
            #    (Also kills mutating MAIN_REF to "HEAD"!)
            ok = self.mod.verify_prior_dispatches_against_main(
                repo_root=repo,
                authorization_seq=3,
                targets=[target],
                expected_main_commit=commit_a,
            )
            self.assertTrue(ok["ok"])
            self.assertEqual(ok["main_commit"], commit_a)

            # 5) Repo WITHOUT refs/remotes/origin/main, even with a local branch literally named `origin/main`
            #    (refs/heads/origin/main) AND HEAD pointing at expected_main_commit -> MUST REFUSE!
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

            # 1) Interrupted seq==2 resume: main already has [seq1, seq2_a]; local has [seq1, seq2_a];
            #    proxy has [seq1, seq2_a, seq2_b] -> MUST PASS!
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

            # 2) Interrupted seq==1 resume: main already has [seq1]; local & proxy start with [seq1] -> MUST PASS!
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

            # 3) Missing or altered seq==k row already on main -> violates byte-prefix -> MUST REFUSE!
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
            # Semantically equivalent whitespace edit on seq==2 row already on main -> violates byte-prefix -> REFUSE!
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
            # seq==1 missing row already on main (local empty) -> violates byte-prefix -> REFUSE!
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

            # 4) seq==k row in a PRIOR-ONLY target (allow_current_seq_rows=False) on main -> REFUSE!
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

            # 5) seq > k row ANYWHERE (main, local, or proxy -- even if all 3 match!) -> REFUSE!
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

            # 6) Extra seq < k row in local or proxy beyond main -> REFUSE!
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
            # --- 6a: Clean at open, tampered on disk before first dispatch ---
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
                head_sha = _init_repo_with_main_dispatches(repo, rel1, seq1_lines)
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
                    # AFTER opening ledger2, tamper the external prior file on disk before first dispatch!
                    tampered_row = _make_dispatch_row(
                        arm_run_id="a" * 32,
                        request_seq=0,
                        authorization_seq=1,
                        settled_usd_micros=100,
                    )
                    seq1_proxy_path.write_text(tampered_row + "\n", encoding="utf-8")

                    cred = self._write_cred_file(tmp / "cred.key")
                    proxy = self.mp.MeteringProxyServer(
                        self.mp.MeteringProxyConfig(
                            model_endpoint=f"http://{upstream.host}:{upstream.port}/v1/messages",
                            network_allowlist=(f"{upstream.host}:{upstream.port}",),
                            prices=self._make_price_snapshot(),
                            profile_max_output_tokens=2_000,
                            bound_context=self._make_bound_ctx("reg-02", part="main"),
                            dispatch_gate=guarded,
                            expected_model_version="syn-model-v1",
                            allowed_request_body_keys=("model", "max_tokens", "messages"),
                            allowed_request_headers=("content-type", "accept", "user-agent"),
                            credential_file=cred,
                        )
                    )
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

            # --- 6b: Divergent at open ($1 in memory), swapped on disk to match main ($4) before first dispatch! ---
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td).resolve()
                ledger_root = tmp / "ledger-root"
                ledger_root.mkdir()
                # Open proxy reg-01 with $1 row (valid WAL + stop marker).
                seq1_proxy_path, seq1_low_lines = self._seed_closed_seq1_ledger(
                    ledger_root, "reg-01", settled_usd_micros=1_000_000
                )
                # Meanwhile, real main has $4 row in reg-01!
                alt_root = tmp / "alt-root"
                alt_root.mkdir()
                _, seq1_real_lines = self._seed_closed_seq1_ledger(
                    alt_root, "reg-01", settled_usd_micros=4_000_000
                )
                self.assertNotEqual(seq1_low_lines, seq1_real_lines)

                repo = tmp / "repo"
                rel1 = "reports/gate0/reg-01/dispatches.jsonl"
                rel2 = "reports/gate0/reg-02/dispatches.jsonl"
                head_sha = _init_repo_with_main_dispatches(repo, rel1, seq1_real_lines)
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
                # Ledger opens while proxy prior file on disk has $1 -> in-memory prior_external_rows holds $1!
                ledger2 = self.dl.HardStopDispatchLedger.initialize_new(seq2_cfg)
                try:
                    guarded = self.mod.GuardedDispatchGate(
                        ledger2, repo_root=repo, expected_main_commit=head_sha
                    )
                    # Swap proxy prior file on disk to the $4 row so disk NOW matches main byte-for-byte!
                    seq1_proxy_path.write_text("\n".join(seq1_real_lines) + "\n", encoding="utf-8")

                    cred = self._write_cred_file(tmp / "cred.key")
                    proxy = self.mp.MeteringProxyServer(
                        self.mp.MeteringProxyConfig(
                            model_endpoint=f"http://{upstream.host}:{upstream.port}/v1/messages",
                            network_allowlist=(f"{upstream.host}:{upstream.port}",),
                            prices=self._make_price_snapshot(),
                            profile_max_output_tokens=2_000,
                            bound_context=self._make_bound_ctx("reg-02", part="main"),
                            dispatch_gate=guarded,
                            expected_model_version="syn-model-v1",
                            allowed_request_body_keys=("model", "max_tokens", "messages"),
                            allowed_request_headers=("content-type", "accept", "user-agent"),
                            credential_file=cred,
                        )
                    )
                    proxy.start()
                    try:
                        # Gate MUST compare disk rows against inner ledger's in-memory rows and REFUSE!
                        status, _ = self._send_proxy_post(proxy.port, upstream)
                        self.assertEqual(status, 403)
                        self.assertEqual(upstream.count, 0)
                        self.assertIsInstance(guarded.refusal_error, self.mod.MainDispatchMismatchError)
                    finally:
                        proxy.close()
                finally:
                    ledger2.close()

            # --- 6c: Same-dir renewal: current in-memory _rows diverges from disk matching main -> REFUSE! ---
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td).resolve()
                ledger_root = tmp / "ledger-root"
                ledger_root.mkdir()
                seq1_proxy_path, seq1_lines = self._seed_closed_seq1_ledger(
                    ledger_root, "reg-01", settled_usd_micros=1_000_000
                )
                repo = tmp / "repo"
                rel1 = "reports/gate0/reg-01/dispatches.jsonl"
                head_sha = _init_repo_with_main_dispatches(repo, rel1, seq1_lines)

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
                    # Simulate stale in-memory current rows vs verified disk/main rows.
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
        """Scrubs GIT_* env vars, blocks global/system git config, and forces fsmonitor=false."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            repo = tmp / "repo"
            rel = "reports/gate0/reg-01/dispatches.jsonl"
            prior_lines = self._three_prior_lines()
            head_sha = _init_repo_with_main_dispatches(repo, rel, prior_lines)

            # Poisoned $HOME/.gitconfig with invalid syntax: fails git (rc 128) unless GIT_CONFIG_GLOBAL=os.devnull!
            poisoned_home = tmp / "poisoned-home"
            poisoned_home.mkdir()
            (poisoned_home / ".gitconfig").write_text("[broken\n", encoding="utf-8")

            # Poisoned GIT_DIR pointing to nonexistent path: fails git unless GIT_* env vars are scrubbed!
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
                # Must pass -c core.fsmonitor=false and -c core.hooksPath=<devnull>.
                flag_pairs = [(cmd[i], cmd[i + 1]) for i in range(len(cmd) - 1) if cmd[i] == "-c"]
                self.assertIn(("-c", "core.fsmonitor=false"), flag_pairs)
                self.assertIn(("-c", "core.hooksPath=" + os.devnull), flag_pairs)
                # Must block system & global git config, disable replace objects, and scrub caller GIT_*.
                self.assertEqual(env.get("GIT_CONFIG_NOSYSTEM"), "1")
                self.assertEqual(env.get("GIT_CONFIG_GLOBAL"), os.devnull)
                self.assertEqual(env.get("GIT_NO_REPLACE_OBJECTS"), "1")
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
                seq1_cfg = self.dl.HardStopConfig(
                    budget_line="B-01",
                    authorization_seq=1,
                    registration_id="reg-s1",
                    limit_total_usd_micros=10_000_000,
                    part_limits_usd_micros={
                        "smoke": 1_000_000,
                        "pilot": 2_000_000,
                        "canary": 1_000_000,
                        "main": 6_000_000,
                    },
                    dispatches_path=d1 / "dispatches.jsonl",
                    inflight_log_path=d1 / "inflight.jsonl",
                    ledger_root=ledger_root,
                )
                rel1 = "reports/gate0/reg-s1/dispatches.jsonl"
                repo = tmp / "repo"
                head_sha = _init_repo_with_files(repo, {"README.txt": "ok\n"})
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
                        repo_no_ref, {"README.txt": "ok\n"}, set_origin_main=False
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
                    # Stays latched even after the exception disappears!
                    d_exc2 = g_exc.before_forward(ctx0)
                    self.assertFalse(d_exc2.allowed)
                    self.assertEqual(d_exc2.http_status, 503)
                    self.assertEqual(d_exc2.reason, "main_dispatch_verify_error")

                    # Two threads sending first dispatch concurrently must run verification exactly once.
                    g_conc = self.mod.GuardedDispatchGate(
                        ledger1, repo_root=repo, expected_main_commit=head_sha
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
                    # Settle both inflight requests cleanly so ledger can stop and test register_proxy.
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
                    proxy = self.mp.MeteringProxyServer(
                        self.mp.MeteringProxyConfig(
                            model_endpoint=f"http://{upstream.host}:{upstream.port}/v1/messages",
                            network_allowlist=(f"{upstream.host}:{upstream.port}",),
                            prices=self._make_price_snapshot(),
                            profile_max_output_tokens=2_000,
                            bound_context=self._make_bound_ctx("reg-s1", part="main", run_index=3),
                            dispatch_gate=g_conc,
                            expected_model_version="syn-model-v1",
                            allowed_request_body_keys=("model", "max_tokens", "messages"),
                            allowed_request_headers=("content-type", "accept", "user-agent"),
                            credential_file=cred,
                        )
                    )
                    proxy.start()
                    try:
                        ledger1.stop_dispatch(reason="test_register_proxy_forwarding")
                        # While proxy is still running, prior_sum() MUST refuse because register_proxy forwarded!
                        with self.assertRaisesRegex(self.dl.LedgerStateError, "proxy_still_running"):
                            ledger1.prior_sum()
                    finally:
                        proxy.close()
                    # After proxy.close() -> unregister_proxy forwarded -> prior_sum() now succeeds!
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

            # seq == 1 must pass when file is absent on main even with required_on_main=True.
            rep_s1 = self.mod.verify_prior_dispatches_against_main(
                repo_root=repo,
                authorization_seq=1,
                targets=[
                    self.mod.DispatchVerificationTarget(rel, f_empty, f_empty, required_on_main=True)
                ],
                expected_main_commit=sha_no_file,
            )
            self.assertTrue(rep_s1["ok"])

            # ls-tree returning non-zero must raise MainDispatchUnreadableError, not file-not-found.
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

            # Invalid dispatch row schema identical across main, local, and proxy must refuse.
            bad_schema_row = json.dumps(
                {
                    "arm_run_id": "a" * 32,
                    "attempt_no": 0,
                    "request_seq": 0,
                    "authorization_seq": 1,
                    "part": "pilot",
                    "settled_usd_micros": 100,
                    "settled_by": "usage",
                    "terminal_reason": "http_error",  # invalid: http_error must settle 0!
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

            # Duplicate JSON keys identical across main, local, and proxy must refuse.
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

            # Blank line identical across main, local, and proxy must refuse.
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

            # Missing one line
            local_file.write_text("\n".join([prior_lines[0], prior_lines[2]]) + "\n", encoding="utf-8")
            proxy_file.write_text("\n".join(prior_lines) + "\n", encoding="utf-8")
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, local_file, proxy_file)],
                    expected_main_commit=head_sha,
                )

            # 1 micro-dollar lower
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

            # Semantically equivalent JSON with altered key order / whitespace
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

            # Reordered lines on proxy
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

            # Non-existent repo_root
            with self.assertRaises(self.mod.MainDispatchUnreadableError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=tmp / "missing-repo",
                    authorization_seq=1,
                    targets=[self.mod.DispatchVerificationTarget(rel, local_file, proxy_file)],
                    expected_main_commit=head_sha,
                )

            # Git TimeoutExpired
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

            # Missing file on main when seq >= 2 and required_on_main=True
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

            # All targets required_on_main=False for seq >= 2 -> ValueError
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

            # Brand-new dir containing seq < 2 row -> REFUSE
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

            # Prior-only dir receiving a seq==2 row in proxy -> REFUSE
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

            # 1) seq 1 on B-01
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

            # 2) Same-directory renewal (seq 2, same reg-01)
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

            # 3) Multi-directory re-registration (reg-01 -> reg-02)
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

            # 4) Non-registration line (B-02)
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

            # 5) Missing prior authorization spec when seq == 2 -> ValueError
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

            # 6) Duplicate prior authorization_seq even when {1, 2} are both present -> ValueError.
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

            # 7) Same-registration renewal with conflicting proxy_path -> ValueError.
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

            # 8) Non-canonical path & symlink below ledger_root or on dispatches.jsonl -> ValueError!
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

            # Symlinked dispatches.jsonl file itself under a real directory -> ValueError.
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
                head_sha = _init_repo_with_main_dispatches(repo, rel1, seq1_lines)

                # Local working tree drops the prior row -> MUST refuse!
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
                        ledger2,
                        repo_root=repo,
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
                        status1, _ = self._send_proxy_post(proxy.port, upstream)
                        self.assertEqual(status1, 403)
                        self.assertEqual(upstream.count, 0)
                        self.assertFalse(guarded.verified)
                        self.assertIsInstance(guarded.refusal_error, self.mod.MainDispatchMismatchError)

                        # Even if local file is fixed AFTER refusal, failed gate stays LATCHED closed!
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

                    # Fresh GuardedDispatchGate once local matches main line-for-line MUST pass and forward!
                    guarded_ok = self.mod.GuardedDispatchGate(
                        ledger2,
                        repo_root=repo,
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
                            status, _ = self._send_proxy_post(proxy_ok.port, upstream)
                            self.assertEqual(status, 200)
                            self.assertEqual(upstream.count, expected_calls)
                        self.assertTrue(guarded_ok.verified)
                        self.assertIsNotNone(guarded_ok.verification_report)
                    finally:
                        proxy_ok.close()
                finally:
                    ledger2.close()

                # Interrupted seq==2 resume end-to-end: commit the two seq==2 rows onto refs/remotes/origin/main,
                # reopen ledger2 via recover(), wrap in GuardedDispatchGate, and verify next dispatch PASSES!
                resumed_lines = [
                    ln for ln in seq1_proxy_path.read_text(encoding="utf-8").splitlines() if ln
                ]
                self.assertEqual(len(resumed_lines), 3)  # 1 seq-1 row + 2 seq-2 rows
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
                    # Before recover() (backfill_done=False), gate MUST refuse fail-closed!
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
                    proxy_resumed = self.mp.MeteringProxyServer(
                        self.mp.MeteringProxyConfig(
                            model_endpoint=f"http://{upstream.host}:{upstream.port}/v1/messages",
                            network_allowlist=(f"{upstream.host}:{upstream.port}",),
                            prices=self._make_price_snapshot(),
                            profile_max_output_tokens=2_000,
                            bound_context=self._make_bound_ctx("reg-01", part="main"),
                            dispatch_gate=g_resumed,
                            expected_model_version="syn-model-v1",
                            allowed_request_body_keys=("model", "max_tokens", "messages"),
                            allowed_request_headers=("content-type", "accept", "user-agent"),
                            credential_file=cred,
                        )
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

            # Zero-byte committed prior file on main passes for seq >= 2.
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

            # Symlink at local_path refuses.
            sym_file = tmp / "sym.jsonl"
            sym_file.symlink_to(real_file)
            with self.assertRaises(self.mod.MainDispatchUnreadableError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, sym_file, real_file)],
                    expected_main_commit=head_sha,
                )

            # Corrupt JSON, missing trailing newline, CRLF, interleaved prior row after seq==k refuse.
            corrupt_proxy = tmp / "corrupt.jsonl"
            corrupt_proxy.write_text(prior_lines[0] + "\n{not-json\n", encoding="utf-8")
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, real_file, corrupt_proxy)],
                    expected_main_commit=head_sha,
                )

            no_nl = tmp / "no_nl.jsonl"
            no_nl.write_bytes(prior_lines[0].encode("utf-8"))
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, no_nl, real_file)],
                    expected_main_commit=head_sha,
                )

            crlf = tmp / "crlf.jsonl"
            crlf.write_bytes((prior_lines[0] + "\r\n").encode("utf-8"))
            with self.assertRaises(self.mod.MainDispatchMismatchError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, crlf, real_file)],
                    expected_main_commit=head_sha,
                )

            # Interleaved prior row appearing after seq==k row identical across main, local, and proxy -> REFUSE!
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

            # Duplicate targets refuse with ValueError.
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

            # Non-canonical rel paths and relative local_path refuse.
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

            # FIFO refuses immediately without blocking.
            fifo_path = tmp / "fifo.jsonl"
            os.mkfifo(fifo_path)
            with self.assertRaises(self.mod.MainDispatchUnreadableError):
                self.mod.verify_prior_dispatches_against_main(
                    repo_root=repo,
                    authorization_seq=3,
                    targets=[self.mod.DispatchVerificationTarget(rel, fifo_path, real_file)],
                    expected_main_commit=head_sha,
                )

            # Git symlink (mode 120000) committed on refs/remotes/origin/main refuses fail-closed!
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


if __name__ == "__main__":
    unittest.main()
