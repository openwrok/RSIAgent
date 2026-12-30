"""Tests for runner resume, per-arm auth re-verification, pre-first-token 5xx/disconnect reruns, and sole production entrypoint.

Covers plan2:P0-5, plan2:D-32, plan2:D-44, plan2:D-79, plan2:D-85,
plan2:D-105, plan2:D-116, plan2:D-121, and plan2:LC-02a.
Zero paid calls; all tests use local loopback stubs and synthetic fixtures.
"""

from __future__ import annotations

import ast
import fcntl
import http.server
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
RUNNER_DIR = ROOT / "eval" / "runner"
HOST_CONFIG_PATHS_FILE = ROOT / "governance" / "host-config-paths.txt"


def _load_mod(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        ef = getattr(existing, "__file__", None)
        if ef and os.path.realpath(ef) == os.path.realpath(str(path)):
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


def _git(cwd: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_AUTHOR_NAME="test",
        GIT_AUTHOR_EMAIL="test@example.invalid",
        GIT_COMMITTER_NAME="test",
        GIT_COMMITTER_EMAIL="test@example.invalid",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
    )
    res = subprocess.run(
        ["git", *args], cwd=cwd, env=env, capture_output=True, text=True, check=True
    )
    return res.stdout.strip()


def _sample_prices() -> dict[str, Any]:
    return {
        "input_micros_per_mtok": 3_000_000,
        "output_micros_per_mtok": 15_000_000,
        "usage_fields": {
            "input": "input_tokens",
            "output": "output_tokens",
        },
        "other": [],
    }


def _make_git_auth_repo(
    root: Path,
    *,
    budget_line: str = "B-01",
    registration_id: str = "g0-resume-1",
    limit_total: int = 50_000_000,
    part_main: int = 40_000_000,
) -> tuple[Path, str, str]:
    repo = root / "auth-repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    (repo / "governance").mkdir()
    (repo / "governance" / "host-config-paths.txt").write_bytes(
        HOST_CONFIG_PATHS_FILE.read_bytes()
    )
    auth_rel = f"eval/budget/{budget_line}-{registration_id}-seq1.json"
    auth_path = repo / auth_rel
    auth_path.parent.mkdir(parents=True, exist_ok=True)
    auth_doc = {
        "schema": "rsia.budget_authorization.v1",
        "budget_line": budget_line,
        "attempt": 1,
        "registration_id": registration_id,
        "authorization_seq": 1,
        "limit_usd_micros": limit_total,
        "parts": [
            {"part": "canary", "limit_usd_micros": 4_000_000},
            {"part": "main", "limit_usd_micros": part_main},
            {"part": "pilot", "limit_usd_micros": 4_000_000},
            {"part": "smoke", "limit_usd_micros": 2_000_000},
        ],
    }
    auth_path.write_text(json.dumps(auth_doc, indent=2) + "\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial budget auth")
    sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "update-ref", "refs/remotes/origin/main", sha)
    return repo, sha, auth_rel


def _make_task_repo(root: Path, name: str = "task-repo") -> tuple[Path, str]:
    repo = root / name
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    (repo / "app.py").write_text("X = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    return repo, _git(repo, "rev-parse", "HEAD")


def _make_host_config_dir(root: Path, sb: Any) -> tuple[Path, str]:
    cfg_dir = root / "host-config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    moved = [
        ln.strip()
        for ln in HOST_CONFIG_PATHS_FILE.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    (cfg_dir / "hooks.json").write_text('{"hooks":{}}\n', encoding="utf-8")
    (cfg_dir / "mcp.json").write_text('{"mcpServers":{}}\n', encoding="utf-8")
    (cfg_dir / "moved-paths.json").write_text(json.dumps(moved) + "\n", encoding="utf-8")
    _, sha = sb.compute_host_config_digest(cfg_dir)
    return cfg_dir, sha


class _ScriptedUpstream:
    """Programmable local loopback HTTP server supporting 200 JSON, 5xx, 4xx, TCP drop, and SSE."""

    def __init__(self, responses: list[dict[str, Any]], model: str = "syn-model-v1") -> None:
        self.responses = list(responses)
        self.model = model
        self.call_count = 0
        self._lock = threading.Lock()
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                if length > 0:
                    self.rfile.read(length)
                with parent._lock:
                    idx = parent.call_count
                    parent.call_count += 1
                    spec = (
                        parent.responses[idx]
                        if idx < len(parent.responses)
                        else parent.responses[-1]
                    )
                mode = spec.get("mode", "json")
                if mode == "drop_before_headers":
                    self.connection.close()
                    return
                if mode == "sse_pre_token_drop":
                    raw_head = (
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: text/event-stream\r\n"
                        b"Content-Length: 9999\r\n\r\n"
                        b'event: message_start\ndata: {"type":"message_start","message":{"model":"'
                        + parent.model.encode("ascii")
                        + b'","usage":{"input_tokens":100}}}\n\n'
                    )
                    self.wfile.write(raw_head)
                    self.wfile.flush()
                    self.connection.close()
                    return
                if mode == "sse_post_token_drop":
                    raw_head = (
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: text/event-stream\r\n"
                        b"Content-Length: 9999\r\n\r\n"
                        b'event: message_start\ndata: {"type":"message_start","message":{"model":"'
                        + parent.model.encode("ascii")
                        + b'","usage":{"input_tokens":100}}}\n\n'
                        b'event: content_block_delta\ndata: {"type":"content_block_delta","delta":{"type":"text_delta","text":"hi"}}\n\n'
                    )
                    self.wfile.write(raw_head)
                    self.wfile.flush()
                    self.connection.close()
                    return
                status = int(spec.get("status", 200))
                body_obj = spec.get(
                    "body",
                    {
                        "id": f"msg-{idx}",
                        "model": parent.model,
                        "content": [{"type": "text", "text": "ANSWER: ok\n"}],
                        "usage": {"input_tokens": 100, "output_tokens": 50},
                    },
                )
                raw = json.dumps(body_obj).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.host = "127.0.0.1"
        self.port = int(self._srv.server_address[1])
        self._thread = threading.Thread(
            target=self._srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self._thread.start()

    def close(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thread.join(timeout=2.0)


def _post_model_call(proxy_url: str, host_port: str, model: str = "syn-model-v1") -> int:
    import http.client
    import urllib.parse

    parsed = urllib.parse.urlparse(proxy_url)
    body = json.dumps({"model": model, "max_tokens": 2000}).encode("utf-8")
    conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=10)
    try:
        conn.putrequest("POST", "/v1/messages", skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host_port)
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        resp = conn.getresponse()
        resp.read()
        return int(resp.status)
    finally:
        conn.close()


class RunnerResumePerArmAuthAndProdEntryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.runner = _load_mod("rsia_two_arm_runner", RUNNER_DIR / "runner.py")
        cls.mp = cls.runner.metering_proxy
        cls.dl = cls.runner.dispatch_ledger
        cls.sb = cls.runner.sandbox_mod
        cls.run_eval = _load_mod("rsia_run_eval", RUNNER_DIR / "run_eval.py")

    def _make_ledger(self, root: Path, *, reg_id: str = "g0-resume-1") -> Any:
        ledger_dir = root / "ledger"
        series_dir = ledger_dir / "reports" / "gate0" / reg_id
        cfg = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id=reg_id,
            authorization_seq=1,
            limit_total_usd_micros=50_000_000,
            part_limits_usd_micros={
                "smoke": 2_000_000,
                "pilot": 4_000_000,
                "canary": 4_000_000,
                "main": 40_000_000,
            },
            dispatches_path=series_dir / "dispatches.jsonl",
            inflight_log_path=series_dir / "inflight.jsonl",
            ledger_root=ledger_dir,
        )
        ledger = self.dl.HardStopDispatchLedger.initialize_new(cfg)
        self.addCleanup(ledger.close)
        return ledger

    def test_resume_skips_completed_skips_used_attempts_exhausts_with_ledger_spend_appends_manifest_and_locks_dir(
        self,
    ) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="rsia-15c-resume-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        auth_repo, main_sha, _auth_rel = _make_git_auth_repo(root)
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("tok\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        up = _ScriptedUpstream([{"mode": "json", "status": 200}])
        self.addCleanup(up.close)
        ledger = self._make_ledger(root)
        pf = self.runner.make_loopback_test_proxy_factory(
            model_endpoint=f"http://{up.host}:{up.port}/v1/messages",
            network_allowlist=(f"{up.host}:{up.port}",),
            prices=_sample_prices(),
            profile_max_output_tokens=2000,
            ledger=ledger,
            repo_root=auth_repo,
            expected_main_commit=main_sha,
            expected_model_version=up.model,
            allowed_request_body_keys=("model", "max_tokens"),
            allowed_request_headers=("content-type",),
        )

        eval_root = root / "eval-root"
        outcomes_path = root / "out" / "outcomes.jsonl"
        manifest_path = root / "out" / "transcript_manifest.json"
        exposure_path = root / "out" / "exposure.json"
        subtask = self.runner.SubtaskSpec(
            subtask_id="s1",
            prompt="p1",
            answer_file=Path("ans.txt"),
            expected_answer_path=exp_ans,
        )
        plan = [
            self.runner.ArmRunSpec("syn/r", "c1", "No-Mem-Matched", 0, task_repo, base_commit, (subtask,)),
            self.runner.ArmRunSpec("syn/r", "c2", "No-Mem-Matched", 0, task_repo, base_commit, (subtask,)),
            self.runner.ArmRunSpec("syn/r", "c2b", "No-Mem-Matched", 0, task_repo, base_commit, (subtask,)),
            self.runner.ArmRunSpec("syn/r", "c3", "No-Mem-Matched", 0, task_repo, base_commit, (subtask,)),
            self.runner.ArmRunSpec("syn/r", "c4", "No-Mem-Matched", 0, task_repo, base_commit, (subtask,)),
        ]

        # Pre-seed:
        #   - c1: complete first arm via run_all(plan[:1]) so outcomes.jsonl & transcript_manifest.json have real prior data!
        executed_ids: list[str] = []

        def _exec_ok(ctx: Any) -> Any:
            executed_ids.append(ctx.arm_run_id)
            _post_model_call(ctx.proxy_url, f"{up.host}:{up.port}", up.model)
            (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
            return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=10)

        r1 = self.runner.TwoArmRunner(
            registration_id="g0-resume-1",
            level="l2",
            eval_root=eval_root,
            outcomes_path=outcomes_path,
            transcript_manifest_path=manifest_path,
            registration_repo_root=auth_repo,
            registration_commit=main_sha,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=pf,
            arm_loopback_port=18999,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            price_snapshot=_sample_prices(),
            expected_model_version=up.model,
            executor_fn=_exec_ok,
            exposure_ledger_path=exposure_path,
        )
        r1.run_all(plan[:1])
        self.assertEqual(up.call_count, 1)
        prior_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(len(prior_manifest["entries"]), 1)

        # Now pre-seed partial/used attempts for c2, c3, c4:
        def _aid(cid: str, att: int) -> str:
            return self.dl.derive_arm_run_id(
                registration_id="g0-resume-1",
                cluster_id=cid,
                arm="No-Mem-Matched",
                candidate_id=None,
                run_index=0,
                attempt_no=att,
            )

        # c2: attempt 0 has an existing run dir ONLY (with sentinel file that MUST NOT be deleted!).
        c2_a0_dir = eval_root / "g0-resume-1" / "runs" / _aid("c2", 0)
        c2_a0_dir.mkdir(parents=True)
        c2_sentinel = c2_a0_dir / "keep_me.txt"
        c2_sentinel.write_text("do-not-delete\n", encoding="utf-8")

        # c2b: attempt 0 has an exposure ledger entry ONLY (zero run dir, zero ledger row) -> MUST start at attempt 1!
        exp_ledger = self.runner.ExposureLedger(exposure_path)
        exp_ledger.record_before_launch(
            cluster_id="c2b",
            registration_id="g0-resume-1",
            level="l2",
            arm="No-Mem-Matched",
            candidate_id=None,
            run_index=0,
            arm_run_id=_aid("c2b", 0),
        )

        # c3: attempt 0 has an exposure ledger entry; attempt 1 has a dispatch ledger row -> MUST start at attempt 2!
        exp_ledger.record_before_launch(
            cluster_id="c3",
            registration_id="g0-resume-1",
            level="l2",
            arm="No-Mem-Matched",
            candidate_id=None,
            run_index=0,
            arm_run_id=_aid("c3", 0),
        )
        # Write a real dispatch row for c3 attempt 1 through the ledger gate!
        c3_a1_ctx = self.mp.BoundDispatchContext(
            budget_line="B-01",
            registration_id="g0-resume-1",
            preimage=self.mp.ArmRunPreimage("g0-resume-1", "c3", "No-Mem-Matched", None, 0, 1),
            part="main",
            attempt_no=1,
            c_cap_usd_micros=10_000_000,
        )
        c3_p = pf(c3_a1_ctx)
        try:
            _post_model_call(c3_p.base_url, f"{up.host}:{up.port}", up.model)
        finally:
            c3_p.close()

        # c4: attempts 0 (run dir), 1 (exposure), and 2 (ledger dispatch row with real spend) ALL used!
        #     -> MUST write infra_failure final row with cost_usd_micros > 0 from ledger and ZERO new dispatches!
        c4_a0_dir = eval_root / "g0-resume-1" / "runs" / _aid("c4", 0)
        c4_a0_dir.mkdir(parents=True)
        exp_ledger.record_before_launch(
            cluster_id="c4",
            registration_id="g0-resume-1",
            level="l2",
            arm="No-Mem-Matched",
            candidate_id=None,
            run_index=0,
            arm_run_id=_aid("c4", 1),
        )
        c4_a2_ctx = self.mp.BoundDispatchContext(
            budget_line="B-01",
            registration_id="g0-resume-1",
            preimage=self.mp.ArmRunPreimage("g0-resume-1", "c4", "No-Mem-Matched", None, 0, 2),
            part="main",
            attempt_no=2,
            c_cap_usd_micros=10_000_000,
        )
        c4_p = pf(c4_a2_ctx)
        try:
            _post_model_call(c4_p.base_url, f"{up.host}:{up.port}", up.model)
        finally:
            c4_p.close()
        c4_expected_spend = pf.arm_spend_summary([_aid("c4", 0), _aid("c4", 1), _aid("c4", 2)])[
            "cost_usd_micros"
        ]
        self.assertGreater(c4_expected_spend, 0)

        calls_before_resume = up.call_count
        executed_ids.clear()

        # 1) Exclusive lock check: holding .rsia-outcomes.lock MUST refuse concurrent run_all with 0 dispatches!
        lock_file = outcomes_path.parent / ".rsia-outcomes.lock"
        lock_fd = os.open(os.fsencode(str(lock_file)), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            r_locked = self.runner.TwoArmRunner(
                registration_id="g0-resume-1",
                level="l2",
                eval_root=eval_root,
                outcomes_path=outcomes_path,
                transcript_manifest_path=manifest_path,
                registration_repo_root=auth_repo,
                registration_commit=main_sha,
                shared_host_config_dir=cfg_dir,
                expected_hook_config_sha256=hook_sha,
                proxy_factory=pf,
                arm_loopback_port=18999,
                agent_token_source=agent_tok,
                budget_line="B-01",
                part="main",
                c_cap_usd_micros=10_000_000,
                price_snapshot=_sample_prices(),
                expected_model_version=up.model,
                executor_fn=_exec_ok,
                exposure_ledger_path=exposure_path,
                allow_resume=True,
            )
            with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "lock"):
                r_locked.run_all(plan)
            self.assertEqual(up.call_count, calls_before_resume)
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)

        # 2) Run resume cleanly across full 5-cluster plan, tracking every proxy created!
        proxy_ids_created: list[str] = []

        def _spy_pf(bound_ctx: Any) -> Any:
            proxy_ids_created.append(bound_ctx.unit_id)
            return pf(bound_ctx)

        _spy_pf.dispatch_gate = pf.dispatch_gate  # type: ignore[attr-defined]
        _spy_pf.recorded_arm_run_ids = pf.recorded_arm_run_ids  # type: ignore[attr-defined]
        _spy_pf.arm_spend_summary = pf.arm_spend_summary  # type: ignore[attr-defined]

        r_res = self.runner.TwoArmRunner(
            registration_id="g0-resume-1",
            level="l2",
            eval_root=eval_root,
            outcomes_path=outcomes_path,
            transcript_manifest_path=manifest_path,
            registration_repo_root=auth_repo,
            registration_commit=main_sha,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=_spy_pf,
            arm_loopback_port=18999,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            price_snapshot=_sample_prices(),
            expected_model_version=up.model,
            executor_fn=_exec_ok,
            exposure_ledger_path=exposure_path,
            allow_resume=True,
        )
        summary = r_res.run_all(plan)
        self.assertIsNone(summary["result"])
        # Only c2 (attempt 1), c2b (attempt 1), and c3 (attempt 2) executed! c1 skipped, c4 exhausted -> 3 calls!
        self.assertEqual(up.call_count, calls_before_resume + 3)
        self.assertEqual(executed_ids, [_aid("c2", 1), _aid("c2b", 1), _aid("c3", 2)])
        # Zero proxies created for any used attempt (including c2 attempt 0 and c2b attempt 0)!
        self.assertEqual(proxy_ids_created, [_aid("c2", 1), _aid("c2b", 1), _aid("c3", 2)])
        # Sentinel file in c2 attempt 0 MUST still exist (never deleted!).
        self.assertTrue(c2_sentinel.is_file())
        self.assertTrue(c4_a0_dir.is_dir())

        rows = [json.loads(ln) for ln in outcomes_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(rows), 5)
        by_cid = {r["cluster_id"]: r for r in rows}
        self.assertEqual(by_cid["c1"]["arm_run_id"], _aid("c1", 0))
        self.assertEqual(by_cid["c2"]["arm_run_id"], _aid("c2", 1))
        self.assertEqual(by_cid["c2"]["y"], 1)
        self.assertEqual(by_cid["c2b"]["arm_run_id"], _aid("c2b", 1))
        self.assertEqual(by_cid["c2b"]["y"], 1)
        self.assertEqual(by_cid["c3"]["arm_run_id"], _aid("c3", 2))
        self.assertEqual(by_cid["c3"]["y"], 1)
        self.assertEqual(by_cid["c4"]["invalid_reason"], "infra_failure")
        self.assertIsNone(by_cid["c4"]["y"])
        self.assertEqual(by_cid["c4"]["cost_usd_micros"], c4_expected_spend)

        # Manifest MUST preserve prior c1 entry AND append c2 + c2b + c3 + c4 entries (total 5)!
        after_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(len(after_manifest["entries"]), 5)
        self.assertEqual(after_manifest["entries"][0], prior_manifest["entries"][0])
        self.assertEqual(
            [e["cluster_id"] for e in after_manifest["entries"]],
            ["c1", "c2", "c2b", "c3", "c4"],
        )

    def test_per_arm_online_authorization_reverify_stops_before_revoked_arm(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="rsia-15c-reauth-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        auth_repo, main_sha, auth_rel = _make_git_auth_repo(root, registration_id="g0-reauth-1")
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("tok\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        up = _ScriptedUpstream([{"mode": "json", "status": 200}])
        self.addCleanup(up.close)
        ledger = self._make_ledger(root, reg_id="g0-reauth-1")

        # Fake validator controlled by state file: effective=True at startup and Arm 1, then False before Arm 2!
        state_file = root / "validator_state.json"
        call_log_file = root / "validator_calls.txt"
        fake_val = root / "fake_validator.py"
        fake_val.write_text(
            f"""
import json, pathlib, sys
p_log = pathlib.Path({str(call_log_file)!r})
with p_log.open("a", encoding="utf-8") as fh:
    fh.write("call\\n")
st = json.loads(pathlib.Path({str(state_file)!r}).read_text(encoding="utf-8"))
sys.stdout.write(json.dumps(st["report"]))
raise SystemExit(int(st["rc"]))
""",
            encoding="utf-8",
        )

        def _write_state(effective: bool, rc: int = 0) -> None:
            report = {
                "valid": True,
                "history": {
                    "main_ref": "refs/remotes/origin/main",
                    "main_commit": main_sha,
                    "commit_is_main_head": True,
                    "main_is_github_head": True,
                },
                "files": [
                    {
                        "path": auth_rel,
                        "valid": True,
                        "effective": effective,
                        "budget_line": "B-01",
                        "registration_id": "g0-reauth-1",
                        "authorization_seq": 1,
                        "limit_usd_micros": 50_000_000,
                    }
                ],
            }
            state_file.write_text(json.dumps({"rc": rc, "report": report}), encoding="utf-8")

        _write_state(effective=True)
        pf, returned_sha = self.runner.make_verified_bound_proxy_factory(
            ledger=ledger,
            repo_root=auth_repo,
            authorization_file=auth_rel,
            model_endpoint=f"http://{up.host}:{up.port}/v1/messages",
            network_allowlist=(f"{up.host}:{up.port}",),
            prices=_sample_prices(),
            profile_max_output_tokens=2000,
            expected_model_version=up.model,
            allowed_request_body_keys=("model", "max_tokens"),
            allowed_request_headers=("content-type",),
            validator_script=fake_val,
        )
        self.assertEqual(returned_sha, main_sha)
        self.assertTrue(callable(getattr(pf, "reverify_authorization", None)))

        arms_executed: list[str] = []

        def _exec_and_revoke(ctx: Any) -> Any:
            arms_executed.append(ctx.cluster_id)
            _post_model_call(ctx.proxy_url, f"{up.host}:{up.port}", up.model)
            (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
            # Revoke authorization after Arm 1 completes -> Arm 2 MUST NOT launch!
            _write_state(effective=False)
            return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=10)

        subtask = self.runner.SubtaskSpec(
            subtask_id="s1",
            prompt="p1",
            answer_file=Path("ans.txt"),
            expected_answer_path=exp_ans,
        )
        plan = [
            self.runner.ArmRunSpec("syn/r", "c1", "No-Mem-Matched", 0, task_repo, base_commit, (subtask,)),
            self.runner.ArmRunSpec("syn/r", "c2", "No-Mem-Matched", 0, task_repo, base_commit, (subtask,)),
            self.runner.ArmRunSpec("syn/r", "c3", "No-Mem-Matched", 0, task_repo, base_commit, (subtask,)),
        ]
        outcomes_path = root / "out" / "outcomes.jsonl"
        r = self.runner.TwoArmRunner(
            registration_id="g0-reauth-1",
            level="gate0",
            eval_root=root / "eval-root",
            outcomes_path=outcomes_path,
            transcript_manifest_path=root / "out" / "manifest.json",
            registration_repo_root=auth_repo,
            registration_commit=main_sha,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=pf,
            arm_loopback_port=18998,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            price_snapshot=_sample_prices(),
            expected_model_version=up.model,
            executor_fn=_exec_and_revoke,
        )
        summary = r.run_all(plan)
        self.assertEqual(summary["result"], "invalid_budget_stopped")
        self.assertIn("authorization", str(summary["stopped_reason"]))
        self.assertEqual(arms_executed, ["c1"])
        self.assertEqual(up.call_count, 1)
        # Validator called: 1 (startup) + 1 (before c1) + 1 (before c2 -> stopped!) = 3.
        val_calls = call_log_file.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(val_calls), 3)
        rows = [json.loads(ln) for ln in outcomes_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["cluster_id"], "c1")
        self.assertEqual(rows[0]["y"], 1)

    def test_pre_first_token_5xx_and_disconnect_trigger_infra_rerun_while_post_token_drop_and_4xx_do_not(
        self,
    ) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="rsia-15c-pre5xx-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        auth_repo, main_sha, _ = _make_git_auth_repo(root, registration_id="g0-pre5xx-1")
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("tok\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")
        subtask = self.runner.SubtaskSpec(
            subtask_id="s1",
            prompt="p1",
            answer_file=Path("ans.txt"),
            expected_answer_path=exp_ans,
        )

        # Case 1: HTTP 503 on attempt 0 -> infra rerun -> HTTP 200 on attempt 1 -> passes (y=1)!
        up_503 = _ScriptedUpstream(
            [{"mode": "json", "status": 503, "body": {"error": "overloaded"}}, {"mode": "json", "status": 200}]
        )
        self.addCleanup(up_503.close)
        ledger1 = self._make_ledger(root / "l1", reg_id="g0-pre5xx-1")
        pf1 = self.runner.make_loopback_test_proxy_factory(
            model_endpoint=f"http://{up_503.host}:{up_503.port}/v1/messages",
            network_allowlist=(f"{up_503.host}:{up_503.port}",),
            prices=_sample_prices(),
            profile_max_output_tokens=2000,
            ledger=ledger1,
            repo_root=auth_repo,
            expected_main_commit=main_sha,
            expected_model_version=up_503.model,
            allowed_request_body_keys=("model", "max_tokens"),
            allowed_request_headers=("content-type",),
        )
        seen_attempts_1: list[int] = []

        def _exec_1(ctx: Any) -> Any:
            seen_attempts_1.append(ctx.attempt_no)
            _post_model_call(ctx.proxy_url, f"{up_503.host}:{up_503.port}", up_503.model)
            (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
            return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=10)

        r1 = self.runner.TwoArmRunner(
            registration_id="g0-pre5xx-1",
            level="gate0",
            eval_root=root / "e1",
            outcomes_path=root / "o1" / "outcomes.jsonl",
            transcript_manifest_path=root / "o1" / "manifest.json",
            registration_repo_root=auth_repo,
            registration_commit=main_sha,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=pf1,
            arm_loopback_port=18997,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            price_snapshot=_sample_prices(),
            expected_model_version=up_503.model,
            executor_fn=_exec_1,
        )
        s1 = r1.run_all(
            [self.runner.ArmRunSpec("syn/r", "c1", "No-Mem-Matched", 0, task_repo, base_commit, (subtask,))]
        )
        self.assertEqual(seen_attempts_1, [0, 1])
        self.assertEqual(s1["outcomes"][0]["y"], 1)
        self.assertEqual(s1["outcomes"][0]["invalid_reason"], "")

        # Case 2: Pre-first-token drops on ALL 3 attempts (TCP drop, SSE pre-token drop, 500) ->
        #         reruns <= 2 (3 total attempts 0, 1, 2) -> final row infra_failure (y=None)!
        up_drop = _ScriptedUpstream(
            [
                {"mode": "drop_before_headers"},
                {"mode": "sse_pre_token_drop"},
                {"mode": "json", "status": 500, "body": {"error": "internal"}},
            ]
        )
        self.addCleanup(up_drop.close)
        ledger2 = self._make_ledger(root / "l2", reg_id="g0-pre5xx-1")
        pf2 = self.runner.make_loopback_test_proxy_factory(
            model_endpoint=f"http://{up_drop.host}:{up_drop.port}/v1/messages",
            network_allowlist=(f"{up_drop.host}:{up_drop.port}",),
            prices=_sample_prices(),
            profile_max_output_tokens=2000,
            ledger=ledger2,
            repo_root=auth_repo,
            expected_main_commit=main_sha,
            expected_model_version=up_drop.model,
            allowed_request_body_keys=("model", "max_tokens"),
            allowed_request_headers=("content-type",),
        )
        seen_attempts_2: list[int] = []

        def _exec_2(ctx: Any) -> Any:
            seen_attempts_2.append(ctx.attempt_no)
            _post_model_call(ctx.proxy_url, f"{up_drop.host}:{up_drop.port}", up_drop.model)
            (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
            return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=10)

        r2 = self.runner.TwoArmRunner(
            registration_id="g0-pre5xx-1",
            level="gate0",
            eval_root=root / "e2",
            outcomes_path=root / "o2" / "outcomes.jsonl",
            transcript_manifest_path=root / "o2" / "manifest.json",
            registration_repo_root=auth_repo,
            registration_commit=main_sha,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=pf2,
            arm_loopback_port=18996,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            price_snapshot=_sample_prices(),
            expected_model_version=up_drop.model,
            executor_fn=_exec_2,
        )
        s2 = r2.run_all(
            [self.runner.ArmRunSpec("syn/r", "c1", "No-Mem-Matched", 0, task_repo, base_commit, (subtask,))]
        )
        self.assertEqual(seen_attempts_2, [0, 1, 2])
        self.assertEqual(s2["outcomes"][0]["invalid_reason"], "infra_failure")
        self.assertIsNone(s2["outcomes"][0]["y"])

        # Case 3 (negative control per plan2:D-44): SSE disconnect AFTER first token is usage_incomplete,
        # NOT infra_failure, and HTTP 400 is NOT infra_failure -> zero reruns!
        for label, resp_spec, expect_usage_inc in (
            ("post_token_sse_drop", {"mode": "sse_post_token_drop"}, 1),
            ("client_400", {"mode": "json", "status": 400, "body": {"error": "context_too_long"}}, 0),
        ):
            with self.subTest(control=label):
                up_nc = _ScriptedUpstream([resp_spec])
                self.addCleanup(up_nc.close)
                ld_nc = self._make_ledger(root / f"l-{label}", reg_id="g0-pre5xx-1")
                pf_nc = self.runner.make_loopback_test_proxy_factory(
                    model_endpoint=f"http://{up_nc.host}:{up_nc.port}/v1/messages",
                    network_allowlist=(f"{up_nc.host}:{up_nc.port}",),
                    prices=_sample_prices(),
                    profile_max_output_tokens=2000,
                    ledger=ld_nc,
                    repo_root=auth_repo,
                    expected_main_commit=main_sha,
                    expected_model_version=up_nc.model,
                    allowed_request_body_keys=("model", "max_tokens"),
                    allowed_request_headers=("content-type",),
                )
                att_nc: list[int] = []

                def _exec_nc(ctx: Any, host: str = up_nc.host, port: int = up_nc.port, mod: str = up_nc.model, log: list[int] = att_nc) -> Any:
                    log.append(ctx.attempt_no)
                    _post_model_call(ctx.proxy_url, f"{host}:{port}", mod)
                    (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
                    return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=10)

                r_nc = self.runner.TwoArmRunner(
                    registration_id="g0-pre5xx-1",
                    level="gate0",
                    eval_root=root / f"e-{label}",
                    outcomes_path=root / f"o-{label}" / "outcomes.jsonl",
                    transcript_manifest_path=root / f"o-{label}" / "manifest.json",
                    registration_repo_root=auth_repo,
                    registration_commit=main_sha,
                    shared_host_config_dir=cfg_dir,
                    expected_hook_config_sha256=hook_sha,
                    proxy_factory=pf_nc,
                    arm_loopback_port=18995,
                    agent_token_source=agent_tok,
                    budget_line="B-01",
                    part="main",
                    c_cap_usd_micros=10_000_000,
                    price_snapshot=_sample_prices(),
                    expected_model_version=up_nc.model,
                    executor_fn=_exec_nc,
                )
                s_nc = r_nc.run_all(
                    [self.runner.ArmRunSpec("syn/r", "c1", "No-Mem-Matched", 0, task_repo, base_commit, (subtask,))]
                )
                self.assertEqual(att_nc, [0])
                self.assertEqual(s_nc["outcomes"][0]["invalid_reason"], "")
                self.assertEqual(
                    s_nc["outcomes"][0]["usage_incomplete_requests"], expect_usage_inc
                )

    def test_sole_production_entrypoint_enforces_verified_factory_and_grader_bwrap_gate(
        self,
    ) -> None:
        # 1) AST audit: eval/runner/run_eval.py is the ONLY production CLI entrypoint instantiating
        #    TwoArmRunner in eval/runner/ and calls make_verified_bound_proxy_factory exclusively.
        prod_src = (RUNNER_DIR / "run_eval.py").read_text(encoding="utf-8")
        self.assertIn("make_verified_bound_proxy_factory", prod_src)
        self.assertNotIn("_make_bound_proxy_factory", prod_src)
        self.assertNotIn("make_loopback_test_proxy_factory", prod_src)
        self.assertNotIn("MeteringProxyServer(", prod_src)

        cli_two_arm_files: list[str] = []
        for py in sorted(RUNNER_DIR.glob("*.py")):
            if py.name in ("runner.py", "lc02a_smoke.py"):
                continue
            tree = ast.parse(py.read_text(encoding="utf-8"))
            uses_runner = any(
                isinstance(n, ast.Attribute) and n.attr == "TwoArmRunner"
                or isinstance(n, ast.Name) and n.id == "TwoArmRunner"
                for n in ast.walk(tree)
            )
            if uses_runner:
                cli_two_arm_files.append(py.name)
        self.assertEqual(cli_two_arm_files, ["run_eval.py"])

        # 2) Non-loopback endpoint refuses:
        #    - missing bwrap_executor_argv,
        #    - require_bwrap_isolation=False,
        #    - require_grader_bwrap_isolation=False,
        #    - missing grader use_bwrap capability (simulating pre-grader-isolation state!),
        #    - external executor_fn,
        #    - non-None validator_script or non-default main_ref.
        tmp = tempfile.TemporaryDirectory(prefix="rsia-15c-prod-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        auth_repo, main_sha, auth_rel = _make_git_auth_repo(root, registration_id="g0-prod-1")
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("tok\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        ledger = self._make_ledger(root, reg_id="g0-prod-1")
        subtask = self.runner.SubtaskSpec(subtask_id="s1", prompt="p1", test_command=["/usr/bin/true"])
        plan = [
            self.runner.ArmRunSpec("syn/r", "c1", "No-Mem-Matched", 0, task_repo, base_commit, (subtask,))
        ]

        base_kw: dict[str, Any] = {
            "ledger": ledger,
            "repo_root": auth_repo,
            "authorization_file": auth_rel,
            "model_endpoint": "https://api.example.invalid/v1/messages",
            "network_allowlist": ("api.example.invalid",),
            "prices": _sample_prices(),
            "profile_max_output_tokens": 2000,
            "expected_model_version": "syn-model-v1",
            "allowed_request_body_keys": ("model", "max_tokens"),
            "allowed_request_headers": ("content-type",),
            "registration_id": "g0-prod-1",
            "level": "gate0",
            "eval_root": root / "eval-root",
            "outcomes_path": root / "out" / "outcomes.jsonl",
            "transcript_manifest_path": root / "out" / "manifest.json",
            "registration_commit": main_sha,
            "shared_host_config_dir": cfg_dir,
            "expected_hook_config_sha256": hook_sha,
            "arm_loopback_port": 18990,
            "agent_token_source": agent_tok,
            "budget_line": "B-01",
            "part": "main",
            "c_cap_usd_micros": 10_000_000,
            "plan": plan,
            "require_bwrap_isolation": True,
            "require_grader_bwrap_isolation": True,
            "bwrap_executor_argv": ("/usr/bin/true",),
        }

        for label, ov in (
            ("no_bwrap", {"require_bwrap_isolation": False}),
            ("no_grader_bwrap", {"require_grader_bwrap_isolation": False}),
            ("missing_executor_argv", {"bwrap_executor_argv": None}),
            ("external_executor", {"executor_fn": lambda _c: None}),
            ("validator_override", {"validator_script": root / "fake.py"}),
            ("main_ref_override", {"main_ref": "refs/heads/main"}),
        ):
            with self.subTest(refuse=label):
                kw = dict(base_kw)
                kw.update(ov)
                with mock.patch.object(
                    self.run_eval.runner_mod,
                    "make_verified_bound_proxy_factory",
                    wraps=self.run_eval.runner_mod.make_verified_bound_proxy_factory,
                ) as spy_verified_pf:
                    with self.assertRaises(self.runner.PreDispatchCheckError):
                        self.run_eval.run_production_evaluation(**kw)
                    self.assertEqual(
                        spy_verified_pf.call_count,
                        0,
                        f"production entrypoint must fail closed before factory for {label}",
                    )

        # Simulate grader without use_bwrap support -> MUST refuse non-loopback fail-closed!
        with mock.patch.object(self.run_eval, "grader_bwrap_isolation_supported", return_value=False):
            with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "grader"):
                self.run_eval.run_production_evaluation(**base_kw)

        # Positive loopback control through sole production entrypoint (wires allow_resume & per_arm_auth_check)!
        up_lp = _ScriptedUpstream([{"mode": "json", "status": 200}])
        self.addCleanup(up_lp.close)
        exp_ans = root / "expected-prod" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")
        st_file = root / "prod_val_state.json"
        st_file.write_text(
            json.dumps(
                {
                    "valid": True,
                    "history": {
                        "main_ref": "refs/remotes/origin/main",
                        "main_commit": main_sha,
                        "commit_is_main_head": True,
                        "main_is_github_head": True,
                    },
                    "files": [
                        {
                            "path": auth_rel,
                            "valid": True,
                            "effective": True,
                            "budget_line": "B-01",
                            "registration_id": "g0-prod-1",
                            "authorization_seq": 1,
                            "limit_usd_micros": 50_000_000,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        lp_val = root / "lp_validator.py"
        lp_val.write_text(
            f"import pathlib, sys; sys.stdout.write(pathlib.Path({str(st_file)!r}).read_text(encoding='utf-8'))\n",
            encoding="utf-8",
        )
        lp_subtask = self.runner.SubtaskSpec(
            subtask_id="s1",
            prompt="p1",
            answer_file=Path("ans.txt"),
            expected_answer_path=exp_ans,
        )
        lp_plan = [
            self.runner.ArmRunSpec(
                "syn/r", "c1", "No-Mem-Matched", 0, task_repo, base_commit, (lp_subtask,)
            )
        ]

        def _lp_exec(ctx: Any) -> Any:
            _post_model_call(ctx.proxy_url, f"{up_lp.host}:{up_lp.port}", up_lp.model)
            (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
            return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=10)

        prod_sum = self.run_eval.run_production_evaluation(
            ledger=ledger,
            repo_root=auth_repo,
            authorization_file=auth_rel,
            model_endpoint=f"http://{up_lp.host}:{up_lp.port}/v1/messages",
            network_allowlist=(f"{up_lp.host}:{up_lp.port}",),
            prices=_sample_prices(),
            profile_max_output_tokens=2000,
            expected_model_version=up_lp.model,
            allowed_request_body_keys=("model", "max_tokens"),
            allowed_request_headers=("content-type",),
            registration_id="g0-prod-1",
            level="gate0",
            eval_root=root / "eval-prod-lp",
            outcomes_path=root / "out-prod-lp" / "outcomes.jsonl",
            transcript_manifest_path=root / "out-prod-lp" / "manifest.json",
            registration_commit=main_sha,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            arm_loopback_port=18991,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            plan=lp_plan,
            allow_resume=True,
            require_bwrap_isolation=False,
            require_grader_bwrap_isolation=False,
            executor_fn=_lp_exec,
            validator_script=lp_val,
        )
        self.assertIsNone(prod_sum["result"])
        self.assertEqual(prod_sum["verified_main_commit"], main_sha)
        self.assertEqual(prod_sum["outcomes"][0]["y"], 1)
        self.assertEqual(up_lp.call_count, 1)

    def test_whole_arm_rerun_and_crash_resume_per_attempt_spend_reconciles_with_ledger(
        self,
    ) -> None:
        """Every whole-arm rerun and crashed prior attempt's spend is persisted in manifest and reconciles 1:1 with dispatches.jsonl."""
        tmp = tempfile.TemporaryDirectory(prefix="rsia-15c-spend-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        auth_repo, main_sha, _auth_rel = _make_git_auth_repo(root, registration_id="g0-spend-1")
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("tok\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        # Prices: input=3_000_000/Mtok, output=15_000_000/Mtok.
        # Call cost = 2000*3 + 1000*15 = 21_000 micros for attempt 0 (2 calls = 42_000);
        # Call cost = 1000*3 + 500*15 = 10_500 micros for attempt 1 & arm 2 (3 calls each = 31_500 each).
        # Total ledger spend = 42_000 + 31_500 + 31_500 = 105_000; outcome rows sum = 31_500 + 31_500 = 63_000!
        responses = [
            # Arm 1 attempt 0: 2 calls of 21_000 = 42_000, then InfraFailureError on s3!
            {
                "mode": "json",
                "status": 200,
                "body": {
                    "id": "m0a",
                    "model": "syn-model-v1",
                    "content": [{"type": "text", "text": "ok"}],
                    "usage": {"input_tokens": 2_000, "output_tokens": 1_000},
                },
            },
            {
                "mode": "json",
                "status": 200,
                "body": {
                    "id": "m0b",
                    "model": "syn-model-v1",
                    "content": [{"type": "text", "text": "ok"}],
                    "usage": {"input_tokens": 2_000, "output_tokens": 1_000},
                },
            },
            # Remaining calls (Arm 1 attempt 1 x3, Arm 2 attempt 0 x3): 10_500 micros each -> 31_500 per arm!
            {
                "mode": "json",
                "status": 200,
                "body": {
                    "id": "m1",
                    "model": "syn-model-v1",
                    "content": [{"type": "text", "text": "ok"}],
                    "usage": {"input_tokens": 1_000, "output_tokens": 500},
                },
            },
        ]
        up = _ScriptedUpstream(responses)
        self.addCleanup(up.close)
        ledger = self._make_ledger(root / "inrun", reg_id="g0-spend-1")
        pf = self.runner.make_loopback_test_proxy_factory(
            model_endpoint=f"http://{up.host}:{up.port}/v1/messages",
            network_allowlist=(f"{up.host}:{up.port}",),
            prices=_sample_prices(),
            profile_max_output_tokens=2000,
            ledger=ledger,
            repo_root=auth_repo,
            expected_main_commit=main_sha,
            expected_model_version=up.model,
            allowed_request_body_keys=("model", "max_tokens"),
            allowed_request_headers=("content-type",),
        )
        subtasks = tuple(
            self.runner.SubtaskSpec(
                subtask_id=f"s{i}",
                prompt=f"p{i}",
                answer_file=Path(f"ans_{i}.txt"),
                expected_answer_path=exp_ans,
            )
            for i in (1, 2, 3)
        )
        plan = [
            self.runner.ArmRunSpec("syn/r", "c1", "No-Mem-Matched", 0, task_repo, base_commit, subtasks),
            self.runner.ArmRunSpec("syn/r", "c1", "Mem-Min", 0, task_repo, base_commit, subtasks),
        ]

        def _exec_rerun(ctx: Any) -> Any:
            if ctx.arm == "No-Mem-Matched" and ctx.attempt_no == 0 and ctx.subtask.subtask_id == "s3":
                raise self.runner.InfraFailureError("transient host failure after 2 billable calls")
            st = _post_model_call(ctx.proxy_url, f"{up.host}:{up.port}", up.model)
            self.assertEqual(st, 200)
            (ctx.sandbox.worktree_dir / f"ans_{ctx.subtask.subtask_id[1:]}.txt").write_text(
                "ANSWER: ok\n", encoding="utf-8"
            )
            return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=10)

        out_path = root / "out-inrun" / "outcomes.jsonl"
        man_path = root / "out-inrun" / "manifest.json"
        r = self.runner.TwoArmRunner(
            registration_id="g0-spend-1",
            level="gate0",
            eval_root=root / "eval-inrun",
            outcomes_path=out_path,
            transcript_manifest_path=man_path,
            registration_repo_root=auth_repo,
            registration_commit=main_sha,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=pf,
            arm_loopback_port=18993,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            price_snapshot=_sample_prices(),
            expected_model_version=up.model,
            executor_fn=_exec_rerun,
        )
        summary = r.run_all(plan)
        self.assertIsNone(summary["result"])
        # Outcome rows record only the final attempt per arm (31_500 + 31_500 = 63_000).
        self.assertEqual(sum(o["cost_usd_micros"] for o in summary["outcomes"]), 63_000)
        self.assertEqual(summary["total_cost_usd_micros_all_attempts"], 105_000)

        manifest = json.loads(man_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["total_cost_usd_micros_all_attempts"], 105_000)
        self.assertEqual(len(manifest["entries"]), 2)
        e0, e1 = manifest["entries"]
        self.assertEqual(len(e0["attempts"]), 2)
        self.assertEqual(e0["attempts"][0]["attempt_no"], 0)
        self.assertEqual(e0["attempts"][0]["status"], "infra_failure")
        self.assertEqual(e0["attempts"][0]["cost_usd_micros"], 42_000)
        self.assertEqual(e0["attempts"][1]["attempt_no"], 1)
        self.assertEqual(e0["attempts"][1]["status"], "completed")
        self.assertEqual(e0["attempts"][1]["cost_usd_micros"], 31_500)
        self.assertEqual(e0["total_attempts_cost_usd_micros"], 73_500)
        self.assertEqual(len(e1["attempts"]), 1)
        self.assertEqual(e1["attempts"][0]["cost_usd_micros"], 31_500)
        self.assertEqual(e1["total_attempts_cost_usd_micros"], 31_500)

        dispatches_path = (
            root / "inrun" / "ledger" / "reports" / "gate0" / "g0-spend-1" / "dispatches.jsonl"
        )
        rec = self.runner.reconcile_manifest_spend_with_ledger(man_path, dispatches_path)
        self.assertEqual(rec["manifest_total_usd_micros"], 105_000)
        self.assertEqual(rec["ledger_total_usd_micros"], 105_000)
        self.assertEqual(rec["attempts_reconciled"], 3)

        # Tampering 1 (missing attempt even when total spend is preserved by shifting 42_000 onto attempt 1)
        # MUST fail on missing ledger arm_run_id (kills skipping m_cost is None check)!
        bad_man_missing = root / "out-inrun" / "manifest-tampered-missing.json"
        tampered_missing = json.loads(man_path.read_text(encoding="utf-8"))
        att1_inflated = dict(tampered_missing["entries"][0]["attempts"][1])
        att1_inflated["cost_usd_micros"] = 73_500
        tampered_missing["entries"][0]["attempts"] = [att1_inflated]
        tampered_missing["entries"][0]["total_attempts_cost_usd_micros"] = 73_500
        tampered_missing["total_cost_usd_micros_all_attempts"] = 105_000
        bad_man_missing.write_text(json.dumps(tampered_missing), encoding="utf-8")
        with self.assertRaisesRegex(self.runner.RunnerError, "missing from manifest attempts"):
            self.runner.reconcile_manifest_spend_with_ledger(bad_man_missing, dispatches_path)

        # Tampering 2 (all arm_run_ids present and total still 105_000, but 1_000 shifted between attempt 0 and 1)
        # MUST fail on per-attempt spend mismatch (kills skipping m_cost != l_cost check)!
        bad_man_shift = root / "out-inrun" / "manifest-tampered-shift.json"
        tampered_shift = json.loads(man_path.read_text(encoding="utf-8"))
        tampered_shift["entries"][0]["attempts"][0]["cost_usd_micros"] = 41_000
        tampered_shift["entries"][0]["attempts"][1]["cost_usd_micros"] = 32_500
        bad_man_shift.write_text(json.dumps(tampered_shift), encoding="utf-8")
        with self.assertRaisesRegex(self.runner.RunnerError, "spend mismatch for arm_run_id"):
            self.runner.reconcile_manifest_spend_with_ledger(bad_man_shift, dispatches_path)

        # Crash-resume case: attempt 0 spent 42_000 in ledger BEFORE crash (no outcome row yet),
        # then resumed runner skips attempt 0, runs attempt 1 (31_500) + arm 2 (31_500),
        # and manifest STILL reconciles 100% (105_000 == 105_000)!
        up2 = _ScriptedUpstream(responses)
        self.addCleanup(up2.close)
        ledger2 = self._make_ledger(root / "crashres", reg_id="g0-spend-1")
        pf2 = self.runner.make_loopback_test_proxy_factory(
            model_endpoint=f"http://{up2.host}:{up2.port}/v1/messages",
            network_allowlist=(f"{up2.host}:{up2.port}",),
            prices=_sample_prices(),
            profile_max_output_tokens=2000,
            ledger=ledger2,
            repo_root=auth_repo,
            expected_main_commit=main_sha,
            expected_model_version=up2.model,
            allowed_request_body_keys=("model", "max_tokens"),
            allowed_request_headers=("content-type",),
        )
        aid0 = self.dl.derive_arm_run_id(
            registration_id="g0-spend-1",
            cluster_id="c1",
            arm="No-Mem-Matched",
            candidate_id=None,
            run_index=0,
            attempt_no=0,
        )
        pre0 = self.mp.ArmRunPreimage(
            registration_id="g0-spend-1",
            cluster_id="c1",
            arm="No-Mem-Matched",
            candidate_id=None,
            run_index=0,
            attempt_no=0,
        )
        ctx0 = self.mp.BoundDispatchContext(
            budget_line="B-01",
            registration_id="g0-spend-1",
            preimage=pre0,
            part="main",
            attempt_no=0,
            c_cap_usd_micros=10_000_000,
        )
        self.assertEqual(ctx0.unit_id, aid0)
        p0 = pf2(ctx0)
        try:
            self.assertEqual(_post_model_call(p0.base_url, f"{up2.host}:{up2.port}", up2.model), 200)
            self.assertEqual(_post_model_call(p0.base_url, f"{up2.host}:{up2.port}", up2.model), 200)
        finally:
            p0.close()

        out_res = root / "out-crashres" / "outcomes.jsonl"
        man_res = root / "out-crashres" / "manifest.json"
        r_res = self.runner.TwoArmRunner(
            registration_id="g0-spend-1",
            level="gate0",
            eval_root=root / "eval-crashres",
            outcomes_path=out_res,
            transcript_manifest_path=man_res,
            registration_repo_root=auth_repo,
            registration_commit=main_sha,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=pf2,
            arm_loopback_port=18994,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            price_snapshot=_sample_prices(),
            expected_model_version=up2.model,
            executor_fn=lambda ctx: (
                self.assertEqual(_post_model_call(ctx.proxy_url, f"{up2.host}:{up2.port}", up2.model), 200),
                (ctx.sandbox.worktree_dir / f"ans_{ctx.subtask.subtask_id[1:]}.txt").write_text(
                    "ANSWER: ok\n", encoding="utf-8"
                ),
                self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=10),
            )[-1],
            allow_resume=True,
        )
        sum_res = r_res.run_all(plan)
        self.assertEqual(sum_res["total_cost_usd_micros_all_attempts"], 105_000)
        man_res_doc = json.loads(man_res.read_text(encoding="utf-8"))
        self.assertEqual(man_res_doc["entries"][0]["attempts"][0]["arm_run_id"], aid0)
        self.assertEqual(man_res_doc["entries"][0]["attempts"][0]["status"], "prior_used_attempt")
        self.assertEqual(man_res_doc["entries"][0]["attempts"][0]["cost_usd_micros"], 42_000)
        self.assertEqual(man_res_doc["entries"][0]["attempts"][1]["attempt_no"], 1)
        self.assertEqual(man_res_doc["entries"][0]["attempts"][1]["cost_usd_micros"], 31_500)
        dispatches_res = (
            root / "crashres" / "ledger" / "reports" / "gate0" / "g0-spend-1" / "dispatches.jsonl"
        )
        rec_res = self.runner.reconcile_manifest_spend_with_ledger(man_res, dispatches_res)
        self.assertEqual(rec_res["manifest_total_usd_micros"], 105_000)
        self.assertEqual(rec_res["ledger_total_usd_micros"], 105_000)
        self.assertEqual(rec_res["attempts_reconciled"], 3)


if __name__ == "__main__":
    unittest.main()
