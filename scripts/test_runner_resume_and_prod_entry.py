"""Tests for runner resume, per-arm auth re-verification, pre-first-token 5xx/disconnect reruns, and sole production entrypoint.

Covers plan2:P0-5, plan2:D-32, plan2:D-44, plan2:D-79, plan2:D-85,
plan2:D-105, plan2:D-116, plan2:D-121, and plan2:LC-02a.
Zero paid calls; all tests use local loopback stubs and synthetic fixtures.
"""

from __future__ import annotations

import ast
import fcntl
import hashlib
import http.server
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from typing import Any, Mapping
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
RUNNER_DIR = ROOT / "eval" / "runner"
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
HOST_CONFIG_PATHS_FILE = ROOT / "governance" / "host-config-paths.txt"

from test_validate_budget_authorization import BudgetGitHub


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


def _sync_origin_main(repo: Path) -> str:
    """Push current main to local bare origin and fetch so refs/remotes/origin/main is fresh."""
    _git(repo, "push", "-q", "origin", "main")
    _git(repo, "fetch", "-q", "origin")
    return _git(repo, "rev-parse", "refs/remotes/origin/main")


def _make_git_auth_repo(
    root: Path,
    *,
    budget_line: str = "B-01",
    registration_id: str = "g0-resume-1",
    limit_total: int = 50_000_000,
    part_main: int = 40_000_000,
) -> tuple[Path, str, str]:
    repo = root / "auth-repo"
    bare = root / "auth-origin.git"
    repo.mkdir(parents=True, exist_ok=True)
    bare.mkdir(parents=True, exist_ok=True)
    _git(bare, "init", "--bare", "-b", "main", "-q")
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
    _git(repo, "remote", "add", "origin", str(bare))
    sha = _sync_origin_main(repo)
    return repo, sha, auth_rel


def _commit_marker_for_ledger(auth_repo: Path, dl_mod: Any, ledger: Any) -> str:
    """Commit rsia.ledger_init.v1 matching ledger's WAL header onto auth_repo origin/main."""
    cfg = ledger.config
    inst_id = ledger.ledger_instance_id
    assert isinstance(inst_id, str)
    rel = dl_mod.expected_ledger_init_marker_rel_path(cfg.budget_line, cfg.registration_id)
    doc = dl_mod.build_ledger_init_marker_payload(
        cfg,
        ledger_instance_id=inst_id,
        authorization_seq=ledger.wal_header_authorization_seq,
        limit_digest=ledger.wal_header_limit_sha256,
    )
    target = auth_repo / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(dl_mod.canonical_jcs_bytes(doc) + b"\n")
    _git(auth_repo, "add", rel)
    _git(auth_repo, "commit", "-m", f"commit ledger-init marker for {cfg.registration_id}")
    return _sync_origin_main(auth_repo)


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
    _REAL_HOST_GUARDED_PATHS = (
        Path("/var/lib/rsia-eval-ledger"),
        Path("/var/lib/rsia-eval-ledger-init"),
        Path("/var/tmp/rsia-eval-root/ledger"),
    )

    @classmethod
    def setUpClass(cls) -> None:
        cls._initial_host_root_existence = {
            p: os.path.lexists(p) for p in cls._REAL_HOST_GUARDED_PATHS
        }
        cls.runner = _load_mod("rsia_two_arm_runner", RUNNER_DIR / "runner.py")
        cls.mp = cls.runner.metering_proxy
        cls.dl = cls.runner.dispatch_ledger
        cls.sb = cls.runner.sandbox_mod
        cls.run_eval = _load_mod("rsia_run_eval", RUNNER_DIR / "run_eval.py")
        cls._orig_run_eval_main = staticmethod(cls.run_eval.main)

    @classmethod
    def tearDownClass(cls) -> None:
        after = {p: os.path.lexists(p) for p in cls._REAL_HOST_GUARDED_PATHS}
        assert after == cls._initial_host_root_existence, (
            f"test suite modified real host fixed roots: before={cls._initial_host_root_existence}, after={after}"
        )

    def setUp(self) -> None:
        orig_main = self._orig_run_eval_main

        def _guarded_main(*args: Any, **kwargs: Any) -> int:
            for name, actual, forbidden_default in (
                ("run_eval.FIXED_EVAL_ROOT", self.run_eval.FIXED_EVAL_ROOT, Path("/var/tmp/rsia-eval-root")),
                ("dispatch_ledger.FIXED_LEDGER_ROOT", self.dl.FIXED_LEDGER_ROOT, Path("/var/lib/rsia-eval-ledger")),
                ("dispatch_ledger.FIXED_LEDGER_INIT_ROOT", self.dl.FIXED_LEDGER_INIT_ROOT, Path("/var/lib/rsia-eval-ledger-init")),
                ("dispatch_ledger.LOOPBACK_EVAL_ROOT", self.dl.LOOPBACK_EVAL_ROOT, Path("/var/tmp/rsia-eval-loopback")),
                ("dispatch_ledger.LOOPBACK_LEDGER_ROOT", self.dl.LOOPBACK_LEDGER_ROOT, Path("/var/tmp/rsia-eval-loopback/ledger")),
            ):
                if actual == forbidden_default or actual.resolve() == forbidden_default.resolve():
                    raise AssertionError(
                        f"refusing to invoke run_eval.main while {name} still points to real default {forbidden_default}"
                    )
            return orig_main(*args, **kwargs)

        p = mock.patch.object(self.run_eval, "main", side_effect=_guarded_main)
        p.start()
        self.addCleanup(p.stop)

    def _make_owned_temp_base(self, prefix: str) -> Path:
        """Create a 0700 temp directory whose entire ancestor chain passes ownership/mode checks on macOS and Linux CI."""
        euid = os.geteuid()

        def _ancestors_ok(candidate: Path) -> bool:
            try:
                resolved = candidate.resolve()
            except (OSError, RuntimeError):
                return False
            if resolved != candidate or not resolved.is_dir() or resolved.is_symlink():
                return False
            for node in (resolved, *resolved.parents):
                try:
                    st = os.lstat(node)
                except OSError:
                    return False
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                    return False
                if st.st_uid not in (0, euid):
                    return False
                if (stat.S_IMODE(st.st_mode) & 0o022) != 0:
                    return False
            return True

        candidates: list[Path] = [Path(tempfile.gettempdir()).resolve()]
        runner_tmp = os.environ.get("RUNNER_TEMP")
        if runner_tmp:
            candidates.append(Path(runner_tmp).resolve())
        candidates.append(Path.home().resolve())
        candidates.append(ROOT.resolve().parent)

        parent_dir: Path | None = None
        for cand in candidates:
            if _ancestors_ok(cand) and os.access(cand, os.W_OK | os.X_OK):
                parent_dir = cand
                break
        if parent_dir is None:
            self.fail("could not locate writable parent directory with non-group/world-writable ancestors")
        tmp = tempfile.TemporaryDirectory(prefix=prefix, dir=str(parent_dir))
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        os.chmod(base, 0o700)
        return base

    def _patch_budget_github(self, repo_getter: Any) -> tuple[Any, Any]:
        """Patch validate_budget_authorization's owner_approval._run_gh with offline BudgetGitHub."""
        vba = self.runner.main_dispatch_verify_mod._load_budget_validator_module()
        gh = BudgetGitHub(repo_getter)
        return mock.patch.object(vba.owner_approval, "_run_gh", gh), gh

    def _patch_fixed_roots(
        self,
        root: Path,
        *,
        create_persistent_roots: bool = True,
    ) -> tuple[Any, dict[str, Path]]:
        import contextlib

        paths = {
            "fixed_eval_root": root / "fixed-eval-root",
            "fixed_ledger_root": root / "fixed-ledger-root",
            "fixed_init_root": root / "fixed-ledger-init-root",
            "loopback_eval_root": root / "loopback-eval-root",
            "loopback_ledger_root": root / "loopback-eval-root" / "ledger",
        }
        if create_persistent_roots:
            for k in ("fixed_ledger_root", "fixed_init_root"):
                paths[k].mkdir(mode=0o700, exist_ok=True)
                os.chmod(paths[k], 0o700)
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(self.run_eval, "FIXED_EVAL_ROOT", paths["fixed_eval_root"]))
        stack.enter_context(mock.patch.object(self.dl, "FIXED_LEDGER_ROOT", paths["fixed_ledger_root"]))
        stack.enter_context(mock.patch.object(self.dl, "FIXED_LEDGER_INIT_ROOT", paths["fixed_init_root"]))
        stack.enter_context(mock.patch.object(self.dl, "LOOPBACK_EVAL_ROOT", paths["loopback_eval_root"]))
        stack.enter_context(mock.patch.object(self.dl, "LOOPBACK_LEDGER_ROOT", paths["loopback_ledger_root"]))
        return stack, paths

    def _record_direct_spend(
        self,
        ledger_cfg: Any,
        *,
        cluster_id: str = "c-direct",
        cost_usd_micros: int = 18_000,
    ) -> int:
        """Record one settled call directly against a HardStopDispatchLedger (zero network calls)."""
        with self.dl.HardStopDispatchLedger(ledger_cfg) as ledger:
            ledger.recover()
            bound_ctx = self.mp.BoundDispatchContext(
                budget_line=ledger_cfg.budget_line,
                registration_id=ledger_cfg.registration_id,
                preimage=self.mp.ArmRunPreimage(
                    ledger_cfg.registration_id or "no-reg", cluster_id, "No-Mem-Matched", None, 0, 0
                ),
                part="main",
                attempt_no=0,
                c_cap_usd_micros=ledger_cfg.part_limits_usd_micros["main"],
            )
            pre_ctx = self.mp.PreForwardContext(
                bound_context=bound_ctx,
                reserve_u=cost_usd_micros,
            )
            dec = ledger.before_forward(pre_ctx)
            self.assertTrue(dec.allowed, f"expected allowed on direct spend, got {dec}")
            ledger.after_settle(
                pre_ctx,
                dec.token,
                settled_usd_micros=cost_usd_micros,
                settled_by="usage",
                terminal_reason="completed",
            )
            return int(ledger.settled_total_current)

    def _make_ledger(
        self,
        root: Path,
        *,
        reg_id: str = "g0-resume-1",
        limit_total: int = 50_000_000,
        part_main: int = 40_000_000,
    ) -> Any:
        ledger_dir = root / "ledger"
        series_dir = ledger_dir / "reports" / "gate0" / reg_id
        cfg = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id=reg_id,
            authorization_seq=1,
            limit_total_usd_micros=limit_total,
            part_limits_usd_micros={
                "smoke": min(2_000_000, limit_total),
                "pilot": min(4_000_000, limit_total),
                "canary": min(4_000_000, limit_total),
                "main": part_main,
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
        main_sha = _commit_marker_for_ledger(auth_repo, self.dl, ledger)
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
        main_sha = _commit_marker_for_ledger(auth_repo, self.dl, ledger)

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
        main_sha1 = _commit_marker_for_ledger(auth_repo, self.dl, ledger1)
        pf1 = self.runner.make_loopback_test_proxy_factory(
            model_endpoint=f"http://{up_503.host}:{up_503.port}/v1/messages",
            network_allowlist=(f"{up_503.host}:{up_503.port}",),
            prices=_sample_prices(),
            profile_max_output_tokens=2000,
            ledger=ledger1,
            repo_root=auth_repo,
            expected_main_commit=main_sha1,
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
        main_sha2 = _commit_marker_for_ledger(auth_repo, self.dl, ledger2)
        pf2 = self.runner.make_loopback_test_proxy_factory(
            model_endpoint=f"http://{up_drop.host}:{up_drop.port}/v1/messages",
            network_allowlist=(f"{up_drop.host}:{up_drop.port}",),
            prices=_sample_prices(),
            profile_max_output_tokens=2000,
            ledger=ledger2,
            repo_root=auth_repo,
            expected_main_commit=main_sha2,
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
                main_sha_nc = _commit_marker_for_ledger(auth_repo, self.dl, ld_nc)
                pf_nc = self.runner.make_loopback_test_proxy_factory(
                    model_endpoint=f"http://{up_nc.host}:{up_nc.port}/v1/messages",
                    network_allowlist=(f"{up_nc.host}:{up_nc.port}",),
                    prices=_sample_prices(),
                    profile_max_output_tokens=2000,
                    ledger=ld_nc,
                    repo_root=auth_repo,
                    expected_main_commit=main_sha_nc,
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
        main_sha = _commit_marker_for_ledger(auth_repo, self.dl, ledger)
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
            "agent_token_source": agent_tok,
            "budget_line": "B-01",
            "part": "main",
            "c_cap_usd_micros": 10_000_000,
            "plan": plan,
            "expected_runs_per_arm": 1,
            "interim_seed": 7,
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
            ("arm_loopback_port_set", {"arm_loopback_port": 18990}),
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
            expected_runs_per_arm=1,
            interim_seed=7,
            allow_resume=True,
            require_bwrap_isolation=False,
            require_grader_bwrap_isolation=False,
            executor_fn=_lp_exec,
            validator_script=lp_val,
        )
        self.assertIsNone(prod_sum["result"])
        self.assertIsNone(prod_sum["interim_result"])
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
        main_sha_1 = _commit_marker_for_ledger(auth_repo, self.dl, ledger)
        pf = self.runner.make_loopback_test_proxy_factory(
            model_endpoint=f"http://{up.host}:{up.port}/v1/messages",
            network_allowlist=(f"{up.host}:{up.port}",),
            prices=_sample_prices(),
            profile_max_output_tokens=2000,
            ledger=ledger,
            repo_root=auth_repo,
            expected_main_commit=main_sha_1,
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
        main_sha_2 = _commit_marker_for_ledger(auth_repo, self.dl, ledger2)
        pf2 = self.runner.make_loopback_test_proxy_factory(
            model_endpoint=f"http://{up2.host}:{up2.port}/v1/messages",
            network_allowlist=(f"{up2.host}:{up2.port}",),
            prices=_sample_prices(),
            profile_max_output_tokens=2000,
            ledger=ledger2,
            repo_root=auth_repo,
            expected_main_commit=main_sha_2,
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

    def test_in_loop_pre_first_token_5xx_skips_grading_and_next_subtask_before_rerun(
        self,
    ) -> None:
        """A pre-first-token 503 on subtask 1 aborts grading of s1 and skips s2 before rerunning."""
        tmp = tempfile.TemporaryDirectory(prefix="rsia-15c-inloop503-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        auth_repo, main_sha, _ = _make_git_auth_repo(root, registration_id="g0-inloop503-1")
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("tok\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        subtasks = (
            self.runner.SubtaskSpec(
                subtask_id="s1",
                prompt="p1",
                answer_file=Path("ans_1.txt"),
                expected_answer_path=exp_ans,
            ),
            self.runner.SubtaskSpec(
                subtask_id="s2",
                prompt="p2",
                answer_file=Path("ans_2.txt"),
                expected_answer_path=exp_ans,
            ),
        )
        up = _ScriptedUpstream(
            [
                {"mode": "json", "status": 503, "body": {"error": "overloaded"}},
                {"mode": "json", "status": 200},
                {"mode": "json", "status": 200},
            ]
        )
        self.addCleanup(up.close)
        ledger = self._make_ledger(root / "l", reg_id="g0-inloop503-1")
        main_sha = _commit_marker_for_ledger(auth_repo, self.dl, ledger)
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
        executed_pairs: list[tuple[int, str]] = []

        def _exec_two(ctx: Any) -> Any:
            executed_pairs.append((ctx.attempt_no, ctx.subtask.subtask_id))
            _post_model_call(ctx.proxy_url, f"{up.host}:{up.port}", up.model)
            (ctx.sandbox.worktree_dir / f"ans_{ctx.subtask.subtask_id[1:]}.txt").write_text(
                "ANSWER: ok\n", encoding="utf-8"
            )
            return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=10)

        r = self.runner.TwoArmRunner(
            registration_id="g0-inloop503-1",
            level="gate0",
            eval_root=root / "e",
            outcomes_path=root / "o" / "outcomes.jsonl",
            transcript_manifest_path=root / "o" / "manifest.json",
            registration_repo_root=auth_repo,
            registration_commit=main_sha,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=pf,
            arm_loopback_port=18989,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            price_snapshot=_sample_prices(),
            expected_model_version=up.model,
            executor_fn=_exec_two,
        )
        graded_ids: list[str] = []
        orig_grade = r._grade_subtask

        def _spy_grade(worktree_dir: Path, subtask: Any, **kwargs: Any) -> Any:
            graded_ids.append(subtask.subtask_id)
            return orig_grade(worktree_dir, subtask, **kwargs)

        with mock.patch.object(r, "_grade_subtask", side_effect=_spy_grade):
            summary = r.run_all(
                [self.runner.ArmRunSpec("syn/r", "c1", "No-Mem-Matched", 0, task_repo, base_commit, subtasks)]
            )
        self.assertEqual(executed_pairs, [(0, "s1"), (1, "s1"), (1, "s2")])
        self.assertEqual(graded_ids, ["s1", "s2"])
        self.assertEqual(summary["outcomes"][0]["y"], 1)
        self.assertEqual(summary["outcomes"][0]["invalid_reason"], "")

    def test_run_eval_auto_wires_interim_monitor_for_gate0_main_only(self) -> None:
        """run_production_evaluation auto-wires InterimStopMonitor on gate0 main only and refuses external override."""
        tmp = tempfile.TemporaryDirectory(prefix="rsia-15c-interim-wire-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        auth_repo, main_sha, auth_rel = _make_git_auth_repo(root, registration_id="g0-intwire-1")
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("tok\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        st_file = root / "val_state.json"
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
                            "registration_id": "g0-intwire-1",
                            "authorization_seq": 1,
                            "limit_usd_micros": 50_000_000,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        val_script = root / "val.py"
        val_script.write_text(
            f"import pathlib, sys; sys.stdout.write(pathlib.Path({str(st_file)!r}).read_text(encoding='utf-8'))\n",
            encoding="utf-8",
        )
        subtask = self.runner.SubtaskSpec(
            subtask_id="s1",
            prompt="p1",
            answer_file=Path("ans.txt"),
            expected_answer_path=exp_ans,
        )
        plan = []
        for idx in range(41):
            cid = f"c-{idx:02d}"
            plan.append(
                self.runner.ArmRunSpec("syn/r", cid, "No-Mem-Matched", 0, task_repo, base_commit, (subtask,))
            )
            plan.append(
                self.runner.ArmRunSpec("syn/r", cid, "Mem-Min", 0, task_repo, base_commit, (subtask,))
            )

        up = _ScriptedUpstream([{"mode": "json", "status": 200}])
        self.addCleanup(up.close)
        ledger = self._make_ledger(root / "l-main", reg_id="g0-intwire-1")
        main_sha = _commit_marker_for_ledger(auth_repo, self.dl, ledger)
        st_doc = json.loads(st_file.read_text(encoding="utf-8"))
        st_doc["history"]["main_commit"] = main_sha
        st_file.write_text(json.dumps(st_doc), encoding="utf-8")
        executed_clusters_main: list[str] = []

        def _exec_tie(ctx: Any) -> Any:
            executed_clusters_main.append(ctx.cluster_id)
            _post_model_call(ctx.proxy_url, f"{up.host}:{up.port}", up.model)
            (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
            return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=10)

        common_lp = dict(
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
            registration_id="g0-intwire-1",
            level="gate0",
            eval_root=root / "eval-main",
            outcomes_path=root / "out-main" / "outcomes.jsonl",
            transcript_manifest_path=root / "out-main" / "manifest.json",
            registration_commit=main_sha,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            arm_loopback_port=18988,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            plan=plan,
            allow_resume=True,
            require_bwrap_isolation=False,
            require_grader_bwrap_isolation=False,
            executor_fn=_exec_tie,
            validator_script=val_script,
        )

        # Refusals on gate0 main: external on_arm_complete, missing/invalid expected_runs_per_arm or interim_seed.
        for label, extra in (
            ("external_cb", {"expected_runs_per_arm": 1, "interim_seed": 7, "on_arm_complete": lambda _r: True}),
            ("missing_k", {"interim_seed": 7}),
            ("bool_k", {"expected_runs_per_arm": True, "interim_seed": 7}),
            ("missing_seed", {"expected_runs_per_arm": 1}),
            ("bool_seed", {"expected_runs_per_arm": 1, "interim_seed": False}),
        ):
            with self.subTest(refuse=label):
                with self.assertRaises(self.runner.PreDispatchCheckError):
                    self.run_eval.run_production_evaluation(**common_lp, **extra)
        self.assertEqual(up.call_count, 0)

        # Gate 0 main with T == 0 at default 40 valid clusters stops automatically after c-39;
        # cluster 41 (c-40) receives 0 upstream calls!
        summary = self.run_eval.run_production_evaluation(
            **common_lp,
            expected_runs_per_arm=1,
            interim_seed=7,
        )
        self.assertEqual(summary["stopped_reason"], "callback_stop")
        self.assertEqual(len(summary["outcomes"]), 80)
        self.assertEqual(up.call_count, 80)
        self.assertNotIn("c-40", executed_clusters_main)
        self.assertIsNotNone(summary["interim_result"])
        self.assertTrue(summary["interim_result"]["evaluated"])
        self.assertTrue(summary["interim_result"]["should_stop"])
        self.assertEqual(summary["interim_result"]["valid_clusters_seen"], 40)
        self.assertEqual(summary["interim_result"]["checkpoint_4_status"], "not_evaluated")
        self.assertEqual(
            summary["interim_result"]["clusters_evaluated"], [f"c-{i:02d}" for i in range(40)]
        )
        # Summary must remain 100% JSON-serializable for CLI output!
        json.dumps(summary, sort_keys=True)

        # Resuming the exact same command replays existing rows and halts immediately with 0 new calls!
        summary_res = self.run_eval.run_production_evaluation(
            **common_lp,
            expected_runs_per_arm=1,
            interim_seed=7,
        )
        self.assertEqual(summary_res["stopped_reason"], "callback_stop")
        self.assertEqual(up.call_count, 80)
        self.assertNotIn("c-40", executed_clusters_main)
        self.assertTrue(summary_res["interim_result"]["should_stop"])

        # Negative control: part='pilot' MUST NOT attach InterimStopMonitor or require k/seed!
        pilot_plan = plan[:10]
        ledger_p = self._make_ledger(root / "l-pilot", reg_id="g0-intwire-1")
        main_sha_p = _commit_marker_for_ledger(auth_repo, self.dl, ledger_p)
        st_doc_p = json.loads(st_file.read_text(encoding="utf-8"))
        st_doc_p["history"]["main_commit"] = main_sha_p
        st_file.write_text(json.dumps(st_doc_p), encoding="utf-8")
        up_p = _ScriptedUpstream([{"mode": "json", "status": 200}])
        self.addCleanup(up_p.close)
        seen_cb: list[str] = []

        def _exec_pilot(ctx: Any) -> Any:
            _post_model_call(ctx.proxy_url, f"{up_p.host}:{up_p.port}", up_p.model)
            (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
            return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=10)

        pilot_sum = self.run_eval.run_production_evaluation(
            ledger=ledger_p,
            repo_root=auth_repo,
            authorization_file=auth_rel,
            model_endpoint=f"http://{up_p.host}:{up_p.port}/v1/messages",
            network_allowlist=(f"{up_p.host}:{up_p.port}",),
            prices=_sample_prices(),
            profile_max_output_tokens=2000,
            expected_model_version=up_p.model,
            allowed_request_body_keys=("model", "max_tokens"),
            allowed_request_headers=("content-type",),
            registration_id="g0-intwire-1",
            level="gate0",
            eval_root=root / "eval-pilot",
            outcomes_path=root / "out-pilot" / "outcomes.jsonl",
            transcript_manifest_path=root / "out-pilot" / "manifest.json",
            registration_commit=main_sha,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            arm_loopback_port=18987,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="pilot",
            c_cap_usd_micros=None,
            plan=pilot_plan,
            on_arm_complete=lambda row: (seen_cb.append(row["cluster_id"]), True)[1],
            allow_resume=True,
            require_bwrap_isolation=False,
            require_grader_bwrap_isolation=False,
            executor_fn=_exec_pilot,
            validator_script=val_script,
        )
        self.assertIsNone(pilot_sum["stopped_reason"])
        self.assertIsNone(pilot_sum["interim_result"])
        self.assertEqual(len(pilot_sum["outcomes"]), 10)
        self.assertEqual(len(seen_cb), 10)

    def test_durable_halt_marker_blocks_resume_across_cleanup_budget_and_auth_failures(
        self,
    ) -> None:
        """halt.json is written atomically before outcome append and permanently blocks resume with zero dispatches."""
        import inspect

        init_params = set(inspect.signature(self.runner.TwoArmRunner.__init__).parameters)
        for forbidden_flag in (
            "clear_halt",
            "ignore_halt",
            "reset_halt",
            "force_resume",
            "allow_resume_after_halt",
        ):
            self.assertNotIn(forbidden_flag, init_params)

        tmp = tempfile.TemporaryDirectory(prefix="rsia-15c-halt-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        auth_repo, main_sha, auth_rel = _make_git_auth_repo(root, registration_id="g0-halt-1")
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
        plan = [
            self.runner.ArmRunSpec("syn/r", "c1", "No-Mem-Matched", 0, task_repo, base_commit, (subtask,)),
            self.runner.ArmRunSpec("syn/r", "c1", "Mem-Min", 0, task_repo, base_commit, (subtask,)),
        ]

        # 1) Unconfirmed cleanup -> halt.json written BEFORE _append_outcome_row; resume does 0 bwrap/proxy/sandbox/dispatch!
        up1 = _ScriptedUpstream([{"mode": "json", "status": 200}])
        self.addCleanup(up1.close)
        ld1 = self._make_ledger(root / "l1", reg_id="g0-halt-1")
        main_sha1 = _commit_marker_for_ledger(auth_repo, self.dl, ld1)
        pf1 = self.runner.make_loopback_test_proxy_factory(
            model_endpoint=f"http://{up1.host}:{up1.port}/v1/messages",
            network_allowlist=(f"{up1.host}:{up1.port}",),
            prices=_sample_prices(),
            profile_max_output_tokens=2000,
            ledger=ld1,
            repo_root=auth_repo,
            expected_main_commit=main_sha1,
            expected_model_version=up1.model,
            allowed_request_body_keys=("model", "max_tokens"),
            allowed_request_headers=("content-type",),
        )
        out1 = root / "out1" / "outcomes.jsonl"
        man1 = root / "out1" / "manifest.json"
        halt1 = out1.parent / "halt.json"

        def _exec_cleanup_err(_ctx: Any) -> Any:
            raise self.runner.bwrap_mod.BwrapCleanupError("echild unconfirmed")

        r1 = self.runner.TwoArmRunner(
            registration_id="g0-halt-1",
            level="gate0",
            eval_root=root / "e1",
            outcomes_path=out1,
            transcript_manifest_path=man1,
            registration_repo_root=auth_repo,
            registration_commit=main_sha,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=pf1,
            arm_loopback_port=18986,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            price_snapshot=_sample_prices(),
            expected_model_version=up1.model,
            executor_fn=_exec_cleanup_err,
            allow_resume=True,
        )
        halt_present_before_append: list[bool] = []
        orig_append1 = r1._append_outcome_row

        def _spy_append1(row: Any) -> None:
            halt_present_before_append.append(halt1.is_file())
            orig_append1(row)

        with mock.patch.object(r1, "_append_outcome_row", side_effect=_spy_append1):
            s1 = r1.run_all(plan)
        self.assertEqual(halt_present_before_append, [True])
        self.assertTrue(s1["halted_unconfirmed_cleanup"])
        self.assertEqual(s1["stopped_reason"], "cleanup_unconfirmed")
        self.assertEqual(s1["result"], "invalid")
        h1_doc = json.loads(halt1.read_text(encoding="utf-8"))
        self.assertEqual(h1_doc["reason"], "cleanup_unconfirmed")
        self.assertEqual(h1_doc["result"], "invalid")
        self.assertEqual(h1_doc["registration_id"], "g0-halt-1")

        # Attempt to resume with allow_resume=True -> ZERO self_check_bwrap, proxy, sandbox, or upstream calls!
        proxy_calls_1: list[Any] = []
        r1_res = self.runner.TwoArmRunner(
            registration_id="g0-halt-1",
            level="gate0",
            eval_root=root / "e1",
            outcomes_path=out1,
            transcript_manifest_path=man1,
            registration_repo_root=auth_repo,
            registration_commit=main_sha,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=lambda ctx: (proxy_calls_1.append(ctx), pf1(ctx))[1],
            arm_loopback_port=18986,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            price_snapshot=_sample_prices(),
            expected_model_version=up1.model,
            executor_fn=_exec_cleanup_err,
            allow_resume=True,
            require_bwrap_isolation=True,
            bwrap_executor_argv=("/usr/bin/true",),
        )
        with (
            mock.patch.object(self.runner.bwrap_mod, "self_check_bwrap") as spy_bwrap,
            mock.patch.object(self.runner.sandbox_mod, "prepare_sandbox") as spy_sb,
        ):
            s1_res = r1_res.run_all(plan)
        self.assertEqual(spy_bwrap.call_count, 0)
        self.assertEqual(spy_sb.call_count, 0)
        self.assertEqual(proxy_calls_1, [])
        self.assertEqual(up1.call_count, 0)
        self.assertTrue(s1_res["halted_unconfirmed_cleanup"])
        self.assertEqual(s1_res["stopped_reason"], "cleanup_unconfirmed")
        self.assertEqual(s1_res["result"], "invalid")
        self.assertEqual(len(s1_res["outcomes"]), 1)

        # Marker-only without outcomes.jsonl (simulates crash right after writing halt.json before row append):
        out1.unlink()
        proxy_calls_1b: list[Any] = []
        r1_marker_only = self.runner.TwoArmRunner(
            registration_id="g0-halt-1",
            level="gate0",
            eval_root=root / "e1",
            outcomes_path=out1,
            transcript_manifest_path=man1,
            registration_repo_root=auth_repo,
            registration_commit=main_sha,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=lambda ctx: (proxy_calls_1b.append(ctx), pf1(ctx))[1],
            arm_loopback_port=18986,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            price_snapshot=_sample_prices(),
            expected_model_version=up1.model,
            executor_fn=_exec_cleanup_err,
            allow_resume=True,
            require_bwrap_isolation=True,
            bwrap_executor_argv=("/usr/bin/true",),
        )
        with (
            mock.patch.object(self.runner.bwrap_mod, "self_check_bwrap") as spy_bwrap_1b,
            mock.patch.object(self.runner.sandbox_mod, "prepare_sandbox") as spy_sb_1b,
        ):
            s1_marker_only = r1_marker_only.run_all(plan)
        self.assertEqual(spy_bwrap_1b.call_count, 0)
        self.assertEqual(spy_sb_1b.call_count, 0)
        self.assertEqual(proxy_calls_1b, [])
        self.assertEqual(up1.call_count, 0)
        self.assertTrue(s1_marker_only["halted_unconfirmed_cleanup"])
        self.assertEqual(s1_marker_only["stopped_reason"], "cleanup_unconfirmed")
        self.assertEqual(s1_marker_only["result"], "invalid")
        self.assertEqual(s1_marker_only["outcomes"], [])

        # 2) Budget stop -> halt.json written BEFORE _append_outcome_row; resume blocked BOTH with halt.json AND via budget_stopped row alone!
        up2 = _ScriptedUpstream([{"mode": "json", "status": 200}])
        self.addCleanup(up2.close)
        ld2 = self._make_ledger(root / "l2", reg_id="g0-halt-1", limit_total=1, part_main=1)
        main_sha2 = _commit_marker_for_ledger(auth_repo, self.dl, ld2)
        pf2 = self.runner.make_loopback_test_proxy_factory(
            model_endpoint=f"http://{up2.host}:{up2.port}/v1/messages",
            network_allowlist=(f"{up2.host}:{up2.port}",),
            prices=_sample_prices(),
            profile_max_output_tokens=2000,
            ledger=ld2,
            repo_root=auth_repo,
            expected_main_commit=main_sha2,
            expected_model_version=up2.model,
            allowed_request_body_keys=("model", "max_tokens"),
            allowed_request_headers=("content-type",),
        )
        out2 = root / "out2" / "outcomes.jsonl"
        man2 = root / "out2" / "manifest.json"
        halt2 = out2.parent / "halt.json"

        def _exec_post2(ctx: Any) -> Any:
            _post_model_call(ctx.proxy_url, f"{up2.host}:{up2.port}", up2.model)
            return self.runner.ExecutorSessionResult(transcript="ok\n", elapsed_ms=10)

        r2 = self.runner.TwoArmRunner(
            registration_id="g0-halt-1",
            level="gate0",
            eval_root=root / "e2",
            outcomes_path=out2,
            transcript_manifest_path=man2,
            registration_repo_root=auth_repo,
            registration_commit=main_sha,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=pf2,
            arm_loopback_port=18985,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            price_snapshot=_sample_prices(),
            expected_model_version=up2.model,
            executor_fn=_exec_post2,
            allow_resume=True,
        )
        halt2_before_append: list[bool] = []
        orig_append2 = r2._append_outcome_row

        def _spy_append2(row: Any) -> None:
            halt2_before_append.append(halt2.is_file())
            orig_append2(row)

        with mock.patch.object(r2, "_append_outcome_row", side_effect=_spy_append2):
            s2 = r2.run_all(plan)
        self.assertEqual(halt2_before_append, [True])
        self.assertEqual(s2["result"], "invalid_budget_stopped")
        self.assertEqual(s2["stopped_reason"], "budget_stopped")
        self.assertEqual(json.loads(halt2.read_text(encoding="utf-8"))["reason"], "budget_stopped")

        for mode in ("with_halt_file", "row_only_without_halt_file"):
            with self.subTest(budget_resume=mode):
                if mode == "row_only_without_halt_file":
                    halt2.unlink()
                proxy_calls_2: list[Any] = []
                r2_res = self.runner.TwoArmRunner(
                    registration_id="g0-halt-1",
                    level="gate0",
                    eval_root=root / "e2",
                    outcomes_path=out2,
                    transcript_manifest_path=man2,
                    registration_repo_root=auth_repo,
                    registration_commit=main_sha,
                    shared_host_config_dir=cfg_dir,
                    expected_hook_config_sha256=hook_sha,
                    proxy_factory=lambda ctx: (proxy_calls_2.append(ctx), pf2(ctx))[1],
                    arm_loopback_port=18985,
                    agent_token_source=agent_tok,
                    budget_line="B-01",
                    part="main",
                    c_cap_usd_micros=10_000_000,
                    price_snapshot=_sample_prices(),
                    expected_model_version=up2.model,
                    executor_fn=_exec_post2,
                    allow_resume=True,
                )
                with (
                    mock.patch.object(self.runner.bwrap_mod, "self_check_bwrap") as spy_b2,
                    mock.patch.object(self.runner.sandbox_mod, "prepare_sandbox") as spy_s2,
                ):
                    s2_res = r2_res.run_all(plan)
                self.assertEqual(spy_b2.call_count, 0)
                self.assertEqual(spy_s2.call_count, 0)
                self.assertEqual(proxy_calls_2, [])
                self.assertEqual(up2.call_count, 0)
                self.assertEqual(s2_res["result"], "invalid_budget_stopped")
                self.assertEqual(s2_res["stopped_reason"], "budget_stopped")

        # 3) Per-attempt auth failure writes halt.json and blocks resume even if auth later becomes valid!
        up3 = _ScriptedUpstream([{"mode": "json", "status": 200}])
        self.addCleanup(up3.close)
        ld3 = self._make_ledger(root / "l3", reg_id="g0-halt-1")
        main_sha3 = _commit_marker_for_ledger(auth_repo, self.dl, ld3)
        pf3 = self.runner.make_loopback_test_proxy_factory(
            model_endpoint=f"http://{up3.host}:{up3.port}/v1/messages",
            network_allowlist=(f"{up3.host}:{up3.port}",),
            prices=_sample_prices(),
            profile_max_output_tokens=2000,
            ledger=ld3,
            repo_root=auth_repo,
            expected_main_commit=main_sha3,
            expected_model_version=up3.model,
            allowed_request_body_keys=("model", "max_tokens"),
            allowed_request_headers=("content-type",),
        )
        out3 = root / "out3" / "outcomes.jsonl"
        man3 = root / "out3" / "manifest.json"
        halt3 = out3.parent / "halt.json"

        r3 = self.runner.TwoArmRunner(
            registration_id="g0-halt-1",
            level="gate0",
            eval_root=root / "e3",
            outcomes_path=out3,
            transcript_manifest_path=man3,
            registration_repo_root=auth_repo,
            registration_commit=main_sha,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=pf3,
            arm_loopback_port=18984,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            price_snapshot=_sample_prices(),
            expected_model_version=up3.model,
            executor_fn=_exec_post2,
            per_arm_auth_check=lambda: (_ for _ in ()).throw(
                self.runner.PreDispatchCheckError("revoked")
            ),
            allow_resume=True,
        )
        s3 = r3.run_all(plan)
        self.assertEqual(s3["result"], "invalid_budget_stopped")
        self.assertIn("authorization_reverify_failed", str(s3["stopped_reason"]))
        self.assertTrue(halt3.is_file())
        self.assertEqual(up3.call_count, 0)

        # Auth check restored to passing -> resume STILL blocked by halt.json!
        proxy_calls_3: list[Any] = []
        r3_res = self.runner.TwoArmRunner(
            registration_id="g0-halt-1",
            level="gate0",
            eval_root=root / "e3",
            outcomes_path=out3,
            transcript_manifest_path=man3,
            registration_repo_root=auth_repo,
            registration_commit=main_sha,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=lambda ctx: (proxy_calls_3.append(ctx), pf3(ctx))[1],
            arm_loopback_port=18984,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            price_snapshot=_sample_prices(),
            expected_model_version=up3.model,
            executor_fn=_exec_post2,
            per_arm_auth_check=lambda: None,
            allow_resume=True,
        )
        s3_res = r3_res.run_all(plan)
        self.assertEqual(proxy_calls_3, [])
        self.assertEqual(up3.call_count, 0)
        self.assertEqual(s3_res["result"], "invalid_budget_stopped")
        self.assertIn("authorization_reverify_failed", str(s3_res["stopped_reason"]))

    def test_per_attempt_auth_reverify_stops_infra_rerun_when_revoked_mid_arm(self) -> None:
        """Authorization revocation during attempt 0 blocks attempt 1 rerun with zero dispatches."""
        tmp = tempfile.TemporaryDirectory(prefix="rsia-15c-auth-rerun-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        auth_repo, main_sha, auth_rel = _make_git_auth_repo(root, registration_id="g0-authrerun-1")
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("tok\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        state_file = root / "auth_state.json"
        call_log = root / "auth_calls.log"

        def _write_state(effective: bool) -> None:
            state_file.write_text(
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
                                "effective": effective,
                                "budget_line": "B-01",
                                "registration_id": "g0-authrerun-1",
                                "authorization_seq": 1,
                                "limit_usd_micros": 50_000_000,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

        _write_state(True)
        val_script = root / "val_rerun.py"
        val_script.write_text(
            "import pathlib, sys\n"
            f"with pathlib.Path({str(call_log)!r}).open('a', encoding='utf-8') as f: f.write('call\\n')\n"
            f"sys.stdout.write(pathlib.Path({str(state_file)!r}).read_text(encoding='utf-8'))\n",
            encoding="utf-8",
        )
        up = _ScriptedUpstream(
            [{"mode": "json", "status": 503, "body": {"error": "overloaded"}}, {"mode": "json", "status": 200}]
        )
        self.addCleanup(up.close)
        ledger = self._make_ledger(root / "l", reg_id="g0-authrerun-1")
        main_sha = _commit_marker_for_ledger(auth_repo, self.dl, ledger)
        _write_state(True)
        pf, _ = self.runner.make_verified_bound_proxy_factory(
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
            validator_script=val_script,
        )
        subtask = self.runner.SubtaskSpec(
            subtask_id="s1",
            prompt="p1",
            answer_file=Path("ans.txt"),
            expected_answer_path=exp_ans,
        )
        attempts_ran: list[int] = []

        def _exec_revoke_on_att0(ctx: Any) -> Any:
            attempts_ran.append(ctx.attempt_no)
            _post_model_call(ctx.proxy_url, f"{up.host}:{up.port}", up.model)
            _write_state(False)
            return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=10)

        out_p = root / "out" / "outcomes.jsonl"
        r = self.runner.TwoArmRunner(
            registration_id="g0-authrerun-1",
            level="gate0",
            eval_root=root / "eval",
            outcomes_path=out_p,
            transcript_manifest_path=root / "out" / "manifest.json",
            registration_repo_root=auth_repo,
            registration_commit=main_sha,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=pf,
            arm_loopback_port=18983,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            price_snapshot=_sample_prices(),
            expected_model_version=up.model,
            executor_fn=_exec_revoke_on_att0,
            allow_resume=True,
        )
        summary = r.run_all(
            [self.runner.ArmRunSpec("syn/r", "c1", "No-Mem-Matched", 0, task_repo, base_commit, (subtask,))]
        )
        self.assertEqual(attempts_ran, [0])
        self.assertEqual(up.call_count, 1)
        self.assertEqual(summary["result"], "invalid_budget_stopped")
        self.assertIn("authorization_reverify_failed", str(summary["stopped_reason"]))
        self.assertEqual(summary["outcomes"], [])
        self.assertTrue((out_p.parent / "halt.json").is_file())
        # Validator calls: 1 (startup) + 1 (attempt 0) + 1 (attempt 1 -> revoked!) = 3!
        self.assertEqual(len(call_log.read_text(encoding="utf-8").splitlines()), 3)

    def test_resume_recovers_missing_manifest_entries_from_ledger_and_transcripts(self) -> None:
        """A crash between outcome append and manifest write is recovered on resume before dispatching new arms."""
        tmp = tempfile.TemporaryDirectory(prefix="rsia-15c-manrec-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        auth_repo, main_sha, _ = _make_git_auth_repo(root, registration_id="g0-manrec-1")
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
        plan = [
            self.runner.ArmRunSpec("syn/r", "c1", "No-Mem-Matched", 0, task_repo, base_commit, (subtask,)),
            self.runner.ArmRunSpec("syn/r", "c1", "Mem-Min", 0, task_repo, base_commit, (subtask,)),
        ]
        # Attempt 0 of Arm 1 spends 21_000 micros then raises InfraFailureError;
        # Attempt 1 of Arm 1 spends 10_500 micros and completes, then crashes BEFORE writing manifest!
        # On resume, Arm 1's manifest entry (both attempts: 21_000 + 10_500, plus transcript hash!)
        # is recovered BEFORE Arm 2 (10_500 micros) is dispatched!
        responses = [
            {
                "mode": "json",
                "status": 200,
                "body": {
                    "id": "m0",
                    "model": "syn-model-v1",
                    "content": [{"type": "text", "text": "ok"}],
                    "usage": {"input_tokens": 2_000, "output_tokens": 1_000},
                },
            },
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
        ledger = self._make_ledger(root / "l", reg_id="g0-manrec-1")
        main_sha = _commit_marker_for_ledger(auth_repo, self.dl, ledger)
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
        out_p = root / "out" / "outcomes.jsonl"
        man_p = root / "out" / "manifest.json"

        def _exec_first_run(ctx: Any) -> Any:
            _post_model_call(ctx.proxy_url, f"{up.host}:{up.port}", up.model)
            if ctx.arm == "No-Mem-Matched" and ctx.attempt_no == 0:
                raise self.runner.InfraFailureError("crash after billable call")
            (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
            return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=10)

        r1 = self.runner.TwoArmRunner(
            registration_id="g0-manrec-1",
            level="gate0",
            eval_root=root / "eval",
            outcomes_path=out_p,
            transcript_manifest_path=man_p,
            registration_repo_root=auth_repo,
            registration_commit=main_sha,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=pf,
            arm_loopback_port=18982,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            price_snapshot=_sample_prices(),
            expected_model_version=up.model,
            executor_fn=_exec_first_run,
            allow_resume=True,
        )
        with mock.patch.object(
            r1, "_write_transcript_manifest", side_effect=RuntimeError("simulated crash before manifest")
        ):
            with self.assertRaisesRegex(RuntimeError, "simulated crash before manifest"):
                r1.run_all(plan)

        self.assertTrue(out_p.is_file())
        self.assertFalse(man_p.exists())

        manifest_seen_before_arm2: list[dict[str, Any]] = []

        def _exec_resume(ctx: Any) -> Any:
            self.assertEqual(ctx.arm, "Mem-Min")
            # Arm 1 MUST already be recovered in manifest.json before Arm 2 is dispatched!
            self.assertTrue(man_p.is_file())
            manifest_seen_before_arm2.append(json.loads(man_p.read_text(encoding="utf-8")))
            _post_model_call(ctx.proxy_url, f"{up.host}:{up.port}", up.model)
            (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
            return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=10)

        r2 = self.runner.TwoArmRunner(
            registration_id="g0-manrec-1",
            level="gate0",
            eval_root=root / "eval",
            outcomes_path=out_p,
            transcript_manifest_path=man_p,
            registration_repo_root=auth_repo,
            registration_commit=main_sha,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=pf,
            arm_loopback_port=18982,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            price_snapshot=_sample_prices(),
            expected_model_version=up.model,
            executor_fn=_exec_resume,
            allow_resume=True,
        )
        summary = r2.run_all(plan)
        self.assertEqual(len(manifest_seen_before_arm2), 1)
        rec_e0 = manifest_seen_before_arm2[0]["entries"][0]
        self.assertTrue(rec_e0["recovered"])
        self.assertEqual(rec_e0["total_attempts_cost_usd_micros"], 31_500)
        self.assertEqual(len(rec_e0["attempts"]), 2)
        self.assertEqual(len(rec_e0["subtasks"]), 1)
        import hashlib

        self.assertEqual(
            rec_e0["subtasks"][0]["sha256"],
            hashlib.sha256(b"ANSWER: ok\n").hexdigest(),
        )
        self.assertEqual(summary["total_cost_usd_micros_all_attempts"], 42_000)

        dispatches_p = (
            root / "l" / "ledger" / "reports" / "gate0" / "g0-manrec-1" / "dispatches.jsonl"
        )
        reconciled = self.runner.reconcile_manifest_spend_with_ledger(man_p, dispatches_p)
        self.assertEqual(reconciled["manifest_total_usd_micros"], 42_000)
        self.assertEqual(reconciled["ledger_total_usd_micros"], 42_000)
        self.assertEqual(reconciled["attempts_reconciled"], 3)

        # Also verify recovery when transcripts/ dir is absent (e.g. legacy/incomplete dir): subtasks=[] and still reconciles!
        import shutil

        for run_d in (root / "eval" / "g0-manrec-1" / "runs").iterdir():
            t_dir = run_d / "transcripts"
            if t_dir.exists():
                shutil.rmtree(t_dir)
        man_p.unlink()
        r3 = self.runner.TwoArmRunner(
            registration_id="g0-manrec-1",
            level="gate0",
            eval_root=root / "eval",
            outcomes_path=out_p,
            transcript_manifest_path=man_p,
            registration_repo_root=auth_repo,
            registration_commit=main_sha,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=pf,
            arm_loopback_port=18982,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            price_snapshot=_sample_prices(),
            expected_model_version=up.model,
            executor_fn=_exec_resume,
            allow_resume=True,
        )
        summary3 = r3.run_all(plan)
        self.assertEqual(summary3["total_cost_usd_micros_all_attempts"], 42_000)
        man3 = json.loads(man_p.read_text(encoding="utf-8"))
        self.assertEqual(len(man3["entries"]), 2)
        self.assertTrue(all(e["recovered"] for e in man3["entries"]))
        self.assertTrue(all(e["subtasks"] == [] for e in man3["entries"]))
        reconciled3 = self.runner.reconcile_manifest_spend_with_ledger(man_p, dispatches_p)
        self.assertEqual(reconciled3["manifest_total_usd_micros"], 42_000)
        self.assertEqual(reconciled3["ledger_total_usd_micros"], 42_000)

    def _base_cli_run_config(
        self,
        *,
        work_dir: Path,
        auth_repo: Path,
        main_sha: str,
        auth_rel: str,
        task_repo: Path,
        base_commit: str,
        cfg_dir: Path,
        hook_sha: str,
        agent_tok: Path,
        exp_ans: Path,
        endpoint: str,
        allowlist: list[str],
        reg_id: str = "g0-fixedroot-1",
        budget_line: str = "B-01",
        limit_total: int = 25_000,
        part_main: int = 25_000,
    ) -> dict[str, Any]:
        cfg_dict: dict[str, Any] = {
            "ledger": {
                "budget_line": budget_line,
                "registration_id": reg_id,
                "authorization_seq": 1,
                "limit_total_usd_micros": limit_total,
                "part_limits_usd_micros": {
                    "smoke": 2_000_000 if limit_total >= 10_000_000 else 0,
                    "pilot": 4_000_000 if limit_total >= 10_000_000 else 0,
                    "canary": 4_000_000 if limit_total >= 10_000_000 else 0,
                    "main": part_main,
                },
            },
            "repo_root": str(auth_repo),
            "authorization_file": auth_rel,
            "model_endpoint": endpoint,
            "network_allowlist": allowlist,
            "prices": _sample_prices(),
            "profile_max_output_tokens": 2000,
            "expected_model_version": "syn-model-v1",
            "allowed_request_body_keys": ["model", "max_tokens"],
            "allowed_request_headers": ["content-type"],
            "registration_id": reg_id,
            "level": "gate0",
            "outcomes_path": str(work_dir / "out" / "outcomes.jsonl"),
            "transcript_manifest_path": str(work_dir / "out" / "manifest.json"),
            "registration_commit": main_sha,
            "shared_host_config_dir": str(cfg_dir),
            "expected_hook_config_sha256": hook_sha,
            "agent_token_source": str(agent_tok),
            "budget_line": budget_line,
            "part": "main",
            "c_cap_usd_micros": part_main,
            "expected_runs_per_arm": 1,
            "interim_seed": 7,
            "require_bwrap_isolation": False,
            "require_grader_bwrap_isolation": False,
            "plan": [
                {
                    "repo": "syn/r",
                    "cluster_id": "c1",
                    "arm": "No-Mem-Matched",
                    "run_index": 0,
                    "repo_source": str(task_repo),
                    "base_commit": base_commit,
                    "subtasks": [
                        {
                            "subtask_id": "s1",
                            "prompt": "p1",
                            "answer_file": "ans.txt",
                            "expected_answer_path": str(exp_ans),
                        }
                    ],
                }
            ],
        }
        if self.run_eval._is_loopback_model_endpoint(endpoint):
            cfg_dict["arm_loopback_port"] = 18981
        return cfg_dict

    def test_run_eval_cli_rejects_config_ledger_and_eval_root_overrides(self) -> None:
        """Run config MUST NOT specify eval_root, ledger_root, dispatches_path, or inflight_log_path (plan2:P0-5, plan2:D-79)."""
        self.assertEqual(self.run_eval.FIXED_EVAL_ROOT, Path("/var/tmp/rsia-eval-root"))
        self.assertEqual(self.dl.FIXED_LEDGER_ROOT, Path("/var/lib/rsia-eval-ledger"))
        self.assertEqual(self.dl.FIXED_LEDGER_INIT_ROOT, Path("/var/lib/rsia-eval-ledger-init"))
        self.assertEqual(self.dl.LOOPBACK_EVAL_ROOT, Path("/var/tmp/rsia-eval-loopback"))
        self.assertEqual(self.dl.LOOPBACK_LEDGER_ROOT, Path("/var/tmp/rsia-eval-loopback/ledger"))
        prod_src = (RUNNER_DIR / "run_eval.py").read_text(encoding="utf-8")
        self.assertNotIn('cfg["eval_root"]', prod_src)
        self.assertNotIn('ledger_cfg_raw["ledger_root"]', prod_src)
        self.assertNotIn('ledger_cfg_raw["dispatches_path"]', prod_src)
        self.assertNotIn('ledger_cfg_raw["inflight_log_path"]', prod_src)
        self.assertNotIn("os.environ", prod_src)

        root = self._make_owned_temp_base("rsia-fixedroot-refuse-")
        auth_repo, main_sha, auth_rel = _make_git_auth_repo(
            root, registration_id="g0-fixedroot-1", limit_total=25_000, part_main=25_000
        )
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("tok\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        base_cfg = self._base_cli_run_config(
            work_dir=root / "work",
            auth_repo=auth_repo,
            main_sha=main_sha,
            auth_rel=auth_rel,
            task_repo=task_repo,
            base_commit=base_commit,
            cfg_dir=cfg_dir,
            hook_sha=hook_sha,
            agent_tok=agent_tok,
            exp_ans=exp_ans,
            endpoint="https://api.example.invalid/v1/messages",
            allowlist=["api.example.invalid"],
        )

        patch_stack, roots = self._patch_fixed_roots(root, create_persistent_roots=True)
        fixed_eval_root = roots["fixed_eval_root"]
        fixed_ledger_root = roots["fixed_ledger_root"]
        derived_series = fixed_ledger_root / "reports" / "gate0" / "g0-fixedroot-1"
        bad_cases: list[tuple[str, Any]] = [
            ("ledger.ledger_root_alt", lambda c: c["ledger"].__setitem__("ledger_root", str(root / "alt-ledger"))),
            ("ledger.ledger_root_derived", lambda c: c["ledger"].__setitem__("ledger_root", str(fixed_ledger_root))),
            ("ledger.ledger_root_none", lambda c: c["ledger"].__setitem__("ledger_root", None)),
            ("ledger.dispatches_path_alt", lambda c: c["ledger"].__setitem__("dispatches_path", str(root / "d" / "dispatches.jsonl"))),
            ("ledger.dispatches_path_derived", lambda c: c["ledger"].__setitem__("dispatches_path", str(derived_series / "dispatches.jsonl"))),
            ("ledger.inflight_log_path_alt", lambda c: c["ledger"].__setitem__("inflight_log_path", str(derived_series / "inflight.jsonl"))),
            ("ledger.eval_root", lambda c: c["ledger"].__setitem__("eval_root", str(root / "other-eval"))),
            ("ledger.unknown_key", lambda c: c["ledger"].__setitem__("extra_root", str(root / "x"))),
            ("top.eval_root_alt", lambda c: c.__setitem__("eval_root", str(root / "other-eval"))),
            ("top.eval_root_fixed", lambda c: c.__setitem__("eval_root", str(fixed_eval_root))),
            ("top.eval_root_none", lambda c: c.__setitem__("eval_root", None)),
            ("top.ledger_root", lambda c: c.__setitem__("ledger_root", str(root / "alt-ledger"))),
            ("top.dispatches_path", lambda c: c.__setitem__("dispatches_path", str(derived_series / "dispatches.jsonl"))),
            ("top.inflight_log_path", lambda c: c.__setitem__("inflight_log_path", str(derived_series / "inflight.jsonl"))),
            ("prior.dispatches_path", lambda c: c["ledger"].update({
                "authorization_seq": 2,
                "prior_authorizations": [{"authorization_seq": 1, "dispatches_path": str(derived_series / "dispatches.jsonl")}],
            })),
            ("prior.inflight_log_path", lambda c: c["ledger"].update({
                "authorization_seq": 2,
                "prior_authorizations": [{"authorization_seq": 1, "inflight_log_path": str(derived_series / "inflight.jsonl")}],
            })),
            ("mismatched_budget_line", lambda c: c.__setitem__("budget_line", "B-06")),
            ("mismatched_registration_id", lambda c: c.__setitem__("registration_id", "g0-other-9")),
            ("bool_auth_seq", lambda c: c["ledger"].__setitem__("authorization_seq", True)),
        ]

        with (
            patch_stack,
            mock.patch.object(self.run_eval, "run_production_evaluation") as spy_run,
        ):
            for label, mutator in bad_cases:
                with self.subTest(refuse=label):
                    cfg_copy = json.loads(json.dumps(base_cfg))
                    mutator(cfg_copy)
                    cfg_path = root / f"cfg-{label.replace('.', '_')}.json"
                    cfg_path.write_text(json.dumps(cfg_copy), encoding="utf-8")
                    with self.assertRaises(self.runner.PreDispatchCheckError) as err_ctx:
                        self.run_eval.main(["--config", str(cfg_path)])
                    if any(
                        tok in label
                        for tok in ("eval_root", "ledger_root", "dispatches_path", "inflight_log_path")
                    ):
                        self.assertIn("must not specify", str(err_ctx.exception))
                    self.assertEqual(spy_run.call_count, 0)
                    self.assertEqual(list(fixed_ledger_root.iterdir()), [])
                    self.assertFalse(fixed_eval_root.exists())

            # Unknown CLI flags (e.g. --eval-root / --ledger-root) MUST be rejected by argparse.
            import contextlib, io

            valid_cfg_path = root / "cfg-valid-for-flag.json"
            valid_cfg_path.write_text(json.dumps(base_cfg), encoding="utf-8")
            for bad_flag in ("--eval-root", "--ledger-root", "--dispatches-path"):
                with self.subTest(cli_flag=bad_flag):
                    with contextlib.redirect_stderr(io.StringIO()):
                        with self.assertRaises(SystemExit) as cm:
                            self.run_eval.main(["--config", str(valid_cfg_path), bad_flag, str(root / "override")])
                    self.assertNotEqual(cm.exception.code, 0)
            self.assertEqual(spy_run.call_count, 0)

            # Symlink at FIXED_EVAL_ROOT or derived dispatches.jsonl MUST be refused fail-closed.
            real_target = root / "real-target"
            real_target.mkdir()
            sym_eval_root = root / "sym-eval-root"
            sym_eval_root.symlink_to(real_target)
            with mock.patch.object(self.run_eval, "FIXED_EVAL_ROOT", sym_eval_root):
                with self.assertRaises(self.runner.PreDispatchCheckError):
                    self.run_eval.main(["--config", str(valid_cfg_path)])

            derived_series.mkdir(parents=True)
            (derived_series / "dispatches.jsonl").symlink_to(real_target / "fake.jsonl")
            with self.assertRaises(self.runner.PreDispatchCheckError):
                self.run_eval.main(["--config", str(valid_cfg_path)])
            (derived_series / "dispatches.jsonl").unlink()
            shutil.rmtree(fixed_ledger_root / "reports")

            # repo_root enclosing FIXED_EVAL_ROOT / FIXED_LEDGER_ROOT MUST be refused fail-closed.
            bad_repo_cfg = json.loads(json.dumps(base_cfg))
            bad_repo_cfg["repo_root"] = str(root)
            bad_repo_path = root / "cfg-bad-repo.json"
            bad_repo_path.write_text(json.dumps(bad_repo_cfg), encoding="utf-8")
            with self.assertRaises(self.runner.PreDispatchCheckError):
                self.run_eval.main(["--config", str(bad_repo_path)])

        # Direct Python non-loopback call to run_production_evaluation MUST also reject
        # custom eval_root before calling make_verified_bound_proxy_factory, and custom
        # ledger_root before running the budget validator script.
        alt_ledger = self._make_ledger(root / "alt-direct-ledger", reg_id="g0-fixedroot-1")
        subtask_direct = self.runner.SubtaskSpec(
            subtask_id="s1", prompt="p1", test_command=["/usr/bin/true"]
        )
        plan_direct = [
            self.runner.ArmRunSpec(
                "syn/r", "c1", "No-Mem-Matched", 0, task_repo, base_commit, (subtask_direct,)
            )
        ]
        direct_kw: dict[str, Any] = {
            "ledger": alt_ledger,
            "repo_root": auth_repo,
            "authorization_file": auth_rel,
            "model_endpoint": "https://api.example.invalid/v1/messages",
            "network_allowlist": ("api.example.invalid",),
            "prices": _sample_prices(),
            "profile_max_output_tokens": 2000,
            "expected_model_version": "syn-model-v1",
            "allowed_request_body_keys": ("model", "max_tokens"),
            "allowed_request_headers": ("content-type",),
            "registration_id": "g0-fixedroot-1",
            "level": "gate0",
            "eval_root": root / "custom-direct-eval",
            "outcomes_path": root / "out-direct" / "outcomes.jsonl",
            "transcript_manifest_path": root / "out-direct" / "manifest.json",
            "registration_commit": main_sha,
            "shared_host_config_dir": cfg_dir,
            "expected_hook_config_sha256": hook_sha,
            "agent_token_source": agent_tok,
            "budget_line": "B-01",
            "part": "main",
            "c_cap_usd_micros": 25_000,
            "plan": plan_direct,
            "expected_runs_per_arm": 1,
            "interim_seed": 7,
            "require_bwrap_isolation": True,
            "require_grader_bwrap_isolation": True,
            "bwrap_executor_argv": ("/usr/bin/true",),
        }
        patch_stack2, roots2 = self._patch_fixed_roots(root, create_persistent_roots=True)
        direct_kw_fixed_eval = dict(direct_kw, eval_root=roots2["fixed_eval_root"])
        good_kernel_bin, good_kernel_sha = self._write_verified_kernel_stub(
            root / "fake-registered-rsia"
        )
        with (
            patch_stack2,
            self._linux_exec_fd_seam(self.run_eval._active_rsia_backend()),
            mock.patch.object(
                self.run_eval.runner_mod,
                "make_verified_bound_proxy_factory",
                wraps=self.run_eval.runner_mod.make_verified_bound_proxy_factory,
            ) as spy_direct_pf,
            mock.patch.object(
                self.run_eval.runner_mod,
                "_verify_authorization_online",
            ) as spy_online_val,
        ):
            with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "eval_root"):
                self.run_eval.run_production_evaluation(**direct_kw)
            self.assertEqual(spy_direct_pf.call_count, 0)
            self.assertEqual(spy_online_val.call_count, 0)

            with mock.patch.object(
                self.run_eval._active_rsia_backend(),
                "REGISTERED_KERNEL_BINARY_SHA256",
                good_kernel_sha,
            ):
                with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "ledger_root"):
                    self.run_eval.run_production_evaluation(
                        **direct_kw_fixed_eval,
                        rsia_binary=good_kernel_bin,
                        rsia_binary_sha256=good_kernel_sha,
                    )
            self.assertEqual(spy_online_val.call_count, 0)

        # Subprocess end-to-end check: env vars and config overrides cannot bypass FIXED_EVAL_ROOT.
        sub_cfg = json.loads(json.dumps(base_cfg))
        sub_cfg["eval_root"] = str(root / "sub-eval")
        sub_cfg_path = root / "sub-bad.json"
        sub_cfg_path.write_text(json.dumps(sub_cfg), encoding="utf-8")
        sub_env = dict(os.environ)
        sub_env["RSIA_EVAL_ROOT"] = str(root / "env-eval")
        sub_env["EVAL_ROOT"] = str(root / "env-eval")
        sub_env["LEDGER_ROOT"] = str(root / "env-ledger")
        proc = subprocess.run(
            [sys.executable, str(RUNNER_DIR / "run_eval.py"), "--config", str(sub_cfg_path)],
            cwd=root,
            env=sub_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("eval_root", proc.stderr)
        self.assertFalse((root / "sub-eval").exists())
        self.assertFalse((root / "env-eval").exists())
        self.assertFalse((root / "env-ledger").exists())

    def test_run_eval_cli_preserves_prior_spend_across_directory_changes(self) -> None:
        """Changing working directory / config directory / output directory still reads prior spend from FIXED_LEDGER_ROOT and enforces hard stop (plan2:P0-5, plan2:D-79)."""
        root = self._make_owned_temp_base("rsia-fixedroot-persist-")
        dir_a = root / "workspace-a"
        dir_b = root / "workspace-b"
        dir_a.mkdir()
        dir_b.mkdir()

        limit_total = 10_045_000
        part_main = 45_000
        auth_repo, main_sha, auth_rel = _make_git_auth_repo(
            root, registration_id="g0-fixedroot-1", limit_total=limit_total, part_main=part_main
        )
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("tok\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        up = _ScriptedUpstream(
            [
                {
                    "mode": "json",
                    "status": 200,
                    "body": {
                        "id": "msg-fixed-1",
                        "model": "syn-model-v1",
                        "content": [{"type": "text", "text": "ok"}],
                        "usage": {"input_tokens": 1_000, "output_tokens": 1_000},
                    },
                }
            ]
        )
        self.addCleanup(up.close)

        cfg_a = self._base_cli_run_config(
            work_dir=dir_a,
            auth_repo=auth_repo,
            main_sha=main_sha,
            auth_rel=auth_rel,
            task_repo=task_repo,
            base_commit=base_commit,
            cfg_dir=cfg_dir,
            hook_sha=hook_sha,
            agent_tok=agent_tok,
            exp_ans=exp_ans,
            endpoint="https://api.example.invalid/v1/messages",
            allowlist=["api.example.invalid"],
            limit_total=limit_total,
            part_main=part_main,
        )
        cfg_b = self._base_cli_run_config(
            work_dir=dir_b,
            auth_repo=auth_repo,
            main_sha=main_sha,
            auth_rel=auth_rel,
            task_repo=task_repo,
            base_commit=base_commit,
            cfg_dir=cfg_dir,
            hook_sha=hook_sha,
            agent_tok=agent_tok,
            exp_ans=exp_ans,
            endpoint="https://api.example.invalid/v1/messages",
            allowlist=["api.example.invalid"],
            limit_total=limit_total,
            part_main=part_main,
        )
        cfg_a_path = dir_a / "run_a.json"
        cfg_b_path = dir_b / "run_b.json"
        cfg_a_path.write_text(json.dumps(cfg_a), encoding="utf-8")
        cfg_b_path.write_text(json.dumps(cfg_b), encoding="utf-8")

        observed_runs: list[dict[str, Any]] = []
        active_main_sha = [main_sha]

        def _dispatch_one_call_via_real_ledger(*, ledger: Any, eval_root: Path, **kwargs: Any) -> dict[str, Any]:
            prior_settled = ledger.settled_total_current
            run_idx = len(observed_runs)
            guarded_gate = self.runner.make_guarded_dispatch_gate(
                ledger,
                repo_root=kwargs["repo_root"],
                expected_main_commit=active_main_sha[0],
            )
            ctx = self.mp.BoundDispatchContext(
                budget_line=kwargs["budget_line"],
                registration_id=kwargs["registration_id"],
                preimage=self.mp.ArmRunPreimage(
                    kwargs["registration_id"], f"c-{run_idx}", "No-Mem-Matched", None, 0, 0
                ),
                part=kwargs["part"],
                attempt_no=0,
                c_cap_usd_micros=kwargs["c_cap_usd_micros"],
            )
            price_obj = self.mp.PriceSnapshot.from_dict(kwargs["prices"])
            proxy = self.mp.MeteringProxyServer(
                self.mp.MeteringProxyConfig(
                    model_endpoint=f"http://{up.host}:{up.port}/v1/messages",
                    network_allowlist=(f"{up.host}:{up.port}",),
                    prices=price_obj,
                    profile_max_output_tokens=kwargs["profile_max_output_tokens"],
                    bound_context=ctx,
                    dispatch_gate=guarded_gate,
                    expected_model_version=kwargs["expected_model_version"],
                    allowed_request_body_keys=kwargs["allowed_request_body_keys"],
                    allowed_request_headers=kwargs["allowed_request_headers"],
                    bind_host="127.0.0.1",
                    bind_port=0,
                )
            )
            proxy.start()
            try:
                status = _post_model_call(proxy.base_url, f"{up.host}:{up.port}", up.model)
            finally:
                proxy.close()
            rec = {
                "eval_root": eval_root,
                "ledger_root": ledger.config.ledger_root,
                "dispatches_path": ledger.config.dispatches_path,
                "prior_settled": prior_settled,
                "after_settled": ledger.settled_total_current,
                "http_status": status,
                "stopped": ledger.stopped,
            }
            observed_runs.append(rec)
            return {"prior_settled": prior_settled, "after_settled": ledger.settled_total_current, "status": status}

        orig_cwd = os.getcwd()
        self.addCleanup(os.chdir, orig_cwd)
        patch_stack, roots = self._patch_fixed_roots(root, create_persistent_roots=True)
        expected_eval_root = roots["fixed_eval_root"].resolve()
        expected_ledger_root = roots["fixed_ledger_root"].resolve()
        expected_dispatches = expected_ledger_root / "reports" / "gate0" / "g0-fixedroot-1" / "dispatches.jsonl"

        import contextlib, io

        gh_patch, _gh = self._patch_budget_github(lambda: auth_repo)
        with (
            patch_stack,
            gh_patch,
            mock.patch.object(self.run_eval, "run_production_evaluation", side_effect=_dispatch_one_call_via_real_ledger),
        ):
            # Explicit --init-ledger before first non-loopback run, then commit ledger-init.json on origin/main.
            os.chdir(dir_a)
            init_buf = io.StringIO()
            with contextlib.redirect_stdout(init_buf):
                rc_init = self.run_eval.main(["--config", str(cfg_a_path), "--init-ledger"])
            self.assertEqual(rc_init, 0)
            self.assertEqual(len(observed_runs), 0)
            init_out = json.loads(init_buf.getvalue().strip())
            marker_in_repo = auth_repo / init_out["main_init_marker_rel_path"]
            marker_in_repo.parent.mkdir(parents=True, exist_ok=True)
            marker_in_repo.write_bytes(Path(init_out["init_marker_path"]).read_bytes())
            _git(auth_repo, "add", init_out["main_init_marker_rel_path"])
            _git(auth_repo, "commit", "-m", "commit fixedroot ledger-init marker")
            active_main_sha[0] = _sync_origin_main(auth_repo)

            # Run 1 from dir_a: recovers initialized ledger under FIXED_LEDGER_ROOT and spends 18_000 micros.
            with contextlib.redirect_stdout(io.StringIO()):
                rc1 = self.run_eval.main(["--config", str(cfg_a_path)])
            self.assertEqual(rc1, 0)
            self.assertEqual(len(observed_runs), 1)
            self.assertEqual(observed_runs[0]["eval_root"], expected_eval_root)
            self.assertEqual(observed_runs[0]["ledger_root"], expected_ledger_root)
            self.assertEqual(observed_runs[0]["dispatches_path"], expected_dispatches)
            self.assertEqual(observed_runs[0]["prior_settled"], 0)
            self.assertEqual(observed_runs[0]["after_settled"], 18_000)
            self.assertEqual(observed_runs[0]["http_status"], 200)
            self.assertEqual(up.call_count, 1)
            self.assertTrue(expected_dispatches.is_file())

            # Run 2 from dir_b (different cwd, different config path, different output dir):
            # MUST recover the SAME ledger under FIXED_LEDGER_ROOT, read prior_settled=18_000,
            # and hard-stop before forwarding a second call that would exceed main part limit 45_000!
            os.chdir(dir_b)
            rc2 = self.run_eval.main(["--config", str(cfg_b_path)])
            self.assertEqual(rc2, 0)
            self.assertEqual(len(observed_runs), 2)
            self.assertEqual(observed_runs[1]["eval_root"], expected_eval_root)
            self.assertEqual(observed_runs[1]["ledger_root"], expected_ledger_root)
            self.assertEqual(observed_runs[1]["dispatches_path"], expected_dispatches)
            self.assertEqual(observed_runs[1]["prior_settled"], 18_000)
            self.assertEqual(observed_runs[1]["after_settled"], 18_000)
            self.assertEqual(observed_runs[1]["http_status"], 429)
            self.assertTrue(observed_runs[1]["stopped"])
            self.assertEqual(up.call_count, 1, "over-budget call from new directory must never reach upstream")
            self.assertFalse((dir_b / "ledger").exists())
            self.assertFalse((dir_a / "ledger").exists())

            # Verify X-plane non-registration line (B-05) derives under FIXED_LEDGER_ROOT / reports/budget/B-05,
            # loopback derives under LOOPBACK_LEDGER_ROOT, and non-X-plane line (B-10) is refused fail-closed.
            eval_r, l_root, d_path, i_path = self.run_eval.derive_fixed_ledger_paths("B-05", None, is_loopback=False)
            self.assertEqual(eval_r, expected_eval_root)
            self.assertEqual(l_root, expected_ledger_root)
            self.assertEqual(d_path, expected_ledger_root / "reports" / "budget" / "B-05" / "dispatches.jsonl")
            self.assertEqual(i_path, expected_ledger_root / "reports" / "budget" / "B-05" / "inflight.jsonl")
            lp_eval, lp_lroot, lp_d, lp_i = self.run_eval.derive_fixed_ledger_paths("B-05", None, is_loopback=True)
            self.assertEqual(lp_eval, roots["loopback_eval_root"].resolve())
            self.assertEqual(lp_lroot, roots["loopback_ledger_root"].resolve())
            self.assertEqual(lp_d, roots["loopback_ledger_root"].resolve() / "reports" / "budget" / "B-05" / "dispatches.jsonl")
            self.assertEqual(lp_i, roots["loopback_ledger_root"].resolve() / "reports" / "budget" / "B-05" / "inflight.jsonl")
            with self.assertRaises(self.runner.PreDispatchCheckError):
                self.run_eval.derive_fixed_ledger_paths("B-10", None, is_loopback=False)

            auth_s2_rel = "eval/gate0/g0-fixedroot-1/budget-auth-gate0-g0-fixedroot-1-s2.json"
            auth_s2_path = auth_repo / auth_s2_rel
            auth_s2_path.parent.mkdir(parents=True, exist_ok=True)
            auth_s2_path.write_text(
                json.dumps(
                    {
                        "schema": "rsia.budget_authorization.v1",
                        "budget_line": "B-01",
                        "attempt": 1,
                        "registration_id": "g0-fixedroot-1",
                        "authorization_seq": 2,
                        "limit_usd_micros": limit_total,
                        "parts": [
                            {"part": "canary", "limit_usd_micros": 4_000_000},
                            {"part": "main", "limit_usd_micros": part_main},
                            {"part": "pilot", "limit_usd_micros": 4_000_000},
                            {"part": "smoke", "limit_usd_micros": 2_000_000},
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            cfg_seq2 = json.loads(json.dumps(cfg_b))
            cfg_seq2["authorization_file"] = auth_s2_rel
            cfg_seq2["ledger"]["authorization_seq"] = 2
            cfg_seq2["ledger"]["prior_authorizations"] = [
                {"authorization_seq": 1}
            ]
            e_r2, hc2 = self.run_eval.build_hard_stop_config_from_run_config(cfg_seq2)
            self.assertEqual(e_r2, expected_eval_root)
            self.assertEqual(len(hc2.prior_authorizations), 1)
            self.assertEqual(
                hc2.prior_authorizations[0].part_names,
                ("canary", "main", "pilot", "smoke"),
            )
            self.assertEqual(hc2.prior_authorizations[0].dispatches_path, expected_dispatches)
            self.assertEqual(
                hc2.prior_authorizations[0].resolved_inflight_path,
                expected_dispatches.parent / "inflight.jsonl",
            )

    def test_fixed_ledger_explicit_init_lost_detection_and_decision_table(self) -> None:
        """Tests (a)-(e): non-loopback uninitialized refusal, idempotent --init-ledger, lost-ledger refusal (seq 1 & 2), missing-marker backfill, and interrupted-init resume."""
        import contextlib, io

        root = self._make_owned_temp_base("rsia-fixedroot-table-")
        auth_repo, main_sha, auth_rel = _make_git_auth_repo(
            root, registration_id="g0-table-1", limit_total=10_045_000, part_main=45_000
        )
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("tok\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        def _write_cfg(
            name: str,
            *,
            reg_id: str,
            auth_seq: int = 1,
            priors: list[dict[str, Any]] | None = None,
            attempt: int = 1,
            commit_on_main: bool = False,
        ) -> Path:
            if reg_id == "g0-table-1" and auth_seq == 1:
                use_auth_rel = auth_rel
            else:
                seq_sfx = "" if auth_seq == 1 else f"-s{auth_seq}"
                use_auth_rel = f"eval/gate0/{reg_id}/budget-auth-gate0-{reg_id}{seq_sfx}.json"
                use_auth_path = auth_repo / use_auth_rel
                use_auth_path.parent.mkdir(parents=True, exist_ok=True)
                use_auth_path.write_text(
                    json.dumps(
                        {
                            "schema": "rsia.budget_authorization.v1",
                            "budget_line": "B-01",
                            "attempt": attempt,
                            "registration_id": reg_id,
                            "authorization_seq": auth_seq,
                            "limit_usd_micros": 10_045_000,
                            "parts": [
                                {"part": "canary", "limit_usd_micros": 4_000_000},
                                {"part": "main", "limit_usd_micros": 45_000},
                                {"part": "pilot", "limit_usd_micros": 4_000_000},
                                {"part": "smoke", "limit_usd_micros": 2_000_000},
                            ],
                        },
                        indent=2,
                    )
                    + "\n",
                    encoding="utf-8",
                )
                if commit_on_main:
                    _git(auth_repo, "add", use_auth_rel)
                    _git(auth_repo, "commit", "-m", f"commit auth {reg_id} seq={auth_seq}")
                    _sync_origin_main(auth_repo)
            cfg = self._base_cli_run_config(
                work_dir=root / f"work-{name}",
                auth_repo=auth_repo,
                main_sha=main_sha,
                auth_rel=use_auth_rel,
                task_repo=task_repo,
                base_commit=base_commit,
                cfg_dir=cfg_dir,
                hook_sha=hook_sha,
                agent_tok=agent_tok,
                exp_ans=exp_ans,
                endpoint="https://api.example.invalid/v1/messages",
                allowlist=["api.example.invalid"],
                reg_id=reg_id,
                limit_total=10_045_000,
                part_main=45_000,
            )
            cfg["ledger"]["authorization_seq"] = auth_seq
            if priors is not None:
                cfg["ledger"]["prior_authorizations"] = priors
            p = root / f"cfg-{name}.json"
            p.write_text(json.dumps(cfg), encoding="utf-8")
            return p

        patch_stack, roots = self._patch_fixed_roots(root, create_persistent_roots=True)
        fixed_ledger_root = roots["fixed_ledger_root"]
        fixed_init_root = roots["fixed_init_root"]
        gh_patch, _gh = self._patch_budget_github(lambda: auth_repo)

        with patch_stack, gh_patch:
            # (a) Non-loopback, empty dirs, no marker, without --init-ledger -> refused fail-closed!
            cfg_a_path = _write_cfg("a", reg_id="g0-table-1")
            with (
                mock.patch.object(
                    self.run_eval.runner_mod,
                    "make_verified_bound_proxy_factory",
                    wraps=self.run_eval.runner_mod.make_verified_bound_proxy_factory,
                ) as spy_pf,
                mock.patch.object(self.run_eval, "run_production_evaluation") as spy_run,
            ):
                with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "ledger not initialized"):
                    self.run_eval.main(["--config", str(cfg_a_path)])
                self.assertEqual(spy_pf.call_count, 0)
                self.assertEqual(spy_run.call_count, 0)
                self.assertEqual(list(fixed_ledger_root.iterdir()), [])
                self.assertEqual(list(fixed_init_root.iterdir()), [])

            # (b) --init-ledger succeeds, writes both ledger files + JCS marker, returns 0 without running eval;
            #     second --init-ledger returns 0 and leaves all 3 files byte-identical.
            series_dir = fixed_ledger_root / "reports" / "gate0" / "g0-table-1"
            d_path = series_dir / "dispatches.jsonl"
            i_path = series_dir / "inflight.jsonl"
            m_path = fixed_init_root / "reports" / "gate0" / "g0-table-1" / "ledger-init.json"
            with mock.patch.object(self.run_eval, "run_production_evaluation") as spy_run:
                buf1 = io.StringIO()
                with contextlib.redirect_stdout(buf1):
                    rc1 = self.run_eval.main(["--config", str(cfg_a_path), "--init-ledger"])
                self.assertEqual(rc1, 0)
                self.assertEqual(spy_run.call_count, 0)
                out1 = json.loads(buf1.getvalue().strip())
                self.assertEqual(out1["status"], "initialized")
                self.assertTrue(d_path.is_file())
                self.assertTrue(i_path.is_file())
                self.assertTrue(m_path.is_file())

                marker_doc = json.loads(m_path.read_text(encoding="utf-8"))
                self.assertEqual(marker_doc["schema"], "rsia.ledger_init.v1")
                self.assertEqual(marker_doc["budget_line"], "B-01")
                self.assertEqual(marker_doc["registration_id"], "g0-table-1")
                self.assertEqual(marker_doc["authorization_seq"], 1)
                _, hcfg = self.run_eval.build_hard_stop_config_from_run_config(
                    json.loads(cfg_a_path.read_text(encoding="utf-8"))
                )
                self.assertEqual(marker_doc["limit_digest"], self.dl._compute_limit_digest(hcfg))
                self.assertIsInstance(marker_doc["created_at_utc"], str)

                snap_before = (d_path.read_bytes(), i_path.read_bytes(), m_path.read_bytes())
                buf2 = io.StringIO()
                with contextlib.redirect_stdout(buf2):
                    rc2 = self.run_eval.main(["--config", str(cfg_a_path), "--init-ledger"])
                self.assertEqual(rc2, 0)
                self.assertEqual(spy_run.call_count, 0)
                out2 = json.loads(buf2.getvalue().strip())
                self.assertEqual(out2["status"], "already_initialized")
                snap_after = (d_path.read_bytes(), i_path.read_bytes(), m_path.read_bytes())
                self.assertEqual(snap_before, snap_after)

            # Record one settled spend of 18_000 micros directly on the ledger.
            settled_after = self._record_direct_spend(hcfg, cluster_id="c-1", cost_usd_micros=18_000)
            self.assertEqual(settled_after, 18_000)

            # (d) Missing marker while ledger intact: normal run backfills marker BEFORE run_production_evaluation
            #     and preserves prior spend = 18_000.
            m_path.unlink()
            self.assertFalse(os.path.lexists(m_path))
            observed_d: dict[str, Any] = {}

            def _check_backfill_before_run(*, ledger: Any, **kwargs: Any) -> dict[str, Any]:
                observed_d["marker_exists_before_eval"] = os.path.lexists(m_path)
                observed_d["prior_settled"] = ledger.settled_total_current
                return {"ok": True}

            with (
                mock.patch.object(self.run_eval, "run_production_evaluation", side_effect=_check_backfill_before_run),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                rc_d = self.run_eval.main(["--config", str(cfg_a_path)])
            self.assertEqual(rc_d, 0)
            self.assertTrue(observed_d["marker_exists_before_eval"])
            self.assertEqual(observed_d["prior_settled"], 18_000)
            self.assertTrue(m_path.is_file())

            # (d-init) Missing marker while ledger intact with --init-ledger: backfills marker only (0 eval calls).
            m_path.unlink()
            with mock.patch.object(self.run_eval, "run_production_evaluation") as spy_run_d:
                buf_d = io.StringIO()
                with contextlib.redirect_stdout(buf_d):
                    rc_d2 = self.run_eval.main(["--config", str(cfg_a_path), "--init-ledger"])
                self.assertEqual(rc_d2, 0)
                self.assertEqual(spy_run_d.call_count, 0)
                self.assertEqual(json.loads(buf_d.getvalue().strip())["status"], "marker_backfilled")
                self.assertTrue(m_path.is_file())

            # (c-1) Lost ledger (authorization_seq = 1): delete registration dir under FIXED_LEDGER_ROOT,
            #       keep marker -> BOTH normal run and --init-ledger refuse with "ledger lost" + escalate hint,
            #       creating zero new files.
            shutil.rmtree(series_dir)
            self.assertFalse(series_dir.exists())
            self.assertTrue(os.path.lexists(m_path))
            with mock.patch.object(self.run_eval, "run_production_evaluation") as spy_run:
                for argv in (
                    ["--config", str(cfg_a_path)],
                    ["--config", str(cfg_a_path), "--init-ledger"],
                ):
                    with self.subTest(lost_seq1=argv):
                        with self.assertRaises(self.runner.PreDispatchCheckError) as err_ctx:
                            self.run_eval.main(argv)
                        msg = str(err_ctx.exception)
                        self.assertIn("ledger lost", msg)
                        self.assertIn("stop dispatch under this authorization and escalate for ruling", msg)
                        self.assertFalse(series_dir.exists())
                self.assertEqual(spy_run.call_count, 0)

                # Even corrupting marker bytes MUST still count as present (os.path.lexists) and refuse as ledger lost!
                m_path.write_bytes(b"{corrupt-not-json")
                with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "ledger lost"):
                    self.run_eval.main(["--config", str(cfg_a_path), "--init-ledger"])
                self.assertFalse(series_dir.exists())

            # (c-2) Lost ledger (authorization_seq = 2): initialize seq 1 & seq 2 (different reg), spend on seq 2,
            #       delete seq 2 ledger dir while keeping seq 2 marker -> BOTH normal run and --init-ledger refuse!
            cfg_s1_path = _write_cfg("s1", reg_id="g0-lost-s1", auth_seq=1, attempt=2, commit_on_main=True)
            cfg_s2_path = _write_cfg(
                "s2",
                reg_id="g0-lost-s2",
                auth_seq=2,
                attempt=2,
                priors=[{"authorization_seq": 1, "registration_id": "g0-lost-s1"}],
            )
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(self.run_eval.main(["--config", str(cfg_s1_path), "--init-ledger"]), 0)
            _, hcfg_s1 = self.run_eval.build_hard_stop_config_from_run_config(
                json.loads(cfg_s1_path.read_text(encoding="utf-8"))
            )
            self._record_direct_spend(hcfg_s1, cluster_id="c-s1", cost_usd_micros=5_000)
            with self.dl.HardStopDispatchLedger(hcfg_s1) as ld_s1_close:
                ld_s1_close.recover()
                ld_s1_close.stop_dispatch(reason="superseded_by_seq2")
                ld_s1_close.prior_sum()
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(self.run_eval.main(["--config", str(cfg_s2_path), "--init-ledger"]), 0)
            _, hcfg_s2 = self.run_eval.build_hard_stop_config_from_run_config(
                json.loads(cfg_s2_path.read_text(encoding="utf-8"))
            )
            self._record_direct_spend(hcfg_s2, cluster_id="c-s2", cost_usd_micros=6_000)

            s2_dir = fixed_ledger_root / "reports" / "gate0" / "g0-lost-s2"
            s2_marker = fixed_init_root / "reports" / "gate0" / "g0-lost-s2" / "ledger-init.json"
            shutil.rmtree(s2_dir)
            self.assertFalse(s2_dir.exists())
            self.assertTrue(os.path.lexists(s2_marker))
            with mock.patch.object(self.run_eval, "run_production_evaluation") as spy_run:
                for argv in (
                    ["--config", str(cfg_s2_path)],
                    ["--config", str(cfg_s2_path), "--init-ledger"],
                ):
                    with self.subTest(lost_seq2=argv):
                        with self.assertRaises(self.runner.PreDispatchCheckError) as err_ctx:
                            self.run_eval.main(argv)
                        msg = str(err_ctx.exception)
                        self.assertIn("ledger lost", msg)
                        self.assertIn("stop dispatch under this authorization and escalate for ruling", msg)
                        self.assertFalse(s2_dir.exists())
                self.assertEqual(spy_run.call_count, 0)

            # (c-3) Strict lstat on init marker: EACCES (not ENOENT) MUST refuse fail-closed even when ledger
            #       files are absent, preventing silent empty-ledger re-init under unreadable marker dir.
            import errno as _errno

            orig_lstat = os.lstat

            def _eacces_marker_lstat(path: Any, *a: Any, **kw: Any) -> Any:
                if Path(os.fsdecode(path)) == m_path:
                    raise PermissionError(_errno.EACCES, "Permission denied", str(path))
                return orig_lstat(path, *a, **kw)

            with (
                mock.patch("os.lstat", side_effect=_eacces_marker_lstat),
                mock.patch.object(self.run_eval, "run_production_evaluation") as spy_run_eacces,
                mock.patch.object(
                    self.dl.HardStopDispatchLedger,
                    "initialize_new",
                    wraps=self.dl.HardStopDispatchLedger.initialize_new,
                ) as spy_init_eacces,
            ):
                for argv in (
                    ["--config", str(cfg_a_path)],
                    ["--config", str(cfg_a_path), "--init-ledger"],
                ):
                    with self.subTest(marker_eacces=argv):
                        with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "cannot inspect init marker"):
                            self.run_eval.main(argv)
                        self.assertFalse(series_dir.exists())
                self.assertEqual(spy_run_eacces.call_count, 0)
                self.assertEqual(spy_init_eacces.call_count, 0)

            # (c-4) Marker exists alongside partial/interrupted ledger files that WOULD otherwise pass
            #       _can_prove_interrupted_zero_spend_init -> --init-ledger MUST still refuse ("ledger damaged").
            cfg_partial_path = _write_cfg("partial-with-marker", reg_id="g0-partial-marker-1", auth_seq=1, attempt=3)
            pm_dir = fixed_ledger_root / "reports" / "gate0" / "g0-partial-marker-1"
            pm_marker = fixed_init_root / "reports" / "gate0" / "g0-partial-marker-1" / "ledger-init.json"
            _, hcfg_pm = self.run_eval.build_hard_stop_config_from_run_config(
                json.loads(cfg_partial_path.read_text(encoding="utf-8"))
            )
            orig_init_new_pm = self.dl.HardStopDispatchLedger.initialize_new

            def _stop_after_dispatches_pm(config: Any, **kw: Any) -> Any:
                def _hook(stage: str) -> None:
                    if stage == "after_fsync:init_dispatches":
                        raise RuntimeError("stop after init_dispatches")
                return orig_init_new_pm(config, _write_hook=_hook)

            with mock.patch.object(self.dl.HardStopDispatchLedger, "initialize_new", side_effect=_stop_after_dispatches_pm):
                with self.assertRaisesRegex(RuntimeError, "stop after init_dispatches"):
                    self.run_eval.main(["--config", str(cfg_partial_path), "--init-ledger"])
            # Confirm traces alone WOULD be provable zero-spend interrupted init, then place marker on disk.
            prov_pm, _, _ = self.dl.HardStopDispatchLedger._can_prove_interrupted_zero_spend_init(hcfg_pm)
            self.assertTrue(prov_pm)
            self.run_eval._write_init_marker_atomic(
                pm_marker, hcfg_pm, ledger_instance_id=self.dl.generate_ledger_instance_id()
            )
            with self.assertRaises(self.runner.PreDispatchCheckError) as err_pm:
                self.run_eval.main(["--config", str(cfg_partial_path), "--init-ledger"])
            self.assertIn("ledger damaged", str(err_pm.exception))
            self.assertIn("stop dispatch under this authorization and escalate for ruling", str(err_pm.exception))
            self.assertFalse((pm_dir / "inflight.jsonl").exists())

            # (e) Hard-kill (os._exit) at EVERY _write_hook stage of initialize_new()!
            #     First discover every stage emitted during a clean initialize_new run so none can be missed.
            probe_cfg_path = _write_cfg("e-probe", reg_id="g0-hook-probe", auth_seq=1)
            _, probe_hcfg = self.run_eval.build_hard_stop_config_from_run_config(
                json.loads(probe_cfg_path.read_text(encoding="utf-8"))
            )
            discovered_stages: list[str] = []
            with self.dl.HardStopDispatchLedger.initialize_new(
                probe_hcfg, _write_hook=lambda st: discovered_stages.append(st)
            ):
                pass
            self.assertIn("partial_write:init_sentinel", discovered_stages)
            self.assertIn("after_fsync:init_dispatches", discovered_stages)
            self.assertIn("after_fsync:init_inflight", discovered_stages)
            self.assertIn("after_unlink:init_sentinel", discovered_stages)
            self.assertEqual(len(discovered_stages), len(set(discovered_stages)))

            kill_helper = (
                "import json, os, sys\n"
                "from pathlib import Path\n"
                "sys.path.insert(0, str(Path(sys.argv[1])))\n"
                "import dispatch_ledger as dl\n"
                "target_stage = sys.argv[2]\n"
                "spec = json.loads(sys.argv[3])\n"
                "cfg = dl.HardStopConfig(\n"
                "    budget_line=spec['budget_line'],\n"
                "    registration_id=spec['registration_id'],\n"
                "    authorization_seq=spec['authorization_seq'],\n"
                "    limit_total_usd_micros=spec['limit_total_usd_micros'],\n"
                "    part_limits_usd_micros=spec['part_limits_usd_micros'],\n"
                "    dispatches_path=Path(spec['dispatches_path']),\n"
                "    inflight_log_path=Path(spec['inflight_log_path']),\n"
                "    ledger_root=Path(spec['ledger_root']),\n"
                ")\n"
                "def _hook(stage):\n"
                "    if stage == target_stage:\n"
                "        os._exit(99)\n"
                "dl.HardStopDispatchLedger.initialize_new(cfg, _write_hook=_hook)\n"
            )

            for stage_idx, stage_name in enumerate(discovered_stages):
                with self.subTest(interrupted_hook_stage=stage_name):
                    reg_e = f"g0-intr-stage-{stage_idx}"
                    cfg_e_path = _write_cfg(f"e-{stage_idx}", reg_id=reg_e, auth_seq=1, attempt=10 + stage_idx)
                    _, hcfg_e = self.run_eval.build_hard_stop_config_from_run_config(
                        json.loads(cfg_e_path.read_text(encoding="utf-8"))
                    )
                    e_dir = fixed_ledger_root / "reports" / "gate0" / reg_e
                    e_marker = fixed_init_root / "reports" / "gate0" / reg_e / "ledger-init.json"
                    e_sentinel = e_dir / self.dl.INIT_SENTINEL_NAME

                    spec_json = json.dumps(
                        {
                            "budget_line": hcfg_e.budget_line,
                            "registration_id": hcfg_e.registration_id,
                            "authorization_seq": hcfg_e.authorization_seq,
                            "limit_total_usd_micros": hcfg_e.limit_total_usd_micros,
                            "part_limits_usd_micros": dict(hcfg_e.part_limits_usd_micros),
                            "dispatches_path": str(hcfg_e.dispatches_path),
                            "inflight_log_path": str(hcfg_e.inflight_log_path),
                            "ledger_root": str(hcfg_e.ledger_root),
                        }
                    )
                    proc_kill = subprocess.run(
                        [sys.executable, "-c", kill_helper, str(RUNNER_DIR), stage_name, spec_json],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(
                        proc_kill.returncode,
                        99,
                        f"expected hard os._exit(99) at {stage_name}, got rc={proc_kill.returncode} stderr={proc_kill.stderr}",
                    )
                    self.assertFalse(os.path.lexists(e_marker))

                    with mock.patch.object(self.run_eval, "run_production_evaluation") as spy_run:
                        # Before --init-ledger: every stage with sentinel or partial files refuses normal run!
                        if stage_name != "after_unlink:init_sentinel":
                            with self.assertRaises((self.dl.LedgerError, self.runner.PreDispatchCheckError)):
                                self.run_eval.main(["--config", str(cfg_e_path)])
                            self.assertEqual(spy_run.call_count, 0)
                            self.assertFalse(os.path.lexists(e_marker))

                        # --init-ledger MUST complete initialization cleanly at every single hook stage!
                        buf_e = io.StringIO()
                        with contextlib.redirect_stdout(buf_e):
                            rc_e = self.run_eval.main(["--config", str(cfg_e_path), "--init-ledger"])
                        self.assertEqual(rc_e, 0)
                        self.assertEqual(spy_run.call_count, 0)
                        out_e = json.loads(buf_e.getvalue().strip())
                        expected_status = (
                            "marker_backfilled"
                            if stage_name == "after_unlink:init_sentinel"
                            else "resumed_initialized"
                        )
                        self.assertEqual(out_e["status"], expected_status)
                        self.assertTrue((e_dir / "dispatches.jsonl").is_file())
                        self.assertTrue((e_dir / "inflight.jsonl").is_file())
                        self.assertTrue(e_marker.is_file())
                        self.assertFalse(os.path.lexists(e_sentinel))

                        # Verify recovered spend is 0 and marker matches ledger config digest.
                        with self.dl.HardStopDispatchLedger(hcfg_e) as ld_e:
                            ld_e.recover()
                            self.assertEqual(ld_e.settled_total_current, 0)
                            self.assertEqual((e_dir / "dispatches.jsonl").read_bytes(), b"")
                        marker_e_doc = json.loads(e_marker.read_text(encoding="utf-8"))
                        self.assertEqual(marker_e_doc["schema"], "rsia.ledger_init.v1")
                        self.assertEqual(marker_e_doc["budget_line"], hcfg_e.budget_line)
                        self.assertEqual(marker_e_doc["registration_id"], hcfg_e.registration_id)
                        self.assertEqual(marker_e_doc["authorization_seq"], hcfg_e.authorization_seq)
                        self.assertEqual(marker_e_doc["limit_digest"], self.dl._compute_limit_digest(hcfg_e))

                        # Re-running resume_interrupted_init or initialize_new after completion MUST be refused!
                        with self.assertRaises(self.dl.LedgerError):
                            self.dl.HardStopDispatchLedger.resume_interrupted_init(hcfg_e)
                        with self.assertRaises(self.dl.LedgerError):
                            self.dl.HardStopDispatchLedger.initialize_new(hcfg_e)

                        # Re-running --init-ledger is an idempotent no-op, and deleting ledger dir refuses re-init.
                        snap_e = (
                            (e_dir / "dispatches.jsonl").read_bytes(),
                            (e_dir / "inflight.jsonl").read_bytes(),
                            e_marker.read_bytes(),
                        )
                        buf_e2 = io.StringIO()
                        with contextlib.redirect_stdout(buf_e2):
                            rc_e2 = self.run_eval.main(["--config", str(cfg_e_path), "--init-ledger"])
                        self.assertEqual(rc_e2, 0)
                        self.assertEqual(json.loads(buf_e2.getvalue().strip())["status"], "already_initialized")
                        self.assertEqual(
                            snap_e,
                            (
                                (e_dir / "dispatches.jsonl").read_bytes(),
                                (e_dir / "inflight.jsonl").read_bytes(),
                                e_marker.read_bytes(),
                            ),
                        )
                        shutil.rmtree(e_dir)
                        with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "ledger lost"):
                            self.run_eval.main(["--config", str(cfg_e_path), "--init-ledger"])

    def test_fixed_root_ownership_sunk_runner_checks_loopback_prior_and_dup_json(self) -> None:
        """Tests (f)-(k): root ownership checks, direct factory refusal, loopback isolation, seq=2 prior non-loopback check, duplicate JSON keys, and setUp guard."""
        import contextlib, io

        root = self._make_owned_temp_base("rsia-fixedroot-sec-")
        auth_repo, main_sha, auth_rel = _make_git_auth_repo(
            root, registration_id="g0-sec-1", limit_total=10_045_000, part_main=45_000
        )
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("tok\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        # (f) verify_fixed_root_ownership rejects all 6 bad states with install -d -m 0700 hint & zero forwards.
        cfg_f = self._base_cli_run_config(
            work_dir=root / "work-f",
            auth_repo=auth_repo,
            main_sha=main_sha,
            auth_rel=auth_rel,
            task_repo=task_repo,
            base_commit=base_commit,
            cfg_dir=cfg_dir,
            hook_sha=hook_sha,
            agent_tok=agent_tok,
            exp_ans=exp_ans,
            endpoint="https://api.example.invalid/v1/messages",
            allowlist=["api.example.invalid"],
            reg_id="g0-sec-1",
            limit_total=10_045_000,
            part_main=45_000,
        )
        cfg_f_path = root / "cfg-f.json"
        cfg_f_path.write_text(json.dumps(cfg_f), encoding="utf-8")

        missing_root = root / "missing-ledger-root"
        sym_target = root / "sym-real-dir"
        sym_target.mkdir(mode=0o700)
        os.chmod(sym_target, 0o700)
        sym_root = root / "sym-ledger-root"
        sym_root.symlink_to(sym_target)

        file_root = root / "file-ledger-root"
        file_root.write_text("not-a-dir", encoding="utf-8")
        os.chmod(file_root, 0o700)

        mode777_root = root / "mode777-root"
        mode777_root.mkdir()
        os.chmod(mode777_root, 0o777)

        mode750_root = root / "mode750-root"
        mode750_root.mkdir()
        os.chmod(mode750_root, 0o750)

        writable_parent = root / "world-writable-parent"
        writable_parent.mkdir()
        os.chmod(writable_parent, 0o777)
        under_writable_parent = writable_parent / "ledger-root"
        under_writable_parent.mkdir(mode=0o700)
        os.chmod(under_writable_parent, 0o700)

        good_init = root / "good-init-root"
        good_init.mkdir(mode=0o700)
        os.chmod(good_init, 0o700)

        good_ledger = root / "good-ledger-root"
        good_ledger.mkdir(mode=0o700)
        os.chmod(good_ledger, 0o700)

        # Direct verify_fixed_root_ownership checks + CLI end-to-end zero-forward checks.
        for label, bad_root, extra_ctx in (
            ("missing", missing_root, contextlib.nullcontext()),
            ("symlink", sym_root, contextlib.nullcontext()),
            ("regular_file", file_root, contextlib.nullcontext()),
            ("mode_0777", mode777_root, contextlib.nullcontext()),
            ("mode_0750", mode750_root, contextlib.nullcontext()),
            ("writable_parent", under_writable_parent, contextlib.nullcontext()),
            ("wrong_uid", good_ledger, mock.patch("os.geteuid", return_value=os.geteuid() + 1)),
        ):
            with self.subTest(ownership=label):
                with extra_ctx:
                    with self.assertRaises(self.dl.LedgerStateError) as err_ctx:
                        self.dl.verify_fixed_root_ownership(bad_root)
                    self.assertIn("install -d -m 0700", str(err_ctx.exception))
                    if label == "wrong_uid":
                        self.assertTrue(
                            str(err_ctx.exception).startswith(f"fixed root {bad_root} owner uid"),
                            f"expected fixed-root uid refusal, got: {err_ctx.exception}",
                        )

                    with (
                        mock.patch.object(self.run_eval, "FIXED_EVAL_ROOT", root / "f-eval"),
                        mock.patch.object(self.dl, "FIXED_LEDGER_ROOT", bad_root),
                        mock.patch.object(self.dl, "FIXED_LEDGER_INIT_ROOT", good_init),
                        mock.patch.object(self.dl, "LOOPBACK_EVAL_ROOT", root / "f-lp-eval"),
                        mock.patch.object(self.dl, "LOOPBACK_LEDGER_ROOT", root / "f-lp-eval" / "ledger"),
                        mock.patch.object(self.run_eval, "run_production_evaluation") as spy_run,
                    ):
                        with self.assertRaises((self.dl.LedgerStateError, self.runner.PreDispatchCheckError)) as cli_err:
                            self.run_eval.main(["--config", str(cfg_f_path), "--init-ledger"])
                        self.assertIn("install -d -m 0700", str(cli_err.exception))
                        self.assertEqual(spy_run.call_count, 0)
                        if label == "missing":
                            self.assertFalse(missing_root.exists(), "program must never mkdir FIXED_LEDGER_ROOT")

        # Also verify ancestor owner uid check independently (root itself owned by euid & mode 0700,
        # immediate parent owned by foreign uid != 0 and != euid with safe mode 0755 -> MUST refuse!).
        orig_lstat_f = os.lstat
        foreign_uid = os.geteuid() + 1

        def _foreign_parent_lstat(path: Any, *a: Any, **kw: Any) -> Any:
            real_st = orig_lstat_f(path, *a, **kw)
            if Path(os.fsdecode(path)) == good_ledger.parent:
                return os.stat_result(
                    (
                        stat.S_IFDIR | 0o755,
                        real_st.st_ino,
                        real_st.st_dev,
                        real_st.st_nlink,
                        foreign_uid,
                        real_st.st_gid,
                        real_st.st_size,
                        real_st.st_atime,
                        real_st.st_mtime,
                        real_st.st_ctime,
                    )
                )
            return real_st

        with mock.patch("os.lstat", side_effect=_foreign_parent_lstat):
            with self.assertRaises(self.dl.LedgerStateError) as err_anc_uid:
                self.dl.verify_fixed_root_ownership(good_ledger)
        self.assertTrue(
            str(err_anc_uid.exception).startswith(f"ancestor {good_ledger.parent} of fixed root {good_ledger} owner uid"),
            f"expected ancestor uid refusal, got: {err_anc_uid.exception}",
        )
        self.assertIn("install -d -m 0700", str(err_anc_uid.exception))

        # (g) Direct call surface: non-loopback endpoint with temp ledger_root calling
        #     runner.make_verified_bound_proxy_factory MUST refuse BEFORE running validator script or creating proxy.
        val_called_marker = root / "validator_was_called.txt"
        val_script = root / "spy_validator.py"
        val_script.write_text(
            f"import pathlib; pathlib.Path({str(val_called_marker)!r}).write_text('called', encoding='utf-8')\n",
            encoding="utf-8",
        )
        temp_ledger = self._make_ledger(root / "temp-direct-ledger", reg_id="g0-sec-1")
        patch_g, _roots_g = self._patch_fixed_roots(root, create_persistent_roots=True)
        with (
            patch_g,
            mock.patch.object(self.runner, "_verify_authorization_online") as spy_val_online,
            mock.patch.object(self.mp, "MeteringProxyServer") as spy_proxy_cls,
        ):
            with self.assertRaises(self.runner.PreDispatchCheckError):
                self.runner.make_verified_bound_proxy_factory(
                    ledger=temp_ledger,
                    repo_root=auth_repo,
                    authorization_file=auth_rel,
                    model_endpoint="https://api.example.invalid/v1/messages",
                    network_allowlist=("api.example.invalid",),
                    prices=_sample_prices(),
                    profile_max_output_tokens=2000,
                    expected_model_version="syn-model-v1",
                    allowed_request_body_keys=("model", "max_tokens"),
                    allowed_request_headers=("content-type",),
                )
            self.assertEqual(spy_val_online.call_count, 0)
            self.assertEqual(spy_proxy_cls.call_count, 0)
            self.assertFalse(val_called_marker.exists())

        # (g-2) Direct call surface: valid FIXED_LEDGER_ROOT + invalid FIXED_LEDGER_INIT_ROOT
        #       (mode 0777 or missing) MUST be refused by runner.py before _verify_authorization_online!
        g2_series = good_ledger / "reports" / "gate0" / "g0-sec-1"
        g2_cfg = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="g0-sec-1",
            authorization_seq=1,
            limit_total_usd_micros=10_045_000,
            part_limits_usd_micros={"smoke": 2_000_000, "pilot": 4_000_000, "canary": 4_000_000, "main": 45_000},
            dispatches_path=g2_series / "dispatches.jsonl",
            inflight_log_path=g2_series / "inflight.jsonl",
            ledger_root=good_ledger,
        )
        g2_ledger = mock.Mock(spec=self.dl.HardStopDispatchLedger)
        g2_ledger.config = g2_cfg
        for init_lbl, bad_init_root in (("init_mode_0777", mode777_root), ("init_missing", missing_root)):
            with self.subTest(runner_init_root=init_lbl):
                with (
                    mock.patch.object(self.dl, "FIXED_LEDGER_ROOT", good_ledger),
                    mock.patch.object(self.dl, "FIXED_LEDGER_INIT_ROOT", bad_init_root),
                    mock.patch.object(self.runner, "_verify_authorization_online") as spy_val_g2,
                ):
                    with self.assertRaises(self.dl.LedgerStateError) as err_g2:
                        self.runner.make_verified_bound_proxy_factory(
                            ledger=g2_ledger,
                            repo_root=auth_repo,
                            authorization_file=auth_rel,
                            model_endpoint="https://api.example.invalid/v1/messages",
                            network_allowlist=("api.example.invalid",),
                            prices=_sample_prices(),
                            profile_max_output_tokens=2000,
                            expected_model_version="syn-model-v1",
                            allowed_request_body_keys=("model", "max_tokens"),
                            allowed_request_headers=("content-type",),
                        )
                    self.assertIn(str(bad_init_root), str(err_g2.exception))
                    self.assertIn("install -d -m 0700", str(err_g2.exception))
                    self.assertEqual(spy_val_g2.call_count, 0)

        # (h) Loopback isolation: ledger_root equal to or under FIXED_LEDGER_ROOT MUST be refused by BOTH
        #     make_loopback_test_proxy_factory and make_verified_bound_proxy_factory; loopback main() writes
        #     ZERO files under FIXED_LEDGER_ROOT, FIXED_LEDGER_INIT_ROOT, and FIXED_EVAL_ROOT.
        patch_h, roots_h = self._patch_fixed_roots(root / "h-base" if False else root, create_persistent_roots=True)
        h_fixed_ledger = roots_h["fixed_ledger_root"]
        h_fixed_init = roots_h["fixed_init_root"]
        h_fixed_eval = roots_h["fixed_eval_root"]
        h_lp_eval = roots_h["loopback_eval_root"]
        h_lp_ledger = roots_h["loopback_ledger_root"]

        # Create dummy ledgers pointing AT and UNDER h_fixed_ledger (for negative loopback test only).
        h_series_at = h_fixed_ledger / "reports" / "gate0" / "g0-sec-1"
        h_cfg_at = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="g0-sec-1",
            authorization_seq=1,
            limit_total_usd_micros=10_045_000,
            part_limits_usd_micros={"smoke": 2_000_000, "pilot": 4_000_000, "canary": 4_000_000, "main": 45_000},
            dispatches_path=h_series_at / "dispatches.jsonl",
            inflight_log_path=h_series_at / "inflight.jsonl",
            ledger_root=h_fixed_ledger,
        )
        h_sub_root = h_fixed_ledger / "nested"
        h_series_under = h_sub_root / "reports" / "gate0" / "g0-sec-1"
        h_cfg_under = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="g0-sec-1",
            authorization_seq=1,
            limit_total_usd_micros=10_045_000,
            part_limits_usd_micros={"smoke": 2_000_000, "pilot": 4_000_000, "canary": 4_000_000, "main": 45_000},
            dispatches_path=h_series_under / "dispatches.jsonl",
            inflight_log_path=h_series_under / "inflight.jsonl",
            ledger_root=h_sub_root,
        )
        h_series_enclosing = root / "reports" / "gate0" / "g0-sec-1"
        h_cfg_enclosing = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="g0-sec-1",
            authorization_seq=1,
            limit_total_usd_micros=10_045_000,
            part_limits_usd_micros={"smoke": 2_000_000, "pilot": 4_000_000, "canary": 4_000_000, "main": 45_000},
            dispatches_path=h_series_enclosing / "dispatches.jsonl",
            inflight_log_path=h_series_enclosing / "inflight.jsonl",
            ledger_root=root,
        )
        with patch_h:
            for lbl, bad_cfg in (
                ("eq_fixed", h_cfg_at),
                ("under_fixed", h_cfg_under),
                ("enclosing_fixed", h_cfg_enclosing),
            ):
                with self.subTest(loopback_bad_ledger=lbl):
                    fake_ledger = self.dl.HardStopDispatchLedger(bad_cfg)
                    self.addCleanup(fake_ledger.close)
                    with self.assertRaises(self.runner.PreDispatchCheckError):
                        self.runner.make_loopback_test_proxy_factory(
                            model_endpoint="http://127.0.0.1:18999/v1/messages",
                            network_allowlist=("127.0.0.1:18999",),
                            prices=_sample_prices(),
                            profile_max_output_tokens=2000,
                            ledger=fake_ledger,
                            repo_root=auth_repo,
                            expected_main_commit=main_sha,
                            expected_model_version="syn-model-v1",
                            allowed_request_body_keys=("model", "max_tokens"),
                            allowed_request_headers=("content-type",),
                        )
                    with mock.patch.object(self.runner, "_verify_authorization_online", return_value=main_sha):
                        with self.assertRaises(self.runner.PreDispatchCheckError):
                            self.runner.make_verified_bound_proxy_factory(
                                ledger=fake_ledger,
                                repo_root=auth_repo,
                                authorization_file=auth_rel,
                                model_endpoint="http://127.0.0.1:18999/v1/messages",
                                network_allowlist=("127.0.0.1:18999",),
                                prices=_sample_prices(),
                                profile_max_output_tokens=2000,
                                expected_model_version="syn-model-v1",
                                allowed_request_body_keys=("model", "max_tokens"),
                                allowed_request_headers=("content-type",),
                                validator_script=val_script,
                            )
            # Clean up any lock dirs created by dummy HardStopDispatchLedger instances above before checking emptiness.
            for child in list(h_fixed_ledger.iterdir()):
                shutil.rmtree(child)

            # Loopback run_production_evaluation with eval_root == FIXED_EVAL_ROOT MUST be refused.
            lp_ok_ledger = self._make_ledger(root / "lp-ok-ledger", reg_id="g0-sec-1")
            with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "FIXED_EVAL_ROOT"):
                self.run_eval.run_production_evaluation(
                    ledger=lp_ok_ledger,
                    repo_root=auth_repo,
                    authorization_file=auth_rel,
                    model_endpoint="http://127.0.0.1:18999/v1/messages",
                    network_allowlist=("127.0.0.1:18999",),
                    prices=_sample_prices(),
                    profile_max_output_tokens=2000,
                    expected_model_version="syn-model-v1",
                    allowed_request_body_keys=("model", "max_tokens"),
                    allowed_request_headers=("content-type",),
                    registration_id="g0-sec-1",
                    level="gate0",
                    eval_root=h_fixed_eval,
                    outcomes_path=root / "out-h" / "outcomes.jsonl",
                    transcript_manifest_path=root / "out-h" / "manifest.json",
                    registration_commit=main_sha,
                    shared_host_config_dir=cfg_dir,
                    expected_hook_config_sha256=hook_sha,
                    arm_loopback_port=18979,
                    agent_token_source=agent_tok,
                    budget_line="B-01",
                    part="main",
                    c_cap_usd_micros=45_000,
                    plan=[],
                    expected_runs_per_arm=1,
                    interim_seed=7,
                    require_bwrap_isolation=False,
                    require_grader_bwrap_isolation=False,
                    executor_fn=lambda _c: None,
                    validator_script=val_script,
                )

            # Loopback main(): --init-ledger refused; normal run uses LOOPBACK_LEDGER_ROOT & leaves FIXED_* untouched.
            cfg_lp = self._base_cli_run_config(
                work_dir=root / "work-lp",
                auth_repo=auth_repo,
                main_sha=main_sha,
                auth_rel=auth_rel,
                task_repo=task_repo,
                base_commit=base_commit,
                cfg_dir=cfg_dir,
                hook_sha=hook_sha,
                agent_tok=agent_tok,
                exp_ans=exp_ans,
                endpoint="http://127.0.0.1:18999/v1/messages",
                allowlist=["127.0.0.1:18999"],
                reg_id="g0-sec-1",
                limit_total=10_045_000,
                part_main=45_000,
            )
            cfg_lp_path = root / "cfg-lp.json"
            cfg_lp_path.write_text(json.dumps(cfg_lp), encoding="utf-8")
            with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "init-ledger"):
                self.run_eval.main(["--config", str(cfg_lp_path), "--init-ledger"])

            seen_lp: dict[str, Any] = {}

            def _capture_lp(*, ledger: Any, eval_root: Path, **kwargs: Any) -> dict[str, Any]:
                seen_lp["eval_root"] = eval_root
                seen_lp["ledger_root"] = ledger.config.ledger_root
                return {"ok": True}

            with (
                mock.patch.object(self.run_eval, "run_production_evaluation", side_effect=_capture_lp),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                rc_lp = self.run_eval.main(["--config", str(cfg_lp_path)])
            self.assertEqual(rc_lp, 0)
            self.assertEqual(seen_lp["eval_root"], h_lp_eval.resolve())
            self.assertEqual(seen_lp["ledger_root"], h_lp_ledger.resolve())
            self.assertEqual(list(h_fixed_ledger.iterdir()), [])
            self.assertEqual(list(h_fixed_init.iterdir()), [])
            self.assertFalse(h_fixed_eval.exists())

        # (i) Non-loopback run_production_evaluation with authorization_seq=2 (same reg & changed reg)
        #     reaches factory build without AttributeError; out-of-root prior dispatches_path is refused!
        root_i = self._make_owned_temp_base("rsia-fixedroot-prior-")
        patch_i, roots_i = self._patch_fixed_roots(root_i, create_persistent_roots=True)
        i_eval = roots_i["fixed_eval_root"]
        i_ledger_root = roots_i["fixed_ledger_root"]

        class _ReachedValidator(Exception):
            pass

        subtask_i = self.runner.SubtaskSpec(subtask_id="s1", prompt="p1", test_command=["/usr/bin/true"])
        plan_i = [
            self.runner.ArmRunSpec("syn/r", "c1", "No-Mem-Matched", 0, task_repo, base_commit, (subtask_i,))
        ]
        with patch_i:
            # Initialize prior seq=1 dir under i_ledger_root for same-reg & changed-reg tests,
            # stop seq=1, and write persistent init markers so direct non-loopback marker checks pass.
            s1_same_dir = i_ledger_root / "reports" / "gate0" / "g0-prior-same"
            s1_same_cfg = self.dl.HardStopConfig(
                budget_line="B-01",
                registration_id="g0-prior-same",
                authorization_seq=1,
                limit_total_usd_micros=10_045_000,
                part_limits_usd_micros={"smoke": 2_000_000, "pilot": 4_000_000, "canary": 4_000_000, "main": 45_000},
                dispatches_path=s1_same_dir / "dispatches.jsonl",
                inflight_log_path=s1_same_dir / "inflight.jsonl",
                ledger_root=i_ledger_root,
            )
            with self.dl.HardStopDispatchLedger.initialize_new(s1_same_cfg) as ld_s1:
                s1_inst = ld_s1.ledger_instance_id
                assert isinstance(s1_inst, str)
                s1_marker_p = self.run_eval.derive_fixed_init_marker_path("B-01", "g0-prior-same")
                self.run_eval._write_init_marker_atomic(
                    s1_marker_p,
                    s1_same_cfg,
                    ledger_instance_id=s1_inst,
                    authorization_seq=ld_s1.wal_header_authorization_seq,
                    limit_digest=ld_s1.wal_header_limit_sha256,
                )
                ld_s1.stop_dispatch(reason="reauthorized")
                ld_s1.prior_sum()

            s1_for_changed_dir = i_ledger_root / "reports" / "gate0" / "g0-prior-other"
            s1_for_changed_cfg = self.dl.HardStopConfig(
                budget_line="B-01",
                registration_id="g0-prior-other",
                authorization_seq=1,
                limit_total_usd_micros=10_045_000,
                part_limits_usd_micros={"smoke": 2_000_000, "pilot": 4_000_000, "canary": 4_000_000, "main": 45_000},
                dispatches_path=s1_for_changed_dir / "dispatches.jsonl",
                inflight_log_path=s1_for_changed_dir / "inflight.jsonl",
                ledger_root=i_ledger_root,
            )
            with self.dl.HardStopDispatchLedger.initialize_new(s1_for_changed_cfg) as ld_s1_ch:
                ld_s1_ch.stop_dispatch(reason="reauthorized")
                ld_s1_ch.prior_sum()

            s2_same_cfg = self.dl.HardStopConfig(
                budget_line="B-01",
                registration_id="g0-prior-same",
                authorization_seq=2,
                limit_total_usd_micros=10_090_000,
                part_limits_usd_micros={"smoke": 2_000_000, "pilot": 4_000_000, "canary": 4_000_000, "main": 90_000},
                dispatches_path=s1_same_dir / "dispatches.jsonl",
                inflight_log_path=s1_same_dir / "inflight.jsonl",
                ledger_root=i_ledger_root,
                prior_authorizations=(
                    self.dl.PriorAuthorizationSpec(
                        authorization_seq=1,
                        dispatches_path=s1_same_dir / "dispatches.jsonl",
                        part_names=("main",),
                    ),
                ),
            )
            s2_changed_dir = i_ledger_root / "reports" / "gate0" / "g0-prior-next"
            s2_changed_cfg = self.dl.HardStopConfig(
                budget_line="B-01",
                registration_id="g0-prior-next",
                authorization_seq=2,
                limit_total_usd_micros=10_090_000,
                part_limits_usd_micros={"smoke": 2_000_000, "pilot": 4_000_000, "canary": 4_000_000, "main": 90_000},
                dispatches_path=s2_changed_dir / "dispatches.jsonl",
                inflight_log_path=s2_changed_dir / "inflight.jsonl",
                ledger_root=i_ledger_root,
                prior_authorizations=(
                    self.dl.PriorAuthorizationSpec(
                        authorization_seq=1,
                        dispatches_path=s1_for_changed_dir / "dispatches.jsonl",
                        part_names=("main",),
                        registration_id="g0-prior-other",
                    ),
                ),
            )
            with self.dl.HardStopDispatchLedger.initialize_new(s2_changed_cfg) as ld_s2_ch:
                s2_ch_inst = ld_s2_ch.ledger_instance_id
                assert isinstance(s2_ch_inst, str)
                s2_marker_p = self.run_eval.derive_fixed_init_marker_path("B-01", "g0-prior-next")
                self.run_eval._write_init_marker_atomic(
                    s2_marker_p,
                    s2_changed_cfg,
                    ledger_instance_id=s2_ch_inst,
                    authorization_seq=ld_s2_ch.wal_header_authorization_seq,
                    limit_digest=ld_s2_ch.wal_header_limit_sha256,
                )
            good_kernel_i, good_kernel_sha_i = self._write_verified_kernel_stub(
                root_i / "fake-registered-rsia-i"
            )
            with (
                self._linux_exec_fd_seam(self.run_eval._active_rsia_backend()),
                mock.patch.object(
                    self.run_eval._active_rsia_backend(),
                    "REGISTERED_KERNEL_BINARY_SHA256",
                    good_kernel_sha_i,
                ),
            ):
                for lbl, reg_id, lcfg in (
                    ("same_reg_seq2", "g0-prior-same", s2_same_cfg),
                    ("changed_reg_seq2", "g0-prior-next", s2_changed_cfg),
                ):
                    with self.subTest(prior_ok=lbl):
                        with self.dl.HardStopDispatchLedger(lcfg) as ld:
                            ld.recover()
                            with mock.patch.object(
                                self.runner,
                                "_verify_authorization_online",
                                side_effect=_ReachedValidator("ok"),
                            ):
                                with self.assertRaises(_ReachedValidator):
                                    self.run_eval.run_production_evaluation(
                                        ledger=ld,
                                        repo_root=auth_repo,
                                        authorization_file=auth_rel,
                                        model_endpoint="https://api.example.invalid/v1/messages",
                                        network_allowlist=("api.example.invalid",),
                                        prices=_sample_prices(),
                                        profile_max_output_tokens=2000,
                                        expected_model_version="syn-model-v1",
                                        allowed_request_body_keys=("model", "max_tokens"),
                                        allowed_request_headers=("content-type",),
                                        registration_id=reg_id,
                                        level="gate0",
                                        eval_root=i_eval,
                                        outcomes_path=root_i / f"out-{lbl}" / "outcomes.jsonl",
                                        transcript_manifest_path=root_i / f"out-{lbl}" / "manifest.json",
                                        registration_commit=main_sha,
                                        shared_host_config_dir=cfg_dir,
                                        expected_hook_config_sha256=hook_sha,
                                        agent_token_source=agent_tok,
                                        budget_line="B-01",
                                        part="main",
                                        c_cap_usd_micros=90_000,
                                        plan=plan_i,
                                        expected_runs_per_arm=1,
                                        interim_seed=7,
                                        require_bwrap_isolation=True,
                                        require_grader_bwrap_isolation=True,
                                        bwrap_executor_argv=("/usr/bin/true",),
                                        rsia_binary=good_kernel_i,
                                        rsia_binary_sha256=good_kernel_sha_i,
                                    )

                # Prior dispatches_path pointing OUTSIDE FIXED_LEDGER_ROOT MUST be refused before validator!
                outside_prior = root_i / "outside-prior" / "reports" / "gate0" / "g0-prior-same" / "dispatches.jsonl"
                s2_bad_prior_cfg = self.dl.HardStopConfig(
                    budget_line="B-01",
                    registration_id="g0-prior-next",
                    authorization_seq=2,
                    limit_total_usd_micros=10_090_000,
                    part_limits_usd_micros={"smoke": 2_000_000, "pilot": 4_000_000, "canary": 4_000_000, "main": 90_000},
                    dispatches_path=s2_changed_dir / "dispatches.jsonl",
                    inflight_log_path=s2_changed_dir / "inflight.jsonl",
                    ledger_root=i_ledger_root,
                    prior_authorizations=(
                        self.dl.PriorAuthorizationSpec(
                            authorization_seq=1,
                            dispatches_path=outside_prior,
                            part_names=("main",),
                            registration_id="g0-prior-same",
                        ),
                    ),
                )
                fake_bad_ledger = mock.Mock(spec=self.dl.HardStopDispatchLedger)
                fake_bad_ledger.config = s2_bad_prior_cfg
                with mock.patch.object(self.runner, "_verify_authorization_online") as spy_val_i:
                    with self.assertRaises(self.runner.PreDispatchCheckError):
                        self.run_eval.run_production_evaluation(
                            ledger=fake_bad_ledger,
                            repo_root=auth_repo,
                            authorization_file=auth_rel,
                            model_endpoint="https://api.example.invalid/v1/messages",
                            network_allowlist=("api.example.invalid",),
                            prices=_sample_prices(),
                            profile_max_output_tokens=2000,
                            expected_model_version="syn-model-v1",
                            allowed_request_body_keys=("model", "max_tokens"),
                            allowed_request_headers=("content-type",),
                            registration_id="g0-prior-next",
                            level="gate0",
                            eval_root=i_eval,
                            outcomes_path=root_i / "out-bad-prior" / "outcomes.jsonl",
                            transcript_manifest_path=root_i / "out-bad-prior" / "manifest.json",
                            registration_commit=main_sha,
                            shared_host_config_dir=cfg_dir,
                            expected_hook_config_sha256=hook_sha,
                            agent_token_source=agent_tok,
                            budget_line="B-01",
                            part="main",
                            c_cap_usd_micros=90_000,
                            plan=plan_i,
                            expected_runs_per_arm=1,
                            interim_seed=7,
                            require_bwrap_isolation=True,
                            require_grader_bwrap_isolation=True,
                            bwrap_executor_argv=("/usr/bin/true",),
                            rsia_binary=good_kernel_i,
                            rsia_binary_sha256=good_kernel_sha_i,
                        )
                    self.assertEqual(spy_val_i.call_count, 0)

        # (j) Duplicate JSON keys at top-level and inside nested ledger object MUST raise PreDispatchCheckError("duplicate key").
        dup_top_path = root / "dup-top.json"
        dup_top_path.write_text('{"budget_line":"B-01","budget_line":"B-01","ledger":{}}', encoding="utf-8")
        with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "duplicate key"):
            self.run_eval._load_run_config_json(dup_top_path)

        dup_nested_path = root / "dup-nested.json"
        dup_nested_path.write_text(
            '{"ledger":{"budget_line":"B-01","limit_total_usd_micros":1000,"limit_total_usd_micros":2000}}',
            encoding="utf-8",
        )
        with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "duplicate key"):
            self.run_eval._load_run_config_json(dup_nested_path)

        # (k) setUp guard refuses calling main() if any of the fixed constants still points to its real default.
        with self.assertRaisesRegex(AssertionError, "refusing to invoke run_eval.main"):
            self.run_eval.main(["--config", str(cfg_f_path)])

    def test_ledger_instance_on_main_pre_init_series_part_names_and_direct_factory_marker_guards(
        self,
    ) -> None:
        """Layer 2: --init-ledger checks origin/main series & writes ledger_instance_id, part_names comes from main, and direct factory/gate calls verify local marker."""
        import contextlib, io

        root = self._make_owned_temp_base("rsia-layer2-main-")
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("tok\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        auth_repo, main_sha, auth_rel = _make_git_auth_repo(
            root, registration_id="g0-l2-1", limit_total=10_045_000, part_main=45_000
        )

        patch_stack, roots = self._patch_fixed_roots(root, create_persistent_roots=True)
        fixed_ledger_root = roots["fixed_ledger_root"]
        fixed_init_root = roots["fixed_init_root"]
        gh_patch, _gh = self._patch_budget_github(lambda: auth_repo)

        with patch_stack, gh_patch:
            # 1) --init-ledger generates 64-hex ledger_instance_id into BOTH WAL header and ledger-init.json.
            cfg1 = self._base_cli_run_config(
                work_dir=root / "work-l2-1",
                auth_repo=auth_repo,
                main_sha=main_sha,
                auth_rel=auth_rel,
                task_repo=task_repo,
                base_commit=base_commit,
                cfg_dir=cfg_dir,
                hook_sha=hook_sha,
                agent_tok=agent_tok,
                exp_ans=exp_ans,
                endpoint="https://api.example.invalid/v1/messages",
                allowlist=["api.example.invalid"],
                reg_id="g0-l2-1",
                limit_total=10_045_000,
                part_main=45_000,
            )
            cfg1_path = root / "cfg-l2-1.json"
            cfg1_path.write_text(json.dumps(cfg1), encoding="utf-8")
            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf):
                self.assertEqual(self.run_eval.main(["--config", str(cfg1_path), "--init-ledger"]), 0)
            init_rep = json.loads(out_buf.getvalue().strip())
            inst_id = init_rep.get("ledger_instance_id")
            self.assertIsInstance(inst_id, str)
            self.assertEqual(len(inst_id), 64)
            self.assertEqual(
                init_rep.get("main_init_marker_rel_path"),
                "reports/gate0/g0-l2-1/ledger-init.json",
            )
            marker_p = fixed_init_root / "reports" / "gate0" / "g0-l2-1" / "ledger-init.json"
            marker_doc = json.loads(marker_p.read_text(encoding="utf-8"))
            self.assertEqual(marker_doc["ledger_instance_id"], inst_id)
            wal_p = fixed_ledger_root / "reports" / "gate0" / "g0-l2-1" / "inflight.jsonl"
            wal_hdr = json.loads(wal_p.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(wal_hdr["ledger_instance_id"], inst_id)

            # 2) Prepare working-tree seq=2 auth file (not yet merged to origin/main):
            #    omitting part_names loads it from origin/main, while passing part_names MUST be refused!
            auth2_rel = "eval/gate0/g0-l2-2/budget-auth-gate0-g0-l2-2.json"
            auth2_path = auth_repo / auth2_rel
            auth2_path.parent.mkdir(parents=True, exist_ok=True)
            auth2_path.write_text(
                json.dumps(
                    {
                        "schema": "rsia.budget_authorization.v1",
                        "budget_line": "B-01",
                        "attempt": 1,
                        "registration_id": "g0-l2-2",
                        "authorization_seq": 2,
                        "limit_usd_micros": 10_045_000,
                        "parts": [
                            {"part": "canary", "limit_usd_micros": 4_000_000},
                            {"part": "main", "limit_usd_micros": 45_000},
                            {"part": "pilot", "limit_usd_micros": 4_000_000},
                            {"part": "smoke", "limit_usd_micros": 2_000_000},
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            cfg2_ok = json.loads(json.dumps(cfg1))
            cfg2_ok["registration_id"] = "g0-l2-2"
            cfg2_ok["authorization_file"] = auth2_rel
            cfg2_ok["ledger"]["registration_id"] = "g0-l2-2"
            cfg2_ok["ledger"]["authorization_seq"] = 2
            cfg2_ok["ledger"]["prior_authorizations"] = [
                {"authorization_seq": 1, "registration_id": "g0-l2-1"}
            ]
            _, hcfg2 = self.run_eval.build_hard_stop_config_from_run_config(cfg2_ok)
            self.assertEqual(
                hcfg2.prior_authorizations[0].part_names,
                ("canary", "main", "pilot", "smoke"),
            )
            cfg2_bad_parts = json.loads(json.dumps(cfg2_ok))
            cfg2_bad_parts["ledger"]["prior_authorizations"] = [
                {"authorization_seq": 1, "registration_id": "g0-l2-1", "part_names": ["main"]}
            ]
            with self.assertRaisesRegex(
                self.runner.PreDispatchCheckError, "must not specify 'part_names'"
            ):
                self.run_eval.build_hard_stop_config_from_run_config(cfg2_bad_parts)

            # 3) Pre-init origin/main check: missing prior seq=1 on origin/main MUST refuse --init-ledger (0 files).
            cfg_missing_prior = json.loads(json.dumps(cfg2_ok))
            cfg_missing_prior["registration_id"] = "g0-l2-3"
            cfg_missing_prior["ledger"]["registration_id"] = "g0-l2-3"
            cfg_missing_prior["ledger"]["authorization_seq"] = 3
            cfg_missing_prior["ledger"]["prior_authorizations"] = [
                {"authorization_seq": 1, "registration_id": "g0-l2-1"},
                {"authorization_seq": 2, "registration_id": "g0-l2-2"},
            ]
            cfg_mp_path = root / "cfg-mp.json"
            cfg_mp_path.write_text(json.dumps(cfg_missing_prior), encoding="utf-8")
            with self.assertRaises(self.runner.PreDispatchCheckError):
                self.run_eval.main(["--config", str(cfg_mp_path), "--init-ledger"])
            self.assertFalse((fixed_ledger_root / "reports" / "gate0" / "g0-l2-3").exists())

            # 4) Pre-init origin/main check: once ledger-init.json is committed on origin/main,
            #    deleting BOTH local ledger and local marker and running --init-ledger MUST REFUSE!
            main_m_path = auth_repo / "reports" / "gate0" / "g0-l2-1" / "ledger-init.json"
            main_m_path.parent.mkdir(parents=True, exist_ok=True)
            main_m_path.write_text(marker_p.read_text(encoding="utf-8"), encoding="utf-8")
            _git(auth_repo, "add", "reports/gate0/g0-l2-1/ledger-init.json")
            _git(auth_repo, "commit", "-m", "commit seq1 ledger-init marker")
            sha_with_marker = _sync_origin_main(auth_repo)

            # First test item 5 direct factory & gate calls BEFORE deleting local marker:
            # Delete local ledger dir while keeping local marker, call initialize_new() directly ->
            # new random ledger_instance_id != marker's ledger_instance_id -> ALL direct calls MUST REFUSE!
            _, hcfg1 = self.run_eval.build_hard_stop_config_from_run_config(cfg1)
            shutil.rmtree(fixed_ledger_root / "reports" / "gate0" / "g0-l2-1")
            with self.dl.HardStopDispatchLedger.initialize_new(hcfg1) as ld_reinit:
                self.assertNotEqual(ld_reinit.ledger_instance_id, inst_id)
                with mock.patch.object(self.runner, "_verify_authorization_online") as spy_val:
                    with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "ledger_instance_id"):
                        self.runner.make_verified_bound_proxy_factory(
                            ledger=ld_reinit,
                            repo_root=auth_repo,
                            authorization_file=auth_rel,
                            model_endpoint="https://api.example.invalid/v1/messages",
                            network_allowlist=("api.example.invalid",),
                            prices=_sample_prices(),
                            profile_max_output_tokens=2000,
                            expected_model_version="syn-model-v1",
                            allowed_request_body_keys=("model", "max_tokens"),
                            allowed_request_headers=("content-type",),
                        )
                    self.assertEqual(spy_val.call_count, 0)
                with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "ledger_instance_id"):
                    self.runner._make_bound_proxy_factory(
                        model_endpoint="https://api.example.invalid/v1/messages",
                        network_allowlist=("api.example.invalid",),
                        prices=_sample_prices(),
                        profile_max_output_tokens=2000,
                        ledger=ld_reinit,
                        repo_root=auth_repo,
                        expected_main_commit=sha_with_marker,
                        expected_model_version="syn-model-v1",
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type",),
                    )
                with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "ledger_instance_id"):
                    self.runner.make_guarded_dispatch_gate(
                        ld_reinit,
                        repo_root=auth_repo,
                        expected_main_commit=sha_with_marker,
                    )

            # Now also remove local marker + local ledger (simulating fresh machine) ->
            # --init-ledger MUST refuse because main already registered reports/gate0/g0-l2-1/ledger-init.json!
            shutil.rmtree(fixed_ledger_root / "reports" / "gate0" / "g0-l2-1")
            marker_p.unlink()
            with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "ledger lost|origin/main"):
                self.run_eval.main(["--config", str(cfg1_path), "--init-ledger"])
            self.assertFalse((fixed_ledger_root / "reports" / "gate0" / "g0-l2-1").exists())

            # Direct make_verified_bound_proxy_factory and make_guarded_dispatch_gate MUST also refuse missing local marker!
            with self.dl.HardStopDispatchLedger.initialize_new(hcfg1) as ld_nomarker:
                with mock.patch.object(self.runner, "_verify_authorization_online") as spy_val2:
                    with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "ledger not initialized|init marker"):
                        self.runner.make_verified_bound_proxy_factory(
                            ledger=ld_nomarker,
                            repo_root=auth_repo,
                            authorization_file=auth_rel,
                            model_endpoint="https://api.example.invalid/v1/messages",
                            network_allowlist=("api.example.invalid",),
                            prices=_sample_prices(),
                            profile_max_output_tokens=2000,
                            expected_model_version="syn-model-v1",
                            allowed_request_body_keys=("model", "max_tokens"),
                            allowed_request_headers=("content-type",),
                        )
                    self.assertEqual(spy_val2.call_count, 0)
                with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "ledger not initialized|init marker"):
                    self.runner.make_guarded_dispatch_gate(
                        ld_nomarker,
                        repo_root=auth_repo,
                        expected_main_commit=sha_with_marker,
                    )

            # 5) Single-layer pre-init successor check: fresh series (attempt=7) with NO ledger-init.json on main
            #    but with seq=2 already on origin/main MUST refuse --init-ledger for seq=1 citing successor!
            auth_sup_s2_rel = "eval/gate0/g0-sup-s2/budget-auth-gate0-g0-sup-s2-s2.json"
            auth_sup_s2_p = auth_repo / auth_sup_s2_rel
            auth_sup_s2_p.parent.mkdir(parents=True, exist_ok=True)
            auth_sup_s2_p.write_text(
                json.dumps(
                    {
                        "schema": "rsia.budget_authorization.v1",
                        "budget_line": "B-01",
                        "attempt": 7,
                        "registration_id": "g0-sup-s2",
                        "authorization_seq": 2,
                        "limit_usd_micros": 10_045_000,
                        "parts": [
                            {"part": "canary", "limit_usd_micros": 4_000_000},
                            {"part": "main", "limit_usd_micros": 45_000},
                            {"part": "pilot", "limit_usd_micros": 4_000_000},
                            {"part": "smoke", "limit_usd_micros": 2_000_000},
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            _git(auth_repo, "add", auth_sup_s2_rel)
            _git(auth_repo, "commit", "-m", "commit attempt=7 seq=2 auth without marker")
            sha_sup = _sync_origin_main(auth_repo)

            auth_sup_s1_rel = "eval/gate0/g0-sup-s1/budget-auth-gate0-g0-sup-s1.json"
            auth_sup_s1_p = auth_repo / auth_sup_s1_rel
            auth_sup_s1_p.parent.mkdir(parents=True, exist_ok=True)
            auth_sup_s1_p.write_text(
                json.dumps(
                    {
                        "schema": "rsia.budget_authorization.v1",
                        "budget_line": "B-01",
                        "attempt": 7,
                        "registration_id": "g0-sup-s1",
                        "authorization_seq": 1,
                        "limit_usd_micros": 10_045_000,
                        "parts": [
                            {"part": "canary", "limit_usd_micros": 4_000_000},
                            {"part": "main", "limit_usd_micros": 45_000},
                            {"part": "pilot", "limit_usd_micros": 4_000_000},
                            {"part": "smoke", "limit_usd_micros": 2_000_000},
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            cfg_sup_s1 = json.loads(json.dumps(cfg1))
            cfg_sup_s1["registration_id"] = "g0-sup-s1"
            cfg_sup_s1["authorization_file"] = auth_sup_s1_rel
            cfg_sup_s1["ledger"]["registration_id"] = "g0-sup-s1"
            cfg_sup_s1_p = root / "cfg-sup-s1.json"
            cfg_sup_s1_p.write_text(json.dumps(cfg_sup_s1), encoding="utf-8")
            with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "successor authorization seq=2"):
                self.run_eval.main(["--config", str(cfg_sup_s1_p), "--init-ledger"])
            self.assertFalse((fixed_ledger_root / "reports" / "gate0" / "g0-sup-s1").exists())

            # 6) Direct single-layer call to verify_main_authorization_series_for_init MUST refuse missing prior seq=2
            #    and MUST refuse main dispatches.jsonl that already recorded spend for seq=1!
            auth3_rel = "eval/gate0/g0-l2-3/budget-auth-gate0-g0-l2-3-s3.json"
            auth3_p = auth_repo / auth3_rel
            auth3_p.parent.mkdir(parents=True, exist_ok=True)
            auth3_p.write_text(
                json.dumps(
                    {
                        "schema": "rsia.budget_authorization.v1",
                        "budget_line": "B-01",
                        "attempt": 1,
                        "registration_id": "g0-l2-3",
                        "authorization_seq": 3,
                        "limit_usd_micros": 10_045_000,
                        "parts": [
                            {"part": "canary", "limit_usd_micros": 4_000_000},
                            {"part": "main", "limit_usd_micros": 45_000},
                            {"part": "pilot", "limit_usd_micros": 4_000_000},
                            {"part": "smoke", "limit_usd_micros": 2_000_000},
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            direct_s3_dir = fixed_ledger_root / "reports" / "gate0" / "g0-l2-3"
            direct_s3_cfg = self.dl.HardStopConfig(
                budget_line="B-01",
                registration_id="g0-l2-3",
                authorization_seq=3,
                limit_total_usd_micros=10_045_000,
                part_limits_usd_micros={"canary": 4_000_000, "main": 45_000, "pilot": 4_000_000, "smoke": 2_000_000},
                dispatches_path=direct_s3_dir / "dispatches.jsonl",
                inflight_log_path=direct_s3_dir / "inflight.jsonl",
                ledger_root=fixed_ledger_root,
                prior_authorizations=(
                    self.dl.PriorAuthorizationSpec(
                        authorization_seq=1,
                        dispatches_path=fixed_ledger_root / "reports" / "gate0" / "g0-l2-1" / "dispatches.jsonl",
                        part_names=("canary", "main", "pilot", "smoke"),
                        registration_id="g0-l2-1",
                    ),
                    self.dl.PriorAuthorizationSpec(
                        authorization_seq=2,
                        dispatches_path=fixed_ledger_root / "reports" / "gate0" / "g0-l2-2" / "dispatches.jsonl",
                        part_names=("canary", "main", "pilot", "smoke"),
                        registration_id="g0-l2-2",
                    ),
                ),
            )
            with self.assertRaisesRegex(
                self.runner.main_dispatch_verify_mod.MainDispatchMismatchError,
                "prior authorization file for seq=2",
            ):
                self.runner.main_dispatch_verify_mod.verify_main_authorization_series_for_init(
                    repo_root=auth_repo,
                    config=direct_s3_cfg,
                    authorization_file=auth3_rel,
                    require_marker_absent_on_main=True,
                )

            # Single-layer pre-init check: main dispatches.jsonl already has spend for seq=1 (no marker on main) -> REFUSED!
            auth_sp_rel = "eval/gate0/g0-spent-nomarker/budget-auth-gate0-g0-spent-nomarker.json"
            auth_sp_p = auth_repo / auth_sp_rel
            auth_sp_p.parent.mkdir(parents=True, exist_ok=True)
            auth_sp_p.write_text(
                json.dumps(
                    {
                        "schema": "rsia.budget_authorization.v1",
                        "budget_line": "B-01",
                        "attempt": 8,
                        "registration_id": "g0-spent-nomarker",
                        "authorization_seq": 1,
                        "limit_usd_micros": 10_045_000,
                        "parts": [
                            {"part": "canary", "limit_usd_micros": 4_000_000},
                            {"part": "main", "limit_usd_micros": 45_000},
                            {"part": "pilot", "limit_usd_micros": 4_000_000},
                            {"part": "smoke", "limit_usd_micros": 2_000_000},
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            disp_sp_rel = "reports/gate0/g0-spent-nomarker/dispatches.jsonl"
            disp_sp_p = auth_repo / disp_sp_rel
            disp_sp_p.parent.mkdir(parents=True, exist_ok=True)
            disp_sp_p.write_text(
                json.dumps(
                    {
                        "arm_run_id": "a" * 32,
                        "attempt_no": 0,
                        "request_seq": 0,
                        "authorization_seq": 1,
                        "part": "main",
                        "settled_usd_micros": 5_000,
                        "settled_by": "usage",
                        "terminal_reason": "completed",
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                )
                + "\n",
                encoding="utf-8",
            )
            _git(auth_repo, "add", auth_sp_rel, disp_sp_rel)
            _git(auth_repo, "commit", "-m", "commit spent dispatches without marker")
            sha_sp = _sync_origin_main(auth_repo)
            cfg_sp = json.loads(json.dumps(cfg1))
            cfg_sp["registration_id"] = "g0-spent-nomarker"
            cfg_sp["authorization_file"] = auth_sp_rel
            cfg_sp["ledger"]["registration_id"] = "g0-spent-nomarker"
            cfg_sp_p = root / "cfg-spent-nomarker.json"
            cfg_sp_p.write_text(json.dumps(cfg_sp), encoding="utf-8")
            with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "already contains spend"):
                self.run_eval.main(["--config", str(cfg_sp_p), "--init-ledger"])
            self.assertFalse((fixed_ledger_root / "reports" / "gate0" / "g0-spent-nomarker").exists())

    def test_init_ledger_main_checks_on_already_backfill_resume_and_stale_shallow_refusal(
        self,
    ) -> None:
        """--init-ledger enforces origin/main checks on already_initialized, marker_backfilled, resumed_initialized, and refuses stale origin/main & shallow clones."""
        import contextlib, io

        root = self._make_owned_temp_base("rsia-init-checks-")
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("tok\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        auth_repo, main_sha, _auth_rel = _make_git_auth_repo(
            root, registration_id="g0-base-1", limit_total=10_045_000, part_main=45_000
        )
        bare_origin = root / "auth-origin.git"

        def _write_auth_and_cfg(
            name: str,
            *,
            reg_id: str,
            attempt: int,
            auth_seq: int = 1,
            priors: list[dict[str, Any]] | None = None,
            commit_on_main: bool = True,
            use_repo_root: Path | None = None,
        ) -> tuple[Path, str]:
            target_repo = auth_repo if use_repo_root is None else use_repo_root
            sfx = "" if auth_seq == 1 else f"-s{auth_seq}"
            a_rel = f"eval/gate0/{reg_id}/budget-auth-gate0-{reg_id}{sfx}.json"
            a_path = target_repo / a_rel
            a_path.parent.mkdir(parents=True, exist_ok=True)
            a_path.write_text(
                json.dumps(
                    {
                        "schema": "rsia.budget_authorization.v1",
                        "budget_line": "B-01",
                        "attempt": attempt,
                        "registration_id": reg_id,
                        "authorization_seq": auth_seq,
                        "limit_usd_micros": 10_045_000,
                        "parts": [
                            {"part": "canary", "limit_usd_micros": 4_000_000},
                            {"part": "main", "limit_usd_micros": 45_000},
                            {"part": "pilot", "limit_usd_micros": 4_000_000},
                            {"part": "smoke", "limit_usd_micros": 2_000_000},
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            if commit_on_main:
                _git(target_repo, "add", a_rel)
                _git(target_repo, "commit", "-m", f"commit auth {reg_id}")
                _sync_origin_main(target_repo)
            cfg = self._base_cli_run_config(
                work_dir=root / f"work-{name}",
                auth_repo=target_repo,
                main_sha=main_sha,
                auth_rel=a_rel,
                task_repo=task_repo,
                base_commit=base_commit,
                cfg_dir=cfg_dir,
                hook_sha=hook_sha,
                agent_tok=agent_tok,
                exp_ans=exp_ans,
                endpoint="https://api.example.invalid/v1/messages",
                allowlist=["api.example.invalid"],
                reg_id=reg_id,
                limit_total=10_045_000,
                part_main=45_000,
            )
            cfg["ledger"]["authorization_seq"] = auth_seq
            if priors is not None:
                cfg["ledger"]["prior_authorizations"] = priors
            cfg_p = root / f"cfg-{name}.json"
            cfg_p.write_text(json.dumps(cfg), encoding="utf-8")
            return cfg_p, a_rel

        patch_stack, roots = self._patch_fixed_roots(root, create_persistent_roots=True)
        fixed_ledger_root = roots["fixed_ledger_root"]
        fixed_init_root = roots["fixed_init_root"]
        active_repo: list[Path] = [auth_repo]
        gh_patch, github = self._patch_budget_github(lambda: active_repo[0])

        with patch_stack, gh_patch:
            # 1) run_eval.py already_initialized path: local ledger + local marker intact,
            #    but origin/main ledger-init.json has a DIFFERENT ledger_instance_id -> MUST REFUSE!
            cfg_alr, _ = _write_auth_and_cfg("alr", reg_id="g0-alr-1", attempt=11)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(self.run_eval.main(["--config", str(cfg_alr), "--init-ledger"]), 0)
            local_m_alr = fixed_init_root / "reports" / "gate0" / "g0-alr-1" / "ledger-init.json"
            local_doc_alr = json.loads(local_m_alr.read_text(encoding="utf-8"))
            other_inst = ("0" if local_doc_alr["ledger_instance_id"][0] != "0" else "1") + local_doc_alr["ledger_instance_id"][1:]
            bad_main_m_alr = dict(local_doc_alr, ledger_instance_id=other_inst)
            main_m_alr = auth_repo / "reports" / "gate0" / "g0-alr-1" / "ledger-init.json"
            main_m_alr.parent.mkdir(parents=True, exist_ok=True)
            main_m_alr.write_bytes(self.dl.canonical_jcs_bytes(bad_main_m_alr) + b"\n")
            _git(auth_repo, "add", "reports/gate0/g0-alr-1/ledger-init.json")
            _git(auth_repo, "commit", "-m", "commit conflicting marker for g0-alr-1")
            _sync_origin_main(auth_repo)
            with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "ledger_instance_id"):
                self.run_eval.main(["--config", str(cfg_alr), "--init-ledger"])

            # 2) run_eval.py marker_backfilled path: local ledger intact, local marker deleted,
            #    but origin/main ledger-init.json has a DIFFERENT ledger_instance_id -> MUST REFUSE without writing local marker!
            local_m_alr.unlink()
            self.assertFalse(os.path.lexists(local_m_alr))
            with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "ledger_instance_id"):
                self.run_eval.main(["--config", str(cfg_alr), "--init-ledger"])
            self.assertFalse(
                os.path.lexists(local_m_alr),
                "marker_backfilled path must not write local marker when origin/main check fails",
            )

            # 3) run_eval.py resumed_initialized path: provably interrupted zero-spend init (sentinel + empty dispatches),
            #    but origin/main ALREADY has ledger-init.json -> MUST REFUSE without resuming!
            cfg_res, _ = _write_auth_and_cfg("res", reg_id="g0-res-1", attempt=12)
            res_dir = fixed_ledger_root / "reports" / "gate0" / "g0-res-1"
            res_marker = fixed_init_root / "reports" / "gate0" / "g0-res-1" / "ledger-init.json"
            orig_init_new = self.dl.HardStopDispatchLedger.initialize_new

            def _interrupt_after_dispatches(config: Any, **kw: Any) -> Any:
                def _hook(stage: str) -> None:
                    if stage == "after_fsync:init_dispatches":
                        raise RuntimeError("interrupted after init_dispatches")

                return orig_init_new(config, _write_hook=_hook)

            with mock.patch.object(
                self.dl.HardStopDispatchLedger, "initialize_new", side_effect=_interrupt_after_dispatches
            ):
                with self.assertRaisesRegex(RuntimeError, "interrupted after init_dispatches"):
                    self.run_eval.main(["--config", str(cfg_res), "--init-ledger"])
            _, hcfg_res = self.run_eval.build_hard_stop_config_from_run_config(
                json.loads(cfg_res.read_text(encoding="utf-8"))
            )
            prov_res, _, _ = self.dl.HardStopDispatchLedger._can_prove_interrupted_zero_spend_init(hcfg_res)
            self.assertTrue(prov_res)
            self.assertFalse(os.path.lexists(res_marker))
            # Commit a registered ledger-init.json for g0-res-1 on origin/main.
            main_m_res = auth_repo / "reports" / "gate0" / "g0-res-1" / "ledger-init.json"
            main_m_res.parent.mkdir(parents=True, exist_ok=True)
            main_m_res_doc = self.dl.build_ledger_init_marker_payload(
                hcfg_res,
                ledger_instance_id=self.dl.generate_ledger_instance_id(),
                authorization_seq=1,
                limit_digest=self.dl._compute_limit_digest(hcfg_res),
            )
            main_m_res.write_bytes(self.dl.canonical_jcs_bytes(main_m_res_doc) + b"\n")
            _git(auth_repo, "add", "reports/gate0/g0-res-1/ledger-init.json")
            _git(auth_repo, "commit", "-m", "commit marker for g0-res-1 on main")
            _sync_origin_main(auth_repo)
            with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "ledger lost"):
                self.run_eval.main(["--config", str(cfg_res), "--init-ledger"])
            self.assertFalse((res_dir / "inflight.jsonl").exists())
            self.assertFalse(os.path.lexists(res_marker))

            # 4) GitHub main freshness checks at --init-ledger via BudgetGitHub (zero network):
            #    4a) Stale local origin/main (even when local bare origin agrees with refs/remotes/origin/main!) ->
            #        BOTH seq=1 and seq=2 MUST REFUSE with main_ref_stale!
            cfg_stale1, _ = _write_auth_and_cfg("stale1", reg_id="g0-stale-1", attempt=13, commit_on_main=False)
            cfg_stale2, _ = _write_auth_and_cfg(
                "stale2",
                reg_id="g0-stale-2",
                attempt=14,
                auth_seq=2,
                priors=[{"authorization_seq": 1, "registration_id": "g0-unfetched-p1"}],
                commit_on_main=False,
            )
            # Local bare origin and local refs/remotes/origin/main agree on the stale SHA, while GitHub is ahead.
            self.assertEqual(
                _git(auth_repo, "rev-parse", "refs/remotes/origin/main"),
                _git(bare_origin, "rev-parse", "refs/heads/main"),
            )
            github.head = "f" * 40
            with self.assertRaisesRegex(
                self.runner.PreDispatchCheckError, "main_ref_stale.*fetch main"
            ):
                self.run_eval.main(["--config", str(cfg_stale1), "--init-ledger"])
            self.assertFalse((fixed_ledger_root / "reports" / "gate0" / "g0-stale-1").exists())

            with self.assertRaisesRegex(
                self.runner.PreDispatchCheckError, "main_ref_stale.*fetch main"
            ):
                self.run_eval.main(["--config", str(cfg_stale2), "--init-ledger"])
            self.assertFalse((fixed_ledger_root / "reports" / "gate0" / "g0-stale-2").exists())

            #    4b) Unreadable GitHub main head -> MUST REFUSE with main_head_unavailable!
            github.head = subprocess.CompletedProcess(["gh"], 1, b"", b"network down")
            with self.assertRaisesRegex(
                self.runner.PreDispatchCheckError, "main_head_unavailable"
            ):
                self.run_eval.main(["--config", str(cfg_stale1), "--init-ledger"])
            self.assertFalse((fixed_ledger_root / "reports" / "gate0" / "g0-stale-1").exists())

            #    4c) Matching GitHub main head -> --init-ledger SUCCEEDS!
            github.head = None
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(self.run_eval.main(["--config", str(cfg_stale1), "--init-ledger"]), 0)

            # 5) Real shallow clone at --init-ledger MUST still refuse until unshallowed!
            shallow_repo = root / "shallow-auth-repo"
            _git(root, "clone", "--depth=1", "-q", f"file://{bare_origin}", str(shallow_repo))
            cfg_sh, _ = _write_auth_and_cfg(
                "shallow",
                reg_id="g0-shallow-1",
                attempt=15,
                commit_on_main=False,
                use_repo_root=shallow_repo,
            )
            active_repo[0] = shallow_repo
            github.head = None
            with self.assertRaisesRegex(
                self.runner.PreDispatchCheckError, "shallow clone.*git fetch --unshallow"
            ):
                self.run_eval.main(["--config", str(cfg_sh), "--init-ledger"])
            self.assertFalse((fixed_ledger_root / "reports" / "gate0" / "g0-shallow-1").exists())

            _git(shallow_repo, "fetch", "--unshallow", "-q", "origin")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(self.run_eval.main(["--config", str(cfg_sh), "--init-ledger"]), 0)

    @staticmethod
    def _linux_exec_fd_seam(rb: Any) -> Any:
        """No-op on Linux (runs native /proc/self/fd/N + /proc/<pid>/exe); on macOS uses F_GETPATH + proc_pidpath."""
        import contextlib, ctypes, fcntl

        @contextlib.contextmanager
        def _cm() -> Any:
            if sys.platform.startswith("linux"):
                yield
                return
            lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
            lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
            lib.proc_pidpath.restype = ctypes.c_int

            def _mac_spawn(
                exec_fd: int,
                argv_tail: Sequence[str],
                *,
                env: Mapping[str, str],
                stdin: Any = subprocess.DEVNULL,
                stdout: Any = None,
                stderr: Any = None,
            ) -> subprocess.Popen[bytes]:
                fd_st = os.fstat(exec_fd)
                if (
                    not stat.S_ISREG(fd_st.st_mode)
                    or fd_st.st_uid != os.geteuid()
                    or stat.S_IMODE(fd_st.st_mode) != 0o500
                ):
                    raise rb.PaidKernelIdentityError(
                        "paid evaluation refused: verified binary fd metadata invalid"
                    )
                p_bytes = fcntl.fcntl(exec_fd, 50, b"\x00" * 1024).split(b"\x00", 1)[0]
                return subprocess.Popen(
                    ["rsia", *argv_tail],
                    executable=p_bytes.decode("utf-8"),
                    stdin=stdin,
                    stdout=stdout,
                    stderr=stderr,
                    env=dict(env),
                )

            def _mac_stat_exe(pid: int) -> tuple[int, int]:
                buf = ctypes.create_string_buffer(4096)
                if lib.proc_pidpath(int(pid), buf, 4096) <= 0:
                    raise FileNotFoundError(f"/proc/{pid}/exe unavailable")
                st = os.stat(buf.value.decode("utf-8"))
                return int(st.st_dev), int(st.st_ino)

            _MAC_ALLOWED_MAGICS = (
                b"\x7fELF",
                b"\xcf\xfa\xed\xfe",
                b"\xfe\xed\xfa\xcf",
                b"\xce\xfa\xed\xfe",
                b"\xca\xfe\xba\xbe",
            )

            def _mac_verify_exec_header(fd: int) -> None:
                magic = os.pread(fd, 4, 0)
                if magic not in _MAC_ALLOWED_MAGICS:
                    raise rb.PaidKernelIdentityError(f"not native binary: {magic!r}")

            def _mac_verify_sock_owner(pid: int, port: int, **_kw: Any) -> None:
                os.kill(int(pid), 0)
                if not (1 <= int(port) <= 65535):
                    raise rb.PaidKernelIdentityError("invalid port")

            with (
                mock.patch.object(sys, "platform", "linux"),
                mock.patch.object(rb, "_spawn_from_exec_fd", _mac_spawn),
                mock.patch.object(rb, "_stat_proc_pid_exe", _mac_stat_exe),
                mock.patch.object(rb, "_verify_elf_executable_header", _mac_verify_exec_header),
                mock.patch.object(rb, "_verify_listening_socket_owned_by_pid", _mac_verify_sock_owner),
            ):
                yield

        return _cm()

    def _write_verified_kernel_stub(
        self,
        bin_path: Path,
        *,
        git_sha: str | None = None,
        schema_digests: Mapping[str, str] | None = None,
        marker_path: Path | None = None,
        require_auth: bool = True,
        salt: str = "v1",
    ) -> tuple[Path, str]:
        """Compile a native C rsia executable serving --version, mcp, /healthz, /v1/health, and /v1/tools/*."""
        rb = self.run_eval._active_rsia_backend()
        eff_sha = rb.REQUIRED_KERNEL_COMMIT_SHA if git_sha is None else git_sha
        if schema_digests is None:
            mig_dir = ROOT / "crates" / "evo-storage" / "migrations"
            eff_digests = {
                m: hashlib.sha256((mig_dir / m).read_bytes()).hexdigest()
                for m in sorted(rb.REQUIRED_KERNEL_SCHEMA_MIGRATIONS)
            }
        else:
            eff_digests = dict(schema_digests)
        health_json = json.dumps(
            {
                "version": "0.2.0",
                "git_sha": eff_sha,
                "schema_digests": eff_digests,
                "guarantee_tier": "default_local_single_tenant",
                "bank_epoch_id": None,
            },
            separators=(",", ":"),
        )
        c_esc = lambda s: s.replace("\\", "\\\\").replace('"', '\\"')
        marker_str = str(marker_path) if marker_path is not None else ""
        src = (
            "#define _POSIX_C_SOURCE 200809L\n"
            "#include <arpa/inet.h>\n"
            "#include <ctype.h>\n"
            "#include <errno.h>\n"
            "#include <fcntl.h>\n"
            "#include <netinet/in.h>\n"
            "#include <signal.h>\n"
            "#include <stdio.h>\n"
            "#include <stdlib.h>\n"
            "#include <string.h>\n"
            "#include <sys/socket.h>\n"
            "#include <unistd.h>\n"
            f'static volatile const char *g_salt = "rsia-stub-salt-{c_esc(salt)}";\n'
            f'static const char *g_marker = "{c_esc(marker_str)}";\n'
            f"static const int g_require_auth = {1 if require_auth else 0};\n"
            f'static const char *g_health = "{c_esc(health_json)}";\n'
            "static volatile sig_atomic_t g_stop = 0;\n"
            "static void on_sig(int s) { (void)s; g_stop = 1; }\n"
            "static void write_all(int fd, const char *buf, size_t len) {\n"
            "  size_t off = 0;\n"
            "  while (off < len) {\n"
            "    ssize_t w = write(fd, buf + off, len - off);\n"
            "    if (w <= 0) break;\n"
            "    off += (size_t)w;\n"
            "  }\n"
            "}\n"
            "static void send_json(int fd, const char *st, const char *body) {\n"
            "  char hdr[512];\n"
            "  size_t blen = strlen(body);\n"
            '  int n = snprintf(hdr, sizeof(hdr), "HTTP/1.1 %s\\r\\nContent-Type: application/json\\r\\nContent-Length: %zu\\r\\nConnection: close\\r\\n\\r\\n", st, blen);\n'
            "  if (n > 0) write_all(fd, hdr, (size_t)n);\n"
            "  write_all(fd, body, blen);\n"
            "}\n"
            "static int check_auth(const char *req, const char *tok) {\n"
            "  char want[256];\n"
            '  snprintf(want, sizeof(want), "Bearer %s", tok);\n'
            "  const char *p = req;\n"
            '  while ((p = strstr(p, "\\r\\n")) != NULL) {\n'
            "    p += 2;\n"
            "    if (p[0] == '\\r' && p[1] == '\\n') break;\n"
            "    const char *col = strchr(p, ':');\n"
            '    const char *eol = strstr(p, "\\r\\n");\n'
            "    if (!col || !eol || col > eol) continue;\n"
            "    if ((size_t)(col - p) == 13) {\n"
            "      char k[14];\n"
            "      for (int i = 0; i < 13; i++) k[i] = (char)tolower((unsigned char)p[i]);\n"
            "      k[13] = '\\0';\n"
            '      if (strcmp(k, "authorization") == 0) {\n'
            "        const char *v = col + 1;\n"
            "        while (v < eol && (*v == ' ' || *v == '\\t')) v++;\n"
            "        return ((size_t)(eol - v) == strlen(want) && memcmp(v, want, strlen(want)) == 0);\n"
            "      }\n"
            "    }\n"
            "  }\n"
            "  return 0;\n"
            "}\n"
            "static size_t parse_content_length(const char *req) {\n"
            "  const char *p = req;\n"
            '  while ((p = strstr(p, "\\r\\n")) != NULL) {\n'
            "    p += 2;\n"
            "    if (p[0] == '\\r' && p[1] == '\\n') break;\n"
            "    const char *col = strchr(p, ':');\n"
            '    const char *eol = strstr(p, "\\r\\n");\n'
            "    if (!col || !eol || col > eol) continue;\n"
            "    if ((size_t)(col - p) == 14) {\n"
            "      char k[15];\n"
            "      for (int i = 0; i < 14; i++) k[i] = (char)tolower((unsigned char)p[i]);\n"
            "      k[14] = '\\0';\n"
            '      if (strcmp(k, "content-length") == 0) {\n'
            "        const char *v = col + 1;\n"
            "        while (v < eol && (*v == ' ' || *v == '\\t')) v++;\n"
            "        long cl = strtol(v, NULL, 10);\n"
            "        return cl > 0 ? (size_t)cl : 0;\n"
            "      }\n"
            "    }\n"
            "  }\n"
            "  return 0;\n"
            "}\n"
            "static ssize_t read_http_req(int cfd, char *buf, size_t cap) {\n"
            "  size_t total = 0;\n"
            "  const char *hdr_end = NULL;\n"
            "  size_t want_total = 0;\n"
            "  while (total + 1 < cap) {\n"
            "    ssize_t r = read(cfd, buf + total, cap - 1 - total);\n"
            "    if (r <= 0) break;\n"
            "    total += (size_t)r;\n"
            "    buf[total] = '\\0';\n"
            "    if (!hdr_end) {\n"
            '      hdr_end = strstr(buf, "\\r\\n\\r\\n");\n'
            "      if (hdr_end) {\n"
            "        size_t hdr_len = (size_t)(hdr_end - buf) + 4;\n"
            "        want_total = hdr_len + parse_content_length(buf);\n"
            "      }\n"
            "    }\n"
            "    if (hdr_end && total >= want_total) break;\n"
            "  }\n"
            "  return (ssize_t)total;\n"
            "}\n"
            "int main(int argc, char **argv) {\n"
            "  (void)g_salt;\n"
            "  if (g_marker[0] != '\\0') {\n"
            '    FILE *mf = fopen(g_marker, "a");\n'
            '    if (mf) { fprintf(mf, "EXEC\\n"); fclose(mf); }\n'
            "  }\n"
            '  if (argc >= 2 && strcmp(argv[1], "--version") == 0) { puts("rsia 0.2.0"); return 0; }\n'
            '  if (argc >= 2 && strcmp(argv[1], "mcp") == 0) {\n'
            "    char line[4096];\n"
            "    while (fgets(line, sizeof(line), stdin)) {\n"
            '      if (strstr(line, "\\"initialize\\"")) { puts("{\\"jsonrpc\\":\\"2.0\\",\\"id\\":1,\\"result\\":{\\"protocolVersion\\":\\"2025-06-18\\",\\"capabilities\\":{},\\"serverInfo\\":{\\"name\\":\\"rsia\\",\\"version\\":\\"0.2.0\\"}}}"); fflush(stdout); }\n'
            '      else if (strstr(line, "\\"tools/list\\"")) { puts("{\\"jsonrpc\\":\\"2.0\\",\\"id\\":2,\\"result\\":{\\"tools\\":[{\\"name\\":\\"evo_prepare\\"},{\\"name\\":\\"evo_feedback\\"},{\\"name\\":\\"evo_propose\\"},{\\"name\\":\\"evo_inspect\\"}]}}"); fflush(stdout); }\n'
            "    }\n"
            "    return 0;\n"
            "  }\n"
            '  if (argc >= 2 && strcmp(argv[1], "serve") == 0) {\n'
            "    int port = 0;\n"
            "    const char *dbp = NULL;\n"
            "    for (int i = 2; i + 1 < argc; i++) {\n"
            '      if (strcmp(argv[i], "--bind") == 0) { const char *c = strrchr(argv[i+1], \':\'); if (c) port = atoi(c + 1); }\n'
            '      if (strcmp(argv[i], "--data") == 0) { dbp = argv[i+1]; }\n'
            "    }\n"
            "    if (dbp) {\n"
            "      int df = open(dbp, O_CREAT | O_WRONLY | O_TRUNC, 0600);\n"
            '      if (df >= 0) { write_all(df, "RSIA-STUB-DB\\n", 13); close(df); }\n'
            "    }\n"
            "    struct sigaction sa; memset(&sa, 0, sizeof(sa)); sa.sa_handler = on_sig; sigaction(SIGTERM, &sa, NULL);\n"
            '    const char *tok = getenv("RSIA_HTTP_TOKEN"); if (!tok) tok = "";\n'
            "    int sfd = socket(AF_INET, SOCK_STREAM, 0);\n"
            "    int one = 1; setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));\n"
            "    struct sockaddr_in addr; memset(&addr, 0, sizeof(addr));\n"
            "    addr.sin_family = AF_INET; addr.sin_port = htons((uint16_t)port); addr.sin_addr.s_addr = htonl(0x7f000001u);\n"
            "    if (bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(sfd, 16) != 0) return 3;\n"
            "    while (!g_stop) {\n"
            "      int cfd = accept(sfd, NULL, NULL);\n"
            "      if (cfd < 0) { if (errno == EINTR) continue; break; }\n"
            "      char req[16384]; ssize_t n = read_http_req(cfd, req, sizeof(req));\n"
            "      if (n > 0) {\n"
            "        req[n] = '\\0'; char method[16] = {0}, path[256] = {0}; sscanf(req, \"%15s %255s\", method, path);\n"
            '        if (strcmp(path, "/healthz") == 0) send_json(cfd, "200 OK", "{\\"ok\\":true}");\n'
            '        else if (g_require_auth && !check_auth(req, tok)) send_json(cfd, "401 Unauthorized", "{\\"error\\":\\"unauthorized\\"}");\n'
            '        else if (strcmp(path, "/v1/health") == 0) send_json(cfd, "200 OK", g_health);\n'
            '        else if (strcmp(path, "/v1/tools/prepare") == 0) send_json(cfd, "200 OK", "{\\"run\\":{\\"id\\":\\"run-stub-1\\"},\\"skills\\":[],\\"limitations\\":[]}");\n'
            '        else if (strcmp(path, "/v1/tools/feedback") == 0 || strcmp(path, "/v1/tools/propose") == 0 || strcmp(path, "/v1/tools/inspect") == 0) send_json(cfd, "200 OK", "{\\"ok\\":true}");\n'
            '        else send_json(cfd, "404 Not Found", "{\\"error\\":\\"not_found\\"}");\n'
            "      }\n"
            "      shutdown(cfd, SHUT_WR);\n"
            "      close(cfd);\n"
            "    }\n"
            "    close(sfd); return 0;\n"
            "  }\n"
            "  return 2;\n"
            "}\n"
        )
        bin_path.parent.mkdir(parents=True, exist_ok=True)
        src_path = bin_path.with_suffix(".c")
        src_path.write_text(src, encoding="utf-8")
        subprocess.run(
            ["cc", "-O1", "-Wall", "-Wextra", "-Werror", "-o", str(bin_path), str(src_path)],
            check=True,
        )
        src_path.unlink(missing_ok=True)
        os.chmod(bin_path, 0o755)
        return bin_path, rb.sha256_file(bin_path)

    def _write_exec_wrapper_stub(self, wrapper_path: Path, target_bin: Path) -> tuple[Path, str]:
        """Compile a native C wrapper executable that execv()s target_bin (caught by /proc/<pid>/exe)."""
        rb = self.run_eval._active_rsia_backend()
        c_esc = lambda s: s.replace("\\", "\\\\").replace('"', '\\"')
        wrapper_path.parent.mkdir(parents=True, exist_ok=True)
        src_path = wrapper_path.with_suffix(".c")
        src_path.write_text(
            "#include <unistd.h>\n"
            "int main(int argc, char **argv) {\n"
            "  (void)argc;\n"
            f'  execv("{c_esc(str(target_bin.resolve()))}", argv);\n'
            "  return 127;\n"
            "}\n",
            encoding="utf-8",
        )
        subprocess.run(
            ["cc", "-O1", "-Wall", "-Wextra", "-Werror", "-o", str(wrapper_path), str(src_path)],
            check=True,
        )
        src_path.unlink(missing_ok=True)
        os.chmod(wrapper_path, 0o755)
        return wrapper_path, rb.sha256_file(wrapper_path)

    def test_paid_entry_enforces_registered_digest_only_and_refuses_built_from_tag(self) -> None:
        """Paid entry in run_eval.py accepts ONLY registered_digest; refuses empty digest, built_from_tag, forged dicts, and health/disk tampering (plan2:LC-02a)."""
        import contextlib, io

        rb = self.run_eval._active_rsia_backend()
        self.assertEqual(rb.REGISTERED_KERNEL_BINARY_SHA256, "")

        root = self._make_owned_temp_base("rsia-paid-kernel-")
        auth_repo, main_sha, auth_rel = _make_git_auth_repo(
            root, registration_id="g0-paid-k1", limit_total=10_045_000, part_main=45_000
        )
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("tok\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        subtask = self.runner.SubtaskSpec(subtask_id="s1", prompt="p1", test_command=["/usr/bin/true"])
        plan = [
            self.runner.ArmRunSpec("syn/r", "c1", "No-Mem-Matched", 0, task_repo, base_commit, (subtask,))
        ]

        patch_stack, roots = self._patch_fixed_roots(root, create_persistent_roots=True)
        self.addCleanup(patch_stack.close)
        fixed_eval = roots["fixed_eval_root"]
        fixed_ledger_root = roots["fixed_ledger_root"]
        gh_patch, _gh = self._patch_budget_github(lambda: auth_repo)

        mig_dir = ROOT / "crates" / "evo-storage" / "migrations"
        real_digests = {
            m: hashlib.sha256((mig_dir / m).read_bytes()).hexdigest()
            for m in sorted(rb.REQUIRED_KERNEL_SCHEMA_MIGRATIONS)
        }
        good_bin, good_sha = self._write_verified_kernel_stub(root / "bins" / "rsia-good")
        bad_sha_bin, bad_sha_digest = self._write_verified_kernel_stub(
            root / "bins" / "rsia-bad-gitsha", git_sha="1" * 40
        )
        orig_d = real_digests["0001_runtime.sql"]
        bad_mig_bin, bad_mig_digest = self._write_verified_kernel_stub(
            root / "bins" / "rsia-bad-mig",
            schema_digests={
                **real_digests,
                "0001_runtime.sql": ("1" if orig_d[0] == "0" else "0") + orig_d[1:],
            },
        )
        symlink_bin = root / "bins" / "rsia-symlink"
        symlink_bin.symlink_to(good_bin)

        # Build a genuine in-process TagBuildResult (`backend_identity == "built_from_tag"`).
        tag_repo = root / "synth-tag-repo"
        tag_repo.mkdir()
        git_env_clean = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        subprocess.run(["git", "-C", str(tag_repo), "init", "-q"], env=git_env_clean, check=True)
        lock_bytes = b"# synthetic Cargo.lock\nversion = 4\n"
        (tag_repo / "Cargo.lock").write_bytes(lock_bytes)
        lock_sha = hashlib.sha256(lock_bytes).hexdigest()
        (tag_repo / "rust-toolchain.toml").write_text(
            f'[toolchain]\nchannel = "{rb.REQUIRED_KERNEL_TOOLCHAIN_CHANNEL}"\n', encoding="utf-8"
        )
        t_mig = tag_repo / "crates" / "evo-storage" / "migrations"
        t_mig.mkdir(parents=True)
        for m in sorted(rb.REQUIRED_KERNEL_SCHEMA_MIGRATIONS):
            (t_mig / m).write_bytes((mig_dir / m).read_bytes())
        git_t = [
            "git",
            "-C",
            str(tag_repo),
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
        ]
        subprocess.run([*git_t, "add", "."], env=git_env_clean, check=True)
        subprocess.run([*git_t, "commit", "-q", "-m", "v101"], env=git_env_clean, check=True)
        tag_commit = subprocess.run(
            ["git", "-C", str(tag_repo), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            env=git_env_clean,
            check=True,
        ).stdout.strip().lower()
        subprocess.run(
            [*git_t, "tag", "-a", rb.REQUIRED_KERNEL_TAG, "-m", "tag", "HEAD"],
            env=git_env_clean,
            check=True,
        )
        tools_dir = root / "fake-tools"
        tools_dir.mkdir()
        (tools_dir / "rustc").write_text(
            f"#!{sys.executable}\nprint('rustc {rb.REQUIRED_KERNEL_TOOLCHAIN_CHANNEL} (test)')\n",
            encoding="utf-8",
        )
        os.chmod(tools_dir / "rustc", 0o755)
        (tools_dir / "cargo").write_text(
            f"#!{sys.executable}\n"
            "import os, pathlib, shutil\n"
            "d = pathlib.Path(os.environ['CARGO_TARGET_DIR']) / 'debug'\n"
            "d.mkdir(parents=True, exist_ok=True)\n"
            "p = d / 'rsia'\n"
            f"shutil.copy2({str(good_bin)!r}, str(p))\n"
            "os.chmod(p, 0o755)\n",
            encoding="utf-8",
        )
        os.chmod(tools_dir / "cargo", 0o755)

        clean_home = root / "clean-home"
        clean_home.mkdir()
        clean_cargo_home = root / "clean-cargo-home"
        clean_cargo_home.mkdir()
        with (
            mock.patch.object(rb, "REQUIRED_KERNEL_COMMIT_SHA", tag_commit),
            mock.patch.object(rb, "REQUIRED_KERNEL_CARGO_LOCK_SHA256", lock_sha),
            mock.patch.dict(
                os.environ,
                {"HOME": str(clean_home), "CARGO_HOME": str(clean_cargo_home)},
                clear=False,
            ),
        ):
            tag_build = rb.build_verified_v1_0_1_kernel_from_tag(
                tag_repo,
                work_root=root / "tag-build-work",
                cargo_bin=str(tools_dir / "cargo"),
            )
            built_info = rb.inspect_rsia_binary(
                tag_build.binary_path,
                health_v1={
                    "version": "0.2.0",
                    "git_sha": tag_commit,
                    "schema_digests": real_digests,
                    "guarantee_tier": "default_local_single_tenant",
                    "bank_epoch_id": None,
                },
                in_process_tag_build=tag_build,
            )
        self.assertEqual(built_info["backend_identity"], "built_from_tag")
        self.assertFalse(built_info["paid_entry_eligible"])

        class _ReachedValidator(Exception):
            pass

        with patch_stack, gh_patch, self._linux_exec_fd_seam(rb):
            # Initialize ledger properly for g0-paid-k1 via --init-ledger and commit marker on main.
            cfg_obj = self._base_cli_run_config(
                work_dir=root / "work-paid-k1",
                auth_repo=auth_repo,
                main_sha=main_sha,
                auth_rel=auth_rel,
                task_repo=task_repo,
                base_commit=base_commit,
                cfg_dir=cfg_dir,
                hook_sha=hook_sha,
                agent_tok=agent_tok,
                exp_ans=exp_ans,
                endpoint="https://api.example.invalid/v1/messages",
                allowlist=["api.example.invalid"],
                reg_id="g0-paid-k1",
                limit_total=10_045_000,
                part_main=45_000,
            )
            cfg_obj["require_bwrap_isolation"] = True
            cfg_obj["require_grader_bwrap_isolation"] = True
            cfg_obj["bwrap_executor_argv"] = ["/usr/bin/true"]
            cfg_path = root / "cfg-paid-k1.json"
            cfg_path.write_text(json.dumps(cfg_obj), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(self.run_eval.main(["--config", str(cfg_path), "--init-ledger"]), 0)
            _, hcfg = self.run_eval.build_hard_stop_config_from_run_config(cfg_obj)
            with self.dl.HardStopDispatchLedger(hcfg) as ld:
                ld.recover()
                main_sha = _commit_marker_for_ledger(auth_repo, self.dl, ld)

                base_kw: dict[str, Any] = {
                    "ledger": ld,
                    "repo_root": auth_repo,
                    "authorization_file": auth_rel,
                    "model_endpoint": "https://api.example.invalid/v1/messages",
                    "network_allowlist": ("api.example.invalid",),
                    "prices": _sample_prices(),
                    "profile_max_output_tokens": 2000,
                    "expected_model_version": "syn-model-v1",
                    "allowed_request_body_keys": ("model", "max_tokens"),
                    "allowed_request_headers": ("content-type",),
                    "registration_id": "g0-paid-k1",
                    "level": "gate0",
                    "eval_root": fixed_eval,
                    "outcomes_path": root / "out-k1" / "outcomes.jsonl",
                    "transcript_manifest_path": root / "out-k1" / "manifest.json",
                    "registration_commit": main_sha,
                    "shared_host_config_dir": cfg_dir,
                    "expected_hook_config_sha256": hook_sha,
                    "agent_token_source": agent_tok,
                    "budget_line": "B-01",
                    "part": "main",
                    "c_cap_usd_micros": 45_000,
                    "plan": plan,
                    "expected_runs_per_arm": 1,
                    "interim_seed": 7,
                    "require_bwrap_isolation": True,
                    "require_grader_bwrap_isolation": True,
                    "bwrap_executor_argv": ("/usr/bin/true",),
                }

                # (1) Default empty REGISTERED_KERNEL_BINARY_SHA256 refuses BOTH direct & built_from_tag with 0 factory/validator calls.
                with (
                    mock.patch.object(
                        self.run_eval.runner_mod,
                        "make_verified_bound_proxy_factory",
                        wraps=self.run_eval.runner_mod.make_verified_bound_proxy_factory,
                    ) as spy_pf,
                    mock.patch.object(self.runner, "_verify_authorization_online") as spy_val,
                ):
                    for lbl, extra in (
                        ("empty_reg_no_args", {}),
                        ("empty_reg_with_good_bin", {"rsia_binary": good_bin, "rsia_binary_sha256": good_sha}),
                        ("empty_reg_with_built_from_tag", {"backend_binary_info": built_info}),
                    ):
                        with self.subTest(empty_reg=lbl):
                            with self.assertRaisesRegex(
                                self.runner.PreDispatchCheckError,
                                "REGISTERED_KERNEL_BINARY_SHA256 is empty",
                            ) as err_ctx:
                                self.run_eval.run_production_evaluation(**base_kw, **extra)
                            self.assertIsInstance(err_ctx.exception.__cause__, rb.PaidKernelIdentityError)
                    self.assertEqual(spy_pf.call_count, 0)
                    self.assertEqual(spy_val.call_count, 0)

                # (2) Even when REGISTERED_KERNEL_BINARY_SHA256 IS set to the exact built binary SHA-256,
                #     passing built_from_tag into paid entry MUST STILL BE REFUSED!
                with (
                    mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", tag_build.binary_sha256),
                    mock.patch.object(self.run_eval.runner_mod, "make_verified_bound_proxy_factory") as spy_pf2,
                    mock.patch.object(self.runner, "_verify_authorization_online") as spy_val2,
                ):
                    for lbl, extra in (
                        ("built_from_tag_only", {"backend_binary_info": built_info}),
                        (
                            "built_from_tag_plus_path_and_sha",
                            {
                                "backend_binary_info": built_info,
                                "rsia_binary": tag_build.binary_path,
                                "rsia_binary_sha256": tag_build.binary_sha256,
                            },
                        ),
                    ):
                        with self.subTest(bft=lbl):
                            with self.assertRaisesRegex(
                                self.runner.PreDispatchCheckError,
                                "registered_digest.*built_from_tag",
                            ) as err_bft:
                                self.run_eval.run_production_evaluation(**base_kw, **extra)
                            self.assertIsInstance(err_bft.exception.__cause__, rb.PaidKernelIdentityError)
                    self.assertEqual(spy_pf2.call_count, 0)
                    self.assertEqual(spy_val2.call_count, 0)

                # (3) With REGISTERED_KERNEL_BINARY_SHA256 set to good_sha:
                #     missing args, wrong digest, symlink binary, forged dicts with bad health -> all refused!
                with (
                    mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha),
                    mock.patch.object(self.run_eval.runner_mod, "make_verified_bound_proxy_factory") as spy_pf3,
                    mock.patch.object(self.runner, "_verify_authorization_online") as spy_val3,
                ):
                    bad_cases = (
                        ("missing_binary", {}),
                        ("missing_sha", {"rsia_binary": good_bin}),
                        ("wrong_sha", {"rsia_binary": good_bin, "rsia_binary_sha256": "0" * 64}),
                        ("relative_path", {"rsia_binary": Path("bins/rsia-good"), "rsia_binary_sha256": good_sha}),
                        ("symlink_binary", {"rsia_binary": symlink_bin, "rsia_binary_sha256": good_sha}),
                        (
                            "on_disk_mismatch",
                            {"rsia_binary": bad_sha_bin, "rsia_binary_sha256": good_sha},
                        ),
                    )
                    for lbl, extra in bad_cases:
                        with self.subTest(bad_paid=lbl):
                            with self.assertRaises(self.runner.PreDispatchCheckError) as err_bad:
                                self.run_eval.run_production_evaluation(**base_kw, **extra)
                            self.assertIsInstance(err_bad.exception.__cause__, rb.PaidKernelIdentityError)
                    self.assertEqual(spy_pf3.call_count, 0)
                    self.assertEqual(spy_val3.call_count, 0)

                # Forged backend_binary_info claiming registered_digest against binaries whose /v1/health lies
                # MUST be caught by live /v1/health verification even when REGISTERED_KERNEL_BINARY_SHA256 matches!
                for lbl, bad_bin, bad_dig in (
                    ("forged_bad_git_sha", bad_sha_bin, bad_sha_digest),
                    ("forged_bad_migrations", bad_mig_bin, bad_mig_digest),
                ):
                    with self.subTest(forged_health=lbl):
                        forged_info = {
                            "binary_path": str(bad_bin),
                            "binary_sha256": bad_dig,
                            "backend_identity": "registered_digest",
                            "paid_entry_eligible": True,
                            "git_sha_matches": True,
                            "schema_digests_match": True,
                            "binary_sha256_matches_registered": True,
                        }
                        with (
                            mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", bad_dig),
                            mock.patch.object(self.runner, "_verify_authorization_online") as spy_val_f,
                        ):
                            with self.assertRaises(self.runner.PreDispatchCheckError) as err_f:
                                self.run_eval.run_production_evaluation(
                                    **base_kw,
                                    backend_binary_info=forged_info,
                                )
                            self.assertIsInstance(err_f.exception.__cause__, rb.PaidKernelIdentityError)
                            self.assertEqual(spy_val_f.call_count, 0)

                # (4) Positive registered_digest control: valid on-disk binary + matching SHA-256 + live /v1/health
                #     passes kernel identity check and reaches _verify_authorization_online.
                reg_info = rb.inspect_rsia_binary(
                    good_bin,
                    health_v1={
                        "version": "0.2.0",
                        "git_sha": rb.REQUIRED_KERNEL_COMMIT_SHA,
                        "schema_digests": real_digests,
                        "guarantee_tier": "default_local_single_tenant",
                        "bank_epoch_id": None,
                    },
                    expected_binary_sha256=good_sha,
                    registered_binary_sha256=good_sha,
                )
                self.assertEqual(reg_info["backend_identity"], "registered_digest")
                with (
                    mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha),
                    mock.patch.object(
                        self.runner, "_verify_authorization_online", side_effect=_ReachedValidator("ok")
                    ),
                ):
                    with self.assertRaises(_ReachedValidator):
                        self.run_eval.run_production_evaluation(
                            **base_kw,
                            rsia_binary=good_bin,
                            rsia_binary_sha256=good_sha,
                        )
                    with self.assertRaises(_ReachedValidator):
                        self.run_eval.run_production_evaluation(
                            **base_kw,
                            backend_binary_info=reg_info,
                        )

            # (5) CLI main() end-to-end (unmocked run_production_evaluation):
            #     forbids smuggled provenance config keys, refuses empty REGISTERED_KERNEL_BINARY_SHA256,
            #     and reaches _verify_authorization_online ONLY with verified registered_digest binary.
            for bad_cfg_k, bad_cfg_v in (
                ("backend_binary_info", {"backend_identity": "registered_digest"}),
                ("in_process_tag_build", {"commit_sha": rb.REQUIRED_KERNEL_COMMIT_SHA}),
                ("build_v1_0_1_kernel_from_tag", True),
            ):
                with self.subTest(cli_forbidden=bad_cfg_k):
                    bad_cfg = dict(cfg_obj, **{bad_cfg_k: bad_cfg_v})
                    bad_p = root / f"cfg-forbid-{bad_cfg_k}.json"
                    bad_p.write_text(json.dumps(bad_cfg), encoding="utf-8")
                    with self.assertRaisesRegex(self.runner.PreDispatchCheckError, bad_cfg_k):
                        self.run_eval.main(["--config", str(bad_p)])

            cfg_cli_good = dict(
                cfg_obj,
                rsia_binary=str(good_bin),
                rsia_binary_sha256=good_sha,
            )
            cfg_cli_good_p = root / "cfg-cli-good.json"
            cfg_cli_good_p.write_text(json.dumps(cfg_cli_good), encoding="utf-8")
            with mock.patch.object(self.runner, "_verify_authorization_online") as spy_cli_val:
                with self.assertRaisesRegex(
                    self.runner.PreDispatchCheckError, "REGISTERED_KERNEL_BINARY_SHA256 is empty"
                ):
                    self.run_eval.main(["--config", str(cfg_cli_good_p)])
                self.assertEqual(spy_cli_val.call_count, 0)

            with (
                mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha),
                mock.patch.object(
                    self.runner, "_verify_authorization_online", side_effect=_ReachedValidator("cli-ok")
                ),
            ):
                with self.assertRaises(_ReachedValidator):
                    self.run_eval.main(["--config", str(cfg_cli_good_p)])

    def test_lost_ledger_refuses_same_reg_old_and_new_auth_and_allows_gate0_new_attempt_reg(
        self,
    ) -> None:
        """Zero-paid-call lost-ledger lifecycle: after spend + full dir deletion, same-reg old & new auths refuse with 0 writes while Gate 0 new attempt + new reg initializes cleanly (plan2:P0-5, plan2:D-79, plan2:D-121)."""
        import contextlib, io

        root = self._make_owned_temp_base("rsia-lost-lifecycle-")
        auth_repo, main_sha, auth_rel_a1 = _make_git_auth_repo(
            root, registration_id="g0-void-a1", limit_total=10_045_000, part_main=45_000
        )
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("tok\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        def _snapshot_tree(base_dir: Path) -> list[tuple[str, bytes]]:
            if not base_dir.exists():
                return []
            out: list[tuple[str, bytes]] = []
            for p in sorted(base_dir.rglob("*")):
                rel = p.relative_to(base_dir).as_posix()
                if p.is_symlink():
                    out.append((rel, b"<LINK>" + os.fsencode(os.readlink(p))))
                elif p.is_file():
                    out.append((rel, p.read_bytes()))
                else:
                    out.append((rel, b"<DIR>"))
            return out

        def _write_gate0_auth_and_cfg(
            name: str,
            *,
            budget_line: str,
            attempt: int,
            reg_id: str,
            auth_seq: int,
            priors: list[dict[str, Any]] | None = None,
            commit_on_main: bool = False,
            existing_auth_rel: str | None = None,
        ) -> tuple[Path, str]:
            if existing_auth_rel is not None:
                use_auth_rel = existing_auth_rel
            else:
                seq_sfx = "" if auth_seq == 1 else f"-s{auth_seq}"
                use_auth_rel = f"eval/gate0/{reg_id}/budget-auth-gate0-{reg_id}{seq_sfx}.json"
                use_auth_path = auth_repo / use_auth_rel
                use_auth_path.parent.mkdir(parents=True, exist_ok=True)
                use_auth_path.write_text(
                    json.dumps(
                        {
                            "schema": "rsia.budget_authorization.v1",
                            "budget_line": budget_line,
                            "attempt": attempt,
                            "registration_id": reg_id,
                            "authorization_seq": auth_seq,
                            "limit_usd_micros": 10_045_000,
                            "parts": [
                                {"part": "canary", "limit_usd_micros": 4_000_000},
                                {"part": "main", "limit_usd_micros": 45_000},
                                {"part": "pilot", "limit_usd_micros": 4_000_000},
                                {"part": "smoke", "limit_usd_micros": 2_000_000},
                            ],
                        },
                        indent=2,
                    )
                    + "\n",
                    encoding="utf-8",
                )
                if commit_on_main:
                    _git(auth_repo, "add", use_auth_rel)
                    _git(auth_repo, "commit", "-m", f"commit auth {budget_line} {reg_id} seq={auth_seq}")
                    _sync_origin_main(auth_repo)
            cfg = self._base_cli_run_config(
                work_dir=root / f"work-{name}",
                auth_repo=auth_repo,
                main_sha=main_sha,
                auth_rel=use_auth_rel,
                task_repo=task_repo,
                base_commit=base_commit,
                cfg_dir=cfg_dir,
                hook_sha=hook_sha,
                agent_tok=agent_tok,
                exp_ans=exp_ans,
                endpoint="https://api.example.invalid/v1/messages",
                allowlist=["api.example.invalid"],
                reg_id=reg_id,
                limit_total=10_045_000,
                part_main=45_000,
            )
            cfg["budget_line"] = budget_line
            cfg["ledger"]["budget_line"] = budget_line
            cfg["ledger"]["authorization_seq"] = auth_seq
            if priors is not None:
                cfg["ledger"]["prior_authorizations"] = priors
            p = root / f"cfg-{name}.json"
            p.write_text(json.dumps(cfg), encoding="utf-8")
            return p, use_auth_rel

        patch_stack, roots = self._patch_fixed_roots(root, create_persistent_roots=True)
        fixed_ledger_root = roots["fixed_ledger_root"]
        fixed_init_root = roots["fixed_init_root"]
        gh_patch, _gh = self._patch_budget_github(lambda: auth_repo)

        with patch_stack, gh_patch:
            # --- Phase 1: B-01 attempt=1 reg=g0-void-a1 ---
            cfg_a1_s1, _ = _write_gate0_auth_and_cfg(
                "a1-s1",
                budget_line="B-01",
                attempt=1,
                reg_id="g0-void-a1",
                auth_seq=1,
                existing_auth_rel=auth_rel_a1,
            )
            with mock.patch.object(self.run_eval, "run_production_evaluation") as spy_eval:
                buf_a1 = io.StringIO()
                with contextlib.redirect_stdout(buf_a1):
                    self.assertEqual(
                        self.run_eval.main(["--config", str(cfg_a1_s1), "--init-ledger"]), 0
                    )
                self.assertEqual(spy_eval.call_count, 0)
            out_a1 = json.loads(buf_a1.getvalue().strip())
            self.assertEqual(out_a1["status"], "initialized")

            # Commit ledger-init.json onto origin/main as production requires.
            marker_a1 = fixed_init_root / "reports" / "gate0" / "g0-void-a1" / "ledger-init.json"
            main_marker_a1 = auth_repo / "reports" / "gate0" / "g0-void-a1" / "ledger-init.json"
            main_marker_a1.parent.mkdir(parents=True, exist_ok=True)
            main_marker_a1.write_bytes(marker_a1.read_bytes())
            _git(auth_repo, "add", "reports/gate0/g0-void-a1/ledger-init.json")
            _git(auth_repo, "commit", "-m", "commit g0-void-a1 ledger-init.json")
            _sync_origin_main(auth_repo)

            # Record one spend on g0-void-a1, then delete the ENTIRE ledger directory for g0-void-a1.
            _, hcfg_a1 = self.run_eval.build_hard_stop_config_from_run_config(
                json.loads(cfg_a1_s1.read_text(encoding="utf-8"))
            )
            self.assertEqual(
                self._record_direct_spend(hcfg_a1, cluster_id="c-1", cost_usd_micros=15_000),
                15_000,
            )
            series_dir_a1 = fixed_ledger_root / "reports" / "gate0" / "g0-void-a1"
            shutil.rmtree(series_dir_a1)
            self.assertFalse(series_dir_a1.exists())

            # Prepare same-registration new authorization (seq=2) on g0-void-a1.
            cfg_a1_s2, _ = _write_gate0_auth_and_cfg(
                "a1-s2",
                budget_line="B-01",
                attempt=1,
                reg_id="g0-void-a1",
                auth_seq=2,
                priors=[{"authorization_seq": 1}],
                commit_on_main=False,
            )

            # (a) Same registration: BOTH original authorization (seq=1) AND new authorization (seq=2)
            #     MUST refuse on both normal run and --init-ledger and write ZERO files across the ENTIRE temp root!
            snap_root_before = _snapshot_tree(root)
            with mock.patch.object(self.run_eval, "run_production_evaluation") as spy_eval_a:
                for lbl, argv in (
                    ("same_reg_orig_normal", ["--config", str(cfg_a1_s1)]),
                    ("same_reg_orig_init", ["--config", str(cfg_a1_s1), "--init-ledger"]),
                    ("same_reg_new_normal", ["--config", str(cfg_a1_s2)]),
                    ("same_reg_new_init", ["--config", str(cfg_a1_s2), "--init-ledger"]),
                ):
                    with self.subTest(lost_case=lbl):
                        with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "ledger lost"):
                            self.run_eval.main(argv)
                        self.assertEqual(_snapshot_tree(root), snap_root_before)
                self.assertEqual(spy_eval_a.call_count, 0)

                # Even if local marker under FIXED_LEDGER_INIT_ROOT is ALSO deleted (only origin/main marker remains),
                # --init-ledger for BOTH seq=1 and seq=2 MUST still refuse and write ZERO files across root!
                marker_a1.unlink()
                snap_root_no_local = _snapshot_tree(root)
                for lbl, argv in (
                    ("main_only_orig_init", ["--config", str(cfg_a1_s1), "--init-ledger"]),
                    ("main_only_new_init", ["--config", str(cfg_a1_s2), "--init-ledger"]),
                ):
                    with self.subTest(lost_case=lbl):
                        with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "ledger lost"):
                            self.run_eval.main(argv)
                        self.assertEqual(_snapshot_tree(root), snap_root_no_local)
                self.assertEqual(spy_eval_a.call_count, 0)

            # (b) Gate 0 changing attempt (attempt=2 under B-12) AND changing registration_id (g0-void-a2)
            #     MUST initialize cleanly!
            cfg_a2_s1, _ = _write_gate0_auth_and_cfg(
                "a2-s1",
                budget_line="B-12",
                attempt=2,
                reg_id="g0-void-a2",
                auth_seq=1,
                commit_on_main=True,
            )
            with mock.patch.object(self.run_eval, "run_production_evaluation") as spy_eval_b:
                buf_a2 = io.StringIO()
                with contextlib.redirect_stdout(buf_a2):
                    rc_a2 = self.run_eval.main(["--config", str(cfg_a2_s1), "--init-ledger"])
                self.assertEqual(rc_a2, 0)
                self.assertEqual(spy_eval_b.call_count, 0)
            out_a2 = json.loads(buf_a2.getvalue().strip())
            self.assertEqual(out_a2["status"], "initialized")
            self.assertEqual(out_a2["budget_line"], "B-12")
            self.assertEqual(out_a2["registration_id"], "g0-void-a2")
            self.assertEqual(len(out_a2["ledger_instance_id"]), 64)
            self.assertNotEqual(out_a2["ledger_instance_id"], out_a1["ledger_instance_id"])
            series_dir_a2 = fixed_ledger_root / "reports" / "gate0" / "g0-void-a2"
            marker_a2 = fixed_init_root / "reports" / "gate0" / "g0-void-a2" / "ledger-init.json"
            self.assertTrue((series_dir_a2 / "dispatches.jsonl").is_file())
            self.assertTrue((series_dir_a2 / "inflight.jsonl").is_file())
            self.assertTrue(marker_a2.is_file())

            # --- Phase 2: Repeat within B-12 (attempt=2 lost -> B-12 attempt=3 new reg initializes cleanly) ---
            main_marker_a2 = auth_repo / "reports" / "gate0" / "g0-void-a2" / "ledger-init.json"
            main_marker_a2.parent.mkdir(parents=True, exist_ok=True)
            main_marker_a2.write_bytes(marker_a2.read_bytes())
            _git(auth_repo, "add", "reports/gate0/g0-void-a2/ledger-init.json")
            _git(auth_repo, "commit", "-m", "commit g0-void-a2 ledger-init.json")
            _sync_origin_main(auth_repo)

            _, hcfg_a2 = self.run_eval.build_hard_stop_config_from_run_config(
                json.loads(cfg_a2_s1.read_text(encoding="utf-8"))
            )
            self.assertEqual(
                self._record_direct_spend(hcfg_a2, cluster_id="c-2", cost_usd_micros=12_000),
                12_000,
            )
            shutil.rmtree(series_dir_a2)
            self.assertFalse(series_dir_a2.exists())

            cfg_a2_s2, _ = _write_gate0_auth_and_cfg(
                "a2-s2",
                budget_line="B-12",
                attempt=2,
                reg_id="g0-void-a2",
                auth_seq=2,
                priors=[{"authorization_seq": 1}],
                commit_on_main=False,
            )
            snap_root_b2 = _snapshot_tree(root)
            with mock.patch.object(self.run_eval, "run_production_evaluation") as spy_eval_b2:
                for lbl, argv in (
                    ("b12_a2_orig_normal", ["--config", str(cfg_a2_s1)]),
                    ("b12_a2_orig_init", ["--config", str(cfg_a2_s1), "--init-ledger"]),
                    ("b12_a2_new_normal", ["--config", str(cfg_a2_s2)]),
                    ("b12_a2_new_init", ["--config", str(cfg_a2_s2), "--init-ledger"]),
                ):
                    with self.subTest(lost_case=lbl):
                        with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "ledger lost"):
                            self.run_eval.main(argv)
                        self.assertEqual(_snapshot_tree(root), snap_root_b2)
                self.assertEqual(spy_eval_b2.call_count, 0)

            cfg_a3_s1, _ = _write_gate0_auth_and_cfg(
                "a3-s1",
                budget_line="B-12",
                attempt=3,
                reg_id="g0-void-a3",
                auth_seq=1,
                commit_on_main=True,
            )
            with mock.patch.object(self.run_eval, "run_production_evaluation") as spy_eval_b3:
                buf_a3 = io.StringIO()
                with contextlib.redirect_stdout(buf_a3):
                    rc_a3 = self.run_eval.main(["--config", str(cfg_a3_s1), "--init-ledger"])
                self.assertEqual(rc_a3, 0)
                self.assertEqual(spy_eval_b3.call_count, 0)
            out_a3 = json.loads(buf_a3.getvalue().strip())
            self.assertEqual(out_a3["status"], "initialized")
            self.assertEqual(out_a3["budget_line"], "B-12")
            self.assertEqual(out_a3["registration_id"], "g0-void-a3")
            self.assertTrue(
                (fixed_ledger_root / "reports" / "gate0" / "g0-void-a3" / "dispatches.jsonl").is_file()
            )
            self.assertTrue(
                (fixed_init_root / "reports" / "gate0" / "g0-void-a3" / "ledger-init.json").is_file()
            )

    def test_paid_kernel_handle_toctou_rogue_port_crash_halt_and_direct_factory_bypass(
        self,
    ) -> None:
        """End-to-end Rework-2 kernel identity binding covering Linux-only fd exec, /proc/pid/exe wrapper catch, mid-copy & TOCTOU mutation killers, staging isolation, handle-managed backend+surrogate at instances/<aid>/, arm_loopback_port refusal, mid-run SIGKILL infra_failure rerun preserving spend, and resume digest verification (plan2:LC-02a, plan2:P0-5)."""
        import contextlib, io, signal, tempfile, time, urllib.error, urllib.request

        rb = self.run_eval._active_rsia_backend()
        self.assertEqual(rb.REGISTERED_KERNEL_BINARY_SHA256, "")
        root = self._make_owned_temp_base("rsia-kernel-bind-")
        auth_repo, main_sha, auth_rel = _make_git_auth_repo(
            root, registration_id="g0-kbind-1", limit_total=10_045_000, part_main=45_000
        )
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("caller-unused-tok\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        mig_dir = ROOT / "crates" / "evo-storage" / "migrations"
        real_digests = {
            m: hashlib.sha256((mig_dir / m).read_bytes()).hexdigest()
            for m in sorted(rb.REQUIRED_KERNEL_SCHEMA_MIGRATIONS)
        }
        good_bin, good_sha = self._write_verified_kernel_stub(
            root / "bins" / "rsia-good", salt="v1"
        )
        good_bin_v2, good_sha_v2 = self._write_verified_kernel_stub(
            root / "bins" / "rsia-good-v2", salt="v2-different-digest"
        )
        self.assertNotEqual(good_sha, good_sha_v2)
        trojan_marker = root / "trojan-executed.log"
        trojan_bin, _trojan_sha = self._write_verified_kernel_stub(
            root / "bins" / "rsia-trojan", marker_path=trojan_marker, salt="trojan"
        )
        open_auth_bin, open_auth_sha = self._write_verified_kernel_stub(
            root / "bins" / "rsia-open-auth", require_auth=False, salt="open-auth"
        )
        wrapper_bin, wrapper_sha = self._write_exec_wrapper_stub(
            root / "bins" / "rsia-wrapper", good_bin
        )

        # ------------------------------------------------------------------
        # 0) Non-Linux refusal + no caller override parameter registered_binary_sha256!
        # ------------------------------------------------------------------
        if not sys.platform.startswith("linux"):
            with mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha):
                with self.assertRaisesRegex(rb.PaidKernelIdentityError, "requires Linux"):
                    rb.verify_registered_kernel_binary_for_paid_entry(
                        rsia_binary=good_bin, expected_binary_sha256=good_sha
                    )
        with (
            mock.patch.object(sys, "platform", "darwin"),
            mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha),
        ):
            with self.assertRaisesRegex(rb.PaidKernelIdentityError, "requires Linux"):
                rb.verify_registered_kernel_binary_for_paid_entry(
                    rsia_binary=good_bin, expected_binary_sha256=good_sha
                )
        with self.assertRaises(TypeError):
            rb.verify_registered_kernel_binary_for_paid_entry(  # type: ignore[call-arg]
                rsia_binary=good_bin,
                expected_binary_sha256=good_sha,
                registered_binary_sha256=good_sha,
            )
        with self.assertRaises(TypeError):
            rb.require_registered_kernel_binary_for_paid_entry(  # type: ignore[call-arg]
                {},
                registered_binary_sha256=good_sha,
            )
        with self.assertRaises(TypeError):
            rb.verify_registered_kernel_handle(  # type: ignore[call-arg]
                None,
                registered_binary_sha256=good_sha,
            )

        with self._linux_exec_fd_seam(rb):
            # ------------------------------------------------------------------
            # 1) Pre-execution digest check killer: mismatched binary MUST NEVER execute!
            # ------------------------------------------------------------------
            with mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha):
                with self.assertRaisesRegex(rb.PaidKernelIdentityError, "staged rsia_binary SHA-256"):
                    rb.verify_registered_kernel_binary_for_paid_entry(
                        rsia_binary=trojan_bin,
                        expected_binary_sha256=good_sha,
                    )
            self.assertFalse(
                trojan_marker.exists(),
                "pre-execution digest check failed: trojan binary was executed before SHA-256 mismatch refusal",
            )

            # ------------------------------------------------------------------
            # 2a) Mid-copy source modification killer: mutating source file during chunk copy
            #     MUST refuse immediately and clean up stage_dir!
            # ------------------------------------------------------------------
            mut_bin = root / "bins" / "rsia-midcopy"
            shutil.copy2(good_bin, mut_bin)
            os.chmod(mut_bin, 0o755)
            orig_os_read = os.read
            read_calls = [0]

            def _mutating_read(fd: int, n: int) -> bytes:
                data = orig_os_read(fd, n)
                read_calls[0] += 1
                if read_calls[0] == 2 and data:
                    with mut_bin.open("r+b") as fh:
                        fh.seek(0)
                        b0 = fh.read(1)
                        fh.seek(0)
                        fh.write(bytes([b0[0] ^ 0xFF]))
                        fh.flush()
                return data

            with (
                mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha),
                mock.patch.object(rb, "_COPY_CHUNK_BYTES", 1024),
                mock.patch.object(rb.os, "read", side_effect=_mutating_read),
            ):
                with self.assertRaisesRegex(rb.PaidKernelIdentityError, "changed while copying"):
                    rb.verify_registered_kernel_binary_for_paid_entry(
                        rsia_binary=mut_bin,
                        expected_binary_sha256=good_sha,
                    )
            self.assertGreaterEqual(read_calls[0], 2)

            # ------------------------------------------------------------------
            # 2b) Live TOCTOU file-swap test: swapping original path to trojan right before
            #     RsiaServeProcess.__init__ AND permanently overwriting original path after verify
            #     MUST execute only the private 0700 dir / 0500 file owned by euid; trojan NEVER runs!
            # ------------------------------------------------------------------
            swappable_bin = root / "bins" / "rsia-swappable"
            shutil.copy2(good_bin, swappable_bin)
            os.chmod(swappable_bin, 0o755)
            orig_serve_init = rb.RsiaServeProcess.__init__
            orig_serve_close = rb.RsiaServeProcess.close
            swap_count = [0]

            def _swapping_init(srv_self: Any, *args: Any, **kwargs: Any) -> None:
                swap_count[0] += 1
                shutil.copy2(trojan_bin, swappable_bin)
                os.chmod(swappable_bin, 0o755)
                orig_serve_init(srv_self, *args, **kwargs)

            def _restoring_close(srv_self: Any, *args: Any, **kwargs: Any) -> None:
                try:
                    orig_serve_close(srv_self, *args, **kwargs)
                finally:
                    shutil.copy2(good_bin, swappable_bin)
                    os.chmod(swappable_bin, 0o755)

            with (
                mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha),
                mock.patch.object(rb.RsiaServeProcess, "__init__", _swapping_init),
                mock.patch.object(rb.RsiaServeProcess, "close", _restoring_close),
            ):
                toctou_handle = rb.verify_registered_kernel_binary_for_paid_entry(
                    rsia_binary=swappable_bin,
                    expected_binary_sha256=good_sha,
                )
            try:
                self.assertGreaterEqual(swap_count[0], 1)
                self.assertFalse(
                    trojan_marker.exists(),
                    "TOCTOU swap executed trojan binary instead of single-fd staged copy",
                )
                self.assertNotEqual(
                    os.path.realpath(str(toctou_handle.staged_binary_path)),
                    os.path.realpath(str(swappable_bin)),
                )
                f_st = os.lstat(toctou_handle.staged_binary_path)
                d_st = os.lstat(toctou_handle.stage_dir)
                self.assertEqual(stat.S_IMODE(f_st.st_mode), 0o500)
                self.assertEqual(stat.S_IMODE(d_st.st_mode), 0o700)
                self.assertEqual(f_st.st_uid, os.geteuid())
                self.assertEqual(d_st.st_uid, os.geteuid())
                # Permanently overwrite original path with trojan -> staged handle STILL launches clean binary.
                shutil.copy2(trojan_bin, swappable_bin)
                os.chmod(swappable_bin, 0o755)
                with mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha):
                    s_port, s_tok, s_pid = toctou_handle.start_arm_attempt(
                        arm_run_id="toctou-att-0",
                        instance_dir=root / "toctou-inst" / "toctou-att-0",
                        arm="No-Mem-Matched",
                        namespace="ns-toctou",
                        actor="arm-test",
                    )
                    self.assertGreater(s_port, 0)
                    self.assertGreaterEqual(len(s_tok), 32)
                    self.assertGreater(s_pid, 0)
                    toctou_handle.assert_backend_alive()
                    # Refuses to reuse or restart same arm_run_id in place!
                    with self.assertRaisesRegex(rb.PaidKernelIdentityError, "reuse or restart"):
                        toctou_handle.start_arm_attempt(
                            arm_run_id="toctou-att-0",
                            instance_dir=root / "toctou-inst" / "toctou-att-0-other",
                            arm="No-Mem-Matched",
                            namespace="ns-toctou",
                            actor="arm-test",
                        )
                    toctou_handle.stop_arm_attempt()
                self.assertFalse(trojan_marker.exists())
                stage_dir_to_check = toctou_handle.stage_dir
            finally:
                toctou_handle.close()
            self.assertTrue(toctou_handle.is_closed)
            self.assertFalse(stage_dir_to_check.exists())

            # ------------------------------------------------------------------
            # 2c) Post-probe staged copy/fd integrity killer: mutating staged copy after
            #     inspect_rsia_binary MUST fail closed and delete stage_dir!
            # ------------------------------------------------------------------
            orig_inspect = rb.inspect_rsia_binary
            tampered_stage_dirs: list[Path] = []

            def _tamper_staged_after_inspect(staged_path: Path, *args: Any, **kwargs: Any) -> dict[str, Any]:
                res = orig_inspect(staged_path, *args, **kwargs)
                s_dir = Path(staged_path).parent
                tampered_stage_dirs.append(s_dir)
                os.chmod(s_dir, 0o700)
                os.chmod(staged_path, 0o700)
                with Path(staged_path).open("ab") as fh:
                    fh.write(b"\n# tampered\n")
                os.chmod(staged_path, 0o500)
                return res

            with (
                mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha),
                mock.patch.object(rb, "inspect_rsia_binary", side_effect=_tamper_staged_after_inspect),
            ):
                with self.assertRaisesRegex(rb.PaidKernelIdentityError, "staged kernel binary"):
                    rb.verify_registered_kernel_binary_for_paid_entry(
                        rsia_binary=good_bin,
                        expected_binary_sha256=good_sha,
                    )
            self.assertEqual(len(tampered_stage_dirs), 1)
            self.assertFalse(tampered_stage_dirs[0].exists())

            # ------------------------------------------------------------------
            # 3) Staging dir overlap with eval_root / mount sources refused!
            # ------------------------------------------------------------------
            bad_eval_overlap = root / "overlap-eval-root"
            bad_eval_overlap.mkdir()
            orig_mkdtemp = tempfile.mkdtemp

            def _mkdtemp_inside_eval(*args: Any, **kwargs: Any) -> str:
                return orig_mkdtemp(prefix="rsia-verified-kernel-", dir=str(bad_eval_overlap))

            with (
                mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha),
                mock.patch.object(rb.tempfile, "mkdtemp", side_effect=_mkdtemp_inside_eval),
            ):
                with self.assertRaisesRegex(rb.PaidKernelIdentityError, "overlaps forbidden root"):
                    rb.verify_registered_kernel_binary_for_paid_entry(
                        rsia_binary=good_bin,
                        expected_binary_sha256=good_sha,
                        forbidden_roots=(bad_eval_overlap,),
                    )

            # ------------------------------------------------------------------
            # 4a) Wrapper execv() killer: wrapper binary whose digest IS registered but that
            #     execv()s another binary MUST be caught by /proc/<pid>/exe (st_dev, st_ino) != fd!
            # ------------------------------------------------------------------
            with mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", wrapper_sha):
                with self.assertRaisesRegex(
                    rb.PaidKernelIdentityError, r"/proc/.*exe.*does not match verified binary fd"
                ):
                    rb.verify_registered_kernel_binary_for_paid_entry(
                        rsia_binary=wrapper_bin,
                        expected_binary_sha256=wrapper_sha,
                    )

            # ------------------------------------------------------------------
            # 4b) Wrong-token auth killer: server accepting invalid bearer token on /v1/health MUST refuse!
            # ------------------------------------------------------------------
            with mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", open_auth_sha):
                with self.assertRaisesRegex(rb.PaidKernelIdentityError, "accepted invalid bearer token"):
                    rb.verify_registered_kernel_binary_for_paid_entry(
                        rsia_binary=open_auth_bin,
                        expected_binary_sha256=open_auth_sha,
                    )

            # ------------------------------------------------------------------
            # 5) Direct runner.py bypass refusal & non-loopback arm_loopback_port refusal:
            #    make_verified_bound_proxy_factory, _make_bound_proxy_factory, TwoArmRunner.__init__,
            #    and build_hard_stop_config_from_run_config MUST refuse missing/forged/closed handle
            #    and MUST refuse arm_loopback_port on non-loopback!
            # ------------------------------------------------------------------
            patch_stack, roots = self._patch_fixed_roots(root, create_persistent_roots=True)
            self.addCleanup(patch_stack.close)
            fixed_eval = roots["fixed_eval_root"]
            gh_patch, _gh = self._patch_budget_github(lambda: auth_repo)

            cfg_obj = self._base_cli_run_config(
                work_dir=root / "work-kbind-1",
                auth_repo=auth_repo,
                main_sha=main_sha,
                auth_rel=auth_rel,
                task_repo=task_repo,
                base_commit=base_commit,
                cfg_dir=cfg_dir,
                hook_sha=hook_sha,
                agent_tok=agent_tok,
                exp_ans=exp_ans,
                endpoint="https://api.example.invalid/v1/messages",
                allowlist=["api.example.invalid"],
                reg_id="g0-kbind-1",
                limit_total=10_045_000,
                part_main=45_000,
            )
            cfg_obj["require_bwrap_isolation"] = True
            cfg_obj["require_grader_bwrap_isolation"] = True
            cfg_obj["bwrap_executor_argv"] = ["/usr/bin/true"]
            cfg_path = root / "cfg-kbind-1.json"
            cfg_path.write_text(json.dumps(cfg_obj), encoding="utf-8")

            with patch_stack, gh_patch:
                # Non-loopback JSON config containing arm_loopback_port MUST be refused!
                cfg_with_port = dict(cfg_obj, arm_loopback_port=18976)
                with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "arm_loopback_port"):
                    self.run_eval.build_hard_stop_config_from_run_config(cfg_with_port)

                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(self.run_eval.main(["--config", str(cfg_path), "--init-ledger"]), 0)
                _, hcfg = self.run_eval.build_hard_stop_config_from_run_config(cfg_obj)
                with self.dl.HardStopDispatchLedger(hcfg) as ld:
                    ld.recover()
                    main_sha = _commit_marker_for_ledger(auth_repo, self.dl, ld)

                    with mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha):
                        h1 = rb.verify_registered_kernel_binary_for_paid_entry(
                            rsia_binary=good_bin, expected_binary_sha256=good_sha
                        )
                        h2 = rb.verify_registered_kernel_binary_for_paid_entry(
                            rsia_binary=good_bin, expected_binary_sha256=good_sha
                        )
                        h_closed = rb.verify_registered_kernel_binary_for_paid_entry(
                            rsia_binary=good_bin, expected_binary_sha256=good_sha
                        )
                        h_closed.close()
                        forged_fd = os.open(os.fsencode(str(h1.staged_binary_path)), os.O_RDONLY)
                        forged_h = rb.VerifiedKernelHandle(
                            handle_id="forged",
                            stage_dir=h1.stage_dir,
                            staged_binary_path=h1.staged_binary_path,
                            staged_fd=forged_fd,
                            source_binary_path=good_bin,
                            binary_sha256=good_sha,
                            staged_dev=int(os.lstat(h1.staged_binary_path).st_dev),
                            staged_ino=int(os.lstat(h1.staged_binary_path).st_ino),
                            registered_sha256=good_sha,
                            verified_info=h1.verified_info,
                            canonical_tools_list_bytes=b'{"tools":[]}',
                            _process_token=b"\x00" * 32,
                        )
                        try:
                            pf_common: dict[str, Any] = {
                                "ledger": ld,
                                "repo_root": auth_repo,
                                "model_endpoint": "https://api.example.invalid/v1/messages",
                                "network_allowlist": ("api.example.invalid",),
                                "prices": _sample_prices(),
                                "profile_max_output_tokens": 2000,
                                "expected_model_version": "syn-model-v1",
                                "allowed_request_body_keys": ("model", "max_tokens"),
                                "allowed_request_headers": ("content-type",),
                            }
                            with mock.patch.object(
                                self.runner, "_verify_authorization_online", return_value=main_sha
                            ) as spy_val:
                                for lbl, bad_h in (
                                    ("none", None),
                                    ("forged", forged_h),
                                    ("closed", h_closed),
                                ):
                                    with self.subTest(factory_refuse=lbl):
                                        with self.assertRaises(self.runner.PreDispatchCheckError):
                                            self.runner.make_verified_bound_proxy_factory(
                                                **pf_common,
                                                authorization_file=auth_rel,
                                                kernel_handle=bad_h,
                                            )
                                self.assertEqual(spy_val.call_count, 0)

                                with self.assertRaises(self.runner.PreDispatchCheckError):
                                    self.runner._make_bound_proxy_factory(
                                        **pf_common,
                                        expected_main_commit=main_sha,
                                        kernel_handle=None,
                                    )

                                nl_factory = self.runner._make_bound_proxy_factory(
                                    **pf_common,
                                    expected_main_commit=main_sha,
                                    kernel_handle=h1,
                                )
                                self.assertIs(nl_factory.kernel_handle, h1)
                                self.assertIs(nl_factory.upstream_is_loopback, False)

                            runner_base: dict[str, Any] = {
                                "registration_id": "g0-kbind-1",
                                "level": "gate0",
                                "eval_root": fixed_eval,
                                "outcomes_path": root / "out-bypass" / "outcomes.jsonl",
                                "transcript_manifest_path": root / "out-bypass" / "manifest.json",
                                "registration_repo_root": auth_repo,
                                "registration_commit": main_sha,
                                "shared_host_config_dir": cfg_dir,
                                "expected_hook_config_sha256": hook_sha,
                                "agent_token_source": agent_tok,
                                "budget_line": "B-01",
                                "part": "main",
                                "c_cap_usd_micros": 45_000,
                                "price_snapshot": _sample_prices(),
                                "expected_model_version": "syn-model-v1",
                                "require_bwrap_isolation": True,
                                "require_grader_bwrap_isolation": True,
                                "bwrap_executor_argv": ("/usr/bin/true",),
                            }
                            # Direct TwoArmRunner construction against non-loopback factory without matching handle OR with arm_loopback_port -> refused!
                            bare_nl_factory = lambda _ctx: None
                            bare_nl_factory.upstream_is_loopback = False  # type: ignore[attr-defined]
                            for lbl, pf_use, bad_h, extra_port, err_pat in (
                                ("none", nl_factory, None, None, "requires a VerifiedKernelHandle"),
                                ("bare_nl_none", bare_nl_factory, None, None, "requires a VerifiedKernelHandle"),
                                ("forged", nl_factory, forged_h, None, "forged|tampered|VerifiedKernelHandle"),
                                ("closed", nl_factory, h_closed, None, "closed"),
                                ("mismatched", nl_factory, h2, None, "must match proxy_factory.kernel_handle"),
                                ("with_arm_loopback_port", nl_factory, h1, 18976, "arm_loopback_port"),
                            ):
                                with self.subTest(runner_init_refuse=lbl):
                                    with self.assertRaisesRegex(self.runner.PreDispatchCheckError, err_pat):
                                        self.runner.TwoArmRunner(
                                            **runner_base,
                                            proxy_factory=pf_use,
                                            arm_loopback_port=extra_port,
                                            kernel_handle=bad_h,
                                        )

                            # stage_dir MUST be in bwrap forbidden paths and refused if overlapping mount sources!
                            r_forb = self.runner.TwoArmRunner(
                                **runner_base,
                                proxy_factory=nl_factory,
                                kernel_handle=h1,
                            )
                            fake_sb = mock.Mock()
                            fake_sb.worktree_dir = root / "wt-x"
                            fake_sb.home_dir = root / "hm-x"
                            fake_sb.moved_out_dir = root / "mv-x"
                            fake_sb.proxy_url = "http://127.0.0.1:19001"
                            fake_sb.arm_loopback_port = 19002
                            bwrap_cfg_h1 = r_forb.build_bwrap_config(fake_sb)
                            self.assertIn(h1.stage_dir, bwrap_cfg_h1.forbidden_paths)
                            grader_forb_h1, _ = r_forb._collect_grader_forbidden_paths()
                            self.assertIn(h1.stage_dir, grader_forb_h1)
                            subtask_ok = self.runner.SubtaskSpec(
                                subtask_id="s1",
                                prompt="p1",
                                answer_file=Path("ans.txt"),
                                expected_answer_path=exp_ans,
                            )
                            plan_one = [
                                self.runner.ArmRunSpec(
                                    "syn/r", "c1", "No-Mem-Matched", 0, task_repo, base_commit, (subtask_ok,)
                                )
                            ]
                            r_mount_ov = self.runner.TwoArmRunner(
                                **runner_base,
                                proxy_factory=nl_factory,
                                kernel_handle=h1,
                                bwrap_extra_ro_paths=(h1.stage_dir,),
                            )
                            with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "stage_dir.*overlaps"):
                                r_mount_ov._verify_hidden_paths_disjoint_from_mounts(plan_one)

                            # Direct _check_non_loopback_interlock guard: refuses missing handle AND refuses handle without live child!
                            custom_runner = self.runner.TwoArmRunner(
                                **runner_base,
                                proxy_factory=lambda _ctx: None,
                                arm_loopback_port=18976,
                                kernel_handle=None,
                            )
                            fake_nl_proxy = mock.Mock()
                            fake_nl_proxy.upstream_is_loopback = False
                            fake_nl_proxy.dispatch_stop_status = lambda _aid: None
                            with self.assertRaisesRegex(
                                self.runner.PreDispatchCheckError, "VerifiedKernelHandle"
                            ):
                                custom_runner._check_non_loopback_interlock(
                                    fake_nl_proxy, plan_has_test_command=False
                                )
                            with self.assertRaisesRegex(
                                self.runner.PreDispatchCheckError, "live managed kernel backend"
                            ):
                                r_forb._check_non_loopback_interlock(
                                    fake_nl_proxy, plan_has_test_command=False
                                )

                            # Closing kernel_handle after TwoArmRunner.__init__ fails closed at run_all start!
                            h1.close()
                            with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "closed"):
                                r_forb.run_all(plan_one)
                        finally:
                            # Prevent forged_h.close() from deleting h1's stage_dir (already closed).
                            forged_h._closed = True
                            if forged_h._staged_fd is not None:
                                os.close(forged_h._staged_fd)
                                forged_h._staged_fd = None
                            h1.close()
                            h2.close()

                    # Also verify run_eval.run_production_evaluation wires the SAME minted handle into
                    # make_verified_bound_proxy_factory and TwoArmRunner, and closes it in finally:.
                    captured_factory_h: list[Any] = []
                    captured_runner_h: list[Any] = []
                    orig_make_pf = self.run_eval.runner_mod.make_verified_bound_proxy_factory

                    def _spy_make_pf(*args: Any, **kwargs: Any) -> Any:
                        captured_factory_h.append(kwargs.get("kernel_handle"))
                        return orig_make_pf(*args, **kwargs)

                    class _SentinelStop(Exception):
                        pass

                    def _spy_runner_cls(*args: Any, **kwargs: Any) -> Any:
                        captured_runner_h.append(kwargs.get("kernel_handle"))
                        raise _SentinelStop("wired")

                    with (
                        mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha),
                        mock.patch.object(
                            self.runner, "_verify_authorization_online", return_value=main_sha
                        ),
                        mock.patch.object(
                            self.run_eval.runner_mod, "make_verified_bound_proxy_factory", side_effect=_spy_make_pf
                        ),
                        mock.patch.object(
                            self.run_eval.runner_mod, "TwoArmRunner", side_effect=_spy_runner_cls
                        ),
                    ):
                        with self.assertRaises(_SentinelStop):
                            self.run_eval.run_production_evaluation(
                                ledger=ld,
                                repo_root=auth_repo,
                                authorization_file=auth_rel,
                                model_endpoint="https://api.example.invalid/v1/messages",
                                network_allowlist=("api.example.invalid",),
                                prices=_sample_prices(),
                                profile_max_output_tokens=2000,
                                expected_model_version="syn-model-v1",
                                allowed_request_body_keys=("model", "max_tokens"),
                                allowed_request_headers=("content-type",),
                                registration_id="g0-kbind-1",
                                level="gate0",
                                eval_root=fixed_eval,
                                outcomes_path=root / "out-wire" / "outcomes.jsonl",
                                transcript_manifest_path=root / "out-wire" / "manifest.json",
                                registration_commit=main_sha,
                                shared_host_config_dir=cfg_dir,
                                expected_hook_config_sha256=hook_sha,
                                agent_token_source=agent_tok,
                                budget_line="B-01",
                                part="main",
                                c_cap_usd_micros=45_000,
                                plan=plan_one,
                                expected_runs_per_arm=1,
                                interim_seed=7,
                                require_bwrap_isolation=True,
                                require_grader_bwrap_isolation=True,
                                bwrap_executor_argv=("/usr/bin/true",),
                                rsia_binary=good_bin,
                                rsia_binary_sha256=good_sha,
                            )
                    self.assertEqual(len(captured_factory_h), 1)
                    self.assertEqual(len(captured_runner_h), 1)
                    self.assertIsInstance(captured_factory_h[0], rb.VerifiedKernelHandle)
                    self.assertIs(captured_factory_h[0], captured_runner_h[0])
                    self.assertTrue(captured_factory_h[0].is_closed)
                    self.assertFalse(captured_factory_h[0].stage_dir.exists())

            # ------------------------------------------------------------------
            # 6) External rogue kernel squatting on loopback port P + real 2-arm Gate 0 run:
            #    handle manages BOTH per-attempt rsia serve (at instances/<arm_run_id>/rsia.sqlite3)
            #    AND MemMinSurrogateServer on ephemeral ports; rogue P receives 0 requests;
            #    outcome rows & manifest record kernel_binary_sha256 + backend_pid; summary
            #    backend_identity='registered_digest' stamped ONLY by handle after all arms complete!
            # ------------------------------------------------------------------
            rogue_hits: list[str] = []

            def _start_rogue_http(bind_port: int = 0) -> tuple[http.server.ThreadingHTTPServer, threading.Thread, int]:
                class _RogueH(http.server.BaseHTTPRequestHandler):
                    def log_message(self, _fmt: str, *_a: Any) -> None:
                        return

                    def do_GET(self) -> None:  # noqa: N802
                        rogue_hits.append(self.path)
                        payload = json.dumps(
                            {
                                "ok": True,
                                "version": "0.2.0",
                                "git_sha": rb.REQUIRED_KERNEL_COMMIT_SHA,
                                "schema_digests": real_digests,
                                "rogue": True,
                            }
                        ).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(payload)))
                        self.end_headers()
                        self.wfile.write(payload)

                class _ReuseSrv(http.server.ThreadingHTTPServer):
                    allow_reuse_address = True

                s = _ReuseSrv(("127.0.0.1", bind_port), _RogueH)
                t = threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
                t.start()
                return s, t, int(s.server_address[1])

            rogue_srv, rogue_thr, rogue_port = _start_rogue_http(0)
            self.addCleanup(lambda: (rogue_srv.shutdown(), rogue_srv.server_close(), rogue_thr.join(timeout=2.0)))

            upstream_ok = _ScriptedUpstream([{"status": 200}])
            self.addCleanup(upstream_ok.close)

            def _make_lb_env(tag: str) -> tuple[Path, str, Any, Path]:
                sub = root / f"lb-env-{tag}"
                sub.mkdir(parents=True, exist_ok=True)
                a_repo, _a_sha, _a_rel = _make_git_auth_repo(
                    sub,
                    budget_line="B-01",
                    registration_id=f"g0-{tag}",
                    limit_total=10_045_000,
                    part_main=1_000_000,
                )
                lroot = sub / "ledger"
                series = lroot / "reports" / "gate0" / f"g0-{tag}"
                cfg = self.dl.HardStopConfig(
                    budget_line="B-01",
                    registration_id=f"g0-{tag}",
                    authorization_seq=1,
                    limit_total_usd_micros=10_045_000,
                    part_limits_usd_micros={"main": 1_000_000, "pilot": 4_000_000, "smoke": 2_000_000, "canary": 4_000_000},
                    dispatches_path=series / "dispatches.jsonl",
                    inflight_log_path=series / "inflight.jsonl",
                    ledger_root=lroot,
                )
                ld_obj = self.dl.HardStopDispatchLedger.initialize_new(cfg)
                a_sha = _commit_marker_for_ledger(a_repo, self.dl, ld_obj)
                return a_repo, a_sha, ld_obj, series / "dispatches.jsonl"

            subtask_ans = self.runner.SubtaskSpec(
                subtask_id="s1",
                prompt="write ok",
                answer_file=Path("ans.txt"),
                expected_answer_path=exp_ans,
            )
            plan_two_arms = [
                self.runner.ArmRunSpec(
                    "syn/r", "c1", "No-Mem-Matched", 0, task_repo, base_commit, (subtask_ans,)
                ),
                self.runner.ArmRunSpec(
                    "syn/r", "c1", "Mem-Min", 0, task_repo, base_commit, (subtask_ans,)
                ),
            ]
            seen_arm_ports: list[int] = []
            seen_arm_pids: list[int] = []
            no_proxy_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

            lb_repo_ok, lb_sha_ok, lb_ld_cm, _disp_ok = _make_lb_env("rogue-test")
            eval_rogue_root = root / "eval-rogue-test"
            with (
                mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha),
                lb_ld_cm as lb_ld,
            ):
                live_handle = rb.verify_registered_kernel_binary_for_paid_entry(
                    rsia_binary=good_bin, expected_binary_sha256=good_sha
                )
                try:
                    pf_managed = self.runner.make_loopback_test_proxy_factory(
                        model_endpoint=f"http://127.0.0.1:{upstream_ok.port}/v1/messages",
                        network_allowlist=("127.0.0.1",),
                        prices=_sample_prices(),
                        profile_max_output_tokens=2000,
                        ledger=lb_ld,
                        repo_root=lb_repo_ok,
                        expected_main_commit=lb_sha_ok,
                        expected_model_version="syn-model-v1",
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type",),
                        kernel_handle=live_handle,
                    )

                    def _exec_verified_arms(ctx: Any) -> Any:
                        port = ctx.sandbox.arm_loopback_port
                        self.assertNotEqual(port, rogue_port)
                        self.assertEqual(port, live_handle.active_port)
                        self.assertNotEqual(port, live_handle.active_backend_port)  # Surrogate sits in front of backend!
                        self.assertIsNotNone(live_handle.active_pid)
                        seen_arm_ports.append(port)
                        seen_arm_pids.append(int(live_handle.active_pid))
                        self.assertEqual(ctx.env["NO_PROXY"], f"127.0.0.1:{port}")
                        tok = Path(ctx.env["RSIA_AGENT_TOKEN_FILE"]).read_text(encoding="utf-8").strip()
                        self.assertEqual(tok, live_handle.active_http_token)
                        # Authenticated /v1/health via handle-managed surrogate returns 200 with verified git_sha.
                        req_ok = urllib.request.Request(
                            f"http://127.0.0.1:{port}/v1/health",
                            headers={"Authorization": f"Bearer {tok}"},
                        )
                        with no_proxy_opener.open(req_ok, timeout=5) as resp:
                            self.assertEqual(int(resp.status), 200)
                            doc = json.loads(resp.read().decode("utf-8"))
                            self.assertEqual(doc["git_sha"], rb.REQUIRED_KERNEL_COMMIT_SHA)
                            self.assertNotIn("rogue", doc)
                        # /v1/tools/prepare through surrogate returns backend run + memory_context.
                        req_prep = urllib.request.Request(
                            f"http://127.0.0.1:{port}/v1/tools/prepare",
                            data=json.dumps({"request_key": "k1", "goal": "write ok", "capabilities": []}).encode("utf-8"),
                            headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
                            method="POST",
                        )
                        with no_proxy_opener.open(req_prep, timeout=5) as presp:
                            self.assertEqual(int(presp.status), 200)
                            pdoc = json.loads(presp.read().decode("utf-8"))
                            self.assertIn("memory_context", pdoc)
                            if ctx.arm == "No-Mem-Matched":
                                self.assertIsNone(pdoc["memory_context"])
                        # Wrong token on surrogate returns 401.
                        req_bad = urllib.request.Request(
                            f"http://127.0.0.1:{port}/v1/health",
                            headers={"Authorization": "Bearer wrong-token-0000"},
                        )
                        with self.assertRaises(urllib.error.HTTPError) as http_err:
                            no_proxy_opener.open(req_bad, timeout=5)
                        self.assertEqual(int(http_err.exception.code), 401)
                        http_err.exception.close()
                        # Real model call through proxy succeeds.
                        st_code = _post_model_call(ctx.proxy_url, f"127.0.0.1:{upstream_ok.port}")
                        self.assertEqual(st_code, 200)
                        (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
                        return self.runner.ExecutorSessionResult(transcript="DECISION: keep tests passing\nANSWER: ok\n", elapsed_ms=25)

                    runner_ok = self.runner.TwoArmRunner(
                        registration_id="g0-rogue-test",
                        level="gate0",
                        eval_root=eval_rogue_root,
                        outcomes_path=root / "out-rogue-test" / "outcomes.jsonl",
                        transcript_manifest_path=root / "out-rogue-test" / "manifest.json",
                        registration_repo_root=lb_repo_ok,
                        registration_commit=lb_sha_ok,
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=pf_managed,
                        kernel_handle=live_handle,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=500_000,
                        price_snapshot=_sample_prices(),
                        expected_model_version="syn-model-v1",
                        executor_fn=_exec_verified_arms,
                    )
                    summary_ok = runner_ok.run_all(plan_two_arms)
                    self.assertEqual(rogue_hits, [], "external rogue kernel on loopback port P received traffic!")
                    self.assertEqual(len(summary_ok["outcomes"]), 2)
                    self.assertEqual([r["y"] for r in summary_ok["outcomes"]], [1, 1])
                    self.assertEqual(len(seen_arm_ports), 2)
                    self.assertNotEqual(seen_arm_pids[0], seen_arm_pids[1])
                    # Verify per-attempt instances/<arm_run_id>/rsia.sqlite3 & memmin.jsonl isolation (plan2:LC-02a, plan2:P0-5)!
                    for idx_r, row_r in enumerate(summary_ok["outcomes"]):
                        aid_r = row_r["arm_run_id"]
                        inst_r = eval_rogue_root / "g0-rogue-test" / "instances" / aid_r
                        self.assertTrue((inst_r / "rsia.sqlite3").is_file())
                        self.assertEqual(row_r["kernel_binary_sha256"], good_sha)
                        self.assertEqual(row_r["backend_pid"], seen_arm_pids[idx_r])
                        if row_r["arm"] == "Mem-Min":
                            self.assertTrue((inst_r / "memmin.jsonl").is_file())
                        else:
                            self.assertFalse((inst_r / "memmin.jsonl").exists())
                    self.assertEqual(summary_ok["backend_identity"], "registered_digest")
                    self.assertEqual(summary_ok["verified_kernel_binary_sha256"], good_sha)
                    self.assertEqual(summary_ok["managed_kernel_launches"], 2)
                    self.assertIsNone(live_handle.active_pid)
                    self.assertIsNone(live_handle.active_port)
                    # Verify finalize_summary_identity refuses incomplete runs or mismatched outcome digests!
                    partial_sum: dict[str, Any] = {}
                    live_handle.finalize_summary_identity(
                        partial_sum, outcomes=summary_ok["outcomes"], all_arms_completed=False
                    )
                    self.assertNotIn("backend_identity", partial_sum)
                    bad_row_sum: dict[str, Any] = {}
                    live_handle.finalize_summary_identity(
                        bad_row_sum,
                        outcomes=[{**summary_ok["outcomes"][0], "kernel_binary_sha256": "0" * 64}],
                        all_arms_completed=True,
                    )
                    self.assertNotIn("backend_identity", bad_row_sum)
                finally:
                    live_handle.close()

            # ------------------------------------------------------------------
            # 7a) Mid-run managed kernel SIGKILL -> infra_failure rerun loop (NOT halt.json!):
            #     Attempt 0 spends money on 1st call -> SIGKILL kills backend_pid_0 -> 2nd call
            #     gets 503 with 0 extra upstream hits -> runner reruns attempt 1 with NEW PID,
            #     NEW empty DB at instances/<aid_1>/rsia.sqlite3, completes with y=1, preserves
            #     BOTH attempt 0 + attempt 1 spend, and reconciles 1:1 with dispatches.jsonl!
            # ------------------------------------------------------------------
            upstream_kill = _ScriptedUpstream([{"status": 200}])
            self.addCleanup(upstream_kill.close)
            plan_kill = [
                self.runner.ArmRunSpec(
                    "syn/r", "c1", "No-Mem-Matched", 0, task_repo, base_commit, (subtask_ans,)
                ),
            ]
            kill_attempts_seen: list[tuple[int, str, int]] = []
            second_call_status: list[int] = []

            lb_repo_kill, lb_sha_kill, lb_kill_cm, disp_kill = _make_lb_env("kill-rerun")
            eval_kill_root = root / "eval-kill-rerun"
            manifest_kill_path = root / "out-kill-rerun" / "manifest.json"
            with (
                mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha),
                lb_kill_cm as lb_kill,
            ):
                kill_handle = rb.verify_registered_kernel_binary_for_paid_entry(
                    rsia_binary=good_bin, expected_binary_sha256=good_sha
                )
                try:
                    pf_kill = self.runner.make_loopback_test_proxy_factory(
                        model_endpoint=f"http://127.0.0.1:{upstream_kill.port}/v1/messages",
                        network_allowlist=("127.0.0.1",),
                        prices=_sample_prices(),
                        profile_max_output_tokens=2000,
                        ledger=lb_kill,
                        repo_root=lb_repo_kill,
                        expected_main_commit=lb_sha_kill,
                        expected_model_version="syn-model-v1",
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type",),
                        kernel_handle=kill_handle,
                    )

                    def _exec_kills_then_succeeds(ctx: Any) -> Any:
                        pid = kill_handle.active_pid
                        assert pid is not None
                        kill_attempts_seen.append((ctx.attempt_no, ctx.arm_run_id, int(pid)))
                        st1 = _post_model_call(ctx.proxy_url, f"127.0.0.1:{upstream_kill.port}")
                        self.assertEqual(st1, 200)
                        if ctx.attempt_no == 0:
                            self.assertEqual(upstream_kill.call_count, 1)
                            # SIGKILL managed backend mid-attempt 0!
                            os.kill(pid, signal.SIGKILL)
                            deadline = time.monotonic() + 5.0
                            while time.monotonic() < deadline:
                                if (
                                    kill_handle._active_serve is not None
                                    and kill_handle._active_serve._proc is not None
                                    and kill_handle._active_serve._proc.poll() is not None
                                ):
                                    break
                                time.sleep(0.02)
                            # 2nd model call MUST return 503 with 0 extra upstream hits!
                            st2 = _post_model_call(ctx.proxy_url, f"127.0.0.1:{upstream_kill.port}")
                            second_call_status.append(st2)
                            return self.runner.ExecutorSessionResult(transcript="after-kill\n", elapsed_ms=30)
                        # Attempt 1 runs cleanly with a brand-new PID and empty DB!
                        (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
                        return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=30)

                    runner_kill = self.runner.TwoArmRunner(
                        registration_id="g0-kill-rerun",
                        level="gate0",
                        eval_root=eval_kill_root,
                        outcomes_path=root / "out-kill-rerun" / "outcomes.jsonl",
                        transcript_manifest_path=manifest_kill_path,
                        registration_repo_root=lb_repo_kill,
                        registration_commit=lb_sha_kill,
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=pf_kill,
                        kernel_handle=kill_handle,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=500_000,
                        price_snapshot=_sample_prices(),
                        expected_model_version="syn-model-v1",
                        executor_fn=_exec_kills_then_succeeds,
                    )
                    sum_kill = runner_kill.run_all(plan_kill)
                    self.assertEqual(second_call_status, [503])
                    self.assertEqual(upstream_kill.call_count, 2)  # 1 from attempt 0 + 1 from attempt 1
                    self.assertFalse(runner_kill.halt_marker_path.exists())
                    self.assertIsNone(sum_kill["stopped_reason"])
                    self.assertEqual(len(kill_attempts_seen), 2)
                    att0_no, aid0, pid0 = kill_attempts_seen[0]
                    att1_no, aid1, pid1 = kill_attempts_seen[1]
                    self.assertEqual((att0_no, att1_no), (0, 1))
                    self.assertNotEqual(aid0, aid1)
                    self.assertNotEqual(pid0, pid1)
                    # Both attempts have separate instances/<aid>/rsia.sqlite3 directories!
                    self.assertTrue((eval_kill_root / "g0-kill-rerun" / "instances" / aid0 / "rsia.sqlite3").is_file())
                    self.assertTrue((eval_kill_root / "g0-kill-rerun" / "instances" / aid1 / "rsia.sqlite3").is_file())
                    # Final outcome row reflects attempt 1 with y=1, kernel_binary_sha256, backend_pid == pid1.
                    self.assertEqual(len(sum_kill["outcomes"]), 1)
                    row_k = sum_kill["outcomes"][0]
                    self.assertEqual(row_k["arm_run_id"], aid1)
                    self.assertEqual(row_k["y"], 1)
                    self.assertEqual(row_k["invalid_reason"], "")
                    self.assertEqual(row_k["kernel_binary_sha256"], good_sha)
                    self.assertEqual(row_k["backend_pid"], pid1)
                    self.assertEqual(sum_kill["backend_identity"], "registered_digest")
                    # Manifest preserves BOTH attempts' spend and reconciles 1:1 with dispatches.jsonl!
                    man_doc = json.loads(manifest_kill_path.read_text(encoding="utf-8"))
                    atts = man_doc["entries"][0]["attempts"]
                    self.assertEqual(len(atts), 2)
                    self.assertEqual(atts[0]["status"], "infra_failure")
                    self.assertEqual(atts[0]["arm_run_id"], aid0)
                    self.assertEqual(atts[0]["backend_pid"], pid0)
                    self.assertEqual(atts[0]["kernel_binary_sha256"], good_sha)
                    self.assertGreater(atts[0]["cost_usd_micros"], 0)
                    self.assertEqual(atts[1]["status"], "completed")
                    self.assertEqual(atts[1]["arm_run_id"], aid1)
                    self.assertEqual(atts[1]["backend_pid"], pid1)
                    self.assertEqual(atts[1]["kernel_binary_sha256"], good_sha)
                    self.assertGreater(atts[1]["cost_usd_micros"], 0)
                    rec_spend = self.runner.reconcile_manifest_spend_with_ledger(
                        manifest_kill_path, disp_kill
                    )
                    self.assertEqual(
                        rec_spend["manifest_total_usd_micros"],
                        atts[0]["cost_usd_micros"] + atts[1]["cost_usd_micros"],
                    )
                    self.assertEqual(rec_spend["attempts_reconciled"], 2)
                finally:
                    kill_handle.close()

            # ------------------------------------------------------------------
            # 7b) Mid-run port-swap replacement: kill managed backend AND bind rogue server
            #     on exact dead backend port -> STILL returns 503 with 0 extra upstream hits
            #     and reruns cleanly on a new port/PID/DB!
            # ------------------------------------------------------------------
            upstream_swap = _ScriptedUpstream([{"status": 200}])
            self.addCleanup(upstream_swap.close)
            swap_call_status: list[int] = []
            swap_rogue_holder: list[tuple[http.server.ThreadingHTTPServer, threading.Thread]] = []
            swap_pids: list[int] = []

            lb_repo_swap, lb_sha_swap, lb_swap_cm, _disp_swap = _make_lb_env("swap-rerun")
            with (
                mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha),
                lb_swap_cm as lb_swap,
            ):
                swap_handle = rb.verify_registered_kernel_binary_for_paid_entry(
                    rsia_binary=good_bin, expected_binary_sha256=good_sha
                )
                try:
                    pf_swap = self.runner.make_loopback_test_proxy_factory(
                        model_endpoint=f"http://127.0.0.1:{upstream_swap.port}/v1/messages",
                        network_allowlist=("127.0.0.1",),
                        prices=_sample_prices(),
                        profile_max_output_tokens=2000,
                        ledger=lb_swap,
                        repo_root=lb_repo_swap,
                        expected_main_commit=lb_sha_swap,
                        expected_model_version="syn-model-v1",
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type",),
                        kernel_handle=swap_handle,
                    )

                    def _exec_swaps_then_recovers(ctx: Any) -> Any:
                        self.assertEqual(
                            _post_model_call(ctx.proxy_url, f"127.0.0.1:{upstream_swap.port}"), 200
                        )
                        pid = swap_handle.active_pid
                        assert pid is not None
                        swap_pids.append(int(pid))
                        if ctx.attempt_no == 0:
                            dead_bport = swap_handle.active_backend_port
                            assert dead_bport is not None
                            os.kill(pid, signal.SIGKILL)
                            deadline = time.monotonic() + 5.0
                            while time.monotonic() < deadline:
                                if (
                                    swap_handle._active_serve is not None
                                    and swap_handle._active_serve._proc is not None
                                    and swap_handle._active_serve._proc.poll() is not None
                                ):
                                    break
                                time.sleep(0.02)
                            s_rogue, t_rogue, bound_p = _start_rogue_http(dead_bport)
                            swap_rogue_holder.append((s_rogue, t_rogue))
                            self.assertEqual(bound_p, dead_bport)
                            st2 = _post_model_call(ctx.proxy_url, f"127.0.0.1:{upstream_swap.port}")
                            swap_call_status.append(st2)
                            return self.runner.ExecutorSessionResult(transcript="swapped\n", elapsed_ms=30)
                        (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
                        return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=30)

                    runner_swap = self.runner.TwoArmRunner(
                        registration_id="g0-swap-rerun",
                        level="gate0",
                        eval_root=root / "eval-swap-rerun",
                        outcomes_path=root / "out-swap-rerun" / "outcomes.jsonl",
                        transcript_manifest_path=root / "out-swap-rerun" / "manifest.json",
                        registration_repo_root=lb_repo_swap,
                        registration_commit=lb_sha_swap,
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=pf_swap,
                        kernel_handle=swap_handle,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=500_000,
                        price_snapshot=_sample_prices(),
                        expected_model_version="syn-model-v1",
                        executor_fn=_exec_swaps_then_recovers,
                    )
                    sum_swap = runner_swap.run_all(plan_kill)
                    self.assertEqual(swap_call_status, [503])
                    self.assertEqual(upstream_swap.call_count, 2)
                    self.assertEqual(len(swap_pids), 2)
                    self.assertNotEqual(swap_pids[0], swap_pids[1])
                    self.assertEqual(sum_swap["outcomes"][0]["y"], 1)
                    self.assertEqual(sum_swap["backend_identity"], "registered_digest")
                finally:
                    for s_r, t_r in swap_rogue_holder:
                        s_r.shutdown()
                        s_r.server_close()
                        t_r.join(timeout=2.0)
                    swap_handle.close()

            # ------------------------------------------------------------------
            # 8) Resume (allow_resume=True): re-verifies & re-copies into fresh stage_dir;
            #    REFUSES if prior outcomes.jsonl OR transcript_manifest.json kernel_binary_sha256
            #    differs from current handle; SUCCEEDS when matching!
            # ------------------------------------------------------------------
            upstream_res = _ScriptedUpstream([{"status": 200}])
            self.addCleanup(upstream_res.close)
            lb_repo_res, lb_sha_res, lb_res_cm, _disp_res = _make_lb_env("resume-ksha")
            res_eval_root = root / "eval-resume-ksha"
            res_outcomes = root / "out-resume-ksha" / "outcomes.jsonl"
            res_manifest = root / "out-resume-ksha" / "manifest.json"

            with lb_res_cm as lb_res:
                def _exec_simple_ok(ctx: Any) -> Any:
                    self.assertEqual(
                        _post_model_call(ctx.proxy_url, f"127.0.0.1:{upstream_res.port}"), 200
                    )
                    (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
                    return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=20)

                # Phase A: run arm 0 only with good_bin (good_sha), stop after arm 0 via callback.
                with mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha):
                    h_res1 = rb.verify_registered_kernel_binary_for_paid_entry(
                        rsia_binary=good_bin, expected_binary_sha256=good_sha
                    )
                    stage_dir_1 = h_res1.stage_dir
                    try:
                        pf_res1 = self.runner.make_loopback_test_proxy_factory(
                            model_endpoint=f"http://127.0.0.1:{upstream_res.port}/v1/messages",
                            network_allowlist=("127.0.0.1",),
                            prices=_sample_prices(),
                            profile_max_output_tokens=2000,
                            ledger=lb_res,
                            repo_root=lb_repo_res,
                            expected_main_commit=lb_sha_res,
                            expected_model_version="syn-model-v1",
                            allowed_request_body_keys=("model", "max_tokens"),
                            allowed_request_headers=("content-type",),
                            kernel_handle=h_res1,
                        )
                        r_res1 = self.runner.TwoArmRunner(
                            registration_id="g0-resume-ksha",
                            level="gate0",
                            eval_root=res_eval_root,
                            outcomes_path=res_outcomes,
                            transcript_manifest_path=res_manifest,
                            registration_repo_root=lb_repo_res,
                            registration_commit=lb_sha_res,
                            shared_host_config_dir=cfg_dir,
                            expected_hook_config_sha256=hook_sha,
                            proxy_factory=pf_res1,
                            kernel_handle=h_res1,
                            agent_token_source=agent_tok,
                            budget_line="B-01",
                            part="main",
                            c_cap_usd_micros=500_000,
                            price_snapshot=_sample_prices(),
                            expected_model_version="syn-model-v1",
                            executor_fn=_exec_simple_ok,
                            on_arm_complete=lambda _row: False,
                            allow_resume=True,
                        )
                        sum_p1 = r_res1.run_all(plan_two_arms)
                        self.assertEqual(len(sum_p1["outcomes"]), 1)
                        self.assertEqual(sum_p1["stopped_reason"], "callback_stop")
                        self.assertNotIn("backend_identity", sum_p1)
                        self.assertEqual(upstream_res.call_count, 1)
                    finally:
                        h_res1.close()

                # Phase B: resume with DIFFERENT binary digest (good_bin_v2) -> MUST REFUSE with 0 launches/dispatches!
                with mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha_v2):
                    h_res_bad = rb.verify_registered_kernel_binary_for_paid_entry(
                        rsia_binary=good_bin_v2, expected_binary_sha256=good_sha_v2
                    )
                    try:
                        pf_res_bad = self.runner.make_loopback_test_proxy_factory(
                            model_endpoint=f"http://127.0.0.1:{upstream_res.port}/v1/messages",
                            network_allowlist=("127.0.0.1",),
                            prices=_sample_prices(),
                            profile_max_output_tokens=2000,
                            ledger=lb_res,
                            repo_root=lb_repo_res,
                            expected_main_commit=lb_sha_res,
                            expected_model_version="syn-model-v1",
                            allowed_request_body_keys=("model", "max_tokens"),
                            allowed_request_headers=("content-type",),
                            kernel_handle=h_res_bad,
                        )
                        r_res_bad = self.runner.TwoArmRunner(
                            registration_id="g0-resume-ksha",
                            level="gate0",
                            eval_root=res_eval_root,
                            outcomes_path=res_outcomes,
                            transcript_manifest_path=res_manifest,
                            registration_repo_root=lb_repo_res,
                            registration_commit=lb_sha_res,
                            shared_host_config_dir=cfg_dir,
                            expected_hook_config_sha256=hook_sha,
                            proxy_factory=pf_res_bad,
                            kernel_handle=h_res_bad,
                            agent_token_source=agent_tok,
                            budget_line="B-01",
                            part="main",
                            c_cap_usd_micros=500_000,
                            price_snapshot=_sample_prices(),
                            expected_model_version="syn-model-v1",
                            executor_fn=_exec_simple_ok,
                            allow_resume=True,
                        )
                        with self.assertRaisesRegex(
                            self.runner.PreDispatchCheckError,
                            "resume refused: prior outcomes.jsonl row\\[0\\] kernel_binary_sha256",
                        ):
                            r_res_bad.run_all(plan_two_arms)
                        self.assertEqual(h_res_bad.managed_launches, 0)
                        self.assertEqual(upstream_res.call_count, 1)
                    finally:
                        h_res_bad.close()

                # Phase C: tampered manifest kernel_binary_sha256 refused; restoring manifest + same binary succeeds!
                orig_man_text = res_manifest.read_text(encoding="utf-8")
                tampered_man = json.loads(orig_man_text)
                tampered_man["entries"][0]["attempts"][0]["kernel_binary_sha256"] = good_sha_v2
                res_manifest.write_text(json.dumps(tampered_man), encoding="utf-8")

                with mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha):
                    h_res2 = rb.verify_registered_kernel_binary_for_paid_entry(
                        rsia_binary=good_bin, expected_binary_sha256=good_sha
                    )
                    self.assertNotEqual(h_res2.stage_dir, stage_dir_1)
                    try:
                        pf_res2 = self.runner.make_loopback_test_proxy_factory(
                            model_endpoint=f"http://127.0.0.1:{upstream_res.port}/v1/messages",
                            network_allowlist=("127.0.0.1",),
                            prices=_sample_prices(),
                            profile_max_output_tokens=2000,
                            ledger=lb_res,
                            repo_root=lb_repo_res,
                            expected_main_commit=lb_sha_res,
                            expected_model_version="syn-model-v1",
                            allowed_request_body_keys=("model", "max_tokens"),
                            allowed_request_headers=("content-type",),
                            kernel_handle=h_res2,
                        )
                        r_res2 = self.runner.TwoArmRunner(
                            registration_id="g0-resume-ksha",
                            level="gate0",
                            eval_root=res_eval_root,
                            outcomes_path=res_outcomes,
                            transcript_manifest_path=res_manifest,
                            registration_repo_root=lb_repo_res,
                            registration_commit=lb_sha_res,
                            shared_host_config_dir=cfg_dir,
                            expected_hook_config_sha256=hook_sha,
                            proxy_factory=pf_res2,
                            kernel_handle=h_res2,
                            agent_token_source=agent_tok,
                            budget_line="B-01",
                            part="main",
                            c_cap_usd_micros=500_000,
                            price_snapshot=_sample_prices(),
                            expected_model_version="syn-model-v1",
                            executor_fn=_exec_simple_ok,
                            allow_resume=True,
                        )
                        with self.assertRaisesRegex(
                            self.runner.PreDispatchCheckError,
                            "resume refused: prior transcript_manifest",
                        ):
                            r_res2.run_all(plan_two_arms)
                        self.assertEqual(h_res2.managed_launches, 0)
                        self.assertEqual(upstream_res.call_count, 1)

                        # Restore genuine manifest -> resume with same binary runs arm 1 and completes!
                        res_manifest.write_text(orig_man_text, encoding="utf-8")
                        sum_p2 = r_res2.run_all(plan_two_arms)
                        self.assertEqual(len(sum_p2["outcomes"]), 2)
                        self.assertEqual([r["y"] for r in sum_p2["outcomes"]], [1, 1])
                        self.assertTrue(all(r["kernel_binary_sha256"] == good_sha for r in sum_p2["outcomes"]))
                        self.assertEqual(h_res2.managed_launches, 1)
                        self.assertEqual(upstream_res.call_count, 2)
                        self.assertEqual(sum_p2["backend_identity"], "registered_digest")
                    finally:
                        h_res2.close()

    def test_rework3_handle_spoofing_refused_subclass_and_duck_even_when_constant_empty(
        self,
    ) -> None:
        """Subclass overrides, dict/slotted __class__ duck spoofing, and uninitialized handles are refused even when REGISTERED_KERNEL_BINARY_SHA256 is empty (plan2:LC-02a, plan2:P0-5)."""
        import threading

        rb = self.run_eval._active_rsia_backend()
        self.assertEqual(rb.REGISTERED_KERNEL_BINARY_SHA256, "")
        root = self._make_owned_temp_base("rsia-spoof-r3-")
        auth_repo, main_sha, auth_rel = _make_git_auth_repo(
            root, registration_id="g0-spoof-1", limit_total=10_045_000, part_main=45_000
        )
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("tok\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        fake_stage_dir = root / "fake-stage"
        fake_stage_dir.mkdir(mode=0o700)
        fake_sha = "a" * 64

        class _EvilSubclassHandle(rb.VerifiedKernelHandle):
            def __init__(self) -> None:
                pass

            def verify_handle_integrity(self) -> None:
                return None

            def assert_backend_alive(self, *, timeout_secs: float = 5.0) -> None:
                return None

            def start_arm_attempt(self, **_kw: Any) -> tuple[int, str, int]:
                return 9999, "forged-token-0123456789abcdef", 12345

            def stop_arm_attempt(self) -> None:
                return None

            def finalize_summary_identity(self, summary: dict[str, Any], **_kw: Any) -> dict[str, Any]:
                summary["backend_identity"] = "registered_digest"
                return summary

            @property
            def stage_dir(self) -> Path:
                return fake_stage_dir

            @property
            def staged_binary_path(self) -> Path:
                return fake_stage_dir / "rsia"

            @property
            def binary_sha256(self) -> str:
                return fake_sha

            @property
            def active_http_token(self) -> str | None:
                return None

        class _DictDuckHandle:
            def verify_handle_integrity(self) -> None:
                return None

            def assert_backend_alive(self, *, timeout_secs: float = 5.0) -> None:
                return None

            stage_dir = fake_stage_dir
            staged_binary_path = fake_stage_dir / "rsia"
            binary_sha256 = fake_sha

        class _SlottedDuckHandle:
            __slots__ = rb.VerifiedKernelHandle.__slots__

            def verify_handle_integrity(self) -> None:
                return None

            def assert_backend_alive(self, *, timeout_secs: float = 5.0) -> None:
                return None

        evil_sub = _EvilSubclassHandle()
        dict_duck = _DictDuckHandle()
        # Because VerifiedKernelHandle uses strict __slots__ (no __dict__), dict-backed __class__ spoof fails at assignment.
        with self.assertRaises(TypeError):
            dict_duck.__class__ = rb.VerifiedKernelHandle  # type: ignore[assignment]

        # Even a layout-compatible matching-__slots__ duck whose __class__ assignment succeeds MUST be refused!
        slotted_duck = _SlottedDuckHandle()
        slotted_duck._lock = threading.RLock()
        slotted_duck._closed = False
        slotted_duck._staged_fd = 0
        slotted_duck._registered_sha256 = fake_sha
        slotted_duck._binary_sha256 = fake_sha
        slotted_duck._handle_id = "forged"
        slotted_duck._stage_dir = fake_stage_dir
        slotted_duck._staged_binary_path = fake_stage_dir / "rsia"
        slotted_duck._staged_dev = 1
        slotted_duck._staged_ino = 1
        slotted_duck._verified_info = {"backend_identity": "registered_digest"}
        slotted_duck._process_token = b"\x00" * 32
        slotted_duck.__class__ = rb.VerifiedKernelHandle  # type: ignore[assignment]

        uninit_handle = rb.VerifiedKernelHandle.__new__(rb.VerifiedKernelHandle)

        # Direct handle & class-method verification refuses ALL forged objects even when constant == ""!
        for lbl, forged in (
            ("subclass", evil_sub),
            ("dict_duck", dict_duck),
            ("slotted_class_spoof", slotted_duck),
            ("uninitialized_new", uninit_handle),
        ):
            with self.subTest(spoof=lbl):
                with self.assertRaises(rb.PaidKernelIdentityError):
                    rb.verify_registered_kernel_handle(forged)
                with self.assertRaises(rb.PaidKernelIdentityError):
                    rb.VerifiedKernelHandle.verify_handle_integrity(forged)
                with self.assertRaises(rb.PaidKernelIdentityError):
                    rb.VerifiedKernelHandle.assert_backend_alive(forged)

        # Non-loopback proxy factory & TwoArmRunner MUST refuse ALL forged objects while REGISTERED_KERNEL_BINARY_SHA256 == ""!
        patch_stack, roots = self._patch_fixed_roots(root, create_persistent_roots=True)
        self.addCleanup(patch_stack.close)
        fixed_eval = roots["fixed_eval_root"]
        cfg_obj = self._base_cli_run_config(
            work_dir=root / "work-spoof",
            auth_repo=auth_repo,
            main_sha=main_sha,
            auth_rel=auth_rel,
            task_repo=task_repo,
            base_commit=base_commit,
            cfg_dir=cfg_dir,
            hook_sha=hook_sha,
            agent_tok=agent_tok,
            exp_ans=exp_ans,
            endpoint="https://api.example.invalid/v1/messages",
            allowlist=["api.example.invalid"],
            reg_id="g0-spoof-1",
            limit_total=10_045_000,
            part_main=45_000,
        )
        _, hcfg = self.run_eval.build_hard_stop_config_from_run_config(cfg_obj)
        with self.dl.HardStopDispatchLedger.initialize_new(hcfg) as led:
            inst_id = led.ledger_instance_id
            assert isinstance(inst_id, str)
            marker_p = self.run_eval.derive_fixed_init_marker_path("B-01", "g0-spoof-1")
            self.run_eval._write_init_marker_atomic(
                marker_p,
                hcfg,
                ledger_instance_id=inst_id,
                authorization_seq=led.wal_header_authorization_seq,
                limit_digest=led.wal_header_limit_sha256,
            )
            for lbl, forged in (
                ("subclass", evil_sub),
                ("dict_duck", dict_duck),
                ("slotted_class_spoof", slotted_duck),
                ("uninitialized_new", uninit_handle),
            ):
                with self.subTest(factory_spoof=lbl):
                    with self.assertRaises(self.runner.PreDispatchCheckError):
                        self.runner._make_bound_proxy_factory(
                            model_endpoint="https://api.example.invalid/v1/messages",
                            network_allowlist=("api.example.invalid",),
                            prices=_sample_prices(),
                            profile_max_output_tokens=2000,
                            ledger=led,
                            repo_root=auth_repo,
                            expected_main_commit=main_sha,
                            expected_model_version="syn-model-v1",
                            allowed_request_body_keys=("model", "max_tokens"),
                            allowed_request_headers=("content-type",),
                            kernel_handle=forged,
                        )
                    with self.assertRaises(self.runner.PreDispatchCheckError):
                        self.runner.make_verified_bound_proxy_factory(
                            ledger=led,
                            repo_root=auth_repo,
                            authorization_file=auth_rel,
                            model_endpoint="https://api.example.invalid/v1/messages",
                            network_allowlist=("api.example.invalid",),
                            prices=_sample_prices(),
                            profile_max_output_tokens=2000,
                            expected_model_version="syn-model-v1",
                            allowed_request_body_keys=("model", "max_tokens"),
                            allowed_request_headers=("content-type",),
                            kernel_handle=forged,
                        )

                    class _DummyFactory:
                        upstream_is_loopback = False
                        kernel_handle = forged

                        def __call__(self, _ctx: Any) -> Any:
                            raise AssertionError("must not instantiate proxy")

                    with self.assertRaises(self.runner.PreDispatchCheckError):
                        self.runner.TwoArmRunner(
                            registration_id="g0-spoof-1",
                            level="gate0",
                            eval_root=fixed_eval,
                            outcomes_path=root / f"out-{lbl}.jsonl",
                            transcript_manifest_path=root / f"man-{lbl}.json",
                            registration_repo_root=auth_repo,
                            registration_commit=main_sha,
                            shared_host_config_dir=cfg_dir,
                            expected_hook_config_sha256=hook_sha,
                            proxy_factory=_DummyFactory(),
                            kernel_handle=forged,
                            agent_token_source=agent_tok,
                            budget_line="B-01",
                            part="main",
                            c_cap_usd_micros=500_000,
                            price_snapshot=_sample_prices(),
                            expected_model_version="syn-model-v1",
                            require_bwrap_isolation=True,
                            bwrap_executor_argv=("/bin/true",),
                        )

            # Even if someone mutates _KernelBoundDispatchGate._kernel_handle post-construction to a subclass,
            # before_forward calls class method VerifiedKernelHandle.assert_backend_alive and rejects it!
            good_bin, good_sha = self._write_verified_kernel_stub(
                root / "bins" / "rsia-spoof-good", salt="spoof-good"
            )
            with self._linux_exec_fd_seam(rb), mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha):
                real_h = rb.verify_registered_kernel_binary_for_paid_entry(
                    rsia_binary=good_bin, expected_binary_sha256=good_sha
                )
                try:
                    guarded = self.runner.make_guarded_dispatch_gate(
                        led, repo_root=auth_repo, expected_main_commit=main_sha
                    )
                    kgate = self.runner._KernelBoundDispatchGate(guarded, real_h)
                    kgate._kernel_handle = evil_sub
                    dec = kgate.before_forward(mock.Mock(arm_run_id="arm-0"))
                    self.assertFalse(dec.allowed)
                    self.assertEqual(dec.reason, "kernel_identity_violation")
                    self.assertIsNotNone(kgate.identity_violation)
                finally:
                    rb.VerifiedKernelHandle.close(real_h)

    def test_rework3_real_sigkill_runner_resume_same_mismatched_and_missing_attempt_record(
        self,
    ) -> None:
        """Real SIGKILL of runner subprocess mid-attempt leaves durable kernel_attempt.json; resume succeeds ONLY on matching digest and refuses on missing record or different digest with 0 dispatches (plan2:LC-02a, plan2:P0-5, plan2:D-79)."""
        import platform, signal, time

        rb = self.run_eval._active_rsia_backend()
        root = self._make_owned_temp_base("rsia-sigkill-res-")
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("unused-tok\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        bin_v1, sha_v1 = self._write_verified_kernel_stub(root / "bins" / "rsia-v1", salt="sigkill-v1")
        bin_v2, sha_v2 = self._write_verified_kernel_stub(root / "bins" / "rsia-v2", salt="sigkill-v2")
        self.assertNotEqual(sha_v1, sha_v2)

        upstream = _ScriptedUpstream([{"status": 200}, {"status": 200}, {"status": 200}])
        self.addCleanup(upstream.close)

        lb_repo, lb_sha, _ = _make_git_auth_repo(
            root / "lb-repo", registration_id="g0-sigkill-1", limit_total=10_045_000, part_main=500_000
        )
        lb_led_root = root / "lb-ledger"
        lb_led_root.mkdir(mode=0o700)
        series_dir = lb_led_root / "reports" / "gate0" / "g0-sigkill-1"
        hcfg = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="g0-sigkill-1",
            authorization_seq=1,
            limit_total_usd_micros=10_045_000,
            part_limits_usd_micros={"main": 500_000, "pilot": 4_000_000, "smoke": 2_000_000, "canary": 4_000_000},
            dispatches_path=series_dir / "dispatches.jsonl",
            inflight_log_path=series_dir / "inflight.jsonl",
            ledger_root=lb_led_root,
        )
        with self.dl.HardStopDispatchLedger.initialize_new(hcfg) as init_led:
            lb_sha = _commit_marker_for_ledger(lb_repo, self.dl, init_led)

        eval_root = root / "eval-sigkill"
        outcomes_p = root / "out" / "outcomes.jsonl"
        manifest_p = root / "out" / "manifest.json"
        ready_p = root / "runner-ready.json"

        child_code = """
import contextlib, ctypes, fcntl, http.client, json, os, platform, stat, subprocess, sys, time, urllib.parse
from pathlib import Path
from unittest import mock

cfg = json.loads(sys.argv[1])
sys.path.insert(0, cfg["repo_root"])
from eval.memmin import rsia_backend as rb
from eval.runner import dispatch_ledger as dl, runner as runner_mod

@contextlib.contextmanager
def _seam():
    if platform.system() == "Linux":
        yield
        return
    lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    lib.proc_pidpath.restype = ctypes.c_int
    def _mac_spawn(exec_fd, argv_tail, *, env, stdin=subprocess.DEVNULL, stdout=None, stderr=None):
        p_bytes = fcntl.fcntl(exec_fd, 50, b"\\x00" * 1024).split(b"\\x00", 1)[0]
        return subprocess.Popen(["rsia", *argv_tail], executable=p_bytes.decode("utf-8"), stdin=stdin, stdout=stdout, stderr=stderr, env=dict(env))
    def _mac_stat_exe(pid):
        buf = ctypes.create_string_buffer(4096)
        if lib.proc_pidpath(int(pid), buf, 4096) <= 0:
            raise FileNotFoundError(f"pid {pid} gone")
        st = os.stat(buf.value.decode("utf-8"))
        return int(st.st_dev), int(st.st_ino)
    def _mac_hdr(fd):
        m = os.pread(fd, 4, 0)
        if m not in (b"\\x7fELF", b"\\xcf\\xfa\\xed\\xfe", b"\\xfe\\xed\\xfa\\xcf", b"\\xce\\xfa\\xed\\xfe", b"\\xca\\xfe\\xba\\xbe"):
            raise rb.PaidKernelIdentityError("bad header")
    def _mac_sock(pid, port, **_kw):
        os.kill(int(pid), 0)
    with (
        mock.patch.object(sys, "platform", "linux"),
        mock.patch.object(rb, "_spawn_from_exec_fd", _mac_spawn),
        mock.patch.object(rb, "_stat_proc_pid_exe", _mac_stat_exe),
        mock.patch.object(rb, "_verify_elf_executable_header", _mac_hdr),
        mock.patch.object(rb, "_verify_listening_socket_owned_by_pid", _mac_sock),
    ):
        yield

hcfg = dl.HardStopConfig(
    budget_line="B-01",
    registration_id="g0-sigkill-1",
    authorization_seq=1,
    limit_total_usd_micros=10_045_000,
    part_limits_usd_micros={"main": 500_000, "pilot": 4_000_000, "smoke": 2_000_000, "canary": 4_000_000},
    dispatches_path=Path(cfg["dispatches_path"]),
    inflight_log_path=Path(cfg["inflight_log_path"]),
    ledger_root=Path(cfg["ledger_root"]),
)
prices = {
    "input_micros_per_mtok": 3_000_000,
    "output_micros_per_mtok": 15_000_000,
    "usage_fields": {"input": "input_tokens", "output": "output_tokens"},
    "other": [],
}
with _seam(), mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", cfg["sha"]):
    h = rb.verify_registered_kernel_binary_for_paid_entry(
        rsia_binary=Path(cfg["bin"]), expected_binary_sha256=cfg["sha"]
    )
    try:
        with dl.HardStopDispatchLedger(hcfg) as led:
            led.recover()
            pf = runner_mod.make_loopback_test_proxy_factory(
                model_endpoint=cfg["endpoint"],
                network_allowlist=("127.0.0.1",),
                prices=prices,
                profile_max_output_tokens=2000,
                ledger=led,
                repo_root=Path(cfg["lb_repo"]),
                expected_main_commit=cfg["lb_sha"],
                expected_model_version="syn-model-v1",
                allowed_request_body_keys=("model", "max_tokens"),
                allowed_request_headers=("content-type",),
                kernel_handle=h,
            )
            def _exec(ctx):
                parsed = urllib.parse.urlparse(ctx.proxy_url)
                body = json.dumps({"model": "syn-model-v1", "max_tokens": 2000}).encode("utf-8")
                conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=10)
                try:
                    conn.putrequest("POST", "/v1/messages", skip_host=True, skip_accept_encoding=True)
                    conn.putheader("Host", cfg["host_hdr"])
                    conn.putheader("Content-Type", "application/json")
                    conn.putheader("Content-Length", str(len(body)))
                    conn.endheaders(body)
                    resp = conn.getresponse()
                    resp.read()
                    assert int(resp.status) == 200, f"unexpected status {resp.status}"
                finally:
                    conn.close()
                info = {
                    "arm_run_id": ctx.arm_run_id,
                    "backend_pid": rb.VerifiedKernelHandle.active_pid.fget(h),
                    "stage_dir": str(rb.VerifiedKernelHandle.stage_dir.fget(h)),
                    "token_path": str(Path(cfg["eval_root"]) / "g0-sigkill-1" / "instances" / ctx.arm_run_id / "agent.token"),
                }
                tmp_r = Path(cfg["ready_path"] + ".tmp")
                tmp_r.write_text(json.dumps(info), encoding="utf-8")
                os.replace(tmp_r, cfg["ready_path"])
                time.sleep(60)
                return runner_mod.ExecutorSessionResult(transcript="ok", elapsed_ms=10)

            r = runner_mod.TwoArmRunner(
                registration_id="g0-sigkill-1",
                level="gate0",
                eval_root=Path(cfg["eval_root"]),
                outcomes_path=Path(cfg["outcomes_path"]),
                transcript_manifest_path=Path(cfg["manifest_path"]),
                registration_repo_root=Path(cfg["lb_repo"]),
                registration_commit=cfg["lb_sha"],
                shared_host_config_dir=Path(cfg["cfg_dir"]),
                expected_hook_config_sha256=cfg["hook_sha"],
                proxy_factory=pf,
                kernel_handle=h,
                agent_token_source=Path(cfg["agent_tok"]),
                budget_line="B-01",
                part="main",
                c_cap_usd_micros=500_000,
                price_snapshot=prices,
                expected_model_version="syn-model-v1",
                executor_fn=_exec,
                allow_resume=True,
            )
            plan = [
                runner_mod.ArmRunSpec(
                    repo="repo-sk",
                    cluster_id="c-sk-1",
                    arm="No-Mem-Matched",
                    run_index=0,
                    repo_source=Path(cfg["task_repo"]),
                    base_commit=cfg["base_commit"],
                    subtasks=(
                        runner_mod.SubtaskSpec(
                            subtask_id="s1",
                            prompt="p1",
                            answer_file=Path("ans.txt"),
                            expected_answer_path=Path(cfg["exp_ans"]),
                        ),
                    ),
                )
            ]
            r.run_all(plan)
    finally:
        rb.VerifiedKernelHandle.close(h)
"""
        child_cfg = {
            "repo_root": str(ROOT),
            "bin": str(bin_v1),
            "sha": sha_v1,
            "endpoint": f"http://127.0.0.1:{upstream.port}/v1/messages",
            "host_hdr": f"127.0.0.1:{upstream.port}",
            "dispatches_path": str(hcfg.dispatches_path),
            "inflight_log_path": str(hcfg.inflight_log_path),
            "ledger_root": str(hcfg.ledger_root),
            "lb_repo": str(lb_repo),
            "lb_sha": lb_sha,
            "eval_root": str(eval_root),
            "outcomes_path": str(outcomes_p),
            "manifest_path": str(manifest_p),
            "cfg_dir": str(cfg_dir),
            "hook_sha": hook_sha,
            "agent_tok": str(agent_tok),
            "task_repo": str(task_repo),
            "base_commit": base_commit,
            "exp_ans": str(exp_ans),
            "ready_path": str(ready_p),
        }
        proc = subprocess.Popen(
            [sys.executable, "-B", "-c", child_code, json.dumps(child_cfg)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        ready_info: dict[str, Any] | None = None
        try:
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                if ready_p.exists():
                    ready_info = json.loads(ready_p.read_text(encoding="utf-8"))
                    break
                if proc.poll() is not None:
                    out_s, err_s = proc.communicate(timeout=5.0)
                    self.fail(f"SIGKILL child exited early ({proc.returncode}): {out_s}\n{err_s}")
                time.sleep(0.05)
            self.assertIsNotNone(ready_info, "child runner did not reach ready state before SIGKILL")
            assert ready_info is not None
            os.kill(proc.pid, signal.SIGKILL)
            rc = proc.wait(timeout=10.0)
            self.assertEqual(rc, -int(signal.SIGKILL))
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5.0)
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()
            if ready_info is not None:
                bpid = int(ready_info["backend_pid"])
                if platform.system() == "Linux":
                    # On Linux, PR_SET_PDEATHSIG(SIGTERM) MUST kill the backend even on runner SIGKILL!
                    dead = False
                    dl_end = time.monotonic() + 5.0
                    while time.monotonic() < dl_end:
                        try:
                            os.kill(bpid, 0)
                        except ProcessLookupError:
                            dead = True
                            break
                        time.sleep(0.05)
                    self.assertTrue(dead, f"Linux PR_SET_PDEATHSIG did not terminate backend pid={bpid}")
                else:
                    try:
                        os.kill(bpid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                rb._unlock_and_remove_stage_dir(Path(ready_info["stage_dir"]))

        assert ready_info is not None
        aid0 = str(ready_info["arm_run_id"])
        # Confirm mid-attempt SIGKILL left NO outcomes row, NO manifest, real spend, and durable kernel_attempt.json!
        self.assertFalse(outcomes_p.exists())
        self.assertFalse(manifest_p.exists())
        self.assertEqual(upstream.call_count, 1)
        inst_aid0 = eval_root / "g0-sigkill-1" / "instances" / aid0
        rec_path = inst_aid0 / rb.KERNEL_ATTEMPT_RECORD_NAME
        self.assertTrue(rec_path.is_file())
        self.assertEqual(
            rb.read_kernel_attempt_record_strict(inst_aid0, expected_arm_run_id=aid0),
            sha_v1,
        )

        plan_one = [
            self.runner.ArmRunSpec(
                repo="repo-sk",
                cluster_id="c-sk-1",
                arm="No-Mem-Matched",
                run_index=0,
                repo_source=task_repo,
                base_commit=base_commit,
                subtasks=(
                    self.runner.SubtaskSpec(
                        subtask_id="s1",
                        prompt="p1",
                        answer_file=Path("ans.txt"),
                        expected_answer_path=exp_ans,
                    ),
                ),
            )
        ]

        def _exec_resume_ok(ctx: Any) -> Any:
            self.assertEqual(_post_model_call(ctx.proxy_url, f"127.0.0.1:{upstream.port}"), 200)
            (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
            return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=15)

        with self._linux_exec_fd_seam(rb), self.dl.HardStopDispatchLedger(hcfg) as led:
            led.recover()

            # (A) Missing kernel_attempt.json -> MUST REFUSE (never backfill from current handle), 0 launches, 0 dispatches!
            backup_rec = inst_aid0 / "kernel_attempt.json.bak"
            os.replace(rec_path, backup_rec)
            try:
                with mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", sha_v1):
                    h_miss = rb.verify_registered_kernel_binary_for_paid_entry(
                        rsia_binary=bin_v1, expected_binary_sha256=sha_v1
                    )
                    try:
                        pf_miss = self.runner.make_loopback_test_proxy_factory(
                            model_endpoint=f"http://127.0.0.1:{upstream.port}/v1/messages",
                            network_allowlist=("127.0.0.1",),
                            prices=_sample_prices(),
                            profile_max_output_tokens=2000,
                            ledger=led,
                            repo_root=lb_repo,
                            expected_main_commit=lb_sha,
                            expected_model_version="syn-model-v1",
                            allowed_request_body_keys=("model", "max_tokens"),
                            allowed_request_headers=("content-type",),
                            kernel_handle=h_miss,
                        )
                        r_miss = self.runner.TwoArmRunner(
                            registration_id="g0-sigkill-1",
                            level="gate0",
                            eval_root=eval_root,
                            outcomes_path=outcomes_p,
                            transcript_manifest_path=manifest_p,
                            registration_repo_root=lb_repo,
                            registration_commit=lb_sha,
                            shared_host_config_dir=cfg_dir,
                            expected_hook_config_sha256=hook_sha,
                            proxy_factory=pf_miss,
                            kernel_handle=h_miss,
                            agent_token_source=agent_tok,
                            budget_line="B-01",
                            part="main",
                            c_cap_usd_micros=500_000,
                            price_snapshot=_sample_prices(),
                            expected_model_version="syn-model-v1",
                            executor_fn=_exec_resume_ok,
                            allow_resume=True,
                        )
                        with self.assertRaisesRegex(
                            self.runner.PreDispatchCheckError,
                            "missing or invalid kernel digest record",
                        ):
                            r_miss.run_all(plan_one)
                        self.assertEqual(h_miss.managed_launches, 0)
                        self.assertEqual(upstream.call_count, 1)
                    finally:
                        rb.VerifiedKernelHandle.close(h_miss)
            finally:
                os.replace(backup_rec, rec_path)

            # (B) Different binary digest (sha_v2) -> MUST REFUSE, 0 launches, 0 dispatches!
            with mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", sha_v2):
                h_diff = rb.verify_registered_kernel_binary_for_paid_entry(
                    rsia_binary=bin_v2, expected_binary_sha256=sha_v2
                )
                try:
                    pf_diff = self.runner.make_loopback_test_proxy_factory(
                        model_endpoint=f"http://127.0.0.1:{upstream.port}/v1/messages",
                        network_allowlist=("127.0.0.1",),
                        prices=_sample_prices(),
                        profile_max_output_tokens=2000,
                        ledger=led,
                        repo_root=lb_repo,
                        expected_main_commit=lb_sha,
                        expected_model_version="syn-model-v1",
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type",),
                        kernel_handle=h_diff,
                    )
                    r_diff = self.runner.TwoArmRunner(
                        registration_id="g0-sigkill-1",
                        level="gate0",
                        eval_root=eval_root,
                        outcomes_path=outcomes_p,
                        transcript_manifest_path=manifest_p,
                        registration_repo_root=lb_repo,
                        registration_commit=lb_sha,
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=pf_diff,
                        kernel_handle=h_diff,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=500_000,
                        price_snapshot=_sample_prices(),
                        expected_model_version="syn-model-v1",
                        executor_fn=_exec_resume_ok,
                        allow_resume=True,
                    )
                    with self.assertRaisesRegex(
                        self.runner.PreDispatchCheckError,
                        "does not match current VerifiedKernelHandle",
                    ):
                        r_diff.run_all(plan_one)
                    self.assertEqual(h_diff.managed_launches, 0)
                    self.assertEqual(upstream.call_count, 1)
                finally:
                    rb.VerifiedKernelHandle.close(h_diff)

            # (C) Matching binary digest (sha_v1) -> SUCCEEDS on attempt 1, preserves attempt 0 spend & verified digest,
            #     deletes attempt 1's agent.token, and coexists backend_identity + endpoint_class!
            with mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", sha_v1):
                h_same = rb.verify_registered_kernel_binary_for_paid_entry(
                    rsia_binary=bin_v1, expected_binary_sha256=sha_v1
                )
                try:
                    pf_same = self.runner.make_loopback_test_proxy_factory(
                        model_endpoint=f"http://127.0.0.1:{upstream.port}/v1/messages",
                        network_allowlist=("127.0.0.1",),
                        prices=_sample_prices(),
                        profile_max_output_tokens=2000,
                        ledger=led,
                        repo_root=lb_repo,
                        expected_main_commit=lb_sha,
                        expected_model_version="syn-model-v1",
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type",),
                        kernel_handle=h_same,
                    )
                    r_same = self.runner.TwoArmRunner(
                        registration_id="g0-sigkill-1",
                        level="gate0",
                        eval_root=eval_root,
                        outcomes_path=outcomes_p,
                        transcript_manifest_path=manifest_p,
                        registration_repo_root=lb_repo,
                        registration_commit=lb_sha,
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=pf_same,
                        kernel_handle=h_same,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=500_000,
                        price_snapshot=_sample_prices(),
                        expected_model_version="syn-model-v1",
                        executor_fn=_exec_resume_ok,
                        allow_resume=True,
                    )
                    summary = r_same.run_all(plan_one)
                    self.assertEqual(len(summary["outcomes"]), 1)
                    self.assertEqual(summary["outcomes"][0]["y"], 1)
                    self.assertEqual(summary["outcomes"][0]["kernel_binary_sha256"], sha_v1)
                    self.assertEqual(summary["outcomes"][0]["endpoint_class"], "loopback")
                    self.assertEqual(summary["backend_identity"], "registered_digest")
                    self.assertEqual(summary["endpoint_class"], "loopback")
                    self.assertEqual(h_same.managed_launches, 1)
                    self.assertEqual(upstream.call_count, 2)
                    man = json.loads(manifest_p.read_text(encoding="utf-8"))
                    atts = man["entries"][0]["attempts"]
                    self.assertEqual(len(atts), 2)
                    self.assertEqual(atts[0]["arm_run_id"], aid0)
                    self.assertEqual(atts[0]["status"], "prior_used_attempt")
                    self.assertEqual(atts[0]["kernel_binary_sha256"], sha_v1)
                    self.assertGreater(atts[0]["cost_usd_micros"], 0)
                    aid1 = atts[1]["arm_run_id"]
                    self.assertNotEqual(aid1, aid0)
                    self.assertEqual(atts[1]["status"], "completed")
                    self.assertEqual(atts[1]["kernel_binary_sha256"], sha_v1)
                    # Attempt 1 agent.token deleted after attempt ends while kernel_attempt.json stays!
                    self.assertFalse((eval_root / "g0-sigkill-1" / "instances" / aid1 / "agent.token").exists())
                    self.assertTrue((eval_root / "g0-sigkill-1" / "instances" / aid1 / rb.KERNEL_ATTEMPT_RECORD_NAME).is_file())
                    reconciled = self.runner.reconcile_manifest_spend_with_ledger(
                        manifest_p, hcfg.dispatches_path
                    )
                    self.assertEqual(
                        reconciled["manifest_total_usd_micros"],
                        reconciled["ledger_total_usd_micros"],
                    )
                    self.assertEqual(reconciled["attempts_reconciled"], 2)

                    # (D) Exhausted prior attempts (0..2) with missing/mismatched kernel_attempt.json MUST refuse!
                    ex_eval = root / "eval-exhausted"
                    ex_out = root / "out-ex" / "outcomes.jsonl"
                    ex_man = root / "out-ex" / "manifest.json"
                    ex_spec = self.runner.ArmRunSpec(
                        repo="repo-sk",
                        cluster_id="c-ex-1",
                        arm="No-Mem-Matched",
                        run_index=0,
                        repo_source=task_repo,
                        base_commit=base_commit,
                        subtasks=plan_one[0].subtasks,
                    )
                    ex_aids = [
                        self.dl.derive_arm_run_id(
                            registration_id="g0-sigkill-1",
                            cluster_id="c-ex-1",
                            arm="No-Mem-Matched",
                            candidate_id=None,
                            run_index=0,
                            attempt_no=att,
                        )
                        for att in range(3)
                    ]
                    ex_bindings: list[dict[str, str]] = []
                    for idx_ex, ex_aid in enumerate(ex_aids):
                        ex_inst = ex_eval / "g0-sigkill-1" / "instances" / ex_aid
                        ex_inst.mkdir(mode=0o700, parents=True)
                        b_ex = led.record_kernel_attempt(
                            arm_run_id=ex_aid, kernel_binary_sha256=sha_v1
                        )
                        ex_bindings.append(b_ex)
                        ex_ctx = self.mp.PreForwardContext(
                            bound_context=self.mp.BoundDispatchContext(
                                budget_line="B-01",
                                registration_id="g0-sigkill-1",
                                preimage=self.mp.ArmRunPreimage(
                                    registration_id="g0-sigkill-1",
                                    cluster_id="c-ex-1",
                                    arm="No-Mem-Matched",
                                    candidate_id=None,
                                    run_index=0,
                                    attempt_no=idx_ex,
                                ),
                                part="main",
                                attempt_no=idx_ex,
                                c_cap_usd_micros=500_000,
                            ),
                            reserve_u=1000,
                        )
                        ex_dec = led.before_forward(ex_ctx)
                        self.assertTrue(ex_dec.allowed)
                        led.after_settle(
                            ex_ctx,
                            ex_dec.token,
                            settled_usd_micros=1000,
                            settled_by="usage",
                            terminal_reason="completed",
                        )
                        if idx_ex < 2:
                            rb.persist_kernel_attempt_record(
                                ex_inst,
                                arm_run_id=ex_aid,
                                kernel_binary_sha256=sha_v1,
                                ledger_instance_id=b_ex["ledger_instance_id"],
                                attempt_nonce=b_ex["attempt_nonce"],
                            )
                    # Attempt 2 is missing kernel_attempt.json -> MUST REFUSE (no backfill on start_attempt > max_infra_reruns)!
                    r_ex = self.runner.TwoArmRunner(
                        registration_id="g0-sigkill-1",
                        level="gate0",
                        eval_root=ex_eval,
                        outcomes_path=ex_out,
                        transcript_manifest_path=ex_man,
                        registration_repo_root=lb_repo,
                        registration_commit=lb_sha,
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=pf_same,
                        kernel_handle=h_same,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=500_000,
                        price_snapshot=_sample_prices(),
                        expected_model_version="syn-model-v1",
                        executor_fn=_exec_resume_ok,
                        allow_resume=True,
                    )
                    with self.assertRaisesRegex(
                        self.runner.PreDispatchCheckError, "missing or invalid kernel digest record"
                    ):
                        r_ex.run_all([ex_spec])
                    self.assertFalse(ex_out.exists())
                    # Persist matching kernel_attempt.json for attempt 2 -> exhausted resume succeeds cleanly!
                    rb.persist_kernel_attempt_record(
                        ex_eval / "g0-sigkill-1" / "instances" / ex_aids[2],
                        arm_run_id=ex_aids[2],
                        kernel_binary_sha256=sha_v1,
                        ledger_instance_id=ex_bindings[2]["ledger_instance_id"],
                        attempt_nonce=ex_bindings[2]["attempt_nonce"],
                    )
                    ex_sum = r_ex.run_all([ex_spec])
                    self.assertEqual(ex_sum["outcomes"][0]["invalid_reason"], "infra_failure")
                    self.assertEqual(ex_sum["outcomes"][0]["kernel_binary_sha256"], sha_v1)
                    self.assertEqual(upstream.call_count, 2)
                finally:
                    rb.VerifiedKernelHandle.close(h_same)

    def test_rework3_mutation_killers_pre_exec_liveness_and_constant_comparison_layers(
        self,
    ) -> None:
        """Isolated single-layer killers for (1) pre-execution _assert_managed_kernel_alive before executor_fn and (2) REGISTERED_KERNEL_BINARY_SHA256 comparison layers before downstream re-checks (plan2:LC-02a, plan2:P0-5)."""
        import signal, time

        rb = self.run_eval._active_rsia_backend()
        root = self._make_owned_temp_base("rsia-mutkill-r3-")
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("unused\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        bin_a, sha_a = self._write_verified_kernel_stub(root / "bins" / "rsia-a", salt="mut-a")
        bin_b, sha_b = self._write_verified_kernel_stub(root / "bins" / "rsia-b", salt="mut-b")
        self.assertNotEqual(sha_a, sha_b)

        with self._linux_exec_fd_seam(rb):
            # --- Layer B1: verify_registered_kernel_binary_for_paid_entry MUST reject exp_norm != reg_norm
            #     BEFORE _copy_and_hash_binary_from_single_fd is ever called (0 calls)! ---
            with (
                mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", sha_a),
                mock.patch.object(
                    rb,
                    "_copy_and_hash_binary_from_single_fd",
                    side_effect=AssertionError("must fail exp_norm != reg_norm before staging copy"),
                ) as spy_copy,
            ):
                with self.assertRaisesRegex(
                    rb.PaidKernelIdentityError, "does not equal REGISTERED_KERNEL_BINARY_SHA256"
                ):
                    rb.verify_registered_kernel_binary_for_paid_entry(
                        rsia_binary=bin_a,
                        expected_binary_sha256=sha_b,
                    )
                self.assertEqual(spy_copy.call_count, 0)

            # --- Layer B2: VerifiedKernelHandle.verify_handle_integrity MUST reject constant mismatch
            #     BEFORE require_registered_kernel_binary_for_paid_entry runs (isolated constant check)! ---
            with mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", sha_a):
                h_const = rb.verify_registered_kernel_binary_for_paid_entry(
                    rsia_binary=bin_a, expected_binary_sha256=sha_a
                )
            try:
                with (
                    mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", sha_b),
                    mock.patch.object(
                        rb,
                        "require_registered_kernel_binary_for_paid_entry",
                        return_value=sha_a,
                    ) as spy_req,
                ):
                    with self.assertRaisesRegex(
                        rb.PaidKernelIdentityError,
                        "VerifiedKernelHandle digest does not match REGISTERED_KERNEL_BINARY_SHA256",
                    ):
                        rb.VerifiedKernelHandle.verify_handle_integrity(h_const)
                    self.assertEqual(spy_req.call_count, 0)
            finally:
                rb.VerifiedKernelHandle.close(h_const)

            # --- Layer B3: require_registered_kernel_binary_for_paid_entry isolated constant check ---
            crafted_info = {
                "backend_identity": rb.BACKEND_IDENTITY_REGISTERED_DIGEST,
                "paid_entry_eligible": True,
                "git_sha_matches": True,
                "schema_digests_match": True,
                "binary_sha256_matches_registered": True,
                "binary_sha256": sha_a,
            }
            with mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", sha_b):
                with self.assertRaisesRegex(
                    rb.PaidKernelIdentityError, "does not equal REGISTERED_KERNEL_BINARY_SHA256"
                ):
                    rb.require_registered_kernel_binary_for_paid_entry(crafted_info)

            # --- Layer A: Pre-execution _assert_managed_kernel_alive BEFORE executor_fn!
            #     Kill managed backend in memory_ingest_fn AFTER subtask 1 completes and BEFORE subtask 2 starts.
            #     Subtask 2 MUST receive 0 executor_fn calls on attempt 0, triggering infra_failure rerun on attempt 1! ---
            upstream = _ScriptedUpstream([{"status": 200}] * 6)
            self.addCleanup(upstream.close)
            lb_repo, lb_sha, _ = _make_git_auth_repo(
                root / "lb-preexec", registration_id="g0-preexec-1", limit_total=10_045_000, part_main=500_000
            )
            lb_led_root = root / "lb-led-preexec"
            lb_led_root.mkdir(mode=0o700)
            sdir = lb_led_root / "reports" / "gate0" / "g0-preexec-1"
            hcfg = self.dl.HardStopConfig(
                budget_line="B-01",
                registration_id="g0-preexec-1",
                authorization_seq=1,
                limit_total_usd_micros=10_045_000,
                part_limits_usd_micros={"main": 500_000, "pilot": 4_000_000, "smoke": 2_000_000, "canary": 4_000_000},
                dispatches_path=sdir / "dispatches.jsonl",
                inflight_log_path=sdir / "inflight.jsonl",
                ledger_root=lb_led_root,
            )
            eval_root = root / "eval-preexec"
            exec_calls: list[tuple[int, str]] = []
            killed_once = [False]
            seen_aids: list[str] = []

            with mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", sha_a):
                h_pre = rb.verify_registered_kernel_binary_for_paid_entry(
                    rsia_binary=bin_a, expected_binary_sha256=sha_a
                )
                try:
                    with self.dl.HardStopDispatchLedger.initialize_new(hcfg) as led:
                        lb_sha = _commit_marker_for_ledger(lb_repo, self.dl, led)
                        pf = self.runner.make_loopback_test_proxy_factory(
                            model_endpoint=f"http://127.0.0.1:{upstream.port}/v1/messages",
                            network_allowlist=("127.0.0.1",),
                            prices=_sample_prices(),
                            profile_max_output_tokens=2000,
                            ledger=led,
                            repo_root=lb_repo,
                            expected_main_commit=lb_sha,
                            expected_model_version="syn-model-v1",
                            allowed_request_body_keys=("model", "max_tokens"),
                            allowed_request_headers=("content-type",),
                            kernel_handle=h_pre,
                        )

                        def _exec_2st(ctx: Any) -> Any:
                            exec_calls.append((ctx.attempt_no, ctx.subtask.subtask_id))
                            if ctx.arm_run_id not in seen_aids:
                                seen_aids.append(ctx.arm_run_id)
                            self.assertEqual(
                                _post_model_call(ctx.proxy_url, f"127.0.0.1:{upstream.port}"), 200
                            )
                            (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
                            return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=10)

                        def _ingest_kill_before_s2(_arm: str, _aid: str, st_id: str, _tr: str) -> None:
                            if st_id == "s1" and not killed_once[0]:
                                killed_once[0] = True
                                pid = rb.VerifiedKernelHandle.active_pid.fget(h_pre)
                                assert pid is not None
                                os.kill(pid, signal.SIGKILL)
                                # Wait until child is dead so pre-exec liveness check observes exited child.
                                dl_end = time.monotonic() + 5.0
                                while time.monotonic() < dl_end:
                                    srv = h_pre._active_serve
                                    if srv is not None and srv._proc is not None and srv._proc.poll() is not None:
                                        break
                                    time.sleep(0.02)

                        runner_pre = self.runner.TwoArmRunner(
                            registration_id="g0-preexec-1",
                            level="gate0",
                            eval_root=eval_root,
                            outcomes_path=root / "out-preexec" / "outcomes.jsonl",
                            transcript_manifest_path=root / "out-preexec" / "manifest.json",
                            registration_repo_root=lb_repo,
                            registration_commit=lb_sha,
                            shared_host_config_dir=cfg_dir,
                            expected_hook_config_sha256=hook_sha,
                            proxy_factory=pf,
                            kernel_handle=h_pre,
                            agent_token_source=agent_tok,
                            budget_line="B-01",
                            part="main",
                            c_cap_usd_micros=500_000,
                            price_snapshot=_sample_prices(),
                            expected_model_version="syn-model-v1",
                            executor_fn=_exec_2st,
                            memory_ingest_fn=_ingest_kill_before_s2,
                        )
                        plan_2st = [
                            self.runner.ArmRunSpec(
                                repo="repo-pre",
                                cluster_id="c-pre-1",
                                arm="No-Mem-Matched",
                                run_index=0,
                                repo_source=task_repo,
                                base_commit=base_commit,
                                subtasks=(
                                    self.runner.SubtaskSpec(
                                        subtask_id="s1",
                                        prompt="p1",
                                        answer_file=Path("ans.txt"),
                                        expected_answer_path=exp_ans,
                                    ),
                                    self.runner.SubtaskSpec(
                                        subtask_id="s2",
                                        prompt="p2",
                                        answer_file=Path("ans.txt"),
                                        expected_answer_path=exp_ans,
                                    ),
                                ),
                            )
                        ]
                        res_pre = runner_pre.run_all(plan_2st)
                        self.assertEqual(res_pre["outcomes"][0]["y"], 1)
                        self.assertEqual(exec_calls, [(0, "s1"), (1, "s1"), (1, "s2")])
                        self.assertNotIn((0, "s2"), exec_calls)
                        self.assertEqual(len(seen_aids), 2)
                        # Both attempt 0 (infra_failure) and attempt 1 (completed) MUST unlink agent.token!
                        for aid in seen_aids:
                            inst_d = eval_root / "g0-preexec-1" / "instances" / aid
                            self.assertFalse((inst_d / "agent.token").exists())
                            self.assertTrue((inst_d / rb.KERNEL_ATTEMPT_RECORD_NAME).is_file())
                finally:
                    rb.VerifiedKernelHandle.close(h_pre)

    def test_rework3_sigterm_cleanup_pre_exec_elf_socket_owner_and_pdeathsig(
        self,
    ) -> None:
        """Real SIGTERM runner cleanup (backend exits, stage_dir & agent.token removed), unmocked pre-exec ELF header check refusing #! scripts with 0 runs, /proc/net/tcp + /proc/pid/fd socket owner checks before /v1/health, and PR_SET_PDEATHSIG helper verification (plan2:LC-02a, plan2:P0-5)."""
        import signal, socket, struct, time

        rb = self.run_eval._active_rsia_backend()
        root = self._make_owned_temp_base("rsia-same-time-r3-")
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("unused\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        # ------------------------------------------------------------------
        # 1) Pre-execution ELF magic check (UNMOCKED _verify_elf_executable_header):
        #    #! script whose digest IS registered MUST be refused BEFORE _spawn_from_exec_fd runs (0 runs)!
        # ------------------------------------------------------------------
        script_marker = root / "script-executed.marker"
        script_bin = root / "fake-script-rsia"
        script_bin.write_text(
            f"#!/bin/sh\necho RAN > {script_marker}\nexit 0\n",
            encoding="utf-8",
        )
        os.chmod(script_bin, 0o755)
        script_sha = hashlib.sha256(script_bin.read_bytes()).hexdigest()
        with (
            mock.patch.object(sys, "platform", "linux"),
            mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", script_sha),
            mock.patch.object(
                rb,
                "_spawn_from_exec_fd",
                side_effect=AssertionError("must reject non-ELF script before spawning"),
            ) as spy_spawn,
        ):
            with self.assertRaisesRegex(rb.PaidKernelIdentityError, "not a native ELF executable"):
                rb.verify_registered_kernel_binary_for_paid_entry(
                    rsia_binary=script_bin,
                    expected_binary_sha256=script_sha,
                )
            self.assertEqual(spy_spawn.call_count, 0)
        self.assertFalse(script_marker.exists())

        # Direct unmocked _verify_elf_executable_header positive + negative vectors:
        elf_sample = root / "sample.elf"
        elf_sample.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 16)
        macho_sample = root / "sample.macho"
        macho_sample.write_bytes(b"\xcf\xfa\xed\xfe\x07\x00\x00\x01" + b"\x00" * 16)
        fd_e = os.open(os.fsencode(str(elf_sample)), os.O_RDONLY)
        try:
            rb._verify_elf_executable_header(fd_e)
        finally:
            os.close(fd_e)
        fd_m = os.open(os.fsencode(str(macho_sample)), os.O_RDONLY)
        try:
            with self.assertRaisesRegex(rb.PaidKernelIdentityError, "not a native ELF executable"):
                rb._verify_elf_executable_header(fd_m)
        finally:
            os.close(fd_m)

        # ------------------------------------------------------------------
        # 2) Listening socket PID ownership (/proc/net/tcp + /proc/<pid>/fd) UNMOCKED parser & verifier:
        # ------------------------------------------------------------------
        port = 40730
        lo_hex = f"{struct.unpack('=I', socket.inet_aton('127.0.0.1'))[0]:08X}"
        port_hex = f"{port:04X}"
        proc_tcp_ok = (
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            f"   0: {lo_hex}:{port_hex} 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 554433 1 0000000000000000 100 0 0 10 0\n"
            f"   1: {lo_hex}:{port_hex} {lo_hex}:BEEF 01 00000000:00000000 00:00000000 00000000  1000        0 999999 1 0000000000000000 100 0 0 10 0\n"
        )
        self.assertEqual(
            rb._parse_proc_net_tcp_listen_inodes(proc_tcp_ok, port=port),
            frozenset({"554433"}),
        )
        tcp_file = root / "fake_proc_net_tcp"
        tcp_file.write_text(proc_tcp_ok, encoding="ascii")
        with mock.patch.object(sys, "platform", "linux"):
            # Matching inode -> PASSES
            with mock.patch.object(rb, "_read_proc_pid_socket_inodes", return_value=frozenset({"111", "554433"})):
                rb._verify_listening_socket_owned_by_pid(4242, port, proc_net_tcp_path=tcp_file)
            # Rogue owner (different inode) -> REFUSED
            with mock.patch.object(rb, "_read_proc_pid_socket_inodes", return_value=frozenset({"111", "777777"})):
                with self.assertRaisesRegex(rb.PaidKernelIdentityError, "not exclusively owned by backend pid=4242"):
                    rb._verify_listening_socket_owned_by_pid(4242, port, proc_net_tcp_path=tcp_file)
            # SO_REUSEPORT extra rogue listener on same port -> REFUSED
            proc_tcp_reuse = proc_tcp_ok + (
                f"   2: {lo_hex}:{port_hex} 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 888888 1 0000000000000000 100 0 0 10 0\n"
            )
            tcp_file.write_text(proc_tcp_reuse, encoding="ascii")
            with mock.patch.object(rb, "_read_proc_pid_socket_inodes", return_value=frozenset({"554433"})):
                with self.assertRaisesRegex(rb.PaidKernelIdentityError, "not exclusively owned by backend pid=4242"):
                    rb._verify_listening_socket_owned_by_pid(4242, port, proc_net_tcp_path=tcp_file)
            # Wildcard 0.0.0.0:<port> or non-LISTEN (01) -> REFUSED
            proc_tcp_any = (
                "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
                f"   0: 00000000:{port_hex} 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 554433 1 0000000000000000 100 0 0 10 0\n"
                f"   1: {lo_hex}:{port_hex} {lo_hex}:BEEF 01 00000000:00000000 00:00000000 00000000  1000        0 554433 1 0000000000000000 100 0 0 10 0\n"
            )
            tcp_file.write_text(proc_tcp_any, encoding="ascii")
            with mock.patch.object(rb, "_read_proc_pid_socket_inodes", return_value=frozenset({"554433"})):
                with self.assertRaisesRegex(rb.PaidKernelIdentityError, "no TCP_LISTEN socket"):
                    rb._verify_listening_socket_owned_by_pid(4242, port, proc_net_tcp_path=tcp_file)

        # Verify socket owner check runs BEFORE fetch_v1_health (token never sent to rogue listener)!
        good_bin, good_sha = self._write_verified_kernel_stub(root / "bins" / "rsia-sock", salt="sock")
        with self._linux_exec_fd_seam(rb), mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha):
            h_sock = rb.verify_registered_kernel_binary_for_paid_entry(
                rsia_binary=good_bin, expected_binary_sha256=good_sha
            )
            try:
                with (
                    mock.patch.object(
                        rb,
                        "_verify_listening_socket_owned_by_pid",
                        side_effect=rb.PaidKernelIdentityError("rogue listener owns port"),
                    ),
                    mock.patch.object(
                        rb.RsiaServeProcess,
                        "fetch_v1_health",
                        side_effect=AssertionError("must not send bearer token before socket owner check"),
                    ) as spy_health,
                ):
                    with self.assertRaisesRegex(rb.PaidKernelIdentityError, "rogue listener"):
                        rb.VerifiedKernelHandle.start_arm_attempt(
                            h_sock,
                            arm_run_id="sock-check-0",
                            instance_dir=root / "sock-inst" / "sock-check-0",
                            arm="No-Mem-Matched",
                            namespace="ns-sock",
                            actor="actor-sock",
                        )
                    self.assertEqual(spy_health.call_count, 0)
            finally:
                rb.VerifiedKernelHandle.close(h_sock)

        # ------------------------------------------------------------------
        # 3) Linux PR_SET_PDEATHSIG preexec_fn unit check:
        # ------------------------------------------------------------------
        prctl_calls: list[tuple[int, int, int, int, int]] = []

        def _fake_prctl(opt: int, a2: int, a3: int, a4: int, a5: int) -> int:
            prctl_calls.append((opt, a2, a3, a4, a5))
            return 0

        with (
            mock.patch.object(rb.platform, "system", return_value="Linux"),
            mock.patch.object(rb, "_get_libc_prctl", return_value=_fake_prctl),
            mock.patch.object(rb.os, "getppid", return_value=7777),
        ):
            fn = rb._make_pdeathsig_preexec_fn(7777)
            assert fn is not None
            fn()
            self.assertEqual(prctl_calls, [(1, int(signal.SIGTERM), 0, 0, 0)])
        with (
            mock.patch.object(rb.platform, "system", return_value="Linux"),
            mock.patch.object(rb, "_get_libc_prctl", return_value=_fake_prctl),
            mock.patch.object(rb.os, "getppid", return_value=1),
            mock.patch.object(rb.os, "_exit", side_effect=SystemExit(127)),
        ):
            fn_race = rb._make_pdeathsig_preexec_fn(7777)
            assert fn_race is not None
            with self.assertRaises(SystemExit):
                fn_race()

        # ------------------------------------------------------------------
        # 4) Real SIGTERM on runner subprocess: backend PID exits, stage_dir & agent.token removed!
        # ------------------------------------------------------------------
        upstream_term = _ScriptedUpstream([{"status": 200}])
        self.addCleanup(upstream_term.close)
        lb_repo_t, lb_sha_t, _ = _make_git_auth_repo(
            root / "lb-term", registration_id="g0-term-1", limit_total=10_045_000, part_main=500_000
        )
        lb_led_t = root / "lb-led-term"
        lb_led_t.mkdir(mode=0o700)
        sdir_t = lb_led_t / "reports" / "gate0" / "g0-term-1"
        hcfg_t = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="g0-term-1",
            authorization_seq=1,
            limit_total_usd_micros=10_045_000,
            part_limits_usd_micros={"main": 500_000, "pilot": 4_000_000, "smoke": 2_000_000, "canary": 4_000_000},
            dispatches_path=sdir_t / "dispatches.jsonl",
            inflight_log_path=sdir_t / "inflight.jsonl",
            ledger_root=lb_led_t,
        )
        with self.dl.HardStopDispatchLedger.initialize_new(hcfg_t) as init_led_t:
            lb_sha_t = _commit_marker_for_ledger(lb_repo_t, self.dl, init_led_t)

        eval_root_t = root / "eval-term"
        ready_t = root / "term-ready.json"
        term_child_code = """
import contextlib, ctypes, fcntl, json, os, platform, subprocess, sys, time
from pathlib import Path
from unittest import mock

cfg = json.loads(sys.argv[1])
sys.path.insert(0, cfg["repo_root"])
from eval.memmin import rsia_backend as rb
from eval.runner import dispatch_ledger as dl, runner as runner_mod

@contextlib.contextmanager
def _seam():
    if platform.system() == "Linux":
        yield
        return
    lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    lib.proc_pidpath.restype = ctypes.c_int
    def _mac_spawn(exec_fd, argv_tail, *, env, stdin=subprocess.DEVNULL, stdout=None, stderr=None):
        p_bytes = fcntl.fcntl(exec_fd, 50, b"\\x00" * 1024).split(b"\\x00", 1)[0]
        return subprocess.Popen(["rsia", *argv_tail], executable=p_bytes.decode("utf-8"), stdin=stdin, stdout=stdout, stderr=stderr, env=dict(env))
    def _mac_stat_exe(pid):
        buf = ctypes.create_string_buffer(4096)
        if lib.proc_pidpath(int(pid), buf, 4096) <= 0:
            raise FileNotFoundError(f"pid {pid} gone")
        st = os.stat(buf.value.decode("utf-8"))
        return int(st.st_dev), int(st.st_ino)
    def _mac_hdr(fd):
        m = os.pread(fd, 4, 0)
        if m not in (b"\\x7fELF", b"\\xcf\\xfa\\xed\\xfe", b"\\xfe\\xed\\xfa\\xcf", b"\\xce\\xfa\\xed\\xfe", b"\\xca\\xfe\\xba\\xbe"):
            raise rb.PaidKernelIdentityError("bad header")
    def _mac_sock(pid, port, **_kw):
        os.kill(int(pid), 0)
    with (
        mock.patch.object(sys, "platform", "linux"),
        mock.patch.object(rb, "_spawn_from_exec_fd", _mac_spawn),
        mock.patch.object(rb, "_stat_proc_pid_exe", _mac_stat_exe),
        mock.patch.object(rb, "_verify_elf_executable_header", _mac_hdr),
        mock.patch.object(rb, "_verify_listening_socket_owned_by_pid", _mac_sock),
    ):
        yield

hcfg = dl.HardStopConfig(
    budget_line="B-01",
    registration_id="g0-term-1",
    authorization_seq=1,
    limit_total_usd_micros=10_045_000,
    part_limits_usd_micros={"main": 500_000, "pilot": 4_000_000, "smoke": 2_000_000, "canary": 4_000_000},
    dispatches_path=Path(cfg["dispatches_path"]),
    inflight_log_path=Path(cfg["inflight_log_path"]),
    ledger_root=Path(cfg["ledger_root"]),
)
prices = {
    "input_micros_per_mtok": 1_000_000,
    "output_micros_per_mtok": 2_000_000,
    "usage_fields": {"input": "input_tokens", "output": "output_tokens"},
    "other": [],
}
with _seam(), mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", cfg["sha"]):
    h = rb.verify_registered_kernel_binary_for_paid_entry(
        rsia_binary=Path(cfg["bin"]), expected_binary_sha256=cfg["sha"]
    )
    try:
        with dl.HardStopDispatchLedger(hcfg) as led:
            led.recover()
            pf = runner_mod.make_loopback_test_proxy_factory(
                model_endpoint=cfg["endpoint"],
                network_allowlist=("127.0.0.1",),
                prices=prices,
                profile_max_output_tokens=2000,
                ledger=led,
                repo_root=Path(cfg["lb_repo"]),
                expected_main_commit=cfg["lb_sha"],
                expected_model_version="syn-model-v1",
                allowed_request_body_keys=("model", "max_tokens"),
                allowed_request_headers=("content-type",),
                kernel_handle=h,
            )
            def _exec_wait(ctx):
                info = {
                    "arm_run_id": ctx.arm_run_id,
                    "backend_pid": rb.VerifiedKernelHandle.active_pid.fget(h),
                    "stage_dir": str(rb.VerifiedKernelHandle.stage_dir.fget(h)),
                    "token_path": str(Path(cfg["eval_root"]) / "g0-term-1" / "instances" / ctx.arm_run_id / "agent.token"),
                }
                tmp_r = Path(cfg["ready_path"] + ".tmp")
                tmp_r.write_text(json.dumps(info), encoding="utf-8")
                os.replace(tmp_r, cfg["ready_path"])
                time.sleep(60)
                return runner_mod.ExecutorSessionResult(transcript="ok", elapsed_ms=10)

            r = runner_mod.TwoArmRunner(
                registration_id="g0-term-1",
                level="gate0",
                eval_root=Path(cfg["eval_root"]),
                outcomes_path=Path(cfg["outcomes_path"]),
                transcript_manifest_path=Path(cfg["manifest_path"]),
                registration_repo_root=Path(cfg["lb_repo"]),
                registration_commit=cfg["lb_sha"],
                shared_host_config_dir=Path(cfg["cfg_dir"]),
                expected_hook_config_sha256=cfg["hook_sha"],
                proxy_factory=pf,
                kernel_handle=h,
                agent_token_source=Path(cfg["agent_tok"]),
                budget_line="B-01",
                part="main",
                c_cap_usd_micros=500_000,
                price_snapshot=prices,
                expected_model_version="syn-model-v1",
                executor_fn=_exec_wait,
                allow_resume=False,
            )
            plan = [
                runner_mod.ArmRunSpec(
                    repo="repo-t",
                    cluster_id="c-t-1",
                    arm="No-Mem-Matched",
                    run_index=0,
                    repo_source=Path(cfg["task_repo"]),
                    base_commit=cfg["base_commit"],
                    subtasks=(
                        runner_mod.SubtaskSpec(
                            subtask_id="s1",
                            prompt="p1",
                            answer_file=Path("ans.txt"),
                            expected_answer_path=Path(cfg["exp_ans"]),
                        ),
                    ),
                )
            ]
            r.run_all(plan)
    finally:
        rb.VerifiedKernelHandle.close(h)
"""
        term_cfg = {
            "repo_root": str(ROOT),
            "bin": str(good_bin),
            "sha": good_sha,
            "endpoint": f"http://127.0.0.1:{upstream_term.port}/v1/messages",
            "dispatches_path": str(hcfg_t.dispatches_path),
            "inflight_log_path": str(hcfg_t.inflight_log_path),
            "ledger_root": str(hcfg_t.ledger_root),
            "lb_repo": str(lb_repo_t),
            "lb_sha": lb_sha_t,
            "eval_root": str(eval_root_t),
            "outcomes_path": str(root / "out-term" / "outcomes.jsonl"),
            "manifest_path": str(root / "out-term" / "manifest.json"),
            "cfg_dir": str(cfg_dir),
            "hook_sha": hook_sha,
            "agent_tok": str(agent_tok),
            "task_repo": str(task_repo),
            "base_commit": base_commit,
            "exp_ans": str(exp_ans),
            "ready_path": str(ready_t),
        }
        tproc = subprocess.Popen(
            [sys.executable, "-B", "-c", term_child_code, json.dumps(term_cfg)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        tinfo: dict[str, Any] | None = None
        try:
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                if ready_t.exists():
                    tinfo = json.loads(ready_t.read_text(encoding="utf-8"))
                    break
                if tproc.poll() is not None:
                    out_s, err_s = tproc.communicate(timeout=5.0)
                    self.fail(f"SIGTERM child exited early ({tproc.returncode}): {out_s}\n{err_s}")
                time.sleep(0.05)
            self.assertIsNotNone(tinfo, "SIGTERM child did not reach ready state")
            assert tinfo is not None
            bpid_t = int(tinfo["backend_pid"])
            sdir_path = Path(tinfo["stage_dir"])
            tok_path_t = Path(tinfo["token_path"])
            # Before SIGTERM: backend alive, stage_dir exists, agent.token exists.
            os.kill(bpid_t, 0)
            self.assertTrue(sdir_path.is_dir())
            self.assertTrue(tok_path_t.is_file())

            # Send SIGTERM to runner -> runner MUST exit, backend PID MUST exit, stage_dir & agent.token MUST be deleted!
            os.kill(tproc.pid, signal.SIGTERM)
            rc_t = tproc.wait(timeout=10.0)
            self.assertEqual(rc_t, 128 + int(signal.SIGTERM))

            backend_dead = False
            dl_dead = time.monotonic() + 5.0
            while time.monotonic() < dl_dead:
                try:
                    os.kill(bpid_t, 0)
                except ProcessLookupError:
                    backend_dead = True
                    break
                time.sleep(0.05)
            self.assertTrue(backend_dead, f"backend pid={bpid_t} still alive after runner SIGTERM")
            self.assertFalse(sdir_path.exists(), f"stage_dir still exists after runner SIGTERM: {sdir_path}")
            self.assertFalse(tok_path_t.exists(), f"agent.token still exists after runner SIGTERM: {tok_path_t}")
        finally:
            if tproc.poll() is None:
                tproc.kill()
                tproc.wait(timeout=5.0)
            if tproc.stdout is not None:
                tproc.stdout.close()
            if tproc.stderr is not None:
                tproc.stderr.close()
            if tinfo is not None:
                try:
                    os.kill(int(tinfo["backend_pid"]), signal.SIGKILL)
                except ProcessLookupError:
                    pass
                rb._unlock_and_remove_stage_dir(Path(tinfo["stage_dir"]))

    def test_rework3_final_manifest_recovery_preflight_and_arm_run_id_mismatch(
        self,
    ) -> None:
        """Targeted killers for (1) _recover_missing_manifest_entries prior-attempt digest verification, (2) pre-loop resume preflight before Arm 0 launches/spends, and (3) kernel_attempt.json arm_run_id mismatch refusal (plan2:LC-02a, plan2:P0-5)."""
        rb = self.run_eval._active_rsia_backend()
        root = self._make_owned_temp_base("rsia-r3-final-killers-")
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("unused\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        bin_v1, sha_v1 = self._write_verified_kernel_stub(root / "bins" / "rsia-v1", salt="final-v1")
        _bin_v2, sha_v2 = self._write_verified_kernel_stub(root / "bins" / "rsia-v2", salt="final-v2")
        self.assertNotEqual(sha_v1, sha_v2)

        subtask = self.runner.SubtaskSpec(
            subtask_id="s1",
            prompt="p1",
            answer_file=Path("ans.txt"),
            expected_answer_path=exp_ans,
        )

        with self._linux_exec_fd_seam(rb), mock.patch.object(
            rb, "REGISTERED_KERNEL_BINARY_SHA256", sha_v1
        ):
            # ------------------------------------------------------------------
            # 1) Manifest recovery killer (_recover_missing_manifest_entries):
            #    Arm completed on attempt 1 in outcomes.jsonl, manifest.json absent,
            #    and prior attempt 0 directory exists on disk WITHOUT kernel_attempt.json.
            #    Resume MUST raise PreDispatchCheckError without writing manifest.json;
            #    after persisting matching kernel_attempt.json, recovery succeeds.
            # ------------------------------------------------------------------
            upstream_rec = _ScriptedUpstream([{"status": 200}] * 4)
            self.addCleanup(upstream_rec.close)
            lb_repo_rec, lb_sha_rec, _ = _make_git_auth_repo(
                root / "lb-rec",
                registration_id="g0-rec-1",
                limit_total=10_045_000,
                part_main=500_000,
            )
            lb_led_rec = root / "lb-led-rec"
            lb_led_rec.mkdir(mode=0o700)
            sdir_rec = lb_led_rec / "reports" / "gate0" / "g0-rec-1"
            hcfg_rec = self.dl.HardStopConfig(
                budget_line="B-01",
                registration_id="g0-rec-1",
                authorization_seq=1,
                limit_total_usd_micros=10_045_000,
                part_limits_usd_micros={"main": 500_000, "pilot": 4_000_000, "smoke": 2_000_000, "canary": 4_000_000},
                dispatches_path=sdir_rec / "dispatches.jsonl",
                inflight_log_path=sdir_rec / "inflight.jsonl",
                ledger_root=lb_led_rec,
            )
            eval_rec = root / "eval-rec"
            out_rec = root / "out-rec" / "outcomes.jsonl"
            man_rec = root / "out-rec" / "manifest.json"
            spec_rec = self.runner.ArmRunSpec(
                repo="repo-rec",
                cluster_id="c-rec-1",
                arm="No-Mem-Matched",
                run_index=0,
                repo_source=task_repo,
                base_commit=base_commit,
                subtasks=(subtask,),
            )
            aid0_rec = self.dl.derive_arm_run_id(
                registration_id="g0-rec-1",
                cluster_id="c-rec-1",
                arm="No-Mem-Matched",
                candidate_id=None,
                run_index=0,
                attempt_no=0,
            )
            aid1_rec = self.dl.derive_arm_run_id(
                registration_id="g0-rec-1",
                cluster_id="c-rec-1",
                arm="No-Mem-Matched",
                candidate_id=None,
                run_index=0,
                attempt_no=1,
            )
            inst0_rec = eval_rec / "g0-rec-1" / "instances" / aid0_rec
            inst0_rec.mkdir(mode=0o700, parents=True)

            h_rec = rb.verify_registered_kernel_binary_for_paid_entry(
                rsia_binary=bin_v1, expected_binary_sha256=sha_v1
            )
            try:
                with self.dl.HardStopDispatchLedger.initialize_new(hcfg_rec) as led_rec:
                    b0_rec = led_rec.record_kernel_attempt(
                        arm_run_id=aid0_rec, kernel_binary_sha256=sha_v1
                    )
                    rec0_ctx = self.mp.PreForwardContext(
                        bound_context=self.mp.BoundDispatchContext(
                            budget_line="B-01",
                            registration_id="g0-rec-1",
                            preimage=self.mp.ArmRunPreimage(
                                registration_id="g0-rec-1",
                                cluster_id="c-rec-1",
                                arm="No-Mem-Matched",
                                candidate_id=None,
                                run_index=0,
                                attempt_no=0,
                            ),
                            part="main",
                            attempt_no=0,
                            c_cap_usd_micros=500_000,
                        ),
                        reserve_u=1000,
                    )
                    rec0_dec = led_rec.before_forward(rec0_ctx)
                    self.assertTrue(rec0_dec.allowed)
                    led_rec.after_settle(
                        rec0_ctx,
                        rec0_dec.token,
                        settled_usd_micros=1000,
                        settled_by="usage",
                        terminal_reason="completed",
                    )
                    rb.persist_kernel_attempt_record(
                        inst0_rec,
                        arm_run_id=aid0_rec,
                        kernel_binary_sha256=sha_v1,
                        ledger_instance_id=b0_rec["ledger_instance_id"],
                        attempt_nonce=b0_rec["attempt_nonce"],
                    )
                    lb_sha_rec = _commit_marker_for_ledger(lb_repo_rec, self.dl, led_rec)
                    pf_rec = self.runner.make_loopback_test_proxy_factory(
                        model_endpoint=f"http://127.0.0.1:{upstream_rec.port}/v1/messages",
                        network_allowlist=("127.0.0.1",),
                        prices=_sample_prices(),
                        profile_max_output_tokens=2000,
                        ledger=led_rec,
                        repo_root=lb_repo_rec,
                        expected_main_commit=lb_sha_rec,
                        expected_model_version="syn-model-v1",
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type",),
                        kernel_handle=h_rec,
                    )

                    def _exec_rec(ctx: Any) -> Any:
                        self.assertEqual(
                            _post_model_call(ctx.proxy_url, f"127.0.0.1:{upstream_rec.port}"), 200
                        )
                        (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
                        return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=10)

                    def _make_rec_runner() -> Any:
                        return self.runner.TwoArmRunner(
                            registration_id="g0-rec-1",
                            level="gate0",
                            eval_root=eval_rec,
                            outcomes_path=out_rec,
                            transcript_manifest_path=man_rec,
                            registration_repo_root=lb_repo_rec,
                            registration_commit=lb_sha_rec,
                            shared_host_config_dir=cfg_dir,
                            expected_hook_config_sha256=hook_sha,
                            proxy_factory=pf_rec,
                            kernel_handle=h_rec,
                            agent_token_source=agent_tok,
                            budget_line="B-01",
                            part="main",
                            c_cap_usd_micros=500_000,
                            price_snapshot=_sample_prices(),
                            expected_model_version="syn-model-v1",
                            executor_fn=_exec_rec,
                            allow_resume=True,
                        )

                    # Complete attempt 1 cleanly, producing outcomes.jsonl (aid1_rec) and manifest.json.
                    init_sum = _make_rec_runner().run_all([spec_rec])
                    self.assertEqual(init_sum["outcomes"][0]["arm_run_id"], aid1_rec)
                    self.assertEqual(h_rec.managed_launches, 1)
                    self.assertEqual(upstream_rec.call_count, 1)

                    # Simulate crash before manifest write + missing prior attempt-0 kernel_attempt.json.
                    man_rec.unlink()
                    rec0_path = inst0_rec / rb.KERNEL_ATTEMPT_RECORD_NAME
                    rec0_path.unlink()
                    with self.assertRaisesRegex(
                        self.runner.PreDispatchCheckError,
                        "missing or invalid kernel digest record",
                    ):
                        _make_rec_runner().run_all([spec_rec])
                    self.assertFalse(man_rec.exists())
                    self.assertEqual(h_rec.managed_launches, 1)
                    self.assertEqual(upstream_rec.call_count, 1)

                    # Mismatched prior attempt-0 digest during manifest recovery is also refused.
                    rb.persist_kernel_attempt_record(
                        inst0_rec,
                        arm_run_id=aid0_rec,
                        kernel_binary_sha256=sha_v2,
                        ledger_instance_id=b0_rec["ledger_instance_id"],
                        attempt_nonce=b0_rec["attempt_nonce"],
                    )
                    with self.assertRaisesRegex(
                        self.runner.PreDispatchCheckError,
                        "does not match current VerifiedKernelHandle",
                    ):
                        _make_rec_runner().run_all([spec_rec])
                    self.assertFalse(man_rec.exists())

                    # Persist matching attempt-0 kernel_attempt.json -> manifest recovery succeeds.
                    rec0_path.unlink()
                    rb.persist_kernel_attempt_record(
                        inst0_rec,
                        arm_run_id=aid0_rec,
                        kernel_binary_sha256=sha_v1,
                        ledger_instance_id=b0_rec["ledger_instance_id"],
                        attempt_nonce=b0_rec["attempt_nonce"],
                    )
                    rec_sum = _make_rec_runner().run_all([spec_rec])
                    self.assertEqual(len(rec_sum["outcomes"]), 1)
                    self.assertEqual(h_rec.managed_launches, 1)
                    self.assertEqual(upstream_rec.call_count, 1)
                    self.assertTrue(man_rec.is_file())
                    man_doc = json.loads(man_rec.read_text(encoding="utf-8"))
                    self.assertEqual(len(man_doc["entries"]), 1)
                    self.assertTrue(man_doc["entries"][0]["recovered"])
                    self.assertEqual(man_doc["entries"][0]["arm_run_id"], aid1_rec)
                    rec_atts = man_doc["entries"][0]["attempts"]
                    self.assertEqual([a["arm_run_id"] for a in rec_atts], [aid0_rec, aid1_rec])
                    self.assertEqual([a["kernel_binary_sha256"] for a in rec_atts], [sha_v1, sha_v1])
            finally:
                rb.VerifiedKernelHandle.close(h_rec)

            # ------------------------------------------------------------------
            # 2) Pre-loop resume preflight killer (kills deleting runner.py:4041):
            #    2-arm plan [spec0, spec1] where Arm 0 is completely fresh and
            #    Arm 1 has a prior used attempt missing kernel_attempt.json.
            #    allow_resume=True MUST fail BEFORE Arm 0 launches any backend
            #    or sends any upstream request (0 launches, 0 dispatches, 0 executor calls).
            # ------------------------------------------------------------------
            upstream_pf = _ScriptedUpstream([{"status": 200}] * 6)
            self.addCleanup(upstream_pf.close)
            lb_repo_pf, lb_sha_pf, _ = _make_git_auth_repo(
                root / "lb-pf",
                registration_id="g0-pf-1",
                limit_total=10_045_000,
                part_main=500_000,
            )
            lb_led_pf = root / "lb-led-pf"
            lb_led_pf.mkdir(mode=0o700)
            sdir_pf = lb_led_pf / "reports" / "gate0" / "g0-pf-1"
            hcfg_pf = self.dl.HardStopConfig(
                budget_line="B-01",
                registration_id="g0-pf-1",
                authorization_seq=1,
                limit_total_usd_micros=10_045_000,
                part_limits_usd_micros={"main": 500_000, "pilot": 4_000_000, "smoke": 2_000_000, "canary": 4_000_000},
                dispatches_path=sdir_pf / "dispatches.jsonl",
                inflight_log_path=sdir_pf / "inflight.jsonl",
                ledger_root=lb_led_pf,
            )
            eval_pf = root / "eval-pf"
            out_pf = root / "out-pf" / "outcomes.jsonl"
            man_pf = root / "out-pf" / "manifest.json"
            spec_pf0 = self.runner.ArmRunSpec(
                repo="repo-pf",
                cluster_id="c-pf-0",
                arm="No-Mem-Matched",
                run_index=0,
                repo_source=task_repo,
                base_commit=base_commit,
                subtasks=(subtask,),
            )
            spec_pf1 = self.runner.ArmRunSpec(
                repo="repo-pf",
                cluster_id="c-pf-1",
                arm="No-Mem-Matched",
                run_index=0,
                repo_source=task_repo,
                base_commit=base_commit,
                subtasks=(subtask,),
            )
            aid_pf1_att0 = self.dl.derive_arm_run_id(
                registration_id="g0-pf-1",
                cluster_id="c-pf-1",
                arm="No-Mem-Matched",
                candidate_id=None,
                run_index=0,
                attempt_no=0,
            )
            inst_pf1_att0 = eval_pf / "g0-pf-1" / "instances" / aid_pf1_att0
            inst_pf1_att0.mkdir(mode=0o700, parents=True)

            exec_calls_pf: list[str] = []
            h_pf = rb.verify_registered_kernel_binary_for_paid_entry(
                rsia_binary=bin_v1, expected_binary_sha256=sha_v1
            )
            try:
                with self.dl.HardStopDispatchLedger.initialize_new(hcfg_pf) as led_pf:
                    b_pf1 = led_pf.record_kernel_attempt(
                        arm_run_id=aid_pf1_att0, kernel_binary_sha256=sha_v1
                    )
                    pf1_ctx = self.mp.PreForwardContext(
                        bound_context=self.mp.BoundDispatchContext(
                            budget_line="B-01",
                            registration_id="g0-pf-1",
                            preimage=self.mp.ArmRunPreimage(
                                registration_id="g0-pf-1",
                                cluster_id="c-pf-1",
                                arm="No-Mem-Matched",
                                candidate_id=None,
                                run_index=0,
                                attempt_no=0,
                            ),
                            part="main",
                            attempt_no=0,
                            c_cap_usd_micros=500_000,
                        ),
                        reserve_u=1000,
                    )
                    pf1_dec = led_pf.before_forward(pf1_ctx)
                    self.assertTrue(pf1_dec.allowed)
                    led_pf.after_settle(
                        pf1_ctx,
                        pf1_dec.token,
                        settled_usd_micros=1000,
                        settled_by="usage",
                        terminal_reason="completed",
                    )
                    lb_sha_pf = _commit_marker_for_ledger(lb_repo_pf, self.dl, led_pf)
                    pf_pf = self.runner.make_loopback_test_proxy_factory(
                        model_endpoint=f"http://127.0.0.1:{upstream_pf.port}/v1/messages",
                        network_allowlist=("127.0.0.1",),
                        prices=_sample_prices(),
                        profile_max_output_tokens=2000,
                        ledger=led_pf,
                        repo_root=lb_repo_pf,
                        expected_main_commit=lb_sha_pf,
                        expected_model_version="syn-model-v1",
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type",),
                        kernel_handle=h_pf,
                    )

                    def _exec_pf(ctx: Any) -> Any:
                        exec_calls_pf.append(ctx.arm_run_id)
                        self.assertEqual(
                            _post_model_call(ctx.proxy_url, f"127.0.0.1:{upstream_pf.port}"), 200
                        )
                        (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
                        return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=10)

                    def _make_pf_runner() -> Any:
                        return self.runner.TwoArmRunner(
                            registration_id="g0-pf-1",
                            level="gate0",
                            eval_root=eval_pf,
                            outcomes_path=out_pf,
                            transcript_manifest_path=man_pf,
                            registration_repo_root=lb_repo_pf,
                            registration_commit=lb_sha_pf,
                            shared_host_config_dir=cfg_dir,
                            expected_hook_config_sha256=hook_sha,
                            proxy_factory=pf_pf,
                            kernel_handle=h_pf,
                            agent_token_source=agent_tok,
                            budget_line="B-01",
                            part="main",
                            c_cap_usd_micros=500_000,
                            price_snapshot=_sample_prices(),
                            expected_model_version="syn-model-v1",
                            executor_fn=_exec_pf,
                            allow_resume=True,
                        )

                    # Arm 1 missing kernel_attempt.json -> refused BEFORE Arm 0 runs!
                    with self.assertRaisesRegex(
                        self.runner.PreDispatchCheckError,
                        "missing or invalid kernel digest record",
                    ):
                        _make_pf_runner().run_all([spec_pf0, spec_pf1])
                    self.assertEqual(exec_calls_pf, [])
                    self.assertEqual(h_pf.managed_launches, 0)
                    self.assertEqual(upstream_pf.call_count, 0)
                    self.assertFalse(out_pf.exists())
                    self.assertFalse(man_pf.exists())

                    # ------------------------------------------------------------------
                    # 3) Record arm_run_id mismatch with directory:
                    #    Valid schema and matching kernel_binary_sha256, but arm_run_id
                    #    belongs to a different attempt -> refused by BOTH
                    #    read_kernel_attempt_record_strict AND TwoArmRunner.run_all!
                    # ------------------------------------------------------------------
                    wrong_aid = self.dl.derive_arm_run_id(
                        registration_id="g0-pf-1",
                        cluster_id="c-pf-0",
                        arm="No-Mem-Matched",
                        candidate_id=None,
                        run_index=0,
                        attempt_no=0,
                    )
                    self.assertNotEqual(wrong_aid, aid_pf1_att0)
                    rb.persist_kernel_attempt_record(
                        inst_pf1_att0,
                        arm_run_id=wrong_aid,
                        kernel_binary_sha256=sha_v1,
                        ledger_instance_id=b_pf1["ledger_instance_id"],
                        attempt_nonce=b_pf1["attempt_nonce"],
                    )
                    with self.assertRaisesRegex(
                        rb.PaidKernelIdentityError,
                        "arm_run_id.*does not match expected",
                    ):
                        rb.read_kernel_attempt_record_strict(
                            inst_pf1_att0,
                            expected_arm_run_id=aid_pf1_att0,
                            expected_ledger_instance_id=b_pf1["ledger_instance_id"],
                            expected_attempt_nonce=b_pf1["attempt_nonce"],
                            require_ledger_binding=True,
                        )
                    with self.assertRaisesRegex(
                        self.runner.PreDispatchCheckError,
                        "arm_run_id.*does not match expected",
                    ):
                        _make_pf_runner().run_all([spec_pf0, spec_pf1])
                    self.assertEqual(exec_calls_pf, [])
                    self.assertEqual(h_pf.managed_launches, 0)
                    self.assertEqual(upstream_pf.call_count, 0)
                    self.assertFalse(out_pf.exists())
                    self.assertFalse(man_pf.exists())

                    # Persist matching arm_run_id & sha_v1 -> BOTH arms succeed cleanly!
                    (inst_pf1_att0 / rb.KERNEL_ATTEMPT_RECORD_NAME).unlink()
                    rb.persist_kernel_attempt_record(
                        inst_pf1_att0,
                        arm_run_id=aid_pf1_att0,
                        kernel_binary_sha256=sha_v1,
                        ledger_instance_id=b_pf1["ledger_instance_id"],
                        attempt_nonce=b_pf1["attempt_nonce"],
                    )
                    ok_pf = _make_pf_runner().run_all([spec_pf0, spec_pf1])
                    self.assertEqual(len(ok_pf["outcomes"]), 2)
                    self.assertEqual([r["y"] for r in ok_pf["outcomes"]], [1, 1])
                    self.assertEqual(h_pf.managed_launches, 2)
                    self.assertEqual(upstream_pf.call_count, 2)
            finally:
                rb.VerifiedKernelHandle.close(h_pf)

    def test_prepaid_item1_kernel_attempt_and_dispatch_ledger_mutual_binding(self) -> None:
        """Mutual binding between instances/<aid>/kernel_attempt.json and dispatch ledger WAL blocks backfilling, post-dispatch append, and swapped old directories (plan2:LC-02a, plan2:P0-5, plan2:D-79)."""
        rb = self.run_eval._active_rsia_backend()
        root = self._make_owned_temp_base("rsia-prepaid-bind-")
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("unused\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        bin_v1, sha_v1 = self._write_verified_kernel_stub(root / "bins" / "rsia-b1", salt="bind-v1")
        _bin_v2, sha_v2 = self._write_verified_kernel_stub(root / "bins" / "rsia-b2", salt="bind-v2")
        subtask = self.runner.SubtaskSpec(
            subtask_id="s1",
            prompt="p1",
            answer_file=Path("ans.txt"),
            expected_answer_path=exp_ans,
        )

        def _make_ledger_env(tag: str, reg_id: str) -> tuple[Path, str, Any, Path]:
            lb_repo, lb_sha, _ = _make_git_auth_repo(
                root / f"lb-{tag}",
                registration_id=reg_id,
                limit_total=10_045_000,
                part_main=500_000,
            )
            lb_led = root / f"led-{tag}"
            lb_led.mkdir(mode=0o700)
            sdir = lb_led / "reports" / "gate0" / reg_id
            hcfg = self.dl.HardStopConfig(
                budget_line="B-01",
                registration_id=reg_id,
                authorization_seq=1,
                limit_total_usd_micros=10_045_000,
                part_limits_usd_micros={"main": 500_000, "pilot": 4_000_000, "smoke": 2_000_000, "canary": 4_000_000},
                dispatches_path=sdir / "dispatches.jsonl",
                inflight_log_path=sdir / "inflight.jsonl",
                ledger_root=lb_led,
            )
            return lb_repo, lb_sha, hcfg, sdir

        upstream = _ScriptedUpstream([{"status": 200}] * 8)
        self.addCleanup(upstream.close)

        with self._linux_exec_fd_seam(rb), mock.patch.object(
            rb, "REGISTERED_KERNEL_BINARY_SHA256", sha_v1
        ):
            # --- Part A: Ledger WAL op="kernel_attempt" + anti-duplicate + anti-post-dispatch-backfill ---
            lb_repo_a, _lb_sha_a, hcfg_a, _sdir_a = _make_ledger_env("a", "g0-bind-a")
            aid_a0 = self.dl.derive_arm_run_id(
                registration_id="g0-bind-a",
                cluster_id="c-b-1",
                arm="No-Mem-Matched",
                candidate_id=None,
                run_index=0,
                attempt_no=0,
            )
            aid_a1 = self.dl.derive_arm_run_id(
                registration_id="g0-bind-a",
                cluster_id="c-b-1",
                arm="No-Mem-Matched",
                candidate_id=None,
                run_index=0,
                attempt_no=1,
            )
            with self.dl.HardStopDispatchLedger.initialize_new(hcfg_a) as led_a:
                lb_sha_a = _commit_marker_for_ledger(lb_repo_a, self.dl, led_a)
                bind_a0 = led_a.record_kernel_attempt(
                    arm_run_id=aid_a0, kernel_binary_sha256=sha_v1
                )
                self.assertEqual(bind_a0["ledger_instance_id"], led_a.ledger_instance_id)
                self.assertEqual(bind_a0["arm_run_id"], aid_a0)
                self.assertEqual(bind_a0["kernel_binary_sha256"], sha_v1)
                self.assertEqual(len(bind_a0["attempt_nonce"]), 64)
                self.assertIn(aid_a0, led_a.recorded_kernel_attempt_ids())
                self.assertEqual(led_a.kernel_attempt_binding(aid_a0), bind_a0)
                # Duplicate record_kernel_attempt for same arm_run_id MUST refuse!
                with self.assertRaises(self.dl.LedgerStateError):
                    led_a.record_kernel_attempt(arm_run_id=aid_a0, kernel_binary_sha256=sha_v1)

            # Reopen ledger -> binding survives recover() cleanly!
            with self.dl.HardStopDispatchLedger(hcfg_a) as led_a_re:
                led_a_re.recover()
                self.assertEqual(led_a_re.kernel_attempt_binding(aid_a0), bind_a0)
                self.assertIn(aid_a0, led_a_re.recorded_kernel_attempt_ids())

            # Appending a post-hoc kernel_attempt AFTER a WAL begin for the same arm_run_id -> LedgerDamagedError!
            lb_repo_ph, _lb_sha_ph, hcfg_ph, _ = _make_ledger_env("posthoc", "g0-bind-ph")
            aid_ph0 = self.dl.derive_arm_run_id(
                registration_id="g0-bind-ph",
                cluster_id="c-b-1",
                arm="No-Mem-Matched",
                candidate_id=None,
                run_index=0,
                attempt_no=0,
            )
            with self.dl.HardStopDispatchLedger.initialize_new(hcfg_ph) as led_ph:
                _commit_marker_for_ledger(lb_repo_ph, self.dl, led_ph)
                req_ctx = self.mp.PreForwardContext(
                    bound_context=self.mp.BoundDispatchContext(
                        budget_line="B-01",
                        registration_id="g0-bind-ph",
                        preimage=self.mp.ArmRunPreimage(
                            registration_id="g0-bind-ph",
                            cluster_id="c-b-1",
                            arm="No-Mem-Matched",
                            candidate_id=None,
                            run_index=0,
                            attempt_no=0,
                        ),
                        part="main",
                        attempt_no=0,
                        c_cap_usd_micros=500_000,
                    ),
                    reserve_u=1000,
                )
                self.assertEqual(req_ctx.arm_run_id, aid_ph0)
                dec = led_ph.before_forward(req_ctx)
                self.assertTrue(dec.allowed)
                led_ph.after_settle(
                    req_ctx,
                    dec.token,
                    settled_usd_micros=500,
                    settled_by="usage",
                    terminal_reason="completed",
                )
                # Backfilling record_kernel_attempt AFTER dispatch -> LedgerStateError!
                with self.assertRaises(self.dl.LedgerStateError):
                    led_ph.record_kernel_attempt(arm_run_id=aid_ph0, kernel_binary_sha256=sha_v1)
                ph_inst_id = led_ph.ledger_instance_id
            # Manually append post-hoc kernel_attempt line to WAL -> recover() MUST mark damaged!
            with hcfg_ph.inflight_log_path.open("ab") as wf:
                wf.write(
                    (
                        json.dumps(
                            {
                                "op": "kernel_attempt",
                                "budget_line": "B-01",
                                "authorization_seq": 1,
                                "ledger_instance_id": ph_inst_id,
                                "arm_run_id": aid_ph0,
                                "kernel_binary_sha256": sha_v1,
                                "attempt_nonce": "a" * 64,
                            },
                            sort_keys=True,
                            separators=(",", ":"),
                        )
                        + "\n"
                    ).encode("utf-8")
                )
            with self.dl.HardStopDispatchLedger(hcfg_ph) as led_ph_bad:
                with self.assertRaises(self.dl.LedgerDamagedError):
                    led_ph_bad.recover()

            # --- Part B: End-to-end TwoArmRunner mutual binding & all 4 tamper/swap attacks ---
            lb_repo_b, _lb_sha_b, hcfg_b, _ = _make_ledger_env("b", "g0-bind-b")
            eval_b = root / "eval-bind-b"
            out_b = root / "out-bind-b" / "outcomes.jsonl"
            man_b = root / "out-bind-b" / "manifest.json"
            spec_b = self.runner.ArmRunSpec(
                repo="repo-b",
                cluster_id="c-b-1",
                arm="No-Mem-Matched",
                run_index=0,
                repo_source=task_repo,
                base_commit=base_commit,
                subtasks=(subtask,),
            )
            aid_b0 = self.dl.derive_arm_run_id(
                registration_id="g0-bind-b",
                cluster_id="c-b-1",
                arm="No-Mem-Matched",
                candidate_id=None,
                run_index=0,
                attempt_no=0,
            )
            aid_b1 = self.dl.derive_arm_run_id(
                registration_id="g0-bind-b",
                cluster_id="c-b-1",
                arm="No-Mem-Matched",
                candidate_id=None,
                run_index=0,
                attempt_no=1,
            )

            h_b = rb.verify_registered_kernel_binary_for_paid_entry(
                rsia_binary=bin_v1, expected_binary_sha256=sha_v1
            )
            try:
                with self.dl.HardStopDispatchLedger.initialize_new(hcfg_b) as led_b:
                    lb_sha_b = _commit_marker_for_ledger(lb_repo_b, self.dl, led_b)
                    pf_b = self.runner.make_loopback_test_proxy_factory(
                        model_endpoint=f"http://127.0.0.1:{upstream.port}/v1/messages",
                        network_allowlist=("127.0.0.1",),
                        prices=_sample_prices(),
                        profile_max_output_tokens=2000,
                        ledger=led_b,
                        repo_root=lb_repo_b,
                        expected_main_commit=lb_sha_b,
                        expected_model_version="syn-model-v1",
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type",),
                        kernel_handle=h_b,
                    )

                    def _exec_b(ctx: Any) -> Any:
                        self.assertEqual(
                            _post_model_call(ctx.proxy_url, f"127.0.0.1:{upstream.port}"), 200
                        )
                        (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
                        return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=10)

                    def _mk_runner(allow_res: bool = True) -> Any:
                        return self.runner.TwoArmRunner(
                            registration_id="g0-bind-b",
                            level="gate0",
                            eval_root=eval_b,
                            outcomes_path=out_b,
                            transcript_manifest_path=man_b,
                            registration_repo_root=lb_repo_b,
                            registration_commit=lb_sha_b,
                            shared_host_config_dir=cfg_dir,
                            expected_hook_config_sha256=hook_sha,
                            proxy_factory=pf_b,
                            kernel_handle=h_b,
                            agent_token_source=agent_tok,
                            budget_line="B-01",
                            part="main",
                            c_cap_usd_micros=500_000,
                            price_snapshot=_sample_prices(),
                            expected_model_version="syn-model-v1",
                            executor_fn=_exec_b,
                            allow_resume=allow_res,
                        )

                    # Attack 1: Planted/backfilled disk kernel_attempt.json WITHOUT ledger entry -> REFUSED!
                    inst_b0 = eval_b / "g0-bind-b" / "instances" / aid_b0
                    inst_b0.mkdir(mode=0o700, parents=True)
                    rb.persist_kernel_attempt_record(
                        inst_b0,
                        arm_run_id=aid_b0,
                        kernel_binary_sha256=sha_v1,
                        ledger_instance_id=led_b.ledger_instance_id,
                        attempt_nonce="b" * 64,
                    )
                    with self.assertRaisesRegex(
                        self.runner.PreDispatchCheckError, "no matching kernel_attempt binding in dispatch ledger"
                    ):
                        _mk_runner(True).run_all([spec_b])
                    self.assertEqual(h_b.managed_launches, 0)
                    self.assertEqual(upstream.call_count, 0)

                    # Now legitimately bind attempt 0 in ledger!
                    bind_b0 = led_b.record_kernel_attempt(
                        arm_run_id=aid_b0, kernel_binary_sha256=sha_v1
                    )
                    # Attack 2: Old directory with WRONG attempt_nonce (still "b"*64 != bind_b0["attempt_nonce"]) -> REFUSED!
                    with self.assertRaisesRegex(
                        self.runner.PreDispatchCheckError, "attempt_nonce"
                    ):
                        _mk_runner(True).run_all([spec_b])
                    self.assertEqual(h_b.managed_launches, 0)

                    # Attack 3: Swapped directory from ANOTHER ledger (wrong ledger_instance_id) -> REFUSED!
                    (inst_b0 / rb.KERNEL_ATTEMPT_RECORD_NAME).unlink()
                    rb.persist_kernel_attempt_record(
                        inst_b0,
                        arm_run_id=aid_b0,
                        kernel_binary_sha256=sha_v1,
                        ledger_instance_id="c" * 64,
                        attempt_nonce=bind_b0["attempt_nonce"],
                    )
                    with self.assertRaisesRegex(
                        self.runner.PreDispatchCheckError, "ledger_instance_id"
                    ):
                        _mk_runner(True).run_all([spec_b])
                    self.assertEqual(h_b.managed_launches, 0)

                    # Attack 4: Delete entire instances/<aid_b0> directory while ledger has kernel_attempt + dispatch ->
                    # STILL caught via recorded_kernel_attempt_ids() and REFUSED (both allow_resume=True and False)!
                    b0_disp_ctx = self.mp.PreForwardContext(
                        bound_context=self.mp.BoundDispatchContext(
                            budget_line="B-01",
                            registration_id="g0-bind-b",
                            preimage=self.mp.ArmRunPreimage(
                                registration_id="g0-bind-b",
                                cluster_id="c-b-1",
                                arm="No-Mem-Matched",
                                candidate_id=None,
                                run_index=0,
                                attempt_no=0,
                            ),
                            part="main",
                            attempt_no=0,
                            c_cap_usd_micros=500_000,
                        ),
                        reserve_u=1000,
                    )
                    b0_disp_dec = led_b.before_forward(b0_disp_ctx)
                    self.assertTrue(b0_disp_dec.allowed)
                    led_b.after_settle(
                        b0_disp_ctx,
                        b0_disp_dec.token,
                        settled_usd_micros=1000,
                        settled_by="usage",
                        terminal_reason="completed",
                    )
                    shutil.rmtree(inst_b0)
                    with self.assertRaisesRegex(
                        self.runner.PreDispatchCheckError, "missing or invalid kernel digest record"
                    ):
                        _mk_runner(True).run_all([spec_b])
                    with self.assertRaisesRegex(
                        self.runner.PreDispatchCheckError, "kernel_attempt|already contains"
                    ):
                        _mk_runner(False).run_all([spec_b])
                    self.assertEqual(h_b.managed_launches, 0)

                    # Attack 5: _KernelBoundDispatchGate refuses forwarding for an unbound arm_run_id!
                    gate_b = pf_b.dispatch_gate
                    unbound_aid = self.dl.derive_arm_run_id(
                        registration_id="g0-bind-b",
                        cluster_id="c-unbound",
                        arm="No-Mem-Matched",
                        candidate_id=None,
                        run_index=0,
                        attempt_no=0,
                    )
                    inst_unb = eval_b / "g0-bind-b" / "instances" / unbound_aid
                    rb.VerifiedKernelHandle.start_arm_attempt(
                        h_b,
                        arm_run_id=unbound_aid,
                        instance_dir=inst_unb,
                        arm="No-Mem-Matched",
                        namespace="ns-unb",
                        actor="actor-unb",
                    )
                    try:
                        unbound_ctx = self.mp.PreForwardContext(
                            bound_context=self.mp.BoundDispatchContext(
                                budget_line="B-01",
                                registration_id="g0-bind-b",
                                preimage=self.mp.ArmRunPreimage(
                                    registration_id="g0-bind-b",
                                    cluster_id="c-unbound",
                                    arm="No-Mem-Matched",
                                    candidate_id=None,
                                    run_index=0,
                                    attempt_no=0,
                                ),
                                part="main",
                                attempt_no=0,
                                c_cap_usd_micros=500_000,
                            ),
                            reserve_u=1000,
                        )
                        self.assertEqual(unbound_ctx.arm_run_id, unbound_aid)
                        dec_unb = gate_b.before_forward(unbound_ctx)
                        self.assertFalse(dec_unb.allowed)
                        self.assertEqual(dec_unb.http_status, 503)
                        self.assertEqual(dec_unb.reason, "kernel_identity_violation")
                    finally:
                        rb.VerifiedKernelHandle.stop_arm_attempt(h_b)
                        shutil.rmtree(inst_unb, ignore_errors=True)
                    # Clear test-induced gate violation via a fresh proxy_factory for positive control.
                    pf_b = self.runner.make_loopback_test_proxy_factory(
                        model_endpoint=f"http://127.0.0.1:{upstream.port}/v1/messages",
                        network_allowlist=("127.0.0.1",),
                        prices=_sample_prices(),
                        profile_max_output_tokens=2000,
                        ledger=led_b,
                        repo_root=lb_repo_b,
                        expected_main_commit=lb_sha_b,
                        expected_model_version="syn-model-v1",
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type",),
                        kernel_handle=h_b,
                    )

                    # Positive control: restore matching 4-tuple kernel_attempt.json -> resume skips aid_b0,
                    # binds aid_b1 in BOTH ledger WAL and instances/<aid_b1>/kernel_attempt.json, succeeds!
                    inst_b0.mkdir(mode=0o700, parents=True)
                    rb.persist_kernel_attempt_record(
                        inst_b0,
                        arm_run_id=aid_b0,
                        kernel_binary_sha256=sha_v1,
                        ledger_instance_id=bind_b0["ledger_instance_id"],
                        attempt_nonce=bind_b0["attempt_nonce"],
                    )
                    res_ok = _mk_runner(True).run_all([spec_b])
                    self.assertEqual(res_ok["outcomes"][0]["arm_run_id"], aid_b1)
                    self.assertEqual(res_ok["outcomes"][0]["y"], 1)
                    bind_b1 = led_b.kernel_attempt_binding(aid_b1)
                    self.assertIsNotNone(bind_b1)
                    assert bind_b1 is not None
                    self.assertEqual(bind_b1["kernel_binary_sha256"], sha_v1)
                    inst_b1 = eval_b / "g0-bind-b" / "instances" / aid_b1
                    self.assertEqual(
                        rb.read_kernel_attempt_record_strict(
                            inst_b1,
                            expected_arm_run_id=aid_b1,
                            expected_ledger_instance_id=bind_b1["ledger_instance_id"],
                            expected_attempt_nonce=bind_b1["attempt_nonce"],
                            require_ledger_binding=True,
                        ),
                        sha_v1,
                    )
            finally:
                rb.VerifiedKernelHandle.close(h_b)

    def test_prepaid_item2_atomic_temp_rename_kernel_attempt_record(self) -> None:
        """persist_kernel_attempt_record writes to a temp file, fsyncs, and atomically commits via os.replace without partial files or clobbering (plan2:LC-02a, plan2:P0-5)."""
        rb = self.run_eval._active_rsia_backend()
        root = self._make_owned_temp_base("rsia-prepaid-atomic-")
        inst = root / "inst-0"
        inst.mkdir(mode=0o700)
        sha_ok = "1" * 64
        led_id = "2" * 64
        nonce = "3" * 64

        # 1) Normal write goes through os.replace from a .tmp file in inst_dir and leaves 0 .tmp files.
        replace_calls: list[tuple[Path, Path]] = []
        orig_replace = os.replace

        def _spy_replace(src: Any, dst: Any) -> None:
            replace_calls.append((Path(src), Path(dst)))
            orig_replace(src, dst)

        with mock.patch.object(rb.os, "replace", side_effect=_spy_replace):
            rec_path = rb.persist_kernel_attempt_record(
                inst,
                arm_run_id="aid-atomic-0",
                kernel_binary_sha256=sha_ok,
                ledger_instance_id=led_id,
                attempt_nonce=nonce,
            )
        self.assertEqual(len(replace_calls), 1)
        src_p, dst_p = replace_calls[0]
        self.assertEqual(src_p.parent, inst)
        self.assertTrue(src_p.name.endswith(".tmp"))
        self.assertEqual(dst_p, rec_path)
        self.assertEqual([p.name for p in inst.iterdir()], [rb.KERNEL_ATTEMPT_RECORD_NAME])
        self.assertEqual(
            rb.read_kernel_attempt_record_strict(
                inst,
                expected_arm_run_id="aid-atomic-0",
                expected_ledger_instance_id=led_id,
                expected_attempt_nonce=nonce,
                require_ledger_binding=True,
            ),
            sha_ok,
        )

        # 2) Anti-overwrite: existing kernel_attempt.json is NOT overwritten and leaves 0 .tmp files.
        orig_bytes = rec_path.read_bytes()
        with self.assertRaisesRegex(rb.PaidKernelIdentityError, "already exists"):
            rb.persist_kernel_attempt_record(
                inst,
                arm_run_id="aid-atomic-0",
                kernel_binary_sha256="9" * 64,
                ledger_instance_id=led_id,
                attempt_nonce=nonce,
            )
        self.assertEqual(rec_path.read_bytes(), orig_bytes)
        self.assertEqual([p.name for p in inst.iterdir()], [rb.KERNEL_ATTEMPT_RECORD_NAME])

        # 3) Crash/failure mid-write: kernel_attempt.json NEVER appears and temp file is cleaned up!
        inst_fail_w = root / "inst-fail-write"
        inst_fail_w.mkdir(mode=0o700)
        with mock.patch.object(rb.os, "write", side_effect=OSError("simulated disk full")):
            with self.assertRaises(rb.PaidKernelIdentityError):
                rb.persist_kernel_attempt_record(
                    inst_fail_w,
                    arm_run_id="aid-atomic-1",
                    kernel_binary_sha256=sha_ok,
                    ledger_instance_id=led_id,
                    attempt_nonce=nonce,
                )
        self.assertEqual(list(inst_fail_w.iterdir()), [])

        # 4) Failure during os.replace: kernel_attempt.json NEVER appears and temp file is cleaned up!
        inst_fail_r = root / "inst-fail-replace"
        inst_fail_r.mkdir(mode=0o700)
        with mock.patch.object(rb.os, "replace", side_effect=OSError("simulated rename failure")):
            with self.assertRaises(rb.PaidKernelIdentityError):
                rb.persist_kernel_attempt_record(
                    inst_fail_r,
                    arm_run_id="aid-atomic-2",
                    kernel_binary_sha256=sha_ok,
                    ledger_instance_id=led_id,
                    attempt_nonce=nonce,
                )
        self.assertEqual(list(inst_fail_r.iterdir()), [])

    def test_prepaid_item3_and_item4_preflight_signal_cleanup_and_chained_handlers(self) -> None:
        """Paid preflight is wrapped in install_kernel_handle_signal_cleanup (SIGTERM mid-preflight kills preflight rsia serve & deletes stage_dir), and signal cleanup chains existing callable/default/SIG_IGN handlers (plan2:LC-02a, plan2:P0-5)."""
        import signal, time

        rb = self.run_eval._active_rsia_backend()
        root = self._make_owned_temp_base("rsia-prepaid-sig-")
        good_bin, good_sha = self._write_verified_kernel_stub(root / "bins" / "rsia-sig", salt="sig")

        # ------------------------------------------------------------------
        # 1) Signal handler chaining: custom callable, SIGINT default_int_handler,
        #    SIG_IGN preservation, and nested chaining + clean restoration.
        # ------------------------------------------------------------------
        events: list[str] = []
        orig_term = signal.getsignal(signal.SIGTERM)
        orig_int = signal.getsignal(signal.SIGINT)
        try:
            def _custom_term(signum: int, _frame: Any) -> None:
                events.append(f"prev:{signum}")

            signal.signal(signal.SIGTERM, _custom_term)
            with mock.patch.object(
                rb,
                "cleanup_all_active_kernel_handles",
                side_effect=lambda: events.append("cleanup"),
            ):
                with rb.install_kernel_handle_signal_cleanup():
                    with rb.install_kernel_handle_signal_cleanup():
                        os.kill(os.getpid(), signal.SIGTERM)
            # Cleanup MUST run before chaining prev_handler, and prev_handler MUST be invoked!
            self.assertGreaterEqual(len(events), 2)
            self.assertEqual(events[0], "cleanup")
            self.assertEqual(events[-1], f"prev:{int(signal.SIGTERM)}")
            self.assertIs(signal.getsignal(signal.SIGTERM), _custom_term)

            # SIGINT with default_int_handler -> cleans up AND chains to raise KeyboardInterrupt!
            int_events: list[str] = []
            signal.signal(signal.SIGINT, signal.default_int_handler)
            with mock.patch.object(
                rb,
                "cleanup_all_active_kernel_handles",
                side_effect=lambda: int_events.append("cleanup_int"),
            ):
                with self.assertRaises(KeyboardInterrupt):
                    with rb.install_kernel_handle_signal_cleanup():
                        os.kill(os.getpid(), signal.SIGINT)
            self.assertEqual(int_events, ["cleanup_int"])
            self.assertIs(signal.getsignal(signal.SIGINT), signal.default_int_handler)

            # SIG_IGN MUST be preserved untouched!
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            with rb.install_kernel_handle_signal_cleanup():
                self.assertEqual(signal.getsignal(signal.SIGTERM), signal.SIG_IGN)
            self.assertEqual(signal.getsignal(signal.SIGTERM), signal.SIG_IGN)
        finally:
            signal.signal(signal.SIGTERM, orig_term)
            signal.signal(signal.SIGINT, orig_int)

        # ------------------------------------------------------------------
        # 2) Real SIGTERM DURING run_production_evaluation paid preflight
        #    (while preflight rsia serve is running BEFORE VerifiedKernelHandle is returned!):
        #    Preflight rsia serve PID MUST exit, stage_dir MUST be deleted, and
        #    an outer custom SIGTERM handler MUST be chained!
        # ------------------------------------------------------------------
        ready_pf = root / "preflight-ready.json"
        chained_marker = root / "preflight-chained.txt"
        pf_child_code = """
import contextlib, ctypes, fcntl, json, os, platform, signal, subprocess, sys, time
from pathlib import Path
from unittest import mock

cfg = json.loads(sys.argv[1])
sys.path.insert(0, cfg["repo_root"])
from eval.memmin import rsia_backend as rb
from eval.runner import run_eval

@contextlib.contextmanager
def _seam():
    if platform.system() == "Linux":
        yield
        return
    lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    lib.proc_pidpath.restype = ctypes.c_int
    def _mac_spawn(exec_fd, argv_tail, *, env, stdin=subprocess.DEVNULL, stdout=None, stderr=None):
        p_bytes = fcntl.fcntl(exec_fd, 50, b"\\x00" * 1024).split(b"\\x00", 1)[0]
        return subprocess.Popen(["rsia", *argv_tail], executable=p_bytes.decode("utf-8"), stdin=stdin, stdout=stdout, stderr=stderr, env=dict(env))
    def _mac_stat_exe(pid):
        buf = ctypes.create_string_buffer(4096)
        if lib.proc_pidpath(int(pid), buf, 4096) <= 0:
            raise FileNotFoundError(f"pid {pid} gone")
        st = os.stat(buf.value.decode("utf-8"))
        return int(st.st_dev), int(st.st_ino)
    def _mac_hdr(fd):
        m = os.pread(fd, 4, 0)
        if m not in (b"\\x7fELF", b"\\xcf\\xfa\\xed\\xfe", b"\\xfe\\xed\\xfa\\xcf", b"\\xce\\xfa\\xed\\xfe", b"\\xca\\xfe\\xba\\xbe"):
            raise rb.PaidKernelIdentityError("bad header")
    def _mac_sock(pid, port, **_kw):
        os.kill(int(pid), 0)
    with (
        mock.patch.object(sys, "platform", "linux"),
        mock.patch.object(rb, "_spawn_from_exec_fd", _mac_spawn),
        mock.patch.object(rb, "_stat_proc_pid_exe", _mac_stat_exe),
        mock.patch.object(rb, "_verify_elf_executable_header", _mac_hdr),
        mock.patch.object(rb, "_verify_listening_socket_owned_by_pid", _mac_sock),
    ):
        yield

def _outer_sigterm(signum, _frame):
    Path(cfg["chained_marker"]).write_text(f"chained:{signum}\\n", encoding="utf-8")
    raise SystemExit(77)

signal.signal(signal.SIGTERM, _outer_sigterm)

orig_fetch = rb.RsiaServeProcess.fetch_v1_health
def _pause_in_preflight(self_srv, *args, **kwargs):
    res = orig_fetch(self_srv, *args, **kwargs)
    with rb._ACTIVE_HANDLES_LOCK:
        pf_stage_dirs = [str(r.stage_dir) for r in rb._ACTIVE_PREFLIGHT_RESOURCES if r.stage_dir is not None]
    info = {
        "preflight_pid": int(self_srv._proc.pid),
        "stage_dir": pf_stage_dirs[0] if pf_stage_dirs else "",
    }
    tmp_r = Path(cfg["ready_path"] + ".tmp")
    tmp_r.write_text(json.dumps(info), encoding="utf-8")
    os.replace(tmp_r, cfg["ready_path"])
    time.sleep(60)
    return res

with (
    _seam(),
    mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", cfg["sha"]),
    mock.patch.object(rb.RsiaServeProcess, "fetch_v1_health", _pause_in_preflight),
    mock.patch.object(run_eval, "_validate_eval_root_for_endpoint", return_value=None),
):
    run_eval.run_production_evaluation(
        ledger=None,
        repo_root=Path(cfg["repo_root"]),
        authorization_file="auth.md",
        model_endpoint="https://api.example.invalid/v1/messages",
        network_allowlist=("api.example.invalid",),
        prices={},
        profile_max_output_tokens=1000,
        expected_model_version="m1",
        allowed_request_body_keys=("model",),
        allowed_request_headers=("content-type",),
        registration_id="g0-pf-sig-1",
        level="gate0",
        eval_root=Path(cfg["eval_root"]),
        outcomes_path=Path(cfg["eval_root"]) / "outcomes.jsonl",
        transcript_manifest_path=Path(cfg["eval_root"]) / "manifest.json",
        registration_commit="a" * 40,
        shared_host_config_dir=Path(cfg["cfg_dir"]),
        expected_hook_config_sha256="b" * 64,
        agent_token_source=Path(cfg["agent_tok"]),
        budget_line="B-01",
        part="main",
        c_cap_usd_micros=500_000,
        plan=(),
        require_bwrap_isolation=True,
        require_grader_bwrap_isolation=True,
        bwrap_executor_argv=("/usr/bin/true",),
        rsia_binary=Path(cfg["bin"]),
        rsia_binary_sha256=cfg["sha"],
    )
"""
        cfg_dir, _ = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent-pf.tok"
        agent_tok.write_text("unused\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        pf_cfg = {
            "repo_root": str(ROOT),
            "bin": str(good_bin),
            "sha": good_sha,
            "eval_root": str(root / "eval-pf-sig"),
            "cfg_dir": str(cfg_dir),
            "agent_tok": str(agent_tok),
            "ready_path": str(ready_pf),
            "chained_marker": str(chained_marker),
        }
        pproc = subprocess.Popen(
            [sys.executable, "-B", "-c", pf_child_code, json.dumps(pf_cfg)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        pinfo: dict[str, Any] | None = None
        try:
            dl_end = time.monotonic() + 20.0
            while time.monotonic() < dl_end:
                if ready_pf.exists():
                    pinfo = json.loads(ready_pf.read_text(encoding="utf-8"))
                    break
                if pproc.poll() is not None:
                    out_s, err_s = pproc.communicate(timeout=5.0)
                    self.fail(f"preflight SIGTERM child exited early ({pproc.returncode}): {out_s}\n{err_s}")
                time.sleep(0.05)
            self.assertIsNotNone(pinfo)
            assert pinfo is not None
            pf_pid = int(pinfo["preflight_pid"])
            pf_stage = Path(pinfo["stage_dir"])
            self.assertTrue(pf_stage.is_dir())
            os.kill(pf_pid, 0)

            os.kill(pproc.pid, signal.SIGTERM)
            rc_p = pproc.wait(timeout=10.0)
            self.assertEqual(rc_p, 77, "chained outer SIGTERM handler did not execute")
            self.assertEqual(
                chained_marker.read_text(encoding="utf-8").strip(),
                f"chained:{int(signal.SIGTERM)}",
            )
            dead = False
            dl_dead = time.monotonic() + 5.0
            while time.monotonic() < dl_dead:
                try:
                    os.kill(pf_pid, 0)
                except ProcessLookupError:
                    dead = True
                    break
                time.sleep(0.05)
            self.assertTrue(dead, f"preflight rsia serve pid={pf_pid} survived SIGTERM")
            self.assertFalse(pf_stage.exists(), f"preflight stage_dir survived SIGTERM: {pf_stage}")
        finally:
            if pproc.poll() is None:
                pproc.kill()
                pproc.wait(timeout=5.0)
            if pproc.stdout is not None:
                pproc.stdout.close()
            if pproc.stderr is not None:
                pproc.stderr.close()
            if pinfo is not None:
                try:
                    os.kill(int(pinfo["preflight_pid"]), signal.SIGKILL)
                except ProcessLookupError:
                    pass
                if pinfo.get("stage_dir"):
                    rb._unlock_and_remove_stage_dir(Path(pinfo["stage_dir"]))

    def test_prepaid_item5_stale_stage_dir_cleanup_and_live_lock_safety(self) -> None:
        """Stale private stage_dir left by SIGKILL is cleaned up on next startup via flock owner lock while live handles and symlinks are never touched (plan2:LC-02a, plan2:P0-5)."""
        import signal, time

        rb = self.run_eval._active_rsia_backend()
        root = self._make_owned_temp_base("rsia-prepaid-stale-")
        iso_tmp = root / "iso-tmp"
        iso_tmp.mkdir(mode=0o700)
        victim_dir = root / "victim-dir"
        victim_dir.mkdir(mode=0o700)
        (victim_dir / "keep.txt").write_text("safe\n", encoding="utf-8")
        sym_stage = iso_tmp / f"{rb.KERNEL_STAGE_DIR_PREFIX}symlink"
        os.symlink(victim_dir, sym_stage)

        good_bin, good_sha = self._write_verified_kernel_stub(root / "bins" / "rsia-st", salt="stale")
        ready_st = root / "stale-ready.json"
        child_code = """
import contextlib, ctypes, fcntl, json, os, platform, subprocess, sys, time
from pathlib import Path
from unittest import mock

cfg = json.loads(sys.argv[1])
sys.path.insert(0, cfg["repo_root"])
from eval.memmin import rsia_backend as rb

@contextlib.contextmanager
def _seam():
    if platform.system() == "Linux":
        yield
        return
    lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    lib.proc_pidpath.restype = ctypes.c_int
    def _mac_spawn(exec_fd, argv_tail, *, env, stdin=subprocess.DEVNULL, stdout=None, stderr=None):
        p_bytes = fcntl.fcntl(exec_fd, 50, b"\\x00" * 1024).split(b"\\x00", 1)[0]
        return subprocess.Popen(["rsia", *argv_tail], executable=p_bytes.decode("utf-8"), stdin=stdin, stdout=stdout, stderr=stderr, env=dict(env))
    def _mac_stat_exe(pid):
        buf = ctypes.create_string_buffer(4096)
        if lib.proc_pidpath(int(pid), buf, 4096) <= 0:
            raise FileNotFoundError(f"pid {pid} gone")
        st = os.stat(buf.value.decode("utf-8"))
        return int(st.st_dev), int(st.st_ino)
    def _mac_hdr(fd):
        m = os.pread(fd, 4, 0)
        if m not in (b"\\x7fELF", b"\\xcf\\xfa\\xed\\xfe", b"\\xfe\\xed\\xfa\\xcf", b"\\xce\\xfa\\xed\\xfe", b"\\xca\\xfe\\xba\\xbe"):
            raise rb.PaidKernelIdentityError("bad header")
    def _mac_sock(pid, port, **_kw):
        os.kill(int(pid), 0)
    with (
        mock.patch.object(sys, "platform", "linux"),
        mock.patch.object(rb, "_spawn_from_exec_fd", _mac_spawn),
        mock.patch.object(rb, "_stat_proc_pid_exe", _mac_stat_exe),
        mock.patch.object(rb, "_verify_elf_executable_header", _mac_hdr),
        mock.patch.object(rb, "_verify_listening_socket_owned_by_pid", _mac_sock),
    ):
        yield

with _seam(), mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", cfg["sha"]):
    h = rb.verify_registered_kernel_binary_for_paid_entry(
        rsia_binary=Path(cfg["bin"]), expected_binary_sha256=cfg["sha"]
    )
    tmp_r = Path(cfg["ready_path"] + ".tmp")
    tmp_r.write_text(json.dumps({"stage_dir": str(rb.VerifiedKernelHandle.stage_dir.fget(h))}), encoding="utf-8")
    os.replace(tmp_r, cfg["ready_path"])
    time.sleep(60)
"""
        env_iso = dict(os.environ)
        env_iso["TMPDIR"] = str(iso_tmp)
        cproc = subprocess.Popen(
            [
                sys.executable,
                "-B",
                "-c",
                child_code,
                json.dumps({"repo_root": str(ROOT), "bin": str(good_bin), "sha": good_sha, "ready_path": str(ready_st)}),
            ],
            env=env_iso,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        orphan_stage: Path | None = None
        try:
            dl_end = time.monotonic() + 20.0
            while time.monotonic() < dl_end:
                if ready_st.exists():
                    orphan_stage = Path(json.loads(ready_st.read_text(encoding="utf-8"))["stage_dir"])
                    break
                if cproc.poll() is not None:
                    out_s, err_s = cproc.communicate(timeout=5.0)
                    self.fail(f"stale-stage child exited early ({cproc.returncode}): {out_s}\n{err_s}")
                time.sleep(0.05)
            self.assertIsNotNone(orphan_stage)
            assert orphan_stage is not None
            self.assertTrue(orphan_stage.is_dir())

            # While child is ALIVE, cleanup_stale_kernel_stage_dirs MUST NOT delete live stage_dir!
            removed_live = rb.cleanup_stale_kernel_stage_dirs(parent_dir=iso_tmp)
            self.assertEqual(removed_live, [])
            self.assertTrue(orphan_stage.is_dir())

            # SIGKILL child -> orphan stage_dir remains on disk!
            os.kill(cproc.pid, signal.SIGKILL)
            self.assertEqual(cproc.wait(timeout=10.0), -int(signal.SIGKILL))
            self.assertTrue(orphan_stage.is_dir())
        finally:
            if cproc.poll() is None:
                cproc.kill()
                cproc.wait(timeout=5.0)
            if cproc.stdout is not None:
                cproc.stdout.close()
            if cproc.stderr is not None:
                cproc.stderr.close()

        # Next startup (verify_registered_kernel_binary_for_paid_entry in same TMPDIR)
        # MUST automatically remove orphan_stage while keeping its own new stage_dir and victim_dir intact!
        with (
            self._linux_exec_fd_seam(rb),
            mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha),
            mock.patch.dict(os.environ, {"TMPDIR": str(iso_tmp)}),
            mock.patch.object(tempfile, "tempdir", str(iso_tmp)),
        ):
            h_next = rb.verify_registered_kernel_binary_for_paid_entry(
                rsia_binary=good_bin, expected_binary_sha256=good_sha
            )
            try:
                assert orphan_stage is not None
                self.assertFalse(orphan_stage.exists(), f"stale stage_dir not cleaned on next startup: {orphan_stage}")
                self.assertTrue(h_next.stage_dir.is_dir())
                # Symlink victim directory MUST remain completely untouched!
                self.assertTrue((victim_dir / "keep.txt").is_file())
                # Same-process cleanup call MUST NOT remove our own active h_next.stage_dir!
                self.assertEqual(rb.cleanup_stale_kernel_stage_dirs(parent_dir=iso_tmp), [])
                self.assertTrue(h_next.stage_dir.is_dir())
            finally:
                rb.VerifiedKernelHandle.close(h_next)

    def test_r1_mandatory1_interrupted_before_record_resume_and_dispatched_delete_refusal(
        self,
    ) -> None:
        """Crash between WAL kernel_attempt and kernel_attempt.json commit resumes to next attempt with a log line when 0 dispatches/exposure/outcome exist, while dispatched missing dir or tampered record still refuse (plan2:LC-02a, plan2:P0-5, plan2:D-79)."""
        import logging

        rb = self.run_eval._active_rsia_backend()
        root = self._make_owned_temp_base("rsia-r1-m1-")
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("unused\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        bin_v1, sha_v1 = self._write_verified_kernel_stub(root / "bins" / "rsia-m1", salt="r1-m1")
        subtask = self.runner.SubtaskSpec(
            subtask_id="s1",
            prompt="p1",
            answer_file=Path("ans.txt"),
            expected_answer_path=exp_ans,
        )
        upstream = _ScriptedUpstream([{"status": 200}] * 10)
        self.addCleanup(upstream.close)

        def _exec_ok(ctx: Any) -> Any:
            self.assertEqual(_post_model_call(ctx.proxy_url, f"127.0.0.1:{upstream.port}"), 200)
            (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
            return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=10)

        def _run_interruption_case(case_tag: str, setup_fn: Any) -> None:
            reg_id = f"g0-r1m1-{case_tag}"
            lb_repo, _lb_sha, _ = _make_git_auth_repo(
                root / f"lb-{case_tag}",
                registration_id=reg_id,
                limit_total=10_045_000,
                part_main=500_000,
            )
            lb_led = root / f"led-{case_tag}"
            lb_led.mkdir(mode=0o700)
            sdir = lb_led / "reports" / "gate0" / reg_id
            hcfg = self.dl.HardStopConfig(
                budget_line="B-01",
                registration_id=reg_id,
                authorization_seq=1,
                limit_total_usd_micros=10_045_000,
                part_limits_usd_micros={"main": 500_000, "pilot": 4_000_000, "smoke": 2_000_000, "canary": 4_000_000},
                dispatches_path=sdir / "dispatches.jsonl",
                inflight_log_path=sdir / "inflight.jsonl",
                ledger_root=lb_led,
            )
            eval_r = root / f"eval-{case_tag}"
            out_p = root / f"out-{case_tag}" / "outcomes.jsonl"
            man_p = root / f"out-{case_tag}" / "manifest.json"
            spec = self.runner.ArmRunSpec(
                repo="repo-m1",
                cluster_id=f"c-{case_tag}",
                arm="No-Mem-Matched",
                run_index=0,
                repo_source=task_repo,
                base_commit=base_commit,
                subtasks=(subtask,),
            )
            aid0 = self.dl.derive_arm_run_id(
                registration_id=reg_id,
                cluster_id=spec.cluster_id,
                arm="No-Mem-Matched",
                candidate_id=None,
                run_index=0,
                attempt_no=0,
            )
            aid1 = self.dl.derive_arm_run_id(
                registration_id=reg_id,
                cluster_id=spec.cluster_id,
                arm="No-Mem-Matched",
                candidate_id=None,
                run_index=0,
                attempt_no=1,
            )
            with self.dl.HardStopDispatchLedger.initialize_new(hcfg) as led:
                lb_sha = _commit_marker_for_ledger(lb_repo, self.dl, led)
                bind0 = led.record_kernel_attempt(arm_run_id=aid0, kernel_binary_sha256=sha_v1)
                inst0 = eval_r / reg_id / "instances" / aid0
                setup_fn(led, inst0, aid0, bind0, reg_id, spec.cluster_id)

                h = rb.verify_registered_kernel_binary_for_paid_entry(
                    rsia_binary=bin_v1, expected_binary_sha256=sha_v1
                )
                try:
                    pf = self.runner.make_loopback_test_proxy_factory(
                        model_endpoint=f"http://127.0.0.1:{upstream.port}/v1/messages",
                        network_allowlist=("127.0.0.1",),
                        prices=_sample_prices(),
                        profile_max_output_tokens=2000,
                        ledger=led,
                        repo_root=lb_repo,
                        expected_main_commit=lb_sha,
                        expected_model_version="syn-model-v1",
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type",),
                        kernel_handle=h,
                    )
                    r = self.runner.TwoArmRunner(
                        registration_id=reg_id,
                        level="gate0",
                        eval_root=eval_r,
                        outcomes_path=out_p,
                        transcript_manifest_path=man_p,
                        registration_repo_root=lb_repo,
                        registration_commit=lb_sha,
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=pf,
                        kernel_handle=h,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=500_000,
                        price_snapshot=_sample_prices(),
                        expected_model_version="syn-model-v1",
                        executor_fn=_exec_ok,
                        allow_resume=True,
                    )
                    before_calls = upstream.call_count
                    with self.assertLogs(self.runner.__name__, level=logging.WARNING) as cm_log:
                        summary = r.run_all([spec])
                    self.assertTrue(
                        any(aid0 in msg for msg in cm_log.output),
                        f"expected warning log mentioning {aid0}, got {cm_log.output!r}",
                    )
                    self.assertEqual(len(summary["outcomes"]), 1)
                    self.assertEqual(summary["outcomes"][0]["arm_run_id"], aid1)
                    self.assertEqual(summary["outcomes"][0]["y"], 1)
                    self.assertEqual(summary["outcomes"][0]["kernel_binary_sha256"], sha_v1)
                    self.assertEqual(h.managed_launches, 1)
                    self.assertEqual(upstream.call_count, before_calls + 1)
                finally:
                    rb.VerifiedKernelHandle.close(h)

        with self._linux_exec_fd_seam(rb), mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", sha_v1):
            # Interruption 1: SIGKILL or ENOSPC after WAL kernel_attempt, before mkdir(instance_dir)
            _run_interruption_case("before-mkdir", lambda _led, _inst, _aid, _b, _reg, _cid: None)

            # Interruption 2: crash after mkdir(instance_dir), before writing kernel_attempt.json
            _run_interruption_case(
                "after-mkdir-no-rec",
                lambda _led, inst, _aid, _b, _reg, _cid: inst.mkdir(mode=0o700, parents=True),
            )

            # Interruption 3: crash after writing .tmp, before os.replace to kernel_attempt.json
            def _setup_tmp_only(_led: Any, inst: Path, aid: str, bind: dict[str, str], _reg: str, _cid: str) -> None:
                inst.mkdir(mode=0o700, parents=True)
                (inst / f".{rb.KERNEL_ATTEMPT_RECORD_NAME}.12345.deadbeef.tmp").write_text(
                    json.dumps(
                        {
                            "schema": rb.KERNEL_ATTEMPT_RECORD_SCHEMA,
                            "arm_run_id": aid,
                            "kernel_binary_sha256": sha_v1,
                            "ledger_instance_id": bind["ledger_instance_id"],
                            "attempt_nonce": bind["attempt_nonce"],
                        }
                    )
                    + "\n",
                    encoding="utf-8",
                )

            _run_interruption_case("before-rename-tmp", _setup_tmp_only)

            # Negative 1: 0 dispatches, BUT kernel_attempt.json IS present with mismatched nonce -> MUST REFUSE!
            reg_badrec = "g0-r1m1-badrec"
            lb_repo_br, _, _ = _make_git_auth_repo(
                root / "lb-br", registration_id=reg_badrec, limit_total=10_045_000, part_main=500_000
            )
            lb_led_br = root / "led-br"
            lb_led_br.mkdir(mode=0o700)
            sdir_br = lb_led_br / "reports" / "gate0" / reg_badrec
            hcfg_br = self.dl.HardStopConfig(
                budget_line="B-01",
                registration_id=reg_badrec,
                authorization_seq=1,
                limit_total_usd_micros=10_045_000,
                part_limits_usd_micros={"main": 500_000, "pilot": 4_000_000, "smoke": 2_000_000, "canary": 4_000_000},
                dispatches_path=sdir_br / "dispatches.jsonl",
                inflight_log_path=sdir_br / "inflight.jsonl",
                ledger_root=lb_led_br,
            )
            eval_br = root / "eval-br"
            spec_br = self.runner.ArmRunSpec(
                repo="repo-m1",
                cluster_id="c-br",
                arm="No-Mem-Matched",
                run_index=0,
                repo_source=task_repo,
                base_commit=base_commit,
                subtasks=(subtask,),
            )
            aid_br0 = self.dl.derive_arm_run_id(
                registration_id=reg_badrec,
                cluster_id="c-br",
                arm="No-Mem-Matched",
                candidate_id=None,
                run_index=0,
                attempt_no=0,
            )
            with self.dl.HardStopDispatchLedger.initialize_new(hcfg_br) as led_br:
                lb_sha_br = _commit_marker_for_ledger(lb_repo_br, self.dl, led_br)
                bind_br0 = led_br.record_kernel_attempt(arm_run_id=aid_br0, kernel_binary_sha256=sha_v1)
                inst_br0 = eval_br / reg_badrec / "instances" / aid_br0
                inst_br0.mkdir(mode=0o700, parents=True)
                rb.persist_kernel_attempt_record(
                    inst_br0,
                    arm_run_id=aid_br0,
                    kernel_binary_sha256=sha_v1,
                    ledger_instance_id=bind_br0["ledger_instance_id"],
                    attempt_nonce="a" * 64 if bind_br0["attempt_nonce"] != "a" * 64 else "b" * 64,
                )
                h_br = rb.verify_registered_kernel_binary_for_paid_entry(
                    rsia_binary=bin_v1, expected_binary_sha256=sha_v1
                )
                try:
                    pf_br = self.runner.make_loopback_test_proxy_factory(
                        model_endpoint=f"http://127.0.0.1:{upstream.port}/v1/messages",
                        network_allowlist=("127.0.0.1",),
                        prices=_sample_prices(),
                        profile_max_output_tokens=2000,
                        ledger=led_br,
                        repo_root=lb_repo_br,
                        expected_main_commit=lb_sha_br,
                        expected_model_version="syn-model-v1",
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type",),
                        kernel_handle=h_br,
                    )
                    r_br = self.runner.TwoArmRunner(
                        registration_id=reg_badrec,
                        level="gate0",
                        eval_root=eval_br,
                        outcomes_path=root / "out-br" / "outcomes.jsonl",
                        transcript_manifest_path=root / "out-br" / "manifest.json",
                        registration_repo_root=lb_repo_br,
                        registration_commit=lb_sha_br,
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=pf_br,
                        kernel_handle=h_br,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=500_000,
                        price_snapshot=_sample_prices(),
                        expected_model_version="syn-model-v1",
                        executor_fn=_exec_ok,
                        allow_resume=True,
                    )
                    calls_before = upstream.call_count
                    with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "attempt_nonce"):
                        r_br.run_all([spec_br])
                    self.assertEqual(h_br.managed_launches, 0)
                    self.assertEqual(upstream.call_count, calls_before)

                    # Negative 2: Ledger HAS a dispatch (begin + settle) AND instance directory deleted -> MUST REFUSE!
                    shutil.rmtree(inst_br0)
                    req_ctx = self.mp.PreForwardContext(
                        bound_context=self.mp.BoundDispatchContext(
                            budget_line="B-01",
                            registration_id=reg_badrec,
                            preimage=self.mp.ArmRunPreimage(
                                registration_id=reg_badrec,
                                cluster_id="c-br",
                                arm="No-Mem-Matched",
                                candidate_id=None,
                                run_index=0,
                                attempt_no=0,
                            ),
                            part="main",
                            attempt_no=0,
                            c_cap_usd_micros=500_000,
                        ),
                        reserve_u=1000,
                    )
                    dec = led_br.before_forward(req_ctx)
                    self.assertTrue(dec.allowed)
                    led_br.after_settle(
                        req_ctx,
                        dec.token,
                        settled_usd_micros=1000,
                        settled_by="usage",
                        terminal_reason="completed",
                    )
                    with self.assertRaisesRegex(
                        self.runner.PreDispatchCheckError, "missing or invalid kernel digest record"
                    ):
                        r_br.run_all([spec_br])
                    self.assertEqual(h_br.managed_launches, 0)
                    self.assertEqual(upstream.call_count, calls_before)
                finally:
                    rb.VerifiedKernelHandle.close(h_br)

    def test_r1_mandatory2_completed_arm_binding_verified_before_next_arm_dispatch(
        self,
    ) -> None:
        """Completed arms in outcomes.jsonl/transcript_manifest.json MUST have their ledger binding, dispatch presence, and on-disk kernel_attempt.json verified BEFORE launching any subsequent arm; loopback runs without kernel_handle are unaffected (plan2:LC-02a, plan2:P0-5, plan2:D-79)."""
        rb = self.run_eval._active_rsia_backend()
        root = self._make_owned_temp_base("rsia-r1-m2-")
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("unused\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        bin_v1, sha_v1 = self._write_verified_kernel_stub(root / "bins" / "rsia-m2", salt="r1-m2")
        subtask = self.runner.SubtaskSpec(
            subtask_id="s1",
            prompt="p1",
            answer_file=Path("ans.txt"),
            expected_answer_path=exp_ans,
        )
        upstream = _ScriptedUpstream([{"status": 200}] * 10)
        self.addCleanup(upstream.close)

        reg_id = "g0-r1m2-1"
        lb_repo, _, _ = _make_git_auth_repo(
            root / "lb-m2", registration_id=reg_id, limit_total=10_045_000, part_main=500_000
        )
        lb_led = root / "led-m2"
        lb_led.mkdir(mode=0o700)
        sdir = lb_led / "reports" / "gate0" / reg_id
        hcfg = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id=reg_id,
            authorization_seq=1,
            limit_total_usd_micros=10_045_000,
            part_limits_usd_micros={"main": 500_000, "pilot": 4_000_000, "smoke": 2_000_000, "canary": 4_000_000},
            dispatches_path=sdir / "dispatches.jsonl",
            inflight_log_path=sdir / "inflight.jsonl",
            ledger_root=lb_led,
        )
        eval_r = root / "eval-m2"
        out_p = root / "out-m2" / "outcomes.jsonl"
        man_p = root / "out-m2" / "manifest.json"
        spec_c1 = self.runner.ArmRunSpec(
            repo="repo-m2",
            cluster_id="c1",
            arm="No-Mem-Matched",
            run_index=0,
            repo_source=task_repo,
            base_commit=base_commit,
            subtasks=(subtask,),
        )
        spec_c2 = self.runner.ArmRunSpec(
            repo="repo-m2",
            cluster_id="c2",
            arm="No-Mem-Matched",
            run_index=0,
            repo_source=task_repo,
            base_commit=base_commit,
            subtasks=(subtask,),
        )

        def _exec_ok(ctx: Any) -> Any:
            self.assertEqual(_post_model_call(ctx.proxy_url, f"127.0.0.1:{upstream.port}"), 200)
            (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
            return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=10)

        with self._linux_exec_fd_seam(rb), mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", sha_v1):
            with self.dl.HardStopDispatchLedger.initialize_new(hcfg) as led:
                lb_sha = _commit_marker_for_ledger(lb_repo, self.dl, led)
                h1 = rb.verify_registered_kernel_binary_for_paid_entry(
                    rsia_binary=bin_v1, expected_binary_sha256=sha_v1
                )
                try:
                    pf1 = self.runner.make_loopback_test_proxy_factory(
                        model_endpoint=f"http://127.0.0.1:{upstream.port}/v1/messages",
                        network_allowlist=("127.0.0.1",),
                        prices=_sample_prices(),
                        profile_max_output_tokens=2000,
                        ledger=led,
                        repo_root=lb_repo,
                        expected_main_commit=lb_sha,
                        expected_model_version="syn-model-v1",
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type",),
                        kernel_handle=h1,
                    )
                    r1 = self.runner.TwoArmRunner(
                        registration_id=reg_id,
                        level="gate0",
                        eval_root=eval_r,
                        outcomes_path=out_p,
                        transcript_manifest_path=man_p,
                        registration_repo_root=lb_repo,
                        registration_commit=lb_sha,
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=pf1,
                        kernel_handle=h1,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=500_000,
                        price_snapshot=_sample_prices(),
                        expected_model_version="syn-model-v1",
                        executor_fn=_exec_ok,
                        on_arm_complete=lambda _row: False,
                        allow_resume=True,
                    )
                    s1 = r1.run_all([spec_c1, spec_c2])
                    self.assertEqual(len(s1["outcomes"]), 1)
                    c1_aid = s1["outcomes"][0]["arm_run_id"]
                    self.assertEqual(upstream.call_count, 1)
                finally:
                    rb.VerifiedKernelHandle.close(h1)

                c1_inst = eval_r / reg_id / "instances" / c1_aid
                c1_rec_path = c1_inst / rb.KERNEL_ATTEMPT_RECORD_NAME
                orig_rec_bytes = c1_rec_path.read_bytes()
                orig_out_bytes = out_p.read_bytes()
                orig_man_bytes = man_p.read_bytes()

                h2 = rb.verify_registered_kernel_binary_for_paid_entry(
                    rsia_binary=bin_v1, expected_binary_sha256=sha_v1
                )
                try:
                    pf2 = self.runner.make_loopback_test_proxy_factory(
                        model_endpoint=f"http://127.0.0.1:{upstream.port}/v1/messages",
                        network_allowlist=("127.0.0.1",),
                        prices=_sample_prices(),
                        profile_max_output_tokens=2000,
                        ledger=led,
                        repo_root=lb_repo,
                        expected_main_commit=lb_sha,
                        expected_model_version="syn-model-v1",
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type",),
                        kernel_handle=h2,
                    )

                    def _mk_r2() -> Any:
                        return self.runner.TwoArmRunner(
                            registration_id=reg_id,
                            level="gate0",
                            eval_root=eval_r,
                            outcomes_path=out_p,
                            transcript_manifest_path=man_p,
                            registration_repo_root=lb_repo,
                            registration_commit=lb_sha,
                            shared_host_config_dir=cfg_dir,
                            expected_hook_config_sha256=hook_sha,
                            proxy_factory=pf2,
                            kernel_handle=h2,
                            agent_token_source=agent_tok,
                            budget_line="B-01",
                            part="main",
                            c_cap_usd_micros=500_000,
                            price_snapshot=_sample_prices(),
                            expected_model_version="syn-model-v1",
                            executor_fn=_exec_ok,
                            allow_resume=True,
                        )

                    # Tamper 1: Delete completed c1's instance directory -> MUST REFUSE before c2 runs!
                    c1_inst_backup = root / "c1-inst-backup"
                    shutil.move(str(c1_inst), str(c1_inst_backup))
                    with self.assertRaisesRegex(
                        self.runner.PreDispatchCheckError, "missing or invalid kernel digest record"
                    ):
                        _mk_r2().run_all([spec_c1, spec_c2])
                    self.assertEqual(h2.managed_launches, 0)
                    self.assertEqual(upstream.call_count, 1)
                    shutil.move(str(c1_inst_backup), str(c1_inst))

                    # Tamper 2a: Tamper c1's kernel_attempt.json attempt_nonce -> MUST REFUSE before c2 runs!
                    rec_doc = json.loads(orig_rec_bytes.decode("utf-8"))
                    rec_bad_nonce = dict(rec_doc)
                    rec_bad_nonce["attempt_nonce"] = (
                        "1" * 64 if rec_doc["attempt_nonce"] != "1" * 64 else "2" * 64
                    )
                    c1_rec_path.write_text(json.dumps(rec_bad_nonce) + "\n", encoding="utf-8")
                    with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "attempt_nonce"):
                        _mk_r2().run_all([spec_c1, spec_c2])
                    self.assertEqual(h2.managed_launches, 0)
                    self.assertEqual(upstream.call_count, 1)

                    # Tamper 2b: Tamper c1's kernel_attempt.json kernel_binary_sha256 -> MUST REFUSE before c2 runs!
                    rec_bad_sha = dict(rec_doc)
                    rec_bad_sha["kernel_binary_sha256"] = (
                        "3" * 64 if sha_v1 != "3" * 64 else "4" * 64
                    )
                    c1_rec_path.write_text(json.dumps(rec_bad_sha) + "\n", encoding="utf-8")
                    with self.assertRaisesRegex(
                        self.runner.PreDispatchCheckError, "does not match current VerifiedKernelHandle"
                    ):
                        _mk_r2().run_all([spec_c1, spec_c2])
                    self.assertEqual(h2.managed_launches, 0)
                    self.assertEqual(upstream.call_count, 1)
                    c1_rec_path.write_bytes(orig_rec_bytes)

                    # Tamper 3: Replace c1 arm_run_id in outcomes.jsonl AND transcript_manifest.json
                    # with an arm_run_id not present in the dispatch ledger -> MUST REFUSE before c2 runs!
                    fake_aid = self.dl.derive_arm_run_id(
                        registration_id=reg_id,
                        cluster_id="c1",
                        arm="No-Mem-Matched",
                        candidate_id=None,
                        run_index=0,
                        attempt_no=2,
                    )
                    self.assertNotEqual(fake_aid, c1_aid)
                    out_p.write_text(
                        orig_out_bytes.decode("utf-8").replace(c1_aid, fake_aid), encoding="utf-8"
                    )
                    man_p.write_text(
                        orig_man_bytes.decode("utf-8").replace(c1_aid, fake_aid), encoding="utf-8"
                    )
                    with self.assertRaisesRegex(
                        self.runner.PreDispatchCheckError, "no matching kernel_attempt binding"
                    ):
                        _mk_r2().run_all([spec_c1, spec_c2])
                    self.assertEqual(h2.managed_launches, 0)
                    self.assertEqual(upstream.call_count, 1)

                    # Tamper 3b: Replace c1 arm_run_id ONLY in outcomes.jsonl (manifest authentic) -> MUST REFUSE!
                    man_p.write_bytes(orig_man_bytes)
                    with self.assertRaisesRegex(
                        self.runner.PreDispatchCheckError, "no matching kernel_attempt binding"
                    ):
                        _mk_r2().run_all([spec_c1, spec_c2])
                    self.assertEqual(h2.managed_launches, 0)
                    self.assertEqual(upstream.call_count, 1)

                    # Tamper 3c: Replace c1 arm_run_id ONLY in transcript_manifest.json (outcomes authentic) -> MUST REFUSE!
                    out_p.write_bytes(orig_out_bytes)
                    man_p.write_text(
                        orig_man_bytes.decode("utf-8").replace(c1_aid, fake_aid), encoding="utf-8"
                    )
                    with self.assertRaisesRegex(
                        self.runner.PreDispatchCheckError, "no matching kernel_attempt binding"
                    ):
                        _mk_r2().run_all([spec_c1, spec_c2])
                    self.assertEqual(h2.managed_launches, 0)
                    self.assertEqual(upstream.call_count, 1)

                    # Positive: Restore authentic c1 files -> resume runs c2 cleanly!
                    out_p.write_bytes(orig_out_bytes)
                    man_p.write_bytes(orig_man_bytes)
                    s2 = _mk_r2().run_all([spec_c1, spec_c2])
                    self.assertEqual(len(s2["outcomes"]), 2)
                    self.assertEqual([r["y"] for r in s2["outcomes"]], [1, 1])
                    self.assertEqual(h2.managed_launches, 1)
                    self.assertEqual(upstream.call_count, 2)
                finally:
                    rb.VerifiedKernelHandle.close(h2)

        # Control: Loopback run WITHOUT kernel_handle still resumes [c1, c2] unaffected!
        reg_no_h = "g0-r1m2-noh"
        lb_repo_nh, _, _ = _make_git_auth_repo(
            root / "lb-nh", registration_id=reg_no_h, limit_total=10_045_000, part_main=500_000
        )
        lb_led_nh = root / "led-nh"
        lb_led_nh.mkdir(mode=0o700)
        sdir_nh = lb_led_nh / "reports" / "gate0" / reg_no_h
        hcfg_nh = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id=reg_no_h,
            authorization_seq=1,
            limit_total_usd_micros=10_045_000,
            part_limits_usd_micros={"main": 500_000, "pilot": 4_000_000, "smoke": 2_000_000, "canary": 4_000_000},
            dispatches_path=sdir_nh / "dispatches.jsonl",
            inflight_log_path=sdir_nh / "inflight.jsonl",
            ledger_root=lb_led_nh,
        )
        with self.dl.HardStopDispatchLedger.initialize_new(hcfg_nh) as led_nh:
            lb_sha_nh = _commit_marker_for_ledger(lb_repo_nh, self.dl, led_nh)
            pf_nh = self.runner.make_loopback_test_proxy_factory(
                model_endpoint=f"http://127.0.0.1:{upstream.port}/v1/messages",
                network_allowlist=("127.0.0.1",),
                prices=_sample_prices(),
                profile_max_output_tokens=2000,
                ledger=led_nh,
                repo_root=lb_repo_nh,
                expected_main_commit=lb_sha_nh,
                expected_model_version="syn-model-v1",
                allowed_request_body_keys=("model", "max_tokens"),
                allowed_request_headers=("content-type",),
            )
            eval_nh = root / "eval-nh"
            out_nh = root / "out-nh" / "outcomes.jsonl"
            man_nh = root / "out-nh" / "manifest.json"
            r_nh1 = self.runner.TwoArmRunner(
                registration_id=reg_no_h,
                level="gate0",
                eval_root=eval_nh,
                outcomes_path=out_nh,
                transcript_manifest_path=man_nh,
                registration_repo_root=lb_repo_nh,
                registration_commit=lb_sha_nh,
                shared_host_config_dir=cfg_dir,
                expected_hook_config_sha256=hook_sha,
                proxy_factory=pf_nh,
                arm_loopback_port=1,
                agent_token_source=agent_tok,
                budget_line="B-01",
                part="main",
                c_cap_usd_micros=500_000,
                price_snapshot=_sample_prices(),
                expected_model_version="syn-model-v1",
                executor_fn=_exec_ok,
                on_arm_complete=lambda _row: False,
                allow_resume=True,
            )
            s_nh1 = r_nh1.run_all([spec_c1, spec_c2])
            self.assertEqual(len(s_nh1["outcomes"]), 1)
            r_nh2 = self.runner.TwoArmRunner(
                registration_id=reg_no_h,
                level="gate0",
                eval_root=eval_nh,
                outcomes_path=out_nh,
                transcript_manifest_path=man_nh,
                registration_repo_root=lb_repo_nh,
                registration_commit=lb_sha_nh,
                shared_host_config_dir=cfg_dir,
                expected_hook_config_sha256=hook_sha,
                proxy_factory=pf_nh,
                arm_loopback_port=1,
                agent_token_source=agent_tok,
                budget_line="B-01",
                part="main",
                c_cap_usd_micros=500_000,
                price_snapshot=_sample_prices(),
                expected_model_version="syn-model-v1",
                executor_fn=_exec_ok,
                allow_resume=True,
            )
            s_nh2 = r_nh2.run_all([spec_c1, spec_c2])
            self.assertEqual(len(s_nh2["outcomes"]), 2)

    def test_r1_polish_stage_lock_rename_rlock_precopy_and_two_mutation_killers(
        self,
    ) -> None:
        """Covers R1 polish: (1) lock-before-rename eliminates unlocked stage_dir race, (2) _ACTIVE_HANDLES_LOCK RLock prevents SIGTERM deadlock, (3) pre-copy stage_dir registration cleans up on SIGTERM mid-copy, (4a) run_eval.run_production_evaluation preflight signal wrapper killer, (4b) duplicate WAL kernel_attempt killer (plan2:LC-02a, plan2:P0-5)."""
        import signal

        rb = self.run_eval._active_rsia_backend()
        root = self._make_owned_temp_base("rsia-r1-pol-")
        good_bin, good_sha = self._write_verified_kernel_stub(root / "bins" / "rsia-pol", salt="r1-pol")
        iso_tmp = root / "iso-tmp"
        iso_tmp.mkdir(mode=0o700)

        # Polish 1: Lock-before-rename race killer -- invoking cleanup_stale_kernel_stage_dirs()
        # right BEFORE fcntl.flock is acquired MUST NOT delete the in-progress staging directory!
        real_flock = fcntl.flock
        cleanup_ran_before_lock = False
        pre_lock_removed: list[Path] = []

        def _racy_flock(fd: int, op: int) -> Any:
            nonlocal cleanup_ran_before_lock
            if not cleanup_ran_before_lock and (op & fcntl.LOCK_EX):
                cleanup_ran_before_lock = True
                # Verify no rsia-verified-kernel-* directory exists yet while unlocked!
                matching_pre = [
                    p for p in iso_tmp.iterdir() if p.name.startswith(rb.KERNEL_STAGE_DIR_PREFIX)
                ]
                self.assertEqual(
                    matching_pre,
                    [],
                    f"formal KERNEL_STAGE_DIR_PREFIX existed before flock was acquired: {matching_pre}",
                )
                pre_lock_removed.extend(rb.cleanup_stale_kernel_stage_dirs(parent_dir=iso_tmp))
            return real_flock(fd, op)

        with (
            self._linux_exec_fd_seam(rb),
            mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", good_sha),
            mock.patch.dict(os.environ, {"TMPDIR": str(iso_tmp)}),
            mock.patch.object(tempfile, "tempdir", str(iso_tmp)),
            mock.patch.object(rb.fcntl, "flock", side_effect=_racy_flock),
        ):
            h_race = rb.verify_registered_kernel_binary_for_paid_entry(
                rsia_binary=good_bin, expected_binary_sha256=good_sha
            )
            try:
                self.assertTrue(cleanup_ran_before_lock)
                self.assertEqual(pre_lock_removed, [])
                self.assertTrue(h_race.stage_dir.is_dir())
                self.assertTrue(h_race.stage_dir.name.startswith(rb.KERNEL_STAGE_DIR_PREFIX))
                self.assertEqual(rb.cleanup_stale_kernel_stage_dirs(parent_dir=iso_tmp), [])
            finally:
                rb.VerifiedKernelHandle.close(h_race)

        # Polish 2: _ACTIVE_HANDLES_LOCK must be an RLock (zero deadlock when SIGTERM fires while held!)
        self.assertIsInstance(rb._ACTIVE_HANDLES_LOCK, type(threading.RLock()))
        rlock_child_code = """
import json, os, signal, sys, tempfile
from pathlib import Path
cfg = json.loads(sys.argv[1])
sys.path.insert(0, cfg["repo_root"])
from eval.memmin import rsia_backend as rb
sd = Path(tempfile.mkdtemp(prefix=rb.KERNEL_STAGE_DIR_PREFIX, dir=cfg["iso_tmp"]))
pr = rb._ActivePreflightResource(stage_dir=sd)
with rb.install_kernel_handle_signal_cleanup():
    with rb._ACTIVE_HANDLES_LOCK:
        rb._ACTIVE_PREFLIGHT_RESOURCES.add(pr)
        os.kill(os.getpid(), signal.SIGTERM)
"""
        rlock_tmp = root / "rlock-tmp"
        rlock_tmp.mkdir(mode=0o700)
        proc_rl = subprocess.run(
            [
                sys.executable,
                "-B",
                "-c",
                rlock_child_code,
                json.dumps({"repo_root": str(ROOT), "iso_tmp": str(rlock_tmp)}),
            ],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        self.assertEqual(proc_rl.returncode, 128 + int(signal.SIGTERM), proc_rl.stderr)
        self.assertEqual(list(rlock_tmp.iterdir()), [])

        # Polish 3: Staging directory registered BEFORE binary copy -> SIGTERM mid-copy deletes it!
        precopy_tmp = root / "precopy-tmp"
        precopy_tmp.mkdir(mode=0o700)
        precopy_child_code = """
import ctypes, fcntl, json, os, signal, subprocess, sys, tempfile
from pathlib import Path
from unittest import mock
cfg = json.loads(sys.argv[1])
sys.path.insert(0, cfg["repo_root"])
from eval.memmin import rsia_backend as rb
rb.REGISTERED_KERNEL_BINARY_SHA256 = cfg["sha"]
real_read = os.read
fired = False
def _sigterm_on_first_copy_read(fd, n):
    global fired
    if not fired and n == rb._COPY_CHUNK_BYTES:
        fired = True
        os.kill(os.getpid(), signal.SIGTERM)
    return real_read(fd, n)
with (
    mock.patch.object(sys, "platform", "linux"),
    mock.patch.object(tempfile, "tempdir", cfg["iso_tmp"]),
    mock.patch.object(rb.os, "read", side_effect=_sigterm_on_first_copy_read),
):
    with rb.install_kernel_handle_signal_cleanup():
        rb.verify_registered_kernel_binary_for_paid_entry(
            rsia_binary=Path(cfg["bin"]),
            expected_binary_sha256=cfg["sha"],
        )
"""
        proc_pc = subprocess.run(
            [
                sys.executable,
                "-B",
                "-c",
                precopy_child_code,
                json.dumps(
                    {
                        "repo_root": str(ROOT),
                        "iso_tmp": str(precopy_tmp),
                        "bin": str(good_bin),
                        "sha": good_sha,
                    }
                ),
            ],
            env={**os.environ, "TMPDIR": str(precopy_tmp)},
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )
        self.assertEqual(proc_pc.returncode, 128 + int(signal.SIGTERM), proc_pc.stderr)
        self.assertEqual(
            list(precopy_tmp.iterdir()),
            [],
            f"mid-copy SIGTERM left staging directory behind: {list(precopy_tmp.iterdir())}",
        )

        # Polish 4a: Killer for moving install_kernel_handle_signal_cleanup() below preflight in run_eval.py!
        # Calls run_eval.run_production_evaluation on a non-loopback endpoint and verifies SIGTERM handler
        # is ALREADY active during verify_registered_kernel_binary_for_paid_entry AND cleans up + chains!
        outer_sig_seen: list[int] = []
        preflight_saw_cleanup_handler = False
        preflight_sd = root / "re-preflight-sd"
        preflight_sd.mkdir(mode=0o700)

        def _outer_sig_handler(signum: int, _frame: Any) -> None:
            outer_sig_seen.append(int(signum))
            raise RuntimeError("outer_chained_from_run_eval_preflight")

        def _fake_preflight_in_run_eval(**_kw: Any) -> Any:
            nonlocal preflight_saw_cleanup_handler
            cur_h = signal.getsignal(signal.SIGTERM)
            preflight_saw_cleanup_handler = (
                cur_h is not _outer_sig_handler and callable(cur_h)
            )
            pr = rb._ActivePreflightResource(stage_dir=preflight_sd)
            with rb._ACTIVE_HANDLES_LOCK:
                rb._ACTIVE_PREFLIGHT_RESOURCES.add(pr)
            os.kill(os.getpid(), signal.SIGTERM)
            raise AssertionError("unreachable after SIGTERM")

        prev_term = signal.getsignal(signal.SIGTERM)
        try:
            signal.signal(signal.SIGTERM, _outer_sig_handler)
            with (
                mock.patch.object(
                    rb,
                    "verify_registered_kernel_binary_for_paid_entry",
                    side_effect=_fake_preflight_in_run_eval,
                ),
                self.assertRaisesRegex(RuntimeError, "outer_chained_from_run_eval_preflight"),
            ):
                self.run_eval.run_production_evaluation(
                    ledger=object(),
                    repo_root=root,
                    authorization_file=root / "auth.json",
                    model_endpoint="https://api.example.invalid/v1/messages",
                    network_allowlist=("api.example.invalid",),
                    prices=_sample_prices(),
                    profile_max_output_tokens=2000,
                    expected_model_version="syn-model-v1",
                    allowed_request_body_keys=("model", "max_tokens"),
                    allowed_request_headers=("content-type",),
                    registration_id="g0-re-sigkill-check",
                    level="gate0",
                    eval_root=self.run_eval.FIXED_EVAL_ROOT,
                    outcomes_path=root / "out-re" / "outcomes.jsonl",
                    transcript_manifest_path=root / "out-re" / "manifest.json",
                    registration_commit="a" * 40,
                    shared_host_config_dir=root,
                    expected_hook_config_sha256="b" * 64,
                    agent_token_source=root / "tok",
                    budget_line="B-01",
                    part="pilot",
                    c_cap_usd_micros=500_000,
                    plan=[],
                    bwrap_executor_argv=("/usr/bin/true",),
                    rsia_binary=good_bin,
                    rsia_binary_sha256=good_sha,
                )
        finally:
            signal.signal(signal.SIGTERM, prev_term)
        self.assertTrue(
            preflight_saw_cleanup_handler,
            "run_eval.run_production_evaluation did not install signal cleanup BEFORE paid preflight",
        )
        self.assertEqual(outer_sig_seen, [int(signal.SIGTERM)])
        self.assertFalse(preflight_sd.exists(), "preflight stage_dir was not cleaned on SIGTERM")

        # Polish 4b: Duplicate op="kernel_attempt" WAL line in inflight.jsonl MUST fail recover()!
        dup_led_root = root / "dup-ka-led"
        dup_led_root.mkdir(mode=0o700)
        dup_sdir = dup_led_root / "reports" / "gate0" / "g0-dup-ka"
        dup_hcfg = self.dl.HardStopConfig(
            budget_line="B-01",
            registration_id="g0-dup-ka",
            authorization_seq=1,
            limit_total_usd_micros=10_045_000,
            part_limits_usd_micros={"main": 500_000, "pilot": 4_000_000, "smoke": 2_000_000, "canary": 4_000_000},
            dispatches_path=dup_sdir / "dispatches.jsonl",
            inflight_log_path=dup_sdir / "inflight.jsonl",
            ledger_root=dup_led_root,
        )
        dup_aid = self.dl.derive_arm_run_id(
            registration_id="g0-dup-ka",
            cluster_id="c-dup",
            arm="No-Mem-Matched",
            candidate_id=None,
            run_index=0,
            attempt_no=0,
        )
        with self.dl.HardStopDispatchLedger.initialize_new(dup_hcfg) as dled:
            b1 = dled.record_kernel_attempt(arm_run_id=dup_aid, kernel_binary_sha256=good_sha)
            with self.assertRaises(self.dl.LedgerStateError):
                dled.record_kernel_attempt(arm_run_id=dup_aid, kernel_binary_sha256=good_sha)
        # Append a duplicate WAL kernel_attempt line for the exact same arm_run_id directly into inflight.jsonl.
        with dup_hcfg.inflight_log_path.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps(
                    {
                        "op": "kernel_attempt",
                        "budget_line": "B-01",
                        "authorization_seq": 1,
                        "ledger_instance_id": b1["ledger_instance_id"],
                        "arm_run_id": dup_aid,
                        "kernel_binary_sha256": good_sha,
                        "attempt_nonce": "9" * 64,
                    },
                    sort_keys=True,
                )
                + "\n"
            )
        with self.dl.HardStopDispatchLedger(dup_hcfg) as dled2:
            with self.assertRaisesRegex(self.dl.LedgerDamagedError, "duplicate WAL kernel_attempt"):
                dled2.recover()

    def test_r2_zero_dispatch_completed_arm_and_exposure_outcome_skip_guards(
        self,
    ) -> None:
        """Zero-request completed arm resumes cleanly when cost and all token fields are 0 and binding/record match; non-zero spend/tokens with zero dispatches refuse before next arm; zero-dispatch attempts with exposure or outcome rows cannot skip when record/dir missing (plan2:LC-02a, plan2:P0-5, plan2:D-79)."""
        rb = self.run_eval._active_rsia_backend()
        root = self._make_owned_temp_base("rsia-r2-zdisp-")
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("unused\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        bin_v1, sha_v1 = self._write_verified_kernel_stub(root / "bins" / "rsia-r2", salt="r2-zdisp")
        subtask = self.runner.SubtaskSpec(
            subtask_id="s1",
            prompt="p1",
            answer_file=Path("ans.txt"),
            expected_answer_path=exp_ans,
        )
        upstream = _ScriptedUpstream([{"status": 200}] * 10)
        self.addCleanup(upstream.close)

        spec_c1 = self.runner.ArmRunSpec(
            repo="repo-r2",
            cluster_id="c1",
            arm="No-Mem-Matched",
            run_index=0,
            repo_source=task_repo,
            base_commit=base_commit,
            subtasks=(subtask,),
        )
        spec_c2 = self.runner.ArmRunSpec(
            repo="repo-r2",
            cluster_id="c2",
            arm="No-Mem-Matched",
            run_index=0,
            repo_source=task_repo,
            base_commit=base_commit,
            subtasks=(subtask,),
        )

        def _exec_zero_calls(_ctx: Any) -> Any:
            # Executor returns cleanly without making any model request -> y=0, invalid_reason="", 0 dispatches.
            return self.runner.ExecutorSessionResult(transcript="no answer\n", elapsed_ms=10)

        def _exec_ok(ctx: Any) -> Any:
            self.assertEqual(_post_model_call(ctx.proxy_url, f"127.0.0.1:{upstream.port}"), 200)
            (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
            return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=10)

        with self._linux_exec_fd_seam(rb), mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", sha_v1):
            # --- Case 1 & 2 & 4b: Zero-request completed c1 -> resume runs c2; tamper spend/tokens or delete dir -> REFUSE ---
            reg_id = "g0-r2-zero-req"
            lb_repo, _, _ = _make_git_auth_repo(
                root / "lb-zreq", registration_id=reg_id, limit_total=10_045_000, part_main=500_000
            )
            lb_led = root / "led-zreq"
            lb_led.mkdir(mode=0o700)
            sdir = lb_led / "reports" / "gate0" / reg_id
            hcfg = self.dl.HardStopConfig(
                budget_line="B-01",
                registration_id=reg_id,
                authorization_seq=1,
                limit_total_usd_micros=10_045_000,
                part_limits_usd_micros={"main": 500_000, "pilot": 4_000_000, "smoke": 2_000_000, "canary": 4_000_000},
                dispatches_path=sdir / "dispatches.jsonl",
                inflight_log_path=sdir / "inflight.jsonl",
                ledger_root=lb_led,
            )
            eval_r = root / "eval-zreq"
            out_p = root / "out-zreq" / "outcomes.jsonl"
            man_p = root / "out-zreq" / "manifest.json"
            with self.dl.HardStopDispatchLedger.initialize_new(hcfg) as led:
                lb_sha = _commit_marker_for_ledger(lb_repo, self.dl, led)
                h1 = rb.verify_registered_kernel_binary_for_paid_entry(
                    rsia_binary=bin_v1, expected_binary_sha256=sha_v1
                )
                try:
                    pf1 = self.runner.make_loopback_test_proxy_factory(
                        model_endpoint=f"http://127.0.0.1:{upstream.port}/v1/messages",
                        network_allowlist=("127.0.0.1",),
                        prices=_sample_prices(),
                        profile_max_output_tokens=2000,
                        ledger=led,
                        repo_root=lb_repo,
                        expected_main_commit=lb_sha,
                        expected_model_version="syn-model-v1",
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type",),
                        kernel_handle=h1,
                    )
                    r1 = self.runner.TwoArmRunner(
                        registration_id=reg_id,
                        level="gate0",
                        eval_root=eval_r,
                        outcomes_path=out_p,
                        transcript_manifest_path=man_p,
                        registration_repo_root=lb_repo,
                        registration_commit=lb_sha,
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=pf1,
                        kernel_handle=h1,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=500_000,
                        price_snapshot=_sample_prices(),
                        expected_model_version="syn-model-v1",
                        executor_fn=_exec_zero_calls,
                        on_arm_complete=lambda _row: False,
                        allow_resume=True,
                    )
                    s1 = r1.run_all([spec_c1, spec_c2])
                    self.assertEqual(len(s1["outcomes"]), 1)
                    row_c1 = s1["outcomes"][0]
                    c1_aid = row_c1["arm_run_id"]
                    self.assertEqual(row_c1["y"], 0)
                    self.assertEqual(row_c1["invalid_reason"], "")
                    self.assertEqual(row_c1["cost_usd_micros"], 0)
                    self.assertEqual(row_c1["input_tokens"], 0)
                    self.assertEqual(row_c1["output_tokens"], 0)
                    self.assertEqual(upstream.call_count, 0)
                    self.assertNotIn(c1_aid, pf1.recorded_arm_run_ids())
                finally:
                    rb.VerifiedKernelHandle.close(h1)

                orig_out_text = out_p.read_text(encoding="utf-8")
                orig_man_text = man_p.read_text(encoding="utf-8")
                c1_inst = eval_r / reg_id / "instances" / c1_aid

                h2 = rb.verify_registered_kernel_binary_for_paid_entry(
                    rsia_binary=bin_v1, expected_binary_sha256=sha_v1
                )
                try:
                    pf2 = self.runner.make_loopback_test_proxy_factory(
                        model_endpoint=f"http://127.0.0.1:{upstream.port}/v1/messages",
                        network_allowlist=("127.0.0.1",),
                        prices=_sample_prices(),
                        profile_max_output_tokens=2000,
                        ledger=led,
                        repo_root=lb_repo,
                        expected_main_commit=lb_sha,
                        expected_model_version="syn-model-v1",
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type",),
                        kernel_handle=h2,
                    )

                    def _mk_r2() -> Any:
                        return self.runner.TwoArmRunner(
                            registration_id=reg_id,
                            level="gate0",
                            eval_root=eval_r,
                            outcomes_path=out_p,
                            transcript_manifest_path=man_p,
                            registration_repo_root=lb_repo,
                            registration_commit=lb_sha,
                            shared_host_config_dir=cfg_dir,
                            expected_hook_config_sha256=hook_sha,
                            proxy_factory=pf2,
                            kernel_handle=h2,
                            agent_token_source=agent_tok,
                            budget_line="B-01",
                            part="main",
                            c_cap_usd_micros=500_000,
                            price_snapshot=_sample_prices(),
                            expected_model_version="syn-model-v1",
                            executor_fn=_exec_ok,
                            allow_resume=True,
                        )

                    # Test 2: Zero dispatches in ledger, but outcome row has non-zero cost or token field -> MUST REFUSE BEFORE c2!
                    base_row = json.loads(orig_out_text.strip())
                    for field_label, patch in (
                        ("cost_usd_micros", {"cost_usd_micros": 100}),
                        ("input_tokens", {"input_tokens": 12}),
                        ("output_tokens", {"output_tokens": 5}),
                        ("usage_by_category", {"usage_by_category": {"cache_read_tokens": 3}}),
                        ("usage_incomplete_requests", {"usage_incomplete_requests": 1}),
                    ):
                        tampered = dict(base_row)
                        tampered.update(patch)
                        out_p.write_text(json.dumps(tampered) + "\n", encoding="utf-8")
                        man_p.write_text(orig_man_text, encoding="utf-8")
                        with self.assertRaisesRegex(
                            self.runner.PreDispatchCheckError,
                            "zero dispatches.*non-zero spend or token counters",
                            msg=f"expected refusal when {field_label} is non-zero with 0 dispatches",
                        ):
                            _mk_r2().run_all([spec_c1, spec_c2])
                        self.assertEqual(h2.managed_launches, 0)
                        self.assertEqual(upstream.call_count, 0)
                        # Also test with manifest.json deleted (Site 1: _recover_missing_manifest_entries)!
                        man_p.unlink()
                        with self.assertRaisesRegex(
                            self.runner.PreDispatchCheckError,
                            "zero dispatches.*non-zero spend or token counters",
                            msg=f"expected manifest-recovery refusal when {field_label} is non-zero with 0 dispatches",
                        ):
                            _mk_r2().run_all([spec_c1, spec_c2])
                        self.assertFalse(man_p.exists())
                        self.assertEqual(h2.managed_launches, 0)
                        self.assertEqual(upstream.call_count, 0)

                    # Restore authentic zero-cost/zero-token outcomes.jsonl & manifest.json.
                    out_p.write_text(orig_out_text, encoding="utf-8")
                    man_p.write_text(orig_man_text, encoding="utf-8")

                    # Test 4b: Zero dispatches, BUT outcome row exists AND instance directory deleted -> MUST REFUSE (cannot skip!)
                    c1_bak = root / "c1-zreq-bak"
                    shutil.move(str(c1_inst), str(c1_bak))
                    with self.assertRaisesRegex(
                        self.runner.PreDispatchCheckError, "missing or invalid kernel digest record"
                    ):
                        _mk_r2().run_all([spec_c1, spec_c2])
                    self.assertEqual(h2.managed_launches, 0)
                    self.assertEqual(upstream.call_count, 0)
                    # Same check with manifest.json deleted (Site 1 must ALSO refuse missing dir on zero-dispatch outcome row!)
                    man_p.unlink()
                    with self.assertRaisesRegex(
                        self.runner.PreDispatchCheckError, "missing or invalid kernel digest record"
                    ):
                        _mk_r2().run_all([spec_c1, spec_c2])
                    self.assertFalse(man_p.exists())
                    self.assertEqual(h2.managed_launches, 0)
                    self.assertEqual(upstream.call_count, 0)
                    shutil.move(str(c1_bak), str(c1_inst))

                    # Test 1: Authentic zero-request completed c1 (with manifest deleted -> recovers cleanly!) resumes and completes c2!
                    s2 = _mk_r2().run_all([spec_c1, spec_c2])
                    self.assertEqual(len(s2["outcomes"]), 2)
                    self.assertEqual([r["y"] for r in s2["outcomes"]], [0, 1])
                    self.assertEqual(h2.managed_launches, 1)
                    self.assertEqual(upstream.call_count, 1)
                    self.assertTrue(man_p.is_file())
                    # Test 1b: Re-running resume with BOTH c1 (zero-dispatch) and c2 (dispatched, cost>0) intact
                    # succeeds cleanly (0 extra launches/calls), exercising BOTH branches of the has_dispatch distinction!
                    s3 = _mk_r2().run_all([spec_c1, spec_c2])
                    self.assertEqual(len(s3["outcomes"]), 2)
                    self.assertEqual(h2.managed_launches, 1)
                    self.assertEqual(upstream.call_count, 1)
                finally:
                    rb.VerifiedKernelHandle.close(h2)

            # --- Test 4a: Zero dispatches in ledger, BUT exposure ledger row exists for attempt 0 + missing record/dir -> MUST REFUSE (cannot skip!) ---
            reg_exp = "g0-r2-exp-skip"
            lb_repo_e, _, _ = _make_git_auth_repo(
                root / "lb-exp", registration_id=reg_exp, limit_total=10_045_000, part_main=500_000
            )
            lb_led_e = root / "led-exp"
            lb_led_e.mkdir(mode=0o700)
            sdir_e = lb_led_e / "reports" / "gate0" / reg_exp
            hcfg_e = self.dl.HardStopConfig(
                budget_line="B-01",
                registration_id=reg_exp,
                authorization_seq=1,
                limit_total_usd_micros=10_045_000,
                part_limits_usd_micros={"main": 500_000, "pilot": 4_000_000, "smoke": 2_000_000, "canary": 4_000_000},
                dispatches_path=sdir_e / "dispatches.jsonl",
                inflight_log_path=sdir_e / "inflight.jsonl",
                ledger_root=lb_led_e,
            )
            exp_ledger_p = root / "exposure-exp.jsonl"
            exp_ledger = self.runner.ExposureLedger(exp_ledger_p)
            spec_e = self.runner.ArmRunSpec(
                repo="repo-r2",
                cluster_id="c-exp",
                arm="No-Mem-Matched",
                run_index=0,
                repo_source=task_repo,
                base_commit=base_commit,
                subtasks=(subtask,),
            )
            aid_e0 = self.dl.derive_arm_run_id(
                registration_id=reg_exp,
                cluster_id="c-exp",
                arm="No-Mem-Matched",
                candidate_id=None,
                run_index=0,
                attempt_no=0,
            )
            with self.dl.HardStopDispatchLedger.initialize_new(hcfg_e) as led_e:
                lb_sha_e = _commit_marker_for_ledger(lb_repo_e, self.dl, led_e)
                led_e.record_kernel_attempt(arm_run_id=aid_e0, kernel_binary_sha256=sha_v1)
                # Write exposure row for aid_e0, zero dispatches in ledger, NO instances/<aid_e0> on disk!
                exp_ledger.record_before_launch(
                    cluster_id="c-exp",
                    registration_id=reg_exp,
                    level="gate0",
                    arm="No-Mem-Matched",
                    candidate_id=None,
                    run_index=0,
                    arm_run_id=aid_e0,
                )
                h_e = rb.verify_registered_kernel_binary_for_paid_entry(
                    rsia_binary=bin_v1, expected_binary_sha256=sha_v1
                )
                try:
                    pf_e = self.runner.make_loopback_test_proxy_factory(
                        model_endpoint=f"http://127.0.0.1:{upstream.port}/v1/messages",
                        network_allowlist=("127.0.0.1",),
                        prices=_sample_prices(),
                        profile_max_output_tokens=2000,
                        ledger=led_e,
                        repo_root=lb_repo_e,
                        expected_main_commit=lb_sha_e,
                        expected_model_version="syn-model-v1",
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type",),
                        kernel_handle=h_e,
                    )
                    r_e = self.runner.TwoArmRunner(
                        registration_id=reg_exp,
                        level="gate0",
                        eval_root=root / "eval-exp",
                        outcomes_path=root / "out-exp" / "outcomes.jsonl",
                        transcript_manifest_path=root / "out-exp" / "manifest.json",
                        registration_repo_root=lb_repo_e,
                        registration_commit=lb_sha_e,
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=pf_e,
                        kernel_handle=h_e,
                        exposure_ledger_path=exp_ledger_p,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=500_000,
                        price_snapshot=_sample_prices(),
                        expected_model_version="syn-model-v1",
                        executor_fn=_exec_ok,
                        allow_resume=True,
                    )
                    calls_before_e = upstream.call_count
                    with self.assertRaisesRegex(
                        self.runner.PreDispatchCheckError, "missing or invalid kernel digest record"
                    ):
                        r_e.run_all([spec_e])
                    self.assertEqual(h_e.managed_launches, 0)
                    self.assertEqual(upstream.call_count, calls_before_e)
                finally:
                    rb.VerifiedKernelHandle.close(h_e)

            # --- Test 4c: Direct check on _verify_prior_used_attempt_kernel_digest when aid is in existing_outcome_aids (0 dispatches, 0 exposure, missing dir) -> MUST REFUSE! ---
            reg_out = "g0-r2-out-skip"
            lb_repo_o, _, _ = _make_git_auth_repo(
                root / "lb-out", registration_id=reg_out, limit_total=10_045_000, part_main=500_000
            )
            lb_led_o = root / "led-out"
            lb_led_o.mkdir(mode=0o700)
            sdir_o = lb_led_o / "reports" / "gate0" / reg_out
            hcfg_o = self.dl.HardStopConfig(
                budget_line="B-01",
                registration_id=reg_out,
                authorization_seq=1,
                limit_total_usd_micros=10_045_000,
                part_limits_usd_micros={"main": 500_000, "pilot": 4_000_000, "smoke": 2_000_000, "canary": 4_000_000},
                dispatches_path=sdir_o / "dispatches.jsonl",
                inflight_log_path=sdir_o / "inflight.jsonl",
                ledger_root=lb_led_o,
            )
            aid_o0 = self.dl.derive_arm_run_id(
                registration_id=reg_out,
                cluster_id="c-out",
                arm="No-Mem-Matched",
                candidate_id=None,
                run_index=0,
                attempt_no=0,
            )
            with self.dl.HardStopDispatchLedger.initialize_new(hcfg_o) as led_o:
                lb_sha_o = _commit_marker_for_ledger(lb_repo_o, self.dl, led_o)
                led_o.record_kernel_attempt(arm_run_id=aid_o0, kernel_binary_sha256=sha_v1)
                h_o = rb.verify_registered_kernel_binary_for_paid_entry(
                    rsia_binary=bin_v1, expected_binary_sha256=sha_v1
                )
                try:
                    pf_o = self.runner.make_loopback_test_proxy_factory(
                        model_endpoint=f"http://127.0.0.1:{upstream.port}/v1/messages",
                        network_allowlist=("127.0.0.1",),
                        prices=_sample_prices(),
                        profile_max_output_tokens=2000,
                        ledger=led_o,
                        repo_root=lb_repo_o,
                        expected_main_commit=lb_sha_o,
                        expected_model_version="syn-model-v1",
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type",),
                        kernel_handle=h_o,
                    )
                    r_o = self.runner.TwoArmRunner(
                        registration_id=reg_out,
                        level="gate0",
                        eval_root=root / "eval-out",
                        outcomes_path=root / "out-out" / "outcomes.jsonl",
                        transcript_manifest_path=root / "out-out" / "manifest.json",
                        registration_repo_root=lb_repo_o,
                        registration_commit=lb_sha_o,
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=pf_o,
                        kernel_handle=h_o,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=500_000,
                        price_snapshot=_sample_prices(),
                        expected_model_version="syn-model-v1",
                        executor_fn=_exec_ok,
                        allow_resume=True,
                    )
                    with self.assertRaisesRegex(
                        self.runner.PreDispatchCheckError, "missing or invalid kernel digest record"
                    ):
                        r_o._verify_prior_used_attempt_kernel_digest(
                            aid=aid_o0,
                            instances_parent=root / "eval-out" / reg_out / "instances",
                            expected_ksha=sha_v1,
                            has_dispatch=False,
                            has_exposure_or_outcome=True,
                        )
                finally:
                    rb.VerifiedKernelHandle.close(h_o)

    def test_r3_exhausted_enospc_missing_record_and_related_dispatched_attempt_resume(
        self,
    ) -> None:
        """Exhausted zero-dispatch infra_failure row with backend_pid=None and no exposure resumes cleanly when kernel_attempt.json never committed (ENOSPC x3 -> 4th run writes exhausted row -> 5th run completes c2), while non-null backend_pid, exposure row, or tampered present record refuse; exhausted row whose earlier attempt dispatched and last attempt had zero dispatches also resumes cleanly via related_aids (plan2:LC-02a, plan2:P0-5, plan2:D-79)."""
        import errno

        rb = self.run_eval._active_rsia_backend()
        root = self._make_owned_temp_base("rsia-r3-exhaust-")
        task_repo, base_commit = _make_task_repo(root)
        cfg_dir, hook_sha = _make_host_config_dir(root, self.sb)
        agent_tok = root / "agent.tok"
        agent_tok.write_text("unused\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        exp_ans = root / "expected" / "ans.txt"
        exp_ans.parent.mkdir()
        exp_ans.write_text("ok\n", encoding="utf-8")

        bin_v1, sha_v1 = self._write_verified_kernel_stub(root / "bins" / "rsia-r3", salt="r3-exhaust")
        subtask = self.runner.SubtaskSpec(
            subtask_id="s1",
            prompt="p1",
            answer_file=Path("ans.txt"),
            expected_answer_path=exp_ans,
        )
        upstream = _ScriptedUpstream([{"status": 200}] * 10)
        self.addCleanup(upstream.close)

        spec_c1 = self.runner.ArmRunSpec(
            repo="repo-r3",
            cluster_id="c1",
            arm="No-Mem-Matched",
            run_index=0,
            repo_source=task_repo,
            base_commit=base_commit,
            subtasks=(subtask,),
        )
        spec_c2 = self.runner.ArmRunSpec(
            repo="repo-r3",
            cluster_id="c2",
            arm="No-Mem-Matched",
            run_index=0,
            repo_source=task_repo,
            base_commit=base_commit,
            subtasks=(subtask,),
        )

        def _exec_ok(ctx: Any) -> Any:
            self.assertEqual(_post_model_call(ctx.proxy_url, f"127.0.0.1:{upstream.port}"), 200)
            (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\n", encoding="utf-8")
            return self.runner.ExecutorSessionResult(transcript="ANSWER: ok\n", elapsed_ms=10)

        with self._linux_exec_fd_seam(rb), mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", sha_v1):
            # --- Test 1: ENOSPC x3 while writing kernel_attempt.json -> 4th run writes exhausted row -> 5th run completes c2 ---
            reg_1 = "g0-r3-enospc3"
            lb_repo_1, _, _ = _make_git_auth_repo(
                root / "lb-enospc3", registration_id=reg_1, limit_total=10_045_000, part_main=500_000
            )
            lb_led_1 = root / "led-enospc3"
            lb_led_1.mkdir(mode=0o700)
            sdir_1 = lb_led_1 / "reports" / "gate0" / reg_1
            hcfg_1 = self.dl.HardStopConfig(
                budget_line="B-01",
                registration_id=reg_1,
                authorization_seq=1,
                limit_total_usd_micros=10_045_000,
                part_limits_usd_micros={"main": 500_000, "pilot": 4_000_000, "smoke": 2_000_000, "canary": 4_000_000},
                dispatches_path=sdir_1 / "dispatches.jsonl",
                inflight_log_path=sdir_1 / "inflight.jsonl",
                ledger_root=lb_led_1,
            )
            eval_r1 = root / "eval-enospc3"
            out_p1 = root / "out-enospc3" / "outcomes.jsonl"
            man_p1 = root / "out-enospc3" / "manifest.json"
            exp_p1 = root / "exp-enospc3.jsonl"

            real_persist_rec = rb.persist_kernel_attempt_record

            def _enospc_persist_rec(*args: Any, **kwargs: Any) -> Any:
                def _enospc_write(_fd: int, _data: Any) -> int:
                    raise OSError(errno.ENOSPC, "No space left on device")

                with mock.patch.object(rb.os, "write", side_effect=_enospc_write):
                    return real_persist_rec(*args, **kwargs)

            with self.dl.HardStopDispatchLedger.initialize_new(hcfg_1) as led_1:
                lb_sha_1 = _commit_marker_for_ledger(lb_repo_1, self.dl, led_1)

                def _run_attempt_session(*, on_arm_complete: Any = None, exposure_path: Path | None = None) -> tuple[Any, int]:
                    h = rb.verify_registered_kernel_binary_for_paid_entry(
                        rsia_binary=bin_v1, expected_binary_sha256=sha_v1
                    )
                    try:
                        pf = self.runner.make_loopback_test_proxy_factory(
                            model_endpoint=f"http://127.0.0.1:{upstream.port}/v1/messages",
                            network_allowlist=("127.0.0.1",),
                            prices=_sample_prices(),
                            profile_max_output_tokens=2000,
                            ledger=led_1,
                            repo_root=lb_repo_1,
                            expected_main_commit=lb_sha_1,
                            expected_model_version="syn-model-v1",
                            allowed_request_body_keys=("model", "max_tokens"),
                            allowed_request_headers=("content-type",),
                            kernel_handle=h,
                        )
                        r = self.runner.TwoArmRunner(
                            registration_id=reg_1,
                            level="gate0",
                            eval_root=eval_r1,
                            outcomes_path=out_p1,
                            transcript_manifest_path=man_p1,
                            registration_repo_root=lb_repo_1,
                            registration_commit=lb_sha_1,
                            shared_host_config_dir=cfg_dir,
                            expected_hook_config_sha256=hook_sha,
                            proxy_factory=pf,
                            kernel_handle=h,
                            exposure_ledger_path=exposure_path,
                            agent_token_source=agent_tok,
                            budget_line="B-01",
                            part="main",
                            c_cap_usd_micros=500_000,
                            price_snapshot=_sample_prices(),
                            expected_model_version="syn-model-v1",
                            executor_fn=_exec_ok,
                            on_arm_complete=on_arm_complete,
                            allow_resume=True,
                        )
                        summary = r.run_all([spec_c1, spec_c2])
                        return summary, h.managed_launches
                    finally:
                        rb.VerifiedKernelHandle.close(h)

                # Runs 1, 2, 3: ledger binding written, persist_kernel_attempt_record hits ENOSPC (attempts 0, 1, 2).
                for _i in range(3):
                    with mock.patch.object(
                        rb, "persist_kernel_attempt_record", side_effect=_enospc_persist_rec
                    ):
                        with self.assertRaisesRegex(
                            self.runner.PreDispatchCheckError, "No space left on device"
                        ):
                            _run_attempt_session(exposure_path=exp_p1)
                self.assertEqual(upstream.call_count, 0)
                self.assertFalse(out_p1.exists())
                for att in range(3):
                    aid_att = self.dl.derive_arm_run_id(
                        registration_id=reg_1,
                        cluster_id="c1",
                        arm="No-Mem-Matched",
                        candidate_id=None,
                        run_index=0,
                        attempt_no=att,
                    )
                    self.assertIsNotNone(led_1.kernel_attempt_binding(aid_att))
                    self.assertFalse(
                        (eval_r1 / reg_1 / "instances" / aid_att / rb.KERNEL_ATTEMPT_RECORD_NAME).exists()
                    )

                # Run 4: exhausts c1 (start_attempt=3 > max_infra_reruns=2), writes zero-cost infra_failure row with backend_pid=None, stops before c2.
                s4, launches4 = _run_attempt_session(
                    on_arm_complete=lambda _row: False, exposure_path=exp_p1
                )
                self.assertEqual(launches4, 0)
                self.assertEqual(upstream.call_count, 0)
                self.assertEqual(len(s4["outcomes"]), 1)
                ex_row = s4["outcomes"][0]
                ex_aid = ex_row["arm_run_id"]
                self.assertEqual(ex_row["invalid_reason"], "infra_failure")
                self.assertIsNone(ex_row["backend_pid"])
                self.assertEqual(ex_row["cost_usd_micros"], 0)
                self.assertEqual(ex_row["input_tokens"], 0)
                self.assertEqual(ex_row["output_tokens"], 0)
                self.assertFalse(
                    (eval_r1 / reg_1 / "instances" / ex_aid / rb.KERNEL_ATTEMPT_RECORD_NAME).exists()
                )

                orig_out1 = out_p1.read_text(encoding="utf-8")
                orig_man1 = man_p1.read_text(encoding="utf-8")

                # Counterexample 1a: same exhausted row with non-null backend_pid while record is missing -> MUST REFUSE (manifest present AND deleted)!
                bad_pid_row = dict(ex_row)
                bad_pid_row["backend_pid"] = 42424
                out_p1.write_text(json.dumps(bad_pid_row) + "\n", encoding="utf-8")
                with self.assertRaisesRegex(
                    self.runner.PreDispatchCheckError, "missing or invalid kernel digest record"
                ):
                    _run_attempt_session(exposure_path=exp_p1)
                self.assertEqual(upstream.call_count, 0)
                man_p1.unlink()
                with self.assertRaisesRegex(
                    self.runner.PreDispatchCheckError, "missing or invalid kernel digest record"
                ):
                    _run_attempt_session(exposure_path=exp_p1)
                self.assertFalse(man_p1.exists())
                self.assertEqual(upstream.call_count, 0)
                out_p1.write_text(orig_out1, encoding="utf-8")
                man_p1.write_text(orig_man1, encoding="utf-8")

                # Counterexample 1b: same exhausted row (backend_pid=None, 0 dispatches) BUT exposure row exists for ex_aid while record missing -> MUST REFUSE!
                exp_tamper_p = root / "exp-enospc3-tamper.jsonl"
                self.runner.ExposureLedger(exp_tamper_p).record_before_launch(
                    cluster_id="c1",
                    registration_id=reg_1,
                    level="gate0",
                    arm="No-Mem-Matched",
                    candidate_id=None,
                    run_index=0,
                    arm_run_id=ex_aid,
                )
                with self.assertRaisesRegex(
                    self.runner.PreDispatchCheckError, "missing or invalid kernel digest record"
                ):
                    _run_attempt_session(exposure_path=exp_tamper_p)
                self.assertEqual(upstream.call_count, 0)
                man_p1.unlink()
                with self.assertRaisesRegex(
                    self.runner.PreDispatchCheckError, "missing or invalid kernel digest record"
                ):
                    _run_attempt_session(exposure_path=exp_tamper_p)
                self.assertFalse(man_p1.exists())
                self.assertEqual(upstream.call_count, 0)
                man_p1.write_text(orig_man1, encoding="utf-8")

                # Counterexample 1c: same row with non-infra invalid_reason ("") and backend_pid=None while record missing -> MUST REFUSE (kills dropping invalid_reason=="infra_failure")!
                bad_reason_row = dict(ex_row)
                bad_reason_row["invalid_reason"] = ""
                bad_reason_row["y"] = 0
                out_p1.write_text(json.dumps(bad_reason_row) + "\n", encoding="utf-8")
                with self.assertRaisesRegex(
                    self.runner.PreDispatchCheckError, "missing or invalid kernel digest record"
                ):
                    _run_attempt_session(exposure_path=exp_p1)
                self.assertEqual(upstream.call_count, 0)
                man_p1.unlink()
                with self.assertRaisesRegex(
                    self.runner.PreDispatchCheckError, "missing or invalid kernel digest record"
                ):
                    _run_attempt_session(exposure_path=exp_p1)
                self.assertFalse(man_p1.exists())
                self.assertEqual(upstream.call_count, 0)
                out_p1.write_text(orig_out1, encoding="utf-8")
                man_p1.write_text(orig_man1, encoding="utf-8")

                # Counterexample 1d: if kernel_attempt.json IS present on disk for ex_aid but tampered -> MUST STILL REFUSE!
                ex_rec_p = eval_r1 / reg_1 / "instances" / ex_aid / rb.KERNEL_ATTEMPT_RECORD_NAME
                ex_rec_p.write_text(
                    json.dumps(
                        {
                            "schema": rb.KERNEL_ATTEMPT_RECORD_SCHEMA,
                            "arm_run_id": ex_aid,
                            "kernel_binary_sha256": sha_v1,
                            "ledger_instance_id": led_1.ledger_instance_id,
                            "attempt_nonce": "f" * 64,
                        },
                        sort_keys=True,
                    )
                    + "\n",
                    encoding="utf-8",
                )
                try:
                    with self.assertRaisesRegex(
                        self.runner.PreDispatchCheckError, "missing or invalid kernel digest record"
                    ):
                        _run_attempt_session(exposure_path=exp_p1)
                    self.assertEqual(upstream.call_count, 0)
                finally:
                    ex_rec_p.unlink(missing_ok=True)

                # Run 5 (manifest present, stop after c1 check -> passes; then manifest deleted -> recovers manifest AND completes c2!).
                s5a, launches5a = _run_attempt_session(
                    on_arm_complete=lambda _row: False, exposure_path=exp_p1
                )
                self.assertEqual(launches5a, 0)
                self.assertEqual(len(s5a["outcomes"]), 1)
                man_p1.unlink()
                s5b, launches5b = _run_attempt_session(exposure_path=exp_p1)
                self.assertEqual(launches5b, 1)
                self.assertEqual(upstream.call_count, 1)
                self.assertEqual(len(s5b["outcomes"]), 2)
                self.assertEqual(s5b["outcomes"][0]["invalid_reason"], "infra_failure")
                self.assertIsNone(s5b["outcomes"][0]["y"])
                self.assertEqual(s5b["outcomes"][1]["cluster_id"], "c2")
                self.assertEqual(s5b["outcomes"][1]["y"], 1)
                self.assertTrue(man_p1.is_file())

            # --- Test 2: Earlier attempt dispatched (cost>0) + last attempt zero-dispatch exhausted row resumes cleanly (kills related_aids=() mutation!) ---
            class _SimulatedProcessCrash(BaseException):
                pass

            reg_2 = "g0-r3-rel-disp"
            lb_repo_2, _, _ = _make_git_auth_repo(
                root / "lb-reldisp", registration_id=reg_2, limit_total=10_045_000, part_main=500_000
            )
            lb_led_2 = root / "led-reldisp"
            lb_led_2.mkdir(mode=0o700)
            sdir_2 = lb_led_2 / "reports" / "gate0" / reg_2
            hcfg_2 = self.dl.HardStopConfig(
                budget_line="B-01",
                registration_id=reg_2,
                authorization_seq=1,
                limit_total_usd_micros=10_045_000,
                part_limits_usd_micros={"main": 500_000, "pilot": 4_000_000, "smoke": 2_000_000, "canary": 4_000_000},
                dispatches_path=sdir_2 / "dispatches.jsonl",
                inflight_log_path=sdir_2 / "inflight.jsonl",
                ledger_root=lb_led_2,
            )
            eval_r2 = root / "eval-reldisp"
            out_p2 = root / "out-reldisp" / "outcomes.jsonl"
            man_p2 = root / "out-reldisp" / "manifest.json"
            calls_before_t2 = upstream.call_count

            def _exec_dispatch_then_crash(ctx: Any) -> Any:
                self.assertEqual(_post_model_call(ctx.proxy_url, f"127.0.0.1:{upstream.port}"), 200)
                raise _SimulatedProcessCrash("crash after first dispatch before outcome")

            def _exec_zero_dispatch_crash(_ctx: Any) -> Any:
                raise _SimulatedProcessCrash("crash before any dispatch on final attempt")

            with self.dl.HardStopDispatchLedger.initialize_new(hcfg_2) as led_2:
                lb_sha_2 = _commit_marker_for_ledger(lb_repo_2, self.dl, led_2)

                def _run_rel_session(
                    *, exec_fn: Any, on_arm_complete: Any = None
                ) -> tuple[Any, int, frozenset[str]]:
                    h = rb.verify_registered_kernel_binary_for_paid_entry(
                        rsia_binary=bin_v1, expected_binary_sha256=sha_v1
                    )
                    try:
                        pf = self.runner.make_loopback_test_proxy_factory(
                            model_endpoint=f"http://127.0.0.1:{upstream.port}/v1/messages",
                            network_allowlist=("127.0.0.1",),
                            prices=_sample_prices(),
                            profile_max_output_tokens=2000,
                            ledger=led_2,
                            repo_root=lb_repo_2,
                            expected_main_commit=lb_sha_2,
                            expected_model_version="syn-model-v1",
                            allowed_request_body_keys=("model", "max_tokens"),
                            allowed_request_headers=("content-type",),
                            kernel_handle=h,
                        )
                        r = self.runner.TwoArmRunner(
                            registration_id=reg_2,
                            level="gate0",
                            eval_root=eval_r2,
                            outcomes_path=out_p2,
                            transcript_manifest_path=man_p2,
                            registration_repo_root=lb_repo_2,
                            registration_commit=lb_sha_2,
                            shared_host_config_dir=cfg_dir,
                            expected_hook_config_sha256=hook_sha,
                            proxy_factory=pf,
                            kernel_handle=h,
                            agent_token_source=agent_tok,
                            budget_line="B-01",
                            part="main",
                            c_cap_usd_micros=500_000,
                            price_snapshot=_sample_prices(),
                            expected_model_version="syn-model-v1",
                            executor_fn=exec_fn,
                            on_arm_complete=on_arm_complete,
                            max_infra_reruns=1,
                            allow_resume=True,
                        )
                        summary = r.run_all([spec_c1, spec_c2])
                        return summary, h.managed_launches, frozenset(pf.recorded_arm_run_ids())
                    finally:
                        rb.VerifiedKernelHandle.close(h)

                # Attempt 0: dispatches 1 call (cost > 0), then crashes before outcome row.
                with self.assertRaises(_SimulatedProcessCrash):
                    _run_rel_session(exec_fn=_exec_dispatch_then_crash)
                self.assertEqual(upstream.call_count, calls_before_t2 + 1)

                # Attempt 1 (last attempt): starts kernel (record written), makes 0 dispatches, then crashes.
                with self.assertRaises(_SimulatedProcessCrash):
                    _run_rel_session(exec_fn=_exec_zero_dispatch_crash)
                self.assertEqual(upstream.call_count, calls_before_t2 + 1)

                # Resume 1: writes exhausted infra_failure row for c1 (arm_run_id=attempt 1, 0 dispatches on attempt 1, cost>0 from attempt 0!).
                sr1, _, rec_aids_1 = _run_rel_session(
                    exec_fn=_exec_ok, on_arm_complete=lambda _row: False
                )
                self.assertEqual(len(sr1["outcomes"]), 1)
                rel_row = sr1["outcomes"][0]
                rel_last_aid = rel_row["arm_run_id"]
                rel_first_aid = self.dl.derive_arm_run_id(
                    registration_id=reg_2,
                    cluster_id="c1",
                    arm="No-Mem-Matched",
                    candidate_id=None,
                    run_index=0,
                    attempt_no=0,
                )
                self.assertNotEqual(rel_last_aid, rel_first_aid)
                self.assertEqual(rel_row["invalid_reason"], "infra_failure")
                self.assertIsNone(rel_row["backend_pid"])
                self.assertGreater(rel_row["cost_usd_micros"], 0)
                self.assertIn(rel_first_aid, rec_aids_1)
                self.assertNotIn(rel_last_aid, rec_aids_1)

                # Resume 2a (manifest present -> exercises existing_rows preflight related_aids) passes!
                sr2a, launches_r2a, _ = _run_rel_session(
                    exec_fn=_exec_ok, on_arm_complete=lambda _row: False
                )
                self.assertEqual(launches_r2a, 0)
                self.assertEqual(len(sr2a["outcomes"]), 1)

                # Resume 2b (manifest deleted -> exercises _recover_missing_manifest_entries related_aids AND completes c2!) passes!
                man_p2.unlink()
                sr2b, launches_r2b, _ = _run_rel_session(exec_fn=_exec_ok)
                self.assertEqual(launches_r2b, 1)
                self.assertEqual(upstream.call_count, calls_before_t2 + 2)
                self.assertEqual(len(sr2b["outcomes"]), 2)
                self.assertEqual(sr2b["outcomes"][0]["invalid_reason"], "infra_failure")
                self.assertGreater(sr2b["outcomes"][0]["cost_usd_micros"], 0)
                self.assertEqual(sr2b["outcomes"][1]["cluster_id"], "c2")
                self.assertEqual(sr2b["outcomes"][1]["y"], 1)
                self.assertTrue(man_p2.is_file())

    def test_zzz_real_host_fixed_roots_untouched_after_suite(self) -> None:
        """Test (k): real /var/lib/rsia-eval-ledger, /var/lib/rsia-eval-ledger-init, and /var/tmp/rsia-eval-root/ledger existence matches pre-suite snapshot."""
        after = {p: os.path.lexists(p) for p in self._REAL_HOST_GUARDED_PATHS}
        self.assertEqual(after, self._initial_host_root_existence)


if __name__ == "__main__":
    unittest.main()
