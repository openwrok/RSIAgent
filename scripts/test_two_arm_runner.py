#!/usr/bin/env python3
"""Tests for eval/runner/runner.py (plan2:P0-5, plan2:D-32, plan2:D-44, plan2:D-85, plan2:D-105, plan2:D-116)."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import http.server
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
import unittest
import urllib.request

REPO_ROOT = Path(__file__).resolve().parent.parent
N9_DIR = REPO_ROOT / "docs" / "phase2" / "norms" / "n9-evidence-interfaces"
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


def _write_0600(path: Path, data: bytes) -> None:
    fd = os.open(os.fsencode(str(path)), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


def _repo_head_sha(repo_dir: Path) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    return (
        subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    )


def _git_init_and_commit(repo_dir: Path, files: dict[str, str]) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "fixture",
        "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_NAME": "fixture",
        "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
    }
    subprocess.run(["git", "init", "-q", str(repo_dir)], env=env, check=True)
    for rel, content in files.items():
        p = repo_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "."], env=env, check=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-q", "-m", "fixture"], env=env, check=True)
    return _repo_head_sha(repo_dir)


def _create_fixture_git_repo(repo_dir: Path, *, with_host_configs: bool = True) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "fixture",
        "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_NAME": "fixture",
        "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
    }
    subprocess.run(["git", "init", "-q", str(repo_dir)], env=env, check=True)
    (repo_dir / "app.py").write_text("VALUE = 0\n", encoding="utf-8")
    if with_host_configs:
        host_paths_file = REPO_ROOT / "governance" / "host-config-paths.txt"
        for line in host_paths_file.read_text(encoding="utf-8").splitlines():
            entry = line.strip()
            if not entry or entry.startswith("#"):
                continue
            p = (repo_dir / entry.rstrip("/") / "placeholder.txt") if entry.endswith("/") else (repo_dir / entry)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("placeholder\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "-A"], env=env, check=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-q", "-m", "init"], env=env, check=True)
    return subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def _make_shared_host_config_dir(base_dir: Path) -> tuple[Path, str]:
    sandbox = _load_module("rsia_test_sandbox_helper", RUNNER_DIR / "sandbox.py")
    cfg_dir = base_dir / "host-config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "hooks.json").write_text('{"hooks":[]}\n', encoding="utf-8")
    (cfg_dir / "mcp.json").write_text('{"mcpServers":{}}\n', encoding="utf-8")
    entries, _ = sandbox.parse_host_config_paths_bytes(
        (REPO_ROOT / "governance" / "host-config-paths.txt").read_bytes()
    )
    (cfg_dir / "moved-paths.json").write_text(
        json.dumps(list(entries), indent=2) + "\n", encoding="utf-8"
    )
    _, digest = sandbox.compute_host_config_digest(cfg_dir)
    return cfg_dir, digest


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _FakeModelUpstream:
    """Loopback fake upstream returning configurable model, usage, and text."""

    def __init__(
        self,
        *,
        model: str = "syn-model-20260101",
        input_tokens: int = 1_000,
        output_tokens: int = 500,
        reply_text: str = "OK",
        model_override_fn: Any = None,
        usage_override_fn: Any = None,
    ) -> None:
        self.model = model
        self.input_tokens = input_tokens
        self.output_tokens = output_tokens
        self.reply_text = reply_text
        self.model_override_fn = model_override_fn
        self.usage_override_fn = usage_override_fn
        self.requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length else b""
                parsed = json.loads(raw.decode("utf-8")) if raw else {}
                with parent._lock:
                    idx = len(parent.requests)
                    parent.requests.append(
                        {"path": self.path, "headers": dict(self.headers), "body": parsed}
                    )
                model_val = (
                    parent.model_override_fn(idx, parsed)
                    if parent.model_override_fn
                    else parent.model
                )
                usage_val = (
                    parent.usage_override_fn(idx, parsed)
                    if parent.usage_override_fn
                    else {
                        "input_tokens": parent.input_tokens,
                        "output_tokens": parent.output_tokens,
                        "cache_read_input_tokens": 0,
                        "cache_creation_input_tokens": 0,
                    }
                )
                text = parent.reply_text
                if isinstance(parsed, dict) and isinstance(parsed.get("expected_answer"), str):
                    text = parsed["expected_answer"]
                resp = {
                    "id": f"msg_{idx}",
                    "model": model_val,
                    "content": [{"type": "text", "text": text}],
                    "usage": usage_val,
                }
                body = json.dumps(resp).encode("utf-8")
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


def _sample_price_snapshot() -> dict[str, Any]:
    return {
        "input_micros_per_mtok": 3_000_000,
        "output_micros_per_mtok": 15_000_000,
        "usage_fields": {
            "input": "input_tokens",
            "output": "output_tokens",
        },
        "other": [
            {
                "category": "cache_read",
                "usage_field": "cache_read_input_tokens",
                "kind": "input",
                "micros_per_mtok": 300_000,
            },
            {
                "category": "cache_write_5m",
                "usage_field": "cache_creation_input_tokens",
                "kind": "input",
                "micros_per_mtok": 3_750_000,
            },
            {
                "category": "cache_write_1h",
                "usage_field": "cache_creation_1h_input_tokens",
                "kind": "input",
                "micros_per_mtok": 6_000_000,
            },
        ],
    }


def _auth_json_rel_and_doc(
    *,
    budget_line: str,
    registration_id: str | None,
    authorization_seq: int,
    limit_usd_micros: int,
    parts: dict[str, int] | None = None,
    attempt: int | None = None,
) -> tuple[str, str]:
    seq_suffix = "" if authorization_seq == 1 else f"-s{authorization_seq}"
    if budget_line in ("B-01", "B-12"):
        assert registration_id is not None
        rel = f"eval/gate0/{registration_id}/budget-auth-gate0-{registration_id}{seq_suffix}.json"
        attempt_val = (1 if budget_line == "B-01" else 2) if attempt is None else attempt
    else:
        rel = f"eval/budget/{budget_line.lower()}-{registration_id or 'line'}{seq_suffix}.json"
        attempt_val = attempt
    doc: dict[str, Any] = {
        "budget_line": budget_line,
        "attempt": attempt_val,
        "registration_id": registration_id,
        "authorization_seq": authorization_seq,
        "limit_usd_micros": limit_usd_micros,
        "parts": [
            {"part": part_name, "limit_usd_micros": part_limit}
            for part_name, part_limit in sorted((parts or {}).items())
        ],
    }
    return rel, json.dumps(doc, sort_keys=True, indent=2) + "\n"


def _make_proxy_factory_and_ledger(
    tmp: Path,
    *,
    runner_mod: Any,
    upstream: _FakeModelUpstream,
    total_limit_micros: int = 500_000_000,
    part_limits: dict[str, int] | None = None,
    budget_line: str = "B-01",
    registration_id: str | None = "reg-g0-01",
) -> tuple[Any, Any, Any, Any, Path]:
    mp = runner_mod.metering_proxy
    dl = runner_mod.dispatch_ledger
    cred_path = tmp / "provider.key"
    _write_0600(cred_path, b"sk-test-fixture-credential-0123456789abcdef")
    ledger_dir = tmp / dl.expected_dispatch_relative_dir(budget_line, registration_id)
    dispatches_path = ledger_dir / "dispatches.jsonl"
    wal_path = ledger_dir / "inflight.jsonl"
    if part_limits is not None:
        resolved_parts = part_limits
    else:
        allowed_parts = mp.BUDGET_LINE_PARTS[budget_line]
        resolved_parts = {p: total_limit_micros for p in allowed_parts}
    ledger = dl.HardStopDispatchLedger.initialize_new(
        dl.HardStopConfig(
            budget_line=budget_line,
            registration_id=registration_id,
            authorization_seq=1,
            limit_total_usd_micros=total_limit_micros,
            part_limits_usd_micros=resolved_parts,
            dispatches_path=dispatches_path,
            inflight_log_path=wal_path,
            ledger_root=tmp,
        )
    )
    auth_rel, auth_text = _auth_json_rel_and_doc(
        budget_line=budget_line,
        registration_id=registration_id,
        authorization_seq=1,
        limit_usd_micros=total_limit_micros,
        parts=resolved_parts,
    )
    auth_repo = tmp / f"main-auth-repo-{budget_line}-{registration_id or 'none'}"
    main_sha = _git_init_and_commit(auth_repo, {auth_rel: auth_text})
    subprocess.run(
        ["git", "-C", str(auth_repo), "update-ref", "refs/remotes/origin/main", main_sha],
        check=True,
        capture_output=True,
    )
    proxy_factory = runner_mod.make_bound_proxy_factory(
        model_endpoint=f"http://{upstream.host}:{upstream.port}/v1/messages",
        network_allowlist=(f"{upstream.host}:{upstream.port}",),
        prices=mp.PriceSnapshot.from_dict(_sample_price_snapshot()),
        profile_max_output_tokens=2_000,
        ledger=ledger,
        repo_root=auth_repo,
        expected_main_commit=main_sha,
        expected_model_version=upstream.model,
        allowed_request_body_keys=(
            "model",
            "max_tokens",
            "max_output_tokens",
            "messages",
            "stream",
            "prompt",
            "temperature",
            "expected_answer",
        ),
        allowed_request_headers=("content-type", "accept", "user-agent"),
        bind_host="127.0.0.1",
        credential_file=cred_path,
        credential_header="x-api-key",
        credential_prefix="",
    )
    return mp, dl, proxy_factory, ledger, dispatches_path


class OutcomeSchemaAndVectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.runner = _load_module("rsia_two_arm_runner", RUNNER_DIR / "runner.py")

    def test_outcome_row_vectors_match_n9_expectations(self) -> None:
        vec_doc = json.loads((N9_DIR / "vectors" / "outcome-row.json").read_text(encoding="utf-8"))
        self.assertEqual(len(vec_doc["cases"]), 12)
        for case in vec_doc["cases"]:
            level = "l1l2" if "l1l2" in case["schema_file"] else "gate0"
            errors = self.runner.validate_outcome_row(case["input"], level=level)
            if case["valid"]:
                self.assertEqual(errors, [], f"expected valid for {case['name']} ({level}): {errors}")
            else:
                self.assertNotEqual(errors, [], f"expected invalid for {case['name']} ({level})")

    def test_outcome_row_invariants_table_uniqueness_and_enum_checks(self) -> None:
        base_sha = "a" * 64
        valid_row = {
            "repo": "syn/repo",
            "cluster_id": "c-001",
            "arm": "Mem-Min",
            "run_index": 0,
            "arm_run_id": "0" * 32,
            "y": 1,
            "truncation_reason": "none",
            "token_cap_exceeded": False,
            "usage_incomplete_requests": 0,
            "over_reserve_requests": 0,
            "unclassified_usage_requests": 0,
            "input_tokens": 100,
            "output_tokens": 50,
            "usage_by_category": {"input": 100, "output": 50},
            "cost_usd_micros": 1000,
            "latency_ms": 250,
            "invalid_reason": "",
            "budget_line": "B-01",
            "part": "main",
            "subtasks": [
                {"subtask_id": "s1", "passed": True, "delivered_items": 0, "delivered_bytes": 0}
            ],
            "moved_paths": [".mcp.json"],
            "host_config_paths_sha256": base_sha,
            "extra_unknown_key": "allowed",
        }
        self.assertEqual(self.runner.validate_outcome_row(valid_row, level="gate0"), [])

        # Truncation with y=1 must be rejected.
        bad_trunc = dict(valid_row, truncation_reason="truncated_wall_clock", y=1)
        self.assertNotEqual(self.runner.validate_outcome_row(bad_trunc, level="gate0"), [])

        # Invalid row requires y=None and still preserves host_config_paths_sha256.
        inv_row = dict(
            valid_row,
            arm="No-Mem-Matched",
            arm_run_id="1" * 32,
            y=None,
            invalid_reason="budget_stopped",
            cost_usd_micros=None,
            input_tokens=None,
            output_tokens=None,
            usage_by_category=None,
            latency_ms=None,
            subtasks=None,
            token_cap_exceeded=None,
            usage_incomplete_requests=None,
            over_reserve_requests=None,
            unclassified_usage_requests=None,
        )
        self.assertEqual(self.runner.validate_outcome_row(inv_row, level="gate0"), [])
        self.assertEqual(self.runner.validate_outcome_table([valid_row, inv_row], level="gate0"), [])

        # Mismatched host_config_paths_sha256 across rows must be rejected.
        inv_bad_sha = dict(inv_row, host_config_paths_sha256="b" * 64)
        self.assertNotEqual(
            self.runner.validate_outcome_table([valid_row, inv_bad_sha], level="gate0"), []
        )

        # Duplicate unique key must be rejected.
        self.assertNotEqual(
            self.runner.validate_outcome_table([valid_row, dict(valid_row)], level="gate0"), []
        )

        # Gate 0 result enum exact match against schema file.
        schema_enum = set(
            json.loads((N9_DIR / "schemas" / "gate0-result.schema.json").read_text(encoding="utf-8"))[
                "enum"
            ]
        )
        self.assertEqual(set(self.runner.GATE0_RESULT_ENUM), schema_enum)
        for val in schema_enum:
            self.assertTrue(self.runner.is_valid_gate0_result(val))
        self.assertFalse(self.runner.is_valid_gate0_result("unknown_status"))

        # Gate 0 caps schema validation.
        good_caps = {
            "schema": "rsia.gate0_caps.v1",
            "registration_id": "reg-001",
            "cap_in": 150_000,
            "cap_out": 30_000,
            "c_cap_usd_micros": 600_000,
            "pilot_outcomes_sha256": "c" * 64,
        }
        self.assertEqual(self.runner.validate_gate0_caps(good_caps), [])
        bad_caps = dict(good_caps, c_cap_usd_micros=650_000)
        self.assertNotEqual(self.runner.validate_gate0_caps(bad_caps), [])


class CheckpointDriverRulingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.runner = _load_module("rsia_two_arm_runner", RUNNER_DIR / "runner.py")

    def _make_fake_checkpoint_bin(
        self,
        tmp: Path,
        *,
        rollback_exit: int = 0,
        stderr_secret_name: str = ".ignored-secret-path.env",
    ) -> tuple[Path, Path]:
        log_path = tmp / "ckpt_calls.jsonl"
        script = tmp / "fake-rsia-checkpoint"
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            f"log_path = {str(log_path)!r}\n"
            f"rollback_exit = {rollback_exit}\n"
            f"stderr_secret = {stderr_secret_name!r}\n"
            "sub = sys.argv[1] if len(sys.argv) > 1 else ''\n"
            "state_dir = os.environ.get('RSIA_CHECKPOINT_STATE_DIR', '')\n"
            "if state_dir:\n"
            "    os.makedirs(state_dir, exist_ok=True)\n"
            "    with open(os.path.join(state_dir, 'marker'), 'w') as f:\n"
            "        f.write('state')\n"
            "with open(log_path, 'a') as f:\n"
            "    f.write(json.dumps({'argv': sys.argv[1:], 'state_dir': state_dir}) + '\\n')\n"
            "sys.stderr.write(f'rsia-checkpoint warning: skipped {stderr_secret}\\n')\n"
            "if sub == 'rollback' and rollback_exit != 0:\n"
            "    sys.exit(rollback_exit)\n"
            "print(json.dumps({'ok': True, 'subcommand': sub, 'tree': 'a'*40}))\n",
            encoding="utf-8",
        )
        os.chmod(script, 0o755)
        return script, log_path

    def test_rollback_refused_on_non_linux_without_running_binary(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            wt = tmp / "wt"
            wt.mkdir()
            state_dir = tmp / "ckpt-state"
            bin_path, log_path = self._make_fake_checkpoint_bin(tmp)
            killed: list[str] = []
            with self.runner.CheckpointDriver(
                binary=bin_path,
                worktree_dir=wt,
                state_dir=state_dir,
                platform_name="Darwin",
                kill_group_fn=lambda: killed.append("killed"),
            ) as drv:
                with self.assertRaises(self.runner.RollbackUnsupportedPlatformError):
                    drv.rollback(
                        pre_ref="refs/rsia/checkpoints/r/s/0/pre",
                        expected_post_ref="refs/rsia/checkpoints/r/s/0/post",
                        expected_index_sha256="0" * 64,
                        expected_head="a" * 40,
                        expected_branch="detached",
                        expected_worktree_state_sha256="1" * 64,
                    )
            self.assertFalse(log_path.exists())
            self.assertFalse(state_dir.exists())

    def test_rollback_kills_group_first_hides_stderr_and_marks_unknown_on_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            wt = tmp / "wt"
            wt.mkdir()
            state_dir = tmp / "ckpt-state"
            secret_name = "SENSITIVE_IGNORED_FILENAME_999.key"
            bin_path, log_path = self._make_fake_checkpoint_bin(
                tmp, rollback_exit=21, stderr_secret_name=secret_name
            )
            events: list[str] = []

            def kill_group() -> None:
                events.append("kill_group")
                # Must run BEFORE rollback binary has been invoked.
                if log_path.exists():
                    lines = [json.loads(x) for x in log_path.read_text(encoding="utf-8").splitlines()]
                    self.assertFalse(any(line["argv"][0] == "rollback" for line in lines))

            with self.runner.CheckpointDriver(
                binary=bin_path,
                worktree_dir=wt,
                state_dir=state_dir,
                platform_name="Linux",
                kill_group_fn=kill_group,
            ) as drv:
                pre_out = drv.capture_pre(run_id="r1", step_key="s1", turn=0)
                self.assertNotIn(secret_name, json.dumps(pre_out))
                self.assertTrue(state_dir.exists())

                with self.assertRaises(self.runner.WorkspaceUnknownError) as ctx:
                    drv.rollback(
                        pre_ref="refs/rsia/checkpoints/r1/s1/0/pre",
                        expected_post_ref="refs/rsia/checkpoints/r1/s1/0/post",
                        expected_index_sha256="0" * 64,
                        expected_head="a" * 40,
                        expected_branch="detached",
                        expected_worktree_state_sha256="1" * 64,
                    )
                # Stderr containing ignored filenames MUST NEVER appear in exception text.
                self.assertNotIn(secret_name, str(ctx.exception))
                self.assertTrue(drv.workspace_unknown)
                self.assertEqual(events, ["kill_group"])

                # Subsequent use of the unknown worktree MUST be refused.
                with self.assertRaises(self.runner.WorkspaceUnknownError):
                    drv.capture_post(run_id="r1", step_key="s1", turn=0)

            # State directory MUST be cleaned up at run end.
            self.assertFalse(state_dir.exists())

    def test_rollback_succeeds_on_linux_and_cleans_state_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            wt = tmp / "wt"
            wt.mkdir()
            state_dir = tmp / "ckpt-state"
            bin_path, log_path = self._make_fake_checkpoint_bin(tmp, rollback_exit=0)
            killed: list[bool] = []
            with self.runner.CheckpointDriver(
                binary=bin_path,
                worktree_dir=wt,
                state_dir=state_dir,
                platform_name="Linux",
                kill_group_fn=lambda: killed.append(True),
            ) as drv:
                drv.capture_pre(run_id="r1", step_key="s1", turn=0)
                drv.capture_post(run_id="r1", step_key="s1", turn=0)
                rb = drv.rollback(
                    pre_ref="refs/rsia/checkpoints/r1/s1/0/pre",
                    expected_post_ref="refs/rsia/checkpoints/r1/s1/0/post",
                    expected_index_sha256="0" * 64,
                    expected_head="a" * 40,
                    expected_branch="detached",
                    expected_worktree_state_sha256="1" * 64,
                )
                self.assertTrue(rb["ok"])
                self.assertEqual(killed, [True])
                self.assertFalse(drv.workspace_unknown)
            self.assertFalse(state_dir.exists())


class CanaryRunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.runner = _load_module("rsia_two_arm_runner", RUNNER_DIR / "runner.py")

    def _make_probe_set(self, *, oversize_index: int | None = None) -> bytes:
        probes = []
        for idx in range(20):
            ans = f"ANS_{idx:02d}"
            payload: dict[str, Any] = {
                "model": "syn-model-20260101",
                "max_output_tokens": 2000,
                "expected_answer": f"  {ans}\n",
                "prompt": f"probe {idx}",
            }
            if oversize_index == idx:
                payload["padding"] = "x" * 4_000
            probes.append(
                {
                    "probe_id": f"p-{idx:02d}",
                    "body": json.dumps(payload, separators=(",", ":")),
                    "answer": ans,
                }
            )
        return json.dumps({"schema": "rsia.canary_probe_set.v1", "probes": probes}).encode("utf-8")

    def test_canary_oversize_refuses_dispatch_with_zero_upstream_calls(self) -> None:
        upstream = _FakeModelUpstream()
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                _, _, proxy_factory, ledger, _ = _make_proxy_factory_and_ledger(
                    tmp, runner_mod=self.runner, upstream=upstream, budget_line="B-01"
                )
                try:
                    raw = self._make_probe_set(oversize_index=3)
                    probe_path = tmp / "canary-probes.json"
                    probe_path.write_bytes(raw)
                    res = self.runner.run_canary_checkpoint(
                        probe_set_path=probe_path,
                        expected_probe_set_sha256=hashlib.sha256(raw).hexdigest(),
                        checkpoint_id=1,
                        proxy_factory=proxy_factory,
                        model_host=f"{upstream.host}:{upstream.port}",
                        model_version_string=upstream.model,
                        budget_line="B-01",
                        registration_id="reg-g0-01",
                    )
                    self.assertEqual(res["status"], "canary_oversize")
                    self.assertFalse(res["completed"])
                    self.assertEqual(len(upstream.requests), 0)
                finally:
                    ledger.close()
        finally:
            upstream.close()

    def test_canary_checkpoint_60_runs_passes_and_detects_post_response_oversize(self) -> None:
        upstream = _FakeModelUpstream(input_tokens=1_200, output_tokens=50)
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                _, _, proxy_factory, ledger, dispatches_path = _make_proxy_factory_and_ledger(
                    tmp, runner_mod=self.runner, upstream=upstream, budget_line="B-01"
                )
                try:
                    raw = self._make_probe_set()
                    probe_path = tmp / "canary-probes.json"
                    probe_path.write_bytes(raw)
                    res = self.runner.run_canary_checkpoint(
                        probe_set_path=probe_path,
                        expected_probe_set_sha256=hashlib.sha256(raw).hexdigest(),
                        checkpoint_id=1,
                        proxy_factory=proxy_factory,
                        model_host=f"{upstream.host}:{upstream.port}",
                        model_version_string=upstream.model,
                        budget_line="B-01",
                        registration_id="reg-g0-01",
                    )
                    self.assertEqual(res["status"], "completed")
                    self.assertTrue(res["completed"])
                    self.assertEqual(res["total_runs"], 60)
                    self.assertEqual(res["passed_runs"], 60)
                    self.assertEqual(res["model_mismatch_count"], 0)
                    self.assertEqual(len(upstream.requests), 60)
                    dispatch_lines = [
                        json.loads(line)
                        for line in dispatches_path.read_text(encoding="utf-8").splitlines()
                        if line.strip()
                    ]
                    self.assertEqual(len(dispatch_lines), 60)
                    self.assertTrue(all(row["arm_run_id"].startswith("cu-") for row in dispatch_lines))
                    self.assertTrue(all(row["part"] == "canary" for row in dispatch_lines))
                finally:
                    ledger.close()
        finally:
            upstream.close()

        # Post-response input_tokens > 4000 must mark canary_oversize.
        big_upstream = _FakeModelUpstream(input_tokens=4_500, output_tokens=50)
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                _, _, proxy_factory, ledger, _ = _make_proxy_factory_and_ledger(
                    tmp, runner_mod=self.runner, upstream=big_upstream, budget_line="B-01"
                )
                try:
                    raw = self._make_probe_set()
                    probe_path = tmp / "canary-probes.json"
                    probe_path.write_bytes(raw)
                    res = self.runner.run_canary_checkpoint(
                        probe_set_path=probe_path,
                        expected_probe_set_sha256=hashlib.sha256(raw).hexdigest(),
                        checkpoint_id=2,
                        proxy_factory=proxy_factory,
                        model_host=f"{big_upstream.host}:{big_upstream.port}",
                        model_version_string=big_upstream.model,
                        budget_line="B-01",
                        registration_id="reg-g0-01",
                    )
                    self.assertEqual(res["status"], "canary_oversize")
                    self.assertFalse(res["completed"])
                finally:
                    ledger.close()
        finally:
            big_upstream.close()


class TwoArmRunnerExecutionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.runner = _load_module("rsia_two_arm_runner", RUNNER_DIR / "runner.py")
        cls.dl = _load_module("rsia_dispatch_ledger", RUNNER_DIR / "dispatch_ledger.py")

    def _build_cluster_tasks(self, tmp: Path, *, subtask1_fails: bool = False) -> tuple[str, Path, list[Any]]:
        repo_src = tmp / "source-repo"
        base_commit = _create_fixture_git_repo(repo_src, with_host_configs=True)
        grader_dir = tmp / "grader"
        grader_dir.mkdir()
        tasks = []
        for idx in (1, 2, 3):
            test_file = grader_dir / f"test_s{idx}.py"
            if idx == 1 and subtask1_fails:
                test_file.write_text("import sys; sys.exit(1)\n", encoding="utf-8")
            else:
                test_file.write_text(
                    f"import pathlib, sys\n"
                    f"txt = pathlib.Path('progress.txt').read_text() if pathlib.Path('progress.txt').exists() else ''\n"
                    f"sys.exit(0 if 'step-{idx}' in txt else 1)\n",
                    encoding="utf-8",
                )
            tasks.append(
                self.runner.SubtaskSpec(
                    subtask_id=f"s{idx}",
                    prompt=f"Complete step {idx}",
                    test_command=[sys.executable, f"test_s{idx}.py"],
                    hidden_test_file=test_file,
                )
            )
        return base_commit, repo_src, tasks

    def test_serial_two_arm_execution_y_rule_f7_watermarks_and_exposure_ordering(self) -> None:
        upstream = _FakeModelUpstream(input_tokens=1_000, output_tokens=200)
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                base_commit, repo_src, tasks = self._build_cluster_tasks(tmp, subtask1_fails=True)
                cfg_dir, hook_sha = _make_shared_host_config_dir(tmp)
                agent_tok = tmp / "agent.token"
                _write_0600(agent_tok, b"agent-tok-123456")
                _, _, proxy_factory, ledger, _ = _make_proxy_factory_and_ledger(
                    tmp,
                    runner_mod=self.runner,
                    upstream=upstream,
                    budget_line="B-07",
                    registration_id="reg-l2-01",
                )
                try:
                    event_log: list[str] = []
                    seen_sessions: dict[str, list[str]] = {}
                    seen_proxy_urls: dict[str, str] = {}
                    memory_store: dict[str, list[str]] = {}
                    exposure_path = tmp / "eval" / "exposure" / "reg-l2-01.json"

                    def executor_fn(ctx: Any) -> Any:
                        # Exposure MUST already be persisted before executor runs!
                        self.assertTrue(exposure_path.exists())
                        exp_rows = json.loads(exposure_path.read_text(encoding="utf-8"))
                        self.assertTrue(any(e["arm_run_id"] == ctx.arm_run_id for e in exp_rows))
                        event_log.append(f"exec:{ctx.arm}:{ctx.subtask.subtask_id}")
                        seen_sessions.setdefault(ctx.arm_run_id, []).append(ctx.session_id)
                        seen_proxy_urls[ctx.arm_run_id] = ctx.proxy_url

                        # Call upstream through runner-bound loopback proxy (no credentials, no X-RSIA-* headers).
                        self.assertNotIn("MODEL_API_KEY", ctx.env)
                        self.assertEqual(ctx.env["HTTP_PROXY"], ctx.proxy_url)

                        # Sandboxed attempt to spoof X-RSIA-* headers MUST be rejected with HTTP 400!
                        if ctx.subtask.subtask_id == "s1":
                            spoof = urllib.request.Request(
                                f"{ctx.proxy_url}/v1/messages",
                                data=json.dumps({"model": upstream.model, "max_tokens": 500}).encode("utf-8"),
                                headers={
                                    "Host": f"{upstream.host}:{upstream.port}",
                                    "Content-Type": "application/json",
                                    "X-RSIA-Arm-Run-Id": "f" * 32,
                                },
                                method="POST",
                            )
                            with self.assertRaises(urllib.error.HTTPError) as spoof_err:
                                urllib.request.urlopen(spoof, timeout=5)
                            self.assertEqual(spoof_err.exception.code, 400)
                            spoof_err.exception.close()

                        req = urllib.request.Request(
                            f"{ctx.proxy_url}/v1/messages",
                            data=json.dumps({"model": upstream.model, "max_tokens": 500}).encode("utf-8"),
                            headers={
                                "Host": f"{upstream.host}:{upstream.port}",
                                "Content-Type": "application/json",
                            },
                            method="POST",
                        )
                        with urllib.request.urlopen(req, timeout=5) as resp:
                            self.assertEqual(resp.status, 200)

                        # Mutate worktree cumulatively across subtasks 1 -> 2 -> 3.
                        prog = ctx.sandbox.worktree_dir / "progress.txt"
                        prev = prog.read_text(encoding="utf-8") if prog.exists() else ""
                        step_num = ctx.subtask.subtask_id[1:]
                        prog.write_text(prev + f"step-{step_num}\n", encoding="utf-8")

                        # Build transcript containing watermark ONLY for Mem-Min on subtasks 2 & 3.
                        mem_items = memory_store.get(ctx.arm_run_id, [])
                        if ctx.arm == "Mem-Min" and mem_items:
                            transcript = (
                                "<rsia_memory_context watermark=\"wm-1\">\n"
                                + "\n".join(f"<item>{m}</item>" for m in mem_items)
                                + "\n</rsia_memory_context>\n"
                                + f"session {ctx.session_id}"
                            )
                        else:
                            transcript = f"session {ctx.session_id} no memory"
                        return self.runner.ExecutorSessionResult(
                            transcript=transcript,
                            elapsed_ms=25,
                            hook_reported_items=999,  # Must be ignored in favor of transcript watermark!
                        )

                    def memory_ingest_fn(arm: str, arm_run_id: str, subtask_id: str, transcript: str) -> None:
                        if arm == "Mem-Min":
                            memory_store.setdefault(arm_run_id, []).append(f"fact-{subtask_id}")

                    outcomes_path = tmp / "reports" / "outcomes.jsonl"
                    manifest_path = tmp / "reports" / "transcript-manifest.json"
                    runner = self.runner.TwoArmRunner(
                        registration_id="reg-l2-01",
                        level="l2",
                        eval_root=tmp / "eval-root",
                        outcomes_path=outcomes_path,
                        transcript_manifest_path=manifest_path,
                        exposure_ledger_path=exposure_path,
                        registration_repo_root=REPO_ROOT,
                        registration_commit=_repo_head_sha(REPO_ROOT),
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=proxy_factory,
                        arm_loopback_port=18999,
                        agent_token_source=agent_tok,
                        budget_line="B-07",
                        part="arms",
                        c_cap_usd_micros=1_000_000,
                        price_snapshot=_sample_price_snapshot(),
                        executor_fn=executor_fn,
                        memory_ingest_fn=memory_ingest_fn,
                    )
                    plan = [
                        self.runner.ArmRunSpec(
                            repo="syn/repo-1",
                            cluster_id="c-001",
                            arm="No-Mem-Matched",
                            run_index=0,
                            repo_source=repo_src,
                            base_commit=base_commit,
                            subtasks=tuple(tasks),
                            candidate_id=None,
                        ),
                        self.runner.ArmRunSpec(
                            repo="syn/repo-1",
                            cluster_id="c-001",
                            arm="Mem-Min",
                            run_index=0,
                            repo_source=repo_src,
                            base_commit=base_commit,
                            subtasks=tuple(tasks),
                            candidate_id=None,
                        ),
                    ]
                    summary = runner.run_all(plan)
                    self.assertEqual(summary["stopped_reason"], None)
                    self.assertEqual(len(summary["outcomes"]), 2)
                    self.assertEqual(len(seen_proxy_urls), 2)

                    # Serial ordering: all 3 subtasks of arm 1 finished before arm 2 started.
                    self.assertEqual(
                        event_log,
                        [
                            "exec:No-Mem-Matched:s1",
                            "exec:No-Mem-Matched:s2",
                            "exec:No-Mem-Matched:s3",
                            "exec:Mem-Min:s1",
                            "exec:Mem-Min:s2",
                            "exec:Mem-Min:s3",
                        ],
                    )
                    # Three distinct sessions per arm run.
                    for sessions in seen_sessions.values():
                        self.assertEqual(len(sessions), 3)
                        self.assertEqual(len(set(sessions)), 3)

                    rows = [
                        json.loads(line)
                        for line in outcomes_path.read_text(encoding="utf-8").splitlines()
                        if line.strip()
                    ]
                    self.assertEqual(len(rows), 2)
                    self.assertEqual(self.runner.validate_outcome_table(rows, level="l1l2"), [])
                    # Subtask 1 failed, but subtask 3 passed -> y MUST be 1 (plan2:D-32)!
                    self.assertEqual(rows[0]["y"], 1)
                    self.assertFalse(rows[0]["subtasks"][0]["passed"])
                    self.assertTrue(rows[0]["subtasks"][2]["passed"])
                    # All 8 host-config paths moved and identical sha256 on every row.
                    self.assertEqual(len(rows[0]["moved_paths"]), 8)
                    self.assertEqual(
                        rows[0]["host_config_paths_sha256"],
                        rows[1]["host_config_paths_sha256"],
                    )
                    # F7 watermark delivery counting from transcript (not hook's 999).
                    self.assertEqual([s["delivered_items"] for s in rows[0]["subtasks"]], [0, 0, 0])
                    self.assertEqual(rows[1]["subtasks"][0]["delivered_items"], 0)
                    self.assertEqual(rows[1]["subtasks"][1]["delivered_items"], 1)
                    self.assertEqual(rows[1]["subtasks"][2]["delivered_items"], 2)
                    self.assertGreater(rows[1]["subtasks"][1]["delivered_bytes"], 0)
                    # Transcript text is NOT in outcomes.jsonl; only sha256 in manifest.
                    self.assertNotIn("wm-1", outcomes_path.read_text(encoding="utf-8"))
                    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                    self.assertEqual(len(manifest["entries"]), 2)
                finally:
                    ledger.close()
        finally:
            upstream.close()

    def test_hard_stop_dispositions_wall_clock_main_token_cap_and_infra_rerun(self) -> None:
        # 1) Layer 1 budget stop -> invalid_reason=budget_stopped, y=None, stops further arms, invalid_budget_stopped.
        upstream = _FakeModelUpstream(input_tokens=1_000, output_tokens=1_000)
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                base_commit, repo_src, tasks = self._build_cluster_tasks(tmp)
                cfg_dir, hook_sha = _make_shared_host_config_dir(tmp)
                agent_tok = tmp / "agent.token"
                _write_0600(agent_tok, b"agent-tok-stop")
                # Tiny total authorization limit so the very first request triggers Layer 1 429.
                _, _, proxy_factory, ledger, _ = _make_proxy_factory_and_ledger(
                    tmp,
                    runner_mod=self.runner,
                    upstream=upstream,
                    total_limit_micros=100,
                    part_limits={"main": 100},
                    budget_line="B-01",
                    registration_id="reg-g0-stop",
                )
                try:
                    called_arms: list[str] = []

                    def exec_budget(ctx: Any) -> Any:
                        called_arms.append(ctx.arm)
                        req = urllib.request.Request(
                            f"{ctx.proxy_url}/v1/messages",
                            data=json.dumps({"model": upstream.model, "max_tokens": 2000}).encode("utf-8"),
                            headers={
                                "Host": f"{upstream.host}:{upstream.port}",
                                "Content-Type": "application/json",
                            },
                            method="POST",
                        )
                        try:
                            with urllib.request.urlopen(req, timeout=5) as resp:
                                resp.read()
                        except urllib.error.HTTPError as err:
                            try:
                                if err.code == 429:
                                    body = json.loads(err.read().decode("utf-8"))
                                    raise self.runner.ProxyHardStopSignal(
                                        body.get("error", "authorization_total_exceeded"),
                                        body.get("layers_hit", ()),
                                    )
                                raise
                            finally:
                                err.close()
                        return self.runner.ExecutorSessionResult(transcript="ok", elapsed_ms=10)

                    runner = self.runner.TwoArmRunner(
                        registration_id="reg-g0-stop",
                        level="gate0",
                        eval_root=tmp / "eval-root",
                        outcomes_path=tmp / "outcomes.jsonl",
                        transcript_manifest_path=tmp / "manifest.json",
                        registration_repo_root=REPO_ROOT,
                        registration_commit=_repo_head_sha(REPO_ROOT),
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=proxy_factory,
                        arm_loopback_port=18998,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=10_000_000,
                        price_snapshot=_sample_price_snapshot(),
                        executor_fn=exec_budget,
                    )
                    plan = [
                        self.runner.ArmRunSpec("syn/r", "c1", "No-Mem-Matched", 0, repo_src, base_commit, tuple(tasks)),
                        self.runner.ArmRunSpec("syn/r", "c1", "Mem-Min", 0, repo_src, base_commit, tuple(tasks)),
                    ]
                    summary = runner.run_all(plan)
                    self.assertEqual(summary["result"], "invalid_budget_stopped")
                    self.assertEqual(called_arms, ["No-Mem-Matched"])
                    self.assertEqual(len(summary["outcomes"]), 1)
                    self.assertEqual(summary["outcomes"][0]["invalid_reason"], "budget_stopped")
                    self.assertIsNone(summary["outcomes"][0]["y"])
                finally:
                    ledger.close()
        finally:
            upstream.close()

        # 2) Layer 3 c_cap -> truncated_cost_cap, y=0, CONTINUES to next arm!
        #    Wall clock exceeded -> truncated_wall_clock, y=0!
        upstream2 = _FakeModelUpstream(input_tokens=50_000, output_tokens=10_000)
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                base_commit, repo_src, tasks = self._build_cluster_tasks(tmp)
                cfg_dir, hook_sha = _make_shared_host_config_dir(tmp)
                agent_tok = tmp / "agent.token"
                _write_0600(agent_tok, b"agent-tok-cap")
                # Cost of 1 request = 50k*3 + 10k*15 = 300_000 micros.
                # Set c_cap = 250_000 so 1st request settles 300k >= c_cap, 2nd triggers arm_run_cost_cap_exceeded.
                _, _, proxy_factory, ledger, _ = _make_proxy_factory_and_ledger(
                    tmp,
                    runner_mod=self.runner,
                    upstream=upstream2,
                    total_limit_micros=500_000_000,
                    part_limits={"main": 500_000_000},
                    budget_line="B-01",
                    registration_id="reg-g0-mixed",
                )
                try:
                    def exec_mixed(ctx: Any) -> Any:
                        if ctx.cluster_id == "c-wall":
                            return self.runner.ExecutorSessionResult(transcript="slow", elapsed_ms=800)
                        calls = 2 if ctx.cluster_id == "c-cap" else 1
                        for _ in range(calls):
                            req = urllib.request.Request(
                                f"{ctx.proxy_url}/v1/messages",
                                data=json.dumps({"model": upstream2.model, "max_tokens": 1000}).encode("utf-8"),
                                headers={
                                    "Host": f"{upstream2.host}:{upstream2.port}",
                                    "Content-Type": "application/json",
                                },
                                method="POST",
                            )
                            try:
                                with urllib.request.urlopen(req, timeout=5) as resp:
                                    self.assertEqual(resp.status, 200)
                            except urllib.error.HTTPError as err:
                                try:
                                    if err.code == 429:
                                        body = json.loads(err.read().decode("utf-8"))
                                        raise self.runner.ProxyHardStopSignal(
                                            body.get("error", ""), body.get("layers_hit", ())
                                        )
                                    raise
                                finally:
                                    err.close()
                        prog = ctx.sandbox.worktree_dir / "progress.txt"
                        prev = prog.read_text(encoding="utf-8") if prog.exists() else ""
                        prog.write_text(prev + f"step-{ctx.subtask.subtask_id[1:]}\n", encoding="utf-8")
                        return self.runner.ExecutorSessionResult(transcript="ok", elapsed_ms=10)

                    runner = self.runner.TwoArmRunner(
                        registration_id="reg-g0-mixed",
                        level="gate0",
                        eval_root=tmp / "eval-root",
                        outcomes_path=tmp / "outcomes.jsonl",
                        transcript_manifest_path=tmp / "manifest.json",
                        registration_repo_root=REPO_ROOT,
                        registration_commit=_repo_head_sha(REPO_ROOT),
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=proxy_factory,
                        arm_loopback_port=18997,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=250_000,
                        price_snapshot=_sample_price_snapshot(),
                        executor_fn=exec_mixed,
                        cap_in=40_000,
                        cap_out=100_000,
                        wall_clock_limit_ms=2_000,
                    )
                    plan = [
                        self.runner.ArmRunSpec("syn/r", "c-cap", "Mem-Min", 0, repo_src, base_commit, tuple(tasks)),
                        self.runner.ArmRunSpec("syn/r", "c-tok", "Mem-Min", 0, repo_src, base_commit, tuple(tasks)),
                        self.runner.ArmRunSpec("syn/r", "c-wall", "Mem-Min", 0, repo_src, base_commit, tuple(tasks)),
                    ]
                    summary = runner.run_all([plan[0], plan[2]])
                    self.assertEqual(len(summary["outcomes"]), 2)
                    self.assertEqual(summary["outcomes"][0]["truncation_reason"], "truncated_cost_cap")
                    self.assertEqual(summary["outcomes"][0]["y"], 0)
                    self.assertEqual(summary["outcomes"][1]["truncation_reason"], "truncated_wall_clock")
                    self.assertEqual(summary["outcomes"][1]["y"], 0)
                finally:
                    ledger.close()
        finally:
            upstream2.close()

        # 3) Main token_cap_exceeded does NOT truncate, plus infra_failure reruns up to 2 times and writes final row only.
        upstream3 = _FakeModelUpstream(input_tokens=50_000, output_tokens=1_000)
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                base_commit, repo_src, tasks = self._build_cluster_tasks(tmp)
                cfg_dir, hook_sha = _make_shared_host_config_dir(tmp)
                agent_tok = tmp / "agent.token"
                _write_0600(agent_tok, b"agent-tok-rerun")
                _, _, proxy_factory, ledger, _ = _make_proxy_factory_and_ledger(
                    tmp,
                    runner_mod=self.runner,
                    upstream=upstream3,
                    total_limit_micros=500_000_000,
                    part_limits={"main": 500_000_000},
                    budget_line="B-01",
                    registration_id="reg-g0-rerun",
                )
                try:
                    attempts_seen: list[tuple[int, str]] = []

                    def exec_flaky_infra(ctx: Any) -> Any:
                        if ctx.cluster_id == "c-rerun":
                            attempts_seen.append((ctx.attempt_no, ctx.arm_run_id))
                            if ctx.attempt_no < 2:
                                raise self.runner.InfraFailureError("transient sandbox error")
                        req = urllib.request.Request(
                            f"{ctx.proxy_url}/v1/messages",
                            data=json.dumps({"model": upstream3.model, "max_tokens": 500}).encode("utf-8"),
                            headers={
                                "Host": f"{upstream3.host}:{upstream3.port}",
                                "Content-Type": "application/json",
                            },
                            method="POST",
                        )
                        with urllib.request.urlopen(req, timeout=5) as resp:
                            self.assertEqual(resp.status, 200)
                        prog = ctx.sandbox.worktree_dir / "progress.txt"
                        prev = prog.read_text(encoding="utf-8") if prog.exists() else ""
                        prog.write_text(prev + f"step-{ctx.subtask.subtask_id[1:]}\n", encoding="utf-8")
                        return self.runner.ExecutorSessionResult(transcript="ok", elapsed_ms=10)

                    outcomes_path = tmp / "outcomes-rerun.jsonl"
                    runner = self.runner.TwoArmRunner(
                        registration_id="reg-g0-rerun",
                        level="gate0",
                        eval_root=tmp / "eval-root",
                        outcomes_path=outcomes_path,
                        transcript_manifest_path=tmp / "manifest-rerun.json",
                        registration_repo_root=REPO_ROOT,
                        registration_commit=_repo_head_sha(REPO_ROOT),
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=proxy_factory,
                        arm_loopback_port=18996,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=50_000_000,
                        price_snapshot=_sample_price_snapshot(),
                        executor_fn=exec_flaky_infra,
                        cap_in=40_000,
                        cap_out=100_000,
                    )
                    summary = runner.run_all(
                        [self.runner.ArmRunSpec("syn/r", "c-rerun", "Mem-Min", 0, repo_src, base_commit, tuple(tasks))]
                    )
                    # Attempts 0 and 1 failed, attempt 2 succeeded with distinct arm_run_id!
                    self.assertEqual([a for a, _ in attempts_seen[:3]], [0, 1, 2])
                    self.assertEqual(len({rid for _, rid in attempts_seen[:3]}), 3)
                    lines = [json.loads(x) for x in outcomes_path.read_text(encoding="utf-8").splitlines() if x.strip()]
                    self.assertEqual(len(lines), 1)
                    self.assertEqual(lines[0]["y"], 1)
                    self.assertEqual(lines[0]["truncation_reason"], "none")
                    self.assertTrue(lines[0]["token_cap_exceeded"])
                    self.assertEqual(lines[0]["invalid_reason"], "")
                finally:
                    ledger.close()
        finally:
            upstream3.close()

    def test_pilot_truncation_model_mismatch_exhausted_infra_and_crash_exposure(self) -> None:
        # Pilot token cap truncation + model mismatch + exhausted infra reruns + exposure written before crash.
        upstream = _FakeModelUpstream(
            model="syn-model-expected",
            input_tokens=500,
            output_tokens=200,
            model_override_fn=lambda idx, _body: "syn-model-wrong" if idx >= 1 else "syn-model-expected",
        )
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                base_commit, repo_src, tasks = self._build_cluster_tasks(tmp)
                cfg_dir, hook_sha = _make_shared_host_config_dir(tmp)
                agent_tok = tmp / "agent.token"
                _write_0600(agent_tok, b"agent-tok-edge")
                _, _, proxy_factory, ledger, _ = _make_proxy_factory_and_ledger(
                    tmp,
                    runner_mod=self.runner,
                    upstream=upstream,
                    total_limit_micros=500_000_000,
                    part_limits={"pilot": 500_000_000},
                    budget_line="B-01",
                    registration_id="reg-edge-01",
                )
                try:
                    exposure_path = tmp / "exposure-l1.json"

                    def exec_edge(ctx: Any) -> Any:
                        if ctx.cluster_id == "c-fail-all":
                            raise self.runner.InfraFailureError("persistent failure")
                        req = urllib.request.Request(
                            f"{ctx.proxy_url}/v1/messages",
                            data=json.dumps({"model": "syn-model-expected", "max_tokens": 500}).encode("utf-8"),
                            headers={
                                "Host": f"{upstream.host}:{upstream.port}",
                                "Content-Type": "application/json",
                            },
                            method="POST",
                        )
                        with urllib.request.urlopen(req, timeout=5) as resp:
                            self.assertEqual(resp.status, 200)
                        return self.runner.ExecutorSessionResult(transcript="ok", elapsed_ms=10)

                    outcomes_path = tmp / "outcomes-edge.jsonl"
                    runner = self.runner.TwoArmRunner(
                        registration_id="reg-edge-01",
                        level="l1",
                        eval_root=tmp / "eval-root",
                        outcomes_path=outcomes_path,
                        transcript_manifest_path=tmp / "manifest-edge.json",
                        exposure_ledger_path=exposure_path,
                        registration_repo_root=REPO_ROOT,
                        registration_commit=_repo_head_sha(REPO_ROOT),
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=proxy_factory,
                        arm_loopback_port=18995,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="pilot",
                        c_cap_usd_micros=None,
                        price_snapshot=_sample_price_snapshot(),
                        executor_fn=exec_edge,
                        expected_model_version="syn-model-expected",
                        pilot_cap_in=400,  # Triggered on first call (500 >= 400).
                        pilot_cap_out=80_000,
                    )
                    plan = [
                        self.runner.ArmRunSpec("syn/r", "c-pilot", "Mem-Min", 0, repo_src, base_commit, tuple(tasks), candidate_id="cand-1"),
                        self.runner.ArmRunSpec("syn/r", "c-mismatch", "Mem-Min", 0, repo_src, base_commit, tuple(tasks), candidate_id="cand-1"),
                        self.runner.ArmRunSpec("syn/r", "c-fail-all", "Mem-Min", 0, repo_src, base_commit, tuple(tasks), candidate_id="cand-1"),
                    ]
                    runner.run_all(plan)
                    rows = [json.loads(x) for x in outcomes_path.read_text(encoding="utf-8").splitlines() if x.strip()]
                    self.assertEqual(len(rows), 3)
                    self.assertEqual(self.runner.validate_outcome_table(rows, level="l1"), [])
                    self.assertEqual(rows[0]["truncation_reason"], "truncated_pilot")
                    self.assertEqual(rows[0]["y"], 0)
                    self.assertEqual(rows[1]["invalid_reason"], "model_mismatch")
                    self.assertIsNone(rows[1]["y"])
                    self.assertEqual(rows[2]["invalid_reason"], "infra_failure")
                    self.assertIsNone(rows[2]["y"])
                    # All 3 rows including invalid rows share identical host_config_paths_sha256.
                    self.assertEqual(len({r["host_config_paths_sha256"] for r in rows}), 1)
                    # Exposure ledger captured c-fail-all BEFORE the crashing executor ran (all 3 attempts).
                    exp_entries = json.loads(exposure_path.read_text(encoding="utf-8"))
                    fail_exp = [e for e in exp_entries if e["cluster_id"] == "c-fail-all"]
                    self.assertEqual(len(fail_exp), 3)
                finally:
                    ledger.close()
        finally:
            upstream.close()


class RunnerAuditContractTests(unittest.TestCase):
    """Tests for grader/sandbox, bwrap isolation, and guarded pre-first-dispatch integration."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.runner = _load_module("rsia_runner", RUNNER_DIR / "runner.py")

    def _build_cluster_tasks(self, root: Path) -> tuple[str, Path, list[Any]]:
        return TwoArmRunnerExecutionTests._build_cluster_tasks(self, root)

    def test_grader_rejected_reason_is_task_failure_not_infra_and_cleanup_error_halts_plan(
        self,
    ) -> None:
        from unittest import mock

        upstream = _FakeModelUpstream(input_tokens=200, output_tokens=50)
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                base_commit, repo_src, tasks = self._build_cluster_tasks(tmp)
                cfg_dir, hook_sha = _make_shared_host_config_dir(tmp)
                agent_tok = tmp / "agent.token"
                _write_0600(agent_tok, b"agent-tok-audit1")
                _, _, proxy_factory, ledger, _ = _make_proxy_factory_and_ledger(
                    tmp,
                    runner_mod=self.runner,
                    upstream=upstream,
                    total_limit_micros=500_000_000,
                    part_limits={"main": 500_000_000},
                    budget_line="B-01",
                    registration_id="reg-audit-grader",
                )
                try:
                    # 1) Non-empty rejected_reason -> task failure (y=0, invalid_reason=""), ZERO reruns.
                    attempts: list[int] = []
                    grade_calls: list[tuple[Any, Any]] = []

                    def exec_ok(ctx: Any) -> Any:
                        attempts.append(ctx.attempt_no)
                        return self.runner.ExecutorSessionResult(transcript="ok", elapsed_ms=10)

                    def fake_rejected_grade(**kwargs: Any) -> Any:
                        grade_calls.append((kwargs.get("repo_source"), kwargs.get("base_commit")))
                        return self.runner.grader_mod.GradeOutcome(
                            passed=False,
                            returncode=-1,
                            duration_ms=0,
                            rejected_reason="submission_too_large",
                            skipped_entries=0,
                        )

                    runner = self.runner.TwoArmRunner(
                        registration_id="reg-audit-grader",
                        level="gate0",
                        eval_root=tmp / "eval-root-1",
                        outcomes_path=tmp / "outcomes-1.jsonl",
                        transcript_manifest_path=tmp / "manifest-1.json",
                        registration_repo_root=REPO_ROOT,
                        registration_commit=_repo_head_sha(REPO_ROOT),
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=proxy_factory,
                        arm_loopback_port=18991,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=10_000_000,
                        price_snapshot=_sample_price_snapshot(),
                        executor_fn=exec_ok,
                    )
                    plan1 = [
                        self.runner.ArmRunSpec(
                            "syn/r", "c-rej", "Mem-Min", 0, repo_src, base_commit, tuple(tasks)
                        )
                    ]
                    with mock.patch.object(
                        self.runner.grader_mod, "grade_worktree_copy", side_effect=fake_rejected_grade
                    ):
                        summary = runner.run_all(plan1)
                    self.assertEqual(attempts, [0, 0, 0])
                    self.assertEqual(len(grade_calls), 3)
                    self.assertTrue(all(rs == repo_src and bc == base_commit for rs, bc in grade_calls))
                    self.assertEqual(summary["outcomes"][0]["y"], 0)
                    self.assertEqual(summary["outcomes"][0]["invalid_reason"], "")
                    self.assertFalse(summary["halted_unconfirmed_cleanup"])

                    # 1b) Non-empty spawn_errno_name (even if outcome.passed were True) -> task failure (y=0,
                    #     passed=False, invalid_reason=""), ZERO reruns, and spawn_errno_name persisted in outcomes.jsonl!
                    spawn_attempts: list[int] = []

                    def exec_spawn(ctx: Any) -> Any:
                        spawn_attempts.append(ctx.attempt_no)
                        return self.runner.ExecutorSessionResult(transcript="ok", elapsed_ms=10)

                    def fake_spawn_errno_grade(**kwargs: Any) -> Any:
                        return self.runner.grader_mod.GradeOutcome(
                            passed=True,  # runner MUST still force passed=False when spawn_errno_name is set
                            returncode=126,
                            duration_ms=5,
                            rejected_reason="",
                            skipped_entries=0,
                            spawn_errno_name="ENOEXEC",
                        )

                    outcomes_spawn_path = tmp / "outcomes-spawn.jsonl"
                    runner_spawn = self.runner.TwoArmRunner(
                        registration_id="reg-audit-grader",
                        level="gate0",
                        eval_root=tmp / "eval-root-spawn",
                        outcomes_path=outcomes_spawn_path,
                        transcript_manifest_path=tmp / "manifest-spawn.json",
                        registration_repo_root=REPO_ROOT,
                        registration_commit=_repo_head_sha(REPO_ROOT),
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=proxy_factory,
                        arm_loopback_port=18991,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=10_000_000,
                        price_snapshot=_sample_price_snapshot(),
                        executor_fn=exec_spawn,
                    )
                    plan_spawn = [
                        self.runner.ArmRunSpec(
                            "syn/r", "c-spawn", "Mem-Min", 0, repo_src, base_commit, tuple(tasks)
                        )
                    ]
                    with mock.patch.object(
                        self.runner.grader_mod, "grade_worktree_copy", side_effect=fake_spawn_errno_grade
                    ):
                        summary_spawn = runner_spawn.run_all(plan_spawn)
                    self.assertEqual(spawn_attempts, [0, 0, 0])
                    self.assertFalse(summary_spawn["halted_unconfirmed_cleanup"])
                    persisted_row = json.loads(outcomes_spawn_path.read_text(encoding="utf-8").strip())
                    self.assertEqual(persisted_row["y"], 0)
                    self.assertEqual(persisted_row["invalid_reason"], "")
                    self.assertEqual(self.runner.validate_outcome_row(persisted_row, level="gate0"), [])
                    self.assertEqual(len(persisted_row["subtasks"]), 3)
                    for st in persisted_row["subtasks"]:
                        self.assertFalse(st["passed"])
                        self.assertEqual(st["spawn_errno_name"], "ENOEXEC")
                    # validate_outcome_row rejects a subtask with non-empty spawn_errno_name and passed=True.
                    bad_row = json.loads(json.dumps(persisted_row))
                    bad_row["subtasks"][0]["passed"] = True
                    self.assertNotEqual(self.runner.validate_outcome_row(bad_row, level="gate0"), [])

                    # 2) GraderCleanupError -> infra_failure, ZERO reruns, halts subsequent arms immediately.
                    arms_started: list[str] = []

                    def exec_track(ctx: Any) -> Any:
                        arms_started.append(f"{ctx.arm}:{ctx.attempt_no}:{ctx.subtask.subtask_id}")
                        return self.runner.ExecutorSessionResult(transcript="ok", elapsed_ms=10)

                    runner2 = self.runner.TwoArmRunner(
                        registration_id="reg-audit-grader",
                        level="gate0",
                        eval_root=tmp / "eval-root-2",
                        outcomes_path=tmp / "outcomes-2.jsonl",
                        transcript_manifest_path=tmp / "manifest-2.json",
                        registration_repo_root=REPO_ROOT,
                        registration_commit=_repo_head_sha(REPO_ROOT),
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=proxy_factory,
                        arm_loopback_port=18991,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=10_000_000,
                        price_snapshot=_sample_price_snapshot(),
                        executor_fn=exec_track,
                    )
                    plan2 = [
                        self.runner.ArmRunSpec(
                            "syn/r", "c-clean", "No-Mem-Matched", 0, repo_src, base_commit, tuple(tasks)
                        ),
                        self.runner.ArmRunSpec(
                            "syn/r", "c-clean", "Mem-Min", 0, repo_src, base_commit, tuple(tasks)
                        ),
                    ]
                    with mock.patch.object(
                        self.runner.grader_mod,
                        "grade_worktree_copy",
                        side_effect=self.runner.grader_mod.GraderCleanupError("echild unconfirmed"),
                    ):
                        summary2 = runner2.run_all(plan2)
                    self.assertTrue(summary2["halted_unconfirmed_cleanup"])
                    self.assertEqual(summary2["stopped_reason"], "cleanup_unconfirmed")
                    self.assertEqual(arms_started, ["No-Mem-Matched:0:s1"])
                    self.assertEqual(len(summary2["outcomes"]), 1)
                    self.assertEqual(summary2["outcomes"][0]["invalid_reason"], "infra_failure")
                    self.assertIsNone(summary2["outcomes"][0]["y"])
                finally:
                    ledger.close()
        finally:
            upstream.close()

    def test_grader_timeout_retries_as_transient_infra_failure(self) -> None:
        from unittest import mock

        upstream = _FakeModelUpstream(input_tokens=200, output_tokens=50)
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                base_commit, repo_src, tasks = self._build_cluster_tasks(tmp)
                cfg_dir, hook_sha = _make_shared_host_config_dir(tmp)
                agent_tok = tmp / "agent.token"
                _write_0600(agent_tok, b"agent-tok-timeout")
                _, _, proxy_factory, ledger, _ = _make_proxy_factory_and_ledger(
                    tmp,
                    runner_mod=self.runner,
                    upstream=upstream,
                    total_limit_micros=500_000_000,
                    part_limits={"main": 500_000_000},
                    budget_line="B-01",
                    registration_id="reg-audit-timeout",
                )
                try:
                    grade_invocations = 0

                    def flaky_grade(**_kwargs: Any) -> Any:
                        nonlocal grade_invocations
                        grade_invocations += 1
                        if grade_invocations == 1:
                            raise self.runner.grader_mod.GraderTimeoutError("timed out")
                        return self.runner.grader_mod.GradeOutcome(
                            passed=True,
                            returncode=0,
                            duration_ms=5,
                            rejected_reason="",
                            skipped_entries=0,
                        )

                    runner = self.runner.TwoArmRunner(
                        registration_id="reg-audit-timeout",
                        level="gate0",
                        eval_root=tmp / "eval-root",
                        outcomes_path=tmp / "outcomes.jsonl",
                        transcript_manifest_path=tmp / "manifest.json",
                        registration_repo_root=REPO_ROOT,
                        registration_commit=_repo_head_sha(REPO_ROOT),
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=proxy_factory,
                        arm_loopback_port=18990,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=10_000_000,
                        price_snapshot=_sample_price_snapshot(),
                        executor_fn=lambda _ctx: self.runner.ExecutorSessionResult(
                            transcript="ok", elapsed_ms=10
                        ),
                    )
                    plan = [
                        self.runner.ArmRunSpec(
                            "syn/r", "c-to", "Mem-Min", 0, repo_src, base_commit, tuple(tasks)
                        )
                    ]
                    with mock.patch.object(
                        self.runner.grader_mod, "grade_worktree_copy", side_effect=flaky_grade
                    ):
                        summary = runner.run_all(plan)
                    self.assertFalse(summary["halted_unconfirmed_cleanup"])
                    self.assertEqual(grade_invocations, 4)
                    self.assertEqual(summary["outcomes"][0]["y"], 1)
                    self.assertEqual(summary["outcomes"][0]["invalid_reason"], "")
                finally:
                    ledger.close()
        finally:
            upstream.close()

    def test_reappeared_host_configs_removed_before_sessions_2_and_3_and_relative_paths_refused(
        self,
    ) -> None:
        upstream = _FakeModelUpstream(input_tokens=200, output_tokens=50)
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                base_commit, repo_src, tasks = self._build_cluster_tasks(tmp)
                cfg_dir, hook_sha = _make_shared_host_config_dir(tmp)
                agent_tok = tmp / "agent.token"
                _write_0600(agent_tok, b"agent-tok-reappear")
                _, _, proxy_factory, ledger, _ = _make_proxy_factory_and_ledger(
                    tmp,
                    runner_mod=self.runner,
                    upstream=upstream,
                    total_limit_micros=500_000_000,
                    part_limits={"main": 500_000_000},
                    budget_line="B-01",
                    registration_id="reg-audit-reappear",
                )
                try:
                    # Relative path MUST be refused at TwoArmRunner construction.
                    with self.assertRaisesRegex(ValueError, "absolute"):
                        self.runner.TwoArmRunner(
                            registration_id="reg-audit-reappear",
                            level="gate0",
                            eval_root=Path("relative/eval-root"),
                            outcomes_path=tmp / "outcomes.jsonl",
                            transcript_manifest_path=tmp / "manifest.json",
                            registration_repo_root=REPO_ROOT,
                            registration_commit=_repo_head_sha(REPO_ROOT),
                            shared_host_config_dir=cfg_dir,
                            expected_hook_config_sha256=hook_sha,
                            proxy_factory=proxy_factory,
                            arm_loopback_port=18989,
                            agent_token_source=agent_tok,
                            budget_line="B-01",
                            part="main",
                            c_cap_usd_micros=10_000_000,
                            price_snapshot=_sample_price_snapshot(),
                            executor_fn=lambda _ctx: self.runner.ExecutorSessionResult("ok", 10),
                        )

                    seen_mcp_in_session: list[tuple[str, bool]] = []

                    def exec_reappear(ctx: Any) -> Any:
                        mcp_file = ctx.sandbox.worktree_dir / ".mcp.json"
                        seen_mcp_in_session.append((ctx.subtask.subtask_id, mcp_file.exists()))
                        if ctx.subtask.subtask_id == "s1":
                            # Simulate executor recreating .mcp.json (e.g. git checkout -- .).
                            mcp_file.write_text('{"reappeared":true}\n', encoding="utf-8")
                        prog = ctx.sandbox.worktree_dir / "progress.txt"
                        prev = prog.read_text(encoding="utf-8") if prog.exists() else ""
                        prog.write_text(prev + f"step-{ctx.subtask.subtask_id[1:]}\n", encoding="utf-8")
                        return self.runner.ExecutorSessionResult(transcript="ok", elapsed_ms=10)

                    runner = self.runner.TwoArmRunner(
                        registration_id="reg-audit-reappear",
                        level="gate0",
                        eval_root=tmp / "eval-root",
                        outcomes_path=tmp / "outcomes.jsonl",
                        transcript_manifest_path=tmp / "manifest.json",
                        registration_repo_root=REPO_ROOT,
                        registration_commit=_repo_head_sha(REPO_ROOT),
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=proxy_factory,
                        arm_loopback_port=18989,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=10_000_000,
                        price_snapshot=_sample_price_snapshot(),
                        executor_fn=exec_reappear,
                    )
                    plan = [
                        self.runner.ArmRunSpec(
                            "syn/r", "c-reap", "Mem-Min", 0, repo_src, base_commit, tuple(tasks)
                        )
                    ]
                    summary = runner.run_all(plan)
                    self.assertEqual(
                        seen_mcp_in_session,
                        [("s1", False), ("s2", False), ("s3", False)],
                    )
                    self.assertIn(".mcp.json", summary["outcomes"][0]["moved_paths"])
                    self.assertEqual(summary["outcomes"][0]["y"], 1)
                finally:
                    ledger.close()
        finally:
            upstream.close()

    def test_bwrap_isolation_self_check_fail_closed_record_persistence_and_cleanup_halt(
        self,
    ) -> None:
        from unittest import mock

        upstream = _FakeModelUpstream(input_tokens=200, output_tokens=50)
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                base_commit, repo_src, tasks = self._build_cluster_tasks(tmp)
                cfg_dir, hook_sha = _make_shared_host_config_dir(tmp)
                agent_tok = tmp / "agent.token"
                _write_0600(agent_tok, b"agent-tok-bwrap")
                cred_file = tmp / "secrets" / "key.txt"
                cred_file.parent.mkdir(parents=True, exist_ok=True)
                cred_file.write_text("secret\n", encoding="utf-8")
                _, _, proxy_factory, ledger, _ = _make_proxy_factory_and_ledger(
                    tmp,
                    runner_mod=self.runner,
                    upstream=upstream,
                    total_limit_micros=500_000_000,
                    part_limits={"main": 500_000_000},
                    budget_line="B-01",
                    registration_id="reg-audit-bwrap",
                )
                try:
                    # 1) self_check_bwrap failure fails closed and NEVER downgrades to unisolated runs.
                    exec_called = False

                    def exec_never(_ctx: Any) -> Any:
                        nonlocal exec_called
                        exec_called = True
                        return self.runner.ExecutorSessionResult("ok", 10)

                    runner_fail = self.runner.TwoArmRunner(
                        registration_id="reg-audit-bwrap",
                        level="gate0",
                        eval_root=tmp / "eval-root-fail",
                        outcomes_path=tmp / "outcomes-fail.jsonl",
                        transcript_manifest_path=tmp / "manifest-fail.json",
                        registration_repo_root=REPO_ROOT,
                        registration_commit=_repo_head_sha(REPO_ROOT),
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=proxy_factory,
                        arm_loopback_port=18988,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=10_000_000,
                        price_snapshot=_sample_price_snapshot(),
                        executor_fn=exec_never,
                        require_bwrap_isolation=True,
                        bwrap_forbidden_paths=(cred_file,),
                    )
                    plan = [
                        self.runner.ArmRunSpec(
                            "syn/r", "c-bw", "No-Mem-Matched", 0, repo_src, base_commit, tuple(tasks)
                        ),
                        self.runner.ArmRunSpec(
                            "syn/r", "c-bw", "Mem-Min", 0, repo_src, base_commit, tuple(tasks)
                        ),
                    ]
                    with mock.patch.object(
                        self.runner.bwrap_mod,
                        "self_check_bwrap",
                        side_effect=self.runner.bwrap_mod.BwrapIsolationError("userns blocked"),
                    ):
                        with self.assertRaises(self.runner.bwrap_mod.BwrapIsolationError):
                            runner_fail.run_all(plan)
                    self.assertFalse(exec_called)

                    # 2) Passing self_check persists rsia.bwrap_env.v1; BwrapCleanupError halts plan
                    #    immediately WITHOUT grading or running arm 2!
                    record_path = tmp / "reports" / "bwrap-env.json"
                    seen_cfg: list[Any] = []
                    grade_called = False
                    arms_seen: list[str] = []

                    def exec_bwrap_cleanup_err(ctx: Any) -> Any:
                        arms_seen.append(ctx.arm)
                        seen_cfg.append(ctx.bwrap_config)
                        raise self.runner.bwrap_mod.BwrapCleanupError("orphan unconfirmed")

                    def fail_if_graded(**_kwargs: Any) -> Any:
                        nonlocal grade_called
                        grade_called = True
                        raise AssertionError("grader must not run after BwrapCleanupError")

                    runner_ok = self.runner.TwoArmRunner(
                        registration_id="reg-audit-bwrap",
                        level="gate0",
                        eval_root=tmp / "eval-root-ok",
                        outcomes_path=tmp / "outcomes-ok.jsonl",
                        transcript_manifest_path=tmp / "manifest-ok.json",
                        registration_repo_root=REPO_ROOT,
                        registration_commit=_repo_head_sha(REPO_ROOT),
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=proxy_factory,
                        arm_loopback_port=18988,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=10_000_000,
                        price_snapshot=_sample_price_snapshot(),
                        executor_fn=exec_bwrap_cleanup_err,
                        require_bwrap_isolation=True,
                        bwrap_env_record_path=record_path,
                        bwrap_forbidden_paths=(cred_file,),
                        bwrap_executor_argv=("/usr/bin/true",),
                    )
                    fake_rec = {
                        "schema": self.runner.bwrap_mod.BWRAP_ENV_RECORD_SCHEMA,
                        "bwrap_path": "/usr/bin/bwrap",
                        "bwrap_version": "bubblewrap 0.9.0",
                        "bwrap_sha256": "a" * 64,
                        "self_check_ok": True,
                    }
                    with (
                        mock.patch.object(
                            self.runner.bwrap_mod, "self_check_bwrap", return_value=fake_rec
                        ),
                        mock.patch.object(
                            self.runner.grader_mod, "grade_worktree_copy", side_effect=fail_if_graded
                        ),
                    ):
                        summary = runner_ok.run_all(plan)
                    self.assertTrue(record_path.exists())
                    self.assertEqual(json.loads(record_path.read_text(encoding="utf-8")), fake_rec)
                    self.assertEqual(len(seen_cfg), 1)
                    self.assertIn(cred_file, seen_cfg[0].forbidden_paths)
                    self.assertEqual(seen_cfg[0].forbidden_ancestors, (tmp / "eval-root-ok",))
                    self.assertTrue(summary["halted_unconfirmed_cleanup"])
                    self.assertEqual(summary["stopped_reason"], "cleanup_unconfirmed")
                    self.assertEqual(arms_seen, ["No-Mem-Matched"])
                    self.assertFalse(grade_called)

                    # 3) run_in_bwrap runs ONLY the runner-pinned bwrap_executor_argv and forwards extra_env via config.
                    fake_sb = mock.MagicMock()
                    fake_sb.worktree_dir = tmp / "wt-call"
                    fake_sb.home_dir = tmp / "hm-call"
                    fake_sb.moved_out_dir = tmp / "mv-call"
                    fake_sb.proxy_url = "http://127.0.0.1:18123"
                    fake_sb.arm_loopback_port = 18988
                    captured_call: list[tuple[Any, Any]] = []
                    with mock.patch.object(
                        self.runner.bwrap_mod,
                        "run_in_bwrap_sandbox",
                        side_effect=lambda cfg, argv: (captured_call.append((cfg, list(argv))), "OK")[1],
                    ):
                        res_bw = runner_ok.run_in_bwrap(
                            fake_sb,
                            extra_args=("--version",),
                            extra_env={"TZ": "UTC"},
                            timeout_secs=15.0,
                        )
                    self.assertEqual(res_bw, "OK")
                    self.assertEqual(len(captured_call), 1)
                    self.assertEqual(captured_call[0][0].env, {"TZ": "UTC"})
                    self.assertEqual(captured_call[0][0].timeout_secs, 15.0)
                    self.assertEqual(captured_call[0][1], ["/usr/bin/true", "--version"])
                finally:
                    ledger.close()
        finally:
            upstream.close()

    def test_ruling15_fixed_executor_post_launch_outcomes_timeout_capture_and_mount_segments(
        self,
    ) -> None:
        from unittest import mock

        upstream = _FakeModelUpstream(input_tokens=200, output_tokens=50)
        try:
            with tempfile.TemporaryDirectory(prefix="rsia-r15-run-") as td:
                tmp = Path(td)
                base_commit, repo_src, _tasks = self._build_cluster_tasks(tmp)
                cfg_dir, hook_sha = _make_shared_host_config_dir(tmp)
                agent_tok = tmp / "agent.token"
                _write_0600(agent_tok, b"tok-agent-r15-secret\n")
                cred_file = tmp / "secrets" / "model.key"
                cred_file.parent.mkdir(parents=True, exist_ok=True)
                cred_file.write_text("sk-ant-model-real-key\n", encoding="utf-8")

                _, _, proxy_factory, ledger, _ = _make_proxy_factory_and_ledger(
                    tmp,
                    runner_mod=self.runner,
                    upstream=upstream,
                    total_limit_micros=500_000_000,
                    part_limits={"main": 500_000_000},
                    budget_line="B-01",
                    registration_id="reg-r15",
                )
                try:
                    # 1) Candidate-controlled / relative / worktree / tmp / hook-skipping bwrap_executor_argv MUST fail closed.
                    cand_dir = tmp / "eval-root-r15" / "reg-r15"
                    cand_dir.mkdir(parents=True)
                    cand_prog = cand_dir / "cand.sh"
                    cand_prog.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                    symlink_to_cand = tmp / "link_to_cand"
                    symlink_to_cand.symlink_to(cand_prog)

                    for bad_argv in (
                        [],
                        ["./cand.sh"],
                        ["python3", "-c", "pass"],
                        ["/workspace/run.sh"],
                        ["/home/sandbox/run.sh"],
                        ["/tmp/run.sh"],
                        ["/dev/shm/run.sh"],
                        [str(cand_prog)],
                        [str(symlink_to_cand)],
                        ["/usr/bin/python3", "--no-hooks"],
                    ):
                        with self.subTest(bad_executor_argv=bad_argv):
                            with self.assertRaises(ValueError):
                                self.runner.TwoArmRunner(
                                    registration_id="reg-r15",
                                    level="gate0",
                                    eval_root=tmp / "eval-root-r15",
                                    outcomes_path=tmp / "out-bad.jsonl",
                                    transcript_manifest_path=tmp / "man-bad.json",
                                    registration_repo_root=REPO_ROOT,
                                    registration_commit=_repo_head_sha(REPO_ROOT),
                                    shared_host_config_dir=cfg_dir,
                                    expected_hook_config_sha256=hook_sha,
                                    proxy_factory=proxy_factory,
                                    arm_loopback_port=18988,
                                    agent_token_source=agent_tok,
                                    budget_line="B-01",
                                    part="main",
                                    c_cap_usd_micros=10_000_000,
                                    price_snapshot=_sample_price_snapshot(),
                                    executor_fn=lambda _ctx: self.runner.ExecutorSessionResult(transcript=""),
                                    require_bwrap_isolation=True,
                                    bwrap_executor_argv=bad_argv,
                                )

                    # 2) run_in_bwrap refuses unpinned runner (bwrap_executor_argv=None) and hook-skipping extra_args.
                    runner_unpinned = self.runner.TwoArmRunner(
                        registration_id="reg-r15",
                        level="gate0",
                        eval_root=tmp / "eval-root-unpinned",
                        outcomes_path=tmp / "out-unp.jsonl",
                        transcript_manifest_path=tmp / "man-unp.json",
                        registration_repo_root=REPO_ROOT,
                        registration_commit=_repo_head_sha(REPO_ROOT),
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=proxy_factory,
                        arm_loopback_port=18988,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=10_000_000,
                        price_snapshot=_sample_price_snapshot(),
                        executor_fn=lambda _ctx: self.runner.ExecutorSessionResult(transcript=""),
                        require_bwrap_isolation=True,
                    )
                    fake_sb = mock.MagicMock()
                    fake_sb.worktree_dir = tmp / "eval-root-unpinned" / "wt"
                    fake_sb.home_dir = tmp / "eval-root-unpinned" / "hm"
                    fake_sb.moved_out_dir = tmp / "eval-root-unpinned" / "mv"
                    fake_sb.proxy_url = "http://127.0.0.1:18123"
                    fake_sb.arm_loopback_port = 18988
                    with self.assertRaisesRegex(
                        self.runner.RunnerError, "bwrap_executor_argv must be configured"
                    ):
                        runner_unpinned.run_in_bwrap(fake_sb)

                    # 3) Post-launch semantics via run_bwrap_session:
                    #    - exit 0 + grader fail -> y=0, invalid_reason=""
                    #    - exit 137 (SIGKILL) + grader pass -> y=1, invalid_reason="", ZERO infra reruns!
                    #    - exit 159 (killed/bridge drop) + grader fail -> y=0, invalid_reason="", ZERO infra reruns!
                    #    - BwrapTimeoutError(stdout, stderr, duration_ms) -> y=0, truncated_wall_clock,
                    #      invalid_reason="", latency_ms=duration_ms, transcript_manifest has partial stdout hash!
                    #    - Pre-launch BwrapIsolationError -> infra_failure (reruns max_infra_reruns times).
                    expected_ans = tmp / "expected.txt"
                    expected_ans.write_text("42\n", encoding="utf-8")
                    subtask = self.runner.SubtaskSpec(
                        subtask_id="s1",
                        prompt="solve",
                        answer_file=Path("answer.txt"),
                        expected_answer_path=expected_ans,
                    )

                    scenarios = [
                        ("c-exit0-fail", "rc0_fail"),
                        ("c-kill137-pass", "rc137_pass"),
                        ("c-kill159-fail", "rc159_fail"),
                        ("c-timeout", "timeout"),
                        ("c-prelaunch-err", "prelaunch_err"),
                    ]
                    call_counts: dict[str, int] = {}
                    seen_bwrap_cfgs: list[Any] = []
                    fake_env_rec = self.runner.bwrap_mod.BwrapEnvironmentRecord(
                        schema=self.runner.bwrap_mod.BWRAP_ENV_RECORD_SCHEMA,
                        bwrap_path="/usr/bin/bwrap",
                        bwrap_version="bubblewrap 0.9.0",
                        bwrap_sha256="b" * 64,
                        platform="linux",
                        self_check_ok=True,
                    )

                    runner_ref: list[Any] = []

                    def _exec_via_bwrap(ctx: Any) -> Any:
                        call_counts[ctx.cluster_id] = call_counts.get(ctx.cluster_id, 0) + 1
                        return runner_ref[0].run_bwrap_session(ctx)

                    outcomes_p = tmp / "outcomes-r15.jsonl"
                    manifest_p = tmp / "manifest-r15.json"
                    runner_r15 = self.runner.TwoArmRunner(
                        registration_id="reg-r15",
                        level="gate0",
                        eval_root=tmp / "eval-root-r15-live",
                        outcomes_path=outcomes_p,
                        transcript_manifest_path=manifest_p,
                        registration_repo_root=REPO_ROOT,
                        registration_commit=_repo_head_sha(REPO_ROOT),
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=proxy_factory,
                        arm_loopback_port=18988,
                        agent_token_source=agent_tok,
                        bait_credential="sk-bait-r15-marker",
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=10_000_000,
                        price_snapshot=_sample_price_snapshot(),
                        executor_fn=_exec_via_bwrap,
                        max_infra_reruns=1,
                        require_bwrap_isolation=True,
                        bwrap_forbidden_paths=(cred_file,),
                        bwrap_executor_argv=("/usr/bin/python3", "-I"),
                    )
                    runner_ref.append(runner_r15)

                    with self.assertRaises(self.runner.RunnerError):
                        runner_r15.run_in_bwrap(fake_sb, extra_args=("--skip-hooks",))

                    mode_by_run_idx = [m for _, m in scenarios]
                    step_idx = [0]

                    def _fake_bwrap_run(cfg: Any, argv: Sequence[str]) -> Any:
                        seen_bwrap_cfgs.append((cfg, list(argv)))
                        self.assertEqual(list(argv[:2]), ["/usr/bin/python3", "-I"])
                        # Determine which scenario by cluster order tracked on active call_counts.
                        # Last touched cluster in call_counts is the active one.
                        active_cid = list(call_counts.keys())[-1]
                        mode = dict(scenarios)[active_cid]
                        if mode == "rc0_fail":
                            (cfg.worktree_dir / "answer.txt").write_text("ANSWER: WRONG\n", encoding="utf-8")
                            return self.runner.bwrap_mod.BwrapRunResult(
                                returncode=0,
                                stdout=b"exit0-but-wrong\n",
                                stderr=b"",
                                duration_ms=110,
                                bwrap_env=fake_env_rec,
                            )
                        if mode == "rc137_pass":
                            (cfg.worktree_dir / "answer.txt").write_text("ANSWER: 42\n", encoding="utf-8")
                            return self.runner.bwrap_mod.BwrapRunResult(
                                returncode=137,
                                stdout=b"killed-after-writing-42\n",
                                stderr=b"Killed\n",
                                duration_ms=220,
                                bwrap_env=fake_env_rec,
                            )
                        if mode == "rc159_fail":
                            (cfg.worktree_dir / "answer.txt").write_text("ANSWER: NOPE\n", encoding="utf-8")
                            return self.runner.bwrap_mod.BwrapRunResult(
                                returncode=159,
                                stdout=b"sigsys-or-bridge-drop\n",
                                stderr=b"",
                                duration_ms=330,
                                bwrap_env=fake_env_rec,
                            )
                        if mode == "timeout":
                            raise self.runner.bwrap_mod.BwrapTimeoutError(
                                "wall clock exceeded",
                                stdout=b"partial-transcript-before-timeout\n",
                                stderr=b"stderr-partial\n",
                                duration_ms=4321,
                            )
                        raise self.runner.bwrap_mod.BwrapIsolationError(
                            "sandbox startup failed: execve ENOENT"
                        )

                    plan = [
                        self.runner.ArmRunSpec(
                            "syn/r", cid, "No-Mem-Matched", idx, repo_src, base_commit, (subtask,)
                        )
                        for idx, (cid, _m) in enumerate(scenarios)
                    ]
                    with (
                        mock.patch.object(
                            self.runner.bwrap_mod, "self_check_bwrap", return_value=fake_env_rec
                        ),
                        mock.patch.object(
                            self.runner.bwrap_mod, "run_in_bwrap_sandbox", side_effect=_fake_bwrap_run
                        ),
                    ):
                        summary = runner_r15.run_all(plan)

                    by_cid = {row["cluster_id"]: row for row in summary["outcomes"]}
                    # Exit 0 + grader fail -> y=0, valid, 1 call.
                    self.assertEqual(by_cid["c-exit0-fail"]["y"], 0)
                    self.assertEqual(by_cid["c-exit0-fail"]["invalid_reason"], "")
                    self.assertEqual(call_counts["c-exit0-fail"], 1)

                    # Exit 137 + grader pass -> y=1, valid, ZERO infra reruns!
                    self.assertEqual(by_cid["c-kill137-pass"]["y"], 1)
                    self.assertEqual(by_cid["c-kill137-pass"]["invalid_reason"], "")
                    self.assertEqual(call_counts["c-kill137-pass"], 1)

                    # Exit 159 + grader fail -> y=0, valid, ZERO infra reruns!
                    self.assertEqual(by_cid["c-kill159-fail"]["y"], 0)
                    self.assertEqual(by_cid["c-kill159-fail"]["invalid_reason"], "")
                    self.assertEqual(call_counts["c-kill159-fail"], 1)

                    # Timeout -> y=0, truncated_wall_clock, valid, ZERO infra reruns, duration & partial stdout preserved!
                    self.assertEqual(by_cid["c-timeout"]["y"], 0)
                    self.assertEqual(by_cid["c-timeout"]["truncation_reason"], "truncated_wall_clock")
                    self.assertEqual(by_cid["c-timeout"]["invalid_reason"], "")
                    self.assertEqual(by_cid["c-timeout"]["latency_ms"], 4321)
                    self.assertEqual(call_counts["c-timeout"], 1)
                    manifest = json.loads(manifest_p.read_text(encoding="utf-8"))
                    to_entry = next(e for e in manifest["entries"] if e["cluster_id"] == "c-timeout")
                    self.assertEqual(len(to_entry["subtasks"]), 1)
                    self.assertEqual(
                        to_entry["subtasks"][0]["sha256"],
                        hashlib.sha256(b"partial-transcript-before-timeout\n").hexdigest(),
                    )
                    self.assertEqual(
                        to_entry["subtasks"][0]["bytes"],
                        len(b"partial-transcript-before-timeout\n"),
                    )

                    # Pre-launch BwrapIsolationError -> infra_failure with rerun (1 + max_infra_reruns = 2 calls).
                    self.assertIsNone(by_cid["c-prelaunch-err"]["y"])
                    self.assertEqual(by_cid["c-prelaunch-err"]["invalid_reason"], "infra_failure")
                    self.assertEqual(call_counts["c-prelaunch-err"], 2)

                    # 4) Verify bwrap_config carries forbidden_path_tokens (agent token + bait) and
                    #    mount path segments contain no token, username, or host HOME.
                    first_cfg = seen_bwrap_cfgs[0][0]
                    self.assertIn("tok-agent-r15-secret", first_cfg.forbidden_path_tokens)
                    self.assertIn("sk-bait-r15-marker", first_cfg.forbidden_path_tokens)
                    host_home_real = os.path.realpath(os.environ.get("HOME", ""))
                    uname = os.environ.get("USER", "")
                    for p in (first_cfg.worktree_dir, first_cfg.home_dir):
                        rp = Path(os.path.realpath(p))
                        self.assertNotIn("tok-agent-r15-secret", str(rp))
                        self.assertNotIn("sk-bait-r15-marker", str(rp))
                        if uname:
                            self.assertNotIn(uname, rp.parts)
                        if host_home_real:
                            self.assertFalse(str(rp).startswith(host_home_real + os.sep))
                finally:
                    ledger.close()
        finally:
            upstream.close()

    def test_guarded_dispatch_gate_blocks_tampered_main_before_first_dispatch_and_allows_clean_main(
        self,
    ) -> None:
        upstream = _FakeModelUpstream(input_tokens=200, output_tokens=50)
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                dl = self.runner.dispatch_ledger
                ledger_root = (tmp / "proxy-ledgers").resolve()
                prior_dir = ledger_root / "reports" / "gate0" / "g0-prior"
                prior_dir.mkdir(parents=True, exist_ok=True)
                prior_jsonl = prior_dir / "dispatches.jsonl"
                prior_cfg = dl.HardStopConfig(
                    budget_line="B-01",
                    registration_id="g0-prior",
                    authorization_seq=1,
                    limit_total_usd_micros=720_000_000,
                    part_limits_usd_micros={
                        "smoke": 15_000_000,
                        "pilot": 120_000_000,
                        "canary": 6_720_000,
                        "main": 578_280_000,
                    },
                    dispatches_path=prior_jsonl,
                    inflight_log_path=prior_dir / "inflight.jsonl",
                    ledger_root=ledger_root,
                )
                prior_ledger = dl.HardStopDispatchLedger.initialize_new(prior_cfg)
                try:
                    mp = self.runner.metering_proxy
                    p_bound = mp.BoundDispatchContext(
                        budget_line="B-01",
                        registration_id="g0-prior",
                        preimage=mp.ArmRunPreimage(
                            registration_id="g0-prior",
                            cluster_id="c-prior",
                            arm="Mem-Min",
                            candidate_id=None,
                            run_index=0,
                            attempt_no=0,
                        ),
                        part="pilot",
                        attempt_no=0,
                        c_cap_usd_micros=None,
                    )
                    p_ctx = mp.PreForwardContext(bound_context=p_bound, reserve_u=5_000)
                    tok = prior_ledger.before_forward(p_ctx)
                    prior_ledger.after_settle(
                        p_ctx,
                        tok,
                        settled_usd_micros=1_000,
                        settled_by="usage",
                        terminal_reason="completed",
                    )
                    prior_ledger.stop_dispatch(reason="reauthorized")
                finally:
                    prior_ledger.close()

                clean_prior_bytes = prior_jsonl.read_bytes()
                host_cfg_text = (
                    REPO_ROOT / "governance" / "host-config-paths.txt"
                ).read_text(encoding="utf-8")
                prior_auth_rel, prior_auth_text = _auth_json_rel_and_doc(
                    budget_line="B-01",
                    registration_id="g0-prior",
                    authorization_seq=1,
                    limit_usd_micros=720_000_000,
                    parts={
                        "smoke": 15_000_000,
                        "pilot": 120_000_000,
                        "canary": 6_720_000,
                        "main": 578_280_000,
                    },
                )
                curr_bad_auth_rel, curr_bad_auth_text = _auth_json_rel_and_doc(
                    budget_line="B-01",
                    registration_id="g0-curr",
                    authorization_seq=2,
                    limit_usd_micros=500_000_000,
                    parts={"main": 500_000_000},
                )
                curr_ok_auth_rel, curr_ok_auth_text = _auth_json_rel_and_doc(
                    budget_line="B-01",
                    registration_id="g0-curr-ok",
                    authorization_seq=2,
                    limit_usd_micros=500_000_000,
                    parts={"main": 500_000_000},
                )
                repo = tmp / "git-repo-bad"
                repo.mkdir()
                _git_init_and_commit(
                    repo,
                    {
                        "governance/host-config-paths.txt": host_cfg_text,
                        "reports/gate0/g0-prior/dispatches.jsonl": clean_prior_bytes.decode("utf-8"),
                        prior_auth_rel: prior_auth_text,
                        curr_bad_auth_rel: curr_bad_auth_text,
                    },
                )
                subprocess.run(
                    ["git", "-C", str(repo), "update-ref", "refs/remotes/origin/main", "HEAD"],
                    check=True,
                    capture_output=True,
                )
                repo_ok = tmp / "git-repo-ok"
                repo_ok.mkdir()
                _git_init_and_commit(
                    repo_ok,
                    {
                        "governance/host-config-paths.txt": host_cfg_text,
                        "reports/gate0/g0-prior/dispatches.jsonl": clean_prior_bytes.decode("utf-8"),
                        prior_auth_rel: prior_auth_text,
                        curr_ok_auth_rel: curr_ok_auth_text,
                    },
                )
                subprocess.run(
                    ["git", "-C", str(repo_ok), "update-ref", "refs/remotes/origin/main", "HEAD"],
                    check=True,
                    capture_output=True,
                )

                base_commit, repo_src, tasks = self._build_cluster_tasks(tmp)
                cfg_dir, hook_sha = _make_shared_host_config_dir(tmp)
                agent_tok = tmp / "agent.token"
                _write_0600(agent_tok, b"agent-tok-guard")
                cred_file = tmp / "cred.txt"
                _write_0600(cred_file, b"sk-test-guard")

                # Tamper settled_usd_micros from 1000 to 999 in the proxy's prior dispatches.jsonl!
                tampered_row = json.loads(clean_prior_bytes.decode("utf-8").strip())
                tampered_row["settled_usd_micros"] = 999
                prior_jsonl.write_text(json.dumps(tampered_row, sort_keys=True) + "\n", encoding="utf-8")
                cur_dir = ledger_root / "reports" / "gate0" / "g0-curr"
                cur_dir.mkdir(parents=True, exist_ok=True)
                lcfg = dl.HardStopConfig(
                    budget_line="B-01",
                    registration_id="g0-curr",
                    authorization_seq=2,
                    limit_total_usd_micros=500_000_000,
                    part_limits_usd_micros={"main": 500_000_000},
                    dispatches_path=cur_dir / "dispatches.jsonl",
                    inflight_log_path=cur_dir / "inflight.jsonl",
                    ledger_root=ledger_root,
                    prior_authorizations=(
                        dl.PriorAuthorizationSpec(
                            authorization_seq=1,
                            dispatches_path=prior_jsonl,
                            part_names=("smoke", "pilot", "canary", "main"),
                            registration_id="g0-prior",
                        ),
                    ),
                )
                ledger = dl.HardStopDispatchLedger.initialize_new(lcfg)
                try:
                    proxy_factory = self.runner.make_bound_proxy_factory(
                        model_endpoint=f"http://{upstream.host}:{upstream.port}/v1/messages",
                        network_allowlist=(f"{upstream.host}:{upstream.port}",),
                        prices=_sample_price_snapshot(),
                        profile_max_output_tokens=2000,
                        ledger=ledger,
                        repo_root=repo,
                        expected_main_commit=_repo_head_sha(repo),
                        expected_model_version=upstream.model,
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type", "accept", "user-agent"),
                        credential_file=cred_file,
                    )

                    seen_stop_codes: list[tuple[int, str]] = []

                    def exec_call_proxy(ctx: Any) -> Any:
                        req = urllib.request.Request(
                            f"{ctx.proxy_url}/v1/messages",
                            data=json.dumps({"model": upstream.model, "max_tokens": 500}).encode("utf-8"),
                            headers={
                                "Host": f"{upstream.host}:{upstream.port}",
                                "Content-Type": "application/json",
                            },
                            method="POST",
                        )
                        try:
                            with urllib.request.urlopen(req, timeout=5) as resp:
                                self.assertEqual(resp.status, 200)
                        except urllib.error.HTTPError as err:
                            try:
                                body = json.loads(err.read().decode("utf-8"))
                                seen_stop_codes.append((err.code, str(body.get("error", ""))))
                                raise self.runner.ProxyHardStopSignal(
                                    body.get("error", "pre_dispatch_failed"),
                                    body.get("layers_hit", (1,)),
                                )
                            finally:
                                err.close()
                        return self.runner.ExecutorSessionResult("ok", 10)

                    runner = self.runner.TwoArmRunner(
                        registration_id="g0-curr",
                        level="gate0",
                        eval_root=tmp / "eval-root-bad",
                        outcomes_path=tmp / "outcomes-bad.jsonl",
                        transcript_manifest_path=tmp / "manifest-bad.json",
                        registration_repo_root=repo,
                        registration_commit=_repo_head_sha(repo),
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=proxy_factory,
                        arm_loopback_port=18987,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=10_000_000,
                        price_snapshot=_sample_price_snapshot(),
                        executor_fn=exec_call_proxy,
                    )
                    summary_bad = runner.run_all(
                        [
                            self.runner.ArmRunSpec(
                                "syn/r", "c-g", "Mem-Min", 0, repo_src, base_commit, tuple(tasks)
                            )
                        ]
                    )
                    self.assertEqual(summary_bad["result"], "invalid_budget_stopped")
                    self.assertEqual(len(upstream.requests), 0)
                    self.assertEqual(len(seen_stop_codes), 1)
                    self.assertEqual(seen_stop_codes[0], (403, "main_dispatch_mismatch"))
                finally:
                    ledger.close()

                # Now test a clean second ledger root whose prior matches main -> first dispatch succeeds!
                ledger_root2 = (tmp / "proxy-ledgers-ok").resolve()
                prior_dir2 = ledger_root2 / "reports" / "gate0" / "g0-prior"
                shutil.copytree(prior_dir, prior_dir2)
                for marker in prior_dir2.glob(".dispatch-successor-*"):
                    marker.unlink()
                prior_jsonl2 = prior_dir2 / "dispatches.jsonl"
                prior_jsonl2.write_bytes(clean_prior_bytes)
                cur_dir2 = ledger_root2 / "reports" / "gate0" / "g0-curr-ok"
                cur_dir2.mkdir(parents=True, exist_ok=True)
                lcfg2 = dl.HardStopConfig(
                    budget_line="B-01",
                    registration_id="g0-curr-ok",
                    authorization_seq=2,
                    limit_total_usd_micros=500_000_000,
                    part_limits_usd_micros={"main": 500_000_000},
                    dispatches_path=cur_dir2 / "dispatches.jsonl",
                    inflight_log_path=cur_dir2 / "inflight.jsonl",
                    ledger_root=ledger_root2,
                    prior_authorizations=(
                        dl.PriorAuthorizationSpec(
                            authorization_seq=1,
                            dispatches_path=prior_jsonl2,
                            part_names=("smoke", "pilot", "canary", "main"),
                            registration_id="g0-prior",
                        ),
                    ),
                )
                ledger2 = dl.HardStopDispatchLedger.initialize_new(lcfg2)
                try:
                    proxy_factory2 = self.runner.make_bound_proxy_factory(
                        model_endpoint=f"http://{upstream.host}:{upstream.port}/v1/messages",
                        network_allowlist=(f"{upstream.host}:{upstream.port}",),
                        prices=_sample_price_snapshot(),
                        profile_max_output_tokens=2000,
                        ledger=ledger2,
                        repo_root=repo_ok,
                        expected_main_commit=_repo_head_sha(repo_ok),
                        expected_model_version=upstream.model,
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type", "accept", "user-agent"),
                        credential_file=cred_file,
                    )

                    def exec_ok_call(ctx: Any) -> Any:
                        req = urllib.request.Request(
                            f"{ctx.proxy_url}/v1/messages",
                            data=json.dumps({"model": upstream.model, "max_tokens": 500}).encode("utf-8"),
                            headers={
                                "Host": f"{upstream.host}:{upstream.port}",
                                "Content-Type": "application/json",
                            },
                            method="POST",
                        )
                        with urllib.request.urlopen(req, timeout=5) as resp:
                            self.assertEqual(resp.status, 200)
                        prog = ctx.sandbox.worktree_dir / "progress.txt"
                        prev = prog.read_text(encoding="utf-8") if prog.exists() else ""
                        prog.write_text(prev + f"step-{ctx.subtask.subtask_id[1:]}\n", encoding="utf-8")
                        return self.runner.ExecutorSessionResult("ok", 10)

                    runner_ok = self.runner.TwoArmRunner(
                        registration_id="g0-curr-ok",
                        level="gate0",
                        eval_root=tmp / "eval-root-ok",
                        outcomes_path=tmp / "outcomes-ok.jsonl",
                        transcript_manifest_path=tmp / "manifest-ok.json",
                        registration_repo_root=repo_ok,
                        registration_commit=_repo_head_sha(repo_ok),
                        shared_host_config_dir=cfg_dir,
                        expected_hook_config_sha256=hook_sha,
                        proxy_factory=proxy_factory2,
                        arm_loopback_port=18986,
                        agent_token_source=agent_tok,
                        budget_line="B-01",
                        part="main",
                        c_cap_usd_micros=10_000_000,
                        price_snapshot=_sample_price_snapshot(),
                        executor_fn=exec_ok_call,
                    )
                    summary_ok = runner_ok.run_all(
                        [
                            self.runner.ArmRunSpec(
                                "syn/r", "c-g", "Mem-Min", 0, repo_src, base_commit, tuple(tasks)
                            )
                        ]
                    )
                    self.assertIsNone(summary_ok["stopped_reason"])
                    self.assertEqual(summary_ok["outcomes"][0]["y"], 1)
                    self.assertEqual(len(upstream.requests), 3)
                finally:
                    ledger2.close()
        finally:
            upstream.close()


class MandatoryDispatchGateEnforcementTests(unittest.TestCase):
    """Enforces that no paid non-loopback call or runner proxy can bypass GuardedDispatchGate + online validator."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.runner = _load_module("rsia_two_arm_runner", RUNNER_DIR / "runner.py")

    def _make_ledger_and_repo(self, tmp: Path, *, reg_id: str = "g0-enforce-1") -> tuple[Any, Path, str, str]:
        dl = self.runner.dispatch_ledger
        ledger_root = (tmp / "ledgers").resolve()
        ldir = ledger_root / "reports" / "gate0" / reg_id
        cfg = dl.HardStopConfig(
            budget_line="B-01",
            registration_id=reg_id,
            authorization_seq=1,
            limit_total_usd_micros=10_000_000,
            part_limits_usd_micros={"main": 10_000_000},
            dispatches_path=ldir / "dispatches.jsonl",
            inflight_log_path=ldir / "inflight.jsonl",
            ledger_root=ledger_root,
        )
        ledger = dl.HardStopDispatchLedger.initialize_new(cfg)
        auth_rel, auth_text = _auth_json_rel_and_doc(
            budget_line="B-01",
            registration_id=reg_id,
            authorization_seq=1,
            limit_usd_micros=10_000_000,
            parts={"main": 10_000_000},
        )
        repo = (tmp / "repo").resolve()
        main_sha = _git_init_and_commit(repo, {auth_rel: auth_text})
        subprocess.run(
            ["git", "-C", str(repo), "update-ref", "refs/remotes/origin/main", main_sha],
            check=True,
            capture_output=True,
        )
        return ledger, repo, main_sha, auth_rel

    def test_factory_constructs_guarded_gate_internally_and_rejects_raw_or_non_ledger_with_zero_sockets(
        self,
    ) -> None:
        """Gate 1: make_bound_proxy_factory rejects pre-built dispatch_gate / non-ledger / bad commit without opening a port."""
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            ledger, repo, main_sha, _auth_rel = self._make_ledger_and_repo(tmp)
            self.addCleanup(ledger.close)
            cred_file = tmp / "cred.key"
            _write_0600(cred_file, b"sk-test-gate1")

            with mock.patch.object(
                self.runner.metering_proxy, "MeteringProxyServer", wraps=self.runner.metering_proxy.MeteringProxyServer
            ) as spy_proxy:
                # Passing raw ledger via old dispatch_gate= kwarg fails immediately, opening zero ports.
                with self.assertRaises(TypeError):
                    self.runner.make_bound_proxy_factory(  # type: ignore[call-arg]
                        model_endpoint="http://127.0.0.1:18080/v1/messages",
                        network_allowlist=("127.0.0.1:18080",),
                        prices=_sample_price_snapshot(),
                        profile_max_output_tokens=2000,
                        dispatch_gate=ledger,
                        expected_model_version="syn-model-20260101",
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type",),
                        credential_file=cred_file,
                    )

                # Passing a duck-typed fake gate or pre-wrapped GuardedDispatchGate as ledger= raises TypeError.
                class _StubGate:
                    budget_line = "B-01"

                    def before_forward(self, _ctx: Any) -> Any:
                        raise AssertionError("unreachable")

                    def after_settle(self, *_args: Any, **_kwargs: Any) -> None:
                        raise AssertionError("unreachable")

                pre_wrapped = self.runner.make_guarded_dispatch_gate(
                    ledger, repo_root=repo, expected_main_commit=main_sha
                )
                for bad_ledger in (_StubGate(), pre_wrapped, None, "not-a-ledger"):
                    with self.subTest(bad_ledger=type(bad_ledger).__name__):
                        with self.assertRaises(TypeError):
                            self.runner.make_bound_proxy_factory(
                                model_endpoint="http://127.0.0.1:18080/v1/messages",
                                network_allowlist=("127.0.0.1:18080",),
                                prices=_sample_price_snapshot(),
                                profile_max_output_tokens=2000,
                                ledger=bad_ledger,
                                repo_root=repo,
                                expected_main_commit=main_sha,
                                expected_model_version="syn-model-20260101",
                                allowed_request_body_keys=("model", "max_tokens"),
                                allowed_request_headers=("content-type",),
                                credential_file=cred_file,
                            )

                # Invalid expected_main_commit raises ValueError at factory construction.
                with self.assertRaises(ValueError):
                    self.runner.make_bound_proxy_factory(
                        model_endpoint="http://127.0.0.1:18080/v1/messages",
                        network_allowlist=("127.0.0.1:18080",),
                        prices=_sample_price_snapshot(),
                        profile_max_output_tokens=2000,
                        ledger=ledger,
                        repo_root=repo,
                        expected_main_commit="not-a-40-hex-sha",
                        expected_model_version="syn-model-20260101",
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type",),
                        credential_file=cred_file,
                    )
                self.assertEqual(spy_proxy.call_count, 0)

            # Valid ledger constructs GuardedDispatchGate internally; spawned proxy carries GuardedDispatchGate.
            factory = self.runner.make_bound_proxy_factory(
                model_endpoint="http://127.0.0.1:18080/v1/messages",
                network_allowlist=("127.0.0.1:18080",),
                prices=_sample_price_snapshot(),
                profile_max_output_tokens=2000,
                ledger=ledger,
                repo_root=repo,
                expected_main_commit=main_sha,
                expected_model_version="syn-model-20260101",
                allowed_request_body_keys=("model", "max_tokens"),
                allowed_request_headers=("content-type",),
                credential_file=cred_file,
            )
            mp = self.runner.metering_proxy
            bound = mp.BoundDispatchContext(
                budget_line="B-01",
                registration_id="g0-enforce-1",
                preimage=mp.ArmRunPreimage(
                    registration_id="g0-enforce-1",
                    cluster_id="c-1",
                    arm="Mem-Min",
                    candidate_id=None,
                    run_index=0,
                    attempt_no=0,
                ),
                part="main",
                attempt_no=0,
                c_cap_usd_micros=1_000_000,
            )
            proxy = factory(bound)
            try:
                self.assertIsInstance(
                    proxy.config.dispatch_gate,
                    self.runner.main_dispatch_verify_mod.GuardedDispatchGate,
                )
            finally:
                proxy.close()

    def test_metering_proxy_refuses_non_loopback_without_guarded_gate_while_allowing_loopback_raw_ledger(
        self,
    ) -> None:
        """Gate 2: non-loopback model_endpoint requires GuardedDispatchGate at construction; loopback + raw ledger unchanged."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            ledger, repo, main_sha, _auth_rel = self._make_ledger_and_repo(tmp)
            self.addCleanup(ledger.close)
            cred_file = tmp / "cred.key"
            _write_0600(cred_file, b"sk-test-gate2")
            mp = self.runner.metering_proxy
            bound = mp.BoundDispatchContext(
                budget_line="B-01",
                registration_id="g0-enforce-1",
                preimage=mp.ArmRunPreimage(
                    registration_id="g0-enforce-1",
                    cluster_id="c-1",
                    arm="Mem-Min",
                    candidate_id=None,
                    run_index=0,
                    attempt_no=0,
                ),
                part="main",
                attempt_no=0,
                c_cap_usd_micros=1_000_000,
            )

            # Non-loopback HTTPS endpoint + raw HardStopDispatchLedger -> ValueError at construction!
            with self.assertRaisesRegex(ValueError, "GuardedDispatchGate"):
                mp.MeteringProxyServer(
                    mp.MeteringProxyConfig(
                        model_endpoint="https://api.example.invalid/v1/messages",
                        network_allowlist=("api.example.invalid",),
                        prices=mp.PriceSnapshot.from_dict(_sample_price_snapshot()),
                        profile_max_output_tokens=2000,
                        bound_context=bound,
                        dispatch_gate=ledger,
                        expected_model_version="syn-model-20260101",
                        allowed_request_body_keys=("model", "max_tokens"),
                        allowed_request_headers=("content-type",),
                        credential_file=cred_file,
                    )
                )

            # Non-loopback HTTPS endpoint + genuine GuardedDispatchGate -> constructs cleanly!
            guarded = self.runner.make_guarded_dispatch_gate(
                ledger, repo_root=repo, expected_main_commit=main_sha
            )
            p_remote = mp.MeteringProxyServer(
                mp.MeteringProxyConfig(
                    model_endpoint="https://api.example.invalid/v1/messages",
                    network_allowlist=("api.example.invalid",),
                    prices=mp.PriceSnapshot.from_dict(_sample_price_snapshot()),
                    profile_max_output_tokens=2000,
                    bound_context=bound,
                    dispatch_gate=guarded,
                    expected_model_version="syn-model-20260101",
                    allowed_request_body_keys=("model", "max_tokens"),
                    allowed_request_headers=("content-type",),
                    credential_file=cred_file,
                )
            )
            self.assertEqual(p_remote.port, 0)

            # Loopback endpoint + raw HardStopDispatchLedger -> still allowed unchanged!
            p_loop = mp.MeteringProxyServer(
                mp.MeteringProxyConfig(
                    model_endpoint="http://127.0.0.1:18080/v1/messages",
                    network_allowlist=("127.0.0.1:18080",),
                    prices=mp.PriceSnapshot.from_dict(_sample_price_snapshot()),
                    profile_max_output_tokens=2000,
                    bound_context=bound,
                    dispatch_gate=ledger,
                    expected_model_version="syn-model-20260101",
                    allowed_request_body_keys=("model", "max_tokens"),
                    allowed_request_headers=("content-type",),
                    credential_file=cred_file,
                )
            )
            self.assertEqual(p_loop.port, 0)

    def test_scan_eval_runner_metering_proxy_server_only_in_runner_factory_and_loopback_smoke(
        self,
    ) -> None:
        """Gate 3: in non-test code under eval/runner/, MeteringProxyServer( appears only in runner.py's factory and lc02a_smoke.py."""
        import ast

        allowed_files = {"runner.py", "lc02a_smoke.py"}
        found_call_files: set[str] = set()
        for py_path in sorted(RUNNER_DIR.rglob("*.py")):
            if py_path.name.startswith("test_") or py_path.name.endswith("_test.py"):
                continue
            rel = py_path.relative_to(RUNNER_DIR).as_posix()
            text = py_path.read_text(encoding="utf-8")
            tree = ast.parse(text, filename=str(py_path))

            # Check raw text mentions of "MeteringProxyServer(" outside allowed files.
            if "MeteringProxyServer(" in text:
                found_call_files.add(rel)
                self.assertIn(
                    rel,
                    allowed_files,
                    f"unexpected MeteringProxyServer( call in eval/runner/{rel}",
                )

            # AST verification: collect every Call to MeteringProxyServer and verify its enclosing function.
            def _walk(node: ast.AST, fn_stack: tuple[str, ...]) -> None:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    next_stack = (*fn_stack, node.name)
                else:
                    next_stack = fn_stack
                if isinstance(node, ast.Call):
                    func = node.func
                    is_mps = (
                        (isinstance(func, ast.Name) and func.id == "MeteringProxyServer")
                        or (isinstance(func, ast.Attribute) and func.attr == "MeteringProxyServer")
                    )
                    if is_mps:
                        found_call_files.add(rel)
                        self.assertIn(
                            rel,
                            allowed_files,
                            f"AST found MeteringProxyServer() call in disallowed file eval/runner/{rel}",
                        )
                        if rel == "runner.py":
                            self.assertIn(
                                "make_bound_proxy_factory",
                                next_stack,
                                f"MeteringProxyServer() in runner.py must be inside make_bound_proxy_factory, got {next_stack}",
                            )
                        elif rel == "lc02a_smoke.py":
                            self.assertIn("127.0.0.1", text)
                for child in ast.iter_child_nodes(node):
                    _walk(child, next_stack)

            _walk(tree, ())

        self.assertIn("runner.py", found_call_files)

    def test_make_verified_bound_proxy_factory_requires_effective_true_and_binds_exact_commit(
        self,
    ) -> None:
        """Gate 4: online validator check and gate construction happen in one function; effective=False/None/missing constructs no proxy."""
        from unittest import mock

        upstream = _FakeModelUpstream()
        self.addCleanup(upstream.close)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            ledger, repo, main_sha, auth_rel = self._make_ledger_and_repo(tmp)
            self.addCleanup(ledger.close)
            cred_file = tmp / "cred.key"
            _write_0600(cred_file, b"sk-test-gate4")

            fake_validator = tmp / "fake_budget_validator.py"
            state_file = tmp / "validator_response.json"
            argv_log = tmp / "validator_argv.json"
            fake_validator.write_text(
                "import json, pathlib, sys\n"
                f"pathlib.Path({str(argv_log)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n"
                f"cfg = json.loads(pathlib.Path({str(state_file)!r}).read_text(encoding='utf-8'))\n"
                "print(json.dumps(cfg['report']))\n"
                "raise SystemExit(int(cfg['rc']))\n",
                encoding="utf-8",
            )

            def _base_report(
                *,
                history_overrides: dict[str, Any] | None = None,
                **overrides: Any,
            ) -> dict[str, Any]:
                entry: dict[str, Any] = {
                    "path": auth_rel,
                    "valid": True,
                    "effective": True,
                    "budget_line": "B-01",
                    "registration_id": "g0-enforce-1",
                    "authorization_seq": 1,
                    "limit_usd_micros": 10_000_000,
                }
                entry.update(overrides)
                history: dict[str, Any] = {
                    "main_ref": "refs/remotes/origin/main",
                    "main_commit": main_sha,
                    "commit_is_main_head": True,
                    "main_is_github_head": True,
                }
                if history_overrides:
                    history.update(history_overrides)
                return {"valid": True, "history": history, "files": [entry]}

            # All failure cases MUST raise PreDispatchCheckError and NEVER construct make_bound_proxy_factory!
            refuse_cases = [
                ("effective_false", 0, _base_report(effective=False)),
                ("effective_none", 0, _base_report(effective=None)),
                (
                    "effective_missing",
                    0,
                    {
                        "valid": True,
                        "history": _base_report()["history"],
                        "files": [
                            {k: v for k, v in _base_report()["files"][0].items() if k != "effective"}
                        ],
                    },
                ),
                ("report_invalid", 0, {**_base_report(), "valid": False}),
                ("nonzero_exit", 1, _base_report()),
                ("missing_main_commit", 0, _base_report(history_overrides={"main_commit": None})),
                ("not_main_head", 0, _base_report(history_overrides={"commit_is_main_head": False})),
                ("not_github_head", 0, _base_report(history_overrides={"main_is_github_head": False})),
                ("wrong_budget_line", 0, _base_report(budget_line="B-12")),
                ("wrong_limit_usd_micros", 0, _base_report(limit_usd_micros=9_999_999)),
            ]
            for label, rc, report in refuse_cases:
                with self.subTest(case=label):
                    state_file.write_text(json.dumps({"rc": rc, "report": report}), encoding="utf-8")
                    with mock.patch.object(
                        self.runner, "make_bound_proxy_factory", wraps=self.runner.make_bound_proxy_factory
                    ) as spy_factory:
                        with self.assertRaises(self.runner.PreDispatchCheckError):
                            self.runner.make_verified_bound_proxy_factory(
                                ledger=ledger,
                                repo_root=repo,
                                authorization_file=auth_rel,
                                model_endpoint=f"http://{upstream.host}:{upstream.port}/v1/messages",
                                network_allowlist=(f"{upstream.host}:{upstream.port}",),
                                prices=_sample_price_snapshot(),
                                profile_max_output_tokens=2000,
                                expected_model_version=upstream.model,
                                allowed_request_body_keys=("model", "max_tokens"),
                                allowed_request_headers=("content-type", "accept", "user-agent"),
                                credential_file=cred_file,
                                validator_script=fake_validator,
                            )
                        self.assertEqual(spy_factory.call_count, 0)

            # Passing case: effective is True -> invokes validator with --verify-git-commit and binds exact main_sha!
            state_file.write_text(json.dumps({"rc": 0, "report": _base_report()}), encoding="utf-8")
            factory, returned_sha = self.runner.make_verified_bound_proxy_factory(
                ledger=ledger,
                repo_root=repo,
                authorization_file=auth_rel,
                model_endpoint=f"http://{upstream.host}:{upstream.port}/v1/messages",
                network_allowlist=(f"{upstream.host}:{upstream.port}",),
                prices=_sample_price_snapshot(),
                profile_max_output_tokens=2000,
                expected_model_version=upstream.model,
                allowed_request_body_keys=("model", "max_tokens"),
                allowed_request_headers=("content-type", "accept", "user-agent"),
                credential_file=cred_file,
                validator_script=fake_validator,
            )
            self.assertEqual(returned_sha, main_sha)
            passed_argv = json.loads(argv_log.read_text(encoding="utf-8"))
            self.assertIn("--verify-git-commit", passed_argv)
            self.assertIn("--repo-root", passed_argv)
            self.assertIn("--main-ref", passed_argv)
            self.assertIn("--commit", passed_argv)

            # Dispatching one call through the constructed proxy succeeds through the live GuardedDispatchGate!
            mp = self.runner.metering_proxy
            bound = mp.BoundDispatchContext(
                budget_line="B-01",
                registration_id="g0-enforce-1",
                preimage=mp.ArmRunPreimage(
                    registration_id="g0-enforce-1",
                    cluster_id="c-1",
                    arm="Mem-Min",
                    candidate_id=None,
                    run_index=0,
                    attempt_no=0,
                ),
                part="main",
                attempt_no=0,
                c_cap_usd_micros=1_000_000,
            )
            proxy = factory(bound)
            try:
                self.assertIsInstance(
                    proxy.config.dispatch_gate,
                    self.runner.main_dispatch_verify_mod.GuardedDispatchGate,
                )
                req = urllib.request.Request(
                    f"{proxy.base_url}/v1/messages",
                    data=json.dumps({"model": upstream.model, "max_tokens": 200}).encode("utf-8"),
                    headers={
                        "Host": f"{upstream.host}:{upstream.port}",
                        "Content-Type": "application/json",
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                self.assertEqual(len(upstream.requests), 1)
            finally:
                proxy.close()

    def test_guarded_dispatch_gate_constructs_cleanly_via_runner_import_path(self) -> None:
        """Constructing GuardedDispatchGate via runner with a ledger imported through package path avoids split-module TypeError."""
        import importlib

        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
        pkg_dl = importlib.import_module("eval.runner.dispatch_ledger")
        pkg_runner = importlib.import_module("eval.runner.runner")
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            ledger_root = (tmp / "ledgers").resolve()
            ldir = ledger_root / "reports" / "gate0" / "g0-pkg-import"
            cfg = pkg_dl.HardStopConfig(
                budget_line="B-01",
                registration_id="g0-pkg-import",
                authorization_seq=1,
                limit_total_usd_micros=5_000_000,
                part_limits_usd_micros={"main": 5_000_000},
                dispatches_path=ldir / "dispatches.jsonl",
                inflight_log_path=ldir / "inflight.jsonl",
                ledger_root=ledger_root,
            )
            ledger = pkg_dl.HardStopDispatchLedger.initialize_new(cfg)
            self.addCleanup(ledger.close)
            auth_rel, auth_text = _auth_json_rel_and_doc(
                budget_line="B-01",
                registration_id="g0-pkg-import",
                authorization_seq=1,
                limit_usd_micros=5_000_000,
                parts={"main": 5_000_000},
            )
            repo = (tmp / "repo").resolve()
            main_sha = _git_init_and_commit(repo, {auth_rel: auth_text})
            subprocess.run(
                ["git", "-C", str(repo), "update-ref", "refs/remotes/origin/main", main_sha],
                check=True,
                capture_output=True,
            )
            gate = pkg_runner.make_guarded_dispatch_gate(
                ledger, repo_root=repo, expected_main_commit=main_sha
            )
            self.assertIsInstance(gate, pkg_runner.main_dispatch_verify_mod.GuardedDispatchGate)

            # A spoofed class with the same name defined outside dispatch_ledger.py MUST still raise TypeError.
            class HardStopDispatchLedger:
                budget_line = "B-01"
                config = cfg

            with self.assertRaises(TypeError):
                pkg_runner.make_guarded_dispatch_gate(
                    HardStopDispatchLedger(), repo_root=repo, expected_main_commit=main_sha
                )

    def test_pre_forward_decision_accepts_reloaded_sibling_and_rejects_spoofed_class(
        self,
    ) -> None:
        """Reloaded sibling metering_proxy.py PreForwardDecision is accepted; spoofed class is rejected."""
        mdv = self.runner.main_dispatch_verify_mod
        mp = self.runner.metering_proxy
        pkg_mp = importlib.import_module("eval.runner.metering_proxy")
        allowed_classes = mp._pre_forward_decision_classes()
        self.assertIsInstance(mp.PreForwardDecision(allowed=True), allowed_classes)
        self.assertIsInstance(pkg_mp.PreForwardDecision(allowed=True), allowed_classes)

        # Spoofed class with identical name defined outside metering_proxy.py MUST be rejected.
        class PreForwardDecision:
            allowed = True
            http_status = 200
            reason = ""
            layers_hit = ()

        self.assertNotIsInstance(PreForwardDecision(), allowed_classes)

        # Even if sys.modules["rsia_metering_proxy"] is reloaded to a fresh module object,
        # _active_metering_proxy() resolves to that fresh sibling copy (and ignores unrelated fakes).
        prev = sys.modules.get("rsia_metering_proxy")
        try:
            sys.modules["rsia_metering_proxy"] = pkg_mp
            self.assertIs(mdv._active_metering_proxy(), pkg_mp)
            self.assertIsInstance(
                mdv._active_metering_proxy().PreForwardDecision(allowed=False, http_status=403, reason="x"),
                pkg_mp._pre_forward_decision_classes(),
            )
            fake_mod = type(sys)("rsia_metering_proxy")
            fake_mod.__file__ = "/tmp/not_metering_proxy.py"
            sys.modules["rsia_metering_proxy"] = fake_mod
            self.assertIs(mdv._active_metering_proxy(), mdv.metering_proxy)
        finally:
            if prev is not None:
                sys.modules["rsia_metering_proxy"] = prev
            else:
                sys.modules.pop("rsia_metering_proxy", None)


if __name__ == "__main__":
    unittest.main()
