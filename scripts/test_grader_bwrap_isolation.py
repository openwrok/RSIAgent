"""Cross-platform offline unit tests for grader bwrap isolation (plan2:P0-5, plan2:D-44, plan2:D-80, plan2:D-85, plan2:D-121).

Verifies no-bridge bwrap configuration, bounded /tmp and /home/sandbox tmpfs
mounts, absence of socket bridges and proxy/token environment variables,
grader-only workspace command execution rules, fail-closed refusal when bwrap
is unavailable (killing any skip-bwrap mutation on every platform), exception
and spawn-errno mapping, and TwoArmRunner grader-bwrap interlock/forbidden-path
wiring.

Live Linux kernel tests (running real /usr/bin/bwrap against host secret,
outcomes table, proxy port, and sibling hidden-dir attacks) live in
eval/tests/test_grader_bwrap_linux.py and are exercised in sandbox-bwrap CI.
"""

from __future__ import annotations

import errno
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
BWRAP_PATH = ROOT / "eval" / "runner" / "bwrap_isolation.py"
GRADER_PATH = ROOT / "eval" / "runner" / "grader.py"
RUNNER_PATH = ROOT / "eval" / "runner" / "runner.py"
SANDBOX_PATH = ROOT / "eval" / "runner" / "sandbox.py"
HOST_CONFIG_PATHS_FILE = ROOT / "governance" / "host-config-paths.txt"


def _load_mod(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        existing_file = getattr(existing, "__file__", None)
        if existing_file and os.path.realpath(existing_file) == os.path.realpath(str(path)):
            return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    previous, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = previous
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


def _make_task_repo(root: Path, name: str = "task-repo") -> tuple[Path, str]:
    repo = root / name
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    return repo, _git(repo, "rev-parse", "HEAD")


class GraderBwrapIsolationOfflineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bi = _load_mod("rsia_bwrap_isolation", BWRAP_PATH)
        cls.grader = _load_mod("rsia_runner_grader", GRADER_PATH)
        cls.runner = _load_mod("rsia_two_arm_runner", RUNNER_PATH)
        cls.sb = _load_mod("rsia_runner_sandbox", SANDBOX_PATH)

    def test_no_bridge_config_env_and_bwrap_argv_enforce_isolation_contract(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="rsia-gbw-cfg-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        grade_dir = root / "work"
        grade_dir.mkdir()
        host_secret = root / "secrets" / "api.key"
        host_secret.parent.mkdir()
        host_secret.write_text("sk-fake-secret\n", encoding="utf-8")
        outcomes_file = root / "eval-out" / "outcomes.jsonl"
        outcomes_file.parent.mkdir()
        outcomes_file.write_text('{"k":1}\n', encoding="utf-8")
        other_hidden = root / "other-task-hidden"
        other_hidden.mkdir()
        (other_hidden / "test_other.py").write_text("SECRET=1\n", encoding="utf-8")

        # 1) Invalid combinations fail closed.
        with self.assertRaises(self.bi.BwrapIsolationError):
            self.bi.BwrapSandboxConfig(
                worktree_dir=grade_dir,
                home_dir=None,
                proxy_port=18080,
                arm_port=None,
                enable_network_bridge=False,
            )
        with self.assertRaises(self.bi.BwrapIsolationError):
            self.bi.BwrapSandboxConfig(
                worktree_dir=grade_dir,
                home_dir=None,
                proxy_port=None,
                arm_port=19090,
                enable_network_bridge=False,
            )
        with self.assertRaises(self.bi.BwrapIsolationError):
            self.bi.BwrapSandboxConfig(
                worktree_dir=grade_dir,
                home_dir=grade_dir,
                proxy_port=None,
                arm_port=None,
                enable_network_bridge=False,
            )
        with self.assertRaises(self.bi.BwrapIsolationError):
            self.bi.BwrapSandboxConfig(
                worktree_dir=grade_dir,
                home_dir=None,
                sock_dir=root / "sock",
                enable_network_bridge=False,
            )
        with self.assertRaises(self.bi.BwrapIsolationError):
            self.bi.BwrapSandboxConfig(
                worktree_dir=grade_dir,
                home_dir=None,
                enable_network_bridge=False,
                home_tmpfs_size_bytes=0,
            )
        with self.assertRaises(self.bi.BwrapIsolationError):
            self.bi.BwrapSandboxConfig(
                worktree_dir=grade_dir,
                home_dir=None,
                enable_network_bridge=False,
                home_tmpfs_size_bytes=True,  # type: ignore[arg-type]
            )
        with self.assertRaises(self.bi.BwrapIsolationError):
            self.bi.BwrapSandboxConfig(
                worktree_dir=grade_dir,
                home_dir=None,
                enable_network_bridge=False,
                home_tmpfs_size_bytes=self.bi.MAX_TMPFS_HOME_SIZE_BYTES + 1,
            )
        # Agent-session bridge mode still forbids allow_workspace_command and home_tmpfs_size_bytes.
        home_d = root / "agent-home"
        home_d.mkdir()
        with self.assertRaises(self.bi.BwrapIsolationError):
            self.bi.BwrapSandboxConfig(
                worktree_dir=grade_dir,
                home_dir=home_d,
                proxy_port=18080,
                arm_port=19090,
                enable_network_bridge=True,
                allow_workspace_command=True,
            )
        with self.assertRaises(self.bi.BwrapIsolationError):
            self.bi.BwrapSandboxConfig(
                worktree_dir=grade_dir,
                home_dir=home_d,
                proxy_port=18080,
                arm_port=19090,
                enable_network_bridge=True,
                home_tmpfs_size_bytes=1024,
            )

        # 2) No-bridge env excludes proxy/token/bait vars and rejects them in extra_env.
        env = self.bi.validate_sandbox_env(
            proxy_port=None,
            arm_port=None,
            enable_network_bridge=False,
        )
        for absent_key in (
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "http_proxy",
            "https_proxy",
            "NO_PROXY",
            "no_proxy",
            "RSIA_AGENT_TOKEN_FILE",
            "RSIA_SCAN_BAIT",
        ):
            self.assertNotIn(absent_key, env)
            with self.assertRaises(self.bi.BwrapIsolationError):
                self.bi.validate_sandbox_env(
                    proxy_port=None,
                    arm_port=None,
                    enable_network_bridge=False,
                    extra_env={absent_key: "http://127.0.0.1:9999"},
                )
        self.assertEqual(env["HOME"], self.bi.CONTAINER_HOME)
        self.assertEqual(env["TMPDIR"], "/tmp")
        self.assertEqual(env["XDG_CONFIG_HOME"], f"{self.bi.CONTAINER_HOME}/.config")
        self.assertEqual(env["XDG_CACHE_HOME"], f"{self.bi.CONTAINER_HOME}/.cache")
        self.assertEqual(env["XDG_DATA_HOME"], f"{self.bi.CONTAINER_HOME}/.local/share")

        # 3) Mount validation rejects any ro_bind or worktree overlapping forbidden paths.
        res_wt, res_hm, res_sk, res_ro = self.bi.validate_mount_sources(
            worktree_dir=grade_dir,
            home_dir=None,
            sock_dir=None,
            ro_bind_paths=(),
            forbidden_paths=(host_secret, outcomes_file, other_hidden),
            forbidden_ancestors=(root / "eval-out",),
        )
        self.assertEqual(res_wt, Path(os.path.realpath(grade_dir)))
        self.assertIsNone(res_hm)
        self.assertIsNone(res_sk)
        self.assertEqual(res_ro, ())

        for bad_ro in (host_secret, outcomes_file, other_hidden):
            with self.assertRaises(self.bi.BwrapIsolationError):
                self.bi.validate_mount_sources(
                    worktree_dir=grade_dir,
                    home_dir=None,
                    sock_dir=None,
                    ro_bind_paths=(bad_ro,),
                    forbidden_paths=(host_secret, outcomes_file, other_hidden),
                )

        # 4) build_bwrap_argv in no-bridge mode: bounded /tmp + /home/sandbox tmpfs, no sock bind,
        #    rw only /workspace, ro /, no-bridge PID-1 launcher, safe workspace/bare commands allowed.
        cfg = self.bi.BwrapSandboxConfig(
            worktree_dir=grade_dir,
            home_dir=None,
            proxy_port=None,
            arm_port=None,
            enable_network_bridge=False,
            home_tmpfs_size_bytes=self.bi.DEFAULT_TMPFS_HOME_SIZE_BYTES,
            allow_workspace_command=True,
            discard_output=True,
        )
        for ok_cmd in (
            ["./run_tests.sh"],
            ["scripts/check.sh", "--fast"],
            ["python3", "-m", "unittest"],
            ["/usr/bin/python3", "-I", "-c", "pass"],
        ):
            argv = self.bi.build_bwrap_argv(
                config=cfg,
                command_argv=ok_cmd,
                resolved_worktree=res_wt,
                resolved_home=None,
                resolved_sock_dir=None,
                resolved_ro_binds=(),
                sandbox_env=env,
                python_exe=Path("/usr/bin/python3"),
            )
            sep_idx = argv.index("--")
            bwrap_flags = argv[:sep_idx]
            self.assertIn("--unshare-net", bwrap_flags)
            self.assertNotIn(self.bi.CONTAINER_SOCK_DIR, bwrap_flags)
            # Bounded /tmp and /home/sandbox tmpfs both present.
            tmp_idx = bwrap_flags.index("/tmp")
            self.assertEqual(
                bwrap_flags[tmp_idx - 3 : tmp_idx + 1],
                ["--size", str(self.bi.DEFAULT_TMPFS_TMP_SIZE_BYTES), "--tmpfs", "/tmp"],
            )
            tmpfs_home_indices = [
                i
                for i in range(1, len(bwrap_flags))
                if bwrap_flags[i - 1] == "--tmpfs" and bwrap_flags[i] == self.bi.CONTAINER_HOME
            ]
            self.assertEqual(len(tmpfs_home_indices), 1)
            home_idx = tmpfs_home_indices[0]
            self.assertEqual(
                bwrap_flags[home_idx - 3 : home_idx + 1],
                [
                    "--size",
                    str(self.bi.DEFAULT_TMPFS_HOME_SIZE_BYTES),
                    "--tmpfs",
                    self.bi.CONTAINER_HOME,
                ],
            )
            # Only ONE --bind mount: grade_dir -> /workspace.
            bind_indices = [i for i, tok in enumerate(bwrap_flags) if tok == "--bind"]
            self.assertEqual(len(bind_indices), 1)
            self.assertEqual(
                bwrap_flags[bind_indices[0] : bind_indices[0] + 3],
                ["--bind", str(res_wt), self.bi.CONTAINER_WORKSPACE],
            )
            self.assertEqual(bwrap_flags[sep_idx - 2 : sep_idx], ["--remount-ro", "/"])
            launcher_script = argv[sep_idx + 5]
            self.assertEqual(launcher_script, self.bi._SANDBOX_PID1_NO_BRIDGE_SCRIPT)
            launcher_cfg = json.loads(argv[sep_idx + 6])
            self.assertNotIn("proxy_port", launcher_cfg)
            self.assertNotIn("arm_port", launcher_cfg)
            self.assertNotIn("proxy_sock", launcher_cfg)
            self.assertNotIn("arm_sock", launcher_cfg)
            self.assertTrue(launcher_cfg["discard_output"])
            expected_cmd0 = (
                self.bi.resolve_sandbox_executable(ok_cmd[0])
                if os.path.isabs(ok_cmd[0])
                else ok_cmd[0]
            )
            self.assertEqual(launcher_cfg["argv"], [expected_cmd0, *ok_cmd[1:]])

        # Escaping or tmp/home/sock command paths are still refused even with allow_workspace_command=True.
        for bad_cmd in (
            ["../escape.sh"],
            ["sub/../../escape.sh"],
            ["/home/sandbox/evil.sh"],
            ["/run/rsia-sock/evil"],
            ["/dev/shm/evil"],
            ["/tmp/rsia-nonexistent-container-evil"],
        ):
            with self.assertRaises(self.bi.BwrapIsolationError):
                self.bi.build_bwrap_argv(
                    config=cfg,
                    command_argv=bad_cmd,
                    resolved_worktree=res_wt,
                    resolved_home=None,
                    resolved_sock_dir=None,
                    resolved_ro_binds=(),
                    sandbox_env=env,
                    python_exe=Path("/usr/bin/python3"),
                )

    def test_grade_worktree_copy_use_bwrap_fails_closed_and_never_skips_bwrap(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="rsia-gbw-grade-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_task_repo(root)
        submission = root / "submission"
        submission.mkdir()
        (submission / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
        hidden_dir = root / "hidden-tests"
        hidden_dir.mkdir()
        (hidden_dir / "test_hidden.py").write_text(
            "import app; assert app.VALUE == 2\n", encoding="utf-8"
        )
        host_secret = root / "secrets" / "model.key"
        host_secret.parent.mkdir()
        host_secret.write_text("sk-fake-secret\n", encoding="utf-8")
        outcomes_file = root / "eval-root" / "outcomes.jsonl"
        outcomes_file.parent.mkdir()
        outcomes_file.write_text('{"ok":1}\n', encoding="utf-8")
        other_hidden = root / "other-task-hidden"
        other_hidden.mkdir()
        (other_hidden / "other_test.py").write_text("SECRET=1\n", encoding="utf-8")

        # 1) On non-Linux (simulated darwin), use_bwrap=True MUST fail closed with GraderError
        #    and NEVER fall back to unisolated _run_supervisor_process!
        #    If a mutant skips bwrap, the command runs on host and returns passed=True -> RED!
        with (
            mock.patch.object(self.bi.sys, "platform", "darwin"),
            mock.patch.object(
                self.grader,
                "_run_supervisor_process",
                side_effect=AssertionError("must never bypass bwrap to host supervisor"),
            ),
        ):
            with self.assertRaisesRegex(self.grader.GraderError, "bwrap"):
                self.grader.grade_worktree_copy(
                    repo_source=repo,
                    base_commit=base_commit,
                    worktree_dir=submission,
                    test_command=[sys.executable, "-I", "test_hidden.py"],
                    timeout_secs=10.0,
                    hidden_tests_dir=hidden_dir,
                    use_bwrap=True,
                    bwrap_forbidden_paths=(host_secret, outcomes_file, other_hidden),
                )

        # 2) With stubbed run_in_bwrap_sandbox, verify:
        #    - grading tree + hidden test overlay happened OUTSIDE bwrap before run_in_bwrap_sandbox;
        #    - run_in_bwrap_sandbox receives no-bridge config with bounded tmpfs HOME and all
        #      forbidden paths (host secret, outcomes, other hidden dir, submission, hidden_dir, repo);
        #    - _run_supervisor_process is NEVER called directly;
        #    - tmp_root is deleted completely on exit.
        seen_calls: list[tuple[Any, list[str], bool, bool, Path]] = []

        def _fake_run_in_bwrap(cfg: Any, cmd_argv: Any) -> Any:
            grade_wt = Path(cfg.worktree_dir)
            has_sub = (grade_wt / "app.py").is_file() and "VALUE = 2" in (
                grade_wt / "app.py"
            ).read_text(encoding="utf-8")
            has_hid = (grade_wt / "test_hidden.py").is_file()
            seen_calls.append((cfg, list(cmd_argv), has_sub, has_hid, grade_wt.parent))
            # Verify full offline mount/env/argv validation passes on the real config.
            res_wt, res_hm, res_sk, res_ro = self.bi.validate_mount_sources(
                worktree_dir=cfg.worktree_dir,
                home_dir=cfg.home_dir,
                sock_dir=cfg.sock_dir,
                ro_bind_paths=cfg.ro_bind_paths,
                forbidden_paths=cfg.forbidden_paths,
                forbidden_ancestors=cfg.forbidden_ancestors,
                forbidden_path_tokens=cfg.forbidden_path_tokens,
            )
            sb_env = self.bi.validate_sandbox_env(
                proxy_port=cfg.proxy_port,
                arm_port=cfg.arm_port,
                extra_env=cfg.env,
                enable_network_bridge=cfg.enable_network_bridge,
            )
            argv = self.bi.build_bwrap_argv(
                config=cfg,
                command_argv=cmd_argv,
                resolved_worktree=res_wt,
                resolved_home=res_hm,
                resolved_sock_dir=res_sk,
                resolved_ro_binds=res_ro,
                sandbox_env=sb_env,
                python_exe=Path("/usr/bin/python3"),
            )
            self.assertIn("--unshare-net", argv)
            self.assertNotIn(self.bi.CONTAINER_SOCK_DIR, argv)
            self.assertIn(self.bi.CONTAINER_HOME, argv)
            return self.bi.BwrapRunResult(
                returncode=0,
                stdout=b"",
                stderr=b"",
                duration_ms=17,
                bwrap_env=self.bi.BwrapEnvironmentRecord(
                    schema=self.bi.BWRAP_ENV_RECORD_SCHEMA,
                    bwrap_path="/usr/bin/bwrap",
                    bwrap_version="bubblewrap 0.9.0",
                    bwrap_sha256="a" * 64,
                    platform="linux",
                    self_check_ok=True,
                ),
            )

        with (
            mock.patch.object(self.bi, "run_in_bwrap_sandbox", side_effect=_fake_run_in_bwrap),
            mock.patch.object(
                self.grader,
                "_run_supervisor_process",
                side_effect=AssertionError("host supervisor must not be invoked when use_bwrap=True"),
            ),
        ):
            outcome = self.grader.grade_worktree_copy(
                repo_source=repo,
                base_commit=base_commit,
                worktree_dir=submission,
                test_command=[sys.executable, "-I", "test_hidden.py"],
                timeout_secs=15.0,
                hidden_tests_dir=hidden_dir,
                use_bwrap=True,
                bwrap_forbidden_paths=(host_secret, outcomes_file, other_hidden),
            )
        self.assertTrue(outcome.passed)
        self.assertEqual(outcome.returncode, 0)
        self.assertEqual(outcome.duration_ms, 17)
        self.assertEqual(len(seen_calls), 1)
        cfg, cmd_argv, has_sub, has_hid, tmp_root_seen = seen_calls[0]
        self.assertTrue(has_sub)
        self.assertTrue(has_hid)
        self.assertFalse(cfg.enable_network_bridge)
        self.assertIsNone(cfg.home_dir)
        self.assertIsNone(cfg.proxy_port)
        self.assertIsNone(cfg.arm_port)
        self.assertIsNone(cfg.sock_dir)
        self.assertTrue(cfg.allow_workspace_command)
        self.assertTrue(cfg.discard_output)
        self.assertEqual(cfg.home_tmpfs_size_bytes, self.bi.DEFAULT_TMPFS_HOME_SIZE_BYTES)
        for must_forbid in (host_secret, outcomes_file, other_hidden, submission, hidden_dir, repo):
            self.assertIn(must_forbid, cfg.forbidden_paths)
        self.assertEqual(cmd_argv, [sys.executable, "-I", "test_hidden.py"])
        self.assertFalse(tmp_root_seen.exists())

    def test_grade_worktree_copy_bwrap_error_and_spawn_errno_mapping(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="rsia-gbw-err-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_task_repo(root)
        submission = root / "submission"
        submission.mkdir()
        (submission / "app.py").write_text("VALUE = 2\n", encoding="utf-8")

        # BwrapCleanupError -> GraderCleanupError (halts runner immediately).
        with mock.patch.object(
            self.bi,
            "run_in_bwrap_sandbox",
            side_effect=self.bi.BwrapCleanupError("unconfirmed ECHILD"),
        ):
            with self.assertRaises(self.grader.GraderCleanupError):
                self.grader.grade_worktree_copy(
                    repo_source=repo,
                    base_commit=base_commit,
                    worktree_dir=submission,
                    test_command=["./run.sh"],
                    timeout_secs=10.0,
                    use_bwrap=True,
                )

        # BwrapTimeoutError -> GraderTimeoutError (in-place grader retry, NOT GraderCleanupError).
        with mock.patch.object(
            self.bi,
            "run_in_bwrap_sandbox",
            side_effect=self.bi.BwrapTimeoutError("timed out", duration_ms=1000),
        ):
            with self.assertRaises(self.grader.GraderTimeoutError) as cm_to:
                self.grader.grade_worktree_copy(
                    repo_source=repo,
                    base_commit=base_commit,
                    worktree_dir=submission,
                    test_command=["./run.sh"],
                    timeout_secs=10.0,
                    use_bwrap=True,
                )
            self.assertNotIsInstance(cm_to.exception, self.grader.GraderCleanupError)

        # BwrapCommandSpawnError(ENOENT) for in-tree relative command with healthy control -> task failure rc=127.
        fake_ok = self.bi.BwrapRunResult(
            returncode=0,
            stdout=b"",
            stderr=b"",
            duration_ms=3,
            bwrap_env=self.bi.BwrapEnvironmentRecord(
                schema=self.bi.BWRAP_ENV_RECORD_SCHEMA,
                bwrap_path="/usr/bin/bwrap",
                bwrap_version="bubblewrap 0.9.0",
                bwrap_sha256="b" * 64,
                platform="linux",
                self_check_ok=True,
            ),
        )
        with (
            mock.patch.object(
                self.bi,
                "run_in_bwrap_sandbox",
                side_effect=[
                    self.bi.BwrapCommandSpawnError(
                        "missing ./missing.sh",
                        spawn_errno=errno.ENOENT,
                        spawn_error="No such file or directory",
                        duration_ms=5,
                    ),
                    fake_ok,
                ],
            ),
            mock.patch.object(self.grader, "_verify_control_spawn_healthy", return_value=True),
        ):
            out_enoent = self.grader.grade_worktree_copy(
                repo_source=repo,
                base_commit=base_commit,
                worktree_dir=submission,
                test_command=["./missing.sh"],
                timeout_secs=10.0,
                use_bwrap=True,
            )
        self.assertFalse(out_enoent.passed)
        self.assertEqual(out_enoent.returncode, 127)
        self.assertEqual(out_enoent.spawn_errno_name, "ENOENT")

        # Host resource spawn errno (EAGAIN) MUST remain GraderError even if control check would succeed.
        with (
            mock.patch.object(
                self.bi,
                "run_in_bwrap_sandbox",
                side_effect=[
                    self.bi.BwrapCommandSpawnError(
                        "EAGAIN",
                        spawn_errno=errno.EAGAIN,
                        spawn_error="Resource temporarily unavailable",
                        duration_ms=5,
                    ),
                    fake_ok,
                ],
            ),
            mock.patch.object(self.grader, "_verify_control_spawn_healthy", return_value=True),
        ):
            with self.assertRaises(self.grader.GraderError) as cm_eagain:
                self.grader.grade_worktree_copy(
                    repo_source=repo,
                    base_commit=base_commit,
                    worktree_dir=submission,
                    test_command=["./missing.sh"],
                    timeout_secs=10.0,
                    use_bwrap=True,
                )
            self.assertNotIsInstance(cm_eagain.exception, self.grader.GraderTimeoutError)

        # Supervisor parser accepts valid int bridge_spawn_errno and rejects non-int.
        ok_spawn_line = (
            json.dumps(
                {
                    "timed_out": False,
                    "returncode": 1,
                    "duration_ms": 4,
                    "cleanup_confirmed": True,
                    "bridge_started": False,
                    "bridge_error": "No such file",
                    "bridge_spawn_errno": errno.ENOENT,
                }
            ).encode("utf-8")
            + b"\n"
        )
        parsed = self.bi._parse_supervisor_result(0, ok_spawn_line)
        self.assertEqual(parsed["bridge_spawn_errno"], errno.ENOENT)

        bad_spawn_line = (
            json.dumps(
                {
                    "timed_out": False,
                    "returncode": 1,
                    "duration_ms": 4,
                    "cleanup_confirmed": True,
                    "bridge_started": False,
                    "bridge_error": "bad",
                    "bridge_spawn_errno": "2",
                }
            ).encode("utf-8")
            + b"\n"
        )
        with self.assertRaises(self.bi.BwrapCleanupError):
            self.bi._parse_supervisor_result(0, bad_spawn_line)

    def test_two_arm_runner_enables_grader_bwrap_and_passes_all_forbidden_paths(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="rsia-gbw-runner-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_task_repo(root)
        reg_repo = root / "reg-repo"
        reg_repo.mkdir()
        _git(reg_repo, "init", "-b", "main")
        (reg_repo / "governance").mkdir()
        (reg_repo / "governance" / "host-config-paths.txt").write_bytes(
            HOST_CONFIG_PATHS_FILE.read_bytes()
        )
        _git(reg_repo, "add", ".")
        _git(reg_repo, "commit", "-m", "reg")
        reg_commit = _git(reg_repo, "rev-parse", "HEAD")

        host_cfg_dir = root / "host-config"
        host_cfg_dir.mkdir()
        moved_list = [
            ln.strip()
            for ln in HOST_CONFIG_PATHS_FILE.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        (host_cfg_dir / "hooks.json").write_text('{"hooks":{}}\n', encoding="utf-8")
        (host_cfg_dir / "mcp.json").write_text('{"mcpServers":{}}\n', encoding="utf-8")
        (host_cfg_dir / "moved-paths.json").write_text(json.dumps(moved_list) + "\n", encoding="utf-8")
        _, hook_sha = self.sb.compute_host_config_digest(host_cfg_dir)
        agent_tok = root / "agent.token"
        agent_tok.write_text("agent-token-test\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        price_snap = {
            "input_per_million_usd_micros": 1_000_000,
            "output_per_million_usd_micros": 2_000_000,
            "cached_input_per_million_usd_micros": 500_000,
            "cache_write_per_million_usd_micros": 1_250_000,
        }

        eval_root = root / "eval-root"
        outcomes_path = root / "outcomes" / "outcomes.jsonl"
        manifest_path = root / "outcomes" / "transcript_manifest.json"
        hidden_a = root / "hidden-a"
        hidden_b = root / "hidden-b"
        hidden_a.mkdir()
        hidden_b.mkdir()
        (hidden_a / "t_a.py").write_text("assert True\n", encoding="utf-8")
        (hidden_b / "t_b.py").write_text("assert True\n", encoding="utf-8")

        class _FakeNonLoopbackProxy:
            upstream_is_loopback = False
            expected_model_version = "model-v1"
            config = type(
                "Cfg",
                (),
                {
                    "expected_model_version": "model-v1",
                    "ledger_path": root / "ledger" / "dispatches.jsonl",
                },
            )()
            proxy_url = "http://127.0.0.1:18080"
            base_url = "http://127.0.0.1:18080"
            proxy_port = 18080
            arm_port = 19090

            def start(self) -> None:
                return None

            def close(self) -> None:
                return None

            def dispatch_stop_status(self, _arm_run_id: str) -> dict[str, Any]:
                return {"ledger_stopped": False, "stop_reason": None, "gate_refusals": []}

            def recorded_arm_run_ids(self) -> frozenset[str]:
                return frozenset()

            def arm_state(self, _arm_run_id: str) -> dict[str, Any]:
                return {
                    "input_tokens": 10,
                    "output_tokens": 5,
                    "usage_by_category": {
                        "input": 10,
                        "output": 5,
                        "cached_input": 0,
                        "cache_write": 0,
                    },
                    "cost_usd_micros": 100,
                    "usage_incomplete_requests": 0,
                    "over_reserve_requests": 0,
                    "unclassified_usage_requests": 0,
                    "request_model_mismatch_requests": 0,
                    "response_model_mismatch_requests": 0,
                    "token_cap_exceeded": False,
                    "truncation_reason": "none",
                    "models_seen": ["model-v1"],
                }

        def _make_plan() -> list[Any]:
            return [
                self.runner.ArmRunSpec(
                    repo="syn/repo",
                    cluster_id="c1",
                    arm="no_mem_matched",
                    run_index=0,
                    repo_source=repo,
                    base_commit=base_commit,
                    subtasks=(
                        self.runner.SubtaskSpec(
                            subtask_id="c1-s1",
                            prompt="p1",
                            test_command=[sys.executable, "-I", "t_a.py"],
                            hidden_tests_dir=hidden_a,
                            grader_timeout_secs=10.0,
                        ),
                        self.runner.SubtaskSpec(
                            subtask_id="c1-s2",
                            prompt="p2",
                            test_command=[sys.executable, "-I", "t_b.py"],
                            hidden_tests_dir=hidden_b,
                            grader_timeout_secs=10.0,
                        ),
                    ),
                )
            ]

        import contextlib, ctypes, fcntl, hashlib, stat

        rb = self.runner._active_rsia_backend()
        mig_dir = ROOT / "crates" / "evo-storage" / "migrations"
        real_digests = {
            m: hashlib.sha256((mig_dir / m).read_bytes()).hexdigest()
            for m in sorted(rb.REQUIRED_KERNEL_SCHEMA_MIGRATIONS)
        }
        stub_health_json = json.dumps(
            {
                "version": "0.2.0",
                "git_sha": rb.REQUIRED_KERNEL_COMMIT_SHA,
                "schema_digests": real_digests,
                "guarantee_tier": "default_local_single_tenant",
                "bank_epoch_id": None,
            },
            separators=(",", ":"),
        )
        c_esc = lambda s: s.replace("\\", "\\\\").replace('"', '\\"')
        stub_c = root / "rsia_gbw_stub.c"
        stub_bin = root / "rsia-gbw-stub"
        stub_c.write_text(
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
            "static volatile sig_atomic_t g_stop = 0;\n"
            "static void on_sig(int s) { (void)s; g_stop = 1; }\n"
            "static void send_json(int fd, const char *st, const char *body) {\n"
            "  char hdr[512];\n"
            "  size_t blen = strlen(body);\n"
            '  int n = snprintf(hdr, sizeof(hdr), "HTTP/1.1 %s\\r\\nContent-Type: application/json\\r\\nContent-Length: %zu\\r\\nConnection: close\\r\\n\\r\\n", st, blen);\n'
            "  if (n > 0) { ssize_t _w1 = write(fd, hdr, (size_t)n); (void)_w1; }\n"
            "  ssize_t _w2 = write(fd, body, blen); (void)_w2;\n"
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
            "int main(int argc, char **argv) {\n"
            '  if (argc >= 2 && strcmp(argv[1], "--version") == 0) { puts("rsia 0.2.0"); return 0; }\n'
            '  if (argc >= 2 && strcmp(argv[1], "mcp") == 0) {\n'
            "    char line[4096];\n"
            "    while (fgets(line, sizeof(line), stdin)) {\n"
            '      if (strstr(line, "\\"initialize\\"")) { puts("{\\"jsonrpc\\":\\"2.0\\",\\"id\\":1,\\"result\\":{\\"protocolVersion\\":\\"2025-06-18\\",\\"capabilities\\":{},\\"serverInfo\\":{\\"name\\":\\"rsia\\",\\"version\\":\\"0.2.0\\"}}}"); fflush(stdout); }\n'
            '      else if (strstr(line, "\\"tools/list\\"")) { puts("{\\"jsonrpc\\":\\"2.0\\",\\"id\\":2,\\"result\\":{\\"tools\\":[{\\"name\\":\\"evo_prepare\\"}]}}"); fflush(stdout); }\n'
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
            "    if (dbp) { int df = open(dbp, O_CREAT | O_WRONLY, 0600); if (df >= 0) close(df); }\n"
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
            "      char req[8192]; ssize_t n = read(cfd, req, sizeof(req) - 1);\n"
            "      if (n > 0) {\n"
            "        req[n] = '\\0'; char m[16] = {0}, path[256] = {0}; sscanf(req, \"%15s %255s\", m, path);\n"
            '        if (strcmp(path, "/healthz") == 0) send_json(cfd, "200 OK", "{\\"ok\\":true}");\n'
            '        else if (!check_auth(req, tok)) send_json(cfd, "401 Unauthorized", "{\\"error\\":\\"unauthorized\\"}");\n'
            f'        else if (strcmp(path, "/v1/health") == 0) send_json(cfd, "200 OK", "{c_esc(stub_health_json)}");\n'
            '        else send_json(cfd, "404 Not Found", "{\\"error\\":\\"not_found\\"}");\n'
            "      }\n"
            "      shutdown(cfd, SHUT_WR);\n"
            "      close(cfd);\n"
            "    }\n"
            "    close(sfd); return 0;\n"
            "  }\n"
            "  return 2;\n"
            "}\n",
            encoding="utf-8",
        )
        subprocess.run(["cc", "-O1", "-Wall", "-Wextra", "-o", str(stub_bin), str(stub_c)], check=True)
        os.chmod(stub_bin, 0o755)
        stub_sha = rb.sha256_file(stub_bin)

        @contextlib.contextmanager
        def _linux_seam() -> Any:
            if sys.platform.startswith("linux"):
                yield
                return
            lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
            lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
            lib.proc_pidpath.restype = ctypes.c_int

            def _mac_spawn(exec_fd: int, argv_tail: Any, *, env: Any, stdin: Any = subprocess.DEVNULL, stdout: Any = None, stderr: Any = None) -> subprocess.Popen[bytes]:
                fd_st = os.fstat(exec_fd)
                if not stat.S_ISREG(fd_st.st_mode) or fd_st.st_uid != os.geteuid() or stat.S_IMODE(fd_st.st_mode) != 0o500:
                    raise rb.PaidKernelIdentityError("invalid staged fd")
                p_bytes = fcntl.fcntl(exec_fd, 50, b"\x00" * 1024).split(b"\x00", 1)[0]
                return subprocess.Popen(["rsia", *argv_tail], executable=p_bytes.decode("utf-8"), stdin=stdin, stdout=stdout, stderr=stderr, env=dict(env))

            def _mac_stat_exe(pid: int) -> tuple[int, int]:
                buf = ctypes.create_string_buffer(4096)
                if lib.proc_pidpath(int(pid), buf, 4096) <= 0:
                    raise FileNotFoundError(f"pid {pid} gone")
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

        with _linux_seam(), mock.patch.object(rb, "REGISTERED_KERNEL_BINARY_SHA256", stub_sha):
            gbw_handle = rb.verify_registered_kernel_binary_for_paid_entry(
                rsia_binary=stub_bin, expected_binary_sha256=stub_sha
            )
            try:
                class _FakeBoundNonLoopbackProxyFactory:
                    def __init__(self) -> None:
                        self.ledger_instance_id = "f" * 64
                        self._bindings: dict[str, dict[str, str]] = {}

                    def __call__(self, _bound: Any) -> Any:
                        return _FakeNonLoopbackProxy()

                    def record_kernel_attempt(
                        self, *, arm_run_id: str, kernel_binary_sha256: str
                    ) -> dict[str, str]:
                        rec = {
                            "ledger_instance_id": self.ledger_instance_id,
                            "arm_run_id": arm_run_id,
                            "kernel_binary_sha256": kernel_binary_sha256,
                            "attempt_nonce": hashlib.sha256(arm_run_id.encode("utf-8")).hexdigest(),
                        }
                        self._bindings[arm_run_id] = dict(rec)
                        return rec

                    def kernel_attempt_binding(self, arm_run_id: str) -> dict[str, str] | None:
                        rec = self._bindings.get(arm_run_id)
                        return None if rec is None else dict(rec)

                    def recorded_kernel_attempt_ids(self) -> frozenset[str]:
                        return frozenset(self._bindings)

                fake_pf = _FakeBoundNonLoopbackProxyFactory()
                common_kw: dict[str, Any] = {
                    "level": "gate0",
                    "eval_root": eval_root,
                    "outcomes_path": outcomes_path,
                    "transcript_manifest_path": manifest_path,
                    "registration_repo_root": reg_repo,
                    "registration_commit": reg_commit,
                    "shared_host_config_dir": host_cfg_dir,
                    "expected_hook_config_sha256": hook_sha,
                    "proxy_factory": fake_pf,
                    "kernel_handle": gbw_handle,
                    "agent_token_source": agent_tok,
                    "budget_line": "B-01",
                    "part": "main",
                    "c_cap_usd_micros": 10_000_000,
                    "price_snapshot": price_snap,
                    "expected_model_version": "model-v1",
                    "bwrap_executor_argv": ("/usr/bin/true",),
                }

                # 1) require_bwrap_isolation=True enables grader bwrap isolation by default.
                runner_on = self.runner.TwoArmRunner(
                    registration_id="g0-gbw-1",
                    require_bwrap_isolation=True,
                    **common_kw,
                )
                self.assertTrue(runner_on._grader_isolation_enabled)
                # Non-loopback interlock MUST allow plan with test_command when grader bwrap is enabled AND handle child is live.
                gbw_handle.start_arm_attempt(
                    arm_run_id="gbw-il-check",
                    instance_dir=root / "gbw-il-inst" / "gbw-il-check",
                    arm="No-Mem-Matched",
                    namespace="ns-gbw-il",
                    actor="arm-gbw-il",
                )
                runner_on._check_non_loopback_interlock(_FakeNonLoopbackProxy(), plan_has_test_command=True)
                gbw_handle.stop_arm_attempt()

                # 2) Explicitly setting require_grader_bwrap_isolation=False still trips non-loopback interlock!
                runner_off = self.runner.TwoArmRunner(
                    registration_id="g0-gbw-2",
                    require_bwrap_isolation=True,
                    require_grader_bwrap_isolation=False,
                    **common_kw,
                )
                self.assertFalse(runner_off._grader_isolation_enabled)
                with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "grader"):
                    runner_off._check_non_loopback_interlock(
                        _FakeNonLoopbackProxy(), plan_has_test_command=True
                    )

                # 3) Running TwoArmRunner with require_grader_bwrap_isolation=True passes use_bwrap=True
                #    and every forbidden path (eval_root, outcomes_path, shared_host_config_dir, ledger,
                #    stage_dir, and BOTH hidden_a and hidden_b across the entire plan) to grade_worktree_copy!
                grade_kwargs_log: list[dict[str, Any]] = []
                fake_env_rec = self.bi.BwrapEnvironmentRecord(
                    schema=self.bi.BWRAP_ENV_RECORD_SCHEMA,
                    bwrap_path="/usr/bin/bwrap",
                    bwrap_version="bubblewrap 0.9.0",
                    bwrap_sha256="c" * 64,
                    platform="linux",
                    self_check_ok=True,
                )

                def _capture_grade(**kwargs: Any) -> Any:
                    grade_kwargs_log.append(dict(kwargs))
                    return self.grader.GradeOutcome(passed=True, returncode=0, duration_ms=11)

                fake_raw = self.bi.BwrapRunResult(
                    returncode=0,
                    stdout=b"done\n",
                    stderr=b"",
                    duration_ms=25,
                    bwrap_env=fake_env_rec,
                )

                with (
                    mock.patch.object(self.runner.bwrap_mod, "self_check_bwrap", return_value=fake_env_rec) as m_sc,
                    mock.patch.object(
                        self.runner.bwrap_mod,
                        "run_in_bwrap_sandbox",
                        return_value=fake_raw,
                    ) as m_sess_bwrap,
                    mock.patch.object(self.runner.grader_mod, "grade_worktree_copy", side_effect=_capture_grade),
                ):
                    summary = runner_on.run_all(_make_plan())

                self.assertIsNone(summary["result"])
                self.assertIsNone(summary["stopped_reason"])
                self.assertEqual(len(summary["outcomes"]), 1)
                self.assertEqual(summary["outcomes"][0]["y"], 1)
                self.assertEqual(summary["outcomes"][0]["kernel_binary_sha256"], stub_sha)
                self.assertEqual(summary["backend_identity"], "registered_digest")
                self.assertGreaterEqual(m_sc.call_count, 1)
                self.assertEqual(m_sess_bwrap.call_count, 2)
                self.assertEqual(len(grade_kwargs_log), 2)
                for gk in grade_kwargs_log:
                    self.assertTrue(gk["use_bwrap"])
                    forb = set(gk["bwrap_forbidden_paths"])
                    self.assertIn(eval_root, forb)
                    self.assertIn(outcomes_path, forb)
                    self.assertIn(outcomes_path.parent, forb)
                    self.assertIn(host_cfg_dir, forb)
                    self.assertIn(hidden_a, forb)
                    self.assertIn(hidden_b, forb)
                    self.assertIn(root / "ledger" / "dispatches.jsonl", forb)
                    self.assertIn(agent_tok, forb)
                    self.assertIn(gbw_handle.stage_dir, forb)
            finally:
                gbw_handle.close()

        # 4) require_bwrap_isolation=False + require_grader_bwrap_isolation=True STILL runs self_check_bwrap
        #    and passes use_bwrap=True to grade_worktree_copy!
        class _FakeLoopbackProxy(_FakeNonLoopbackProxy):
            upstream_is_loopback = True

        runner_grader_only = self.runner.TwoArmRunner(
            registration_id="g0-gbw-3",
            level="gate0",
            eval_root=root / "eval-root-3",
            outcomes_path=root / "outcomes-3" / "outcomes.jsonl",
            transcript_manifest_path=root / "outcomes-3" / "manifest.json",
            registration_repo_root=reg_repo,
            registration_commit=reg_commit,
            shared_host_config_dir=host_cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=lambda _bound: _FakeLoopbackProxy(),
            arm_loopback_port=19090,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            price_snapshot=price_snap,
            expected_model_version="model-v1",
            executor_fn=lambda _ctx: self.runner.ExecutorSessionResult(transcript="ok\n", elapsed_ms=10),
            require_bwrap_isolation=False,
            require_grader_bwrap_isolation=True,
        )
        grade_kwargs_log.clear()
        with (
            mock.patch.object(self.runner.bwrap_mod, "self_check_bwrap", return_value=fake_env_rec) as m_sc3,
            mock.patch.object(self.runner.grader_mod, "grade_worktree_copy", side_effect=_capture_grade),
        ):
            runner_grader_only.run_all(_make_plan())
        self.assertEqual(m_sc3.call_count, 1)
        self.assertEqual(len(grade_kwargs_log), 2)
        self.assertTrue(all(gk["use_bwrap"] is True for gk in grade_kwargs_log))

    def test_run_in_bwrap_no_bridge_starts_zero_bridges_and_launcher_emits_status_fd(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="rsia-gbw-nobridge-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        wt = root / "work"
        wt.mkdir()
        fake_env_rec = self.bi.BwrapEnvironmentRecord(
            schema=self.bi.BWRAP_ENV_RECORD_SCHEMA,
            bwrap_path="/usr/bin/bwrap",
            bwrap_version="bubblewrap 0.9.0",
            bwrap_sha256="d" * 64,
            platform="linux",
            self_check_ok=True,
        )
        seen_argv: list[list[str]] = []

        def _fake_raw(bwrap_argv: Any, **kwargs: Any) -> Any:
            seen_argv.append(list(bwrap_argv))
            self.assertTrue(kwargs.get("require_bridge_status"))
            return self.bi.BwrapRawResult(returncode=0, stdout=b"", stderr=b"", duration_ms=9)

        cfg = self.bi.BwrapSandboxConfig(
            worktree_dir=wt,
            home_dir=None,
            proxy_port=None,
            arm_port=None,
            enable_network_bridge=False,
            allow_workspace_command=True,
            discard_output=True,
            timeout_secs=15.0,
        )
        with (
            mock.patch.object(self.bi.os, "getuid", return_value=1000),
            mock.patch.object(self.bi.os, "geteuid", return_value=1000),
            mock.patch.object(self.bi, "self_check_bwrap", return_value=fake_env_rec),
            mock.patch.object(
                self.bi,
                "HostTwoPortSocketBridge",
                side_effect=AssertionError("no-bridge mode must NEVER instantiate HostTwoPortSocketBridge"),
            ),
            mock.patch.object(self.bi, "run_raw_bwrap_supervised", side_effect=_fake_raw),
        ):
            res = self.bi.run_in_bwrap_sandbox(cfg, ["./check.sh"])
        self.assertEqual(res.returncode, 0)
        self.assertEqual(len(seen_argv), 1)
        self.assertNotIn(self.bi.CONTAINER_SOCK_DIR, seen_argv[0])

        # Verify no-bridge PID-1 launcher invariants: zero socket imports/listeners,
        # PR_SET_DUMPABLE=0, DEVNULL output discarding, spawn_errno over status_fd,
        # and namespace-wide SIGKILL cleanup.
        script_src = self.bi._SANDBOX_PID1_NO_BRIDGE_SCRIPT
        self.assertIn("os.kill(-1, signal.SIGKILL)", script_src)
        self.assertIn("PR_SET_DUMPABLE", script_src)
        self.assertIn("spawn_errno", script_src)
        self.assertIn("subprocess.DEVNULL if discard_output else None", script_src)
        self.assertNotIn("socket", script_src)

    def test_command_mount_runtime_and_preflight_plus_missing_command_refusals(self) -> None:
        """Verify non-/usr command mounting at runtime and preflight, plus zero-dispatch refusals."""
        tmp = tempfile.TemporaryDirectory(prefix="rsia-gbw-cmdmnt-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_task_repo(root)
        reg_repo = root / "reg-repo"
        reg_repo.mkdir()
        _git(reg_repo, "init", "-b", "main")
        (reg_repo / "governance").mkdir()
        (reg_repo / "governance" / "host-config-paths.txt").write_bytes(
            HOST_CONFIG_PATHS_FILE.read_bytes()
        )
        _git(reg_repo, "add", ".")
        _git(reg_repo, "commit", "-m", "reg")
        reg_commit = _git(reg_repo, "rev-parse", "HEAD")

        host_cfg_dir = root / "host-config"
        host_cfg_dir.mkdir()
        moved_list = [
            ln.strip()
            for ln in HOST_CONFIG_PATHS_FILE.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        (host_cfg_dir / "hooks.json").write_text('{"hooks":{}}\n', encoding="utf-8")
        (host_cfg_dir / "mcp.json").write_text('{"mcpServers":{}}\n', encoding="utf-8")
        (host_cfg_dir / "moved-paths.json").write_text(
            json.dumps(moved_list) + "\n", encoding="utf-8"
        )
        _, hook_sha = self.sb.compute_host_config_digest(host_cfg_dir)
        agent_tok = root / "agent.token"
        agent_tok.write_text("agent-token-cmdmnt\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        price_snap = {
            "input_per_million_usd_micros": 1_000_000,
            "output_per_million_usd_micros": 2_000_000,
            "cached_input_per_million_usd_micros": 500_000,
            "cache_write_per_million_usd_micros": 1_250_000,
        }

        # Non-/usr interpreter outside sys.executable's prefix so runtime/preflight command mount
        # collection is tested independently of python_executable.
        custom_prefix = root / "custom-interp"
        custom_bin = custom_prefix / "bin" / "my-custom-interp"
        custom_bin.parent.mkdir(parents=True)
        custom_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(custom_bin, 0o755)
        resolved_prefix = Path(os.path.realpath(custom_prefix))

        # 1) Runtime: run_in_bwrap_sandbox MUST mount custom_prefix read-only for custom_bin!
        #    (Mutating run_in_bwrap_sandbox or collect_effective_ro_bind_paths to stop collecting
        #     command mounts drops this --ro-bind -> RED!)
        grade_wt = root / "grade-wt"
        grade_wt.mkdir()
        fake_env_rec = self.bi.BwrapEnvironmentRecord(
            schema=self.bi.BWRAP_ENV_RECORD_SCHEMA,
            bwrap_path="/usr/bin/bwrap",
            bwrap_version="bubblewrap 0.9.0",
            bwrap_sha256="e" * 64,
            platform="linux",
            self_check_ok=True,
        )
        captured_argv: list[list[str]] = []

        def _capture_raw(bwrap_argv: Any, **_kw: Any) -> Any:
            captured_argv.append(list(bwrap_argv))
            return self.bi.BwrapRawResult(returncode=0, stdout=b"", stderr=b"", duration_ms=4)

        cfg = self.bi.BwrapSandboxConfig(
            worktree_dir=grade_wt,
            home_dir=None,
            proxy_port=None,
            arm_port=None,
            enable_network_bridge=False,
            allow_workspace_command=True,
            discard_output=True,
            timeout_secs=15.0,
        )
        with (
            mock.patch.object(self.bi.os, "getuid", return_value=1000),
            mock.patch.object(self.bi.os, "geteuid", return_value=1000),
            mock.patch.object(self.bi, "self_check_bwrap", return_value=fake_env_rec),
            mock.patch.object(self.bi, "run_raw_bwrap_supervised", side_effect=_capture_raw),
        ):
            res_rt = self.bi.run_in_bwrap_sandbox(cfg, [str(custom_bin), "check.py"])
        self.assertEqual(res_rt.returncode, 0)
        self.assertEqual(len(captured_argv), 1)
        ro_pairs = [
            (captured_argv[0][i + 1], captured_argv[0][i + 2])
            for i in range(len(captured_argv[0]) - 2)
            if captured_argv[0][i] == "--ro-bind"
        ]
        self.assertIn(
            (str(resolved_prefix), str(resolved_prefix)),
            ro_pairs,
            f"runtime bwrap_argv missing --ro-bind for non-/usr command prefix {resolved_prefix}: {ro_pairs}",
        )

        # Helper to build a TwoArmRunner that tracks proxy creations / upstream dispatches.
        proxy_calls = [0]

        class _CountingStubProxy:
            upstream_is_loopback = True
            expected_model_version = "model-v1"
            config = type(
                "Cfg",
                (),
                {
                    "expected_model_version": "model-v1",
                    "ledger_path": root / "ledger" / "dispatches.jsonl",
                },
            )()
            proxy_url = "http://127.0.0.1:18080"
            base_url = "http://127.0.0.1:18080"
            proxy_port = 18080
            arm_port = 19090

            def start(self) -> None:
                return None

            def close(self) -> None:
                return None

            def dispatch_stop_status(self, _arm_run_id: str) -> dict[str, Any]:
                return {"ledger_stopped": False, "stop_reason": None, "gate_refusals": []}

            def recorded_arm_run_ids(self) -> frozenset[str]:
                return frozenset()

            def arm_state(self, _arm_run_id: str) -> dict[str, Any]:
                return {
                    "input_tokens": 10,
                    "output_tokens": 5,
                    "usage_by_category": {
                        "input": 10,
                        "output": 5,
                        "cached_input": 0,
                        "cache_write": 0,
                    },
                    "cost_usd_micros": 100,
                    "usage_incomplete_requests": 0,
                    "over_reserve_requests": 0,
                    "unclassified_usage_requests": 0,
                    "request_model_mismatch_requests": 0,
                    "response_model_mismatch_requests": 0,
                    "token_cap_exceeded": False,
                    "truncation_reason": "none",
                    "models_seen": ["model-v1"],
                }

        def _counting_factory(_bound: Any) -> Any:
            proxy_calls[0] += 1
            return _CountingStubProxy()

        def _make_runner(tag: str) -> Any:
            return self.runner.TwoArmRunner(
                registration_id=f"g0-cmdmnt-{tag}",
                level="gate0",
                eval_root=root / f"eval-{tag}",
                outcomes_path=root / f"out-{tag}" / "outcomes.jsonl",
                transcript_manifest_path=root / f"out-{tag}" / "manifest.json",
                registration_repo_root=reg_repo,
                registration_commit=reg_commit,
                shared_host_config_dir=host_cfg_dir,
                expected_hook_config_sha256=hook_sha,
                proxy_factory=_counting_factory,
                arm_loopback_port=19090,
                agent_token_source=agent_tok,
                budget_line="B-01",
                part="main",
                c_cap_usd_micros=10_000_000,
                price_snapshot=price_snap,
                expected_model_version="model-v1",
                executor_fn=lambda _ctx: self.runner.ExecutorSessionResult(
                    transcript="ok\n", elapsed_ms=10
                ),
                require_bwrap_isolation=False,
                require_grader_bwrap_isolation=True,
            )

        # 2) Preflight: hidden_tests_dir placed inside custom_prefix MUST trigger
        #    PreDispatchCheckError with 0 proxy creations / 0 upstream requests!
        #    (Subtask 1 uses bare 'true' and subtask 2 uses custom_bin so multi-command
        #     collection is exercised too; mutating preflight to stop collecting command
        #     mounts misses the overlap -> RED!)
        hidden_in_interp = custom_prefix / "hidden-secret"
        hidden_in_interp.mkdir()
        (hidden_in_interp / "test_secret.py").write_text("assert True\n", encoding="utf-8")
        safe_hidden = root / "safe-hidden"
        safe_hidden.mkdir()
        (safe_hidden / "test_ok.py").write_text("assert True\n", encoding="utf-8")

        plan_overlap = [
            self.runner.ArmRunSpec(
                repo="syn/repo",
                cluster_id="c1",
                arm="no_mem_matched",
                run_index=0,
                repo_source=repo,
                base_commit=base_commit,
                subtasks=(
                    self.runner.SubtaskSpec(
                        subtask_id="c1-s1",
                        prompt="p1",
                        test_command=["true"],
                        hidden_tests_dir=safe_hidden,
                        grader_timeout_secs=10.0,
                    ),
                    self.runner.SubtaskSpec(
                        subtask_id="c1-s2",
                        prompt="p2",
                        test_command=[str(custom_bin), "test_secret.py"],
                        hidden_tests_dir=hidden_in_interp,
                        grader_timeout_secs=10.0,
                    ),
                ),
            )
        ]
        proxy_calls[0] = 0
        with (
            mock.patch.object(self.runner.bwrap_mod, "self_check_bwrap", return_value=fake_env_rec),
            mock.patch.object(
                self.runner.grader_mod,
                "grade_worktree_copy",
                return_value=self.grader.GradeOutcome(passed=True, returncode=0, duration_ms=5),
            ),
        ):
            with self.assertRaisesRegex(self.runner.PreDispatchCheckError, "overlap"):
                _make_runner("overlap").run_all(plan_overlap)
        self.assertEqual(proxy_calls[0], 0)

        # 3) Preflight refusal A: absolute test_command[0] missing on host -> PreDispatchCheckError, 0 dispatches.
        missing_abs = root / "definitely-missing-dir" / "bin" / "no-such-grader"
        plan_missing_abs = [
            self.runner.ArmRunSpec(
                repo="syn/repo",
                cluster_id="c1",
                arm="no_mem_matched",
                run_index=0,
                repo_source=repo,
                base_commit=base_commit,
                subtasks=(
                    self.runner.SubtaskSpec(
                        subtask_id="c1-s1",
                        prompt="p1",
                        test_command=[str(missing_abs), "test_ok.py"],
                        hidden_tests_dir=safe_hidden,
                        grader_timeout_secs=10.0,
                    ),
                ),
            )
        ]
        proxy_calls[0] = 0
        with (
            mock.patch.object(self.runner.bwrap_mod, "self_check_bwrap", return_value=fake_env_rec),
            mock.patch.object(
                self.runner.grader_mod,
                "grade_worktree_copy",
                return_value=self.grader.GradeOutcome(passed=True, returncode=0, duration_ms=5),
            ),
        ):
            with self.assertRaises(self.runner.PreDispatchCheckError):
                _make_runner("missing-abs").run_all(plan_missing_abs)
        self.assertEqual(proxy_calls[0], 0)

        # 4) Preflight refusal B: bare test_command[0] not in sandbox PATH (/usr/bin:/bin)
        #    -> PreDispatchCheckError, 0 dispatches -- EVEN when present in host PATH!
        host_only_dir = root / "host-only-path"
        host_only_dir.mkdir()
        host_only_cmd_name = "rsia_host_only_grader_tool_999"
        host_only_cmd = host_only_dir / host_only_cmd_name
        host_only_cmd.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(host_only_cmd, 0o755)
        plan_missing_bare = [
            self.runner.ArmRunSpec(
                repo="syn/repo",
                cluster_id="c1",
                arm="no_mem_matched",
                run_index=0,
                repo_source=repo,
                base_commit=base_commit,
                subtasks=(
                    self.runner.SubtaskSpec(
                        subtask_id="c1-s1",
                        prompt="p1",
                        test_command=f"{host_only_cmd_name} --check",
                        hidden_tests_dir=safe_hidden,
                        grader_timeout_secs=10.0,
                    ),
                ),
            )
        ]
        proxy_calls[0] = 0
        with (
            mock.patch.dict(
                os.environ,
                {"PATH": f"{host_only_dir}{os.pathsep}{os.environ.get('PATH', '')}"},
            ),
            mock.patch.object(self.runner.bwrap_mod, "self_check_bwrap", return_value=fake_env_rec),
            mock.patch.object(
                self.runner.grader_mod,
                "grade_worktree_copy",
                return_value=self.grader.GradeOutcome(passed=True, returncode=0, duration_ms=5),
            ),
        ):
            with self.assertRaises(self.runner.PreDispatchCheckError):
                _make_runner("missing-bare").run_all(plan_missing_bare)
        self.assertEqual(proxy_calls[0], 0)

        # 5) Positive controls:
        #    - disjoint hidden_tests_dir with non-/usr custom_bin passes preflight;
        #    - in-tree relative path (./run_in_tree.sh, not present on host) is NOT checked
        #      on host by preflight and passes run_all cleanly.
        plan_ok = [
            self.runner.ArmRunSpec(
                repo="syn/repo",
                cluster_id="c1",
                arm="no_mem_matched",
                run_index=0,
                repo_source=repo,
                base_commit=base_commit,
                subtasks=(
                    self.runner.SubtaskSpec(
                        subtask_id="c1-s1",
                        prompt="p1",
                        test_command=[str(custom_bin), "test_ok.py"],
                        hidden_tests_dir=safe_hidden,
                        grader_timeout_secs=10.0,
                    ),
                    self.runner.SubtaskSpec(
                        subtask_id="c1-s2",
                        prompt="p2",
                        test_command=["./run_in_tree_not_on_host.sh"],
                        hidden_tests_dir=safe_hidden,
                        grader_timeout_secs=10.0,
                    ),
                ),
            )
        ]
        proxy_calls[0] = 0
        with (
            mock.patch.object(self.runner.bwrap_mod, "self_check_bwrap", return_value=fake_env_rec),
            mock.patch.object(
                self.runner.grader_mod,
                "grade_worktree_copy",
                return_value=self.grader.GradeOutcome(passed=True, returncode=0, duration_ms=5),
            ),
        ):
            summary = _make_runner("ok-rel").run_all(plan_ok)
        self.assertEqual(proxy_calls[0], 1)
        self.assertEqual(summary["outcomes"][0]["y"], 1)

    def test_signal_killed_test_command_fails_with_137_across_launcher_and_supervisor(self) -> None:
        """Self-SIGKILL test command MUST yield passed=False and returncode=137 (128+SIGKILL)."""
        tmp = tempfile.TemporaryDirectory(prefix="rsia-gbw-sigkill-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_task_repo(root)
        submission = root / "submission"
        submission.mkdir()
        (submission / "app.py").write_text("VALUE = 1\n", encoding="utf-8")

        fake_env_rec = self.bi.BwrapEnvironmentRecord(
            schema=self.bi.BWRAP_ENV_RECORD_SCHEMA,
            bwrap_path="/usr/bin/bwrap",
            bwrap_version="bubblewrap 0.9.0",
            bwrap_sha256="f" * 64,
            platform="linux",
            self_check_ok=True,
        )

        # Path A: Run the REAL _SANDBOX_PID1_NO_BRIDGE_SCRIPT under the REAL
        # _HOST_BWRAP_SUPERVISOR_SCRIPT (safely intercepting ONLY os.kill(-1, ...)
        # outside a PID namespace) while the test command really sends SIGKILL to itself!
        # Kills mutations to BOTH _SANDBOX_PID1_NO_BRIDGE_SCRIPT's 128+N conversion AND
        # grader.py's passed=(rc == 0) check on macOS and Linux alike.
        real_build = self.bi.build_bwrap_argv
        launcher_wrapper = (
            "import json, os, sys\n"
            "real_script = sys.argv[1]\n"
            "cfg_json = sys.argv[-1]\n"
            "cfg = json.loads(cfg_json)\n"
            "os.environ['HOME'] = cfg['cwd']\n"
            "_orig_kill = os.kill\n"
            "def _safe_kill(pid, sig):\n"
            "    if pid == -1:\n"
            "        return None\n"
            "    return _orig_kill(pid, sig)\n"
            "os.kill = _safe_kill\n"
            "sys.argv = ['no-bridge-launcher', cfg_json]\n"
            "exec(compile(real_script, 'no_bridge_launcher', 'exec'), {'__name__': '__main__'})\n"
        )

        def _build_real_no_bridge_subproc(**kw: Any) -> list[str]:
            real_argv = real_build(**kw)
            real_script = real_argv[-2]
            real_cfg = json.loads(real_argv[-1])
            real_cfg["cwd"] = str(kw["resolved_worktree"])
            return [
                sys.executable,
                "-I",
                "-B",
                "-c",
                launcher_wrapper,
                real_script,
                "--",
                json.dumps(real_cfg, separators=(",", ":")),
            ]

        sigkill_cmd = [
            sys.executable,
            "-I",
            "-B",
            "-c",
            "import os, signal; os.kill(os.getpid(), signal.SIGKILL)",
        ]
        with (
            mock.patch.object(self.bi, "_require_linux", return_value=None),
            mock.patch.object(self.bi, "_require_non_root", return_value=None),
            mock.patch.object(self.bi, "self_check_bwrap", return_value=fake_env_rec),
            mock.patch.object(self.bi, "key_filter", return_value=b"\x00" * 8),
            mock.patch.object(self.bi, "build_bwrap_argv", side_effect=_build_real_no_bridge_subproc),
        ):
            out_a = self.grader.grade_worktree_copy(
                repo_source=repo,
                base_commit=base_commit,
                worktree_dir=submission,
                test_command=sigkill_cmd,
                timeout_secs=15.0,
                use_bwrap=True,
            )
        self.assertFalse(out_a.passed)
        self.assertEqual(out_a.returncode, 137)

        # Path B: Direct child of _HOST_BWRAP_SUPERVISOR_SCRIPT kills itself with SIGKILL
        # after reporting started=True, exercising run_raw_bwrap_supervised's 128+N
        # conversion (-9 -> 137) and grader.py's passed=(rc == 0) check.
        direct_kill_wrapper = (
            "import json, os, signal, sys\n"
            "cfg = json.loads(sys.argv[-1])\n"
            "fd = int(cfg['status_fd'])\n"
            "os.write(fd, b'{\"started\":true}\\n')\n"
            "os.close(fd)\n"
            "os.kill(os.getpid(), signal.SIGKILL)\n"
        )

        def _build_direct_sigkill(**kw: Any) -> list[str]:
            real_argv = real_build(**kw)
            real_cfg = json.loads(real_argv[-1])
            return [
                sys.executable,
                "-I",
                "-B",
                "-c",
                direct_kill_wrapper,
                "--",
                json.dumps(real_cfg, separators=(",", ":")),
            ]

        with (
            mock.patch.object(self.bi, "_require_linux", return_value=None),
            mock.patch.object(self.bi, "_require_non_root", return_value=None),
            mock.patch.object(self.bi, "self_check_bwrap", return_value=fake_env_rec),
            mock.patch.object(self.bi, "key_filter", return_value=b"\x00" * 8),
            mock.patch.object(self.bi, "build_bwrap_argv", side_effect=_build_direct_sigkill),
        ):
            out_b = self.grader.grade_worktree_copy(
                repo_source=repo,
                base_commit=base_commit,
                worktree_dir=submission,
                test_command=sigkill_cmd,
                timeout_secs=15.0,
                use_bwrap=True,
            )
        self.assertFalse(out_b.passed)
        self.assertEqual(out_b.returncode, 137)

    def test_in_tree_spawn_failure_with_failed_in_sandbox_control_raises_grader_error_and_retries_to_infra_failure(
        self,
    ) -> None:
        """If in-tree command fails to start AND in-sandbox control fails, raise GraderError (never 126/127)."""
        tmp = tempfile.TemporaryDirectory(prefix="rsia-gbw-ctrlfail-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_task_repo(root)
        submission = root / "submission"
        submission.mkdir()
        (submission / "app.py").write_text("VALUE = 2\n", encoding="utf-8")

        fake_env_rec = self.bi.BwrapEnvironmentRecord(
            schema=self.bi.BWRAP_ENV_RECORD_SCHEMA,
            bwrap_path="/usr/bin/bwrap",
            bwrap_version="bubblewrap 0.9.0",
            bwrap_sha256="1" * 64,
            platform="linux",
            self_check_ok=True,
        )
        ctrl_nonzero = self.bi.BwrapRunResult(
            returncode=1,
            stdout=b"",
            stderr=b"control failed",
            duration_ms=2,
            bwrap_env=fake_env_rec,
        )

        # 1) In-sandbox control returns rc=1 while host control & file read checks succeed:
        #    MUST raise GraderError (NOT GradeOutcome(returncode=127/126)!).
        #    Deleting the in-sandbox control step in grader.py returns rc=127 -> RED!
        with (
            mock.patch.object(
                self.bi,
                "run_in_bwrap_sandbox",
                side_effect=[
                    self.bi.BwrapCommandSpawnError(
                        "missing ./missing.sh",
                        spawn_errno=errno.ENOENT,
                        spawn_error="No such file or directory",
                        duration_ms=5,
                    ),
                    ctrl_nonzero,
                ],
            ) as m_bwrap_1,
            mock.patch.object(self.grader, "_verify_control_spawn_healthy", return_value=True),
            mock.patch.object(self.grader, "_verify_command_file_readable_no_eio", return_value=True),
        ):
            with self.assertRaises(self.grader.GraderError) as cm_1:
                self.grader.grade_worktree_copy(
                    repo_source=repo,
                    base_commit=base_commit,
                    worktree_dir=submission,
                    test_command=["./missing.sh"],
                    timeout_secs=10.0,
                    use_bwrap=True,
                )
            self.assertNotIsInstance(cm_1.exception, self.grader.GraderTimeoutError)
            self.assertNotIsInstance(cm_1.exception, self.grader.GraderCleanupError)
            self.assertEqual(m_bwrap_1.call_count, 2)

        # 2) In-sandbox control raises BwrapIsolationError while host checks succeed -> GraderError (never 126/127).
        with (
            mock.patch.object(
                self.bi,
                "run_in_bwrap_sandbox",
                side_effect=[
                    self.bi.BwrapCommandSpawnError(
                        "EACCES ./bad.sh",
                        spawn_errno=errno.EACCES,
                        spawn_error="Permission denied",
                        duration_ms=5,
                    ),
                    self.bi.BwrapIsolationError("sandbox control broke"),
                ],
            ) as m_bwrap_2,
            mock.patch.object(self.grader, "_verify_control_spawn_healthy", return_value=True),
            mock.patch.object(self.grader, "_verify_command_file_readable_no_eio", return_value=True),
        ):
            with self.assertRaises(self.grader.GraderError) as cm_2:
                self.grader.grade_worktree_copy(
                    repo_source=repo,
                    base_commit=base_commit,
                    worktree_dir=submission,
                    test_command=["./bad.sh"],
                    timeout_secs=10.0,
                    use_bwrap=True,
                )
            self.assertNotIsInstance(cm_2.exception, self.grader.GraderTimeoutError)
            self.assertNotIsInstance(cm_2.exception, self.grader.GraderCleanupError)
            self.assertEqual(m_bwrap_2.call_count, 2)

        # 3) Through TwoArmRunner: GraderError triggers in-place grader retries (max_grader_retries + 1 = 3)
        #    on the preserved worktree with 0 whole-arm reruns (1 proxy) and writes invalid_reason='infra_failure', y=None.
        reg_repo = root / "reg-repo"
        reg_repo.mkdir()
        _git(reg_repo, "init", "-b", "main")
        (reg_repo / "governance").mkdir()
        (reg_repo / "governance" / "host-config-paths.txt").write_bytes(
            HOST_CONFIG_PATHS_FILE.read_bytes()
        )
        _git(reg_repo, "add", ".")
        _git(reg_repo, "commit", "-m", "reg")
        reg_commit = _git(reg_repo, "rev-parse", "HEAD")

        host_cfg_dir = root / "host-config"
        host_cfg_dir.mkdir()
        moved_list = [
            ln.strip()
            for ln in HOST_CONFIG_PATHS_FILE.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        (host_cfg_dir / "hooks.json").write_text('{"hooks":{}}\n', encoding="utf-8")
        (host_cfg_dir / "mcp.json").write_text('{"mcpServers":{}}\n', encoding="utf-8")
        (host_cfg_dir / "moved-paths.json").write_text(
            json.dumps(moved_list) + "\n", encoding="utf-8"
        )
        _, hook_sha = self.sb.compute_host_config_digest(host_cfg_dir)
        agent_tok = root / "agent.token"
        agent_tok.write_text("agent-token-ctrlfail\n", encoding="utf-8")
        os.chmod(agent_tok, 0o600)
        price_snap = {
            "input_per_million_usd_micros": 1_000_000,
            "output_per_million_usd_micros": 2_000_000,
            "cached_input_per_million_usd_micros": 500_000,
            "cache_write_per_million_usd_micros": 1_250_000,
        }
        proxy_count = [0]

        class _LoopbackStubProxy:
            upstream_is_loopback = True
            expected_model_version = "model-v1"
            config = type(
                "Cfg",
                (),
                {
                    "expected_model_version": "model-v1",
                    "ledger_path": root / "ledger" / "dispatches.jsonl",
                },
            )()
            proxy_url = "http://127.0.0.1:18080"
            base_url = "http://127.0.0.1:18080"
            proxy_port = 18080
            arm_port = 19090

            def start(self) -> None:
                return None

            def close(self) -> None:
                return None

            def dispatch_stop_status(self, _arm_run_id: str) -> dict[str, Any]:
                return {"ledger_stopped": False, "stop_reason": None, "gate_refusals": []}

            def recorded_arm_run_ids(self) -> frozenset[str]:
                return frozenset()

            def arm_state(self, _arm_run_id: str) -> dict[str, Any]:
                return {
                    "input_tokens": 12,
                    "output_tokens": 6,
                    "usage_by_category": {
                        "input": 12,
                        "output": 6,
                        "cached_input": 0,
                        "cache_write": 0,
                    },
                    "cost_usd_micros": 240,
                    "usage_incomplete_requests": 0,
                    "over_reserve_requests": 0,
                    "unclassified_usage_requests": 0,
                    "request_model_mismatch_requests": 0,
                    "response_model_mismatch_requests": 0,
                    "token_cap_exceeded": False,
                    "truncation_reason": "none",
                    "models_seen": ["model-v1"],
                }

        def _make_proxy(_bound: Any) -> Any:
            proxy_count[0] += 1
            return _LoopbackStubProxy()

        runner = self.runner.TwoArmRunner(
            registration_id="g0-ctrlfail-runner",
            level="gate0",
            eval_root=root / "eval-ctrl",
            outcomes_path=root / "out-ctrl" / "outcomes.jsonl",
            transcript_manifest_path=root / "out-ctrl" / "manifest.json",
            registration_repo_root=reg_repo,
            registration_commit=reg_commit,
            shared_host_config_dir=host_cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=_make_proxy,
            arm_loopback_port=19090,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            price_snapshot=price_snap,
            expected_model_version="model-v1",
            executor_fn=lambda _ctx: self.runner.ExecutorSessionResult(
                transcript="ok\n", elapsed_ms=10
            ),
            require_bwrap_isolation=False,
            require_grader_bwrap_isolation=True,
        )
        plan = [
            self.runner.ArmRunSpec(
                repo="syn/repo",
                cluster_id="c1",
                arm="no_mem_matched",
                run_index=0,
                repo_source=repo,
                base_commit=base_commit,
                subtasks=(
                    self.runner.SubtaskSpec(
                        subtask_id="c1-s1",
                        prompt="p1",
                        test_command=["./missing.sh"],
                        grader_timeout_secs=10.0,
                    ),
                ),
            )
        ]

        # Each of the 3 grading tries (initial + 2 retries) invokes run_in_bwrap_sandbox twice:
        # first raises BwrapCommandSpawnError(ENOENT), second (in-sandbox control) returns rc=1.
        bwrap_calls = [0]

        def _spawn_then_ctrl_fail(_cfg: Any, cmd: Any) -> Any:
            bwrap_calls[0] += 1
            if list(cmd) == ["./missing.sh"]:
                raise self.bi.BwrapCommandSpawnError(
                    "missing ./missing.sh",
                    spawn_errno=errno.ENOENT,
                    spawn_error="No such file or directory",
                    duration_ms=4,
                )
            return ctrl_nonzero

        with (
            mock.patch.object(self.runner.bwrap_mod, "self_check_bwrap", return_value=fake_env_rec),
            mock.patch.object(self.bi, "run_in_bwrap_sandbox", side_effect=_spawn_then_ctrl_fail),
            mock.patch.object(self.grader, "_verify_control_spawn_healthy", return_value=True),
            mock.patch.object(self.grader, "_verify_command_file_readable_no_eio", return_value=True),
        ):
            summary = runner.run_all(plan)

        self.assertEqual(proxy_count[0], 1)
        self.assertEqual(bwrap_calls[0], 6)  # 3 grader tries x (target spawn error + control fail)
        self.assertEqual(len(summary["outcomes"]), 1)
        row = summary["outcomes"][0]
        self.assertEqual(row["invalid_reason"], "infra_failure")
        self.assertIsNone(row["y"])
        self.assertEqual(row["cost_usd_micros"], 240)


if __name__ == "__main__":
    unittest.main()
