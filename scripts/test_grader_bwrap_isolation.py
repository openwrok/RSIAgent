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

        common_kw: dict[str, Any] = {
            "level": "gate0",
            "eval_root": eval_root,
            "outcomes_path": outcomes_path,
            "transcript_manifest_path": manifest_path,
            "registration_repo_root": reg_repo,
            "registration_commit": reg_commit,
            "shared_host_config_dir": host_cfg_dir,
            "expected_hook_config_sha256": hook_sha,
            "proxy_factory": lambda _bound: _FakeNonLoopbackProxy(),
            "arm_loopback_port": 19090,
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
        # Non-loopback interlock MUST allow plan with test_command when grader bwrap is enabled.
        runner_on._check_non_loopback_interlock(_FakeNonLoopbackProxy(), plan_has_test_command=True)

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
        #    and BOTH hidden_a and hidden_b across the entire plan) to grade_worktree_copy!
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


if __name__ == "__main__":
    unittest.main()
