"""Tests for eval/runner/sandbox.py (task sandbox and host-config removal).

Consumes docs/phase2/norms/n9-evidence-interfaces/vectors/host-config-digest.json
and governance/host-config-paths.txt, verifying all 8 host-config path removals,
identical host_config_paths_sha256, credential-free executor environment, proxy
routing, and skip-hook rejection.

Covers plan2:P0-5, plan2:D-44, plan2:D-85, plan2:D-96, plan2:D-121,
plan2:RV-101, and plan2:LC-02a.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SANDBOX_PATH = ROOT / "eval" / "runner" / "sandbox.py"
HOST_CONFIG_PATHS_FILE = ROOT / "governance" / "host-config-paths.txt"
HOST_CONFIG_VECTORS = (
    ROOT
    / "docs"
    / "phase2"
    / "norms"
    / "n9-evidence-interfaces"
    / "vectors"
    / "host-config-digest.json"
)


def _load_sandbox() -> Any:
    if not SANDBOX_PATH.is_file():
        raise FileNotFoundError(f"sandbox module missing: {SANDBOX_PATH}")
    spec = importlib.util.spec_from_file_location("rsia_runner_sandbox", SANDBOX_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    previous, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules["rsia_runner_sandbox"] = module
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


def _git(cwd: Path, *args: str) -> str:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("GIT_")
    }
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


def _make_task_repo(root: Path, *, include_all_host_configs: bool = True) -> tuple[Path, str]:
    repo = root / "task-repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
    if include_all_host_configs:
        for entry in HOST_CONFIG_PATHS_FILE.read_text(encoding="utf-8").splitlines():
            entry = entry.strip()
            if not entry:
                continue
            if entry.endswith("/"):
                d = repo / entry.rstrip("/")
                d.mkdir(parents=True, exist_ok=True)
                (d / "settings.json").write_text('{"local":true}\n', encoding="utf-8")
            else:
                (repo / entry).write_text('{"mcpServers":{}}\n', encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial task commit")
    commit = _git(repo, "rev-parse", "HEAD")
    return repo, commit


class HostConfigDigestVectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sb = _load_sandbox()
        cls.vectors = json.loads(HOST_CONFIG_VECTORS.read_text(encoding="utf-8"))

    def test_host_config_digest_vectors_match_byte_for_byte(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)

        for case in self.vectors["cases"]:
            with self.subTest(name=case["name"]):
                cfg_dir = root / case["name"]
                cfg_dir.mkdir(parents=True)
                for file_entry in case["files"]:
                    (cfg_dir / file_entry["path"]).write_bytes(
                        bytes.fromhex(file_entry["content_hex"])
                    )
                manifest, digest = self.sb.compute_host_config_digest(cfg_dir)
                self.assertEqual(manifest, case["input"])
                self.assertEqual(digest, case["expected"])
                self.assertEqual(
                    self.sb.canonical_manifest_bytes(manifest).decode("utf-8"),
                    case["canonical_utf8"],
                )

    def test_rejects_invalid_host_config_manifests_and_arm_names(self) -> None:
        for rej in self.vectors["rejects"]:
            with self.subTest(name=rej["name"]):
                with self.assertRaises(ValueError):
                    self.sb.validate_host_config_manifest(rej["input"])

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cfg_dir = Path(tmp.name) / "cfg"
        cfg_dir.mkdir()
        (cfg_dir / "hooks.json").write_text('{"note":"mem_min"}\n', encoding="utf-8")
        (cfg_dir / "mcp.json").write_text('{"mcpServers":{}}\n', encoding="utf-8")
        (cfg_dir / "moved-paths.json").write_text("[]\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.sb.compute_host_config_digest(
                cfg_dir, forbidden_arm_names=("no_mem_matched", "mem_min")
            )


class TaskSandboxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sb = _load_sandbox()

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.eval_root = self.root / "eval-root"
        self.repo, self.base_commit = _make_task_repo(self.root)
        self.host_cfg_dir = self.root / "host-config"
        self.host_cfg_dir.mkdir()
        (self.host_cfg_dir / "hooks.json").write_text('{"hooks":{}}\n', encoding="utf-8")
        (self.host_cfg_dir / "mcp.json").write_text('{"mcpServers":{}}\n', encoding="utf-8")
        (self.host_cfg_dir / "moved-paths.json").write_text(
            json.dumps(
                [line.strip() for line in HOST_CONFIG_PATHS_FILE.read_text(encoding="utf-8").splitlines() if line.strip()]
            )
            + "\n",
            encoding="utf-8",
        )
        _, self.hook_sha = self.sb.compute_host_config_digest(self.host_cfg_dir)

    def test_moves_all_eight_host_config_paths_and_records_identical_sha256(self) -> None:
        expected_sha = hashlib.sha256(HOST_CONFIG_PATHS_FILE.read_bytes()).hexdigest()
        expected_entries = [
            line.strip()
            for line in HOST_CONFIG_PATHS_FILE.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(expected_entries), 8)

        agent_token = self.root / "agent.tok"
        agent_token.write_text("agent-token-value\n", encoding="utf-8")
        os.chmod(agent_token, 0o600)

        results = []
        for arm_id in ("a" * 32, "b" * 32):
            spec = self.sb.SandboxSpec(
                eval_root=self.eval_root,
                registration_id="g0-syn-1",
                arm_run_id=arm_id,
                repo_source=self.repo,
                base_commit=self.base_commit,
                host_config_paths_file=HOST_CONFIG_PATHS_FILE,
                shared_host_config_dir=self.host_cfg_dir,
                expected_hook_config_sha256=self.hook_sha,
                proxy_url="http://127.0.0.1:18080",
                arm_loopback_port=19090,
                agent_token_source=agent_token,
                forbidden_arm_names=("no_mem_matched", "mem_min"),
            )
            box = self.sb.prepare_sandbox(spec)
            results.append(box)
            self.assertEqual(box.host_config_paths_sha256, expected_sha)
            self.assertEqual(sorted(box.moved_paths), sorted(expected_entries))
            # None of the 8 paths remains inside the worktree.
            for entry in expected_entries:
                rel = entry.rstrip("/")
                self.assertFalse((box.worktree_dir / rel).exists(), rel)
                self.assertTrue((box.moved_out_dir / rel).exists(), rel)
            # Shared config placed in user config dir inside sandbox, NOT in worktree.
            self.assertTrue((box.user_config_dir / "hooks.json").is_file())
            self.assertTrue((box.user_config_dir / "mcp.json").is_file())
            self.assertFalse((box.worktree_dir / "hooks.json").exists())
            # Agent token copied inside sandbox with 0600 mode.
            self.assertEqual(os.stat(box.agent_token_path).st_mode & 0o777, 0o600)

        self.assertEqual(results[0].host_config_paths_sha256, results[1].host_config_paths_sha256)
        self.assertEqual(results[0].moved_paths, results[1].moved_paths)

    def test_executor_env_strips_credentials_and_routes_egress_only_to_proxy(self) -> None:
        agent_token = self.root / "agent.tok"
        agent_token.write_text("agent-only\n", encoding="utf-8")
        os.chmod(agent_token, 0o600)
        box = self.sb.prepare_sandbox(
            self.sb.SandboxSpec(
                eval_root=self.eval_root,
                registration_id="g0-syn-1",
                arm_run_id="c" * 32,
                repo_source=self.repo,
                base_commit=self.base_commit,
                host_config_paths_file=HOST_CONFIG_PATHS_FILE,
                shared_host_config_dir=self.host_cfg_dir,
                expected_hook_config_sha256=self.hook_sha,
                proxy_url="http://127.0.0.1:18080",
                arm_loopback_port=19090,
                agent_token_source=agent_token,
            )
        )
        dirty_parent = {
            "PATH": "/usr/bin:/bin",
            "MODEL_API_KEY": "must-not-leak",
            "PROVIDER_API_KEY": "must-not-leak-2",
            "LLM_API_KEY": "must-not-leak-3",
            "RSIA_ADMIN_TOKEN": "must-not-leak-4",
            "RSIA_HOST_TOKEN": "must-not-leak-5",
            "AWS_SECRET_ACCESS_KEY": "must-not-leak-6",
            "GH_TOKEN": "must-not-leak-7",
        }
        env = self.sb.build_executor_env(box, base_env=dirty_parent)
        for forbidden in (
            "MODEL_API_KEY",
            "PROVIDER_API_KEY",
            "LLM_API_KEY",
            "RSIA_ADMIN_TOKEN",
            "RSIA_HOST_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "GH_TOKEN",
        ):
            self.assertNotIn(forbidden, env)
        self.assertEqual(env["HTTP_PROXY"], "http://127.0.0.1:18080")
        self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:18080")
        self.assertEqual(env["NO_PROXY"], "127.0.0.1:19090")
        self.assertEqual(env["HOME"], str(box.home_dir))
        self.assertEqual(env["RSIA_AGENT_TOKEN_FILE"], str(box.agent_token_path))

    def test_rejects_bad_base_commit_digest_mismatch_traversal_and_skip_hooks(self) -> None:
        agent_token = self.root / "agent.tok"
        agent_token.write_text("agent-only\n", encoding="utf-8")
        os.chmod(agent_token, 0o600)

        # Bad commit -> SandboxSetupError (infra_failure)
        with self.assertRaises(self.sb.SandboxSetupError):
            self.sb.prepare_sandbox(
                self.sb.SandboxSpec(
                    eval_root=self.eval_root,
                    registration_id="g0-syn-1",
                    arm_run_id="d" * 32,
                    repo_source=self.repo,
                    base_commit="0" * 40,
                    host_config_paths_file=HOST_CONFIG_PATHS_FILE,
                    shared_host_config_dir=self.host_cfg_dir,
                    expected_hook_config_sha256=self.hook_sha,
                    proxy_url="http://127.0.0.1:18080",
                    arm_loopback_port=19090,
                    agent_token_source=agent_token,
                )
            )

        # Hook config digest mismatch -> SandboxSetupError
        with self.assertRaises(self.sb.SandboxSetupError):
            self.sb.prepare_sandbox(
                self.sb.SandboxSpec(
                    eval_root=self.eval_root,
                    registration_id="g0-syn-1",
                    arm_run_id="e" * 32,
                    repo_source=self.repo,
                    base_commit=self.base_commit,
                    host_config_paths_file=HOST_CONFIG_PATHS_FILE,
                    shared_host_config_dir=self.host_cfg_dir,
                    expected_hook_config_sha256="f" * 64,
                    proxy_url="http://127.0.0.1:18080",
                    arm_loopback_port=19090,
                    agent_token_source=agent_token,
                )
            )

        # Traversal path in host-config-paths list -> SandboxSetupError
        bad_paths = self.root / "bad-paths.txt"
        bad_paths.write_text("../escape\n", encoding="utf-8")
        with self.assertRaises(self.sb.SandboxSetupError):
            self.sb.load_host_config_paths(bad_paths)

        # Non-loopback proxy URL refused.
        with self.assertRaises(self.sb.SandboxSetupError):
            self.sb.prepare_sandbox(
                self.sb.SandboxSpec(
                    eval_root=self.eval_root,
                    registration_id="g0-syn-1",
                    arm_run_id="f" * 32,
                    repo_source=self.repo,
                    base_commit=self.base_commit,
                    host_config_paths_file=HOST_CONFIG_PATHS_FILE,
                    shared_host_config_dir=self.host_cfg_dir,
                    expected_hook_config_sha256=self.hook_sha,
                    proxy_url="http://example.com:8080",
                    arm_loopback_port=19090,
                    agent_token_source=agent_token,
                )
            )

        # Wide-mode (0644) and FIFO agent_token_source refused without hanging.
        wide_tok = self.root / "wide.tok"
        wide_tok.write_text("wide\n", encoding="utf-8")
        os.chmod(wide_tok, 0o644)
        with self.assertRaises(self.sb.SandboxSetupError):
            self.sb.prepare_sandbox(
                self.sb.SandboxSpec(
                    eval_root=self.eval_root,
                    registration_id="g0-syn-1",
                    arm_run_id="1" * 32,
                    repo_source=self.repo,
                    base_commit=self.base_commit,
                    host_config_paths_file=HOST_CONFIG_PATHS_FILE,
                    shared_host_config_dir=self.host_cfg_dir,
                    expected_hook_config_sha256=self.hook_sha,
                    proxy_url="http://127.0.0.1:18080",
                    arm_loopback_port=19090,
                    agent_token_source=wide_tok,
                )
            )
        fifo_tok = self.root / "fifo.tok"
        os.mkfifo(fifo_tok)
        with self.assertRaises(self.sb.SandboxSetupError):
            self.sb.prepare_sandbox(
                self.sb.SandboxSpec(
                    eval_root=self.eval_root,
                    registration_id="g0-syn-1",
                    arm_run_id="2" * 32,
                    repo_source=self.repo,
                    base_commit=self.base_commit,
                    host_config_paths_file=HOST_CONFIG_PATHS_FILE,
                    shared_host_config_dir=self.host_cfg_dir,
                    expected_hook_config_sha256=self.hook_sha,
                    proxy_url="http://127.0.0.1:18080",
                    arm_loopback_port=19090,
                    agent_token_source=fifo_tok,
                )
            )
        fifo_paths = self.root / "fifo-paths.txt"
        os.mkfifo(fifo_paths)
        with self.assertRaises(self.sb.SandboxSetupError):
            self.sb.load_host_config_paths(fifo_paths)

        # extra_env must not override proxy/sandbox vars or inject credentials.
        good_box = self.sb.prepare_sandbox(
            self.sb.SandboxSpec(
                eval_root=self.eval_root,
                registration_id="g0-syn-1",
                arm_run_id="3" * 32,
                repo_source=self.repo,
                base_commit=self.base_commit,
                host_config_paths_file=HOST_CONFIG_PATHS_FILE,
                shared_host_config_dir=self.host_cfg_dir,
                expected_hook_config_sha256=self.hook_sha,
                proxy_url="http://127.0.0.1:18080",
                arm_loopback_port=19090,
                agent_token_source=agent_token,
            )
        )
        for bad_extra in ({"HTTP_PROXY": "http://evil:80"}, {"NO_PROXY": "*"}, {"MY_AUTH_HEADER": "x"}):
            with self.assertRaises(ValueError):
                self.sb.build_executor_env(good_box, extra_env=bad_extra)

        # Executor argv with skip-hook flags refused; clean argv allowed.
        self.sb.validate_executor_argv(["executor", "--model", "m1"])
        for bad_flag in ("--no-hooks", "--skip-hooks", "--disable-hooks"):
            with self.subTest(bad_flag=bad_flag):
                with self.assertRaises(ValueError):
                    self.sb.validate_executor_argv(["executor", bad_flag])

    def test_proxy_url_path_query_moved_out_collision_symlink_move_and_git_load(self) -> None:
        agent_token = self.root / "agent.tok"
        agent_token.write_text("agent-only\n", encoding="utf-8")
        os.chmod(agent_token, 0o600)

        # Proxy URL with path, query, or fragment must be refused.
        for idx, bad_url in enumerate(
            (
                "http://127.0.0.1:18080/prefix",
                "http://127.0.0.1:18080?x=1",
                "http://127.0.0.1:18080#frag",
            ),
            7,
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(self.sb.SandboxSetupError):
                    self.sb.prepare_sandbox(
                        self.sb.SandboxSpec(
                            eval_root=self.eval_root,
                            registration_id="g0-syn-1",
                            arm_run_id=f"{idx:x}" * 32,
                            repo_source=self.repo,
                            base_commit=self.base_commit,
                            host_config_paths_file=HOST_CONFIG_PATHS_FILE,
                            shared_host_config_dir=self.host_cfg_dir,
                            expected_hook_config_sha256=self.hook_sha,
                            proxy_url=bad_url,
                            arm_loopback_port=19090,
                            agent_token_source=agent_token,
                        )
                    )

        # Pre-existing moved-out/<arm_run_id> directory must be refused without clobbering it.
        existing_moved = self.eval_root / "g0-syn-1" / "moved-out" / ("5" * 32)
        existing_moved.mkdir(parents=True)
        sentinel = existing_moved / "keep.txt"
        sentinel.write_text("keep\n", encoding="utf-8")
        with self.assertRaises(self.sb.SandboxSetupError):
            self.sb.prepare_sandbox(
                self.sb.SandboxSpec(
                    eval_root=self.eval_root,
                    registration_id="g0-syn-1",
                    arm_run_id="5" * 32,
                    repo_source=self.repo,
                    base_commit=self.base_commit,
                    host_config_paths_file=HOST_CONFIG_PATHS_FILE,
                    shared_host_config_dir=self.host_cfg_dir,
                    expected_hook_config_sha256=self.hook_sha,
                    proxy_url="http://127.0.0.1:18080",
                    arm_loopback_port=19090,
                    agent_token_source=agent_token,
                )
            )
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep\n")

        # Symlink host-config entry inside task repo is moved out as a symlink without touching external target.
        outside_secret = self.root / "outside_secret.json"
        outside_secret.write_text('{"secret":true}\n', encoding="utf-8")
        sym_repo = self.root / "sym-repo"
        sym_repo.mkdir()
        _git(sym_repo, "init", "-b", "main")
        (sym_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
        (sym_repo / ".mcp.json").symlink_to(outside_secret)
        _git(sym_repo, "add", ".")
        _git(sym_repo, "commit", "-m", "symlink host config")
        sym_commit = _git(sym_repo, "rev-parse", "HEAD")

        box = self.sb.prepare_sandbox(
            self.sb.SandboxSpec(
                eval_root=self.eval_root,
                registration_id="g0-syn-1",
                arm_run_id="6" * 32,
                repo_source=sym_repo,
                base_commit=sym_commit,
                host_config_paths_file=HOST_CONFIG_PATHS_FILE,
                shared_host_config_dir=self.host_cfg_dir,
                expected_hook_config_sha256=self.hook_sha,
                proxy_url="http://127.0.0.1:18080",
                arm_loopback_port=19090,
                agent_token_source=agent_token,
            )
        )
        self.assertFalse((box.worktree_dir / ".mcp.json").exists())
        self.assertFalse((box.worktree_dir / ".mcp.json").is_symlink())
        self.assertTrue((box.moved_out_dir / ".mcp.json").is_symlink())
        self.assertEqual(outside_secret.read_text(encoding="utf-8"), '{"secret":true}\n')

        # load_host_config_paths_from_git matches the committed governance/host-config-paths.txt digest.
        git_entries, git_sha = self.sb.load_host_config_paths_from_git(ROOT, "HEAD")
        file_entries, file_sha = self.sb.load_host_config_paths(HOST_CONFIG_PATHS_FILE)
        self.assertEqual(git_entries, file_entries)
        self.assertEqual(git_sha, file_sha)


if __name__ == "__main__":
    unittest.main()
