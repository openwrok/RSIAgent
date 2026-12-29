"""Tests for eval/runner/sandbox.py (task sandbox and host-config removal).

Consumes docs/phase2/norms/n9-evidence-interfaces/vectors/host-config-digest.json
and governance/host-config-paths.txt from a pinned Git registration commit,
verifying single-commit shallow fetch (zero post-base solution leakage, empty
remotes/reflogs), all 8 host-config path removals and moved-paths.json recheck,
allowlisted extra_env, exclusive directory creation/cleanup, git hook disabling,
GIT_* env scrubbing, and GIT_ALLOW_PROTOCOL=file enforcement.

Covers plan2:P0-5, plan2:D-44, plan2:D-85, plan2:D-96, plan2:D-121,
plan2:RV-101, and plan2:LC-02a.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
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


def _make_task_repo(
    root: Path,
    *,
    name: str = "task-repo",
    include_all_host_configs: bool = True,
    add_post_base_solution_commit: bool = True,
) -> tuple[Path, str, str | None]:
    repo = root / name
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
    base_commit = _git(repo, "rev-parse", "HEAD")

    solution_commit: str | None = None
    if add_post_base_solution_commit:
        (repo / "SOLUTION.txt").write_text("SECRET_STANDARD_SOLUTION_DO_NOT_LEAK\n", encoding="utf-8")
        _git(repo, "add", "SOLUTION.txt")
        _git(repo, "commit", "-m", "post-base solution commit")
        solution_commit = _git(repo, "rev-parse", "HEAD")
        _git(repo, "tag", "solution-tag", solution_commit)
    return repo, base_commit, solution_commit


def _make_registration_repo(root: Path, entries_bytes: bytes | None = None) -> tuple[Path, str, bytes]:
    reg_repo = root / "reg-repo"
    reg_repo.mkdir(parents=True, exist_ok=True)
    _git(reg_repo, "init", "-b", "main")
    gov = reg_repo / "governance"
    gov.mkdir(parents=True, exist_ok=True)
    raw = HOST_CONFIG_PATHS_FILE.read_bytes() if entries_bytes is None else entries_bytes
    (gov / "host-config-paths.txt").write_bytes(raw)
    _git(reg_repo, "add", ".")
    _git(reg_repo, "commit", "-m", "freeze host-config-paths")
    reg_commit = _git(reg_repo, "rev-parse", "HEAD")
    return reg_repo, reg_commit, raw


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
        self.repo, self.base_commit, self.solution_commit = _make_task_repo(self.root)
        self.reg_repo, self.reg_commit, self.reg_paths_raw = _make_registration_repo(self.root)
        self.expected_entries = [
            line.strip()
            for line in self.reg_paths_raw.decode("utf-8").splitlines()
            if line.strip()
        ]
        self.host_cfg_dir = self._make_host_cfg_dir("host-config", self.expected_entries)
        _, self.hook_sha = self.sb.compute_host_config_digest(self.host_cfg_dir)
        self.agent_token = self.root / "agent.tok"
        self.agent_token.write_text("agent-token-value\n", encoding="utf-8")
        os.chmod(self.agent_token, 0o600)

    def _make_host_cfg_dir(self, name: str, moved_list: list[str]) -> Path:
        d = self.root / name
        d.mkdir(parents=True, exist_ok=True)
        (d / "hooks.json").write_text('{"hooks":{}}\n', encoding="utf-8")
        (d / "mcp.json").write_text('{"mcpServers":{}}\n', encoding="utf-8")
        (d / "moved-paths.json").write_text(json.dumps(moved_list) + "\n", encoding="utf-8")
        return d

    def _spec(self, arm_run_id: str, **overrides: Any) -> Any:
        kw: dict[str, Any] = {
            "eval_root": self.eval_root,
            "registration_id": "g0-syn-1",
            "arm_run_id": arm_run_id,
            "repo_source": self.repo,
            "base_commit": self.base_commit,
            "registration_repo_root": self.reg_repo,
            "registration_commit": self.reg_commit,
            "shared_host_config_dir": self.host_cfg_dir,
            "expected_hook_config_sha256": self.hook_sha,
            "proxy_url": "http://127.0.0.1:18080",
            "arm_loopback_port": 19090,
            "agent_token_source": self.agent_token,
            "forbidden_arm_names": ("no_mem_matched", "mem_min"),
        }
        kw.update(overrides)
        return self.sb.SandboxSpec(**kw)

    def test_moves_all_eight_host_config_paths_reads_from_git_and_prevents_solution_leak(
        self,
    ) -> None:
        expected_sha = hashlib.sha256(self.reg_paths_raw).hexdigest()
        self.assertEqual(len(self.expected_entries), 8)

        # Mutate the uncommitted working-tree governance/host-config-paths.txt on disk!
        # prepare_sandbox MUST read from registration_commit in Git and ignore disk edits!
        (self.reg_repo / "governance" / "host-config-paths.txt").write_text(
            ".only-one-uncommitted/\n", encoding="utf-8"
        )

        results = []
        for arm_id in ("a" * 32, "b" * 32):
            box = self.sb.prepare_sandbox(self._spec(arm_id))
            results.append(box)
            self.assertEqual(box.host_config_paths_sha256, expected_sha)
            self.assertEqual(sorted(box.moved_paths), sorted(self.expected_entries))

            # None of the 8 paths remains inside the worktree.
            for entry in self.expected_entries:
                rel = entry.rstrip("/")
                self.assertFalse((box.worktree_dir / rel).exists(), rel)
                self.assertTrue((box.moved_out_dir / rel).exists(), rel)
            self.assertTrue((box.user_config_dir / "hooks.json").is_file())
            self.assertTrue((box.user_config_dir / "mcp.json").is_file())
            self.assertFalse((box.worktree_dir / "hooks.json").exists())
            self.assertEqual(os.stat(box.agent_token_path).st_mode & 0o777, 0o600)

            # ZERO solution leakage: post-base commit MUST NOT exist anywhere in sandbox .git!
            assert self.solution_commit is not None
            revs = _git(box.worktree_dir, "rev-list", "--all").splitlines()
            self.assertEqual(revs, [self.base_commit])
            cat_res = subprocess.run(
                ["git", "-C", str(box.worktree_dir), "cat-file", "-e", self.solution_commit],
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(cat_res.returncode, 0)
            self.assertEqual(_git(box.worktree_dir, "remote"), "")
            self.assertFalse((box.worktree_dir / ".git" / "FETCH_HEAD").exists())
            self.assertFalse((box.worktree_dir / ".git" / "logs").exists())
            self.assertFalse((box.worktree_dir / ".git" / "objects" / "info" / "alternates").exists())
            self.assertFalse((box.worktree_dir / "SOLUTION.txt").exists())

        self.assertEqual(results[0].host_config_paths_sha256, results[1].host_config_paths_sha256)
        self.assertEqual(results[0].moved_paths, results[1].moved_paths)

    def test_moved_paths_json_mismatch_and_worktree_leftover_refused(self) -> None:
        # moved-paths.json is [] while the worktree actually has host-config paths -> MUST refuse!
        empty_cfg = self._make_host_cfg_dir("host-cfg-empty", [])
        _, empty_sha = self.sb.compute_host_config_digest(empty_cfg)
        with self.assertRaises(self.sb.SandboxSetupError):
            self.sb.prepare_sandbox(
                self._spec(
                    "1" * 32,
                    shared_host_config_dir=empty_cfg,
                    expected_hook_config_sha256=empty_sha,
                )
            )
        # Failed setup MUST clean up the directories it created!
        self.assertFalse((self.eval_root / "g0-syn-1" / "runs" / ("1" * 32)).exists())
        self.assertFalse((self.eval_root / "g0-syn-1" / "moved-out" / ("1" * 32)).exists())

        # Direct leftover recheck: even when moved_out_dir and moved-paths.json both match,
        # any listed host-config entry remaining inside worktree_dir MUST be refused!
        ok_box = self.sb.prepare_sandbox(self._spec("1" * 31 + "a"))
        (ok_box.worktree_dir / ".mcp.json").write_text('{"leftover":true}\n', encoding="utf-8")
        with self.assertRaisesRegex(self.sb.SandboxSetupError, "remained in worktree"):
            self.sb._verify_moved_paths_recheck(
                ok_box.worktree_dir,
                ok_box.moved_out_dir,
                self.expected_entries,
                ok_box.moved_paths,
                self.host_cfg_dir,
            )

    def test_executor_env_strips_credentials_and_enforces_strict_extra_env_allowlist(self) -> None:
        box = self.sb.prepare_sandbox(self._spec("c" * 32))
        dirty_parent = {
            "PATH": "/usr/bin:/bin",
            "MODEL_API_KEY": "must-not-leak",
            "PROVIDER_API_KEY": "must-not-leak-2",
            "LLM_API_KEY": "must-not-leak-3",
            "RSIA_ADMIN_TOKEN": "must-not-leak-4",
            "RSIA_HOST_TOKEN": "must-not-leak-5",
            "AWS_SECRET_ACCESS_KEY": "must-not-leak-6",
            "AWS_ACCESS_KEY_ID": "must-not-leak-7",
            "GH_TOKEN": "must-not-leak-8",
        }
        env = self.sb.build_executor_env(
            box, base_env=dirty_parent, extra_env={"TZ": "UTC", "NO_COLOR": "1"}
        )
        for forbidden in (
            "MODEL_API_KEY",
            "PROVIDER_API_KEY",
            "LLM_API_KEY",
            "RSIA_ADMIN_TOKEN",
            "RSIA_HOST_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_ACCESS_KEY_ID",
            "GH_TOKEN",
        ):
            self.assertNotIn(forbidden, env)
        self.assertEqual(env["TZ"], "UTC")
        self.assertEqual(env["NO_COLOR"], "1")
        self.assertEqual(env["HTTP_PROXY"], "http://127.0.0.1:18080")
        self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:18080")
        self.assertEqual(env["NO_PROXY"], "127.0.0.1:19090")
        self.assertEqual(env["HOME"], str(box.home_dir))
        self.assertEqual(env["RSIA_AGENT_TOKEN_FILE"], str(box.agent_token_path))

        # Allowlist MUST refuse ALL non-allowlisted keys including ALL_PROXY, LD_PRELOAD, AWS_ACCESS_KEY_ID, PRIVATE_KEY!
        for bad_extra in (
            {"ALL_PROXY": "socks5://127.0.0.1:9999"},
            {"LD_PRELOAD": "/tmp/evil.so"},
            {"DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib"},
            {"AWS_ACCESS_KEY_ID": "AKIA123"},
            {"PRIVATE_KEY": "pem"},
            {"HTTP_PROXY": "http://evil:80"},
            {"NO_PROXY": "*"},
            {"MY_RANDOM_VAR": "x"},
        ):
            with self.subTest(bad_extra=bad_extra):
                with self.assertRaises(ValueError):
                    self.sb.build_executor_env(box, extra_env=bad_extra)

    def test_rejects_bad_commits_digest_mismatch_arm_name_proxy_url_token_and_skip_hooks(
        self,
    ) -> None:
        # Bad base_commit -> SandboxSetupError AND cleans up created dirs!
        with self.assertRaises(self.sb.SandboxSetupError):
            self.sb.prepare_sandbox(self._spec("d" * 32, base_commit="0" * 40))
        self.assertFalse((self.eval_root / "g0-syn-1" / "runs" / ("d" * 32)).exists())
        self.assertFalse((self.eval_root / "g0-syn-1" / "moved-out" / ("d" * 32)).exists())

        # Bad registration_commit -> SandboxSetupError
        with self.assertRaises(self.sb.SandboxSetupError):
            self.sb.prepare_sandbox(self._spec("e" * 32, registration_commit="0" * 40))

        # Hook config digest mismatch -> SandboxSetupError
        with self.assertRaises(self.sb.SandboxSetupError):
            self.sb.prepare_sandbox(self._spec("f" * 32, expected_hook_config_sha256="f" * 64))

        # Arm name present in shared host config -> SandboxSetupError!
        arm_cfg = self.root / "arm-leak-cfg"
        arm_cfg.mkdir()
        (arm_cfg / "hooks.json").write_text('{"arm":"mem_min"}\n', encoding="utf-8")
        (arm_cfg / "mcp.json").write_text('{"mcpServers":{}}\n', encoding="utf-8")
        (arm_cfg / "moved-paths.json").write_text(json.dumps(self.expected_entries) + "\n", encoding="utf-8")
        _, raw_arm_sha = self.sb.compute_host_config_digest(arm_cfg)
        with self.assertRaises(self.sb.SandboxSetupError):
            self.sb.prepare_sandbox(
                self._spec(
                    "9" * 32,
                    shared_host_config_dir=arm_cfg,
                    expected_hook_config_sha256=raw_arm_sha,
                    forbidden_arm_names=("no_mem_matched", "mem_min"),
                )
            )

        # Traversal path in host-config-paths list -> SandboxSetupError
        bad_paths = self.root / "bad-paths.txt"
        bad_paths.write_text("../escape\n", encoding="utf-8")
        with self.assertRaises(self.sb.SandboxSetupError):
            self.sb.load_host_config_paths(bad_paths)

        # Non-loopback or path/query/fragment proxy URL refused.
        for idx, bad_url in enumerate(
            (
                "http://example.com:8080",
                "http://127.0.0.1:18080/prefix",
                "http://127.0.0.1:18080?x=1",
                "http://127.0.0.1:18080#frag",
            ),
            10,
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(self.sb.SandboxSetupError):
                    self.sb.prepare_sandbox(self._spec(f"{idx:032x}", proxy_url=bad_url))

        # Wide-mode (0644) and FIFO agent_token_source refused without hanging.
        wide_tok = self.root / "wide.tok"
        wide_tok.write_text("wide\n", encoding="utf-8")
        os.chmod(wide_tok, 0o644)
        with self.assertRaises(self.sb.SandboxSetupError):
            self.sb.prepare_sandbox(self._spec("2" * 32, agent_token_source=wide_tok))
        fifo_tok = self.root / "fifo.tok"
        os.mkfifo(fifo_tok)
        with self.assertRaises(self.sb.SandboxSetupError):
            self.sb.prepare_sandbox(self._spec("3" * 32, agent_token_source=fifo_tok))
        fifo_paths = self.root / "fifo-paths.txt"
        os.mkfifo(fifo_paths)
        with self.assertRaises(self.sb.SandboxSetupError):
            self.sb.load_host_config_paths(fifo_paths)

        # Executor argv with skip-hook flags refused; clean argv allowed.
        self.sb.validate_executor_argv(["executor", "--model", "m1"])
        for bad_flag in ("--no-hooks", "--skip-hooks", "--disable-hooks", "--without-hooks"):
            with self.subTest(bad_flag=bad_flag):
                with self.assertRaises(ValueError):
                    self.sb.validate_executor_argv(["executor", bad_flag])

    def test_exclusive_dirs_preserve_existing_on_reentry_and_git_timeout_cleans_up(self) -> None:
        # 1) Pre-existing run_dir MUST be refused WITHOUT deleting the first owner's files!
        existing_run = self.eval_root / "g0-syn-1" / "runs" / ("4" * 32)
        existing_run.mkdir(parents=True)
        run_sentinel = existing_run / "owner.txt"
        run_sentinel.write_text("owner-alive\n", encoding="utf-8")
        with self.assertRaises(self.sb.SandboxSetupError):
            self.sb.prepare_sandbox(self._spec("4" * 32))
        self.assertEqual(run_sentinel.read_text(encoding="utf-8"), "owner-alive\n")

        # 2) Pre-existing moved-out dir MUST be refused WITHOUT deleting it, while cleaning up run_dir we created!
        existing_moved = self.eval_root / "g0-syn-1" / "moved-out" / ("5" * 32)
        existing_moved.mkdir(parents=True)
        moved_sentinel = existing_moved / "keep.txt"
        moved_sentinel.write_text("keep\n", encoding="utf-8")
        with self.assertRaises(self.sb.SandboxSetupError):
            self.sb.prepare_sandbox(self._spec("5" * 32))
        self.assertEqual(moved_sentinel.read_text(encoding="utf-8"), "keep\n")
        self.assertFalse((self.eval_root / "g0-syn-1" / "runs" / ("5" * 32)).exists())

        # 3) Git timeout during checkout converts to SandboxSetupError AND cleans up created dirs!
        orig_run = subprocess.run

        def _timeout_on_fetch(args: Any, *pargs: Any, **kwargs: Any) -> Any:
            if isinstance(args, list) and "fetch" in args:
                raise subprocess.TimeoutExpired(cmd=args, timeout=1)
            return orig_run(args, *pargs, **kwargs)

        with mock.patch.object(self.sb.subprocess, "run", side_effect=_timeout_on_fetch):
            with self.assertRaises(self.sb.SandboxSetupError):
                self.sb.prepare_sandbox(self._spec("6" * 32))
        self.assertFalse((self.eval_root / "g0-syn-1" / "runs" / ("6" * 32)).exists())
        self.assertFalse((self.eval_root / "g0-syn-1" / "moved-out" / ("6" * 32)).exists())

    def test_sandbox_mutation_killers_protocol_hooks_git_env_and_parent_symlink(self) -> None:
        # 1) GIT_ALLOW_PROTOCOL=file: non-file repo URL refused AND git env explicitly pins GIT_ALLOW_PROTOCOL=file!
        with self.assertRaises(self.sb.SandboxSetupError):
            self.sb.prepare_sandbox(self._spec("7" * 32, repo_source="https://example.invalid/repo.git"))
        self.assertEqual(self.sb._safe_git_env().get("GIT_ALLOW_PROTOCOL"), "file")

        # 2) Inheriting parent GIT_* env vars (e.g. poisoned GIT_DIR / GIT_WORK_TREE) MUST NOT break or hijack git!
        with mock.patch.dict(
            os.environ,
            {
                "GIT_DIR": str(self.root / "nonexistent-poison.git"),
                "GIT_WORK_TREE": str(self.root / "nonexistent-wt"),
                "GIT_CONFIG_PARAMETERS": "'core.hooksPath=/tmp/evil'",
            },
        ):
            box_git = self.sb.prepare_sandbox(self._spec("8" * 32))
            self.assertEqual(_git(box_git.worktree_dir, "rev-parse", "HEAD"), self.base_commit)

        # 3) Checkout MUST disable git hooks (real executable post-checkout hook planted before checkout MUST NOT run)!
        hook_marker = self.root / "hook_executed.txt"
        orig_run = subprocess.run

        def _plant_hook_before_checkout(args: Any, *pargs: Any, **kwargs: Any) -> Any:
            if isinstance(args, list) and "checkout" in args and "-C" in args:
                wt_path = Path(args[args.index("-C") + 1])
                hooks_dir = wt_path / ".git" / "hooks"
                hooks_dir.mkdir(parents=True, exist_ok=True)
                hook = hooks_dir / "post-checkout"
                hook.write_text(
                    f"#!/bin/sh\necho ran > {hook_marker}\n", encoding="utf-8"
                )
                hook.chmod(stat.S_IRWXU)
            return orig_run(args, *pargs, **kwargs)

        with mock.patch.object(self.sb.subprocess, "run", side_effect=_plant_hook_before_checkout):
            self.sb.prepare_sandbox(self._spec("0" * 31 + "a"))
        self.assertFalse(hook_marker.exists(), "post-checkout hook executed despite core.hooksPath=/dev/null")

        # 4) Parent symlink component in host-config path MUST be refused (kills removing parent symlink check)!
        outside_dir = self.root / "outside-parent"
        outside_dir.mkdir()
        (outside_dir / "target.json").write_text("{}\n", encoding="utf-8")
        sym_parent_repo = self.root / "sym-parent-repo"
        sym_parent_repo.mkdir()
        _git(sym_parent_repo, "init", "-b", "main")
        (sym_parent_repo / "nested").symlink_to(outside_dir)
        _git(sym_parent_repo, "add", ".")
        _git(sym_parent_repo, "commit", "-m", "symlink parent")
        sym_parent_commit = _git(sym_parent_repo, "rev-parse", "HEAD")

        reg_nested, reg_nested_commit, _ = _make_registration_repo(
            self.root / "reg-nested-root", entries_bytes=b"nested/target.json\n"
        )
        nested_cfg = self._make_host_cfg_dir("host-cfg-nested", ["nested/target.json"])
        _, nested_sha = self.sb.compute_host_config_digest(nested_cfg)
        with self.assertRaises(self.sb.SandboxSetupError):
            self.sb.prepare_sandbox(
                self._spec(
                    "0" * 31 + "b",
                    repo_source=sym_parent_repo,
                    base_commit=sym_parent_commit,
                    registration_repo_root=reg_nested,
                    registration_commit=reg_nested_commit,
                    shared_host_config_dir=nested_cfg,
                    expected_hook_config_sha256=nested_sha,
                )
            )
        # External file behind symlink parent MUST remain completely untouched!
        self.assertTrue((outside_dir / "target.json").is_file())

        # 4b) Internal symlink parent component (resolving INSIDE worktree) MUST also be refused!
        int_sym_repo = self.root / "int-sym-parent-repo"
        int_sym_repo.mkdir()
        _git(int_sym_repo, "init", "-b", "main")
        (int_sym_repo / "real_internal").mkdir()
        (int_sym_repo / "real_internal" / "target.json").write_text("{}\n", encoding="utf-8")
        (int_sym_repo / "nested").symlink_to("real_internal")
        _git(int_sym_repo, "add", ".")
        _git(int_sym_repo, "commit", "-m", "internal symlink parent")
        int_sym_commit = _git(int_sym_repo, "rev-parse", "HEAD")
        with self.assertRaisesRegex(self.sb.SandboxSetupError, "symlink component"):
            self.sb.prepare_sandbox(
                self._spec(
                    "0" * 31 + "d",
                    repo_source=int_sym_repo,
                    base_commit=int_sym_commit,
                    registration_repo_root=reg_nested,
                    registration_commit=reg_nested_commit,
                    shared_host_config_dir=nested_cfg,
                    expected_hook_config_sha256=nested_sha,
                )
            )

        # 5) Leaf symlink host-config inside worktree is moved out as a symlink without touching external target.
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

        mcp_only_cfg = self._make_host_cfg_dir("host-cfg-mcp-only", [".mcp.json"])
        _, mcp_only_sha = self.sb.compute_host_config_digest(mcp_only_cfg)
        box_sym = self.sb.prepare_sandbox(
            self._spec(
                "0" * 31 + "c",
                repo_source=sym_repo,
                base_commit=sym_commit,
                shared_host_config_dir=mcp_only_cfg,
                expected_hook_config_sha256=mcp_only_sha,
            )
        )
        self.assertFalse((box_sym.worktree_dir / ".mcp.json").exists())
        self.assertFalse((box_sym.worktree_dir / ".mcp.json").is_symlink())
        self.assertTrue((box_sym.moved_out_dir / ".mcp.json").is_symlink())
        self.assertEqual(outside_secret.read_text(encoding="utf-8"), '{"secret":true}\n')


if __name__ == "__main__":
    unittest.main()
