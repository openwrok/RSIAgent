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

        # moved-paths.json declares all 8 registered host-config paths even when repo only has .mcp.json.
        box_sym = self.sb.prepare_sandbox(
            self._spec(
                "0" * 31 + "c",
                repo_source=sym_repo,
                base_commit=sym_commit,
            )
        )
        self.assertEqual(box_sym.moved_paths, (".mcp.json",))
        self.assertFalse((box_sym.worktree_dir / ".mcp.json").exists())
        self.assertFalse((box_sym.worktree_dir / ".mcp.json").is_symlink())
        self.assertTrue((box_sym.moved_out_dir / ".mcp.json").is_symlink())
        self.assertEqual(outside_secret.read_text(encoding="utf-8"), '{"secret":true}\n')

    def test_depth_one_excludes_parent_commit_from_sandbox(self) -> None:
        """Parent commit of base_commit must not exist in sandbox object database."""
        repo = self.root / "parent-child-repo"
        repo.mkdir()
        _git(repo, "init", "-b", "main")
        (repo / "a.txt").write_text("v1\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "parent commit")
        parent_commit = _git(repo, "rev-parse", "HEAD")

        (repo / "a.txt").write_text("v2\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "child base commit")
        child_base = _git(repo, "rev-parse", "HEAD")

        box = self.sb.prepare_sandbox(
            self._spec("a" * 31 + "1", repo_source=repo, base_commit=child_base)
        )
        cat_parent = subprocess.run(
            ["git", "-C", str(box.worktree_dir), "cat-file", "-e", parent_commit],
            capture_output=True,
            check=False,
        )
        self.assertNotEqual(
            cat_parent.returncode, 0, "parent commit leaked into depth-1 sandbox object database"
        )
        cat_base = subprocess.run(
            ["git", "-C", str(box.worktree_dir), "cat-file", "-e", child_base],
            capture_output=True,
            check=False,
        )
        self.assertEqual(cat_base.returncode, 0)

    def test_unreachable_commit_object_in_sandbox_odb_refused(self) -> None:
        """Planting an unreachable commit between checkout and ODB check must fail setup."""
        orig_run = subprocess.run
        planted = False

        def _plant_unreachable_commit(args: Any, *pargs: Any, **kwargs: Any) -> Any:
            nonlocal planted
            if (
                not planted
                and isinstance(args, list)
                and "cat-file" in args
                and "--batch-all-objects" in args
                and "-C" in args
            ):
                planted = True
                wt_path = Path(args[args.index("-C") + 1])
                tree_sha = _git(wt_path, "rev-parse", "HEAD^{tree}")
                commit_payload = (
                    f"tree {tree_sha}\n"
                    "author Evil <evil@example.invalid> 1700000000 +0000\n"
                    "committer Evil <evil@example.invalid> 1700000000 +0000\n\n"
                    "unreachable leaked commit\n"
                ).encode("utf-8")
                res = orig_run(
                    ["git", "-C", str(wt_path), "hash-object", "-t", "commit", "-w", "--stdin"],
                    input=commit_payload,
                    capture_output=True,
                    check=True,
                )
                extra_sha = res.stdout.decode("ascii").strip()
                self.assertNotEqual(extra_sha, self.base_commit)
            return orig_run(args, *pargs, **kwargs)

        with mock.patch.object(self.sb.subprocess, "run", side_effect=_plant_unreachable_commit):
            with self.assertRaises(self.sb.SandboxSetupError):
                self.sb.prepare_sandbox(self._spec("a" * 31 + "2"))
        self.assertTrue(planted, "hook did not fire before cat-file --batch-all-objects")
        self.assertFalse((self.eval_root / "g0-syn-1" / "runs" / ("a" * 31 + "2")).exists())
        self.assertFalse((self.eval_root / "g0-syn-1" / "moved-out" / ("a" * 31 + "2")).exists())

    def test_moved_paths_coverage_reappeared_removal_and_absolute_paths(self) -> None:
        """Verify moved-paths.json coverage (8/1/0 + missing), re-removal after git checkout, and absolute path checks."""
        # Task repos with 8 paths, 1 path (.mcp.json), and 0 paths all succeed with full 8-entry moved-paths.json.
        repo_1 = self.root / "repo-one-cfg"
        repo_1.mkdir()
        _git(repo_1, "init", "-b", "main")
        (repo_1 / "app.py").write_text("x = 1\n", encoding="utf-8")
        (repo_1 / ".mcp.json").write_text('{"mcpServers":{}}\n', encoding="utf-8")
        _git(repo_1, "add", ".")
        _git(repo_1, "commit", "-m", "one cfg")
        c1 = _git(repo_1, "rev-parse", "HEAD")

        repo_0 = self.root / "repo-zero-cfg"
        repo_0.mkdir()
        _git(repo_0, "init", "-b", "main")
        (repo_0 / "app.py").write_text("x = 0\n", encoding="utf-8")
        _git(repo_0, "add", ".")
        _git(repo_0, "commit", "-m", "zero cfg")
        c0 = _git(repo_0, "rev-parse", "HEAD")

        box_8 = self.sb.prepare_sandbox(self._spec("b" * 31 + "8"))
        self.assertEqual(len(box_8.moved_paths), 8)
        self.assertEqual(sorted(box_8.moved_paths), sorted(self.expected_entries))

        box_1 = self.sb.prepare_sandbox(self._spec("b" * 31 + "1", repo_source=repo_1, base_commit=c1))
        self.assertEqual(box_1.moved_paths, (".mcp.json",))
        self.assertFalse((box_1.worktree_dir / ".mcp.json").exists())
        self.assertTrue((box_1.moved_out_dir / ".mcp.json").is_file())

        box_0 = self.sb.prepare_sandbox(self._spec("b" * 31 + "0", repo_source=repo_0, base_commit=c0))
        self.assertEqual(box_0.moved_paths, ())

        # moved-paths.json missing even 1 registered entry from governance/host-config-paths.txt must fail.
        short_cfg = self._make_host_cfg_dir("host-cfg-short7", self.expected_entries[:-1])
        _, short_sha = self.sb.compute_host_config_digest(short_cfg)
        with self.assertRaises(self.sb.SandboxSetupError):
            self.sb.prepare_sandbox(
                self._spec(
                    "b" * 31 + "7",
                    repo_source=repo_0,
                    base_commit=c0,
                    shared_host_config_dir=short_cfg,
                    expected_hook_config_sha256=short_sha,
                )
            )

        # Executor runs `git checkout -- .` restoring host configs in worktree;
        # remove_reappeared_host_configs moves them into a new exclusive subdir under moved_out_dir.
        _git(box_8.worktree_dir, "checkout", "--", ".")
        self.assertTrue((box_8.worktree_dir / ".mcp.json").exists())
        before_subdirs = {p.name for p in box_8.moved_out_dir.iterdir()}

        re_moved_1 = self.sb.remove_reappeared_host_configs(box_8)
        self.assertEqual(sorted(re_moved_1), sorted(self.expected_entries))
        for entry in self.expected_entries:
            self.assertFalse((box_8.worktree_dir / entry.rstrip("/")).exists())
        after_subdirs_1 = {p.name for p in box_8.moved_out_dir.iterdir()}
        new_dirs_1 = after_subdirs_1 - before_subdirs
        self.assertEqual(len(new_dirs_1), 1)
        new_dir_1 = box_8.moved_out_dir / next(iter(new_dirs_1))
        for entry in self.expected_entries:
            self.assertTrue((new_dir_1 / entry.rstrip("/")).exists())
        # Original moved-out files untouched!
        self.assertTrue((box_8.moved_out_dir / ".mcp.json").is_file())

        # Second session re-check after another restore creates a second distinct exclusive subdir!
        _git(box_8.worktree_dir, "checkout", "--", ".mcp.json")
        re_moved_2 = self.sb.remove_reappeared_host_configs(box_8)
        self.assertEqual(re_moved_2, (".mcp.json",))
        self.assertFalse((box_8.worktree_dir / ".mcp.json").exists())
        after_subdirs_2 = {p.name for p in box_8.moved_out_dir.iterdir()}
        self.assertEqual(len(after_subdirs_2 - after_subdirs_1), 1)

        # Clean worktree returns () without leaving an empty subdir.
        self.assertEqual(self.sb.remove_reappeared_host_configs(box_8), ())
        self.assertEqual({p.name for p in box_8.moved_out_dir.iterdir()}, after_subdirs_2)

        # Each of the four paths given as a relative path (inside self.root) must fail before creating any dir.
        fresh_eval = self.root / "s3-fresh-eval"
        rel_cases = [
            ("eval_root", Path(os.path.relpath(fresh_eval, Path.cwd()))),
            ("registration_repo_root", Path(os.path.relpath(self.reg_repo, Path.cwd()))),
            ("shared_host_config_dir", Path(os.path.relpath(self.host_cfg_dir, Path.cwd()))),
            ("agent_token_source", Path(os.path.relpath(self.agent_token, Path.cwd()))),
        ]
        for idx, (field_name, rel_val) in enumerate(rel_cases, 1):
            with self.subTest(relative_field=field_name):
                self.assertFalse(rel_val.is_absolute())
                overrides: dict[str, Any] = {"eval_root": fresh_eval}
                overrides[field_name] = rel_val
                with self.assertRaises(self.sb.SandboxSetupError):
                    self.sb.prepare_sandbox(self._spec(f"c{idx:031x}", **overrides))
                self.assertFalse(
                    fresh_eval.exists(),
                    f"relative {field_name} created eval_root before rejecting!",
                )

    def test_remove_reappeared_host_configs_handles_0500_dir_without_following_symlinks_and_wraps_errors(
        self,
    ) -> None:
        """remove_reappeared_host_configs fixes owner perms without following symlinks on 0500 dirs and wraps remaining OSErrors in SandboxSetupError."""
        if os.geteuid() == 0:
            self.skipTest("requires non-root execution (euid == 0 bypasses 0500 directory permissions)")

        sb = self.sb.prepare_sandbox(self._spec("d" * 32))

        # External file with 0444 permissions targeted by a symlink inside .codex/ MUST NOT be chmod'd!
        ext_file = self.root / "external_ro_target.txt"
        ext_file.write_text("immutable-outside\n", encoding="utf-8")
        os.chmod(ext_file, 0o444)

        # Simulate executor creating a 0500 .codex/ dir with a 0500 subdir, 0400 file, and external symlink,
        # plus a 0500 .claude/ dir containing settings.json (listed as a file entry).
        codex_dir = sb.worktree_dir / ".codex"
        codex_sub = codex_dir / "nested"
        codex_sub.mkdir(parents=True)
        codex_file = codex_sub / "config.toml"
        codex_file.write_text("model = 'test'\n", encoding="utf-8")
        (codex_dir / "outside_link").symlink_to(ext_file)
        os.chmod(codex_file, 0o400)
        os.chmod(codex_sub, 0o500)
        os.chmod(codex_dir, 0o500)

        claude_dir = sb.worktree_dir / ".claude"
        claude_dir.mkdir(exist_ok=True)
        claude_settings = claude_dir / "settings.json"
        claude_settings.write_text('{"reappeared":true}\n', encoding="utf-8")
        os.chmod(claude_settings, 0o400)
        os.chmod(claude_dir, 0o500)

        def _restore_if_left() -> None:
            for d in (claude_dir, codex_dir, codex_sub):
                if d.exists() and not d.is_symlink():
                    try:
                        os.chmod(d, 0o700)
                    except OSError:
                        pass
            if ext_file.exists():
                os.chmod(ext_file, 0o644)

        self.addCleanup(_restore_if_left)

        moved = self.sb.remove_reappeared_host_configs(sb)
        self.assertIn(".codex/", moved)
        self.assertFalse(codex_dir.exists())
        self.assertFalse(claude_settings.exists())

        # Moved .codex tree must have owner rwx restored on directories without modifying regular file modes,
        # while the external symlink target MUST keep its original 0444 mode untouched!
        recheck_dirs = list(sb.moved_out_dir.glob("recheck-*"))
        self.assertEqual(len(recheck_dirs), 1)
        moved_codex = recheck_dirs[0] / ".codex"
        self.assertTrue(moved_codex.is_dir())
        self.assertEqual(stat.S_IMODE(os.lstat(moved_codex).st_mode) & 0o700, 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(moved_codex / "nested").st_mode) & 0o700, 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(moved_codex / "nested" / "config.toml").st_mode), 0o400)
        self.assertEqual(stat.S_IMODE(os.lstat(ext_file).st_mode), 0o444)

        # Any remaining OSError during move MUST be wrapped in SandboxSetupError (never raw PermissionError).
        (sb.worktree_dir / ".mcp.json").write_text("{}\n", encoding="utf-8")
        with mock.patch.object(self.sb.shutil, "move", side_effect=PermissionError("move blocked")):
            with self.assertRaisesRegex(self.sb.SandboxSetupError, "failed to move host-config path"):
                self.sb.remove_reappeared_host_configs(sb)
            with self.assertRaisesRegex(self.sb.SandboxSetupError, "failed to move host-config path"):
                self.sb._move_host_configs_out(sb.worktree_dir, sb.moved_out_dir, (".mcp.json",))

    def test_hardlinked_0444_preserved_nested_0000_0300_dirs_symlink_mcp_and_worktree_root_perms(
        self,
    ) -> None:
        """Verify regular files are never chmodded, external .mcp.json symlinks stay intact, nested 0000..0300 dirs move cleanly, and restricted worktree roots (0500/0200/0000) are restored."""
        import errno as _errno

        sb = self.sb.prepare_sandbox(self._spec("e" * 32))

        # 1) Hardlinked 0444 regular files outside worktree MUST stay 0444 after moving .mcp.json and .codex/.
        ext_hard_mcp = self.root / "external_hardlinked_mcp.json"
        ext_hard_mcp.write_text('{"hard":"mcp"}\n', encoding="utf-8")
        os.chmod(ext_hard_mcp, 0o444)

        ext_hard_nested = self.root / "external_hardlinked_nested.toml"
        ext_hard_nested.write_text("hard = true\n", encoding="utf-8")
        os.chmod(ext_hard_nested, 0o444)

        # 2) Nested 0000, 0100, 0200, 0300 directories inside .codex/ plus hardlinked 0444 leaf.
        codex_root = sb.worktree_dir / ".codex"
        d0100 = codex_root / "d0100"
        d0200 = d0100 / "d0200"
        d0300 = d0200 / "d0300"
        d0000 = d0300 / "d0000"
        d0000.mkdir(parents=True)
        os.link(ext_hard_mcp, sb.worktree_dir / ".mcp.json")
        os.link(ext_hard_nested, d0000 / "hard.toml")

        def _cleanup_perms() -> None:
            for p in (sb.worktree_dir, codex_root, d0100, d0200, d0300, d0000):
                if p.exists() and not p.is_symlink():
                    try:
                        os.chmod(p, 0o700)
                    except OSError:
                        pass
            for p in (ext_hard_mcp, ext_hard_nested):
                if p.exists():
                    try:
                        os.chmod(p, 0o644)
                    except OSError:
                        pass

        self.addCleanup(_cleanup_perms)

        os.chmod(d0000, 0o000)
        os.chmod(d0300, 0o300)
        os.chmod(d0200, 0o200)
        os.chmod(d0100, 0o100)
        os.chmod(codex_root, 0o000)

        moved_1 = self.sb.remove_reappeared_host_configs(sb)
        self.assertEqual(moved_1, (".codex/", ".mcp.json"))
        self.assertFalse((sb.worktree_dir / ".mcp.json").exists())
        self.assertFalse(codex_root.exists())
        self.assertEqual(stat.S_IMODE(os.lstat(ext_hard_mcp).st_mode), 0o444)
        self.assertEqual(stat.S_IMODE(os.lstat(ext_hard_nested).st_mode), 0o444)

        recheck_1 = next(iter(sb.moved_out_dir.glob("recheck-*")))
        moved_codex = recheck_1 / ".codex"
        for sub in (
            moved_codex,
            moved_codex / "d0100",
            moved_codex / "d0100" / "d0200",
            moved_codex / "d0100" / "d0200" / "d0300",
            moved_codex / "d0100" / "d0200" / "d0300" / "d0000",
        ):
            self.assertEqual(stat.S_IMODE(os.lstat(sub).st_mode) & 0o700, 0o700)
        self.assertEqual(
            stat.S_IMODE(
                os.lstat(moved_codex / "d0100" / "d0200" / "d0300" / "d0000" / "hard.toml").st_mode
            ),
            0o444,
        )
        self.assertEqual(stat.S_IMODE(os.lstat(recheck_1 / ".mcp.json").st_mode), 0o444)

        # 3) .mcp.json as a symlink pointing outside the tree (both 0444 target and inside 0000 external dir).
        ext_sym_target = self.root / "external_sym_mcp.json"
        ext_sym_target.write_text('{"sym":"outside"}\n', encoding="utf-8")
        os.chmod(ext_sym_target, 0o444)
        self.addCleanup(lambda: ext_sym_target.exists() and os.chmod(ext_sym_target, 0o644))

        (sb.worktree_dir / ".mcp.json").symlink_to(ext_sym_target)
        moved_sym = self.sb.remove_reappeared_host_configs(sb)
        self.assertEqual(moved_sym, (".mcp.json",))
        self.assertFalse((sb.worktree_dir / ".mcp.json").is_symlink())
        self.assertEqual(stat.S_IMODE(os.lstat(ext_sym_target).st_mode), 0o444)
        self.assertEqual(ext_sym_target.read_text(encoding="utf-8"), '{"sym":"outside"}\n')

        ext_0000_dir = self.root / "external_0000_dir"
        ext_0000_dir.mkdir()
        (ext_0000_dir / "secret.json").write_text("{}\n", encoding="utf-8")
        os.chmod(ext_0000_dir, 0o000)
        self.addCleanup(lambda: ext_0000_dir.exists() and os.chmod(ext_0000_dir, 0o700))

        (sb.worktree_dir / ".mcp.json").symlink_to(ext_0000_dir / "secret.json")
        moved_sym2 = self.sb.remove_reappeared_host_configs(sb)
        self.assertEqual(moved_sym2, (".mcp.json",))
        self.assertFalse((sb.worktree_dir / ".mcp.json").is_symlink())
        self.assertEqual(stat.S_IMODE(os.lstat(ext_0000_dir).st_mode), 0o000)

        # 4) Worktree root restricted to 0500, 0200, and 0000 -> restored to 0700 BEFORE first access!
        for root_mode, plant_mcp in ((0o500, True), (0o200, True), (0o000, False)):
            with self.subTest(worktree_root_mode=oct(root_mode), plant_mcp=plant_mcp):
                if plant_mcp:
                    (sb.worktree_dir / ".mcp.json").write_text('{"r":1}\n', encoding="utf-8")
                os.chmod(sb.worktree_dir, root_mode)
                moved_r = self.sb.remove_reappeared_host_configs(sb)
                self.assertEqual(stat.S_IMODE(os.lstat(sb.worktree_dir).st_mode) & 0o700, 0o700)
                if plant_mcp:
                    self.assertEqual(moved_r, (".mcp.json",))
                    self.assertFalse((sb.worktree_dir / ".mcp.json").exists())
                else:
                    self.assertEqual(moved_r, ())

        # 5) Cross-filesystem move failing on unreadable 0000 regular file raises SandboxSetupError without chmodding file.
        if os.geteuid() != 0:
            unreadable_mcp = sb.worktree_dir / ".mcp.json"
            unreadable_mcp.write_text('{"locked":true}\n', encoding="utf-8")
            os.chmod(unreadable_mcp, 0o000)
            self.addCleanup(
                lambda: unreadable_mcp.exists() and os.chmod(unreadable_mcp, 0o600)
            )
            with mock.patch.object(
                self.sb.shutil.os,
                "rename",
                side_effect=OSError(_errno.EXDEV, "Invalid cross-device link"),
            ):
                with self.assertRaisesRegex(self.sb.SandboxSetupError, "failed to move host-config path"):
                    self.sb.remove_reappeared_host_configs(sb)
            self.assertEqual(stat.S_IMODE(os.lstat(unreadable_mcp).st_mode), 0o000)
            os.chmod(unreadable_mcp, 0o600)
            unreadable_mcp.unlink()

    def test_deep_codex_cross_filesystem_move_wraps_recursion_error_as_sandbox_setup_error(
        self,
    ) -> None:
        """A deeply nested .codex/ tree hitting RecursionError on cross-filesystem shutil.move raises SandboxSetupError."""
        import errno as _errno

        grader_path = ROOT / "eval" / "runner" / "grader.py"
        g_spec = importlib.util.spec_from_file_location("rsia_runner_grader_for_sb_test", grader_path)
        assert g_spec is not None and g_spec.loader is not None
        grader_mod = importlib.util.module_from_spec(g_spec)
        sys.modules[g_spec.name] = grader_mod
        g_spec.loader.exec_module(grader_mod)

        sb = self.sb.prepare_sandbox(self._spec("f" * 32))
        deep_codex = sb.worktree_dir / ".codex"
        deep_codex.mkdir()
        self.addCleanup(lambda: deep_codex.exists() and grader_mod._rmtree_iterative(deep_codex))

        cur_fd = os.open(os.fsencode(str(deep_codex)), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for _ in range(300):
                os.mkdir("d", 0o755, dir_fd=cur_fd)
                nxt = os.open("d", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = nxt
        finally:
            os.close(cur_fd)

        def _cleanup_rechecks() -> None:
            for entry in list(sb.moved_out_dir.iterdir()):
                grader_mod._rmtree_iterative(entry)

        self.addCleanup(_cleanup_rechecks)

        orig_limit = sys.getrecursionlimit()
        sys.setrecursionlimit(200)
        try:
            with mock.patch.object(
                self.sb.shutil.os,
                "rename",
                side_effect=OSError(_errno.EXDEV, "Invalid cross-device link"),
            ):
                with self.assertRaisesRegex(self.sb.SandboxSetupError, "failed to move host-config path"):
                    self.sb.remove_reappeared_host_configs(sb)
        finally:
            sys.setrecursionlimit(orig_limit)


if __name__ == "__main__":
    unittest.main()
