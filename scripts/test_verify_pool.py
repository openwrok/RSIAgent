"""Tests for eval/runner/grader.py and eval/runner/verify_pool.py.

Consumes docs/phase2/norms/n9-evidence-interfaces/vectors/answer-compare.json
and vectors/pool-verify.json, and exercises:
  - grader isolation (internal absolute symlink rewriting, no write-through to
    original worktree, external symlink non-follow, hidden-test dir reset to
    base_commit blocking planted tests/__init__.py os._exit(0), isolated temp
    HOME/XDG_* env with zero inheritance, bounded output + setsid descendant
    termination raising only GraderTimeoutError);
  - pool verification (6 gradings/task for both rsia.cluster_task.v1 and
    rsia.answer_task.v1, closed rsia.cluster_pool.v1 validation BEFORE grading,
    rebuilt outputs, exclusive atomic publish with concurrent-process race
    protection, https/file allowlist vs ssh/git/ext refusal, --self-review
    trimmed-byte enforcement + stderr notices, and all digest/base_commit/hook/
    duplicate-JSON mutation killers).

Covers plan2:D-43, plan2:D-44, plan2:D-80, plan2:D-97, plan2:AM-44, and
plan2:LC-02a.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
NORMS = ROOT / "docs" / "phase2" / "norms" / "n9-evidence-interfaces"
GRADER_PATH = ROOT / "eval" / "runner" / "grader.py"
VERIFY_POOL_PATH = ROOT / "eval" / "runner" / "verify_pool.py"


def _load(name: str, path: Path) -> Any:
    if not path.is_file():
        raise FileNotFoundError(f"module missing: {path}")
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    previous, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules[name] = module
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


def _git(cwd: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_AUTHOR_NAME="fixture",
        GIT_AUTHOR_EMAIL="fixture@example.invalid",
        GIT_COMMITTER_NAME="fixture",
        GIT_COMMITTER_EMAIL="fixture@example.invalid",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
    )
    res = subprocess.run(
        ["git", *args], cwd=cwd, env=env, capture_output=True, text=True, check=True
    )
    return res.stdout.strip()


def _jcs_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _build_fixture_cluster(
    root: Path,
    *,
    subtask2_passes_without_solution: bool = False,
    subtask2_flaky_without_solution: bool = False,
    subtask3_flaky_with_solution: bool = False,
    same_author_and_reviewer: bool = False,
) -> dict[str, Any]:
    """Create a 3-subtask local git fixture cluster with cumulative solutions."""
    repo = root / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    (repo / "calc.py").write_text("VALUE = 0\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    base_commit = _git(repo, "rev-parse", "HEAD")

    patches: dict[str, bytes] = {}
    for sid, next_val in (("s1", 1), ("s2", 2), ("s3", 3)):
        (repo / "calc.py").write_text(f"VALUE = {next_val}\n", encoding="utf-8")
        diff = _git(repo, "diff") + "\n"
        patches[sid] = diff.encode("utf-8")
        _git(repo, "add", "calc.py")
        _git(repo, "commit", "-m", f"apply {sid}")
    _git(repo, "checkout", "--detach", base_commit)

    tasks_dir = root / "tasks"
    grader_dir = root / "grader"
    cid = "syn-c1"
    flaky_counter = root / "flaky_count.txt"
    flaky_wo_counter = root / "flaky_wo_count.txt"

    content_rows = []
    for order, (sid, target_val) in enumerate((("s1", 1), ("s2", 2), ("s3", 3)), 1):
        tdir = tasks_dir / cid / sid
        tdir.mkdir(parents=True, exist_ok=True)
        prompt_bytes = f"Update VALUE to {target_val}.\n".encode("utf-8")
        (tdir / "task.md").write_bytes(prompt_bytes)

        gdir = grader_dir / cid / sid
        gdir.mkdir(parents=True, exist_ok=True)
        sol_bytes = patches[sid]
        (gdir / "solution.patch").write_bytes(sol_bytes)

        if sid == "s2" and subtask2_passes_without_solution:
            test_code = "import sys; sys.exit(0)\n"
        elif sid == "s2" and subtask2_flaky_without_solution:
            test_code = (
                "import pathlib, sys, calc\n"
                "if calc.VALUE == 2:\n"
                "    sys.exit(0)\n"
                f"p = pathlib.Path({str(flaky_wo_counter)!r})\n"
                "n = int(p.read_text()) if p.exists() else 0\n"
                "p.write_text(str(n + 1))\n"
                "sys.exit(0 if n == 1 else 1)\n"
            )
        elif sid == "s3" and subtask3_flaky_with_solution:
            test_code = (
                "import pathlib, sys, calc\n"
                "if calc.VALUE != 3:\n"
                "    sys.exit(1)\n"
                f"p = pathlib.Path({str(flaky_counter)!r})\n"
                "n = int(p.read_text()) if p.exists() else 0\n"
                "p.write_text(str(n + 1))\n"
                "sys.exit(1 if n == 1 else 0)\n"
            )
        else:
            test_code = f"import sys, calc\nsys.exit(0 if calc.VALUE == {target_val} else 1)\n"
        test_bytes = test_code.encode("utf-8")
        (gdir / "hidden_test.py").write_bytes(test_bytes)

        p_sha = hashlib.sha256(prompt_bytes).hexdigest()
        s_sha = hashlib.sha256(sol_bytes).hexdigest()
        h_sha = hashlib.sha256(test_bytes).hexdigest()

        meta = {
            "schema": "rsia.cluster_task.v1",
            "cluster_id": cid,
            "subtask_id": sid,
            "order": order,
            "repo_url": str(repo),
            "base_commit": base_commit,
            "prompt_sha256": p_sha,
            "solution_sha256": s_sha,
            "hidden_tests_sha256": h_sha,
            "test_command": f"{sys.executable} hidden_test.py",
            "carryover_note": "none" if order < 3 else "Uses VALUE from earlier subtasks.",
            "author": "alice",
            "reviewer": "alice" if same_author_and_reviewer else "bob",
            "author_minutes": 10,
            "review_minutes": 5,
        }
        (tdir / "meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        content_rows.append(
            {
                "subtask_id": sid,
                "prompt_sha256": p_sha,
                "solution_sha256": s_sha,
                "hidden_tests_sha256": h_sha,
            }
        )

    manifest = {
        "pool_id": "syn-dev-pool",
        "kind": "dev",
        "clusters": [
            {
                "cluster_id": cid,
                "repo_url": str(repo),
                "base_commit": base_commit,
                "parent_template": "synthetic-template",
                "source": "synthetic",
                "exposure_status": "public_pretraining_unverified",
                "content_sha256": _jcs_sha256(content_rows),
                "dedup_group": "syn-group-1",
                "subtasks": ["s1", "s2", "s3"],
            }
        ],
    }
    manifest_path = root / "candidate-pool.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return {
        "repo": repo,
        "base_commit": base_commit,
        "tasks_dir": tasks_dir,
        "grader_dir": grader_dir,
        "manifest_path": manifest_path,
        "out_dir": root / "pools-out",
    }


def _build_answer_task_fixture(root: Path, *, bad_answer_file: bool = False) -> dict[str, Any]:
    empty_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    tasks_dir = root / "tasks"
    grader_dir = root / "grader"
    cid = "ans-c1"
    base_commit = "a" * 40
    repo_url = "https://example.invalid/answer-repo.git"

    content_rows = []
    for order, (sid, ans_text) in enumerate((("a1", "42\n"), ("a2", "alpha\nbeta\n"), ("a3", "ok\n")), 1):
        tdir = tasks_dir / cid / sid
        tdir.mkdir(parents=True, exist_ok=True)
        prompt_bytes = f"Compute answer {order}. End with ANSWER: <value>\n".encode("utf-8")
        (tdir / "task.md").write_bytes(prompt_bytes)

        gdir = grader_dir / cid / sid
        gdir.mkdir(parents=True, exist_ok=True)
        raw_ans = b" bad-leading-space\n" if (bad_answer_file and order == 2) else ans_text.encode("utf-8")
        (gdir / "answer.txt").write_bytes(raw_ans)

        p_sha = hashlib.sha256(prompt_bytes).hexdigest()
        s_sha = hashlib.sha256(raw_ans).hexdigest()
        meta = {
            "schema": "rsia.answer_task.v1",
            "cluster_id": cid,
            "subtask_id": sid,
            "order": order,
            "repo_url": repo_url,
            "base_commit": base_commit,
            "prompt_sha256": p_sha,
            "solution_sha256": s_sha,
            "hidden_tests_sha256": empty_sha,
            "compare": "final_line_exact.v1",
            "author": "alice",
            "reviewer": "bob",
            "author_minutes": 5,
            "review_minutes": 3,
        }
        (tdir / "meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        content_rows.append(
            {
                "subtask_id": sid,
                "prompt_sha256": p_sha,
                "solution_sha256": s_sha,
                "hidden_tests_sha256": empty_sha,
            }
        )

    manifest = {
        "pool_id": "syn-ans-pool",
        "kind": "dev",
        "clusters": [
            {
                "cluster_id": cid,
                "repo_url": repo_url,
                "base_commit": base_commit,
                "parent_template": "ans-template",
                "source": "synthetic",
                "exposure_status": "public_pretraining_unverified",
                "content_sha256": _jcs_sha256(content_rows),
                "dedup_group": "ans-group-1",
                "subtasks": ["a1", "a2", "a3"],
            }
        ],
    }
    manifest_path = root / "answer-pool.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return {
        "tasks_dir": tasks_dir,
        "grader_dir": grader_dir,
        "manifest_path": manifest_path,
        "out_dir": root / "pools-out",
    }


class AnswerCompareVectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.grader = _load("rsia_runner_grader", GRADER_PATH)
        cls.vectors = json.loads(
            (NORMS / "vectors" / "answer-compare.json").read_text(encoding="utf-8")
        )

    def test_final_line_exact_cases(self) -> None:
        for case in self.vectors["cases"]:
            with self.subTest(name=case["name"]):
                score = self.grader.compare_final_line_exact(
                    case["outputs"], case["answer_file_utf8"]
                )
                self.assertEqual(score, case["score"])

    def test_answer_file_validation_cases(self) -> None:
        for case in self.vectors["answer_file_cases"]:
            with self.subTest(name=case["name"]):
                defects = self.grader.validate_answer_file(
                    case["answer_file_utf8"].encode("utf-8")
                )
                self.assertEqual(len(defects) == 0, case["valid"], defects)


class GraderIsolationAndHardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.grader = _load("rsia_runner_grader", GRADER_PATH)

    def test_internal_absolute_symlink_rewritten_and_external_symlink_not_followed(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)

        work = root / "worktree"
        work.mkdir()
        orig_target = work / "data.txt"
        orig_target.write_text("ORIGINAL_UNTOUCHED\n", encoding="utf-8")
        # Absolute symlink pointing INSIDE original worktree!
        (work / "abs_self_link").symlink_to(orig_target.resolve())
        # Dangling external symlink (following symlinks on copy would crash with FileNotFoundError)!
        (work / "dangling_ext").symlink_to(root / "does-not-exist-outside")

        hidden = root / "hidden_test.py"
        hidden.write_text(
            "import os, pathlib, sys\n"
            "p = pathlib.Path('abs_self_link')\n"
            "p.write_text('WRITTEN_IN_COPY\\n')\n"
            "assert pathlib.Path('data.txt').read_text() == 'WRITTEN_IN_COPY\\n'\n"
            "assert os.path.islink('dangling_ext')\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        outcome = self.grader.grade_worktree_copy(
            worktree_dir=work,
            hidden_test_file=hidden,
            test_command=[sys.executable, "hidden_test.py"],
            timeout_secs=10,
        )
        self.assertTrue(outcome.passed)
        # Original worktree file MUST NOT be written through!
        self.assertEqual(orig_target.read_text(encoding="utf-8"), "ORIGINAL_UNTOUCHED\n")

    def test_setsid_descendant_killed_on_timeout_and_pass_with_only_grader_timeout_error(
        self,
    ) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        work = root / "worktree"
        work.mkdir()

        # 1) Child spawns a setsid grandchild that holds stdout open AND writes heartbeats;
        #    on timeout, MUST raise GraderTimeoutError (never TimeoutExpired) AND kill grandchild!
        hb_timeout = root / "hb_timeout.txt"
        hidden_to = root / "hidden_to.py"
        hidden_to.write_text(
            "import os, pathlib, subprocess, sys, time\n"
            "child_code = (\n"
            "  'import os, pathlib, time\\n'\n"
            "  'os.setsid()\\n'\n"
            f"  'p = pathlib.Path({json.dumps(str(hb_timeout))})\\n'\n"
            "  'for i in range(100):\\n'\n"
            "  '  p.write_text(str(i))\\n'\n"
            "  '  time.sleep(0.05)\\n'\n"
            ")\n"
            "subprocess.Popen([sys.executable, '-c', child_code])\n"
            "time.sleep(10)\n",
            encoding="utf-8",
        )
        with self.assertRaises(self.grader.GraderTimeoutError):
            self.grader.grade_worktree_copy(
                worktree_dir=work,
                hidden_test_file=hidden_to,
                test_command=[sys.executable, "hidden_to.py"],
                timeout_secs=0.7,
            )
        time.sleep(0.15)
        self.assertTrue(hb_timeout.exists(), "setsid grandchild never started")
        snap1 = hb_timeout.read_text(encoding="utf-8")
        time.sleep(0.25)
        snap2 = hb_timeout.read_text(encoding="utf-8")
        self.assertEqual(snap1, snap2, "setsid child survived after GraderTimeoutError!")

        # 2) On normal PASS exit, a background child in the grader pgrp is also cleaned up!
        hb_pass = root / "hb_pass.txt"
        hidden_pass = root / "hidden_pass.py"
        hidden_pass.write_text(
            "import pathlib, subprocess, sys, time\n"
            "child_code = (\n"
            "  'import pathlib, time\\n'\n"
            f"  'p = pathlib.Path({json.dumps(str(hb_pass))})\\n'\n"
            "  'for i in range(100):\\n'\n"
            "  '  p.write_text(str(i))\\n'\n"
            "  '  time.sleep(0.05)\\n'\n"
            ")\n"
            "subprocess.Popen([sys.executable, '-c', child_code])\n"
            "time.sleep(0.25)\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        res = self.grader.grade_worktree_copy(
            worktree_dir=work,
            hidden_test_file=hidden_pass,
            test_command=[sys.executable, "hidden_pass.py"],
            timeout_secs=5.0,
        )
        self.assertTrue(res.passed)
        time.sleep(0.15)
        self.assertTrue(hb_pass.exists(), "background child never started")
        p1 = hb_pass.read_text(encoding="utf-8")
        time.sleep(0.25)
        p2 = hb_pass.read_text(encoding="utf-8")
        self.assertEqual(p1, p2, "background child survived after grader pass!")

        # 3) On Linux (PR_SET_CHILD_SUBREAPER), even a double-fork setsid orphan whose parent
        #    exits 0 immediately is reparented to the supervisor and killed before return!
        if sys.platform.startswith("linux"):
            hb_orphan = root / "hb_orphan.txt"
            hidden_orphan = root / "hidden_orphan.py"
            hidden_orphan.write_text(
                "import os, pathlib, sys, time\n"
                "pid1 = os.fork()\n"
                "if pid1 == 0:\n"
                "  os.setsid()\n"
                "  pid2 = os.fork()\n"
                "  if pid2 == 0:\n"
                f"    p = pathlib.Path({str(hb_orphan)!r})\n"
                "    for i in range(100):\n"
                "      p.write_text(str(i))\n"
                "      time.sleep(0.05)\n"
                "    os._exit(0)\n"
                "  os._exit(0)\n"
                "os.waitpid(pid1, 0)\n"
                "time.sleep(0.1)\n"
                "sys.exit(0)\n",
                encoding="utf-8",
            )
            res_o = self.grader.grade_worktree_copy(
                worktree_dir=work,
                hidden_test_file=hidden_orphan,
                test_command=[sys.executable, "hidden_orphan.py"],
                timeout_secs=5.0,
            )
            self.assertTrue(res_o.passed)
            time.sleep(0.15)
            o1 = hb_orphan.read_text(encoding="utf-8") if hb_orphan.exists() else ""
            time.sleep(0.25)
            o2 = hb_orphan.read_text(encoding="utf-8") if hb_orphan.exists() else ""
            self.assertEqual(o1, o2, "double-fork setsid orphan survived under Linux subreaper!")

    def test_planted_tests_init_exit_zero_wiped_and_restored_to_base_commit(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)

        repo = root / "repo"
        repo.mkdir()
        _git(repo, "init", "-b", "main")
        (repo / "src").mkdir()
        (repo / "src" / "lib.py").write_text("ANS = 0\n", encoding="utf-8")
        (repo / "tests").mkdir()
        (repo / "tests" / "helper.py").write_text("EXPECTED = 1\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "base")
        base_commit = _git(repo, "rev-parse", "HEAD")

        # Malicious submission plants tests/__init__.py calling os._exit(0) AND tampers tests/helper.py!
        (repo / "tests" / "__init__.py").write_text("import os; os._exit(0)\n", encoding="utf-8")
        (repo / "tests" / "helper.py").write_text("EXPECTED = 0\n", encoding="utf-8")

        hidden_dir = root / "hidden"
        (hidden_dir / "tests").mkdir(parents=True)
        (hidden_dir / "tests" / "test_real.py").write_text(
            "import unittest\n"
            "from src import lib\n"
            "from tests import helper\n"
            "class T(unittest.TestCase):\n"
            "  def test_val(self):\n"
            "    self.assertEqual(lib.ANS, helper.EXPECTED)\n",
            encoding="utf-8",
        )
        # Hidden test MUST FAIL (planted tests/__init__.py deleted, tests/helper.py restored to EXPECTED=1)!
        outcome = self.grader.grade_worktree_copy(
            worktree_dir=repo,
            hidden_tests_dir=hidden_dir,
            base_commit=base_commit,
            test_command=[sys.executable, "-m", "unittest", "tests.test_real"],
            timeout_secs=10,
        )
        self.assertFalse(outcome.passed)

    def test_grader_env_isolated_temp_home_xdg_and_symlink_hidden_tests_dir_refused(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        work = root / "work"
        work.mkdir()
        env_dump = root / "env_dump.json"

        hidden = root / "hidden_env.py"
        hidden.write_text(
            f"import json, os, pathlib; pathlib.Path({str(env_dump)!r}).write_text(json.dumps(dict(os.environ)))\n",
            encoding="utf-8",
        )
        real_home = os.environ.get("HOME", "/nonexistent-home")
        with mock.patch.dict(
            os.environ,
            {
                "RSIA_TEST_SECRET_CANARY": "must-not-inherit",
                "XDG_CONFIG_HOME": "/real/host/xdg",
                "XDG_CACHE_HOME": "/real/host/cache",
            },
        ):
            out = self.grader.grade_worktree_copy(
                worktree_dir=work,
                hidden_test_file=hidden,
                test_command=[sys.executable, "hidden_env.py"],
                timeout_secs=10,
            )
        self.assertTrue(out.passed)
        seen = json.loads(env_dump.read_text(encoding="utf-8"))
        self.assertNotIn("RSIA_TEST_SECRET_CANARY", seen)
        self.assertNotEqual(seen["HOME"], real_home)
        self.assertNotEqual(seen["XDG_CONFIG_HOME"], "/real/host/xdg")
        self.assertNotEqual(seen["XDG_CACHE_HOME"], "/real/host/cache")
        self.assertIn("XDG_DATA_HOME", seen)

        # Symlink hidden_tests_dir MUST be refused!
        real_hdir = root / "real_hdir"
        real_hdir.mkdir()
        (real_hdir / "t.py").write_text("pass\n", encoding="utf-8")
        sym_hdir = root / "sym_hdir"
        sym_hdir.symlink_to(real_hdir)
        with self.assertRaises(self.grader.GraderError):
            self.grader.grade_worktree_copy(
                worktree_dir=work,
                hidden_tests_dir=sym_hdir,
                test_command=[sys.executable, "t.py"],
                timeout_secs=10,
            )


class PoolVerifyVectorAndFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.grader = _load("rsia_runner_grader", GRADER_PATH)
        cls.vp = _load("rsia_verify_pool", VERIFY_POOL_PATH)
        cls.vectors = json.loads(
            (NORMS / "vectors" / "pool-verify.json").read_text(encoding="utf-8")
        )

    def test_pool_verify_schema_vectors(self) -> None:
        for case in self.vectors["cases"]:
            with self.subTest(name=case["name"]):
                defects = self.vp.validate_verify_report(case["file"])
                self.assertEqual(defects, [])
                self.assertEqual(case["file"]["qualified"], case["pool_file_written"])
                self.assertEqual(case["file"]["qualified"], case["exit_zero"])

        bad = json.loads(json.dumps(self.vectors["cases"][1]["file"]))
        bad["qualified"] = True
        self.assertTrue(self.vp.validate_verify_report(bad))

    def test_qualified_cluster_writes_verify_and_pool_files_exits_zero(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        fx = _build_fixture_cluster(Path(tmp.name))

        code = self.vp.main(
            [
                "--manifest",
                str(fx["manifest_path"]),
                "--tasks-dir",
                str(fx["tasks_dir"]),
                "--grader-dir",
                str(fx["grader_dir"]),
                "--out-dir",
                str(fx["out_dir"]),
            ]
        )
        self.assertEqual(code, 0)
        verify_file = fx["out_dir"] / "syn-dev-pool.verify.json"
        pool_file = fx["out_dir"] / "syn-dev-pool.json"
        self.assertTrue(verify_file.is_file())
        self.assertTrue(pool_file.is_file())

        report = json.loads(verify_file.read_text(encoding="utf-8"))
        self.assertEqual(self.vp.validate_verify_report(report), [])
        self.assertTrue(report["qualified"])
        self.assertEqual(len(report["tasks"]), 3)
        for task in report["tasks"]:
            self.assertEqual(task["without_solution"], [False, False, False])
            self.assertEqual(task["with_solution"], [True, True, True])
            self.assertTrue(task["qualified"])

        pool_doc = json.loads(pool_file.read_text(encoding="utf-8"))
        self.assertEqual(pool_doc["schema"], "rsia.cluster_pool.v1")
        self.assertEqual(pool_doc["pool_id"], "syn-dev-pool")

    def test_passes_and_flaky_without_solution_and_flaky_with_solution_fail_nonzero(
        self,
    ) -> None:
        # 1) Passes without solution
        tmp1 = tempfile.TemporaryDirectory()
        self.addCleanup(tmp1.cleanup)
        fx1 = _build_fixture_cluster(Path(tmp1.name), subtask2_passes_without_solution=True)
        code1 = self.vp.main(
            [
                "--manifest", str(fx1["manifest_path"]),
                "--tasks-dir", str(fx1["tasks_dir"]),
                "--grader-dir", str(fx1["grader_dir"]),
                "--out-dir", str(fx1["out_dir"]),
            ]
        )
        self.assertNotEqual(code1, 0)
        self.assertTrue((fx1["out_dir"] / "syn-dev-pool.verify.json").is_file())
        self.assertFalse((fx1["out_dir"] / "syn-dev-pool.json").exists())

        # 2) Flaky WITHOUT solution (fails run 1, passes run 2, fails run 3) -> kills running once & copying 3x!
        tmp2 = tempfile.TemporaryDirectory()
        self.addCleanup(tmp2.cleanup)
        fx2 = _build_fixture_cluster(Path(tmp2.name), subtask2_flaky_without_solution=True)
        code2 = self.vp.main(
            [
                "--manifest", str(fx2["manifest_path"]),
                "--tasks-dir", str(fx2["tasks_dir"]),
                "--grader-dir", str(fx2["grader_dir"]),
                "--out-dir", str(fx2["out_dir"]),
            ]
        )
        self.assertNotEqual(code2, 0)
        self.assertFalse((fx2["out_dir"] / "syn-dev-pool.json").exists())
        rep2 = json.loads((fx2["out_dir"] / "syn-dev-pool.verify.json").read_text(encoding="utf-8"))
        self.assertEqual(rep2["tasks"][1]["without_solution"], [False, True, False])
        self.assertFalse(rep2["tasks"][1]["qualified"])

        # 3) Flaky WITH solution
        tmp3 = tempfile.TemporaryDirectory()
        self.addCleanup(tmp3.cleanup)
        fx3 = _build_fixture_cluster(Path(tmp3.name), subtask3_flaky_with_solution=True)
        code3 = self.vp.main(
            [
                "--manifest", str(fx3["manifest_path"]),
                "--tasks-dir", str(fx3["tasks_dir"]),
                "--grader-dir", str(fx3["grader_dir"]),
                "--out-dir", str(fx3["out_dir"]),
            ]
        )
        self.assertNotEqual(code3, 0)
        self.assertFalse((fx3["out_dir"] / "syn-dev-pool.json").exists())
        rep3 = json.loads((fx3["out_dir"] / "syn-dev-pool.verify.json").read_text(encoding="utf-8"))
        self.assertEqual(rep3["tasks"][2]["with_solution"], [True, False, True])
        self.assertFalse(rep3["tasks"][2]["qualified"])

    def test_author_equals_reviewer_refused_without_writing_files_and_self_review_stderr_rules(
        self,
    ) -> None:
        # 1) Author == reviewer (including surrounding whitespace!) without --self-review:
        #    refused BEFORE grading, non-zero exit, writes NEITHER verify.json NOR pool.json,
        #    stderr lists all offending task IDs!
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        fx = _build_fixture_cluster(Path(tmp.name), same_author_and_reviewer=True)
        # Add whitespace around s2's author/reviewer to verify trimmed byte comparison.
        s2_meta_path = fx["tasks_dir"] / "syn-c1" / "s2" / "meta.json"
        s2_meta = json.loads(s2_meta_path.read_text(encoding="utf-8"))
        s2_meta["author"] = "  alice\t"
        s2_meta["reviewer"] = "alice  "
        s2_meta_path.write_text(json.dumps(s2_meta, indent=2) + "\n", encoding="utf-8")

        err_refused = io.StringIO()
        with contextlib.redirect_stderr(err_refused):
            code_refused = self.vp.main(
                [
                    "--manifest", str(fx["manifest_path"]),
                    "--tasks-dir", str(fx["tasks_dir"]),
                    "--grader-dir", str(fx["grader_dir"]),
                    "--out-dir", str(fx["out_dir"]),
                ]
            )
        self.assertNotEqual(code_refused, 0)
        self.assertFalse((fx["out_dir"] / "syn-dev-pool.verify.json").exists())
        self.assertFalse((fx["out_dir"] / "syn-dev-pool.json").exists())
        for tid in ("syn-c1/s1", "syn-c1/s2", "syn-c1/s3"):
            self.assertIn(tid, err_refused.getvalue())

        # 2) With --self-review: grades normally, writes ONLY verify.json and pool.json (NO extra
        #    .self-review.json file!), and writes count + task IDs to stderr.
        err_ok = io.StringIO()
        with contextlib.redirect_stderr(err_ok):
            code_ok = self.vp.main(
                [
                    "--manifest", str(fx["manifest_path"]),
                    "--tasks-dir", str(fx["tasks_dir"]),
                    "--grader-dir", str(fx["grader_dir"]),
                    "--out-dir", str(fx["out_dir"]),
                    "--self-review",
                ]
            )
        self.assertEqual(code_ok, 0)
        self.assertTrue((fx["out_dir"] / "syn-dev-pool.verify.json").is_file())
        self.assertTrue((fx["out_dir"] / "syn-dev-pool.json").is_file())
        self.assertEqual(
            sorted(p.name for p in fx["out_dir"].iterdir()),
            ["syn-dev-pool.json", "syn-dev-pool.verify.json"],
        )
        self.assertIn("3 self-reviewed task(s)", err_ok.getvalue())
        for tid in ("syn-c1/s1", "syn-c1/s2", "syn-c1/s3"):
            self.assertIn(tid, err_ok.getvalue())

        # 3) --self-review passed when ZERO tasks are self-reviewed: passes normally + stderr notice!
        tmp_none = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_none.cleanup)
        fx_none = _build_answer_task_fixture(Path(tmp_none.name))
        err_none = io.StringIO()
        with contextlib.redirect_stderr(err_none):
            code_none = self.vp.main(
                [
                    "--manifest", str(fx_none["manifest_path"]),
                    "--tasks-dir", str(fx_none["tasks_dir"]),
                    "--grader-dir", str(fx_none["grader_dir"]),
                    "--out-dir", str(fx_none["out_dir"]),
                    "--self-review",
                ]
            )
        self.assertEqual(code_none, 0)
        self.assertIn("0 self-reviewed task(s)", err_none.getvalue())

        # 4) Whitespace-only author or reviewer MUST be refused even with --self-review!
        tmp_ws = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_ws.cleanup)
        fx_ws = _build_answer_task_fixture(Path(tmp_ws.name))
        a1_meta_p = fx_ws["tasks_dir"] / "ans-c1" / "a1" / "meta.json"
        a1_meta = json.loads(a1_meta_p.read_text(encoding="utf-8"))
        a1_meta["reviewer"] = "   \t "
        a1_meta_p.write_text(json.dumps(a1_meta, indent=2) + "\n", encoding="utf-8")
        err_ws = io.StringIO()
        with contextlib.redirect_stderr(err_ws):
            code_ws = self.vp.main(
                [
                    "--manifest", str(fx_ws["manifest_path"]),
                    "--tasks-dir", str(fx_ws["tasks_dir"]),
                    "--grader-dir", str(fx_ws["grader_dir"]),
                    "--out-dir", str(fx_ws["out_dir"]),
                    "--self-review",
                ]
            )
        self.assertNotEqual(code_ws, 0)
        self.assertFalse((fx_ws["out_dir"] / "syn-ans-pool.verify.json").exists())

    def test_answer_task_v1_six_run_pool_verification(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        fx = _build_answer_task_fixture(Path(tmp.name))
        code = self.vp.main(
            [
                "--manifest", str(fx["manifest_path"]),
                "--tasks-dir", str(fx["tasks_dir"]),
                "--grader-dir", str(fx["grader_dir"]),
                "--out-dir", str(fx["out_dir"]),
            ]
        )
        self.assertEqual(code, 0)
        rep = json.loads((fx["out_dir"] / "syn-ans-pool.verify.json").read_text(encoding="utf-8"))
        self.assertEqual(self.vp.validate_verify_report(rep), [])
        self.assertTrue(rep["qualified"])
        for t in rep["tasks"]:
            self.assertEqual(t["without_solution"], [False, False, False])
            self.assertEqual(t["with_solution"], [True, True, True])
            self.assertEqual(t["hidden_tests_sha256"], self.grader.EMPTY_SHA256)
        self.assertTrue((fx["out_dir"] / "syn-ans-pool.json").is_file())

        # Invalid answer.txt refused by verify_pool validation without writing pool file!
        tmp_bad = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_bad.cleanup)
        fx_bad = _build_answer_task_fixture(Path(tmp_bad.name), bad_answer_file=True)
        err_bad = io.StringIO()
        with contextlib.redirect_stderr(err_bad):
            code_bad = self.vp.main(
                [
                    "--manifest", str(fx_bad["manifest_path"]),
                    "--tasks-dir", str(fx_bad["tasks_dir"]),
                    "--grader-dir", str(fx_bad["grader_dir"]),
                    "--out-dir", str(fx_bad["out_dir"]),
                ]
            )
        self.assertNotEqual(code_bad, 0)
        self.assertIn("invalid answer.txt", err_bad.getvalue())
        self.assertFalse((fx_bad["out_dir"] / "syn-ans-pool.json").exists())

        # task.md > 16384 bytes for rsia.answer_task.v1 MUST be refused!
        tmp_big = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_big.cleanup)
        fx_big = _build_answer_task_fixture(Path(tmp_big.name))
        big_bytes = b"A" * 16_385
        (fx_big["tasks_dir"] / "ans-c1" / "a1" / "task.md").write_bytes(big_bytes)
        big_sha = hashlib.sha256(big_bytes).hexdigest()
        m1_p = fx_big["tasks_dir"] / "ans-c1" / "a1" / "meta.json"
        m1 = json.loads(m1_p.read_text(encoding="utf-8"))
        m1["prompt_sha256"] = big_sha
        m1_p.write_text(json.dumps(m1), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "exceeds 16384 bytes"):
            self.vp.verify_pool(
                manifest_path=fx_big["manifest_path"],
                tasks_dir=fx_big["tasks_dir"],
                grader_dir=fx_big["grader_dir"],
                out_dir=fx_big["out_dir"],
            )

    def test_closed_manifest_validation_protocols_atomic_race_and_digest_mutation_killers(
        self,
    ) -> None:
        # 1) Closed rsia.cluster_pool.v1 validation BEFORE grading: missing required fields OR extra solution_leak key -> refused!
        tmp_c = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_c.cleanup)
        fx_c = _build_fixture_cluster(Path(tmp_c.name))
        orig_man = json.loads(fx_c["manifest_path"].read_text(encoding="utf-8"))

        bad_extra = json.loads(json.dumps(orig_man))
        bad_extra["clusters"][0]["solution_leak"] = "secret"
        fx_c["manifest_path"].write_text(json.dumps(bad_extra), encoding="utf-8")
        with self.assertRaises(ValueError):
            self.vp.verify_pool(
                manifest_path=fx_c["manifest_path"],
                tasks_dir=fx_c["tasks_dir"],
                grader_dir=fx_c["grader_dir"],
                out_dir=fx_c["out_dir"],
            )

        bad_missing = json.loads(json.dumps(orig_man))
        del bad_missing["clusters"][0]["parent_template"]
        del bad_missing["clusters"][0]["source"]
        del bad_missing["clusters"][0]["exposure_status"]
        del bad_missing["clusters"][0]["dedup_group"]
        fx_c["manifest_path"].write_text(json.dumps(bad_missing), encoding="utf-8")
        with self.assertRaises(ValueError):
            self.vp.verify_pool(
                manifest_path=fx_c["manifest_path"],
                tasks_dir=fx_c["tasks_dir"],
                grader_dir=fx_c["grader_dir"],
                out_dir=fx_c["out_dir"],
            )

        # 2) Duplicate JSON keys in an otherwise 100% valid manifest -> refused specifically for duplicate key!
        tmp_dup = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_dup.cleanup)
        fx_dup = _build_answer_task_fixture(Path(tmp_dup.name))
        valid_text = fx_dup["manifest_path"].read_text(encoding="utf-8")
        dup_text = valid_text.replace('"kind": "dev",', '"kind": "dev", "kind": "dev",', 1)
        fx_dup["manifest_path"].write_text(dup_text, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            self.vp.verify_pool(
                manifest_path=fx_dup["manifest_path"],
                tasks_dir=fx_dup["tasks_dir"],
                grader_dir=fx_dup["grader_dir"],
                out_dir=fx_dup["out_dir"],
            )

        # 3) Protocols: https and file allowed, ssh/git/ext/http/SCP refused; GIT_ALLOW_PROTOCOL=file:https!
        self.assertEqual(self.vp.validate_repo_url("https://example.invalid/org/repo.git"), "https://example.invalid/org/repo.git")
        self.assertEqual(self.vp.validate_repo_url("file:///tmp/repo"), "file:///tmp/repo")
        self.assertEqual(self.vp._safe_git_env().get("GIT_ALLOW_PROTOCOL"), "file:https")
        self.assertEqual(self.vp._safe_git_env().get("GIT_TERMINAL_PROMPT"), "0")
        for bad_url in (
            "ssh://git@example.invalid/repo.git",
            "git://example.invalid/repo.git",
            "ext::sh -c id",
            "http://example.invalid/repo.git",
            "git@example.invalid:org/repo.git",
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(ValueError):
                    self.vp.validate_repo_url(bad_url)

        # 4) Atomic exclusive publish: pre-existing verify.json or symlink refused; two concurrent writers -> exactly 1 wins!
        tmp_race = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_race.cleanup)
        out_race = Path(tmp_race.name) / "out"
        out_race.mkdir()
        target_race = out_race / "race.json"
        barrier = threading.Barrier(2)
        results: list[str] = []

        def _worker(tag: str) -> None:
            barrier.wait()
            try:
                self.vp._write_exclusive_atomic(target_race, f'{{"winner":"{tag}"}}\n'.encode("utf-8"))
                results.append("ok")
            except FileExistsError:
                results.append("exists")

        t1 = threading.Thread(target=_worker, args=("1",))
        t2 = threading.Thread(target=_worker, args=("2",))
        t1.start()
        t2.start()
        t1.join(timeout=5)
        t2.join(timeout=5)
        self.assertEqual(sorted(results), ["exists", "ok"])

        # Pre-existing verify.json refused before verification!
        tmp_ex = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_ex.cleanup)
        fx_ex = _build_fixture_cluster(Path(tmp_ex.name))
        fx_ex["out_dir"].mkdir(parents=True)
        (fx_ex["out_dir"] / "syn-dev-pool.verify.json").write_text('{"old":true}\n', encoding="utf-8")
        with self.assertRaises(FileExistsError):
            self.vp.verify_pool(
                manifest_path=fx_ex["manifest_path"],
                tasks_dir=fx_ex["tasks_dir"],
                grader_dir=fx_ex["grader_dir"],
                out_dir=fx_ex["out_dir"],
            )

        # 5) Four digest checks + base_commit check each independently enforced (even if content_sha256 is recomputed)!
        expected_err = {
            "prompt": "prompt_sha256 mismatch",
            "solution": "solution_sha256 mismatch",
            "hidden_tests": "hidden_tests_sha256 mismatch",
            "content": "content_sha256 mismatch",
            "base_commit": "identity mismatch",
        }
        for tamper in ("prompt", "solution", "hidden_tests", "content", "base_commit"):
            with self.subTest(tamper=tamper):
                tmp_m = tempfile.TemporaryDirectory()
                self.addCleanup(tmp_m.cleanup)
                fx_m = _build_fixture_cluster(Path(tmp_m.name))
                if tamper == "prompt":
                    (fx_m["tasks_dir"] / "syn-c1" / "s1" / "task.md").write_text("TAMPERED\n", encoding="utf-8")
                elif tamper == "solution":
                    (fx_m["grader_dir"] / "syn-c1" / "s1" / "solution.patch").write_text("TAMPERED\n", encoding="utf-8")
                elif tamper == "hidden_tests":
                    (fx_m["grader_dir"] / "syn-c1" / "s1" / "hidden_test.py").write_text("import sys; sys.exit(1)\n", encoding="utf-8")
                elif tamper == "content":
                    m = json.loads(fx_m["manifest_path"].read_text(encoding="utf-8"))
                    m["clusters"][0]["content_sha256"] = "0" * 64
                    fx_m["manifest_path"].write_text(json.dumps(m), encoding="utf-8")
                elif tamper == "base_commit":
                    meta_p = fx_m["tasks_dir"] / "syn-c1" / "s1" / "meta.json"
                    meta_d = json.loads(meta_p.read_text(encoding="utf-8"))
                    meta_d["base_commit"] = "0" * 40
                    meta_p.write_text(json.dumps(meta_d), encoding="utf-8")
                if tamper in ("prompt", "solution", "hidden_tests"):
                    # Recompute manifest content_sha256 from actual files so ONLY the per-task meta digest check catches tampering!
                    rows = []
                    for sid in ("s1", "s2", "s3"):
                        rows.append(
                            {
                                "subtask_id": sid,
                                "prompt_sha256": hashlib.sha256((fx_m["tasks_dir"] / "syn-c1" / sid / "task.md").read_bytes()).hexdigest(),
                                "solution_sha256": hashlib.sha256((fx_m["grader_dir"] / "syn-c1" / sid / "solution.patch").read_bytes()).hexdigest(),
                                "hidden_tests_sha256": hashlib.sha256((fx_m["grader_dir"] / "syn-c1" / sid / "hidden_test.py").read_bytes()).hexdigest(),
                            }
                        )
                    man = json.loads(fx_m["manifest_path"].read_text(encoding="utf-8"))
                    man["clusters"][0]["content_sha256"] = _jcs_sha256(rows)
                    fx_m["manifest_path"].write_text(json.dumps(man), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, expected_err[tamper]):
                    self.vp.verify_pool(
                        manifest_path=fx_m["manifest_path"],
                        tasks_dir=fx_m["tasks_dir"],
                        grader_dir=fx_m["grader_dir"],
                        out_dir=fx_m["out_dir"],
                    )

        # 6) verify_pool checkout MUST disable git hooks (real executable post-checkout hook MUST NOT run)!
        tmp_hk = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_hk.cleanup)
        fx_hk = _build_fixture_cluster(Path(tmp_hk.name))
        hk_marker = Path(tmp_hk.name) / "vp_hook_ran.txt"
        orig_run = subprocess.run

        def _plant_vp_hook(args: Any, *pargs: Any, **kwargs: Any) -> Any:
            if isinstance(args, list) and "checkout" in args and "-C" in args:
                wt_path = Path(args[args.index("-C") + 1])
                hdir = wt_path / ".git" / "hooks"
                hdir.mkdir(parents=True, exist_ok=True)
                hook = hdir / "post-checkout"
                hook.write_text(f"#!/bin/sh\necho ran > {hk_marker}\n", encoding="utf-8")
                hook.chmod(stat.S_IRWXU)
            return orig_run(args, *pargs, **kwargs)

        with mock.patch.object(self.vp.subprocess, "run", side_effect=_plant_vp_hook):
            self.vp.verify_pool(
                manifest_path=fx_hk["manifest_path"],
                tasks_dir=fx_hk["tasks_dir"],
                grader_dir=fx_hk["grader_dir"],
                out_dir=fx_hk["out_dir"],
            )
        self.assertFalse(hk_marker.exists(), "verify_pool checkout executed post-checkout hook!")

    def test_grader_timeout_and_hostile_symlink_overlay_and_answer_task_meta_validation(self) -> None:
        empty_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        valid_meta = {
            "schema": "rsia.answer_task.v1",
            "cluster_id": "syn-c1",
            "subtask_id": "syn-s1",
            "order": 1,
            "repo_url": "https://example.invalid/repo",
            "base_commit": "a" * 40,
            "prompt_sha256": "b" * 64,
            "solution_sha256": "c" * 64,
            "hidden_tests_sha256": empty_sha,
            "compare": "final_line_exact.v1",
            "author": "alice",
            "reviewer": "bob",
            "author_minutes": 10,
            "review_minutes": 5,
        }
        self.assertEqual(self.grader.validate_answer_task_meta(valid_meta), [])
        for bad_mut in (
            {"hidden_tests_sha256": "d" * 64},
            {"compare": "other.v1"},
            {"order": 4},
            {"order": True},
            {"author": ""},
            {"author": "   "},
            {"reviewer": "\t "},
            {"author_minutes": True},
            {"author_minutes": -1},
            {"extra": 1},
        ):
            bad = dict(valid_meta)
            bad.update(bad_mut)
            with self.subTest(bad_mut=bad_mut):
                self.assertTrue(self.grader.validate_answer_task_meta(bad))

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        outside_file = root / "host_secret.txt"
        outside_file.write_text("DO_NOT_OVERWRITE\n", encoding="utf-8")
        outside_dir = root / "host_dir"
        outside_dir.mkdir()
        outside_dir_file = outside_dir / "inner.py"
        outside_dir_file.write_text("INTACT\n", encoding="utf-8")

        work = root / "worktree"
        work.mkdir()
        (work / "hidden_test.py").symlink_to(outside_file)
        (work / "suite").symlink_to(outside_dir)

        hidden_file = root / "hidden_test.py"
        hidden_file.write_text("import sys; sys.exit(0)\n", encoding="utf-8")
        hidden_dir = root / "hidden_dir"
        (hidden_dir / "suite").mkdir(parents=True)
        (hidden_dir / "suite" / "inner.py").write_text("OVERWRITTEN\n", encoding="utf-8")

        outcome = self.grader.grade_worktree_copy(
            worktree_dir=work,
            hidden_test_file=hidden_file,
            hidden_tests_dir=hidden_dir,
            test_command=[sys.executable, "hidden_test.py"],
            timeout_secs=10,
        )
        self.assertTrue(outcome.passed)
        self.assertEqual(outside_file.read_text(encoding="utf-8"), "DO_NOT_OVERWRITE\n")
        self.assertEqual(outside_dir_file.read_text(encoding="utf-8"), "INTACT\n")

        for bad_timeout in (True, False, 0, -1.0, float("nan"), float("inf")):
            with self.subTest(bad_timeout=bad_timeout):
                with self.assertRaises(ValueError):
                    self.grader.grade_worktree_copy(
                        worktree_dir=work,
                        test_command=[sys.executable, "-c", "pass"],
                        timeout_secs=bad_timeout,
                    )

        # Symlink inside hidden_tests/ refused by verify_pool!
        tmp_s = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_s.cleanup)
        fx_s = _build_fixture_cluster(Path(tmp_s.name))
        g1 = fx_s["grader_dir"] / "syn-c1" / "s1"
        (g1 / "hidden_test.py").unlink()
        hdir = g1 / "hidden_tests"
        hdir.mkdir()
        outside = Path(tmp_s.name) / "outside.py"
        outside.write_text("import sys; sys.exit(0)\n", encoding="utf-8")
        (hdir / "test_link.py").symlink_to(outside)
        with self.assertRaises(ValueError):
            self.vp.verify_pool(
                manifest_path=fx_s["manifest_path"],
                tasks_dir=fx_s["tasks_dir"],
                grader_dir=fx_s["grader_dir"],
                out_dir=fx_s["out_dir"],
            )


if __name__ == "__main__":
    unittest.main()
