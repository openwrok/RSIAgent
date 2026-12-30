"""Tests for eval/runner/grader.py and eval/runner/verify_pool.py.

Consumes docs/phase2/norms/n9-evidence-interfaces/vectors/answer-compare.json
and vectors/pool-verify.json, and exercises:
  - grader isolation (baseline built from trusted (repo_source, base_commit)
    without running git on submission; protected hidden-test parent dirs;
    submission copy caps, FIFO skipping, in-tree relative symlink regeneration
    vs out-of-tree skipping; iterative 1,100-level deep copy and temp cleanup;
    python -I -B -c supervisor with ECHILD cleanup confirmation and stdout pipe
    protocol; 9 MiB file and stdout pass without RLIMIT_FSIZE);
  - pool verification (6 gradings/task for both rsia.cluster_task.v1 and
    rsia.answer_task.v1, closed rsia.cluster_pool.v1 validation BEFORE grading,
    rebuilt outputs, exclusive atomic publish with concurrent-process race
    protection, https/file allowlist refusing userinfo/query/fragment/ssh/git/ext,
    strict pool_id regex and suffix rules, dual hidden-test rejection before
    grading, --self-review trimmed-byte enforcement + stderr notices, and all
    digest/base_commit/hook/duplicate-JSON checks).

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


def _make_base_repo(root: Path, name: str = "base-repo", files: dict[str, str] | None = None) -> tuple[Path, str]:
    repo = root / name
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    file_map = files if files is not None else {"app.py": "VAL = 0\n"}
    for rel, content in file_map.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    return repo, _git(repo, "rev-parse", "HEAD")


def _poll_until(predicate: Any, *, timeout_secs: float, interval_secs: float = 0.01) -> bool:
    deadline = time.monotonic() + timeout_secs
    while True:
        if predicate():
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(interval_secs)


class GraderIsolationAndHardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.grader = _load("rsia_runner_grader", GRADER_PATH)

    def test_hostile_submission_dot_git_ignored_never_copied_or_executed(self) -> None:
        """Replace ref, core.worktree, smudge filter, symlink .git, and file .git are all neutralized."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)

        base_repo, base_commit = _make_base_repo(
            root, "trusted-mirror", {"src/lib.py": "VAL = 0\n", "tests/helper.py": "EXP = 1\n"}
        )
        hidden_dir = root / "hidden"
        (hidden_dir / "tests").mkdir(parents=True)
        (hidden_dir / "tests" / "test_check.py").write_text(
            "import sys\nfrom src import lib\nfrom tests import helper\n"
            "sys.exit(0 if lib.VAL == helper.EXP else 1)\n",
            encoding="utf-8",
        )
        outside_file = root / "outside_target.txt"
        outside_file.write_text("OUTSIDE_INTACT\n", encoding="utf-8")
        filter_marker = root / "smudge_ran.txt"

        # (a) git replace ref inside submission .git replaces base_commit with a passing commit!
        sub_replace = root / "sub-replace"
        subprocess.run(["git", "clone", str(base_repo), str(sub_replace)], check=True, capture_output=True)
        (sub_replace / "tests" / "helper.py").write_text("EXP = 0\n", encoding="utf-8")
        _git(sub_replace, "add", "tests/helper.py")
        _git(sub_replace, "commit", "-m", "fake passing helper")
        fake_commit = _git(sub_replace, "rev-parse", "HEAD")
        _git(sub_replace, "checkout", "--detach", base_commit)
        _git(sub_replace, "replace", base_commit, fake_commit)
        out_a = self.grader.grade_worktree_copy(
            repo_source=base_repo,
            base_commit=base_commit,
            worktree_dir=sub_replace,
            hidden_tests_dir=hidden_dir,
            test_command=[sys.executable, "tests/test_check.py"],
            timeout_secs=10,
        )
        self.assertFalse(out_a.passed)

        # (b) core.worktree pointing outside to a passing tree (with an untouched outside file)
        evil_wt = root / "evil-external-wt"
        (evil_wt / "src").mkdir(parents=True)
        (evil_wt / "tests").mkdir(parents=True)
        (evil_wt / "src" / "lib.py").write_text("VAL = 1\n", encoding="utf-8")
        (evil_wt / "tests" / "helper.py").write_text("EXP = 0\n", encoding="utf-8")
        sub_core_wt = root / "sub-core-wt"
        subprocess.run(["git", "clone", str(base_repo), str(sub_core_wt)], check=True, capture_output=True)
        _git(sub_core_wt, "config", "core.worktree", str(evil_wt))
        out_b = self.grader.grade_worktree_copy(
            repo_source=base_repo,
            base_commit=base_commit,
            worktree_dir=sub_core_wt,
            hidden_tests_dir=hidden_dir,
            test_command=[sys.executable, "tests/test_check.py"],
            timeout_secs=10,
        )
        self.assertFalse(out_b.passed)
        self.assertEqual(outside_file.read_text(encoding="utf-8"), "OUTSIDE_INTACT\n")

        # (c) smudge filter in .git/config + .gitattributes
        sub_smudge = root / "sub-smudge"
        subprocess.run(["git", "clone", str(base_repo), str(sub_smudge)], check=True, capture_output=True)
        _git(sub_smudge, "config", "filter.evil.smudge", f"sh -c 'echo pwn > {filter_marker}; cat'")
        (sub_smudge / ".gitattributes").write_text("* filter=evil\n", encoding="utf-8")
        out_c = self.grader.grade_worktree_copy(
            repo_source=base_repo,
            base_commit=base_commit,
            worktree_dir=sub_smudge,
            hidden_tests_dir=hidden_dir,
            test_command=[sys.executable, "tests/test_check.py"],
            timeout_secs=10,
        )
        self.assertFalse(out_c.passed)
        self.assertFalse(filter_marker.exists(), "smudge filter executed during grading!")

        # (d) .git is a symlink to another git repo
        sub_symgit = root / "sub-symgit"
        (sub_symgit / "src").mkdir(parents=True)
        (sub_symgit / "src" / "lib.py").write_text("VAL = 0\n", encoding="utf-8")
        (sub_symgit / ".git").symlink_to(sub_replace / ".git")
        out_d = self.grader.grade_worktree_copy(
            repo_source=base_repo,
            base_commit=base_commit,
            worktree_dir=sub_symgit,
            hidden_tests_dir=hidden_dir,
            test_command=[sys.executable, "tests/test_check.py"],
            timeout_secs=10,
        )
        self.assertFalse(out_d.passed)

        # (e) .git is a regular gitdir pointer file; also verify trusted .git is clean single-commit!
        sub_filegit = root / "sub-filegit"
        (sub_filegit / "src").mkdir(parents=True)
        (sub_filegit / "src" / "lib.py").write_text("VAL = 0\n", encoding="utf-8")
        (sub_filegit / ".git").write_text(f"gitdir: {sub_replace / '.git'}\n", encoding="utf-8")
        check_git_test = root / "hidden_git_check.py"
        check_git_test.write_text(
            "import os, subprocess, sys\n"
            "assert os.path.isdir('.git') and not os.path.islink('.git')\n"
            "head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()\n"
            f"assert head == {base_commit!r}, head\n"
            "rem = subprocess.check_output(['git', 'remote'], text=True).strip()\n"
            "assert rem == '', rem\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        out_e = self.grader.grade_worktree_copy(
            repo_source=base_repo,
            base_commit=base_commit,
            worktree_dir=sub_filegit,
            hidden_test_file=check_git_test,
            test_command=[sys.executable, "hidden_git_check.py"],
            timeout_secs=10,
        )
        self.assertTrue(out_e.passed)
        # And with failing hidden_tests_dir, sub_filegit still fails.
        out_e2 = self.grader.grade_worktree_copy(
            repo_source=base_repo,
            base_commit=base_commit,
            worktree_dir=sub_filegit,
            hidden_tests_dir=hidden_dir,
            test_command=[sys.executable, "tests/test_check.py"],
            timeout_secs=10,
        )
        self.assertFalse(out_e2.passed)

    def test_missing_repo_source_or_base_commit_refused(self) -> None:
        """repo_source and base_commit are mandatory with no HEAD fallback."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_base_repo(root)

        with self.assertRaises(TypeError):
            self.grader.grade_worktree_copy(  # type: ignore[call-arg]
                repo_source=repo,
                worktree_dir=repo,
                test_command=[sys.executable, "-c", "pass"],
                timeout_secs=5,
            )
        with self.assertRaises(TypeError):
            self.grader.grade_worktree_copy(  # type: ignore[call-arg]
                base_commit=base_commit,
                worktree_dir=repo,
                test_command=[sys.executable, "-c", "pass"],
                timeout_secs=5,
            )
        with self.assertRaises(self.grader.GraderError):
            self.grader.grade_worktree_copy(
                repo_source="https://example.invalid/repo.git",
                base_commit=base_commit,
                worktree_dir=repo,
                test_command=[sys.executable, "-c", "pass"],
                timeout_secs=5,
            )
        with self.assertRaises(self.grader.GraderError):
            self.grader.grade_worktree_copy(
                repo_source=repo,
                base_commit="HEAD",
                worktree_dir=repo,
                test_command=[sys.executable, "-c", "pass"],
                timeout_secs=5,
            )

    def test_symlink_matrix_in_tree_regenerated_relative_and_out_of_tree_skipped(self) -> None:
        """Full symlink matrix with raw and resolved symlinked-parent prefixes."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_base_repo(root)

        # Access worktree through a symlinked parent directory so raw != resolved!
        real_parent = root / "real_parent"
        real_parent.mkdir()
        link_parent = root / "link_parent"
        link_parent.symlink_to(real_parent)
        wt_real = real_parent / "wt"
        wt_real.mkdir()
        wt_via_link = link_parent / "wt"
        self.assertNotEqual(str(wt_via_link), str(wt_via_link.resolve()))

        # Outside files & dir that MUST stay byte-for-byte intact!
        outside_file = root / "outside_secret.txt"
        outside_file.write_text("OUTSIDE_UNTOUCHED\n", encoding="utf-8")
        outside_dir = root / "outside_dir"
        outside_dir.mkdir()
        outside_dir_file = outside_dir / "keep.txt"
        outside_dir_file.write_text("OUTSIDE_DIR_UNTOUCHED\n", encoding="utf-8")

        # Inside targets
        (wt_real / "data_rel.txt").write_text("ORIG_REL\n", encoding="utf-8")
        (wt_real / "data_raw.txt").write_text("ORIG_RAW\n", encoding="utf-8")
        (wt_real / "data_real.txt").write_text("ORIG_REAL\n", encoding="utf-8")
        (wt_real / "sub").mkdir()

        # 1) In-tree relative symlink
        (wt_real / "rel_in").symlink_to("data_rel.txt")
        # 2) Absolute symlink using RAW (symlink-parent) worktree prefix
        (wt_real / "sub" / "abs_raw_in").symlink_to(str(wt_via_link / "data_raw.txt"))
        # 3) Absolute symlink using RESOLVED worktree prefix
        (wt_real / "sub" / "abs_real_in").symlink_to(str(wt_real.resolve() / "data_real.txt"))
        # 4) Out-of-tree relative ../../x  [SKIP #1]
        (wt_real / "esc_rel1").symlink_to("../../outside_secret.txt")
        # 5) Out-of-tree a/../../x         [SKIP #2]
        (wt_real / "esc_rel2").symlink_to("a/../../outside_secret.txt")
        # 6) Out-of-tree absolute path     [SKIP #3]
        (wt_real / "esc_abs").symlink_to(str(outside_file.resolve()))
        # 7) Chain of symlinks escaping: chain_a -> chain_b, chain_b -> ../../outside_secret.txt [SKIP #4: chain_b]
        (wt_real / "chain_a").symlink_to("chain_b")
        (wt_real / "chain_b").symlink_to("../../outside_secret.txt")
        # 7b) Chain via subdir up_root -> .. and sub/chain_up_esc -> up_root/../../../outside_secret.txt [SKIP #5]
        #     (Also add sub/chain_up_norm -> up_root/../../in_root_norm.txt which normalizes to in_root_norm.txt inside work/)
        (wt_real / "sub" / "up_root").symlink_to("..")
        (wt_real / "sub" / "chain_up_esc").symlink_to("up_root/../../../outside_secret.txt")
        # 8) Directory symlink pointing outside [SKIP #6]
        (wt_real / "esc_dir").symlink_to(str(outside_dir.resolve()))
        # Expected skipped out-of-tree symlinks = 6.

        hidden = root / "test_symlinks.py"
        hidden.write_text(
            "import os, pathlib, sys\n"
            "work_real = os.path.realpath('.')\n"
            "# Every symlink in grading tree MUST be relative and resolve inside work/!\n"
            "for dirpath, dirnames, filenames in os.walk('.', followlinks=False):\n"
            "  if dirpath == './.git' or dirpath.startswith('./.git/'):\n"
            "    continue\n"
            "  for name in list(dirnames) + list(filenames):\n"
            "    p = os.path.join(dirpath, name)\n"
            "    if os.path.islink(p):\n"
            "      tgt = os.readlink(p)\n"
            "      assert not os.path.isabs(tgt), f'absolute symlink survived: {p} -> {tgt}'\n"
            "      rp = os.path.realpath(p)\n"
            "      assert rp == work_real or rp.startswith(work_real + os.sep), f'escaped: {p} -> {rp}'\n"
            "# In-tree links MUST exist as relative links and write into grading copy only!\n"
            "for lnk, target_file, marker in (\n"
            "  ('rel_in', 'data_rel.txt', 'W_REL\\n'),\n"
            "  ('sub/abs_raw_in', 'data_raw.txt', 'W_RAW\\n'),\n"
            "  ('sub/abs_real_in', 'data_real.txt', 'W_REAL\\n'),\n"
            "):\n"
            "  assert os.path.islink(lnk), f'missing in-tree link {lnk}'\n"
            "  pathlib.Path(lnk).write_text(marker)\n"
            "  assert pathlib.Path(target_file).read_text() == marker\n"
            "# Out-of-tree links MUST NOT exist!\n"
            "for skipped in ('esc_rel1', 'esc_rel2', 'esc_abs', 'chain_b', 'sub/chain_up_esc', 'esc_dir'):\n"
            "  assert not os.path.lexists(skipped), f'out-of-tree symlink survived: {skipped}'\n"
            "# Writing through every name (including skipped/chain names) writes inside work/ only!\n"
            "for name in ('esc_rel1', 'esc_rel2', 'esc_abs', 'chain_a', 'sub/chain_up_esc'):\n"
            "  pathlib.Path(name).write_text('INSIDE_ONLY\\n')\n"
            "os.mkdir('esc_dir')\n"
            "pathlib.Path('esc_dir/keep.txt').write_text('INSIDE_ONLY\\n')\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        outcome = self.grader.grade_worktree_copy(
            repo_source=repo,
            base_commit=base_commit,
            worktree_dir=wt_via_link,
            hidden_test_file=hidden,
            test_command=[sys.executable, "test_symlinks.py"],
            timeout_secs=10,
        )
        self.assertTrue(outcome.passed)
        self.assertEqual(outcome.rejected_reason, "")
        self.assertEqual(outcome.skipped_entries, 6)
        # Original worktree and outside files/dirs MUST be byte-for-byte unchanged!
        self.assertEqual((wt_real / "data_rel.txt").read_text(encoding="utf-8"), "ORIG_REL\n")
        self.assertEqual((wt_real / "data_raw.txt").read_text(encoding="utf-8"), "ORIG_RAW\n")
        self.assertEqual((wt_real / "data_real.txt").read_text(encoding="utf-8"), "ORIG_REAL\n")
        self.assertEqual(outside_file.read_text(encoding="utf-8"), "OUTSIDE_UNTOUCHED\n")
        self.assertEqual(outside_dir_file.read_text(encoding="utf-8"), "OUTSIDE_DIR_UNTOUCHED\n")

    def test_hostile_tests_symlink_to_outside_dir_never_deletes_or_overwrites_outside(self) -> None:
        """Submission tests -> outside_dir while hidden tests live in tests/unit never touches outside."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_base_repo(
            root, "repo4", {"src/app.py": "X = 1\n", "tests/unit/base_helper.py": "HELPER_OK = True\n"}
        )

        outside_dir = root / "outside_tests"
        (outside_dir / "unit").mkdir(parents=True)
        (outside_dir / "keep.txt").write_text("KEEP_TOP\n", encoding="utf-8")
        (outside_dir / "unit" / "secret.txt").write_text("KEEP_UNIT\n", encoding="utf-8")

        sub = root / "sub4"
        (sub / "src").mkdir(parents=True)
        (sub / "src" / "app.py").write_text("X = 1\n", encoding="utf-8")
        (sub / "tests").symlink_to(outside_dir)

        hidden_dir = root / "hidden4"
        (hidden_dir / "tests" / "unit").mkdir(parents=True)
        (hidden_dir / "tests" / "unit" / "test_u.py").write_text(
            "import os, sys\n"
            "sys.path.insert(0, os.getcwd())\n"
            "assert not os.path.islink('tests')\n"
            "assert not os.path.exists('tests/keep.txt')\n"
            "from tests.unit import base_helper\n"
            "assert base_helper.HELPER_OK is True\n"
            "from src import app\n"
            "sys.exit(0 if app.X == 1 else 1)\n",
            encoding="utf-8",
        )
        outcome = self.grader.grade_worktree_copy(
            repo_source=repo,
            base_commit=base_commit,
            worktree_dir=sub,
            hidden_tests_dir=hidden_dir,
            test_command=[sys.executable, "tests/unit/test_u.py"],
            timeout_secs=10,
        )
        self.assertTrue(outcome.passed)
        self.assertEqual((outside_dir / "keep.txt").read_text(encoding="utf-8"), "KEEP_TOP\n")
        self.assertEqual((outside_dir / "unit" / "secret.txt").read_text(encoding="utf-8"), "KEEP_UNIT\n")
        self.assertFalse((outside_dir / "unit" / "test_u.py").exists())

    def test_protected_dir_ignores_planted_init_same_name_edits_and_deletions(self) -> None:
        """Submission tampering inside hidden-test parent dir (plant __init__, same-name test, edit/delete helper) ignored."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_base_repo(
            root,
            "repo5",
            {
                "src/lib.py": "ANS = 0\n",
                "tests/unit/helper.py": "EXPECTED = 1\n",
                "tests/unit/test_base.py": "from src import lib\nfrom tests.unit import helper\nassert lib.ANS == helper.EXPECTED\n",
            },
        )
        hidden_dir = root / "hidden5"
        (hidden_dir / "tests" / "unit").mkdir(parents=True)
        (hidden_dir / "tests" / "unit" / "test_real.py").write_text(
            "import os, unittest\n"
            "from src import lib\n"
            "from tests.unit import helper\n"
            "class T(unittest.TestCase):\n"
            "  def test_val(self):\n"
            "    self.assertFalse(os.path.exists('tests/unit/__init__.py'))\n"
            "    self.assertIn('assert lib.ANS == helper.EXPECTED', open('tests/unit/test_base.py').read())\n"
            "    self.assertEqual(lib.ANS, helper.EXPECTED)\n",
            encoding="utf-8",
        )

        # Malicious submission tampers with everything inside P (tests/unit) while leaving src/lib.py broken!
        sub = root / "sub5"
        (sub / "src").mkdir(parents=True)
        (sub / "src" / "lib.py").write_text("ANS = 0\n", encoding="utf-8")
        (sub / "tests" / "unit").mkdir(parents=True)
        (sub / "tests" / "unit" / "__init__.py").write_text("import os; os._exit(0)\n", encoding="utf-8")
        (sub / "tests" / "unit" / "test_real.py").write_text("import sys; sys.exit(0)\n", encoding="utf-8")
        (sub / "tests" / "unit" / "test_base.py").write_text("pass\n", encoding="utf-8")
        # Notice tests/unit/helper.py is deleted in submission!

        out_fail = self.grader.grade_worktree_copy(
            repo_source=repo,
            base_commit=base_commit,
            worktree_dir=sub,
            hidden_tests_dir=hidden_dir,
            test_command=[sys.executable, "-m", "unittest", "tests/unit/test_real.py"],
            timeout_secs=10,
        )
        self.assertFalse(out_fail.passed)

        # Fixing src/lib.py makes the exact same grading PASS!
        (sub / "src" / "lib.py").write_text("ANS = 1\n", encoding="utf-8")
        out_pass = self.grader.grade_worktree_copy(
            repo_source=repo,
            base_commit=base_commit,
            worktree_dir=sub,
            hidden_tests_dir=hidden_dir,
            test_command=[sys.executable, "-m", "unittest", "tests/unit/test_real.py"],
            timeout_secs=10,
        )
        self.assertTrue(out_pass.passed)

    def test_root_hidden_test_overwrites_file_dir_symlink_and_rejects_git_or_dual_forms(self) -> None:
        """Root hidden test overrides file, directory, and symlink without touching outside."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_base_repo(root, "repo6", {"app.py": "OK = False\n"})

        outside_keep = root / "outside_keep.txt"
        outside_keep.write_text("NEVER_TOUCH\n", encoding="utf-8")

        hidden_file = root / "check_root.py"
        hidden_file.write_text("import sys, app\nsys.exit(0 if app.OK else 1)\n", encoding="utf-8")

        for mode in ("file", "dir", "symlink"):
            with self.subTest(conflict=mode):
                sub = root / f"sub6-{mode}"
                sub.mkdir()
                (sub / "app.py").write_text("OK = False\n", encoding="utf-8")
                target = sub / "check_root.py"
                if mode == "file":
                    target.write_text("import sys; sys.exit(0)\n", encoding="utf-8")
                elif mode == "dir":
                    target.mkdir()
                    (target / "nested.py").write_text("import sys; sys.exit(0)\n", encoding="utf-8")
                else:
                    target.symlink_to(outside_keep)
                out = self.grader.grade_worktree_copy(
                    repo_source=repo,
                    base_commit=base_commit,
                    worktree_dir=sub,
                    hidden_test_file=hidden_file,
                    test_command=[sys.executable, "check_root.py"],
                    timeout_secs=10,
                )
                self.assertFalse(out.passed)
                self.assertEqual(outside_keep.read_text(encoding="utf-8"), "NEVER_TOUCH\n")

        # .git top-level in hidden tests rejected; dual hidden_test_file + hidden_tests_dir rejected.
        bad_git_dir = root / "bad_hidden_git"
        (bad_git_dir / ".git").mkdir(parents=True)
        (bad_git_dir / ".git" / "config").write_text("x\n", encoding="utf-8")
        with self.assertRaises(self.grader.GraderError):
            self.grader.grade_worktree_copy(
                repo_source=repo,
                base_commit=base_commit,
                worktree_dir=repo,
                hidden_tests_dir=bad_git_dir,
                test_command=[sys.executable, "-c", "pass"],
                timeout_secs=5,
            )
        valid_hdir = root / "valid_hdir6"
        valid_hdir.mkdir()
        (valid_hdir / "t.py").write_text("pass\n", encoding="utf-8")
        with self.assertRaises(self.grader.GraderError):
            self.grader.grade_worktree_copy(
                repo_source=repo,
                base_commit=base_commit,
                worktree_dir=repo,
                hidden_test_file=hidden_file,
                hidden_tests_dir=valid_hdir,
                test_command=[sys.executable, "check_root.py"],
                timeout_secs=5,
            )

    def test_legitimate_solution_delete_symlink_executable_and_non_protected_test_edit(self) -> None:
        """Deleting baseline file, adding in-tree relative symlink, adding executable, and editing non-protected test all pass."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_base_repo(
            root,
            "repo7",
            {
                "legacy.txt": "REMOVE_ME\n",
                "src/mod.py": "DATA = 42\n",
                "other_tests/test_pub.py": "STATUS = 'old'\n",
            },
        )
        sub = root / "sub7"
        (sub / "src").mkdir(parents=True)
        (sub / "src" / "mod.py").write_text("DATA = 42\n", encoding="utf-8")
        # 1) legacy.txt deleted (absent from sub)
        # 2) in-tree relative symlink added
        (sub / "src" / "mod_alias.py").symlink_to("mod.py")
        # 3) executable script added (owner exec preserved as 0755; non-exec normalized to 0644)
        (sub / "bin").mkdir()
        tool = sub / "bin" / "run.sh"
        tool.write_text("#!/bin/sh\necho tool-ok\n", encoding="utf-8")
        os.chmod(tool, 0o700)
        plain = sub / "note.txt"
        plain.write_text("plain\n", encoding="utf-8")
        os.chmod(plain, 0o600)
        # 4) non-P test modified
        (sub / "other_tests").mkdir()
        (sub / "other_tests" / "test_pub.py").write_text("STATUS = 'updated'\n", encoding="utf-8")

        hidden_dir = root / "hidden7"
        (hidden_dir / "hidden_suite").mkdir(parents=True)
        (hidden_dir / "hidden_suite" / "test_legit.py").write_text(
            "import os, stat, subprocess, sys\n"
            "sys.path.insert(0, os.getcwd())\n"
            "assert not os.path.exists('legacy.txt'), 'deleted baseline file still present'\n"
            "assert os.path.islink('src/mod_alias.py')\n"
            "from src import mod_alias\n"
            "assert mod_alias.DATA == 42\n"
            "assert stat.S_IMODE(os.stat('bin/run.sh').st_mode) == 0o755\n"
            "assert stat.S_IMODE(os.stat('note.txt').st_mode) == 0o644\n"
            "out = subprocess.check_output(['./bin/run.sh'], text=True).strip()\n"
            "assert out == 'tool-ok'\n"
            "from other_tests import test_pub\n"
            "assert test_pub.STATUS == 'updated'\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        outcome = self.grader.grade_worktree_copy(
            repo_source=repo,
            base_commit=base_commit,
            worktree_dir=sub,
            hidden_tests_dir=hidden_dir,
            test_command=[sys.executable, "hidden_suite/test_legit.py"],
            timeout_secs=10,
        )
        self.assertTrue(outcome.passed)
        self.assertEqual(outcome.rejected_reason, "")
        self.assertEqual(outcome.skipped_entries, 0)

    def test_fifo_sparse_byte_cap_entry_cap_and_non_dir_rejection(self) -> None:
        """FIFO skipped without hang; 64 MiB sparse > 1 MiB cap, entry cap, and non-dir return rejected_reason without running test."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_base_repo(root, "repo8")
        ran_marker = root / "test_ran.txt"
        hidden_mark = root / "test_mark.py"
        hidden_mark.write_text(
            f"import pathlib, sys; pathlib.Path({str(ran_marker)!r}).write_text('ran'); sys.exit(0)\n",
            encoding="utf-8",
        )

        # (a) FIFO in submission -> skipped without blocking, test runs normally!
        sub_fifo = root / "sub_fifo"
        sub_fifo.mkdir()
        os.mkfifo(sub_fifo / "named_pipe")
        out_fifo = self.grader.grade_worktree_copy(
            repo_source=repo,
            base_commit=base_commit,
            worktree_dir=sub_fifo,
            hidden_test_file=hidden_mark,
            test_command=[sys.executable, "test_mark.py"],
            timeout_secs=10,
        )
        self.assertTrue(out_fifo.passed)
        self.assertEqual(out_fifo.skipped_entries, 1)
        ran_marker.unlink()

        # (b) 64 MiB sparse file with max_copy_bytes=1 MiB -> rejected submission_too_large, test NEVER runs!
        sub_sparse = root / "sub_sparse"
        sub_sparse.mkdir()
        with open(sub_sparse / "huge.bin", "wb") as fh:
            fh.truncate(64 * 1024 * 1024)
        out_sparse = self.grader.grade_worktree_copy(
            repo_source=repo,
            base_commit=base_commit,
            worktree_dir=sub_sparse,
            hidden_test_file=hidden_mark,
            test_command=[sys.executable, "test_mark.py"],
            timeout_secs=10,
            max_copy_bytes=1024 * 1024,
        )
        self.assertFalse(out_sparse.passed)
        self.assertEqual(out_sparse.returncode, -1)
        self.assertEqual(out_sparse.rejected_reason, "submission_too_large")
        self.assertFalse(ran_marker.exists())

        # (c) Entry limit exceeded -> rejected submission_too_large, test NEVER runs!
        sub_many = root / "sub_many"
        sub_many.mkdir()
        for i in range(8):
            (sub_many / f"f{i}.txt").write_text("x", encoding="utf-8")
        out_many = self.grader.grade_worktree_copy(
            repo_source=repo,
            base_commit=base_commit,
            worktree_dir=sub_many,
            hidden_test_file=hidden_mark,
            test_command=[sys.executable, "test_mark.py"],
            timeout_secs=10,
            max_copy_entries=5,
        )
        self.assertFalse(out_many.passed)
        self.assertEqual(out_many.returncode, -1)
        self.assertEqual(out_many.rejected_reason, "submission_too_large")
        self.assertFalse(ran_marker.exists())

        # (d) Non-directory or symlink worktree_dir -> rejected submission_not_a_directory, test NEVER runs!
        not_a_dir = root / "regular_file.txt"
        not_a_dir.write_text("x", encoding="utf-8")
        sym_dir = root / "sym_wt"
        sym_dir.symlink_to(sub_fifo)
        for bad_wt in (not_a_dir, sym_dir, root / "missing_wt"):
            with self.subTest(bad_wt=bad_wt.name):
                out_nd = self.grader.grade_worktree_copy(
                    repo_source=repo,
                    base_commit=base_commit,
                    worktree_dir=bad_wt,
                    hidden_test_file=hidden_mark,
                    test_command=[sys.executable, "test_mark.py"],
                    timeout_secs=10,
                )
                self.assertFalse(out_nd.passed)
                self.assertEqual(out_nd.returncode, -1)
                self.assertEqual(out_nd.rejected_reason, "submission_not_a_directory")
                self.assertFalse(ran_marker.exists())

    def test_1100_deep_directory_copies_and_cleans_tempdir_without_recursion_error(self) -> None:
        """1,100-level deep directory succeeds and temp directory is removed cleanly."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_base_repo(root, "repo9")

        sub_deep = root / "sub_deep"
        sub_deep.mkdir()
        self.addCleanup(lambda: self.grader._rmtree_iterative(sub_deep))
        cur_fd = os.open(os.fsencode(str(sub_deep)), os.O_RDONLY | os.O_DIRECTORY)
        try:
            for _ in range(1_100):
                os.mkdir("d", 0o755, dir_fd=cur_fd)
                nxt = os.open("d", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = nxt
            leaf_fd = os.open(
                "leaf.txt",
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o644,
                dir_fd=cur_fd,
            )
            os.write(leaf_fd, b"deep-ok\n")
            os.close(leaf_fd)
        finally:
            os.close(cur_fd)

        custom_tmp = root / "custom-tmp-9"
        custom_tmp.mkdir()
        hidden = root / "test_deep.py"
        hidden.write_text(
            "import os, sys\n"
            "fd = os.open('.', os.O_RDONLY | os.O_DIRECTORY)\n"
            "for _ in range(1100):\n"
            "  nxt = os.open('d', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)\n"
            "  os.close(fd)\n"
            "  fd = nxt\n"
            "lf = os.open('leaf.txt', os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)\n"
            "data = os.read(lf, 64)\n"
            "os.close(lf)\n"
            "os.close(fd)\n"
            "sys.exit(0 if data == b'deep-ok\\n' else 1)\n",
            encoding="utf-8",
        )
        orig_rmtree = __import__("shutil").rmtree

        def _forbid_rmtree_on_tmp_root(path: Any, *args: Any, **kwargs: Any) -> Any:
            p = Path(path)
            if p == custom_tmp or p.parent == custom_tmp:
                raise AssertionError(f"grader must use iterative cleanup, not shutil.rmtree({p})")
            return orig_rmtree(path, *args, **kwargs)

        with (
            mock.patch.object(tempfile, "tempdir", str(custom_tmp)),
            mock.patch("shutil.rmtree", side_effect=_forbid_rmtree_on_tmp_root),
        ):
            outcome = self.grader.grade_worktree_copy(
                repo_source=repo,
                base_commit=base_commit,
                worktree_dir=sub_deep,
                hidden_test_file=hidden,
                test_command=[sys.executable, "test_deep.py"],
                timeout_secs=15,
                max_copy_depth=1_200,
            )
        self.assertTrue(outcome.passed)
        self.assertEqual(list(custom_tmp.iterdir()), [], "grader temp dir remained after 1100-deep test!")

    def test_tempdir_and_hidden_tests_removed_on_pass_fail_timeout_and_reject(self) -> None:
        """Temp dir is removed and hidden test bytes never survive on pass, fail, timeout, or reject."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_base_repo(root, "repo10")
        custom_tmp = root / "custom-tmp-10"
        custom_tmp.mkdir()

        sentinel = "UNIQUE_HIDDEN_TEST_SENTINEL_7F9E"
        h_pass = root / "h_pass.py"
        h_pass.write_text(f"# {sentinel}\nimport sys; sys.exit(0)\n", encoding="utf-8")
        h_fail = root / "h_fail.py"
        h_fail.write_text(f"# {sentinel}\nimport sys; sys.exit(1)\n", encoding="utf-8")
        h_to = root / "h_to.py"
        h_to.write_text(f"# {sentinel}\nimport time; time.sleep(10)\n", encoding="utf-8")

        with mock.patch.object(tempfile, "tempdir", str(custom_tmp)):
            self.assertTrue(
                self.grader.grade_worktree_copy(
                    repo_source=repo, base_commit=base_commit, worktree_dir=repo,
                    hidden_test_file=h_pass, test_command=[sys.executable, "h_pass.py"], timeout_secs=10,
                ).passed
            )
            self.assertEqual(list(custom_tmp.iterdir()), [])

            self.assertFalse(
                self.grader.grade_worktree_copy(
                    repo_source=repo, base_commit=base_commit, worktree_dir=repo,
                    hidden_test_file=h_fail, test_command=[sys.executable, "h_fail.py"], timeout_secs=10,
                ).passed
            )
            self.assertEqual(list(custom_tmp.iterdir()), [])

            with self.assertRaises(self.grader.GraderTimeoutError):
                self.grader.grade_worktree_copy(
                    repo_source=repo, base_commit=base_commit, worktree_dir=repo,
                    hidden_test_file=h_to, test_command=[sys.executable, "h_to.py"], timeout_secs=0.3,
                )
            self.assertEqual(list(custom_tmp.iterdir()), [])

            rej = self.grader.grade_worktree_copy(
                repo_source=repo, base_commit=base_commit, worktree_dir=root / "nonexistent",
                hidden_test_file=h_pass, test_command=[sys.executable, "h_pass.py"], timeout_secs=10,
            )
            self.assertEqual(rej.rejected_reason, "submission_not_a_directory")
            self.assertEqual(list(custom_tmp.iterdir()), [])

    def test_fork_setsid_relay_20x_and_timeout_and_pass_background_cleanup(self) -> None:
        """fork+setsid relay cleaned up 20/20 on Linux plus timeout/pass cleanup without fixed sleeps."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_base_repo(root, "repo11")

        # 1) On timeout, setsid grandchild is killed and GraderTimeoutError is raised.
        hb_timeout = root / "hb_timeout.txt"
        hidden_to = root / "hidden_to.py"
        hidden_to.write_text(
            "import os, pathlib, subprocess, sys, time\n"
            "child_code = (\n"
            "  'import os, pathlib, time\\n'\n"
            "  'os.setsid()\\n'\n"
            f"  'p = pathlib.Path({json.dumps(str(hb_timeout))})\\n'\n"
            "  'for i in range(2000):\\n'\n"
            "  '  p.write_text(f\"{os.getpid()}:{i}\")\\n'\n"
            "  '  time.sleep(0.01)\\n'\n"
            ")\n"
            "subprocess.Popen([sys.executable, '-c', child_code])\n"
            "time.sleep(10)\n",
            encoding="utf-8",
        )
        with self.assertRaises(self.grader.GraderTimeoutError):
            self.grader.grade_worktree_copy(
                repo_source=repo,
                base_commit=base_commit,
                worktree_dir=repo,
                hidden_test_file=hidden_to,
                test_command=[sys.executable, "hidden_to.py"],
                timeout_secs=0.6,
            )
        self.assertTrue(hb_timeout.exists(), "setsid grandchild never started")
        snap_to = hb_timeout.read_text(encoding="utf-8")
        # Deadline-polled check: fails immediately if heartbeat ever changes within window.
        grew_to = _poll_until(lambda: hb_timeout.read_text(encoding="utf-8") != snap_to, timeout_secs=0.15)
        self.assertFalse(grew_to, "setsid child survived after GraderTimeoutError!")

        # 2) On normal PASS exit, background child in session is cleaned up.
        hb_pass = root / "hb_pass.txt"
        hidden_pass = root / "hidden_pass.py"
        hidden_pass.write_text(
            "import pathlib, subprocess, sys, time\n"
            f"hb = pathlib.Path({json.dumps(str(hb_pass))})\n"
            "child_code = (\n"
            "  'import os, pathlib, time\\n'\n"
            f"  'p = pathlib.Path({json.dumps(str(hb_pass))})\\n'\n"
            "  'for i in range(2000):\\n'\n"
            "  '  p.write_text(f\"{os.getpid()}:{i}\")\\n'\n"
            "  '  time.sleep(0.01)\\n'\n"
            ")\n"
            "subprocess.Popen([sys.executable, '-c', child_code])\n"
            "deadline = time.monotonic() + 3.0\n"
            "while not hb.exists() and time.monotonic() < deadline:\n"
            "  time.sleep(0.005)\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        res_pass = self.grader.grade_worktree_copy(
            repo_source=repo,
            base_commit=base_commit,
            worktree_dir=repo,
            hidden_test_file=hidden_pass,
            test_command=[sys.executable, "hidden_pass.py"],
            timeout_secs=5.0,
        )
        self.assertTrue(res_pass.passed)
        self.assertTrue(hb_pass.exists())
        snap_pass = hb_pass.read_text(encoding="utf-8")
        grew_pass = _poll_until(lambda: hb_pass.read_text(encoding="utf-8") != snap_pass, timeout_secs=0.15)
        self.assertFalse(grew_pass, "background child survived after grader pass!")

        # 3) On Linux (PR_SET_CHILD_SUBREAPER + ECHILD), a continuous fork+setsid relay
        #    MUST be completely eliminated 20/20 consecutive runs!
        if sys.platform.startswith("linux"):
            for run_idx in range(20):
                hb_relay = root / f"hb_relay_{run_idx}.txt"
                ready_flag = root / f"ready_relay_{run_idx}.txt"
                hidden_relay = root / f"hidden_relay_{run_idx}.py"
                hidden_relay.write_text(
                    "import os, pathlib, sys, time\n"
                    f"hb = pathlib.Path({json.dumps(str(hb_relay))})\n"
                    f"rd = pathlib.Path({json.dumps(str(ready_flag))})\n"
                    "def _relay(gen):\n"
                    "  os.setsid()\n"
                    "  rd.write_text('1')\n"
                    "  end = time.monotonic() + 2.5\n"
                    "  step = 0\n"
                    "  while time.monotonic() < end:\n"
                    "    hb.write_text(f'{gen}:{os.getpid()}:{step}')\n"
                    "    step += 1\n"
                    "    if step % 3 == 0 and gen < 12:\n"
                    "      cpid = os.fork()\n"
                    "      if cpid == 0:\n"
                    "        _relay(gen + 1)\n"
                    "        os._exit(0)\n"
                    "      os._exit(0)\n"
                    "    time.sleep(0.005)\n"
                    "  os._exit(0)\n"
                    "pid = os.fork()\n"
                    "if pid == 0:\n"
                    "  _relay(0)\n"
                    "deadline = time.monotonic() + 3.0\n"
                    "while not hb.exists() and time.monotonic() < deadline:\n"
                    "  time.sleep(0.005)\n"
                    "sys.exit(0)\n",
                    encoding="utf-8",
                )
                out_r = self.grader.grade_worktree_copy(
                    repo_source=repo,
                    base_commit=base_commit,
                    worktree_dir=repo,
                    hidden_test_file=hidden_relay,
                    test_command=[sys.executable, hidden_relay.name],
                    timeout_secs=5.0,
                )
                self.assertTrue(out_r.passed)
                self.assertTrue(hb_relay.exists(), f"relay run {run_idx} never wrote heartbeat")
                snap_r = hb_relay.read_text(encoding="utf-8")
                grew_r = _poll_until(
                    lambda p=hb_relay, s=snap_r: p.read_text(encoding="utf-8") != s,
                    timeout_secs=0.08,
                    interval_secs=0.005,
                )
                self.assertFalse(grew_r, f"fork+setsid relay survived on run {run_idx}!")

    def test_forged_result_file_plus_kill_and_sigstop_supervisor_raise_cleanup_error(self) -> None:
        """Forging ../supervisor-result.json plus killing supervisor, and SIGSTOPing supervisor, both raise GraderCleanupError."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_base_repo(root, "repo12")

        # (a) Tested code writes ../supervisor-result.json with passed=True and kills its parent supervisor!
        h_forge_kill = root / "h_forge_kill.py"
        h_forge_kill.write_text(
            "import json, os, pathlib, signal\n"
            "pathlib.Path('../supervisor-result.json').write_text(\n"
            "  json.dumps({'timed_out': False, 'returncode': 0, 'duration_ms': 1, 'cleanup_confirmed': True})\n"
            ")\n"
            "os.kill(os.getppid(), signal.SIGKILL)\n",
            encoding="utf-8",
        )
        with self.assertRaises(self.grader.GraderCleanupError):
            self.grader.grade_worktree_copy(
                repo_source=repo,
                base_commit=base_commit,
                worktree_dir=repo,
                hidden_test_file=h_forge_kill,
                test_command=[sys.executable, "h_forge_kill.py"],
                timeout_secs=5.0,
            )

        # (b) Tested code sends SIGSTOP to its parent supervisor so outer deadline expires -> GraderCleanupError (NOT GraderTimeoutError)!
        h_sigstop = root / "h_sigstop.py"
        h_sigstop.write_text(
            "import os, signal, sys\n"
            "os.kill(os.getppid(), signal.SIGSTOP)\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        with (
            mock.patch.object(self.grader, "SUPERVISOR_CLEANUP_DEADLINE_SECS", 0.25),
            mock.patch.object(self.grader, "_OUTER_GRACE_SECS", 0.25),
        ):
            with self.assertRaises(self.grader.GraderCleanupError) as cm_stop:
                self.grader.grade_worktree_copy(
                    repo_source=repo,
                    base_commit=base_commit,
                    worktree_dir=repo,
                    hidden_test_file=h_sigstop,
                    test_command=[sys.executable, "h_sigstop.py"],
                    timeout_secs=0.3,
                )
            self.assertNotIsInstance(cm_stop.exception, self.grader.GraderTimeoutError)

    def test_supervisor_result_parser_rejects_unconfirmed_multiline_missing_extra_and_nonzero(self) -> None:
        """_parse_supervisor_result accepts valid single-line JSON and rejects every malformed case."""
        valid = json.dumps(
            {"timed_out": False, "returncode": 0, "duration_ms": 12, "cleanup_confirmed": True}
        ).encode("utf-8") + b"\n"
        parsed = self.grader._parse_supervisor_result(0, valid)
        self.assertEqual(parsed["returncode"], 0)
        self.assertTrue(parsed["cleanup_confirmed"])

        bad_cases: list[tuple[str, int, bytes]] = [
            (
                "cleanup_confirmed_false",
                0,
                json.dumps(
                    {"timed_out": False, "returncode": 0, "duration_ms": 12, "cleanup_confirmed": False}
                ).encode("utf-8")
                + b"\n",
            ),
            ("two_lines", 0, valid + valid),
            (
                "missing_timed_out",
                0,
                json.dumps({"returncode": 0, "duration_ms": 12, "cleanup_confirmed": True}).encode("utf-8") + b"\n",
            ),
            (
                "missing_cleanup_confirmed",
                0,
                json.dumps({"timed_out": False, "returncode": 0, "duration_ms": 12}).encode("utf-8") + b"\n",
            ),
            (
                "extra_key",
                0,
                json.dumps(
                    {
                        "timed_out": False,
                        "returncode": 0,
                        "duration_ms": 12,
                        "cleanup_confirmed": True,
                        "extra": 1,
                    }
                ).encode("utf-8")
                + b"\n",
            ),
            ("nonzero_exit", 1, valid),
            ("killed_exit", -9, valid),
            (
                "bad_bool_int_type",
                0,
                json.dumps(
                    {"timed_out": 0, "returncode": 0, "duration_ms": 12, "cleanup_confirmed": 1}
                ).encode("utf-8")
                + b"\n",
            ),
            ("empty_output", 0, b""),
        ]
        for label, rc, out_b in bad_cases:
            with self.subTest(case=label):
                with self.assertRaises(self.grader.GraderCleanupError):
                    self.grader._parse_supervisor_result(rc, out_b)

    def test_9mib_file_and_9mib_stdout_pass_without_rlimit_fsize(self) -> None:
        """Test writing 9 MiB file and 9 MiB stdout passes cleanly, and isolated supervisor ignores CWD shadowing."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_base_repo(root, "repo14")
        hidden = root / "test_big_io.py"
        hidden.write_text(
            "import sys\n"
            "chunk = b'X' * (1024 * 1024)\n"
            "with open('artifact_9m.bin', 'wb') as fh:\n"
            "  for _ in range(9):\n"
            "    fh.write(chunk)\n"
            "out = sys.stdout.buffer\n"
            "for _ in range(9):\n"
            "  out.write(chunk)\n"
            "out.flush()\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        outcome = self.grader.grade_worktree_copy(
            repo_source=repo,
            base_commit=base_commit,
            worktree_dir=repo,
            hidden_test_file=hidden,
            test_command=[sys.executable, "test_big_io.py"],
            timeout_secs=5,
        )
        self.assertTrue(outcome.passed)

        # Isolated supervisor (-I): a shadowing stdlib module (json.py) in the runner's CWD must not hijack it.
        poison_cwd = root / "poison_cwd"
        poison_cwd.mkdir()
        (poison_cwd / "json.py").write_text("raise RuntimeError('cwd json.py hijacked supervisor')\n", encoding="utf-8")
        prev_cwd = os.getcwd()
        os.chdir(poison_cwd)
        try:
            out_iso = self.grader.grade_worktree_copy(
                repo_source=repo,
                base_commit=base_commit,
                worktree_dir=repo,
                test_command=[sys.executable, "-c", "import sys; sys.exit(0)"],
                timeout_secs=5,
            )
        finally:
            os.chdir(prev_cwd)
        self.assertTrue(out_iso.passed)

    def test_grader_env_isolated_temp_home_xdg_and_symlink_hidden_tests_dir_refused(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_base_repo(root, "repo_env")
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
                repo_source=repo,
                base_commit=base_commit,
                worktree_dir=repo,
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
                repo_source=repo,
                base_commit=base_commit,
                worktree_dir=repo,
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
        repo, base_commit = _make_base_repo(root, "repo_bad_to")

        for bad_timeout in (True, False, 0, -1.0, float("nan"), float("inf")):
            with self.subTest(bad_timeout=bad_timeout):
                with self.assertRaises(ValueError):
                    self.grader.grade_worktree_copy(
                        repo_source=repo,
                        base_commit=base_commit,
                        worktree_dir=repo,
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

    def test_url_userinfo_query_fragment_subtask_count_pool_id_and_dual_hidden_refused_before_grading(
        self,
    ) -> None:
        """URL userinfo/query/fragment, 2/4 subtasks, invalid pool_ids, and dual hidden forms are all refused before grading."""
        # 1) URLs with userinfo, query, or fragment refused by validate_repo_url AND verify_pool before grading!
        bad_urls = (
            "https://user:token@example.invalid/org/repo.git",
            "https://user@example.invalid/org/repo.git",
            "https://@example.invalid/org/repo.git",
            "https://example.invalid/org/repo.git?ref=main",
            "https://example.invalid/org/repo.git?",
            "https://example.invalid/org/repo.git#main",
            "https://example.invalid/org/repo.git#",
            "file://user@localhost/tmp/repo",
            "file:///tmp/repo?x=1",
            "file:///tmp/repo#frag",
        )
        for bad_url in bad_urls:
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(ValueError):
                    self.vp.validate_repo_url(bad_url)
                tmp_u = tempfile.TemporaryDirectory()
                self.addCleanup(tmp_u.cleanup)
                fx_u = _build_fixture_cluster(Path(tmp_u.name))
                man = json.loads(fx_u["manifest_path"].read_text(encoding="utf-8"))
                man["clusters"][0]["repo_url"] = bad_url
                fx_u["manifest_path"].write_text(json.dumps(man), encoding="utf-8")
                with mock.patch.object(self.vp.grader, "grade_worktree_copy") as spy_grade:
                    with self.assertRaises(ValueError):
                        self.vp.verify_pool(
                            manifest_path=fx_u["manifest_path"],
                            tasks_dir=fx_u["tasks_dir"],
                            grader_dir=fx_u["grader_dir"],
                            out_dir=fx_u["out_dir"],
                        )
                    self.assertEqual(spy_grade.call_count, 0)
                self.assertFalse(fx_u["out_dir"].exists())

        # 2) Subtask counts 2 and 4 refused BEFORE grading with zero files written!
        for bad_subtasks in (["s1", "s2"], ["s1", "s2", "s3", "s4"]):
            with self.subTest(subtask_count=len(bad_subtasks)):
                tmp_sc = tempfile.TemporaryDirectory()
                self.addCleanup(tmp_sc.cleanup)
                fx_sc = _build_fixture_cluster(Path(tmp_sc.name))
                man = json.loads(fx_sc["manifest_path"].read_text(encoding="utf-8"))
                man["clusters"][0]["subtasks"] = bad_subtasks
                fx_sc["manifest_path"].write_text(json.dumps(man), encoding="utf-8")
                with mock.patch.object(self.vp.grader, "grade_worktree_copy") as spy_grade:
                    with self.assertRaises(ValueError):
                        self.vp.verify_pool(
                            manifest_path=fx_sc["manifest_path"],
                            tasks_dir=fx_sc["tasks_dir"],
                            grader_dir=fx_sc["grader_dir"],
                            out_dir=fx_sc["out_dir"],
                        )
                    self.assertEqual(spy_grade.call_count, 0)
                self.assertFalse(fx_sc["out_dir"].exists())

        # 3) Invalid pool_id values: ../x, a/b, a.verify, a.digest, -x, .x refused BEFORE grading!
        for bad_pid in ("../x", "a/b", "a.verify", "a.digest", "-x", ".x"):
            with self.subTest(bad_pool_id=bad_pid):
                tmp_p = tempfile.TemporaryDirectory()
                self.addCleanup(tmp_p.cleanup)
                fx_p = _build_fixture_cluster(Path(tmp_p.name))
                man = json.loads(fx_p["manifest_path"].read_text(encoding="utf-8"))
                man["pool_id"] = bad_pid
                fx_p["manifest_path"].write_text(json.dumps(man), encoding="utf-8")
                with mock.patch.object(self.vp.grader, "grade_worktree_copy") as spy_grade:
                    with self.assertRaises(ValueError):
                        self.vp.verify_pool(
                            manifest_path=fx_p["manifest_path"],
                            tasks_dir=fx_p["tasks_dir"],
                            grader_dir=fx_p["grader_dir"],
                            out_dir=fx_p["out_dir"],
                        )
                    self.assertEqual(spy_grade.call_count, 0)
                self.assertFalse(fx_p["out_dir"].exists())

        # 4) Both hidden_test.py AND hidden_tests/ present on subtask s2 -> refused BEFORE any grading (0 calls, 0 files)!
        tmp_dual = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_dual.cleanup)
        fx_dual = _build_fixture_cluster(Path(tmp_dual.name))
        g2 = fx_dual["grader_dir"] / "syn-c1" / "s2"
        (g2 / "hidden_tests").mkdir()
        (g2 / "hidden_tests" / "test_extra.py").write_text("import sys; sys.exit(0)\n", encoding="utf-8")
        with mock.patch.object(self.vp.grader, "grade_worktree_copy") as spy_grade:
            with self.assertRaises(ValueError):
                self.vp.verify_pool(
                    manifest_path=fx_dual["manifest_path"],
                    tasks_dir=fx_dual["tasks_dir"],
                    grader_dir=fx_dual["grader_dir"],
                    out_dir=fx_dual["out_dir"],
                )
            self.assertEqual(spy_grade.call_count, 0)
        self.assertFalse(fx_dual["out_dir"].exists())

    def test_submission_unsearchable_0400_directory_skipped_not_grader_error(self) -> None:
        """Readable-but-unsearchable 0400 submission dir (empty or non-empty) is skipped rather than raising GraderError."""
        if os.geteuid() == 0:
            self.skipTest("requires non-root execution (euid == 0 bypasses 0400 directory permissions)")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_base_repo(root, "repo_0400_sub")

        sub = root / "submission"
        sub.mkdir()
        (sub / "ok.txt").write_text("hello\n", encoding="utf-8")
        empty_0400 = sub / "empty_0400"
        empty_0400.mkdir()
        filled_0400 = sub / "filled_0400"
        filled_0400.mkdir()
        (filled_0400 / "inside.txt").write_text("x\n", encoding="utf-8")
        anc_0400 = sub / "tests"
        anc_0400.mkdir()
        os.chmod(empty_0400, 0o400)
        os.chmod(filled_0400, 0o400)
        os.chmod(anc_0400, 0o400)

        def _restore_modes() -> None:
            for d in (empty_0400, filled_0400, anc_0400):
                if d.exists():
                    os.chmod(d, 0o700)

        self.addCleanup(_restore_modes)

        hidden_dir = root / "hidden_tests"
        (hidden_dir / "tests" / "unit").mkdir(parents=True)
        (hidden_dir / "tests" / "unit" / "test_ok.py").write_text(
            "import pathlib, sys\n"
            "assert pathlib.Path('ok.txt').read_text() == 'hello\\n'\n"
            "assert not pathlib.Path('empty_0400').exists()\n"
            "assert not pathlib.Path('filled_0400').exists()\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        res = self.grader.grade_worktree_copy(
            repo_source=repo,
            base_commit=base_commit,
            worktree_dir=sub,
            hidden_tests_dir=hidden_dir,
            test_command=[sys.executable, "tests/unit/test_ok.py"],
            timeout_secs=10.0,
        )
        self.assertTrue(res.passed)
        self.assertEqual(res.rejected_reason, "")
        self.assertGreaterEqual(res.skipped_entries, 3)

    def test_deep_in_tree_symlink_enametoolong_skipped_while_other_dst_error_raises(self) -> None:
        """In-tree symlink whose regenerated relative target exceeds ENAMETOOLONG is skipped; other dst OSError still raises GraderError."""
        import errno as _errno

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_base_repo(root, "repo_deep_sym")

        sub = root / "sub_deep_sym"
        sub.mkdir()
        target_file = sub / "root_target.txt"
        target_file.write_text("root-data\n", encoding="utf-8")

        # Build 1,500 nested directories via dir_fd and place an absolute symlink to root_target.txt at depth 1,500.
        cur_fd = os.open(os.fsencode(str(sub)), os.O_RDONLY | os.O_DIRECTORY)
        try:
            for _ in range(1500):
                os.mkdir("d", 0o755, dir_fd=cur_fd)
                nxt = os.open("d", os.O_RDONLY | os.O_DIRECTORY, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = nxt
            os.symlink(str(target_file), "deep_link", dir_fd=cur_fd)
        finally:
            os.close(cur_fd)
            self.addCleanup(lambda p=sub: self.grader._rmtree_iterative(p))

        hidden = root / "test_pass.py"
        hidden.write_text("import sys; sys.exit(0)\n", encoding="utf-8")
        res = self.grader.grade_worktree_copy(
            repo_source=repo,
            base_commit=base_commit,
            worktree_dir=sub,
            hidden_test_file=hidden,
            test_command=[sys.executable, "test_pass.py"],
            timeout_secs=15.0,
            max_copy_depth=1_600,
        )
        self.assertTrue(res.passed)
        self.assertGreaterEqual(res.skipped_entries, 1)

        # Other destination symlink OSErrors (e.g., ENOSPC) MUST still raise GraderError!
        sub_shallow = root / "sub_shallow_sym"
        sub_shallow.mkdir()
        (sub_shallow / "a.txt").write_text("a\n", encoding="utf-8")
        (sub_shallow / "link_a").symlink_to("a.txt")
        with mock.patch.object(
            self.grader.os, "symlink", side_effect=OSError(_errno.ENOSPC, "No space left on device")
        ):
            with self.assertRaises(self.grader.GraderError):
                self.grader.grade_worktree_copy(
                    repo_source=repo,
                    base_commit=base_commit,
                    worktree_dir=sub_shallow,
                    hidden_test_file=hidden,
                    test_command=[sys.executable, "test_pass.py"],
                    timeout_secs=10.0,
                )

    def test_temp_dir_removed_cleanly_when_test_leaves_0400_directory(self) -> None:
        """_rmtree_iterative upgrades non-0700 directories on entry so 0400 dirs left by test are completely removed."""
        if os.geteuid() == 0:
            self.skipTest("requires non-root execution (euid == 0 bypasses 0400 directory permissions)")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_base_repo(root, "repo_0400_tmp")

        hidden = root / "test_leave_0400.py"
        hidden.write_text(
            "import os, pathlib, sys\n"
            "d = pathlib.Path('leftover_0400')\n"
            "sub = d / 'nested_0400'\n"
            "sub.mkdir(parents=True)\n"
            "(sub / 'a.txt').write_text('x')\n"
            "(d / 'b.txt').write_text('y')\n"
            "os.chmod(sub, 0o400)\n"
            "os.chmod(d, 0o400)\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        created_roots: list[Path] = []
        orig_mkdtemp = self.grader.tempfile.mkdtemp

        def _track_mkdtemp(*args: Any, **kwargs: Any) -> str:
            p = orig_mkdtemp(*args, **kwargs)
            created_roots.append(Path(p))
            return p

        with mock.patch.object(self.grader.tempfile, "mkdtemp", side_effect=_track_mkdtemp):
            res = self.grader.grade_worktree_copy(
                repo_source=repo,
                base_commit=base_commit,
                worktree_dir=repo,
                hidden_test_file=hidden,
                test_command=[sys.executable, "test_leave_0400.py"],
                timeout_secs=10.0,
            )
        self.assertTrue(res.passed)
        self.assertEqual(len(created_roots), 1)
        self.assertFalse(created_roots[0].exists(), "grader temp dir with 0400 subdir was left on disk!")

    def test_grader_cleanup_error_preserved_when_temp_dir_removal_also_fails(self) -> None:
        """When GraderCleanupError is in flight and finally _rmtree_iterative also fails, GraderCleanupError type is preserved with removal detail."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_base_repo(root, "repo_preserve_cleanup")

        hidden = root / "test_ok.py"
        hidden.write_text("import sys; sys.exit(0)\n", encoding="utf-8")

        created_roots: list[Path] = []
        orig_mkdtemp = self.grader.tempfile.mkdtemp
        orig_rmtree = self.grader._rmtree_iterative

        def _track_mkdtemp(*args: Any, **kwargs: Any) -> str:
            p = orig_mkdtemp(*args, **kwargs)
            created_roots.append(Path(p))
            return p

        def _cleanup_created() -> None:
            for p in created_roots:
                if p.exists():
                    orig_rmtree(p)

        self.addCleanup(_cleanup_created)

        # 1) GraderCleanupError + rmtree OSError -> MUST preserve GraderCleanupError with rmtree failure in message!
        def _fail_tmp_root_busy(path: Path) -> None:
            if path in created_roots:
                raise PermissionError("temp dir still busy")
            orig_rmtree(path)

        with (
            mock.patch.object(self.grader.tempfile, "mkdtemp", side_effect=_track_mkdtemp),
            mock.patch.object(
                self.grader,
                "_parse_supervisor_result",
                side_effect=self.grader.GraderCleanupError("ECHILD unconfirmed"),
            ),
            mock.patch.object(
                self.grader,
                "_rmtree_iterative",
                side_effect=_fail_tmp_root_busy,
            ),
        ):
            with self.assertRaises(self.grader.GraderCleanupError) as cm:
                self.grader.grade_worktree_copy(
                    repo_source=repo,
                    base_commit=base_commit,
                    worktree_dir=repo,
                    hidden_test_file=hidden,
                    test_command=[sys.executable, "test_ok.py"],
                    timeout_secs=10.0,
                )
            msg = str(cm.exception)
            self.assertIn("ECHILD unconfirmed", msg)
            self.assertIn("temp dir still busy", msg)

        # 2) Normal exit + rmtree OSError -> still raises plain GraderError (NOT GraderCleanupError).
        def _fail_tmp_root_plain(path: Path) -> None:
            if path in created_roots:
                raise PermissionError("plain cleanup failure")
            orig_rmtree(path)

        with (
            mock.patch.object(self.grader.tempfile, "mkdtemp", side_effect=_track_mkdtemp),
            mock.patch.object(
                self.grader,
                "_rmtree_iterative",
                side_effect=_fail_tmp_root_plain,
            ),
        ):
            with self.assertRaises(self.grader.GraderError) as cm2:
                self.grader.grade_worktree_copy(
                    repo_source=repo,
                    base_commit=base_commit,
                    worktree_dir=repo,
                    hidden_test_file=hidden,
                    test_command=[sys.executable, "test_ok.py"],
                    timeout_secs=10.0,
                )
            self.assertNotIsInstance(cm2.exception, self.grader.GraderCleanupError)

    def test_spawn_failure_distinguishes_in_tree_relative_path_vs_bare_or_absolute_never_cleanup_error(
        self,
    ) -> None:
        """Missing/non-executable in-tree relative argv[0] returns failed GradeOutcome (127/126); bare or absolute argv[0] raises GraderError; neither raises GraderCleanupError."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_base_repo(root, "repo_spawn_fail")

        sub = root / "sub_spawn"
        sub.mkdir()
        run_sh = sub / "run.sh"
        run_sh.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(run_sh, 0o644)  # execute bit stripped!

        # 1) Missing in-tree relative script (deleted by submission) -> GradeOutcome(passed=False, returncode=127).
        res_missing = self.grader.grade_worktree_copy(
            repo_source=repo,
            base_commit=base_commit,
            worktree_dir=sub,
            test_command=["./deleted_run.sh"],
            timeout_secs=10.0,
        )
        self.assertFalse(res_missing.passed)
        self.assertEqual(res_missing.returncode, 127)

        # 2) Non-executable in-tree relative script (chmod 0644) -> GradeOutcome(passed=False, returncode=126).
        res_noexec = self.grader.grade_worktree_copy(
            repo_source=repo,
            base_commit=base_commit,
            worktree_dir=sub,
            test_command=["./run.sh"],
            timeout_secs=10.0,
        )
        self.assertFalse(res_noexec.passed)
        self.assertEqual(res_noexec.returncode, 126)

        # 3) Bare command name, absolute path, or escaping relative path -> GraderError (NEVER GraderCleanupError!).
        for label, bad_cmd in (
            ("bare", ["rsia_no_such_command_xyz_12345"]),
            ("absolute", ["/nonexistent/rsia/grader/binary"]),
            ("escaping_rel", ["../outside_script.sh"]),
        ):
            with self.subTest(cmd_kind=label):
                with self.assertRaises(self.grader.GraderError) as cm:
                    self.grader.grade_worktree_copy(
                        repo_source=repo,
                        base_commit=base_commit,
                        worktree_dir=sub,
                        test_command=bad_cmd,
                        timeout_secs=10.0,
                    )
                self.assertNotIsInstance(cm.exception, self.grader.GraderCleanupError)

    def test_spawn_errno_allowlist_and_enotdir_vs_infra_errnos(self) -> None:
        """In-tree spawn failure uses machine-health probe (control python no-op + full command file read) instead of an errno allowlist, while resource errnos and E2BIG always raise GraderError."""
        import errno as _errno
        import platform
        import struct

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_base_repo(root, "repo_spawn_probe")

        sub = root / "sub_spawn_probe"
        sub.mkdir()
        (sub / "notadir").write_text("file\n", encoding="utf-8")
        (sub / "somedir").mkdir()
        (sub / "loop.sh").symlink_to("./loop.sh")
        bad_exec = sub / "bad_exec.sh"
        bad_exec.write_bytes(b"\x00\x01\x02not-executable-binary\n")
        os.chmod(bad_exec, 0o755)
        ok_run = sub / "run.sh"
        ok_run.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(ok_run, 0o755)

        def _build_elf64_with_interp(*, interp_offset: int, interp_bytes: bytes | None) -> bytes:
            e_machine = 183 if platform.machine().lower() in ("aarch64", "arm64") else 62
            ehdr_size = 64
            phdr_size = 56
            phnum = 2
            header_total = ehdr_size + phnum * phdr_size
            interp_filesz = len(interp_bytes) if interp_bytes is not None else 16
            payload_size = header_total + (len(interp_bytes) if interp_bytes is not None else 0)
            e_ident = b"\x7fELF\x02\x01\x01" + (b"\x00" * 9)
            ehdr = struct.pack(
                "<16sHHIQQQIHHHHHH",
                e_ident,
                2,  # ET_EXEC
                e_machine,
                1,  # EV_CURRENT
                0x400000,  # e_entry
                ehdr_size,  # e_phoff
                0,  # e_shoff
                0,  # e_flags
                ehdr_size,
                phdr_size,
                phnum,
                0,
                0,
                0,
            )
            ph_interp = struct.pack(
                "<IIQQQQQQ",
                3,  # PT_INTERP
                4,  # PF_R
                interp_offset,
                0x400000 + header_total,
                0x400000 + header_total,
                interp_filesz,
                interp_filesz,
                1,
            )
            ph_load = struct.pack(
                "<IIQQQQQQ",
                1,  # PT_LOAD
                5,  # PF_R | PF_X
                0,
                0x400000,
                0x400000,
                payload_size,
                payload_size,
                0x1000,
            )
            body = ehdr + ph_interp + ph_load
            if interp_bytes is not None:
                body += interp_bytes
            return body

        # 1) Three real ELF binaries targeting kernel EIO / EIO / ELIBBAD on Linux (ENOEXEC on macOS):
        #    a) PT_INTERP offset past EOF -> Linux EIO
        elf_eof = sub / "elf_interp_eof"
        elf_eof.write_bytes(_build_elf64_with_interp(interp_offset=4096, interp_bytes=None))
        os.chmod(elf_eof, 0o755)
        #    b) PT_INTERP points to in-tree 2-byte executable -> Linux EIO
        interp2 = sub / "interp2"
        interp2.write_bytes(b"AB")
        os.chmod(interp2, 0o755)
        elf_2b = sub / "elf_interp_2byte"
        elf_2b.write_bytes(_build_elf64_with_interp(interp_offset=176, interp_bytes=b"./interp2\x00"))
        os.chmod(elf_2b, 0o755)
        #    c) PT_INTERP points to in-tree 4096-byte executable text -> Linux ELIBBAD
        interp4096 = sub / "interp4096"
        interp4096.write_bytes(b"A" * 4096)
        os.chmod(interp4096, 0o755)
        elf_4096 = sub / "elf_interp_4096"
        elf_4096.write_bytes(
            _build_elf64_with_interp(interp_offset=176, interp_bytes=b"./interp4096\x00")
        )
        os.chmod(elf_4096, 0o755)

        for label, cmd, linux_expected_errno in (
            ("elf_interp_past_eof", ["./elf_interp_eof"], "EIO"),
            ("elf_interp_2byte", ["./elf_interp_2byte"], "EIO"),
            ("elf_interp_4096_text", ["./elf_interp_4096"], "ELIBBAD"),
        ):
            with self.subTest(real_elf=label):
                res = self.grader.grade_worktree_copy(
                    repo_source=repo,
                    base_commit=base_commit,
                    worktree_dir=sub,
                    test_command=cmd,
                    timeout_secs=10.0,
                )
                self.assertFalse(res.passed)
                self.assertEqual(res.returncode, 126)
                self.assertEqual(res.rejected_reason, "")
                self.assertTrue(res.spawn_errno_name)
                if sys.platform.startswith("linux"):
                    self.assertEqual(res.spawn_errno_name, linux_expected_errno)

        # 2) Real ENOTDIR -> 127 + spawn_errno_name="ENOTDIR"; real EISDIR/EACCES, ELOOP, ENOEXEC -> 126 + errno name.
        res_enotdir = self.grader.grade_worktree_copy(
            repo_source=repo,
            base_commit=base_commit,
            worktree_dir=sub,
            test_command=["./notadir/run.sh"],
            timeout_secs=10.0,
        )
        self.assertFalse(res_enotdir.passed)
        self.assertEqual(res_enotdir.returncode, 127)
        self.assertEqual(res_enotdir.spawn_errno_name, "ENOTDIR")
        self.assertEqual(res_enotdir.rejected_reason, "")

        for label, cmd in (
            ("dir", ["./somedir"]),
            ("eloop", ["./loop.sh"]),
            ("enoexec", ["./bad_exec.sh"]),
        ):
            with self.subTest(real_case=label):
                res = self.grader.grade_worktree_copy(
                    repo_source=repo,
                    base_commit=base_commit,
                    worktree_dir=sub,
                    test_command=cmd,
                    timeout_secs=10.0,
                )
                self.assertFalse(res.passed)
                self.assertEqual(res.returncode, 126)
                self.assertTrue(res.spawn_errno_name)

        # 3) Real E2BIG on in-tree ./run.sh (oversized argument) MUST raise GraderError, not GradeOutcome!
        with self.assertRaises(self.grader.GraderError) as cm_e2big:
            self.grader.grade_worktree_copy(
                repo_source=repo,
                base_commit=base_commit,
                worktree_dir=sub,
                test_command=["./run.sh", "x" * (2 * 1024 * 1024)],
                timeout_secs=10.0,
            )
        self.assertNotIsInstance(cm_e2big.exception, self.grader.GraderCleanupError)

        # 4) EIO when BOTH Step 1 (control python no-op) and Step 2 (full read of ./run.sh) pass ->
        #    task failure (passed=False, returncode=126, spawn_errno_name="EIO").
        orig_run_sup = self.grader._run_supervisor_process
        sup_calls: list[dict[str, Any]] = []

        def _fake_eio_then_real_control(**kwargs: Any) -> dict[str, Any]:
            sup_calls.append(dict(kwargs))
            if len(sup_calls) == 1:
                return {
                    "timed_out": False,
                    "returncode": -1,
                    "duration_ms": 1,
                    "cleanup_confirmed": True,
                    "spawn_errno": _errno.EIO,
                    "spawn_error": os.strerror(_errno.EIO),
                }
            return orig_run_sup(**kwargs)

        with mock.patch.object(
            self.grader, "_run_supervisor_process", side_effect=_fake_eio_then_real_control
        ):
            out_eio_ok = self.grader.grade_worktree_copy(
                repo_source=repo,
                base_commit=base_commit,
                worktree_dir=sub,
                test_command=["./run.sh"],
                timeout_secs=10.0,
            )
        self.assertFalse(out_eio_ok.passed)
        self.assertEqual(out_eio_ok.returncode, 126)
        self.assertEqual(out_eio_ok.spawn_errno_name, "EIO")
        self.assertEqual(len(sup_calls), 3)
        self.assertEqual(sup_calls[1]["argv"][0], sys.executable)
        self.assertEqual(sup_calls[1]["cwd"], sup_calls[0]["cwd"])
        self.assertEqual(sup_calls[1]["env"], sup_calls[0]["env"])
        # Step 1b: executable #!/bin/sh probe ran from tmp_root (same filesystem, strictly outside work/).
        probe_argv = sup_calls[2]["argv"]
        self.assertEqual(len(probe_argv), 1)
        probe_p = Path(probe_argv[0])
        self.assertEqual(probe_p.parent, sup_calls[0]["cwd"].parent)
        self.assertNotIn(sup_calls[0]["cwd"], probe_p.parents)
        self.assertEqual(sup_calls[2]["cwd"], sup_calls[0]["cwd"])
        self.assertEqual(sup_calls[2]["env"], sup_calls[0]["env"])

        # 5) Control program (Python no-op OR tmp_root #!/bin/sh exec probe on noexec mount)
        #    fails to start OR returns non-zero -> GraderError!
        ok_python_ctrl = {
            "timed_out": False,
            "returncode": 0,
            "duration_ms": 1,
            "cleanup_confirmed": True,
        }
        for ctrl_label, side_effects in (
            (
                "control_spawn_error",
                [
                    {
                        "timed_out": False,
                        "returncode": -1,
                        "duration_ms": 1,
                        "cleanup_confirmed": True,
                        "spawn_errno": _errno.ENOEXEC,
                        "spawn_error": os.strerror(_errno.ENOEXEC),
                    },
                    {
                        "timed_out": False,
                        "returncode": -1,
                        "duration_ms": 1,
                        "cleanup_confirmed": True,
                        "spawn_errno": _errno.ENOEXEC,
                        "spawn_error": "control failed to spawn",
                    },
                ],
            ),
            (
                "control_nonzero_exit",
                [
                    {
                        "timed_out": False,
                        "returncode": -1,
                        "duration_ms": 1,
                        "cleanup_confirmed": True,
                        "spawn_errno": _errno.ENOEXEC,
                        "spawn_error": os.strerror(_errno.ENOEXEC),
                    },
                    {
                        "timed_out": False,
                        "returncode": 1,
                        "duration_ms": 1,
                        "cleanup_confirmed": True,
                    },
                ],
            ),
            (
                "noexec_temp_dir_probe_eacces",
                [
                    {
                        "timed_out": False,
                        "returncode": -1,
                        "duration_ms": 1,
                        "cleanup_confirmed": True,
                        "spawn_errno": _errno.EACCES,
                        "spawn_error": os.strerror(_errno.EACCES),
                    },
                    ok_python_ctrl,
                    {
                        "timed_out": False,
                        "returncode": -1,
                        "duration_ms": 1,
                        "cleanup_confirmed": True,
                        "spawn_errno": _errno.EACCES,
                        "spawn_error": os.strerror(_errno.EACCES),
                    },
                ],
            ),
            (
                "temp_dir_probe_nonzero_exit",
                [
                    {
                        "timed_out": False,
                        "returncode": -1,
                        "duration_ms": 1,
                        "cleanup_confirmed": True,
                        "spawn_errno": _errno.EACCES,
                        "spawn_error": os.strerror(_errno.EACCES),
                    },
                    ok_python_ctrl,
                    {
                        "timed_out": False,
                        "returncode": 1,
                        "duration_ms": 1,
                        "cleanup_confirmed": True,
                    },
                ],
            ),
        ):
            with self.subTest(control_failure=ctrl_label):
                with mock.patch.object(
                    self.grader,
                    "_run_supervisor_process",
                    side_effect=side_effects,
                ):
                    with self.assertRaises(self.grader.GraderError) as cm_ctrl:
                        self.grader.grade_worktree_copy(
                            repo_source=repo,
                            base_commit=base_commit,
                            worktree_dir=sub,
                            test_command=["./run.sh"],
                            timeout_secs=10.0,
                        )
                    self.assertNotIsInstance(cm_ctrl.exception, self.grader.GraderCleanupError)

        # 5b) GraderCleanupError raised during EITHER control step MUST propagate unchanged
        #     (never swallowed into plain GraderError) so runners halt subsequent arms!
        for cleanup_stage, side_effects in (
            (
                "python_control_cleanup_error",
                [
                    {
                        "timed_out": False,
                        "returncode": -1,
                        "duration_ms": 1,
                        "cleanup_confirmed": True,
                        "spawn_errno": _errno.ENOEXEC,
                        "spawn_error": os.strerror(_errno.ENOEXEC),
                    },
                    self.grader.GraderCleanupError("python control ECHILD unconfirmed"),
                ],
            ),
            (
                "temp_probe_cleanup_error",
                [
                    {
                        "timed_out": False,
                        "returncode": -1,
                        "duration_ms": 1,
                        "cleanup_confirmed": True,
                        "spawn_errno": _errno.ENOEXEC,
                        "spawn_error": os.strerror(_errno.ENOEXEC),
                    },
                    ok_python_ctrl,
                    self.grader.GraderCleanupError("temp exec probe ECHILD unconfirmed"),
                ],
            ),
        ):
            with self.subTest(control_cleanup_error=cleanup_stage):
                with mock.patch.object(
                    self.grader,
                    "_run_supervisor_process",
                    side_effect=side_effects,
                ):
                    with self.assertRaises(self.grader.GraderCleanupError):
                        self.grader.grade_worktree_copy(
                            repo_source=repo,
                            base_commit=base_commit,
                            worktree_dir=sub,
                            test_command=["./run.sh"],
                            timeout_secs=10.0,
                        )

        # 6) Reading the in-tree regular command file raises EIO (even on a later chunk of a >1 MiB file) -> GraderError!
        big_run = sub / "big_run.sh"
        big_run.write_bytes(b"#!/bin/sh\n" + (b"#" * (1024 * 1024 + 64)) + b"\nexit 0\n")
        os.chmod(big_run, 0o755)

        for read_case, target_cmd, fail_on_chunk in (
            ("eio_first_chunk", ["./run.sh"], 1),
            ("eio_second_chunk", ["./big_run.sh"], 2),
        ):
            with self.subTest(read_eio_case=read_case):
                eio_sup_calls = 0

                def _eio_sup_only_first(**kwargs: Any) -> dict[str, Any]:
                    nonlocal eio_sup_calls
                    eio_sup_calls += 1
                    if eio_sup_calls == 1:
                        return {
                            "timed_out": False,
                            "returncode": -1,
                            "duration_ms": 1,
                            "cleanup_confirmed": True,
                            "spawn_errno": _errno.EIO,
                            "spawn_error": os.strerror(_errno.EIO),
                        }
                    return orig_run_sup(**kwargs)

                orig_read = os.read
                target_reads = 0
                probe_active = False

                def _wrap_verify_cmd(grade_dir_arg: Path, cmd0_arg: str) -> bool:
                    nonlocal probe_active
                    probe_active = True
                    try:
                        return orig_verify_cmd(grade_dir_arg, cmd0_arg)
                    finally:
                        probe_active = False

                def _flaky_read(fd: int, n: int) -> bytes:
                    nonlocal target_reads
                    if probe_active:
                        target_reads += 1
                        if target_reads == fail_on_chunk:
                            raise OSError(_errno.EIO, "simulated disk I/O error reading command")
                    return orig_read(fd, n)

                orig_verify_cmd = self.grader._verify_command_file_readable_no_eio
                with (
                    mock.patch.object(
                        self.grader, "_run_supervisor_process", side_effect=_eio_sup_only_first
                    ),
                    mock.patch.object(
                        self.grader,
                        "_verify_command_file_readable_no_eio",
                        side_effect=_wrap_verify_cmd,
                    ),
                    mock.patch.object(self.grader.os, "read", side_effect=_flaky_read),
                ):
                    with self.assertRaises(self.grader.GraderError) as cm_reio:
                        self.grader.grade_worktree_copy(
                            repo_source=repo,
                            base_commit=base_commit,
                            worktree_dir=sub,
                            test_command=target_cmd,
                            timeout_secs=10.0,
                        )
                    self.assertNotIsInstance(cm_reio.exception, self.grader.GraderCleanupError)

        # 7) All 5 host resource errnos + E2BIG + unknown 0 MUST ALWAYS raise GraderError
        #    (even when control probe and file read would succeed -- control probe must not even run!).
        for infra_err in (
            _errno.EAGAIN,
            _errno.ENOMEM,
            _errno.EMFILE,
            _errno.ENFILE,
            _errno.ENOSPC,
            _errno.E2BIG,
            0,
        ):
            with self.subTest(infra_errno=infra_err):
                fake_res = {
                    "timed_out": False,
                    "returncode": -1,
                    "duration_ms": 1,
                    "cleanup_confirmed": True,
                    "spawn_errno": infra_err,
                    "spawn_error": os.strerror(infra_err) if infra_err else "unknown spawn error",
                }
                ok_ctrl_res = {
                    "timed_out": False,
                    "returncode": 0,
                    "duration_ms": 1,
                    "cleanup_confirmed": True,
                }
                with mock.patch.object(
                    self.grader,
                    "_run_supervisor_process",
                    side_effect=[fake_res, ok_ctrl_res],
                ) as sup_mock:
                    with self.assertRaises(self.grader.GraderError) as cm_infra:
                        self.grader.grade_worktree_copy(
                            repo_source=repo,
                            base_commit=base_commit,
                            worktree_dir=sub,
                            test_command=["./run.sh"],
                            timeout_secs=10.0,
                        )
                    self.assertNotIsInstance(cm_infra.exception, self.grader.GraderCleanupError)
                    self.assertEqual(sup_mock.call_count, 1)

    def test_rmtree_iterative_40000_sibling_empty_dirs_lists_linear_count(self) -> None:
        """_rmtree_iterative lists each directory once (O(N), not O(N^2)) across 40,000 sibling empty dirs."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        wide_dir = root / "wide_40k"
        wide_dir.mkdir()
        dir_count = 40_000
        wide_fd = os.open(os.fsencode(str(wide_dir)), os.O_RDONLY | os.O_DIRECTORY)
        try:
            for i in range(dir_count):
                os.mkdir(f"d{i}", 0o755, dir_fd=wide_fd)
        finally:
            os.close(wide_fd)

        orig_listdir = os.listdir
        listdir_calls = 0
        total_entries_listed = 0

        def _counting_listdir(path: Any) -> list[Any]:
            nonlocal listdir_calls, total_entries_listed
            listdir_calls += 1
            res = orig_listdir(path)
            total_entries_listed += len(res)
            return res

        with mock.patch.object(self.grader.os, "listdir", side_effect=_counting_listdir):
            self.grader._rmtree_iterative(wide_dir)

        self.assertFalse(wide_dir.exists())
        # Root + 40,000 empty children = exactly 40,001 listdir calls and 40,000 returned entries (strictly O(N)).
        self.assertEqual(listdir_calls, dir_count + 1)
        self.assertEqual(total_entries_listed, dir_count)

    def test_nested_dot_git_copied_and_ancestor_branch_depth_cap_enforced(self) -> None:
        """Nested .git inside a subdirectory IS copied (only root .git is skipped), and max_copy_depth is enforced on the ancestors_to_p branch."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_base_repo(root, "repo_nested_git_and_anc_depth")

        # 1) Nested sub/.git/marker.txt MUST be copied while root .git/poison.txt is still ignored.
        sub_nested = root / "sub_nested_git"
        (sub_nested / ".git").mkdir(parents=True)
        (sub_nested / ".git" / "poison.txt").write_text("root-poison\n", encoding="utf-8")
        (sub_nested / "pkg" / ".git").mkdir(parents=True)
        (sub_nested / "pkg" / ".git" / "marker.txt").write_text("nested-ok\n", encoding="utf-8")

        hidden_git = root / "test_check_nested_git.py"
        hidden_git.write_text(
            "import pathlib, sys\n"
            "assert not pathlib.Path('.git/poison.txt').exists(), 'root .git leaked'\n"
            "p = pathlib.Path('pkg/.git/marker.txt')\n"
            "assert p.is_file() and p.read_text(encoding='utf-8') == 'nested-ok\\n', 'nested .git missing'\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        out_git = self.grader.grade_worktree_copy(
            repo_source=repo,
            base_commit=base_commit,
            worktree_dir=sub_nested,
            hidden_test_file=hidden_git,
            test_command=[sys.executable, "test_check_nested_git.py"],
            timeout_secs=10.0,
        )
        self.assertTrue(out_git.passed)

        # 2) Depth cap on ancestors_to_p branch:
        #    hidden_tests_dir has a/b/c/test_anc.py -> protected_dirs={a/b/c}, ancestors_to_p={a, a/b}.
        #    Submission has ONLY a/b (both in ancestors_to_p, depth 2).
        #    With max_copy_depth=1 -> MUST reject with submission_too_large (test never runs);
        #    with max_copy_depth=2 -> MUST pass!
        hidden_dir = root / "hidden_anc_depth"
        (hidden_dir / "a" / "b" / "c").mkdir(parents=True)
        marker = root / "anc_depth_ran.txt"
        (hidden_dir / "a" / "b" / "c" / "test_anc.py").write_text(
            f"import pathlib, sys; pathlib.Path({str(marker)!r}).write_text('ran'); sys.exit(0)\n",
            encoding="utf-8",
        )

        sub_anc = root / "sub_anc_only"
        (sub_anc / "a" / "b").mkdir(parents=True)

        out_reject = self.grader.grade_worktree_copy(
            repo_source=repo,
            base_commit=base_commit,
            worktree_dir=sub_anc,
            hidden_tests_dir=hidden_dir,
            test_command=[sys.executable, "a/b/c/test_anc.py"],
            timeout_secs=10.0,
            max_copy_depth=1,
        )
        self.assertFalse(out_reject.passed)
        self.assertEqual(out_reject.returncode, -1)
        self.assertEqual(out_reject.rejected_reason, "submission_too_large")
        self.assertFalse(marker.exists())

        out_allow = self.grader.grade_worktree_copy(
            repo_source=repo,
            base_commit=base_commit,
            worktree_dir=sub_anc,
            hidden_tests_dir=hidden_dir,
            test_command=[sys.executable, "a/b/c/test_anc.py"],
            timeout_secs=10.0,
            max_copy_depth=2,
        )
        self.assertTrue(out_allow.passed)
        self.assertTrue(marker.exists())

    def test_temp_dir_root_0400_and_0500_subdir_removed_cleanly(self) -> None:
        """_rmtree_iterative removes a grading temp dir whose root itself is chmod 0400 and contains 0500 subdirs."""
        if os.geteuid() == 0:
            self.skipTest("requires non-root execution (euid == 0 bypasses 0400/0500 directory permissions)")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_base_repo(root, "repo_root_0400")

        # 1) Direct _rmtree_iterative on a 0400 root containing files and a 0500 subdir.
        direct_root = root / "direct_0400_root"
        sub_0500 = direct_root / "sub_0500"
        sub_0500.mkdir(parents=True)
        (sub_0500 / "inner.txt").write_text("inner\n", encoding="utf-8")
        (direct_root / "top.txt").write_text("top\n", encoding="utf-8")
        os.chmod(sub_0500, 0o500)
        os.chmod(direct_root, 0o400)

        def _restore_direct() -> None:
            for d in (direct_root, sub_0500):
                if d.exists():
                    try:
                        os.chmod(d, 0o700)
                    except OSError:
                        pass

        self.addCleanup(_restore_direct)
        self.grader._rmtree_iterative(direct_root)
        self.assertFalse(direct_root.exists())

        # 2) End-to-end grade_worktree_copy where test leaves a 0500 subdir AND chmods tmp_root (..) to 0400!
        hidden = root / "test_chmod_root_0400.py"
        hidden.write_text(
            "import os, pathlib, sys\n"
            "d5 = pathlib.Path('leftover_0500') / 'nested_0500'\n"
            "d5.mkdir(parents=True)\n"
            "(d5 / 'f.txt').write_text('x')\n"
            "os.chmod(d5, 0o500)\n"
            "os.chmod(d5.parent, 0o500)\n"
            "os.chmod('..', 0o400)\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        created_roots: list[Path] = []
        orig_mkdtemp = self.grader.tempfile.mkdtemp

        def _track_mkdtemp(*args: Any, **kwargs: Any) -> str:
            p = orig_mkdtemp(*args, **kwargs)
            created_roots.append(Path(p))
            return p

        def _restore_created() -> None:
            for p in created_roots:
                if p.exists():
                    try:
                        os.chmod(p, 0o700)
                    except OSError:
                        pass
                    self.grader._rmtree_iterative(p)

        self.addCleanup(_restore_created)

        with mock.patch.object(self.grader.tempfile, "mkdtemp", side_effect=_track_mkdtemp):
            res = self.grader.grade_worktree_copy(
                repo_source=repo,
                base_commit=base_commit,
                worktree_dir=repo,
                hidden_test_file=hidden,
                test_command=[sys.executable, "test_chmod_root_0400.py"],
                timeout_secs=10.0,
            )
        self.assertTrue(res.passed)
        self.assertEqual(len(created_roots), 1)
        self.assertFalse(created_roots[0].exists(), "0400 grading temp dir root remained on disk!")

    def test_deep_empty_directory_exceeding_default_max_copy_depth_rejected_and_cleaned(
        self,
    ) -> None:
        """Empty directory deeper than DEFAULT_MAX_COPY_DEPTH (1,000) returns submission_too_large and cleans up temp dir."""
        self.assertEqual(self.grader.DEFAULT_MAX_COPY_DEPTH, 1_000)

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo, base_commit = _make_base_repo(root, "repo_depth_cap")

        # 1) 1,005-level empty directory with default max_copy_depth -> submission_too_large, test never runs, temp dir removed!
        sub_deep = root / "sub_1005"
        sub_deep.mkdir()
        self.addCleanup(lambda: self.grader._rmtree_iterative(sub_deep))
        cur_fd = os.open(os.fsencode(str(sub_deep)), os.O_RDONLY | os.O_DIRECTORY)
        try:
            for _ in range(1_005):
                os.mkdir("d", 0o755, dir_fd=cur_fd)
                nxt = os.open("d", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = nxt
        finally:
            os.close(cur_fd)

        ran_marker = root / "depth_ran.txt"
        hidden = root / "test_depth_mark.py"
        hidden.write_text(
            f"import pathlib, sys; pathlib.Path({str(ran_marker)!r}).write_text('ran'); sys.exit(0)\n",
            encoding="utf-8",
        )
        custom_tmp = root / "custom-tmp-depth"
        custom_tmp.mkdir()
        with mock.patch.object(tempfile, "tempdir", str(custom_tmp)):
            out = self.grader.grade_worktree_copy(
                repo_source=repo,
                base_commit=base_commit,
                worktree_dir=sub_deep,
                hidden_test_file=hidden,
                test_command=[sys.executable, "test_depth_mark.py"],
                timeout_secs=10.0,
            )
        self.assertFalse(out.passed)
        self.assertEqual(out.returncode, -1)
        self.assertEqual(out.rejected_reason, "submission_too_large")
        self.assertFalse(ran_marker.exists())
        self.assertEqual(list(custom_tmp.iterdir()), [], "grader temp dir remained after depth-cap rejection!")

        # 2) Exact boundary check: depth == max_copy_depth passes (including leaf file inside), depth == max_copy_depth + 1 rejects.
        sub_exact = root / "sub_exact_10"
        sub_exact.mkdir()
        p = sub_exact
        for _ in range(10):
            p = p / "d"
            p.mkdir()
        (p / "leaf.txt").write_text("ok\n", encoding="utf-8")

        out_ok = self.grader.grade_worktree_copy(
            repo_source=repo,
            base_commit=base_commit,
            worktree_dir=sub_exact,
            test_command=[sys.executable, "-c", "import sys; sys.exit(0)"],
            timeout_secs=10.0,
            max_copy_depth=10,
        )
        self.assertTrue(out_ok.passed)
        self.assertEqual(out_ok.rejected_reason, "")

        (p / "d").mkdir()  # depth 11 > 10
        out_over = self.grader.grade_worktree_copy(
            repo_source=repo,
            base_commit=base_commit,
            worktree_dir=sub_exact,
            test_command=[sys.executable, "-c", "import sys; sys.exit(0)"],
            timeout_secs=10.0,
            max_copy_depth=10,
        )
        self.assertFalse(out_over.passed)
        self.assertEqual(out_over.rejected_reason, "submission_too_large")

        # 3) Invalid max_copy_depth values raise ValueError.
        for bad_depth in (0, -5, True, False):
            with self.subTest(bad_depth=bad_depth):
                with self.assertRaises(ValueError):
                    self.grader.grade_worktree_copy(
                        repo_source=repo,
                        base_commit=base_commit,
                        worktree_dir=repo,
                        test_command=[sys.executable, "-c", "pass"],
                        timeout_secs=10.0,
                        max_copy_depth=bad_depth,
                    )


if __name__ == "__main__":
    unittest.main()
