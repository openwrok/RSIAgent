"""Tests for eval/runner/grader.py and eval/runner/verify_pool.py.

Consumes docs/phase2/norms/n9-evidence-interfaces/vectors/answer-compare.json
and vectors/pool-verify.json, and exercises 6-grading pool verification on
synthetic local git repository fixture tasks (passing, failing-without-solution
violation, flaky-with-solution, author==reviewer rejection, and grader timeout).

Covers plan2:D-43, plan2:D-44, plan2:D-80, plan2:D-97, plan2:AM-44, and
plan2:LC-02a.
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

    # Build three sequential unified diffs:
    # s1: VALUE = 0 -> 1
    # s2: VALUE = 1 -> 2 (requires s1 already applied!)
    # s3: VALUE = 2 -> 3 (requires s1 + s2 already applied!)
    patches: dict[str, bytes] = {}
    prev_text = "VALUE = 0\n"
    for sid, next_val in (("s1", 1), ("s2", 2), ("s3", 3)):
        next_text = f"VALUE = {next_val}\n"
        (repo / "calc.py").write_text(next_text, encoding="utf-8")
        diff = _git(repo, "diff") + "\n"
        patches[sid] = diff.encode("utf-8")
        _git(repo, "add", "calc.py")
        _git(repo, "commit", "-m", f"apply {sid}")
        prev_text = next_text
    # Reset repo back to base_commit on main so checkout starts clean.
    _git(repo, "checkout", "--detach", base_commit)

    tasks_dir = root / "tasks"
    grader_dir = root / "grader"
    cid = "syn-c1"
    flaky_counter = root / "flaky_count.txt"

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

        # Reject contradictory qualified flag.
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

    def test_passes_without_solution_fails_nonzero_writes_verify_and_no_pool_file(
        self,
    ) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        fx = _build_fixture_cluster(Path(tmp.name), subtask2_passes_without_solution=True)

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
        self.assertNotEqual(code, 0)
        verify_file = fx["out_dir"] / "syn-dev-pool.verify.json"
        pool_file = fx["out_dir"] / "syn-dev-pool.json"
        self.assertTrue(verify_file.is_file())
        self.assertFalse(pool_file.exists())

        report = json.loads(verify_file.read_text(encoding="utf-8"))
        self.assertEqual(self.vp.validate_verify_report(report), [])
        self.assertFalse(report["qualified"])
        self.assertEqual(report["tasks"][1]["without_solution"], [True, True, True])
        self.assertFalse(report["tasks"][1]["qualified"])

    def test_flaky_with_solution_fails_nonzero_and_writes_no_pool_file(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        fx = _build_fixture_cluster(Path(tmp.name), subtask3_flaky_with_solution=True)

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
        self.assertNotEqual(code, 0)
        self.assertTrue((fx["out_dir"] / "syn-dev-pool.verify.json").is_file())
        self.assertFalse((fx["out_dir"] / "syn-dev-pool.json").exists())
        report = json.loads((fx["out_dir"] / "syn-dev-pool.verify.json").read_text(encoding="utf-8"))
        self.assertEqual(report["tasks"][2]["with_solution"], [True, False, True])
        self.assertFalse(report["tasks"][2]["qualified"])

    def test_author_equals_reviewer_refused_unless_self_review_declared(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        fx = _build_fixture_cluster(Path(tmp.name), same_author_and_reviewer=True)

        code_refused = self.vp.main(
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
        self.assertNotEqual(code_refused, 0)
        self.assertFalse((fx["out_dir"] / "syn-dev-pool.json").exists())

        # With explicit --self-review (plan2:D-43), verification succeeds.
        code_ok = self.vp.main(
            [
                "--manifest",
                str(fx["manifest_path"]),
                "--tasks-dir",
                str(fx["tasks_dir"]),
                "--grader-dir",
                str(fx["grader_dir"]),
                "--out-dir",
                str(fx["out_dir"]),
                "--self-review",
            ]
        )
        self.assertEqual(code_ok, 0)
        self.assertTrue((fx["out_dir"] / "syn-dev-pool.json").is_file())

    def test_grader_timeout_raises_grader_timeout_error_and_does_not_mutate_worktree(
        self,
    ) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        work = Path(tmp.name) / "worktree"
        work.mkdir()
        (work / "orig.txt").write_text("clean\n", encoding="utf-8")
        hidden = Path(tmp.name) / "hidden_test.py"
        hidden.write_text(
            "import pathlib, time\n"
            "pathlib.Path('orig.txt').write_text('mutated')\n"
            "time.sleep(5)\n",
            encoding="utf-8",
        )
        with self.assertRaises(self.grader.GraderTimeoutError):
            self.grader.grade_worktree_copy(
                worktree_dir=work,
                hidden_test_file=hidden,
                test_command=f"{sys.executable} hidden_test.py",
                timeout_secs=1,
            )
        # Original worktree was never mutated by the grader!
        self.assertEqual((work / "orig.txt").read_text(encoding="utf-8"), "clean\n")
        self.assertFalse((work / "hidden_test.py").exists())

    def test_grader_does_not_follow_hostile_worktree_symlinks_when_overlaying_hidden_tests(
        self,
    ) -> None:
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
        # Hostile symlinks planted inside worktree targeting host files/dirs!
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
        # Outside files MUST remain completely untouched!
        self.assertEqual(outside_file.read_text(encoding="utf-8"), "DO_NOT_OVERWRITE\n")
        self.assertEqual(outside_dir_file.read_text(encoding="utf-8"), "INTACT\n")

    def test_answer_task_meta_validation_and_invalid_grader_timeouts(self) -> None:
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
        work = Path(tmp.name) / "work"
        work.mkdir()
        for bad_timeout in (True, False, 0, -1.0, float("nan"), float("inf")):
            with self.subTest(bad_timeout=bad_timeout):
                with self.assertRaises(ValueError):
                    self.grader.grade_worktree_copy(
                        worktree_dir=work,
                        test_command=[sys.executable, "-c", "pass"],
                        timeout_secs=bad_timeout,
                    )

    def test_verify_pool_refuses_existing_pool_traversal_duplicates_and_symlinks(self) -> None:
        # 1) Pre-existing pool file must be refused (immutable pool files; never leave stale file).
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        fx = _build_fixture_cluster(Path(tmp.name))
        fx["out_dir"].mkdir(parents=True)
        existing_pool = fx["out_dir"] / "syn-dev-pool.json"
        existing_pool.write_text('{"stale":true}\n', encoding="utf-8")
        with self.assertRaises(FileExistsError):
            self.vp.verify_pool(
                manifest_path=fx["manifest_path"],
                tasks_dir=fx["tasks_dir"],
                grader_dir=fx["grader_dir"],
                out_dir=fx["out_dir"],
            )
        self.assertEqual(existing_pool.read_text(encoding="utf-8"), '{"stale":true}\n')

        # 2) Path traversal in cluster_id or subtask_id refused.
        for bad_field, bad_val in (("cluster_id", "../escape"), ("subtasks", ["../s1", "s2", "s3"])):
            tmp_t = tempfile.TemporaryDirectory()
            self.addCleanup(tmp_t.cleanup)
            fx_t = _build_fixture_cluster(Path(tmp_t.name))
            man = json.loads(fx_t["manifest_path"].read_text(encoding="utf-8"))
            man["clusters"][0][bad_field] = bad_val
            fx_t["manifest_path"].write_text(json.dumps(man), encoding="utf-8")
            with self.subTest(bad_field=bad_field):
                with self.assertRaises(ValueError):
                    self.vp.verify_pool(
                        manifest_path=fx_t["manifest_path"],
                        tasks_dir=fx_t["tasks_dir"],
                        grader_dir=fx_t["grader_dir"],
                        out_dir=fx_t["out_dir"],
                    )

        # 3) Duplicate cluster_id and duplicate subtask_id refused.
        tmp_d = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_d.cleanup)
        fx_d = _build_fixture_cluster(Path(tmp_d.name))
        man_d = json.loads(fx_d["manifest_path"].read_text(encoding="utf-8"))
        man_d["clusters"].append(dict(man_d["clusters"][0]))
        fx_d["manifest_path"].write_text(json.dumps(man_d), encoding="utf-8")
        with self.assertRaises(ValueError):
            self.vp.verify_pool(
                manifest_path=fx_d["manifest_path"],
                tasks_dir=fx_d["tasks_dir"],
                grader_dir=fx_d["grader_dir"],
                out_dir=fx_d["out_dir"],
            )

        # 4) Symlink inside hidden_tests/ refused.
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
