"""Tests for eval/pools/pool_digest.py (plan2:D-80, plan2:P0-7).

All pools and tasks here are synthetic and built in a temporary directory.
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

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "eval" / "pools" / "pool_digest.py"
EMPTY = hashlib.sha256(b"").hexdigest()


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def jcs_sha(value: object) -> str:
    # Enough for ASCII strings, lists and objects.
    return sha(json.dumps(value, sort_keys=True, separators=(",", ":")))


class PoolDigestTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.tasks = self.root / "tasks"
        self.out = self.root / "pools"
        self.out.mkdir()
        self.pool = {
            "schema": "rsia.cluster_pool.v1",
            "pool_id": "pool-dev-t1",
            "kind": "dev",
            "clusters": [self.cluster("c-b"), self.cluster("c-a")],
        }

    def cluster(self, cid: str, task_schema: str = "rsia.cluster_task.v1") -> dict:
        repo, commit = "https://example.org/dev-r1.git", "1" * 40
        rows = []
        for order, sid in enumerate(["s3", "s1", "s2"], start=1):
            text = f"task {cid} {sid}\n"
            hidden = EMPTY if task_schema == "rsia.answer_task.v1" else sha(f"hidden {cid} {sid}")
            row = {
                "subtask_id": sid,
                "prompt_sha256": sha(text),
                "solution_sha256": sha(f"solution {cid} {sid}"),
                "hidden_tests_sha256": hidden,
            }
            rows.append(row)
            meta = {
                "schema": task_schema,
                "cluster_id": cid,
                "order": order,
                "repo_url": repo,
                "base_commit": commit,
                "author": "author-a",
                "reviewer": "reviewer-b",
                "author_minutes": 30,
                "review_minutes": 10,
                **row,
            }
            if task_schema == "rsia.answer_task.v1":
                meta["compare"] = "final_line_exact.v1"
            else:
                meta.update(test_command="python3 -m unittest", carryover_note="none")
            folder = self.tasks / cid / sid
            folder.mkdir(parents=True, exist_ok=True)
            (folder / "task.md").write_text(text)
            (folder / "meta.json").write_text(json.dumps(meta))
        return {
            "cluster_id": cid,
            "repo_url": repo,
            "base_commit": commit,
            "parent_template": "template-1",
            "source": "written",
            "exposure_status": "public_pretraining_unverified",
            "content_sha256": jcs_sha(rows),
            "dedup_group": "group-" + cid,
            "subtasks": ["s3", "s1", "s2"],
        }

    def run_tool(self, name: str | None = None, raw: str | None = None) -> subprocess.CompletedProcess:
        path = self.out / (name or self.pool["pool_id"] + ".json")
        path.write_text(json.dumps(self.pool) if raw is None else raw)
        return subprocess.run(
            [sys.executable, "-I", "-B", str(TOOL), "--pool", str(path),
             "--tasks", str(self.tasks), "--out", str(self.out)],
            capture_output=True, text=True, timeout=120,
        )

    @property
    def digest_file(self) -> Path:
        return self.out / "pool-dev-t1.digest.json"

    def edit_meta(self, **changes: object) -> None:
        path = self.tasks / "c-a" / "s1" / "meta.json"
        meta = json.loads(path.read_text())
        meta.update(changes)
        path.write_text(json.dumps({k: v for k, v in meta.items() if v is not None}))

    def refused(self, code: str, **kwargs: str) -> None:
        done = self.run_tool(**kwargs)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertTrue(done.stderr.startswith(code), done.stderr)
        self.assertNotIn("Traceback", done.stderr)
        self.assertFalse(self.digest_file.exists())

    def test_digest_file(self) -> None:
        done = self.run_tool()
        self.assertEqual(done.returncode, 0, done.stderr)
        doc = json.loads(self.digest_file.read_text())
        self.assertEqual(set(doc), {"schema", "pool_id", "pool_sha256", "tasks"})
        self.assertEqual(doc["schema"], "rsia.cluster_pool_digest.v1")
        self.assertEqual(doc["pool_sha256"], jcs_sha(["c-a", "c-b"]))
        self.assertEqual(
            [(t["cluster_id"], t["subtask_id"]) for t in doc["tasks"]],
            [(c, s) for c in ("c-b", "c-a") for s in ("s3", "s1", "s2")],
        )
        for task in doc["tasks"]:
            self.assertEqual(
                set(task),
                {"cluster_id", "subtask_id", "prompt_sha256", "solution_sha256", "hidden_tests_sha256"},
            )
        # Only digests are public: nothing else of the pool or the tasks.
        for private in ("example.org", "author-a", "template-1", "unittest", "task c-a"):
            self.assertNotIn(private, self.digest_file.read_text())

    def test_pool_digest_is_the_sampler_rule(self) -> None:
        spec = importlib.util.spec_from_file_location("sampler", ROOT / "scripts" / "sampler_sha256_rank.py")
        sampler = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = sampler
        self.addCleanup(sys.modules.pop, spec.name)
        spec.loader.exec_module(sampler)
        self.assertEqual(self.run_tool().returncode, 0)
        doc = json.loads(self.digest_file.read_text())
        self.assertEqual(doc["pool_sha256"], sampler.pool_digest(["c-b", "c-a"]))

    def test_published_digest_is_never_rewritten(self) -> None:
        self.assertEqual(self.run_tool().returncode, 0)
        first = self.digest_file.read_bytes()
        self.assertEqual(self.run_tool().returncode, 0)
        self.pool["clusters"].pop()
        done = self.run_tool()
        self.assertEqual(done.returncode, 1)
        self.assertTrue(done.stderr.startswith("digest_exists"), done.stderr)
        self.assertEqual(self.digest_file.read_bytes(), first)

    def test_answer_task_pool(self) -> None:
        self.pool["clusters"] = [self.cluster("c-q", "rsia.answer_task.v1")]
        self.assertEqual(self.run_tool().returncode, 0)

    def test_answer_tasks_are_checked_and_kept_apart(self) -> None:
        self.pool["clusters"] = [self.cluster("c-a", "rsia.answer_task.v1")]
        (self.tasks / "c-a" / "s1" / "task.md").write_text("changed\n")
        self.refused("prompt_mismatch")
        self.cluster("c-a", "rsia.answer_task.v1")
        self.edit_meta(extra="x")
        self.refused("task_keys")
        self.cluster("c-a", "rsia.answer_task.v1")
        self.edit_meta(hidden_tests_sha256=sha("x"))
        self.refused("hidden_tests_not_empty")
        self.pool["clusters"] = [self.cluster("c-b"), self.cluster("c-q", "rsia.answer_task.v1")]
        self.refused("mixed_task_schemas")

    def test_cluster_task_metadata_is_closed(self) -> None:
        self.edit_meta(extra="x")
        self.refused("task_keys")

    def test_prompt_digest_is_recomputed_for_every_task(self) -> None:
        (self.tasks / "c-a" / "s1" / "task.md").write_text("changed\n")
        self.refused("prompt_mismatch")

    def test_each_run_says_which_digests_it_did_not_verify(self) -> None:
        for _ in range(2):  # written, then already identical
            done = self.run_tool()
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("prompt_sha256 recomputed from task.md", done.stderr)
            self.assertIn("solution_sha256 and hidden_tests_sha256 copied from meta.json, not verified", done.stderr)

    def test_task_that_disagrees_with_the_pool_is_refused(self) -> None:
        cases = [
            ({"cluster_id": "c-b"}, "task_mismatch"),
            ({"subtask_id": "s2"}, "task_mismatch"),
            ({"order": 3}, "task_mismatch"),
            ({"order": True}, "task_mismatch"),
            ({"repo_url": "https://example.org/other.git"}, "task_mismatch"),
            ({"base_commit": "2" * 40}, "task_mismatch"),
            ({"schema": "rsia.other.v1"}, "task_schema"),
            ({"reviewer": None}, "task_keys"),
            ({"solution_sha256": "AB" * 32}, "task_hash"),
            ({"solution_sha256": sha("another")}, "content_mismatch"),
        ]
        for changes, code in cases:
            with self.subTest(changes=changes):
                self.cluster("c-a")
                self.edit_meta(**changes)
                self.refused(code)

    def test_missing_or_linked_task_files_are_refused(self) -> None:
        for name in ("meta.json", "task.md"):
            with self.subTest(missing=name):
                self.cluster("c-a")
                (self.tasks / "c-a" / "s1" / name).unlink()
                self.refused("task_unreadable")
        self.cluster("c-a")
        folder = self.tasks / "c-a" / "s1"
        folder.rename(self.root / "elsewhere")
        os.symlink(self.root / "elsewhere", folder)
        self.refused("task_unreadable")

    def test_bad_pool_files_are_refused(self) -> None:
        self.refused("invalid_pool", raw="{}")
        self.refused("invalid_pool", raw=json.dumps({**self.pool, "seed": "1"}))
        self.refused("pool_file_name", name="other.json")
        self.pool["clusters"][0]["content_sha256"] = sha("wrong")
        self.refused("content_mismatch")

    def test_ids_that_are_not_one_path_component_are_refused(self) -> None:
        for field, value in (("cluster_id", ".."), ("cluster_id", "a/b"), ("subtasks", ["..", "s1", "s2"])):
            with self.subTest(value=value):
                self.pool["clusters"] = [self.cluster("c-a")]
                self.pool["clusters"][0][field] = value
                self.refused("unsafe_id")

    def test_schemas_list_the_same_keys(self) -> None:
        def closed(node: dict) -> set:
            self.assertFalse(node["additionalProperties"])
            self.assertEqual(set(node["required"]), set(node["properties"]))
            return set(node["required"])

        folder = TOOL.parent / "schema"
        pool = json.loads((folder / "rsia.cluster_pool.v1.json").read_text())
        self.assertEqual(closed(pool), set(self.pool))
        self.assertEqual(closed(pool["properties"]["clusters"]["items"]), set(self.pool["clusters"][0]))
        digest = json.loads((folder / "rsia.cluster_pool_digest.v1.json").read_text())
        self.assertEqual(self.run_tool().returncode, 0)
        doc = json.loads(self.digest_file.read_text())
        self.assertEqual(closed(digest), set(doc))
        self.assertEqual(closed(digest["properties"]["tasks"]["items"]), set(doc["tasks"][0]))


if __name__ == "__main__":
    unittest.main()
