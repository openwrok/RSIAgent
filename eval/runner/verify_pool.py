#!/usr/bin/env python3
"""Verify candidate task clusters before producing a cluster pool file.

Runs 6 gradings per subtask in cumulative cluster order:
  - 3 gradings on `base_commit` + prior subtasks' standard solutions
    (expected: all fail -> [False, False, False]);
  - 3 gradings after applying this subtask's standard solution
    (expected: all pass -> [True, True, True]).

Always writes `eval/pools/<pool_id>.verify.json` (`rsia.cluster_pool_verify.v1`).
Produces `eval/pools/<pool_id>.json` (`rsia.cluster_pool.v1`) and exits 0 if
and only if every subtask is qualified; otherwise exits non-zero and does NOT
produce the pool file.

Python 3.12 standard library only. Covers plan2:D-43, plan2:D-80, plan2:AM-44,
and plan2:LC-02a.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any, Mapping, Sequence

VERIFY_SCHEMA = "rsia.cluster_pool_verify.v1"
POOL_SCHEMA = "rsia.cluster_pool.v1"
CLUSTER_TASK_SCHEMA = "rsia.cluster_task.v1"
GRADINGS_PER_STATE = 3
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_HEX40_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_VERIFY_TOP_KEYS = frozenset({"schema", "pool_id", "qualified", "tasks"})
_VERIFY_TASK_KEYS = frozenset(
    {
        "cluster_id",
        "subtask_id",
        "prompt_sha256",
        "solution_sha256",
        "hidden_tests_sha256",
        "without_solution",
        "with_solution",
        "qualified",
    }
)


def _load_grader() -> Any:
    path = Path(__file__).resolve().parent / "grader.py"
    spec = importlib.util.spec_from_file_location("rsia_runner_grader", path)
    assert spec is not None and spec.loader is not None
    module = sys.modules.get("rsia_runner_grader")
    if module is not None:
        return module
    module = importlib.util.module_from_spec(spec)
    previous, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules["rsia_runner_grader"] = module
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


grader = _load_grader()


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _loads_strict(raw: bytes) -> Any:
    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_unique_pairs,
        parse_constant=lambda tok: (_ for _ in ()).throw(ValueError(f"bad JSON constant: {tok}")),
    )


def _jcs_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def validate_verify_report(doc: Any) -> list[str]:
    """Validate a rsia.cluster_pool_verify.v1 report against cluster-pool-verify.schema.json."""
    if not isinstance(doc, Mapping):
        return ["report must be a JSON object"]
    defects: list[str] = []
    if set(doc) != _VERIFY_TOP_KEYS:
        return [f"top-level keys must be exactly {sorted(_VERIFY_TOP_KEYS)}"]
    if doc["schema"] != VERIFY_SCHEMA:
        defects.append(f"schema must be {VERIFY_SCHEMA!r}")
    if type(doc["pool_id"]) is not str or not doc["pool_id"]:
        defects.append("pool_id must be a non-empty string")
    if type(doc["qualified"]) is not bool:
        defects.append("qualified must be a boolean")
    tasks = doc["tasks"]
    if not isinstance(tasks, list) or not tasks:
        defects.append("tasks must be a non-empty array")
        return defects

    all_qualified = True
    for idx, task in enumerate(tasks):
        where = f"tasks[{idx}]"
        if not isinstance(task, Mapping) or set(task) != _VERIFY_TASK_KEYS:
            defects.append(f"{where}: keys must be exactly {sorted(_VERIFY_TASK_KEYS)}")
            all_qualified = False
            continue
        for key in ("cluster_id", "subtask_id"):
            if type(task[key]) is not str or not task[key]:
                defects.append(f"{where}.{key}: must be non-empty string")
        for key in ("prompt_sha256", "solution_sha256", "hidden_tests_sha256"):
            if type(task[key]) is not str or _HEX64_RE.fullmatch(task[key]) is None:
                defects.append(f"{where}.{key}: must be 64-char lowercase hex")
        wo = task["without_solution"]
        wi = task["with_solution"]
        if not (isinstance(wo, list) and len(wo) == 3 and all(type(x) is bool for x in wo)):
            defects.append(f"{where}.without_solution: must be 3 booleans")
            all_qualified = False
            continue
        if not (isinstance(wi, list) and len(wi) == 3 and all(type(x) is bool for x in wi)):
            defects.append(f"{where}.with_solution: must be 3 booleans")
            all_qualified = False
            continue
        if type(task["qualified"]) is not bool:
            defects.append(f"{where}.qualified: must be boolean")
            all_qualified = False
            continue
        expected_q = (wo == [False, False, False]) and (wi == [True, True, True])
        if task["qualified"] != expected_q:
            defects.append(
                f"{where}.qualified is {task['qualified']} but expected {expected_q}"
            )
        all_qualified = all_qualified and expected_q

    if type(doc["qualified"]) is bool and doc["qualified"] != all_qualified:
        defects.append(f"qualified is {doc['qualified']} but expected {all_qualified}")
    return defects


def _safe_git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_TERMINAL_PROMPT="0",
        GIT_ALLOW_PROTOCOL="file",
        GIT_NO_LAZY_FETCH="1",
    )
    return env


def _checkout_repo(repo_source: str, base_commit: str, dest: Path) -> None:
    if _HEX40_RE.fullmatch(base_commit) is None:
        raise ValueError(f"invalid base_commit: {base_commit!r}")
    env = _safe_git_env()
    r1 = subprocess.run(
        [
            "git",
            "-c",
            "core.hooksPath=" + os.devnull,
            "clone",
            "--no-checkout",
            "--no-hardlinks",
            repo_source,
            str(dest),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    if r1.returncode != 0:
        raise RuntimeError(f"git clone failed for {repo_source}: {r1.stderr.strip()}")
    r2 = subprocess.run(
        ["git", "-C", str(dest), "-c", "core.hooksPath=" + os.devnull, "checkout", "--detach", base_commit],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    if r2.returncode != 0:
        raise RuntimeError(f"git checkout {base_commit} failed: {r2.stderr.strip()}")


def _apply_solution_patch(worktree: Path, patch_path: Path) -> None:
    res = subprocess.run(
        ["git", "-C", str(worktree), "apply", "--whitespace=nowarn", str(patch_path)],
        env=_safe_git_env(),
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    if res.returncode != 0:
        raise RuntimeError(f"git apply failed for {patch_path}: {res.stderr.strip()}")


def _resolve_hidden_test_input(task_grader_dir: Path) -> tuple[Path | None, Path | None, str]:
    single = task_grader_dir / "hidden_test.py"
    subdir = task_grader_dir / "hidden_tests"
    if single.is_symlink():
        raise ValueError(f"symlink forbidden for hidden_test.py: {single}")
    if single.is_file():
        return single, None, hashlib.sha256(single.read_bytes()).hexdigest()
    if subdir.is_symlink():
        raise ValueError(f"symlink forbidden for hidden_tests/: {subdir}")
    if subdir.is_dir():
        all_entries = sorted(subdir.rglob("*"))
        for entry in all_entries:
            if entry.is_symlink():
                raise ValueError(f"symlink forbidden inside hidden_tests/: {entry}")
        files = [p for p in all_entries if p.is_file()]
        if not files:
            raise ValueError(f"hidden_tests/ directory is empty: {subdir}")
        entries = []
        for path in files:
            rel = path.relative_to(subdir).as_posix()
            entries.append({"path": rel, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
        return None, subdir, _jcs_sha256(entries)
    raise ValueError(f"no hidden_test.py or hidden_tests/ found in {task_grader_dir}")


def _validate_safe_segment(value: Any, label: str) -> str:
    if (
        type(value) is not str
        or not value
        or "/" in value
        or "\\" in value
        or "\x00" in value
        or value in (".", "..")
        or ".." in value
    ):
        raise ValueError(f"invalid {label}: {value!r}")
    return value


def verify_pool(
    *,
    manifest_path: Path,
    tasks_dir: Path,
    grader_dir: Path,
    out_dir: Path,
    timeout_secs: float = 600.0,
    allow_self_review: bool = False,
) -> tuple[dict[str, Any], bool]:
    """Run 6-grading verification for every task in manifest_path and write outputs."""
    manifest = _loads_strict(manifest_path.read_bytes())
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be a JSON object")
    pool_id = manifest.get("pool_id")
    kind = manifest.get("kind")
    clusters = manifest.get("clusters")
    if type(pool_id) is not str or not pool_id or "/" in pool_id or ".." in pool_id:
        raise ValueError(f"invalid pool_id: {pool_id!r}")
    if kind not in ("dev", "holdout"):
        raise ValueError(f"invalid pool kind: {kind!r}")
    if not isinstance(clusters, list) or not clusters:
        raise ValueError("clusters must be a non-empty list")

    pool_path = out_dir / f"{pool_id}.json"
    if pool_path.exists() or pool_path.is_symlink():
        raise FileExistsError(f"pool file already exists and cannot be overwritten: {pool_path}")

    task_reports: list[dict[str, Any]] = []
    reviewer_defect = False
    seen_clusters: set[str] = set()

    with tempfile.TemporaryDirectory(prefix="rsia-verify-pool-") as tmp_root:
        tmp_path = Path(tmp_root)
        for c_idx, cluster in enumerate(clusters):
            if not isinstance(cluster, Mapping):
                raise ValueError(f"clusters[{c_idx}] must be a JSON object")
            cid = _validate_safe_segment(cluster.get("cluster_id"), "cluster_id")
            if cid in seen_clusters:
                raise ValueError(f"duplicate cluster_id in manifest: {cid!r}")
            seen_clusters.add(cid)
            repo_url = cluster["repo_url"]
            base_commit = cluster["base_commit"]
            subtasks = cluster["subtasks"]
            if not isinstance(subtasks, list) or len(subtasks) != 3:
                raise ValueError(f"cluster {cid}: expected exactly 3 subtasks")
            seen_subtasks: set[str] = set()
            for raw_sid in subtasks:
                sid_checked = _validate_safe_segment(raw_sid, "subtask_id")
                if sid_checked in seen_subtasks:
                    raise ValueError(f"cluster {cid}: duplicate subtask_id {sid_checked!r}")
                seen_subtasks.add(sid_checked)

            worktree = tmp_path / f"cluster-{c_idx}"
            _checkout_repo(repo_url, base_commit, worktree)

            content_rows = []
            for order, sid in enumerate(subtasks, 1):
                tdir = tasks_dir / cid / sid
                gdir = grader_dir / cid / sid
                meta_path = tdir / "meta.json"
                task_md_path = tdir / "task.md"
                if meta_path.is_symlink() or not meta_path.is_file():
                    raise ValueError(f"{cid}/{sid}: meta.json missing or symlink")
                if task_md_path.is_symlink() or not task_md_path.is_file():
                    raise ValueError(f"{cid}/{sid}: task.md missing or symlink")
                meta = _loads_strict(meta_path.read_bytes())
                if meta.get("schema") != CLUSTER_TASK_SCHEMA:
                    raise ValueError(f"{cid}/{sid}: expected schema {CLUSTER_TASK_SCHEMA!r}")
                if (
                    meta.get("cluster_id") != cid
                    or meta.get("subtask_id") != sid
                    or meta.get("order") != order
                    or meta.get("repo_url") != repo_url
                    or meta.get("base_commit") != base_commit
                ):
                    raise ValueError(f"{cid}/{sid}: meta.json identity mismatch")

                author = meta.get("author")
                reviewer = meta.get("reviewer")
                if type(author) is not str or not author or type(reviewer) is not str or not reviewer:
                    raise ValueError(f"{cid}/{sid}: author and reviewer must be non-empty strings")
                for mkey in ("author_minutes", "review_minutes"):
                    mval = meta.get(mkey)
                    if type(mval) is not int or mval < 0:
                        raise ValueError(f"{cid}/{sid}: {mkey} must be a non-negative integer")
                if type(meta.get("carryover_note")) is not str or not meta["carryover_note"]:
                    raise ValueError(f"{cid}/{sid}: carryover_note must be a non-empty string")

                if not allow_self_review and author == reviewer:
                    reviewer_defect = True

                prompt_sha = hashlib.sha256(task_md_path.read_bytes()).hexdigest()
                if prompt_sha != meta["prompt_sha256"]:
                    raise ValueError(f"{cid}/{sid}: prompt_sha256 mismatch")

                solution_patch = gdir / "solution.patch"
                if solution_patch.is_symlink() or not solution_patch.is_file():
                    raise ValueError(f"{cid}/{sid}: missing solution.patch")
                solution_sha = hashlib.sha256(solution_patch.read_bytes()).hexdigest()
                if solution_sha != meta["solution_sha256"]:
                    raise ValueError(f"{cid}/{sid}: solution_sha256 mismatch")

                hidden_file, hidden_dir, hidden_sha = _resolve_hidden_test_input(gdir)
                if hidden_sha != meta["hidden_tests_sha256"]:
                    raise ValueError(f"{cid}/{sid}: hidden_tests_sha256 mismatch")

                test_command = meta["test_command"]
                content_rows.append(
                    {
                        "subtask_id": sid,
                        "prompt_sha256": prompt_sha,
                        "solution_sha256": solution_sha,
                        "hidden_tests_sha256": hidden_sha,
                    }
                )

                # 3 gradings WITHOUT this subtask's solution (base_commit + prior solutions).
                without_results: list[bool] = []
                for _ in range(GRADINGS_PER_STATE):
                    outcome = grader.grade_worktree_copy(
                        worktree_dir=worktree,
                        test_command=test_command,
                        timeout_secs=timeout_secs,
                        hidden_test_file=hidden_file,
                        hidden_tests_dir=hidden_dir,
                    )
                    without_results.append(outcome.passed)

                # Apply this subtask's standard solution to cumulative cluster state.
                _apply_solution_patch(worktree, solution_patch)

                # 3 gradings WITH this subtask's solution applied.
                with_results: list[bool] = []
                for _ in range(GRADINGS_PER_STATE):
                    outcome = grader.grade_worktree_copy(
                        worktree_dir=worktree,
                        test_command=test_command,
                        timeout_secs=timeout_secs,
                        hidden_test_file=hidden_file,
                        hidden_tests_dir=hidden_dir,
                    )
                    with_results.append(outcome.passed)

                qualified = (without_results == [False, False, False]) and (
                    with_results == [True, True, True]
                )
                task_reports.append(
                    {
                        "cluster_id": cid,
                        "subtask_id": sid,
                        "prompt_sha256": prompt_sha,
                        "solution_sha256": solution_sha,
                        "hidden_tests_sha256": hidden_sha,
                        "without_solution": without_results,
                        "with_solution": with_results,
                        "qualified": qualified,
                    }
                )

            if _jcs_sha256(content_rows) != cluster["content_sha256"]:
                raise ValueError(f"cluster {cid}: content_sha256 mismatch")

    all_tasks_ok = all(t["qualified"] for t in task_reports)
    report: dict[str, Any] = {
        "schema": VERIFY_SCHEMA,
        "pool_id": pool_id,
        "qualified": all_tasks_ok,
        "tasks": task_reports,
    }
    defects = validate_verify_report(report)
    if defects:
        raise RuntimeError(f"internal verify report defect: {defects}")

    out_dir.mkdir(parents=True, exist_ok=True)
    verify_path = out_dir / f"{pool_id}.verify.json"
    verify_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    can_publish = all_tasks_ok and not reviewer_defect
    if can_publish:
        pool_doc = {
            "schema": POOL_SCHEMA,
            "pool_id": pool_id,
            "kind": kind,
            "clusters": clusters,
        }
        pool_path = out_dir / f"{pool_id}.json"
        pool_path.write_text(
            json.dumps(pool_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    return report, can_publish


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify candidate task pool (6 gradings/task).")
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--tasks-dir", type=Path, required=True)
    parser.add_argument("--grader-dir", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--timeout-secs", type=float, default=600.0)
    parser.add_argument("--self-review", action="store_true")
    args = parser.parse_args(argv)
    try:
        _, published = verify_pool(
            manifest_path=args.manifest,
            tasks_dir=args.tasks_dir,
            grader_dir=args.grader_dir,
            out_dir=args.out_dir,
            timeout_secs=args.timeout_secs,
            allow_self_review=args.self_review,
        )
    except (OSError, ValueError, RuntimeError, grader.GraderError) as exc:
        print(f"verify_pool failed: {exc}", file=sys.stderr)
        return 1
    return 0 if published else 1


if __name__ == "__main__":
    raise SystemExit(main())
