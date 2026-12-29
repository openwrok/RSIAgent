#!/usr/bin/env python3
"""Verify candidate task clusters before producing a cluster pool file.

Supports both code-execution tasks (`rsia.cluster_task.v1`) and answer-compare
tasks (`rsia.answer_task.v1`), running 6 gradings per subtask:
  - 3 gradings without this subtask's solution (expected: [False, False, False]);
  - 3 gradings with this subtask's standard solution (expected: [True, True, True]).

Performs closed `rsia.cluster_pool.v1` schema validation BEFORE grading, rebuilds
the published pool file strictly from validated fields, and publishes outputs via
same-directory fsynced temp files plus atomic exclusive hardlink (never
overwriting existing files or symlinks and ensuring at most one concurrent
process wins).

Python 3.12 standard library only. Covers plan2:D-43, plan2:D-80, plan2:D-97,
plan2:AM-44, and plan2:LC-02a.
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
import urllib.parse
import uuid

VERIFY_SCHEMA = "rsia.cluster_pool_verify.v1"
POOL_SCHEMA = "rsia.cluster_pool.v1"
CLUSTER_TASK_SCHEMA = "rsia.cluster_task.v1"
ANSWER_TASK_SCHEMA = "rsia.answer_task.v1"
GRADINGS_PER_STATE = 3
MAX_ANSWER_PROMPT_BYTES = 16_384
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_HEX40_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_POOL_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_SCP_STYLE_RE = re.compile(r"\A[^/\s]+@[^/\s]+:")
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
_MANIFEST_ALLOWED_TOP_KEYS = frozenset({"schema", "pool_id", "kind", "clusters"})
_MANIFEST_REQUIRED_TOP_KEYS = frozenset({"pool_id", "kind", "clusters"})
_CLUSTER_EXACT_KEYS = frozenset(
    {
        "cluster_id",
        "repo_url",
        "base_commit",
        "parent_template",
        "source",
        "exposure_status",
        "content_sha256",
        "dedup_group",
        "subtasks",
    }
)
_CLUSTER_TASK_META_EXACT_KEYS = frozenset(
    {
        "schema",
        "cluster_id",
        "subtask_id",
        "order",
        "repo_url",
        "base_commit",
        "prompt_sha256",
        "solution_sha256",
        "hidden_tests_sha256",
        "test_command",
        "carryover_note",
        "author",
        "reviewer",
        "author_minutes",
        "review_minutes",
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


def _fsync_dir(dir_path: Path) -> None:
    fd = os.open(os.fsencode(str(dir_path)), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_exclusive_atomic(target: Path, data: bytes) -> None:
    """Write via same-dir fsynced temp file + atomic exclusive hardlink (refuses existing/symlink)."""
    if target.exists() or target.is_symlink():
        raise FileExistsError(f"output file already exists or is a symlink: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.parent / f".{target.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    fd = os.open(
        os.fsencode(str(tmp_path)),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )
    try:
        try:
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError(f"short write creating {tmp_path.name}")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.link(str(tmp_path), str(target))
        _fsync_dir(target.parent)
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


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
        GIT_ALLOW_PROTOCOL="file:https",
        GIT_NO_LAZY_FETCH="1",
    )
    return env


def validate_repo_url(repo_url: Any) -> str:
    """Allow ONLY https://, file://, or local filesystem paths; refuse ssh/git/ext/http/SCP, userinfo, query, fragment."""
    if type(repo_url) is not str or not repo_url or "\x00" in repo_url or any(c.isspace() for c in repo_url):
        raise ValueError(f"invalid repo_url: {repo_url!r}")
    if "::" in repo_url:
        raise ValueError(f"forbidden git remote helper protocol in repo_url: {repo_url!r}")
    if "://" in repo_url:
        parsed = urllib.parse.urlsplit(repo_url)
        scheme = parsed.scheme.lower()
        if scheme not in ("https", "file"):
            raise ValueError(
                f"unsupported repo_url protocol (only https and file allowed): {repo_url!r}"
            )
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise ValueError(f"repo_url must not contain userinfo: {repo_url!r}")
        if parsed.query or parsed.fragment or "?" in repo_url or "#" in repo_url:
            raise ValueError(f"repo_url must not contain query or fragment: {repo_url!r}")
        if scheme == "https" and not parsed.hostname:
            raise ValueError(f"https repo_url missing hostname: {repo_url!r}")
        return repo_url
    if _SCP_STYLE_RE.match(repo_url):
        raise ValueError(f"SCP/SSH repo_url forbidden: {repo_url!r}")
    return repo_url


def _checkout_repo(repo_source: str, base_commit: str, dest: Path) -> None:
    validate_repo_url(repo_source)
    if type(base_commit) is not str or _HEX40_RE.fullmatch(base_commit) is None:
        raise ValueError(f"invalid base_commit: {base_commit!r}")
    env = _safe_git_env()
    clone_src = repo_source if "://" in repo_source else Path(repo_source).resolve().as_uri()
    r1 = subprocess.run(
        [
            "git",
            "-c",
            "core.hooksPath=" + os.devnull,
            "-c",
            "core.fsmonitor=false",
            "-c",
            "credential.helper=",
            "clone",
            "--no-checkout",
            "--no-hardlinks",
            clone_src,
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
        [
            "git",
            "-C",
            str(dest),
            "-c",
            "core.hooksPath=" + os.devnull,
            "-c",
            "core.fsmonitor=false",
            "-c",
            "credential.helper=",
            "checkout",
            "--detach",
            base_commit,
        ],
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
        [
            "git",
            "-C",
            str(worktree),
            "-c",
            "core.hooksPath=" + os.devnull,
            "-c",
            "core.fsmonitor=false",
            "apply",
            "--whitespace=nowarn",
            str(patch_path),
        ],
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
    has_single = single.exists() or single.is_symlink()
    has_subdir = subdir.exists() or subdir.is_symlink()
    if has_single and has_subdir:
        raise ValueError(
            f"hidden_test.py and hidden_tests/ cannot both exist in {task_grader_dir}"
        )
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


def _validate_pool_id(value: Any) -> str:
    if (
        type(value) is not str
        or _POOL_ID_RE.fullmatch(value) is None
        or ".." in value
        or value.endswith(".verify")
        or value.endswith(".digest")
    ):
        raise ValueError(f"invalid pool_id: {value!r}")
    return value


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


def validate_and_rebuild_manifest(manifest: Any) -> tuple[str, str, list[dict[str, Any]]]:
    """Closed rsia.cluster_pool.v1 validation BEFORE grading; returns (pool_id, kind, rebuilt_clusters)."""
    if not isinstance(manifest, Mapping):
        raise ValueError("manifest must be a JSON object")
    keys = set(manifest)
    if not _MANIFEST_REQUIRED_TOP_KEYS.issubset(keys) or not keys.issubset(_MANIFEST_ALLOWED_TOP_KEYS):
        raise ValueError(
            f"manifest top-level keys must be {sorted(_MANIFEST_REQUIRED_TOP_KEYS)} "
            f"(optional 'schema'), got {sorted(keys)}"
        )
    if "schema" in manifest and manifest["schema"] != POOL_SCHEMA:
        raise ValueError(f"manifest schema must be {POOL_SCHEMA!r}")
    pool_id = _validate_pool_id(manifest["pool_id"])
    kind = manifest["kind"]
    if kind not in ("dev", "holdout"):
        raise ValueError(f"invalid pool kind: {kind!r}")
    raw_clusters = manifest["clusters"]
    if not isinstance(raw_clusters, list) or not raw_clusters:
        raise ValueError("clusters must be a non-empty list")

    rebuilt_clusters: list[dict[str, Any]] = []
    seen_clusters: set[str] = set()
    for idx, raw_c in enumerate(raw_clusters):
        if not isinstance(raw_c, Mapping):
            raise ValueError(f"clusters[{idx}] must be a JSON object")
        if set(raw_c) != _CLUSTER_EXACT_KEYS:
            raise ValueError(
                f"clusters[{idx}] keys must be exactly {sorted(_CLUSTER_EXACT_KEYS)}, got {sorted(raw_c)}"
            )
        cid = _validate_safe_segment(raw_c["cluster_id"], f"clusters[{idx}].cluster_id")
        if cid in seen_clusters:
            raise ValueError(f"duplicate cluster_id in manifest: {cid!r}")
        seen_clusters.add(cid)
        repo_url = validate_repo_url(raw_c["repo_url"])
        base_commit = raw_c["base_commit"]
        if type(base_commit) is not str or _HEX40_RE.fullmatch(base_commit) is None:
            raise ValueError(f"cluster {cid}: base_commit must be 40-char lowercase hex")
        for sfield in ("parent_template", "source", "exposure_status", "dedup_group"):
            if type(raw_c[sfield]) is not str or not raw_c[sfield]:
                raise ValueError(f"cluster {cid}: {sfield} must be a non-empty string")
        content_sha = raw_c["content_sha256"]
        if type(content_sha) is not str or _HEX64_RE.fullmatch(content_sha) is None:
            raise ValueError(f"cluster {cid}: content_sha256 must be 64-char lowercase hex")
        raw_subtasks = raw_c["subtasks"]
        if not isinstance(raw_subtasks, list) or len(raw_subtasks) != 3:
            raise ValueError(f"cluster {cid}: expected exactly 3 subtasks")
        rebuilt_subtasks: list[str] = []
        seen_sids: set[str] = set()
        for raw_sid in raw_subtasks:
            sid = _validate_safe_segment(raw_sid, f"cluster {cid} subtask_id")
            if sid in seen_sids:
                raise ValueError(f"cluster {cid}: duplicate subtask_id {sid!r}")
            seen_sids.add(sid)
            rebuilt_subtasks.append(sid)

        rebuilt_clusters.append(
            {
                "cluster_id": cid,
                "repo_url": repo_url,
                "base_commit": base_commit,
                "parent_template": raw_c["parent_template"],
                "source": raw_c["source"],
                "exposure_status": raw_c["exposure_status"],
                "content_sha256": content_sha,
                "dedup_group": raw_c["dedup_group"],
                "subtasks": rebuilt_subtasks,
            }
        )
    return pool_id, kind, rebuilt_clusters


def _precheck_tasks(
    *,
    clusters: Sequence[Mapping[str, Any]],
    tasks_dir: Path,
    grader_dir: Path,
    allow_self_review: bool,
) -> tuple[
    str,
    dict[tuple[str, str], dict[str, Any]],
    dict[tuple[str, str], tuple[Path | None, Path | None, str]],
    list[str],
]:
    """Validate all task meta.json files, hidden-test structure, schema uniformity, and author!=reviewer BEFORE grading."""
    pool_task_schema: str | None = None
    metas: dict[tuple[str, str], dict[str, Any]] = {}
    hidden_inputs: dict[tuple[str, str], tuple[Path | None, Path | None, str]] = {}
    self_reviewed_ids: list[str] = []

    for cluster in clusters:
        cid = cluster["cluster_id"]
        repo_url = cluster["repo_url"]
        base_commit = cluster["base_commit"]
        for order, sid in enumerate(cluster["subtasks"], 1):
            tdir = tasks_dir / cid / sid
            meta_path = tdir / "meta.json"
            task_md_path = tdir / "task.md"
            if meta_path.is_symlink() or not meta_path.is_file():
                raise ValueError(f"{cid}/{sid}: meta.json missing or symlink")
            if task_md_path.is_symlink() or not task_md_path.is_file():
                raise ValueError(f"{cid}/{sid}: task.md missing or symlink")
            meta = _loads_strict(meta_path.read_bytes())
            if not isinstance(meta, dict):
                raise ValueError(f"{cid}/{sid}: meta.json must be a JSON object")
            schema = meta.get("schema")
            if schema not in (CLUSTER_TASK_SCHEMA, ANSWER_TASK_SCHEMA):
                raise ValueError(f"{cid}/{sid}: unsupported task schema {schema!r}")
            if pool_task_schema is None:
                pool_task_schema = schema
            elif schema != pool_task_schema:
                raise ValueError(
                    f"{cid}/{sid}: cannot mix {CLUSTER_TASK_SCHEMA!r} and {ANSWER_TASK_SCHEMA!r} in one pool"
                )

            if schema == ANSWER_TASK_SCHEMA:
                defects = grader.validate_answer_task_meta(meta)
                if defects:
                    raise ValueError(f"{cid}/{sid}: invalid answer_task meta: {'; '.join(defects)}")
            else:
                if set(meta) != _CLUSTER_TASK_META_EXACT_KEYS:
                    raise ValueError(
                        f"{cid}/{sid}: cluster_task meta keys must be exactly {sorted(_CLUSTER_TASK_META_EXACT_KEYS)}"
                    )
                for key in ("author", "reviewer", "carryover_note"):
                    if type(meta[key]) is not str or not meta[key].strip():
                        raise ValueError(f"{cid}/{sid}: {key} must be a non-empty string")
                for mkey in ("author_minutes", "review_minutes"):
                    if type(meta[mkey]) is not int or meta[mkey] < 0:
                        raise ValueError(f"{cid}/{sid}: {mkey} must be a non-negative integer")
                tc = meta["test_command"]
                if not (
                    (type(tc) is str and bool(tc.strip()))
                    or (isinstance(tc, list) and bool(tc) and all(type(x) is str and bool(x) for x in tc))
                ):
                    raise ValueError(f"{cid}/{sid}: invalid test_command")

            if (
                meta.get("cluster_id") != cid
                or meta.get("subtask_id") != sid
                or meta.get("order") != order
                or meta.get("repo_url") != repo_url
                or meta.get("base_commit") != base_commit
            ):
                raise ValueError(f"{cid}/{sid}: meta.json identity mismatch")

            author_clean = meta["author"].strip()
            reviewer_clean = meta["reviewer"].strip()
            if not author_clean or not reviewer_clean:
                raise ValueError(f"{cid}/{sid}: author and reviewer must be non-empty after trimming")
            if author_clean.encode("utf-8") == reviewer_clean.encode("utf-8"):
                self_reviewed_ids.append(f"{cid}/{sid}")
            if schema == CLUSTER_TASK_SCHEMA:
                hidden_inputs[(cid, sid)] = _resolve_hidden_test_input(grader_dir / cid / sid)
            metas[(cid, sid)] = meta

    if self_reviewed_ids and not allow_self_review:
        raise ValueError(
            f"author equals reviewer without --self-review ({len(self_reviewed_ids)} task(s)): "
            + ", ".join(self_reviewed_ids)
        )

    assert pool_task_schema is not None
    return pool_task_schema, metas, hidden_inputs, self_reviewed_ids


def verify_pool(
    *,
    manifest_path: Path,
    tasks_dir: Path,
    grader_dir: Path,
    out_dir: Path,
    timeout_secs: float = 600.0,
    allow_self_review: bool = False,
) -> tuple[dict[str, Any], bool]:
    """Validate manifest, run 6-grading verification per task, and atomically write outputs."""
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValueError(f"manifest_path missing or symlink: {manifest_path}")
    manifest = _loads_strict(manifest_path.read_bytes())
    pool_id, kind, clusters = validate_and_rebuild_manifest(manifest)

    verify_path = out_dir / f"{pool_id}.verify.json"
    pool_path = out_dir / f"{pool_id}.json"
    for existing in (verify_path, pool_path):
        if existing.exists() or existing.is_symlink():
            raise FileExistsError(f"output file already exists and cannot be overwritten: {existing}")

    pool_task_schema, metas, hidden_inputs, self_reviewed_ids = _precheck_tasks(
        clusters=clusters,
        tasks_dir=tasks_dir,
        grader_dir=grader_dir,
        allow_self_review=allow_self_review,
    )

    task_reports: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="rsia-verify-pool-") as tmp_root:
        tmp_path = Path(tmp_root)
        for c_idx, cluster in enumerate(clusters):
            cid = cluster["cluster_id"]
            repo_url = cluster["repo_url"]
            base_commit = cluster["base_commit"]
            subtasks = cluster["subtasks"]

            worktree: Path | None = None
            if pool_task_schema == CLUSTER_TASK_SCHEMA:
                worktree = tmp_path / f"cluster-{c_idx}"
                _checkout_repo(repo_url, base_commit, worktree)

            content_rows = []
            for sid in subtasks:
                tdir = tasks_dir / cid / sid
                gdir = grader_dir / cid / sid
                meta = metas[(cid, sid)]
                task_md_bytes = (tdir / "task.md").read_bytes()
                prompt_sha = hashlib.sha256(task_md_bytes).hexdigest()
                if prompt_sha != meta["prompt_sha256"]:
                    raise ValueError(f"{cid}/{sid}: prompt_sha256 mismatch")

                if pool_task_schema == ANSWER_TASK_SCHEMA:
                    if len(task_md_bytes) > MAX_ANSWER_PROMPT_BYTES:
                        raise ValueError(
                            f"{cid}/{sid}: answer_task task.md exceeds {MAX_ANSWER_PROMPT_BYTES} bytes"
                        )
                    answer_file = gdir / "answer.txt"
                    if answer_file.is_symlink() or not answer_file.is_file():
                        raise ValueError(f"{cid}/{sid}: missing or symlinked answer.txt")
                    answer_bytes = answer_file.read_bytes()
                    ans_defects = grader.validate_answer_file(answer_bytes)
                    if ans_defects:
                        raise ValueError(f"{cid}/{sid}: invalid answer.txt: {'; '.join(ans_defects)}")
                    solution_sha = hashlib.sha256(answer_bytes).hexdigest()
                    if solution_sha != meta["solution_sha256"]:
                        raise ValueError(f"{cid}/{sid}: solution_sha256 mismatch")
                    hidden_sha = grader.EMPTY_SHA256
                    if hidden_sha != meta["hidden_tests_sha256"]:
                        raise ValueError(f"{cid}/{sid}: hidden_tests_sha256 mismatch")

                    answer_utf8 = answer_bytes.decode("utf-8")
                    accepted_lines = answer_utf8[:-1].split("\n")

                    # 3 gradings WITHOUT answer (empty response -> must all fail).
                    without_results = [
                        grader.compare_final_line_exact([""], answer_utf8) == 1
                        for _ in range(GRADINGS_PER_STATE)
                    ]
                    # 3 gradings WITH standard answer (each accepted answer line must pass).
                    with_results = [
                        all(
                            grader.compare_final_line_exact([f"ANSWER: {ln}\n"], answer_utf8) == 1
                            for ln in accepted_lines
                        )
                        for _ in range(GRADINGS_PER_STATE)
                    ]
                else:
                    assert worktree is not None
                    solution_patch = gdir / "solution.patch"
                    if solution_patch.is_symlink() or not solution_patch.is_file():
                        raise ValueError(f"{cid}/{sid}: missing or symlinked solution.patch")
                    solution_sha = hashlib.sha256(solution_patch.read_bytes()).hexdigest()
                    if solution_sha != meta["solution_sha256"]:
                        raise ValueError(f"{cid}/{sid}: solution_sha256 mismatch")

                    hidden_file, hidden_dir, hidden_sha = hidden_inputs[(cid, sid)]
                    if hidden_sha != meta["hidden_tests_sha256"]:
                        raise ValueError(f"{cid}/{sid}: hidden_tests_sha256 mismatch")

                    test_command = meta["test_command"]

                    # 3 gradings WITHOUT this subtask's solution (base_commit + prior solutions).
                    without_results = []
                    for _ in range(GRADINGS_PER_STATE):
                        outcome = grader.grade_worktree_copy(
                            repo_source=worktree,
                            base_commit=base_commit,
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
                    with_results = []
                    for _ in range(GRADINGS_PER_STATE):
                        outcome = grader.grade_worktree_copy(
                            repo_source=worktree,
                            base_commit=base_commit,
                            worktree_dir=worktree,
                            test_command=test_command,
                            timeout_secs=timeout_secs,
                            hidden_test_file=hidden_file,
                            hidden_tests_dir=hidden_dir,
                        )
                        with_results.append(outcome.passed)

                content_rows.append(
                    {
                        "subtask_id": sid,
                        "prompt_sha256": prompt_sha,
                        "solution_sha256": solution_sha,
                        "hidden_tests_sha256": hidden_sha,
                    }
                )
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
    verify_bytes = (json.dumps(report, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    _write_exclusive_atomic(verify_path, verify_bytes)

    if all_tasks_ok:
        pool_doc = {
            "schema": POOL_SCHEMA,
            "pool_id": pool_id,
            "kind": kind,
            "clusters": clusters,
        }
        pool_bytes = (json.dumps(pool_doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        _write_exclusive_atomic(pool_path, pool_bytes)

    if allow_self_review:
        if self_reviewed_ids:
            print(
                f"verify_pool self-review: {len(self_reviewed_ids)} self-reviewed task(s): "
                + ", ".join(self_reviewed_ids),
                file=sys.stderr,
            )
        else:
            print(
                "verify_pool self-review: 0 self-reviewed task(s) (--self-review passed with no self-reviewed tasks)",
                file=sys.stderr,
            )
    return report, all_tasks_ok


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
