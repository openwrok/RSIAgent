"""Write the public digest file of a task pool (plan2:D-80, plan2:P0-7).

Tasks become public cluster by cluster (plan2:D-80): only a committed Gate 0
main-trial report or L2 report releases any, and only the clusters that run
used; pilot and L1 reports release none. Until then, of a pool only
eval/pools/<pool_id>.digest.json is published. The pool file is read with the
checks of the Gate 0 validator, every task is
checked against its meta.json, and the digest file carries identifiers and
digests only. prompt_sha256 is recomputed from task.md. Solutions and hidden
tests are never opened: their digests are copied from meta.json, so these, and
the cluster's content digest built from them, only agree with meta.json and
are not verified. No seed or sample assignment is read or written.

Exit status: 0 written (or already identical); 1 refused; 2 bad arguments.

Python 3.12 standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
from typing import Any

DIGEST_SCHEMA = "rsia.cluster_pool_digest.v1"
CLUSTER_TASK = "rsia.cluster_task.v1"
ANSWER_TASK = "rsia.answer_task.v1"
_COMMON_KEYS = frozenset(
    "schema cluster_id subtask_id order repo_url base_commit prompt_sha256 "
    "solution_sha256 hidden_tests_sha256 author reviewer author_minutes review_minutes".split()
)
TASK_KEYS = {
    CLUSTER_TASK: _COMMON_KEYS | {"test_command", "carryover_note"},
    ANSWER_TASK: _COMMON_KEYS | {"compare"},
}
HASH_KEYS = ("prompt_sha256", "solution_sha256", "hidden_tests_sha256")
MAX_FILE_BYTES = 8 << 20
PROVENANCE = (
    "prompt_sha256 recomputed from task.md; "
    "solution_sha256 and hidden_tests_sha256 copied from meta.json, not verified"
)


class Refused(Exception):
    """Carries a reason code and identifiers, never file content."""


def _load_validator() -> Any:
    """The Gate 0 validator owns the pool file checks and the pool digest."""
    path = Path(__file__).resolve().parents[1] / "gate0" / "rsia-gate0-validate.py"
    spec = importlib.util.spec_from_file_location("rsia_gate0_validate", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    previous, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


gate0 = _load_validator()


def _read(root: Path, parts: tuple[str, ...], reason: str) -> bytes:
    """A regular file below `root`, with no symbolic link on the way."""
    path = root
    try:
        for part in parts[:-1]:
            path = path / part
            if not stat.S_ISDIR(path.lstat().st_mode):
                raise Refused(reason)
        fd = os.open(path / parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise Refused(reason)
            raw = handle.read(MAX_FILE_BYTES + 1)
    except OSError:
        raise Refused(reason) from None
    if len(raw) > MAX_FILE_BYTES:
        raise Refused(reason)
    return raw


def _safe_id(value: str) -> str:
    if value in (".", "..") or "/" in value or "\0" in value:
        raise Refused("unsafe_id")
    return value


def _task_row(tasks: Path, cluster: dict[str, Any], order: int) -> tuple[str, dict[str, str]]:
    cid, sid = cluster["cluster_id"], cluster["subtasks"][order - 1]
    where = f"{cid}/{sid}"
    raw = _read(tasks, (cid, sid, "meta.json"), f"task_unreadable {where}")
    prompt = _read(tasks, (cid, sid, "task.md"), f"task_unreadable {where}")
    try:
        meta = gate0.loads_strict_json(raw)
    except (ValueError, RecursionError):
        raise Refused(f"task_json {where}") from None
    schema = meta.get("schema") if isinstance(meta, dict) else None
    if not isinstance(schema, str) or schema not in TASK_KEYS:
        raise Refused(f"task_schema {where}")
    if set(meta) != TASK_KEYS[schema]:
        raise Refused(f"task_keys {where}")
    expected = {
        "cluster_id": cid,
        "subtask_id": sid,
        "order": order,
        "repo_url": cluster["repo_url"],
        "base_commit": cluster["base_commit"],
    }
    if type(meta["order"]) is not int or any(meta[k] != v for k, v in expected.items()):
        raise Refused(f"task_mismatch {where}")
    if not all(isinstance(meta[k], str) and gate0.RE_HEX64.fullmatch(meta[k]) for k in HASH_KEYS):
        raise Refused(f"task_hash {where}")
    if meta["prompt_sha256"] != hashlib.sha256(prompt).hexdigest():
        raise Refused(f"prompt_mismatch {where}")
    if schema == ANSWER_TASK:
        if meta["hidden_tests_sha256"] != hashlib.sha256(b"").hexdigest():
            raise Refused(f"hidden_tests_not_empty {where}")
    return schema, {"subtask_id": sid, **{k: meta[k] for k in HASH_KEYS}}


def build_digest(pool_path: Path, tasks: Path) -> dict[str, Any]:
    raw = _read(pool_path.parent, (pool_path.name,), "pool_unreadable")
    try:
        pool, error = gate0._parse_cluster_pool(raw, "pool")
    except (ValueError, RecursionError):
        pool, error = None, "pool: unreadable JSON"
    if pool is None:
        raise Refused(f"invalid_pool: {error}")
    pool_id = _safe_id(pool["pool_id"])
    if pool_path.name != pool_id + ".json":
        raise Refused("pool_file_name")
    rows, schemas = [], set()
    for cluster in pool["clusters"]:
        cid = _safe_id(cluster["cluster_id"])
        for subtask in cluster["subtasks"]:
            _safe_id(subtask)
        found = [_task_row(tasks, cluster, order) for order in (1, 2, 3)]
        schemas.update(schema for schema, _ in found)
        if gate0.jcs_sha256([row for _, row in found]) != cluster["content_sha256"]:
            raise Refused(f"content_mismatch {cid}")
        rows.extend({"cluster_id": cid, **row} for _, row in found)
    if len(schemas) > 1:
        raise Refused("mixed_task_schemas")
    return {
        "schema": DIGEST_SCHEMA,
        "pool_id": pool_id,
        "pool_sha256": gate0.pool_digest([c["cluster_id"] for c in pool["clusters"]]),
        "tasks": rows,
    }


def write_digest(doc: dict[str, Any], out: Path) -> Path:
    """Create the file; a published digest is never rewritten."""
    path = out / (doc["pool_id"] + ".digest.json")
    data = (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    try:
        with open(path, "xb") as handle:
            handle.write(data)
    except FileExistsError:
        if _read(out, (path.name,), "digest_exists") != data:
            raise Refused("digest_exists") from None
    except OSError:
        raise Refused("digest_unwritable") from None
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write the public digest of a task pool.")
    parser.add_argument("--pool", type=Path, required=True, help="<pool_id>.json")
    parser.add_argument("--tasks", type=Path, required=True, help="task directory root")
    parser.add_argument("--out", type=Path, required=True, help="directory of the digest file")
    args = parser.parse_args(argv)
    try:
        path = write_digest(build_digest(args.pool, args.tasks), args.out)
    except Refused as refused:
        print(refused, file=sys.stderr)
        return 1
    print(PROVENANCE, file=sys.stderr)
    print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
