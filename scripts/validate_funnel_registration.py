#!/usr/bin/env python3
"""Validate a funnel registration, rsia.funnel_registration.v1 (plan2:P2-1, plan2:D-55).

FR-1 covers syntax, keys, JSON types and single-field formats and stops there.
The other classes are each checked on their own. Everything a registration
points to is read from the Git commit that pins it; whatever is missing or
unreadable is a rejection, and no default is assumed.

One case cannot be decided yet and is listed in the result instead, as
decision_usability_gates: a decision run without a main tag. The outcome table
shows only that the pilot finished, the valid clusters and F2(a). Not checked,
because the format of the Gate 0 report that holds them is not written down:
that its outcome is pilot_only, F4, F6, F7, the regrade, and, with several
usable runs, taking the one with the largest authorization_seq. No registration
is reported valid while anything is listed.

A caller accepts a registration on exit status 0, or "valid", only. An empty
"errors" list is not a pass.

The fixture seeds of eval/schema/funnel-fixture are refused unless a caller of
validate_registration_bytes asks for template mode; the command line cannot.

Exit status: 0 valid; 1 rejected; 2 no rejection, but something is unchecked.

Python 3.12 standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

_REPO = Path(__file__).resolve().parents[1]


def _load(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    previous, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


# The Gate 0 validator owns strict JSON, Git reads, the execution profile rules,
# the pool file format and the exposure set; the sampler owns the draw.
gate0 = _load("rsia_funnel_gate0", _REPO / "eval" / "gate0" / "rsia-gate0-validate.py")
sampler = _load("rsia_funnel_sampler", _REPO / "scripts" / "sampler_sha256_rank.py")
# The budget validator owns the authorization paths, the canary amount and caps files.
_load("owner_approval", _REPO / "scripts" / "owner_approval.py")  # it imports this by name
budget = _load("rsia_funnel_budget", _REPO / "scripts" / "validate_budget_authorization.py")
SCHEMA = json.loads((_REPO / "eval" / "schema" / "rsia.funnel_registration.v1.json").read_text("utf-8"))

ALL_CLASSES = tuple(f"FR-{i}" for i in range(1, 15))
USABILITY_CHECK = "decision_usability_gates"  # FR-5 without a main tag; see the module docstring

LEVELS = {"L1": {"n": 30, "k": 2, "purpose": "l1"}, "L2": {"n": 75, "k": 3, "purpose": "l2"}}
HYPOTHESES = {
    "A-2": ["B0>A", "B0>B0x"],
    "A-3": ["B0+C>A", "B0+C>B0", "B0+C>C", "B0+C>B1", "C>A", "C>B1"],
}
# L0-1 to L0-6 by the acceptance case that records each of them.
L0_CASES = {"A-2": ("A2-02", "A1-07", "A1-06", "A2-01", "A2-18")}
L0_CASES["A-3"] = L0_CASES["A-2"] + ("A3-05",)
RECORD_KEYS = frozenset(
    "id commit_sha platform seq executed_at_utc result measurements evidence".split()
)
MIN_DEV_REPOSITORIES = 5  # from the first funnel registration on (A-2 L1)
HOLDOUT_REPOSITORIES = 4
MIN_UNEXPOSED_PER_HOLDOUT = 19  # before an L2 registration
CANARY = {"probes": 20, "k": 3, "checkpoints": 4}
FIXTURE_SEED_DIGESTS = frozenset(sampler.seed_digest(seed) for seed in ("1", "2"))
BUDGET_LINES = {("A-2", "L1"): "B-06", ("A-2", "L2"): "B-07", ("A-3", "L1"): "B-08", ("A-3", "L2"): "B-09"}
L2_ARMS = {"A-2": ("A", "B0", "B0x", "Mem-Min"), "A-3": ("A", "B0", "B1", "C", "B0+C")}
MAX_L1_CANDIDATES = 8
CACHE_CATEGORIES = ("cache_write_5m", "cache_write_1h", "cache_read")
# The initial memory policy (plan2:AM-48); its digest is over the canonical bytes.
INITIAL_POLICY_SHA256 = gate0.jcs_sha256({
    "schema": "rsia.memory_policy.v1",
    "bm25plus": {"k1_milli": 1200, "b_milli": 750, "delta_milli": 1000},
    "max_delivered": 5,
    "max_context_bytes": 4096,
})
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
PILOT_CLUSTERS, PILOT_RUNS_PER_ARM, MIN_VALID_PILOT_CLUSTERS = 25, 2, 23
PILOT_CUTS = ("truncated_pilot", "truncated_wall_clock")
STATIC_HARNESS_KEYS = ("file", "sha256", "author", "reviewer", "author_minutes", "review_minutes", "review_level")
MAX_SKILL_UTF16_UNITS = 4400

# Their absence belongs to a named class, so FR-1 lets null through.
_NULL_IS_SEMANTIC = re.compile(
    r"baseline|cost_metric\.price_snapshot|(arms|candidates)\[\d+\]\.eval_arm_sha256"
    r"|hypotheses|alpha|canary"
)
_RECORD_PATH = re.compile(
    r"reports/acceptance/(?P<case>[A-Z0-9-]{2,16})/[0-9]{8}-(?P<commit>[0-9a-f]{12})-"
    r"(?P<platform>linux-x86_64|linux-aarch64|macos-aarch64|macos-x86_64)-(?P<seq>[0-9]{4})\.json"
)
_HEX64_PATHS = re.compile(
    r"l0_records\[\d+\]\.sha256|sampler_commitment\.(pool|seed)_sha256|clusters_sha256"
    r"|exposure_set_sha256|signflip_seed_sha256|budget_authorization_sha256"
    r"|selection\.selection_sha256|static_harness\.sha256|canary\.probe_set_sha256"
    r"|baseline\.(bundle|audit_genesis)_digest"
    r"|(arms|candidates)\[\d+\]\.(bundle_digest|memory_policy_digest|eval_arm_sha256)"
)

Errors = list[dict[str, str]]


def _add(errors: Errors, cls: str, field: str, message: str) -> None:
    errors.append({"class": cls, "field": field, "message": message})


# --- FR-1 -----------------------------------------------------------------

_TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "integer": gate0.is_exact_int,
    "boolean": gate0.is_exact_bool,
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
}


def _json_type(node: dict[str, Any]) -> str | None:
    if "type" in node:
        return node["type"]
    values = [node["const"]] if "const" in node else node.get("enum")
    if values:
        return {bool: "boolean", int: "integer", float: "number", str: "string"}[type(values[0])]
    return None


def _shape(value: Any, node: dict[str, Any], path: str, errors: Errors) -> None:
    """Keys and JSON types as the schema gives them; values are left to the classes."""
    if value is None and _NULL_IS_SEMANTIC.fullmatch(path):
        return
    if "oneOf" in node:
        branches = node["oneOf"]
        if value is None and any(b.get("type") == "null" for b in branches):
            return
        rest = [b for b in branches if b.get("type") != "null"]
        node = rest[0]
        if len(rest) > 1:  # variants of one object: the keys they share are required
            node = {
                "type": "object",
                "required": sorted(set.intersection(*(set(b["required"]) for b in rest))),
                "properties": {k: v for b in rest for k, v in b["properties"].items()},
            }
    kind = _json_type(node)
    if kind is not None and not _TYPES[kind](value):
        _add(errors, "FR-1", path or "$", f"must be of JSON type {kind}")
        return
    if "properties" in node and isinstance(value, dict):
        missing = sorted(set(node.get("required", ())) - set(value))
        unknown = sorted(set(value) - set(node["properties"]))
        if missing:
            _add(errors, "FR-1", path or "$", f"missing required keys: {', '.join(missing)}")
        if unknown:
            _add(errors, "FR-1", path or "$", f"unknown keys: {', '.join(unknown)}")
        for key, child in node["properties"].items():
            if key in value:
                _shape(value[key], child, f"{path}.{key}" if path else key, errors)
    elif "items" in node and isinstance(value, list):
        for index, item in enumerate(value):
            _shape(item, node["items"], f"{path}[{index}]", errors)


def _formats(value: Any, path: str, errors: Errors) -> None:
    """Single-field formats that no other class owns."""
    if isinstance(value, dict):
        for key, item in value.items():
            _formats(item, f"{path}.{key}" if path else key, errors)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _formats(item, f"{path}[{index}]", errors)
    elif isinstance(value, str) and _HEX64_PATHS.fullmatch(path):
        if not gate0.RE_HEX64.fullmatch(value):
            _add(errors, "FR-1", path, "must be 64-character lowercase hex")


def _layer1(doc: Any, repo_root: Path, errors: Errors) -> None:
    _shape(doc, SCHEMA, "", errors)
    if errors:
        return
    _formats(doc, "", errors)
    if doc["schema"] != "rsia.funnel_registration.v1":
        _add(errors, "FR-1", "schema", "unexpected schema")
    for field in ("registration_id", "decision_registration_id"):
        if not gate0._is_valid_registration_id(doc[field]):
            _add(errors, "FR-1", field, "not a path-safe registration id")
    selection = doc["selection"]
    if selection and not gate0._is_valid_registration_id(selection["l1_registration_id"]):
        _add(errors, "FR-1", "selection.l1_registration_id", "not a path-safe registration id")
    for key, value in doc["pools"].items():
        if not gate0._is_valid_registration_id(value):
            _add(errors, "FR-1", f"pools.{key}", "not a path-safe pool id")
    if not gate0.RE_HEX40.fullmatch(doc["engine_commit"]):
        _add(errors, "FR-1", "engine_commit", "must be a full commit id")
    if doc["sampler_commitment"]["algorithm"] != gate0.SAMPLER_ALGORITHM:
        _add(errors, "FR-1", "sampler_commitment.algorithm", "unknown sampler")
    if doc["credential_injection"] != gate0.REQUIRED_CREDENTIAL_INJECTION:
        _add(errors, "FR-1", "credential_injection", "must be egress_proxy")
    if not 1 <= doc["deletion_due_days"] <= gate0.MAX_DELETION_DUE_DAYS:
        _add(errors, "FR-1", "deletion_due_days", "out of range")
    problem = gate0._is_valid_eval_root(doc["eval_root"], repo_root)
    if problem is not None:
        _add(errors, "FR-1", "eval_root", problem)


# --- reading the pinned commit ---------------------------------------------


def _read(git: Any, path: str) -> bytes | None:
    """A regular file at the commit, or None."""
    entry = git.resolve_path(path.split("/")) if git.error is None else None
    if entry is None or entry[0] not in ("100644", "100755") or entry[1] != "blob":
        return None
    return git.read_blob(entry[2])


def _read_json(git: Any, path: str) -> Any:
    raw = _read(git, path)
    if raw is None:
        return None
    try:
        return gate0.loads_strict_json(raw)
    except (ValueError, RecursionError):
        return None


# --- FR-2, FR-3, FR-4, FR-9, FR-10, FR-11 ----------------------------------


def _check_fr2(doc: dict[str, Any], errors: Errors) -> None:
    for field, ok in (
        ("descriptive", doc["descriptive"] is True),
        ("unit", doc["unit"] == "cluster"),
        ("phase", doc["phase"] in HYPOTHESES),
        ("level", doc["level"] in LEVELS),
    ):
        if not ok:
            _add(errors, "FR-2", field, f"{doc[field]!r} is not allowed")


def _check_fr3(doc: dict[str, Any], errors: Errors) -> None:
    found: Errors = []
    gate0._validate_layer2_r3(doc, found)
    gate0._check_r4(doc, found)
    gate0._check_r5(doc, found)
    gate0._check_r6(doc, found)
    gate0._check_r7(doc, found)
    for item in found:
        # The hook configuration digest belongs to FR-14.
        hook = item["field"] == "exec_profile.harness.hook_config_sha256"
        _add(errors, "FR-14" if hook else "FR-3", item["field"], item["message"])


def _check_fr4(doc: dict[str, Any], git: Any, errors: Errors) -> None:
    decision_id = doc["decision_registration_id"]
    decision = _read_json(git, f"eval/gate0/{decision_id}/registration.json")
    config = decision.get("decision_config") if isinstance(decision, dict) else None
    if not isinstance(config, dict) or decision.get("registration_id") != decision_id:
        _add(errors, "FR-4", "decision_registration_id", "decision registration is missing or unreadable")
        return
    fields = ["host_class"] + (["model_version_string"] if doc["level"] != "L1" else [])
    for field in fields:
        if config.get(field) != doc["exec_profile"][field]:
            _add(errors, "FR-4", f"exec_profile.{field}", "differs from the decision configuration")


def _check_fr9(doc: dict[str, Any], errors: Errors) -> None:
    if doc["stopping"] != "fixed_sample":
        _add(errors, "FR-9", "stopping", "must be fixed_sample")
    level, phase = doc["level"], doc["phase"]
    if level == "L1":
        for field in ("hypotheses", "alpha"):
            if doc[field] is not None:
                _add(errors, "FR-9", field, "must be null at L1")
    elif level == "L2":
        if phase in HYPOTHESES and doc["hypotheses"] != HYPOTHESES[phase]:
            _add(errors, "FR-9", "hypotheses", "differs from the hierarchy of the phase")
        if doc["alpha"] != 0.05:
            _add(errors, "FR-9", "alpha", "must be 0.05")


def _check_fr10(doc: dict[str, Any], git: Any, errors: Errors) -> None:
    canary, level = doc["canary"], doc["level"]
    if level == "L1" and canary is not None:
        _add(errors, "FR-10", "canary", "must be null at L1")
    if level != "L2":
        return
    if canary is None:
        _add(errors, "FR-10", "canary", "is required at L2")
        return
    for field, value in CANARY.items():
        if canary[field] != value:
            _add(errors, "FR-10", f"canary.{field}", f"must equal {value}")
    path = f"eval/registrations/{doc['registration_id']}.canary-probes.json"
    raw = _read(git, path)
    if raw is None:
        _add(errors, "FR-10", "canary.probe_set_sha256", f"{path} is not a file at the commit")
        return
    if gate0.canary.probe_set_digest(raw) != canary["probe_set_sha256"]:
        _add(errors, "FR-10", "canary.probe_set_sha256", f"differs from the digest of {path}")
    for defect in gate0.canary.probe_set_defects(raw):
        _add(errors, "FR-10", "canary", f"{path}: {defect}")


def _later_record(git: Any, case: str, platform: str, seq: int, commit: str) -> bool:
    """A record of the same case, commit and platform with a higher seq, or one
    whose commit cannot be read, supersedes the listed one."""
    entry = git.resolve_path(["reports", "acceptance", case])
    listing = git.list_tree(entry[2]) if entry and entry[1] == "tree" else None
    if listing is None:
        return True
    for name in listing:
        path = f"reports/acceptance/{case}/{name}"
        match = _RECORD_PATH.fullmatch(path)
        if match and match["platform"] == platform and int(match["seq"]) > seq:
            other = _read_json(git, path)
            if not isinstance(other, dict) or other.get("commit_sha") in (commit, None):
                return True
    return False


def _check_fr11(doc: dict[str, Any], git: Any, errors: Errors) -> None:
    covered = set()
    for index, item in enumerate(doc["l0_records"]):
        field = f"l0_records[{index}]"
        match = _RECORD_PATH.fullmatch(item["file"])
        raw = _read(git, item["file"]) if match else None
        if raw is None:
            _add(errors, "FR-11", field, "not an acceptance record at the commit")
            continue
        covered.add(match["case"])
        if hashlib.sha256(raw).hexdigest() != item["sha256"]:
            _add(errors, "FR-11", field, "SHA-256 differs from the file")
            continue
        record = _read_json(git, item["file"])
        if not isinstance(record, dict) or not RECORD_KEYS <= set(record):
            _add(errors, "FR-11", field, "record is unreadable or lacks required keys")
            continue
        seq = int(match["seq"])
        if (record["id"], record["platform"], record["seq"]) != (match["case"], match["platform"], seq):
            _add(errors, "FR-11", field, "record disagrees with its file name")
        if match["commit"] != doc["engine_commit"][:12]:
            _add(errors, "FR-11", field, "file name is not of engine_commit")
        if record["commit_sha"] != doc["engine_commit"]:
            _add(errors, "FR-11", field, "record is not of engine_commit")
        if record["result"] != "pass":
            _add(errors, "FR-11", field, "record did not pass")
        if _later_record(git, match["case"], match["platform"], seq, doc["engine_commit"]):
            _add(errors, "FR-11", field, "a later record supersedes it")
    missing = sorted(set(L0_CASES.get(doc["phase"], ())) - covered)
    if missing:
        _add(errors, "FR-11", "l0_records", f"no record for {', '.join(missing)}")


# --- FR-6 and FR-7: repositories, pools, exposure and the draw --------------


def _read_pool(doc: dict[str, Any], git: Any, kind: str, errors: Errors) -> dict[str, Any] | None:
    pool_id = doc["pools"][f"{kind}_pool_id"]
    field = f"pools.{kind}_pool_id"
    raw = _read(git, f"eval/pools/{pool_id}.json")
    if raw is None:
        _add(errors, "FR-7", field, "pool file is not a file at the commit")
        return None
    try:
        pool, problem = gate0._parse_cluster_pool(raw, field)
    except (ValueError, RecursionError):
        pool, problem = None, "unreadable pool file"
    if pool is None:
        _add(errors, "FR-7", field, problem)
        return None
    if pool["pool_id"] != pool_id or pool["kind"] != kind:
        _add(errors, "FR-7", field, "pool id or kind differs from the registration")
        return None
    registered = {r["repo_url"]: r["base_commit"] for r in doc[f"{kind}_repositories"]}
    if {c["repo_url"] for c in pool["clusters"]} != set(registered):
        _add(errors, "FR-7", field, f"pool repositories differ from {kind}_repositories")
    elif any(c["base_commit"] != registered[c["repo_url"]] for c in pool["clusters"]):
        _add(errors, "FR-7", field, "a base_commit differs from the registered one")
    return pool


def _exposure(doc: dict[str, Any], git: Any, errors: Errors) -> set[str] | None:
    """Exposed cluster ids at the commit. What must exist has to be there."""
    found: Errors = []
    exposed = None if git.error else gate0._collect_exposure_ids(git, found)
    for item in found:
        _add(errors, "FR-7", "exposure_set_sha256", item["message"])
    if exposed is None:
        if not found:
            _add(errors, "FR-7", "exposure_set_sha256", "exposure set is unreadable")
        return None
    required = [[f"reports/gate0/{doc['decision_registration_id']}/outcomes.{e}" for e in ("json", "jsonl")]]
    if doc["level"] == "L2":
        if doc["selection"] is None:
            _add(errors, "FR-7", "selection", "an L2 registration names its L1 run")
            return None
        required.append([f"eval/exposure/{doc['selection']['l1_registration_id']}.json"])
    for choices in required:
        if all(_read(git, path) is None for path in choices):
            _add(errors, "FR-7", "exposure_set_sha256", f"{choices[0]} is missing at the commit")
            return None
    if gate0.pool_digest(exposed) != doc["exposure_set_sha256"]:
        _add(errors, "FR-7", "exposure_set_sha256", "differs from the exposure set at the commit")
    return exposed


def _listing(git: Any, *parts: str) -> dict[str, Any] | None:
    """Entries of a directory at the commit: empty if absent, None if unreadable."""
    if git.error:
        return None
    entry = git.resolve_path(list(parts))
    if entry is None:
        return {}
    return git.list_tree(entry[2]) if entry[1] == "tree" else None


def _check_digest_file(pool: dict[str, Any], git: Any, field: str, errors: Errors) -> None:
    """The public digest file ties every task to the pool and shows it can be graded."""
    path = f"eval/pools/{pool['pool_id']}.digest.json"
    doc = _read_json(git, path)
    keys = ("cluster_id", "subtask_id", *("prompt_sha256", "solution_sha256", "hidden_tests_sha256"))
    rows = doc.get("tasks") if isinstance(doc, dict) else None
    if (
        not isinstance(rows, list)
        or set(doc) != {"schema", "pool_id", "pool_sha256", "tasks"}
        or doc["schema"] != "rsia.cluster_pool_digest.v1"
        or doc["pool_id"] != pool["pool_id"]
        or not all(
            isinstance(row, dict) and set(row) == set(keys) and all(isinstance(v, str) for v in row.values())
            for row in rows
        )
    ):
        _add(errors, "FR-7", field, f"{path} is missing or malformed at the commit")
        return
    tasks = {(row["cluster_id"], row["subtask_id"]): row for row in rows}
    wanted = [(c["cluster_id"], s) for c in pool["clusters"] for s in c["subtasks"]]
    if len(tasks) != len(rows) or set(tasks) != set(wanted):
        _add(errors, "FR-7", field, f"{path} does not list exactly the tasks of the pool")
        return
    if doc["pool_sha256"] != gate0.pool_digest([c["cluster_id"] for c in pool["clusters"]]):
        _add(errors, "FR-7", field, f"pool_sha256 of {path} differs from the pool")
    for cluster in pool["clusters"]:
        content = [
            {k: v for k, v in tasks[cluster["cluster_id"], s].items() if k != "cluster_id"}
            for s in cluster["subtasks"]
        ]
        if gate0.jcs_sha256(content) != cluster["content_sha256"]:
            _add(errors, "FR-7", field, f"{path} differs from content_sha256 of {cluster['cluster_id']}")
            break
    if any(row["hidden_tests_sha256"] == EMPTY_SHA256 for row in rows):
        _add(errors, "FR-7", field, "a task without hidden tests cannot be graded at this level")
    for cid, sid in wanted:
        meta_path = f"eval/tasks/{cid}/{sid}/meta.json"
        if _read(git, meta_path) is None:
            continue
        meta = _read_json(git, meta_path)
        if not isinstance(meta, dict) or meta.get("schema") != "rsia.cluster_task.v1":
            _add(errors, "FR-7", field, f"{meta_path} is not a code task")
            break


def _check_all_dev_pools(holdout: dict[str, Any], git: Any, errors: Errors) -> None:
    """No development pool in the commit may reach into the holdout pool."""
    entries = _listing(git, "eval", "pools")
    if entries is None:
        _add(errors, "FR-7", "pools", "eval/pools cannot be listed")
        return
    for name, (_, kind, _) in sorted(entries.items()):
        if kind == "tree" or not name.endswith(".json") or name.endswith((".digest.json", ".verify.json")):
            continue
        raw = _read(git, f"eval/pools/{name}")
        try:
            pool = gate0._parse_cluster_pool(raw, name)[0] if raw is not None else None
        except (ValueError, RecursionError):
            pool = None
        if pool is None:
            _add(errors, "FR-7", "pools", f"eval/pools/{name} is not a readable pool")
            continue
        if pool["kind"] != "dev":
            continue
        for key in ("repo_url", "cluster_id", "dedup_group"):
            if {c[key] for c in pool["clusters"]} & {c[key] for c in holdout["clusters"]}:
                _add(errors, "FR-7", "pools", f"eval/pools/{name} shares a {key} with the holdout pool")


def _registrations(git: Any, errors: Errors, cls: str) -> dict[str, dict[str, Any]] | None:
    """Funnel registrations at the commit, by file stem."""
    entries = _listing(git, "eval", "registrations")
    found: dict[str, dict[str, Any]] = {}
    for name, (_, kind, _) in sorted((entries or {}).items()):
        if kind == "tree" or not name.endswith(".json"):
            continue
        doc = _read_json(git, f"eval/registrations/{name}")
        if doc is None:
            entries = None
        elif isinstance(doc, dict) and doc.get("schema") == "rsia.funnel_registration.v1":
            found[name[: -len(".json")]] = doc
    if entries is None:
        _add(errors, cls, "eval/registrations", "a file there cannot be read")
        return None
    return found


def _check_earlier_runs(doc: dict[str, Any], git: Any, errors: Errors) -> None:
    """At L2, a run whose report is committed must show what it exposed.

    A registration without a report directory has not handed in its files yet.
    """
    def reject(message: str) -> None:
        _add(errors, "FR-7", "exposure_set_sha256", message)

    others = _registrations(git, errors, "FR-7")
    reports = _listing(git, "reports", "experiments")
    if reports is None:
        reject("reports/experiments cannot be listed")
    for rid, other in (others or {}).items():
        if rid == doc["registration_id"] or other.get("level") not in LEVELS or rid not in (reports or {}):
            continue
        if _read(git, f"eval/exposure/{rid}.json") is None:
            reject(f"eval/exposure/{rid}.json is missing at the commit")
    runs, reports = _listing(git, "eval", "gate0"), _listing(git, "reports", "gate0")
    if runs is None or reports is None:
        reject("eval/gate0 or reports/gate0 cannot be listed")
        return
    for name, (_, kind, _) in sorted(runs.items()):
        if kind != "tree" or name not in reports or _read(git, f"eval/gate0/{name}/registration.json") is None:
            continue
        if all(_read(git, f"reports/gate0/{name}/outcomes.{e}") is None for e in ("json", "jsonl")):
            reject(f"reports/gate0/{name} has no outcome table")


def _check_shape_of_sample(doc: dict[str, Any], errors: Errors) -> None:
    level = LEVELS.get(doc["level"])
    urls = {}
    for kind in ("dev", "holdout"):
        listed = [r["repo_url"] for r in doc[f"{kind}_repositories"]]
        urls[kind] = set(listed)
        if len(urls[kind]) != len(listed):
            _add(errors, "FR-6", f"{kind}_repositories", "a repository is listed twice")
    if len(urls["dev"]) < MIN_DEV_REPOSITORIES:
        _add(errors, "FR-6", "dev_repositories", f"needs at least {MIN_DEV_REPOSITORIES}")
    if len(urls["holdout"]) != HOLDOUT_REPOSITORIES:
        _add(errors, "FR-6", "holdout_repositories", f"needs exactly {HOLDOUT_REPOSITORIES}")
    if urls["dev"] & urls["holdout"]:
        _add(errors, "FR-6", "holdout_repositories", "shares a repository with dev_repositories")
    if level:
        for field in ("n", "k"):
            if doc[field] != level[field]:
                _add(errors, "FR-6", field, f"must be {level[field]} at {doc['level']}")
        if len(doc["clusters"]) != level["n"]:
            _add(errors, "FR-6", "clusters", f"must list {level['n']} clusters")
    if len(set(doc["clusters"])) != len(doc["clusters"]):
        _add(errors, "FR-6", "clusters", "a cluster is listed twice")
    try:
        digest = gate0.pool_digest(doc["clusters"])
    except ValueError:
        digest = None
    if digest != doc["clusters_sha256"]:
        _add(errors, "FR-6", "clusters_sha256", "differs from the digest of clusters")


def _check_fixture_seeds(doc: dict[str, Any], errors: Errors) -> None:
    for field, digest in (
        ("sampler_commitment.seed_sha256", doc["sampler_commitment"]["seed_sha256"]),
        ("signflip_seed_sha256", doc["signflip_seed_sha256"]),
    ):
        if digest in FIXTURE_SEED_DIGESTS:
            _add(errors, "FR-6", field, "commits to a fixture seed; only templates may")


def _sampler_seed(doc: dict[str, Any], git: Any, errors: Errors) -> str | None:
    """The sampler seed, checked against both commitments; never echoed."""
    path = f"eval/registrations/{doc['registration_id']}.seeds.json"
    seeds = _read_json(git, path)
    keys = ("sampler_seed", "signflip_seed")
    try:
        if not isinstance(seeds, dict) or set(seeds) != set(keys):
            raise ValueError
        digests = [sampler.seed_digest(sampler.validate_seed(seeds[k], require_str=True)) for k in keys]
    except ValueError:  # SamplerError is one
        _add(errors, "FR-6", "sampler_commitment.seed_sha256", f"{path} is missing or malformed")
        return None
    ok = True
    for field, digest, expected in (
        ("sampler_commitment.seed_sha256", digests[0], doc["sampler_commitment"]["seed_sha256"]),
        ("signflip_seed_sha256", digests[1], doc["signflip_seed_sha256"]),
    ):
        if digest != expected:
            _add(errors, "FR-6", field, "differs from the digest of the seed file")
            ok = False
    return seeds["sampler_seed"] if ok else None


def _check_fr6_fr7(doc: dict[str, Any], git: Any, errors: Errors) -> None:
    _check_shape_of_sample(doc, errors)
    pools = {kind: _read_pool(doc, git, kind, errors) for kind in ("dev", "holdout")}
    exposed = _exposure(doc, git, errors)
    seed = _sampler_seed(doc, git, errors)
    for kind, pool in pools.items():
        if pool:
            _check_digest_file(pool, git, f"pools.{kind}_pool_id", errors)
    if doc["level"] == "L2":
        _check_earlier_runs(doc, git, errors)
        if pools["holdout"]:
            _check_all_dev_pools(pools["holdout"], git, errors)
    dev, holdout = pools["dev"], pools["holdout"]
    if dev and holdout:
        for key in ("repo_url", "cluster_id", "dedup_group"):
            if {c[key] for c in dev["clusters"]} & {c[key] for c in holdout["clusters"]}:
                _add(errors, "FR-7", "pools", f"the two pools share a {key}")
    level = doc["level"]
    if level not in LEVELS:
        return
    source = dev if level == "L1" else holdout
    if source is None:
        return  # rejected under FR-7 already
    ids = [c["cluster_id"] for c in source["clusters"]]
    if gate0.pool_digest(ids) != doc["sampler_commitment"]["pool_sha256"]:
        _add(errors, "FR-7", "sampler_commitment.pool_sha256", "differs from the digest of the drawn pool")
    if set(doc["clusters"]) - set(ids):
        _add(errors, "FR-7", "clusters", "a cluster is not in the pool of the level")
    if level == "L2" and exposed is None:
        return  # rejected under FR-7 already
    if level == "L2" and set(doc["clusters"]) & exposed:
        _add(errors, "FR-7", "clusters", "a cluster is already exposed")
    by_repo: dict[str, list[str]] = {}
    for cluster in source["clusters"]:
        by_repo.setdefault(cluster["repo_url"], []).append(cluster["cluster_id"])
    if level == "L2":
        short = [u for u, c in by_repo.items() if len(set(c) - exposed) < MIN_UNEXPOSED_PER_HOLDOUT]
        if short:
            _add(errors, "FR-6", "clusters", f"fewer than {MIN_UNEXPOSED_PER_HOLDOUT} unexposed clusters in a holdout repository")
    if seed is None:
        return  # rejected under FR-6 already
    try:
        drawn = sampler.draw_stratified(
            by_repo, seed, LEVELS[level]["purpose"], LEVELS[level]["n"],
            exposed_ids=sorted(exposed) if level == "L2" else None,
        )["clusters"]
    except ValueError:
        _add(errors, "FR-6", "clusters", "the draw cannot be made from the pool")
        return
    if set(drawn) != set(doc["clusters"]):
        _add(errors, "FR-6", "clusters", "not the draw of this seed and purpose")


# --- FR-5: the caps and the decision run -------------------------------------


def _nearest_rank_p90(values: list[int]) -> int:
    return sorted(values)[(9 * len(values) + 9) // 10 - 1]


def _ceil_to(numerator: int, denominator: int, step: int) -> int:
    """numerator / denominator rounded up to a multiple of step, in integers."""
    return -(-numerator // (denominator * step)) * step


def usage_prices(doc: dict[str, Any]) -> dict[str, tuple[str, int]] | None:
    """{usage category: (input or output, micros per Mtok)} of the price snapshot."""
    snapshot = doc["cost_metric"].get("price_snapshot")
    if not isinstance(snapshot, dict):
        return None
    prices = {
        "input": ("input", snapshot["input_micros_per_mtok"]),
        "output": ("output", snapshot["output_micros_per_mtok"]),
    }
    for item in snapshot["other_categories"]:
        name = item.get("category")
        if name is None or name in prices or item.get("kind") not in ("input", "output"):
            return None
        prices[name] = (item["kind"], item.get("micros_per_mtok"))
    if not all(gate0.is_exact_int(p) and p >= 0 for _, p in prices.values()):
        return None
    return prices if set(CACHE_CATEGORIES) <= set(prices) else None


def _pilot_p90(rows: list[dict[str, Any]], value: Any) -> int:
    """The larger of the two arms' nearest-rank P90 over the valid pilot runs."""
    valid = [r for r in rows if not r["invalid_reason"]]
    return max(
        _nearest_rank_p90([value(r) for r in valid if r["arm"] == arm]) for arm in {r["arm"] for r in valid}
    )


def c_cap_usd_micros(rows: list[dict[str, Any]], prices: dict[str, tuple[str, int]]) -> int:
    """C_cap of a pilot: 1.4375 (23/16) x the larger P90 cost, rounded up to $0.10.

    Costs stay exact integers, in millionths of a micro-dollar, until this one
    rounding. A registration generator calls this rather than its own copy.
    """
    cost = _pilot_p90(rows, lambda r: sum(n * prices[k][1] for k, n in r["usage_by_category"].items()))
    return _ceil_to(23 * cost, 16 * 1_000_000, 100_000)


def _pilot_rows(git: Any, run_id: str, categories: set[str]) -> list[dict[str, Any]] | None:
    raw = _read(git, f"reports/gate0/{run_id}/outcomes.jsonl")
    if raw is None:
        return None
    rows = []
    try:
        for line in raw.decode("utf-8").splitlines():
            if not line.strip():
                continue
            row = gate0.loads_strict_json(line)
            if row["part"] != "pilot":
                continue
            if not all(isinstance(row[k], str) for k in ("arm", "cluster_id", "invalid_reason", "truncation_reason")):
                return None
            if row["invalid_reason"] == "":
                usage = row["usage_by_category"]
                if set(usage) != categories or not all(gate0.is_exact_int(v) and v >= 0 for v in usage.values()):
                    return None
            rows.append(row)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return None
    return rows


def _pilot_defect(rows: list[dict[str, Any]]) -> str | None:
    """What the outcome table alone shows about usability (plan2:RV-106)."""
    arms = sorted({r["arm"] for r in rows})
    per_arm = PILOT_CLUSTERS * PILOT_RUNS_PER_ARM
    if len(arms) != 2 or any(sum(r["arm"] == a for r in rows) != per_arm for a in arms):
        return "the pilot did not finish"
    invalid = {r["cluster_id"] for r in rows if r["invalid_reason"]}
    if len({r["cluster_id"] for r in rows} - invalid) < MIN_VALID_PILOT_CLUSTERS:
        return "too few valid pilot clusters"
    for arm in arms:
        cut = sum(r["arm"] == arm and r["truncation_reason"] in PILOT_CUTS for r in rows)
        if 10 * cut > per_arm:
            return "the pilot truncation rate is above 10%"
    return None


def _check_fr5(doc: dict[str, Any], git: Any, root: Path, errors: Errors, pending: list[str]) -> None:
    prices = usage_prices(doc)
    if prices is None:
        _add(errors, "FR-5", "cost_metric.price_snapshot", "needs the three cache categories, each priced")
        return
    run_id = doc["decision_registration_id"]
    ref = f"refs/tags/eval-config-gate0-{run_id}-main"
    tagged = gate0._run_git(root, ["rev-parse", "--verify", "--quiet", ref]).returncode == 0
    expected: dict[str, int] = {}
    if tagged:
        raw = _read(gate0._GitCommitReader(root, ref), f"reports/gate0/{run_id}/caps.json")
        try:
            if raw is None or budget.parse_gate0_caps(raw, "caps.json")[0] != run_id:
                raise ValueError
        except (ValueError, RecursionError):
            _add(errors, "FR-5", "caps", "caps.json of the decision run is missing or unreadable at its main tag")
            return
        data = gate0.loads_strict_json(raw)
        expected = {k: data[k] for k in ("cap_in", "cap_out")}
    rows = _pilot_rows(git, run_id, set(prices))
    valid = [r for r in rows or () if not r["invalid_reason"]]
    arms = sorted({r["arm"] for r in valid})
    if len(arms) != 2:
        _add(errors, "FR-5", "caps", "the pilot outcomes of the decision run are missing or unreadable")
        return

    expected["c_cap_usd_micros"] = c_cap_usd_micros(rows, prices)
    if not tagged:
        defect = _pilot_defect(rows)
        if defect is not None:
            _add(errors, "FR-5", "decision_registration_id", f"not usable: {defect}")
        for field, side in (("cap_in", "input"), ("cap_out", "output")):
            tokens = _pilot_p90(rows, lambda r: sum(n for k, n in r["usage_by_category"].items() if prices[k][0] == side))
            expected[field] = _ceil_to(23 * tokens, 16, 10_000)
        pending.append(USABILITY_CHECK)
    for field, value in expected.items():
        if doc["caps"][field] != value:
            _add(errors, "FR-5", f"caps.{field}", "differs from the value of the decision run")


# --- FR-8 and FR-14: arms, candidates, baseline and delivery ----------------


def _entries(doc: dict[str, Any]) -> list[tuple[str, str, dict[str, Any]]]:
    """(field, arm or candidate name, entry) of every arm and candidate."""
    return [(f"arms[{i}]", e["arm"], e) for i, e in enumerate(doc["arms"])] + [
        (f"candidates[{i}]", e["candidate_id"], e) for i, e in enumerate(doc["candidates"] or ())
    ]


def _arm(doc: dict[str, Any], name: str) -> dict[str, Any] | None:
    return next((e for e in doc["arms"] if e["arm"] == name), None)


def _selected(doc: dict[str, Any], git: Any, errors: Errors) -> dict[str, Any] | None:
    """The candidate the L1 run selected, as its registration lists it."""
    selection = doc["selection"]
    if selection is None:
        _add(errors, "FR-8", "selection", "an L2 registration names its L1 run")
        return None
    l1_id = selection["l1_registration_id"]
    raw = _read(git, f"reports/experiments/{l1_id}/selection.json")
    if raw is None or hashlib.sha256(raw).hexdigest() != selection["selection_sha256"]:
        _add(errors, "FR-8", "selection.selection_sha256", "selection.json is missing or differs")
        return None
    chosen = _read_json(git, f"reports/experiments/{l1_id}/selection.json")
    l1 = _read_json(git, f"eval/registrations/{l1_id}.json")
    try:
        if (l1["level"], l1["phase"], l1["registration_id"]) != ("L1", doc["phase"], l1_id):
            raise KeyError
        return next(c for c in l1["candidates"] if c["candidate_id"] == chosen["selected_candidate_id"])
    except (KeyError, TypeError, StopIteration):
        _add(errors, "FR-8", "selection", "the L1 registration or its selected candidate is unreadable")
        return None


def _check_policy_files(doc: dict[str, Any], git: Any, errors: Errors) -> None:
    for field, _, entry in _entries(doc):
        digest = entry["memory_policy_digest"]
        if digest is None:
            continue
        path = f"eval/registrations/{doc['registration_id']}.policies/{digest}.json"
        raw = _read(git, path) if gate0.RE_HEX64.fullmatch(digest) else None
        try:
            ok = (
                raw is not None
                and hashlib.sha256(raw).hexdigest() == digest
                and gate0.jcs_bytes(gate0.loads_strict_json(raw)) == raw
            )
        except (ValueError, RecursionError):
            ok = False
        if not ok:
            _add(errors, "FR-8", f"{field}.memory_policy_digest", "no matching policy file at the commit")


def _check_fr8(doc: dict[str, Any], git: Any, errors: Errors) -> None:
    def reject(field: str, message: str) -> None:
        _add(errors, "FR-8", field, message)

    phase, level = doc["phase"], doc["level"]
    if phase not in L2_ARMS or level not in LEVELS:
        return  # rejected under FR-2
    if doc["baseline"] is None:
        reject("baseline", "is required")
    for field, _, entry in _entries(doc):
        if entry["eval_arm_sha256"] is None:
            reject(f"{field}.eval_arm_sha256", "is required")
    _check_policy_files(doc, git, errors)
    names = [e["arm"] for e in doc["arms"]]
    wanted = ("A",) if level == "L1" else L2_ARMS[phase]
    if sorted(names) != sorted(wanted):
        reject("arms", f"must be exactly {', '.join(wanted)}")
        return
    control = _arm(doc, "A")
    policy = {name: _arm(doc, name)["memory_policy_digest"] for name in names}
    if level == "L1":
        candidates = doc["candidates"] or []
        if doc["control_arm"] != "A":
            reject("control_arm", "must be A")
        if doc["selection"] is not None:
            reject("selection", "must be null at L1")
        if not 1 <= len(candidates) <= MAX_L1_CANDIDATES:
            reject("candidates", f"needs 1 to {MAX_L1_CANDIDATES}")
        ids = [c["candidate_id"] for c in candidates]
        if len(set(ids)) != len(ids) or not all(gate0._is_valid_registration_id(i) for i in ids):
            reject("candidates", "ids must be distinct and path-safe")
        if policy["A"] is not None:
            reject("arms", "the control arm has no memory policy")
        policies = [c["memory_policy_digest"] for c in candidates]
        if phase == "A-2":
            if None in policies or len(set(policies)) != len(policies):
                reject("candidates", "each A-2 candidate is a different memory policy")
            if policies and policies[0] != INITIAL_POLICY_SHA256:
                reject("candidates[0].memory_policy_digest", "the first candidate is the initial policy")
            if any(c["bundle_digest"] != control["bundle_digest"] for c in candidates):
                reject("candidates", "A-2 candidates keep the baseline bundle")
        elif any(p is not None for p in policies):
            reject("candidates", "A-3 candidates have no memory policy")
        return
    if doc["candidates"] is not None or doc["control_arm"] is not None:
        reject("candidates", "candidates and control_arm must be null at L2")
    bundle = {name: _arm(doc, name)["bundle_digest"] for name in names}
    selected = _selected(doc, git, errors)
    if phase == "A-2":
        if _arm(doc, "Mem-Min")["eval_arm_sha256"] != control["eval_arm_sha256"]:
            reject("arms", "Mem-Min loads the arm file of A")
        if any(bundle[n] != bundle["A"] for n in names):
            reject("arms", "all four arms keep the baseline bundle")
        if policy["A"] is not None or policy["Mem-Min"] is not None:
            reject("arms", "A and Mem-Min have no memory policy")
        if policy["B0"] is None or policy["B0"] != policy["B0x"]:
            reject("arms", "B0 and B0x share one memory policy")
        elif selected and policy["B0"] != selected.get("memory_policy_digest"):
            reject("arms", "B0 does not carry the policy of the selected candidate")
        return
    if bundle["B0"] != bundle["A"]:
        reject("arms", "B0 keeps the baseline bundle")
    if selected and not bundle["C"] == bundle["B0+C"] == selected.get("bundle_digest"):
        reject("arms", "C and B0+C carry the bundle of the selected candidate")
    if any(policy[n] is not None for n in ("A", "B1", "C")):
        reject("arms", "A, B1 and C have no memory policy")
    others = _registrations(git, errors, "FR-8") or {}
    earlier = [
        e.get("memory_policy_digest")
        for o in others.values()
        if (o.get("phase"), o.get("level")) == ("A-2", "L2") and isinstance(o.get("arms"), list)
        for e in o["arms"]
        if isinstance(e, dict) and e.get("arm") == "B0"
    ]
    if policy["B0"] is None or policy["B0"] != policy["B0+C"] or policy["B0"] not in earlier:
        reject("arms", "B0 and B0+C carry the policy of B0 in the A-2 L2 registration")


def _check_origins(doc: dict[str, Any], errors: Errors) -> None:
    baseline, phase, level = doc["baseline"], doc["phase"], doc["level"]
    if baseline is None or phase not in L2_ARMS or level not in LEVELS:
        return  # rejected under FR-8 or FR-2
    kind = baseline["kind"]
    if kind not in ("zero_skill", "active_release"):
        _add(errors, "FR-14", "baseline.kind", "must be zero_skill or active_release")
        return
    special = {"B1": "static_harness", "C": "candidate", "B0+C": "candidate"}
    known = ("A",) if level == "L1" else L2_ARMS[phase]
    for field, name, entry in _entries(doc):
        if not field.startswith("candidates") and name not in known:
            continue  # rejected under FR-8
        if field.startswith("candidates"):
            wanted = kind if phase == "A-2" else "candidate"
        else:
            wanted = special.get(name, kind)
        if entry["origin"] != wanted:
            _add(errors, "FR-14", f"{field}.origin", f"must be {wanted}")
    control = _arm(doc, "A")
    if control and control["bundle_digest"] != baseline["bundle_digest"]:
        _add(errors, "FR-14", "baseline.bundle_digest", "differs from the bundle of arm A")


def _check_hook_config(doc: dict[str, Any], git: Any, errors: Errors) -> None:
    found: Errors = []
    gate0._check_r18(doc, git, found)
    for item in found:
        _add(errors, "FR-14", item["field"], item["message"])
    folder = [*gate0.HOST_CONFIG_DIR, doc["registration_id"]]
    for name in gate0.HOST_CONFIG_FILES:
        raw = None if git.error else gate0._read_file_at(git, [*folder, name])
        texts = [(raw or b"").decode("utf-8", errors="replace")]
        try:  # an escaped spelling only shows in the canonical form
            texts.append(gate0.jcs_bytes(gate0.loads_strict_json(raw or b"")).decode("utf-8"))
        except (ValueError, RecursionError):
            pass
        # Short arm names such as A would match inside words, so whole tokens only.
        for entry in doc["arms"]:
            token = rf"(?<![\w+-]){re.escape(entry['arm'])}(?![\w+-])"
            if any(re.search(token, text) for text in texts):
                _add(errors, "FR-14", "exec_profile.harness.hook_config_sha256", f"{name} contains an arm name")
                return


def _check_static_harness(doc: dict[str, Any], git: Any, errors: Errors) -> None:
    def reject(message: str) -> None:
        _add(errors, "FR-14", "static_harness", message)

    value, level = doc["static_harness"], doc["level"]
    if doc["phase"] == "A-2":
        if value is not None:
            reject("must be null in A-2")
        return
    if doc["phase"] != "A-3" or level not in LEVELS:
        return
    if value is None:
        reject("is required in A-3")
        return
    if level == "L2" and doc["selection"] is None:
        return  # rejected under FR-7 and FR-8
    l1_id = doc["registration_id"] if level == "L1" else doc["selection"]["l1_registration_id"]
    if value["file"] != f"eval/static-harness/{l1_id}.skill.md":
        reject("file is not the harness of the L1 registration")
    raw = _read(git, value["file"]) if value["file"].startswith("eval/static-harness/") else None
    if raw is None or hashlib.sha256(raw).hexdigest() != value["sha256"]:
        reject("the source file is missing or its digest differs")
    else:
        try:
            units = len(raw.decode("utf-8").encode("utf-16-le")) // 2
        except UnicodeDecodeError:
            units = MAX_SKILL_UTF16_UNITS + 1
        if units > MAX_SKILL_UTF16_UNITS:
            reject(f"the source is longer than {MAX_SKILL_UTF16_UNITS} UTF-16 units")
    if not (value["author"].strip() and value["reviewer"].strip()):
        reject("author and reviewer are required")
    allowed = ("self",) if value["author"] == value["reviewer"] else ("self", "independent")
    if value["review_level"] not in allowed:
        reject(f"review_level must be {' or '.join(allowed)}")
    if level == "L2":
        l1 = _read_json(git, f"eval/registrations/{l1_id}.json")
        if not isinstance(l1, dict) or l1.get("static_harness") != value:
            reject("differs from the L1 registration")


# --- FR-12 and FR-13: authorization and capacity ----------------------------


def _authorization(doc: dict[str, Any], git: Any, line: str, errors: Errors) -> dict[str, Any] | None:
    """The authorization file the registration names by digest (plan2:D-121)."""
    base = budget.canonical_relative_path(line)
    stem = base.rsplit("/", 1)[1][: -len(".json")]
    for name in sorted(_listing(git, "eval", "budget") or {}):
        if not re.fullmatch(rf"{re.escape(stem)}(-s[0-9]+)?\.json", name):
            continue
        raw = _read(git, f"eval/budget/{name}")
        if raw is None or hashlib.sha256(raw).hexdigest() != doc["budget_authorization_sha256"]:
            continue
        data = _read_json(git, f"eval/budget/{name}")
        if (
            not isinstance(data, dict)
            or data.get("budget_line") != line
            or data.get("registration_id") != doc["registration_id"]
            or not gate0.is_exact_int(data.get("limit_usd_micros"))
        ):
            _add(errors, "FR-12", "budget_authorization_sha256", f"{name} is not the {line} authorization of this registration")
            return None
        return data
    _add(errors, "FR-12", "budget_authorization_sha256", f"no {line} authorization file has this digest")
    return None


def _check_fr12_fr13(doc: dict[str, Any], git: Any, sha: str, errors: Errors) -> None:
    found: Errors = []
    gate0._check_r15(doc, found)
    gate0._check_r17(doc, git, found)
    for item in found:
        _add(errors, "FR-12", item["field"], item["message"])
    path = f"eval/registrations/{doc['registration_id']}.authorization.json"
    record = _read_json(git, path)
    if not isinstance(record, dict) or record.get("registration_sha256") != sha:
        _add(errors, "FR-12", "authorization_record", f"{path} is missing or names another registration")
    line = BUDGET_LINES.get((doc["phase"], doc["level"]))
    if line is None:
        return  # rejected under FR-2
    authorization = _authorization(doc, git, line, errors)
    if authorization is None:
        return
    c_cap, limit = doc["caps"]["c_cap_usd_micros"], authorization["limit_usd_micros"]
    if c_cap <= 0:
        _add(errors, "FR-13", "caps.c_cap_usd_micros", "must be positive")
    elif doc["level"] == "L1":
        if limit // (120 * c_cap) == 0:
            _add(errors, "FR-13", "caps.c_cap_usd_micros", "the limit pays for no candidate")
    else:
        arms_limit = budget._part_amounts(authorization.get("parts")).get("arms")
        snapshot = doc["cost_metric"].get("price_snapshot")
        if arms_limit is None:
            _add(errors, "FR-12", "budget_authorization_sha256", "the authorization has no arms part")
            return
        if not isinstance(snapshot, dict):
            return  # rejected under FR-5
        canary = budget.compute_canary_limit_usd_micros(
            snapshot["input_micros_per_mtok"], snapshot["output_micros_per_mtok"])
        need = len(doc["arms"]) * LEVELS["L2"]["n"] * LEVELS["L2"]["k"] * c_cap
        if need + canary > limit or need > arms_limit:
            _add(errors, "FR-13", "caps.c_cap_usd_micros", "the L2 run does not fit the authorization")


# --- entry points -----------------------------------------------------------


def _result(errors: Errors, unchecked: list[str], checks: list[str], sha: str | None, commit: str | None) -> dict[str, Any]:
    return {
        "valid": not errors and not unchecked and not checks,
        "errors": errors,
        "unchecked_classes": unchecked,
        "unchecked_checks": checks,
        "registration_sha256": sha,
        "commit": commit,
    }


def validate_registration_bytes(
    raw: bytes, *, repo_root: Path | str = ".", commit: str = "HEAD", template_mode: bool = False
) -> dict[str, Any]:
    root = Path(repo_root).resolve()
    errors: Errors = []
    sha = None
    try:
        doc = gate0.loads_strict_json(raw)
        sha = gate0.jcs_sha256(doc)
        _layer1(doc, root, errors)
    except (ValueError, RecursionError):
        _add(errors, "FR-1", "$", "not strict JSON")
    if errors:
        return _result(errors, list(ALL_CLASSES[1:]), [], sha, None)
    git = gate0._GitCommitReader(root, commit)
    pending: list[str] = []
    _check_fr2(doc, errors)
    _check_fr3(doc, errors)
    _check_fr4(doc, git, errors)
    _check_fr5(doc, git, root, errors, pending)
    _check_fr6_fr7(doc, git, errors)
    if not template_mode:
        _check_fixture_seeds(doc, errors)
    _check_fr8(doc, git, errors)
    _check_fr9(doc, errors)
    _check_fr10(doc, git, errors)
    _check_fr11(doc, git, errors)
    _check_fr12_fr13(doc, git, sha, errors)
    _check_origins(doc, errors)
    _check_hook_config(doc, git, errors)
    _check_static_harness(doc, git, errors)
    return _result(errors, [], pending, sha, git.commit_sha)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate a funnel registration (FR-1 to FR-14).")
    parser.add_argument("registration", type=Path)
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--commit", default="HEAD", help="commit that pins what the registration points to")
    args = parser.parse_args(argv)
    try:
        raw = args.registration.read_bytes()
    except OSError:
        errors: Errors = []
        _add(errors, "FR-1", "$", "registration file is unreadable")
        result = _result(errors, list(ALL_CLASSES[1:]), [], None, None)
    else:
        result = validate_registration_bytes(raw, repo_root=args.repo_root, commit=args.commit)
    print(json.dumps(result, indent=2, sort_keys=True))
    if result["errors"]:
        return 1
    return 0 if result["valid"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
