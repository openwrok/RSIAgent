#!/usr/bin/env python3
"""Validate a funnel registration, rsia.funnel_registration.v1 (plan2:P2-1, plan2:D-55).

FR-1 covers syntax, keys, JSON types and single-field formats and stops there.
The other classes are each checked on their own. Everything a registration
points to is read from the Git commit that pins it; whatever is missing or
unreadable is a rejection, and no default is assumed.

The budget and arm classes are not implemented yet, nor are some checks within
the other classes. Both are listed in the result, and no registration is
reported valid while either list is not empty.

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
SCHEMA = json.loads((_REPO / "eval" / "schema" / "rsia.funnel_registration.v1.json").read_text("utf-8"))

ALL_CLASSES = tuple(f"FR-{i}" for i in range(1, 15))
UNCHECKED = ("FR-5", "FR-8", "FR-12", "FR-13", "FR-14")
# Checks of the implemented classes that are still missing; drop each when done.
UNCHECKED_CHECKS = (
    "answer_task_pools",  # FR-7: a pool holding answer tasks
    "all_dev_pools_against_holdout",  # FR-7: every dev pool, not only the named one
    "exposure_files_complete",  # FR-7: earlier L2 runs and every Gate 0 outcome table
    "terms_snapshot_content",  # FR-3
)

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


# --- entry points -----------------------------------------------------------


def _result(errors: Errors, unchecked: tuple[str, ...], sha: str | None, commit: str | None) -> dict[str, Any]:
    return {
        "valid": not errors and not unchecked and not UNCHECKED_CHECKS,
        "errors": errors,
        "unchecked_classes": list(unchecked),
        "unchecked_checks": list(UNCHECKED_CHECKS),
        "registration_sha256": sha,
        "commit": commit,
    }


def validate_registration_bytes(raw: bytes, *, repo_root: Path | str = ".", commit: str = "HEAD") -> dict[str, Any]:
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
        return _result(errors, ALL_CLASSES[1:], sha, None)
    git = gate0._GitCommitReader(root, commit)
    _check_fr2(doc, errors)
    _check_fr3(doc, errors)
    _check_fr4(doc, git, errors)
    _check_fr6_fr7(doc, git, errors)
    _check_fr9(doc, errors)
    _check_fr10(doc, git, errors)
    _check_fr11(doc, git, errors)
    return _result(errors, UNCHECKED, sha, git.commit_sha)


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
        result = _result(errors, ALL_CLASSES[1:], None, None)
    else:
        result = validate_registration_bytes(raw, repo_root=args.repo_root, commit=args.commit)
    print(json.dumps(result, indent=2, sort_keys=True))
    if result["errors"]:
        return 1
    return 0 if result["valid"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
