"""Tests for the funnel registration schema, mapping and validator (plan2:P2-1, plan2:D-55)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "eval" / "schema" / "rsia.funnel_registration.v1.json"
GATE0_SCHEMA = ROOT / "eval" / "gate0" / "schema" / "rsia.gate0_registration.v1.json"
MAPPING = ROOT / "eval" / "funnel-mapping.md"

TOP_LEVEL = set(
    "schema registration_id phase level descriptive unit engine_commit l0_records "
    "decision_registration_id exec_profile cost_metric terms_snapshot caps dev_repositories "
    "holdout_repositories pools sampler_commitment n k clusters clusters_sha256 "
    "exposure_set_sha256 selection baseline static_harness arms candidates control_arm "
    "hypotheses alpha stopping canary signflip_seed_sha256 grader budget_authorization_sha256 "
    "network_allowlist credential_injection eval_root deletion_due_days".split()
)


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def objects(node: object):
    if isinstance(node, dict):
        if "properties" in node:
            yield node
        for value in node.values():
            yield from objects(value)
    elif isinstance(node, list):
        for value in node:
            yield from objects(value)


def field_paths(node: dict, prefix: str = ""):
    for branch in [node, *node.get("oneOf", [])]:
        if "items" in branch:
            yield from field_paths(branch["items"], prefix)
        for name, child in branch.get("properties", {}).items():
            yield prefix + name
            yield from field_paths(child, prefix + name + ".")


class FunnelSchemaTest(unittest.TestCase):
    def test_top_level_fields_are_all_required(self) -> None:
        schema = load(SCHEMA)
        self.assertEqual(set(schema["properties"]), TOP_LEVEL)
        self.assertEqual(set(schema["required"]), TOP_LEVEL)

    def test_every_object_is_closed(self) -> None:
        for node in objects(load(SCHEMA)):
            with self.subTest(keys=sorted(node["properties"])):
                self.assertIs(node["additionalProperties"], False)
                # As in Gate 0, a shadow_usd metric carries no price snapshot.
                optional = set(node["properties"]) - set(node["required"])
                self.assertIn(optional, (set(), {"price_snapshot"}))

    def test_shared_blocks_equal_the_gate0_schema(self) -> None:
        funnel, gate0 = load(SCHEMA)["properties"], load(GATE0_SCHEMA)["properties"]
        for name in ("exec_profile", "cost_metric", "terms_snapshot", "grader"):
            with self.subTest(name=name):
                self.assertEqual(funnel[name], gate0[name])


class FunnelMappingTest(unittest.TestCase):
    def rows(self) -> dict[str, str]:
        rows = {}
        for line in MAPPING.read_text(encoding="utf-8").splitlines():
            if line.startswith("| ") and not line.startswith(("| v4.7 object", "| ---")):
                name, rest = line.strip("| ").split(" | ", 1)
                rows[name] = rest
        return rows

    def test_the_four_objects_are_mapped(self) -> None:
        self.assertEqual(
            list(self.rows()),
            ["ExperimentPlan", "HoldoutManifest", "EvaluationTicket", "ExposureLedger"],
        )

    def test_every_registration_field_named_exists(self) -> None:
        known = set(field_paths(load(SCHEMA)))
        named = set(re.findall(r"`reg:([^`]+)`", MAPPING.read_text(encoding="utf-8")))
        self.assertGreater(len(named), 10)
        self.assertEqual(named - known, set())


FIXTURE_ID = "a2-l2-fixture"
L1_ID = "a2-l1-fixture"
DECISION_ID = "g0-fixture"
HEX = "ab" * 32
MODEL = "claude-sonnet-5-6"
L0_CASES = {"A-2": ["A2-02", "A1-07", "A1-06", "A2-01", "A2-18"]}
L0_CASES["A-3"] = [*L0_CASES["A-2"], "A3-05"]
PHASE_LEVELS = (("A-2", "L1"), ("A-2", "L2"), ("A-3", "L1"), ("A-3", "L2"))
TEMPLATE_DIR = ROOT / "eval" / "schema"
FIXTURE_DIR = TEMPLATE_DIR / "funnel-fixture"
MAIN_TAG = f"eval-config-gate0-{DECISION_ID}-main"
EVAL_ROOT = "/var/tmp/rsia-eval-root"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    previous, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


validator = load_module("funnel_validator_under_test", ROOT / "scripts" / "validate_funnel_registration.py")
sampler = load_module("funnel_test_sampler", ROOT / "scripts" / "sampler_sha256_rank.py")


def repos(kind: str, count: int) -> list[dict]:
    return [
        {"repo_url": f"https://example.org/{kind}-r{i}.git", "base_commit": f"{i:040x}"}
        for i in range(1, count + 1)
    ]


def pool(pool_id: str, kind: str, rows: list[dict], per_repo: int) -> dict:
    clusters = []
    for r, repo in enumerate(rows, start=1):
        for c in range(1, per_repo + 1):
            cid = f"{kind}-r{r}-c{c:02d}"
            clusters.append({
                "cluster_id": cid, **repo, "parent_template": "t", "source": "written",
                "exposure_status": "public_pretraining_unverified", "content_sha256": HEX,
                "dedup_group": cid, "subtasks": ["s1", "s2", "s3"],
            })
    return {"schema": "rsia.cluster_pool.v1", "pool_id": pool_id, "kind": kind, "clusters": clusters}


def probe_set() -> bytes:
    body = json.dumps({"model": MODEL, "max_tokens": 2000, "messages": [{"role": "user", "content": "1+1"}]})
    probes = [{"probe_id": f"p{i}", "body": body, "answer": "2"} for i in range(20)]
    return json.dumps({"schema": "rsia.canary_probe_set.v1", "probes": probes}).encode()


def encode(value: object) -> bytes:
    return value if isinstance(value, bytes) else (json.dumps(value, indent=2) + "\n").encode()


def sha(value: object) -> str:
    return hashlib.sha256(encode(value)).hexdigest()


def rid_of(phase: str, level: str) -> str:
    return f"{phase.replace('-', '').lower()}-{level.lower()}-fixture"


def policy(k1: int) -> bytes:
    """The JCS bytes of a memory policy."""
    return validator.gate0.jcs_bytes({
        "schema": "rsia.memory_policy.v1", "bm25plus": {"k1_milli": k1, "b_milli": 750, "delta_milli": 1000},
        "max_delivered": 5, "max_context_bytes": 4096,
    })


INITIAL_POLICY, CHOSEN_POLICY = policy(1200), policy(1300)
HOOKS = {"hooks.json": b'{"hooks": []}\n', "mcp.json": b'{"mcpServers": {}}\n'}
GRADER_FILE = b"Synthetic grader directory of the funnel fixture.\n"


def git_tree_sha(name: str, data: bytes) -> str:
    blob = hashlib.sha1(b"blob %d\0" % len(data) + data).digest()
    entry = b"100644 " + name.encode() + b"\0" + blob
    return hashlib.sha1(b"tree %d\0" % len(entry) + entry).hexdigest()


class Fixture:
    """A synthetic repository holding the four registrations and what they point to.

    `doc` is the one under test. Seeds are drawn at run time unless fixed
    fixture seeds are asked for, and only reach the temporary directory.
    """

    def __init__(self, root: Path, level: str = "L2", phase: str = "A-2", fixed_seeds: bool = False) -> None:
        self.root, self.level, self.phase = root, level, phase
        self.tagged = True
        self.files: dict[str, object] = {}
        self.tasks: dict[str, list[dict]] = {}
        self.dev = self.pool("pool-dev", "dev", repos("dev", 5), 8)
        self.holdout = self.pool("pool-holdout", "holdout", repos("holdout", 4), 20)
        self.exposed = ["holdout-r1-c01"]
        self.gate0_exposed = [f"dev-r{r}-c{c:02d}" for r in range(1, 6) for c in range(1, 6)]
        self.all_seeds = {
            key: {"sampler_seed": "1", "signflip_seed": "2"} if fixed_seeds else
            {k: str(secrets.randbits(64)) for k in ("sampler_seed", "signflip_seed")}
            for key in PHASE_LEVELS
        }
        self.seeds = self.all_seeds[phase, level]
        self.template = json.loads((ROOT / "eval/gate0/schema/template.registration.json").read_text())
        self.add_decision_run()
        self.add_host_config()
        self.add_l1_runs()
        self.docs = {key: self.registration(*key) for key in PHASE_LEVELS}
        self.doc = self.docs[phase, level]
        for doc in self.docs.values():
            self.add_authorization(doc)
        self.commit_to_pools()

    def pool(self, pool_id: str, kind: str, rows: list[dict], per_repo: int) -> dict:
        doc = pool(pool_id, kind, rows, per_repo)
        for cluster in doc["clusters"]:
            cid = cluster["cluster_id"]
            tasks = [
                {"subtask_id": s, **{
                    f"{name}_sha256": hashlib.sha256(f"{name} {cid} {s}".encode()).hexdigest()
                    for name in ("prompt", "solution", "hidden_tests")
                }}
                for s in cluster["subtasks"]
            ]
            self.tasks[cid] = tasks
            cluster["content_sha256"] = validator.gate0.jcs_sha256(tasks)
        return doc

    def digest_file(self, doc: dict) -> dict:
        return {
            "schema": "rsia.cluster_pool_digest.v1", "pool_id": doc["pool_id"],
            "pool_sha256": sampler.pool_digest([c["cluster_id"] for c in doc["clusters"]]),
            "tasks": [
                {"cluster_id": c["cluster_id"], **task}
                for c in doc["clusters"] for task in self.tasks.get(c["cluster_id"], ())
            ],
        }

    def add_decision_run(self) -> None:
        usage = {"input": 40000, "output": 20000, "cache_write_5m": 0, "cache_write_1h": 0, "cache_read": 1160000}
        self.pilot = [
            {"part": "pilot", "arm": arm, "cluster_id": cid, "run_index": run, "invalid_reason": "",
             "truncation_reason": "none", "usage_by_category": dict(usage)}
            for cid in self.gate0_exposed for arm in ("no_mem_matched", "mem_min") for run in (0, 1)
        ]
        self.files[f"eval/gate0/{DECISION_ID}/registration.json"] = {
            "registration_id": DECISION_ID,
            "decision_config": {"host_class": "claude-code", "model_version_string": MODEL},
        }
        self.files[f"reports/gate0/{DECISION_ID}/caps.json"] = {
            "schema": "rsia.gate0_caps.v1", "registration_id": DECISION_ID, "cap_in": 1730000,
            "cap_out": 30000, "c_cap_usd_micros": self.c_cap(), "pilot_outcomes_sha256": HEX,
        }

    def c_cap(self) -> int:
        return validator.c_cap_usd_micros(self.pilot, validator.usage_prices(self.template))

    def add_host_config(self) -> None:
        listed = (ROOT / "governance" / "host-config-paths.txt").read_text(encoding="utf-8")
        self.files["governance/host-config-paths.txt"] = listed.encode()
        moved = [line.strip() for line in listed.splitlines() if line.strip() and not line.startswith("#")]
        self.host_config = {**HOOKS, "moved-paths.json": encode(moved)}
        for key in PHASE_LEVELS:
            for name, data in self.host_config.items():
                self.files[f"eval/runner/host-config/{rid_of(*key)}/{name}"] = data
        self.files["eval/grader/README"] = GRADER_FILE

    def add_l1_runs(self) -> None:
        """What the two L1 runs leave behind for the L2 registrations."""
        for phase, chosen in (("A-2", "c2"), ("A-3", "k1")):
            l1 = rid_of(phase, "L1")
            self.files[f"reports/experiments/{l1}/selection.json"] = {
                "selected_candidate_id": chosen, "rule": "max_score", "scores": [], "not_run": [],
            }
        self.files[f"eval/exposure/{rid_of('A-2', 'L1')}.json"] = [{"cluster_id": c} for c in self.exposed]
        self.files[f"eval/exposure/{rid_of('A-3', 'L1')}.json"] = [{"cluster_id": "dev-r1-c01"}]
        for phase in ("A-2", "A-3"):
            self.files[f"eval/exposure/{rid_of(phase, 'L2')}.json"] = []

    def registration(self, phase: str, level: str) -> dict:
        rid, l2 = rid_of(phase, level), level == "L2"
        seq_base = 0
        l0 = []
        for seq, case in enumerate(L0_CASES[phase], start=seq_base + 1):
            path = f"reports/acceptance/{case}/20270530-{'1' * 12}-linux-x86_64-{seq:04d}.json"
            record = {
                "id": case, "commit_sha": "1" * 40, "platform": "linux-x86_64", "seq": seq,
                "executed_at_utc": "2027-05-30T00:00:00Z", "result": "pass",
                "measurements": {}, "evidence": [],
            }
            self.files[path] = record
            l0.append({"file": path, "sha256": sha(record)})
        probes = probe_set()
        if l2:
            self.files[f"eval/registrations/{rid}.canary-probes.json"] = probes
        profile = dict(self.template["exec_profile"])
        profile.update(host_class="claude-code", model_version_string=MODEL)
        profile["harness"] = {**profile["harness"], "hook_config_sha256": validator.gate0.host_config_digest(self.host_config)}
        hypotheses = {"A-2": ["B0>A", "B0>B0x"],
                      "A-3": ["B0+C>A", "B0+C>B0", "B0+C>C", "B0+C>B1", "C>A", "C>B1"]}
        policies = {hashlib.sha256(p).hexdigest(): p for p in (INITIAL_POLICY, CHOSEN_POLICY)}
        initial, chosen = policies
        arms, candidates = self.arms(phase, level, initial, chosen)
        for entry in [*arms, *(candidates or ())]:
            digest = entry["memory_policy_digest"]
            if digest:
                self.files[f"eval/registrations/{rid}.policies/{digest}.json"] = policies[digest]
        static = None
        if phase == "A-3":
            harness = f"eval/static-harness/{rid_of('A-3', 'L1')}.skill.md"
            self.files[harness] = b"Run the project tests before finishing.\n"
            static = {"file": harness, "sha256": sha(self.files[harness]), "author": "author-a",
                      "reviewer": "reviewer-b", "author_minutes": 60, "review_minutes": 30,
                      "review_level": "independent"}
        selection = None
        if l2:
            l1 = rid_of(phase, "L1")
            selection = {"l1_registration_id": l1,
                         "selection_sha256": sha(self.files[f"reports/experiments/{l1}/selection.json"])}
        return {
            "schema": "rsia.funnel_registration.v1", "registration_id": rid,
            "phase": phase, "level": level, "descriptive": True, "unit": "cluster",
            "engine_commit": "1" * 40, "l0_records": l0,
            "decision_registration_id": DECISION_ID, "exec_profile": profile,
            "cost_metric": self.template["cost_metric"],
            "terms_snapshot": [dict(t) for t in self.template["terms_snapshot"]],
            "caps": {"cap_in": 1730000, "cap_out": 30000, "c_cap_usd_micros": self.c_cap()},
            "dev_repositories": repos("dev", 5), "holdout_repositories": repos("holdout", 4),
            "pools": {"dev_pool_id": "pool-dev", "holdout_pool_id": "pool-holdout"},
            "sampler_commitment": {"algorithm": "rsia.sampler.sha256_rank.v1", "pool_sha256": "", "seed_sha256": ""},
            "n": 75 if l2 else 30, "k": 3 if l2 else 2, "clusters": [],
            "clusters_sha256": "", "exposure_set_sha256": "", "selection": selection,
            "baseline": {"kind": "zero_skill", "profile_id": "default", "bundle_digest": HEX, "audit_genesis_digest": HEX},
            "static_harness": static, "arms": arms, "candidates": candidates,
            "control_arm": None if l2 else "A",
            "hypotheses": hypotheses[phase] if l2 else None,
            "alpha": 0.05 if l2 else None, "stopping": "fixed_sample",
            "canary": {"probe_set_sha256": hashlib.sha256(probes).hexdigest(), "probes": 20, "k": 3, "checkpoints": 4} if l2 else None,
            "signflip_seed_sha256": "",
            "grader": {"dir": "eval/grader", "tree_sha": git_tree_sha("README", GRADER_FILE), "timeout_secs": 600},
            "budget_authorization_sha256": "",
            "network_allowlist": self.template["network_allowlist"],
            "credential_injection": "egress_proxy", "eval_root": EVAL_ROOT, "deletion_due_days": 7,
        }

    def arms(self, phase: str, level: str, initial: str, chosen: str) -> tuple[list, list | None]:
        def arm(name: str, origin: str = "zero_skill", bundle: str = HEX, memory: str | None = None,
                file_digest: str = HEX) -> dict:
            return {"arm": name, "origin": origin, "bundle_digest": bundle,
                    "memory_policy_digest": memory, "eval_arm_sha256": file_digest}

        def candidate(cid: str, origin: str, bundle: str, memory: str | None) -> dict:
            return {"candidate_id": cid, "origin": origin, "bundle_digest": bundle,
                    "memory_policy_digest": memory, "eval_arm_sha256": "ba" * 32}

        if level == "L1" and phase == "A-2":
            return [arm("A")], [candidate("c1", "zero_skill", HEX, initial), candidate("c2", "zero_skill", HEX, chosen)]
        if level == "L1":
            return [arm("A")], [candidate("k1", "candidate", "cd" * 32, None), candidate("k2", "candidate", "ce" * 32, None)]
        if phase == "A-2":
            return [arm("A"), arm("B0", memory=chosen, file_digest="b0" * 32),
                    arm("B0x", memory=chosen, file_digest="b1" * 32), arm("Mem-Min")], None
        return [
            arm("A"), arm("B0", memory=chosen, file_digest="b0" * 32),
            arm("B1", "static_harness", "be" * 32, None, "b2" * 32),
            arm("C", "candidate", "cd" * 32, None, "b3" * 32),
            arm("B0+C", "candidate", "cd" * 32, chosen, "b4" * 32),
        ], None

    def authorization(self, doc: dict, **changes: object) -> dict:
        line = validator.BUDGET_LINES[doc["phase"], doc["level"]]
        vba = validator.budget
        snapshot = doc["cost_metric"]["price_snapshot"]
        limit = 1_080_000_000 if doc["level"] == "L2" else 200_000_000
        canary = vba.compute_canary_limit_usd_micros(
            snapshot["input_micros_per_mtok"], snapshot["output_micros_per_mtok"])
        parts = [{"part": "canary", "limit_usd_micros": canary},
                 {"part": "arms", "limit_usd_micros": limit - canary}] if doc["level"] == "L2" else []
        return {
            "schema": vba.SCHEMA_VERSION, "budget_line": line, "registration_id": doc["registration_id"],
            "attempt": None, "limit_usd_micros": limit, "parts": parts,
            "exec_profile_sha256": validator.gate0.jcs_sha256(doc["exec_profile"]),
            "price_snapshot_sha256": vba.price_snapshot_digest(snapshot), "billing_scope": None,
            "authorized_at_utc": "2027-06-01T00:00:00Z", "approval_presence": "unenforced",
            "authorization_seq": 1, "supersedes_authorization_sha256": None,
            "prior_settled_usd_micros": 0, "prior_open_reserve_usd_micros": 0, **changes,
        }

    def add_authorization(self, doc: dict, **changes: object) -> None:
        """Write the authorization file of a registration and cite it."""
        content = self.authorization(doc, **changes)
        line = validator.BUDGET_LINES[doc["phase"], doc["level"]]
        self.files[validator.budget.canonical_relative_path(line)] = content
        doc["budget_authorization_sha256"] = sha(content)

    def commit_to_pools(self) -> None:
        """Fill every sampling commitment from the fixture's data."""
        exposed = sorted(set(self.exposed + self.gate0_exposed + ["dev-r1-c01"]))
        for key, doc in self.docs.items():
            l2, seeds = key[1] == "L2", self.all_seeds[key]
            source = self.holdout if l2 else self.dev
            by_repo: dict[str, list[str]] = {}
            for cluster in source["clusters"]:
                by_repo.setdefault(cluster["repo_url"], []).append(cluster["cluster_id"])
            drawn = sampler.draw_stratified(
                by_repo, seeds["sampler_seed"], "l2" if l2 else "l1", 75 if l2 else 30,
                exposed_ids=exposed if l2 else None,
            )
            doc["clusters"] = drawn["clusters"]
            doc["clusters_sha256"] = drawn["clusters_sha256"]
            doc["exposure_set_sha256"] = sampler.pool_digest(exposed)
            doc["sampler_commitment"]["pool_sha256"] = sampler.pool_digest([c["cluster_id"] for c in source["clusters"]])
            doc["sampler_commitment"]["seed_sha256"] = sampler.seed_digest(seeds["sampler_seed"])
            doc["signflip_seed_sha256"] = sampler.seed_digest(seeds["signflip_seed"])

    def tree(self) -> dict[str, bytes]:
        """Every file of the fixture repository, as bytes."""
        files = dict(self.files)
        for name, doc in (("pool-dev", self.dev), ("pool-holdout", self.holdout)):
            files[f"eval/pools/{name}.json"] = doc
            files[f"eval/pools/{name}.digest.json"] = self.digest_file(doc)
        for key, doc in self.docs.items():
            rid = rid_of(*key)
            files[f"eval/registrations/{rid}.seeds.json"] = self.all_seeds[key] if key != (self.phase, self.level) else self.seeds
            files[f"eval/registrations/{rid}.authorization.json"] = {
                "registration_sha256": validator.gate0.jcs_sha256(doc)}
        files[f"reports/gate0/{DECISION_ID}/outcomes.jsonl"] = "".join(
            json.dumps(row) + "\n" for row in self.pilot).encode()
        return {name: encode(value) for name, value in files.items()}

    def write(self, extra: dict[str, object] | None = None, drop: tuple[str, ...] = ()) -> str:
        files = self.tree()
        for key, doc in self.docs.items():
            files[f"eval/registrations/{rid_of(*key)}.json"] = encode(doc)
        files.update({name: encode(value) for name, value in (extra or {}).items()})
        for name in drop:
            del files[name]
        return commit_files(self.root, files, tag=MAIN_TAG if self.tagged else None)


def commit_files(root: Path, files: dict[str, bytes], tag: str | None) -> str:
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    git = ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.org",
           "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false",
           "-c", "core.autocrlf=false"]
    if not (root / ".git").exists():
        subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "-A", "-f"], check=True)
    subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "fixture"], check=True)
    if tag:
        subprocess.run([*git, "tag", "-f", tag], check=True, capture_output=True)
    return "HEAD"


class FunnelValidatorTest(unittest.TestCase):
    def fixture(self, level: str = "L2", phase: str = "A-2") -> Fixture:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name) / "repo"
        root.mkdir()
        return Fixture(root, level, phase)

    def check(self, fx: Fixture, raw: bytes | None = None, **write: object) -> dict:
        commit = fx.write(**write)
        raw = json.dumps(fx.doc).encode() if raw is None else raw
        result = validator.validate_registration_bytes(raw, repo_root=fx.root, commit=commit)
        text = json.dumps(result)
        for seed in fx.seeds.values():
            if len(seed) > 2:
                self.assertNotIn(seed, text)
        return result

    def only(self, cls: str, fx: Fixture, **write: object) -> None:
        result = self.check(fx, **write)
        self.assertEqual({e["class"] for e in result["errors"]}, {cls}, result["errors"])
        self.assertFalse(result["valid"])

    def test_well_formed_registrations_pass(self) -> None:
        for phase, level in PHASE_LEVELS:
            with self.subTest(phase=phase, level=level):
                result = self.check(self.fixture(level, phase))
                self.assertEqual(result["errors"], [])
                self.assertEqual((result["unchecked_classes"], result["unchecked_checks"]), ([], []))
                self.assertTrue(result["valid"])

    def test_command_line_exit_status(self) -> None:
        fx = self.fixture()
        for expected, level, tagged in ((0, "L2", True), (1, "L3", True), (2, "L2", False)):
            with self.subTest(expected=expected):
                fx.tagged, fx.doc["level"] = tagged, level
                fx.write()
                if not tagged:
                    subprocess.run(["git", "-C", str(fx.root), "tag", "-d", MAIN_TAG], check=True, capture_output=True)
                path = fx.root.parent / "registration.json"
                path.write_text(json.dumps(fx.doc))
                done = subprocess.run(
                    [sys.executable, "-I", "-B", str(ROOT / "scripts/validate_funnel_registration.py"),
                     str(path), "--repo-root", str(fx.root)],
                    capture_output=True, text=True, timeout=120,
                )
                self.assertEqual(done.returncode, expected, done.stdout + done.stderr)

    def test_fr1_structure(self) -> None:
        def missing(d): del d["caps"]
        def nested_missing(d): del d["exec_profile"]["loopback"]
        def unknown(d): d["arms"][0]["extra"] = 1
        def wrong_type(d): d["n"] = True
        def not_list(d): d["clusters"] = "c"
        def bad_digest(d): d["clusters_sha256"] = "AB"
        def injection(d): d["credential_injection"] = "env"
        def days(d): d["deletion_due_days"] = 8
        def traversal(d): d["decision_registration_id"] = "../x"
        for edit in (missing, nested_missing, unknown, wrong_type, not_list, bad_digest, injection, days, traversal):
            with self.subTest(edit=edit.__name__):
                fx = self.fixture()
                fx.write()
                edit(fx.doc)
                self.only("FR-1", fx)
        fx = self.fixture()
        for raw in (b"{", b"[]", b'{"level":"L1","level":"L2"}', b'{"alpha":NaN}'):
            with self.subTest(raw=raw):
                result = self.check(fx, raw=raw)
                self.assertEqual({e["class"] for e in result["errors"]}, {"FR-1"})
                self.assertEqual(result["unchecked_classes"], list(validator.ALL_CLASSES[1:]))

    def test_fr2(self) -> None:
        for field, value in (("descriptive", False), ("unit", "task"), ("phase", "A-4"), ("level", "L3")):
            with self.subTest(field=field):
                fx = self.fixture()
                fx.doc[field] = value
                self.only("FR-2", fx)

    def test_fr3(self) -> None:
        cases = [
            ("effort", ""), ("max_output_tokens", 0), ("host_class", "codex"),
            ("credential_kind", "subscription"), ("endpoint", "http://example.org/v1"),
        ]
        for field, value in cases:
            with self.subTest(field=field):
                fx = self.fixture("L1")
                fx.doc["exec_profile"][field] = value
                if field == "host_class":
                    fx.files[f"eval/gate0/{DECISION_ID}/registration.json"]["decision_config"][field] = value
                self.only("FR-3", fx)

    def test_fr4(self) -> None:
        path = f"eval/gate0/{DECISION_ID}/registration.json"
        fx = self.fixture()
        fx.doc["exec_profile"]["model_version_string"] = "claude-opus-5-6"
        self.only("FR-4", fx)
        fx = self.fixture("L1")
        fx.doc["exec_profile"]["model_version_string"] = "claude-haiku-5-5"
        self.assertEqual(self.check(fx)["errors"], [])  # L1 may use a cheaper model.
        fx.doc["exec_profile"]["host_class"] = "pi"
        self.only("FR-4", fx)
        for broken in ({}, {"registration_id": "other", "decision_config": {}}, b"{"):
            with self.subTest(broken=broken):
                self.only("FR-4", self.fixture(), extra={path: broken})

    def test_fr6(self) -> None:
        def n(fx): fx.doc["n"] = 30
        def k(fx): fx.doc["k"] = 2
        def four_dev(fx): fx.doc["dev_repositories"].pop()
        def repeated(fx): fx.doc["dev_repositories"].append(fx.doc["dev_repositories"][0])
        def three_holdout(fx): fx.doc["holdout_repositories"].pop()
        def shared(fx): fx.doc["dev_repositories"][0] = fx.doc["holdout_repositories"][0]
        def short(fx):
            fx.doc["clusters"].pop()
            fx.doc["clusters_sha256"] = sampler.pool_digest(fx.doc["clusters"])
        def swapped(fx):
            unused = sorted({c["cluster_id"] for c in fx.holdout["clusters"]} - set(fx.doc["clusters"]) - set(fx.exposed))
            same_repo = next(c for c in fx.doc["clusters"] if c.startswith(unused[0][:10]))
            fx.doc["clusters"][fx.doc["clusters"].index(same_repo)] = unused[0]
            fx.doc["clusters_sha256"] = sampler.pool_digest(fx.doc["clusters"])
        def digest(fx): fx.doc["clusters_sha256"] = HEX
        def seed(fx): fx.doc["sampler_commitment"]["seed_sha256"] = HEX
        def signflip(fx): fx.doc["signflip_seed_sha256"] = HEX
        for edit in (n, k, repeated, shared, short, swapped, digest, seed, signflip):
            with self.subTest(edit=edit.__name__):
                fx = self.fixture()
                edit(fx)
                classes = {e["class"] for e in self.check(fx)["errors"]}
                # A changed repository list also disagrees with the pool.
                self.assertIn("FR-6", classes)
                self.assertLessEqual(classes, {"FR-6", "FR-7"} if edit in (repeated, shared) else {"FR-6"})
        for edit in (four_dev, three_holdout):
            with self.subTest(edit=edit.__name__):
                fx = self.fixture()
                edit(fx)
                self.assertIn("FR-6", {e["class"] for e in self.check(fx)["errors"]})

    def test_fr6_holdout_needs_19_unexposed_clusters_per_repository(self) -> None:
        fx = self.fixture()
        fx.exposed += ["holdout-r2-c01", "holdout-r2-c02"]
        fx.files[f"eval/exposure/{L1_ID}.json"] = [{"cluster_id": c} for c in fx.exposed]
        while True:  # 18 are left there, so no L2 draw may need 19 of them
            try:
                fx.commit_to_pools()
                break
            except ValueError:  # every draw is redone, so every seed is redrawn
                for seeds in fx.all_seeds.values():
                    seeds["sampler_seed"] = str(secrets.randbits(64))
        self.only("FR-6", fx)

    def test_fr6_seed_file_must_be_readable(self) -> None:
        name = f"eval/registrations/{FIXTURE_ID}.seeds.json"
        fx = self.fixture()
        fx.write()
        (fx.root / name).unlink()
        seeds, fx.seeds = fx.seeds, {}
        result = validator.validate_registration_bytes(
            json.dumps(fx.doc).encode(), repo_root=fx.root, commit=self.recommit(fx))
        self.assertEqual({e["class"] for e in result["errors"]}, {"FR-6"})
        for broken in ({}, {**seeds, "extra": "1"}, {**seeds, "sampler_seed": 7}):
            with self.subTest(broken=sorted(broken)):
                other = self.fixture()
                self.only("FR-6", other, extra={name: broken})

    def recommit(self, fx: Fixture) -> str:
        git = ["git", "-C", str(fx.root), "-c", "user.name=t", "-c", "user.email=t@example.org"]
        subprocess.run([*git, "add", "-A"], check=True)
        subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "again"], check=True)
        return "HEAD"

    def test_fr7_pools(self) -> None:
        def pool_missing(fx): fx.doc["pools"]["holdout_pool_id"] = "pool-none"
        def wrong_kind(fx): fx.dev["kind"] = "holdout"
        def wrong_id(fx): fx.dev["pool_id"] = "pool-other"
        def not_a_pool(fx): fx.dev["extra"] = 1
        def dedup(fx): fx.dev["clusters"][0]["dedup_group"] = fx.holdout["clusters"][0]["dedup_group"]
        def base(fx): fx.dev["clusters"][0]["base_commit"] = "f" * 40
        def extra_repo(fx): fx.dev["clusters"][0]["repo_url"] = "https://example.org/dev-r9.git"
        def pool_commitment(fx): fx.doc["sampler_commitment"]["pool_sha256"] = HEX
        def exposure(fx): fx.doc["exposure_set_sha256"] = HEX
        for edit in (pool_missing, wrong_kind, wrong_id, not_a_pool, dedup, base, extra_repo, pool_commitment, exposure):
            with self.subTest(edit=edit.__name__):
                fx = self.fixture()
                edit(fx)
                self.only("FR-7", fx)

    def test_fr7_cluster_outside_its_pool_or_exposed(self) -> None:
        for level in ("L1", "L2"):
            with self.subTest(level=level):
                fx = self.fixture(level)
                fx.doc["clusters"][0] = "nowhere"
                fx.doc["clusters_sha256"] = sampler.pool_digest(fx.doc["clusters"])
                self.assertIn("FR-7", {e["class"] for e in self.check(fx)["errors"]})
        fx = self.fixture()
        victim = fx.doc["clusters"][0]
        fx.write()
        fx.files[f"eval/exposure/{L1_ID}.json"].append({"cluster_id": victim})
        fx.doc["exposure_set_sha256"] = sampler.pool_digest(fx.exposed + fx.gate0_exposed + [victim])
        messages = [e["message"] for e in self.check(fx)["errors"] if e["class"] == "FR-7"]
        self.assertTrue(any("exposed" in m for m in messages), messages)

    def test_fr7_exposure_that_cannot_be_read_is_refused(self) -> None:
        outcomes = f"reports/gate0/{DECISION_ID}/outcomes.jsonl"
        rows = self.fixture().tree()[outcomes]
        for extra in ({f"eval/exposure/{L1_ID}.json": b"{"}, {outcomes: rows + b'{"part":"main"}\n'}):
            with self.subTest(extra=list(extra)):
                self.only("FR-7", self.fixture(), extra=extra)
        for level, missing in (("L1", outcomes), ("L2", outcomes), ("L2", f"eval/exposure/{L1_ID}.json")):
            with self.subTest(level=level, missing=missing):
                fx = self.fixture(level)
                fx.write()
                (fx.root / missing).unlink()
                result = validator.validate_registration_bytes(
                    json.dumps(fx.doc).encode(), repo_root=fx.root, commit=self.recommit(fx))
                self.assertIn("FR-7", {e["class"] for e in result["errors"]})

    def test_fr9(self) -> None:
        cases = [
            ("L2", "hypotheses", ["B0>B0x", "B0>A"]), ("L2", "hypotheses", None), ("L2", "alpha", 0.1),
            ("L2", "alpha", None), ("L1", "hypotheses", ["B0>A"]), ("L1", "alpha", 0.05), ("L1", "stopping", "sequential"),
        ]
        for level, field, value in cases:
            with self.subTest(level=level, field=field, value=value):
                fx = self.fixture(level)
                fx.doc[field] = value
                self.only("FR-9", fx)

    def test_fr10(self) -> None:
        name = f"eval/registrations/{FIXTURE_ID}.canary-probes.json"
        for value in (None, {"probe_set_sha256": HEX, "probes": 20, "k": 3, "checkpoints": 4}):
            fx = self.fixture()
            fx.doc["canary"] = value
            self.only("FR-10", fx)
        for field in ("probes", "k", "checkpoints"):
            with self.subTest(field=field):
                fx = self.fixture()
                fx.doc["canary"][field] += 1
                self.only("FR-10", fx)
        self.only("FR-10", self.fixture(), extra={name: b"{}"})
        fx = self.fixture()
        self.only("FR-10", fx, drop=(name,))
        fx = self.fixture("L1")
        fx.doc["canary"] = {"probe_set_sha256": HEX, "probes": 20, "k": 3, "checkpoints": 4}
        self.only("FR-10", fx)

    def test_fr11(self) -> None:
        def edit_record(**changes):
            def apply(fx):
                path = fx.doc["l0_records"][0]["file"]
                fx.files[path] = {**fx.files[path], **changes}
            return apply
        def missing_item(fx): fx.doc["l0_records"].pop()
        def bad_digest(fx): fx.doc["l0_records"][0]["sha256"] = HEX
        def other_commit_in_name(fx):
            item = fx.doc["l0_records"][0]
            name = item["file"].replace("1" * 12, "2" * 12)
            fx.files[name] = fx.files.pop(item["file"])
            item["file"] = name
        def absent(fx):
            item = fx.doc["l0_records"][0]
            item.update(file=item["file"].replace("0001", "0099"), sha256=HEX)
        def outside(fx): fx.doc["l0_records"][0].update(file="eval/pools/pool-dev.json", sha256=HEX)
        def superseded(fx):
            path = fx.doc["l0_records"][0]["file"]
            later = {**fx.files[path], "seq": 7, "result": "fail"}
            fx.files[path.replace("20270530", "20270531").replace("0001", "0007")] = later
        for edit in (edit_record(result="fail"), edit_record(commit_sha="2" * 40), edit_record(id="A1-01"),
                     edit_record(seq=2), edit_record(platform="other"), missing_item, bad_digest, absent,
                     outside, superseded, other_commit_in_name):
            with self.subTest(edit=edit.__name__):
                fx = self.fixture()
                edit(fx)
                self.only("FR-11", fx)
        fx = self.fixture("L2", "A-3")
        fx.doc["l0_records"].pop()  # the rollback record is needed in A-3 only
        self.only("FR-11", fx)

    # --- FR-5 -------------------------------------------------------------

    def test_fr5_caps_of_the_main_tag(self) -> None:
        def cap_in(fx): fx.doc["caps"]["cap_in"] += 10000
        def cap_out(fx): fx.doc["caps"]["cap_out"] += 10000
        def c_cap(fx): fx.doc["caps"]["c_cap_usd_micros"] = 700000
        def cache(fx): fx.doc["cost_metric"] = self.without_category(fx, "cache_read")
        def no_snapshot(fx): fx.doc["cost_metric"] = {**fx.doc["cost_metric"], "price_snapshot": None}
        def no_caps(fx): del fx.files[f"reports/gate0/{DECISION_ID}/caps.json"]
        def no_usage(fx): del fx.pilot[0]["usage_by_category"]["cache_read"]
        def no_pilot(fx): fx.pilot[:] = [{**r, "part": "main"} for r in fx.pilot]
        for edit in (cap_in, cap_out, c_cap, cache, no_snapshot, no_caps, no_usage, no_pilot):
            with self.subTest(edit=edit.__name__):
                fx = self.fixture()
                edit(fx)
                self.only("FR-5", fx)

    def without_category(self, fx: Fixture, name: str) -> dict:
        metric = json.loads(json.dumps(fx.doc["cost_metric"]))
        others = metric["price_snapshot"]["other_categories"]
        others[:] = [o for o in others if o["category"] != name]
        return metric

    def untagged(self) -> Fixture:
        fx = self.fixture()
        fx.tagged = False
        del fx.files[f"reports/gate0/{DECISION_ID}/caps.json"]
        return fx

    def test_fr5_without_a_main_tag_stays_undecided(self) -> None:
        fx = self.untagged()
        fx.pilot[0]["truncation_reason"] = "truncated_pilot"  # 2% of one arm
        result = self.check(fx)
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["unchecked_checks"], ["decision_usability_gates"])
        self.assertFalse(result["valid"])

    def test_fr5_without_a_main_tag_rejects_what_the_outcomes_show(self) -> None:
        def cap_in(fx): fx.doc["caps"]["cap_in"] += 10000
        def truncated(fx):
            for row in [r for r in fx.pilot if r["arm"] == "mem_min"][:6]:
                row["truncation_reason"] = "truncated_wall_clock"
        def unfinished(fx): fx.pilot.pop()
        def invalid_clusters(fx):
            bad = set(fx.gate0_exposed[:3])
            for row in fx.pilot:
                if row["cluster_id"] in bad:
                    row["invalid_reason"] = "infra_failure"
        for edit in (cap_in, truncated, unfinished, invalid_clusters):
            with self.subTest(edit=edit.__name__):
                fx = self.untagged()
                edit(fx)
                self.only("FR-5", fx)

    def test_fr5_c_cap_is_rounded_once_after_the_sum(self) -> None:
        # 4,173,912 cache reads cost 417,391.2 micros: 1.4375 times that stays
        # under $0.60, but not once it is first rounded up to 417,392. 4,173,914
        # cost 417,391.4: over $0.60, but not once first rounded down.
        for reads, c_cap, per_run_first in ((4_173_912, 600_000, 700_000), (4_173_914, 700_000, 600_000)):
            with self.subTest(reads=reads):
                fx = self.fixture()
                for row in fx.pilot:
                    row["usage_by_category"] = {**{k: 0 for k in row["usage_by_category"]}, "cache_read": reads}
                prices = validator.usage_prices(fx.doc)
                self.assertEqual(validator.c_cap_usd_micros(fx.pilot, prices), c_cap)
                caps = {"cap_in": 6_000_000, "cap_out": 0}
                fx.files[f"reports/gate0/{DECISION_ID}/caps.json"].update(caps)
                fx.doc["caps"] = {**caps, "c_cap_usd_micros": c_cap}
                self.assertEqual(self.check(fx)["errors"], [])
                fx.doc["caps"]["c_cap_usd_micros"] = per_run_first
                self.only("FR-5", fx)

    # --- FR-8 -------------------------------------------------------------

    def arm(self, fx: Fixture, name: str) -> dict:
        return next(a for a in fx.doc["arms"] if a["arm"] == name)

    def test_fr8(self) -> None:
        def d_arm(fx): fx.doc["arms"].append({**self.arm(fx, "A"), "arm": "D"})
        def b1_in_a2(fx): fx.doc["arms"].append({**self.arm(fx, "A"), "arm": "B1"})
        def no_b0x(fx): fx.doc["arms"].remove(self.arm(fx, "B0x"))
        def split(fx): self.arm(fx, "B0x")["memory_policy_digest"] = hashlib.sha256(INITIAL_POLICY).hexdigest()
        def not_selected(fx):
            for name in ("B0", "B0x"):
                self.arm(fx, name)["memory_policy_digest"] = hashlib.sha256(INITIAL_POLICY).hexdigest()
        def no_digest(fx): self.arm(fx, "B0")["eval_arm_sha256"] = None
        def mem_min(fx): self.arm(fx, "Mem-Min")["eval_arm_sha256"] = "cd" * 32
        def a_policy(fx): self.arm(fx, "A")["memory_policy_digest"] = hashlib.sha256(CHOSEN_POLICY).hexdigest()
        def bundle(fx): self.arm(fx, "B0")["bundle_digest"] = "cd" * 32
        def no_baseline(fx): fx.doc["baseline"] = None
        def selection(fx): fx.doc["selection"]["selection_sha256"] = HEX
        def l1_gone(fx): fx.docs[("A-2", "L1")]["level"] = "L2"
        def controls(fx): fx.doc["control_arm"] = "A"
        for edit in (d_arm, b1_in_a2, no_b0x, split, not_selected, no_digest, mem_min, a_policy,
                     bundle, no_baseline, selection, controls):
            with self.subTest(edit=edit.__name__):
                fx = self.fixture()
                edit(fx)
                if edit is a_policy:  # the file itself is present
                    digest = hashlib.sha256(CHOSEN_POLICY).hexdigest()
                    fx.files[f"eval/registrations/{FIXTURE_ID}.policies/{digest}.json"] = CHOSEN_POLICY
                self.only("FR-8", fx)
        fx = self.fixture()
        l1_gone(fx)
        self.assertIn("FR-8", {e["class"] for e in self.check(fx)["errors"]})
        chosen = hashlib.sha256(CHOSEN_POLICY).hexdigest()
        name = f"eval/registrations/{FIXTURE_ID}.policies/{chosen}.json"
        self.only("FR-8", self.fixture(), drop=(name,))
        for broken in (INITIAL_POLICY, CHOSEN_POLICY + b"\n"):
            with self.subTest(broken=broken):
                self.only("FR-8", self.fixture(), extra={name: broken})

    def test_fr8_candidates_and_a3(self) -> None:
        def order(fx): fx.doc["candidates"].reverse()
        def same_policy(fx): fx.doc["candidates"][1]["memory_policy_digest"] = fx.doc["candidates"][0]["memory_policy_digest"]
        def none(fx): fx.doc["candidates"] = []
        def nine(fx): fx.doc["candidates"] *= 5
        def twice(fx): fx.doc["candidates"][1]["candidate_id"] = "c1"
        def selected(fx): fx.doc["selection"] = {"l1_registration_id": L1_ID, "selection_sha256": HEX}
        for edit in (order, same_policy, none, nine, twice, selected):
            with self.subTest(edit=edit.__name__):
                fx = self.fixture("L1")
                edit(fx)
                self.only("FR-8", fx)
        def no_b1(fx): fx.doc["arms"].remove(self.arm(fx, "B1"))
        def c_bundle(fx): self.arm(fx, "C")["bundle_digest"] = "ce" * 32
        def b0c_policy(fx): self.arm(fx, "B0+C")["memory_policy_digest"] = None
        def no_a2(fx): fx.docs[("A-2", "L2")]["phase"] = "A-3"
        for edit in (no_b1, c_bundle, b0c_policy, no_a2):
            with self.subTest(edit=edit.__name__):
                fx = self.fixture("L2", "A-3")
                edit(fx)
                self.only("FR-8", fx)

    def test_fr8_malformed_earlier_files_are_refused_not_fatal(self) -> None:
        a2 = f"eval/registrations/{rid_of('A-2', 'L2')}.json"
        schema = "rsia.funnel_registration.v1"
        for arms in (["B0"], [{"arm": "B0"}]):
            with self.subTest(arms=arms):
                broken = {"schema": schema, "phase": "A-2", "level": "L2", "arms": arms}
                result = self.check(self.fixture("L2", "A-3"), extra={a2: broken})
                self.assertIn("FR-8", {e["class"] for e in result["errors"]})
        l1 = f"eval/registrations/{L1_ID}.json"
        broken = {"schema": schema, "level": "L1", "phase": "A-2", "registration_id": L1_ID,
                  "candidates": [{"candidate_id": "c2"}]}
        self.only("FR-8", self.fixture(), extra={l1: broken})

    # --- FR-12 and FR-13 --------------------------------------------------

    def test_fr12(self) -> None:
        record = f"eval/registrations/{FIXTURE_ID}.authorization.json"
        budget_file = "eval/budget/budget-auth-a2-l2.json"
        def digest(fx): fx.doc["budget_authorization_sha256"] = HEX
        def line(fx): fx.add_authorization(fx.doc, budget_line="B-09")
        def other(fx): fx.add_authorization(fx.doc, registration_id="a2-l2-other")
        def wildcard(fx): fx.doc["network_allowlist"] = [*fx.doc["network_allowlist"], "*.example.com"]
        def address(fx): fx.doc["network_allowlist"] = [*fx.doc["network_allowlist"], "127.0.0.1"]
        def grader(fx): fx.doc["grader"] = {**fx.doc["grader"], "tree_sha": "b" * 40}
        def timeout(fx): fx.doc["grader"] = {**fx.doc["grader"], "timeout_secs": 0}
        for edit in (digest, line, other, wildcard, address, grader, timeout):
            with self.subTest(edit=edit.__name__):
                fx = self.fixture()
                edit(fx)
                self.only("FR-12", fx)
        self.only("FR-12", self.fixture(), drop=(budget_file,))
        self.only("FR-12", self.fixture(), drop=(record,))
        self.only("FR-12", self.fixture(), extra={record: {"registration_sha256": HEX}})

    def test_fr12_a_renewal_file_is_found_by_its_digest(self) -> None:
        fx = self.fixture()
        content = fx.authorization(fx.doc, authorization_seq=2, supersedes_authorization_sha256=HEX)
        fx.files["eval/budget/budget-auth-a2-l2-s2.json"] = content
        fx.doc["budget_authorization_sha256"] = sha(content)
        self.assertEqual(self.check(fx)["errors"], [])

    def test_fr13(self) -> None:
        for limit, ok in ((200_000_000, True), (72_000_000, True), (71_999_999, False)):
            with self.subTest(limit=limit):
                fx = self.fixture("L1")
                fx.add_authorization(fx.doc, limit_usd_micros=limit)
                errors = self.check(fx)["errors"]
                self.assertEqual({e["class"] for e in errors}, set() if ok else {"FR-13"}, errors)
        for limit, arms, ok in ((546_720_000, 540_000_000, True), (546_719_999, 540_000_000, False),
                                (1_080_000_000, 539_999_999, False)):
            with self.subTest(limit=limit, arms=arms):
                fx = self.fixture()
                parts = [{"part": "canary", "limit_usd_micros": 6_720_000}, {"part": "arms", "limit_usd_micros": arms}]
                fx.add_authorization(fx.doc, limit_usd_micros=limit, parts=parts)
                errors = self.check(fx)["errors"]
                self.assertEqual({e["class"] for e in errors}, set() if ok else {"FR-13"}, errors)

    # --- FR-14 ------------------------------------------------------------

    def test_fr14_origins_and_hooks(self) -> None:
        def origin(fx): self.arm(fx, "Mem-Min")["origin"] = "candidate"
        def kind(fx): fx.doc["baseline"]["kind"] = "other"
        def release(fx): fx.doc["baseline"]["kind"] = "active_release"
        def bundle(fx): fx.doc["baseline"]["bundle_digest"] = "cd" * 32
        def hook(fx): fx.doc["exec_profile"]["harness"]["hook_config_sha256"] = HEX
        def harness(fx): fx.doc["static_harness"] = fx.docs[("A-3", "L2")]["static_harness"]
        for edit in (origin, kind, release, bundle, hook, harness):
            with self.subTest(edit=edit.__name__):
                fx = self.fixture()
                edit(fx)
                self.only("FR-14", fx)
        folder = f"eval/runner/host-config/{FIXTURE_ID}"
        # An escaped spelling counts too: the second look is at the canonical bytes.
        for text in (b'{"label": "B0x"}\n', b'{"label": "Mem-Min"}\n', b'{"label": "\\u0041"}\n'):
            with self.subTest(text=text):
                fx = self.fixture()
                fx.host_config["hooks.json"] = text
                fx.doc["exec_profile"]["harness"]["hook_config_sha256"] = validator.gate0.host_config_digest(fx.host_config)
                self.only("FR-14", fx, extra={f"{folder}/hooks.json": text})
        self.only("FR-14", self.fixture(), extra={f"{folder}/more.json": b"{}"})

    def test_fr14_static_harness(self) -> None:
        def missing(fx): fx.doc["static_harness"] = None
        def digest(fx): fx.doc["static_harness"] = {**fx.doc["static_harness"], "sha256": HEX}
        def path(fx): fx.doc["static_harness"] = {**fx.doc["static_harness"], "file": "eval/grader/README", "sha256": sha(GRADER_FILE)}
        def unlike_l1(fx): fx.doc["static_harness"] = {**fx.doc["static_harness"], "review_minutes": 31}
        def same_person(fx):
            for doc in (fx.doc, fx.docs[("A-3", "L1")]):
                doc["static_harness"] = {**doc["static_harness"], "reviewer": "author-a"}
        def nobody(fx):
            for doc in (fx.doc, fx.docs[("A-3", "L1")]):
                doc["static_harness"] = {**doc["static_harness"], "author": " "}
        def long(fx):
            name = fx.doc["static_harness"]["file"]
            fx.files[name] = ("\U0001f600" * 2201).encode()
            for doc in (fx.doc, fx.docs[("A-3", "L1")]):
                doc["static_harness"] = {**doc["static_harness"], "sha256": sha(fx.files[name])}
        for edit in (missing, digest, path, unlike_l1, same_person, nobody, long):
            with self.subTest(edit=edit.__name__):
                fx = self.fixture("L2", "A-3")
                edit(fx)
                self.only("FR-14", fx)

    # --- checks moved into FR-3 and FR-7 ----------------------------------

    def test_fr3_terms_snapshot_content(self) -> None:
        def url(t): t[0]["url"] = "http://api.example.com/terms"
        def date(t): t[0]["retrieved_at_utc"] = "2027-02-30T00:00:00Z"
        def vendor(t): t[0]["vendor"] = " "
        def twice(t): t[1] = dict(t[0])
        for edit in (url, date, vendor, twice):
            with self.subTest(edit=edit.__name__):
                fx = self.fixture()
                edit(fx.doc["terms_snapshot"])
                self.only("FR-3", fx)

    def test_fr7_pools_that_cannot_be_graded(self) -> None:
        for level, kind in (("L1", "dev"), ("L2", "holdout"), ("L2", "dev")):
            with self.subTest(level=level, kind=kind):
                fx = self.fixture(level)
                pool_doc = getattr(fx, kind)
                cluster = pool_doc["clusters"][0]
                fx.tasks[cluster["cluster_id"]][0]["hidden_tests_sha256"] = hashlib.sha256(b"").hexdigest()
                cluster["content_sha256"] = validator.gate0.jcs_sha256(fx.tasks[cluster["cluster_id"]])
                self.only("FR-7", fx)
        name = "eval/pools/pool-holdout.digest.json"
        self.only("FR-7", self.fixture(), drop=(name,))
        fx = self.fixture()
        good = fx.digest_file(fx.holdout)
        changed = [dict(good["tasks"][0], prompt_sha256=HEX), *good["tasks"][1:]]
        for broken in ({**good, "pool_sha256": HEX}, {**good, "tasks": good["tasks"][1:]},
                       {**good, "tasks": changed}, {**good, "extra": 1}, b"{"):
            with self.subTest(broken=repr(broken)[:40]):
                self.only("FR-7", self.fixture(), extra={name: broken})
        cid = "holdout-r1-c02"
        meta = f"eval/tasks/{cid}/s1/meta.json"
        self.assertEqual(self.check(self.fixture(), extra={meta: {"schema": "rsia.cluster_task.v1"}})["errors"], [])
        for broken in ({"schema": "rsia.answer_task.v1"}, b"{"):
            with self.subTest(broken=broken):
                self.only("FR-7", self.fixture(), extra={meta: broken})

    def test_fr7_every_dev_pool_stays_out_of_the_holdout_pool(self) -> None:
        for key in ("repo_url", "cluster_id", "dedup_group"):
            with self.subTest(key=key):
                fx = self.fixture()
                other = pool("pool-old", "dev", repos("old", 1), 1)
                other["clusters"][0][key] = fx.holdout["clusters"][0][key]
                self.only("FR-7", fx, extra={"eval/pools/pool-old.json": other})
        self.only("FR-7", self.fixture(), extra={"eval/pools/pool-old.json": b"{"})
        other = pool("pool-old", "dev", repos("old", 1), 1)
        self.assertEqual(self.check(self.fixture(), extra={"eval/pools/pool-old.json": other})["errors"], [])

    def test_fr7_every_earlier_run_must_be_on_record(self) -> None:
        other_l2 = f"eval/exposure/{rid_of('A-3', 'L2')}.json"
        report = {f"reports/experiments/{rid_of('A-3', 'L2')}/report.json": {}}
        # A run whose report is committed must have its exposure file; L1 runs too.
        self.only("FR-7", self.fixture(), drop=(other_l2,), extra=report)
        self.only("FR-7", self.fixture(), drop=(f"eval/exposure/{rid_of('A-3', 'L1')}.json",))
        # A registration without a committed report may have no exposure file yet.
        self.assertEqual(self.check(self.fixture(), drop=(other_l2,))["errors"], [])
        registered = {"eval/gate0/g0-older/registration.json": {"registration_id": "g0-older"}}
        self.assertEqual(self.check(self.fixture(), extra=registered)["errors"], [])
        reported = {**registered, "reports/gate0/g0-older/report.json": {}}
        self.only("FR-7", self.fixture(), extra=reported)
        ran = {**reported, "reports/gate0/g0-older/outcomes.jsonl": b""}
        self.assertEqual(self.check(self.fixture(), extra=ran)["errors"], [])
        fx = self.fixture("L1")  # an L1 draw does not depend on earlier runs
        self.assertEqual(self.check(fx, drop=(other_l2,), extra={**report, **reported})["errors"], [])
        fx = self.fixture()
        fx.write()
        (fx.root / f"eval/exposure/{FIXTURE_ID}.json").unlink()  # its own file comes later
        result = validator.validate_registration_bytes(
            json.dumps(fx.doc).encode(), repo_root=fx.root, commit=self.recommit(fx))
        self.assertEqual(result["errors"], [])

    # --- templates and fixture seeds --------------------------------------

    def test_templates_pass_as_they_are_in_template_mode_only(self) -> None:
        templates = {
            key: (TEMPLATE_DIR / f"template.funnel_registration.{rid_of(*key)[:-8]}.json").read_bytes()
            for key in PHASE_LEVELS
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            files = {
                str(path.relative_to(FIXTURE_DIR)): path.read_bytes()
                for path in FIXTURE_DIR.rglob("*") if path.is_file() and path.parent != FIXTURE_DIR
            }
            for key, raw in templates.items():
                files[f"eval/registrations/{rid_of(*key)}.json"] = raw
            commit_files(root, files, tag=MAIN_TAG)
            for key, raw in templates.items():
                with self.subTest(key=key):
                    result = validator.validate_registration_bytes(raw, repo_root=root, template_mode=True)
                    self.assertEqual(result["errors"], [])
                    self.assertTrue(result["valid"])
                    result = validator.validate_registration_bytes(raw, repo_root=root)
                    self.assertEqual({e["class"] for e in result["errors"]}, {"FR-6"}, result["errors"])
                    self.assertFalse(result["valid"])

    def test_fixture_seeds_are_one_and_two_and_stay_under_the_fixture(self) -> None:
        seeds = sorted(FIXTURE_DIR.rglob("*.seeds.json"))
        self.assertEqual(len(seeds), 4)
        for path in seeds:
            self.assertEqual(load(path), {"sampler_seed": "1", "signflip_seed": "2"})
        self.assertEqual(list((ROOT / "eval").glob("registrations/*")), [])
        for field in ("sampler_commitment.seed_sha256", "signflip_seed_sha256"):
            fx = self.fixture()
            seed = "1" if field.startswith("sampler") else "2"
            fx.seeds["sampler_seed" if seed == "1" else "signflip_seed"] = seed
            fx.commit_to_pools()
            commit = fx.write()
            result = validator.validate_registration_bytes(
                json.dumps(fx.doc).encode(), repo_root=fx.root, commit=commit)
            self.assertEqual([(e["class"], e["field"]) for e in result["errors"]], [("FR-6", field)])


if __name__ == "__main__":
    unittest.main()
