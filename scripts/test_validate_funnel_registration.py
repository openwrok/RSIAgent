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
ALL_BUT_19B = {"FR-5", "FR-8", "FR-12", "FR-13", "FR-14"}
PENDING_CHECKS = [
    "answer_task_pools", "all_dev_pools_against_holdout",
    "exposure_files_complete", "terms_snapshot_content",
]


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


class Fixture:
    """A synthetic repository holding one registration and what it points to.

    Seeds are drawn at run time and only reach the temporary directory.
    """

    def __init__(self, root: Path, level: str = "L2", phase: str = "A-2") -> None:
        self.root, self.level, self.phase = root, level, phase
        self.files: dict[str, object] = {}
        dev, holdout = repos("dev", 5), repos("holdout", 4)
        self.dev = pool("pool-dev", "dev", dev, 8)
        self.holdout = pool("pool-holdout", "holdout", holdout, 20)
        self.seeds = {k: str(secrets.randbits(64)) for k in ("sampler_seed", "signflip_seed")}
        self.exposed = ["holdout-r1-c01"] if level == "L2" else []
        self.gate0_exposed = ["dev-r1-c01"]
        rid = FIXTURE_ID if level == "L2" else L1_ID
        self.files[f"eval/gate0/{DECISION_ID}/registration.json"] = {
            "registration_id": DECISION_ID,
            "decision_config": {"host_class": "claude-code", "model_version_string": MODEL},
        }
        if level == "L2":
            self.files[f"eval/exposure/{L1_ID}.json"] = [{"cluster_id": c} for c in self.exposed]
        l0 = []
        for seq, case in enumerate(L0_CASES[phase], start=1):
            path = f"reports/acceptance/{case}/20270530-{'1' * 12}-linux-x86_64-{seq:04d}.json"
            record = {
                "id": case, "commit_sha": "1" * 40, "platform": "linux-x86_64", "seq": seq,
                "executed_at_utc": "2027-05-30T00:00:00Z", "result": "pass",
                "measurements": {}, "evidence": [],
            }
            self.files[path] = record
            l0.append(path)
        probes = probe_set()
        if level == "L2":
            self.files[f"eval/registrations/{rid}.canary-probes.json"] = probes
        gate0_template = json.loads((ROOT / "eval/gate0/schema/template.registration.json").read_text())
        profile = dict(gate0_template["exec_profile"])
        profile.update(host_class="claude-code", model_version_string=MODEL)
        arm = {"origin": "zero_skill", "bundle_digest": HEX, "memory_policy_digest": None, "eval_arm_sha256": HEX}
        hypotheses = {"A-2": ["B0>A", "B0>B0x"],
                      "A-3": ["B0+C>A", "B0+C>B0", "B0+C>C", "B0+C>B1", "C>A", "C>B1"]}
        l2 = level == "L2"
        self.doc = {
            "schema": "rsia.funnel_registration.v1", "registration_id": rid,
            "phase": phase, "level": level, "descriptive": True, "unit": "cluster",
            "engine_commit": "1" * 40, "l0_records": [{"file": p, "sha256": ""} for p in l0],
            "decision_registration_id": DECISION_ID, "exec_profile": profile,
            "cost_metric": gate0_template["cost_metric"],
            "terms_snapshot": gate0_template["terms_snapshot"],
            "caps": {"cap_in": 1730000, "cap_out": 30000, "c_cap_usd_micros": 600000},
            "dev_repositories": dev, "holdout_repositories": holdout,
            "pools": {"dev_pool_id": "pool-dev", "holdout_pool_id": "pool-holdout"},
            "sampler_commitment": {"algorithm": "rsia.sampler.sha256_rank.v1", "pool_sha256": "", "seed_sha256": ""},
            "n": 75 if l2 else 30, "k": 3 if l2 else 2, "clusters": [],
            "clusters_sha256": "", "exposure_set_sha256": "",
            "selection": {"l1_registration_id": L1_ID, "selection_sha256": HEX} if l2 else None,
            "baseline": {"kind": "zero_skill", "profile_id": "default", "bundle_digest": HEX, "audit_genesis_digest": HEX},
            "static_harness": None,
            "arms": [{"arm": "A", **arm}],
            "candidates": None if l2 else [{"candidate_id": "c1", **arm}],
            "control_arm": None if l2 else "A",
            "hypotheses": hypotheses[phase] if l2 else None,
            "alpha": 0.05 if l2 else None, "stopping": "fixed_sample",
            "canary": {"probe_set_sha256": hashlib.sha256(probes).hexdigest(), "probes": 20, "k": 3, "checkpoints": 4} if l2 else None,
            "signflip_seed_sha256": "",
            "grader": gate0_template["grader"], "budget_authorization_sha256": HEX,
            "network_allowlist": gate0_template["network_allowlist"],
            "credential_injection": "egress_proxy", "eval_root": str(root.parent / "eval-root"),
            "deletion_due_days": 7,
        }
        self.commit_to_pools()

    def commit_to_pools(self) -> None:
        """Fill every commitment of the registration from the fixture's data."""
        doc, l2 = self.doc, self.level == "L2"
        source = self.holdout if l2 else self.dev
        by_repo: dict[str, list[str]] = {}
        for cluster in source["clusters"]:
            by_repo.setdefault(cluster["repo_url"], []).append(cluster["cluster_id"])
        exposed = self.exposed + self.gate0_exposed
        drawn = sampler.draw_stratified(
            by_repo, self.seeds["sampler_seed"], "l2" if l2 else "l1", 75 if l2 else 30,
            exposed_ids=exposed if l2 else None,
        )
        doc["clusters"] = drawn["clusters"]
        doc["clusters_sha256"] = drawn["clusters_sha256"]
        doc["exposure_set_sha256"] = sampler.pool_digest(exposed)
        doc["sampler_commitment"]["pool_sha256"] = sampler.pool_digest([c["cluster_id"] for c in source["clusters"]])
        doc["sampler_commitment"]["seed_sha256"] = sampler.seed_digest(self.seeds["sampler_seed"])
        doc["signflip_seed_sha256"] = sampler.seed_digest(self.seeds["signflip_seed"])

    def write(self, extra: dict[str, object] | None = None, drop: tuple[str, ...] = ()) -> str:
        files = dict(self.files)
        rid = self.doc["registration_id"]
        files["eval/pools/pool-dev.json"] = self.dev
        files["eval/pools/pool-holdout.json"] = self.holdout
        files[f"eval/registrations/{rid}.seeds.json"] = self.seeds
        files[f"reports/gate0/{DECISION_ID}/outcomes.jsonl"] = "".join(
            json.dumps({"cluster_id": c}) + "\n" for c in self.gate0_exposed
        ).encode()
        files.update(extra or {})
        for name in drop:
            del files[name]
        for name, value in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
        for record in self.doc["l0_records"]:
            path = self.root / record["file"]
            if not record["sha256"] and path.is_file():
                record["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        git = ["git", "-C", str(self.root), "-c", "user.name=t", "-c", "user.email=t@example.org",
               "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false"]
        if not (self.root / ".git").exists():
            subprocess.run([*git, "init", "-q"], check=True)
        subprocess.run([*git, "add", "-A"], check=True)
        subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "fixture"], check=True)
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
            self.assertNotIn(seed, text)
        return result

    def only(self, cls: str, fx: Fixture, **write: object) -> None:
        result = self.check(fx, **write)
        self.assertEqual({e["class"] for e in result["errors"]}, {cls}, result["errors"])
        self.assertFalse(result["valid"])

    def test_well_formed_registrations_have_no_errors_but_are_not_yet_valid(self) -> None:
        for level, phase in (("L1", "A-2"), ("L2", "A-2"), ("L1", "A-3"), ("L2", "A-3")):
            with self.subTest(level=level, phase=phase):
                result = self.check(self.fixture(level, phase))
                self.assertEqual(result["errors"], [])
                # Until the budget and arm classes exist, nothing passes.
                self.assertEqual(set(result["unchecked_classes"]), ALL_BUT_19B)
                self.assertEqual(result["unchecked_checks"], PENDING_CHECKS)
                self.assertFalse(result["valid"])

    def test_command_line_never_exits_zero_yet(self) -> None:
        fx = self.fixture()
        fx.write()
        fx.doc["level"] = "L3"
        for expected, doc in ((1, dict(fx.doc)), (2, {**fx.doc, "level": "L2"})):
            path = fx.root.parent / "registration.json"
            path.write_text(json.dumps(doc))
            done = subprocess.run(
                [sys.executable, "-I", "-B", str(ROOT / "scripts/validate_funnel_registration.py"),
                 str(path), "--repo-root", str(fx.root)],
                capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(done.returncode, expected, done.stdout + done.stderr)

    def test_pending_checks_alone_keep_a_registration_invalid(self) -> None:
        result = validator._result([], (), None, None)
        self.assertEqual(result["unchecked_checks"], PENDING_CHECKS)
        self.assertFalse(result["valid"])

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
        while True:  # 18 are left there, so the draw must not need 19 of them
            try:
                fx.commit_to_pools()
                break
            except ValueError:
                fx.seeds["sampler_seed"] = str(secrets.randbits(64))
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
        for extra in ({f"eval/exposure/{L1_ID}.json": b"{"}, {outcomes: b'{"arm":"A"}\n'}):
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
        def only_a2(fx): fx.doc["phase"], fx.doc["hypotheses"] = "A-3", ["B0+C>A", "B0+C>B0", "B0+C>C", "B0+C>B1", "C>A", "C>B1"]
        for edit in (edit_record(result="fail"), edit_record(commit_sha="2" * 40), edit_record(id="A1-01"),
                     edit_record(seq=2), edit_record(platform="other"), missing_item, bad_digest, absent,
                     outside, superseded, only_a2, other_commit_in_name):
            with self.subTest(edit=edit.__name__):
                fx = self.fixture()
                edit(fx)
                self.only("FR-11", fx)


if __name__ == "__main__":
    unittest.main()
