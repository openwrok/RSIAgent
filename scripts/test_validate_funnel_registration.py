"""Tests for the funnel registration schema and mapping (plan2:P2-1, plan2:D-55)."""

from __future__ import annotations

import json
from pathlib import Path
import re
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


if __name__ == "__main__":
    unittest.main()
