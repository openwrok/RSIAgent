"""Checks on the error code registry in governance/ (plan2:D-107, plan2:D-121)."""
from __future__ import annotations

import json
import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "docs/phase2/norms/n1-error-codes"
FILES = (
    "error-codes.toml",
    "error-codes.schema.json",
    "error-code-exceptions.toml",
    "error-code-exceptions.schema.json",
)
# Codes the current source returns that the registry leaves out on purpose
# (open question n1-q5 in the pack's freeze.json). The registry is not a closed set.
OUTSIDE_REGISTRY = {
    "authentication_not_configured",
    "bearer_token_required",
    "clock_regressed",
    "internal_error",
    "occurrence_time_column_invalid",
    "review_internal_error",
    "review_unavailable",
    "shutting_down",
}


def _toml(name, key):
    return tomllib.loads((ROOT / "governance" / name).read_text(encoding="utf-8"))[key]


def _schema(name):
    return json.loads((ROOT / "governance" / name).read_text(encoding="utf-8"))


def _function_body(source, signature):
    """Text of the top-level function that starts with `signature`."""
    start = source.index(signature)
    return source[start:source.index("\n}\n", start)]


def _source_codes():
    """Codes written as literals at the places that put them on the wire or a job.

    Codes built with format!, returned by `code()` methods or passed through
    variables are not seen here.
    """
    sources = {
        path.relative_to(ROOT).as_posix(): path.read_text(encoding="utf-8").split(
            "\n#[cfg(test)]\nmod tests"
        )[0]
        for path in sorted(ROOT.glob("crates/*/src/**/*.rs"))
        if not path.name.endswith("_tests.rs")
    }
    http = sources["crates/evo-http/src/lib.rs"]
    return {
        "HTTP error": re.findall(r'::new\(\s*StatusCode::\w+,\s*"([^"]+)"', http),
        "literal error body": [
            code
            for source in sources.values()
            for code in re.findall(r'"error":\s*\{\s*"code":\s*"([^"]+)"', source)
        ],
        "MCP mapping": re.findall(
            r'=>\s*"([^"]+)"',
            _function_body(sources["crates/evo-mcp/src/lib.rs"], "fn structured_error("),
        ),
        "job mapping": re.findall(
            r'=>\s*"([^"]+)"',
            _function_body(
                sources["crates/evo-engine/src/dispatch.rs"],
                "fn error_code(error: &Error)",
            ),
        ),
        "job literal": [
            code
            for source in sources.values()
            for code in re.findall(r'error_code\s*[:=]\s*Some\(\s*"([^"]+)"', source)
        ],
    }


class ErrorCodeRegistryTests(unittest.TestCase):
    def setUp(self):
        self.rows = _toml("error-codes.toml", "codes")
        self.exceptions = _toml("error-code-exceptions.toml", "exceptions")

    def test_governance_copies_match_the_interface_pack(self):
        for name in FILES:
            with self.subTest(name=name):
                self.assertEqual(
                    (ROOT / "governance" / name).read_bytes(), (PACK / name).read_bytes()
                )

    def test_rows_have_required_fields_and_allowed_values(self):
        row = _schema("error-codes.schema.json")["$defs"]["row"]
        properties = row["properties"]
        integers, strings = (
            branch["enum"] for branch in properties["http_status"]["oneOf"]
        )
        for entry in self.rows:
            with self.subTest(code=entry.get("code")):
                self.assertLessEqual(set(row["required"]), set(entry))
                self.assertLessEqual(set(entry), set(properties))
                self.assertRegex(entry["code"], properties["code"]["pattern"])
                self.assertLessEqual(len(entry["code"]), properties["code"]["maxLength"])
                status = entry["http_status"]
                self.assertIn(status, integers if type(status) is int else strings)
                for key in ("condition", "note"):
                    if key in entry:
                        self.assertTrue(entry[key])
                        self.assertLessEqual(len(entry[key]), properties[key]["maxLength"])
                interfaces = entry["interfaces"]
                self.assertTrue(interfaces)
                self.assertEqual(len(interfaces), len(set(interfaces)))
                self.assertTrue(all(isinstance(item, str) and item for item in interfaces))
                for key in ("case_group", "scope"):
                    if key in entry:
                        self.assertEqual(entry[key], properties[key]["const"])
        same_key = [entry for entry in self.rows if "case_group" in entry]
        self.assertEqual(len(same_key), 7)

    def test_exceptions_have_required_fields_and_allowed_values(self):
        item = _schema("error-code-exceptions.schema.json")["properties"]["exceptions"]["items"]
        properties = item["properties"]
        for entry in self.exceptions:
            with self.subTest(name=entry.get("name")):
                self.assertEqual(set(entry), set(item["required"]))
                self.assertRegex(entry["name"], properties["name"]["pattern"])
                self.assertIn(entry["kind"], properties["kind"]["enum"])
                self.assertTrue(entry["reason"])
                self.assertLessEqual(len(entry["reason"]), properties["reason"]["maxLength"])

    def test_names_are_unique_and_in_one_list_only(self):
        codes = [entry["code"] for entry in self.rows]
        names = [entry["name"] for entry in self.exceptions]
        self.assertEqual(len(codes), len(set(codes)))
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(set(codes) & set(names), set())

    def test_source_literal_codes_are_accounted_for(self):
        codes = {entry["code"] for entry in self.rows}
        names = {entry["name"] for entry in self.exceptions}
        self.assertEqual(OUTSIDE_REGISTRY & (codes | names), set())
        for place, found in _source_codes().items():
            with self.subTest(place=place):
                # An empty result means the source moved and this test sees nothing.
                self.assertTrue(found)
                self.assertEqual(set(found) - codes - names - OUTSIDE_REGISTRY, set())


if __name__ == "__main__":
    unittest.main()
