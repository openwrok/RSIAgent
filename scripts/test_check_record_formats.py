"""Tests for scripts/check_record_formats.py on a small made-up source tree."""
from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_record_formats as crf

NEW = "rsia.thing.v1"
LIFECYCLE = """async fn cleanup_node_content() {
    let preserve = match schema {
        ("artifact", "rsia.kept.v1", _) => true,
    };
    let redact = match schema {
        ("artifact", crate::THING_SCHEMA, _) => true,
    };
    if !redact && !preserve {}
}
"""
AUTHORITY = """fn supported_node_schema() {
    matches!(schema, "rsia.thing.v1")
}

fn principal_set() {
    host.grader_uid;
}

#[cfg(test)]
mod tests {
    fn inside() {
        host.grader_uid;
        "rsia.only_in_a_test.v1";
    }
}
"""
OCCURRENCE = """pub const OCCURRENCE_TIME_COLUMNS: &[OccurrenceTimeColumn] = &[
    body_with(
        "artifact",
        crate::THING_SCHEMA,
        "$.made_at_ms",
        OccurrenceFormat::UnixMillis,
        false,
    ),
];
"""
FORMAT = """
[[format]]
schema = "rsia.thing.v1"
kind = "artifact"
class = "stored"
capacity = "things"
counted_as = "rsia.thing.v1"
cleanup = "redact"
occurrence_time = "made_at_ms:ms"

[[format]]
schema = "rsia.later.v1"
kind = ""
class = "stored"
capacity = ""
cleanup = "keep_metadata"
occurrence_time = ""

[[format]]
schema = "rsia.inner.v1"
class = "nested"
owner = ["rsia.thing.v1"]
"""
SITE = "crates/evo-engine/src/formal_authority.rs::principal_set"
PLACES = "".join(f'[[serving_place]]\nn = {n}\nfn = "principal_set"\n' for n in range(1, 20))
INVENTORY = f"""
[[inventory]]
id = "serving"
files = ["crates/evo-engine/src/formal_authority.rs"]
pattern = 'grader_uid'
[inventory.sites]
"{SITE}" = 1
"""
REGISTER = 'not_a_format = ["rsia.kept.v1"]\n' + FORMAT + PLACES + INVENTORY

FILES = {
    "governance/record-formats.toml": REGISTER,
    "crates/evo-storage/src/lifecycle.rs": LIFECYCLE,
    "crates/evo-storage/src/capacity.rs": 'const C: &str = "rsia.thing.v1";\n',
    "crates/evo-storage/src/occurrence.rs": OCCURRENCE,
    "crates/evo-core/src/capacity.rs": '#[serde(rename = "things")]\n',
    "crates/evo-core/src/lib.rs": 'pub const THING_SCHEMA: &str = "rsia.thing.v1";\n',
    "crates/evo-engine/src/formal_authority.rs": AUTHORITY,
    "scripts/restore_backup.py": 'KNOWN = ("rsia.thing.v1",)\n',
}


class RecordFormatTests(unittest.TestCase):
    def run_check(self, **edits: tuple[str, str]) -> tuple[list[str], dict]:
        files = dict(FILES)
        for path, (old, new) in edits.items():
            path = next(p for p in files if p.endswith(path.replace("__", "/")))
            self.assertIn(old, files[path])
            files[path] = files[path].replace(old, new, 1)
        with tempfile.TemporaryDirectory() as temp:
            for path, text in files.items():
                (Path(temp) / path).parent.mkdir(parents=True, exist_ok=True)
                (Path(temp) / path).write_text(text, encoding="utf-8")
            return crf.check(Path(temp))

    def refused(self, needle: str, path: str, old: str, new: str) -> None:
        problems, _ = self.run_check(**{path: (old, new)})
        self.assertTrue(any(needle in p for p in problems), problems)

    def test_a_fully_registered_format_passes_and_the_rest_are_pending(self) -> None:
        problems, status = self.run_check()
        self.assertEqual(problems, [])
        self.assertEqual(status["landed"], [NEW])
        self.assertEqual(status["pending"], ["rsia.later.v1", "rsia.inner.v1"])

    def test_each_of_the_four_registrations_is_required(self) -> None:
        for needle, path, old, new in (
            ("cleanup list", "lifecycle.rs", "crate::THING_SCHEMA", "crate::OTHER_SCHEMA"),
            ("dependency list", "formal_authority.rs", '"rsia.thing.v1"', '"rsia.kept.v1"'),
            ("no capacity bound", "evo-core__src__capacity.rs", '"things"', '"others"'),
            ("does not count", "evo-storage__src__capacity.rs", "rsia.thing.v1", "rsia.kept.v1"),
            ("restore_backup.py", "restore_backup.py", "rsia.thing.v1", "rsia.kept.v1"),
        ):
            with self.subTest(needle):
                self.refused(needle, path, old, new)

    def test_the_cleanup_part_must_be_the_declared_one(self) -> None:
        self.refused("keep_metadata part", "record-formats.toml", 'cleanup = "redact"', 'cleanup = "keep_metadata"')

    def test_a_landed_format_fills_in_its_values(self) -> None:
        self.refused("kind is not filled in", "record-formats.toml", 'kind = "artifact"', 'kind = ""')
        self.refused("capacity is not filled in", "record-formats.toml", 'capacity = "things"', 'capacity = ""')
        self.refused("occurrence_time must be", "record-formats.toml", '"made_at_ms:ms"', '""')

    def test_occurrence_time_agrees_with_the_time_columns(self) -> None:
        register = "record-formats.toml"
        self.refused("is none but", register, '"made_at_ms:ms"', '"none"')
        self.refused("occurrence_time made_at_ms:s", register, '"made_at_ms:ms"', '"made_at_ms:s"')
        self.refused("occurrence_time made_at_ms:ms", "occurrence.rs", "$.made_at_ms", "$.other_ms")

    def test_an_unregistered_name_is_refused(self) -> None:
        self.refused("rsia.new.v2: named in", "lib.rs", "pub const", 'const N: &str = "rsia.new.v2";\npub const')
        self.refused("rsia.kept.v1: named in", "record-formats.toml", '["rsia.kept.v1"]', "[]")

    def test_the_shape_of_the_register_is_checked(self) -> None:
        register = "record-formats.toml"
        for needle, old, new in (
            ("class must be", 'class = "nested"', 'class = "other"'),
            ("registered owners", 'owner = ["rsia.thing.v1"]', 'owner = ["rsia.gone.v1"]'),
            ("missing capacity", 'capacity = ""\n', ""),
            ("cleanup must be", 'cleanup = "keep_metadata"', 'cleanup = "drop"'),
            ("fields goes with", 'cleanup = "keep_metadata"', 'cleanup = "redact_fields"'),
            ("listed 2 times", 'schema = "rsia.later.v1"', 'schema = "rsia.thing.v1"'),
            ("both a format", '["rsia.kept.v1"]', '["rsia.kept.v1", "rsia.later.v1"]'),
        ):
            with self.subTest(needle):
                self.refused(needle, register, old, new)

    def test_an_inventory_hit_that_is_not_listed_is_refused(self) -> None:
        authority = "formal_authority.rs"
        self.refused("::other has 1", authority, "fn principal_set", "fn other() {\n    host.grader_uid;\n}\nfn principal_set")
        self.refused("principal_set has 2", authority, "host.grader_uid;", "host.grader_uid;\n    host.grader_uid;")
        self.refused("0 matching lines, 1 listed", authority, "    host.grader_uid;\n}", "}")

    def test_the_nineteen_places_are_listed_and_exist(self) -> None:
        register = "record-formats.toml"
        self.refused("19 places", register, "n = 19\n", "n = 18\n")
        self.refused("no function 'gone'", register, 'n = 19\nfn = "principal_set"', 'n = 19\nfn = "gone"')

    def test_a_missing_register_part_fails_closed(self) -> None:
        with self.assertRaises(crf.Refused):
            self.run_check(**{"lifecycle.rs": ("cleanup_node_content", "renamed")})

    def test_this_repository_passes(self) -> None:
        self.assertEqual(crf.check(Path(__file__).resolve().parents[1])[0], [])


if __name__ == "__main__":
    unittest.main()
