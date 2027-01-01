"""Tests for scripts/check_record_formats.py on a small made-up source tree."""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import io
import sys
import hashlib
import tempfile
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_record_formats as crf

REPO_ROOT = Path(__file__).resolve().parents[1]

NEW = "rsia.thing.v1"
LIFECYCLE = """async fn cleanup_node_content() {
    let preserve = match schema {
        ("artifact", "rsia.kept.v1", _) => true,
    };
    let redact = match schema {
        _ => redacts_content(node),
    };
    if !redact && !preserve {}
}

fn redacts_content(node) -> bool {
    match schema {
        ("artifact", crate::THING_SCHEMA, _) => true,
    }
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
ADDED = """
[[not_a_format_added]]
name = "rsia.part.v1"
reason = "a part of rsia.thing.v1"
anchor = "plan2:D-81"
"""
BASELINE = {"BASELINE_COUNT": 1, "BASELINE_SHA256": hashlib.sha256(b"rsia.kept.v1").hexdigest()}
REGISTER = 'not_a_format = ["rsia.kept.v1"]\n' + ADDED + FORMAT + PLACES + INVENTORY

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

# A stored format the source names but nothing writes or reads yet.
NAMED = "rsia.named.v1"
NAMED_SOURCE = """pub const NAMED_SCHEMA: &str = "rsia.named.v1";

pub struct NamedHost {}

fn validate_content() {
    check(NAMED_SCHEMA);
}
"""
NAMED_FILE = "crates/evo-engine/src/named.rs"
NAMED_SITES = {
    f"{NAMED_FILE}::const NAMED_SCHEMA": 1,
    f"{NAMED_FILE}::struct NamedHost": 1,
    f"{NAMED_FILE}::validate_content": 1,
}
NAMED_FORMAT = """
[[format]]
schema = "rsia.named.v1"
kind = "artifact"
class = "stored"
capacity = "things"
counted_as = "rsia.thing.v1"
cleanup = "keep_metadata"
occurrence_time = ""
"""
NAMED_ONLY = """[format.named_only]
reason = "the record type exists; nothing writes or reads it"
anchor = "plan2:D-113"
pattern = 'rsia\\.named\\.v1|\\bNAMED_SCHEMA\\b|\\bNamedHost\\b'
[format.named_only.sites]
""" + "".join(f'"{site}" = {count}\n' for site, count in NAMED_SITES.items())
NAMED_FILES = {**FILES, "governance/record-formats.toml": REGISTER + NAMED_FORMAT + NAMED_ONLY, NAMED_FILE: NAMED_SOURCE}
# (file, the line that opens an item, that item)
REGISTRATION_PLACES = (
    ("crates/evo-storage/src/lifecycle.rs", "async fn cleanup_node_content() {\n", "cleanup_node_content"),
    ("crates/evo-storage/src/occurrence.rs", "OccurrenceTimeColumn] = &[\n", "const OCCURRENCE_TIME_COLUMNS"),
    ("crates/evo-storage/src/capacity.rs", 'const C: &str = "rsia.thing.v1";\n', "const C"),
    ("scripts/restore_backup.py", 'KNOWN = ("rsia.thing.v1",)\n', "top"),
    ("crates/evo-engine/src/formal_authority.rs", "fn supported_node_schema() {\n", "supported_node_schema"),
)


class RecordFormatTests(unittest.TestCase):
    def run_check(self, **edits: tuple[str, str]) -> tuple[list[str], dict]:
        files = dict(FILES)
        for path, (old, new) in edits.items():
            path = next(p for p in files if p.endswith(path.replace("__", "/")))
            self.assertIn(old, files[path])
            files[path] = files[path].replace(old, new, 1)
        return self.check_files(files)

    def refused(self, needle: str, path: str, old: str, new: str) -> None:
        problems, _ = self.run_check(**{path: (old, new)})
        self.assertTrue(any(needle in p for p in problems), problems)

    def write(self, root: str, files: dict[str, str]) -> None:
        for path, text in files.items():
            (Path(root) / path).parent.mkdir(parents=True, exist_ok=True)
            (Path(root) / path).write_text(text, encoding="utf-8")

    def check_files(self, files: dict[str, str]) -> tuple[list[str], dict]:
        with tempfile.TemporaryDirectory() as temp:
            self.write(temp, files)
            with patch.multiple(crf, **BASELINE):
                return crf.check(Path(temp))

    def named(self, path: str, old: str, new: str) -> list[str]:
        """The problems of the named-only tree after one edit."""
        self.assertIn(old, NAMED_FILES[path])
        return self.check_files({**NAMED_FILES, path: NAMED_FILES[path].replace(old, new, 1)})[0]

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

    def test_the_baseline_is_frozen(self) -> None:
        register = "record-formats.toml"
        base = '["rsia.kept.v1"]'
        for new in ('["rsia.kept.v1", "rsia.more.v1"]', "[]", '["rsia.else.v1"]', '["rsia.kept.v1", "rsia.kept.v1"]'):
            with self.subTest(new):
                self.refused("not_a_format is frozen", register, base, new)

    def test_a_name_added_later_states_reason_and_anchor(self) -> None:
        register = "record-formats.toml"
        named = 'pub const N: &str = "rsia.part.v1";\npub const'
        self.assertEqual(self.run_check(**{"lib.rs": ("pub const", named)})[0], [])
        for needle, old, new in (
            ("needs a name", 'name = "rsia.part.v1"\n', ""),
            ("needs a reason", 'reason = "a part of rsia.thing.v1"\n', ""),
            ("needs a reason", '"a part of rsia.thing.v1"', '"  "'),
            ("needs an anchor", 'anchor = "plan2:D-81"\n', ""),
            ("needs an anchor", '"plan2:D-81"', '"see the plan"'),
            ("unknown keys", 'anchor = "plan2:D-81"', 'anchor = "plan2:D-81"\nextra = 1'),
            ("listed 2 times", ADDED, ADDED + ADDED),
            ("already in the baseline", 'name = "rsia.part.v1"', 'name = "rsia.kept.v1"'),
            ("both a format", 'name = "rsia.part.v1"', 'name = "rsia.later.v1"'),
        ):
            with self.subTest(needle=needle, new=new):
                self.refused(needle, register, old, new)

    def test_the_refusal_of_a_new_name_points_at_the_section_with_reasons(self) -> None:
        problems, _ = self.run_check(**{"lib.rs": ("pub const", 'const N: &str = "rsia.new.v2";\npub const')})
        found, = [p for p in problems if p.startswith("rsia.new.v2")]
        self.assertIn("[[not_a_format_added]] with a reason", found)
        self.assertNotIn("under not_a_format ", found)

    def test_the_repository_baseline_holds_only_names_in_the_source(self) -> None:
        tree = crf.Tree(REPO_ROOT)
        register = tomllib.loads(tree.text(crf.REGISTER))
        named = {s for path in tree.paths(crf.SOURCES) for s in crf.SCHEMA.findall(tree.text(path))}
        self.assertEqual(sorted(set(register["not_a_format"]) - named), [])
        self.assertEqual(len(register["not_a_format"]), crf.BASELINE_COUNT)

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

    def test_a_named_only_format_passes_and_is_listed(self) -> None:
        problems, status = self.check_files(NAMED_FILES)
        self.assertEqual(problems, [])
        self.assertEqual(status["named_only"], [NAMED])
        self.assertEqual(status["landed"], [NEW])
        self.assertNotIn(NAMED, status["pending"])

    def test_without_named_only_the_name_needs_all_the_registrations(self) -> None:
        problems = self.named("governance/record-formats.toml", NAMED_ONLY, "")
        self.assertEqual(len(problems), 4, problems)
        for needle in ("keep_metadata part", "dependency list", "restore_backup.py", "occurrence_time must be"):
            self.assertTrue(any(needle in p for p in problems), problems)

    def test_named_only_refuses_any_registration_place_even_when_listed(self) -> None:
        register = "governance/record-formats.toml"
        for path, opening, item in REGISTRATION_PLACES:
            with self.subTest(path):
                mention = opening + "    NAMED_SCHEMA,\n"
                files = {**NAMED_FILES, path: NAMED_FILES[path].replace(opening, mention, 1)}
                self.assertNotEqual(files[path], NAMED_FILES[path])
                needle = f"registration place {path}::{item}"
                problems = self.check_files(files)[0]
                self.assertTrue(any(needle in p for p in problems), problems)
                files[register] += f'"{path}::{item}" = 1\n'
                problems = self.check_files(files)[0]
                self.assertTrue(any(needle in p for p in problems), problems)

    def test_named_only_pins_every_other_mention(self) -> None:
        for label, needle, old, new in (
            ("a read branch", "deserialize has 1", "fn validate_content",
             "fn deserialize() {\n    Some(NAMED_SCHEMA);\n}\nfn validate_content"),
            ("a writer naming only the type", "write_host has 1", "fn validate_content",
             "fn write_host(host: NamedHost) {}\nfn validate_content"),
            ("a second line", "validate_content has 2", "check(NAMED_SCHEMA);",
             "check(NAMED_SCHEMA);\n    check(NAMED_SCHEMA);"),
            ("a line less", "validate_content has 0", "    check(NAMED_SCHEMA);\n", ""),
        ):
            with self.subTest(label):
                problems = self.named(NAMED_FILE, old, new)
                self.assertTrue(any(needle in p and "remove named_only" in p for p in problems), problems)

    def test_named_only_needs_its_fields_a_name_and_a_full_pattern(self) -> None:
        register = "governance/record-formats.toml"
        for needle, old, new in (
            ("goes only with class = stored", 'class = "stored"\ncapacity = "things"\ncounted_as = "rsia.thing.v1"\n'
             'cleanup = "keep_metadata"', 'class = "digest_input"\ncapacity = "things"\ncounted_as = "rsia.thing.v1"\n'
             'cleanup = "keep_metadata"'),
            ("needs a reason", 'reason = "the record type exists; nothing writes or reads it"\n', ""),
            ("needs an anchor", '"plan2:D-113"', '"later"'),
            ("unknown keys ['extra']", 'anchor = "plan2:D-113"', 'anchor = "plan2:D-113"\nextra = 1'),
            ("must match the name", "rsia\\.named\\.v1|", ""),
            ("must match the name", "|\\bNAMED_SCHEMA\\b", ""),
        ):
            with self.subTest(needle=needle, old=old):
                problems = self.named(register, old, new)
                self.assertTrue(any(needle in p for p in problems), problems)
        unnamed = {p: t for p, t in NAMED_FILES.items() if p != NAMED_FILE}
        problems = self.check_files(unnamed)[0]
        self.assertTrue(any("it is pending, remove named_only" in p for p in problems), problems)

    def test_forbid_named_only_refuses_a_list_that_is_not_empty(self) -> None:
        for files, expected in ((NAMED_FILES, 1), (FILES, 0)):
            with self.subTest(expected), tempfile.TemporaryDirectory() as temp:
                self.write(temp, files)
                out, err = io.StringIO(), io.StringIO()
                with patch.multiple(crf, **BASELINE), redirect_stdout(out), redirect_stderr(err):
                    self.assertEqual(crf.main(["--repo-root", temp]), 0)
                    self.assertEqual(crf.main(["--repo-root", temp, "--forbid-named-only"]), expected)
                self.assertEqual(NAMED in err.getvalue(), expected == 1)

    def test_missing_item_errors_name_the_list_and_entry(self) -> None:
        register = "record-formats.toml"

        problems, _ = self.run_check(**{register: ("n = 19\n", "n = 18\n")})
        self.assertTrue(
            any("serving_place (governance/record-formats.toml)" in p and "missing [19]" in p and "duplicate [18]" in p for p in problems),
            problems,
        )

        problems, _ = self.run_check(**{register: ("n = 19\n", "n = 20\n")})
        self.assertTrue(
            any("serving_place (governance/record-formats.toml)" in p and "missing [19]" in p and "unexpected [20]" in p for p in problems),
            problems,
        )

        problems, _ = self.run_check(**{register: ('owner = ["rsia.thing.v1"]', 'owner = ["rsia.gone.v1"]')})
        self.assertTrue(
            any("missing from [[format]] in governance/record-formats.toml: rsia.gone.v1" in p for p in problems),
            problems,
        )

        problems, _ = self.run_check(**{register: ('owner = ["rsia.thing.v1"]', "owner = []")})
        self.assertTrue(
            any("owner list is empty in governance/record-formats.toml" in p for p in problems),
            problems,
        )

        problems, _ = self.run_check(**{register: ('["rsia.kept.v1"]', '["rsia.kept.v1", "rsia.kept.v1"]')})
        self.assertTrue(
            any("in governance/record-formats.toml" in p and "got 2" in p and "duplicates ['rsia.kept.v1']" in p for p in problems),
            problems,
        )

        problems, _ = self.run_check(**{register: ('name = "rsia.part.v1"', 'name = "rsia.later.v1"')})
        self.assertTrue(
            any("rsia.later.v1: both a format and listed under not_a_format_added (governance/record-formats.toml)" in p for p in problems),
            problems,
        )

        problems, _ = self.run_check(**{"lib.rs": ("pub const", 'const N: &str = "rsia.new.v2";\npub const')})
        self.assertTrue(
            any("rsia.new.v2: named in crates/evo-core/src/lib.rs but missing from governance/record-formats.toml" in p for p in problems),
            problems,
        )

        problems, _ = self.run_check(**{"restore_backup.py": ("rsia.thing.v1", "rsia.kept.v1")})
        self.assertTrue(
            any("rsia.thing.v1: not in the restore list (scripts/restore_backup.py)" in p for p in problems),
            problems,
        )

        problems, _ = self.run_check(**{"occurrence.rs": ("$.made_at_ms", "$.other_ms")})
        self.assertTrue(
            any("OCCURRENCE_TIME_COLUMNS (crates/evo-storage/src/occurrence.rs)" in p and "rsia.thing.v1" in p for p in problems),
            problems,
        )

        problems, _ = self.run_check(**{"evo-core__src__capacity.rs": ('"things"', '"others"')})
        self.assertTrue(
            any("rsia.thing.v1: no capacity bound is named 'things'" in p and "crates/evo-core/src/capacity.rs" in p for p in problems),
            problems,
        )

        problems, _ = self.run_check(
            **{"formal_authority.rs": ("fn principal_set", "fn other() {\n    host.grader_uid;\n}\nfn principal_set")}
        )
        self.assertTrue(
            any("missing from inventory serving in governance/record-formats.toml" in p and "::other" in p for p in problems),
            problems,
        )

        problems, _ = self.run_check(**{"formal_authority.rs": ("    host.grader_uid;\n}", "}")})
        self.assertTrue(
            any("listed in inventory serving (governance/record-formats.toml) but missing from source" in p and "::principal_set" in p for p in problems),
            problems,
        )

        problems = self.named("governance/record-formats.toml", "|\\bNAMED_SCHEMA\\b", "")
        self.assertTrue(any("missing NAMED_SCHEMA" in p for p in problems), problems)

        problems = self.named(NAMED_FILE, "fn validate_content", "fn deserialize() {\n    Some(NAMED_SCHEMA);\n}\nfn validate_content")
        self.assertTrue(
            any("missing from [format.named_only.sites] in governance/record-formats.toml" in p and "::deserialize" in p for p in problems),
            problems,
        )

        problems = self.named(NAMED_FILE, "    check(NAMED_SCHEMA);\n", "")
        self.assertTrue(any("missing from source" in p and "::validate_content" in p for p in problems), problems)

    def test_this_repository_passes(self) -> None:
        self.assertEqual(crf.check(Path(__file__).resolve().parents[1])[0], [])


if __name__ == "__main__":
    unittest.main()
