import tempfile
import unittest
from pathlib import Path

from scripts import list_migration_guards as guards

ROOT = Path(__file__).resolve().parents[1]


class MigrationGuardTests(unittest.TestCase):
    def fixture(self, directory: str) -> Path:
        root = Path(directory)
        (root / guards.MIGRATIONS).mkdir(parents=True)
        (root / "governance").mkdir()
        (root / guards.MIGRATIONS / "0001_runtime.sql").write_text("CREATE TABLE a(b);\n")
        (root / "note.md").write_text("Frozen set: 0001, 0002; no `0009`.\nplain line\n")
        return root

    def test_repository_register_is_current(self):
        self.assertEqual(guards.check(ROOT), [])

    def test_unregistered_and_stale_entries_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.fixture(directory)
            names = ["note.md"]
            (root / guards.REGISTER).write_text("")
            self.assertEqual(len(guards.check(root, names)), 1)
            (root / guards.REGISTER).write_text("note.md\tFrozen set: 0001, 0002; no `0009`.\t0009\n")
            self.assertEqual(guards.check(root, names), [])
            (root / "note.md").write_text("plain line\n")
            self.assertEqual(guards.check(root, names), ["stale entry: note.md: Frozen set: 0001, 0002; no `0009`."])

    def test_migration_digest_is_a_hit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.fixture(directory)
            digest = guards.migration_digests(root)[0]
            (root / "pin.py").write_text(f'PIN = "{digest}"\n')
            hits = guards.find_hits(root, ["pin.py"])
            self.assertEqual(list(hits.values()), [digest])

    def test_anchor_keeps_no_document_name(self):
        self.assertEqual(guards.anchor_of("see `notes/a-b.md` for 0009"), "see `notes/*.md` for 0009")
        self.assertEqual(guards.anchor_of("`plan.md §2` 0009"), "`*.md §2` 0009")

    def test_malformed_register_line_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.fixture(directory)
            (root / guards.REGISTER).write_text("note.md\tonly two\n")
            with self.assertRaises(ValueError):
                guards.check(root, [])


if __name__ == "__main__":
    unittest.main()
