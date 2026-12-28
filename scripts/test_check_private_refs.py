"""Tests for the private-draft reference check (plan2:A0A-09)."""
import tempfile
import unittest
from pathlib import Path

import check_private_refs as refs

# Built from pieces so that this file holds no matching line.
HIT = "see 01" + "-v3.0 for details"
OTHER = "see 00 " + "§2 too"


class PrivateRefsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "governance").mkdir()

    def run_check(self, text, exceptions=""):
        (self.root / "a.md").write_text(text, encoding="utf-8")
        (self.root / refs.EXCEPTIONS).write_text(exceptions, encoding="utf-8")
        return refs.check(self.root, ["a.md", refs.EXCEPTIONS])

    def entry(self, line, reason="kept"):
        return f"a.md\t{refs.line_digest(line.encode())}\t{reason}\n"

    def test_clean_and_registered_pass(self):
        self.assertEqual(self.run_check("nothing here\n"), [])
        self.assertEqual(self.run_check(f"x\n{HIT}\n", self.entry(HIT)), [])

    def test_unregistered_and_stale_fail(self):
        self.assertEqual(len(self.run_check(f"{HIT}\n")), 1)
        self.assertEqual(len(self.run_check(f"{OTHER}\n", self.entry(HIT))), 2)
        self.assertEqual(len(self.run_check("clean\n", self.entry(HIT))), 1)

    def test_one_entry_covers_one_line(self):
        self.assertEqual(len(self.run_check(f"{HIT}\n{HIT}\n", self.entry(HIT))), 1)

    def test_malformed_entry_is_an_error(self):
        for bad in ("a.md only\n", self.entry(HIT, reason=" ")):
            with self.assertRaises(refs.RefFailure):
                self.run_check("x\n", bad)


if __name__ == "__main__":
    unittest.main()
