"""Checks on the vector copies under conformance-vectors/ (plan2:P0-9)."""
from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NORMS = ROOT / "docs/phase2/norms"
VECTORS = "conformance-vectors"
PACKS = {
    "n10c-formal-socket": f"{VECTORS}/formal-socket",
    "n2-resolved-bundle": f"{VECTORS}/resolved-bundle",
    "n3-host-adapter": f"{VECTORS}/host-adapter",
}


def _entries(pack):
    """The freeze.json items of a pack that name a target path."""
    freeze = json.loads((NORMS / pack / "freeze.json").read_text(encoding="utf-8"))
    return [item for item in freeze["items"] if item.get("target_path")]


class ConformanceVectorTests(unittest.TestCase):
    def test_every_registered_target_matches_its_source(self):
        for pack, directory in PACKS.items():
            entries = _entries(pack)
            # No entries means this test sees nothing.
            self.assertTrue(entries, pack)
            for entry in entries:
                with self.subTest(target=entry["target_path"]):
                    self.assertTrue(entry["target_path"].startswith(directory + "/"))
                    target = ROOT / entry["target_path"]
                    self.assertTrue(target.is_file())
                    data = target.read_bytes()
                    self.assertEqual(data, (NORMS / pack / entry["path"]).read_bytes())
                    self.assertEqual(hashlib.sha256(data).hexdigest(), entry["sha256"])

    def test_the_directories_hold_only_registered_files(self):
        targets = [entry["target_path"] for pack in PACKS for entry in _entries(pack)]
        self.assertTrue(targets)
        self.assertEqual(len(targets), len(set(targets)))
        for directory in PACKS.values():
            with self.subTest(directory=directory):
                found = {
                    path.relative_to(ROOT).as_posix()
                    for path in (ROOT / directory).rglob("*")
                    if not path.is_dir()
                }
                registered = {t for t in targets if t.startswith(directory + "/")}
                self.assertEqual(found - registered, set())


if __name__ == "__main__":
    unittest.main()
