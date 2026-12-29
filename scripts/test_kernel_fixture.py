#!/usr/bin/env python3
"""Offline tests for fixtures/kernel-v1.0.1/generate.py. No root, no build, no checkout."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "kernel-v1.0.1" / "generate.py"
SPEC = importlib.util.spec_from_file_location("kernel_fixture_generate", SOURCE)
gen = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gen)


class Refusals(unittest.TestCase):
    def test_pinned_tag_is_accepted(self) -> None:
        gen.check_pins(gen.TAG_OBJECT, gen.COMMIT)

    def test_moved_tag_is_refused(self) -> None:
        for tag_object, commit in ((gen.TAG_OBJECT, "0" * 40), ("0" * 40, gen.COMMIT)):
            with self.assertRaisesRegex(gen.Refused, "pinned"):
                gen.check_pins(tag_object, commit)

    def test_root_is_accepted(self) -> None:
        gen.require_root(0)

    def test_not_root_is_refused_before_any_command(self) -> None:
        err = io.StringIO()
        with patch.object(gen.subprocess, "run") as run, redirect_stderr(err):
            code = gen.main(["--out", "/tmp/never-made"], euid=1000)
        self.assertEqual(code, 2)
        self.assertIn("root", err.getvalue())
        run.assert_not_called()

    def test_fewer_than_two_candidates_is_refused(self) -> None:
        with redirect_stderr(io.StringIO()):
            self.assertEqual(gen.main(["--out", "/tmp/never-made", "--candidates", "1"], euid=0), 2)

    def test_existing_or_closed_output_directory_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            closed = Path(temp)
            closed.chmod(0o700)
            with self.assertRaisesRegex(gen.Refused, "exists"):
                gen.check_output(closed)
            with self.assertRaisesRegex(gen.Refused, "traverse"):
                gen.check_output(closed / "run")
        with self.assertRaisesRegex(gen.Refused, "checkout"):
            gen.check_output(gen.REPOSITORY / "never-made")


class Manifest(unittest.TestCase):
    FACTS = {
        "candidates": 20,
        "reports": 20,
        "releases": 2,
        "simulated_records": [{"kind": "artifact", "schema": "s", "count": 1}],
        "host_content_witnesses": 1,
        "simulated_through_product_functions": {"execution receipt": 1},
        "in_process_public_functions": {"f": 2},
    }

    def test_fields(self) -> None:
        digest = {"sha256": "a" * 64, "method": gen.DIGEST_METHOD}
        manifest = gen.build_manifest(self.FACTS, "b" * 64, digest, "2027-01-01T00:00:00Z", 7)
        self.assertEqual(manifest["tag"], "rsia-v1.0.1-kernel")
        self.assertEqual(manifest["commit"], gen.COMMIT)
        self.assertEqual(manifest["tag_object"], gen.TAG_OBJECT)
        self.assertEqual(manifest["approval_reference"], gen.APPROVAL_URL)
        self.assertEqual(manifest["generator_sha256"], "b" * 64)
        self.assertEqual(manifest["data_directory_digest"], digest)
        self.assertEqual(manifest["generated_at"], "2027-01-01T00:00:00Z")
        self.assertEqual(manifest["duration_seconds"], 7)
        self.assertEqual(manifest["notes"], gen.NOTES)
        for key, value in self.FACTS.items():
            self.assertEqual(manifest[key], value)

    def test_data_digest_covers_names_and_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            data = Path(temp)
            (data / "a").write_bytes(b"1")
            listing = f"{hashlib.sha256(b'1').hexdigest()}  a\n".encode()
            self.assertEqual(gen.data_digest(data), hashlib.sha256(listing).hexdigest())
            first = gen.data_digest(data)
            (data / "a").rename(data / "b")
            self.assertNotEqual(gen.data_digest(data), first)


if __name__ == "__main__":
    unittest.main()
