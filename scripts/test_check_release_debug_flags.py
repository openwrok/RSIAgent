"""Tests for scripts/check_release_debug_flags.py."""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_release_debug_flags as crdf


ELF_CLEAN = b"\x7fELF" + b"\x00" * 64 + b"rsia normal release binary\x00"
MACHO_CLEAN = b"\xcf\xfa\xed\xfe" + b"\x00" * 64 + b"rsia normal release binary\x00"
PE_CLEAN = b"MZ" + b"\x00" * 64 + b"rsia normal release binary\x00"


class ReleaseDebugFlagsTests(unittest.TestCase):
    def run_cli(self, *paths: Path) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = crdf.main([str(p) for p in paths])
        return code, out.getvalue(), err.getvalue()

    def test_clean_executables_pass(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            binaries = []
            for name, payload in (("rsia-elf", ELF_CLEAN), ("rsia-macho", MACHO_CLEAN), ("rsia-pe", PE_CLEAN)):
                path = root / name
                path.write_bytes(payload)
                binaries.append(path)
            code, out, err = self.run_cli(*binaries)
            self.assertEqual(code, 0, err)
            self.assertEqual(err, "")
            self.assertIn("RELEASE_DEBUG_FLAGS_OK binaries=3 flags=0", out)

    def test_each_forbidden_flag_is_refused_in_utf8_and_utf16le(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for flag in ("RSIA_CHECKPOINT_ABORT_AT", "RSIA_CHECKPOINT_FD_DIR"):
                for encoding in ("utf-8", "utf-16-le"):
                    with self.subTest(flag=flag, encoding=encoding):
                        path = root / f"bin-{flag}-{encoding}"
                        path.write_bytes(ELF_CLEAN + b"\x00" + flag.encode(encoding) + b"\x00")
                        code, out, err = self.run_cli(path)
                        self.assertEqual(code, 1)
                        self.assertEqual(out, "")
                        self.assertIn(flag, err)
                        self.assertIn(str(path), err)

    def test_both_forbidden_flags_in_same_binary_are_both_reported(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "rsia-checkpoint"
            path.write_bytes(
                MACHO_CLEAN + b"RSIA_CHECKPOINT_ABORT_AT\x00RSIA_CHECKPOINT_FD_DIR\x00"
            )
            code, _, err = self.run_cli(path)
            self.assertEqual(code, 1)
            self.assertIn("RSIA_CHECKPOINT_ABORT_AT", err)
            self.assertIn("RSIA_CHECKPOINT_FD_DIR", err)

    def test_non_regular_missing_empty_or_non_executable_files_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            clean = root / "clean"
            clean.write_bytes(ELF_CLEAN)
            symlink = root / "link"
            symlink.symlink_to(clean)
            empty = root / "empty"
            empty.write_bytes(b"")
            text = root / "script.txt"
            text.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
            missing = root / "missing"

            for label, target in (
                ("missing", missing),
                ("directory", root),
                ("symlink", symlink),
                ("empty", empty),
                ("text", text),
            ):
                with self.subTest(label=label):
                    code, out, err = self.run_cli(target)
                    self.assertEqual(code, 1)
                    self.assertEqual(out, "")
                    self.assertTrue(err.strip())


if __name__ == "__main__":
    unittest.main()
