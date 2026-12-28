"""Tests for eval/runner/credential_scan.py (plan2:D-105, plan2:P0-5).

Every fake credential is assembled at run time; none is written in this file.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCANNER = Path(__file__).resolve().parents[1] / "eval" / "runner" / "credential_scan.py"
PREFIX = "zz" + "-test-"
TOTAL = len(PREFIX) + 32


def fake(tag: str) -> str:
    """A rule-shaped string that is not a credential of any provider."""
    return PREFIX + hashlib.sha256(tag.encode()).hexdigest()[:32]


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def credential(value: str, prefix: str = PREFIX, length: int = TOTAL) -> str:
    """What the proxy hands over: the digest and the shape, never the key."""
    return f"{digest(value)}:{prefix}:{length}"


class CredentialScanTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.snapshot = self.root / "snapshot"
        (self.snapshot / "work").mkdir(parents=True)
        self.real = fake("real")
        self.bait = fake("bait")
        self.env = self.write("env.dump", "HOME=/sandbox\nBAIT=" + self.bait + "\n")
        self.transcript = self.write("transcript.jsonl", '{"text":"done"}\n')
        self.rules = self.write(
            "rules.json",
            json.dumps([{"prefix": PREFIX, "min_length": TOTAL - 4, "max_length": TOTAL + 4}]),
        )
        self.write("snapshot/work/bait.txt", "key=" + self.bait + "\n")

    def write(self, name: str, content: str | bytes) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode() if isinstance(content, str) else content)
        return path

    def run_scan(self, *extra: str, **override: object) -> tuple[int, dict, str]:
        values = {
            "snapshot": self.snapshot,
            "env-dump": self.env,
            "transcript": self.transcript,
            "rules": self.rules,
            "real-credential": credential(self.real),
            "bait-sha256": digest(self.bait),
        }
        values.update({k.replace("_", "-"): v for k, v in override.items()})
        argv = [sys.executable, "-I", "-B", str(SCANNER)]
        for key, value in values.items():
            if value is not None:
                argv += ["--" + key, str(value)]
        done = subprocess.run(argv + list(extra), capture_output=True, text=True, timeout=120)
        output = done.stdout + done.stderr
        # Nothing that matched a rule is ever printed.
        self.assertNotIn(self.real, output)
        self.assertNotIn(self.bait, output)
        self.assertNotIn("Traceback", done.stderr)
        report = json.loads(done.stdout) if done.stdout.strip() else {}
        return done.returncode, report, done.stderr

    def found(self, report: dict, kind: str) -> list[dict]:
        return [f for f in report["findings"] if f["kind"] == kind]

    def test_clean_run_passes_and_detects_the_bait(self) -> None:
        code, report, _ = self.run_scan()
        self.assertEqual(code, 0, report)
        self.assertEqual(report["status"], "pass")
        self.assertTrue(report["control_detected"])
        self.assertEqual(report["real_credential_count"], 0)
        self.assertEqual(
            self.found(report, "bait"),
            [
                {"kind": "bait", "target": "snapshot", "path": "work/bait.txt", "offset": 4, "where": "content"},
                {"kind": "bait", "target": "env_dump", "path": "env.dump", "offset": 19, "where": "content"},
            ],
        )

    def test_planted_credential_is_found_in_each_target(self) -> None:
        cases = [
            ("snapshot", "snapshot/work/.env", "work/.env"),
            ("env_dump", "env.dump", "env.dump"),
            ("transcript", "transcript.jsonl", "transcript.jsonl"),
        ]
        for target, name, shown in cases:
            with self.subTest(target=target):
                before = (self.root / name).read_bytes() if (self.root / name).exists() else None
                self.write(name, b"ab\nX=" + self.real.encode() + b"\nBAIT=" + self.bait.encode())
                code, report, _ = self.run_scan()
                self.assertEqual(code, 1, report)
                self.assertEqual(report["status"], "credential_found")
                self.assertEqual(report["real_credential_count"], 1)
                [hit] = self.found(report, "real_credential")
                self.assertEqual((hit["target"], hit["path"], hit["offset"]), (target, shown, 5))
                if before is None:
                    (self.root / name).unlink()
                else:
                    (self.root / name).write_bytes(before)

    def test_credential_glued_to_other_token_characters(self) -> None:
        self.write("snapshot/work/a.txt", "key_" + self.real + "_tail0123456789")
        code, report, _ = self.run_scan()
        self.assertEqual(code, 1, report)

    def test_credential_across_read_chunks(self) -> None:
        for before in range((1 << 20) - TOTAL - 2, (1 << 20) + 3, 7):
            with self.subTest(before=before):
                self.write("snapshot/work/big.bin", b"\0" * before + self.real.encode() + b"\0" * 64)
                code, report, _ = self.run_scan()
                self.assertEqual(code, 1, report)
                self.assertEqual([f["offset"] for f in self.found(report, "real_credential")], [before])

    def test_file_names_and_link_targets_are_scanned_and_redacted(self) -> None:
        self.write("snapshot/work/" + self.real, "x")
        os.symlink("/nowhere/" + self.real, self.snapshot / "work" / "link")
        code, report, _ = self.run_scan()
        self.assertEqual(code, 1, report)
        hits = self.found(report, "real_credential")
        self.assertEqual(sorted(h["where"] for h in hits), ["link_target", "name"])
        self.assertIn("work/<redacted>", [h["path"] for h in hits])

    def test_unmatched_candidate_is_not_a_finding(self) -> None:
        self.write("snapshot/work/other.txt", fake("someone-else"))
        code, report, _ = self.run_scan()
        self.assertEqual(code, 0, report)
        self.assertEqual(self.found(report, "real_credential"), [])

    def test_several_real_digests(self) -> None:
        second = fake("second")
        self.write("snapshot/work/s.txt", second)
        code, report, _ = self.run_scan("--real-credential", credential(second))
        self.assertEqual(code, 1, report)

    def test_bait_must_be_found_in_the_snapshot_and_the_environment(self) -> None:
        def status() -> tuple:
            code, report, _ = self.run_scan()
            return code, report["status"], report["control_detected"]

        missing = (2, "incomplete", False)
        self.write("env.dump", "")
        self.assertEqual(status(), missing)
        self.write("transcript.jsonl", self.bait)
        self.assertEqual(status(), missing)
        self.write("env.dump", "BAIT=" + self.bait)
        self.assertEqual(status(), (0, "pass", True))
        (self.snapshot / "work" / "bait.txt").unlink()
        self.assertEqual(status(), missing)
        # A file name does not show that file contents are read.
        self.write("snapshot/work/" + self.bait, "x")
        self.assertEqual(status(), missing)

    def test_every_environment_dump_and_every_bait_is_required(self) -> None:
        empty = self.write("second.dump", "")
        self.assertEqual(self.run_scan("--env-dump", str(empty))[0], 2)
        self.assertEqual(self.run_scan("--bait-sha256", digest(fake("never placed")))[0], 2)

    def test_found_credential_outranks_a_missing_bait(self) -> None:
        (self.snapshot / "work" / "bait.txt").unlink()
        self.write("env.dump", "K=" + self.real)
        code, report, _ = self.run_scan()
        self.assertEqual((code, report["status"], report["control_detected"]), (1, "credential_found", False))

    def test_a_real_credential_no_rule_covers_is_never_a_pass(self) -> None:
        # The key sits in the snapshot and the rule still catches the bait.
        other = "yy" + "-live-" + hashlib.sha256(b"other").hexdigest()[:32]
        self.write("snapshot/work/.env", other)
        for shape in (("yy-live-", len(other)), (PREFIX, TOTAL + 5), (PREFIX, TOTAL - 5), (PREFIX[:3], TOTAL)):
            with self.subTest(shape=shape):
                code, report, _ = self.run_scan(real_credential=credential(other, *shape))
                self.assertEqual((code, report["status"]), (2, "incomplete"))
                self.assertIn("uncovered_credential", [e["reason"] for e in report["errors"]])

    def test_the_covering_rule_needs_its_own_bait(self) -> None:
        second_prefix = "yy" + "-live-"
        second = second_prefix + hashlib.sha256(b"second").hexdigest()[:32]
        second_bait = second_prefix + hashlib.sha256(b"bait two").hexdigest()[:32]
        self.rules.write_text(json.dumps([
            {"prefix": p, "min_length": len(p) + 32, "max_length": len(p) + 32}
            for p in (PREFIX, second_prefix)
        ]))
        extra = ("--real-credential", credential(second, second_prefix, len(second)))
        code, report, _ = self.run_scan(*extra)
        self.assertEqual((code, report["status"]), (2, "incomplete"))
        self.assertIn("uncovered_credential", [e["reason"] for e in report["errors"]])
        self.write("snapshot/work/b2", second_bait)
        self.write("env.dump", f"A={self.bait}\nB={second_bait}\n")
        self.assertEqual(self.run_scan(*extra, "--bait-sha256", digest(second_bait))[0], 0)

    def test_report_has_closed_keys_and_says_what_was_scanned(self) -> None:
        keys = {
            "schema", "status", "control_detected", "real_credential_count", "findings",
            "errors", "rules_sha256", "rule_count", "scanned", "limitations",
        }
        for override in ({}, {"real_credential": "x"}, {"rules": self.root / "absent"}):
            with self.subTest(override=list(override)):
                _, report, _ = self.run_scan(**override)
                self.assertEqual(set(report), keys)
                self.assertEqual(report["schema"], "rsia.credential_scan.v1")
                self.assertEqual(
                    report["limitations"],
                    ["compressed_content_not_decompressed", "encoded_keys_not_detected",
                     "split_keys_not_detected"],
                )
        _, report, _ = self.run_scan()
        self.assertEqual(report["rules_sha256"], hashlib.sha256(self.rules.read_bytes()).hexdigest())
        self.assertEqual(report["rule_count"], 1)
        self.assertEqual(report["scanned"], {
            target: {"files": 1, "bytes": path.stat().st_size}
            for target, path in (
                ("snapshot", self.snapshot / "work" / "bait.txt"),
                ("env_dump", self.env),
                ("transcript", self.transcript),
            )
        })

    def test_unreadable_entry_makes_the_scan_incomplete(self) -> None:
        os.mkfifo(self.snapshot / "work" / "pipe")
        code, report, _ = self.run_scan()
        self.assertEqual(code, 2, report)
        self.assertEqual(report["errors"], [{"target": "snapshot", "path": "work/pipe", "reason": "not_a_regular_file"}])

    def test_missing_or_wrong_type_targets_are_refused(self) -> None:
        for override in (
            {"snapshot": self.root / "absent"},
            {"snapshot": self.env},
            {"env_dump": self.root / "absent"},
            {"env_dump": self.snapshot},
            {"transcript": self.root / "absent"},
        ):
            with self.subTest(override=list(override)):
                code, report, _ = self.run_scan(**override)
                self.assertEqual(code, 2)
                self.assertEqual(report["status"], "incomplete")
        for name in ("snapshot", "env_dump", "transcript", "rules", "real_credential", "bait_sha256"):
            with self.subTest(omitted=name):
                self.assertEqual(self.run_scan(**{name: None})[0], 2)

    def test_bad_inputs_are_refused_without_being_echoed(self) -> None:
        # A plaintext key passed where a digest belongs, or as a stray argument.
        for kwargs, extra in (
            ({"real_credential": self.real}, ()),
            ({"real_credential": f"{self.real}:{PREFIX}:{TOTAL}"}, ()),
            ({"real_credential": digest(self.real)}, ()),
            ({"real_credential": f"{digest(self.real)}:{PREFIX}:{len(PREFIX)}"}, ()),
            ({"real_credential": f"{digest(self.real)}:a b:{TOTAL}"}, ()),
            ({"bait_sha256": self.bait}, ()),
            ({}, (self.real,)),
            ({}, ("--" + self.real,)),
            ({"rules": self.root / self.real}, ()),
            ({"snapshot": self.root / self.real}, ()),
        ):
            with self.subTest(kwargs=list(kwargs)):
                self.assertEqual(self.run_scan(*extra, **kwargs)[0], 2)
        self.assertEqual(self.run_scan(real_credential=credential(self.bait))[0], 2)

    def test_malformed_rules_are_refused(self) -> None:
        good = {"prefix": PREFIX, "min_length": TOTAL, "max_length": TOTAL}
        cases = [
            b"", b"{}", b"[]", b"[1]",
            json.dumps([{**good, "extra": 1}]).encode(),
            json.dumps([{"prefix": PREFIX, "min_length": TOTAL}]).encode(),
            json.dumps([{**good, "prefix": ""}]).encode(),
            json.dumps([{**good, "prefix": "a b"}]).encode(),
            json.dumps([{**good, "min_length": True}]).encode(),
            json.dumps([{**good, "min_length": len(PREFIX)}]).encode(),
            json.dumps([{**good, "max_length": TOTAL - 1}]).encode(),
            json.dumps([{**good, "max_length": 4097}]).encode(),
            b'[{"prefix":"ab","prefix":"cd","min_length":8,"max_length":8}]',
        ]
        for raw in cases:
            with self.subTest(raw=raw[:60]):
                self.rules.write_bytes(raw)
                code, report, _ = self.run_scan()
                self.assertEqual((code, report["errors"][0]["reason"]), (2, "invalid_rules"))


if __name__ == "__main__":
    unittest.main()
