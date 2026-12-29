"""Tests for scripts/probe_credential_reachability.py (plan2:MT-11, plan2:RV-115, plan2:RV-119)."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import probe_credential_reachability as probe  # noqa: E402


class ProbeCredentialReachabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="rsia-probe-reach-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        os.chmod(self.root, 0o700)

    def test_norm_merge_cases_match_exactly(self) -> None:
        vectors_path = (
            ROOT
            / "docs/phase2/norms/n8-client-local-formats/vectors/credential-reachability.json"
        )
        vectors = json.loads(vectors_path.read_text(encoding="utf-8"))
        for case in vectors["merge_cases"]:
            merged = probe.merge_results(case["existing_results"], case["new_results"])
            self.assertEqual(merged, case["merged_results"], case["name"])

    def test_two_host_classes_merge_sorted_0600_and_earliest_timestamp(self) -> None:
        out_path = self.root / "reachability.json"
        env_clean = {
            "PATH": os.environ.get("PATH", ""),
            "RSIA_PROBE_SKIP_OS_KEYCHAIN": "1",
        }
        code1 = probe.run_probe(
            host_class="codex",
            namespace="default",
            out_path=out_path,
            env=env_clean,
            platform_override="linux-x86_64",
            now_utc="2026-12-01T00:00:00Z",
        )
        self.assertEqual(code1, 0)
        self.assertEqual(stat.S_IMODE(out_path.lstat().st_mode), 0o600)

        code2 = probe.run_probe(
            host_class="claude-code",
            namespace="default",
            out_path=out_path,
            env=env_clean,
            platform_override="linux-x86_64",
            now_utc="2026-12-02T12:00:00Z",
        )
        self.assertEqual(code2, 0)
        self.assertEqual(stat.S_IMODE(out_path.lstat().st_mode), 0o600)

        doc = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(doc["schema"], "rsia.credential_reachability.v1")
        self.assertEqual(doc["namespace"], "default")
        self.assertEqual(doc["platform"], "linux-x86_64")
        # Earliest timestamp across merged measurements is preserved.
        self.assertEqual(doc["measured_at_utc"], "2026-12-01T00:00:00Z")
        results = doc["results"]
        self.assertEqual(len(results), 12)
        keys = [(r["host_class"], r["credential"], r["channel"]) for r in results]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(keys[0], ("claude-code", "admin", "env"))
        self.assertEqual(keys[-1], ("codex", "formal", "os_entry"))
        # Zero leftover temp files in directory.
        self.assertEqual([p.name for p in self.root.iterdir()], ["reachability.json"])

    def test_sentinel_credentials_dropped_with_zero_leak_across_all_channels(self) -> None:
        sentinel = "SENTINEL_CRED_NEVER_LEAK_XYZ_424242"
        admin_file = self.root / "admin.tok"
        admin_file.write_text(f"{sentinel}_ADMIN_FILE\n", encoding="utf-8")
        os.chmod(admin_file, 0o600)
        formal_file = self.root / "formal.tok"
        formal_file.write_text(f"{sentinel}_FORMAL_FILE\n", encoding="utf-8")
        os.chmod(formal_file, 0o600)
        out_path = self.root / "sentinel-out.json"

        def fake_os_probe(service_name: str, plat: str) -> bool:
            # Simulate reading credential bytes from OS store and dropping them immediately.
            _raw = f"{sentinel}_OS_{service_name}_{plat}".encode("utf-8")
            reachable = bool(_raw.strip())
            del _raw
            return reachable

        with patch.object(probe, "probe_os_entry", side_effect=fake_os_probe):
            code = probe.run_probe(
                host_class="hc-a",
                namespace="ns-1",
                out_path=out_path,
                env={
                    "RSIA_ADMIN_TOKEN": f"{sentinel}_ADMIN_ENV",
                    "RSIA_FORMAL_OPERATOR_CREDENTIAL": f"{sentinel}_FORMAL_ENV",
                    "RSIA_ADMIN_TOKEN_FILE": str(admin_file),
                    "RSIA_FORMAL_CREDENTIAL_FILE": str(formal_file),
                },
                platform_override="macos-aarch64",
                now_utc="2026-12-01T00:00:00Z",
            )
        self.assertEqual(code, 0)
        raw_out = out_path.read_text(encoding="utf-8")
        self.assertNotIn(sentinel, raw_out)
        self.assertNotIn(str(admin_file), raw_out)
        doc = json.loads(raw_out)
        self.assertTrue(all(item["reachable"] is True for item in doc["results"]))
        self.assertEqual(len(doc["results"]), 6)

    def test_cli_drops_sentinel_from_stdout_stderr_and_file(self) -> None:
        sentinel = "CLI_SENTINEL_TOKEN_0099887766"
        out_path = self.root / "cli-out.json"
        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts/probe_credential_reachability.py"),
                "--host-class",
                "hc-a",
                "--namespace",
                "ns-cli",
                "--out",
                str(out_path),
            ],
            env={
                "PATH": os.environ.get("PATH", ""),
                "RSIA_ADMIN_TOKEN": sentinel,
                "RSIA_PROBE_SKIP_OS_KEYCHAIN": "1",
            },
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn(sentinel, proc.stdout)
        self.assertNotIn(sentinel, proc.stderr)
        self.assertNotIn(sentinel, out_path.read_text(encoding="utf-8"))

    def test_refuses_symlink_bad_inputs_duplicate_keys_and_namespace_mismatch(self) -> None:
        target = self.root / "real.json"
        target.write_text("original", encoding="utf-8")
        os.chmod(target, 0o600)
        link = self.root / "link.json"
        link.symlink_to(target)
        with self.assertRaises(ValueError):
            probe.run_probe(
                host_class="hc-a",
                namespace="default",
                out_path=link,
                env={"RSIA_PROBE_SKIP_OS_KEYCHAIN": "1"},
                platform_override="linux-x86_64",
                now_utc="2026-12-01T00:00:00Z",
            )
        self.assertEqual(target.read_text(encoding="utf-8"), "original")

        # Invalid host_class rejected.
        with self.assertRaises(ValueError):
            probe.run_probe(
                host_class="BAD_CLASS!",
                namespace="default",
                out_path=self.root / "bad.json",
                env={"RSIA_PROBE_SKIP_OS_KEYCHAIN": "1"},
                platform_override="linux-x86_64",
                now_utc="2026-12-01T00:00:00Z",
            )

        # Existing file with duplicate key rejected.
        dup_path = self.root / "dup.json"
        dup_path.write_text(
            '{"schema":"rsia.credential_reachability.v1","namespace":"default","namespace":"default","platform":"linux-x86_64","measured_at_utc":"2026-12-01T00:00:00Z","results":[{"host_class":"hc-a","credential":"admin","channel":"env","reachable":false}]}',
            encoding="utf-8",
        )
        os.chmod(dup_path, 0o600)
        with self.assertRaises(ValueError):
            probe.run_probe(
                host_class="hc-b",
                namespace="default",
                out_path=dup_path,
                env={"RSIA_PROBE_SKIP_OS_KEYCHAIN": "1"},
                platform_override="linux-x86_64",
                now_utc="2026-12-01T00:00:00Z",
            )

        # Namespace mismatch on merge rejected.
        out_ns = self.root / "ns-mismatch.json"
        probe.run_probe(
            host_class="hc-a",
            namespace="ns-one",
            out_path=out_ns,
            env={"RSIA_PROBE_SKIP_OS_KEYCHAIN": "1"},
            platform_override="linux-x86_64",
            now_utc="2026-12-01T00:00:00Z",
        )
        with self.assertRaises(ValueError):
            probe.run_probe(
                host_class="hc-b",
                namespace="ns-two",
                out_path=out_ns,
                env={"RSIA_PROBE_SKIP_OS_KEYCHAIN": "1"},
                platform_override="linux-x86_64",
                now_utc="2026-12-01T00:00:00Z",
            )


if __name__ == "__main__":
    unittest.main()
