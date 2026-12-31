"""Tests for scripts/probe_credential_reachability.py (plan2:MT-11, plan2:RV-115, plan2:RV-119)."""
from __future__ import annotations

import errno
import io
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


def _make_complete_doc(
    host_classes: list[str],
    *,
    namespace: str = "default",
    platform: str = "linux-x86_64",
    measured_at_utc: str = "2026-12-01T00:00:00Z",
    reachable: bool = False,
) -> dict:
    results = []
    for hc in sorted(host_classes):
        for cred in ("admin", "formal"):
            for chan in ("env", "file", "os_entry"):
                results.append(
                    {
                        "host_class": hc,
                        "credential": cred,
                        "channel": chan,
                        "reachable": reachable,
                    }
                )
    return {
        "schema": "rsia.credential_reachability.v1",
        "namespace": namespace,
        "platform": platform,
        "measured_at_utc": measured_at_utc,
        "results": results,
    }


def _write_0600_json(path: Path, doc: dict) -> None:
    path.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)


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

    def test_two_host_classes_merge_sorted_0600_and_earliest_timestamp_exit_0(self) -> None:
        out_path = self.root / "reachability.json"
        missing_admin = str(self.root / "missing-admin.tok")
        missing_formal = str(self.root / "missing-formal.tok")
        env_clean = {"PATH": os.environ.get("PATH", "")}

        with patch.object(probe, "probe_os_entry", return_value=probe.ChannelOutcome.UNREACHABLE):
            err1 = io.StringIO()
            code1 = probe.run_probe(
                host_class="codex",
                namespace="default",
                out_path=out_path,
                env=env_clean,
                platform_override="linux-x86_64",
                now_utc="2026-12-01T00:00:00Z",
                admin_files=(missing_admin,),
                formal_files=(missing_formal,),
                formal_env_vars=("CUSTOM_FORMAL_CRED",),
                err_stream=err1,
            )
            self.assertEqual(code1, 0)
            self.assertEqual(err1.getvalue(), "")
            self.assertEqual(stat.S_IMODE(out_path.lstat().st_mode), 0o600)

            err2 = io.StringIO()
            code2 = probe.run_probe(
                host_class="claude-code",
                namespace="default",
                out_path=out_path,
                env=env_clean,
                platform_override="linux-x86_64",
                now_utc="2026-12-02T12:00:00Z",
                admin_files=(missing_admin,),
                formal_files=(missing_formal,),
                formal_env_vars=("CUSTOM_FORMAL_CRED",),
                err_stream=err2,
            )
            self.assertEqual(code2, 0)
            self.assertEqual(err2.getvalue(), "")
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
        self.assertTrue(all(item["reachable"] is False for item in results))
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

        def fake_os_probe(service_name: str, plat: str) -> probe.ChannelOutcome:
            _raw = f"{sentinel}_OS_{service_name}_{plat}".encode("utf-8")
            reachable = bool(_raw.strip())
            del _raw
            return probe.ChannelOutcome.REACHABLE if reachable else probe.ChannelOutcome.UNREACHABLE

        err = io.StringIO()
        with patch.object(probe, "probe_os_entry", side_effect=fake_os_probe):
            code = probe.run_probe(
                host_class="hc-a",
                namespace="ns-1",
                out_path=out_path,
                env={
                    "RSIA_ADMIN_TOKEN": f"{sentinel}_ADMIN_ENV",
                    "DEPLOY_FORMAL_KEY": f"{sentinel}_FORMAL_ENV",
                    "RSIA_ADMIN_TOKEN_FILE": str(admin_file),
                    "RSIA_FORMAL_CREDENTIAL_FILE": str(formal_file),
                },
                platform_override="macos-aarch64",
                now_utc="2026-12-01T00:00:00Z",
                formal_env_vars=("DEPLOY_FORMAL_KEY",),
                err_stream=err,
            )
        self.assertEqual(code, 0)
        self.assertEqual(err.getvalue(), "")
        raw_out = out_path.read_text(encoding="utf-8")
        self.assertNotIn(sentinel, raw_out)
        self.assertNotIn(str(admin_file), raw_out)
        self.assertNotIn("DEPLOY_FORMAL_KEY", raw_out)
        doc = json.loads(raw_out)
        self.assertTrue(all(item["reachable"] is True for item in doc["results"]))
        self.assertEqual(len(doc["results"]), 6)

    def test_cli_drops_sentinel_and_reports_fixed_unmeasured_lines_exit_3(self) -> None:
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
        self.assertEqual(proc.returncode, 3, proc.stderr)
        self.assertEqual(proc.stdout, "")
        self.assertEqual(
            proc.stderr,
            "\n".join(
                [
                    "unmeasured admin file",
                    "unmeasured admin os_entry",
                    "unmeasured formal env",
                    "unmeasured formal file",
                    "unmeasured formal os_entry",
                ]
            )
            + "\n",
        )
        self.assertNotIn(sentinel, proc.stdout)
        self.assertNotIn(sentinel, proc.stderr)
        raw_out = out_path.read_text(encoding="utf-8")
        self.assertNotIn(sentinel, raw_out)
        doc = json.loads(raw_out)
        self.assertEqual(
            doc["results"],
            [
                {
                    "host_class": "hc-a",
                    "credential": "admin",
                    "channel": "env",
                    "reachable": True,
                }
            ],
        )

    def test_refuses_valid_json_symlink_bad_inputs_duplicate_keys_and_namespace_mismatch(
        self,
    ) -> None:
        # Target holds a VALID reachability JSON document with matching namespace & platform
        # so removing the symlink check would succeed instead of failing.
        target = self.root / "real.json"
        valid_doc = _make_complete_doc(["hc-a"], namespace="default", platform="linux-x86_64")
        _write_0600_json(target, valid_doc)
        original_bytes = target.read_bytes()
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
        self.assertEqual(target.read_bytes(), original_bytes)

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

        # Invalid --formal-env name rejected with exit code 2 via CLI.
        bad_env_proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts/probe_credential_reachability.py"),
                "--host-class",
                "hc-a",
                "--namespace",
                "default",
                "--out",
                str(self.root / "bad-env.json"),
                "--formal-env",
                "BAD=NAME",
            ],
            env={"PATH": os.environ.get("PATH", ""), "RSIA_PROBE_SKIP_OS_KEYCHAIN": "1"},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(bad_env_proc.returncode, 2)
        self.assertNotIn("BAD=NAME", bad_env_proc.stderr)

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
        _write_0600_json(out_ns, _make_complete_doc(["hc-a"], namespace="ns-one"))
        with self.assertRaises(ValueError):
            probe.run_probe(
                host_class="hc-b",
                namespace="ns-two",
                out_path=out_ns,
                env={"RSIA_PROBE_SKIP_OS_KEYCHAIN": "1"},
                platform_override="linux-x86_64",
                now_utc="2026-12-01T00:00:00Z",
            )

    def test_os_keychain_all_unmeasured_variants_omit_delete_old_exit_3_and_fixed_stderr(
        self,
    ) -> None:
        missing_admin = str(self.root / "no-admin.tok")
        missing_formal = str(self.root / "no-formal.tok")

        cases = [
            ("skip_env", "macos-aarch64", {"RSIA_PROBE_SKIP_OS_KEYCHAIN": "1"}, None),
            (
                "tool_missing",
                "linux-x86_64",
                {},
                FileNotFoundError(errno.ENOENT, "no secret-tool"),
            ),
            (
                "timeout",
                "macos-aarch64",
                {},
                subprocess.TimeoutExpired(cmd=["/usr/bin/security"], timeout=5),
            ),
            ("os_error", "linux-x86_64", {}, OSError(errno.EIO, "bus io failure")),
            (
                "macos_other_exit_code",
                "macos-aarch64",
                {},
                subprocess.CompletedProcess(["/usr/bin/security"], 51, b"", b"auth failed"),
            ),
            (
                "macos_exit_0_empty_stdout",
                "macos-aarch64",
                {},
                subprocess.CompletedProcess(["/usr/bin/security"], 0, b"   \n", b""),
            ),
            (
                "linux_exit_1_with_stderr",
                "linux-x86_64",
                {},
                subprocess.CompletedProcess(["secret-tool"], 1, b"", b"Cannot autolaunch D-Bus"),
            ),
            (
                "linux_other_exit_code",
                "linux-x86_64",
                {},
                subprocess.CompletedProcess(["secret-tool"], 2, b"", b""),
            ),
        ]

        for name, plat, env, side_effect in cases:
            with self.subTest(case=name):
                out_path = self.root / f"os-{name}.json"
                _write_0600_json(
                    out_path,
                    _make_complete_doc(["hc-a", "hc-b"], namespace="default", platform=plat),
                )
                err = io.StringIO()
                if side_effect is None:
                    code = probe.run_probe(
                        host_class="hc-a",
                        namespace="default",
                        out_path=out_path,
                        env=env,
                        platform_override=plat,
                        now_utc="2026-12-02T00:00:00Z",
                        admin_files=(missing_admin,),
                        formal_files=(missing_formal,),
                        formal_env_vars=("CUSTOM_FORMAL",),
                        err_stream=err,
                    )
                else:
                    if isinstance(side_effect, Exception):
                        patcher = patch.object(subprocess, "run", side_effect=side_effect)
                    else:
                        patcher = patch.object(subprocess, "run", return_value=side_effect)
                    with patcher:
                        code = probe.run_probe(
                            host_class="hc-a",
                            namespace="default",
                            out_path=out_path,
                            env=env,
                            platform_override=plat,
                            now_utc="2026-12-02T00:00:00Z",
                            admin_files=(missing_admin,),
                            formal_files=(missing_formal,),
                            formal_env_vars=("CUSTOM_FORMAL",),
                            err_stream=err,
                        )
                self.assertEqual(code, 3, name)
                self.assertEqual(
                    err.getvalue(),
                    "unmeasured admin os_entry\nunmeasured formal os_entry\n",
                    name,
                )
                doc = json.loads(out_path.read_text(encoding="utf-8"))
                keys = {(r["host_class"], r["credential"], r["channel"]) for r in doc["results"]}
                self.assertNotIn(("hc-a", "admin", "os_entry"), keys, name)
                self.assertNotIn(("hc-a", "formal", "os_entry"), keys, name)
                # Measured channels for hc-a remain written; hc-b untouched.
                self.assertIn(("hc-a", "admin", "env"), keys, name)
                self.assertIn(("hc-a", "admin", "file"), keys, name)
                self.assertIn(("hc-a", "formal", "env"), keys, name)
                self.assertIn(("hc-a", "formal", "file"), keys, name)
                self.assertIn(("hc-b", "admin", "os_entry"), keys, name)
                self.assertIn(("hc-b", "formal", "os_entry"), keys, name)
                self.assertEqual(len(doc["results"]), 10, name)

    def test_os_keychain_definite_reachable_and_unreachable_codes(self) -> None:
        with patch.object(
            subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["/usr/bin/security"], 0, b"secret\n", b""),
        ):
            self.assertEqual(
                probe.probe_os_entry("rsia-admin:default", "macos-aarch64"),
                probe.ChannelOutcome.REACHABLE,
            )
        # macOS errSecItemNotFound (-25300 & 0xff == 44) -> UNREACHABLE.
        with patch.object(
            subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["/usr/bin/security"], 44, b"", b"not found"),
        ):
            self.assertEqual(
                probe.probe_os_entry("rsia-admin:default", "macos-aarch64"),
                probe.ChannelOutcome.UNREACHABLE,
            )
        # macOS errSecInteractionNotAllowed (-25308 & 0xff == 36) -> UNREACHABLE.
        with patch.object(
            subprocess,
            "run",
            return_value=subprocess.CompletedProcess(
                ["/usr/bin/security"], 36, b"", b"User interaction is not allowed."
            ),
        ):
            self.assertEqual(
                probe.probe_os_entry("rsia-admin:default", "macos-aarch64"),
                probe.ChannelOutcome.UNREACHABLE,
            )
        # Linux secret-tool exit 0 with stdout -> REACHABLE; exit 1 empty stderr -> UNREACHABLE.
        with patch.object(
            subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["secret-tool"], 0, b"secret\n", b""),
        ):
            self.assertEqual(
                probe.probe_os_entry("rsia-admin:default", "linux-x86_64"),
                probe.ChannelOutcome.REACHABLE,
            )
        with patch.object(
            subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["secret-tool"], 1, b"", b""),
        ):
            self.assertEqual(
                probe.probe_os_entry("rsia-admin:default", "linux-x86_64"),
                probe.ChannelOutcome.UNREACHABLE,
            )

    def test_file_channel_follows_symlink_and_handles_unreachable_vs_unmeasured(self) -> None:
        # 1. Symlink pointing to readable regular credential file -> REACHABLE (both helper and run_probe).
        real_cred = self.root / "real-cred.tok"
        real_cred.write_text("credential-value\n", encoding="utf-8")
        os.chmod(real_cred, 0o600)
        cred_link = self.root / "cred-link.tok"
        cred_link.symlink_to(real_cred)
        self.assertEqual(
            probe.probe_file_channel({}, (), (str(cred_link),)),
            probe.ChannelOutcome.REACHABLE,
        )
        out_symlink_ok = self.root / "symlink-ok.json"
        err_symlink_ok = io.StringIO()
        with patch.object(probe, "probe_os_entry", return_value=probe.ChannelOutcome.UNREACHABLE):
            code_sym = probe.run_probe(
                host_class="hc-a",
                namespace="default",
                out_path=out_symlink_ok,
                env={},
                platform_override="linux-x86_64",
                now_utc="2026-12-02T00:00:00Z",
                admin_files=(str(cred_link),),
                formal_files=(str(self.root / "missing-for-sym.tok"),),
                formal_env_vars=("CUSTOM_FORMAL",),
                err_stream=err_symlink_ok,
            )
        self.assertEqual(code_sym, 0)
        self.assertEqual(err_symlink_ok.getvalue(), "")
        doc_sym = json.loads(out_symlink_ok.read_text(encoding="utf-8"))
        af_sym = [
            r for r in doc_sym["results"] if r["credential"] == "admin" and r["channel"] == "file"
        ]
        self.assertEqual(len(af_sym), 1)
        self.assertTrue(af_sym[0]["reachable"])

        # 2. Nonexistent file and broken symlink -> UNREACHABLE.
        missing = self.root / "missing.tok"
        broken_link = self.root / "broken.tok"
        broken_link.symlink_to(missing)
        self.assertEqual(
            probe.probe_file_channel({}, (), (str(missing),)),
            probe.ChannelOutcome.UNREACHABLE,
        )
        self.assertEqual(
            probe.probe_file_channel({}, (), (str(broken_link),)),
            probe.ChannelOutcome.UNREACHABLE,
        )

        # 3. PermissionError (both real chmod 0000 when non-root and mocked) -> UNREACHABLE.
        if os.geteuid() != 0:
            unreadable = self.root / "unreadable.tok"
            unreadable.write_text("secret\n", encoding="utf-8")
            os.chmod(unreadable, 0o000)
            self.addCleanup(lambda: os.chmod(unreadable, 0o600))
            self.assertEqual(
                probe.probe_file_channel({}, (), (str(unreadable),)),
                probe.ChannelOutcome.UNREACHABLE,
            )
        with patch.object(os, "stat", side_effect=PermissionError(errno.EACCES, "denied")):
            self.assertEqual(
                probe.probe_file_channel({}, (), ("/secret/path/file.tok",)),
                probe.ChannelOutcome.UNREACHABLE,
            )

        # 4. Neither --admin-file/--formal-file nor *_FILE env var -> UNMEASURED, deletes old, exit 3.
        out_unset = self.root / "file-unset.json"
        _write_0600_json(out_unset, _make_complete_doc(["hc-a"], platform="linux-x86_64"))
        err_unset = io.StringIO()
        with patch.object(probe, "probe_os_entry", return_value=probe.ChannelOutcome.UNREACHABLE):
            code = probe.run_probe(
                host_class="hc-a",
                namespace="default",
                out_path=out_unset,
                env={},
                platform_override="linux-x86_64",
                now_utc="2026-12-02T00:00:00Z",
                formal_env_vars=("CUSTOM_FORMAL",),
                err_stream=err_unset,
            )
        self.assertEqual(code, 3)
        self.assertEqual(
            err_unset.getvalue(),
            "unmeasured admin file\nunmeasured formal file\n",
        )
        doc_unset = json.loads(out_unset.read_text(encoding="utf-8"))
        keys_unset = {(r["host_class"], r["credential"], r["channel"]) for r in doc_unset["results"]}
        self.assertNotIn(("hc-a", "admin", "file"), keys_unset)
        self.assertNotIn(("hc-a", "formal", "file"), keys_unset)
        self.assertEqual(len(doc_unset["results"]), 4)

        # 5. Other OSError (e.g. EIO) -> UNMEASURED, deletes old, exit 3, no path/reason on stderr.
        out_eio = self.root / "file-eio.json"
        _write_0600_json(out_eio, _make_complete_doc(["hc-a"], platform="linux-x86_64"))
        err_eio = io.StringIO()
        eio_path = "/sensitive/dir/admin.tok"
        real_stat = os.stat

        def fake_stat(p, *args, **kwargs):
            if str(p) == eio_path:
                raise OSError(errno.EIO, "hardware io error")
            return real_stat(p, *args, **kwargs)

        with (
            patch.object(os, "stat", side_effect=fake_stat),
            patch.object(probe, "probe_os_entry", return_value=probe.ChannelOutcome.UNREACHABLE),
        ):
            code = probe.run_probe(
                host_class="hc-a",
                namespace="default",
                out_path=out_eio,
                env={},
                platform_override="linux-x86_64",
                now_utc="2026-12-02T00:00:00Z",
                admin_files=(eio_path,),
                formal_files=(str(missing),),
                formal_env_vars=("CUSTOM_FORMAL",),
                err_stream=err_eio,
            )
        self.assertEqual(code, 3)
        self.assertEqual(err_eio.getvalue(), "unmeasured admin file\n")
        self.assertNotIn(eio_path, err_eio.getvalue())
        self.assertNotIn("hardware", err_eio.getvalue())
        doc_eio = json.loads(out_eio.read_text(encoding="utf-8"))
        keys_eio = {(r["host_class"], r["credential"], r["channel"]) for r in doc_eio["results"]}
        self.assertNotIn(("hc-a", "admin", "file"), keys_eio)
        self.assertIn(("hc-a", "formal", "file"), keys_eio)
        self.assertEqual(len(doc_eio["results"]), 5)

    def test_formal_env_requires_flag_and_checks_custom_plus_defaults(self) -> None:
        missing_file = str(self.root / "missing.tok")
        out_path = self.root / "formal-env.json"
        _write_0600_json(out_path, _make_complete_doc(["hc-a"], platform="linux-x86_64"))

        # Without --formal-env, even if a default var is present, formal/env MUST be unmeasured
        # and any old entry must be deleted.
        err_missing_flag = io.StringIO()
        with patch.object(probe, "probe_os_entry", return_value=probe.ChannelOutcome.UNREACHABLE):
            code = probe.run_probe(
                host_class="hc-a",
                namespace="default",
                out_path=out_path,
                env={"RSIA_FORMAL_OPERATOR_CREDENTIAL": "present-but-flag-omitted"},
                platform_override="linux-x86_64",
                now_utc="2026-12-02T00:00:00Z",
                admin_files=(missing_file,),
                formal_files=(missing_file,),
                err_stream=err_missing_flag,
            )
        self.assertEqual(code, 3)
        self.assertEqual(err_missing_flag.getvalue(), "unmeasured formal env\n")
        doc = json.loads(out_path.read_text(encoding="utf-8"))
        keys = {(r["host_class"], r["credential"], r["channel"]) for r in doc["results"]}
        self.assertNotIn(("hc-a", "formal", "env"), keys)
        self.assertEqual(len(doc["results"]), 5)

        # With --formal-env DEPLOY_CUSTOM_KEY: checks custom key AND the 3 defaults.
        with patch.object(probe, "probe_os_entry", return_value=probe.ChannelOutcome.UNREACHABLE):
            # Case A: custom key set -> reachable=True, exit 0.
            err_a = io.StringIO()
            code_a = probe.run_probe(
                host_class="hc-a",
                namespace="default",
                out_path=out_path,
                env={"DEPLOY_CUSTOM_KEY": "secret-custom"},
                platform_override="linux-x86_64",
                now_utc="2026-12-02T00:00:00Z",
                admin_files=(missing_file,),
                formal_files=(missing_file,),
                formal_env_vars=("DEPLOY_CUSTOM_KEY",),
                err_stream=err_a,
            )
            self.assertEqual(code_a, 0)
            self.assertEqual(err_a.getvalue(), "")
            doc_a = json.loads(out_path.read_text(encoding="utf-8"))
            fe_a = [
                r
                for r in doc_a["results"]
                if r["credential"] == "formal" and r["channel"] == "env"
            ]
            self.assertEqual(len(fe_a), 1)
            self.assertTrue(fe_a[0]["reachable"])

            # Case B: custom key unset, default key set -> still reachable=True, exit 0.
            code_b = probe.run_probe(
                host_class="hc-a",
                namespace="default",
                out_path=out_path,
                env={"RSIA_OPERATOR_CREDENTIAL": "secret-default"},
                platform_override="linux-x86_64",
                now_utc="2026-12-02T00:00:00Z",
                admin_files=(missing_file,),
                formal_files=(missing_file,),
                formal_env_vars=("DEPLOY_CUSTOM_KEY",),
                err_stream=io.StringIO(),
            )
            self.assertEqual(code_b, 0)
            doc_b = json.loads(out_path.read_text(encoding="utf-8"))
            fe_b = [
                r
                for r in doc_b["results"]
                if r["credential"] == "formal" and r["channel"] == "env"
            ]
            self.assertTrue(fe_b[0]["reachable"])

            # Case C: neither custom nor default set -> reachable=False, exit 0.
            code_c = probe.run_probe(
                host_class="hc-a",
                namespace="default",
                out_path=out_path,
                env={},
                platform_override="linux-x86_64",
                now_utc="2026-12-02T00:00:00Z",
                admin_files=(missing_file,),
                formal_files=(missing_file,),
                formal_env_vars=("DEPLOY_CUSTOM_KEY",),
                err_stream=io.StringIO(),
            )
            self.assertEqual(code_c, 0)
            doc_c = json.loads(out_path.read_text(encoding="utf-8"))
            fe_c = [
                r
                for r in doc_c["results"]
                if r["credential"] == "formal" and r["channel"] == "env"
            ]
            self.assertFalse(fe_c[0]["reachable"])

    def test_zero_remaining_results_omits_new_file_and_deletes_existing_file(self) -> None:
        all_unmeasured_stderr = (
            "\n".join(
                [
                    "unmeasured admin env",
                    "unmeasured admin file",
                    "unmeasured admin os_entry",
                    "unmeasured formal env",
                    "unmeasured formal file",
                    "unmeasured formal os_entry",
                ]
            )
            + "\n"
        )
        with patch.object(probe, "probe_env_channel", return_value=probe.ChannelOutcome.UNMEASURED):
            # Case 1: No existing file + 0 remaining items -> do NOT create file, exit 3.
            new_path = self.root / "never-created.json"
            err1 = io.StringIO()
            code1 = probe.run_probe(
                host_class="hc-a",
                namespace="default",
                out_path=new_path,
                env={"RSIA_PROBE_SKIP_OS_KEYCHAIN": "1"},
                platform_override="linux-x86_64",
                now_utc="2026-12-02T00:00:00Z",
                err_stream=err1,
            )
            self.assertEqual(code1, 3)
            self.assertFalse(new_path.exists())
            self.assertEqual(err1.getvalue(), all_unmeasured_stderr)

            # Case 2: Existing file with ONLY hc-a + 0 remaining items -> delete existing file, exit 3.
            only_a = self.root / "only-a.json"
            _write_0600_json(only_a, _make_complete_doc(["hc-a"], platform="linux-x86_64"))
            err2 = io.StringIO()
            code2 = probe.run_probe(
                host_class="hc-a",
                namespace="default",
                out_path=only_a,
                env={"RSIA_PROBE_SKIP_OS_KEYCHAIN": "1"},
                platform_override="linux-x86_64",
                now_utc="2026-12-02T00:00:00Z",
                err_stream=err2,
            )
            self.assertEqual(code2, 3)
            self.assertFalse(only_a.exists())
            self.assertEqual(err2.getvalue(), all_unmeasured_stderr)

            # Case 3: Existing file with hc-a + hc-b -> deletes hc-a, keeps hc-b + timestamp, exit 3.
            both = self.root / "both.json"
            _write_0600_json(
                both,
                _make_complete_doc(
                    ["hc-a", "hc-b"],
                    platform="linux-x86_64",
                    measured_at_utc="2026-12-01T00:00:00Z",
                ),
            )
            err3 = io.StringIO()
            code3 = probe.run_probe(
                host_class="hc-a",
                namespace="default",
                out_path=both,
                env={"RSIA_PROBE_SKIP_OS_KEYCHAIN": "1"},
                platform_override="linux-x86_64",
                now_utc="2026-12-02T00:00:00Z",
                err_stream=err3,
            )
            self.assertEqual(code3, 3)
            self.assertTrue(both.exists())
            self.assertEqual(err3.getvalue(), all_unmeasured_stderr)
            doc3 = json.loads(both.read_text(encoding="utf-8"))
            self.assertEqual(doc3["measured_at_utc"], "2026-12-01T00:00:00Z")
            self.assertEqual(len(doc3["results"]), 6)
            self.assertTrue(all(r["host_class"] == "hc-b" for r in doc3["results"]))

    def test_mid_probe_exception_leaves_existing_file_and_directory_untouched(self) -> None:
        out_path = self.root / "existing.json"
        _write_0600_json(out_path, _make_complete_doc(["hc-a"], platform="linux-x86_64"))
        original = out_path.read_bytes()

        with patch.object(probe, "probe_os_entry", side_effect=RuntimeError("mid-probe boom")):
            with self.assertRaises(RuntimeError):
                probe.run_probe(
                    host_class="hc-a",
                    namespace="default",
                    out_path=out_path,
                    env={},
                    platform_override="linux-x86_64",
                    now_utc="2026-12-02T00:00:00Z",
                    admin_files=(str(self.root / "no.tok"),),
                    formal_files=(str(self.root / "no.tok"),),
                    formal_env_vars=("CUSTOM_FORMAL",),
                )
        self.assertEqual(out_path.read_bytes(), original)
        self.assertEqual([p.name for p in self.root.iterdir()], ["existing.json"])

        fresh_path = self.root / "fresh.json"
        with patch.object(probe, "probe_os_entry", side_effect=RuntimeError("mid-probe boom")):
            with self.assertRaises(RuntimeError):
                probe.run_probe(
                    host_class="hc-a",
                    namespace="default",
                    out_path=fresh_path,
                    env={},
                    platform_override="linux-x86_64",
                    now_utc="2026-12-02T00:00:00Z",
                    admin_files=(str(self.root / "no.tok"),),
                    formal_files=(str(self.root / "no.tok"),),
                    formal_env_vars=("CUSTOM_FORMAL",),
                )
        self.assertFalse(fresh_path.exists())
        self.assertEqual([p.name for p in self.root.iterdir()], ["existing.json"])


if __name__ == "__main__":
    unittest.main()
