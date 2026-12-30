"""Tests for the target rebuild check (plan2:H2-14), with a stand-in for cargo."""
import contextlib
import io
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import check_target_decoupling as check

REPO = Path(__file__).resolve().parent.parent

# Builds a shell script in place of a test binary. What it answers depends on the
# sources it was "built" from; FAKE_CARGO bends one behaviour.
FAKE_CARGO = r'''
import json, os, sys, time
from pathlib import Path

args = sys.argv[1:]
mode = os.environ.get("FAKE_CARGO", "")
with open(os.environ["FAKE_CARGO_LOG"], "a") as log:
    log.write(" ".join(args) + "\n")
if args[0] == "update":
    lock = Path("Cargo.lock")
    lock.write_text(lock.read_text() + '\n[[package]]\nname = "target-decoupling-probe"\n')
    if mode == "lock-drift":
        lock.write_text(lock.read_text() + '\n[[package]]\nname = "other"\n')
    sys.exit(0)
if mode == "sleep":
    Path(os.environ["FAKE_CARGO_LOG"] + ".started").write_text("")
    time.sleep(60)
read = lambda path: Path(path).read_text()
storage = read("crates/evo-storage/src/lib.rs")
if mode == "build-fails-on-change" and storage.endswith("\n\n"):
    sys.exit(101)
if mode == "build-fails":
    sys.exit(101)
target_changed = read("crates/evo-engine/src/config_precedence_target.rs").endswith("\n\n")
pin_changed = target_changed or any(
    read(f"crates/evo-core/src/evaluation/config_precedence_{name}.rs").endswith("\n\n")
    for name in ("generator", "oracle")
)
altered = "files.reverse" in storage or '"extra"' in storage
hosts_broken = mode == "hosts-mismatch" and read("crates/evo-engine/src/hosts.rs").endswith("\n\n")
out = Path(args[args.index("--target-dir") + 1])
out.mkdir(parents=True, exist_ok=True)
binary = out / "fake-test"
binary.write_text(f"""#!/bin/sh
echo 'running 1 test'
fail() {{ echo "$1"; exit 101; }}
case "$2" in
  *contract_source_pins*) [ {int(pin_changed)} = 0 ] || fail contract_sources_are_frozen_per_version ;;
  *) case "$RSIA_TARGET_DECOUPLING_PHASE" in
       verify) [ {int(target_changed)} = 0 ] || fail 'unregistered config projection contract'
               [ {int(hosts_broken)} = 0 ] || fail 'control refused' ;;
       refused) [ {int(altered)} = 1 ] || fail unwrap_err ;;
     esac ;;
esac
""")
binary.chmod(0o755)
print(json.dumps({"reason": "compiler-artifact", "executable": str(binary), "profile": {"test": True}}))
'''


class TargetDecouplingTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.root.chmod(0o755)
        self.repo = self.root / "repo"
        self.scratch = self.root / "scratch"
        self.scratch.mkdir()
        self.scratch.chmod(0o755)
        tools = self.root / "bin"
        tools.mkdir()
        (tools / "cargo").write_text(f"#!{sys.executable}\n{FAKE_CARGO}")
        (tools / "cargo").chmod(0o755)
        self.log = self.root / "cargo.log"
        self.environment = {
            "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}",
            "FAKE_CARGO_LOG": str(self.log),
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        patch = mock.patch.dict(os.environ, self.environment)
        patch.start()
        self.addCleanup(patch.stop)
        files = {path: "// original\n" for path in (check.HOSTS, check.TARGET, check.GENERATOR, check.ORACLE)}
        files[check.STORAGE] = check.SNAPSHOT_ANCHOR + "\n"
        files["Cargo.toml"] = '[workspace]\nmembers = ["crates/evo-core"]\n'
        files["Cargo.lock"] = '[[package]]\nname = "evo-core"\n'
        self.commit(files)

    def git(self, *args):
        identity = ["-c", "user.name=t", "-c", "user.email=t", "-c", "commit.gpgsign=false"]
        return subprocess.run(
            ["git", "-C", str(self.repo), *identity, *args], check=True, stdout=subprocess.PIPE
        ).stdout

    def commit(self, files):
        for name, text in files.items():
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        if not (self.repo / ".git").exists():
            self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "fixture")

    def state(self):
        return (
            self.git("rev-parse", "HEAD"),
            self.git("status", "--porcelain", "--untracked-files=all"),
            self.git("for-each-ref"),
            (self.repo / ".git/index").read_bytes(),
        )

    def run_check(self, *args, mode=""):
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.dict(os.environ, {"FAKE_CARGO": mode}),
            mock.patch.object(tempfile, "tempdir", str(self.scratch)),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            status = check.main([str(self.repo), *args])
        self.assertEqual(list(self.scratch.iterdir()), [], "the temporary directory is left behind")
        return status, out.getvalue().splitlines()

    def test_all_cases_hold_and_the_checkout_is_untouched(self):
        (self.repo / check.HOSTS).write_text("// uncommitted\n")
        (self.repo / "untracked").write_text("kept\n")
        before = self.state()
        status, lines = self.run_check()
        self.assertEqual((status, lines), (0, [f"ok: {case}" for case in check.CASES]))
        self.assertEqual(self.state(), before)
        self.assertEqual((self.repo / check.HOSTS).read_text(), "// uncommitted\n")
        calls = self.log.read_text().splitlines()
        builds = [call for call in calls if call.startswith("test ")]
        self.assertTrue(builds)
        self.assertTrue(all("--offline --locked" in call for call in builds))
        self.assertEqual([c for c in calls if c not in builds], ["update --workspace --offline"])

    def test_a_mismatch_is_reported_and_the_rest_still_run(self):
        before = self.state()
        status, lines = self.run_check(mode="hosts-mismatch")
        self.assertEqual(status, 1)
        self.assertEqual(len(lines), len(check.CASES))
        for case, line in zip(check.CASES, lines):
            expected = "CHECK FAILED: hosts:" if case == "hosts" else f"ok: {case}"
            self.assertTrue(line.startswith(expected), line)
        self.assertEqual(self.state(), before)

    def assert_stops_at(self, case, result):
        status, lines = result
        at = check.CASES.index(case)
        self.assertEqual(status, 2)
        self.assertEqual(lines[:at], [f"ok: {done}" for done in check.CASES[:at]])
        self.assertTrue(lines[at].startswith(f"BUILD OR ENVIRONMENT FAILURE: {case}:"), lines[at])
        self.assertEqual(lines[at + 1 :], [f"NOT RUN: {rest}" for rest in check.CASES[at + 1 :]])

    def test_a_failed_build_stops_the_run(self):
        before = self.state()
        self.assert_stops_at("build", self.run_check(mode="build-fails"))
        self.assert_stops_at("storage", self.run_check(mode="build-fails-on-change"))
        self.assertEqual(self.state(), before)

    def test_a_lock_change_beyond_the_new_member_is_an_environment_failure(self):
        self.assert_stops_at("member", self.run_check(mode="lock-drift"))

    def test_a_missing_anchor_is_an_environment_failure(self):
        self.commit({check.STORAGE: "// moved\n"})
        self.assert_stops_at("snapshot-extra", self.run_check())

    def test_a_missing_source_is_not_created(self):
        (self.repo / check.HOSTS).unlink()
        self.commit({})
        self.assert_stops_at("hosts", self.run_check())

    def test_a_failed_export_is_an_environment_failure(self):
        status, lines = self.run_check("--rev", "no-such-revision", "--only", "build")
        self.assertEqual(status, 2)
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("BUILD OR ENVIRONMENT FAILURE: build:"), lines[0])

    def test_a_signal_leaves_nothing_behind(self):
        for number in (signal.SIGINT, signal.SIGTERM):
            started = Path(f"{self.log}.started")
            started.unlink(missing_ok=True)
            process = subprocess.Popen(
                [sys.executable, "-B", check.__file__, str(self.repo)],
                env={**os.environ, "FAKE_CARGO": "sleep", "TMPDIR": str(self.scratch)},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            deadline = time.monotonic() + 20
            while not started.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            process.send_signal(number)
            # Returns early only if the stand-in, which holds the pipes, died too.
            out, _ = process.communicate(timeout=20)
            self.assertEqual(process.returncode, 2, out)
            self.assertIn(f"received {number.name}", out)
            self.assertEqual(list(self.scratch.iterdir()), [])

    def test_the_cases_and_trigger_paths_are_fixed(self):
        self.assertEqual(
            check.CASES,
            [
                "build", "hosts", "storage", "member", "snapshot-extra", "snapshot-reorder",
                "pin-target", "pin-generator", "pin-oracle",
            ],
        )
        self.assertEqual(
            check.TRIGGER_PATHS,
            (
                "crates/evo-engine/src/config_precedence_target.rs",
                "crates/evo-core/src/evaluation/config_precedence_generator.rs",
                "crates/evo-core/src/evaluation/config_precedence_oracle.rs",
                "crates/evo-engine/src/development.rs",
                "crates/evo-engine/src/development_projection.rs",
                "crates/evo-engine/src/hosts.rs",
                "crates/evo-storage/src/lib.rs",
                "crates/evo-engine/tests/config_precedence_development_v45.rs",
                "crates/evo-engine/tests/support/trusted_compiler_inputs.rs",
                "crates/evo-engine/build.rs",
                "crates/evo-core/Cargo.toml",
                "crates/evo-engine/Cargo.toml",
                "crates/evo-storage/Cargo.toml",
                "Cargo.toml",
                "Cargo.lock",
                "rust-toolchain.toml",
                "scripts/check_target_decoupling.py",
            ),
        )

    def test_the_repository_still_holds_what_the_check_relies_on(self):
        for path in check.TRIGGER_PATHS:
            self.assertTrue((REPO / path).is_file(), path)
        self.assertEqual((REPO / check.STORAGE).read_text().count(check.SNAPSHOT_ANCHOR), 1)
        self.assertEqual((REPO / "Cargo.toml").read_text().count("members = ["), 1)
        integration = REPO / f"crates/evo-engine/tests/{check.INTEGRATION}.rs"
        self.assertIn(f"async fn {check.ROUND_TRIP}()", integration.read_text())
        _, _, module, name = check.PIN.split("::")
        projection = (REPO / "crates/evo-engine/src/development_projection.rs").read_text()
        self.assertIn(f"mod {module}", projection)
        self.assertIn(f"fn {name}()", projection)


if __name__ == "__main__":
    unittest.main()
